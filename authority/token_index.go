package authority

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
)

const (
	bundleTokenEncodedLen = 32 // base64url_nopad of 24-byte token (§5.4)
	subTokenEncodedLen    = 32 // base64url_nopad of 24-byte token (§5.5)
	maxSnapshotRetries    = 3
)

// snapshotKey identifies the exact authority inputs from which an
// authoritySnapshot was materialized. Any change to the chain head, oplog
// digest, materialized state digest at now (catching future-op activation and
// KeyDef.NotAfter bounds), secret version, or g_grace expiry flips the key and
// forces a lazy rebuild.
type snapshotKey struct {
	hasHead     bool
	chainHead   chain.Hash
	opCount     uint64
	opsDigest   crypto.Hash
	stateDigest crypto.Hash
	secretsVer  uint64
	secretGen   uint64
	graceActive bool
}

type bundleTokenEntry struct {
	token [bundleTokenEncodedLen]byte
	auth  *deviceAuth
}

type subTokenEntry struct {
	token  [subTokenEncodedLen]byte
	userID []byte
	devID  []byte
}

type nodeAuthEntry struct {
	id      string
	idHex   string
	role    sync.CallerRole
	revoked bool
}

// authoritySnapshot is an immutable, lazily rebuilt view of the authority's
// compiled compile.State and O(1) token and node-auth indexes.
type authoritySnapshot struct {
	key            snapshotKey
	builtAtMs      int64
	indexKey       [32]byte
	secrets        SecretsSnapshot
	compiledState  *compile.State
	bundleTokens   map[[32]byte][]bundleTokenEntry
	subTokens      map[[32]byte][]subTokenEntry
	nodesBySignKey map[[ed25519.PublicKeySize]byte][]nodeAuthEntry
	revokedNodes   map[string]struct{}
	hasResource    bool
}

type snapshotFlight struct {
	done  chan struct{}
	snap  *authoritySnapshot
	retry bool
	err   error
}

func tokenDigest(key [32]byte, tok string) [32]byte {
	var buf [64]byte
	copy(buf[:32], key[:])
	copy(buf[32:], tok)
	return sha256.Sum256(buf[:])
}

func isGraceWindowActive(sec SecretsSnapshot, nowMs int64) bool {
	if sec.SecretGen < 1 || sec.GGraceSec == 0 {
		return false
	}
	var nowSec uint64
	if nowMs > 0 {
		nowSec = uint64(nowMs / 1000)
	}
	// Exact equivalent of nowSec < sec.GRotatedAtUnix + sec.GGraceSec without
	// uint64 overflow.
	if nowSec < sec.GRotatedAtUnix {
		return true
	}
	return nowSec-sec.GRotatedAtUnix < sec.GGraceSec
}

func isPrevSubSecretActive(sec SecretsSnapshot, nowMs int64) bool {
	return sec.PrevSubSecret != nil && isGraceWindowActive(sec, nowMs)
}

func isPrevCredSecretActive(sec SecretsSnapshot, nowMs int64) bool {
	return sec.PrevCredSecret != nil && isGraceWindowActive(sec, nowMs)
}

func activeSubSecrets(sec SecretsSnapshot, nowMs int64) [][]byte {
	var list [][]byte
	if sec.HasSubSecret {
		list = append(list, sec.SubSecret[:])
	}
	if isPrevSubSecretActive(sec, nowMs) {
		list = append(list, sec.PrevSubSecret[:])
	}
	return list
}

func (a *deviceAuth) clone() *deviceAuth {
	if a == nil {
		return nil
	}
	return &deviceAuth{
		deviceID: bytes.Clone(a.deviceID),
		manual:   a.manual,
		boxKey:   bytes.Clone(a.boxKey),
	}
}

func buildAuthoritySnapshot(key snapshotKey, indexKey [32]byte, ost *oplog.State, sec SecretsSnapshot, nowMs int64) *authoritySnapshot {
	snap := &authoritySnapshot{
		key:       key,
		builtAtMs: nowMs,
		indexKey:  indexKey,
		secrets:   sec,
	}
	if st, err := compile.FromOplog(ost, compile.MetaFromOplog(ost)); err == nil {
		snap.compiledState = st
	}
	if ost == nil {
		return snap
	}

	if len(ost.Revoked) > 0 {
		revokedNodes := make(map[string]struct{})
		for ek := range ost.Revoked {
			if ek.Type == oplog.EntityNode {
				revokedNodes[ek.ID] = struct{}{}
			}
		}
		if len(revokedNodes) > 0 {
			snap.revokedNodes = revokedNodes
		}
	}

	subSecrets := activeSubSecrets(sec, nowMs)
	indexTokens := len(subSecrets) > 0

	var bundleTokens map[[32]byte][]bundleTokenEntry
	var subTokens map[[32]byte][]subTokenEntry
	if indexTokens {
		bundleTokens = make(map[[32]byte][]bundleTokenEntry)
		subTokens = make(map[[32]byte][]subTokenEntry)
	}
	nodesBySignKey := make(map[[ed25519.PublicKeySize]byte][]nodeAuthEntry)

	// Index active users first so user-level subscription tokens take
	// precedence on a hypothetical collision. In the same pass, index all
	// EntityNode sign keys for O(1) mTLS auth and note whether any
	// EntityResource exists for gateway seat projection.
	for ek, fields := range ost.Entities {
		switch ek.Type {
		case oplog.EntityResource:
			snap.hasResource = true
		case oplog.EntityNode:
			rawSK, has := fields[oplog.NodeSignKey]
			if !has {
				continue
			}
			var pk []byte
			if cbor.Unmarshal(rawSK, &pk) != nil || len(pk) != ed25519.PublicKeySize {
				continue
			}
			var pkArr [ed25519.PublicKeySize]byte
			copy(pkArr[:], pk)
			role := sync.CallerNode
			if rawRoles, hasR := fields[oplog.NodeRoles]; hasR {
				var roles []string
				if cbor.Unmarshal(rawRoles, &roles) == nil {
					if slices.Contains(roles, config.RoleAuthority) {
						role = sync.CallerPeerAuthority
					}
				}
			}
			nodesBySignKey[pkArr] = append(nodesBySignKey[pkArr], nodeAuthEntry{
				id:      ek.ID,
				idHex:   hex.EncodeToString([]byte(ek.ID)),
				role:    role,
				revoked: ost.Revoked[ek],
			})
		case oplog.EntityUser:
			if !indexTokens || ost.Revoked[ek] || !userActive(fields) {
				continue
			}
			uid := []byte(ek.ID)
			if len(uid) != creds.UserIDSize {
				continue
			}
			for _, ss := range subSecrets {
				_, candidate, err := sync.SubToken(ss, uid, nil)
				if err != nil || len(candidate) != subTokenEncodedLen {
					continue
				}
				var tokArr [subTokenEncodedLen]byte
				copy(tokArr[:], candidate)
				dig := tokenDigest(indexKey, candidate)
				subTokens[dig] = append(subTokens[dig], subTokenEntry{
					token:  tokArr,
					userID: bytes.Clone(uid),
				})
			}
		}
	}

	if len(nodesBySignKey) > 0 {
		for pk, entries := range nodesBySignKey {
			if len(entries) > 1 {
				slices.SortFunc(entries, func(a, b nodeAuthEntry) int {
					return cmp.Compare(a.id, b.id)
				})
				nodesBySignKey[pk] = entries
			}
		}
		snap.nodesBySignKey = nodesBySignKey
	}

	if !indexTokens {
		return snap
	}

	// Index active devices of active users for both bundle_token and sub_token.
	for ek, fields := range ost.Entities {
		if ek.Type != oplog.EntityDevice {
			continue
		}
		if ost.Revoked[ek] {
			continue
		}
		var userID []byte
		if raw, has := fields[oplog.DeviceUser]; has {
			_ = cbor.Unmarshal(raw, &userID)
		}
		if len(userID) != creds.UserIDSize {
			continue
		}
		uKey := oplog.EntityKey{Type: oplog.EntityUser, ID: string(userID)}
		if ost.Revoked[uKey] {
			continue
		}
		uf, uok := ost.Entities[uKey]
		if !uok || !userActive(uf) {
			continue
		}
		devID := []byte(ek.ID)
		var manual bool
		if rawM, hasM := fields[oplog.DeviceManual]; hasM {
			_ = cbor.Unmarshal(rawM, &manual)
		}
		var boxKey []byte
		if rawB, hasB := fields[oplog.DeviceBoxKey]; hasB {
			_ = cbor.Unmarshal(rawB, &boxKey)
		}
		auth := &deviceAuth{
			deviceID: bytes.Clone(devID),
			manual:   manual,
			boxKey:   bytes.Clone(boxKey),
		}
		for _, ss := range subSecrets {
			_, candidate, err := sync.BundleToken(ss, userID, devID)
			if err == nil && len(candidate) == bundleTokenEncodedLen {
				var tokArr [bundleTokenEncodedLen]byte
				copy(tokArr[:], candidate)
				dig := tokenDigest(indexKey, candidate)
				bundleTokens[dig] = append(bundleTokens[dig], bundleTokenEntry{
					token: tokArr,
					auth:  auth,
				})
			}
			_, subCand, err := sync.SubToken(ss, userID, devID)
			if err == nil && len(subCand) == subTokenEncodedLen {
				var tokArr [subTokenEncodedLen]byte
				copy(tokArr[:], subCand)
				dig := tokenDigest(indexKey, subCand)
				subTokens[dig] = append(subTokens[dig], subTokenEntry{
					token:  tokArr,
					userID: bytes.Clone(userID),
					devID:  bytes.Clone(devID),
				})
			}
		}
	}

	snap.bundleTokens = bundleTokens
	snap.subTokens = subTokens
	return snap
}

func userActive(fields map[uint64]cbor.RawMessage) bool {
	rawS, hasS := fields[oplog.UserStatus]
	if !hasS {
		return true
	}
	var status uint64
	if cbor.Unmarshal(rawS, &status) != nil {
		return false
	}
	return status == 1
}

// matchNodeSignKey performs an O(1) lookup of an mTLS node or peer authority
// certificate public key against the snapshot's EntityNode index. Revocation
// of either the derived node ID or any entity carrying edPub takes precedence
// and returns sync.ErrForbidden.
func (snap *authoritySnapshot) matchNodeSignKey(edPub ed25519.PublicKey) (sync.Caller, error) {
	if snap == nil || len(edPub) != ed25519.PublicKeySize {
		return sync.Caller{}, sync.ErrUnauthorized
	}
	var derived string
	if derivedID, err := creds.NodeID(edPub); err == nil {
		derived = string(derivedID)
		if _, rev := snap.revokedNodes[derived]; rev {
			return sync.Caller{}, sync.ErrForbidden
		}
	}
	var pk [ed25519.PublicKeySize]byte
	copy(pk[:], edPub)
	entries := snap.nodesBySignKey[pk]
	if len(entries) == 0 {
		return sync.Caller{}, sync.ErrUnauthorized
	}
	var match *nodeAuthEntry
	for i := range entries {
		if entries[i].revoked {
			return sync.Caller{}, sync.ErrForbidden
		}
		if match == nil || (derived != "" && entries[i].id == derived) {
			match = &entries[i]
		}
	}
	return sync.Caller{Role: match.role, ID: match.idHex}, nil
}

// matchBundleToken performs an O(1) keyed-hash lookup followed by constant-time
// comparison across the entire bucket with no early exit. Unknown, revoked,
// and suspended-user tokens are absent from the index and return (nil, false).
func (snap *authoritySnapshot) matchBundleToken(tok string) (*deviceAuth, bool) {
	if len(tok) != bundleTokenEncodedLen || snap == nil || len(snap.bundleTokens) == 0 {
		return nil, false
	}
	var tokArr [bundleTokenEncodedLen]byte
	copy(tokArr[:], tok)
	dig := tokenDigest(snap.indexKey, tok)
	entries := snap.bundleTokens[dig]
	var matched *deviceAuth
	for i := range entries {
		if subtle.ConstantTimeCompare(entries[i].token[:], tokArr[:]) == 1 {
			matched = entries[i].auth
		}
	}
	if matched == nil {
		return nil, false
	}
	return matched.clone(), true
}

// matchSubToken performs an O(1) keyed-hash lookup followed by constant-time
// comparison across the entire bucket with no early exit. Unknown, revoked,
// and suspended-user tokens are absent from the index and return false.
func (snap *authoritySnapshot) matchSubToken(tok string) (userID, devID []byte, ok bool) {
	if len(tok) != subTokenEncodedLen || snap == nil || len(snap.subTokens) == 0 {
		return nil, nil, false
	}
	var tokArr [subTokenEncodedLen]byte
	copy(tokArr[:], tok)
	dig := tokenDigest(snap.indexKey, tok)
	entries := snap.subTokens[dig]
	var matched *subTokenEntry
	for i := range entries {
		if subtle.ConstantTimeCompare(entries[i].token[:], tokArr[:]) == 1 {
			if matched == nil || (len(matched.devID) > 0 && len(entries[i].devID) == 0) {
				matched = &entries[i]
			}
		}
	}
	if matched == nil {
		return nil, nil, false
	}
	return bytes.Clone(matched.userID), bytes.Clone(matched.devID), true
}

func (s *Server) currentSecrets() (SecretsSnapshot, uint64) {
	s.mu.Lock()
	sec := s.secrets
	ver := s.secretsVer
	s.mu.Unlock()
	return sec, ver
}

func (s *Server) snapshotKey(sec SecretsSnapshot, secVer uint64, nowMs int64) (snapshotKey, error) {
	head, hasHead := s.cfg.Store.ChainHead()
	if !hasHead {
		return snapshotKey{}, sync.ErrUnavailable
	}
	opCount := s.cfg.Store.OpCount()
	opsDig, err := s.cfg.Store.OpsDigest()
	if err != nil {
		return snapshotKey{}, sync.ErrUnavailable
	}
	stateDig, err := s.cfg.Store.StateDigest(hlc.New(nowMs, 0))
	if err != nil {
		return snapshotKey{}, sync.ErrUnavailable
	}
	return snapshotKey{
		hasHead:     hasHead,
		chainHead:   head,
		opCount:     opCount,
		opsDigest:   opsDig,
		stateDigest: stateDig,
		secretsVer:  secVer,
		secretGen:   sec.SecretGen,
		graceActive: isPrevSubSecretActive(sec, nowMs),
	}, nil
}

func (s *Server) snapshotMatchesKey(key snapshotKey, nowMs int64) bool {
	sec, secVer := s.currentSecrets()
	cur, err := s.snapshotKey(sec, secVer, nowMs)
	if err != nil || cur != key {
		return false
	}
	return s.secretsVerAtomic.Load() == key.secretsVer
}

// snapshot returns the cached authoritySnapshot if its key still matches the
// current chain head, oplog digest, state digest at nowMs, secret version, and
// g_grace state; otherwise it lazily rebuilds and caches a fresh snapshot,
// deduplicating concurrent builds for the same snapshotKey. Waiters re-check
// the live key after the flight completes so a stale snapshot is never served
// after a concurrent mutation, revocation, or secret rotation. Under sustained
// concurrent mutations it fails closed with sync.ErrUnavailable rather than
// caching or serving an unverified snapshot.
func (s *Server) snapshot(nowMs int64) (*authoritySnapshot, error) {
	for range maxSnapshotRetries {
		sec, secVer := s.currentSecrets()
		keyBefore, err := s.snapshotKey(sec, secVer, nowMs)
		if err != nil {
			return nil, err
		}

		s.snapMu.RLock()
		cached := s.snap
		s.snapMu.RUnlock()
		if cached != nil && cached.key == keyBefore {
			if !s.snapshotMatchesKey(cached.key, nowMs) {
				continue
			}
			return cached, nil
		}

		s.snapFlightMu.Lock()
		if flight, ok := s.snapFlights[keyBefore]; ok {
			s.snapFlightMu.Unlock()
			<-flight.done
			if flight.snap != nil && flight.err == nil {
				if !s.snapshotMatchesKey(flight.snap.key, nowMs) {
					continue
				}
				return flight.snap, nil
			}
			if flight.retry {
				continue
			}
			if flight.err != nil {
				return nil, flight.err
			}
			return nil, sync.ErrUnavailable
		}
		// Re-check cache under snapFlightMu so callers racing a just-finished
		// flight reuse the installed snapshot instead of rebuilding it again.
		s.snapMu.RLock()
		cached = s.snap
		s.snapMu.RUnlock()
		if cached != nil && cached.key == keyBefore {
			s.snapFlightMu.Unlock()
			if !s.snapshotMatchesKey(cached.key, nowMs) {
				continue
			}
			return cached, nil
		}
		if s.snapFlights == nil {
			s.snapFlights = make(map[snapshotKey]*snapshotFlight)
		}
		flight := &snapshotFlight{done: make(chan struct{})}
		s.snapFlights[keyBefore] = flight
		s.snapFlightMu.Unlock()

		built, retry, err := s.runSnapshotFlight(keyBefore, flight, nowMs)
		if built != nil && err == nil {
			return built, nil
		}
		if retry {
			continue
		}
		if err != nil {
			return nil, err
		}
		return nil, sync.ErrUnavailable
	}

	return nil, sync.ErrUnavailable
}

func (s *Server) runSnapshotFlight(keyBefore snapshotKey, flight *snapshotFlight, nowMs int64) (built *authoritySnapshot, retry bool, err error) {
	defer func() {
		s.snapFlightMu.Lock()
		flight.snap = built
		flight.retry = retry
		flight.err = err
		delete(s.snapFlights, keyBefore)
		close(flight.done)
		s.snapFlightMu.Unlock()
	}()

	ost, err := s.cfg.Store.OplogStateSnapshot(hlc.New(nowMs, 0))
	if err != nil {
		return nil, false, sync.ErrUnavailable
	}
	secAfter, secVerAfter := s.currentSecrets()
	keyAfter, err := s.snapshotKey(secAfter, secVerAfter, nowMs)
	if err != nil {
		return nil, false, err
	}
	if keyAfter != keyBefore {
		return nil, true, nil
	}

	built = buildAuthoritySnapshot(keyAfter, s.indexKey, ost, secAfter, nowMs)
	if !s.snapshotMatchesKey(keyAfter, nowMs) {
		return nil, true, nil
	}
	s.snapMu.Lock()
	if s.secretsVerAtomic.Load() != keyAfter.secretsVer {
		s.snapMu.Unlock()
		return nil, true, nil
	}
	s.snap = built
	s.snapMu.Unlock()
	if !s.snapshotMatchesKey(keyAfter, nowMs) {
		s.snapMu.Lock()
		if s.snap == built {
			s.snap = nil
		}
		s.snapMu.Unlock()
		return nil, true, nil
	}
	return built, false, nil
}
