package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/internal/privfile"
	"meshvpn.local/server/keys"
)

const (
	stateFileName           = "state.json"
	stateVersion            = 1
	antiRollbackFileName    = "anti_rollback.json"
	antiRollbackVersion     = 1
	maxAntiRollbackFileSize = 1 << 20
	maxStateFileSize        = sync.MaxGetBundleResponseBytes * 2
)

var errAntiRollbackCorrupt = errors.New("node: corrupt anti-rollback metadata")

type persistedAntiRollback struct {
	opProgress
	Version    int      `json:"version"`
	Seq        uint64   `json:"seq"`
	BundleHash []byte   `json:"bundle_hash"`
	Chain      [][]byte `json:"chain"`
}

type persistedState struct {
	opProgress
	Version    int      `json:"version"`
	Bundle     []byte   `json:"bundle"`
	Seq        uint64   `json:"seq"`
	BundleHash []byte   `json:"bundle_hash"`
	Chain      [][]byte `json:"chain"`
}

// GetBundle returns the full ops digest but no count. The distinct, signed
// node-visible ops give a lower bound. Keep recent superseded digests too:
// revocations change the full log without changing the visible subset.
type opProgress struct {
	Previous       [][]byte `json:"previous_ops_digests,omitempty"`
	KnownOpsDigest []byte   `json:"known_ops_digest,omitempty"`
	KnownOpCount   uint64   `json:"known_op_count,omitempty"`
}

func (d *Daemon) statePath() string {
	return filepath.Join(d.cfg.StateDir, stateFileName)
}

func (d *Daemon) antiRollbackPath() string {
	return filepath.Join(d.cfg.StateDir, antiRollbackFileName)
}

func encodeChain(chain []bundle.Hash) [][]byte {
	out := make([][]byte, len(chain))
	for i, h := range chain {
		out[i] = bytes.Clone(h[:])
	}
	return out
}

func marshalAntiRollback(local *bundle.Local, progress opProgress) ([]byte, error) {
	ar := persistedAntiRollback{
		opProgress: progress,
		Version:    antiRollbackVersion,
		Seq:        local.Seq,
		BundleHash: bytes.Clone(local.BundleHash[:]),
		Chain:      encodeChain(local.Chain),
	}
	data, err := json.Marshal(ar)
	if err != nil {
		return nil, fmt.Errorf("node: encode anti-rollback metadata: %w", err)
	}
	return data, nil
}

func (d *Daemon) saveAntiRollback(local *bundle.Local, progress opProgress) error {
	if d.cfg.StateDir == "" || local == nil || local.Seq == 0 || len(local.Chain) == 0 {
		return nil
	}
	data, err := marshalAntiRollback(local, progress)
	if err != nil {
		return err
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if d.lastSavedSeq > local.Seq {
		return nil
	}
	if err := os.MkdirAll(d.cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("node: mkdir state dir: %w", err)
	}
	if err := writeAtomic0600(d.antiRollbackPath(), data); err != nil {
		return err
	}
	d.lastSavedSeq = local.Seq
	return nil
}

func (d *Daemon) saveState(rawBundle []byte, local *bundle.Local, progress opProgress) error {
	if d.cfg.StateDir == "" || local == nil || len(rawBundle) == 0 {
		return nil
	}
	st := persistedState{
		Version:    stateVersion,
		Bundle:     rawBundle,
		Seq:        local.Seq,
		BundleHash: bytes.Clone(local.BundleHash[:]),
		Chain:      encodeChain(local.Chain),
		opProgress: progress,
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("node: encode state: %w", err)
	}
	arData, err := marshalAntiRollback(local, progress)
	if err != nil {
		return err
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if d.lastSavedSeq > local.Seq {
		return nil
	}
	if err := os.MkdirAll(d.cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("node: mkdir state dir: %w", err)
	}
	// Persist anti-rollback metadata before state.json so a crash or later
	// corruption of state.json cannot lose the verified sequence floor.
	if err := writeAtomic0600(d.antiRollbackPath(), arData); err != nil {
		return err
	}
	if err := writeAtomic0600(d.statePath(), data); err != nil {
		d.lastSavedSeq = local.Seq
		return err
	}
	d.lastSavedSeq = local.Seq
	return nil
}

// Both Run and callers polling directly with SyncOnce must restore the
// rollback floor before sending their first conditional request.
func (d *Daemon) ensureRestored(ctx context.Context) error {
	if d.cfg.StateDir == "" || ctx.Err() != nil {
		return ctx.Err()
	}
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	if d.restored {
		return nil
	}
	if err := d.restoreState(ctx); err != nil {
		if errors.Is(err, errAntiRollbackCorrupt) {
			return err
		}
		d.log.Warn("failed to restore persisted node state", "err", err)
	}
	d.restored = true
	return nil
}

// restoreState runs under applyMu.
func (d *Daemon) restoreState(ctx context.Context) error {
	d.restoreAuthorityList()

	d.mu.Lock()
	closed := d.closed
	boxKey := d.cfg.BoxKey
	d.mu.Unlock()
	if closed {
		return nil
	}
	defer keys.Zeroize(boxKey[:])

	arPath := d.antiRollbackPath()
	var floor opProgress
	arLocal, arErr := readAntiRollback(arPath, &floor)
	if arErr != nil {
		if errors.Is(arErr, os.ErrNotExist) {
			arErr = nil
		} else {
			d.log.Warn("failed to read anti-rollback metadata", "path", arPath, "err", arErr)
		}
	}
	if arLocal != nil {
		d.retainVerifiedLocal(arLocal, nil, floor)
	}

	failState := func(stateErr error) error {
		if arErr != nil {
			return fmt.Errorf("%w: %s: %w (state.json is also unusable: %w; remove the corrupt files or restore state to resync)", errAntiRollbackCorrupt, arPath, arErr, stateErr)
		}
		return stateErr
	}

	st, err := readPersistedState(d.statePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if arErr != nil {
				return fmt.Errorf("%w: %s: %w (state.json is also missing; remove the corrupt file or restore state to resync)", errAntiRollbackCorrupt, arPath, arErr)
			}
			if arLocal != nil {
				return fmt.Errorf("node: state.json missing; retained anti-rollback seq %d for safe resync", arLocal.Seq)
			}
			return nil
		}
		return failState(err)
	}
	if st.Version != stateVersion {
		return failState(fmt.Errorf("node: unsupported state version %d", st.Version))
	}
	if len(st.Bundle) == 0 {
		return failState(errors.New("node: persisted state has empty bundle"))
	}
	if len(st.KnownOpsDigest) != 0 && len(st.KnownOpsDigest) != crypto.HashSize {
		return failState(errors.New("node: persisted known_ops_digest has invalid length"))
	}

	nowMs := d.cfg.Clock.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	nowSec := max(int64(0), nowMs/1000)

	decoded, err := bundle.DecodeBundle(st.Bundle)
	if err != nil {
		return failState(fmt.Errorf("node: decode persisted bundle: %w", err))
	}
	verifyNow := nowHLC
	if verifyNow > decoded.NotAfter {
		// Already-installed bundles stay usable offline after NotAfter (spec/bundle §6 step 6);
		// still run full signature, chain, network, audience, and box checks.
		d.log.Warn("persisted node bundle is past not_after; keeping for offline operation",
			"seq", decoded.Seq,
			"not_after", decoded.NotAfter,
			"now", nowHLC)
		verifyNow = decoded.NotAfter
	}

	rec := bundle.Recipient{
		NetworkID: d.cfg.NetworkID[:],
		Kind:      bundle.AudienceNode,
		ID:        d.cfg.NodeID[:],
		BoxKey:    boxKey[:],
	}
	ver, err := bundle.Verify(st.Bundle, rec, nil, verifyNow)
	if err != nil {
		return failState(fmt.Errorf("node: verify persisted bundle: %w", err))
	}
	if err := checkPersistedMetadata(st, ver); err != nil {
		return failState(err)
	}
	if arLocal != nil {
		if err := checkAgainstAntiRollback(ver, arLocal); err != nil {
			return err
		}
	}

	local := &bundle.Local{
		Seq:        ver.Bundle.Seq,
		BundleHash: ver.BundleHash,
		Chain:      append([]bundle.Hash(nil), ver.ChainPath...),
	}
	// Old state has an absent or zero count. Always derive it from the
	// verified bundle so a bad cached value cannot lock out future updates.
	st.KnownOpCount = uint64(len(ver.Bundle.Ops))
	if arLocal != nil && local.Seq > arLocal.Seq {
		// A restored backup may be newer by sequence but behind in ops.
		progress, err := floor.advance(arLocal, ver, st.KnownOpsDigest)
		if err != nil {
			return err
		}
		st.opProgress = progress
	} else if arLocal != nil && len(floor.Previous) > 0 {
		st.Previous = floor.Previous
	}
	if arLocal == nil || ver.Bundle.Seq > arLocal.Seq || floor.KnownOpCount != st.KnownOpCount {
		if saveErr := d.saveAntiRollback(local, st.opProgress); saveErr != nil {
			d.log.Warn("failed to update anti-rollback metadata", "path", arPath, "err", saveErr)
		} else if arErr != nil {
			d.log.Warn("rebuilt corrupt anti-rollback metadata from verified state.json", "path", arPath, "seq", local.Seq)
		}
	}

	d.mu.Lock()
	if d.local != nil && d.local.Seq > ver.Bundle.Seq {
		d.mu.Unlock()
		return nil
	}
	d.mu.Unlock()

	keysSnap := candidateKeys(ver, nowSec)
	defer zeroKeyMap(keysSnap)

	res, err := d.cfg.Compiler.CompileNode(ctx, ver, keysSnap, nowSec)
	if err != nil {
		d.retainVerifiedLocal(local, ver, st.opProgress)
		d.applyBundleAuthorityList(ver, nil, nowMs)
		return fmt.Errorf("node: compile persisted bundle: %w", err)
	}
	res.Desired.Canonicalize()
	if err := res.Desired.Validate(); err != nil {
		d.retainVerifiedLocal(local, ver, st.opProgress)
		d.applyBundleAuthorityList(ver, nil, nowMs)
		return fmt.Errorf("node: compiled persisted DesiredNode invalid: %w", err)
	}
	if err := d.applyWithRollback(ctx, res.Desired); err != nil {
		d.retainVerifiedLocal(local, ver, st.opProgress)
		d.applyBundleAuthorityList(ver, nil, nowMs)
		return fmt.Errorf("node: apply persisted bundle: %w", err)
	}

	d.mu.Lock()
	d.replaceKeysLocked(ver, nowSec)
	d.local = local
	d.progress = st.opProgress
	d.lastVerified = ver
	d.nextChangeUnix = computeNextChangeUnix(ver.Bundle.NodeSlots, res.NextChangeUnix, nowSec)
	d.recomputeFailed = false
	d.mu.Unlock()

	d.stateMu.Lock()
	if local.Seq > d.lastSavedSeq {
		d.lastSavedSeq = local.Seq
	}
	d.stateMu.Unlock()
	d.applyBundleAuthorityList(ver, nil, nowMs)
	return nil
}

// retainVerifiedLocal preserves anti-rollback state from a verified persisted
// bundle even when compiling or applying it fails.
func (d *Daemon) retainVerifiedLocal(local *bundle.Local, ver *bundle.Verified, progress opProgress) {
	d.mu.Lock()
	if d.local == nil || local.Seq >= d.local.Seq {
		d.local = local
		d.progress = progress
		d.lastVerified = ver
	}
	d.mu.Unlock()

	d.stateMu.Lock()
	if local.Seq > d.lastSavedSeq {
		d.lastSavedSeq = local.Seq
	}
	d.stateMu.Unlock()
}

func checkPersistedMetadata(st *persistedState, ver *bundle.Verified) error {
	if st.Seq != ver.Bundle.Seq {
		return fmt.Errorf("node: persisted seq %d does not match bundle seq %d", st.Seq, ver.Bundle.Seq)
	}
	if len(st.BundleHash) != crypto.HashSize || !bytes.Equal(st.BundleHash, ver.BundleHash[:]) {
		return errors.New("node: persisted bundle_hash does not match verified bundle")
	}
	if len(st.Chain) != len(ver.ChainPath) {
		return errors.New("node: persisted chain length does not match verified bundle")
	}
	for i, h := range ver.ChainPath {
		if len(st.Chain[i]) != crypto.HashSize || !bytes.Equal(st.Chain[i], h[:]) {
			return fmt.Errorf("node: persisted chain[%d] does not match verified bundle", i)
		}
	}
	return nil
}

func checkAgainstAntiRollback(ver *bundle.Verified, ar *bundle.Local) error {
	if len(ar.Chain) == 0 || !slices.Contains(ver.ChainPath, ar.Chain[len(ar.Chain)-1]) {
		return errors.New("node: persisted bundle chain does not extend anti-rollback head")
	}
	if ver.Bundle.Seq < ar.Seq {
		return fmt.Errorf("node: persisted bundle seq %d is older than anti-rollback seq %d", ver.Bundle.Seq, ar.Seq)
	}
	if ver.Bundle.Seq == ar.Seq && ver.BundleHash != ar.BundleHash {
		return fmt.Errorf("node: persisted bundle hash conflicts with anti-rollback seq %d", ar.Seq)
	}
	return nil
}

func readAntiRollback(path string, progress *opProgress) (*bundle.Local, error) {
	f, err := os.Open(path) //nolint:gosec // G304: daemon-configured state directory path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxAntiRollbackFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read anti-rollback file: %w", err)
	}
	if len(data) > maxAntiRollbackFileSize {
		return nil, errors.New("anti-rollback file too large")
	}
	var ar persistedAntiRollback
	if err := json.Unmarshal(data, &ar); err != nil {
		return nil, fmt.Errorf("decode anti-rollback file: %w", err)
	}
	if ar.Version != antiRollbackVersion {
		return nil, fmt.Errorf("unsupported anti-rollback version %d", ar.Version)
	}
	if ar.Seq == 0 {
		return nil, errors.New("anti-rollback seq is zero")
	}
	if len(ar.BundleHash) != crypto.HashSize {
		return nil, errors.New("anti-rollback bundle_hash has invalid length")
	}
	if len(ar.Chain) == 0 {
		return nil, errors.New("anti-rollback chain is empty")
	}
	chainPath := make([]bundle.Hash, len(ar.Chain))
	for i, raw := range ar.Chain {
		if len(raw) != crypto.HashSize {
			return nil, fmt.Errorf("anti-rollback chain[%d] has invalid length", i)
		}
		copy(chainPath[i][:], raw)
	}
	if ar.KnownOpCount > sync.MaxGetBundleResponseBytes || len(ar.KnownOpsDigest) != 0 && len(ar.KnownOpsDigest) != crypto.HashSize {
		return nil, errors.New("invalid anti-rollback operation metadata")
	}
	*progress = ar.opProgress
	var bh bundle.Hash
	copy(bh[:], ar.BundleHash)
	return &bundle.Local{
		Seq:        ar.Seq,
		BundleHash: bh,
		Chain:      chainPath,
	}, nil
}

func readPersistedState(path string) (*persistedState, error) {
	f, err := os.Open(path) //nolint:gosec // G304: daemon-configured state directory path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxStateFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("node: read state file: %w", err)
	}
	if len(data) > maxStateFileSize {
		return nil, errors.New("node: state file too large")
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("node: decode state file: %w", err)
	}
	return &st, nil
}

func writeAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("node: create temp state file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("node: chmod temp state file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("node: write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("node: sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("node: close temp state file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("node: rename state file: %w", err)
	}
	cleanup = false
	if err := privfile.SyncDir(dir); err != nil {
		return fmt.Errorf("node: sync state dir: %w", err)
	}
	return nil
}

func (p opProgress) advance(local *bundle.Local, ver *bundle.Verified, digest []byte) (opProgress, error) {
	next := opProgress{KnownOpsDigest: bytes.Clone(digest), KnownOpCount: uint64(len(ver.Bundle.Ops))}
	if local == nil || local.Chain[len(local.Chain)-1] != ver.ChainHead {
		return next, nil
	}
	if next.KnownOpCount < p.KnownOpCount {
		return opProgress{}, errors.New("node: rollback to fewer node operations")
	}
	if next.KnownOpCount == p.KnownOpCount {
		// Once the visible count increases, the count check covers the
		// previous snapshots. Bound disk use for long-lived stable counts.
		const maxPrevious = 1024
		next.Previous = p.Previous
		if len(p.KnownOpsDigest) != 0 && !bytes.Equal(p.KnownOpsDigest, digest) {
			for _, old := range p.Previous {
				if bytes.Equal(old, digest) {
					return opProgress{}, errors.New("node: rollback to superseded operations digest")
				}
			}
			next.Previous = append(next.Previous, p.KnownOpsDigest)
			if len(next.Previous) > maxPrevious {
				next.Previous = next.Previous[len(next.Previous)-maxPrevious:]
			}
		}
	}
	return next, nil
}
