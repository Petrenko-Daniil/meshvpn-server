package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/server/config"
	"meshvpn.local/server/internal/privfile"
)

const (
	authorityListFileName    = "authority_list.json"
	authorityListVersion     = 1
	maxAuthorityListFileSize = 1 << 20
	authorityConnectTimeout  = 5 * time.Second
	// authorityResponseHeaderTimeout bounds the wait for response headers only;
	// response bodies are not limited by it.
	authorityResponseHeaderTimeout = 10 * time.Second
	authorityRoundTimeout          = 3 * time.Minute
	authorityRotateInterval        = time.Hour
)

type authorityCandidate struct {
	peer   config.AuthorityPeer
	webpki bool
}

type persistedAuthorityList struct {
	Version        int    `json:"version"`
	ActiveOp       []byte `json:"active_op,omitempty"`
	FallbackOp     []byte `json:"fallback_op,omitempty"`
	Confirmed      bool   `json:"confirmed,omitempty"`
	LastSuccessURL string `json:"last_success_url,omitempty"`
	LastSuccessKey string `json:"last_success_key,omitempty"`
	LastRotationMs int64  `json:"last_rotation_ms,omitempty"`
}

type authorityListState struct {
	activeOp        []byte
	activeList      *oplog.AuthorityList
	activeConfirmed bool
	fallbackOp      []byte
	fallbackList    *oplog.AuthorityList
	lastChain       *chain.Chain
	lastSuccessURL  string
	lastSuccessKey  string
	lastRotationMs  int64
	triedKeys       map[string]struct{}
}

type selectionSnapshot struct {
	lastSuccessURL string
	lastSuccessKey string
	lastRotationMs int64
	triedKeys      map[string]struct{}
}

func (d *Daemon) authorityListPath() string {
	return filepath.Join(d.cfg.StateDir, authorityListFileName)
}

func chainFromBundle(rawAUMs [][]byte) (*chain.Chain, error) {
	if len(rawAUMs) == 0 {
		return nil, errors.New("node: empty bundle chain")
	}
	ch := chain.New()
	for _, raw := range rawAUMs {
		if _, err := ch.Add(raw); err != nil {
			return nil, err
		}
	}
	return ch, nil
}

func trimAuthURL(u string) string {
	return strings.TrimRight(u, "/")
}

// listMatchesCandidate reports whether cand (as dialed and TLS-authenticated)
// matches an entry in list by both URL and TLS identity (WebPKI or pin).
func listMatchesCandidate(list *oplog.AuthorityList, cand authorityCandidate) bool {
	if list == nil || cand.peer.URL == "" {
		return false
	}
	wantURL := trimAuthURL(cand.peer.URL)
	for _, en := range list.Entries {
		nidHex := hex.EncodeToString(en.NodeID)
		skHex := hex.EncodeToString(en.SignKey)
		for _, u := range en.URLs {
			if trimAuthURL(u.URL) != wantURL {
				continue
			}
			if u.WebPKI {
				if cand.webpki {
					return true
				}
				continue
			}
			if cand.webpki {
				continue
			}
			if cand.peer.SignKey == "" && cand.peer.NodeID == "" {
				continue
			}
			if cand.peer.SignKey != "" && !strings.EqualFold(cand.peer.SignKey, skHex) {
				continue
			}
			if cand.peer.NodeID != "" && !strings.EqualFold(cand.peer.NodeID, nidHex) {
				continue
			}
			return true
		}
	}
	return false
}

func storedAuthorRevokedFull(ch *chain.Chain, raw []byte) bool {
	if ch == nil || len(raw) == 0 {
		return false
	}
	op, err := oplog.Decode(raw)
	if err != nil || len(op.Author.Key) != len(chain.KeyID{}) {
		return false
	}
	head, ok := ch.Head()
	if !ok {
		return false
	}
	st, ok := ch.State(head)
	if !ok {
		return false
	}
	var kid chain.KeyID
	copy(kid[:], op.Author.Key)
	mode, rev := st.Revoked(kid)
	return rev && mode == chain.RevokeFull
}

func (d *Daemon) restoreAuthorityList() {
	if d.cfg.StateDir == "" {
		return
	}
	path := d.authorityListPath()
	f, err := os.Open(path) //nolint:gosec // G304: daemon-configured state directory path
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("node: failed to open persisted authority list", "path", path, "err", err)
		}
		return
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxAuthorityListFileSize+1))
	if err != nil {
		d.log.Warn("node: failed to read persisted authority list", "path", path, "err", err)
		return
	}
	if len(data) > maxAuthorityListFileSize {
		d.log.Warn("node: persisted authority list too large, ignoring", "path", path)
		return
	}
	var st persistedAuthorityList
	if err := json.Unmarshal(data, &st); err != nil {
		d.log.Warn("node: failed to decode persisted authority list", "path", path, "err", err)
		return
	}
	if st.Version != authorityListVersion {
		d.log.Warn("node: unsupported persisted authority list version", "path", path, "version", st.Version)
		return
	}

	var activeOp, fallbackOp []byte
	var activeList, fallbackList *oplog.AuthorityList
	var zeroNet chain.Hash
	checkNetwork := d.cfg.NetworkID != zeroNet
	parseStored := func(raw []byte, label string) ([]byte, *oplog.AuthorityList) {
		if len(raw) == 0 {
			return nil, nil
		}
		if checkNetwork {
			op, err := oplog.Decode(raw)
			if err != nil || !bytes.Equal(op.Network, d.cfg.NetworkID[:]) {
				d.log.Warn("node: ignoring persisted authority list for wrong network", "kind", label)
				return nil, nil
			}
		}
		l, err := oplog.ParseAuthorityList(raw)
		if err != nil {
			d.log.Warn("node: ignoring corrupt persisted authority list", "kind", label, "err", err)
			return nil, nil
		}
		return bytes.Clone(raw), l
	}
	activeOp, activeList = parseStored(st.ActiveOp, "active")
	fallbackOp, fallbackList = parseStored(st.FallbackOp, "fallback")
	activeConfirmed := st.Confirmed && activeList != nil
	if activeList == nil && fallbackList != nil {
		activeOp, activeList = fallbackOp, fallbackList
		fallbackOp, fallbackList = nil, nil
		activeConfirmed = false
	}

	d.mu.Lock()
	d.authList.activeOp = activeOp
	d.authList.activeList = activeList
	d.authList.activeConfirmed = activeConfirmed
	d.authList.fallbackOp = fallbackOp
	d.authList.fallbackList = fallbackList
	d.authList.lastSuccessURL = st.LastSuccessURL
	d.authList.lastSuccessKey = st.LastSuccessKey
	d.authList.lastRotationMs = st.LastRotationMs
	d.mu.Unlock()
}

func (d *Daemon) saveAuthorityListSnapshot(snap persistedAuthorityList) {
	if d.cfg.StateDir == "" {
		return
	}
	data, err := json.Marshal(snap)
	if err != nil {
		d.log.Warn("node: encode authority list failed", "err", err)
		return
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if err := privfile.MkdirAll(d.cfg.StateDir); err != nil {
		d.log.Warn("node: mkdir state dir for authority list failed", "err", err)
		return
	}
	if err := writeAtomic0600(d.authorityListPath(), data); err != nil {
		d.log.Warn("node: persist authority list failed", "err", err)
	}
}

// applyBundleAuthorityList validates and persists an AuthorityList delivered in
// a verified bundle (spec/proto/authority/README.md §4.8). A rejected list is
// logged and ignored without affecting the rest of the bundle. When cand is
// non-nil and matches an entry of the active list (URL and TLS identity), the
// active list is confirmed and any fallback list is cleared.
func (d *Daemon) applyBundleAuthorityList(ver *bundle.Verified, cand *authorityCandidate, nowMs int64) {
	ch, chainErr := chainFromBundle(ver.Bundle.Chain)
	if chainErr != nil {
		d.log.Warn("node: failed to build chain for authority list check", "err", chainErr)
	}
	raw := ver.AuthorityList()
	if nowMs < 0 {
		nowMs = 0
	}

	var (
		changed bool
		snap    persistedAuthorityList
	)
	d.mu.Lock()
	if ch != nil {
		d.authList.lastChain = ch
		if storedAuthorRevokedFull(ch, d.authList.fallbackOp) {
			d.log.Warn("node: fallback authority list author is revoked in full mode; clearing fallback")
			d.authList.fallbackOp = nil
			d.authList.fallbackList = nil
			changed = true
		}
		if storedAuthorRevokedFull(ch, d.authList.activeOp) {
			if d.authList.fallbackList != nil {
				d.log.Warn("node: stored authority list author is revoked in full mode; reverting to non-revoked fallback list")
				d.authList.activeOp = d.authList.fallbackOp
				d.authList.activeList = d.authList.fallbackList
				d.authList.activeConfirmed = true
				d.authList.fallbackOp = nil
				d.authList.fallbackList = nil
			} else {
				d.log.Warn("node: stored authority list author is revoked in full mode; clearing stored list")
				d.authList.activeOp = nil
				d.authList.activeList = nil
				d.authList.activeConfirmed = false
			}
			changed = true
		}
	}
	if len(raw) > 0 && ch != nil {
		list, result, err := oplog.AcceptAuthorityList(ch, raw, d.authList.activeOp, hlc.New(nowMs, 0))
		if err != nil {
			d.log.Warn("node: rejected authority_list from bundle", "code", oplog.Code(err), "err", err)
		} else if result == oplog.ListAccepted {
			// Only promote the previous active list to fallback if it was
			// confirmed by a valid bundle response; otherwise preserve the last
			// confirmed fallback so consecutive typo lists cannot wipe it out.
			if len(d.authList.activeOp) > 0 && d.authList.activeConfirmed {
				d.authList.fallbackOp = d.authList.activeOp
				d.authList.fallbackList = d.authList.activeList
			}
			d.authList.activeOp = bytes.Clone(raw)
			d.authList.activeList = list
			d.authList.activeConfirmed = false
			changed = true
		}
	}
	if cand != nil && cand.peer.URL != "" {
		key := authorityCandidateKey(*cand)
		if d.authList.lastSuccessURL != cand.peer.URL || d.authList.lastSuccessKey != key {
			d.authList.lastSuccessURL = cand.peer.URL
			d.authList.lastSuccessKey = key
			changed = true
		}
		if d.authList.lastRotationMs == 0 {
			d.authList.lastRotationMs = nowMs
			changed = true
		}
		d.authList.triedKeys = nil
		if d.authList.activeList != nil && !d.authList.activeConfirmed && listMatchesCandidate(d.authList.activeList, *cand) {
			d.authList.activeConfirmed = true
			d.authList.fallbackOp = nil
			d.authList.fallbackList = nil
			changed = true
		}
	}
	if changed {
		snap = d.persistedAuthorityListLocked()
	}
	d.mu.Unlock()

	if changed {
		d.saveAuthorityListSnapshot(snap)
	}
}

func (d *Daemon) recordAuthoritySuccess(cand authorityCandidate, nowMs int64) {
	if cand.peer.URL == "" {
		return
	}
	if nowMs < 0 {
		nowMs = 0
	}
	key := authorityCandidateKey(cand)
	var (
		changed bool
		snap    persistedAuthorityList
	)
	d.mu.Lock()
	d.authList.triedKeys = nil
	if d.authList.lastSuccessURL != cand.peer.URL || d.authList.lastSuccessKey != key {
		d.authList.lastSuccessURL = cand.peer.URL
		d.authList.lastSuccessKey = key
		changed = true
	}
	if d.authList.lastRotationMs == 0 {
		d.authList.lastRotationMs = nowMs
		changed = true
	}
	if changed {
		snap = d.persistedAuthorityListLocked()
	}
	d.mu.Unlock()
	if changed {
		d.saveAuthorityListSnapshot(snap)
	}
}

func (d *Daemon) persistedAuthorityListLocked() persistedAuthorityList {
	return persistedAuthorityList{
		Version:        authorityListVersion,
		ActiveOp:       bytes.Clone(d.authList.activeOp),
		FallbackOp:     bytes.Clone(d.authList.fallbackOp),
		Confirmed:      d.authList.activeConfirmed,
		LastSuccessURL: d.authList.lastSuccessURL,
		LastSuccessKey: d.authList.lastSuccessKey,
		LastRotationMs: d.authList.lastRotationMs,
	}
}

func candidatesFromList(list *oplog.AuthorityList, ch *chain.Chain, seen map[string]struct{}) []authorityCandidate {
	if list == nil || len(list.Entries) == 0 {
		return nil
	}
	entries := list.Entries
	if ch != nil {
		entries = oplog.UsableAuthorityEntries(ch, entries)
	}
	var out []authorityCandidate
	for _, en := range entries {
		nidHex := hex.EncodeToString(en.NodeID)
		skHex := hex.EncodeToString(en.SignKey)
		for _, u := range en.URLs {
			// A configured peer and a bundle-delivered peer can advertise the
			// same endpoint with different pins or TLS mode. Keep both so a bad
			// configured pin cannot shadow the signed entry from AuthorityList.
			cand := authorityCandidate{
				peer: config.AuthorityPeer{
					NodeID:  nidHex,
					URL:     u.URL,
					SignKey: skHex,
				},
				webpki: u.WebPKI,
			}
			key := authorityCandidateKey(cand)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, cand)
		}
	}
	return out
}

func authorityCandidateKey(cand authorityCandidate) string {
	wp := "0"
	if cand.webpki {
		wp = "1"
	}
	return trimAuthURL(cand.peer.URL) + "\x00" +
		strings.ToLower(cand.peer.NodeID) + "\x00" +
		strings.ToLower(cand.peer.SignKey) + "\x00" + wp
}

func (d *Daemon) orderedAuthorities(nowMs int64) []authorityCandidate {
	d.mu.Lock()
	active := d.authList.activeList
	fallbackList := d.authList.fallbackList
	ch := d.authList.lastChain
	var triedCopy map[string]struct{}
	if len(d.authList.triedKeys) > 0 {
		triedCopy = make(map[string]struct{}, len(d.authList.triedKeys))
		for k := range d.authList.triedKeys {
			triedCopy[k] = struct{}{}
		}
	}
	sel := selectionSnapshot{
		lastSuccessURL: d.authList.lastSuccessURL,
		lastSuccessKey: d.authList.lastSuccessKey,
		lastRotationMs: d.authList.lastRotationMs,
		triedKeys:      triedCopy,
	}
	d.mu.Unlock()

	seen := make(map[string]struct{}, len(d.cfg.Authorities))
	primary := make([]authorityCandidate, 0, len(d.cfg.Authorities))
	for _, p := range d.cfg.Authorities {
		cand := authorityCandidate{peer: p}
		key := authorityCandidateKey(cand)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		primary = append(primary, cand)
	}
	primary = append(primary, candidatesFromList(active, ch, seen)...)
	fallback := candidatesFromList(fallbackList, ch, seen)

	ordered, rotated := orderAuthorities(primary, fallback, sel, nowMs, d.cfg.Rand)
	if rotated {
		var snap persistedAuthorityList
		d.mu.Lock()
		d.authList.lastRotationMs = nowMs
		snap = d.persistedAuthorityListLocked()
		d.mu.Unlock()
		d.saveAuthorityListSnapshot(snap)
	}
	return ordered
}

func shuffleCandidates(s []authorityCandidate, rnd env.Rand) {
	for i := len(s) - 1; i > 0; i-- {
		j := rnd.IntN(i + 1)
		s[i], s[j] = s[j], s[i]
	}
}

func matchesLastSuccess(c authorityCandidate, sel selectionSnapshot) bool {
	if sel.lastSuccessKey != "" {
		return authorityCandidateKey(c) == sel.lastSuccessKey
	}
	if sel.lastSuccessURL != "" {
		return trimAuthURL(c.peer.URL) == trimAuthURL(sel.lastSuccessURL)
	}
	return false
}

// orderAuthorities implements ADR-0042 §2.5 / authority spec §4.8 selection:
//   - If a previous round timed out leaving tried entries, start with all
//     untried entries first (across both primary and fallback so fallback is
//     never starved by an unreachable primary list).
//   - Otherwise try lastSuccess first, then the rest in random order.
//   - At least once an hour start a round with a different entry than
//     lastSuccess.
//   - Fallback entries from the previous confirmed list are appended last on a
//     fresh round.
func orderAuthorities(primary, fallback []authorityCandidate, sel selectionSnapshot, nowMs int64, rnd env.Rand) ([]authorityCandidate, bool) {
	p := append([]authorityCandidate(nil), primary...)
	fb := append([]authorityCandidate(nil), fallback...)
	shuffleCandidates(p, rnd)
	shuffleCandidates(fb, rnd)

	if len(sel.triedKeys) > 0 {
		all := append(p, fb...)
		var untried, tried []authorityCandidate
		for _, c := range all {
			if _, ok := sel.triedKeys[authorityCandidateKey(c)]; ok {
				tried = append(tried, c)
			} else {
				untried = append(untried, c)
			}
		}
		return append(untried, tried...), false
	}

	hasLast := sel.lastSuccessKey != "" || sel.lastSuccessURL != ""
	needRotate := hasLast && len(p) > 1 && (sel.lastRotationMs == 0 ||
		nowMs < sel.lastRotationMs || nowMs-sel.lastRotationMs >= authorityRotateInterval.Milliseconds())

	if len(p) > 0 && hasLast {
		if !needRotate {
			for i := range p {
				if matchesLastSuccess(p[i], sel) {
					p[0], p[i] = p[i], p[0]
					break
				}
			}
		} else if matchesLastSuccess(p[0], sel) {
			// Prefer a candidate with a distinct URL; fall back to any distinct candidate.
			lastURL := trimAuthURL(sel.lastSuccessURL)
			var diffURL []int
			for i := 1; i < len(p); i++ {
				if lastURL == "" || trimAuthURL(p[i].peer.URL) != lastURL {
					diffURL = append(diffURL, i)
				}
			}
			var j int
			if len(diffURL) > 0 {
				j = diffURL[rnd.IntN(len(diffURL))]
			} else {
				j = 1 + rnd.IntN(len(p)-1)
			}
			p[0], p[j] = p[j], p[0]
		}
	}

	return append(p, fb...), needRotate
}

// recordTimedOutAuthorities remembers candidates attempted before a round timed
// out so the next round starts with untried entries. Once every candidate in
// ordered has been tried, the set resets.
func (d *Daemon) recordTimedOutAuthorities(ordered []authorityCandidate, attempted int) {
	if attempted <= 0 {
		return
	}
	if attempted > len(ordered) {
		attempted = len(ordered)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.authList.triedKeys == nil {
		d.authList.triedKeys = make(map[string]struct{}, attempted)
	}
	for _, c := range ordered[:attempted] {
		d.authList.triedKeys[authorityCandidateKey(c)] = struct{}{}
	}
	allTried := true
	for _, c := range ordered {
		if _, ok := d.authList.triedKeys[authorityCandidateKey(c)]; !ok {
			allTried = false
			break
		}
	}
	if allTried {
		d.authList.triedKeys = nil
	}
}

func (d *Daemon) clearTriedAuthorities() {
	d.mu.Lock()
	d.authList.triedKeys = nil
	d.mu.Unlock()
}
