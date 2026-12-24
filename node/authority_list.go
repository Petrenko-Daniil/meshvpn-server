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
)

const (
	authorityListFileName    = "authority_list.json"
	authorityListVersion     = 1
	maxAuthorityListFileSize = 1 << 20
	authorityConnectTimeout  = 5 * time.Second
	authorityRotateInterval  = time.Hour
)

type authorityCandidate struct {
	peer   config.AuthorityPeer
	webpki bool
}

type persistedAuthorityList struct {
	Version        int    `json:"version"`
	ActiveOp       []byte `json:"active_op,omitempty"`
	FallbackOp     []byte `json:"fallback_op,omitempty"`
	LastSuccessURL string `json:"last_success_url,omitempty"`
	LastRotationMs int64  `json:"last_rotation_ms,omitempty"`
}

type authorityListState struct {
	activeOp       []byte
	activeList     *oplog.AuthorityList
	fallbackOp     []byte
	fallbackList   *oplog.AuthorityList
	lastChain      *chain.Chain
	lastSuccessURL string
	lastRotationMs int64
	untriedURLs    []string
}

type selectionSnapshot struct {
	lastSuccessURL string
	lastRotationMs int64
	untriedURLs    []string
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

func listContainsURL(list *oplog.AuthorityList, rawURL string) bool {
	if list == nil || rawURL == "" {
		return false
	}
	want := trimAuthURL(rawURL)
	for _, en := range list.Entries {
		for _, u := range en.URLs {
			if trimAuthURL(u.URL) == want {
				return true
			}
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
	if len(st.ActiveOp) > 0 {
		l, err := oplog.ParseAuthorityList(st.ActiveOp)
		if err != nil {
			d.log.Warn("node: ignoring corrupt persisted active authority list", "err", err)
		} else {
			activeOp = bytes.Clone(st.ActiveOp)
			activeList = l
		}
	}
	if len(st.FallbackOp) > 0 {
		l, err := oplog.ParseAuthorityList(st.FallbackOp)
		if err != nil {
			d.log.Warn("node: ignoring corrupt persisted fallback authority list", "err", err)
		} else {
			fallbackOp = bytes.Clone(st.FallbackOp)
			fallbackList = l
		}
	}
	if activeList == nil && fallbackList != nil {
		activeOp, activeList = fallbackOp, fallbackList
		fallbackOp, fallbackList = nil, nil
	}

	d.mu.Lock()
	d.authList.activeOp = activeOp
	d.authList.activeList = activeList
	d.authList.fallbackOp = fallbackOp
	d.authList.fallbackList = fallbackList
	d.authList.lastSuccessURL = st.LastSuccessURL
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
	if err := os.MkdirAll(d.cfg.StateDir, 0o700); err != nil {
		d.log.Warn("node: mkdir state dir for authority list failed", "err", err)
		return
	}
	if err := writeAtomic0600(d.authorityListPath(), data); err != nil {
		d.log.Warn("node: persist authority list failed", "err", err)
	}
}

// applyBundleAuthorityList validates and persists an AuthorityList delivered in
// a verified bundle (spec/proto/authority/README.md §4.8). A rejected list is
// logged and ignored without affecting the rest of the bundle. When peerURL is
// non-empty and belongs to the active list, any fallback list is cleared.
func (d *Daemon) applyBundleAuthorityList(ver *bundle.Verified, peerURL string, nowMs int64) {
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
		if storedAuthorRevokedFull(ch, d.authList.activeOp) {
			d.log.Warn("node: stored authority list author is revoked in full mode; dropping version floor until replaced")
		}
	}
	if len(raw) > 0 && ch != nil {
		list, result, err := oplog.AcceptAuthorityList(ch, raw, d.authList.activeOp, hlc.New(nowMs, 0))
		if err != nil {
			d.log.Warn("node: rejected authority_list from bundle", "code", oplog.Code(err), "err", err)
		} else if result == oplog.ListAccepted {
			if len(d.authList.activeOp) > 0 {
				d.authList.fallbackOp = d.authList.activeOp
				d.authList.fallbackList = d.authList.activeList
			}
			d.authList.activeOp = bytes.Clone(raw)
			d.authList.activeList = list
			changed = true
		}
	}
	if peerURL != "" {
		if d.authList.lastSuccessURL != peerURL {
			d.authList.lastSuccessURL = peerURL
			changed = true
		}
		d.authList.untriedURLs = nil
		if d.authList.fallbackOp != nil && listContainsURL(d.authList.activeList, peerURL) {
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

func (d *Daemon) recordAuthoritySuccess(peerURL string) {
	if peerURL == "" {
		return
	}
	var (
		changed bool
		snap    persistedAuthorityList
	)
	d.mu.Lock()
	d.authList.untriedURLs = nil
	if d.authList.lastSuccessURL != peerURL {
		d.authList.lastSuccessURL = peerURL
		changed = true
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
		LastSuccessURL: d.authList.lastSuccessURL,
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
			// same endpoint with different pins. Keep both candidates so a bad
			// configured pin cannot shadow the signed pin from the AuthorityList.
			key := authorityCandidateKey(config.AuthorityPeer{URL: u.URL, NodeID: nidHex, SignKey: skHex})
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, authorityCandidate{
				peer: config.AuthorityPeer{
					NodeID:  nidHex,
					URL:     u.URL,
					SignKey: skHex,
				},
				webpki: u.WebPKI,
			})
		}
	}
	return out
}

func authorityCandidateKey(peer config.AuthorityPeer) string {
	return trimAuthURL(peer.URL) + "\x00" + peer.NodeID + "\x00" + peer.SignKey
}

func (d *Daemon) orderedAuthorities(nowMs int64) []authorityCandidate {
	d.mu.Lock()
	active := d.authList.activeList
	fallbackList := d.authList.fallbackList
	ch := d.authList.lastChain
	sel := selectionSnapshot{
		lastSuccessURL: d.authList.lastSuccessURL,
		lastRotationMs: d.authList.lastRotationMs,
		untriedURLs:    append([]string(nil), d.authList.untriedURLs...),
	}
	d.mu.Unlock()

	seen := make(map[string]struct{}, len(d.cfg.Authorities))
	primary := make([]authorityCandidate, 0, len(d.cfg.Authorities))
	for _, p := range d.cfg.Authorities {
		key := authorityCandidateKey(p)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		primary = append(primary, authorityCandidate{peer: p})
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

// orderAuthorities implements ADR-0042 §2.5 / authority spec §4.8 selection:
//   - If a previous round left untried entries, start with them first.
//   - Otherwise try lastSuccessURL first, then the rest in random order.
//   - At least once an hour start a round with a different entry than
//     lastSuccessURL.
//   - Fallback entries from the previous list are always appended last.
func orderAuthorities(primary, fallback []authorityCandidate, sel selectionSnapshot, nowMs int64, rnd env.Rand) ([]authorityCandidate, bool) {
	p := append([]authorityCandidate(nil), primary...)
	fb := append([]authorityCandidate(nil), fallback...)
	shuffleCandidates(fb, rnd)

	if len(sel.untriedURLs) > 0 {
		untried := make(map[string]struct{}, len(sel.untriedURLs))
		for _, u := range sel.untriedURLs {
			untried[trimAuthURL(u)] = struct{}{}
		}
		var first, rest []authorityCandidate
		for _, c := range p {
			if _, ok := untried[trimAuthURL(c.peer.URL)]; ok {
				first = append(first, c)
			} else {
				rest = append(rest, c)
			}
		}
		shuffleCandidates(first, rnd)
		shuffleCandidates(rest, rnd)
		out := append(first, rest...)
		return append(out, fb...), false
	}

	shuffleCandidates(p, rnd)
	needRotate := sel.lastSuccessURL == "" || sel.lastRotationMs == 0 ||
		nowMs < sel.lastRotationMs || nowMs-sel.lastRotationMs >= authorityRotateInterval.Milliseconds()

	if len(p) > 0 {
		if !needRotate {
			want := trimAuthURL(sel.lastSuccessURL)
			for i := range p {
				if trimAuthURL(p[i].peer.URL) == want {
					p[0], p[i] = p[i], p[0]
					break
				}
			}
		} else if len(p) > 1 && sel.lastSuccessURL != "" && trimAuthURL(p[0].peer.URL) == trimAuthURL(sel.lastSuccessURL) {
			j := 1 + rnd.IntN(len(p)-1)
			p[0], p[j] = p[j], p[0]
		}
	}

	return append(p, fb...), needRotate
}

func (d *Daemon) setUntriedAuthorities(remaining []authorityCandidate) {
	var urls []string
	if len(remaining) > 0 {
		urls = make([]string, len(remaining))
		for i, c := range remaining {
			urls[i] = trimAuthURL(c.peer.URL)
		}
	}
	d.mu.Lock()
	d.authList.untriedURLs = urls
	d.mu.Unlock()
}
