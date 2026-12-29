package node

import (
	"bytes"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/server/config"
	"meshvpn.local/server/internal/privfile"
)

type seqRand struct {
	n uint64
}

func (r *seqRand) Uint64() uint64 {
	r.n++
	return r.n*6364136223846793005 + 1
}
func (r *seqRand) IntN(n int) int { return int(r.Uint64() % uint64(n)) } //nolint:gosec // n > 0
func (r *seqRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r.Uint64() & 0xff)
	}
	return len(p), nil
}

func TestOrderAuthoritiesSelectionAndRotation(t *testing.T) {
	t.Parallel()
	rnd := &seqRand{n: 42}
	a := authorityCandidate{peer: config.AuthorityPeer{URL: "https://192.0.2.1:8443/p1"}}
	b := authorityCandidate{peer: config.AuthorityPeer{URL: "https://192.0.2.2:8443/p2"}}
	c := authorityCandidate{peer: config.AuthorityPeer{URL: "https://192.0.2.3:8443/p3"}}
	fb := authorityCandidate{peer: config.AuthorityPeer{URL: "https://198.51.100.1:8443/fb"}}

	baseMs := int64(1_700_000_000_000)

	// 1. Within 1 hour of rotation, lastSuccessURL is tried first and fallback is last.
	sel := selectionSnapshot{
		lastSuccessURL: b.peer.URL,
		lastRotationMs: baseMs,
	}
	got, rotated := orderAuthorities([]authorityCandidate{a, b, c}, []authorityCandidate{fb}, sel, baseMs+30*60*1000, rnd)
	if rotated {
		t.Fatal("expected no rotation within 1 hour")
	}
	if got[0].peer.URL != b.peer.URL {
		t.Fatalf("got[0] = %s, want lastSuccessURL %s", got[0].peer.URL, b.peer.URL)
	}
	if got[len(got)-1].peer.URL != fb.peer.URL {
		t.Fatalf("last entry = %s, want fallback %s", got[len(got)-1].peer.URL, fb.peer.URL)
	}

	// 2. After 1 hour, round starts with a DIFFERENT entry than lastSuccessURL.
	got, rotated = orderAuthorities([]authorityCandidate{a, b, c}, []authorityCandidate{fb}, sel, baseMs+int64(authorityRotateInterval/time.Millisecond), rnd)
	if !rotated {
		t.Fatal("expected rotation after 1 hour")
	}
	if got[0].peer.URL == b.peer.URL {
		t.Fatalf("rotated round still started with lastSuccessURL %s", b.peer.URL)
	}
	if got[len(got)-1].peer.URL != fb.peer.URL {
		t.Fatalf("last entry after rotation = %s, want fallback %s", got[len(got)-1].peer.URL, fb.peer.URL)
	}

	// 3. Untried entries from an interrupted round go first, including fallback
	// when all of primary has already been tried (no fallback starvation).
	selTried := selectionSnapshot{
		lastSuccessURL: b.peer.URL,
		lastSuccessKey: authorityCandidateKey(b),
		lastRotationMs: baseMs,
		triedKeys: map[string]struct{}{
			authorityCandidateKey(a): {},
			authorityCandidateKey(b): {},
		},
	}
	got, rotated = orderAuthorities([]authorityCandidate{a, b, c}, []authorityCandidate{fb}, selTried, baseMs+1000, rnd)
	if rotated {
		t.Fatal("continuing untried entries must not count as rotation")
	}
	if got[0].peer.URL != c.peer.URL || got[1].peer.URL != fb.peer.URL {
		t.Fatalf("got[0..1] = [%s, %s], want untried primary %s then untried fallback %s", got[0].peer.URL, got[1].peer.URL, c.peer.URL, fb.peer.URL)
	}

	selAllPrimaryTried := selectionSnapshot{
		lastSuccessURL: b.peer.URL,
		lastSuccessKey: authorityCandidateKey(b),
		lastRotationMs: baseMs,
		triedKeys: map[string]struct{}{
			authorityCandidateKey(a): {},
			authorityCandidateKey(b): {},
			authorityCandidateKey(c): {},
		},
	}
	got, rotated = orderAuthorities([]authorityCandidate{a, b, c}, []authorityCandidate{fb}, selAllPrimaryTried, baseMs+2000, rnd)
	if rotated {
		t.Fatal("continuing to untried fallback must not count as rotation")
	}
	if got[0].peer.URL != fb.peer.URL {
		t.Fatalf("got[0] = %s, want untried fallback %s when all primary entries were tried", got[0].peer.URL, fb.peer.URL)
	}

	// 4. Startup with no lastSuccess does not claim rotation (avoids rewriting
	// authority_list.json on every failed poll while all authorities are blocked).
	got, rotated = orderAuthorities([]authorityCandidate{a, b, c}, nil, selectionSnapshot{}, baseMs, rnd)
	if rotated {
		t.Fatal("startup round with empty lastSuccess must not trigger rotation write")
	}
	if len(got) != 3 {
		t.Fatalf("len(got) = %d, want 3", len(got))
	}
}

func TestRecordTimedOutAuthoritiesProgressesAndResets(t *testing.T) {
	t.Parallel()
	a := authorityCandidate{peer: config.AuthorityPeer{URL: "https://192.0.2.1:8443/p1", SignKey: "aa"}}
	b := authorityCandidate{peer: config.AuthorityPeer{URL: "https://192.0.2.2:8443/p2", SignKey: "bb"}}
	c := authorityCandidate{peer: config.AuthorityPeer{URL: "https://192.0.2.3:8443/p3", SignKey: "cc"}}
	fb := authorityCandidate{peer: config.AuthorityPeer{URL: "https://198.51.100.1:8443/fb", SignKey: "dd"}}

	d := &Daemon{
		cfg: Config{
			Authorities: []config.AuthorityPeer{a.peer, b.peer, c.peer},
			Rand:        &seqRand{n: 5},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ordered1 := []authorityCandidate{a, b, c, fb}

	// Round 1 times out after trying a and b.
	d.recordTimedOutAuthorities(ordered1, 2)
	if len(d.authList.triedKeys) != 2 {
		t.Fatalf("after round 1 timeout: triedKeys = %d, want 2", len(d.authList.triedKeys))
	}

	// Round 2 puts untried (c, fb) first; suppose it times out after trying c.
	ordered2, _ := orderAuthorities([]authorityCandidate{a, b, c}, []authorityCandidate{fb}, selectionSnapshot{triedKeys: d.authList.triedKeys}, 1000, d.cfg.Rand)
	if ordered2[0].peer.URL != c.peer.URL || ordered2[1].peer.URL != fb.peer.URL {
		t.Fatalf("round 2 order[0..1] = [%s, %s], want [c, fb]", ordered2[0].peer.URL, ordered2[1].peer.URL)
	}
	d.recordTimedOutAuthorities(ordered2, 1)
	if len(d.authList.triedKeys) != 3 {
		t.Fatalf("after round 2 timeout: triedKeys = %d, want 3", len(d.authList.triedKeys))
	}

	// Round 3 puts remaining untried (fb) first; once fb is tried too, triedKeys resets.
	ordered3, _ := orderAuthorities([]authorityCandidate{a, b, c}, []authorityCandidate{fb}, selectionSnapshot{triedKeys: d.authList.triedKeys}, 2000, d.cfg.Rand)
	if ordered3[0].peer.URL != fb.peer.URL {
		t.Fatalf("round 3 order[0] = %s, want fb", ordered3[0].peer.URL)
	}
	d.recordTimedOutAuthorities(ordered3, 1)
	if len(d.authList.triedKeys) != 0 {
		t.Fatalf("after all candidates tried: triedKeys = %d, want 0 (reset)", len(d.authList.triedKeys))
	}
}

func makeListOpForTest(t *testing.T, netID, trustHead chain.Hash, author crypto.PrivateKey, seq uint64, prev []byte, timeMs int64, entries []oplog.AuthorityEntry) []byte {
	t.Helper()
	slices.SortFunc(entries, func(a, b oplog.AuthorityEntry) int {
		return bytes.Compare(a.NodeID, b.NodeID)
	})
	rawEntries, err := cbor.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	pub := author.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	op := &oplog.Op{
		Version:      1,
		Network:      netID[:],
		Author:       oplog.SignerID{Key: kid[:], Incarnation: 1},
		Seq:          seq,
		PrevByAuthor: prev,
		TrustHead:    trustHead[:],
		Time:         hlc.New(timeMs, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityAuthorityList, ID: netID[:]},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.AuthorityListEntries: rawEntries,
			},
		},
	}
	if err := op.Sign(author); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAuthorityListAcceptanceFallbackAndRevocationFilter(t *testing.T) {
	t.Parallel()
	seed := func(b byte) crypto.PrivateKey {
		k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{b}, crypto.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, label string, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Label: label, Scopes: scopes}
	}

	root := seed(0x01)
	admin := seed(0x02)
	auth1Sign := seed(0x03)
	auth2Sign := seed(0x04)
	iss1 := seed(0x05)
	iss2 := seed(0x06)
	a1Pub := auth1Sign.Public()
	a2Pub := auth2Sign.Public()
	a1IDBytes, _ := creds.NodeID(a1Pub[:])
	a2IDBytes, _ := creds.NodeID(a2Pub[:])

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, "", chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "list-test", ChainThreshold: 100},
		Created: 1000,
	}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addAdm := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(admin, chain.RoleAdmin, 10, "", "network:write"),
		Created: 1001,
	}
	_ = addAdm.Sign(root)
	addAdmRaw, _ := addAdm.Encode()
	admHead, _ := addAdm.Hash()

	addIss1 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: admHead[:],
		Key:     mkDef(iss1, chain.RoleService, 0, "authority "+hex.EncodeToString(a1IDBytes), "bundle:issue"),
		Created: 1002,
	}
	_ = addIss1.Sign(root)
	addIss1Raw, _ := addIss1.Encode()
	iss1Head, _ := addIss1.Hash()

	addIss2 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: iss1Head[:],
		Key:     mkDef(iss2, chain.RoleService, 0, "authority "+hex.EncodeToString(a2IDBytes), "bundle:issue"),
		Created: 1003,
	}
	_ = addIss2.Sign(root)
	addIss2Raw, _ := addIss2.Encode()
	head, _ := addIss2.Hash()

	nowMs := int64(1_700_000_000_000)
	url1 := "https://192.0.2.10:8443/path-one-aaaaaaaaaaaa"
	url2 := "https://192.0.2.20:8443/path-two-bbbbbbbbbbbb"
	url3 := "https://198.51.100.30:8443/path-three-ccccccccc"

	list1 := makeListOpForTest(t, netID, head, admin, 1, nil, nowMs, []oplog.AuthorityEntry{
		{NodeID: a1IDBytes, SignKey: a1Pub[:], URLs: []oplog.AuthorityURL{{URL: url1}}},
	})
	op1, _ := oplog.Decode(list1)
	h1, _ := op1.Hash()

	list2 := makeListOpForTest(t, netID, head, admin, 2, h1[:], nowMs+1000, []oplog.AuthorityEntry{
		{NodeID: a1IDBytes, SignKey: a1Pub[:], URLs: []oplog.AuthorityURL{{URL: url1}}},
		{NodeID: a2IDBytes, SignKey: a2Pub[:], URLs: []oplog.AuthorityURL{{URL: url2}}},
	})
	op2, _ := oplog.Decode(list2)
	h2, _ := op2.Hash()

	// Rollback op (older timestamp than list2) must be rejected without losing list2.
	listOld := makeListOpForTest(t, netID, head, admin, 3, h2[:], nowMs-5000, []oplog.AuthorityEntry{
		{NodeID: a2IDBytes, SignKey: a2Pub[:], URLs: []oplog.AuthorityURL{{URL: url3}}},
	})

	stateDir := t.TempDir()
	cfgCand := &authorityCandidate{peer: config.AuthorityPeer{URL: "https://192.0.2.1:8443/cfg", SignKey: hex.EncodeToString(a1Pub[:])}}
	url1Cand := &authorityCandidate{peer: config.AuthorityPeer{URL: url1, NodeID: hex.EncodeToString(a1IDBytes), SignKey: hex.EncodeToString(a1Pub[:])}}
	url2Cand := &authorityCandidate{peer: config.AuthorityPeer{URL: url2, NodeID: hex.EncodeToString(a2IDBytes), SignKey: hex.EncodeToString(a2Pub[:])}}
	url2WrongPinCand := &authorityCandidate{peer: config.AuthorityPeer{URL: url2, NodeID: hex.EncodeToString(a1IDBytes), SignKey: hex.EncodeToString(a1Pub[:])}}

	d := &Daemon{
		cfg: Config{
			NetworkID:   netID,
			StateDir:    stateDir,
			Authorities: []config.AuthorityPeer{cfgCand.peer},
			Rand:        &seqRand{n: 7},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	mkVer := func(chainRaws [][]byte, listRaw []byte) *bundle.Verified {
		return &bundle.Verified{
			Bundle: &bundle.NetworkBundle{
				Chain:         chainRaws,
				AuthorityList: listRaw,
			},
		}
	}
	chainRaws := [][]byte{genRaw, addAdmRaw, addIss1Raw, addIss2Raw}

	// Accept list1 from url1 (matches list1's entry -> confirmed immediately, no fallback).
	d.applyBundleAuthorityList(mkVer(chainRaws, list1), url1Cand, nowMs+100)
	if !bytes.Equal(d.authList.activeOp, list1) || !d.authList.activeConfirmed || d.authList.fallbackOp != nil {
		t.Fatal("expected list1 active+confirmed and no fallback")
	}

	// Accept list2 from an external URL (not in list2): list1 stays as fallback!
	d.applyBundleAuthorityList(mkVer(chainRaws, list2), cfgCand, nowMs+1100)
	if !bytes.Equal(d.authList.activeOp, list2) || d.authList.activeConfirmed || !bytes.Equal(d.authList.fallbackOp, list1) {
		t.Fatal("expected list2 active+unconfirmed and list1 retained as fallback")
	}

	// Accepting a SECOND unconfirmed list (list2b) before list2 is confirmed MUST
	// preserve the last confirmed working fallback (list1), not overwrite it with unconfirmed list2!
	list2b := makeListOpForTest(t, netID, head, admin, 3, h2[:], nowMs+1150, []oplog.AuthorityEntry{
		{NodeID: a1IDBytes, SignKey: a1Pub[:], URLs: []oplog.AuthorityURL{{URL: url1}}},
		{NodeID: a2IDBytes, SignKey: a2Pub[:], URLs: []oplog.AuthorityURL{{URL: url2}}},
	})
	d.applyBundleAuthorityList(mkVer(chainRaws, list2b), cfgCand, nowMs+1160)
	if !bytes.Equal(d.authList.activeOp, list2b) || d.authList.activeConfirmed || !bytes.Equal(d.authList.fallbackOp, list1) {
		t.Fatal("consecutive unconfirmed list must preserve last confirmed fallback list1")
	}

	// Rejected rollback list leaves list2b and fallback list1 intact.
	d.applyBundleAuthorityList(mkVer(chainRaws, listOld), nil, nowMs+1200)
	if !bytes.Equal(d.authList.activeOp, list2b) || !bytes.Equal(d.authList.fallbackOp, list1) {
		t.Fatal("rollback list must not replace active/fallback")
	}

	// A response from url2 authenticated with the WRONG pin must NOT confirm list2b or clear fallback.
	d.applyBundleAuthorityList(mkVer(chainRaws, nil), url2WrongPinCand, nowMs+1250)
	if d.authList.activeConfirmed || !bytes.Equal(d.authList.fallbackOp, list1) {
		t.Fatal("wrong-pin candidate sharing url2 must not confirm active list or clear fallback")
	}

	// Verify persistence file exists beside state.json with owner-only
	// permissions (POSIX 0600 on Unix, protected restrictive DACL on Windows).
	authListFile := filepath.Join(stateDir, authorityListFileName)
	fi, err := os.Stat(authListFile)
	if err != nil {
		t.Fatalf("authority_list.json missing: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("authority_list.json mode = %o, want 0600", fi.Mode().Perm())
	}
	if err := privfile.Check(authListFile); err != nil {
		t.Fatalf("authority_list.json permissions check failed: %v", err)
	}

	// Restore into a fresh Daemon preserves active, unconfirmed state, and fallback.
	d2 := &Daemon{
		cfg: Config{
			NetworkID:   netID,
			StateDir:    stateDir,
			Authorities: []config.AuthorityPeer{cfgCand.peer},
			Rand:        &seqRand{n: 9},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	d2.restoreAuthorityList()
	if !bytes.Equal(d2.authList.activeOp, list2b) || d2.authList.activeConfirmed || !bytes.Equal(d2.authList.fallbackOp, list1) {
		t.Fatal("restored Daemon lost active/fallback/confirmed authority list state")
	}

	// Foreign-network daemon must ignore this authority_list.json on restore.
	var foreignNet chain.Hash
	foreignNet[0] = 0xff
	dForeign := &Daemon{
		cfg: Config{
			NetworkID:   foreignNet,
			StateDir:    stateDir,
			Authorities: []config.AuthorityPeer{cfgCand.peer},
			Rand:        &seqRand{n: 11},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	dForeign.restoreAuthorityList()
	if dForeign.authList.activeOp != nil || dForeign.authList.fallbackOp != nil {
		t.Fatal("foreign-network daemon must ignore persisted authority_list.json")
	}

	// Once an entry of list2b answers with a valid bundle AND matching pin, fallback is cleared!
	d2.applyBundleAuthorityList(mkVer(chainRaws, nil), url2Cand, nowMs+1300)
	if !bytes.Equal(d2.authList.activeOp, list2b) || !d2.authList.activeConfirmed || d2.authList.fallbackOp != nil {
		t.Fatal("expected fallback cleared after matching list2b entry answered")
	}

	// Revoking auth1's issuer key removes url1 when ordering candidates, leaving url2.
	iss1Pub := iss1.Public()
	iss1KID := chain.KeyIDOf(chain.KeyTypeEd25519, iss1Pub[:])
	revIss1 := &chain.AUM{
		Version: 1, Kind: chain.KindRemoveKey, Prev: head[:],
		KeyID:   iss1KID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 1004,
	}
	_ = revIss1.Sign(root)
	revIss1Raw, _ := revIss1.Encode()
	revIss1Head, _ := revIss1.Hash()
	chainAfterRev1 := append(append([][]byte(nil), chainRaws...), revIss1Raw)
	d2.applyBundleAuthorityList(mkVer(chainAfterRev1, nil), nil, nowMs+1400)

	ordered := d2.orderedAuthorities(nowMs + 1500)
	var urls []string
	for _, c := range ordered {
		urls = append(urls, c.peer.URL)
	}
	if slices.Contains(urls, url1) {
		t.Fatalf("revoked authority url1 should have been filtered out, got %v", urls)
	}
	if !slices.Contains(urls, url2) {
		t.Fatalf("active authority url2 missing from %v", urls)
	}

	// Revoking ALL listed authorities' issuer keys ignores the filter (ADR-0042 §2.3):
	// neither url1 nor url2 is dropped.
	iss2Pub := iss2.Public()
	iss2KID := chain.KeyIDOf(chain.KeyTypeEd25519, iss2Pub[:])
	revIss2 := &chain.AUM{
		Version: 1, Kind: chain.KindRemoveKey, Prev: revIss1Head[:],
		KeyID:   iss2KID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 1005,
	}
	_ = revIss2.Sign(root)
	revIss2Raw, _ := revIss2.Encode()
	revIss2Head, _ := revIss2.Hash()
	chainAfterRevAll := append(append([][]byte(nil), chainAfterRev1...), revIss2Raw)
	d2.applyBundleAuthorityList(mkVer(chainAfterRevAll, nil), nil, nowMs+1550)

	orderedAllRev := d2.orderedAuthorities(nowMs + 1600)
	var urlsAllRev []string
	for _, c := range orderedAllRev {
		urlsAllRev = append(urlsAllRev, c.peer.URL)
	}
	if !slices.Contains(urlsAllRev, url1) || !slices.Contains(urlsAllRev, url2) {
		t.Fatalf("when all listed authorities are revoked, filter must be ignored; got %v", urlsAllRev)
	}

	// Full-mode revocation of the stored list's admin signer drops its version
	// floor so a replacement list signed by another admin with an OLDER timestamp
	// is accepted (ADR-0042 §2.3).
	admin2 := seed(0x22)
	addAdm2 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: revIss2Head[:],
		Key:     mkDef(admin2, chain.RoleAdmin, 10, "", "network:write"),
		Created: 1006,
	}
	_ = addAdm2.Sign(root)
	addAdm2Raw, _ := addAdm2.Encode()
	addAdm2Head, _ := addAdm2.Hash()

	adm1Pub := admin.Public()
	adm1KID := chain.KeyIDOf(chain.KeyTypeEd25519, adm1Pub[:])
	revAdm1 := &chain.AUM{
		Version: 1, Kind: chain.KindRemoveKey, Prev: addAdm2Head[:],
		KeyID:   adm1KID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 1007,
	}
	_ = revAdm1.Sign(root)
	revAdm1Raw, _ := revAdm1.Encode()
	revAdm1Head, _ := revAdm1.Hash()

	recoveryList := makeListOpForTest(t, netID, revAdm1Head, admin2, 1, nil, nowMs-10_000, []oplog.AuthorityEntry{
		{NodeID: a2IDBytes, SignKey: a2Pub[:], URLs: []oplog.AuthorityURL{{URL: url3}}},
	})
	chainAfterRevAdm := append(append([][]byte(nil), chainAfterRevAll...), addAdm2Raw, revAdm1Raw)
	d2.applyBundleAuthorityList(mkVer(chainAfterRevAdm, recoveryList), nil, nowMs+1700)
	if !bytes.Equal(d2.authList.activeOp, recoveryList) {
		t.Fatal("expected full-mode signer revocation to drop version floor and accept older-timestamp recovery list")
	}
}

func TestAuthorityListClearedWhenAuthorRevokedFullWithoutReplacement(t *testing.T) {
	t.Parallel()
	seed := func(b byte) crypto.PrivateKey {
		k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{b}, crypto.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, label string, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Label: label, Scopes: scopes}
	}

	root := seed(0x41)
	admin1 := seed(0x42)
	admin2 := seed(0x43)
	auth1Sign := seed(0x44)
	auth2Sign := seed(0x45)
	iss1 := seed(0x46)
	iss2 := seed(0x47)
	a1Pub := auth1Sign.Public()
	a2Pub := auth2Sign.Public()
	a1IDBytes, _ := creds.NodeID(a1Pub[:])
	a2IDBytes, _ := creds.NodeID(a2Pub[:])

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, "", chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "revoke-full-test", ChainThreshold: 100},
		Created: 1000,
	}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addAdm1 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(admin1, chain.RoleAdmin, 10, "", "network:write"),
		Created: 1001,
	}
	_ = addAdm1.Sign(root)
	addAdm1Raw, _ := addAdm1.Encode()
	h1, _ := addAdm1.Hash()

	addAdm2 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h1[:],
		Key:     mkDef(admin2, chain.RoleAdmin, 10, "", "network:write"),
		Created: 1002,
	}
	_ = addAdm2.Sign(root)
	addAdm2Raw, _ := addAdm2.Encode()
	h2, _ := addAdm2.Hash()

	addIss1 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h2[:],
		Key:     mkDef(iss1, chain.RoleService, 0, "authority "+hex.EncodeToString(a1IDBytes), "bundle:issue"),
		Created: 1003,
	}
	_ = addIss1.Sign(root)
	addIss1Raw, _ := addIss1.Encode()
	h3, _ := addIss1.Hash()

	addIss2 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h3[:],
		Key:     mkDef(iss2, chain.RoleService, 0, "authority "+hex.EncodeToString(a2IDBytes), "bundle:issue"),
		Created: 1004,
	}
	_ = addIss2.Sign(root)
	addIss2Raw, _ := addIss2.Encode()
	head, _ := addIss2.Hash()

	adm1Pub := admin1.Public()
	adm1KID := chain.KeyIDOf(chain.KeyTypeEd25519, adm1Pub[:])
	revAdm1 := &chain.AUM{
		Version: 1, Kind: chain.KindRemoveKey, Prev: head[:],
		KeyID:   adm1KID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 1005,
	}
	_ = revAdm1.Sign(root)
	revAdm1Raw, _ := revAdm1.Encode()

	baseChain := [][]byte{genRaw, addAdm1Raw, addAdm2Raw, addIss1Raw, addIss2Raw}
	revChain := append(append([][]byte(nil), baseChain...), revAdm1Raw)

	nowMs := int64(1_700_000_000_000)
	staticURL := "https://192.0.2.1:8443/static-cfg"
	fbURL := "https://192.0.2.10:8443/good-admin2-fb"
	badURL := "https://198.51.100.99:8443/revoked-admin1"

	listGood := makeListOpForTest(t, netID, head, admin2, 1, nil, nowMs, []oplog.AuthorityEntry{
		{NodeID: a1IDBytes, SignKey: a1Pub[:], URLs: []oplog.AuthorityURL{{URL: fbURL}}},
	})
	listRevoked := makeListOpForTest(t, netID, head, admin1, 1, nil, nowMs+1000, []oplog.AuthorityEntry{
		{NodeID: a2IDBytes, SignKey: a2Pub[:], URLs: []oplog.AuthorityURL{{URL: badURL}}},
	})

	mkVer := func(chainRaws [][]byte, listRaw []byte) *bundle.Verified {
		return &bundle.Verified{
			Bundle: &bundle.NetworkBundle{
				Chain:         chainRaws,
				AuthorityList: listRaw,
			},
		}
	}

	cfgPeer := config.AuthorityPeer{URL: staticURL, SignKey: hex.EncodeToString(a1Pub[:])}
	fbCand := &authorityCandidate{peer: config.AuthorityPeer{URL: fbURL, NodeID: hex.EncodeToString(a1IDBytes), SignKey: hex.EncodeToString(a1Pub[:])}}

	// Subcase A: no non-revoked fallback -> active list is cleared and node falls
	// back to static cfg.Authorities, persisted across restarts.
	stateDirA := t.TempDir()
	dA := &Daemon{
		cfg: Config{
			NetworkID:   netID,
			StateDir:    stateDirA,
			Authorities: []config.AuthorityPeer{cfgPeer},
			Rand:        &seqRand{n: 13},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	dA.applyBundleAuthorityList(mkVer(baseChain, listRevoked), nil, nowMs+1100)
	if !bytes.Equal(dA.authList.activeOp, listRevoked) {
		t.Fatal("setup: expected listRevoked active")
	}
	// Bundle carries RevokeFull for admin1 and NO replacement list.
	dA.applyBundleAuthorityList(mkVer(revChain, nil), nil, nowMs+1200)
	if dA.authList.activeOp != nil || dA.authList.activeList != nil {
		t.Fatal("expected activeOp/activeList to be cleared when author is RevokeFull")
	}
	for _, c := range dA.orderedAuthorities(nowMs + 1300) {
		if c.peer.URL == badURL {
			t.Fatalf("revoked author's URL %s still returned by orderedAuthorities", badURL)
		}
	}
	dARestored := &Daemon{
		cfg: Config{
			NetworkID:   netID,
			StateDir:    stateDirA,
			Authorities: []config.AuthorityPeer{cfgPeer},
			Rand:        &seqRand{n: 14},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	dARestored.restoreAuthorityList()
	if dARestored.authList.activeOp != nil {
		t.Fatal("revoked activeOp reappeared after restoreAuthorityList")
	}

	// Subcase B: confirmed fallback from non-revoked admin2 is promoted when
	// active list's author (admin1) is RevokeFull.
	dB := &Daemon{
		cfg: Config{
			NetworkID:   netID,
			StateDir:    t.TempDir(),
			Authorities: []config.AuthorityPeer{cfgPeer},
			Rand:        &seqRand{n: 15},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	dB.applyBundleAuthorityList(mkVer(baseChain, listGood), fbCand, nowMs+100)
	dB.applyBundleAuthorityList(mkVer(baseChain, listRevoked), nil, nowMs+1100)
	if !bytes.Equal(dB.authList.activeOp, listRevoked) || !bytes.Equal(dB.authList.fallbackOp, listGood) {
		t.Fatal("setup: expected listRevoked active and listGood fallback")
	}
	dB.applyBundleAuthorityList(mkVer(revChain, nil), nil, nowMs+1200)
	if !bytes.Equal(dB.authList.activeOp, listGood) || dB.authList.fallbackOp != nil {
		t.Fatal("expected non-revoked confirmed fallback listGood to be promoted when active author is RevokeFull")
	}
	var urlsB []string
	for _, c := range dB.orderedAuthorities(nowMs + 1300) {
		urlsB = append(urlsB, c.peer.URL)
	}
	if slices.Contains(urlsB, badURL) {
		t.Fatalf("revoked author's URL %s still returned in Subcase B: %v", badURL, urlsB)
	}
	if !slices.Contains(urlsB, fbURL) {
		t.Fatalf("promoted fallback URL %s missing in Subcase B: %v", fbURL, urlsB)
	}
}
