package node

import (
	"bytes"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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
		p[i] = byte(r.Uint64())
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

	// 3. Untried entries from an interrupted round go first.
	selUntried := selectionSnapshot{
		lastSuccessURL: b.peer.URL,
		lastRotationMs: baseMs,
		untriedURLs:    []string{c.peer.URL},
	}
	got, rotated = orderAuthorities([]authorityCandidate{a, b, c}, []authorityCandidate{fb}, selUntried, baseMs+1000, rnd)
	if rotated {
		t.Fatal("continuing untried entries must not count as rotation")
	}
	if got[0].peer.URL != c.peer.URL {
		t.Fatalf("got[0] = %s, want untried %s", got[0].peer.URL, c.peer.URL)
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
	d := &Daemon{
		cfg: Config{
			StateDir:    stateDir,
			Authorities: []config.AuthorityPeer{{URL: "https://192.0.2.1:8443/cfg", SignKey: hex.EncodeToString(a1Pub[:])}},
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

	// Accept list1 (no fallback yet).
	d.applyBundleAuthorityList(mkVer(chainRaws, list1), url1, nowMs+100)
	if !bytes.Equal(d.authList.activeOp, list1) || d.authList.fallbackOp != nil {
		t.Fatal("expected list1 active and no fallback")
	}

	// Accept list2 from an external URL (not in list2): list1 stays as fallback!
	d.applyBundleAuthorityList(mkVer(chainRaws, list2), "https://192.0.2.1:8443/cfg", nowMs+1100)
	if !bytes.Equal(d.authList.activeOp, list2) || !bytes.Equal(d.authList.fallbackOp, list1) {
		t.Fatal("expected list2 active and list1 retained as fallback")
	}

	// Rejected rollback list leaves list2 and fallback intact.
	d.applyBundleAuthorityList(mkVer(chainRaws, listOld), "", nowMs+1200)
	if !bytes.Equal(d.authList.activeOp, list2) || !bytes.Equal(d.authList.fallbackOp, list1) {
		t.Fatal("rollback list must not replace active/fallback")
	}

	// Verify persistence file exists beside state.json with 0600 mode.
	fi, err := os.Stat(filepath.Join(stateDir, authorityListFileName))
	if err != nil {
		t.Fatalf("authority_list.json missing: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("authority_list.json mode = %o, want 0600", fi.Mode().Perm())
	}

	// Restore into a fresh Daemon preserves active and fallback.
	d2 := &Daemon{
		cfg: Config{
			StateDir:    stateDir,
			Authorities: []config.AuthorityPeer{{URL: "https://192.0.2.1:8443/cfg", SignKey: hex.EncodeToString(a1Pub[:])}},
			Rand:        &seqRand{n: 9},
		},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	d2.restoreAuthorityList()
	if !bytes.Equal(d2.authList.activeOp, list2) || !bytes.Equal(d2.authList.fallbackOp, list1) {
		t.Fatal("restored Daemon lost active/fallback authority list")
	}

	// Once an entry of list2 answers with a valid bundle, fallback is cleared!
	d2.applyBundleAuthorityList(mkVer(chainRaws, nil), url2, nowMs+1300)
	if !bytes.Equal(d2.authList.activeOp, list2) || d2.authList.fallbackOp != nil {
		t.Fatal("expected fallback cleared after list2 entry answered")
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
	d2.applyBundleAuthorityList(mkVer(append(chainRaws, revIss1Raw), nil), "", nowMs+1400)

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
}
