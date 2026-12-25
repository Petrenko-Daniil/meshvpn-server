package authority

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
)

func TestAuthoritySyncUsesPublishedAuthorityListAndRequiresNodeEntity(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli()
	clk := newFixedClock(nowMs)

	// Build a store with an extra op on authority 2 and an AuthorityList naming auth2.
	stLive := loadStore(t, tn, true)
	st1 := cloneMemStore(t, tn, stLive)

	bLive := newOpBuilder(tn, 5, lastOpHash(t, tn))
	extraUser := bytes.Repeat([]byte{0x77}, 16)
	bLive.ingest(t, stLive, oplog.EntityUser, extraUser, oplog.ActionPut, nowMs+500, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})

	srv2 := startTestAuthority(t, tn, tn.auth2ID, tn.auth2Sign, tn.issuer2, stLive, clk, nil)
	url2 := "https://" + srv2.Addr()

	// Authority 1 has NO static peers.
	srv1 := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st1, clk, nil)
	if got := srv1.effectivePeers(nowMs); len(got) != 0 {
		t.Fatalf("expected 0 effective peers before list, got %d", len(got))
	}

	// Publish AuthorityList naming auth1 (self, must be skipped) and auth2.
	listRaw, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 6, lastOpHash(t, tn), nowMs+1000, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth1ID, tn.auth1Sign, "https://"+srv1.Addr()),
		makeAuthorityListEntry(tn.auth2ID, tn.auth2Sign, url2),
	})
	if res, err := st1.IngestOp(tn.netID, listRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(listRaw): res=%+v err=%v", res, err)
	}

	peers := srv1.effectivePeers(nowMs + 1000)
	if len(peers) != 1 || peers[0].peer.URL != url2 || !peers[0].requireEntity {
		t.Fatalf("effectivePeers = %+v, want single requireEntity peer %s", peers, url2)
	}

	// SyncOnce discovers auth2 from the list and converges.
	results := srv1.SyncOnce(context.Background())
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("SyncOnce via AuthorityList = %+v", results)
	}
	// Verify extraUser arrived on auth1 by checking st1 state has it.
	ost1, err := st1.OplogStateSnapshot(hlc.New(nowMs+2000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ost1.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(extraUser)}]; !ok {
		t.Fatal("authority 1 did not receive extraUser from peer discovered via AuthorityList")
	}

	// Security: an authority listed in AuthorityList whose Node entity is
	// missing or lacks role "authority" must fail TLS peer verification even if
	// its sign_key matches the list entry.
	rogueKey := makeKey(t, 0x88)
	roguePub := rogueKey.Public()
	rogueIDSlice, _ := creds.NodeID(roguePub[:])
	var rogueID [32]byte
	copy(rogueID[:], rogueIDSlice)
	srvRogue := startTestAuthority(t, tn, rogueID, rogueKey, tn.issuer2, sync.NewMemStore(), clk, nil)
	rogueURL := "https://" + srvRogue.Addr()

	listRogue, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 1, nil, nowMs+3000, []oplog.AuthorityEntry{
		makeAuthorityListEntry(rogueID, rogueKey, rogueURL),
	})
	stRogueTest := cloneMemStore(t, tn, stLive)
	if res, err := stRogueTest.IngestOp(tn.netID, listRogue); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(listRogue): res=%+v err=%v", res, err)
	}
	srvClient := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, stRogueTest, clk, nil)
	rogueRes := srvClient.SyncOnce(context.Background())
	if len(rogueRes) != 1 || rogueRes[0].Err == nil || !strings.Contains(rogueRes[0].Err.Error(), "not an authorized authority") {
		t.Fatalf("expected unregistered listed peer to fail Node entity auth, got %+v", rogueRes)
	}
}

func TestAuthoritySyncDeduplicatesStaticAndListedPeers(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli()
	clk := newFixedClock(nowMs)
	st := loadStore(t, tn, true)
	a2Pub := tn.auth2Sign.Public()

	staticPeer := config.AuthorityPeer{
		NodeID:  hex.EncodeToString(tn.auth2ID[:]),
		URL:     "https://192.0.2.20:8443/base-path-aaaaaaaaaaa1/",
		SignKey: hex.EncodeToString(a2Pub[:]),
	}
	srv := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st, clk, []config.AuthorityPeer{staticPeer})

	listRaw, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 6, lastOpHash(t, tn), nowMs+500, []oplog.AuthorityEntry{
		{
			NodeID:  bytes.Clone(tn.auth2ID[:]),
			SignKey: bytes.Clone(a2Pub[:]),
			URLs: []oplog.AuthorityURL{
				{URL: "https://192.0.2.20:8443/base-path-aaaaaaaaaaa1"},
				{URL: "https://198.51.100.20:8443/base-path-bbbbbbbbbb2"},
			},
		},
	})
	if res, err := st.IngestOp(tn.netID, listRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp: res=%+v err=%v", res, err)
	}

	peers := srv.effectivePeers(nowMs + 500)
	if len(peers) != 2 {
		t.Fatalf("expected 2 deduplicated peers (static + new listed URL), got %d: %+v", len(peers), peers)
	}
}

func TestAuthoritySyncStaleStaticPinDoesNotShadowListedPeerAndRedactsResultPeer(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli()
	clk := newFixedClock(nowMs)

	st2 := loadStore(t, tn, true)
	st1 := cloneMemStore(t, tn, st2)

	b2 := newOpBuilder(tn, 5, lastOpHash(t, tn))
	extraUser := bytes.Repeat([]byte{0x66}, 16)
	b2.ingest(t, st2, oplog.EntityUser, extraUser, oplog.ActionPut, nowMs+500, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})

	const secretPath = "/sync-secret-path-zzzzzzzz1"
	srv2, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth2ID,
		SignKey:       tn.auth2Sign,
		IssuerKey:     tn.issuer2,
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{secretPath},
		SubPaths:      []string{"/sub-secret-path-yyyyyyyy1"},
		Store:         st2,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := srv2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv2.Close() })
	url2 := "https://" + srv2.Addr() + secretPath

	// Static peer has the SAME URL as auth2, but a stale wrong SignKey!
	staleKey := makeKey(t, 0x99).Public()
	staleStatic := config.AuthorityPeer{
		NodeID:  hex.EncodeToString(tn.auth2ID[:]),
		URL:     url2,
		SignKey: hex.EncodeToString(staleKey[:]),
	}
	srv1 := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st1, clk, []config.AuthorityPeer{staleStatic})

	listRaw, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 6, lastOpHash(t, tn), nowMs+1000, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth2ID, tn.auth2Sign, url2),
	})
	if res, err := st1.IngestOp(tn.netID, listRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(listRaw): res=%+v err=%v", res, err)
	}

	peers := srv1.effectivePeers(nowMs + 1000)
	if len(peers) != 2 {
		t.Fatalf("expected stale static pin and valid listed pin both kept, got %d: %+v", len(peers), peers)
	}

	results := srv1.SyncOnce(context.Background())
	if len(results) != 2 {
		t.Fatalf("expected 2 sync results, got %d: %+v", len(results), results)
	}
	if results[0].Err == nil || results[1].Err != nil {
		t.Fatalf("expected stale static pin to fail and listed pin to succeed, got %+v", results)
	}
	for _, r := range results {
		if strings.Contains(string(r.Peer), secretPath) {
			t.Fatalf("sync.Result.Peer leaked secret base path: %q", r.Peer)
		}
	}
	ost1, err := st1.OplogStateSnapshot(hlc.New(nowMs+2000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ost1.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(extraUser)}]; !ok {
		t.Fatal("authority 1 did not converge via valid AuthorityList entry when shadowed by stale static pin")
	}
}

func TestAuthoritySyncWebPKIListedPeerStillRequiresNodeEntity(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli()
	clk := newFixedClock(nowMs)
	st := loadStore(t, tn, true)

	rogueKey := makeKey(t, 0x89)
	roguePub := rogueKey.Public()
	rogueIDSlice, _ := creds.NodeID(roguePub[:])
	var rogueID [32]byte
	copy(rogueID[:], rogueIDSlice)

	listRaw, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 6, lastOpHash(t, tn), nowMs+1000, []oplog.AuthorityEntry{
		{
			NodeID:  bytes.Clone(rogueID[:]),
			SignKey: bytes.Clone(roguePub[:]),
			URLs:    []oplog.AuthorityURL{{URL: "https://127.0.0.1:1/webpki-rogue", WebPKI: true}},
		},
	})
	if res, err := st.IngestOp(tn.netID, listRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp: res=%+v err=%v", res, err)
	}

	srv := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st, clk, nil)
	res := srv.SyncOnce(context.Background())
	if len(res) != 1 || res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "not an authorized authority") {
		t.Fatalf("expected webpki listed peer without Node entity to be rejected before dial, got %+v", res)
	}
}

var _ = chain.KindGenesis
var _ = crypto.HashSize
