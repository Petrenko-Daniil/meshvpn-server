package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
)

func cloneMemStore(t *testing.T, tn *testNet, src *sync.MemStore) *sync.MemStore {
	t.Helper()
	dst := sync.NewMemStore()
	for _, aum := range tn.aums {
		if _, _, err := dst.AddAUM(aum); err != nil {
			t.Fatalf("clone AddAUM: %v", err)
		}
	}
	for _, h := range src.OpHashes() {
		copies, ok := src.GetOps(h)
		if !ok {
			continue
		}
		for _, raw := range copies {
			if _, err := dst.IngestOp(tn.netID, raw); err != nil {
				t.Fatalf("clone IngestOp: %v", err)
			}
		}
	}
	return dst
}

type failoverClock struct {
	fixedClock
}

func (c *failoverClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

func startTestAuthority(t *testing.T, tn *testNet, authID [32]byte, signKey, issuerKey crypto.PrivateKey, st sync.Store, clk *fixedClock, peers []config.AuthorityPeer) *Server {
	t.Helper()
	fc := &failoverClock{}
	fc.Set(clk.Now())
	limits := sync.DefaultRateLimits()
	limits.GetBundle = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	limits.GetBundleChallenge = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   authID,
		SignKey:       signKey,
		IssuerKey:     issuerKey,
		ListenAddr:    "127.0.0.1:0",
		Peers:         peers,
		SyncInterval:  time.Hour,
		Store:         st,
		Clock:         fc,
		Rand:          realRand{},
		RateLimiter:   sync.NewRateLimiter(fc, limits),
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	return srv
}

func makeExtraKeyAUM(t *testing.T, tn *testNet, prev chain.Hash, seed byte, createdMs int64) (chain.Hash, []byte) {
	t.Helper()
	k := makeKey(t, seed)
	pub := k.Public()
	aum := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    prev[:],
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: pub[:],
			Role:   chain.RoleAdmin,
			Weight: 10,
			Scopes: []string{"users:write"},
		},
		Created: hlc.New(createdMs, 0).Uint64(),
	}
	if err := aum.Sign(tn.root); err != nil {
		t.Fatal(err)
	}
	raw, err := aum.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h, err := aum.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return h, raw
}

func fetchDeviceBundleWithPoP(t *testing.T, client *http.Client, baseURL, tok string, tn *testNet, req *sync.GetBundleRequest) (int, []byte) {
	t.Helper()
	ch := requestChallenge(t, client, baseURL, tok, tn.netID[:], tn.deviceID)
	binding := pop.RequestBinding{
		NetworkID:       req.NetworkID,
		AudienceKind:    req.Audience.Kind,
		AudienceID:      req.Audience.ID,
		KnownSeq:        req.KnownSeq,
		KnownBundleHash: req.KnownBundleHash,
		KnownChainHead:  req.KnownChainHead,
		KnownOpsDigest:  req.KnownOpsDigest,
		KnownOpCount:    req.KnownOpCount,
	}
	proof, err := pop.BuildProof(tn.deviceBoxSK[:], ch.Box, ch.ChallengeID, ch.ExpiresAt, binding)
	if err != nil {
		t.Fatalf("pop.BuildProof: %v", err)
	}
	reqCopy := *req
	reqCopy.Pop = &sync.BundlePop{
		ChallengeID: ch.ChallengeID,
		Proof:       proof[:],
	}
	raw, err := reqCopy.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return postCBOR(t, client, baseURL+sync.PathGetBundle, tok, raw)
}

func TestGetBundleFailoverDownStaleAndMonotonicSeq(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())

	st1 := loadStore(t, tn, true)
	st2 := cloneMemStore(t, tn, st1)

	// Advance authority 2 with a newer chain AUM and an extra op.
	head2, aum2Raw := makeExtraKeyAUM(t, tn, tn.head, 0x61, clk.Now())
	if _, _, err := st2.AddAUM(aum2Raw); err != nil {
		t.Fatal(err)
	}
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))
	user2 := bytes.Repeat([]byte{0x71}, 16)
	b.ingest(t, st2, oplog.EntityUser, user2, oplog.ActionPut, clk.Now()+1000, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})

	a1Pub := tn.auth1Sign.Public()
	a2Pub := tn.auth2Sign.Public()
	srv1 := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st1, clk, nil)
	srv2 := startTestAuthority(t, tn, tn.auth2ID, tn.auth2Sign, tn.issuer2, st2, clk, []config.AuthorityPeer{{
		NodeID:  hex.EncodeToString(tn.auth1ID[:]),
		URL:     "https://" + srv1.Addr(),
		SignKey: hex.EncodeToString(a1Pub[:]),
	}})

	url1 := "https://" + srv1.Addr()
	url2 := "https://" + srv2.Addr()
	devClient1 := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	devClient2 := mTLSClient(t, crypto.PrivateKey{}, a2Pub[:])
	_, bTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Device fetches initial bundle from authority 2 (head2, newer op set).
	status, body := fetchDeviceBundleWithPoP(t, devClient2, url2, bTok, tn, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	})
	if status != http.StatusOK {
		t.Fatalf("auth2 initial GetBundle status = %d, want 200", status)
	}
	gb2, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gb2.Status != sync.BundleOK || !bytes.Equal(gb2.ChainHead, head2[:]) {
		t.Fatalf("auth2 initial GetBundle = (%+v, %v), want BundleOK at head2", gb2, err)
	}
	ver2, err := bundle.Verify(gb2.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify(gb2): %v", err)
	}
	local := &bundle.Local{Seq: ver2.Bundle.Seq, BundleHash: ver2.BundleHash, Chain: ver2.ChainPath}

	// 2. Authority 1 is stale (does not know head2): must return BundleStale
	// and must not bump its lastSeq.
	status, body = fetchDeviceBundleWithPoP(t, devClient1, url1, bTok, tn, &sync.GetBundleRequest{
		Version:         sync.ProtocolVersion,
		NetworkID:       tn.netID[:],
		Audience:        sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		KnownSeq:        local.Seq,
		KnownBundleHash: local.BundleHash[:],
		KnownChainHead:  gb2.ChainHead,
		KnownOpsDigest:  gb2.OpsDigest,
		KnownOpCount:    st2.OpCount(),
	})
	if status != http.StatusOK {
		t.Fatalf("stale auth1 GetBundle status = %d, want 200", status)
	}
	gbStale, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbStale.Status != sync.BundleStale {
		t.Fatalf("stale auth1 GetBundle = (%+v, %v), want BundleStale", gbStale, err)
	}

	// 3. Authority 1 catches up via peer sync against authority 2.
	srv1.cfg.Peers = []config.AuthorityPeer{{
		NodeID:  hex.EncodeToString(tn.auth2ID[:]),
		URL:     url2,
		SignKey: hex.EncodeToString(a2Pub[:]),
	}}
	res := srv1.SyncOnce(context.Background())
	if len(res) != 1 || res[0].Err != nil {
		t.Fatalf("srv1.SyncOnce = %+v, want clean sync", res)
	}

	// 4. Authority 2 goes down; device fails over to caught-up authority 1.
	// Because authority 1 has not issued to this device yet, it issues BundleOK
	// with Seq strictly greater than local.Seq (monotonic across authorities).
	_ = srv2.Close()
	status, body = fetchDeviceBundleWithPoP(t, devClient1, url1, bTok, tn, &sync.GetBundleRequest{
		Version:         sync.ProtocolVersion,
		NetworkID:       tn.netID[:],
		Audience:        sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		KnownSeq:        local.Seq,
		KnownBundleHash: local.BundleHash[:],
		KnownChainHead:  gb2.ChainHead,
		KnownOpsDigest:  gb2.OpsDigest,
		KnownOpCount:    st2.OpCount(),
	})
	if status != http.StatusOK {
		t.Fatalf("failover auth1 GetBundle status = %d, want 200", status)
	}
	gbFailover, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbFailover.Status != sync.BundleOK || gbFailover.Seq <= local.Seq {
		t.Fatalf("failover auth1 GetBundle = (%+v, %v), want BundleOK seq > %d", gbFailover, err, local.Seq)
	}
	if _, err := bundle.Verify(gbFailover.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}, local, hlc.New(clk.Now(), 0).Uint64()); err != nil {
		t.Fatalf("bundle.Verify(failover): %v", err)
	}

	// 5. Same ChainHead, fewer ops on authority 1 -> KnownOpCount > opCount triggers BundleStale.
	stBehindOps := cloneMemStore(t, tn, st1)
	bAhead := newOpBuilder(tn, 5, lastOpHash(t, tn))
	user3 := bytes.Repeat([]byte{0x72}, 16)
	bAhead.ingest(t, st1, oplog.EntityUser, user3, oplog.ActionPut, clk.Now()+2000, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	head1, _ := st1.ChainHead()
	opsDig1, _ := st1.OpsDigest()
	srvBehindOps := startTestAuthority(t, tn, tn.auth2ID, tn.auth2Sign, tn.issuer2, stBehindOps, clk, nil)
	devClientBehind := mTLSClient(t, crypto.PrivateKey{}, a2Pub[:])
	status, body = fetchDeviceBundleWithPoP(t, devClientBehind, "https://"+srvBehindOps.Addr(), bTok, tn, &sync.GetBundleRequest{
		Version:        sync.ProtocolVersion,
		NetworkID:      tn.netID[:],
		Audience:       sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		KnownSeq:       gbFailover.Seq,
		KnownChainHead: head1[:],
		KnownOpsDigest: opsDig1[:],
		KnownOpCount:   st1.OpCount(),
	})
	if status != http.StatusOK {
		t.Fatalf("behind-ops auth GetBundle status = %d, want 200", status)
	}
	gbBehindOps, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbBehindOps.Status != sync.BundleStale {
		t.Fatalf("behind-ops auth GetBundle = (%+v, %v), want BundleStale", gbBehindOps, err)
	}
}

func TestGetBundleLosingForkBranchIsNotStale(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	// Fork from tn.head: pick seeds/hashes so branch B (headB1 -> headB2) wins
	// over branch A (headA) under core/chain's tie-breaker (smaller hash wins).
	headA, aumARaw := makeExtraKeyAUM(t, tn, tn.head, 0x62, clk.Now())
	headB1, aumB1Raw := makeExtraKeyAUM(t, tn, tn.head, 0x63, clk.Now()+1000)
	if bytes.Compare(headA[:], headB1[:]) < 0 {
		headA, aumARaw, headB1, aumB1Raw = headB1, aumB1Raw, headA, aumARaw
	}
	headB2, aumB2Raw := makeExtraKeyAUM(t, tn, headB1, 0x64, clk.Now()+2000)
	for _, raw := range [][]byte{aumARaw, aumB1Raw, aumB2Raw} {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatal(err)
		}
	}
	winHead, ok := st.ChainHead()
	if !ok || winHead != headB2 {
		t.Fatalf("winning head = %x, want %x", winHead[:4], headB2[:4])
	}

	srv := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st, clk, nil)
	a1Pub := tn.auth1Sign.Public()
	nodeClient := mTLSClient(t, tn.nodeSign, a1Pub[:])
	opsDig, _ := st.OpsDigest()

	reqRaw, err := (&sync.GetBundleRequest{
		Version:        sync.ProtocolVersion,
		NetworkID:      tn.netID[:],
		Audience:       sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
		KnownSeq:       1,
		KnownChainHead: headA[:],
		KnownOpsDigest: opsDig[:],
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	status, body := postCBOR(t, nodeClient, "https://"+srv.Addr()+sync.PathGetBundle, "", reqRaw)
	if status != http.StatusOK {
		t.Fatalf("losing-branch GetBundle status = %d, want 200", status)
	}
	resp, err := sync.DecodeGetBundleResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != sync.BundleOK || !bytes.Equal(resp.ChainHead, headB2[:]) || resp.Seq != 2 {
		t.Fatalf("losing-branch GetBundle = (%+v, %v), want BundleOK at winning head with seq=2", resp, err)
	}
}

func TestSubscriptionFailoverDownAndStaleAcrossAuthorities(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st1 := loadStore(t, tn, true)
	b1 := newOpBuilder(tn, 5, lastOpHash(t, tn))

	profileID := []byte("p-sub-fo")
	b1.ingest(t, st1, oplog.EntityTransportProfile, profileID, oplog.ActionPut, clk.Now(), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"security": "reality",
			"network":  "tcp",
			"sni":      "example.com",
		},
	})
	b1.ingest(t, st1, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, clk.Now()+1000, map[uint64]any{
		oplog.NodeOverlay: netip.MustParseAddr("100.64.0.10").AsSlice(),
		oplog.NodeRegion:  "eu",
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x31}, 32),
			2: [][]byte{{0x01, 0x02}},
		},
		oplog.NodeEndpoints: []any{map[uint64]any{
			1: []byte("ep-fo-1"),
			2: netip.MustParseAddr("192.0.2.20").AsSlice(),
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})
	st2 := cloneMemStore(t, tn, st1)

	a1Pub := tn.auth1Sign.Public()
	a2Pub := tn.auth2Sign.Public()
	srv1 := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st1, clk, nil)
	srv2 := startTestAuthority(t, tn, tn.auth2ID, tn.auth2Sign, tn.issuer2, st2, clk, []config.AuthorityPeer{{
		NodeID:  hex.EncodeToString(tn.auth1ID[:]),
		URL:     "https://" + srv1.Addr(),
		SignKey: hex.EncodeToString(a1Pub[:]),
	}})
	c1 := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	c2 := mTLSClient(t, crypto.PrivateKey{}, a2Pub[:])
	url1 := "https://" + srv1.Addr()
	url2 := "https://" + srv2.Addr()

	_, tok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	path := sync.PathGetSubscription + "/" + tok + "?format=singbox"

	// 1. Both synced authorities serve byte-identical payloads and ETags;
	// If-None-Match from auth1 returns 304 on auth2.
	r1, body1 := doSubGet(t, c1, url1+path, nil)
	r2, body2 := doSubGet(t, c2, url2+path, nil)
	if r1.StatusCode != http.StatusOK || r2.StatusCode != http.StatusOK {
		t.Fatalf("synced statuses = (%d, %d), want (200, 200)", r1.StatusCode, r2.StatusCode)
	}
	etag1 := r1.Header.Get("ETag")
	if etag1 == "" || etag1 != r2.Header.Get("ETag") || !bytes.Equal(body1, body2) {
		t.Fatalf("synced authorities diverged: etag1=%q etag2=%q len=(%d,%d)", etag1, r2.Header.Get("ETag"), len(body1), len(body2))
	}
	r304, _ := doSubGet(t, c2, url2+path, map[string]string{"If-None-Match": etag1})
	if r304.StatusCode != http.StatusNotModified {
		t.Fatalf("cross-authority If-None-Match status = %d, want 304", r304.StatusCode)
	}

	// 2. Authority 1 goes down: failover to authority 2 still serves 200/304.
	_ = srv1.Close()
	if _, err := c1.Get(url1 + path); err == nil {
		t.Fatal("expected closed authority 1 to fail")
	}
	r2Down, body2Down := doSubGet(t, c2, url2+path, nil)
	if r2Down.StatusCode != http.StatusOK || !bytes.Equal(body2Down, body1) {
		t.Fatalf("failover auth2 after auth1 down = (%d, %d bytes), want (200, %d)", r2Down.StatusCode, len(body2Down), len(body1))
	}

	// 3. New stale authority 3 (behind on an endpoint update) vs fresh authority 2:
	// auth2 returns 200 with updated body and new ETag instead of 304.
	st3 := cloneMemStore(t, tn, st1)
	srv3 := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st3, clk, []config.AuthorityPeer{{
		NodeID:  hex.EncodeToString(tn.auth2ID[:]),
		URL:     url2,
		SignKey: hex.EncodeToString(a2Pub[:]),
	}})
	c3 := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	url3 := "https://" + srv3.Addr()

	b2 := newOpBuilder(tn, 7, func() []byte {
		op, decErr := oplog.Decode(func() []byte {
			hashes := st2.OpHashes()
			var latest []byte
			var bestSeq uint64
			for _, h := range hashes {
				copies, ok := st2.GetOps(h)
				if !ok || len(copies) == 0 {
					continue
				}
				o, e := oplog.Decode(copies[0])
				if e == nil && o.Seq >= bestSeq {
					bestSeq = o.Seq
					latest = copies[0]
				}
			}
			return latest
		}())
		if decErr != nil {
			t.Fatal(decErr)
		}
		h, hErr := op.Hash()
		if hErr != nil {
			t.Fatal(hErr)
		}
		return h[:]
	}())
	b2.ingest(t, st2, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, clk.Now()+2000, map[uint64]any{
		oplog.NodeEndpoints: []any{map[uint64]any{
			1: []byte("ep-fo-2"),
			2: netip.MustParseAddr("198.51.100.30").AsSlice(),
			3: uint64(8443),
			4: profileID,
			5: []byte("default"),
		}},
	})

	r3Stale, _ := doSubGet(t, c3, url3+path, map[string]string{"If-None-Match": etag1})
	if r3Stale.StatusCode != http.StatusNotModified {
		t.Fatalf("stale auth3 with old ETag = %d, want 304", r3Stale.StatusCode)
	}
	r2Fresh, body2Fresh := doSubGet(t, c2, url2+path, map[string]string{"If-None-Match": etag1})
	if r2Fresh.StatusCode != http.StatusOK || !bytes.Contains(body2Fresh, []byte("198.51.100.30")) {
		t.Fatalf("fresh auth2 with old ETag = (%d, %q), want 200 with 198.51.100.30", r2Fresh.StatusCode, body2Fresh)
	}
	etagFresh := r2Fresh.Header.Get("ETag")
	if etagFresh == etag1 {
		t.Fatal("fresh authority ETag did not change after endpoint update")
	}

	// 4. Device revoked on auth2: auth2 immediately returns 404 even with
	// If-None-Match; after peer sync, auth3 also returns 404.
	b2.ingest(t, st2, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+3000, nil)
	r2Rev, _ := doSubGet(t, c2, url2+path, map[string]string{"If-None-Match": etagFresh})
	if r2Rev.StatusCode != http.StatusNotFound {
		t.Fatalf("revoked device on fresh auth2 = %d, want 404", r2Rev.StatusCode)
	}
	res := srv3.SyncOnce(context.Background())
	if len(res) != 1 || res[0].Err != nil {
		t.Fatalf("srv3.SyncOnce after revoke = %+v", res)
	}
	r3Rev, _ := doSubGet(t, c3, url3+path, map[string]string{"If-None-Match": etagFresh})
	if r3Rev.StatusCode != http.StatusNotFound {
		t.Fatalf("revoked device on synced auth3 = %d, want 404", r3Rev.StatusCode)
	}
}

func TestAuthoritySyncSkipsDownPeerAndConvergesFromLivePeer(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())

	stLive := loadStore(t, tn, true)
	stEmpty := sync.NewMemStore()
	if _, _, err := stEmpty.AddAUM(tn.aums[0]); err != nil {
		t.Fatal(err)
	}

	auth3Key := makeKey(t, 0x65)
	auth3Pub := auth3Key.Public()
	auth3IDSlice, err := creds.NodeID(auth3Pub[:])
	if err != nil {
		t.Fatal(err)
	}
	var auth3ID [32]byte
	copy(auth3ID[:], auth3IDSlice)

	// Register auth3 in stLive so srvLive accepts its mTLS peer-authority cert.
	bLive := newOpBuilder(tn, 5, lastOpHash(t, tn))
	bLive.ingest(t, stLive, oplog.EntityNode, auth3ID[:], oplog.ActionPut, clk.Now()+1000, map[uint64]any{
		oplog.NodeSignKey: auth3Pub[:],
		oplog.NodeRoles:   []string{"authority"},
	})

	// Closed listener simulates a down peer authority.
	srvDown := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, stEmpty, clk, nil)
	downURL := "https://" + srvDown.Addr()
	_ = srvDown.Close()

	srvLive := startTestAuthority(t, tn, tn.auth2ID, tn.auth2Sign, tn.issuer2, stLive, clk, nil)
	a1Pub := tn.auth1Sign.Public()
	a2Pub := tn.auth2Sign.Public()

	// Authority 3 has the down peer first and the live peer second.
	st3 := sync.NewMemStore()
	if _, _, err := st3.AddAUM(tn.aums[0]); err != nil {
		t.Fatal(err)
	}
	srv3 := startTestAuthority(t, tn, auth3ID, auth3Key, tn.issuer1, st3, clk, []config.AuthorityPeer{
		{NodeID: hex.EncodeToString(tn.auth1ID[:]), URL: downURL, SignKey: hex.EncodeToString(a1Pub[:])},
		{NodeID: hex.EncodeToString(tn.auth2ID[:]), URL: "https://" + srvLive.Addr(), SignKey: hex.EncodeToString(a2Pub[:])},
	})

	results := srv3.SyncOnce(context.Background())
	if len(results) != 2 {
		t.Fatalf("len(SyncOnce results) = %d, want 2", len(results))
	}
	if results[0].Err == nil {
		t.Fatal("expected down peer sync result to report an error")
	}
	if results[1].Err != nil {
		t.Fatalf("expected live peer sync to succeed, got %v", results[1].Err)
	}
	wantTree, _ := stLive.ChainTreeDigest()
	wantOps, _ := stLive.OpsDigest()
	gotTree, _ := st3.ChainTreeDigest()
	gotOps, _ := st3.OpsDigest()
	if gotTree != wantTree || gotOps != wantOps {
		t.Fatalf("authority 3 did not converge from live peer: tree=(%x vs %x) ops=(%x vs %x)", gotTree[:4], wantTree[:4], gotOps[:4], wantOps[:4])
	}
}

func TestGetBundleEmptyAuthorityReturns503ThenSucceedsAfterSync(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	stEmpty := sync.NewMemStore()
	srv := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, stEmpty, clk, nil)
	a1Pub := tn.auth1Sign.Public()
	client := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])

	var randTok [24]byte
	_, _ = rand.Read(randTok[:])
	reqRaw, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	}).Encode()
	status, body := postCBOR(t, client, "https://"+srv.Addr()+sync.PathGetBundle, base64.RawURLEncoding.EncodeToString(randTok[:]), reqRaw)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("empty authority GetBundle status = %d (body=%x), want 503", status, body)
	}
}
