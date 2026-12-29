package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
)

func TestExpiredChainKeyRejected(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	st := loadStore(t, tn, true)

	// Add a temporary admin key that expires 10s from baseMs.
	expKey := makeKey(t, 0x33)
	expPub := expKey.Public()
	addExp := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    tn.head[:],
		Key: &chain.KeyDef{
			Type:     chain.KeyTypeEd25519,
			Public:   expPub[:],
			Role:     chain.RoleAdmin,
			Weight:   10,
			Scopes:   []string{"users:write"},
			NotAfter: hlc.New(baseMs+10_000, 0).Uint64(),
		},
		Created: hlc.New(baseMs, 0).Uint64(),
	}
	if err := addExp.Sign(tn.root); err != nil {
		t.Fatal(err)
	}
	addExpRaw, err := addExp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AddAUM(addExpRaw); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	a1Pub := tn.auth1Sign.Public()
	expClient := mTLSClient(t, expKey, a1Pub[:])
	baseURL := "https://" + srv.Addr()

	gbRaw, err := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	// Before expiry: accepted.
	status, _ := postCBOR(t, expClient, baseURL+sync.PathGetBundle, "", gbRaw)
	if status != http.StatusOK {
		t.Fatalf("valid non-expired key GetBundle status = %d, want 200", status)
	}

	// Advance past NotAfter: must be rejected (403 forbidden) on GetBundle and SyncDigest.
	clk.Advance(11 * time.Second)
	status, body := postCBOR(t, expClient, baseURL+sync.PathGetBundle, "", gbRaw)
	if status != http.StatusForbidden {
		t.Fatalf("expired key GetBundle status = %d (body=%x), want 403", status, body)
	}
	sdRaw, err := (&sync.SyncDigestRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Mode:      sync.DigestSummary,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	status, body = postCBOR(t, expClient, baseURL+sync.PathSyncDigest, "", sdRaw)
	if status != http.StatusForbidden {
		t.Fatalf("expired key SyncDigest status = %d (body=%x), want 403", status, body)
	}

	// Bootstrap SubmitOp must also reject an expired chain key.
	emptyStore := sync.NewMemStore()
	bootSrv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         emptyStore,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bootSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bootSrv.Close() }()

	bootAUMs := append(append([][]byte(nil), tn.aums...), addExpRaw)
	subReqRaw, err := (&sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Op:        tn.initialOps[0],
		AUMs:      bootAUMs,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	bootClient := mTLSClient(t, expKey, a1Pub[:])
	status, body = postCBOR(t, bootClient, "https://"+bootSrv.Addr()+sync.PathSubmitOp, "", subReqRaw)
	if status != http.StatusUnauthorized {
		t.Fatalf("expired key bootstrap SubmitOp status = %d (body=%x), want 401", status, body)
	}
}

func TestUpdateSecretsInvalidatesFirstSeq(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseSec := time.Now().Unix()
	clk := newFixedClock(baseSec * 1000)
	st := loadStore(t, tn, true)
	dir := t.TempDir()

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		DataDir:       dir,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	aud := sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID}
	b1, err := srv.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  aud,
	})
	if err != nil || b1.Status != sync.BundleOK {
		t.Fatalf("initial bundle = (%+v, %v), want BundleOK", b1, err)
	}

	// Rotate sub_secret[1] -> sub_secret[2] with g_grace = 300s.
	var newSub [32]byte
	if _, err := rand.Read(newSub[:]); err != nil {
		t.Fatal(err)
	}
	prevSub := tn.secrets.SubSecret
	rotated := tn.secrets
	rotated.SecretGen = 2
	rotated.SubSecret = newSub
	rotated.PrevSubSecret = &prevSub
	rotated.GRotatedAtUnix = uint64(baseSec) //nolint:gosec // test unix seconds
	rotated.GGraceSec = 300
	srv.UpdateSecrets(rotated)

	// Device fetching with pre-rotation KnownSeq/ChainHead/OpsDigest must receive
	// BundleOK carrying the new generation's bundle_token (spec §5.4).
	b2, err := srv.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:        sync.ProtocolVersion,
		NetworkID:      tn.netID[:],
		Audience:       aud,
		KnownSeq:       b1.Seq,
		KnownChainHead: b1.ChainHead,
		KnownOpsDigest: b1.OpsDigest,
	})
	if err != nil {
		t.Fatalf("post-rotation GetBundle error: %v", err)
	}
	if b2.Status != sync.BundleOK {
		t.Fatalf("post-rotation GetBundle status = %d, want BundleOK (%d)", b2.Status, sync.BundleOK)
	}
	vb, err := bundle.Verify(b2.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:],
		Kind:      bundle.AudienceDevice,
		ID:        tn.deviceID,
		BoxKey:    tn.deviceBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify(b2): %v", err)
	}
	wantRaw, _, err := sync.BundleToken(newSub[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if vb.Creds == nil || !bytes.Equal(vb.Creds.BundleToken, wantRaw) {
		t.Fatalf("post-rotation bundle_token mismatch: got %x, want %x", vb.Creds.BundleToken, wantRaw)
	}
}

func TestGetSubscriptionTOCTOUFailsClosed(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	ms := loadStore(t, tn, true)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	_, tok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("continuous_mutations_return_503", func(t *testing.T) {
		var calls atomic.Int32
		hs := &hookedStore{
			Store: ms,
			onOplogState: func() {
				// First call warms snapshot; subsequent calls mutate state during GetSubscription.
				n := calls.Add(1)
				if n >= 2 {
					uid := make([]byte, creds.UserIDSize)
					uid[0] = 0x77
					uid[15] = byte(n & 0xff)
					b.ingest(t, ms, oplog.EntityUser, uid, oplog.ActionPut, clk.Now()+int64(n), map[uint64]any{
						oplog.UserStatus:  uint64(1),
						oplog.UserCredGen: uint64(0),
					})
				}
			},
		}
		srv, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         hs,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.snapshot(clk.Now()); err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+tok+"?format=links", nil)
		rw := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rw, req)
		if rw.Code != http.StatusServiceUnavailable {
			t.Fatalf("status under concurrent mutations = %d (body=%q), want 503", rw.Code, rw.Body.String())
		}
	})

	t.Run("revoke_between_match_and_oplog_state_returns_404", func(t *testing.T) {
		ms2 := loadStore(t, tn, true)
		b2 := newOpBuilder(tn, 5, lastOpHash(t, tn))
		var armed atomic.Bool
		hs := &hookedStore{
			Store: ms2,
			onOplogState: func() {
				if armed.CompareAndSwap(true, false) {
					b2.ingest(t, ms2, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+1000, nil)
				}
			},
		}
		srv, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         hs,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.snapshot(clk.Now()); err != nil {
			t.Fatal(err)
		}

		armed.Store(true)
		req := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+tok+"?format=links", nil)
		rw := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rw, req)
		if rw.Code != http.StatusNotFound {
			t.Fatalf("status after concurrent revoke = %d (body=%q), want 404", rw.Code, rw.Body.String())
		}
	})

	t.Run("revoke_on_retry_does_not_serve_stale_200", func(t *testing.T) {
		ms3 := loadStore(t, tn, true)
		b3 := newOpBuilder(tn, 5, lastOpHash(t, tn))
		var step atomic.Int32
		hs := &hookedStore{
			Store: ms3,
			onOplogState: func() {
				switch step.Add(1) {
				case 2:
					// First handleGetSubscription OplogState: mutate unrelated user to trigger retry.
					uid := make([]byte, creds.UserIDSize)
					uid[0] = 0x88
					b3.ingest(t, ms3, oplog.EntityUser, uid, oplog.ActionPut, clk.Now()+1000, map[uint64]any{
						oplog.UserStatus:  uint64(1),
						oplog.UserCredGen: uint64(0),
					})
				case 4:
					// Retry's OplogState (call 3 was inside snapshot() rebuild): revoke device.
					b3.ingest(t, ms3, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+2000, nil)
				}
			},
		}
		srv, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         hs,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		// step 1: warm initial snapshot.
		if _, err := srv.snapshot(clk.Now()); err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+tok+"?format=links", nil)
		rw := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rw, req)
		if rw.Code != http.StatusNotFound {
			t.Fatalf("status after revoke on retry = %d (body=%q), want 404", rw.Code, rw.Body.String())
		}
	})
}

func TestCheckAudienceStatusFailsClosedOnMissingOrCorruptUser(t *testing.T) {
	t.Parallel()
	devID := []byte("dev-bad-user")
	ek := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(devID)}

	cases := []struct {
		name   string
		fields map[uint64]cbor.RawMessage
	}{
		{"missing_device_user", map[uint64]cbor.RawMessage{}},
		{"corrupt_device_user_cbor", map[uint64]cbor.RawMessage{oplog.DeviceUser: []byte{0xff}}},
		{"wrong_length_device_user", func() map[uint64]cbor.RawMessage {
			raw, _ := cbor.Marshal([]byte{1, 2, 3})
			return map[uint64]cbor.RawMessage{oplog.DeviceUser: raw}
		}()},
		{"corrupt_user_status_cbor", func() map[uint64]cbor.RawMessage {
			raw, _ := cbor.Marshal(bytes.Repeat([]byte{0x22}, creds.UserIDSize))
			return map[uint64]cbor.RawMessage{oplog.DeviceUser: raw}
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entities := map[oplog.EntityKey]map[uint64]cbor.RawMessage{ek: tc.fields}
			if tc.name == "wrong_length_device_user" {
				entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string([]byte{1, 2, 3})}] = map[uint64]cbor.RawMessage{
					oplog.UserStatus: mustMarshalCBOR(t, uint64(1)),
				}
			}
			if tc.name == "corrupt_user_status_cbor" {
				entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(bytes.Repeat([]byte{0x22}, creds.UserIDSize))}] = map[uint64]cbor.RawMessage{
					oplog.UserStatus: []byte{0xff},
				}
			}
			st := &oplog.State{
				Entities: entities,
				Revoked:  map[oplog.EntityKey]bool{},
			}
			err := checkAudienceStatus(st, sync.Audience{Kind: sync.AudienceDevice, ID: devID})
			if err == nil {
				t.Fatalf("checkAudienceStatus(%s) = nil, want error", tc.name)
			}
		})
	}
}

func mustMarshalCBOR(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUserActiveFailsClosedOnCorruptStatus(t *testing.T) {
	t.Parallel()
	if userActive(map[uint64]cbor.RawMessage{oplog.UserStatus: []byte{0xff}}) {
		t.Fatal("userActive returned true on corrupt UserStatus CBOR")
	}
}

func TestGraceWindowZeroRejectsEvenBeforeRotatedAt(t *testing.T) {
	t.Parallel()
	var prev [32]byte
	prev[0] = 0xab
	sec := SecretsSnapshot{
		SecretGen:      2,
		PrevSubSecret:  &prev,
		PrevCredSecret: &prev,
		GRotatedAtUnix: 1_000_000,
		GGraceSec:      0,
	}
	nowMs := int64(999_000) * 1000 // clock before GRotatedAtUnix
	if isGraceWindowActive(sec, nowMs) {
		t.Fatal("isGraceWindowActive returned true with GGraceSec == 0")
	}
	if isPrevSubSecretActive(sec, nowMs) {
		t.Fatal("isPrevSubSecretActive returned true with GGraceSec == 0")
	}
	if isPrevCredSecretActive(sec, nowMs) {
		t.Fatal("isPrevCredSecretActive returned true with GGraceSec == 0")
	}
}

func TestGetBundleUnknownClientCertRateLimited(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 60, Burst: 5}
	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             st,
		Clock:             clk,
		Rand:              realRand{},
		RateLimiter:       sync.NewRateLimiter(clk, limits),
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	a1Pub := tn.auth1Sign.Public()
	unknownKey := makeKey(t, 0x9a)
	client := mTLSClient(t, unknownKey, a1Pub[:])
	gbRaw, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()

	saw429 := false
	for range 12 {
		status, _ := postCBOR(t, client, "https://"+srv.Addr()+sync.PathGetBundle, "", gbRaw)
		if status == http.StatusTooManyRequests {
			saw429 = true
			break
		}
		if status != http.StatusUnauthorized {
			t.Fatalf("unknown cert GetBundle status = %d, want 401 or 429", status)
		}
	}
	if !saw429 {
		t.Fatal("expected unauthenticated client-cert GetBundle flood to hit 429 rate_limited")
	}
}

type staleRevokedStore struct {
	sync.Store
	ost *oplog.State
}

func (s *staleRevokedStore) OplogState(_ hlc.Timestamp) (*oplog.State, error) {
	return s.ost, nil
}

func (s *staleRevokedStore) OplogStateSnapshot(_ hlc.Timestamp) (*oplog.State, error) {
	return s.ost, nil
}

func TestAuthenticateAndVerifyPeerRejectRevokedEntity(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	ms := loadStore(t, tn, true)
	ost, err := ms.OplogState(hlc.New(clk.Now(), 0))
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a node entity whose ID != creds.NodeID(rotatedSignKey) AND is
	// marked revoked while still present in Entities (defense-in-depth).
	rotatedKey := makeKey(t, 0x7e)
	rotatedPub := rotatedKey.Public()
	customNodeID := bytes.Repeat([]byte{0x44}, 32)
	ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(customNodeID)}
	skRaw, _ := cbor.Marshal(rotatedPub[:])
	rolesRaw, _ := cbor.Marshal([]string{"authority"})
	ost.Entities[ek] = map[uint64]cbor.RawMessage{
		oplog.NodeSignKey: skRaw,
		oplog.NodeRoles:   rolesRaw,
	}
	ost.Revoked[ek] = true

	st := &staleRevokedStore{Store: ms, ost: ost}
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	a1Pub := tn.auth1Sign.Public()
	revClient := mTLSClient(t, rotatedKey, a1Pub[:])
	gbRaw, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: customNodeID},
	}).Encode()
	status, _ := postCBOR(t, revClient, "https://"+srv.Addr()+sync.PathGetBundle, "", gbRaw)
	if status != http.StatusForbidden {
		t.Fatalf("revoked node with rotated sign_key status = %d, want 403", status)
	}

	// Verify peer server fallback also rejects the revoked authority.
	peerSrv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   [32]byte(customNodeID),
		SignKey:       rotatedKey,
		IssuerKey:     tn.issuer2,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := peerSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peerSrv.Close() }()

	tr, err := srv.newPeerTransport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	// Connect directly to peerSrv to exercise verifyPeerServer.
	peerCfg := tr.peer
	peerCfg.URL = "https://" + peerSrv.Addr()
	tr.setPeer(env.NodeID(hex.EncodeToString(customNodeID)), peerCfg)
	if _, _, err := tr.postCBOR(sync.PathHealth, nil, 1024, 2*time.Second); err == nil {
		t.Fatal("verifyPeerServer accepted revoked authority fallback cert")
	}
}

func TestAuthorityConcurrentPopReplay(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	limits := sync.DefaultRateLimits()
	limits.GetBundle = sync.RateLimitRule{RatePerMin: 6000, Burst: 100}
	limits.GetBundleChallenge = sync.RateLimitRule{RatePerMin: 6000, Burst: 100}
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 6000, Burst: 100}

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             st,
		Clock:             clk,
		Rand:              realRand{},
		RateLimiter:       sync.NewRateLimiter(clk, limits),
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	a1Pub := tn.auth1Sign.Public()
	client := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	baseURL := "https://" + srv.Addr()

	_, tok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	ch := requestChallenge(t, client, baseURL, tok, tn.netID[:], tn.deviceID)
	proof, err := pop.BuildProof(tn.deviceBoxSK[:], ch.Box, ch.ChallengeID, ch.ExpiresAt, pop.RequestBinding{
		NetworkID:    tn.netID[:],
		AudienceKind: sync.AudienceDevice,
		AudienceID:   tn.deviceID,
	})
	if err != nil {
		t.Fatal(err)
	}
	gbRaw, err := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: ch.ChallengeID, Proof: proof[:]},
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	const n = 12
	var okCount, invCount atomic.Int32
	start := make(chan struct{})
	var wg gosync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, rErr := http.NewRequest(http.MethodPost, baseURL+sync.PathGetBundle, bytes.NewReader(gbRaw))
			if rErr != nil {
				t.Error(rErr)
				return
			}
			req.Header.Set("Content-Type", "application/cbor")
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, doErr := client.Do(req)
			if doErr != nil {
				t.Error(doErr)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusUnauthorized:
				if er, e := sync.DecodeErrorResponse(b); e == nil && er.Code == sync.CodePopInvalid {
					invCount.Add(1)
				} else {
					t.Errorf("unexpected 401 body: %x", b)
				}
			default:
				t.Errorf("unexpected status %d body=%x", resp.StatusCode, b)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || invCount.Load() != n-1 {
		t.Fatalf("concurrent PoP replay: ok=%d invalid=%d, want ok=1 invalid=%d", okCount.Load(), invCount.Load(), n-1)
	}
}

func TestAuthorityHTTPServerErrorLogDoesNotLeakToken(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)
	srv, err := NewServer(ServerConfig{
		NetworkID:           tn.netID,
		AuthorityID:         tn.auth1ID,
		SignKey:             tn.auth1Sign,
		IssuerKey:           tn.issuer1,
		ListenAddr:          "127.0.0.1:0",
		PublicSubListenAddr: "127.0.0.1:0",
		Store:               st,
		Clock:               clk,
		Rand:                realRand{},
		Secrets:             tn.secrets,
		LeaseInterval:       -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	if srv.httpSrv.ErrorLog == nil || srv.httpSrv.ErrorLog.Writer() != io.Discard {
		t.Fatal("httpSrv.ErrorLog must discard output so tokens and client IPs cannot leak")
	}
	if srv.pubSrv.ErrorLog == nil || srv.pubSrv.ErrorLog.Writer() != io.Discard {
		t.Fatal("pubSrv.ErrorLog must discard output so tokens and client IPs cannot leak")
	}
}
