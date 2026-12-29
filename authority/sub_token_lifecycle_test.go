package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type lockedLogBuffer struct {
	mu  gosync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSubscriptionTokenLifecycleNoLeakAndExactExpiry(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseSec := time.Now().Unix() + 2
	clk := newFixedClock(baseSec * 1000)
	st := loadStore(t, tn, true)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	// Add an endpoint so subscription compilation succeeds for active devices.
	profileID := []byte("p-lc")
	b.ingest(t, st, oplog.EntityTransportProfile, profileID, oplog.ActionPut, clk.Now(), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams:   map[string]any{"security": "reality", "network": "tcp", "sni": "example.com"},
	})
	b.ingest(t, st, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, clk.Now()+1, map[uint64]any{
		oplog.NodeOverlay: netip.MustParseAddr("100.64.0.5").AsSlice(),
		oplog.NodeReality: map[uint64]any{1: bytes.Repeat([]byte{0x41}, 32), 2: [][]byte{{0x01, 0x02}}},
		oplog.NodeEndpoints: []any{map[uint64]any{
			1: []byte("ep-lc"),
			2: netip.MustParseAddr("192.0.2.50").AsSlice(),
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})

	// Add a second active user with zero devices (for non-enumeration check).
	emptyUserID := bytes.Repeat([]byte{0x33}, 16)
	b.ingest(t, st, oplog.EntityUser, emptyUserID, oplog.ActionPut, clk.Now()+2, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})

	var logBuf lockedLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	limits.GetBundleChallenge = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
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
		Logger:            logger,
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

	mustSubTok := func(sec [32]byte, uid, did []byte) string {
		t.Helper()
		_, tok, err := sync.SubToken(sec[:], uid, did)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	mustBunTok := func(sec [32]byte, uid, did []byte) string {
		t.Helper()
		_, tok, err := sync.BundleToken(sec[:], uid, did)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	subG1User := mustSubTok(tn.secrets.SubSecret, tn.userID, nil)
	subG1Dev := mustSubTok(tn.secrets.SubSecret, tn.userID, tn.deviceID)
	bunG1Dev := mustBunTok(tn.secrets.SubSecret, tn.userID, tn.deviceID)
	emptyUserSubG1 := mustSubTok(tn.secrets.SubSecret, emptyUserID, nil)
	bogusDevSubG1 := mustSubTok(tn.secrets.SubSecret, tn.userID, []byte("nonexistent-dev"))
	unknownTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 24))
	nonB64Tok := strings.Repeat("!", subTokenEncodedLen)

	allTokens := []string{subG1User, subG1Dev, bunG1Dev, emptyUserSubG1, bogusDevSubG1, unknownTok}

	assertIdentical404 := func(label, tok, prevETag string) {
		t.Helper()
		wantResp, wantBody := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+unknownTok+"?format=links", nil)
		if wantResp.StatusCode != http.StatusNotFound {
			t.Fatalf("baseline unknown token = %d, want 404", wantResp.StatusCode)
		}
		for _, inm := range []string{"", "*", prevETag} {
			hdrs := map[string]string{}
			if inm != "" {
				hdrs["If-None-Match"] = inm
			}
			// Path token.
			rPath, bPath := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+tok+"?format=links", hdrs)
			if rPath.StatusCode != wantResp.StatusCode || !bytes.Equal(bPath, wantBody) ||
				rPath.Header.Get("Content-Type") != wantResp.Header.Get("Content-Type") {
				t.Fatalf("%s (path, inm=%q) = (%d, %q, %q), want (%d, %q, %q)",
					label, inm, rPath.StatusCode, bPath, rPath.Header.Get("Content-Type"),
					wantResp.StatusCode, wantBody, wantResp.Header.Get("Content-Type"))
			}
			// Bearer token.
			hdrs["Authorization"] = "Bearer " + tok
			rBear, bBear := doSubGet(t, client, baseURL+sync.PathGetSubscription+"?format=links", hdrs)
			if rBear.StatusCode != wantResp.StatusCode || !bytes.Equal(bBear, wantBody) {
				t.Fatalf("%s (bearer, inm=%q) = (%d, %q), want (%d, %q)",
					label, inm, rBear.StatusCode, bBear, wantResp.StatusCode, wantBody)
			}
		}
	}

	// Baseline non-enumeration: invalid format, wrong length, bogus device, active user with 0 devices.
	assertIdentical404("non_base64_32", nonB64Tok, "")
	assertIdentical404("short_tok", "short", "")
	assertIdentical404("long_tok", strings.Repeat("a", subTokenEncodedLen+4), "")
	assertIdentical404("bogus_dev_for_active_user", bogusDevSubG1, "")
	assertIdentical404("active_user_zero_devices", emptyUserSubG1, "")

	// 1. Capture initial payload & ETag for gen 1.
	rInit, bodyInit := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG1Dev+"?format=links", nil)
	if rInit.StatusCode != http.StatusOK {
		t.Fatalf("initial subG1Dev = %d, want 200", rInit.StatusCode)
	}
	etagInit := rInit.Header.Get("ETag")

	// 2. User.cred_gen rotation keeps the same sub_token URL, updates payload and ETag.
	b.ingest(t, st, oplog.EntityUser, tn.userID, oplog.ActionPut, clk.Now()+100, map[uint64]any{
		oplog.UserCredGen: uint64(1),
	})
	rCredRot, bodyCredRot := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG1Dev+"?format=links", map[string]string{"If-None-Match": etagInit})
	if rCredRot.StatusCode != http.StatusOK {
		t.Fatalf("after User.cred_gen rotation = %d, want 200", rCredRot.StatusCode)
	}
	if bytes.Equal(bodyCredRot, bodyInit) || rCredRot.Header.Get("ETag") == etagInit {
		t.Fatal("User.cred_gen rotation did not update subscription body and ETag")
	}

	// 3. Rotate sub_secret gen 1 -> gen 2 with exact 120s grace window.
	var subG2 [32]byte
	if _, err := rand.Read(subG2[:]); err != nil {
		t.Fatal(err)
	}
	prevG1 := tn.secrets.SubSecret
	rotAtSec := clk.Now() / 1000
	rotAt := uint64(max(rotAtSec, 0)) //nolint:gosec // clamped non-negative unix seconds
	secG2 := tn.secrets
	secG2.SecretGen = 2
	secG2.SubSecret = subG2
	secG2.PrevSubSecret = &prevG1
	secG2.GRotatedAtUnix = rotAt
	secG2.GGraceSec = 120
	srv.UpdateSecrets(secG2)

	subG2User := mustSubTok(subG2, tn.userID, nil)
	subG2Dev := mustSubTok(subG2, tn.userID, tn.deviceID)
	bunG2Dev := mustBunTok(subG2, tn.userID, tn.deviceID)
	allTokens = append(allTokens, subG2User, subG2Dev, bunG2Dev)

	// 1ms before grace expiry: gen 1 sub_token and bundle_token both still work.
	clk.Set((rotAtSec+120)*1000 - 1)
	if r, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG1Dev+"?format=links", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("subG1Dev at expiry-1ms = %d, want 200", r.StatusCode)
	}
	if r, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG1User+"?format=links", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("subG1User at expiry-1ms = %d, want 200", r.StatusCode)
	}
	chReq, _ := (&sync.GetBundleChallengeRequest{Version: 1, NetworkID: tn.netID[:], DeviceID: tn.deviceID}).Encode()
	if stCode, _ := postCBOR(t, client, baseURL+sync.PathGetBundleChallenge, bunG1Dev, chReq); stCode != http.StatusOK {
		t.Fatalf("bunG1Dev at expiry-1ms = %d, want 200", stCode)
	}

	// Exact expiry boundary (nowSec == GRotatedAtUnix + GGraceSec): gen 1 stops working.
	clk.Set((rotAtSec + 120) * 1000)
	assertIdentical404("expired_g1_dev", subG1Dev, rCredRot.Header.Get("ETag"))
	assertIdentical404("expired_g1_user", subG1User, rCredRot.Header.Get("ETag"))
	if stCode, _ := postCBOR(t, client, baseURL+sync.PathGetBundleChallenge, bunG1Dev, chReq); stCode != http.StatusUnauthorized {
		t.Fatalf("bunG1Dev at exact expiry = %d, want 401", stCode)
	}
	// Gen 2 tokens continue working.
	if r, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG2Dev+"?format=links", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("subG2Dev after g1 expiry = %d, want 200", r.StatusCode)
	}
	if stCode, _ := postCBOR(t, client, baseURL+sync.PathGetBundleChallenge, bunG2Dev, chReq); stCode != http.StatusOK {
		t.Fatalf("bunG2Dev after g1 expiry = %d, want 200", stCode)
	}

	// 4. Multi-generation rotation gen 2 -> gen 3 while gen 2 is active:
	// gen 1 stays rejected, gen 2 works during grace, gen 3 works immediately.
	var subG3 [32]byte
	if _, err := rand.Read(subG3[:]); err != nil {
		t.Fatal(err)
	}
	prevG2 := subG2
	rotAt3 := uint64(max(clk.Now()/1000, 0)) //nolint:gosec // clamped non-negative unix seconds
	secG3 := secG2
	secG3.SecretGen = 3
	secG3.SubSecret = subG3
	secG3.PrevSubSecret = &prevG2
	secG3.GRotatedAtUnix = rotAt3
	secG3.GGraceSec = 60
	srv.UpdateSecrets(secG3)

	subG3Dev := mustSubTok(subG3, tn.userID, tn.deviceID)
	allTokens = append(allTokens, subG3Dev)

	assertIdentical404("g1_after_g3_rotation", subG1Dev, rCredRot.Header.Get("ETag"))
	if r, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG2Dev+"?format=links", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("subG2Dev during g3 grace = %d, want 200", r.StatusCode)
	}
	if r, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG3Dev+"?format=links", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("subG3Dev after g3 rotation = %d, want 200", r.StatusCode)
	}

	// 5. Rotating with GGraceSec == 0 immediately invalidates previous generation.
	secG3NoGrace := secG3
	secG3NoGrace.GGraceSec = 0
	srv.UpdateSecrets(secG3NoGrace)
	assertIdentical404("g2_with_zero_grace", subG2Dev, rCredRot.Header.Get("ETag"))
	if r, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+subG3Dev+"?format=links", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("subG3Dev with zero grace = %d, want 200", r.StatusCode)
	}

	// 6. Revoke device: device sub_token returns identical 404; user token
	// with zero remaining active devices must not leak existence via 503.
	b.ingest(t, st, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+1000, nil)
	assertIdentical404("revoked_g3_dev", subG3Dev, rCredRot.Header.Get("ETag"))
	subG3User := mustSubTok(subG3, tn.userID, nil)
	allTokens = append(allTokens, subG3User)
	assertIdentical404("user_all_devices_revoked", subG3User, rCredRot.Header.Get("ETag"))

	// 7. No token value may ever appear in DEBUG-level server logs.
	logs := logBuf.String()
	for _, tok := range allTokens {
		if strings.Contains(logs, tok) {
			t.Fatalf("server log leaked subscription/bundle token %q", tok)
		}
	}
}
