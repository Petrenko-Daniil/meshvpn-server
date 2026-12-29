package authority

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/keys"
)

func TestRateLimitIPCanonicalizesIPv6AndMappedIPv4(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want string
	}{
		{"IPv6 same /64", "2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:2::/64"},
		{"IPv6 different /64", "2001:db8:1:2::1", "2001:db8:1:3::1", "2001:db8:1:2::/64"},
		{"mapped IPv4", "::ffff:192.0.2.7", "192.0.2.7", "192.0.2.7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rateLimitIP(tt.a); got != tt.want {
				t.Fatalf("rateLimitIP(%q) = %q, want %q", tt.a, got, tt.want)
			}
			if tt.name == "IPv6 same /64" && rateLimitIP(tt.a) != rateLimitIP(tt.b) {
				t.Fatal("addresses in one IPv6 /64 received different limiter keys")
			}
			if tt.name == "IPv6 different /64" && rateLimitIP(tt.a) == rateLimitIP(tt.b) {
				t.Fatal("addresses in different IPv6 /64s shared a limiter key")
			}
			if tt.name == "mapped IPv4" && rateLimitIP(tt.a) != rateLimitIP(tt.b) {
				t.Fatal("mapped IPv4 address did not share its IPv4 limiter key")
			}
		})
	}
}

func TestRateLimitSubnetCanonicalizesIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want string
		same bool
	}{
		{"IPv4 same /24", "192.0.2.1", "192.0.2.254", "192.0.2.0/24", true},
		{"IPv4 different /24", "192.0.2.1", "192.0.3.1", "192.0.2.0/24", false},
		{"mapped IPv4 same /24", "::ffff:192.0.2.7", "192.0.2.99", "192.0.2.0/24", true},
		{"IPv6 same /48 different /64", "2001:db8:1:2::1", "2001:db8:1:ff::9", "2001:db8:1::/48", true},
		{"IPv6 different /48", "2001:db8:1:2::1", "2001:db8:2:2::1", "2001:db8:1::/48", false},
		{"non-IP", "unknown-host", "other-host", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotA := rateLimitSubnet(tt.a)
			gotB := rateLimitSubnet(tt.b)
			if gotA != tt.want {
				t.Fatalf("rateLimitSubnet(%q) = %q, want %q", tt.a, gotA, tt.want)
			}
			if tt.want == "" {
				return
			}
			if tt.same && gotA != gotB {
				t.Fatalf("expected same subnet key for %q and %q, got %q and %q", tt.a, tt.b, gotA, gotB)
			}
			if !tt.same && gotA == gotB {
				t.Fatalf("expected different subnet keys for %q and %q, both %q", tt.a, tt.b, gotA)
			}
		})
	}
}

func TestRejectSubscriptionAppliesSubnetLimit(t *testing.T) {
	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	clk := &fakeClock{}
	clk.Advance(time.Second)
	rl := sync.NewRateLimiter(clk, limits)
	s := &Server{cfg: ServerConfig{RateLimiter: rl}}

	call := func(remote string) int {
		r := httptest.NewRequest(http.MethodGet, "https://authority/v1/sub", nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		s.rejectSubscription(w, r, http.StatusNotFound, "not found")
		return w.Code
	}

	// Distributed failures across distinct IPs in one IPv4 /24 share the subnet budget.
	if got := call("192.0.2.1:1000"); got != http.StatusNotFound {
		t.Fatalf("1st /24 failure = %d, want 404", got)
	}
	if got := call("192.0.2.2:1000"); got != http.StatusNotFound {
		t.Fatalf("2nd /24 failure = %d, want 404", got)
	}
	if got := call("192.0.2.3:1000"); got != http.StatusTooManyRequests {
		t.Fatalf("3rd /24 failure = %d, want 429", got)
	}
	// An unrelated /24 is unaffected.
	if got := call("198.51.100.1:1000"); got != http.StatusNotFound {
		t.Fatalf("unrelated /24 failure = %d, want 404", got)
	}
	// Distinct IPv6 /64s in one /48 share the subnet budget.
	if got := call("[2001:db8:1:1::1]:1000"); got != http.StatusNotFound {
		t.Fatalf("1st /48 failure = %d, want 404", got)
	}
	if got := call("[2001:db8:1:2::1]:1000"); got != http.StatusNotFound {
		t.Fatalf("2nd /48 failure = %d, want 404", got)
	}
	if got := call("[2001:db8:1:3::1]:1000"); got != http.StatusTooManyRequests {
		t.Fatalf("3rd /48 failure = %d, want 429", got)
	}
}

func TestAuthenticateRequestCanonicalizesAnonymousIP(t *testing.T) {
	s := &Server{}
	req1 := httptest.NewRequest(http.MethodGet, "https://authority/v1/health", nil)
	req1.RemoteAddr = "[2001:db8:1:2::1]:1234"
	c1, err := s.authenticateRequest(req1, false)
	if err != nil {
		t.Fatalf("authenticateRequest(req1) err = %v", err)
	}
	req2 := httptest.NewRequest(http.MethodGet, "https://authority/v1/health", nil)
	req2.RemoteAddr = "[2001:db8:1:2:ffff::9]:5678"
	c2, err := s.authenticateRequest(req2, false)
	if err != nil {
		t.Fatalf("authenticateRequest(req2) err = %v", err)
	}
	if c1.ID != "ip:2001:db8:1:2::/64" || c1.ID != c2.ID {
		t.Fatalf("anonymous IPv6 caller IDs = %q, %q; want both ip:2001:db8:1:2::/64", c1.ID, c2.ID)
	}

	req3 := httptest.NewRequest(http.MethodGet, "https://authority/v1/health", nil)
	req3.RemoteAddr = "[::ffff:192.0.2.7]:1234"
	c3, err := s.authenticateRequest(req3, false)
	if err != nil {
		t.Fatalf("authenticateRequest(req3) err = %v", err)
	}
	if c3.ID != "ip:192.0.2.7" {
		t.Fatalf("anonymous mapped IPv4 caller ID = %q, want ip:192.0.2.7", c3.ID)
	}
}

func TestGetBundleHandlerAppliesPreAuthIPv6Limit(t *testing.T) {
	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 1}
	clk := &fakeClock{}
	clk.Advance(time.Second)
	rl := sync.NewRateLimiter(clk, limits)
	if ok, _ := rl.Allow(sync.EndpointGetBundleChallengePreAuth, sync.CallerAnonymous, "bundle-ip:"+rateLimitIP("2001:db8:1:2::1")); !ok {
		t.Fatal("initial pre-auth request was unexpectedly limited")
	}
	s := &Server{cfg: ServerConfig{RateLimiter: rl}}
	r := httptest.NewRequest("GET", "http://authority/v1/bundle", nil)
	r.RemoteAddr = "[2001:db8:1:2:ffff::9]:4567"
	w := httptest.NewRecorder()
	s.handleGetBundle(w, r)
	if w.Code != 429 {
		t.Fatalf("status = %d, want 429", w.Code)
	}
}

func TestKnownClientsExemptFromFailedAuthIPAndSubnetLimits(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	limits.GetBundleChallenge = sync.RateLimitRule{RatePerMin: 600, Burst: 10}
	limits.GetBundle = sync.RateLimitRule{RatePerMin: 600, Burst: 10}
	limits.SyncDigest = sync.RateLimitRule{RatePerMin: 600, Burst: 10}
	rl := sync.NewRateLimiter(clk, limits)

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             st,
		Clock:             clk,
		Rand:              realRand{},
		RateLimiter:       rl,
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, devTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 24))
	chBody, _ := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		DeviceID:  tn.deviceID,
	}).Encode()

	callChallenge := func(remote, tok string) int {
		r := httptest.NewRequest(http.MethodPost, "https://authority/v1/bundle/challenge", bytes.NewReader(chBody))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/cbor")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		srv.handleGetBundleChallenge(w, r)
		return w.Code
	}

	// Distributed invalid challenge requests across one /24 exhaust the subnet bucket.
	if got := callChallenge("192.0.2.10:1111", bogusTok); got != http.StatusUnauthorized {
		t.Fatalf("1st bogus challenge = %d, want 401", got)
	}
	if got := callChallenge("192.0.2.11:1111", bogusTok); got != http.StatusUnauthorized {
		t.Fatalf("2nd bogus challenge = %d, want 401", got)
	}
	if got := callChallenge("192.0.2.12:1111", bogusTok); got != http.StatusTooManyRequests {
		t.Fatalf("3rd bogus challenge in /24 = %d, want 429", got)
	}
	// A known valid device on the same exhausted IP/subnet still succeeds.
	if got := callChallenge("192.0.2.10:2222", devTok); got != http.StatusOK {
		t.Fatalf("known device challenge behind exhausted IP/subnet = %d, want 200", got)
	}

	// Unknown client certs across one IPv6 /48 exhaust GetBundle's subnet bucket.
	parseLeaf := func(cert tls.Certificate) *x509.Certificate {
		t.Helper()
		leaf, perr := x509.ParseCertificate(cert.Certificate[0])
		if perr != nil {
			t.Fatal(perr)
		}
		return leaf
	}
	unknownCert, err := keys.Ed25519LeafCert(makeKey(t, 0x77), realRand{}, time.UnixMilli(clk.Now()))
	if err != nil {
		t.Fatal(err)
	}
	adminCert, err := keys.Ed25519LeafCert(tn.admin, realRand{}, time.UnixMilli(clk.Now()))
	if err != nil {
		t.Fatal(err)
	}
	unknownLeaf := parseLeaf(unknownCert)
	adminLeaf := parseLeaf(adminCert)

	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	callBundle := func(remote string, leaf *x509.Certificate) int {
		r := httptest.NewRequest(http.MethodPost, "https://authority/v1/bundle", bytes.NewReader(gbBody))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/cbor")
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		w := httptest.NewRecorder()
		srv.handleGetBundle(w, r)
		return w.Code
	}
	if got := callBundle("[2001:db8:1:1::1]:1111", unknownLeaf); got != http.StatusUnauthorized {
		t.Fatalf("1st unknown-cert GetBundle = %d, want 401", got)
	}
	if got := callBundle("[2001:db8:1:2::1]:1111", unknownLeaf); got != http.StatusUnauthorized {
		t.Fatalf("2nd unknown-cert GetBundle = %d, want 401", got)
	}
	if got := callBundle("[2001:db8:1:3::1]:1111", unknownLeaf); got != http.StatusTooManyRequests {
		t.Fatalf("3rd unknown-cert GetBundle in /48 = %d, want 429", got)
	}
	// Known admin mTLS cert on the same exhausted IPv6 /48 still succeeds.
	if got := callBundle("[2001:db8:1:1::1]:2222", adminLeaf); got != http.StatusOK {
		t.Fatalf("known admin GetBundle behind exhausted /48 = %d, want 200", got)
	}

	// Distributed unauthenticated SyncDigest failures exhaust admin subnet bucket;
	// a valid admin cert on the same exhausted IP/subnet is not blocked.
	sdBody, _ := (&sync.SyncDigestRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Mode:      sync.DigestSummary,
	}).Encode()
	callSyncDigest := func(remote string, leaf *x509.Certificate) int {
		r := httptest.NewRequest(http.MethodPost, "https://authority/v1/sync/digest", bytes.NewReader(sdBody))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/cbor")
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		w := httptest.NewRecorder()
		srv.handleSyncDigest(w, r)
		return w.Code
	}
	if got := callSyncDigest("198.51.100.10:1111", unknownLeaf); got != http.StatusUnauthorized {
		t.Fatalf("1st unknown-cert SyncDigest = %d, want 401", got)
	}
	if got := callSyncDigest("198.51.100.11:1111", unknownLeaf); got != http.StatusUnauthorized {
		t.Fatalf("2nd unknown-cert SyncDigest = %d, want 401", got)
	}
	if got := callSyncDigest("198.51.100.12:1111", unknownLeaf); got != http.StatusTooManyRequests {
		t.Fatalf("3rd unknown-cert SyncDigest in /24 = %d, want 429", got)
	}
	if got := callSyncDigest("198.51.100.10:2222", adminLeaf); got != http.StatusOK {
		t.Fatalf("known admin SyncDigest behind exhausted /24 = %d, want 200", got)
	}

	// SubmitOp shares the same admin failed-auth subnet budget; unknown callers
	// hit 429 while the known admin is not blocked by strangers' failed attempts.
	subBody, _ := (&sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Op:        tn.initialOps[0],
	}).Encode()
	callSubmitOp := func(remote string, leaf *x509.Certificate) int {
		r := httptest.NewRequest(http.MethodPost, "https://authority/v1/ops", bytes.NewReader(subBody))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/cbor")
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		w := httptest.NewRecorder()
		srv.handleSubmitOp(w, r)
		return w.Code
	}
	if got := callSubmitOp("198.51.100.13:1111", unknownLeaf); got != http.StatusTooManyRequests {
		t.Fatalf("unknown-cert SubmitOp in exhausted /24 = %d, want 429", got)
	}
	if got := callSubmitOp("198.51.100.10:3333", adminLeaf); got != http.StatusOK {
		t.Fatalf("known admin SubmitOp behind exhausted /24 = %d, want 200", got)
	}
}

type countingOpsDigestStore struct {
	sync.Store
	opsDigestCalls atomic.Int64
}

func (s *countingOpsDigestStore) OpsDigest() (crypto.Hash, error) {
	s.opsDigestCalls.Add(1)
	return s.Store.OpsDigest()
}

func mustParseLeafCert(t *testing.T, priv crypto.PrivateKey, nowMs int64) *x509.Certificate {
	t.Helper()
	cert, err := keys.Ed25519LeafCert(priv, realRand{}, time.UnixMilli(nowMs))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestSingleNATBurstAndNoisyNeighborExemptsDevicesAndNodes(t *testing.T) {
	t.Parallel()
	const numDevices = 1000
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	// Add 999 more active devices under tn.userID (total 1,000 distinct devices).
	adminPub := tn.admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	prev := lastOpHash(t, tn)
	nowMs := clk.Now()

	type testDev struct {
		id    []byte
		boxSK crypto.BoxPrivateKey
		tok   string
	}
	devs := make([]testDev, numDevices)
	_, tok0, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	devs[0] = testDev{id: tn.deviceID, boxSK: tn.deviceBoxSK, tok: tok0}

	for i := 1; i < numDevices; i++ {
		id := []byte(fmt.Sprintf("dev-%d", i+1))
		var boxSK crypto.BoxPrivateKey
		boxSK[0] = byte(i)
		boxSK[1] = byte(i >> 8)
		boxSK[2] = 0x5a
		boxPK := boxSK.Public()
		fields := map[uint64]any{
			oplog.DeviceUser:    tn.userID,
			oplog.DeviceBoxKey:  boxPK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(i),
			oplog.DeviceSlotGen: uint64(0),
		}
		enc := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			enc[k] = b
		}
		seq := uint64(5 + i)
		op := &oplog.Op{
			Version:      1,
			Network:      tn.netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    tn.head[:],
			Time:         hlc.New(nowMs+int64(seq), 0).Uint64(),
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: id},
				Action: oplog.ActionPut,
				Fields: enc,
			},
		}
		if err := op.Sign(tn.admin); err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		prev = h[:]
		if _, err := st.IngestOp(tn.netID, raw); err != nil {
			t.Fatalf("IngestOp device %d: %v", i, err)
		}
		_, tok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, id)
		if err != nil {
			t.Fatal(err)
		}
		devs[i] = testDev{id: id, boxSK: boxSK, tok: tok}
	}

	// Use unmodified DefaultRateLimits() (GetBundleChallengePreAuth: 120/min, Burst: 30).
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
		Clock:         clk,
		Rand:          realRand{},
		RateLimiter:   sync.NewRateLimiter(clk, sync.DefaultRateLimits()),
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	const natIP = "192.0.2.55:4444"
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 24))
	postChallenge := func(tok string, devID []byte) *httptest.ResponseRecorder {
		body, err := (&sync.GetBundleChallengeRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: tn.netID[:],
			DeviceID:  devID,
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(body))
		r.RemoteAddr = natIP
		r.Header.Set("Content-Type", "application/cbor")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		srv.handleGetBundleChallenge(w, r)
		return w
	}
	postBundle := func(tok string, leaf *x509.Certificate, req *sync.GetBundleRequest) *httptest.ResponseRecorder {
		body, err := req.Encode()
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(body))
		r.RemoteAddr = natIP
		r.Header.Set("Content-Type", "application/cbor")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		w := httptest.NewRecorder()
		srv.handleGetBundle(w, r)
		return w
	}

	// Exhaust both failed-auth buckets with an anonymous noisy neighbor.
	var chSaw429, gbSaw429 bool
	for range 40 {
		w := postChallenge(bogusTok, devs[0].id)
		if w.Code == http.StatusTooManyRequests {
			chSaw429 = true
			if w.Header().Get("Retry-After") == "" {
				t.Fatal("challenge 429 missing Retry-After")
			}
		} else if w.Code != http.StatusUnauthorized {
			t.Fatalf("noisy challenge status = %d, want 401 or 429", w.Code)
		}
		w2 := postBundle(bogusTok, nil, &sync.GetBundleRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: tn.netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: devs[0].id},
		})
		if w2.Code == http.StatusTooManyRequests {
			gbSaw429 = true
			if w2.Header().Get("Retry-After") == "" {
				t.Fatal("bundle 429 missing Retry-After")
			}
		} else if w2.Code != http.StatusUnauthorized {
			t.Fatalf("noisy bundle status = %d, want 401 or 429", w2.Code)
		}
	}
	if !chSaw429 || !gbSaw429 {
		t.Fatalf("expected noisy neighbor to hit 429 (ch=%v, gb=%v)", chSaw429, gbSaw429)
	}
	if got := srv.PopStore().Len(); got != 0 {
		t.Fatalf("noisy neighbor grew PopStore to %d", got)
	}

	// All 1,000 distinct authenticated devices succeed behind the exhausted NAT IP.
	for i, d := range devs {
		cw := postChallenge(d.tok, d.id)
		if cw.Code != http.StatusOK {
			t.Fatalf("device %d challenge status = %d behind exhausted NAT IP, want 200", i, cw.Code)
		}
		chResp, err := sync.DecodeGetBundleChallengeResponse(cw.Body.Bytes())
		if err != nil {
			t.Fatalf("device %d decode challenge: %v", i, err)
		}
		binding := pop.RequestBinding{
			NetworkID:    tn.netID[:],
			AudienceKind: sync.AudienceDevice,
			AudienceID:   d.id,
		}
		proof, err := pop.BuildProof(d.boxSK[:], chResp.Box, chResp.ChallengeID, chResp.ExpiresAt, binding)
		if err != nil {
			t.Fatalf("device %d build proof: %v", i, err)
		}
		gw := postBundle(d.tok, nil, &sync.GetBundleRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: tn.netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: d.id},
			Pop:       &sync.BundlePop{ChallengeID: chResp.ChallengeID, Proof: proof[:]},
		})
		if gw.Code != http.StatusOK {
			t.Fatalf("device %d GetBundle status = %d behind exhausted NAT IP, want 200", i, gw.Code)
		}
	}

	// mTLS node GetBundle succeeds behind the same exhausted NAT IP.
	nodeLeaf := mustParseLeafCert(t, tn.nodeSign, nowMs)
	nw := postBundle("", nodeLeaf, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	})
	if nw.Code != http.StatusOK {
		t.Fatalf("mTLS node GetBundle status = %d behind exhausted NAT IP, want 200", nw.Code)
	}

	// Unauthenticated probes from the same NAT IP remain rate limited.
	if got := postChallenge(bogusTok, devs[0].id).Code; got != http.StatusTooManyRequests {
		t.Fatalf("post-burst bogus challenge = %d, want 429", got)
	}
	if got := postBundle(bogusTok, nil, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: devs[0].id},
	}).Code; got != http.StatusTooManyRequests {
		t.Fatalf("post-burst bogus GetBundle = %d, want 429", got)
	}

	// Per-device limit remains enforced (Burst=5 on GetBundleChallenge; dev 0 already used 1).
	for i := range 4 {
		if got := postChallenge(devs[0].tok, devs[0].id).Code; got != http.StatusOK {
			t.Fatalf("device 0 challenge %d = %d, want 200", i+2, got)
		}
	}
	if got := postChallenge(devs[0].tok, devs[0].id).Code; got != http.StatusTooManyRequests {
		t.Fatalf("device 0 6th challenge = %d, want 429", got)
	}
	// Device 1 is unaffected by device 0's per-device limit.
	if got := postChallenge(devs[1].tok, devs[1].id).Code; got != http.StatusOK {
		t.Fatalf("device 1 challenge = %d, want 200", got)
	}
}

func TestUnknownBundleCredentialsDoNotGrowRateLimiterOrPopStore(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	cs := &countingOpsDigestStore{Store: loadStore(t, tn, true)}

	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	rl := sync.NewRateLimiter(clk, limits)

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             cs,
		Clock:             clk,
		Rand:              realRand{},
		RateLimiter:       rl,
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	bucketCount := func() int {
		v := reflect.ValueOf(rl).Elem().FieldByName("buckets")
		if !v.IsValid() || v.Kind() != reflect.Map {
			t.Fatal("expected RateLimiter.buckets map")
		}
		return v.Len()
	}

	const remote = "192.0.2.77:5555"
	chBody, _ := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		DeviceID:  tn.deviceID,
	}).Encode()
	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	}).Encode()

	callChallenge := func(tok string) int {
		r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/cbor")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		srv.handleGetBundleChallenge(w, r)
		return w.Code
	}
	callBundle := func(tok string, leaf *x509.Certificate) int {
		r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/cbor")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		w := httptest.NewRecorder()
		srv.handleGetBundle(w, r)
		return w.Code
	}

	// Wrong-length tokens must be rejected before calling s.snapshot() (OpsDigest).
	opsCallsBefore := cs.opsDigestCalls.Load()
	for _, bad := range []string{"short", strings.Repeat("a", 64)} {
		if got := callChallenge(bad); got != http.StatusUnauthorized {
			t.Fatalf("wrong-len challenge token %q = %d, want 401", bad, got)
		}
		if got := callBundle(bad, nil); got != http.StatusUnauthorized {
			t.Fatalf("wrong-len bundle token %q = %d, want 401", bad, got)
		}
	}
	if got := cs.opsDigestCalls.Load(); got != opsCallsBefore {
		t.Fatalf("wrong-length bearer tokens invoked OpsDigest %d times, want 0", got-opsCallsBefore)
	}
	baseBuckets := bucketCount() // ip + subnet + bundle-ip + bundle-subnet

	// Flood 50 distinct unknown 32-char tokens and unknown mTLS certs.
	for i := range 50 {
		tok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 24))
		if got := callChallenge(tok); got != http.StatusUnauthorized {
			t.Fatalf("unknown challenge token %d = %d, want 401", i, got)
		}
		if got := callBundle(tok, nil); got != http.StatusUnauthorized {
			t.Fatalf("unknown bundle token %d = %d, want 401", i, got)
		}
		leaf := mustParseLeafCert(t, makeKey(t, byte(0x80+i)), clk.Now())
		if got := callBundle("", leaf); got != http.StatusUnauthorized {
			t.Fatalf("unknown cert bundle %d = %d, want 401", i, got)
		}
	}
	if got := bucketCount(); got != baseBuckets {
		t.Fatalf("unknown credentials grew RateLimiter buckets from %d to %d", baseBuckets, got)
	}
	if got := srv.PopStore().Len(); got != 0 {
		t.Fatalf("unknown credentials grew PopStore to %d, want 0", got)
	}

	// Empty store rejects wrong-length tokens with 401 (never 503).
	emptySrv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         sync.NewMemStore(),
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{sync.PathGetBundleChallenge, sync.PathGetBundle} {
		r := httptest.NewRequest(http.MethodPost, "https://authority"+path, bytes.NewReader([]byte{0xa0}))
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", "application/cbor")
		r.Header.Set("Authorization", "Bearer short")
		w := httptest.NewRecorder()
		emptySrv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("empty-store short token on %s = %d, want 401", path, w.Code)
		}
	}

	// Valid device token still succeeds and adds exactly one per-device bucket.
	_, devTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if got := callChallenge(devTok); got != http.StatusOK {
		t.Fatalf("valid device challenge = %d, want 200", got)
	}
	if got := bucketCount(); got != baseBuckets+1 {
		t.Fatalf("bucket count after valid device challenge = %d, want %d", got, baseBuckets+1)
	}
}

func TestExhaustedFailedAuthDoesNotAffectSecretPathProbing(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{testAPIPath},
		SubPaths:      []string{testSubPath},
		Store:         loadStore(t, tn, true),
		Clock:         clk,
		Rand:          realRand{},
		RateLimiter:   sync.NewRateLimiter(clk, sync.DefaultRateLimits()),
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	const remote = "192.0.2.88:6666"
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xaa}, 24))
	chBody, _ := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		DeviceID:  tn.deviceID,
	}).Encode()
	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()

	// Exhaust failed-auth buckets inside the secret API path.
	var ch429, gb429 bool
	for range 40 {
		rc := httptest.NewRequest(http.MethodPost, testAPIPath+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
		rc.RemoteAddr = remote
		rc.Header.Set("Content-Type", "application/cbor")
		rc.Header.Set("Authorization", "Bearer "+bogusTok)
		wc := httptest.NewRecorder()
		h.ServeHTTP(wc, rc)
		if wc.Code == http.StatusTooManyRequests {
			ch429 = true
		}

		rb := httptest.NewRequest(http.MethodPost, testAPIPath+sync.PathGetBundle, bytes.NewReader(gbBody))
		rb.RemoteAddr = remote
		rb.Header.Set("Content-Type", "application/cbor")
		rb.Header.Set("Authorization", "Bearer "+bogusTok)
		wb := httptest.NewRecorder()
		h.ServeHTTP(wb, rb)
		if wb.Code == http.StatusTooManyRequests {
			gb429 = true
		}
	}
	if !ch429 || !gb429 {
		t.Fatalf("expected exhausted API failed-auth buckets (ch429=%v, gb429=%v)", ch429, gb429)
	}

	// Requests outside the secret base path stay identical to /ordinary-miss.
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		doProbe := func(p string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, p, bytes.NewReader([]byte{0xa0}))
			req.RemoteAddr = remote
			req.Header.Set("Content-Type", "application/cbor")
			req.Header.Set("Authorization", "Bearer "+bogusTok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}
		ref := doProbe("/ordinary-miss")
		if ref.Code != http.StatusNotFound || ref.Header().Get("Retry-After") != "" {
			t.Fatalf("%s /ordinary-miss = (%d, Retry-After=%q), want (404, \"\")", method, ref.Code, ref.Header().Get("Retry-After"))
		}
		for _, p := range []string{sync.PathGetBundleChallenge, sync.PathGetBundle, sync.PathGetSubscription} {
			got := doProbe(p)
			if got.Code != ref.Code || !reflect.DeepEqual(cloneProbeHeaders(got.Header()), cloneProbeHeaders(ref.Header())) || !bytes.Equal(got.Body.Bytes(), ref.Body.Bytes()) {
				t.Fatalf("%s %s differed from /ordinary-miss after rate-limit exhaustion: got (%d, %v, %q), want (%d, %v, %q)",
					method, p, got.Code, got.Header(), got.Body.String(), ref.Code, ref.Header(), ref.Body.String())
			}
		}
	}

	// Authenticated device and mTLS node inside the secret API path still succeed.
	_, devTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	rc := httptest.NewRequest(http.MethodPost, testAPIPath+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
	rc.RemoteAddr = remote
	rc.Header.Set("Content-Type", "application/cbor")
	rc.Header.Set("Authorization", "Bearer "+devTok)
	wc := httptest.NewRecorder()
	h.ServeHTTP(wc, rc)
	if wc.Code != http.StatusOK {
		t.Fatalf("authenticated device challenge inside secret path = %d, want 200", wc.Code)
	}

	rb := httptest.NewRequest(http.MethodPost, testAPIPath+sync.PathGetBundle, bytes.NewReader(gbBody))
	rb.RemoteAddr = remote
	rb.Header.Set("Content-Type", "application/cbor")
	rb.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{mustParseLeafCert(t, tn.nodeSign, clk.Now())}}
	wb := httptest.NewRecorder()
	h.ServeHTTP(wb, rb)
	if wb.Code != http.StatusOK {
		t.Fatalf("authenticated mTLS node GetBundle inside secret path = %d, want 200", wb.Code)
	}
}

func TestPreAuthFloodIsolatedFromAuthenticatedRateLimiter(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)
	rl := sync.NewRateLimiter(clk, sync.DefaultRateLimits())

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
		Clock:         clk,
		Rand:          realRand{},
		RateLimiter:   rl,
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	bucketCount := func() int {
		v := reflect.ValueOf(rl).Elem().FieldByName("buckets")
		if !v.IsValid() || v.Kind() != reflect.Map {
			t.Fatal("expected RateLimiter.buckets map")
		}
		return v.Len()
	}

	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xbb}, 24))
	chBody, _ := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		DeviceID:  tn.deviceID,
	}).Encode()
	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	subOpBody, _ := (&sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Op:        tn.initialOps[0],
	}).Encode()

	// Flood 100 distinct IPs across all unauthenticated / failed-auth paths.
	for i := range 100 {
		remote := fmt.Sprintf("198.51.%d.%d:4000", (i/200)+1, (i%200)+1)

		r1 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
		r1.RemoteAddr = remote
		r1.Header.Set("Content-Type", "application/cbor")
		r1.Header.Set("Authorization", "Bearer "+bogusTok)
		srv.handleGetBundleChallenge(httptest.NewRecorder(), r1)

		r2 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
		r2.RemoteAddr = remote
		r2.Header.Set("Content-Type", "application/cbor")
		r2.Header.Set("Authorization", "Bearer "+bogusTok)
		srv.handleGetBundle(httptest.NewRecorder(), r2)

		r3 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathSubmitOp, bytes.NewReader(subOpBody))
		r3.RemoteAddr = remote
		r3.Header.Set("Content-Type", "application/cbor")
		srv.handleSubmitOp(httptest.NewRecorder(), r3)

		r4 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+bogusTok, nil)
		r4.RemoteAddr = remote
		srv.handleGetSubscription(httptest.NewRecorder(), r4)

		r5 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathHealth, nil)
		r5.RemoteAddr = remote
		srv.handleHealth(httptest.NewRecorder(), r5)
	}

	// Authenticated RateLimiter must not have been polluted by any pre-auth or
	// anonymous buckets.
	if got := bucketCount(); got != 0 {
		t.Fatalf("unauthenticated flood polluted authenticated RateLimiter with %d buckets, want 0", got)
	}

	// Authenticated callers still succeed cleanly.
	nodeLeaf := mustParseLeafCert(t, tn.nodeSign, clk.Now())
	rb := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
	rb.RemoteAddr = "192.0.2.99:5555"
	rb.Header.Set("Content-Type", "application/cbor")
	rb.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{nodeLeaf}}
	wb := httptest.NewRecorder()
	srv.handleGetBundle(wb, rb)
	if wb.Code != http.StatusOK {
		t.Fatalf("authenticated node GetBundle after pre-auth flood = %d, want 200", wb.Code)
	}

	// Verify bounded capacity with eviction of least-penalized buckets:
	// an actively hammering IP stays rate-limited even after 64 other IPs
	// churn through a 16-bucket preAuthLimiter, and new IPs are not globally locked out.
	lim := sync.DefaultRateLimits()
	lim.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	pal := newPreAuthLimiter(clk, lim, 16)
	for range 2 {
		if ok, _ := pal.Allow(sync.EndpointGetBundle, "bundle-ip:192.0.2.1"); !ok {
			t.Fatal("initial hammer call unexpectedly rejected")
		}
	}
	if ok, _ := pal.Allow(sync.EndpointGetBundle, "bundle-ip:192.0.2.1"); ok {
		t.Fatal("exhausted hammer IP unexpectedly allowed")
	}
	for i := range 64 {
		key := fmt.Sprintf("bundle-ip:198.51.100.%d", i+1)
		if ok, _ := pal.Allow(sync.EndpointGetBundle, key); !ok {
			t.Fatalf("new IP %s globally denied when preAuthLimiter full", key)
		}
	}
	if got := pal.bucketCount(); got > 16 {
		t.Fatalf("preAuthLimiter bucket count = %d, want <= 16", got)
	}
	if ok, _ := pal.Allow(sync.EndpointGetBundle, "bundle-ip:192.0.2.1"); ok {
		t.Fatal("actively depleted attacker IP was evicted by 1-shot IPs")
	}

	// Separate endpoint buckets: exhausting GetBundle failed-auth on an IP/subnet
	// does not exhaust SubmitOp failed-auth on the same IP/subnet.
	if ok, _ := pal.Allow(sync.EndpointSubmitOp, "admin-ip:192.0.2.1"); !ok {
		t.Fatal("SubmitOp failed-auth bucket was affected by GetBundle bucket exhaustion")
	}
}

var _ env.Clock = (*fakeClock)(nil)
