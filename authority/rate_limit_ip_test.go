package authority

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"meshvpn.local/core/env"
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

var _ env.Clock = (*fakeClock)(nil)
