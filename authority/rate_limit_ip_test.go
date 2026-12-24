package authority

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"meshvpn.local/core/env"
	"meshvpn.local/core/sync"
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

var _ env.Clock = (*fakeClock)(nil)
