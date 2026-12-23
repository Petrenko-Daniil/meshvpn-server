package authority

import (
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
