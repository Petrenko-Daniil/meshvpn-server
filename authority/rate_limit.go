package authority

import (
	"fmt"
	"net/http"
	"net/netip"

	"meshvpn.local/core/sync"
)

// rateLimitIP groups IPv6 clients by /64 while keeping IPv4 (including
// IPv4-mapped IPv6 addresses) at individual-address granularity.
func rateLimitIP(host string) string {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

// rateLimitSubnet groups IPv4 (including IPv4-mapped IPv6) clients by /24 and
// IPv6 clients by /48 to blunt distributed failed-auth attempts from one
// allocation. Returns "" for non-IP strings so callers do not double-charge
// the same fallback key.
func rateLimitSubnet(host string) string {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 48).Masked().String()
	}
	return netip.PrefixFrom(ip, 24).Masked().String()
}

// allowFailedAuth charges the per-IP and per-subnet buckets for failed or
// unauthenticated attempts. Known authenticated callers must not call this so
// unrelated strangers cannot lock them out.
func (s *Server) allowFailedAuth(ep sync.Endpoint, ipPrefix, subnetPrefix, host string) (bool, int) {
	if s.cfg.RateLimiter == nil {
		return true, 0
	}
	ipKey := rateLimitIP(host)
	if ok, retry := s.cfg.RateLimiter.Allow(ep, sync.CallerAnonymous, ipPrefix+":"+ipKey); !ok {
		return false, retry
	}
	if subnetKey := rateLimitSubnet(host); subnetKey != "" {
		if ok, retry := s.cfg.RateLimiter.Allow(ep, sync.CallerAnonymous, subnetPrefix+":"+subnetKey); !ok {
			return false, retry
		}
	}
	return true, 0
}

func writeRateLimitedCBOR(w http.ResponseWriter, retry int) {
	w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
	writeCBORError(w, &sync.Error{
		Code:       sync.CodeRateLimited,
		HTTPStatus: sync.HTTPStatusTooManyRequests,
		RetryAfter: retry,
	})
}

func hasRequestCredentials(r *http.Request, allowBearer bool) bool {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return true
	}
	return allowBearer && parseBearerToken(r.Header.Get("Authorization")) != ""
}
