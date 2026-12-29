package authority

import (
	"container/heap"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	gosync "sync"

	"meshvpn.local/core/env"
	"meshvpn.local/core/sync"
)

const preAuthBucketScale = int64(60_000)

type preAuthBucketKey struct {
	ep  sync.Endpoint
	key string
}

type preAuthBucket struct {
	key         preAuthBucketKey
	milliTokens int64
	lastMs      int64
	fullAtMs    int64
	seq         uint64
	heapIdx     int
}

type preAuthBucketHeap []*preAuthBucket

func (h preAuthBucketHeap) Len() int { return len(h) }

func (h preAuthBucketHeap) Less(i, j int) bool {
	if h[i].fullAtMs != h[j].fullAtMs {
		return h[i].fullAtMs < h[j].fullAtMs
	}
	return h[i].seq < h[j].seq
}

func (h preAuthBucketHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx = i
	h[j].heapIdx = j
}

func (h *preAuthBucketHeap) Push(x any) {
	b := x.(*preAuthBucket)
	b.heapIdx = len(*h)
	*h = append(*h, b)
}

func (h *preAuthBucketHeap) Pop() any {
	old := *h
	n := len(old)
	b := old[n-1]
	old[n-1] = nil
	b.heapIdx = -1
	*h = old[:n-1]
	return b
}

// preAuthLimiter is a bounded token-bucket limiter isolated from the
// authenticated core/sync.RateLimiter so distributed unauthenticated floods
// cannot exhaust authenticated rate-limit capacity. When full, it evicts the
// bucket closest to refilling (least penalized) rather than failing closed.
type preAuthLimiter struct {
	mu         gosync.Mutex
	clock      env.Clock
	limits     sync.RateLimits
	maxBuckets int
	hasNow     bool
	lastRaw    int64
	mono       int64
	seq        uint64
	buckets    map[preAuthBucketKey]*preAuthBucket
	fullHeap   preAuthBucketHeap
}

func newPreAuthLimiter(clock env.Clock, limits sync.RateLimits, maxBuckets int) *preAuthLimiter {
	if maxBuckets <= 0 {
		maxBuckets = sync.DefaultMaxRateLimitBuckets
	}
	return &preAuthLimiter{
		clock:      clock,
		limits:     limits,
		maxBuckets: maxBuckets,
		buckets:    make(map[preAuthBucketKey]*preAuthBucket),
	}
}

func (l *preAuthLimiter) ruleFor(ep sync.Endpoint) sync.RateLimitRule {
	switch ep {
	case sync.EndpointGetSubscription:
		return l.limits.GetSubscription
	case sync.EndpointHealth:
		return l.limits.Health
	default:
		return l.limits.GetBundleChallengePreAuth
	}
}

func (l *preAuthLimiter) nowLocked() int64 {
	raw := l.clock.Now()
	if !l.hasNow {
		l.hasNow = true
		l.lastRaw = raw
		l.mono = raw
		return raw
	}
	if raw > l.lastRaw {
		if l.lastRaw < 0 && raw > math.MaxInt64+l.lastRaw {
			l.mono = math.MaxInt64
		} else {
			delta := raw - l.lastRaw
			if l.mono >= 0 && delta >= math.MaxInt64-l.mono {
				l.mono = math.MaxInt64
			} else {
				l.mono += delta
			}
		}
	}
	l.lastRaw = raw
	return l.mono
}

func computePreAuthFullAtMs(milliTokens, maxTokens, rate, lastMs int64) int64 {
	if milliTokens >= maxTokens {
		return lastMs
	}
	deficit := maxTokens - milliTokens
	waitMs := (deficit + rate - 1) / rate
	if lastMs > math.MaxInt64-waitMs {
		return math.MaxInt64
	}
	return lastMs + waitMs
}

func preAuthMsToRetrySec(waitMs int64) int {
	if waitMs <= 1000 {
		return 1
	}
	if waitMs > math.MaxInt64-999 {
		return int(math.MaxInt64 / 1000)
	}
	sec := (waitMs + 999) / 1000
	if sec > math.MaxInt {
		return math.MaxInt
	}
	return int(sec)
}

func (l *preAuthLimiter) evictFullLocked(now int64) {
	for len(l.fullHeap) > 0 && l.fullHeap[0].fullAtMs <= now {
		b := heap.Pop(&l.fullHeap).(*preAuthBucket)
		delete(l.buckets, b.key)
	}
}

func (l *preAuthLimiter) Allow(ep sync.Endpoint, identityKey string) (bool, int) {
	if l == nil || l.clock == nil {
		return true, 0
	}
	rule := l.ruleFor(ep)
	if rule.RatePerMin == 0 || rule.Burst == 0 {
		return true, 0
	}
	rate := int64(rule.RatePerMin)
	maxTokens := int64(rule.Burst) * preAuthBucketScale

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowLocked()

	maxBuckets := l.maxBuckets
	if maxBuckets <= 0 {
		maxBuckets = sync.DefaultMaxRateLimitBuckets
	}

	k := preAuthBucketKey{ep: ep, key: identityKey}
	b, ok := l.buckets[k]
	if !ok {
		l.evictFullLocked(now)
		for len(l.buckets) >= maxBuckets && len(l.fullHeap) > 0 {
			// Evict the bucket closest to refilling (least penalized) so active
			// flooders retain their penalties while new callers are not globally
			// locked out.
			victim := heap.Pop(&l.fullHeap).(*preAuthBucket)
			delete(l.buckets, victim.key)
		}
		l.seq++
		milliTokens := maxTokens - preAuthBucketScale
		b = &preAuthBucket{
			key:         k,
			milliTokens: milliTokens,
			lastMs:      now,
			fullAtMs:    computePreAuthFullAtMs(milliTokens, maxTokens, rate, now),
			seq:         l.seq,
		}
		l.buckets[k] = b
		heap.Push(&l.fullHeap, b)
		return true, 0
	}

	if now > b.lastMs {
		if b.lastMs < 0 && now > math.MaxInt64+b.lastMs {
			b.milliTokens = maxTokens
		} else {
			elapsed := now - b.lastMs
			if elapsed > maxTokens/rate+1 {
				b.milliTokens = maxTokens
			} else {
				b.milliTokens = min(maxTokens, b.milliTokens+elapsed*rate)
			}
		}
		b.lastMs = now
	} else if now < b.lastMs {
		b.lastMs = now
	}

	if b.milliTokens >= preAuthBucketScale {
		b.milliTokens -= preAuthBucketScale
		b.fullAtMs = computePreAuthFullAtMs(b.milliTokens, maxTokens, rate, b.lastMs)
		heap.Fix(&l.fullHeap, b.heapIdx)
		return true, 0
	}

	b.fullAtMs = computePreAuthFullAtMs(b.milliTokens, maxTokens, rate, b.lastMs)
	heap.Fix(&l.fullHeap, b.heapIdx)
	deficit := preAuthBucketScale - b.milliTokens
	waitMs := (deficit + rate - 1) / rate
	return false, preAuthMsToRetrySec(waitMs)
}

func (l *preAuthLimiter) bucketCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// Peek reports whether (ep, identityKey) is currently out of tokens without
// creating or consuming a bucket.
func (l *preAuthLimiter) Peek(ep sync.Endpoint, identityKey string) (allowed bool, retryAfterSec int) {
	if l == nil || l.clock == nil {
		return true, 0
	}
	rule := l.ruleFor(ep)
	if rule.RatePerMin == 0 || rule.Burst == 0 {
		return true, 0
	}
	rate := int64(rule.RatePerMin)
	maxTokens := int64(rule.Burst) * preAuthBucketScale

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowLocked()
	b, ok := l.buckets[preAuthBucketKey{ep: ep, key: identityKey}]
	if !ok {
		return true, 0
	}
	milli := b.milliTokens
	if now > b.lastMs {
		if b.lastMs < 0 && now > math.MaxInt64+b.lastMs {
			milli = maxTokens
		} else {
			elapsed := now - b.lastMs
			if elapsed > maxTokens/rate+1 {
				milli = maxTokens
			} else {
				milli = min(maxTokens, milli+elapsed*rate)
			}
		}
	}
	if milli >= preAuthBucketScale {
		return true, 0
	}
	deficit := preAuthBucketScale - milli
	waitMs := (deficit + rate - 1) / rate
	return false, preAuthMsToRetrySec(waitMs)
}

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

// allowFailedAuth charges the per-IP and per-subnet buckets in the isolated
// pre-auth limiter for failed or unauthenticated attempts. Known authenticated
// callers must not call this so unrelated strangers cannot lock them out.
func (s *Server) allowFailedAuth(ep sync.Endpoint, ipPrefix, subnetPrefix, host string) (bool, int) {
	ipKey := rateLimitIP(host)
	subnetKey := rateLimitSubnet(host)
	if s.failedAuthLimiter != nil {
		if ok, retry := s.failedAuthLimiter.Allow(ep, ipPrefix+":"+ipKey); !ok {
			return false, retry
		}
		if subnetKey != "" {
			if ok, retry := s.failedAuthLimiter.Allow(ep, subnetPrefix+":"+subnetKey); !ok {
				return false, retry
			}
		}
		return true, 0
	}
	if s.cfg.RateLimiter == nil {
		return true, 0
	}
	fallbackEp := ep
	if ep != sync.EndpointGetSubscription && ep != sync.EndpointHealth {
		fallbackEp = sync.EndpointGetBundleChallengePreAuth
	}
	if ok, retry := s.cfg.RateLimiter.Allow(fallbackEp, sync.CallerAnonymous, ipPrefix+":"+ipKey); !ok {
		return false, retry
	}
	if subnetKey != "" {
		if ok, retry := s.cfg.RateLimiter.Allow(fallbackEp, sync.CallerAnonymous, subnetPrefix+":"+subnetKey); !ok {
			return false, retry
		}
	}
	return true, 0
}

// failedAuthDepleted reports whether the IP or subnet failed-auth bucket for
// ep is already exhausted (without consuming a token). Handlers use this to
// reject repeated unknown credentials before incurring snapshot/store lookups
// while still allowing legitimate credentials behind the same NAT/CDN.
func (s *Server) failedAuthDepleted(ep sync.Endpoint, ipPrefix, subnetPrefix, host string) (bool, int) {
	if s.failedAuthLimiter == nil {
		return false, 0
	}
	ipKey := rateLimitIP(host)
	if ok, retry := s.failedAuthLimiter.Peek(ep, ipPrefix+":"+ipKey); !ok {
		return true, retry
	}
	if subnetKey := rateLimitSubnet(host); subnetKey != "" {
		if ok, retry := s.failedAuthLimiter.Peek(ep, subnetPrefix+":"+subnetKey); !ok {
			return true, retry
		}
	}
	return false, 0
}

// allowAnonymousHealth charges the isolated pre-auth limiter for anonymous
// GET /v1/health probes so they cannot pollute the authenticated RateLimiter.
func (s *Server) allowAnonymousHealth(host string) (bool, int) {
	ipKey := rateLimitIP(host)
	if s.failedAuthLimiter != nil {
		return s.failedAuthLimiter.Allow(sync.EndpointHealth, "health-ip:"+ipKey)
	}
	if s.cfg.RateLimiter == nil {
		return true, 0
	}
	return s.cfg.RateLimiter.Allow(sync.EndpointHealth, sync.CallerAnonymous, "ip:"+ipKey)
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
