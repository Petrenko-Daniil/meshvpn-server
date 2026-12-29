package fetch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	// IPv4 special-purpose prefixes (RFC 6890 / IANA IPv4 Special-Purpose Registry).
	// Documentation prefixes (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are
	// intentionally not blocked here to match repository test/example conventions.
	prefixThisNetwork   = netip.MustParsePrefix("0.0.0.0/8")      // RFC 1122 "this host on this network"
	prefixCGNAT         = netip.MustParsePrefix("100.64.0.0/10")  // RFC 6598 Shared Address Space
	prefixIETFProtoV4   = netip.MustParsePrefix("192.0.0.0/24")   // RFC 6890 IETF Protocol Assignments
	prefix6to4AnycastV4 = netip.MustParsePrefix("192.88.99.0/24") // RFC 7526 Deprecated 6to4 Relay Anycast
	prefixBenchmarkV4   = netip.MustParsePrefix("198.18.0.0/15")  // RFC 2544 Benchmarking (also Fake-IP)
	prefixReservedV4    = netip.MustParsePrefix("240.0.0.0/4")    // RFC 1112 Reserved for future use
	prefixBroadcast     = netip.MustParsePrefix("255.255.255.255/32")

	// IPv6 special-purpose prefixes (RFC 6890 / IANA IPv6 Special-Purpose Registry).
	// Documentation prefixes (2001:db8::/32, 3fff::/20) are intentionally not
	// blocked here to match repository test/example conventions.
	prefixIPv4CompatV6     = netip.MustParsePrefix("::/96")           // RFC 4291 deprecated IPv4-compatible IPv6
	prefixIPv4TranslatedV6 = netip.MustParsePrefix("::ffff:0:0:0/96") // RFC 2765 IPv4-translated
	prefixNAT64WellKnown   = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052 NAT64 well-known prefix
	prefixNAT64LocalUse    = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215 Local-use NAT64
	prefixDiscardV6        = netip.MustParsePrefix("100::/64")        // RFC 6666 Discard-Only
	prefixDummyV6          = netip.MustParsePrefix("100:0:0:1::/64")  // RFC 9780 Dummy IPv6 Prefix
	prefixIETFProtoV6      = netip.MustParsePrefix("2001::/23")       // RFC 2928 IETF Protocol Assignments (Teredo, benchmarking, ORCHID)
	prefixTeredoV6         = netip.MustParsePrefix("2001::/32")       // RFC 4380 Teredo (for embedded IPv4 checks)
	prefix6to4V6           = netip.MustParsePrefix("2002::/16")       // RFC 3056 / RFC 7526 deprecated 6to4
	prefixSRv6SID          = netip.MustParsePrefix("5f00::/16")       // RFC 9602 SRv6 SIDs
	prefixSiteLocalV6      = netip.MustParsePrefix("fec0::/10")       // RFC 3879 deprecated site-local
)

// SpecialPurposePrefixes returns a copy of the canonical special-purpose IPv4
// and IPv6 prefixes that must never be dialed on behalf of a user or fetch
// target, even when private egress is enabled. Documentation prefixes
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20)
// are intentionally excluded to match repository test/example conventions.
// IPv4-mapped IPv6 (::ffff:0:0/96) is omitted here because CheckAddr unmaps it;
// callers matching raw addresses (such as route rules) should add it.
func SpecialPurposePrefixes() []netip.Prefix {
	return []netip.Prefix{
		prefixThisNetwork, // 0.0.0.0/8
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		prefixIETFProtoV4,   // 192.0.0.0/24
		prefix6to4AnycastV4, // 192.88.99.0/24
		prefixBenchmarkV4,   // 198.18.0.0/15
		netip.MustParsePrefix("224.0.0.0/4"),
		prefixReservedV4,       // 240.0.0.0/4 (includes 255.255.255.255/32)
		prefixIPv4CompatV6,     // ::/96 (includes ::/128 and ::1/128)
		prefixIPv4TranslatedV6, // ::ffff:0:0:0/96
		prefixNAT64WellKnown,   // 64:ff9b::/96
		prefixNAT64LocalUse,    // 64:ff9b:1::/48
		prefixDiscardV6,        // 100::/64
		prefixDummyV6,          // 100:0:0:1::/64
		prefixIETFProtoV6,      // 2001::/23 (includes Teredo, benchmarking, ORCHID)
		prefix6to4V6,           // 2002::/16
		prefixSRv6SID,          // 5f00::/16
		netip.MustParsePrefix("fe80::/10"),
		prefixSiteLocalV6, // fec0::/10
		netip.MustParsePrefix("ff00::/8"),
	}
}

// PrivatePrefixes returns a copy of the canonical private/shared address
// prefixes (RFC 1918, RFC 6598 CGNAT, and IPv6 ULA).
func PrivatePrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		prefixCGNAT, // 100.64.0.0/10
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
}

// CheckAddr validates whether addr is allowed under the SSRF policy.
//
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped before
// checking. ForbiddenPrefixes are always enforced, even when allowPrivate is
// true, including against IPv4 addresses embedded in NAT64 (64:ff9b::/96),
// 6to4 (2002::/16), IPv4-compatible (::/96, excluding :: and ::1),
// IPv4-translated (::ffff:0:0:0/96), and Teredo (2001::/32) encodings.
//
// When allowPrivate is false, loopback, RFC 1918 private, IPv6 ULA,
// link-local, site-local (fec0::/10), CGNAT (100.64.0.0/10), NAT64
// (64:ff9b::/96, 64:ff9b:1::/48), 6to4 (2002::/16), IPv4-compatible/translated
// IPv6, benchmarking (198.18.0.0/15), IETF protocol assignments
// (192.0.0.0/24, 2001::/23), deprecated 6to4 relay anycast (192.88.99.0/24),
// discard-only (100::/64), SRv6 SIDs (5f00::/16), multicast, unspecified,
// 0.0.0.0/8, broadcast, and reserved IPv4 addresses are rejected with
// [ErrSSRFBlocked].
func CheckAddr(addr netip.Addr, allowPrivate bool, forbidden []netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrSSRFBlocked)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("%w: IPv6 zone IDs are not allowed", ErrSSRFBlocked)
	}
	addr = addr.Unmap()

	for _, p := range forbidden {
		if p.Contains(addr) {
			return fmt.Errorf("%w: address %s is in forbidden prefix %s", ErrSSRFBlocked, addr, p)
		}
	}
	for _, embedded := range embeddedIPv4Addrs(addr) {
		for _, p := range forbidden {
			if p.Contains(embedded) {
				return fmt.Errorf("%w: address %s embeds %s in forbidden prefix %s", ErrSSRFBlocked, addr, embedded, p)
			}
		}
	}
	if allowPrivate {
		return nil
	}

	switch {
	case addr.IsLoopback():
		return fmt.Errorf("%w: loopback address %s", ErrSSRFBlocked, addr)
	case addr.IsPrivate():
		return fmt.Errorf("%w: private/ULA address %s", ErrSSRFBlocked, addr)
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return fmt.Errorf("%w: link-local address %s", ErrSSRFBlocked, addr)
	case addr.IsInterfaceLocalMulticast(), addr.IsMulticast():
		return fmt.Errorf("%w: multicast address %s", ErrSSRFBlocked, addr)
	case addr.IsUnspecified():
		return fmt.Errorf("%w: unspecified address %s", ErrSSRFBlocked, addr)
	case prefixThisNetwork.Contains(addr):
		return fmt.Errorf("%w: reserved address %s", ErrSSRFBlocked, addr)
	case prefixCGNAT.Contains(addr):
		return fmt.Errorf("%w: CGNAT address %s", ErrSSRFBlocked, addr)
	case prefixIETFProtoV4.Contains(addr), prefix6to4AnycastV4.Contains(addr):
		return fmt.Errorf("%w: special-purpose address %s", ErrSSRFBlocked, addr)
	case prefixBenchmarkV4.Contains(addr):
		return fmt.Errorf("%w: benchmarking address %s", ErrSSRFBlocked, addr)
	case prefixBroadcast.Contains(addr), prefixReservedV4.Contains(addr):
		return fmt.Errorf("%w: reserved address %s", ErrSSRFBlocked, addr)
	case prefixNAT64WellKnown.Contains(addr), prefixNAT64LocalUse.Contains(addr):
		return fmt.Errorf("%w: NAT64 address %s", ErrSSRFBlocked, addr)
	case prefix6to4V6.Contains(addr):
		return fmt.Errorf("%w: 6to4 address %s", ErrSSRFBlocked, addr)
	case prefixSiteLocalV6.Contains(addr):
		return fmt.Errorf("%w: site-local address %s", ErrSSRFBlocked, addr)
	case prefixIPv4CompatV6.Contains(addr), prefixIPv4TranslatedV6.Contains(addr):
		return fmt.Errorf("%w: IPv4-embedding IPv6 address %s", ErrSSRFBlocked, addr)
	case prefixDiscardV6.Contains(addr), prefixDummyV6.Contains(addr):
		return fmt.Errorf("%w: discard/dummy IPv6 address %s", ErrSSRFBlocked, addr)
	case prefixIETFProtoV6.Contains(addr):
		return fmt.Errorf("%w: special-purpose IPv6 address %s", ErrSSRFBlocked, addr)
	case prefixSRv6SID.Contains(addr):
		return fmt.Errorf("%w: SRv6 SID address %s", ErrSSRFBlocked, addr)
	}
	return nil
}

// embeddedIPv4Addrs extracts IPv4 addresses carried inside IPv6 transition
// encodings so ForbiddenPrefixes cannot be bypassed via alternative notations.
func embeddedIPv4Addrs(addr netip.Addr) []netip.Addr {
	if !addr.Is6() {
		return nil
	}
	b := addr.As16()
	switch {
	case prefixNAT64WellKnown.Contains(addr):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[12:16]))}
	case prefix6to4V6.Contains(addr):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[2:6]))}
	case prefixIPv4TranslatedV6.Contains(addr):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[12:16]))}
	case prefixIPv4CompatV6.Contains(addr) && !addr.IsUnspecified() && !addr.IsLoopback():
		return []netip.Addr{netip.AddrFrom4([4]byte(b[12:16]))}
	case prefixTeredoV6.Contains(addr):
		// Teredo (RFC 4380): server IPv4 at bytes 4..7, inverted client IPv4 at bytes 12..15.
		server := netip.AddrFrom4([4]byte(b[4:8]))
		client := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
		return []netip.Addr{server, client}
	default:
		return nil
	}
}

// validateTargetURL parses and validates a subscription URL or redirect target.
func validateTargetURL(rawURL string, allowHTTP, allowPrivate bool, forbidden []netip.Prefix) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrInvalidURL)
	}
	for i := range len(trimmed) {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, fmt.Errorf("%w: control character in URL", ErrInvalidURL)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidURL)
	}
	if err := validateParsedTargetURL(u, allowHTTP, allowPrivate, forbidden); err != nil {
		return nil, err
	}
	return u, nil
}

func validateParsedTargetURL(u *url.URL, allowHTTP, allowPrivate bool, forbidden []netip.Prefix) error {
	if u == nil {
		return fmt.Errorf("%w: nil URL", ErrInvalidURL)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Always allowed.
	case "http":
		if !allowHTTP {
			return fmt.Errorf("%w: plain http:// requires AllowHTTP", ErrSchemeNotAllowed)
		}
	default:
		return fmt.Errorf("%w: unsupported scheme %q", ErrSchemeNotAllowed, scheme)
	}

	if u.Host == "" {
		return fmt.Errorf("%w: missing host", ErrInvalidURL)
	}

	host := u.Hostname()
	if host == "" || len(host) > 253 {
		return fmt.Errorf("%w: invalid host", ErrInvalidURL)
	}
	if portStr := u.Port(); portStr != "" {
		if err := validatePortString(portStr); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidURL, err)
		}
	}

	return validateHostLiteral(host, allowPrivate, forbidden)
}

func validatePortString(portStr string) error {
	if portStr == "" || !isAllDigits(portStr) {
		return fmt.Errorf("invalid port %q", portStr)
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 || p > 65535 {
		return fmt.Errorf("port %q out of range 1..65535", portStr)
	}
	return nil
}

func validateHostLiteral(host string, allowPrivate bool, forbidden []netip.Prefix) error {
	for i := range len(host) {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' {
			return fmt.Errorf("%w: invalid character in host", ErrInvalidURL)
		}
	}

	// Reject IPv6 zone IDs (e.g. fe80::1%eth0) before ParseAddr.
	if strings.ContainsRune(host, '%') {
		return fmt.Errorf("%w: IPv6 zone IDs are not allowed", ErrSSRFBlocked)
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return CheckAddr(addr, allowPrivate, forbidden)
	}

	// Anything with colons that wasn't a valid IPv6 literal is invalid.
	if strings.ContainsRune(host, ':') {
		return fmt.Errorf("%w: invalid IPv6 host", ErrInvalidURL)
	}

	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	if norm == "" {
		return fmt.Errorf("%w: empty hostname", ErrInvalidURL)
	}
	labels := strings.Split(norm, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("%w: invalid hostname label", ErrInvalidURL)
		}
		for i := range len(lbl) {
			c := lbl[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("%w: invalid character in hostname", ErrInvalidURL)
			}
		}
	}

	// Reject numeric TLDs and hex IP smuggling (127.1, 0177.0.0.1, 2130706433, 0x7f000001).
	last := labels[len(labels)-1]
	if isAllDigits(last) {
		return fmt.Errorf("%w: numeric top-level domain is not allowed", ErrSSRFBlocked)
	}
	if len(labels) == 1 && strings.HasPrefix(last, "0x") {
		return fmt.Errorf("%w: hex IP literal is not allowed", ErrSSRFBlocked)
	}

	if !allowPrivate {
		if norm == "localhost" ||
			strings.HasSuffix(norm, ".localhost") ||
			strings.HasSuffix(norm, ".local") ||
			strings.HasSuffix(norm, ".internal") {
			return fmt.Errorf("%w: local hostname %q is not allowed", ErrSSRFBlocked, norm)
		}
		if len(labels) < 2 {
			return fmt.Errorf("%w: single-label hostname %q is not allowed", ErrSSRFBlocked, norm)
		}
	}
	return nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// newSafeDialContext builds a DialContext that resolves hostnames via resolver,
// validates every resolved address against CheckAddr, dials only the validated
// IP literal (preventing TOCTOU DNS rebinding), and additionally validates the
// socket peer address inside net.Dialer.Control.
func newSafeDialContext(
	connectTimeout time.Duration,
	allowPrivate bool,
	forbidden []netip.Prefix,
	resolver HostResolver,
) func(ctx context.Context, network, address string) (net.Conn, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	baseDialer := &net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid dial address", ErrSSRFBlocked)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: non-IP dial address", ErrSSRFBlocked)
			}
			return CheckAddr(addr, allowPrivate, forbidden)
		},
	}

	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid dial address", ErrInvalidURL)
		}
		if err := validatePortString(port); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
		}

		// Fast path: literal IP address.
		if addr, err := netip.ParseAddr(host); err == nil {
			if err := CheckAddr(addr, allowPrivate, forbidden); err != nil {
				return nil, err
			}
			return dialPinned(ctx, baseDialer, network, addr.Unmap(), port, connectTimeout)
		}

		// Resolve hostname under connect timeout.
		lookupCtx, cancel := context.WithTimeout(ctx, connectTimeout)
		defer cancel()

		ips, err := resolver.LookupIPAddr(lookupCtx, host)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("%w: DNS lookup timed out: %w", ErrFetchTimeout, err)
			}
			return nil, fmt.Errorf("DNS lookup failed: %w", err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("DNS lookup returned no addresses")
		}

		// Validate every resolved IP before dialing any of them so split-record
		// DNS rebinding attempts fail fast.
		addrs := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip.IP)
			if !ok {
				return nil, fmt.Errorf("%w: invalid resolved IP", ErrSSRFBlocked)
			}
			if ip.Zone != "" {
				return nil, fmt.Errorf("%w: IPv6 zone IDs are not allowed", ErrSSRFBlocked)
			}
			addr = addr.Unmap()
			if err := CheckAddr(addr, allowPrivate, forbidden); err != nil {
				return nil, err
			}
			addrs = append(addrs, addr)
		}

		var lastErr error
		for _, addr := range addrs {
			conn, dialErr := dialPinned(ctx, baseDialer, network, addr, port, connectTimeout)
			if dialErr == nil {
				return conn, nil
			}
			if errors.Is(dialErr, ErrSSRFBlocked) {
				return nil, dialErr
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

func dialPinned(
	ctx context.Context,
	dialer *net.Dialer,
	network string,
	addr netip.Addr,
	port string,
	timeout time.Duration,
) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := net.JoinHostPort(addr.String(), port)
	conn, err := dialer.DialContext(dialCtx, network, target)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %w", ErrFetchTimeout, err)
		}
		return nil, err
	}
	return conn, nil
}
