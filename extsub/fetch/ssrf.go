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
	prefixThisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	prefixCGNAT       = netip.MustParsePrefix("100.64.0.0/10")
	prefixReservedV4  = netip.MustParsePrefix("240.0.0.0/4")
	prefixBroadcast   = netip.MustParsePrefix("255.255.255.255/32")
)

// CheckAddr validates whether addr is allowed under the SSRF policy.
//
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped before
// checking. ForbiddenPrefixes are always enforced, even when allowPrivate is
// true. When allowPrivate is false, loopback, RFC 1918 private, IPv6 ULA,
// link-local, CGNAT (100.64.0.0/10), multicast, unspecified, 0.0.0.0/8,
// broadcast, and reserved IPv4 addresses are rejected with [ErrSSRFBlocked].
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
	case prefixBroadcast.Contains(addr), prefixReservedV4.Contains(addr):
		return fmt.Errorf("%w: reserved address %s", ErrSSRFBlocked, addr)
	}
	return nil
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
