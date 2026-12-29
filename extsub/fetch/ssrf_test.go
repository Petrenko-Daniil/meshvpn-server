package fetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCheckAddrSpecialPurposeRanges(t *testing.T) {
	t.Parallel()

	blocked := []struct {
		name string
		addr string
	}{
		// Existing IPv4 / IPv6 protections.
		{"ipv4 this network", "0.0.0.1"},
		{"ipv4 unspecified", "0.0.0.0"},
		{"ipv4 private 10/8", "10.1.2.3"},
		{"ipv4 cgnat", "100.64.0.1"},
		{"ipv4 loopback", "127.0.0.1"},
		{"ipv4 link-local", "169.254.169.254"},
		{"ipv4 private 172.16/12", "172.16.0.1"},
		{"ipv4 private 192.168/16", "192.168.1.1"},
		{"ipv4 multicast", "224.0.0.1"},
		{"ipv4 reserved", "240.0.0.1"},
		{"ipv4 broadcast", "255.255.255.255"},
		{"ipv6 unspecified", "::"},
		{"ipv6 loopback", "::1"},
		{"ipv6 mapped loopback", "::ffff:127.0.0.1"},
		{"ipv6 mapped private", "::ffff:10.0.0.1"},
		{"ipv6 ula fc00", "fc00::1"},
		{"ipv6 ula fd00", "fd12:3456::1"},
		{"ipv6 link-local", "fe80::1"},
		{"ipv6 multicast", "ff02::1"},

		// NAT64 (RFC 6052 well-known prefix and RFC 8215 local-use prefix).
		{"nat64 well-known loopback", "64:ff9b::127.0.0.1"},
		{"nat64 well-known metadata", "64:ff9b::169.254.169.254"},
		{"nat64 well-known private", "64:ff9b::10.0.0.1"},
		{"nat64 well-known doc-public", "64:ff9b::198.51.100.1"},
		{"nat64 well-known start", "64:ff9b::"},
		{"nat64 well-known end", "64:ff9b::ffff:ffff"},
		{"nat64 local-use start", "64:ff9b:1::"},
		{"nat64 local-use loopback", "64:ff9b:1::127.0.0.1"},
		{"nat64 local-use high", "64:ff9b:1:ffff::1"},

		// 6to4 (RFC 3056 / deprecated RFC 7526).
		{"6to4 loopback", "2002:7f00:0001::1"},
		{"6to4 private 10/8", "2002:0a00:0001::1"},
		{"6to4 private 172.16/12", "2002:ac10:0001::1"},
		{"6to4 private 192.168/16", "2002:c0a8:0101::1"},
		{"6to4 metadata", "2002:a9fe:a9fe::1"},
		{"6to4 benchmark", "2002:c612:0001::1"},
		{"6to4 doc-public", "2002:c633:6401::1"},

		// Benchmarking / Fake-IP (RFC 2544).
		{"ipv4 benchmark start", "198.18.0.0"},
		{"ipv4 benchmark mid", "198.18.0.1"},
		{"ipv4 benchmark end", "198.19.255.255"},
		{"ipv6 mapped benchmark", "::ffff:198.18.0.1"},

		// Site-local IPv6 (deprecated RFC 3879).
		{"ipv6 site-local start", "fec0::1"},
		{"ipv6 site-local end", "feff:ffff::1"},

		// Other special-purpose IPv4/IPv6 ranges.
		{"ipv4 ietf protocol assignments", "192.0.0.1"},
		{"ipv4 6to4 relay anycast", "192.88.99.1"},
		{"ipv6 ipv4-compatible loopback", "::127.0.0.1"},
		{"ipv6 ipv4-compatible private", "::10.0.0.1"},
		{"ipv6 ipv4-translated loopback", "::ffff:0:127.0.0.1"},
		{"ipv6 ipv4-translated metadata", "::ffff:0:169.254.169.254"},
		{"ipv6 discard-only", "100::1"},
		{"ipv6 dummy rfc9780", "100:0:0:1::1"},
		{"ipv6 teredo", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"},
		{"ipv6 ietf proto 2001::/23", "2001:1::1"},
		{"ipv6 benchmarking", "2001:2::1"},
		{"ipv6 orchid deprecated", "2001:10::1"},
		{"ipv6 orchidv2", "2001:20::1"},
		{"ipv6 srv6 sid", "5f00::1"},
	}

	for _, tc := range blocked {
		t.Run("block/"+tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			if err := CheckAddr(addr, false, nil); !errors.Is(err, ErrSSRFBlocked) {
				t.Errorf("CheckAddr(%s, false, nil) = %v, want ErrSSRFBlocked", tc.addr, err)
			}
		})
	}

	// Verify representative non-special addresses (documentation ranges per repo
	// convention) and adjacent boundaries remain allowed.
	allowed := []struct {
		name string
		addr string
	}{
		{"doc test-net-1", "192.0.2.10"},
		{"doc test-net-2", "198.51.100.10"},
		{"doc test-net-3", "203.0.113.10"},
		{"below benchmark", "198.17.255.255"},
		{"above benchmark", "198.20.0.0"},
		{"above ietf proto v4", "192.0.1.1"},
		{"above 6to4 anycast", "192.88.100.1"},
		{"doc ipv6", "2001:db8::1"},
		{"above nat64 local-use", "64:ff9b:2::1"},
		{"above 2001::/23", "2001:200::1"},
		{"above 2002::/16", "2003::1"},
	}

	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			if err := CheckAddr(addr, false, nil); err != nil {
				t.Errorf("CheckAddr(%s, false, nil) = %v, want nil", tc.addr, err)
			}
		})
	}

	// ForbiddenPrefixes must still block embedded IPv4 addresses even when
	// allowPrivate is true (e.g., overlay prefixes).
	forbidden := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	embeddedForbidden := []struct {
		name string
		addr string
	}{
		{"direct", "198.51.100.7"},
		{"ipv4-mapped", "::ffff:198.51.100.7"},
		{"nat64 well-known", "64:ff9b::198.51.100.7"},
		{"6to4", "2002:c633:6407::1"},
		{"ipv4-compatible", "::198.51.100.7"},
		{"ipv4-translated", "::ffff:0:198.51.100.7"},
		// Teredo: server 198.51.100.7 (c633:6407) or XOR'd client ~198.51.100.7 (39cc:9bf8).
		{"teredo server", "2001:0000:c633:6407:8000:63bf:3fff:fdd2"},
		{"teredo client", "2001:0000:c000:0201:8000:63bf:39cc:9bf8"},
	}
	for _, tc := range embeddedForbidden {
		t.Run("forbidden-embedded/"+tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			if err := CheckAddr(addr, true, forbidden); !errors.Is(err, ErrSSRFBlocked) {
				t.Errorf("CheckAddr(%s, true, forbidden) = %v, want ErrSSRFBlocked", tc.addr, err)
			}
		})
	}
	// Ensure ::1 is never misclassified as IPv4-compatible 0.0.0.1 when allowPrivate is true.
	if err := CheckAddr(netip.MustParseAddr("::1"), true, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8")}); err != nil {
		t.Errorf("::1 falsely blocked by IPv4 forbidden prefix 0.0.0.0/8: %v", err)
	}
}

func TestSSRFSpecialRangesDNSRebindAndRedirectHops(t *testing.T) {
	t.Parallel()

	// Literal URL targets with AllowPrivate=false.
	literalURLs := []string{
		"https://[64:ff9b::127.0.0.1]/sub",
		"https://[64:ff9b:1::1]/sub",
		"https://[2002:7f00:0001::1]/sub",
		"https://[2002:a9fe:a9fe::1]/sub",
		"https://198.18.0.1/sub",
		"https://198.19.255.1/sub",
		"https://[fec0::1]/sub",
		"https://[::127.0.0.1]/sub",
		"https://[::ffff:0:127.0.0.1]/sub",
		"https://192.0.0.1/sub",
		"https://192.88.99.1/sub",
		"https://[100::1]/sub",
		"https://[2001:2::1]/sub",
		"https://[5f00::1]/sub",
	}
	for _, u := range literalURLs {
		if _, err := Fetch(context.Background(), u, DefaultOptions()); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("literal %q: err = %v, want ErrSSRFBlocked", u, err)
		}
	}

	// DNS resolution returning special-purpose addresses must be blocked at dial time.
	dialCases := []struct {
		name string
		ip   string
	}{
		{"nat64 well-known", "64:ff9b::127.0.0.1"},
		{"nat64 local-use", "64:ff9b:1::1"},
		{"6to4 private", "2002:0a00:0001::1"},
		{"benchmark 198.18", "198.18.0.1"},
		{"site-local fec0", "fec0::1"},
		{"ipv4-compatible", "::127.0.0.1"},
		{"ipv4-translated", "::ffff:0:127.0.0.1"},
		{"teredo", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"},
		{"ietf proto v4", "192.0.0.1"},
		{"6to4 relay anycast", "192.88.99.1"},
		{"discard ipv6", "100::1"},
		{"srv6 sid", "5f00::1"},
	}
	for _, tc := range dialCases {
		t.Run("dns/"+tc.name, func(t *testing.T) {
			res := &staticResolver{
				records: map[string][]net.IPAddr{
					"sub.example.test": {{IP: net.ParseIP(tc.ip)}},
				},
			}
			opts := DefaultOptions()
			opts.Resolver = res
			_, err := Fetch(context.Background(), "https://sub.example.test/feed", opts)
			if !errors.Is(err, ErrSSRFBlocked) {
				t.Fatalf("dns %s (%s): err = %v, want ErrSSRFBlocked", tc.name, tc.ip, err)
			}
			if res.calls.Load() == 0 {
				t.Errorf("resolver was not called for %s", tc.name)
			}
		})
	}

	// DNS rebinding across redirect hops: hop 0 resolves to an allowed address
	// (127.0.0.2 with only 127.0.0.1 forbidden), then redirects to a second hop
	// whose hostname resolves to a forbidden address (127.0.0.1) or an embedded
	// forbidden address via NAT64 / 6to4.
	var targetHit atomic.Bool
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit.Store(true)
		_, _ = w.Write([]byte(sampleVLESS))
	}))
	defer targetSrv.Close()
	_, targetPort, err := net.SplitHostPort(targetSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 unavailable on this host: %v", err)
	}
	var hop1Location atomic.Value
	redirSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, hop1Location.Load().(string), http.StatusFound)
	}))
	redirSrv.Listener = ln
	redirSrv.StartTLS()
	defer redirSrv.Close()
	_, redirPort, err := net.SplitHostPort(redirSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	for _, tc := range []struct {
		name     string
		location string
		record   string
	}{
		{"redirect dns to direct forbidden", "https://hop1.example.test:" + targetPort + "/feed", "127.0.0.1"},
		{"redirect dns to nat64 forbidden", "https://hop1.example.test:" + targetPort + "/feed", "64:ff9b::127.0.0.1"},
		{"redirect dns to 6to4 forbidden", "https://hop1.example.test:" + targetPort + "/feed", "2002:7f00:0001::1"},
		{"redirect literal nat64 forbidden", "https://[64:ff9b::127.0.0.1]:" + targetPort + "/feed", ""},
		{"redirect literal 6to4 forbidden", "https://[2002:7f00:0001::1]:" + targetPort + "/feed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hop1Location.Store(tc.location)
			res := &staticResolver{
				records: map[string][]net.IPAddr{
					"start.example.test": {{IP: net.ParseIP("127.0.0.2")}},
					"hop1.example.test":  {{IP: net.ParseIP(tc.record)}},
				},
			}
			opts := DefaultOptions()
			opts.AllowPrivate = true
			opts.ForbiddenPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			opts.Resolver = res
			opts.TLSConfig = tlsConfigForServer(redirSrv)
			opts.TLSConfig.ServerName = "example.com"

			_, err := Fetch(context.Background(), "https://start.example.test:"+redirPort+"/start", opts)
			if !errors.Is(err, ErrSSRFBlocked) {
				t.Fatalf("%s: err = %v, want ErrSSRFBlocked", tc.name, err)
			}
			if targetHit.Load() {
				t.Fatalf("%s: target server was reached despite SSRF block", tc.name)
			}
		})
	}

	// Same-host DNS rebinding between hop 0 and hop 1: first DNS answer points
	// to allowed 127.0.0.2, second DNS answer flips to forbidden 127.0.0.1.
	t.Run("same-host dns rebind between redirect hops", func(t *testing.T) {
		flipSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				// Use 302 to a path on the same host with HTTP/1.1 connection closed
				// so the client re-dials and hits DNS a second time.
				w.Header().Set("Connection", "close")
				http.Redirect(w, r, "/next", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte(sampleVLESS))
		}))
		ln2, err := net.Listen("tcp4", "127.0.0.2:0")
		if err != nil {
			t.Skipf("127.0.0.2 unavailable on this host: %v", err)
		}
		flipSrv.Listener = ln2
		flipSrv.StartTLS()
		defer flipSrv.Close()
		_, flipPort, _ := net.SplitHostPort(flipSrv.Listener.Addr().String())

		flips := &flipResolver{
			addrs: [][]net.IPAddr{
				{{IP: net.ParseIP("127.0.0.2")}},
				{{IP: net.ParseIP("127.0.0.1")}},
			},
		}
		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.ForbiddenPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		opts.Resolver = flips
		opts.TLSConfig = tlsConfigForServer(flipSrv)
		opts.TLSConfig.ServerName = "example.com"

		_, err = Fetch(context.Background(), "https://flip.example.test:"+flipPort+"/start", opts)
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("same-host rebind across redirect: err = %v, want ErrSSRFBlocked", err)
		}
		if flips.idx.Load() < 2 {
			t.Fatalf("expected resolver to be called at least twice, got %d", flips.idx.Load())
		}
	})
}

type flipResolver struct {
	addrs [][]net.IPAddr
	idx   atomic.Int32
}

func (f *flipResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	n := int(f.idx.Add(1) - 1)
	if n >= len(f.addrs) {
		n = len(f.addrs) - 1
	}
	return f.addrs[n], nil
}

func TestRedirectDoesNotLeakTokenInRefererOrHeaders(t *testing.T) {
	t.Parallel()

	const (
		secretPath  = "SUPER_SECRET_SUB_PATH_TOKEN_888" //nolint:gosec // G101: fake test token
		secretQuery = "SUPER_SECRET_QUERY_TOKEN_777"
		secretAuth  = "Bearer secret-auth-value-666"
		secretCook  = "session=secret-cookie-555"
	)

	var (
		gotReferer string
		gotAuth    string
		gotCookie  string
		targetHit  atomic.Bool
	)
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop1" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		targetHit.Store(true)
		gotReferer = r.Header.Get("Referer")
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte(sampleVLESS))
	}))
	defer targetSrv.Close()

	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 unavailable on this host: %v", err)
	}
	originSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/same-final", http.StatusFound)
			return
		}
		if r.URL.Path == "/same-final" {
			gotReferer = r.Header.Get("Referer")
			_, _ = w.Write([]byte(sampleVLESS))
			return
		}
		http.Redirect(w, r, targetSrv.URL+"/hop1", http.StatusFound)
	}))
	originSrv.Listener = ln
	originSrv.StartTLS()
	defer originSrv.Close()

	opts := DefaultOptions()
	opts.AllowPrivate = true
	opts.TLSConfig = tlsConfigForServer(originSrv)
	// httptest certificates cover example.com and 127.0.0.1.
	opts.TLSConfig.ServerName = "example.com"
	opts.ExtraHeaders = map[string]string{
		"Authorization": secretAuth,
		"Cookie":        secretCook,
	}

	rawURL := fmt.Sprintf("%s/sub/%s?token=%s", originSrv.URL, secretPath, secretQuery)
	if _, err := Fetch(context.Background(), rawURL, opts); err != nil {
		t.Fatalf("cross-origin redirect Fetch failed: %v", err)
	}
	if !targetHit.Load() {
		t.Fatal("target server was not reached")
	}
	if gotReferer != "" {
		t.Errorf("cross-origin multi-hop redirect leaked Referer header: %q", gotReferer)
	}
	if strings.Contains(gotReferer, secretPath) || strings.Contains(gotReferer, secretQuery) {
		t.Errorf("cross-origin multi-hop redirect leaked subscription token in Referer: %q", gotReferer)
	}
	if gotAuth != "" {
		t.Errorf("cross-origin multi-hop redirect leaked Authorization header: %q", gotAuth)
	}
	if gotCookie != "" {
		t.Errorf("cross-origin multi-hop redirect leaked Cookie header: %q", gotCookie)
	}

	// Same-origin redirect must also strip Referer.
	gotReferer = "sentinel"
	if _, err := Fetch(context.Background(), originSrv.URL+"/same?token="+secretQuery, opts); err != nil {
		t.Fatalf("same-origin redirect Fetch failed: %v", err)
	}
	if gotReferer != "" {
		t.Errorf("same-origin redirect leaked Referer header: %q", gotReferer)
	}
}

func TestMalformedRedirectLocationDoesNotLeakToken(t *testing.T) {
	t.Parallel()

	const (
		originTok = "ORIGIN_SUB_TOKEN_444" //nolint:gosec // G101: fake test token
		locTok    = "LOC_SECRET_TOKEN_333" //nolint:gosec // G101: fake test token
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://[::1/sub/"+locTok)
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	opts := DefaultOptions()
	opts.AllowPrivate = true
	opts.TLSConfig = tlsConfigForServer(srv)
	opts.Logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	_, err := Fetch(context.Background(), srv.URL+"/sub/"+originTok, opts)
	if err == nil {
		t.Fatal("expected error for malformed Location header")
	}
	for _, needle := range []string{originTok, locTok} {
		if strings.Contains(err.Error(), needle) {
			t.Errorf("error leaked token %q: %s", needle, err.Error())
		}
		if strings.Contains(logBuf.String(), needle) {
			t.Errorf("log leaked token %q: %s", needle, logBuf.String())
		}
	}
}
