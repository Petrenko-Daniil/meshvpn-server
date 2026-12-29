package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/extsub/parse"
)

// Share links are assembled from scheme + sep + body so static fixtures do not
// look like real share links to the secret scanner (same convention as
// core/extsub/parse tests).
const sep = "://"

const (
	// Documentation-range sample endpoints (RFC 5737) with obviously fake credentials.
	sampleVLESS = "vless" + sep + "11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&sni=edge1.example.test&type=tcp#Edge-One"
	sampleSS    = "ss" + sep + "YWVzLTI1Ni1nY206ZmFrZS1zcy1wYXNzd29yZA@203.0.113.20:8443#Edge-Two"
	sampleBad   = "vless" + sep + "not-a-uuid@198.51.100.10:443?security=tls#Broken"
	sampleVL2   = "vless" + sep + "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@192.0.2.30:443?security=tls&sni=edge3.example.test&type=ws&path=%2Fws#Edge-Three"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type staticResolver struct {
	records map[string][]net.IPAddr
	err     error
	calls   atomic.Int32
}

func (r *staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.calls.Add(1)
	if r.err != nil {
		return nil, r.err
	}
	if ips, ok := r.records[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, fmt.Errorf("no test DNS record for %s", host)
}

func tlsConfigForServer(srv *httptest.Server) *tls.Config {
	tr, ok := srv.Client().Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		return nil
	}
	return tr.TLSClientConfig.Clone()
}

func TestFetchTLSServerAndMetadata(t *testing.T) {
	t.Parallel()

	rawFeed := strings.Join([]string{sampleVLESS, sampleSS, sampleBad}, "\n")
	encodedFeed := base64.StdEncoding.EncodeToString([]byte(rawFeed))
	titlePlain := "Example Provider Profile"
	titleHeader := "base64:" + base64.StdEncoding.EncodeToString([]byte(titlePlain))

	var gotUA, gotAccept, gotHWID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		gotHWID = r.Header.Get("X-Hwid")

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Subscription-Userinfo", "upload=1048576; download=2097152; total=10737418240; expire=1767225600")
		w.Header().Set("Profile-Update-Interval", "12")
		w.Header().Set("Profile-Title", titleHeader)
		w.Header().Set("Content-Disposition", `attachment; filename="provider-sub.txt"`)
		w.Header().Set("Support-Url", "https://support.example.test/help")
		w.Header().Set("Profile-Web-Page-Url", "https://panel.example.test/account")
		w.Header().Set("ETag", `"etag-v1"`)
		w.Header().Set("Last-Modified", "Tue, 16 Dec 2026 00:00:00 GMT")
		_, _ = w.Write([]byte(encodedFeed))
	}))
	defer srv.Close()

	clk := newFakeClock(time.Date(2026, 12, 16, 1, 2, 3, 0, time.UTC))
	opts := DefaultOptions()
	opts.AllowPrivate = true
	opts.TLSConfig = tlsConfigForServer(srv)
	opts.Clock = clk
	opts.ExtraHeaders = map[string]string{
		"X-Hwid":     "0123456789abcdef0123456789abcdef",
		"Connection": "keep-alive", // forbidden hop-by-hop: must be ignored
	}

	snap, err := Fetch(context.Background(), srv.URL+"/sub/demo-token", opts)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}

	if gotUA != DefaultUserAgent {
		t.Errorf("User-Agent = %q, want %q", gotUA, DefaultUserAgent)
	}
	if gotAccept != DefaultAccept {
		t.Errorf("Accept = %q, want %q", gotAccept, DefaultAccept)
	}
	if gotHWID != "0123456789abcdef0123456789abcdef" {
		t.Errorf("X-Hwid = %q, want synthetic hwid", gotHWID)
	}

	if snap.InsecureTransport {
		t.Errorf("InsecureTransport = true for HTTPS server, want false")
	}
	if slices.Contains(snap.Warnings, WarningInsecureTransport) {
		t.Errorf("Warnings unexpectedly contains %s: %v", WarningInsecureTransport, snap.Warnings)
	}
	if snap.Format != parse.FormatBase64URIList {
		t.Errorf("Format = %q, want %q", snap.Format, parse.FormatBase64URIList)
	}
	if len(snap.Endpoints) != 2 {
		t.Fatalf("len(Endpoints) = %d, want 2", len(snap.Endpoints))
	}
	if len(snap.Rejected) != 1 {
		t.Errorf("len(Rejected) = %d, want 1", len(snap.Rejected))
	}
	if !snap.FetchedAt.Equal(clk.Now()) {
		t.Errorf("FetchedAt = %v, want %v", snap.FetchedAt, clk.Now())
	}
	if snap.ContentHash == ([32]byte{}) {
		t.Errorf("ContentHash is zero")
	}
	if snap.RawHash == ([32]byte{}) {
		t.Errorf("RawHash is zero")
	}
	if snap.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want 200", snap.StatusCode)
	}

	ui := snap.Metadata.UserInfo
	if ui.Malformed {
		t.Errorf("UserInfo.Malformed = true, want false")
	}
	if !ui.HasUpload || ui.Upload != 1048576 {
		t.Errorf("Upload = (%d, %v), want (1048576, true)", ui.Upload, ui.HasUpload)
	}
	if !ui.HasDownload || ui.Download != 2097152 {
		t.Errorf("Download = (%d, %v), want (2097152, true)", ui.Download, ui.HasDownload)
	}
	if ui.UsedBytes() != 3145728 {
		t.Errorf("UsedBytes() = %d, want 3145728", ui.UsedBytes())
	}
	if !ui.HasTotal || ui.Total != 10737418240 {
		t.Errorf("Total = (%d, %v), want (10737418240, true)", ui.Total, ui.HasTotal)
	}
	wantExp := time.Unix(1767225600, 0).UTC()
	if !ui.HasExpire || !ui.ExpireAt.Equal(wantExp) {
		t.Errorf("ExpireAt = (%v, %v), want (%v, true)", ui.ExpireAt, ui.HasExpire, wantExp)
	}

	if snap.Metadata.UpdateInterval != 12*time.Hour {
		t.Errorf("UpdateInterval = %v, want 12h", snap.Metadata.UpdateInterval)
	}
	if snap.Metadata.ProfileTitle != titlePlain {
		t.Errorf("ProfileTitle = %q, want %q", snap.Metadata.ProfileTitle, titlePlain)
	}
	if snap.Metadata.FileName != "provider-sub.txt" {
		t.Errorf("FileName = %q, want provider-sub.txt", snap.Metadata.FileName)
	}
	if snap.Metadata.SupportURL != "https://support.example.test/help" {
		t.Errorf("SupportURL = %q", snap.Metadata.SupportURL)
	}
	if snap.Metadata.WebPageURL != "https://panel.example.test/account" {
		t.Errorf("WebPageURL = %q", snap.Metadata.WebPageURL)
	}
	if snap.Metadata.ETag != `"etag-v1"` {
		t.Errorf("ETag = %q", snap.Metadata.ETag)
	}
}

func TestParseUserInfoAndHeaders(t *testing.T) {
	t.Parallel()

	t.Run("userinfo variants and malformed", func(t *testing.T) {
		tests := []struct {
			name        string
			raw         string
			wantUp      uint64
			wantDown    uint64
			wantTotal   uint64
			wantHasTot  bool
			wantHasExp  bool
			wantMalform bool
		}{
			{
				name:       "standard mixed case",
				raw:        " Upload=100 ; DOWNLOAD=250 ; Total=1000 ; Expire=1800000000 ; ",
				wantUp:     100,
				wantDown:   250,
				wantTotal:  1000,
				wantHasTot: true,
				wantHasExp: true,
			},
			{
				name:       "zero total and zero expire mean unlimited and unknown",
				raw:        "upload=10; download=20; total=0; expire=0",
				wantUp:     10,
				wantDown:   20,
				wantTotal:  0,
				wantHasTot: false,
				wantHasExp: false,
			},
			{
				name:       "unknown keys ignored",
				raw:        "upload=5; future_field=xyz; download=7",
				wantUp:     5,
				wantDown:   7,
				wantHasTot: false,
				wantHasExp: false,
			},
			{
				name:        "negative and non-numeric values flagged malformed while valid preserved",
				raw:         "upload=-5; download=42; total=abc; expire=1800000000; garbage_token",
				wantUp:      0,
				wantDown:    42,
				wantTotal:   0,
				wantHasTot:  false,
				wantHasExp:  true,
				wantMalform: true,
			},
			{
				name:        "uint64 overflow and excessive expire",
				raw:         "upload=999999999999999999999999999999; expire=99999999999999999",
				wantMalform: true,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				ui := ParseUserInfo(tc.raw)
				if ui.Upload != tc.wantUp || ui.Download != tc.wantDown {
					t.Errorf("up/down = (%d, %d), want (%d, %d)", ui.Upload, ui.Download, tc.wantUp, tc.wantDown)
				}
				if ui.Total != tc.wantTotal || ui.HasTotal != tc.wantHasTot {
					t.Errorf("total = (%d, %v), want (%d, %v)", ui.Total, ui.HasTotal, tc.wantTotal, tc.wantHasTot)
				}
				if ui.HasExpire != tc.wantHasExp {
					t.Errorf("HasExpire = %v, want %v", ui.HasExpire, tc.wantHasExp)
				}
				if ui.Malformed != tc.wantMalform {
					t.Errorf("Malformed = %v, want %v", ui.Malformed, tc.wantMalform)
				}
			})
		}

		// Saturating UsedBytes prevents uint64 wrap-around.
		huge := UserInfo{Upload: ^uint64(0) - 5, Download: 100, HasUpload: true, HasDownload: true}
		if huge.UsedBytes() != ^uint64(0) {
			t.Errorf("UsedBytes overflow = %d, want MaxUint64", huge.UsedBytes())
		}
	})

	t.Run("metadata clamping and sanitization", func(t *testing.T) {
		h := make(http.Header)
		h.Set("Profile-Update-Interval", "0.1") // below 15m -> clamp to 15m
		h.Set("Profile-Title", "BASE64:"+base64.RawURLEncoding.EncodeToString([]byte("Hi \x1b[31mRed\x1b[0m\tTitle")))
		h.Set("Content-Disposition", `attachment; filename="../../etc/evil.conf"`)
		h.Set("Support-Url", "javascript:alert(1)")
		h.Set("Profile-Web-Page-Url", "http://portal.example.test/info")
		h.Set("Subscription-Userinfo", "upload=10; download=bad")

		m := ParseMetadata(h)
		if m.UpdateInterval != MinUpdateInterval {
			t.Errorf("UpdateInterval = %v, want %v", m.UpdateInterval, MinUpdateInterval)
		}
		if m.ProfileTitle != "Hi Red Title" {
			t.Errorf("ProfileTitle = %q, want %q", m.ProfileTitle, "Hi Red Title")
		}
		if m.FileName != "evil.conf" {
			t.Errorf("FileName = %q, want evil.conf", m.FileName)
		}
		if m.SupportURL != "" {
			t.Errorf("SupportURL = %q, want empty for javascript: scheme", m.SupportURL)
		}
		if m.WebPageURL != "http://portal.example.test/info" {
			t.Errorf("WebPageURL = %q", m.WebPageURL)
		}
		if !m.UserInfo.Malformed || m.UserInfo.Upload != 10 {
			t.Errorf("UserInfo = %+v", m.UserInfo)
		}

		// Upper clamp (72h -> 24h) and invalid intervals (0, -1, NaN).
		h.Set("Profile-Update-Interval", "72")
		if got := ParseMetadata(h).UpdateInterval; got != MaxUpdateInterval {
			t.Errorf("72h clamped = %v, want %v", got, MaxUpdateInterval)
		}
		for _, bad := range []string{"0", "-2", "abc", "NaN", "Inf"} {
			h.Set("Profile-Update-Interval", bad)
			if got := ParseMetadata(h).UpdateInterval; got != 0 {
				t.Errorf("interval %q = %v, want 0", bad, got)
			}
		}

		// Invalid base64 title produces empty string safely.
		h.Set("Profile-Title", "base64:%%%not-base64%%%")
		if got := ParseMetadata(h).ProfileTitle; got != "" {
			t.Errorf("invalid base64 title = %q, want empty", got)
		}
	})
}

func TestHTTPFlagAndSchemeEnforcement(t *testing.T) {
	t.Parallel()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(sampleVLESS))
	}))
	defer httpSrv.Close()

	// Zero-value Options enforces HTTPS by default (AllowHTTP=false).
	_, err := Fetch(context.Background(), httpSrv.URL+"/sub/tok", Options{AllowPrivate: true})
	if !errors.Is(err, ErrSchemeNotAllowed) {
		t.Fatalf("http with AllowHTTP=false: err = %v, want ErrSchemeNotAllowed", err)
	}

	// DefaultOptions sets AllowHTTP=true and flags insecure_transport.
	opts := DefaultOptions()
	opts.AllowPrivate = true
	snap, err := Fetch(context.Background(), httpSrv.URL+"/sub/tok", opts)
	if err != nil {
		t.Fatalf("http with DefaultOptions failed: %v", err)
	}
	if !snap.InsecureTransport {
		t.Errorf("InsecureTransport = false, want true for http://")
	}
	if !slices.Contains(snap.Warnings, WarningInsecureTransport) {
		t.Errorf("Warnings = %v, want %q", snap.Warnings, WarningInsecureTransport)
	}

	// Non-HTTP schemes are rejected.
	for _, bad := range []string{"file:///etc/passwd", "ftp://198.51.100.1/sub", "gopher://198.51.100.1/1"} {
		_, err := Fetch(context.Background(), bad, DefaultOptions())
		if !errors.Is(err, ErrSchemeNotAllowed) {
			t.Errorf("scheme %q: err = %v, want ErrSchemeNotAllowed", bad, err)
		}
	}

	// HTTPS -> HTTP redirect downgrade is refused even when AllowHTTP=true.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpSrv.URL+"/downgraded", http.StatusFound)
	}))
	defer tlsSrv.Close()

	downgradeOpts := DefaultOptions()
	downgradeOpts.AllowHTTP = true
	downgradeOpts.AllowPrivate = true
	downgradeOpts.TLSConfig = tlsConfigForServer(tlsSrv)
	_, err = Fetch(context.Background(), tlsSrv.URL+"/start", downgradeOpts)
	if !errors.Is(err, ErrSchemeNotAllowed) {
		t.Fatalf("https->http downgrade: err = %v, want ErrSchemeNotAllowed", err)
	}
}

func TestRedirectsLimitAndSSRFRefusal(t *testing.T) {
	t.Parallel()

	t.Run("redirect limit 3 allowed, 4 refused", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/r0":
				http.Redirect(w, r, "/r1", http.StatusFound)
			case "/r1":
				http.Redirect(w, r, "/r2", http.StatusFound)
			case "/r2":
				http.Redirect(w, r, "/r3", http.StatusFound)
			case "/r3":
				_, _ = w.Write([]byte(sampleVLESS))
			case "/too-many":
				http.Redirect(w, r, "/r0", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.TLSConfig = tlsConfigForServer(srv)

		snap, err := Fetch(context.Background(), srv.URL+"/r0", opts)
		if err != nil {
			t.Fatalf("3 redirects failed: %v", err)
		}
		if snap.RedirectCount != 3 {
			t.Errorf("RedirectCount = %d, want 3", snap.RedirectCount)
		}

		_, err = Fetch(context.Background(), srv.URL+"/too-many", opts)
		if !errors.Is(err, ErrTooManyRedirects) {
			t.Fatalf("4 redirects: err = %v, want ErrTooManyRedirects", err)
		}
	})

	t.Run("redirect to 127.0.0.1 refused", func(t *testing.T) {
		// Target server listens on 127.0.0.1 and must never be reached.
		var targetHit atomic.Bool
		targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHit.Store(true)
			_, _ = w.Write([]byte(sampleVLESS))
		}))
		defer targetSrv.Close()

		// Redirector listens on a separate loopback address (127.0.0.2) while
		// 127.0.0.1/32 is blocked via ForbiddenPrefixes, exercising the full
		// HTTP 302 redirect target re-validation path without leaving loopback.
		ln, err := net.Listen("tcp4", "127.0.0.2:0")
		if err != nil {
			t.Skipf("127.0.0.2 unavailable on this host: %v", err)
		}
		redirSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL+"/internal-secret", http.StatusFound)
		}))
		redirSrv.Listener = ln
		redirSrv.StartTLS()
		defer redirSrv.Close()

		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.ForbiddenPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		opts.TLSConfig = tlsConfigForServer(redirSrv)
		// httptest certificates cover 127.0.0.1 and example.com, not 127.0.0.2.
		opts.TLSConfig.ServerName = "example.com"

		_, err = Fetch(context.Background(), redirSrv.URL+"/start", opts)
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("redirect to 127.0.0.1: err = %v, want ErrSSRFBlocked", err)
		}
		if targetHit.Load() {
			t.Fatalf("127.0.0.1 target server was contacted despite SSRF block")
		}
	})

	t.Run("redirect to hostname resolving to blocked IP refused at dial time", func(t *testing.T) {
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
		redirSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://rebind-hop.example.test:"+targetPort+"/sub", http.StatusFound)
		}))
		redirSrv.Listener = ln
		redirSrv.StartTLS()
		defer redirSrv.Close()

		resolver := &staticResolver{
			records: map[string][]net.IPAddr{
				"rebind-hop.example.test": {{IP: net.ParseIP("127.0.0.1")}},
			},
		}

		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.ForbiddenPrefixes = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		opts.TLSConfig = tlsConfigForServer(redirSrv)
		// httptest certificates cover 127.0.0.1 and example.com, not 127.0.0.2.
		opts.TLSConfig.ServerName = "example.com"
		opts.Resolver = resolver

		_, err = Fetch(context.Background(), redirSrv.URL+"/start", opts)
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("redirect DNS rebind: err = %v, want ErrSSRFBlocked", err)
		}
		if resolver.calls.Load() == 0 {
			t.Errorf("custom resolver was not called on redirect target")
		}
		if targetHit.Load() {
			t.Fatalf("target server was contacted after DNS rebind redirect")
		}
	})
}

func TestSSRFAndDNSRebinding(t *testing.T) {
	t.Parallel()

	// Literal forbidden URL targets with AllowPrivate=false.
	literalTargets := []string{
		"https://127.0.0.1:8443/sub",
		"https://[::1]:8443/sub",
		"https://[::ffff:127.0.0.1]:8443/sub",
		"https://10.0.0.1/sub",
		"https://172.16.5.4/sub",
		"https://192.168.1.1/sub",
		"https://169.254.169.254/latest/meta-data",
		"https://[fe80::1]/sub",
		"https://100.64.0.1/sub",
		"https://[fc00::1]/sub",
		"https://[fd12:3456::1]/sub",
		"https://224.0.0.1/sub",
		"https://[ff02::1]/sub",
		"https://0.0.0.0/sub",
		"https://[::]/sub",
		"https://240.0.0.1/sub",
		"https://localhost/sub",
		"https://sub.localhost/sub",
		"https://panel.local/sub",
		"https://meta.internal/sub",
		"https://0x7f000001/sub",
		"https://2130706433/sub",
		"https://127.1/sub",
	}
	for _, u := range literalTargets {
		_, err := Fetch(context.Background(), u, DefaultOptions())
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("literal %q: err = %v, want ErrSSRFBlocked", u, err)
		}
	}

	// DNS-rebinding style: benign public-looking hostname resolves to blocked IPs
	// via custom Resolver hook -> refused at dial time before connecting.
	var loopbackHit atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		loopbackHit.Store(true)
		_, _ = w.Write([]byte(sampleVLESS))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	rebindCases := []struct {
		name string
		ips  []net.IPAddr
	}{
		{"IPv4 loopback", []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}},
		{"IPv6 loopback", []net.IPAddr{{IP: net.ParseIP("::1")}}},
		{"IPv4-mapped loopback", []net.IPAddr{{IP: net.ParseIP("::ffff:127.0.0.1")}}},
		{"RFC1918 private", []net.IPAddr{{IP: net.ParseIP("10.1.2.3")}}},
		{"link-local metadata", []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}},
		{"CGNAT", []net.IPAddr{{IP: net.ParseIP("100.64.10.20")}}},
		{"IPv6 ULA", []net.IPAddr{{IP: net.ParseIP("fd00::1")}}},
		{"multicast", []net.IPAddr{{IP: net.ParseIP("224.0.0.251")}}},
		{"unspecified", []net.IPAddr{{IP: net.ParseIP("0.0.0.0")}}},
		{"split public and loopback", []net.IPAddr{
			{IP: net.ParseIP("198.51.100.5")},
			{IP: net.ParseIP("127.0.0.1")},
		}},
	}
	for _, tc := range rebindCases {
		t.Run("rebind "+tc.name, func(t *testing.T) {
			res := &staticResolver{
				records: map[string][]net.IPAddr{
					"rebind.example.test": tc.ips,
				},
			}
			opts := DefaultOptions()
			opts.AllowPrivate = false
			opts.Resolver = res
			opts.TLSConfig = tlsConfigForServer(srv)

			_, err := Fetch(context.Background(), "https://rebind.example.test:"+port+"/sub/secret", opts)
			if !errors.Is(err, ErrSSRFBlocked) {
				t.Fatalf("rebind %s: err = %v, want ErrSSRFBlocked", tc.name, err)
			}
			if res.calls.Load() == 0 {
				t.Errorf("custom resolver was not invoked")
			}
		})
	}
	if loopbackHit.Load() {
		t.Fatalf("loopback httptest server was reached despite DNS-rebinding SSRF guard")
	}

	// Verify custom resolver + AllowPrivate=true CAN reach the loopback server via hostname.
	okResolver := &staticResolver{
		records: map[string][]net.IPAddr{
			"lab.example.test": {{IP: net.ParseIP("127.0.0.1")}},
		},
	}
	labOpts := DefaultOptions()
	labOpts.AllowPrivate = true
	labOpts.Resolver = okResolver
	labOpts.TLSConfig = tlsConfigForServer(srv)
	// httptest cert is issued for 127.0.0.1 / example.com; set ServerName to 127.0.0.1 for TLS verification.
	labOpts.TLSConfig.ServerName = "127.0.0.1"
	snap, err := Fetch(context.Background(), "https://lab.example.test:"+port+"/sub/lab", labOpts)
	if err != nil {
		t.Fatalf("AllowPrivate=true with custom resolver failed: %v", err)
	}
	if len(snap.Endpoints) != 1 {
		t.Errorf("len(Endpoints) = %d, want 1", len(snap.Endpoints))
	}
}

func TestSizeCapsGzipAndTimeout(t *testing.T) {
	t.Parallel()

	t.Run("raw size cap enforced (known and chunked)", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			payload := strings.Repeat("a", 2048)
			if r.URL.Path == "/chunked" {
				flusher, ok := w.(http.Flusher)
				for range 4 {
					_, _ = w.Write([]byte(payload))
					if ok {
						flusher.Flush()
					}
				}
				return
			}
			w.Header().Set("Content-Length", "8192")
			_, _ = w.Write([]byte(strings.Repeat("a", 8192)))
		}))
		defer srv.Close()

		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.TLSConfig = tlsConfigForServer(srv)
		opts.MaxRawBytes = 1024

		if _, err := Fetch(context.Background(), srv.URL+"/known", opts); !errors.Is(err, ErrResponseTooLarge) {
			t.Errorf("known Content-Length: err = %v, want ErrResponseTooLarge", err)
		}
		if _, err := Fetch(context.Background(), srv.URL+"/chunked", opts); !errors.Is(err, ErrResponseTooLarge) {
			t.Errorf("chunked body: err = %v, want ErrResponseTooLarge", err)
		}
	})

	t.Run("gzip valid and gzip bomb cap", func(t *testing.T) {
		var validGz bytes.Buffer
		gw := gzip.NewWriter(&validGz)
		_, _ = gw.Write([]byte(sampleVLESS + "\n"))
		_ = gw.Close()

		var bombGz bytes.Buffer
		bw := gzip.NewWriter(&bombGz)
		_, _ = bw.Write(bytes.Repeat([]byte("A"), 64*1024))
		_ = bw.Close()

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			if r.URL.Path == "/bomb" {
				_, _ = w.Write(bombGz.Bytes())
				return
			}
			_, _ = w.Write(validGz.Bytes())
		}))
		defer srv.Close()

		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.TLSConfig = tlsConfigForServer(srv)
		opts.MaxRawBytes = 4096
		opts.MaxDecodedBytes = 8192

		snap, err := Fetch(context.Background(), srv.URL+"/ok", opts)
		if err != nil {
			t.Fatalf("valid gzip failed: %v", err)
		}
		if len(snap.Endpoints) != 1 {
			t.Errorf("len(Endpoints) = %d, want 1", len(snap.Endpoints))
		}

		_, err = Fetch(context.Background(), srv.URL+"/bomb", opts)
		if !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("gzip bomb: err = %v, want ErrResponseTooLarge", err)
		}
	})

	t.Run("total timeout enforced", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(release)
			srv.Close()
		}()

		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.TLSConfig = tlsConfigForServer(srv)
		opts.TotalTimeout = 100 * time.Millisecond

		_, err := Fetch(context.Background(), srv.URL+"/slow", opts)
		if !errors.Is(err, ErrFetchTimeout) {
			t.Fatalf("slow server: err = %v, want ErrFetchTimeout", err)
		}
	})
}

func TestUserAgentPresets(t *testing.T) {
	t.Parallel()

	singBoxJSON := `{"outbounds":[{"type":"vless","tag":"SB-Edge","server":"198.51.100.44","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"sb.example.test"}}]}`

	var mu sync.Mutex
	seenUAs := []string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		mu.Lock()
		seenUAs = append(seenUAs, ua)
		mu.Unlock()
		if strings.HasPrefix(ua, "sing-box/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(singBoxJSON))
			return
		}
		_, _ = w.Write([]byte(sampleVLESS))
	}))
	defer srv.Close()

	cases := []struct {
		spec       string
		wantUA     string
		wantFormat parse.Format
	}{
		{"", DefaultUserAgent, parse.FormatURIList},
		{PresetV2RayN, UserAgentV2RayN, parse.FormatURIList},
		{PresetThrone, UserAgentThrone, parse.FormatURIList},
		{PresetSingBox, UserAgentSingBox, parse.FormatSingBoxJSON},
		{PresetClashVerge, UserAgentClashVerge, parse.FormatURIList},
		{"CustomClient/9.9", "CustomClient/9.9", parse.FormatURIList},
	}

	for _, tc := range cases {
		opts := DefaultOptions()
		opts.AllowPrivate = true
		opts.TLSConfig = tlsConfigForServer(srv)
		opts.UserAgent = tc.spec

		snap, err := Fetch(context.Background(), srv.URL+"/sub", opts)
		if err != nil {
			t.Fatalf("UA %q failed: %v", tc.spec, err)
		}
		if snap.Format != tc.wantFormat {
			t.Errorf("UA %q: format = %q, want %q", tc.spec, snap.Format, tc.wantFormat)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenUAs) != len(cases) {
		t.Fatalf("seen %d requests, want %d", len(seenUAs), len(cases))
	}
	for i, tc := range cases {
		if seenUAs[i] != tc.wantUA {
			t.Errorf("case %d (%q): server received UA %q, want %q", i, tc.spec, seenUAs[i], tc.wantUA)
		}
	}
}

func TestRedactionInErrorsAndLogs(t *testing.T) {
	t.Parallel()

	const (
		secretUser  = "alice-secret-user"
		secretPass  = "super-secret-pass-999"
		secretPath  = "TOP_SECRET_SUB_TOKEN_12345" //nolint:gosec // G101: fake test token
		secretQuery = "QUERY_SECRET_XYZ_987"
		secretUUID  = "11111111-2222-3333-4444-555555555555"
		secretSSPwd = "fake-ss-password"
	)

	var status atomic.Int32
	status.Store(http.StatusOK)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(status.Load())
		if code == http.StatusFound {
			http.Redirect(w, r, r.URL.RequestURI(), http.StatusFound) //nolint:gosec // G710: loopback test server redirect loop
			return
		}
		if code != http.StatusOK {
			w.WriteHeader(code)
			_, _ = w.Write([]byte("error body with internal details"))
			return
		}
		_, _ = w.Write([]byte(sampleVLESS + "\n" + sampleSS))
	}))
	defer srv.Close()

	// Construct URL containing userinfo, secret path, and secret query.
	hostPort := strings.TrimPrefix(srv.URL, "https://")
	secretURL := fmt.Sprintf("https://%s:%s@%s/sub/%s?token=%s#frag", secretUser, secretPass, hostPort, secretPath, secretQuery)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	checkClean := func(t *testing.T, label, text string) {
		t.Helper()
		for _, needle := range []string{secretUser, secretPass, secretPath, secretQuery, secretUUID, secretSSPwd} {
			if strings.Contains(text, needle) {
				t.Errorf("%s leaked secret %q: %s", label, needle, text)
			}
		}
	}

	// 1. Successful fetch + logging Snapshot directly.
	opts := DefaultOptions()
	opts.AllowPrivate = true
	opts.TLSConfig = tlsConfigForServer(srv)
	opts.Logger = logger
	snap, err := Fetch(context.Background(), secretURL, opts)
	if err != nil {
		t.Fatalf("Fetch ok failed: %v", err)
	}
	logger.Info("snapshot summary", slog.Any("snap", snap))
	checkClean(t, "Snapshot.String()", snap.String())
	checkClean(t, "success logs", logBuf.String())

	// 2. HTTP 403 error.
	status.Store(http.StatusForbidden)
	_, err = Fetch(context.Background(), secretURL, opts)
	if err == nil {
		t.Fatalf("expected HTTP 403 error")
	}
	var httpErr *HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusForbidden {
		t.Fatalf("err = %v, want HTTPStatusError(403)", err)
	}
	checkClean(t, "HTTP 403 error", err.Error())

	// 3. Redirect loop error (wraps *url.Error from http.Client.Do).
	status.Store(http.StatusFound)
	_, err = Fetch(context.Background(), secretURL, opts)
	if !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("redirect loop: err = %v, want ErrTooManyRedirects", err)
	}
	checkClean(t, "redirect error", err.Error())

	// 4. SSRF error on secret URL.
	optsNoPriv := DefaultOptions()
	optsNoPriv.Logger = logger
	_, err = Fetch(context.Background(), secretURL, optsNoPriv)
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("SSRF: err = %v, want ErrSSRFBlocked", err)
	}
	checkClean(t, "SSRF error", err.Error())

	// 5. Refresher failure logs and State().LastError.
	status.Store(http.StatusInternalServerError)
	ref := NewRefresher(RefresherConfig{
		Options: Options{
			AllowHTTP:    true,
			AllowPrivate: true,
			TLSConfig:    tlsConfigForServer(srv),
		},
		Logger: logger,
	})
	_, err = ref.Refresh(context.Background(), secretURL, nil)
	if err == nil {
		t.Fatalf("expected refresh 500 error")
	}
	checkClean(t, "refresh error", err.Error())
	checkClean(t, "refresher LastError", ref.State().LastError)
	checkClean(t, "all logs", logBuf.String())

	// Verify RedactURL itself.
	if got := RedactURL(secretURL); got != "https://"+hostPort+"/<redacted>" {
		t.Errorf("RedactURL = %q, want %q", got, "https://"+hostPort+"/<redacted>")
	}
	if got := RedactURL("://bad-secret-token"); got != "<redacted-url>" {
		t.Errorf("RedactURL(invalid) = %q, want <redacted-url>", got)
	}
}

func TestSanitizeErrorJoinedMultiErrors(t *testing.T) {
	t.Parallel()
	const (
		tokA = "SECRET_JOIN_TOKEN_A" //nolint:gosec // G101: fake test token
		tokB = "SECRET_JOIN_TOKEN_B" //nolint:gosec // G101: fake test token
	)
	uErrA := &url.Error{Op: "Get", URL: "https://example.test/sub/" + tokA + "?k=1", Err: errors.New("fail-a")}
	uErrB := &url.Error{Op: "Get", URL: "https://example.test/sub/" + tokB + "?k=2", Err: errors.New("fail-b")}
	joined := SanitizeError(errors.Join(uErrA, uErrB))
	msg := joined.Error()
	if strings.Contains(msg, tokA) || strings.Contains(msg, tokB) {
		t.Fatalf("SanitizeError leaked token in joined error: %q", msg)
	}
	if !strings.Contains(msg, "https://example.test/<redacted>") {
		t.Fatalf("expected redacted URL in joined error: %q", msg)
	}
}

func TestRefresherChangeDetectionConditionalAndBackoff(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		mode     = "v1"
		etag     = `"v1"`
		userInfo = "upload=100; download=200; total=10000; expire=1800000000"
		interval = "2" // 2 hours
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curMode := mode
		curETag := etag
		curUI := userInfo
		curInt := interval
		mu.Unlock()

		switch curMode {
		case "error":
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case "not-modified":
			if r.Header.Get("If-None-Match") == curETag {
				w.Header().Set("Subscription-Userinfo", curUI)
				w.Header().Set("Profile-Update-Interval", curInt)
				w.Header().Set("ETag", curETag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}

		w.Header().Set("Subscription-Userinfo", curUI)
		w.Header().Set("Profile-Update-Interval", curInt)
		w.Header().Set("ETag", curETag)
		switch curMode {
		case "v1":
			_, _ = w.Write([]byte("# comment 1\n" + sampleVLESS + "\n" + sampleSS + "\n"))
		case "v1-reordered":
			// Same normalized endpoints, different order and comment.
			_, _ = w.Write([]byte("# generated later\n" + sampleSS + "\n" + sampleVLESS + "\n"))
		case "v2":
			_, _ = w.Write([]byte(sampleVLESS + "\n" + sampleSS + "\n" + sampleVL2 + "\n"))
		}
	}))
	defer srv.Close()

	clk := newFakeClock(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	ref := NewRefresher(RefresherConfig{
		Options: Options{
			AllowHTTP:    true,
			AllowPrivate: true,
			TLSConfig:    tlsConfigForServer(srv),
		},
		Clock:           clk,
		DefaultInterval: 1 * time.Hour,
		Backoff: BackoffConfig{
			Initial:    30 * time.Second,
			Max:        3 * time.Minute,
			Multiplier: 2.0,
		},
	})

	if !ref.ShouldRefresh() {
		t.Fatalf("fresh Refresher should be due immediately")
	}

	// 1. Initial fetch -> Changed=true, next refresh honors provider's 2h interval.
	res1, err := ref.Refresh(context.Background(), srv.URL+"/sub/abc", nil)
	if err != nil {
		t.Fatalf("refresh 1 failed: %v", err)
	}
	if !res1.Changed || res1.NotModified {
		t.Errorf("refresh 1: Changed=%v NotModified=%v, want true/false", res1.Changed, res1.NotModified)
	}
	if res1.NextRefreshAfter != 2*time.Hour {
		t.Errorf("refresh 1 NextRefreshAfter = %v, want 2h", res1.NextRefreshAfter)
	}
	if ref.ShouldRefresh() {
		t.Errorf("ShouldRefresh immediately after success = true, want false")
	}

	// 2. Reordered lines & different comment (different ETag so 200 OK) -> Changed=false!
	clk.Advance(2 * time.Hour)
	if !ref.ShouldRefresh() {
		t.Fatalf("ShouldRefresh after 2h = false, want true")
	}
	mu.Lock()
	mode = "v1-reordered"
	etag = `"v1-reordered"`
	mu.Unlock()

	res2, err := ref.Refresh(context.Background(), srv.URL+"/sub/abc", &res1.Snapshot)
	if err != nil {
		t.Fatalf("refresh 2 failed: %v", err)
	}
	if res2.Changed {
		t.Errorf("refresh 2 (reordered identical endpoints): Changed=true, want false")
	}
	if Changed(res1.Snapshot, res2.Snapshot) {
		t.Errorf("Changed(res1, res2) = true, want false")
	}
	if res2.Snapshot.RawHash == res1.Snapshot.RawHash {
		t.Errorf("expected RawHash to differ for reordered body, but got identical RawHash")
	}

	// 3. 304 Not Modified with updated subscription-userinfo -> Changed=false, NotModified=true, MetadataChanged=true.
	clk.Advance(2 * time.Hour)
	mu.Lock()
	mode = "not-modified"
	userInfo = "upload=500; download=800; total=10000; expire=1800000000"
	mu.Unlock()

	res3, err := ref.Refresh(context.Background(), srv.URL+"/sub/abc", &res2.Snapshot)
	if err != nil {
		t.Fatalf("refresh 3 (304) failed: %v", err)
	}
	if res3.Changed || !res3.NotModified || !res3.MetadataChanged {
		t.Errorf("refresh 3: Changed=%v NotModified=%v MetadataChanged=%v, want false/true/true",
			res3.Changed, res3.NotModified, res3.MetadataChanged)
	}
	if len(res3.Snapshot.Endpoints) != 2 {
		t.Errorf("refresh 3 endpoints = %d, want 2 preserved", len(res3.Snapshot.Endpoints))
	}
	if res3.Snapshot.Metadata.UserInfo.UsedBytes() != 1300 {
		t.Errorf("refresh 3 UsedBytes = %d, want 1300", res3.Snapshot.Metadata.UserInfo.UsedBytes())
	}

	// 4. Endpoint added -> Changed=true!
	clk.Advance(2 * time.Hour)
	mu.Lock()
	mode = "v2"
	etag = `"v2"`
	mu.Unlock()

	res4, err := ref.Refresh(context.Background(), srv.URL+"/sub/abc", &res3.Snapshot)
	if err != nil {
		t.Fatalf("refresh 4 failed: %v", err)
	}
	if !res4.Changed || len(res4.Snapshot.Endpoints) != 3 {
		t.Errorf("refresh 4: Changed=%v len(Endpoints)=%d, want true/3", res4.Changed, len(res4.Snapshot.Endpoints))
	}

	// 5. Consecutive errors trigger exponential backoff capped at Max (30s -> 60s -> 120s -> 180s -> 180s).
	mu.Lock()
	mode = "error"
	mu.Unlock()

	wantBackoffs := []time.Duration{
		30 * time.Second,
		60 * time.Second,
		120 * time.Second,
		180 * time.Second, // capped at Max=3m
		180 * time.Second,
	}
	for i, want := range wantBackoffs {
		resErr, err := ref.Refresh(context.Background(), srv.URL+"/sub/abc", &res4.Snapshot)
		if !errors.Is(err, ErrHTTPStatus) {
			t.Fatalf("failure %d: err = %v, want ErrHTTPStatus", i+1, err)
		}
		if resErr.NextRefreshAfter != want {
			t.Errorf("failure %d: backoff = %v, want %v", i+1, resErr.NextRefreshAfter, want)
		}
		st := ref.State()
		if st.ConsecutiveFailures != i+1 {
			t.Errorf("failure %d: ConsecutiveFailures = %d, want %d", i+1, st.ConsecutiveFailures, i+1)
		}
		// Halfway through backoff -> not yet due.
		clk.Advance(want / 2)
		if ref.ShouldRefresh() {
			t.Errorf("failure %d: ShouldRefresh true halfway through backoff", i+1)
		}
		if rem := ref.NextDelay(); rem != want-want/2 {
			t.Errorf("failure %d: NextDelay = %v, want %v", i+1, rem, want-want/2)
		}
		// Advance remainder -> due now.
		clk.Advance(want - want/2)
		if !ref.ShouldRefresh() {
			t.Errorf("failure %d: ShouldRefresh false after backoff elapsed", i+1)
		}
	}

	// 6. Recovery resets backoff state.
	mu.Lock()
	mode = "v2"
	mu.Unlock()

	resOK, err := ref.Refresh(context.Background(), srv.URL+"/sub/abc", &res4.Snapshot)
	if err != nil {
		t.Fatalf("recovery refresh failed: %v", err)
	}
	if resOK.Changed {
		t.Errorf("recovery refresh Changed = true, want false")
	}
	if st := ref.State(); st.ConsecutiveFailures != 0 || st.LastError != "" {
		t.Errorf("post-recovery state = %+v, want 0 failures and empty error", st)
	}
}

func TestRedirectDropsProfileAcrossOrigins(t *testing.T) {
	a := httptest.NewRequest("GET", "https://a.example/sub", nil)
	b := httptest.NewRequest("GET", "https://b.example/sub", nil)
	extra := map[string]string{"x-hwid": "test", "X-device-os": "test", "X-ver-os": "test", "X-device-model": "test", " X-Custom ": "test"}
	for i, via := range [][]*http.Request{{a}, {b}, {a, b}} {
		r := httptest.NewRequest("GET", "https://a.example/next", nil)
		applyRequestHeaders(r, "test", "test", Options{ExtraHeaders: extra, IfNoneMatch: "tag"})
		r.Header.Set("Referer", "sensitive")
		stripRedirectHeaders(r, via, extra)
		if r.Header.Get("Referer") != "" {
			t.Fatal("referer preserved")
		}
		for _, k := range []string{"X-Hwid", "X-Device-OS", "X-Ver-Os", "X-Device-Model", "X-Custom", "If-None-Match"} {
			if (r.Header.Get(k) != "") != (i == 0) {
				t.Fatalf("chain %d: unexpected %s", i, k)
			}
		}
	}
}
