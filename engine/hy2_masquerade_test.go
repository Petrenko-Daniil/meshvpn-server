package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"meshvpn.local/core/node"
	"meshvpn.local/engine/meshbox"
)

func TestHy2MasqueradeProbeResponsesMatchFallback(t *testing.T) {
	site := &hy2Site{dir: t.TempDir()}
	request := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://example.test"+path, nil)
		w := httptest.NewRecorder()
		site.ServeHTTP(w, r)
		return w
	}
	plain404 := request(http.MethodGet, "/ordinary-miss")
	plain405 := request(http.MethodPost, "/ordinary-miss")
	cases := []struct {
		method, path string
		want         *httptest.ResponseRecorder
	}{
		{http.MethodGet, "/v1/health", plain404}, {http.MethodGet, "/v1/ops", plain404}, {http.MethodGet, "/v1/bundle", plain404},
		{http.MethodGet, "/../v1/ops", plain404}, {http.MethodGet, "/../../etc/passwd", plain404}, {http.MethodGet, "/" + strings.Repeat("x", 300), plain404},
		{http.MethodPost, "/v1/sub/token", plain405}, {http.MethodPut, "/v1/health", plain405}, {"TRACE", "/v1/bundle", plain405},
	}
	for _, tc := range cases {
		t.Run(tc.method+"_"+tc.path, func(t *testing.T) {
			got := request(tc.method, tc.path)
			if got.Code != tc.want.Code || !reflect.DeepEqual(got.Header(), tc.want.Header()) || got.Body.String() != tc.want.Body.String() {
				t.Fatalf("response differs: got (%d, %v, %q), want (%d, %v, %q)", got.Code, got.Header(), got.Body.String(), tc.want.Code, tc.want.Header(), tc.want.Body.String())
			}
			low := strings.ToLower(got.Body.String() + got.Header().Get("Content-Type"))
			for _, leak := range []string{"meshvpn", "hysteria", "cbor", "application/cbor"} {
				if strings.Contains(low, leak) {
					t.Fatalf("response contains %q", leak)
				}
			}
		})
	}
}

func newLoopbackH3Client(t *testing.T) *http.Client {
	t.Helper()
	b, err := meshbox.New(meshbox.Options{
		RawConfig: []byte(`{"log":{"level":"error"}}`),
	})
	if err != nil {
		t.Fatalf("meshbox.New for H3 client: %v", err)
	}
	if err := b.Start(); err != nil {
		t.Fatalf("meshbox.Start for H3 client: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	tr, err := httpclient.NewTransport(b.Context(), logger.NOP(), "probe", option.HTTPClientOptions{
		Engine:                  "go",
		Version:                 3,
		DisableVersionFallback:  true,
		DisableEmptyDirectCheck: true,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:    true,
				ServerName: "www.example.com",
				Insecure:   true,
			},
		},
	})
	if err != nil {
		t.Fatalf("httpclient.NewTransport: %v", err)
	}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
	})
	return &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}
}

const testHy2Auth = "hy2-test-auth-1"

func startHy2MasqueradeAdapter(t *testing.T, opts Options) (*Adapter, uint16) {
	t.Helper()
	return startHy2MasqueradeAdapterWithSink(t, opts, startProbeSink(t))
}

func startHy2MasqueradeAdapterWithSink(t *testing.T, opts Options, sink netip.AddrPort) (*Adapter, uint16) {
	t.Helper()
	ks := testKeySet(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	opts.LogLevel = "error"
	opts.ProbeSinkTarget = sink
	eng, err := NewAdapterWithOptions(srv, ks, opts)
	if err != nil {
		_ = srv.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	hyPort := freeUDPPort(t)
	loop := netip.MustParseAddr("127.0.0.1")
	d := node.DesiredNode{
		NodeID:     strings.Repeat("1", 64),
		Generation: 1,
		Inbounds: []node.Inbound{
			{
				Tag:        "hy2-in",
				Transport:  node.Hysteria2,
				ListenAddr: loop,
				ListenPort: hyPort,
				Params:     node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users: []node.User{
					{Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: testHy2Auth}}},
				},
			},
		},
		ProbeSink: node.ProbeSink{Enabled: true, Port: chainSinkPort, Addrs: []netip.Addr{loop}},
	}
	if err := eng.Apply(context.Background(), d); err != nil {
		t.Fatalf("eng.Apply: %v", err)
	}
	return eng, hyPort
}

func doH3Probe(t *testing.T, client *http.Client, method string, port uint16, path string, hdr http.Header) (int, string, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, fmt.Sprintf("https://127.0.0.1:%d%s", port, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("H3 %s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
}

func TestHy2MasqueradeDefaultOff(t *testing.T) {
	_, hyPort := startHy2MasqueradeAdapter(t, Options{})
	c := newLoopbackH3Client(t)

	status, _, body := doH3Probe(t, c, http.MethodGet, hyPort, "/", nil)
	if status != http.StatusNotFound || body != notFoundBody {
		t.Fatalf("default off: GET / status = %d, want 404", status)
	}
}

// notFoundBody is the answer with masquerade off.
const notFoundBody = "404 page not found\n"

func hy2MasqDesired(gen uint64, port uint16, users []node.User) node.DesiredNode {
	return node.DesiredNode{
		NodeID:     strings.Repeat("1", 64),
		Generation: gen,
		Inbounds: []node.Inbound{{
			Tag:        "hy2-in",
			Transport:  node.Hysteria2,
			ListenAddr: netip.MustParseAddr("127.0.0.1"),
			ListenPort: port,
			Params:     node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users:      users,
		}},
	}
}

// A broken site directory must neither stop the node from starting nor block
// Apply (revocations in particular): probes get the plain 404.
func TestHy2MasqueradeUnusableDirDegrades(t *testing.T) {
	file := filepath.Join(t.TempDir(), "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	noIndex := t.TempDir()
	if err := os.WriteFile(filepath.Join(noIndex, "other.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "does-not-exist"),
		"not-a-dir": file,
		"no-index":  noIndex,
	} {
		t.Run(name, func(t *testing.T) {
			eng, hyPort := startHy2MasqueradeAdapter(t, Options{Hy2MasqueradeEnabled: true, Hy2MasqueradeDir: dir})
			status, _, body := doH3Probe(t, newLoopbackH3Client(t), http.MethodGet, hyPort, "/", nil)
			if status != http.StatusNotFound || body != notFoundBody {
				t.Fatalf("GET / = %d %q, want the plain 404", status, body)
			}
			if err := eng.Apply(context.Background(), hy2MasqDesired(2, hyPort, nil)); err != nil {
				t.Fatalf("revoking Apply: %v", err)
			}
		})
	}
}

// The degraded 404 must not differ in headers from masquerade off.
func TestHy2MasqueradeDegradedMatchesOff(t *testing.T) {
	probe := func(opts Options) http.Header {
		_, port := startHy2MasqueradeAdapter(t, opts)
		resp, err := newLoopbackH3Client(t).Get(fmt.Sprintf("https://127.0.0.1:%d/", port))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		h := resp.Header.Clone()
		if h.Get("Date") != "" {
			h.Set("Date", "set")
		}
		return h
	}
	off := probe(Options{})
	degraded := probe(Options{Hy2MasqueradeEnabled: true, Hy2MasqueradeDir: filepath.Join(t.TempDir(), "none")})
	if !reflect.DeepEqual(off, degraded) {
		t.Fatalf("404 headers: off=%v degraded=%v", off, degraded)
	}
}

func TestHy2MasqueradeSiteRemovedAfterStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "site")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("home"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, hyPort := startHy2MasqueradeAdapter(t, Options{Hy2MasqueradeEnabled: true, Hy2MasqueradeDir: dir})
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := eng.Apply(context.Background(), hy2MasqDesired(2, hyPort, nil)); err != nil {
		t.Fatalf("revoking Apply: %v", err)
	}
	status, _, _ := doH3Probe(t, newLoopbackH3Client(t), http.MethodGet, hyPort, "/", nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET / = %d, want 404", status)
	}
}

func TestHy2MasqueradeHidesPrivateEntries(t *testing.T) {
	outside := t.TempDir()
	dir := t.TempDir()
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(outside, "secret.txt"))
	write(filepath.Join(dir, "index.html"))
	write(filepath.Join(dir, ".env"))
	write(filepath.Join(dir, ".git", "config"))
	write(filepath.Join(dir, "assets", "a.txt"))
	write(filepath.Join(dir, "docs", "index.html"))
	for link, target := range map[string]string{
		"leak.txt": filepath.Join(outside, "secret.txt"),
		"leakdir":  outside,
		"alias":    "index.html",
		"env.txt":  ".env",
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	_, hyPort := startHy2MasqueradeAdapter(t, Options{Hy2MasqueradeEnabled: true, Hy2MasqueradeDir: dir})
	c := newLoopbackH3Client(t)

	for _, path := range []string{
		"/.env", "/.git/config", "/%2egit/config", "/leak.txt", "/leakdir/secret.txt",
		"/alias", "/env.txt", "/assets", "/assets/", "/../secret.txt", "/nothing",
	} {
		if status, _, body := doH3Probe(t, c, http.MethodGet, hyPort, path, nil); status != http.StatusNotFound || body != notFoundBody {
			t.Errorf("GET %s = %d %q, want the plain 404", path, status, body)
		}
	}
	for _, path := range []string{"/assets/a.txt", "/docs", "/docs/"} {
		if status, _, body := doH3Probe(t, c, http.MethodGet, hyPort, path, nil); status != http.StatusOK || body != "content" {
			t.Errorf("GET %s = %d %q, want 200", path, status, body)
		}
	}
}

func TestHy2MasqueradeStaticDir(t *testing.T) {
	dir := t.TempDir()
	const indexHTML = "<!doctype html><html><head><title>Example</title></head><body>static home</body></html>\n"
	const aboutTXT = "about page\n"
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(indexHTML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "about.txt"), []byte(aboutTXT), 0o600); err != nil {
		t.Fatal(err)
	}

	// The probe sink serves the tunnel request. Its handler snapshots the
	// sessions while the request is in flight, when the session must exist:
	// a plain proxied GET is closed upstream right after the response.
	inFlight := make(chan []node.SessionInfo, 1)
	var eng *Adapter
	sink := startProbeSinkHook(t, func() {
		sessions, err := eng.Sessions(context.Background())
		if err != nil {
			t.Errorf("Sessions during tunnel request: %v", err)
		}
		inFlight <- sessions
	})
	var hyPort uint16
	eng, hyPort = startHy2MasqueradeAdapterWithSink(t, Options{
		Hy2MasqueradeEnabled: true,
		Hy2MasqueradeDir:     dir,
	}, sink)
	c := newLoopbackH3Client(t)

	status, ct, body := doH3Probe(t, c, http.MethodGet, hyPort, "/", nil)
	if status != http.StatusOK || !strings.HasPrefix(ct, "text/html") || body != indexHTML {
		t.Fatalf("dir GET /: status=%d ct=%q body=%q", status, ct, body)
	}

	status, _, body = doH3Probe(t, c, http.MethodGet, hyPort, "/about.txt", nil)
	if status != http.StatusOK || body != aboutTXT {
		t.Fatalf("dir GET /about.txt: status=%d body=%q", status, body)
	}

	// Wrong-password POST /auth hits static handler (non-GET/HEAD -> 405).
	hdr := http.Header{}
	hdr.Set("Hysteria-Auth", "wrong-password")
	status, _, _ = doH3Probe(t, c, http.MethodPost, hyPort, "/auth", hdr)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("dir POST /auth status=%d, want 405", status)
	}

	// Valid Hysteria2 client must still tunnel traffic and respect user removal.
	verifyHy2ClientTunnel(t, hyPort, testHy2Auth, inFlight)

	if err := eng.Apply(context.Background(), node.DesiredNode{
		NodeID:     strings.Repeat("1", 64),
		Generation: 2,
		Inbounds: []node.Inbound{
			{
				Tag:        "hy2-in",
				Transport:  node.Hysteria2,
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				ListenPort: hyPort,
				Params:     node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users:      nil,
			},
		},
	}); err != nil {
		t.Fatalf("remove user Apply: %v", err)
	}
	sessions, err := eng.Sessions(context.Background())
	if err != nil {
		t.Fatalf("Sessions after removing user: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("Sessions after removing user = %+v, want empty", sessions)
	}
}

func TestHy2MasqueradeValidationErrors(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)

	cases := []struct {
		name string
		opts Options
	}{
		{name: "dir-while-disabled", opts: Options{Hy2MasqueradeDir: t.TempDir()}},
		{name: "enabled-without-dir", opts: Options{Hy2MasqueradeEnabled: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srv.Close() }()
			if _, err := NewAdapterWithOptions(srv, ks, tc.opts); err == nil {
				t.Fatalf("NewAdapterWithOptions(%+v) = nil, want error", tc.opts)
			}
		})
	}
}

// verifyHy2ClientTunnel sends one proxied request through the Hysteria2
// inbound. inFlight must carry the sessions snapshot taken by the probe sink
// while the request was in flight.
func verifyHy2ClientTunnel(t *testing.T, hyPort uint16, password string, inFlight <-chan []node.SessionInfo) {
	t.Helper()
	socksPort := startChainClientBox(t, hyPort, password)
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", socksPort))
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	sinkURL := fmt.Sprintf("http://127.0.0.1:%d/generate_204", chainSinkPort)
	status, body, err := getBody(hc, sinkURL)
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("hy2 client tunnel: status=%d body=%q err=%v", status, body, err)
	}
	// The probe sink sent the snapshot before it wrote the response.
	if sessions := <-inFlight; len(sessions) == 0 {
		t.Fatalf("expected active session after tunnel request, got %+v", sessions)
	}
}

func TestHy2SiteServerHardening(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	site, err := startHy2Site(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = site.close() }()

	if site.srv.ErrorLog == nil || site.srv.ErrorLog.Writer() != io.Discard {
		t.Fatal("hy2Site http.Server.ErrorLog must discard output")
	}
	if site.srv.ReadHeaderTimeout <= 0 || site.srv.ReadTimeout <= 0 || site.srv.IdleTimeout <= 0 {
		t.Fatalf("hy2Site missing timeouts: rht=%v rt=%v it=%v", site.srv.ReadHeaderTimeout, site.srv.ReadTimeout, site.srv.IdleTimeout)
	}
}

func TestHy2SiteMethodsCustom404AndDirRedirect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const indexHTML = "<!doctype html><html><body>home</body></html>\n"
	const notFoundHTML = "<!doctype html><html><body>custom missing</body></html>\n"
	const docsHTML = "<!doctype html><html><body>docs</body></html>\n"
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(indexHTML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "404.html"), []byte(notFoundHTML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "index.html"), []byte(docsHTML), 0o600); err != nil {
		t.Fatal(err)
	}

	site, err := startHy2Site(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = site.close() }()

	noRedirect := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	do := func(method, reqPath string) (*http.Response, string) {
		t.Helper()
		req, rErr := http.NewRequestWithContext(context.Background(), method, site.url+reqPath, nil)
		if rErr != nil {
			t.Fatal(rErr)
		}
		resp, doErr := noRedirect.Do(req)
		if doErr != nil {
			t.Fatalf("%s %s: %v", method, reqPath, doErr)
		}
		defer func() { _ = resp.Body.Close() }()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return resp, string(body)
	}

	// Only GET and HEAD are allowed.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
		resp, body := do(method, "/")
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s / status = %d, want 405", method, resp.StatusCode)
		}
		if got := resp.Header.Get("Allow"); got != "GET, HEAD" {
			t.Errorf("%s / Allow = %q, want %q", method, got, "GET, HEAD")
		}
		if strings.Contains(body, "<a ") {
			t.Errorf("%s / body contains HTML link markup: %q", method, body)
		}
	}

	// HEAD on existing file returns 200 with headers and empty body.
	resp, body := do(http.MethodHead, "/")
	if resp.StatusCode != http.StatusOK || body != "" {
		t.Fatalf("HEAD / = (%d, %q), want (200, \"\")", resp.StatusCode, body)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("HEAD / Content-Type = %q, want text/html", resp.Header.Get("Content-Type"))
	}

	// Missing paths serve operator-provided 404.html for GET and empty body for HEAD.
	resp, body = do(http.MethodGet, "/missing")
	if resp.StatusCode != http.StatusNotFound || body != notFoundHTML {
		t.Fatalf("GET /missing = (%d, %q), want (404, %q)", resp.StatusCode, body, notFoundHTML)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET /missing Content-Type = %q, want text/html", ct)
	}
	resp, body = do(http.MethodHead, "/missing")
	if resp.StatusCode != http.StatusNotFound || body != "" {
		t.Fatalf("HEAD /missing = (%d, %q), want (404, \"\")", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Length"); got != fmt.Sprintf("%d", len(notFoundHTML)) {
		t.Fatalf("HEAD /missing Content-Length = %q, want %d", got, len(notFoundHTML))
	}

	// Directory redirect without trailing slash omits Go's default HTML body.
	resp, body = do(http.MethodGet, "/docs")
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/docs/" || body != "" {
		t.Fatalf("GET /docs = (%d, Location=%q, %q), want (301, \"/docs/\", \"\")", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	resp, body = do(http.MethodHead, "/docs")
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/docs/" || body != "" {
		t.Fatalf("HEAD /docs = (%d, Location=%q, %q), want (301, \"/docs/\", \"\")", resp.StatusCode, resp.Header.Get("Location"), body)
	}

	// Symlinked or directory 404.html is ignored and falls back to plain 404.
	symDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.html")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symDir, "404.html")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	symSite, err := startHy2Site(symDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = symSite.close() }()
	sResp, err := noRedirect.Get(symSite.url + "/missing")
	if err != nil {
		t.Fatal(err)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusNotFound || string(sBody) != notFoundBody {
		t.Fatalf("symlink 404.html GET /missing = (%d, %q), want (404, %q)", sResp.StatusCode, sBody, notFoundBody)
	}

	dir404 := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir404, "404.html"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir404, "404.html", "index.html"), []byte("nested"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirSite, err := startHy2Site(dir404, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dirSite.close() }()
	dResp, err := noRedirect.Get(dirSite.url + "/missing")
	if err != nil {
		t.Fatal(err)
	}
	dBody, _ := io.ReadAll(dResp.Body)
	_ = dResp.Body.Close()
	if dResp.StatusCode != http.StatusNotFound || string(dBody) != notFoundBody {
		t.Fatalf("directory 404.html GET /missing = (%d, %q), want (404, %q)", dResp.StatusCode, dBody, notFoundBody)
	}
}
