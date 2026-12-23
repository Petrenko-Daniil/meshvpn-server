package authority

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/sync"
)

func unauthProbeClient(t *testing.T, useH2 bool) *http.Client {
	t.Helper()
	alpn := "http/1.1"
	if useH2 {
		alpn = "h2"
	}
	tr := &http.Transport{
		ForceAttemptHTTP2: useH2,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{alpn},
			InsecureSkipVerify: true, //nolint:gosec // loopback test
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func cloneProbeHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, v := range h {
		if strings.EqualFold(k, "Date") {
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}

type probeReply struct {
	status  int
	headers http.Header
	body    []byte
	proto   string
}

func doUnauthProbe(t *testing.T, client *http.Client, method, url string) probeReply {
	t.Helper()
	var body io.Reader
	if method == http.MethodPost || method == http.MethodPut {
		body = bytes.NewReader([]byte{0xa0}) // empty CBOR map
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	if method == http.MethodPost || method == http.MethodPut {
		req.Header.Set("Content-Type", "application/cbor")
		req.Header.Set("Accept", "application/cbor")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body %s %s: %v", method, url, err)
	}
	return probeReply{
		status:  resp.StatusCode,
		headers: cloneProbeHeaders(resp.Header),
		body:    raw,
		proto:   resp.Proto,
	}
}

func assertNoProjectLeaks(t *testing.T, label string, rep probeReply, hasSiteDir bool) {
	t.Helper()
	forbiddenHeaders := []string{
		"Server",
		"X-Powered-By",
		"X-Request-Id",
		"Retry-After",
		"WWW-Authenticate",
		"Location",
		"Profile-Update-Interval",
		"Set-Cookie",
	}
	if !hasSiteDir {
		forbiddenHeaders = append(forbiddenHeaders, "Allow")
	}
	for _, h := range forbiddenHeaders {
		if v := rep.headers.Get(h); v != "" {
			t.Errorf("%s set forbidden header %s=%q", label, h, v)
		}
	}

	var combined strings.Builder
	for k, vals := range rep.headers {
		combined.WriteString(k)
		combined.WriteByte(':')
		for _, v := range vals {
			combined.WriteString(v)
			combined.WriteByte(' ')
		}
		combined.WriteByte('\n')
	}
	combined.Write(rep.body)
	low := strings.ToLower(combined.String())

	for _, marker := range []string{
		"meshvpn",
		"meshbox",
		"meshd",
		"meshctl",
		"x-mesh",
		"x-powered",
		"application/cbor",
		"cbor",
		"authority",
		"subscription",
		"bundle",
		"oplog",
		"aum",
	} {
		if strings.Contains(low, marker) {
			t.Errorf("%s leaked %q (headers=%v body=%q)", label, marker, rep.headers, string(rep.body))
		}
	}
}

func assertTLSCertNeutral(t *testing.T, label, addr string) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, //nolint:gosec // loopback test
	})
	if err != nil {
		t.Fatalf("%s tls dial: %v", label, err)
	}
	defer func() { _ = conn.Close() }()
	cs := conn.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		t.Fatalf("%s presented no TLS certificate", label)
	}
	cert := cs.PeerCertificates[0]
	var parts []string
	parts = append(parts, cert.Subject.CommonName, cert.Issuer.CommonName)
	parts = append(parts, cert.Subject.Organization...)
	parts = append(parts, cert.Subject.OrganizationalUnit...)
	parts = append(parts, cert.Issuer.Organization...)
	parts = append(parts, cert.Issuer.OrganizationalUnit...)
	parts = append(parts, cert.DNSNames...)
	low := strings.ToLower(strings.Join(parts, " "))
	for _, marker := range []string{"meshvpn", "meshbox", "meshd", "meshctl", "authority"} {
		if strings.Contains(low, marker) {
			t.Errorf("%s TLS certificate leaked %q in %q", label, marker, low)
		}
	}
}

// TestUnauthenticatedProbesRevealNothingProjectSpecific exercises both
// authority listeners over real TLS 1.3 (HTTP/1.1 and HTTP/2) without
// credentials, with and without a static site_dir, and asserts that:
//   - project-specific and common admin/API paths match /ordinary-miss
//     identically (status, headers ignoring Date, and body);
//   - no Server, X-Powered-By, custom project headers, or project-identifying
//     strings appear in responses or the presented TLS leaf certificate;
//   - the real API and subscription handlers remain live inside their secret
//     base paths.
func TestUnauthenticatedProbesRevealNothingProjectSpecific(t *testing.T) {
	t.Parallel()
	siteDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("<!doctype html><html><body>ok</body></html>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "404.html"), []byte("<!doctype html><html><body>not found</body></html>\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	probePaths := []string{
		"/robots.txt",
		"/favicon.ico",
		"/up",
		"/health",
		"/login",
		"/admin",
		"/api/v1/health",
		"/api/v1/auth/login",
		"/v1/health",
		"/v1/ops",
		"/v1/sync/digest",
		"/v1/sync/ops",
		"/v1/bundle",
		"/v1/bundle/challenge",
		"/v1/sub",
		"/v1/sub/token",
		"/meshvpn",
		"/meshbox",
		"/meshd",
		"/metrics",
		"/debug/vars",
		testAPIPath,
		testAPIPath[:len(testAPIPath)-1] + "/v1/health",
		testAPIPath + "/v1/sub",
		testSubPath + "/v1/health",
	}
	methods := []string{
		http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
		http.MethodOptions,
	}

	configs := []struct {
		name    string
		siteDir string
	}{
		{name: "default_no_site_dir", siteDir: ""},
		{name: "with_site_dir", siteDir: siteDir},
	}

	for _, sc := range configs {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
			tn := newTestNet(t)
			clk := newFixedClock(time.Now().UnixMilli())
			srv, err := NewServer(ServerConfig{
				NetworkID:           tn.netID,
				AuthorityID:         tn.auth1ID,
				SignKey:             tn.auth1Sign,
				IssuerKey:           tn.issuer1,
				ListenAddr:          "127.0.0.1:0",
				PublicSubListenAddr: "127.0.0.1:0",
				APIPaths:            []string{testAPIPath},
				SubPaths:            []string{testSubPath},
				SiteDir:             sc.siteDir,
				Store:               loadStore(t, tn, true),
				Clock:               clk,
				Rand:                realRand{},
				Secrets:             tn.secrets,
				LeaseInterval:       -1,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			if err := srv.Start(ctx); err != nil {
				cancel()
				t.Fatal(err)
			}
			defer func() {
				cancel()
				_ = srv.Close()
			}()

			listeners := map[string]string{
				"main":   srv.Addr(),
				"pubSub": srv.pubLn.Addr().String(),
			}
			for lname, addr := range listeners {
				assertTLSCertNeutral(t, lname, addr)
			}

			for _, proto := range []struct {
				name      string
				useH2     bool
				wantProto string
			}{
				{name: "h1", useH2: false, wantProto: "HTTP/1.1"},
				{name: "h2", useH2: true, wantProto: "HTTP/2.0"},
			} {
				client := unauthProbeClient(t, proto.useH2)
				hasSite := sc.siteDir != ""

				for lname, addr := range listeners {
					base := "https://" + addr
					for _, method := range methods {
						ref := doUnauthProbe(t, client, method, base+"/ordinary-miss")
						refLabel := lname + "/" + proto.name + " " + method + " /ordinary-miss"
						if ref.proto != proto.wantProto {
							t.Fatalf("%s negotiated proto = %q, want %q", refLabel, ref.proto, proto.wantProto)
						}
						assertNoProjectLeaks(t, refLabel, ref, hasSite)

						wantStatus := http.StatusNotFound
						if hasSite && method != http.MethodGet && method != http.MethodHead {
							wantStatus = http.StatusMethodNotAllowed
						}
						if ref.status != wantStatus {
							t.Fatalf("%s status = %d, want %d", refLabel, ref.status, wantStatus)
						}

						for _, p := range probePaths {
							got := doUnauthProbe(t, client, method, base+p)
							label := lname + "/" + proto.name + " " + method + " " + p
							assertNoProjectLeaks(t, label, got, hasSite)
							if got.status != ref.status || !reflect.DeepEqual(got.headers, ref.headers) || !bytes.Equal(got.body, ref.body) {
								t.Fatalf("%s differed from /ordinary-miss: got (%d, %v, %q), want (%d, %v, %q)",
									label, got.status, got.headers, string(got.body), ref.status, ref.headers, string(ref.body))
							}
						}
					}

					// Root path: 404 without site_dir, 200 static index with site_dir, never leaking.
					root := doUnauthProbe(t, client, http.MethodGet, base+"/")
					assertNoProjectLeaks(t, lname+"/"+proto.name+" GET /", root, hasSite)
					wantRoot := http.StatusNotFound
					if hasSite {
						wantRoot = http.StatusOK
					}
					if root.status != wantRoot {
						t.Fatalf("%s/%s GET / status = %d, want %d", lname, proto.name, root.status, wantRoot)
					}
				}

				// Positive sanity check: real endpoints remain live inside secret paths.
				health := doUnauthProbe(t, client, http.MethodGet, "https://"+srv.Addr()+testAPIPath+sync.PathHealth)
				if health.status != http.StatusOK || health.headers.Get("Content-Type") != "application/cbor" {
					t.Fatalf("%s GET {api}/v1/health = (%d, %q), want (200, application/cbor)",
						proto.name, health.status, health.headers.Get("Content-Type"))
				}
				sub := doUnauthProbe(t, client, http.MethodGet, "https://"+srv.pubLn.Addr().String()+testSubPath+sync.PathGetSubscription)
				if sub.status != http.StatusUnauthorized {
					t.Fatalf("%s GET {sub}/v1/sub = %d, want 401", proto.name, sub.status)
				}
			}
		})
	}
}
