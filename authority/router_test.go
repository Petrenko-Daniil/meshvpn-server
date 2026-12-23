package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
)

const (
	testAPIPath = "/EgijRRW-by_G5ho4L5LHkQ"
	testOldPath = "/sD_7Cq8zq6yUeMcrhtoCqQ"
	testSubPath = "/d20tt69Cm5yw19K_nqWkBQ"
)

func TestClassifyRequestPathVectors(t *testing.T) {
	t.Parallel()
	vecPath := filepath.Join("..", "..", "spec", "vectors", "authority", "url.json")
	data, err := os.ReadFile(vecPath) //nolint:gosec // repo spec vector file
	if err != nil {
		t.Fatalf("read url vectors: %v", err)
	}
	var doc struct {
		Cases []struct {
			Name  string `json:"name"`
			Input struct {
				Kind     string   `json:"kind"`
				APIPaths []string `json:"api_paths"`
				SubPaths []string `json:"sub_paths"`
				Listener string   `json:"listener"`
				Path     string   `json:"path"`
			} `json:"input"`
			Expect struct {
				Class    string `json:"class"`
				Endpoint string `json:"endpoint"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse url vectors: %v", err)
	}
	count := 0
	for _, tc := range doc.Cases {
		if tc.Input.Kind != "route" {
			continue
		}
		count++
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			gotClass, gotEndpoint := classifyRequestPath(tc.Input.APIPaths, tc.Input.SubPaths, tc.Input.Listener, tc.Input.Path)
			if gotClass != tc.Expect.Class || gotEndpoint != tc.Expect.Endpoint {
				t.Fatalf("classify(%q, listener=%s) = (%q, %q), want (%q, %q)",
					tc.Input.Path, tc.Input.Listener, gotClass, gotEndpoint, tc.Expect.Class, tc.Expect.Endpoint)
			}
		})
	}
	if count == 0 {
		t.Fatal("no route vectors found in spec/vectors/authority/url.json")
	}
}

func TestSecretBasePathRoutingAndIdenticalSite404(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{testAPIPath},
		SubPaths:      []string{testSubPath},
		Store:         loadStore(t, tn, true),
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		Logger:        logger,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	mainH := srv.Handler()
	subH := srv.publicSubHandler()

	doReq := func(h http.Handler, method, target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://example.test"+target, strings.NewReader("ignored"))
		r.RemoteAddr = "198.51.100.77:12345"
		r.RequestURI = target
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Reference plain 404 from an unrelated path.
	ref := doReq(mainH, http.MethodGet, "/ordinary-miss")
	if ref.Code != http.StatusNotFound ||
		ref.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
		ref.Body.String() != "404 page not found\n" {
		t.Fatalf("reference 404 = (%d, %q, %q)", ref.Code, ref.Header().Get("Content-Type"), ref.Body.String())
	}

	// Paths outside the secret base paths (including near-misses) must match
	// /ordinary-miss identically across both listeners and all HTTP methods.
	siteTargets := []string{
		"/",
		"/index.html",
		"/v1/health",
		"/v1/ops",
		"/v1/bundle",
		"/v1/sub",
		"/v1/sub/token",
		testAPIPath,
		testAPIPath + "/",
		testAPIPath + "/v1",
		testAPIPath + "x/v1/health",
		testAPIPath[:len(testAPIPath)-1] + "/v1/health",
		strings.ToUpper(testAPIPath) + "/v1/health",
		"/%45gijRRW-by_G5ho4L5LHkQ/v1/health",
		"/" + testAPIPath + "/v1/health",
		"/../" + strings.TrimPrefix(testAPIPath, "/") + "/v1/health",
		testSubPath + "/v1/health",
		testSubPath + "/v1/sub/a/b",
		testSubPath + "/v1/sub/.",
		testSubPath + "/v1/sub/..",
		// Near-miss overlap (ADR-0043 §2.1): the API path must never serve
		// GetSubscription, even though its remainder is shaped like a
		// subscription endpoint and the API path itself is textually valid.
		testAPIPath + "/v1/sub",
		testAPIPath + "/v1/sub/",
		testAPIPath + "/v1/sub/token",
	}
	for _, target := range siteTargets {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, "TRACE"} {
			got := doReq(mainH, method, target)
			if got.Code != ref.Code || !reflect.DeepEqual(got.Header(), ref.Header()) || got.Body.String() != ref.Body.String() {
				t.Fatalf("main %s %s = (%d, %v, %q), want (%d, %v, %q)",
					method, target, got.Code, got.Header(), got.Body.String(), ref.Code, ref.Header(), ref.Body.String())
			}
			for _, hdr := range []string{"Allow", "Retry-After", "WWW-Authenticate", "Location"} {
				if v := got.Header().Get(hdr); v != "" {
					t.Fatalf("main %s %s set forbidden header %s=%q", method, target, hdr, v)
				}
			}
		}
	}

	// On the public subscription listener, API paths are also site requests.
	subSiteTargets := append(siteTargets, testAPIPath+"/v1/health", testAPIPath+"/v1/sub/abc")
	for _, target := range subSiteTargets {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
			got := doReq(subH, method, target)
			if got.Code != ref.Code || !reflect.DeepEqual(got.Header(), ref.Header()) || got.Body.String() != ref.Body.String() {
				t.Fatalf("sub %s %s = (%d, %v, %q), want (%d, %v, %q)",
					method, target, got.Code, got.Header(), got.Body.String(), ref.Code, ref.Header(), ref.Body.String())
			}
		}
	}

	// Inside the API path: /v1/health works; unknown and dot-segment paths return
	// CBOR 404 without redirects.
	hResp := doReq(mainH, http.MethodGet, testAPIPath+sync.PathHealth)
	if hResp.Code != http.StatusOK || hResp.Header().Get("Content-Type") != "application/cbor" {
		t.Fatalf("GET {api}/v1/health = (%d, %q)", hResp.Code, hResp.Header().Get("Content-Type"))
	}
	if _, derr := sync.DecodeHealthResponse(hResp.Body.Bytes()); derr != nil {
		t.Fatalf("decode HealthResponse: %v", derr)
	}
	for _, badAPI := range []string{testAPIPath + "/v1/nope", testAPIPath + "/v1/../x", testAPIPath + "/v1//health", testAPIPath + "/v1/bundle/", testAPIPath + "/v1/sub/.."} {
		resp := doReq(mainH, http.MethodGet, badAPI)
		if resp.Code != http.StatusNotFound || resp.Header().Get("Content-Type") != "application/cbor" {
			t.Fatalf("GET %s = (%d, %q), want (404, application/cbor)", badAPI, resp.Code, resp.Header().Get("Content-Type"))
		}
		if loc := resp.Header().Get("Location"); loc != "" {
			t.Fatalf("GET %s emitted redirect Location=%q", badAPI, loc)
		}
	}

	// Inside the subscription path on both listeners: missing token gives 401.
	for name, h := range map[string]http.Handler{"main": mainH, "sub": subH} {
		resp := doReq(h, http.MethodGet, testSubPath+sync.PathGetSubscription)
		if resp.Code != http.StatusUnauthorized {
			t.Fatalf("%s GET {sub}/v1/sub = %d, want 401", name, resp.Code)
		}
	}

	// Secret paths must never appear in startup logs.
	logs := logBuf.String()
	for _, secret := range []string{testAPIPath, testSubPath} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret base path leaked in logs: %s", logs)
		}
	}
}

func TestSecretBasePathStaticSiteDir(t *testing.T) {
	t.Parallel()
	siteDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("<html>ok</html>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "404.html"), []byte("<html>custom miss</html>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, ".secret"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}

	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{testAPIPath},
		SubPaths:      []string{testSubPath},
		SiteDir:       siteDir,
		Store:         loadStore(t, tn, true),
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	doGet := func(target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://example.test"+target, nil)
		r.RequestURI = target
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	idx := doGet("/")
	if idx.Code != http.StatusOK || idx.Body.String() != "<html>ok</html>\n" {
		t.Fatalf("GET / = (%d, %q), want custom index", idx.Code, idx.Body.String())
	}
	ref := doGet("/ordinary-miss")
	if ref.Code != http.StatusNotFound || ref.Body.String() != "<html>custom miss</html>\n" {
		t.Fatalf("GET /ordinary-miss = (%d, %q), want custom 404", ref.Code, ref.Body.String())
	}
	for _, probe := range []string{"/v1/health", testAPIPath[:len(testAPIPath)-1] + "/v1/health", testSubPath + "/v1/health", "/.secret"} {
		got := doGet(probe)
		if got.Code != ref.Code || got.Body.String() != ref.Body.String() {
			t.Fatalf("GET %s = (%d, %q), want identical custom 404 (%d, %q)", probe, got.Code, got.Body.String(), ref.Code, ref.Body.String())
		}
	}
	// Valid secret API path still serves CBOR.
	apiResp := doGet(testAPIPath + sync.PathHealth)
	if apiResp.Code != http.StatusOK || apiResp.Header().Get("Content-Type") != "application/cbor" {
		t.Fatalf("GET {api}/v1/health = (%d, %q), want CBOR 200", apiResp.Code, apiResp.Header().Get("Content-Type"))
	}
}

func TestSecretBasePathRotationAndLegacyWarning(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())

	// 1. Legacy omitted config serves root with warning.
	var legacyLogs bytes.Buffer
	legacySrv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         loadStore(t, tn, true),
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		Logger:        slog.New(slog.NewTextHandler(&legacyLogs, nil)),
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(legacyLogs.String(), "api_paths") || !strings.Contains(legacyLogs.String(), "sub_paths") {
		t.Fatalf("expected legacy warning mentioning api_paths and sub_paths, got: %s", legacyLogs.String())
	}
	rw := httptest.NewRecorder()
	legacySrv.Handler().ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "https://example.test"+sync.PathHealth, nil))
	if rw.Code != http.StatusOK || rw.Header().Get("Content-Type") != "application/cbor" {
		t.Fatalf("legacy GET /v1/health = (%d, %q), want CBOR 200", rw.Code, rw.Header().Get("Content-Type"))
	}

	// 2. Two paths accepted during rotation; removed path returns plain 404.
	const removedPath = "/5Cr-lWA9WYZ_uNM4SZxdbQ"
	rotSrv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{testAPIPath, testOldPath},
		SubPaths:      []string{testSubPath, ""},
		Store:         loadStore(t, tn, true),
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{testAPIPath, testOldPath} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.test"+p+sync.PathHealth, nil)
		req.RequestURI = p + sync.PathHealth
		rotSrv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/cbor" {
			t.Fatalf("rotation GET %s/v1/health = (%d, %q), want CBOR 200", p, w.Code, w.Header().Get("Content-Type"))
		}
	}
	wRem := httptest.NewRecorder()
	reqRem := httptest.NewRequest(http.MethodGet, "https://example.test"+removedPath+sync.PathHealth, nil)
	reqRem.RequestURI = removedPath + sync.PathHealth
	rotSrv.Handler().ServeHTTP(wRem, reqRem)
	if wRem.Code != http.StatusNotFound || wRem.Body.String() != "404 page not found\n" {
		t.Fatalf("removed path = (%d, %q), want plain 404", wRem.Code, wRem.Body.String())
	}
}

func TestPeerSyncKeepsBasePathAndRedactsLogsAndErrors(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st1 := loadStore(t, tn, true)
	st2 := sync.NewMemStore()

	// Auth1 serves under testAPIPath.
	auth1, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{testAPIPath},
		SubPaths:      []string{testSubPath},
		Store:         st1,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := auth1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auth1.Close() }()

	auth1Pub := tn.auth1Sign.Public()
	var syncLogs bytes.Buffer
	auth2, err := NewServer(ServerConfig{
		NetworkID:   tn.netID,
		AuthorityID: tn.auth2ID,
		SignKey:     tn.auth2Sign,
		IssuerKey:   tn.issuer2,
		ListenAddr:  "127.0.0.1:0",
		APIPaths:    []string{testOldPath},
		SubPaths:    []string{testSubPath},
		Peers: []config.AuthorityPeer{{
			NodeID:  hex.EncodeToString(tn.auth1ID[:]),
			SignKey: hex.EncodeToString(auth1Pub[:]),
			URL:     "https://" + auth1.Addr() + testAPIPath + "/",
		}},
		Store:         st2,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		Logger:        slog.New(slog.NewTextHandler(&syncLogs, nil)),
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	results := auth2.SyncOnce(context.Background())
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("SyncOnce with base path = %+v, want success", results)
	}
	if _, ok := st2.ChainHead(); !ok {
		t.Fatal("peer sync did not replicate chain head over secret base path")
	}

	// Ensure transport failure logs and errors redact the secret base path.
	_ = auth1.Close()
	failResults := auth2.SyncOnce(context.Background())
	if len(failResults) != 1 || failResults[0].Err == nil {
		t.Fatalf("expected SyncOnce error after peer closed, got %+v", failResults)
	}
	if strings.Contains(failResults[0].Err.Error(), testAPIPath) {
		t.Fatalf("peer sync error leaked secret path: %v", failResults[0].Err)
	}
	if strings.Contains(syncLogs.String(), testAPIPath) {
		t.Fatalf("peer sync logs leaked secret path: %s", syncLogs.String())
	}
	// Quick sanity check on ed25519 import usage.
	_ = ed25519.PublicKey(auth1Pub[:])
	_ = crypto.HashSize
	_ = io.Discard
}

// TestClassifyRequestPathAPIAndSubscriptionMutuallyExclusive proves that no
// request can ever be classified as both API and subscription, even when an
// API base path's remainder happens to be shaped exactly like the
// subscription endpoint (ADR-0043 §2.1: the API path serves every API
// endpoint except GetSubscription; the subscription path serves only
// GetSubscription).
func TestClassifyRequestPathAPIAndSubscriptionMutuallyExclusive(t *testing.T) {
	t.Parallel()
	apiPaths := []string{testAPIPath}
	subPaths := []string{testSubPath}

	nearMisses := []string{
		testAPIPath + "/v1/sub",
		testAPIPath + "/v1/sub/",
		testAPIPath + "/v1/sub/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
	for _, path := range nearMisses {
		class, endpoint := classifyRequestPath(apiPaths, subPaths, listenerMain, path)
		if class != routeClassSite {
			t.Fatalf("classifyRequestPath(%q) = (%q, %q), want (%q, \"\"): an API base path must never be classified as subscription delivery",
				path, class, endpoint, routeClassSite)
		}
	}

	// A genuine subscription path still classifies as subscription.
	class, endpoint := classifyRequestPath(apiPaths, subPaths, listenerMain, testSubPath+"/v1/sub/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if class != routeClassSubscription || endpoint != "/v1/sub/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("classifyRequestPath(subscription path) = (%q, %q), want (%q, /v1/sub/...)", class, endpoint, routeClassSubscription)
	}

	// A genuine API path still classifies as API.
	class, endpoint = classifyRequestPath(apiPaths, subPaths, listenerMain, testAPIPath+sync.PathHealth)
	if class != routeClassAPI || endpoint != sync.PathHealth {
		t.Fatalf("classifyRequestPath(api path) = (%q, %q), want (%q, %q)", class, endpoint, routeClassAPI, sync.PathHealth)
	}

	// isKnownAPIEndpoint must never accept a subscription-shaped endpoint:
	// classifyRequestPath relies on this never being reached, but the
	// invariant is checked directly too so a future refactor cannot silently
	// reopen the hole.
	for _, endpoint := range []string{sync.PathGetSubscription, sync.PathGetSubscription + "/", sync.PathGetSubscription + "/token"} {
		if isKnownAPIEndpoint(endpoint) {
			t.Fatalf("isKnownAPIEndpoint(%q) = true, want false: GetSubscription must never be an API endpoint", endpoint)
		}
	}
}

// TestResolveServerBasePathsRequiresBothOrNeither proves that api_paths and
// sub_paths must be configured together: setting only one must not silently
// default the other to root serving (the second defect this test file was
// extended to cover). Both omitted together is still accepted, as an
// existing configuration predating ADR-0043 across an upgrade (ADR-0043
// §2.6).
func TestResolveServerBasePathsRequiresBothOrNeither(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	if _, _, err := resolveServerBasePaths(nil, nil, logger); err != nil {
		t.Fatalf("resolveServerBasePaths(nil, nil) = %v, want no error (legacy root)", err)
	}
	if _, _, err := resolveServerBasePaths([]string{testAPIPath}, []string{testSubPath}, logger); err != nil {
		t.Fatalf("resolveServerBasePaths(both set) = %v, want no error", err)
	}
	if _, _, err := resolveServerBasePaths([]string{testAPIPath}, nil, logger); err == nil {
		t.Fatal("resolveServerBasePaths(api_paths only) = nil error, want error")
	}
	if _, _, err := resolveServerBasePaths(nil, []string{testSubPath}, logger); err == nil {
		t.Fatal("resolveServerBasePaths(sub_paths only) = nil error, want error")
	}
}

// TestNewServerRejectsPartialSecretBasePathConfig proves the same invariant
// end to end through NewServer, which is what cmd/meshd actually calls.
func TestNewServerRejectsPartialSecretBasePathConfig(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	_, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{testAPIPath},
		Store:         loadStore(t, tn, true),
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err == nil {
		t.Fatal("NewServer with api_paths set and sub_paths unset = nil error, want error")
	}
}
