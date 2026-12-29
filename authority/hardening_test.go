package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/keys"
)

func TestPublicSubscriptionProbesMatchFallback(t *testing.T) {
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	srv, err := NewServer(ServerConfig{NetworkID: tn.netID, AuthorityID: tn.auth1ID, SignKey: tn.auth1Sign, IssuerKey: tn.issuer1, ListenAddr: "127.0.0.1:0", Store: sync.NewMemStore(), Clock: clk, Rand: realRand{}, Secrets: tn.secrets, LeaseInterval: -1})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.publicSubHandler()
	request := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://example.test"+path, nil)
		r.RemoteAddr = "198.51.100.20:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	plain404 := request(http.MethodGet, "/ordinary-miss")
	// Under ADR-0043 §2.3, requests outside subscription paths are site
	// requests: plain 404 with identical status, headers, and body for every
	// path and method (no 405, no Allow). Legacy root configs still route
	// /v1/sub/{single-segment} to handleGetSubscription, so those match sub404.
	sub404 := request(http.MethodGet, "/v1/sub/"+strings.Repeat("a", 32))
	cases := []struct {
		method, path string
		want         *httptest.ResponseRecorder
	}{
		{http.MethodGet, "/v1/health", plain404}, {http.MethodGet, "/v1/ops", plain404}, {http.MethodGet, "/v1/bundle", plain404},
		{http.MethodGet, "/../v1/ops", plain404},
		{http.MethodGet, "/v1/sub/short", sub404}, {http.MethodGet, "/v1/sub/" + strings.Repeat("x", 300), sub404},
		{http.MethodGet, "/v1/sub/!random-token", sub404},
		{http.MethodPost, "/ordinary-miss", plain404}, {http.MethodPut, "/v1/health", plain404},
		{http.MethodPost, "/v1/sub/a/b", plain404}, {"TRACE", "/v1/sub/..", plain404},
	}
	for _, tc := range cases {
		t.Run(tc.method+"_"+tc.path, func(t *testing.T) {
			got := request(tc.method, tc.path)
			if got.Code != tc.want.Code || !reflect.DeepEqual(got.Header(), tc.want.Header()) || got.Body.String() != tc.want.Body.String() {
				t.Fatalf("response differs: got (%d, %v, %q), want (%d, %v, %q)", got.Code, got.Header(), got.Body.String(), tc.want.Code, tc.want.Header(), tc.want.Body.String())
			}
			low := strings.ToLower(got.Body.String() + got.Header().Get("Content-Type"))
			for _, leak := range []string{"meshvpn", "cbor", "application/cbor", "authority"} {
				if strings.Contains(low, leak) {
					t.Fatalf("response contains %q", leak)
				}
			}
		})
	}
}

type failingCompiler struct {
	err error
}

func (f failingCompiler) CompileBundle(_ context.Context, _ BundleRequest) (*bundle.NetworkBundle, error) {
	return nil, f.err
}

func (f failingCompiler) CompileSubscription(_ context.Context, _ SubscriptionRequest) ([]byte, string, error) {
	return nil, "", f.err
}

type trackingBody struct {
	data []byte
	pos  int
	read int
}

func (b *trackingBody) Read(p []byte) (int, error) {
	if b.pos >= len(b.data) {
		return 0, io.EOF
	}
	n := copy(p, b.data[b.pos:])
	b.pos += n
	b.read += n
	return n, nil
}

func (b *trackingBody) Close() error { return nil }

func newHardeningServer(t *testing.T, st sync.Store, compiler Compiler, rl *sync.RateLimiter) (*testNet, *Server, string) {
	t.Helper()
	tn := newTestNet(t)
	clk := &realClock{}
	if st == nil {
		st = loadStore(t, tn, true)
	}
	srv, err := NewServer(ServerConfig{
		NetworkID:           tn.netID,
		AuthorityID:         tn.auth1ID,
		SignKey:             tn.auth1Sign,
		IssuerKey:           tn.issuer1,
		ListenAddr:          "127.0.0.1:0",
		PublicSubListenAddr: "127.0.0.1:0",
		Store:               st,
		Clock:               clk,
		Rand:                realRand{},
		RateLimiter:         rl,
		Compiler:            compiler,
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
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	return tn, srv, "https://" + srv.Addr()
}

func assertCBORErrorCode(t *testing.T, resp *http.Response, wantStatus int, wantCode string) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read error body: %v", err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d (body=%x)", resp.StatusCode, wantStatus, body)
	}
	er, err := sync.DecodeErrorResponse(body)
	if err != nil {
		t.Fatalf("decode ErrorResponse: %v (status=%d)", err, resp.StatusCode)
	}
	if er.Code != wantCode {
		t.Fatalf("error code = %q, want %q", er.Code, wantCode)
	}
}

func assertCBORErrorCodeDetail(t *testing.T, resp *http.Response, wantStatus int, wantCode, wantDetail string) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read error body: %v", err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d (body=%x)", resp.StatusCode, wantStatus, body)
	}
	er, err := sync.DecodeErrorResponse(body)
	if err != nil {
		t.Fatalf("decode ErrorResponse: %v (status=%d)", err, resp.StatusCode)
	}
	if er.Code != wantCode || er.Detail != wantDetail {
		t.Fatalf("error = (code=%q, detail=%q), want (%q, %q)", er.Code, er.Detail, wantCode, wantDetail)
	}
}

func TestAuthorityHTTPServerTimeoutDefaultsAndEnforcement(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	st := loadStore(t, tn, true)
	srv, err := NewServer(ServerConfig{
		NetworkID:           tn.netID,
		AuthorityID:         tn.auth1ID,
		SignKey:             tn.auth1Sign,
		IssuerKey:           tn.issuer1,
		ListenAddr:          "127.0.0.1:0",
		PublicSubListenAddr: "127.0.0.1:0",
		Store:               st,
		Clock:               clk,
		Rand:                realRand{},
		Secrets:             tn.secrets,
		LeaseInterval:       -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Check production defaults before overriding for the fast loopback check.
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	for name, hs := range map[string]*http.Server{"httpSrv": srv.httpSrv, "pubSrv": srv.pubSrv} {
		if hs == nil {
			t.Fatalf("%s is nil", name)
		}
		if hs.ReadHeaderTimeout <= 0 || hs.ReadTimeout <= 0 || hs.WriteTimeout <= 0 || hs.IdleTimeout <= 0 {
			t.Fatalf("%s missing timeout: rht=%v rt=%v wt=%v it=%v", name, hs.ReadHeaderTimeout, hs.ReadTimeout, hs.WriteTimeout, hs.IdleTimeout)
		}
	}
	cancel()
	_ = srv.Close()

	// Fast loopback test with short header/read/idle timeouts on both listeners.
	srvShort, err := NewServer(ServerConfig{
		NetworkID:           tn.netID,
		AuthorityID:         tn.auth1ID,
		SignKey:             tn.auth1Sign,
		IssuerKey:           tn.issuer1,
		ListenAddr:          "127.0.0.1:0",
		PublicSubListenAddr: "127.0.0.1:0",
		Store:               st,
		Clock:               clk,
		Rand:                realRand{},
		Secrets:             tn.secrets,
		LeaseInterval:       -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvShort.readHeaderTimeout = 100 * time.Millisecond
	srvShort.readTimeout = 150 * time.Millisecond
	srvShort.idleTimeout = 150 * time.Millisecond
	ctx2, cancel2 := context.WithCancel(context.Background())
	if err := srvShort.Start(ctx2); err != nil {
		cancel2()
		t.Fatal(err)
	}
	defer func() {
		cancel2()
		_ = srvShort.Close()
	}()

	pubAddr := srvShort.pubLn.Addr().String()
	dialTLS := func(addr string) *tls.Conn {
		t.Helper()
		conn, dErr := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, //nolint:gosec // loopback test
		})
		if dErr != nil {
			t.Fatal(dErr)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	waitClosed := func(label string, conn net.Conn) {
		t.Helper()
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [64]byte
		_, rErr := conn.Read(buf[:])
		if rErr == nil {
			t.Fatalf("%s: expected connection close, read succeeded", label)
		}
		var ne net.Error
		if errors.As(rErr, &ne) && ne.Timeout() {
			t.Fatalf("%s: server did not close connection before test deadline", label)
		}
	}

	// 1. Slow header on public subscription listener is closed.
	c1 := dialTLS(pubAddr)
	if _, err := c1.Write([]byte("GET /v1/health HTTP/1.1\r\nHost: x\r\n")); err != nil {
		t.Fatal(err)
	}
	waitClosed("slow-header", c1)

	// 2. Slow body on authority listener is closed after ReadTimeout.
	// Use an authenticated admin mTLS connection so the server actually reads the body.
	adminCert, err := keys.Ed25519LeafCert(tn.admin, realRand{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c2, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", srvShort.Addr(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{adminCert},
		InsecureSkipVerify: true, //nolint:gosec // loopback test
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c2.Close() })
	if _, err := c2.Write([]byte("POST " + sync.PathSubmitOp + " HTTP/1.1\r\nHost: x\r\nContent-Type: application/cbor\r\nContent-Length: 100\r\n\r\n\xa0")); err != nil {
		t.Fatal(err)
	}
	if err := c2.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var slowResp [1024]byte
	n2, rErr := c2.Read(slowResp[:])
	switch {
	case rErr == nil && bytes.Contains(slowResp[:n2], []byte("400 Bad Request")):
		// Server returned 400 after ReadTimeout expired on the body read.
	case rErr != nil:
		var ne net.Error
		if errors.As(rErr, &ne) && ne.Timeout() {
			t.Fatal("slow-body: server did not time out before test deadline")
		}
	default:
		t.Fatalf("slow-body: unexpected response %q", string(slowResp[:n2]))
	}

	// 3. Idle keep-alive connection on authority listener is closed after /v1/health.
	// On Windows a server-side close can surface on the client's write as
	// "wsasend: connection aborted". Such an attempt is retried on a fresh
	// connection; the 200 OK and the idle close are still asserted on the
	// connection that carries the request.
	healthReq := []byte("GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
	var c3 *tls.Conn
	for attempt := 1; ; attempt++ {
		c3 = dialTLS(srvShort.Addr())
		_, wErr := c3.Write(healthReq)
		if wErr == nil {
			break
		}
		if attempt == 3 {
			t.Fatalf("idle-keepalive: write health request failed after %d attempts: %v", attempt, wErr)
		}
		_ = c3.Close()
	}
	if err := c3.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, 1024)
	n, err := c3.Read(respBuf)
	if err != nil || !bytes.Contains(respBuf[:n], []byte("200 OK")) {
		t.Fatalf("health response = (%q, %v), want 200 OK", string(respBuf[:n]), err)
	}
	waitClosed("idle-keepalive", c3)
}

func TestAuthorityMethodAndContentTypeChecks(t *testing.T) {
	t.Parallel()
	tn, _, baseURL := newHardeningServer(t, nil, nil, nil)
	authPub := tn.auth1Sign.Public()
	adminClient := mTLSClient(t, tn.admin, ed25519.PublicKey(authPub[:]))
	anonClient := mTLSClient(t, crypto.PrivateKey{}, ed25519.PublicKey(authPub[:]))
	_, devTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	postPaths := []string{
		sync.PathSubmitOp,
		sync.PathSyncDigest,
		sync.PathSyncOps,
		sync.PathGetBundle,
		sync.PathGetBundleChallenge,
	}
	for _, p := range postPaths {
		client := adminClient
		bearer := ""
		if p == sync.PathGetBundleChallenge {
			client = anonClient
			bearer = devTok
		}
		// Wrong method -> 405 with empty Detail.
		req, err := http.NewRequest(http.MethodGet, baseURL+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		assertCBORErrorCodeDetail(t, resp, http.StatusMethodNotAllowed, sync.CodeBadFormat, "")

		// Unauthenticated wrong method / missing Content-Type -> 401 with empty Detail.
		unauthReq, err := http.NewRequest(http.MethodGet, baseURL+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		unauthResp, err := anonClient.Do(unauthReq)
		if err != nil {
			t.Fatal(err)
		}
		assertCBORErrorCodeDetail(t, unauthResp, http.StatusUnauthorized, sync.CodeUnauthorized, "")

		// Missing, wrong, malformed, and duplicate Content-Type -> 415 with empty Detail.
		for name, cts := range map[string][]string{
			"missing":   nil,
			"json":      {"application/json"},
			"malformed": {"application/cbor; charset="},
			"duplicate": {"application/cbor", "application/json"},
		} {
			t.Run(p+"/"+name, func(t *testing.T) {
				r, rErr := http.NewRequest(http.MethodPost, baseURL+p, bytes.NewReader([]byte{0xa0}))
				if rErr != nil {
					t.Fatal(rErr)
				}
				if bearer != "" {
					r.Header.Set("Authorization", "Bearer "+bearer)
				}
				for _, ct := range cts {
					r.Header.Add("Content-Type", ct)
				}
				rsp, doErr := client.Do(r)
				if doErr != nil {
					t.Fatal(doErr)
				}
				assertCBORErrorCodeDetail(t, rsp, sync.HTTPStatusUnsupportedMediaType, sync.CodeUnsupportedMediaType, "")
			})
		}
	}

	// GET-only endpoints reject POST with 405 (and empty Detail for CBOR Health).
	req, _ := http.NewRequest(http.MethodPost, baseURL+sync.PathHealth, bytes.NewReader([]byte{0xa0}))
	resp, err := adminClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	assertCBORErrorCodeDetail(t, resp, http.StatusMethodNotAllowed, sync.CodeBadFormat, "")

	req, _ = http.NewRequest(http.MethodPost, baseURL+sync.PathGetSubscription+"/tok", bytes.NewReader([]byte{0xa0}))
	resp, err = adminClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST GetSubscription status = %d, want 405", resp.StatusCode)
	}
}

func TestAuthorityBodySizeLimitsAndUnauthenticatedRejection(t *testing.T) {
	t.Parallel()
	tn, srv, baseURL := newHardeningServer(t, nil, nil, nil)
	authPub := tn.auth1Sign.Public()
	adminClient := mTLSClient(t, tn.admin, ed25519.PublicKey(authPub[:]))
	_, devTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		path   string
		limit  int
		bearer string
	}{
		{"SubmitOp", sync.PathSubmitOp, sync.MaxSubmitOpRequestBytes, ""},
		{"SyncDigest", sync.PathSyncDigest, sync.MaxSyncDigestRequestBytes, ""},
		{"SyncOps", sync.PathSyncOps, sync.MaxSyncOpsRequestBytes, ""},
		{"GetBundle", sync.PathGetBundle, sync.MaxGetBundleRequestBytes, ""},
		{"GetBundleChallenge", sync.PathGetBundleChallenge, sync.MaxGetBundleChallengeRequestBytes, devTok},
	}

	for _, tc := range cases {
		// 1. Declared oversized body (Content-Length > limit).
		t.Run(tc.name+"/content_length", func(t *testing.T) {
			payload := bytes.Repeat([]byte{0xa0}, tc.limit+1)
			req, rErr := http.NewRequest(http.MethodPost, baseURL+tc.path, bytes.NewReader(payload))
			if rErr != nil {
				t.Fatal(rErr)
			}
			req.Header.Set("Content-Type", "application/cbor")
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			resp, doErr := adminClient.Do(req)
			if doErr != nil {
				t.Fatal(doErr)
			}
			assertCBORErrorCode(t, resp, sync.HTTPStatusPayloadTooLarge, sync.CodePayloadTooLarge)
		})

		// 2. Chunked oversized body (Content-Length == -1).
		t.Run(tc.name+"/chunked", func(t *testing.T) {
			payload := bytes.Repeat([]byte{0xa0}, tc.limit+1)
			req, rErr := http.NewRequest(http.MethodPost, baseURL+tc.path, io.NopCloser(bytes.NewReader(payload)))
			if rErr != nil {
				t.Fatal(rErr)
			}
			req.ContentLength = -1
			req.Header.Set("Content-Type", "application/cbor")
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			resp, doErr := adminClient.Do(req)
			if doErr != nil {
				t.Fatal(doErr)
			}
			assertCBORErrorCode(t, resp, sync.HTTPStatusPayloadTooLarge, sync.CodePayloadTooLarge)
		})
	}

	// Unauthenticated callers on SubmitOp / SyncDigest / SyncOps must be rejected
	// before reading any request body bytes.
	h := srv.Handler()
	for _, p := range []string{sync.PathSubmitOp, sync.PathSyncDigest, sync.PathSyncOps} {
		tb := &trackingBody{data: bytes.Repeat([]byte{0xa0}, 1024)}
		req := httptest.NewRequest(http.MethodPost, "https://127.0.0.1"+p, tb)
		req.Header.Set("Content-Type", "application/cbor")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("anon %s status = %d, want 401", p, rec.Code)
		}
		if tb.read != 0 {
			t.Fatalf("anon %s read %d bytes from body, want 0", p, tb.read)
		}
	}
}

func TestAuthorityErrorsDoNotLeakInternals(t *testing.T) {
	t.Parallel()
	const internalMarker = "INTERNAL_SQLITE_PATH_DO_NOT_LEAK"
	fc := failingCompiler{err: errors.New("db error: " + internalMarker)}
	tn, _, baseURL := newHardeningServer(t, nil, fc, nil)
	authPub := tn.auth1Sign.Public()
	nodeClient := mTLSClient(t, tn.nodeSign, ed25519.PublicKey(authPub[:]))
	anonClient := mTLSClient(t, crypto.PrivateKey{}, ed25519.PublicKey(authPub[:]))

	// GetBundle compiler failure returns generic 503 unavailable with empty detail.
	reqBody, err := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := nodeClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	rawErr, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != sync.HTTPStatusServiceUnavailable {
		t.Fatalf("GetBundle error status = %d, want 503", resp.StatusCode)
	}
	if bytes.Contains(rawErr, []byte(internalMarker)) {
		t.Fatalf("GetBundle error leaked internal marker: %q", string(rawErr))
	}
	er, err := sync.DecodeErrorResponse(rawErr)
	if err != nil || er.Code != sync.CodeUnavailable || er.Detail != "" {
		t.Fatalf("GetBundle ErrorResponse = (%+v, %v), want code=unavailable detail=\"\"", er, err)
	}

	// GetSubscription compiler failure returns generic plain-text 503 without marker.
	_, subTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	sResp, err := anonClient.Get(baseURL + sync.PathGetSubscription + "/" + subTok + "?format=links")
	if err != nil {
		t.Fatal(err)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GetSubscription error status = %d, want 503", sResp.StatusCode)
	}
	if strings.Contains(string(sBody), internalMarker) {
		t.Fatalf("GetSubscription error leaked internal marker: %q", string(sBody))
	}
}

func TestAuthoritySubscriptionUnknownTokensDoNotGrowRateLimiter(t *testing.T) {
	t.Parallel()
	clk := newFixedClock(time.Now().UnixMilli())
	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	rl := sync.NewRateLimiter(clk, limits)

	tn, srv, baseURL := newHardeningServer(t, nil, nil, rl)
	srv.failedAuthLimiter = newPreAuthLimiter(clk, limits, sync.DefaultMaxRateLimitBuckets)
	authPub := tn.auth1Sign.Public()
	anonClient := mTLSClient(t, crypto.PrivateKey{}, ed25519.PublicKey(authPub[:]))

	bucketCount := func() int {
		v := reflect.ValueOf(rl).Elem().FieldByName("buckets")
		if !v.IsValid() || v.Kind() != reflect.Map {
			t.Fatal("expected RateLimiter.buckets map")
		}
		return v.Len()
	}

	// Prime the single loopback IP bucket.
	bogus := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 24))
	resp, err := anonClient.Get(baseURL + sync.PathGetSubscription + "/" + bogus)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown token status = %d, want 404", resp.StatusCode)
	}
	baseBuckets := bucketCount()

	// Send 50 distinct valid-length and wrong-length unknown tokens; no new buckets may appear.
	for i := range 50 {
		var tok string
		if i%2 == 0 {
			tok = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 2)}, 24))
		} else {
			tok = strings.Repeat("a", i+1)
		}
		r, rErr := anonClient.Get(baseURL + sync.PathGetSubscription + "/" + tok)
		if rErr != nil {
			t.Fatal(rErr)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown token %d status = %d, want 404", i, r.StatusCode)
		}
	}
	if got := bucketCount(); got != baseBuckets {
		t.Fatalf("unknown subscription tokens grew RateLimiter buckets from %d to %d", baseBuckets, got)
	}

	// Valid token still succeeds and creates exactly one tok: bucket.
	_, validTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	vResp, err := anonClient.Get(baseURL + sync.PathGetSubscription + "/" + validTok)
	if err != nil {
		t.Fatal(err)
	}
	_ = vResp.Body.Close()
	if vResp.StatusCode != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", vResp.StatusCode)
	}
	if got := bucketCount(); got != baseBuckets+1 {
		t.Fatalf("valid token bucket count = %d, want %d", got, baseBuckets+1)
	}

	// Also verify wrong-length tokens return 404 on an empty store (before snapshot lookup).
	emptySrv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         sync.NewMemStore(),
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://127.0.0.1"+sync.PathGetSubscription+"/short", nil)
	rec := httptest.NewRecorder()
	emptySrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("empty-store short token status = %d, want 404", rec.Code)
	}
	if srv.PopStore().Len() != 0 {
		t.Fatalf("PopStore.Len = %d, want 0", srv.PopStore().Len())
	}
}

// A valid subscription token must not be charged to the per-IP budget, so users
// behind one CGNAT address do not block each other. Invalid tokens from the same
// IP still exhaust the strict per-IP budget (token guessing protection).
func TestAuthoritySubscriptionValidTokenNotChargedToIPBudget(t *testing.T) {
	t.Parallel()
	clk := newFixedClock(time.Now().UnixMilli())
	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 5}
	rl := sync.NewRateLimiter(clk, limits)

	tn, srv, baseURL := newHardeningServer(t, nil, nil, rl)
	srv.failedAuthLimiter = newPreAuthLimiter(clk, limits, sync.DefaultMaxRateLimitBuckets)
	authPub := tn.auth1Sign.Public()
	client := mTLSClient(t, crypto.PrivateKey{}, ed25519.PublicKey(authPub[:]))

	get := func(tok string) int {
		t.Helper()
		resp, err := client.Get(baseURL + sync.PathGetSubscription + "/" + tok)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	bogus := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 24))
	for i := range 5 {
		if got := get(bogus); got != http.StatusNotFound {
			t.Fatalf("unknown token %d status = %d, want 404", i, got)
		}
	}
	if got := get(bogus); got != http.StatusTooManyRequests {
		t.Fatalf("unknown token past per-IP burst status = %d, want 429", got)
	}

	_, validTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if got := get(validTok); got != http.StatusOK {
			t.Fatalf("valid token %d behind exhausted IP budget status = %d, want 200", i, got)
		}
	}
}

func TestAuthorityTLSALPNAndSubscriptionFormatOrder(t *testing.T) {
	t.Parallel()
	clk := newFixedClock(time.Now().UnixMilli())
	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 3}
	rl := sync.NewRateLimiter(clk, limits)

	tn, srv, baseURL := newHardeningServer(t, nil, nil, rl)
	srv.failedAuthLimiter = newPreAuthLimiter(clk, limits, sync.DefaultMaxRateLimitBuckets)
	authPub := tn.auth1Sign.Public()
	client := mTLSClient(t, crypto.PrivateKey{}, ed25519.PublicKey(authPub[:]))

	// Both authority and public subscription listeners negotiate h2 and http/1.1.
	for name, addr := range map[string]string{
		"authority": srv.Addr(),
		"pubSub":    srv.pubLn.Addr().String(),
	} {
		for _, tc := range []struct {
			offer []string
			want  string
		}{
			{[]string{"h2", "http/1.1"}, "h2"},
			{[]string{"http/1.1"}, "http/1.1"},
		} {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{
				MinVersion:         tls.VersionTLS13,
				NextProtos:         tc.offer,
				InsecureSkipVerify: true, //nolint:gosec // loopback test
			})
			if err != nil {
				t.Fatalf("%s dial (%v): %v", name, tc.offer, err)
			}
			got := conn.ConnectionState().NegotiatedProtocol
			_ = conn.Close()
			if got != tc.want {
				t.Fatalf("%s ALPN for offer %v = %q, want %q", name, tc.offer, got, tc.want)
			}
		}
	}

	// Unknown/short tokens with bogus ?format= return 404 (not 400).
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x02}, 24))
	for _, tok := range []string{"short", bogusTok} {
		resp, err := client.Get(baseURL + sync.PathGetSubscription + "/" + tok + "?format=bogus")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || string(body) != "not found\n" {
			t.Fatalf("token %q with bogus format = (%d, %q), want (404, \"not found\\n\")", tok, resp.StatusCode, body)
		}
	}

	// Wrong-method requests also consume the per-IP rate limit budget.
	req, _ := http.NewRequest(http.MethodPost, baseURL+sync.PathGetSubscription+"/tok", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("first POST /v1/sub status = %d, want 405", resp.StatusCode)
	}
	req2, _ := http.NewRequest(http.MethodPost, baseURL+sync.PathGetSubscription+"/tok", nil)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("POST /v1/sub past per-IP burst status = %d, want 429", resp2.StatusCode)
	}
}

func TestAuthorityPublicSubNonLoopbackRequiresTLSAndUnmatchedPaths(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())

	// Non-loopback or half-configured TLS cert/key must fail to start.
	for _, tc := range []struct {
		name string
		addr string
		cert string
		key  string
	}{
		{"wildcard_no_tls", "0.0.0.0:0", "", ""},
		{"ipv6_wildcard_no_tls", "[::]:0", "", ""},
		{"empty_host_no_tls", ":0", "", ""},
		{"public_ip_no_tls", "192.0.2.10:8444", "", ""},
		{"cert_without_key", "127.0.0.1:0", "/nonexistent/cert.pem", ""},
		{"key_without_cert", "127.0.0.1:0", "", "/nonexistent/key.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, err := NewServer(ServerConfig{
				NetworkID:           tn.netID,
				AuthorityID:         tn.auth1ID,
				SignKey:             tn.auth1Sign,
				IssuerKey:           tn.issuer1,
				ListenAddr:          "127.0.0.1:0",
				PublicSubListenAddr: tc.addr,
				PublicTLSCertPath:   tc.cert,
				PublicTLSKeyPath:    tc.key,
				Store:               sync.NewMemStore(),
				Clock:               clk,
				Rand:                realRand{},
				Secrets:             tn.secrets,
				LeaseInterval:       -1,
			})
			if err != nil {
				t.Fatal(err)
			}
			err = srv.Start(context.Background())
			if err == nil {
				_ = srv.Close()
				t.Fatalf("Start(%s) = nil, want error", tc.name)
			}
			if !strings.Contains(err.Error(), "tls_cert_path") || !strings.Contains(err.Error(), "tls_key_path") {
				t.Fatalf("Start(%s) err = %q, want mention of tls_cert_path and tls_key_path", tc.name, err)
			}
		})
	}

	// Unmatched paths on the public subscription listener answer like a plain web
	// server with no Go ServeMux redirect markup.
	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 10}
	tn2, srv, _ := newHardeningServer(t, nil, nil, sync.NewRateLimiter(clk, limits))
	authPub := tn2.auth1Sign.Public()
	pubClient := mTLSClient(t, crypto.PrivateKey{}, ed25519.PublicKey(authPub[:]))
	pubClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	pubBase := "https://" + srv.pubLn.Addr().String()

	// Reference plain 404 from an unrelated site path (ADR-0043 §2.3).
	siteRefResp, err := pubClient.Get(pubBase + "/ordinary-miss")
	if err != nil {
		t.Fatal(err)
	}
	siteRefBody, _ := io.ReadAll(siteRefResp.Body)
	_ = siteRefResp.Body.Close()
	if siteRefResp.StatusCode != http.StatusNotFound || string(siteRefBody) != "404 page not found\n" {
		t.Fatalf("site ref = (%d, %q), want (404, \"404 page not found\\n\")", siteRefResp.StatusCode, siteRefBody)
	}

	// Reference response from an unknown subscription token (inside sub path).
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x07}, 24))
	refResp, err := pubClient.Get(pubBase + sync.PathGetSubscription + "/" + bogusTok)
	if err != nil {
		t.Fatal(err)
	}
	refBody, _ := io.ReadAll(refResp.Body)
	_ = refResp.Body.Close()

	for _, p := range []string{"/", "/v1/health", "/v1/bundle", "/v1/sub/../health", "/robots.txt"} {
		resp, err := pubClient.Get(pubBase + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != siteRefResp.StatusCode || !bytes.Equal(body, siteRefBody) {
			t.Errorf("GET %s = (%d, %q), want (%d, %q)", p, resp.StatusCode, body, siteRefResp.StatusCode, siteRefBody)
		}
		if got := resp.Header.Get("Content-Type"); got != siteRefResp.Header.Get("Content-Type") {
			t.Errorf("GET %s Content-Type = %q, want %q", p, got, siteRefResp.Header.Get("Content-Type"))
		}
		if strings.Contains(string(body), "<a ") {
			t.Errorf("GET %s body contains HTML link markup: %q", p, body)
		}

		hReq, _ := http.NewRequest(http.MethodHead, pubBase+p, nil)
		hResp, err := pubClient.Do(hReq)
		if err != nil {
			t.Fatalf("HEAD %s: %v", p, err)
		}
		hBody, _ := io.ReadAll(hResp.Body)
		_ = hResp.Body.Close()
		if hResp.StatusCode != http.StatusNotFound || len(hBody) != 0 {
			t.Errorf("HEAD %s = (%d, %q), want (404, \"\")", p, hResp.StatusCode, hBody)
		}

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			mReq, _ := http.NewRequest(method, pubBase+p, nil)
			mResp, err := pubClient.Do(mReq)
			if err != nil {
				t.Fatalf("%s %s: %v", method, p, err)
			}
			mBody, _ := io.ReadAll(mResp.Body)
			_ = mResp.Body.Close()
			if mResp.StatusCode != http.StatusNotFound || !bytes.Equal(mBody, siteRefBody) {
				t.Errorf("%s %s = (%d, %q), want (404, %q)", method, p, mResp.StatusCode, mBody, siteRefBody)
			}
			if allow := mResp.Header.Get("Allow"); allow != "" {
				t.Errorf("%s %s set forbidden Allow=%q", method, p, allow)
			}
		}
	}

	// Empty-store and wrong-length tokens must match an unknown token identically
	// (status, headers, body, and per-IP rate limiting).
	empLimits := sync.DefaultRateLimits()
	empLimits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	emptySrv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             sync.NewMemStore(),
		Clock:             clk,
		Rand:              realRand{},
		RateLimiter:       sync.NewRateLimiter(clk, empLimits),
		PreAuthRateLimits: &empLimits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := emptySrv.publicSubHandler()
	rec := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://127.0.0.1"+sync.PathGetSubscription+"/"+tok, nil)
		r.RemoteAddr = "198.51.100.9:12345"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	wShort := rec("short")
	wFull := rec(bogusTok)
	if wShort.Code != refResp.StatusCode || wFull.Code != refResp.StatusCode {
		t.Fatalf("empty store codes: short=%d full=%d, want %d", wShort.Code, wFull.Code, refResp.StatusCode)
	}
	if !bytes.Equal(wShort.Body.Bytes(), refBody) || !bytes.Equal(wFull.Body.Bytes(), refBody) {
		t.Fatalf("empty store bodies: short=%q full=%q, want %q", wShort.Body.String(), wFull.Body.String(), refBody)
	}
	if wShort.Header().Get("Content-Type") != wFull.Header().Get("Content-Type") {
		t.Fatalf("empty store Content-Type mismatch: %q vs %q", wShort.Header().Get("Content-Type"), wFull.Header().Get("Content-Type"))
	}
	// Third request from the same IP hits the shared per-IP rate limit.
	wLimited := rec(bogusTok)
	if wLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("empty store 3rd request status = %d, want 429", wLimited.Code)
	}
}
