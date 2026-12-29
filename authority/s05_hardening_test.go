package authority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/sync"
)

type readCountingBody struct {
	data  []byte
	off   int
	reads atomic.Int32
}

func (b *readCountingBody) Read(p []byte) (int, error) {
	b.reads.Add(1)
	if b.off >= len(b.data) {
		return 0, io.EOF
	}
	n := copy(p, b.data[b.off:])
	b.off += n
	return n, nil
}

func (b *readCountingBody) Close() error { return nil }

func TestBootstrapSubmitOpRateLimitedBeforeBodyRead(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 2}

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             sync.NewMemStore(), // empty store: bootstrap window open
		Clock:             clk,
		Rand:              realRand{},
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	unknownLeaf := mustParseLeafCert(t, makeKey(t, 0x91), clk.Now())
	payload := bytes.Repeat([]byte{0xa0}, 4096)

	call := func() (int, int32) {
		body := &readCountingBody{data: payload}
		r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathSubmitOp, body)
		r.RemoteAddr = "192.0.2.40:5000"
		r.Header.Set("Content-Type", "application/cbor")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		w := httptest.NewRecorder()
		srv.handleSubmitOp(w, r)
		return w.Code, body.reads.Load()
	}

	// First 2 attempts consume burst.
	for i := range 2 {
		code, _ := call()
		if code != http.StatusUnauthorized {
			t.Fatalf("bootstrap attempt %d = %d, want 401", i+1, code)
		}
	}
	// 3rd attempt must be rate limited BEFORE reading the body.
	code, reads := call()
	if code != http.StatusTooManyRequests {
		t.Fatalf("3rd bootstrap attempt = %d, want 429", code)
	}
	if reads != 0 {
		t.Fatalf("rate-limited bootstrap SubmitOp read body %d times, want 0", reads)
	}
}

func TestExhaustedFailedAuthSkipsSnapshotForUnknownCreds(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	cs := &countingOpsDigestStore{Store: loadStore(t, tn, true)}

	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	limits.Health = sync.RateLimitRule{RatePerMin: 1, Burst: 2}

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             cs,
		Clock:             clk,
		Rand:              realRand{},
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Warm the snapshot once.
	if _, err := srv.snapshot(clk.Now()); err != nil {
		t.Fatal(err)
	}

	const natIP = "192.0.2.50:4444"
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xee}, 24))
	unknownLeaf := mustParseLeafCert(t, makeKey(t, 0x92), clk.Now())
	chBody, _ := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		DeviceID:  tn.deviceID,
	}).Encode()
	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()

	// Exhaust failed-auth budgets on challenge, bundle, subscription, and health.
	for range 3 {
		r1 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
		r1.RemoteAddr = natIP
		r1.Header.Set("Content-Type", "application/cbor")
		r1.Header.Set("Authorization", "Bearer "+bogusTok)
		srv.handleGetBundleChallenge(httptest.NewRecorder(), r1)

		r2 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
		r2.RemoteAddr = natIP
		r2.Header.Set("Content-Type", "application/cbor")
		r2.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		srv.handleGetBundle(httptest.NewRecorder(), r2)

		r3 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+bogusTok, nil)
		r3.RemoteAddr = natIP
		srv.handleGetSubscription(httptest.NewRecorder(), r3)

		r4 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathHealth, nil)
		r4.RemoteAddr = natIP
		r4.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		srv.handleHealth(httptest.NewRecorder(), r4)
	}

	opsCallsBefore := cs.opsDigestCalls.Load()
	for i := range 10 {
		tok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(0x10 + i)}, 24))

		r1 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
		r1.RemoteAddr = natIP
		r1.Header.Set("Content-Type", "application/cbor")
		r1.Header.Set("Authorization", "Bearer "+tok)
		w1 := httptest.NewRecorder()
		srv.handleGetBundleChallenge(w1, r1)
		if w1.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus challenge %d = %d, want 429", i, w1.Code)
		}

		r2 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
		r2.RemoteAddr = natIP
		r2.Header.Set("Content-Type", "application/cbor")
		r2.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		w2 := httptest.NewRecorder()
		srv.handleGetBundle(w2, r2)
		if w2.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus bundle %d = %d, want 429", i, w2.Code)
		}

		r3 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+tok, nil)
		r3.RemoteAddr = natIP
		w3 := httptest.NewRecorder()
		srv.handleGetSubscription(w3, r3)
		if w3.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus subscription %d = %d, want 429", i, w3.Code)
		}

		r4 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathHealth, nil)
		r4.RemoteAddr = natIP
		r4.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		w4 := httptest.NewRecorder()
		srv.handleHealth(w4, r4)
		if w4.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus health cert %d = %d, want 429", i, w4.Code)
		}
	}
	if got := cs.opsDigestCalls.Load() - opsCallsBefore; got != 0 {
		t.Fatalf("exhausted unknown-credential flood called OpsDigest %d times, want 0", got)
	}

	// Legitimate callers behind the SAME exhausted NAT IP must still succeed!
	_, devTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	rDev := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
	rDev.RemoteAddr = natIP
	rDev.Header.Set("Content-Type", "application/cbor")
	rDev.Header.Set("Authorization", "Bearer "+devTok)
	wDev := httptest.NewRecorder()
	srv.handleGetBundleChallenge(wDev, rDev)
	if wDev.Code != http.StatusOK {
		t.Fatalf("legitimate device behind exhausted NAT IP = %d, want 200", wDev.Code)
	}

	nodeLeaf := mustParseLeafCert(t, tn.nodeSign, clk.Now())
	rNode := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
	rNode.RemoteAddr = natIP
	rNode.Header.Set("Content-Type", "application/cbor")
	rNode.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{nodeLeaf}}
	wNode := httptest.NewRecorder()
	srv.handleGetBundle(wNode, rNode)
	if wNode.Code != http.StatusOK {
		t.Fatalf("legitimate node behind exhausted NAT IP = %d, want 200", wNode.Code)
	}

	_, subTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	rSub := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+subTok, nil)
	rSub.RemoteAddr = natIP
	wSub := httptest.NewRecorder()
	srv.handleGetSubscription(wSub, rSub)
	if wSub.Code != http.StatusOK {
		t.Fatalf("legitimate subscription behind exhausted NAT IP = %d, want 200", wSub.Code)
	}
}

type blockingCompiler struct {
	inner   Compiler
	entered chan struct{}
	release chan struct{}
	active  atomic.Int32
	peak    atomic.Int32
}

func (c *blockingCompiler) CompileBundle(ctx context.Context, req BundleRequest) (*bundle.NetworkBundle, error) {
	cur := c.active.Add(1)
	for {
		p := c.peak.Load()
		if cur <= p || c.peak.CompareAndSwap(p, cur) {
			break
		}
	}
	defer c.active.Add(-1)
	select {
	case c.entered <- struct{}{}:
	default:
	}
	<-c.release
	return c.inner.CompileBundle(ctx, req)
}

func (c *blockingCompiler) CompileSubscription(ctx context.Context, req SubscriptionRequest) ([]byte, string, error) {
	return c.inner.CompileSubscription(ctx, req)
}

func TestHTTPServerMaxHeaderBytesAndCompileConcurrencyLimit(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	bc := &blockingCompiler{
		inner:   &DefaultCompiler{Rand: realRand{}},
		entered: make(chan struct{}, 16),
		release: make(chan struct{}),
	}
	limits := sync.DefaultRateLimits()
	limits.GetBundle = sync.RateLimitRule{RatePerMin: 6000, Burst: 100}

	srv, err := NewServer(ServerConfig{
		NetworkID:             tn.netID,
		AuthorityID:           tn.auth1ID,
		SignKey:               tn.auth1Sign,
		IssuerKey:             tn.issuer1,
		ListenAddr:            "127.0.0.1:0",
		Store:                 st,
		Clock:                 clk,
		Rand:                  realRand{},
		RateLimiter:           sync.NewRateLimiter(clk, limits),
		Compiler:              bc,
		Secrets:               tn.secrets,
		LeaseInterval:         -1,
		MaxConcurrentCompiles: 2,
		MaxCompileQueue:       2,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := srv.newHTTPServer(srv.Handler(), nil)
	if httpSrv.MaxHeaderBytes <= 0 || httpSrv.MaxHeaderBytes > 32<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want in (0, 32KiB]", httpSrv.MaxHeaderBytes)
	}

	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	adminLeaf := mustParseLeafCert(t, tn.admin, clk.Now())

	// Launch 6 concurrent bundle requests: 2 compile concurrently, 2 queue and
	// succeed after release, and 2 overflow the queue with 503 + Retry-After.
	const total = 6
	codes := make([]int, total)
	retryAfters := make([]string, total)
	var wg gosync.WaitGroup
	for i := range total {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
			r.RemoteAddr = "192.0.2.60:5555"
			r.Header.Set("Content-Type", "application/cbor")
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminLeaf}}
			w := httptest.NewRecorder()
			srv.handleGetBundle(w, r)
			codes[idx] = w.Code
			retryAfters[idx] = w.Header().Get("Retry-After")
		}(i)
	}

	// Wait until 2 requests enter CompileBundle and give the remaining 4 a brief
	// moment to either queue or be rejected.
	for range 2 {
		select {
		case <-bc.entered:
		case <-time.After(2 * time.Second):
			close(bc.release)
			t.Fatal("timed out waiting for active compiles")
		}
	}
	time.Sleep(40 * time.Millisecond)
	close(bc.release)
	wg.Wait()

	if peak := bc.peak.Load(); peak > 2 {
		t.Fatalf("peak concurrent CompileBundle = %d, want <= 2", peak)
	}
	var okCnt, busyCnt int
	for i, c := range codes {
		switch c {
		case http.StatusOK:
			okCnt++
		case http.StatusServiceUnavailable:
			busyCnt++
			if retryAfters[i] == "" {
				t.Fatalf("503 response %d missing Retry-After header", i)
			}
		default:
			t.Fatalf("unexpected status %d at index %d (all=%v)", c, i, codes)
		}
	}
	if okCnt < 2 || busyCnt < 1 {
		t.Fatalf("expected both queued successes and 503 overflow rejections, got ok=%d busy=%d codes=%v", okCnt, busyCnt, codes)
	}
}
