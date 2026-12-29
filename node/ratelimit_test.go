package node

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

type fakeClock struct {
	ms       atomic.Int64
	lastWait atomic.Int64
	armed    chan int64
}

func newFakeClock(ms int64) *fakeClock {
	c := &fakeClock{armed: make(chan int64, 16)}
	c.ms.Store(ms)
	return c
}

func (c *fakeClock) Now() int64 { return c.ms.Load() }

func (c *fakeClock) AfterFunc(delay int64, _ func()) env.Timer {
	c.lastWait.Store(delay)
	select {
	case c.armed <- delay:
	default:
	}
	return fakeTimer{}
}

type fakeTimer struct{}

func (fakeTimer) Stop() bool { return true }

func TestParseRetryAfter(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"  ", 0},
		{"0", 0},
		{"-3", 0},
		{"abc", 0},
		{"5", 5},
		{" 12 ", 12},
		{"999999", int(maxRateLimitBackoff / time.Second)},
	}
	for _, tc := range cases {
		if got := parseRetryAfter(tc.in); got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestDaemonFetchBundleRateLimitedRetryAfterAndBackoff(t *testing.T) {
	t.Parallel()

	authSignPriv, err := crypto.GenerateKey(auditRand{})
	if err != nil {
		t.Fatalf("GenerateKey(auth): %v", err)
	}
	authSignPub := authSignPriv.Public()
	nodePriv, err := crypto.GenerateKey(auditRand{})
	if err != nil {
		t.Fatalf("GenerateKey(node): %v", err)
	}
	nodePub := nodePriv.Public()
	var nodeID [32]byte
	copy(nodeID[:], nodePub[:])
	nodeBoxPriv, _, err := crypto.GenerateBoxKey(auditRand{})
	if err != nil {
		t.Fatalf("GenerateBoxKey: %v", err)
	}

	nowMs := int64(1_700_000_000_000)
	cert, err := keys.Ed25519LeafCert(authSignPriv, auditRand{}, time.UnixMilli(nowMs))
	if err != nil {
		t.Fatalf("Ed25519LeafCert: %v", err)
	}

	var mode atomic.Int32 // 0: CBOR 429 Retry-After: 5, 1: raw 429 Retry-After: 3, 2: 200 NotModified
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "application/cbor")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			b, _ := (&sync.ErrorResponse{Code: sync.CodeRateLimited, Detail: "slow down"}).Encode()
			_, _ = w.Write(b)
		case 1:
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("too many requests"))
		default:
			w.Header().Set("Content-Type", "application/cbor")
			w.WriteHeader(http.StatusOK)
			b, encErr := (&sync.GetBundleResponse{
				Version:   sync.ProtocolVersion,
				Status:    sync.BundleNotModified,
				ChainHead: make([]byte, 32),
				OpsDigest: make([]byte, 32),
			}).Encode()
			if encErr != nil {
				t.Errorf("Encode GetBundleResponse: %v", encErr)
				return
			}
			_, _ = w.Write(b)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()

	clk := newFakeClock(nowMs)
	d, err := NewDaemon(Config{
		NetworkID:    chain.Hash{1},
		NodeID:       nodeID,
		SignKey:      nodePriv,
		BoxKey:       nodeBoxPriv,
		Authorities:  []config.AuthorityPeer{{URL: srv.URL, SignKey: string(encodeHex(authSignPub[:]))}},
		PollInterval: time.Second,
		PollJitter:   0,
		Engine:       &auditEngine{},
		Compiler:     &auditCompiler{},
		Clock:        clk,
		Rand:         auditRand{},
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() { _ = d.Close() }()

	// 1st 429 (CBOR): preserves Retry-After=5s and waits 5s.
	err = d.SyncOnce(context.Background())
	var se *sync.Error
	if !errors.As(err, &se) || se.Code != sync.CodeRateLimited || se.RetryAfter != 5 {
		t.Fatalf("1st SyncOnce err = %v (se=%+v), want rate_limited RetryAfter=5", err, se)
	}
	if got := d.nextWakeDelay(); got != 5*time.Second {
		t.Fatalf("after 1st 429: nextWakeDelay = %v, want 5s", got)
	}

	// 2nd 429 (non-CBOR fallback): preserves Retry-After=3s and doubles backoff to 10s.
	clk.ms.Store(nowMs + 5_000)
	mode.Store(1)
	err = d.SyncOnce(context.Background())
	se = nil
	if !errors.As(err, &se) || se.Code != sync.CodeRateLimited || se.RetryAfter != 3 {
		t.Fatalf("2nd SyncOnce err = %v (se=%+v), want rate_limited RetryAfter=3", err, se)
	}
	if got := d.nextWakeDelay(); got != 10*time.Second {
		t.Fatalf("after 2nd 429: nextWakeDelay = %v, want 10s", got)
	}

	// Repeated 429s cap at maxRateLimitBackoff (5m).
	candKey := authorityCandidateKey(authorityCandidate{peer: d.cfg.Authorities[0]})
	for range 10 {
		d.recordAuthorityRateLimit(candKey, 1, clk.Now())
	}
	if got := d.nextWakeDelay(); got != maxRateLimitBackoff {
		t.Fatalf("capped backoff: nextWakeDelay = %v, want %v", got, maxRateLimitBackoff)
	}

	// Successful sync after backoff elapses resets backoff to normal poll interval.
	// Spec §4.8 rejects BundleNotModified without a local bundle, so seed one.
	clk.ms.Store(clk.Now() + maxRateLimitBackoff.Milliseconds())
	d.mu.Lock()
	d.local = &bundle.Local{Seq: 1}
	d.hasLastGood = true
	d.mu.Unlock()
	mode.Store(2)
	if err := d.SyncOnce(context.Background()); err != nil {
		t.Fatalf("recovery SyncOnce: %v", err)
	}
	if got := d.nextWakeDelay(); got != time.Second {
		t.Fatalf("after recovery: nextWakeDelay = %v, want 1s", got)
	}

	// Verify Run() arms the injected clock timer with the Retry-After backoff
	// (no wall-clock sleep).
	mode.Store(0)
	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- d.Run(runCtx)
	}()
	select {
	case armedMs := <-clk.armed:
		if armedMs != 5_000 {
			t.Fatalf("Run() armed timer for %dms, want 5000ms", armedMs)
		}
	case <-time.After(5 * time.Second):
		runCancel()
		t.Fatal("timed out waiting for Run() to arm backoff timer")
	}
	runCancel()
	if err := <-runDone; err != nil {
		t.Fatalf("Run() returned unexpected error: %v", err)
	}
}

func TestComputeNextChangeUnixIgnoresPastCompilerNext(t *testing.T) {
	t.Parallel()
	const nowSec = int64(1_700_000_000)
	if got := computeNextChangeUnix(nil, nowSec, nowSec); got != 0 {
		t.Fatalf("compilerNext==nowSec: got %d, want 0", got)
	}
	if got := computeNextChangeUnix(nil, nowSec-10, nowSec); got != 0 {
		t.Fatalf("compilerNext<nowSec: got %d, want 0", got)
	}
	if got := computeNextChangeUnix(nil, nowSec+5, nowSec); got != nowSec+5 {
		t.Fatalf("compilerNext>nowSec: got %d, want %d", got, nowSec+5)
	}
	ns := &bundle.NodeSlots{SecretGen: 2, GRotatedAt: uint64(nowSec), GGrace: 3}
	if got := computeNextChangeUnix(ns, nowSec-1, nowSec); got != nowSec+3 {
		t.Fatalf("past compilerNext with active g_grace: got %d, want %d", got, nowSec+3)
	}
}

func encodeHex(b []byte) []byte {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return out
}

func TestDaemonRateLimitIsPerAuthority(t *testing.T) {
	t.Parallel()

	authAPriv, err := crypto.GenerateKey(auditRand{})
	if err != nil {
		t.Fatal(err)
	}
	authAPub := authAPriv.Public()
	authBPriv, err := crypto.GenerateKey(auditRand{})
	if err != nil {
		t.Fatal(err)
	}
	authBPub := authBPriv.Public()
	nodePriv, err := crypto.GenerateKey(auditRand{})
	if err != nil {
		t.Fatal(err)
	}
	nodePub := nodePriv.Public()
	var nodeID [32]byte
	copy(nodeID[:], nodePub[:])
	nodeBoxPriv, _, err := crypto.GenerateBoxKey(auditRand{})
	if err != nil {
		t.Fatal(err)
	}

	nowMs := int64(1_700_000_000_000)
	certA, err := keys.Ed25519LeafCert(authAPriv, auditRand{}, time.UnixMilli(nowMs))
	if err != nil {
		t.Fatal(err)
	}
	certB, err := keys.Ed25519LeafCert(authBPriv, auditRand{}, time.UnixMilli(nowMs))
	if err != nil {
		t.Fatal(err)
	}

	var hitsA atomic.Int32
	srvA := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitsA.Add(1)
		w.Header().Set("Content-Type", "application/cbor")
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		b, _ := (&sync.ErrorResponse{Code: sync.CodeRateLimited, Detail: "slow down"}).Encode()
		_, _ = w.Write(b)
	}))
	srvA.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certA}}
	srvA.StartTLS()
	defer srvA.Close()

	var bMode atomic.Int32 // 0: 503, 1: 200 NotModified
	var hitsB atomic.Int32
	srvB := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitsB.Add(1)
		if bMode.Load() == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
		b, _ := (&sync.GetBundleResponse{
			Version:   sync.ProtocolVersion,
			Status:    sync.BundleNotModified,
			ChainHead: make([]byte, 32),
			OpsDigest: make([]byte, 32),
		}).Encode()
		_, _ = w.Write(b)
	}))
	srvB.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certB}}
	srvB.StartTLS()
	defer srvB.Close()

	clk := newFakeClock(nowMs)
	d, err := NewDaemon(Config{
		NetworkID: chain.Hash{1},
		NodeID:    nodeID,
		SignKey:   nodePriv,
		BoxKey:    nodeBoxPriv,
		Authorities: []config.AuthorityPeer{
			{URL: srvA.URL, SignKey: string(encodeHex(authAPub[:]))},
			{URL: srvB.URL, SignKey: string(encodeHex(authBPub[:]))},
		},
		PollInterval: time.Second,
		PollJitter:   0,
		Engine:       &auditEngine{},
		Compiler:     &auditCompiler{},
		Clock:        clk,
		Rand:         auditRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	// Seed local bundle so BundleNotModified is accepted on recovery.
	d.mu.Lock()
	d.local = &bundle.Local{Seq: 1}
	d.hasLastGood = true
	d.mu.Unlock()

	// Round 1: A returns 429 (60s), B returns 503.
	if err := d.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected round 1 error")
	}
	if hitsA.Load() != 1 || hitsB.Load() != 1 {
		t.Fatalf("round 1 hits: A=%d B=%d, want 1, 1", hitsA.Load(), hitsB.Load())
	}
	// B is not rate-limited, so nextWakeDelay must stay at PollInterval (1s),
	// not 60s from A.
	if got := d.nextWakeDelay(); got != time.Second {
		t.Fatalf("nextWakeDelay with healthy peer B = %v, want 1s", got)
	}

	// Round 2 (+1s): B recovers; A is still in its 60s backoff and must NOT be dialed.
	clk.ms.Store(nowMs + 1_000)
	bMode.Store(1)
	if err := d.SyncOnce(context.Background()); err != nil {
		t.Fatalf("round 2 SyncOnce failed: %v", err)
	}
	if hitsA.Load() != 1 {
		t.Fatalf("rate-limited authority A received %d hits during 60s backoff, want 1", hitsA.Load())
	}
	if hitsB.Load() != 2 {
		t.Fatalf("authority B hits = %d, want 2", hitsB.Load())
	}
}

func TestDaemonRateLimitDoesNotDelayLocalKeyExpiry(t *testing.T) {
	t.Parallel()

	authPriv, err := crypto.GenerateKey(auditRand{})
	if err != nil {
		t.Fatal(err)
	}
	authPub := authPriv.Public()
	nodePriv, err := crypto.GenerateKey(auditRand{})
	if err != nil {
		t.Fatal(err)
	}
	nodePub := nodePriv.Public()
	var nodeID [32]byte
	copy(nodeID[:], nodePub[:])
	nodeBoxPriv, _, err := crypto.GenerateBoxKey(auditRand{})
	if err != nil {
		t.Fatal(err)
	}

	nowMs := int64(1_700_000_000_000)
	nowSec := nowMs / 1000
	cert, err := keys.Ed25519LeafCert(authPriv, auditRand{}, time.UnixMilli(nowMs))
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/cbor")
		w.Header().Set("Retry-After", "300")
		w.WriteHeader(http.StatusTooManyRequests)
		b, _ := (&sync.ErrorResponse{Code: sync.CodeRateLimited, Detail: "slow down"}).Encode()
		_, _ = w.Write(b)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	clk := newFakeClock(nowMs)
	d, err := NewDaemon(Config{
		NetworkID:    chain.Hash{1},
		NodeID:       nodeID,
		SignKey:      nodePriv,
		BoxKey:       nodeBoxPriv,
		Authorities:  []config.AuthorityPeer{{URL: srv.URL, SignKey: string(encodeHex(authPub[:]))}},
		PollInterval: 30 * time.Second,
		PollJitter:   0,
		Engine:       &auditEngine{},
		Compiler:     &auditCompiler{},
		Clock:        clk,
		Rand:         auditRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	// Seed an active bundle with K_N[1] expiring in 2 seconds (g_rotated_at=nowSec, g_grace=2).
	d.mu.Lock()
	d.lastVerified = &bundle.Verified{
		Bundle: &bundle.NetworkBundle{
			NodeSlots: &bundle.NodeSlots{
				SecretGen:  2,
				GRotatedAt: uint64(nowSec),
				GGrace:     2,
			},
		},
	}
	d.activeKeys[1] = [bundle.NodeKeySize]byte{0x11}
	d.activeKeys[2] = [bundle.NodeKeySize]byte{0x22}
	d.nextChangeUnix = nowSec + 2
	d.mu.Unlock()

	// Authority returns 429 with Retry-After: 300s.
	_ = d.SyncOnce(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("initial hits = %d, want 1", hits.Load())
	}

	// nextWakeDelay must NOT delay the local key expiry at +2s!
	if got := d.nextWakeDelay(); got > 2*time.Second {
		t.Fatalf("nextWakeDelay = %v, want <= 2s so K_N[g-1] expires on time", got)
	}

	// Advance 2s and run SyncOnce: K_N[1] must be pruned locally without
	// dialing the rate-limited authority!
	clk.ms.Store(nowMs + 2_000)
	_ = d.SyncOnce(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("rate-limited authority received %d hits before 300s Retry-After, want 1", hits.Load())
	}
	d.mu.Lock()
	_, hasOldKey := d.activeKeys[1]
	_, hasNewKey := d.activeKeys[2]
	d.mu.Unlock()
	if hasOldKey {
		t.Fatal("expired K_N[g-1] was not deleted on time during HTTP 429 backoff")
	}
	if !hasNewKey {
		t.Fatal("active K_N[g] was unexpectedly deleted")
	}
}
