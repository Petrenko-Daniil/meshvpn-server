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

	// Even with a stale/near nextChangeUnix, Retry-After backoff must win.
	d.mu.Lock()
	d.nextChangeUnix = nowMs/1000 + 1
	d.mu.Unlock()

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
	for range 10 {
		d.recordSyncOutcome(&sync.Error{Code: sync.CodeRateLimited, HTTPStatus: 429, RetryAfter: 1})
	}
	if got := d.nextWakeDelay(); got != maxRateLimitBackoff {
		t.Fatalf("capped backoff: nextWakeDelay = %v, want %v", got, maxRateLimitBackoff)
	}

	// Successful sync resets backoff to normal poll interval.
	// Spec §4.8 rejects BundleNotModified without a local bundle, so seed one.
	d.mu.Lock()
	d.local = &bundle.Local{Seq: 1}
	d.hasLastGood = true
	d.mu.Unlock()
	mode.Store(2)
	if err := d.SyncOnce(context.Background()); err != nil {
		t.Fatalf("recovery SyncOnce: %v", err)
	}
	d.mu.Lock()
	d.nextChangeUnix = 0
	d.mu.Unlock()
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
