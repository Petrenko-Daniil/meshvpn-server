package node

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"net"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
)

type boundedTestClock struct{}

func (boundedTestClock) Now() int64 { return time.Now().UnixMilli() }
func (boundedTestClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type boundedTestRand struct{}

func (boundedTestRand) Uint64() uint64 {
	var b [8]byte
	_, _ = crand.Read(b[:])
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}
func (boundedTestRand) IntN(n int) int {
	return int(boundedTestRand{}.Uint64() % uint64(n)) //nolint:gosec // test only
}
func (boundedTestRand) Read(p []byte) (int, error) { return crand.Read(p) }

// A listener that accepts TCP connections and never sends a byte must not
// hold fetchBundle for the whole client timeout.
func TestFetchBundleSilentAuthorityFailsInBoundedTime(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var (
		mu    gosync.Mutex
		conns []net.Conn
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})

	// Not parallel: the variable is shortened for this test only.
	old := authorityTLSHandshakeTimeout
	authorityTLSHandshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { authorityTLSHandshakeTimeout = old })

	seed := bytes.Repeat([]byte{0x47}, crypto.SeedSize)
	key, err := crypto.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: Config{SignKey: key, Rand: boundedTestRand{}, Clock: boundedTestClock{}}}
	cand := authorityCandidate{peer: config.AuthorityPeer{URL: "https://" + ln.Addr().String()}}

	start := time.Now()
	req := &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: make([]byte, 32),
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: make([]byte, 32)},
	}
	_, err = d.fetchBundle(context.Background(), cand, req)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("fetchBundle succeeded against a silent listener")
	}
	// A protocol-level rejection would also return an error quickly; the
	// test is only meaningful if the request reached the silent listener.
	if err != nil && bytes.Contains([]byte(err.Error()), []byte("bad_version")) {
		t.Fatalf("request never reached the listener: %v", err)
	}
	if elapsed < 150*time.Millisecond {
		t.Fatalf("returned after %v, before the handshake timeout; error: %v", elapsed, err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("silent authority held fetchBundle for %v; want failover well under the client timeout", elapsed)
	}
}
