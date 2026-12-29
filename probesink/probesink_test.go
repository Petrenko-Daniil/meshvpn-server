package probesink

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProbeSinkEndpointsAndCounting(t *testing.T) {
	t.Parallel()
	h := NewHandler(nil)
	srv := httptest.NewServer(h)
	defer srv.Close()

	// /generate_204
	resp, err := srv.Client().Get(srv.URL + "/generate_204")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("/generate_204 status = %d, want 204", resp.StatusCode)
	}

	// /ping
	resp, err = srv.Client().Get(srv.URL + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("/ping = (%d, %q), want (200, ok\\n)", resp.StatusCode, string(body))
	}

	// /bytes/1024
	resp, err = srv.Client().Get(srv.URL + "/bytes/1024")
	if err != nil {
		t.Fatal(err)
	}
	bbody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(bbody) != 1024 {
		t.Fatalf("/bytes/1024 = (%d, len=%d), want (200, len=1024)", resp.StatusCode, len(bbody))
	}

	// /bytes/invalid -> 400
	resp, err = srv.Client().Get(srv.URL + "/bytes/999999999")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("/bytes/oversized status = %d, want 400", resp.StatusCode)
	}

	// /hold
	resp, err = srv.Client().Get(srv.URL + "/hold?seconds=0.12&rate=1024")
	if err != nil {
		t.Fatal(err)
	}
	hbody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(hbody) == 0 {
		t.Fatalf("/hold = (%d, len=%d), want (200, >0)", resp.StatusCode, len(hbody))
	}

	stats := h.Stats()
	if stats.RequestsTotal != 4 || stats.Generate204 != 1 || stats.Ping != 1 || stats.Bytes != 1 || stats.Hold != 1 || stats.Errors != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats.BytesServed < 3+1024+uint64(len(hbody)) {
		t.Fatalf("BytesServed = %d, too small", stats.BytesServed)
	}
}

func TestProbeSinkRejectsPublicListen(t *testing.T) {
	t.Parallel()
	s := NewServer(nil)
	if err := s.Start("192.0.2.10:18480", nil); err == nil {
		_ = s.Close()
		t.Fatal("expected error binding probe sink to public IP")
	}
}

func TestProbeSinkHostileInputsAndTimeouts(t *testing.T) {
	t.Parallel()
	h := NewHandler(nil)
	s := NewServer(h)
	if err := s.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("missing probe-sink timeouts: rht=%v rt=%v it=%v", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %v, want 0 for /hold streaming", srv.WriteTimeout)
	}
	baseURL := "http://" + s.Addr()
	t.Cleanup(func() { _ = s.Close() })

	client := &http.Client{Timeout: 2 * time.Second}

	// Wrong methods -> 405.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req, err := http.NewRequest(m, baseURL+"/ping", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /ping status = %d, want 405", m, resp.StatusCode)
		}
	}

	// Hostile /hold query parameters including NaN and Inf -> 400.
	badHoldQueries := []string{
		"seconds=NaN",
		"seconds=Inf",
		"seconds=-Inf",
		"seconds=0",
		"seconds=-1",
		"seconds=3601",
		"seconds=abc",
		"rate=0",
		"rate=-1",
		"rate=104857601",
	}
	for _, q := range badHoldQueries {
		resp, err := client.Get(baseURL + "/hold?" + q)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("/hold?%s status = %d (body=%q), want 400", q, resp.StatusCode, string(body))
		}
	}

	// Short read and idle timeout enforcement on loopback.
	s2 := NewServer(NewHandler(nil))
	s2.readHeaderTimeout = 100 * time.Millisecond
	s2.readTimeout = 150 * time.Millisecond
	s2.idleTimeout = 150 * time.Millisecond
	if err := s2.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })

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
			t.Fatalf("%s: server did not close connection before deadline", label)
		}
	}

	// Slow header.
	c1, err := net.DialTimeout("tcp", s2.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c1.Close() })
	if _, err := c1.Write([]byte("GET /ping HTTP/1.1\r\nHost: x\r\n")); err != nil {
		t.Fatal(err)
	}
	waitClosed("slow-header", c1)

	// Idle keep-alive connection.
	c2, err := net.DialTimeout("tcp", s2.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c2.Close() })
	if _, err := c2.Write([]byte("GET /ping HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := c2.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := c2.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "200 OK") {
		t.Fatalf("/ping response = (%q, %v), want 200 OK", string(buf[:n]), err)
	}
	waitClosed("idle-keepalive", c2)
}

func TestProbeSinkCapsAndConcurrencyLimits(t *testing.T) {
	t.Parallel()

	// Verify tightened /hold caps.
	if MaxHoldSeconds > 120.0 {
		t.Fatalf("MaxHoldSeconds = %v, want <= 120", MaxHoldSeconds)
	}
	if MaxHoldRate > 10<<20 {
		t.Fatalf("MaxHoldRate = %d, want <= %d", MaxHoldRate, 10<<20)
	}

	h := NewHandler(nil)
	s := NewServer(h)
	if err := s.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	s.mu.Lock()
	maxHdr := s.srv.MaxHeaderBytes
	s.mu.Unlock()
	if maxHdr <= 0 || maxHdr > 32<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want in (0, 32KiB]", maxHdr)
	}

	baseURL := "http://" + s.Addr()
	client := &http.Client{Timeout: 5 * time.Second}

	for _, q := range []string{"seconds=121", "rate=10485761"} {
		resp, err := client.Get(baseURL + "/hold?" + q)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("/hold?%s status = %d, want 400", q, resp.StatusCode)
		}
	}

	// Verify concurrent /hold limit returns 503 when saturated.
	h2 := NewHandler(nil)
	h2.holdSem = make(chan struct{}, 2)
	s2 := NewServer(h2)
	if err := s2.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })

	url2 := "http://" + s2.Addr()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var holdResps []*http.Response
	for range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url2+"/hold?seconds=5&rate=1024", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			t.Fatalf("active /hold status = %d, want 200", resp.StatusCode)
		}
		holdResps = append(holdResps, resp)
	}
	defer func() {
		for _, r := range holdResps {
			_ = r.Body.Close()
		}
	}()

	// Third concurrent /hold must be rejected with 503.
	resp, err := client.Get(url2 + "/hold?seconds=1&rate=1024")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("saturated /hold status = %d, want 503", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("saturated /hold missing Retry-After header")
	}

	// /ping must still succeed while /hold slots are full.
	resp, err = client.Get(url2 + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/ping while /hold saturated = %d, want 200", resp.StatusCode)
	}
}

func TestProbeSinkBytesConcurrencyAndBandwidthLimit(t *testing.T) {
	t.Parallel()

	// Test /bytes concurrency limit and aggregate bandwidth pacing.
	h := NewHandler(nil)
	h.bytesSem = make(chan struct{}, 2)
	h.bwLimiter = newByteLimiter(64*1024, 16*1024) // 64 KiB/s, 16 KiB burst
	s := NewServer(h)
	if err := s.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	baseURL := "http://" + s.Addr()
	start := time.Now()
	var wg sync.WaitGroup
	statuses := make([]int, 4)
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := &http.Client{Timeout: 5 * time.Second}
			resp, err := c.Get(baseURL + "/bytes/32768")
			if err != nil {
				return
			}
			statuses[idx] = resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	okCount := 0
	for _, st := range statuses {
		if st == http.StatusOK {
			okCount++
		}
	}
	if okCount < 2 {
		t.Fatalf("expected at least 2 successful /bytes responses, got statuses=%v", statuses)
	}
	// At least 2*32KiB = 64KiB with 16KiB burst at 64KiB/s must take >= ~500ms.
	if elapsed < 350*time.Millisecond {
		t.Fatalf("aggregate bandwidth limiter did not pace /bytes: %d ok in %v", okCount, elapsed)
	}
}

func TestProbeSinkStalledWriterReleasesSlot(t *testing.T) {
	t.Parallel()

	h := NewHandler(nil)
	h.bytesSem = make(chan struct{}, 1)
	h.writeStepTimeout = 120 * time.Millisecond
	s := NewServer(h)
	if err := s.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// Open raw TCP connection, request a large /bytes transfer, and never read.
	conn, err := net.DialTimeout("tcp", s.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	if _, err := conn.Write([]byte("GET /bytes/16777216 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}

	// Wait for the server's per-write deadline to abort the stalled handler and
	// release the single /bytes semaphore slot.
	deadline := time.Now().Add(3 * time.Second)
	client := &http.Client{Timeout: 2 * time.Second}
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + s.Addr() + "/bytes/64")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("stalled /bytes writer never released its concurrency slot")
}
