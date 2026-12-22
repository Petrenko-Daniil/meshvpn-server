package probesink

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
