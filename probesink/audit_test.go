package probesink

import (
	"io"
	"net/http"
	"testing"
	"time"
)

func TestProbeSinkErrorLogSilenced(t *testing.T) {
	t.Parallel()
	s := NewServer(NewHandler(nil))
	if err := s.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv.ErrorLog == nil || srv.ErrorLog.Writer() != io.Discard {
		t.Fatal("probesink http.Server.ErrorLog must discard output so client IPs cannot leak")
	}
}

func TestProbeSinkCloseCancelsActiveHold(t *testing.T) {
	t.Parallel()
	s := NewServer(NewHandler(nil))
	if err := s.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	url := "http://" + s.Addr() + "/hold?seconds=30&rate=1024"

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	// Read 1 byte to confirm the streaming /hold handler is active.
	var buf [1]byte
	if _, err := resp.Body.Read(buf[:]); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}

	start := time.Now()
	closeErr := s.Close()
	elapsed := time.Since(start)
	_ = resp.Body.Close()

	if closeErr != nil {
		t.Fatalf("Close() with active /hold returned error: %v (elapsed=%v)", closeErr, elapsed)
	}
	if elapsed > time.Second {
		t.Fatalf("Close() with active /hold took %v, want < 1s", elapsed)
	}
}

func TestProbeSinkDoubleStartRejected(t *testing.T) {
	t.Parallel()
	s := NewServer(NewHandler(nil))
	if err := s.Start("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	firstAddr := s.Addr()
	if err := s.Start("127.0.0.1:0", nil); err == nil {
		t.Fatal("second Start() succeeded on already-started Server")
	}
	if got := s.Addr(); got != firstAddr {
		t.Fatalf("Addr() after failed second Start() = %q, want %q", got, firstAddr)
	}
}
