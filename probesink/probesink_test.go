package probesink

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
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
