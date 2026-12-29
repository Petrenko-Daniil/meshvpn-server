package authority

import (
	"net"
	"net/http"
	"testing"
)

type closeConn struct {
	net.Conn
	closed bool
}

func (c *closeConn) Close() error { c.closed = true; return nil }

func TestHTTPServerBoundsConnections(t *testing.T) {
	hs := (&Server{}).newHTTPServer(http.NotFoundHandler(), nil)
	conns := make([]*closeConn, maxConnections)
	for i := range conns {
		conns[i] = &closeConn{}
		hs.ConnState(conns[i], http.StateNew)
		if conns[i].closed {
			t.Fatalf("closed connection %d below the limit", i)
		}
	}
	extra := &closeConn{}
	hs.ConnState(extra, http.StateNew)
	if !extra.closed {
		t.Fatal("accepted a connection above the limit")
	}
	hs.ConnState(conns[0], http.StateClosed)
	next := &closeConn{}
	hs.ConnState(next, http.StateNew)
	if next.closed {
		t.Fatal("closed slot was not released")
	}
}
