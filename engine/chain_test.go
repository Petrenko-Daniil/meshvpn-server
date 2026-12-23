package engine

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/node"
	"meshvpn.local/engine/meshbox"
)

// chainNode is one node of an in-process entry→exit chain test.
type chainNode struct {
	id      string
	ov      netip.Prefix
	wgPort  uint16
	pub     string // base64 overlay public key
	adapter *Adapter
}

func overlayPub(t *testing.T, hexPub string) string {
	t.Helper()
	b, err := hex.DecodeString(hexPub)
	if err != nil || len(b) != 32 {
		t.Fatalf("overlay public key %q: %v", hexPub, err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func newChainAdapter(t *testing.T, opts Options) (*Adapter, string) {
	t.Helper()
	ks := testKeySet(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	opts.LogLevel = "error"
	a, err := NewAdapterWithOptions(srv, ks, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, overlayPub(t, ks.OverlayPub)
}

func overlayPeer(n *chainNode) node.OverlayPeer {
	return node.OverlayPeer{
		NodeID:       n.id,
		PublicKey:    n.pub,
		Endpoint:     netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.wgPort),
		AllowedAddrs: []netip.Prefix{netip.PrefixFrom(n.ov.Addr(), 32)},
		KeepaliveSec: 5,
	}
}

func chainOverlay(self *chainNode, gateway bool, peers ...*chainNode) *node.Overlay {
	o := &node.Overlay{
		Interface: "mvo0", ListenPort: self.wgPort, PrivateKey: "overlay/0",
		Addr4: self.ov, MTU: 1420, Gateway: gateway,
	}
	for _, p := range peers {
		o.Peers = append(o.Peers, overlayPeer(p))
	}
	return o
}

const chainSinkPort = 8080

func startProbeSink(t *testing.T) netip.AddrPort {
	t.Helper()
	return startProbeSinkHook(t, nil)
}

// startProbeSinkHook is startProbeSink with onGenerate, which (if set) runs
// inside the /generate_204 handler, while the proxied request is in flight.
func startProbeSinkHook(t *testing.T, onGenerate func()) netip.AddrPort {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			if onGenerate != nil {
				onGenerate()
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return netip.MustParseAddrPort(srv.Listener.Addr().String())
}

func startChainClient(t *testing.T, port uint16, password string) *http.Client {
	t.Helper()
	socksPort := startChainClientBox(t, port, password)
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	return &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
	}
}

// startChainClientBox starts a client box with a Hysteria2 outbound to
// 127.0.0.1:port and returns the port of its local SOCKS5/HTTP inbound.
func startChainClientBox(t *testing.T, port uint16, password string) uint16 {
	t.Helper()
	socksPort := freeTCPPort(t)
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": socksPort,
		}},
		"outbounds": []any{map[string]any{
			"type": "hysteria2", "tag": "proxy", "server": "127.0.0.1", "server_port": port,
			"password": password,
			"tls":      map[string]any{"enabled": true, "server_name": "chain.example", "insecure": true},
		}},
		"route": map[string]any{"final": "proxy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return socksPort
}

func getBody(c *http.Client, u string) (int, string, error) {
	resp, err := c.Get(u)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// eventually retries f until it succeeds or the deadline passes: the
// overlay handshake completes on the first packet.
func eventually(t *testing.T, d time.Duration, f func() error) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestChainEntryExitThroughRealMeshbox runs client → entry meshbox (public
// Hysteria2 inbound, Outbound = overlay via the exit) → exit meshbox (overlay
// gateway) → httptest target, and the exit's probe sink end to end. The
// exit's loopback services stay unreachable through the chain (issue #20).
// With the exit gone the entry does not fall back to its own direct egress.
func TestChainEntryExitThroughRealMeshbox(t *testing.T) {
	t.Parallel()
	// The "internet": a non-loopback address of the host (private, so the
	// nodes allow private egress). Without one the target checks are
	// skipped; the guard itself is covered by the loopback denials.
	target := startExternalTarget(t, "chained")
	exitLocal := startLocalService(t)

	sink := startProbeSink(t)
	entry := &chainNode{id: strings.Repeat("e", 64), ov: netip.MustParsePrefix("100.64.0.1/24"), wgPort: freeUDPPort(t)}
	exit := &chainNode{id: strings.Repeat("f", 64), ov: netip.MustParsePrefix("100.64.0.2/24"), wgPort: freeUDPPort(t)}
	entry.adapter, entry.pub = newChainAdapter(t, Options{AllowPrivateEgress: true})
	exit.adapter, exit.pub = newChainAdapter(t, Options{AllowPrivateEgress: true, ProbeSinkTarget: sink})

	ctx := context.Background()
	exitDesired := node.DesiredNode{
		NodeID: exit.id, Generation: 1,
		Overlay: chainOverlay(exit, true, entry),
		ProbeSink: node.ProbeSink{
			Enabled: true, Port: chainSinkPort, Addrs: []netip.Addr{exit.ov.Addr()},
		},
	}
	if err := exit.adapter.Apply(ctx, exitDesired); err != nil {
		t.Fatalf("exit Apply: %v", err)
	}

	hyPort := freeUDPPort(t)
	const password = "chain-pass-1"
	entryDesired := node.DesiredNode{
		NodeID: entry.id, Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params:   node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Outbound: "via-exit",
			Users: []node.User{{
				Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: password}},
			}},
		}},
		Overlay:   chainOverlay(entry, false, exit),
		Outbounds: []node.Outbound{{Tag: "via-exit", Kind: node.OutboundOverlay, Peer: exit.id}},
	}
	if err := entry.adapter.Apply(ctx, entryDesired); err != nil {
		t.Fatalf("entry Apply: %v", err)
	}
	// Idempotent: no rebuild, no error.
	if err := entry.adapter.Apply(ctx, entryDesired); err != nil {
		t.Fatalf("entry re-Apply: %v", err)
	}

	client := startChainClient(t, hyPort, password)
	sinkURL := fmt.Sprintf("http://%s/generate_204", net.JoinHostPort(exit.ov.Addr().String(), fmt.Sprint(chainSinkPort)))
	eventually(t, 10*time.Second, func() error {
		if code, _, err := getBody(client, sinkURL); err != nil || code != http.StatusNoContent {
			return fmt.Errorf("end-to-end probe through the chain: code=%d err=%w", code, err)
		}
		return nil
	})
	if target != "" {
		if code, body, err := getBody(client, target); err != nil || code != http.StatusOK || body != "chained" {
			t.Fatalf("chained GET: code=%d body=%q err=%v", code, body, err)
		}
	}
	// The exit's loopback services are not reachable through the chain.
	assertUnreachable(t, client, exitLocal, "the exit's loopback service")
	// The entry's clients cannot use the exit's gateway port directly.
	gwURL := fmt.Sprintf("http://%s/", net.JoinHostPort(exit.ov.Addr().String(), fmt.Sprint(OverlayGatewayPort)))
	if code, _, err := getBody(client, gwURL); err == nil && code != 0 && code < 500 {
		t.Fatalf("gateway port reachable as a destination: code=%d", code)
	}

	// Per-user changes keep the box (no rebuild): the session survives a
	// credential add.
	key := entry.adapter.planKey
	entryDesired.Generation = 2
	entryDesired.Inbounds[0].Users = append(entryDesired.Inbounds[0].Users, node.User{
		Key: strings.Repeat("b", 32) + ":0", Creds: []node.Credential{{Password: "chain-pass-2"}},
	})
	if err := entry.adapter.Apply(ctx, entryDesired); err != nil {
		t.Fatalf("entry Apply users: %v", err)
	}
	if entry.adapter.planKey != key {
		t.Fatal("a user change rebuilt the box")
	}

	// Blackhole the exit: the chain fails, the entry never egresses directly.
	if err := exit.adapter.Close(); err != nil {
		t.Fatal(err)
	}
	if code, _, err := getBody(client, sinkURL); err == nil && code == http.StatusNoContent {
		t.Fatal("probe succeeded without the exit")
	}
	if target != "" {
		if code, body, err := getBody(client, target); err == nil && body == "chained" {
			t.Fatalf("request succeeded without the exit: code=%d", code)
		}
	}

	// Removing the chain rebuilds the entry with direct egress.
	entryDesired.Generation = 3
	entryDesired.Inbounds[0].Outbound = ""
	entryDesired.Outbounds = nil
	if err := entry.adapter.Apply(ctx, entryDesired); err != nil {
		t.Fatalf("entry Apply without chain: %v", err)
	}
	if target == "" {
		return
	}
	client = startChainClient(t, hyPort, password)
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(client, target)
		if err != nil || body != "chained" {
			return fmt.Errorf("direct GET after unchain: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
}

func TestPlanForRules(t *testing.T) {
	t.Parallel()
	ex := strings.Repeat("f", 64)
	d := node.DesiredNode{
		NodeID: strings.Repeat("e", 64),
		Inbounds: []node.Inbound{
			{Tag: "a", Outbound: "via"}, {Tag: "b", Outbound: "dir"}, {Tag: "c"},
		},
		Overlay: &node.Overlay{
			Interface: "mvo0", Addr4: netip.MustParsePrefix("100.64.0.1/24"),
			Peers: []node.OverlayPeer{{NodeID: ex, AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}}},
		},
		Outbounds: []node.Outbound{{Tag: "via", Kind: node.OutboundOverlay, Peer: ex}, {Tag: "dir", Kind: node.OutboundDirect}},
	}
	p, err := planFor(d, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Outbounds) != 1 || p.Outbounds[0]["server"] != "100.64.0.2" || p.Outbounds[0]["detour"] != "__overlay_mvo0" {
		t.Fatalf("outbounds = %v", p.Outbounds)
	}
	raw, err := p.rawConfig("error", 0)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{`"inbound":["a"],"outbound":"via"`, `"inbound":["__overlay_mvo0"]`, `"ip_cidr":["100.64.0.0/24"]`} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %s:\n%s", want, s)
		}
	}
	if strings.Contains(s, `"inbound":["b"]`) || p.Gateway {
		t.Errorf("direct inbound routed or gateway on an entry:\n%s", s)
	}
	if !(boxPlan{}).empty() || p.empty() {
		t.Fatal("empty() is wrong")
	}
	if _, err := planFor(node.DesiredNode{Outbounds: []node.Outbound{{Tag: "x", Kind: node.OutboundOverlay, Peer: ex}}}, Options{}); err == nil {
		t.Fatal("overlay outbound without overlay accepted")
	}
}
