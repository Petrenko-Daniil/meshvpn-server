package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/core/node"
	"meshvpn.local/engine/meshbox"
)

const (
	providerMethod   = "aes-128-gcm"
	providerPassword = "example-provider-password"
)

// startProvider runs a stock meshbox (sing-box) Shadowsocks server on
// loopback: the "third-party provider" of a gateway seat. It returns its
// port.
func startProvider(t *testing.T) uint16 {
	t.Helper()
	port := freeTCPPort(t)
	raw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": port,
			"method": providerMethod, "password": providerPassword,
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	b, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return port
}

// startGatewayClient starts a client box that dials the gateway's
// Hysteria2 inbound and, inside it, the seat's inner SOCKS5 hop to
// (exit, ExitPort) (spec/bundle §4.2.3 point 3).
func startGatewayClient(t *testing.T, hyPort uint16, password string, exit netip.Addr, exitPort uint16) *http.Client {
	t.Helper()
	socksPort := freeTCPPort(t)
	raw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": socksPort,
		}},
		"outbounds": []any{
			map[string]any{
				"type": "hysteria2", "tag": "outer", "server": "127.0.0.1", "server_port": hyPort,
				"password": password,
				"tls":      map[string]any{"enabled": true, "server_name": "gw.example", "insecure": true},
			},
			map[string]any{
				"type": "socks", "tag": "inner", "version": "5", "server": exit.String(), "server_port": exitPort,
				"detour": "outer", "udp_over_tcp": map[string]any{"enabled": true, "version": 2},
			},
		},
		"route": map[string]any{"final": "inner"},
	})
	b, err := meshbox.New(meshbox.Options{RawConfig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	return &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
	}
}

// TestGatewaySeatThroughProvider runs client → gateway meshbox (public
// Hysteria2 inbound) → inner SOCKS5 hop to the seat's synthetic exit →
// provider outbound (Shadowsocks) → stock provider server → target. The
// exit's probes cross the provider to the upstream probe target, the seat
// counters grow, an endpoint the gateway cannot run is skipped, and
// revoking the seat (no ExtOutbound) stops the traffic.
func TestGatewaySeatThroughProvider(t *testing.T) {
	t.Parallel()
	// Loopback target: only the provider can reach it (the gateway's own
	// direct egress rejects loopback).
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "via-provider")
	}))
	t.Cleanup(target.Close)
	probe := startProbeSink(t)
	provPort := startProvider(t)

	gw, _ := newChainAdapter(t, Options{AllowPrivateExt: true, ExtProbeTarget: probe})
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:bcde")
	const tag = "ext-00112233445566778899aabbccddeeff"
	hyPort := freeUDPPort(t)
	const password = "gw-pass-1"
	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{{
				Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: password}},
			}},
		}},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: tag, Resource: strings.Repeat("7a", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			Endpoints: []node.ExtEndpoint{
				{Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: provPort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword}},
				{Ref: strings.Repeat("02", 16), Protocol: "tuic", Host: "127.0.0.1", Port: 1,
					Creds: map[string]any{"uuid": "00000000-0000-4000-8000-000000000001"}},
			},
		}},
	}
	ctx := context.Background()
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gateway Apply: %v", err)
	}
	client := startGatewayClient(t, hyPort, password, exitAddr, 1080)
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(client, target.URL)
		if err != nil || body != "via-provider" {
			return fmt.Errorf("GET through the seat: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	// The client's probe of the exit crosses the provider to the probe target.
	probeURL := fmt.Sprintf("http://%s/generate_204", net.JoinHostPort(exitAddr.String(), "8080"))
	if code, _, err := getBody(client, probeURL); err != nil || code != http.StatusNoContent {
		t.Fatalf("probe through the seat: code=%d err=%v", code, err)
	}
	if u := gw.SeatUsage()[tag]; u.Up == 0 || u.Down == 0 {
		t.Fatalf("seat counters %+v", u)
	}
	if s := gw.ExtSkipped(); len(s) != 1 || !strings.Contains(s[0].Reason, "tuic") {
		t.Fatalf("all mappable endpoints should be mapped and unsupported tuic skipped: %+v", s)
	}

	// An endpoint the gateway cannot run is skipped and reported.
	desired.Generation = 2
	desired.ExtOutbounds[0].Endpoints = desired.ExtOutbounds[0].Endpoints[1:]
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gateway Apply unsupported: %v", err)
	}
	if s := gw.ExtSkipped(); len(s) != 1 || !strings.Contains(s[0].Reason, "tuic") {
		t.Fatalf("skipped %+v", s)
	}
	if _, body, err := getBody(client, target.URL); err == nil && body == "via-provider" {
		t.Fatal("seat without a runnable endpoint still forwards")
	}

	// Revocation: the seat leaves DesiredNode; the inner hop stops working.
	desired.Generation = 3
	desired.ExtOutbounds = nil
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gateway Apply revoked: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if _, body, err := getBody(client, target.URL); err == nil && body == "via-provider" {
		t.Fatal("revoked seat still forwards")
	}
}

func TestExtOutboundMapping(t *testing.T) {
	t.Parallel()
	ep := node.ExtEndpoint{Protocol: "vless", Host: "edge.example.net", Port: 443,
		Transport: map[string]any{"tls.security": "reality", "tls.sni": "www.example.com", "tls.public_key": "pbk", "tls.short_id": "ab", "flow": "xtls-rprx-vision"},
		Creds:     map[string]any{"uuid": "00000000-0000-4000-8000-000000000001"}}
	ob, err := extOutbound("ext-x", ep, Options{ExtBind4: netip.MustParseAddr("192.0.2.5")})
	if err != nil {
		t.Fatal(err)
	}
	tls := ob["tls"].(map[string]any)
	if ob["type"] != "vless" || ob["inet4_bind_address"] != "192.0.2.5" || tls["server_name"] != "www.example.com" || tls["reality"] == nil {
		t.Fatalf("vless outbound %v", ob)
	}
	for _, bad := range []node.ExtEndpoint{
		{Protocol: "vless", Host: "edge.example.net", Port: 443, Creds: map[string]any{"uuid": "u"}}, // no tls
		{Protocol: "wireguard", Host: "edge.example.net", Port: 51820},
		{Protocol: "shadowsocks", Host: "10.0.0.1", Port: 8388, Creds: map[string]any{"method": "m", "password": "sekret-pw"}}, // private
		{Protocol: "trojan", Host: "edge.example.net", Port: 443, Transport: map[string]any{"tls.security": "tls", "transport.type": "xhttp"}, Creds: map[string]any{"password": "sekret-pw"}},
	} {
		if _, err := extOutbound("ext-x", bad, Options{}); err == nil {
			t.Fatalf("%s endpoint accepted", bad.Protocol)
		} else if strings.Contains(err.Error(), "sekret-pw") {
			t.Fatalf("error leaks a credential: %v", err)
		}
	}
}

// TestGatewaySeatEndpointFailover verifies that all mappable endpoints of a
// seat are wired with automatic failover: when the first endpoint is dead,
// traffic succeeds through the second (live) endpoint.
func TestGatewaySeatEndpointFailover(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "via-live-provider")
	}))
	t.Cleanup(target.Close)
	probe := startProbeSink(t)
	deadPort := freeTCPPort(t)
	livePort := startProvider(t)

	gw, _ := newChainAdapter(t, Options{AllowPrivateExt: true, ExtProbeTarget: probe})
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:0002")
	const tag = "ext-112233445566778899aabbccddeeff00"
	hyPort := freeUDPPort(t)
	const password = "gw-failover-pass"
	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{{
				Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: password}},
			}},
		}},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: tag, Resource: strings.Repeat("7b", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			Endpoints: []node.ExtEndpoint{
				{Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: deadPort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword}},
				{Ref: strings.Repeat("02", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: livePort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword}},
			},
		}},
	}
	if err := gw.Apply(context.Background(), desired); err != nil {
		t.Fatalf("gateway Apply: %v", err)
	}
	if s := gw.ExtSkipped(); len(s) != 0 {
		t.Fatalf("unexpected skipped endpoints: %+v", s)
	}
	client := startGatewayClient(t, hyPort, password, exitAddr, 1080)
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(client, target.URL)
		if err != nil || body != "via-live-provider" {
			return fmt.Errorf("GET through failover seat: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	if u := gw.SeatUsage()[tag]; u.Up == 0 || u.Down == 0 {
		t.Fatalf("seat counters %+v", u)
	}
}

type extDialCapture struct {
	mu      sync.Mutex
	allowed []netip.Addr
}

func (c *extDialCapture) RoutedConnection(_ context.Context, conn net.Conn, md adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) net.Conn {
	if out != nil && out.Tag() == extDirectOutboundTag {
		c.mu.Lock()
		c.allowed = append(c.allowed, md.DestinationAddresses...)
		c.mu.Unlock()
	}
	return conn
}

func (c *extDialCapture) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	return conn
}

func (c *extDialCapture) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func (c *extDialCapture) snapshot() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]netip.Addr(nil), c.allowed...)
}

// TestGatewaySeatSSRFGuard verifies that provider endpoint hostnames are
// resolved and checked against the egress blocked set on every dial:
// loopback (127.0.0.1), link-local (169.254.169.254), and overlay addresses are
// refused even when a live listener exists on loopback, while a public doc
// address (203.0.113.10) is allowed, and DNS rebinding on re-resolve is caught.
func TestGatewaySeatSSRFGuard(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ssrf-leaked")
	}))
	t.Cleanup(target.Close)
	provPort := startProvider(t)

	var mu sync.Mutex
	var resolvedIP netip.Addr
	var lookups atomic.Int64
	resolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		lookups.Add(1)
		mu.Lock()
		ip := resolvedIP
		mu.Unlock()
		if !ip.IsValid() {
			return nil, fmt.Errorf("no answer")
		}
		return []netip.Addr{ip}, nil
	}
	setResolved := func(s string) {
		mu.Lock()
		resolvedIP = netip.MustParseAddr(s)
		mu.Unlock()
	}

	gw, _ := newChainAdapter(t, Options{
		AllowPrivateExt: false,
		LocalAddrs:      []netip.Addr{netip.MustParseAddr("198.51.100.9")},
		ExtResolver:     resolver,
	})
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:0003")
	const tag = "ext-2233445566778899aabbccddeeff0011"
	hyPort := freeUDPPort(t)
	const ssrfAuth = "gw-ssrf-pass"
	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		Overlay: &node.Overlay{
			Interface:  "mvo0",
			ListenPort: freeUDPPort(t),
			PrivateKey: "overlay/0",
			Addr4:      netip.MustParsePrefix("100.64.0.1/24"),
			MTU:        1420,
		},
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{{
				Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: ssrfAuth}},
			}},
		}},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: tag, Resource: strings.Repeat("7c", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			Endpoints: []node.ExtEndpoint{
				{Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "provider.example.net", Port: provPort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword}},
			},
		}},
	}
	if err := gw.Apply(context.Background(), desired); err != nil {
		t.Fatalf("gateway Apply: %v", err)
	}
	capture := &extDialCapture{}
	gw.Server().Box().Router().AppendTracker(capture)

	client := startGatewayClient(t, hyPort, ssrfAuth, exitAddr, 1080)
	// Give the client box a moment to establish Hysteria2 connection.
	for _, blockedIP := range []string{"127.0.0.1", "169.254.169.254", "100.64.0.5", "198.51.100.9"} {
		setResolved(blockedIP)
		before := lookups.Load()
		code, body, err := getBody(client, target.URL)
		if err == nil && body == "ssrf-leaked" {
			t.Fatalf("hostname resolving to %s was NOT refused (code=%d)", blockedIP, code)
		}
		if lookups.Load() == before {
			// Wait briefly for client Hysteria2 handshake if it was the first attempt.
			eventually(t, 5*time.Second, func() error {
				_, b, e := getBody(client, target.URL)
				if e == nil && b == "ssrf-leaked" {
					return fmt.Errorf("SSRF leaked")
				}
				if lookups.Load() == before {
					return fmt.Errorf("resolver not yet called")
				}
				return nil
			})
		}
		if got := capture.snapshot(); len(got) != 0 {
			t.Fatalf("blocked IP %s reached %s: %v", blockedIP, extDirectOutboundTag, got)
		}
	}

	// Public documentation address (203.0.113.10) must be allowed by the guard.
	setResolved("203.0.113.10")
	reqCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, target.URL, nil)
	go func() {
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, 5*time.Second, func() error {
		got := capture.snapshot()
		for _, a := range got {
			if a == netip.MustParseAddr("203.0.113.10") {
				return nil
			}
		}
		return fmt.Errorf("public doc address not yet allowed to %s: %v", extDirectOutboundTag, got)
	})

	// DNS rebinding on next dial: switching back to 127.0.0.1 must be refused
	// (no stale DNS caching).
	setResolved("127.0.0.1")
	prevAllowed := len(capture.snapshot())
	prevLookups := lookups.Load()
	code, body, err := getBody(client, target.URL)
	if err == nil && body == "ssrf-leaked" {
		t.Fatalf("rebound 127.0.0.1 was NOT refused (code=%d)", code)
	}
	if lookups.Load() <= prevLookups {
		t.Fatalf("re-resolve did not occur on subsequent dial")
	}
	if len(capture.snapshot()) != prevAllowed {
		t.Fatalf("rebound 127.0.0.1 reached %s", extDirectOutboundTag)
	}
}
