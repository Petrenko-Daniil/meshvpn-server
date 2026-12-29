package engine

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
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
			AllowedUsers: []string{strings.Repeat("a", 32) + ":0"},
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
	// leakProbe is a marker value: errors must never echo endpoint creds.
	const leakProbe = "leak-probe-value"
	for _, bad := range []node.ExtEndpoint{
		{Protocol: "vless", Host: "edge.example.net", Port: 443, Creds: map[string]any{"uuid": "u"}}, // no tls
		{Protocol: "wireguard", Host: "edge.example.net", Port: 51820},
		{Protocol: "shadowsocks", Host: "10.0.0.1", Port: 8388, Creds: map[string]any{"method": "m", "password": leakProbe}}, // private
		{Protocol: "trojan", Host: "edge.example.net", Port: 443, Transport: map[string]any{"tls.security": "tls", "transport.type": "xhttp"}, Creds: map[string]any{"password": leakProbe}},
	} {
		if _, err := extOutbound("ext-x", bad, Options{}); err == nil {
			t.Fatalf("%s endpoint accepted", bad.Protocol)
		} else if strings.Contains(err.Error(), leakProbe) {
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
			AllowedUsers: []string{strings.Repeat("a", 32) + ":0"},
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
	var resolvedIPs []netip.Addr
	var lookups atomic.Int64
	resolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		lookups.Add(1)
		mu.Lock()
		ips := slices.Clone(resolvedIPs)
		mu.Unlock()
		return ips, nil
	}
	setResolved := func(ss ...string) {
		ips := make([]netip.Addr, 0, len(ss))
		for _, s := range ss {
			ips = append(ips, netip.MustParseAddr(s))
		}
		mu.Lock()
		resolvedIPs = ips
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
			AllowedUsers: []string{strings.Repeat("a", 32) + ":0"},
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
	for _, blocked := range [][]string{
		{"127.0.0.1"},
		{"169.254.169.254"},
		{"100.64.0.5"},
		{"198.51.100.9"},
		{"64:ff9b::127.0.0.1"},
		{"64:ff9b:1::127.0.0.1"},
		{"2002:7f00:0001::1"},
		{"2001:2::1"},
		{"2001:0000:4136:e378:8000:63bf:3fff:fdd2"},
		{"198.18.0.1"},
		{"192.0.0.1"},
		{"192.88.99.1"},
		{"::127.0.0.1"},
		{"::ffff:0:127.0.0.1"},
		{"100::1"},
		{"100:0:0:1::1"},
		{"fec0::1"},
		{"5f00::1"},
		{"203.0.113.10", "64:ff9b::127.0.0.1"},
		{}, // empty DNS answer must fail closed instead of re-resolving unguarded
	} {
		setResolved(blocked...)
		before := lookups.Load()
		code, body, err := getBody(client, target.URL)
		if err == nil && body == "ssrf-leaked" {
			t.Fatalf("hostname resolving to %v was NOT refused (code=%d)", blocked, code)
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
			t.Fatalf("blocked IP set %v reached %s: %v", blocked, extDirectOutboundTag, got)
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

// TestGatewaySeatACLRules verifies that planFor emits auth_user rules for
// VLESS/Hysteria2 inbounds, source_ip_cidr rules for AWG inbounds, and an
// explicit catch-all reject rule across client and overlay inbounds before any
// other rule, failing closed when AllowedUsers is empty.
func TestGatewaySeatACLRules(t *testing.T) {
	t.Parallel()
	holderKey := strings.Repeat("a", 32) + ":0"
	otherKey := strings.Repeat("b", 32) + ":0"
	holderCred := node.Credential{Password: "holder-pw"}
	holderUUID := node.Credential{UUID: "00000000-0000-4000-8000-000000000001"}
	holderAWG := node.Credential{
		AWGPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
	}
	otherAWG := node.Credential{
		AWGPublicKey: base64.StdEncoding.EncodeToString(bytesOf(1, 32)),
		AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")},
	}
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde::1")
	d := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		Overlay: &node.Overlay{
			Interface: "mvo0", ListenPort: 51820, PrivateKey: "overlay/0",
			Addr4: netip.MustParsePrefix("100.64.0.1/24"), MTU: 1420,
		},
		Inbounds: []node.Inbound{
			{
				Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: 443,
				Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users: []node.User{
					{Key: holderKey, Creds: []node.Credential{holderCred}},
					{Key: otherKey, Creds: []node.Credential{{Password: "other-pw"}}},
				},
			},
			{
				Tag: "vless-in", Transport: node.RealityVision, ListenPort: 8443,
				Params: node.TransportParams{Reality: &node.RealityParams{
					Dest: "127.0.0.1:443", ServerNames: []string{"example.test"}, PrivateKey: "reality/0", ShortIDs: []string{"0a"},
				}},
				Users: []node.User{
					{Key: holderKey, Creds: []node.Credential{holderUUID}},
					{Key: otherKey, Creds: []node.Credential{{UUID: "00000000-0000-4000-8000-000000000002"}}},
				},
			},
			{
				Tag: "awg-in", Transport: node.AmneziaWG, ListenPort: 51821,
				Params: node.TransportParams{AWG: &node.AWGParams{
					PrivateKey: "awg/0", Pool4: netip.MustParsePrefix("10.99.0.0/24"), Addr4: netip.MustParseAddr("10.99.0.1"), MTU: 1420,
				}},
				Users: []node.User{
					{Key: holderKey, Creds: []node.Credential{holderAWG}},
					{Key: otherKey, Creds: []node.Credential{otherAWG}},
				},
			},
		},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: "ext-00112233445566778899aabbccddeeff", Resource: strings.Repeat("7a", 16),
			Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			AllowedUsers: []string{holderKey},
			Endpoints: []node.ExtEndpoint{{
				Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "203.0.113.10", Port: 8388,
				Creds: map[string]any{"method": providerMethod, "password": providerPassword},
			}},
		}},
	}
	p, err := planFor(d, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) < 3 {
		t.Fatalf("rules = %v", p.Rules)
	}
	authRule, awgRule, rejRule := p.Rules[0], p.Rules[1], p.Rules[2]
	if gotIn, _ := authRule["inbound"].([]string); !slices.Equal(gotIn, []string{"hy2-in", "vless-in"}) {
		t.Fatalf("auth rule inbounds = %v", gotIn)
	}
	wantAuth := []string{meshboxUserKey(holderKey, holderCred), meshboxUserKey(holderKey, holderUUID)}
	slices.Sort(wantAuth)
	if gotAuth, _ := authRule["auth_user"].([]string); !slices.Equal(gotAuth, wantAuth) {
		t.Fatalf("auth_user = %v, want %v", gotAuth, wantAuth)
	}
	if gotIn, _ := awgRule["inbound"].([]string); !slices.Equal(gotIn, []string{"awg-in"}) {
		t.Fatalf("awg rule inbounds = %v", gotIn)
	}
	if gotSrc, _ := awgRule["source_ip_cidr"].([]string); !slices.Equal(gotSrc, []string{"10.99.0.2/32"}) {
		t.Fatalf("source_ip_cidr = %v", gotSrc)
	}
	if rejRule["action"] != "reject" {
		t.Fatalf("expected reject catch-all immediately after allow rules, got %v", rejRule)
	}
	if gotRejIn, _ := rejRule["inbound"].([]string); !slices.Equal(gotRejIn, []string{"__overlay_mvo0", "awg-in", "hy2-in", "vless-in"}) {
		t.Fatalf("reject inbounds = %v", gotRejIn)
	}

	// Empty AllowedUsers emits no allow rules, only the catch-all reject.
	dEmpty := d.Clone()
	dEmpty.ExtOutbounds[0].AllowedUsers = nil
	pEmpty, err := planFor(dEmpty, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pEmpty.Rules {
		if _, ok := r["auth_user"]; ok {
			t.Fatalf("unexpected auth_user rule for empty AllowedUsers: %v", r)
		}
		if _, ok := r["source_ip_cidr"]; ok {
			t.Fatalf("unexpected source_ip_cidr rule for empty AllowedUsers: %v", r)
		}
	}
	if pEmpty.Rules[0]["action"] != "reject" {
		t.Fatalf("first rule with empty AllowedUsers = %v, want reject", pEmpty.Rules[0])
	}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// TestGatewaySeatHolderACL verifies gateway seat-holder enforcement end-to-end:
//   - the seat holder reaches the provider target through the seat;
//   - a different valid user on the same gateway is authenticated (can reach the
//     node's probe sink) but is rejected on the seat's inner SOCKS5 hop;
//   - adding a new device slot allows it, and revoking a holder's slot
//     terminates its live session and rejects subsequent connections.
func TestGatewaySeatHolderACL(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "via-provider")
	}))
	t.Cleanup(target.Close)
	probe := startProbeSink(t)
	provPort := startProvider(t)

	gw, _ := newChainAdapter(t, Options{AllowPrivateExt: true, ExtProbeTarget: probe, ProbeSinkTarget: probe})
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:0010")
	const tag = "ext-33445566778899aabbccddeeff001122"
	hyPort := freeUDPPort(t)
	holderKey0 := strings.Repeat("a", 32) + ":0"
	holderKey1 := strings.Repeat("a", 32) + ":1"
	otherKey0 := strings.Repeat("b", 32) + ":0"
	const holderPass0 = "holder-pass-0"
	const holderPass1 = "holder-pass-1"
	const otherPass0 = "other-pass-0"

	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		ProbeSink: node.ProbeSink{Enabled: true, Port: 8080, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{
				{Key: holderKey0, Creds: []node.Credential{{Password: holderPass0}}},
				{Key: otherKey0, Creds: []node.Credential{{Password: otherPass0}}},
			},
		}},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: tag, Resource: strings.Repeat("7d", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			AllowedUsers: []string{holderKey0},
			Endpoints: []node.ExtEndpoint{{
				Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: provPort,
				Creds: map[string]any{"method": providerMethod, "password": providerPassword},
			}},
		}},
	}
	ctx := context.Background()
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gateway Apply: %v", err)
	}

	holderClient := startGatewayClient(t, hyPort, holderPass0, exitAddr, 1080)
	otherClient := startGatewayClient(t, hyPort, otherPass0, exitAddr, 1080)
	otherDirect := startChainClient(t, hyPort, otherPass0)

	// Holder uses the seat.
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(holderClient, target.URL)
		if err != nil || body != "via-provider" {
			return fmt.Errorf("holder GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})

	// Different valid user on the same gateway works on the gateway itself
	// (probe sink) but is rejected on the seat.
	eventually(t, 10*time.Second, func() error {
		code, _, err := getBody(otherDirect, "http://127.0.0.1:8080/generate_204")
		if err != nil || code != http.StatusNoContent {
			return fmt.Errorf("other user direct sink: code=%d err=%w", code, err)
		}
		return nil
	})
	if code, body, err := getBody(otherClient, target.URL); err == nil && body == "via-provider" {
		t.Fatalf("non-holder valid user reached seat (code=%d)", code)
	}

	// Start a live stream as holderKey0, then add holderKey1 and revoke holderKey0.
	holdResp, err := holderClient.Get(target.URL + "/hold")
	if err != nil {
		t.Fatalf("open live hold stream: %v", err)
	}
	defer func() { _ = holdResp.Body.Close() }()
	liveDone := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(holdResp.Body)
		liveDone <- err
	}()

	desired.Generation = 2
	desired.Inbounds[0].Users = []node.User{
		{Key: holderKey1, Creds: []node.Credential{{Password: holderPass1}}},
		{Key: otherKey0, Creds: []node.Credential{{Password: otherPass0}}},
	}
	desired.ExtOutbounds[0].AllowedUsers = []string{holderKey1}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gateway Apply update: %v", err)
	}
	select {
	case err := <-liveDone:
		_ = err // the stream ends with a read error once revoked; only the timing matters here
	case <-time.After(node.RevocationSLA):
		t.Fatalf("removed holder live session did not end within %v", node.RevocationSLA)
	}
	if _, body, err := getBody(holderClient, target.URL); err == nil && body == "via-provider" {
		t.Fatal("revoked holderKey0 still reached seat")
	}
	holderClient1 := startGatewayClient(t, hyPort, holderPass1, exitAddr, 1080)
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(holderClient1, target.URL)
		if err != nil || body != "via-provider" {
			return fmt.Errorf("new holder device GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
}

func generateWGKeyPair(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func startAWGGatewayClient(t *testing.T, port uint16, srvPub, cliPriv string, cliAddrs []string, exit netip.Addr, exitPort uint16) *http.Client {
	t.Helper()
	socksPort := freeTCPPort(t)
	routeCfg := map[string]any{"final": "inner"}
	if ifi, ifErr := net.InterfaceByName("lo"); ifErr == nil && ifi.Flags&net.FlagUp != 0 {
		routeCfg["default_interface"] = "lo"
	}
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": socksPort,
		}},
		"endpoints": []any{map[string]any{
			"type": "wireguard", "tag": "wg-cli", "system": false,
			"address": cliAddrs, "private_key": cliPriv,
			"peers": []any{map[string]any{
				"address": "127.0.0.1", "port": port, "public_key": srvPub,
				"allowed_ips": []string{"0.0.0.0/0", "::/0"},
			}},
		}},
		"outbounds": []any{map[string]any{
			"type": "socks", "tag": "inner", "version": "5",
			"server": exit.String(), "server_port": exitPort,
			"detour": "wg-cli", "udp_over_tcp": map[string]any{"enabled": true, "version": 2},
		}},
		"route": routeCfg,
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
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	return &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
	}
}

// TestGatewaySeatAWGSourceFilter verifies AWG source_ip_cidr ACL enforcement:
// the seat holder's AWG peer reaches the seat, while another valid AWG peer on
// the same inbound is rejected.
func TestGatewaySeatAWGSourceFilter(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "via-awg-seat")
	}))
	t.Cleanup(target.Close)
	provPort := startProvider(t)

	ks := testKeySet(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := NewAdapterWithOptions(srv, ks, Options{LogLevel: "error", AllowPrivateExt: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	awgPort := freeUDPPort(t)
	srvPub := overlayPub(t, ks.AWGPub)
	holderPriv, holderPub := generateWGKeyPair(t)
	otherPriv, otherPub := generateWGKeyPair(t)
	holderKey := strings.Repeat("a", 32) + ":0"
	otherKey := strings.Repeat("b", 32) + ":0"
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:0020")

	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "awg-in", Transport: node.AmneziaWG, ListenAddr: netip.MustParseAddr("127.0.0.1"), ListenPort: awgPort,
			Params: node.TransportParams{AWG: &node.AWGParams{
				PrivateKey: "awg/0",
				Pool4:      netip.MustParsePrefix("10.99.0.0/24"), Addr4: netip.MustParseAddr("10.99.0.1"),
				Pool6: netip.MustParsePrefix("fd00:99::/64"), Addr6: netip.MustParseAddr("fd00:99::1"),
				MTU: 1420,
			}},
			Users: []node.User{
				{Key: holderKey, Creds: []node.Credential{{
					AWGPublicKey: holderPub,
					AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32"), netip.MustParsePrefix("fd00:99::2/128")},
				}}},
				{Key: otherKey, Creds: []node.Credential{{
					AWGPublicKey: otherPub,
					AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32"), netip.MustParsePrefix("fd00:99::3/128")},
				}}},
			},
		}},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: "ext-445566778899aabbccddeeff00112233", Resource: strings.Repeat("7e", 16),
			Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			AllowedUsers: []string{holderKey},
			Endpoints: []node.ExtEndpoint{{
				Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: provPort,
				Creds: map[string]any{"method": providerMethod, "password": providerPassword},
			}},
		}},
	}
	if err := gw.Apply(context.Background(), desired); err != nil {
		t.Fatalf("gateway Apply: %v", err)
	}

	holderClient := startAWGGatewayClient(t, awgPort, srvPub, holderPriv, []string{"10.99.0.2/24", "fd00:99::2/64"}, exitAddr, 1080)
	otherClient := startAWGGatewayClient(t, awgPort, srvPub, otherPriv, []string{"10.99.0.3/24", "fd00:99::3/64"}, exitAddr, 1080)

	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(holderClient, target.URL)
		if err != nil || body != "via-awg-seat" {
			return fmt.Errorf("holder AWG GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	if code, body, err := getBody(otherClient, target.URL); err == nil && body == "via-awg-seat" {
		t.Fatalf("non-holder AWG peer reached seat (code=%d)", code)
	}
}

type outboundDialCapture struct {
	mu    sync.Mutex
	tag   string
	addrs []netip.Addr
}

func (c *outboundDialCapture) RoutedConnection(_ context.Context, conn net.Conn, md adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) net.Conn {
	if out != nil && out.Tag() == c.tag {
		c.mu.Lock()
		if len(md.DestinationAddresses) > 0 {
			c.addrs = append(c.addrs, md.DestinationAddresses...)
		} else if md.Destination.IsIP() {
			c.addrs = append(c.addrs, md.Destination.Addr)
		}
		c.mu.Unlock()
	}
	return conn
}

func (c *outboundDialCapture) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	return conn
}

func (c *outboundDialCapture) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func (c *outboundDialCapture) hasAddr(want netip.Addr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.addrs, want)
}

// TestGatewaySeatExtGuardAllowsNonSeatTraffic verifies that the production
// gateway ext-guard rules (AllowPrivateExt=false, active seat present) only
// govern provider dials on extGuardInboundTag and never reject non-seat VPN
// traffic (probe sink, direct egress to public destinations, chained egress),
// while still blocking private/special-purpose destinations on both direct
// egress and provider dials.
func TestGatewaySeatExtGuardAllowsNonSeatTraffic(t *testing.T) {
	t.Parallel()
	local := startLocalService(t)
	probe := startProbeSink(t)
	provPort := startProvider(t)

	var mu sync.Mutex
	var resolvedIPs []netip.Addr
	resolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		mu.Lock()
		ips := slices.Clone(resolvedIPs)
		mu.Unlock()
		return ips, nil
	}
	setResolved := func(ss ...string) {
		ips := make([]netip.Addr, 0, len(ss))
		for _, s := range ss {
			ips = append(ips, netip.MustParseAddr(s))
		}
		mu.Lock()
		resolvedIPs = ips
		mu.Unlock()
	}

	gw, gwPub := newChainAdapter(t, Options{
		AllowPrivateExt: false,
		ProbeSinkTarget: probe,
		LocalAddrs:      []netip.Addr{netip.MustParseAddr("198.51.100.9")},
		ExtResolver:     resolver,
	})
	entryNode := &chainNode{
		id:      strings.Repeat("a", 64),
		ov:      netip.MustParsePrefix("100.64.10.1/24"),
		wgPort:  freeUDPPort(t),
		pub:     gwPub,
		adapter: gw,
	}
	_, peerPub := generateWGKeyPair(t)
	exitNode := &chainNode{
		id:     strings.Repeat("b", 64),
		ov:     netip.MustParsePrefix("100.64.10.2/24"),
		wgPort: freeUDPPort(t),
		pub:    peerPub,
	}

	hyDirectPort := freeUDPPort(t)
	hyChainPort := freeUDPPort(t)
	const directPass = "non-seat-direct-pass" //nolint:gosec // test tag, not a credential
	const chainPass = "non-seat-chain-pass"   //nolint:gosec // test tag, not a credential
	seatExitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:0030")
	userKey := strings.Repeat("c", 32) + ":0"

	desired := node.DesiredNode{
		NodeID:     entryNode.id,
		Generation: 1,
		Overlay:    chainOverlay(entryNode, false, exitNode),
		Outbounds:  []node.Outbound{{Tag: "via-exit", Kind: node.OutboundOverlay, Peer: exitNode.id}},
		ProbeSink:  node.ProbeSink{Enabled: true, Port: chainSinkPort, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		Inbounds: []node.Inbound{
			{
				Tag: "hy2-direct", Transport: node.Hysteria2, ListenAddr: netip.MustParseAddr("127.0.0.1"), ListenPort: hyDirectPort,
				Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users:  []node.User{{Key: userKey, Creds: []node.Credential{{Password: directPass}}}},
			},
			{
				Tag: "hy2-chain", Transport: node.Hysteria2, ListenAddr: netip.MustParseAddr("127.0.0.1"), ListenPort: hyChainPort,
				Outbound: "via-exit",
				Params:   node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users:    []node.User{{Key: userKey, Creds: []node.Credential{{Password: chainPass}}}},
			},
		},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: "ext-5566778899aabbccddeeff0011223344", Resource: strings.Repeat("7f", 16),
			Seat: 0, ExitAddr: seatExitAddr, ExitPort: 1080,
			AllowedUsers: []string{userKey},
			Endpoints: []node.ExtEndpoint{{
				Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "provider.example.net", Port: provPort,
				Creds: map[string]any{"method": providerMethod, "password": providerPassword},
			}},
		}},
	}
	if err := gw.Apply(context.Background(), desired); err != nil {
		t.Fatalf("gateway Apply: %v", err)
	}

	directCapture := &outboundDialCapture{tag: directOutboundTag}
	viaExitCapture := &outboundDialCapture{tag: "via-exit"}
	extCapture := &extDialCapture{}
	gw.Server().Box().Router().AppendTracker(directCapture)
	gw.Server().Box().Router().AppendTracker(viaExitCapture)
	gw.Server().Box().Router().AppendTracker(extCapture)

	// 1. Non-seat client reaches the local probe sink on a gateway with an
	// active seat and AllowPrivateExt=false.
	directClient := startChainClient(t, hyDirectPort, directPass)
	sinkURL := fmt.Sprintf("http://127.0.0.1:%d/generate_204", chainSinkPort)
	eventually(t, 10*time.Second, func() error {
		code, _, err := getBody(directClient, sinkURL)
		if err != nil || code != http.StatusNoContent {
			return fmt.Errorf("non-seat probe sink: code=%d err=%w", code, err)
		}
		return nil
	})

	// 2. Non-seat chained client passes extGuardRules and routes to via-exit.
	chainClient := startChainClient(t, hyChainPort, chainPass)
	chainTarget := netip.MustParseAddr("198.51.100.42")
	chainCtx, chainCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer chainCancel()
	chainReq, _ := http.NewRequestWithContext(chainCtx, http.MethodGet, "http://198.51.100.42:80/", nil)
	go func() {
		resp, err := chainClient.Do(chainReq)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, 5*time.Second, func() error {
		if !viaExitCapture.hasAddr(chainTarget) {
			return fmt.Errorf("non-seat chained target %s did not reach via-exit outbound", chainTarget)
		}
		return nil
	})

	// 3. Non-seat direct egress to a public IP passes both extGuardRules and
	// egressGuardRules and reaches the direct outbound.
	pubTarget := netip.MustParseAddr("203.0.113.20")
	reqCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://203.0.113.20:80/", nil)
	go func() {
		resp, err := directClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, 5*time.Second, func() error {
		if !directCapture.hasAddr(pubTarget) {
			return fmt.Errorf("non-seat public target %s did not reach direct outbound", pubTarget)
		}
		return nil
	})

	// 4. Non-seat direct egress still rejects node-local and special-purpose targets.
	assertUnreachable(t, directClient, local, "loopback service")
	blockedSpecial := netip.MustParseAddr("198.18.0.1")
	_, _, _ = getBody(directClient, "http://198.18.0.1:80/")
	if directCapture.hasAddr(blockedSpecial) {
		t.Fatalf("blocked special-purpose target %s reached direct outbound", blockedSpecial)
	}

	// 5. Seat SSRF guard still blocks empty DNS / loopback and allows public IP.
	seatClient := startGatewayClient(t, hyDirectPort, directPass, seatExitAddr, 1080)
	for _, blocked := range [][]string{{"127.0.0.1"}, {}} {
		setResolved(blocked...)
		_, _, _ = getBody(seatClient, local)
		if got := extCapture.snapshot(); len(got) != 0 {
			t.Fatalf("blocked provider resolution %v reached %s: %v", blocked, extDirectOutboundTag, got)
		}
	}
	setResolved("203.0.113.10")
	seatReqCtx, seatCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer seatCancel()
	seatReq, _ := http.NewRequestWithContext(seatReqCtx, http.MethodGet, local, nil)
	go func() {
		resp, err := seatClient.Do(seatReq)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, 5*time.Second, func() error {
		if !slices.Contains(extCapture.snapshot(), netip.MustParseAddr("203.0.113.10")) {
			return fmt.Errorf("allowed provider address 203.0.113.10 not yet routed to %s", extDirectOutboundTag)
		}
		return nil
	})
}
