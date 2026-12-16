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
	"testing"
	"time"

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
	if len(gw.ExtSkipped()) != 0 {
		t.Fatalf("first endpoint mapped, nothing should be skipped: %+v", gw.ExtSkipped())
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
