package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/node"
)

// startLocalService starts a node-local HTTP service on loopback, standing
// in for the authority API, and returns its URL.
func startLocalService(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "secret")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// startExternalTarget starts an HTTP server answering body on a
// non-loopback, non-link-local IPv4 address of the host and returns its URL,
// or "" when the host has no such address. The engine treats it as an
// internet destination as long as it is not in Options.LocalAddrs.
func startExternalTarget(t *testing.T, body string) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		l, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
		if err != nil {
			continue
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		_ = srv.Listener.Close()
		srv.Listener = l
		srv.Start()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	t.Log("no non-loopback IPv4 address: internet target checks skipped")
	return ""
}

// assertUnreachable fails when c gets the local service's answer from u.
func assertUnreachable(t *testing.T, c *http.Client, u, what string) {
	t.Helper()
	code, body, err := getBody(c, u)
	if err == nil && (code == http.StatusOK || body == "secret") {
		t.Fatalf("%s (%s) reachable through the proxy: code=%d body=%q", what, u, code, body)
	}
}

// TestClientsCannotReachNodeLocal: a client of a node's public inbound
// (direct egress) reaches the probe sink but none of the node's loopback
// services, by address or by name, and no private address by default
// (issue #20).
func TestClientsCannotReachNodeLocal(t *testing.T) {
	t.Parallel()
	local := startLocalService(t)
	external := startExternalTarget(t, "external")
	sink := startProbeSink(t)
	a, _ := newChainAdapter(t, Options{ProbeSinkTarget: sink})

	hyPort := freeUDPPort(t)
	const password = "guard-pass-1"
	loop := netip.MustParseAddr("127.0.0.1")
	d := node.DesiredNode{
		NodeID: strings.Repeat("d", 64), Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenAddr: loop, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{{
				Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: password}},
			}},
		}},
		ProbeSink: node.ProbeSink{Enabled: true, Port: chainSinkPort, Addrs: []netip.Addr{loop}},
	}
	if err := a.Apply(context.Background(), d); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	client := startChainClient(t, hyPort, password)
	sinkURL := fmt.Sprintf("http://127.0.0.1:%d/generate_204", chainSinkPort)
	eventually(t, 10*time.Second, func() error {
		if code, _, err := getBody(client, sinkURL); err != nil || code != http.StatusNoContent {
			return fmt.Errorf("probe sink: code=%d err=%w", code, err)
		}
		return nil
	})

	port := local[strings.LastIndexByte(local, ':')+1:]
	assertUnreachable(t, client, local, "loopback service")
	assertUnreachable(t, client, "http://localhost:"+port+"/", "loopback service by name")
	assertUnreachable(t, client, "http://0.0.0.0:"+port+"/", "loopback service via 0.0.0.0")
	assertUnreachable(t, client, "http://127.0.0.1:"+fmt.Sprint(sink.Port())+"/generate_204", "probe-sink listener")
	if external != "" {
		// Private destinations are rejected by default.
		if code, body, err := getBody(client, external); err == nil && body == "external" {
			t.Fatalf("private destination reachable by default: code=%d", code)
		}
	}
}

func ruleWith(rules []map[string]any, action string) (int, map[string]any) {
	for i, r := range rules {
		if r["action"] == action {
			return i, r
		}
	}
	return -1, nil
}

func TestEgressGuardRules(t *testing.T) {
	t.Parallel()
	ex := strings.Repeat("f", 64)
	d := node.DesiredNode{
		NodeID: strings.Repeat("e", 64),
		Inbounds: []node.Inbound{
			{Tag: "r", Transport: node.RealityVision, ListenAddr: netip.MustParseAddr("198.51.100.7")},
			{Tag: "h", Transport: node.Hysteria2},
			{Tag: "w", Transport: node.AmneziaWG, Params: node.TransportParams{AWG: &node.AWGParams{
				Pool4: netip.MustParsePrefix("10.66.0.0/24"), Addr4: netip.MustParseAddr("10.66.0.1"),
				Pool6: netip.MustParsePrefix("fd00:66::/64"), Addr6: netip.MustParseAddr("fd00:66::1"),
			}}},
			{Tag: "c", Transport: node.Hysteria2, Outbound: "via"},
		},
		Overlay: &node.Overlay{
			Interface: "mvo0", Addr4: netip.MustParsePrefix("100.64.0.1/24"), Gateway: true,
			Peers: []node.OverlayPeer{{NodeID: ex, AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}}},
		},
		Outbounds: []node.Outbound{{Tag: "via", Kind: node.OutboundOverlay, Peer: ex}},
		ProbeSink: node.ProbeSink{Enabled: true, Port: 8080, Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}},
	}
	opts := Options{
		ProbeSinkTarget: netip.MustParseAddrPort("127.0.0.1:9999"),
		LocalAddrs:      []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")},
	}
	p, err := planFor(d, opts)
	if err != nil {
		t.Fatal(err)
	}
	guardCIDRs := func(p boxPlan) (int, []string) {
		for i, r := range p.Rules {
			if c, ok := r["ip_cidr"].([]string); ok && r["action"] == "reject" && slices.Contains(c, "127.0.0.0/8") {
				return i, c
			}
		}
		t.Fatalf("no guard reject rule in %v", p.Rules)
		return 0, nil
	}
	// UDP sessions are not pinned (full-cone): udpGuard checks every packet
	// against the same ranges as the reject rule.
	if i, ro := ruleWith(p.Rules, "route-options"); ro != nil {
		t.Fatalf("rule %d pins or changes sessions: %v", i, ro)
	}
	iRes, rs := ruleWith(p.Rules, "resolve")
	if rs == nil || rs["inbound"] != nil {
		t.Fatalf("resolve rule = %v", rs)
	}
	iRej, cidrs := guardCIDRs(p)
	for _, want := range []string{
		"0.0.0.0/8", "127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8",
		"::ffff:0.0.0.0/96", "10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
		"198.51.100.7/32", "203.0.113.5/32", "2001:db8::5/128",
	} {
		if !slices.Contains(cidrs, want) {
			t.Errorf("guard lacks %s: %v", want, cidrs)
		}
	}
	// Ranges inside wider ones (AWG pool in 10/8, overlay in 100.64/10) are dropped.
	if slices.Contains(cidrs, "10.66.0.0/24") || slices.Contains(cidrs, "100.64.0.0/24") {
		t.Errorf("guard keeps covered ranges: %v", cidrs)
	}
	if got := fmt.Sprint(p.UDPGuard); got != fmt.Sprint(parsePrefixes(cidrs)) {
		t.Errorf("UDP guard %s != reject rule %v", got, cidrs)
	}
	// Order: probe sink, overlay rules, chained egress, resolve, reject.
	iSink := slices.IndexFunc(p.Rules, func(r map[string]any) bool { return r["override_port"] == uint16(9999) })
	iVia := slices.IndexFunc(p.Rules, func(r map[string]any) bool { return r["outbound"] == "via" })
	iOv := slices.IndexFunc(p.Rules, func(r map[string]any) bool {
		in, _ := r["inbound"].([]string)
		return slices.Equal(in, []string{"__overlay_mvo0"}) && r["action"] == "reject"
	})
	if iSink != 0 || iOv <= iSink || iVia <= iOv || iRes <= iVia || iRej <= iRes {
		t.Fatalf("rule order sink=%d overlay=%d via=%d resolve=%d reject=%d", iSink, iOv, iVia, iRes, iRej)
	}
	// Another inbound inside the blocked ranges keeps the box.
	d2 := d.Clone()
	d2.Inbounds = append(d2.Inbounds, node.Inbound{Tag: "w2", Transport: node.AmneziaWG, Params: node.TransportParams{
		AWG: &node.AWGParams{Pool4: netip.MustParsePrefix("10.67.0.0/24"), Addr4: netip.MustParseAddr("10.67.0.1")},
	}})
	if p2, err := planFor(d2, opts); err != nil || p2.key() != p.key() {
		t.Fatalf("a covered inbound changed the plan (err %v)", err)
	}

	// The rendered config is accepted by meshbox.
	raw, err := p.rawConfig("error", freeTCPPort(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := defaultBackend(raw, p.UDPGuard)
	if err != nil {
		t.Fatalf("meshbox rejects the guard config: %v\n%s", err, raw)
	}
	_ = b.Close()

	// AllowPrivateEgress opens RFC 1918 / ULA, not the node's own ranges.
	opts.AllowPrivateEgress = true
	p, err = planFor(d, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, cidrs = guardCIDRs(p)
	if slices.Contains(cidrs, "10.0.0.0/8") || slices.Contains(cidrs, "fc00::/7") ||
		!slices.Contains(cidrs, "10.66.0.0/24") || !slices.Contains(cidrs, "fd00:66::/64") ||
		!slices.Contains(cidrs, "100.64.0.0/24") {
		t.Fatalf("AllowPrivateEgress guard = %v", cidrs)
	}

	// No client inbounds and no gateway: no guard, the default box.
	p, err = planFor(node.DesiredNode{NodeID: d.NodeID}, opts)
	if err != nil || !p.empty() || p.UDPGuard != nil {
		t.Fatalf("empty desired: plan=%v err=%v", p, err)
	}
}
