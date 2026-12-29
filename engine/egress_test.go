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
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"224.0.0.0/4", "240.0.0.0/4", "::/96", "::ffff:0.0.0.0/96", "::ffff:0:0:0/96",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64", "2001::/23", "2002::/16",
		"5f00::/16", "fe80::/10", "fec0::/10", "ff00::/8",
		"10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
		"198.51.100.7/32", "203.0.113.5/32", "2001:db8::5/128",
	} {
		if !slices.Contains(cidrs, want) {
			t.Errorf("guard lacks %s: %v", want, cidrs)
		}
	}
	// Ranges inside wider ones (AWG pool in 10/8, overlay in 100.64/10, ::1 in ::/96) are dropped.
	if slices.Contains(cidrs, "10.66.0.0/24") || slices.Contains(cidrs, "100.64.0.0/24") || slices.Contains(cidrs, "::1/128") {
		t.Errorf("guard keeps covered ranges: %v", cidrs)
	}
	if got := fmt.Sprint(p.UDPGuard); got != fmt.Sprint(parsePrefixes(cidrs)) {
		t.Errorf("UDP guard %s != reject rule %v", got, cidrs)
	}
	// Order: probe sink, overlay rules, chained egress, resolve, reject, empty-resolve/zoned catch-all.
	iSink := slices.IndexFunc(p.Rules, func(r map[string]any) bool { return r["override_port"] == uint16(9999) })
	iVia := slices.IndexFunc(p.Rules, func(r map[string]any) bool { return r["outbound"] == "via" })
	iOv := slices.IndexFunc(p.Rules, func(r map[string]any) bool {
		in, _ := r["inbound"].([]string)
		return slices.Equal(in, []string{"__overlay_mvo0"}) && r["action"] == "reject"
	})
	iCatchAll := slices.IndexFunc(p.Rules, func(r map[string]any) bool {
		c, ok := r["ip_cidr"].([]string)
		return ok && r["invert"] == true && r["action"] == "reject" && slices.Equal(c, []string{"0.0.0.0/0", "::/0"})
	})
	if iSink != 0 || iOv <= iSink || iVia <= iOv || iRes <= iVia || iRej <= iRes || iCatchAll != iRej+1 {
		t.Fatalf("rule order sink=%d overlay=%d via=%d resolve=%d reject=%d catchall=%d", iSink, iOv, iVia, iRes, iRej, iCatchAll)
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

	// AllowPrivateEgress opens RFC 1918 / CGNAT / ULA, not special-purpose or the node's own ranges.
	opts.AllowPrivateEgress = true
	p, err = planFor(d, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, cidrs = guardCIDRs(p)
	if slices.Contains(cidrs, "10.0.0.0/8") || slices.Contains(cidrs, "fc00::/7") ||
		!slices.Contains(cidrs, "10.66.0.0/24") || !slices.Contains(cidrs, "fd00:66::/64") ||
		!slices.Contains(cidrs, "100.64.0.0/24") ||
		!slices.Contains(cidrs, "64:ff9b::/96") || !slices.Contains(cidrs, "2002::/16") ||
		!slices.Contains(cidrs, "198.18.0.0/15") {
		t.Fatalf("AllowPrivateEgress guard = %v", cidrs)
	}

	// No client inbounds and no gateway: no guard, the default box.
	p, err = planFor(node.DesiredNode{NodeID: d.NodeID}, opts)
	if err != nil || !p.empty() || p.UDPGuard != nil {
		t.Fatalf("empty desired: plan=%v err=%v", p, err)
	}
}

func TestEgressSpecialPurposeTable(t *testing.T) {
	t.Parallel()
	d := node.DesiredNode{
		NodeID:   strings.Repeat("e", 64),
		Inbounds: []node.Inbound{{Tag: "h", Transport: node.Hysteria2, ListenAddr: netip.MustParseAddr("198.51.100.7")}},
		Overlay:  &node.Overlay{Interface: "mvo0", Addr4: netip.MustParsePrefix("100.64.0.1/24")},
	}
	opts := Options{
		LocalAddrs: []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")},
	}
	defaultBlocked := parsePrefixes(blockedDestinations(d, opts, []string{"100.64.0.0/24"}))
	extBlocked := parsePrefixes(blockedExtDestinations(d, opts, []string{"100.64.0.0/24"}))
	privOpts := opts
	privOpts.AllowPrivateEgress = true
	privBlocked := parsePrefixes(blockedDestinations(d, privOpts, []string{"100.64.0.0/24"}))

	special := []struct {
		name string
		addr string
	}{
		{"this-network", "0.0.0.1"},
		{"loopback-v4", "127.0.0.1"},
		{"link-local-v4", "169.254.169.254"},
		{"ietf-proto-v4", "192.0.0.1"},
		{"6to4-relay-anycast", "192.88.99.1"},
		{"benchmark-fakeip-start", "198.18.0.0"},
		{"benchmark-fakeip-end", "198.19.255.255"},
		{"multicast-v4", "224.0.0.1"},
		{"reserved-v4", "240.0.0.1"},
		{"broadcast-v4", "255.255.255.255"},
		{"unspecified-v6", "::"},
		{"loopback-v6", "::1"},
		{"ipv4-compat-loopback", "::127.0.0.1"},
		{"ipv4-compat-private", "::10.0.0.1"},
		{"ipv4-mapped-loopback", "::ffff:127.0.0.1"},
		{"ipv4-mapped-doc", "::ffff:203.0.113.10"},
		{"ipv4-translated-loopback", "::ffff:0:127.0.0.1"},
		{"ipv4-translated-metadata", "::ffff:0:169.254.169.254"},
		{"nat64-well-known-loopback", "64:ff9b::127.0.0.1"},
		{"nat64-well-known-doc", "64:ff9b::203.0.113.10"},
		{"nat64-local-use", "64:ff9b:1::127.0.0.1"},
		{"discard-v6", "100::1"},
		{"dummy-v6-rfc9780", "100:0:0:1::1"},
		{"teredo-v6", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"},
		{"ietf-proto-v6", "2001:1::1"},
		{"benchmark-v6", "2001:2::1"},
		{"orchid-v6", "2001:10::1"},
		{"orchidv2-v6", "2001:20::1"},
		{"6to4-loopback", "2002:7f00:0001::1"},
		{"6to4-metadata", "2002:a9fe:a9fe::1"},
		{"6to4-private", "2002:0a00:0001::1"},
		{"srv6-sid", "5f00::1"},
		{"link-local-v6", "fe80::1"},
		{"link-local-v6-zoned", "fe80::1%eth0"},
		{"site-local-v6", "fec0::1"},
		{"multicast-v6", "ff02::1"},
	}

	for _, tc := range special {
		t.Run("special/"+tc.name, func(t *testing.T) {
			a := netip.MustParseAddr(tc.addr)
			if !isBlockedAddr(a, defaultBlocked) {
				t.Errorf("default client guard allows %s", tc.addr)
			}
			if !isBlockedAddr(a, privBlocked) {
				t.Errorf("AllowPrivateEgress guard allows special-purpose %s", tc.addr)
			}
			if !isBlockedAddr(a, extBlocked) {
				t.Errorf("ext guard allows %s", tc.addr)
			}
			if publicAddr(a) {
				t.Errorf("publicAddr(%s) = true, want false", tc.addr)
			}
			ep := node.ExtEndpoint{
				Protocol: "shadowsocks", Host: tc.addr, Port: 8388,
				Creds: map[string]any{"method": "aes-128-gcm", "password": "pw"},
			}
			if _, err := extOutboundWithBlocked("ext-t", ep, Options{}, extBlocked); err == nil {
				t.Errorf("extOutboundWithBlocked allowed %s", tc.addr)
			}
			if _, err := extOutboundWithBlocked("ext-t", ep, Options{AllowPrivateExt: true}, extBlocked); err != nil {
				t.Errorf("AllowPrivateExt rejected %s: %v", tc.addr, err)
			}
		})
	}

	// Private/shared/ULA ranges are blocked by default and for ext outbounds,
	// but opened when AllowPrivateEgress=true (unless covered by node-local ranges).
	private := []string{"10.1.2.3", "100.64.5.6", "172.16.0.1", "192.168.1.1", "fd12::1"}
	for _, s := range private {
		t.Run("private/"+s, func(t *testing.T) {
			a := netip.MustParseAddr(s)
			if !isBlockedAddr(a, defaultBlocked) || !isBlockedAddr(a, extBlocked) || publicAddr(a) {
				t.Errorf("default/ext guard failed to block private %s", s)
			}
			if isBlockedAddr(a, privBlocked) {
				t.Errorf("AllowPrivateEgress blocked non-local private %s", s)
			}
		})
	}

	// Documentation ranges and adjacent boundaries outside special-purpose ranges
	// remain allowed unless explicitly in LocalAddrs/listen addresses.
	allowed := []string{
		"192.0.1.1", "192.0.2.10", "192.88.100.1", "198.17.255.255", "198.20.0.0",
		"198.51.100.10", "203.0.113.10", "64:ff9b:2::1", "100:0:0:2::1",
		"2001:200::1", "2001:db8::1", "2003::1", "6000::1",
	}
	for _, s := range allowed {
		a := netip.MustParseAddr(s)
		if isBlockedAddr(a, defaultBlocked) || isBlockedAddr(a, extBlocked) || !publicAddr(a) {
			t.Errorf("public/doc address %s unexpectedly blocked", s)
		}
	}
}
