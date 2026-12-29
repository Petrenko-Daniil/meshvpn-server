package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"meshvpn.local/core/node"
)

// fakeDNS resolves from a fixed table; other methods are not used.
type fakeDNS struct {
	adapter.DNSRouter
	table map[string][]netip.Addr
}

func (f fakeDNS) Lookup(_ context.Context, domain string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if a, ok := f.table[domain]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

type fakeOutbound struct {
	adapter.Outbound
	tag string
}

func (f fakeOutbound) Tag() string { return f.tag }

// queuePacketConn returns queued packets from ReadPacket.
type queuePacketConn struct {
	N.PacketConn
	q []M.Socksaddr
}

func (c *queuePacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	if len(c.q) == 0 {
		return M.Socksaddr{}, net.ErrClosed
	}
	d := c.q[0]
	c.q = c.q[1:]
	_, _ = b.WriteString(d.String())
	return d, nil
}

func testUDPGuard(t *testing.T) *udpGuard {
	t.Helper()
	d := node.DesiredNode{Inbounds: []node.Inbound{{
		Tag: "h", Transport: node.Hysteria2, ListenAddr: netip.MustParseAddr("198.51.100.7"),
	}}}
	opts := Options{LocalAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}}
	p, err := planFor(d, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.UDPGuard) == 0 {
		t.Fatal("plan has no UDP guard")
	}
	return &udpGuard{blocked: p.UDPGuard, dns: fakeDNS{table: map[string][]netip.Addr{
		"peer.example":     {netip.MustParseAddr("203.0.113.20")},
		"localhost":        {netip.MustParseAddr("127.0.0.1")},
		"metadata.example": {netip.MustParseAddr("203.0.113.21"), netip.MustParseAddr("169.254.169.254")},
		"nat64.example":    {netip.MustParseAddr("203.0.113.21"), netip.MustParseAddr("64:ff9b::127.0.0.1")},
		"self.example":     {netip.MustParseAddr("192.0.2.5")},
	}}}
}

// TestUDPGuardAllow: later packets of one session reach any allowed
// destination (full-cone) and never a blocked one (issue #20).
func TestUDPGuardAllow(t *testing.T) {
	t.Parallel()
	g := testUDPGuard(t)
	ctx := context.Background()
	stun := M.ParseSocksaddr("198.51.100.10:3478")
	for _, tc := range []struct {
		first, dst string
		want       string // "" = dropped
	}{
		// Full cone: the first destination and any other allowed one.
		{"198.51.100.10:3478", "198.51.100.10:3478", "198.51.100.10:3478"},
		{"198.51.100.10:3478", "203.0.113.9:50000", "203.0.113.9:50000"},
		{"198.51.100.10:3478", "[2001:db8:1::9]:443", "[2001:db8:1::9]:443"},
		// Blocked later packets.
		{"198.51.100.10:3478", "127.0.0.1:53", ""},
		{"198.51.100.10:3478", "127.9.9.9:53", ""},
		{"198.51.100.10:3478", "[::1]:53", ""},
		{"198.51.100.10:3478", "0.0.0.0:53", ""},
		{"198.51.100.10:3478", "169.254.169.254:80", ""},
		{"198.51.100.10:3478", "[fe80::1%eth0]:53", ""},
		{"198.51.100.10:3478", "224.0.0.251:5353", ""},
		{"198.51.100.10:3478", "[ff02::fb]:5353", ""},
		{"198.51.100.10:3478", "[::ffff:127.0.0.1]:53", ""},
		{"198.51.100.10:3478", "[::ffff:203.0.113.9]:53", ""},
		{"198.51.100.10:3478", "[64:ff9b::127.0.0.1]:53", ""},
		{"198.51.100.10:3478", "[64:ff9b:1::1]:53", ""},
		{"198.51.100.10:3478", "[2002:7f00:0001::1]:53", ""},
		{"198.51.100.10:3478", "[2001:2::1]:53", ""},
		{"198.51.100.10:3478", "[2001:0000:4136:e378:8000:63bf:3fff:fdd2]:53", ""},
		{"198.51.100.10:3478", "[::127.0.0.1]:53", ""},
		{"198.51.100.10:3478", "[::ffff:0:127.0.0.1]:53", ""},
		{"198.51.100.10:3478", "198.18.0.1:53", ""},
		{"198.51.100.10:3478", "192.0.0.1:53", ""},
		{"198.51.100.10:3478", "192.88.99.1:53", ""},
		{"198.51.100.10:3478", "[100::1]:53", ""},
		{"198.51.100.10:3478", "[100:0:0:1::1]:53", ""},
		{"198.51.100.10:3478", "[fec0::1]:53", ""},
		{"198.51.100.10:3478", "[5f00::1]:53", ""},
		{"198.51.100.10:3478", "[2001:db8:1::9%eth0]:53", ""},
		{"198.51.100.10:3478", "192.0.2.5:22", ""},             // node's own address
		{"198.51.100.10:3478", "[2001:db8::5]:22", ""},         // node's own address
		{"198.51.100.10:3478", "198.51.100.7:443", ""},         // inbound listen address
		{"198.51.100.10:3478", "10.0.0.1:53", ""},              // private by default
		{"198.51.100.10:3478", "[fd00::1]:53", ""},             // ULA by default
		{"198.51.100.10:3478", "100.64.0.1:53", ""},            // shared address space
		{"192.0.2.5:8080", "192.0.2.5:8080", "192.0.2.5:8080"}, // redirected probe sink
		{"192.0.2.5:8080", "192.0.2.5:22", ""},
		// Domains: the session's own name passes on any port (the outbound
		// maps it to the checked address); another name is resolved and
		// checked.
		{"stun.example:3478", "stun.example:3479", "stun.example:3479"},
		{"198.51.100.10:3478", "peer.example:5000", "203.0.113.20:5000"},
		{"198.51.100.10:3478", "localhost:53", ""},
		{"198.51.100.10:3478", "metadata.example:80", ""},
		{"198.51.100.10:3478", "nat64.example:80", ""},
		{"198.51.100.10:3478", "self.example:22", ""},
		{"198.51.100.10:3478", "unknown.example:53", ""},
	} {
		got, ok := g.allow(ctx, M.ParseSocksaddr(tc.first), M.ParseSocksaddr(tc.dst))
		if tc.want == "" {
			if ok {
				t.Errorf("first %s: packet to %s allowed (to %s)", tc.first, tc.dst, got)
			}
			continue
		}
		if !ok || got != M.ParseSocksaddr(tc.want) {
			t.Errorf("first %s: packet to %s = %s, %v; want %s", tc.first, tc.dst, got, ok, tc.want)
		}
	}
	// Without a DNS router other names are dropped.
	if _, ok := (&udpGuard{blocked: g.blocked}).allow(ctx, stun, M.ParseSocksaddr("peer.example:5000")); ok {
		t.Error("domain packet allowed without a resolver")
	}
	// An invalid first destination lets nothing through unchecked.
	if _, ok := g.allow(ctx, M.Socksaddr{}, M.Socksaddr{}); ok {
		t.Error("invalid destination allowed")
	}
}

// TestUDPGuardWrapsDirectSessions: only sessions to the direct outbound are
// filtered; dropped packets are skipped, not returned, and the buffer keeps
// its headroom.
func TestUDPGuardWrapsDirectSessions(t *testing.T) {
	t.Parallel()
	g := testUDPGuard(t)
	q := func() *queuePacketConn {
		return &queuePacketConn{q: []M.Socksaddr{
			M.ParseSocksaddr("198.51.100.10:3478"),
			M.ParseSocksaddr("127.0.0.1:53"),
			M.ParseSocksaddr("169.254.169.254:80"),
			M.ParseSocksaddr("203.0.113.9:50000"),
			M.ParseSocksaddr("192.0.2.5:22"),
		}}
	}
	md := adapter.InboundContext{Destination: M.ParseSocksaddr("198.51.100.10:3478")}

	via := q()
	if c := g.RoutedPacketConnection(context.Background(), via, md, nil, fakeOutbound{tag: "via"}); c != N.PacketConn(via) {
		t.Fatal("a chained session is wrapped")
	}

	c := g.RoutedPacketConnection(context.Background(), q(), md, nil, fakeOutbound{tag: directOutboundTag})
	var got []string
	for {
		b := buf.NewPacket()
		b.Resize(16, 0)
		dst, err := c.ReadPacket(b)
		if err != nil {
			b.Release()
			break
		}
		if b.Start() != 16 || string(b.Bytes()) != dst.String() {
			t.Errorf("packet to %s: start=%d payload=%q", dst, b.Start(), b.Bytes())
		}
		got = append(got, dst.String())
		b.Release()
	}
	if want := "198.51.100.10:3478 203.0.113.9:50000"; strings.Join(got, " ") != want {
		t.Fatalf("passed packets %q, want %q", got, want)
	}
}

// udpEcho starts a UDP server on addr that answers name + ":" + payload and
// counts the packets it receives.
func udpEcho(t *testing.T, addr netip.Addr, name string) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", netip.AddrPortFrom(addr, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var n atomic.Int32
	go func() {
		b := make([]byte, 2048)
		for {
			k, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			n.Add(1)
			_, _ = pc.WriteTo([]byte(name+":"+string(b[:k])), from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String()), &n
}

// hostIPv4 returns a non-loopback, non-link-local IPv4 address of the host.
func hostIPv4() (netip.Addr, bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if ip = ip.Unmap(); ok && ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// TestUDPSessionFullConeThroughRealMeshbox: one Hysteria2 UDP session
// reaches two different destinations (no udp_connect pinning), while its
// later packets to loopback, by address or by name, are dropped on the node
// (issue #20).
func TestUDPSessionFullConeThroughRealMeshbox(t *testing.T) {
	t.Parallel()
	ext, ok := hostIPv4()
	if !ok {
		t.Skip("no non-loopback IPv4 address")
	}
	echo1, _ := udpEcho(t, ext, "one")
	echo2, _ := udpEcho(t, ext, "two")
	loop, loopHits := udpEcho(t, netip.MustParseAddr("127.0.0.1"), "loop")

	// The host address is private: allow private egress, as a node on a
	// private network would.
	a, _ := newChainAdapter(t, Options{AllowPrivateEgress: true})
	hyPort := freeUDPPort(t)
	const password = "guard-pass-udp" //nolint:gosec // test credential
	d := node.DesiredNode{
		NodeID: strings.Repeat("d", 64), Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenAddr: netip.MustParseAddr("127.0.0.1"), ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{{
				Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: password}},
			}},
		}},
	}
	if err := a.Apply(context.Background(), d); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	socksPort := startChainClientBox(t, hyPort, password)
	sc := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", socksPort), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pc, err := sc.ListenPacket(ctx, M.SocksaddrFromNetIP(echo1))
	if err != nil {
		t.Fatalf("UDP associate: %v", err)
	}
	defer func() { _ = pc.Close() }()

	// exchange sends msg to dst in the session and returns the first answer,
	// or "" after the timeout.
	exchange := func(dst M.Socksaddr, msg string, wait time.Duration) (string, M.Socksaddr) {
		t.Helper()
		if _, err := pc.WriteTo([]byte(msg), dst); err != nil {
			t.Fatalf("write to %s: %v", dst, err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(wait))
		b := make([]byte, 2048)
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			return "", M.Socksaddr{}
		}
		return string(b[:n]), M.SocksaddrFromNet(from)
	}
	// The first packets may race the session setup: retry.
	eventually(t, 15*time.Second, func() error {
		if got, _ := exchange(M.SocksaddrFromNetIP(echo1), "a", time.Second); got != "one:a" {
			return fmt.Errorf("first destination: got %q", got)
		}
		return nil
	})
	// (a) Full cone: the same session reaches another destination, and the
	// answer comes from it.
	got, from := exchange(M.SocksaddrFromNetIP(echo2), "b", 3*time.Second)
	if got != "two:b" || from.AddrPort() != echo2 {
		t.Fatalf("second destination: got %q from %s, want two:b from %s", got, from, echo2)
	}
	// (b) Later packets to blocked destinations are dropped on the node.
	for _, dst := range []M.Socksaddr{
		M.SocksaddrFromNetIP(loop),
		M.ParseSocksaddrHostPort("localhost", loop.Port()),
		M.ParseSocksaddr("169.254.169.254:80"),
	} {
		if got, _ := exchange(dst, "x", 500*time.Millisecond); got != "" {
			t.Fatalf("blocked destination %s answered %q", dst, got)
		}
	}
	// The session is alive: the drops were per packet.
	if got, _ := exchange(M.SocksaddrFromNetIP(echo1), "c", 3*time.Second); got != "one:c" {
		t.Fatalf("after drops: got %q", got)
	}
	if n := loopHits.Load(); n != 0 {
		t.Fatalf("loopback service received %d packets through the session", n)
	}
}
