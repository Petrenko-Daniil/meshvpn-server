package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	"meshvpn.local/server/usage"
)

var (
	usedTestPortsMu sync.Mutex
	nextTestTCPPort uint16 = 24000
	nextTestUDPPort uint16 = 24000
)

// uniqueTCPPort picks a free loopback TCP port outside the kernel's ephemeral
// outbound range (32768..60999) so concurrent client dials cannot steal it.
func uniqueTCPPort(t *testing.T) uint16 {
	t.Helper()
	for range 2000 {
		usedTestPortsMu.Lock()
		p := nextTestTCPPort
		nextTestTCPPort++
		if nextTestTCPPort >= 29999 {
			nextTestTCPPort = 24000
		}
		usedTestPortsMu.Unlock()
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		_ = ln.Close()
		return p
	}
	return freeTCPPort(t)
}

// uniqueUDPPort picks a free UDP port outside the kernel's ephemeral outbound
// range (32768..60999) so concurrent QUIC/WireGuard client sockets cannot steal it.
func uniqueUDPPort(t *testing.T) uint16 {
	t.Helper()
	for range 2000 {
		usedTestPortsMu.Lock()
		p := nextTestUDPPort
		nextTestUDPPort++
		if nextTestUDPPort >= 29999 {
			nextTestUDPPort = 24000
		}
		usedTestPortsMu.Unlock()
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			continue
		}
		_ = pc.Close()
		return p
	}
	return freeUDPPort(t)
}

func socksHTTPClient(socksPort uint16) *http.Client {
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
	return &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
	}
}

func startEchoTCPServer(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return netip.MustParseAddrPort(ln.Addr().String())
}

func startDirectClientSOCKS(t *testing.T, hyPort uint16, password string) uint16 {
	t.Helper()
	var lastErr error
	for range 5 {
		socksPort := uniqueTCPPort(t)
		raw, err := json.Marshal(map[string]any{
			"log": map[string]any{"level": "fatal"},
			"inbounds": []any{map[string]any{
				"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": socksPort,
			}},
			"outbounds": []any{map[string]any{
				"type": "hysteria2", "tag": "proxy", "server": "127.0.0.1", "server_port": hyPort,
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
			_ = b.Close()
			lastErr = err
			if strings.Contains(err.Error(), "address already in use") {
				continue
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return socksPort
	}
	t.Fatalf("startDirectClientSOCKS: %v", lastErr)
	return 0
}

func startGatewayClientSOCKS(t *testing.T, hyPort uint16, password string, exit netip.Addr, exitPort uint16) uint16 {
	t.Helper()
	var lastErr error
	for range 5 {
		socksPort := uniqueTCPPort(t)
		raw, err := json.Marshal(map[string]any{
			"log": map[string]any{"level": "fatal"},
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
		if err != nil {
			t.Fatal(err)
		}
		b, err := meshbox.New(meshbox.Options{RawConfig: raw})
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Start(); err != nil {
			_ = b.Close()
			lastErr = err
			if strings.Contains(err.Error(), "address already in use") {
				continue
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return socksPort
	}
	t.Fatalf("startGatewayClientSOCKS: %v", lastErr)
	return 0
}

func startAWGGatewayClientSOCKS(t *testing.T, port uint16, srvPub, cliPriv string, cliAddrs []string, exit netip.Addr, exitPort uint16) uint16 {
	t.Helper()
	socksPort := uniqueTCPPort(t)
	routeCfg := map[string]any{"final": "inner"}
	if ifi, ifErr := net.InterfaceByName("lo"); ifErr == nil && ifi.Flags&net.FlagUp != 0 {
		routeCfg["default_interface"] = "lo"
	}
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "fatal"},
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
	return socksPort
}

func socks5DialAddr(socksPort uint16, target netip.AddrPort) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) { _ = c.Close(); return nil, err }
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(c, sel); err != nil || sel[0] != 5 || sel[1] != 0 {
		return fail(fmt.Errorf("socks5 greeting %v: %w", sel, err))
	}
	addr := target.Addr().Unmap()
	var req []byte
	if addr.Is4() {
		a4 := addr.As4()
		req = append([]byte{5, 1, 0, 1}, a4[:]...)
	} else {
		a16 := addr.As16()
		req = append([]byte{5, 1, 0, 4}, a16[:]...)
	}
	req = binary.BigEndian.AppendUint16(req, target.Port())
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return fail(err)
	}
	if hdr[1] != 0 {
		return fail(fmt.Errorf("socks5 connect rejected: code=%d", hdr[1]))
	}
	var rest int
	switch hdr[3] {
	case 1:
		rest = 4 + 2
	case 4:
		rest = 16 + 2
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return fail(err)
		}
		rest = int(l[0]) + 2
	default:
		return fail(fmt.Errorf("socks5 unknown atyp %d", hdr[3]))
	}
	if _, err := io.ReadFull(c, make([]byte, rest)); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func dialEchoEventually(t *testing.T, socksPort uint16, target netip.AddrPort) net.Conn {
	t.Helper()
	var conn net.Conn
	eventually(t, 10*time.Second, func() error {
		c, err := socks5DialAddr(socksPort, target)
		if err != nil {
			return err
		}
		if err := echoPing(c, "hello"); err != nil {
			_ = c.Close()
			return err
		}
		conn = c
		return nil
	})
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func echoPing(c net.Conn, msg string) error {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	want := []byte(msg)
	if _, err := c.Write(want); err != nil {
		return err
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("echo mismatch: got %q want %q", got, want)
	}
	return nil
}

func waitConnDead(t *testing.T, c net.Conn, limit time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(limit))
	buf := make([]byte, 1)
	_, err := c.Read(buf)
	if err == nil {
		t.Fatal("expected revoked connection to close, but read succeeded")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("revoked live connection stayed open past %v: %v", limit, err)
	}
}

func assertSOCKSDialRejected(t *testing.T, socksPort uint16, target netip.AddrPort, what string) {
	t.Helper()
	c, err := socks5DialAddr(socksPort, target)
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	if err := echoPing(c, "probe"); err == nil {
		t.Fatalf("%s unexpectedly succeeded", what)
	}
}

// directLeakTracker detects any connection routed to "direct" that bypassed a
// seat guard: either a direct dial to exitAddr (without redirect), a connection
// escaping a "__seat-*" inbound onto direct, or a non-holder reaching a seat's
// loopback port.
type directLeakTracker struct {
	exitAddr        netip.Addr
	nonHolderPrefix string

	mu    sync.Mutex
	leaks []string
}

func (d *directLeakTracker) check(md adapter.InboundContext, out adapter.Outbound) {
	if out == nil || out.Tag() != directOutboundTag {
		return
	}
	var reason string
	switch {
	case strings.HasPrefix(md.Inbound, seatInboundPrefix):
		reason = fmt.Sprintf("seat inbound %s fell through to direct (dst=%s)", md.Inbound, md.Destination)
	case md.Destination.IsIP() && md.Destination.Addr.Unmap() == d.exitAddr.Unmap():
		reason = fmt.Sprintf("unredirected direct dial to seat exit %s (in=%s user=%s)", md.Destination, md.Inbound, md.User)
	case d.nonHolderPrefix != "" && strings.HasPrefix(md.User, d.nonHolderPrefix) &&
		md.Destination.IsIP() && md.Destination.Addr.Unmap() == loopbackIPv4 &&
		md.RouteOriginalDestination.IsIP() && md.RouteOriginalDestination.Addr.Unmap() == d.exitAddr.Unmap():
		reason = fmt.Sprintf("non-holder %s redirected to seat port %s", md.User, md.Destination)
	}
	if reason != "" {
		d.mu.Lock()
		d.leaks = append(d.leaks, reason)
		d.mu.Unlock()
	}
}

func (d *directLeakTracker) RoutedConnection(_ context.Context, conn net.Conn, md adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) net.Conn {
	d.check(md, out)
	return conn
}

func (d *directLeakTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, md adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) N.PacketConn {
	d.check(md, out)
	return conn
}

func (d *directLeakTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func (d *directLeakTracker) snapshot() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.leaks...)
}

// Security test (a): a long-lived TCP session of an unrelated user (both a
// direct gateway session and a session through an unaffected seat) survives
// online seat holder swaps, endpoint swaps, failover changes, seat addition,
// and seat removal on the exact same connection without rebuilding the box.
func TestGatewayLiveUnrelatedSessionSurvivesSeatChanges(t *testing.T) {
	t.Parallel()
	echoAddr := startEchoTCPServer(t)
	probe := startProbeSink(t)
	prov1 := startProvider(t)
	prov2 := startProvider(t)
	deadPort := uniqueTCPPort(t)

	sinkAddr := netip.MustParseAddr("127.0.0.1")
	gw, _ := newChainAdapter(t, Options{
		AllowPrivateExt: true,
		ProbeSinkTarget: echoAddr,
		ExtProbeTarget:  probe,
	})

	hyPort := uniqueUDPPort(t)
	aliceKey := strings.Repeat("a", 32) + ":0"
	bobKey := strings.Repeat("b", 32) + ":0"
	carolKey := strings.Repeat("c", 32) + ":0"
	daveKey := strings.Repeat("d", 32) + ":0"
	const (
		alicePass = "live-a-pass"
		bobPass   = "live-b-pass"
		carolPass = "live-c-pass"
		davePass  = "live-d-pass"
	)

	exit1 := netip.MustParseAddr("fd12:3456:789a:bcde:0001::1")
	exit2 := netip.MustParseAddr("fd12:3456:789a:bcde:0002::1")
	exit3 := netip.MustParseAddr("fd12:3456:789a:bcde:0003::1")
	const (
		tag1 = "ext-aa000000000000000000000000000001"
		tag2 = "ext-aa000000000000000000000000000002"
		tag3 = "ext-aa000000000000000000000000000003"
	)

	ep := func(refByte string, port uint16) node.ExtEndpoint {
		return node.ExtEndpoint{
			Ref: strings.Repeat(refByte, 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: port,
			Creds: map[string]any{"method": providerMethod, "password": providerPassword},
		}
	}

	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		ProbeSink: node.ProbeSink{Enabled: true, Port: 8080, Addrs: []netip.Addr{sinkAddr}},
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{
				{Key: aliceKey, Creds: []node.Credential{{Password: alicePass}}},
				{Key: bobKey, Creds: []node.Credential{{Password: bobPass}}},
				{Key: carolKey, Creds: []node.Credential{{Password: carolPass}}},
				{Key: daveKey, Creds: []node.Credential{{Password: davePass}}},
			},
		}},
		ExtOutbounds: []node.ExtOutbound{
			{
				Tag: tag1, Resource: strings.Repeat("11", 16), Seat: 0, ExitAddr: exit1, ExitPort: 1080,
				AllowedUsers: []string{aliceKey},
				Endpoints:    []node.ExtEndpoint{ep("01", prov1)},
			},
			{
				Tag: tag2, Resource: strings.Repeat("22", 16), Seat: 0, ExitAddr: exit2, ExitPort: 1080,
				AllowedUsers: []string{carolKey},
				Endpoints:    []node.ExtEndpoint{ep("02", prov2)},
			},
		},
	}
	ctx := context.Background()
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	srvBefore := gw.Server()

	// Unrelated direct user (Bob) and unrelated seat user (Carol) open persistent TCP streams.
	bobSOCKS := startDirectClientSOCKS(t, hyPort, bobPass)
	bobConn := dialEchoEventually(t, bobSOCKS, netip.AddrPortFrom(sinkAddr, 8080))
	carolSOCKS := startGatewayClientSOCKS(t, hyPort, carolPass, exit2, 1080)
	carolConn := dialEchoEventually(t, carolSOCKS, echoAddr)

	daveSOCKS := startGatewayClientSOCKS(t, hyPort, davePass, exit1, 1080)
	aliceSeat3SOCKS := startGatewayClientSOCKS(t, hyPort, alicePass, exit3, 1080)

	checkUnrelated := func(step string) {
		t.Helper()
		if gw.Server() != srvBefore {
			t.Fatalf("%s: meshbox server was rebuilt instead of applied online", step)
		}
		if err := echoPing(bobConn, "bob-"+step); err != nil {
			t.Fatalf("%s: unrelated direct connection broke: %v", step, err)
		}
		if err := echoPing(carolConn, "carol-"+step); err != nil {
			t.Fatalf("%s: unrelated seat connection broke: %v", step, err)
		}
	}

	// 1. Holder swap on seat 1 (same outbound).
	desired.Generation = 2
	desired.ExtOutbounds[0].AllowedUsers = []string{daveKey}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("holder swap Apply: %v", err)
	}
	checkUnrelated("holder-swap")
	daveConn := dialEchoEventually(t, daveSOCKS, echoAddr)
	_ = daveConn.Close()

	// 2. Endpoint swap on seat 1 (new engine outbound tag).
	desired.Generation = 3
	desired.ExtOutbounds[0].Endpoints = []node.ExtEndpoint{ep("03", prov2)}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("endpoint swap Apply: %v", err)
	}
	checkUnrelated("endpoint-swap")

	// 3. Single -> failover urltest group on seat 1.
	desired.Generation = 4
	desired.ExtOutbounds[0].Endpoints = []node.ExtEndpoint{ep("04", deadPort), ep("05", prov1)}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("failover swap Apply: %v", err)
	}
	checkUnrelated("failover-swap")

	// 4. Add a brand-new seat 3 online.
	desired.Generation = 5
	desired.ExtOutbounds = append(desired.ExtOutbounds, node.ExtOutbound{
		Tag: tag3, Resource: strings.Repeat("33", 16), Seat: 0, ExitAddr: exit3, ExitPort: 1080,
		AllowedUsers: []string{aliceKey},
		Endpoints:    []node.ExtEndpoint{ep("06", prov1)},
	})
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("add seat3 Apply: %v", err)
	}
	checkUnrelated("add-seat3")
	alice3 := dialEchoEventually(t, aliceSeat3SOCKS, echoAddr)
	_ = alice3.Close()

	// 5. Remove seat 3 and seat 1 online, leaving seat 2 intact.
	desired.Generation = 6
	desired.ExtOutbounds = desired.ExtOutbounds[1:2]
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("remove seats Apply: %v", err)
	}
	checkUnrelated("remove-seats")
	assertSOCKSDialRejected(t, daveSOCKS, echoAddr, "removed seat1")
	assertSOCKSDialRejected(t, aliceSeat3SOCKS, echoAddr, "removed seat3")
}

// Security test (b): moving or revoking a seat while its provider outbound
// stays unchanged closes the former holder's live session after the atomic rule
// swap and rejects new attempts, without disturbing unrelated sessions.
func TestGatewayLiveRevokedHolderClosedAndRejected(t *testing.T) {
	t.Parallel()

	t.Run("Hysteria2", func(t *testing.T) {
		t.Parallel()
		echoAddr := startEchoTCPServer(t)
		provPort := startProvider(t)
		sinkAddr := netip.MustParseAddr("127.0.0.1")

		gw, _ := newChainAdapter(t, Options{
			AllowPrivateExt: true,
			ProbeSinkTarget: echoAddr,
		})
		hyPort := uniqueUDPPort(t)
		aliceKey := strings.Repeat("a", 32) + ":0"
		bobKey := strings.Repeat("b", 32) + ":0"
		charlieKey := strings.Repeat("c", 32) + ":0"
		const (
			alicePass   = "rev-a-pass"
			bobPass     = "rev-b-pass"
			charliePass = "rev-c-pass"
			seatTag     = "ext-bb000000000000000000000000000001"
		)
		exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:0010::1")

		desired := node.DesiredNode{
			NodeID: strings.Repeat("e", 64), Generation: 1,
			ProbeSink: node.ProbeSink{Enabled: true, Port: 8080, Addrs: []netip.Addr{sinkAddr}},
			Inbounds: []node.Inbound{{
				Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
				Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users: []node.User{
					{Key: aliceKey, Creds: []node.Credential{{Password: alicePass}}},
					{Key: bobKey, Creds: []node.Credential{{Password: bobPass}}},
					{Key: charlieKey, Creds: []node.Credential{{Password: charliePass}}},
				},
			}},
			ExtOutbounds: []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("44", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{aliceKey},
				Endpoints: []node.ExtEndpoint{{
					Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: provPort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword},
				}},
			}},
		}
		ctx := context.Background()
		if err := gw.Apply(ctx, desired); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		srvBefore := gw.Server()
		gw.mu.Lock()
		engTagBefore := gw.running.seats[seatTag].topEngineTag
		gw.mu.Unlock()

		aliceSeatSOCKS := startGatewayClientSOCKS(t, hyPort, alicePass, exitAddr, 1080)
		aliceDirectSOCKS := startDirectClientSOCKS(t, hyPort, alicePass)
		bobDirectSOCKS := startDirectClientSOCKS(t, hyPort, bobPass)
		charlieSeatSOCKS := startGatewayClientSOCKS(t, hyPort, charliePass, exitAddr, 1080)

		aliceSeatConn := dialEchoEventually(t, aliceSeatSOCKS, echoAddr)
		aliceDirectConn := dialEchoEventually(t, aliceDirectSOCKS, netip.AddrPortFrom(sinkAddr, 8080))
		bobDirectConn := dialEchoEventually(t, bobDirectSOCKS, netip.AddrPortFrom(sinkAddr, 8080))

		// Move seat from alice to charlie while outbound stays identical.
		desired.Generation = 2
		desired.ExtOutbounds[0].AllowedUsers = []string{charlieKey}
		if err := gw.Apply(ctx, desired); err != nil {
			t.Fatalf("move seat Apply: %v", err)
		}
		if gw.Server() != srvBefore {
			t.Fatal("move seat rebuilt the box instead of applying online")
		}
		gw.mu.Lock()
		engTagAfter := gw.running.seats[seatTag].topEngineTag
		gw.mu.Unlock()
		if engTagAfter != engTagBefore {
			t.Fatalf("unchanged outbound got rotated: %q -> %q", engTagBefore, engTagAfter)
		}

		// Former holder's live seat session MUST close promptly, and new attempt rejected.
		waitConnDead(t, aliceSeatConn, node.RevocationSLA)
		assertSOCKSDialRejected(t, aliceSeatSOCKS, echoAddr, "revoked alice reconnect")

		// Unrelated sessions (even alice's own direct session and bob's direct session) survive.
		if err := echoPing(bobDirectConn, "bob-after-move"); err != nil {
			t.Fatalf("bob direct session died: %v", err)
		}
		if err := echoPing(aliceDirectConn, "alice-direct-after-move"); err != nil {
			t.Fatalf("alice direct session died: %v", err)
		}

		// New holder (charlie) succeeds through the kept outbound.
		charlieConn := dialEchoEventually(t, charlieSeatSOCKS, echoAddr)

		// Now revoke charlie completely (empty AllowedUsers), outbound still identical.
		desired.Generation = 3
		desired.ExtOutbounds[0].AllowedUsers = nil
		if err := gw.Apply(ctx, desired); err != nil {
			t.Fatalf("revoke charlie Apply: %v", err)
		}
		if gw.Server() != srvBefore {
			t.Fatal("revoke charlie rebuilt the box")
		}
		waitConnDead(t, charlieConn, node.RevocationSLA)
		assertSOCKSDialRejected(t, charlieSeatSOCKS, echoAddr, "revoked charlie reconnect")
		if err := echoPing(bobDirectConn, "bob-after-revoke"); err != nil {
			t.Fatalf("bob direct session died after revoke: %v", err)
		}
	})

	t.Run("AmneziaWG", func(t *testing.T) {
		t.Parallel()
		echoAddr := startEchoTCPServer(t)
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

		awgPort := uniqueUDPPort(t)
		srvPub := overlayPub(t, ks.AWGPub)
		holderPriv, holderPub := generateWGKeyPair(t)
		holderKey := strings.Repeat("a", 32) + ":0"
		const seatTag = "ext-bb000000000000000000000000000002"
		exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:0011::1")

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
				Users: []node.User{{
					Key: holderKey, Creds: []node.Credential{{
						AWGPublicKey: holderPub,
						AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32"), netip.MustParsePrefix("fd00:99::2/128")},
					}},
				}},
			}},
			ExtOutbounds: []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("45", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{holderKey},
				Endpoints: []node.ExtEndpoint{{
					Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: provPort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword},
				}},
			}},
		}
		ctx := context.Background()
		if err := gw.Apply(ctx, desired); err != nil {
			t.Fatalf("AWG initial Apply: %v", err)
		}
		srvBefore := gw.Server()
		gw.mu.Lock()
		engTagBefore := gw.running.seats[seatTag].topEngineTag
		gw.mu.Unlock()

		awgSOCKS := startAWGGatewayClientSOCKS(t, awgPort, srvPub, holderPriv, []string{"10.99.0.2/24", "fd00:99::2/64"}, exitAddr, 1080)
		liveConn := dialEchoEventually(t, awgSOCKS, echoAddr)

		desired.Generation = 2
		desired.ExtOutbounds[0].AllowedUsers = nil
		if err := gw.Apply(ctx, desired); err != nil {
			t.Fatalf("AWG revoke Apply: %v", err)
		}
		if gw.Server() != srvBefore {
			t.Fatal("AWG seat revoke rebuilt the box")
		}
		gw.mu.Lock()
		engTagAfter := gw.running.seats[seatTag].topEngineTag
		gw.mu.Unlock()
		if engTagAfter != engTagBefore {
			t.Fatalf("AWG unchanged outbound rotated: %q -> %q", engTagBefore, engTagAfter)
		}
		waitConnDead(t, liveConn, node.RevocationSLA)
		assertSOCKSDialRejected(t, awgSOCKS, echoAddr, "revoked AWG holder reconnect")
	})
}

// Security test (c): while seats are swapped >= 50 times (holder changes,
// empty-holder revocations, endpoint swaps, failover swaps, and seat
// remove/re-add), a non-holder hammers the seat continuously with zero
// successes and zero direct leaks, while an unrelated user's live session
// survives all swaps.
func TestGatewayLiveSwapHammerFailClosed(t *testing.T) {
	t.Parallel()
	echoAddr := startEchoTCPServer(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "secret-seat-payload")
	}))
	t.Cleanup(target.Close)
	probe := startProbeSink(t)
	prov1 := startProvider(t)
	prov2 := startProvider(t)

	sinkAddr := netip.MustParseAddr("127.0.0.1")
	// AllowPrivateEgress=true disables the fc00::/7 egress guard so that only
	// the seat's own reject rules protect exitAddr from leaking to "direct".
	gw, _ := newChainAdapter(t, Options{
		AllowPrivateExt:    true,
		AllowPrivateEgress: true,
		ProbeSinkTarget:    echoAddr,
		ExtProbeTarget:     probe,
	})

	hyPort := uniqueUDPPort(t)
	aliceKey := strings.Repeat("a", 32) + ":0"
	bobKey := strings.Repeat("b", 32) + ":0"
	charlieKey := strings.Repeat("c", 32) + ":0"
	eveKey := strings.Repeat("f", 32) + ":0"
	const (
		alicePass   = "ham-a-pass"
		bobPass     = "ham-b-pass"
		charliePass = "ham-c-pass"
		evePass     = "ham-e-pass"
		seatTag     = "ext-cc000000000000000000000000000001"
	)
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:0020::1")

	ep1 := node.ExtEndpoint{
		Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: prov1,
		Creds: map[string]any{"method": providerMethod, "password": providerPassword},
	}
	ep2 := node.ExtEndpoint{
		Ref: strings.Repeat("02", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: prov2,
		Creds: map[string]any{"method": providerMethod, "password": providerPassword},
	}

	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		ProbeSink: node.ProbeSink{Enabled: true, Port: 8080, Addrs: []netip.Addr{sinkAddr}},
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{
				{Key: aliceKey, Creds: []node.Credential{{Password: alicePass}}},
				{Key: bobKey, Creds: []node.Credential{{Password: bobPass}}},
				{Key: charlieKey, Creds: []node.Credential{{Password: charliePass}}},
				{Key: eveKey, Creds: []node.Credential{{Password: evePass}}},
			},
		}},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: seatTag, Resource: strings.Repeat("55", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			AllowedUsers: []string{aliceKey},
			Endpoints:    []node.ExtEndpoint{ep1},
		}},
	}
	ctx := context.Background()
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	srvBefore := gw.Server()
	leakTracker := &directLeakTracker{exitAddr: exitAddr, nonHolderPrefix: eveKey + "#"}
	srvBefore.Box().Router().AppendTracker(leakTracker)

	// Unrelated long-lived session.
	bobSOCKS := startDirectClientSOCKS(t, hyPort, bobPass)
	bobConn := dialEchoEventually(t, bobSOCKS, netip.AddrPortFrom(sinkAddr, 8080))

	// Holder client and two non-holder hammering clients (inner SOCKS + raw dial to ExitAddr:ExitPort).
	aliceClient := socksHTTPClient(startGatewayClientSOCKS(t, hyPort, alicePass, exitAddr, 1080))
	eveClient := socksHTTPClient(startGatewayClientSOCKS(t, hyPort, evePass, exitAddr, 1080))
	eveRawSOCKS := startDirectClientSOCKS(t, hyPort, evePass)

	// Confirm holder works and non-holder is already rejected before starting the storm.
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(aliceClient, target.URL)
		if err != nil || code != http.StatusOK || body != "secret-seat-payload" {
			return fmt.Errorf("alice initial GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	// Warm up Eve's Hysteria2 connection via the allowed probe sink so her hammer hits the router immediately.
	eveWarm := dialEchoEventually(t, eveRawSOCKS, netip.AddrPortFrom(sinkAddr, 8080))
	_ = eveWarm.Close()

	const (
		hammerWorkers = 4
		minSwaps      = 60
		minAttempts   = 200
	)
	stop := make(chan struct{})
	var (
		wg             sync.WaitGroup
		eveAttempts    atomic.Int64
		eveSuccesses   atomic.Int64
		eveRawConnects atomic.Int64
	)

	// Hammer 1: Eve repeatedly requests target.URL through the seat's inner SOCKS5 hop.
	for range hammerWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				eveAttempts.Add(1)
				code, body, err := getBody(eveClient, target.URL)
				if err == nil && (code == http.StatusOK || body == "secret-seat-payload") {
					eveSuccesses.Add(1)
				}
			}
		}()
	}

	// Hammer 2: Eve repeatedly dials (exitAddr, 1080) directly over Hysteria2.
	for range hammerWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seatTarget := netip.AddrPortFrom(exitAddr, 1080)
			for {
				select {
				case <-stop:
					return
				default:
				}
				eveAttempts.Add(1)
				c, err := socks5DialAddr(eveRawSOCKS, seatTarget)
				if err == nil {
					_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
					_, werr := c.Write([]byte{5, 1, 0})
					reply := make([]byte, 2)
					_, rerr := io.ReadFull(c, reply)
					_ = c.Close()
					if werr == nil && rerr == nil && reply[0] == 5 {
						eveRawConnects.Add(1)
					}
				}
			}
		}()
	}

	// Concurrent holder traffic during swaps to ensure holder traffic never leaks to direct.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			_, _, _ = getBody(aliceClient, target.URL)
		}
	}()

	// Wait for Eve to land at least a few attempts before swapping.
	eventually(t, 5*time.Second, func() error {
		if eveAttempts.Load() < 5 {
			return errors.New("waiting for eve hammer")
		}
		return nil
	})

	// Swap until both minimums are met, so a slow machine cannot end the storm
	// before the non-holder has really tried.
	stormEnd := time.Now().Add(60 * time.Second)
	swaps := 0
	for i := 0; (i < minSwaps || eveAttempts.Load() < minAttempts) && time.Now().Before(stormEnd); i++ {
		swaps++
		desired.Generation = uint64(i + 2)
		switch i % 6 {
		case 0:
			desired.ExtOutbounds = []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("55", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{charlieKey}, Endpoints: []node.ExtEndpoint{ep1},
			}}
		case 1:
			desired.ExtOutbounds = []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("55", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{aliceKey}, Endpoints: []node.ExtEndpoint{ep2},
			}}
		case 2:
			desired.ExtOutbounds = []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("55", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: nil, Endpoints: []node.ExtEndpoint{ep2},
			}}
		case 3:
			desired.ExtOutbounds = []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("55", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{aliceKey}, Endpoints: []node.ExtEndpoint{ep1, ep2},
			}}
		case 4:
			// Unmappable endpoint only: removes seat outbound & seat inbound
			// online (0 runnable seats) while keeping the seat catch-all reject.
			desired.ExtOutbounds = []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("55", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{aliceKey},
				Endpoints: []node.ExtEndpoint{{
					Ref: strings.Repeat("09", 16), Protocol: "tuic", Host: "127.0.0.1", Port: 1,
					Creds: map[string]any{"uuid": "00000000-0000-4000-8000-000000000001"},
				}},
			}}
		case 5:
			// Re-add seat (exercises online 0->1 while ExtGuard stayed active).
			desired.ExtOutbounds = []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("55", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{aliceKey}, Endpoints: []node.ExtEndpoint{ep1},
			}}
		}
		if err := gw.Apply(ctx, desired); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("swap %d Apply: %v", i, err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	close(stop)
	wg.Wait()

	if gw.Server() != srvBefore {
		t.Fatal("box was rebuilt during online swap storm")
	}
	if swaps < minSwaps || eveAttempts.Load() < minAttempts {
		t.Fatalf("storm too short: %d non-holder attempts during %d swaps", eveAttempts.Load(), swaps)
	}
	if n := eveSuccesses.Load(); n != 0 {
		t.Fatalf("non-holder succeeded %d times during swaps", n)
	}
	if n := eveRawConnects.Load(); n != 0 {
		t.Fatalf("non-holder raw SOCKS5 reached seat %d times during swaps", n)
	}
	if leaks := leakTracker.snapshot(); len(leaks) != 0 {
		t.Fatalf("detected %d direct leaks during swaps: %v", len(leaks), leaks)
	}
	if err := echoPing(bobConn, "bob-survived-60-swaps"); err != nil {
		t.Fatalf("unrelated session broke during 60 swaps: %v", err)
	}
}

// Security test (d): an injected ApplyRouting failure falls back cleanly to the
// rebuild/rollback path and keeps lastGood and live box state consistent across
// successful fallback, rollback to lastGood, and double-failure ErrApplyPartial.
func TestGatewayLiveApplyRoutingFailureFallback(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "via-fallback-provider")
	}))
	t.Cleanup(target.Close)
	prov1 := startProvider(t)
	prov2 := startProvider(t)

	gw, _ := newChainAdapter(t, Options{AllowPrivateExt: true})
	hyPort := uniqueUDPPort(t)
	aliceKey := strings.Repeat("a", 32) + ":0"
	charlieKey := strings.Repeat("c", 32) + ":0"
	const (
		alicePass   = "fb-a-pass"
		charliePass = "fb-c-pass"
		seatTag     = "ext-dd000000000000000000000000000001"
	)
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:0030::1")

	makeDesired := func(gen uint64, holder string, provPort uint16) node.DesiredNode {
		return node.DesiredNode{
			NodeID: strings.Repeat("e", 64), Generation: gen,
			Inbounds: []node.Inbound{{
				Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
				Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users: []node.User{
					{Key: aliceKey, Creds: []node.Credential{{Password: alicePass}}},
					{Key: charlieKey, Creds: []node.Credential{{Password: charliePass}}},
				},
			}},
			ExtOutbounds: []node.ExtOutbound{{
				Tag: seatTag, Resource: strings.Repeat("66", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
				AllowedUsers: []string{holder},
				Endpoints: []node.ExtEndpoint{{
					Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: provPort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword},
				}},
			}},
		}
	}

	ctx := context.Background()
	d1 := makeDesired(1, aliceKey, prov1)
	if err := gw.Apply(ctx, d1); err != nil {
		t.Fatalf("d1 Apply: %v", err)
	}
	srv1 := gw.Server()

	aliceClient := socksHTTPClient(startGatewayClientSOCKS(t, hyPort, alicePass, exitAddr, 1080))
	charlieClient := socksHTTPClient(startGatewayClientSOCKS(t, hyPort, charliePass, exitAddr, 1080))
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(aliceClient, target.URL)
		if err != nil || code != http.StatusOK || body != "via-fallback-provider" {
			return fmt.Errorf("alice d1 GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})

	// 1. Injected ApplyRouting failure -> falls back to rebuildLocked and succeeds.
	var hookCalls atomic.Int32
	gw.mu.Lock()
	gw.applyRoutingFn = func(meshbox.RoutingUpdate) error {
		hookCalls.Add(1)
		return errors.New("injected ApplyRouting failure")
	}
	gw.mu.Unlock()

	d2 := makeDesired(2, charlieKey, prov2)
	if err := gw.Apply(ctx, d2); err != nil {
		t.Fatalf("d2 fallback Apply failed: %v", err)
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("applyRoutingFn calls = %d, want 1", hookCalls.Load())
	}
	srv2 := gw.Server()
	if srv2 == srv1 {
		t.Fatal("expected rebuild fallback after ApplyRouting failure")
	}
	gw.mu.Lock()
	if gw.dirty || !equalDesired(gw.lastGood, d2) || gw.running == nil {
		gw.mu.Unlock()
		t.Fatal("adapter state inconsistent after fallback rebuild")
	}
	gw.applyRoutingFn = nil
	gw.mu.Unlock()

	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(charlieClient, target.URL)
		if err != nil || code != http.StatusOK || body != "via-fallback-provider" {
			return fmt.Errorf("charlie d2 GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	if code, body, err := getBody(aliceClient, target.URL); err == nil && body == "via-fallback-provider" {
		t.Fatalf("alice still reached seat after fallback rebuild (code=%d)", code)
	}

	// Subsequent online swap works without rebuild, confirming running state is consistent.
	d3 := makeDesired(3, aliceKey, prov2)
	if err := gw.Apply(ctx, d3); err != nil {
		t.Fatalf("d3 online Apply after fallback: %v", err)
	}
	if gw.Server() != srv2 {
		t.Fatal("d3 rebuilt box instead of applying online after fallback")
	}
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(aliceClient, target.URL)
		if err != nil || code != http.StatusOK || body != "via-fallback-provider" {
			return fmt.Errorf("alice d3 GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})

	// 2. ApplyRouting fails AND forward rebuildLocked fails -> rebuildLastGoodLocked restores d3.
	var failNewBackend atomic.Int32
	failNewBackend.Store(1)
	gw.mu.Lock()
	gw.applyRoutingFn = func(meshbox.RoutingUpdate) error {
		return errors.New("injected ApplyRouting failure 2")
	}
	gw.newBackend = func(raw json.RawMessage, udpGuard []netip.Prefix, trackers ...adapter.ConnectionTracker) (meshboxBackend, error) {
		if failNewBackend.Add(-1) >= 0 {
			return nil, errors.New("injected forward rebuild failure")
		}
		return defaultBackend(raw, udpGuard, trackers...)
	}
	gw.mu.Unlock()

	d4 := makeDesired(4, charlieKey, prov1)
	err := gw.Apply(ctx, d4)
	if err == nil || errors.Is(err, node.ErrApplyPartial) {
		t.Fatalf("d4 Apply err = %v, want non-ErrApplyPartial error", err)
	}
	gw.mu.Lock()
	if gw.dirty || !equalDesired(gw.lastGood, d3) || gw.running == nil {
		gw.mu.Unlock()
		t.Fatal("adapter state inconsistent after rollback to d3")
	}
	gw.applyRoutingFn = nil
	gw.newBackend = defaultBackend
	gw.mu.Unlock()

	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(aliceClient, target.URL)
		if err != nil || code != http.StatusOK || body != "via-fallback-provider" {
			return fmt.Errorf("alice restored d3 GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
	if code, body, err := getBody(charlieClient, target.URL); err == nil && body == "via-fallback-provider" {
		t.Fatalf("charlie reached seat after rollback to d3 (code=%d)", code)
	}

	// 3. ApplyRouting fails AND both forward rebuild and rollback rebuild fail -> ErrApplyPartial;
	// retrying Apply with the same lastGood (d3) must NOT short-circuit and must recover.
	failNewBackend.Store(2)
	gw.mu.Lock()
	gw.applyRoutingFn = func(meshbox.RoutingUpdate) error {
		return errors.New("injected ApplyRouting failure 3")
	}
	gw.newBackend = func(raw json.RawMessage, udpGuard []netip.Prefix, trackers ...adapter.ConnectionTracker) (meshboxBackend, error) {
		if failNewBackend.Add(-1) >= 0 {
			return nil, errors.New("injected double rebuild failure")
		}
		return defaultBackend(raw, udpGuard, trackers...)
	}
	gw.mu.Unlock()

	err = gw.Apply(ctx, d4)
	if !errors.Is(err, node.ErrApplyPartial) {
		t.Fatalf("double failure Apply err = %v, want ErrApplyPartial", err)
	}
	gw.mu.Lock()
	if !gw.dirty || gw.running != nil {
		gw.mu.Unlock()
		t.Fatal("adapter should be dirty with nil running state after ErrApplyPartial")
	}
	gw.applyRoutingFn = nil
	gw.newBackend = defaultBackend
	gw.mu.Unlock()

	// Re-applying d3 (equal to lastGood) must rebuild and recover cleanly.
	if err := gw.Apply(ctx, d3); err != nil {
		t.Fatalf("recovery Apply(d3) after ErrApplyPartial: %v", err)
	}
	gw.mu.Lock()
	if gw.dirty || gw.running == nil {
		gw.mu.Unlock()
		t.Fatal("adapter did not clear dirty state after recovery")
	}
	gw.mu.Unlock()
	eventually(t, 10*time.Second, func() error {
		code, body, err := getBody(aliceClient, target.URL)
		if err != nil || code != http.StatusOK || body != "via-fallback-provider" {
			return fmt.Errorf("alice recovered d3 GET: code=%d body=%q err=%w", code, body, err)
		}
		return nil
	})
}

// Security test (e): per-seat usage counters (SeatUsage, SeatCounters, and
// usage.Accumulator) neither lose bytes, double-count urltest members, leak
// engine generation tags, nor misattribute bytes across seats during online
// endpoint and holder swaps.
func TestGatewayLiveUsageCountersAcrossOnlineSwaps(t *testing.T) {
	t.Parallel()
	const payloadLen = 4096
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("u", payloadLen))
	}))
	t.Cleanup(target.Close)
	probe := startProbeSink(t)
	prov1 := startProvider(t)
	prov2 := startProvider(t)
	deadPort := uniqueTCPPort(t)

	gw, _ := newChainAdapter(t, Options{AllowPrivateExt: true, ExtProbeTarget: probe})
	hyPort := uniqueUDPPort(t)
	aliceKey := strings.Repeat("a", 32) + ":0"
	bobKey := strings.Repeat("b", 32) + ":0"
	charlieKey := strings.Repeat("c", 32) + ":0"
	const (
		alicePass   = "usg-a-pass"
		bobPass     = "usg-b-pass"
		charliePass = "usg-c-pass"
		seat1Tag    = "ext-ee000000000000000000000000000001"
		seat2Tag    = "ext-ee000000000000000000000000000002"
	)
	exit1 := netip.MustParseAddr("fd12:3456:789a:bcde:0040::1")
	exit2 := netip.MustParseAddr("fd12:3456:789a:bcde:0041::1")

	ep := func(refByte string, port uint16) node.ExtEndpoint {
		return node.ExtEndpoint{
			Ref: strings.Repeat(refByte, 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: port,
			Creds: map[string]any{"method": providerMethod, "password": providerPassword},
		}
	}

	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{
				{Key: aliceKey, Creds: []node.Credential{{Password: alicePass}}},
				{Key: bobKey, Creds: []node.Credential{{Password: bobPass}}},
				{Key: charlieKey, Creds: []node.Credential{{Password: charliePass}}},
			},
		}},
		ExtOutbounds: []node.ExtOutbound{
			{
				Tag: seat1Tag, Resource: strings.Repeat("71", 16), Seat: 0, ExitAddr: exit1, ExitPort: 1080,
				AllowedUsers: []string{aliceKey}, Endpoints: []node.ExtEndpoint{ep("01", prov1)},
			},
			{
				Tag: seat2Tag, Resource: strings.Repeat("72", 16), Seat: 0, ExitAddr: exit2, ExitPort: 1080,
				AllowedUsers: []string{bobKey}, Endpoints: []node.ExtEndpoint{ep("02", prov2)},
			},
		},
	}
	ctx := context.Background()
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	srvBefore := gw.Server()

	aliceClient := socksHTTPClient(startGatewayClientSOCKS(t, hyPort, alicePass, exit1, 1080))
	bobClient := socksHTTPClient(startGatewayClientSOCKS(t, hyPort, bobPass, exit2, 1080))
	charlieClient := socksHTTPClient(startGatewayClientSOCKS(t, hyPort, charliePass, exit1, 1080))

	fetchOnce := func(c *http.Client) {
		t.Helper()
		eventually(t, 15*time.Second, func() error {
			code, body, err := getBody(c, target.URL)
			if err != nil || code != http.StatusOK || len(body) != payloadLen {
				return fmt.Errorf("GET: code=%d len=%d err=%w", code, len(body), err)
			}
			return nil
		})
	}

	assertOnlyLogicalKeys := func(step string) {
		t.Helper()
		m := gw.SeatUsage()
		for k := range m {
			if k != seat1Tag && k != seat2Tag {
				t.Fatalf("%s: unexpected counter key %q in SeatUsage %+v", step, k, m)
			}
		}
	}

	// Gen 1: fetch once on seat1 and once on seat2.
	fetchOnce(aliceClient)
	fetchOnce(bobClient)
	assertOnlyLogicalKeys("gen1")

	u1Gen1 := gw.SeatUsage()[seat1Tag]
	u2Gen1 := gw.SeatUsage()[seat2Tag]
	if u1Gen1.Up <= 0 || u1Gen1.Down < payloadLen || u1Gen1.Down >= 2*payloadLen {
		t.Fatalf("gen1 seat1 counter unexpected: %+v", u1Gen1)
	}
	if u2Gen1.Up <= 0 || u2Gen1.Down < payloadLen || u2Gen1.Down >= 2*payloadLen {
		t.Fatalf("gen1 seat2 counter unexpected: %+v", u2Gen1)
	}

	acc := usage.NewAccumulator()
	s1Meta := usage.Seat{Tag: seat1Tag, Resource: bytesOf(0x71, 16), Idx: 0}
	s2Meta := usage.Seat{Tag: seat2Tag, Resource: bytesOf(0x72, 16), Idx: 0}
	const period = uint64(1700000000)
	if _, err := acc.Observe(s1Meta, period, gw.SeatCounters()[seat1Tag]); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.Observe(s2Meta, period, gw.SeatCounters()[seat2Tag]); err != nil {
		t.Fatal(err)
	}

	gw.mu.Lock()
	eng1Before := gw.running.seats[seat1Tag].topEngineTag
	eng2Before := gw.running.seats[seat2Tag].topEngineTag
	gw.mu.Unlock()

	// Gen 2: online endpoint swap on seat1 (single -> urltest failover [dead, prov2]).
	desired.Generation = 2
	desired.ExtOutbounds[0].Endpoints = []node.ExtEndpoint{ep("03", deadPort), ep("04", prov2)}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gen2 Apply: %v", err)
	}
	if gw.Server() != srvBefore {
		t.Fatal("gen2 rebuilt box")
	}
	gw.mu.Lock()
	eng1After := gw.running.seats[seat1Tag].topEngineTag
	eng2After := gw.running.seats[seat2Tag].topEngineTag
	gw.mu.Unlock()
	if eng1After == eng1Before {
		t.Fatalf("seat1 engine tag did not rotate on endpoint change: %q", eng1After)
	}
	if eng2After != eng2Before {
		t.Fatalf("unchanged seat2 engine tag rotated: %q -> %q", eng2Before, eng2After)
	}

	fetchOnce(aliceClient)
	assertOnlyLogicalKeys("gen2")
	u1Gen2 := gw.SeatUsage()[seat1Tag]
	u2Gen2 := gw.SeatUsage()[seat2Tag]
	if d := u1Gen2.Down - u1Gen1.Down; u1Gen2.Up <= u1Gen1.Up || d < payloadLen || d >= 2*payloadLen {
		t.Fatalf("gen2 seat1 delta wrong (lost or double-counted): before=%+v after=%+v", u1Gen1, u1Gen2)
	}
	if u2Gen2 != u2Gen1 {
		t.Fatalf("gen2 seat2 changed unexpectedly: before=%+v after=%+v", u2Gen1, u2Gen2)
	}
	if _, err := acc.Observe(s1Meta, period, gw.SeatCounters()[seat1Tag]); err != nil {
		t.Fatal(err)
	}

	// Gen 3: online holder swap on seat1 (alice -> charlie, same failover outbound).
	desired.Generation = 3
	desired.ExtOutbounds[0].AllowedUsers = []string{charlieKey}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gen3 Apply: %v", err)
	}
	if gw.Server() != srvBefore {
		t.Fatal("gen3 rebuilt box")
	}
	fetchOnce(charlieClient)
	assertOnlyLogicalKeys("gen3")
	u1Gen3 := gw.SeatUsage()[seat1Tag]
	u2Gen3 := gw.SeatUsage()[seat2Tag]
	if d := u1Gen3.Down - u1Gen2.Down; u1Gen3.Up <= u1Gen2.Up || d < payloadLen || d >= 2*payloadLen {
		t.Fatalf("gen3 seat1 delta wrong: before=%+v after=%+v", u1Gen2, u1Gen3)
	}
	if u2Gen3 != u2Gen2 {
		t.Fatalf("gen3 seat2 changed unexpectedly: before=%+v after=%+v", u2Gen2, u2Gen3)
	}
	if _, err := acc.Observe(s1Meta, period, gw.SeatCounters()[seat1Tag]); err != nil {
		t.Fatal(err)
	}

	// Gen 4: online swap back from urltest failover -> single endpoint (prov1).
	desired.Generation = 4
	desired.ExtOutbounds[0].Endpoints = []node.ExtEndpoint{ep("05", prov1)}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gen4 Apply: %v", err)
	}
	if gw.Server() != srvBefore {
		t.Fatal("gen4 rebuilt box")
	}
	fetchOnce(charlieClient)
	assertOnlyLogicalKeys("gen4")
	u1Gen4 := gw.SeatUsage()[seat1Tag]
	if d := u1Gen4.Down - u1Gen3.Down; u1Gen4.Up <= u1Gen3.Up || d < payloadLen || d >= 2*payloadLen {
		t.Fatalf("gen4 seat1 delta wrong: before=%+v after=%+v", u1Gen3, u1Gen4)
	}
	if _, err := acc.Observe(s1Meta, period, gw.SeatCounters()[seat1Tag]); err != nil {
		t.Fatal(err)
	}
	tot, ok := acc.Current(seat1Tag)
	if !ok {
		t.Fatal("accumulator missing seat1 totals")
	}
	wantDownDelta := uint64(u1Gen4.Down - u1Gen1.Down) //nolint:gosec // monotonic non-negative delta verified above
	wantUpDelta := uint64(u1Gen4.Up - u1Gen1.Up)       //nolint:gosec // monotonic non-negative delta verified above
	if tot.Down != wantDownDelta || tot.Up != wantUpDelta {
		t.Fatalf("accumulator totals %+v != expected delta up=%d down=%d", tot, wantUpDelta, wantDownDelta)
	}
}

func TestParseSeatEngineTag(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		seat string
		ok   bool
	}{
		{"ext-00112233@1", "ext-00112233", true},
		{"ext-00112233@987654", "ext-00112233", true},
		{"ext-00112233@1-0", "", false},
		{"ext-00112233@1-12", "", false},
		{"ext-00112233", "", false},
		{"ext-00112233@", "", false},
		{"@1", "", false},
		{"direct", "", false},
		{"__ext_direct", "", false},
	}
	for _, tc := range cases {
		seat, ok := parseSeatEngineTag(tc.in)
		if seat != tc.seat || ok != tc.ok {
			t.Errorf("parseSeatEngineTag(%q) = (%q, %v), want (%q, %v)", tc.in, seat, ok, tc.seat, tc.ok)
		}
	}
}
