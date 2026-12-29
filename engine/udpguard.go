package engine

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"meshvpn.local/engine/meshbox"
)

// udpGuard is the per-packet part of the node-local destination guard
// (egress.go). It is a connection tracker of the box: the router hands it
// every routed UDP session before the session reaches its outbound, and it
// wraps the client side of the sessions that egress through the direct
// outbound. The wrapper reads each client packet and drops it when its
// destination is blocked, so sessions stay unpinned (full-cone) without
// letting a later packet reach the node itself.
type udpGuard struct {
	blocked []netip.Prefix
	outTag  string
	// dns resolves domain destinations of later packets; nil drops them.
	dns adapter.DNSRouter
}

var _ adapter.ConnectionTracker = (*udpGuard)(nil)

func (g *udpGuard) setDNSRouter(dns adapter.DNSRouter) {
	g.dns = dns
}

// installUDPGuard registers a udpGuard for blocked on srv. Call it before
// srv.Start: the router's tracker list is not synchronized.
func installUDPGuard(srv *meshbox.Server, blocked []netip.Prefix) {
	b := srv.Box()
	b.Router().AppendTracker(&udpGuard{
		blocked: blocked,
		outTag:  directOutboundTag,
		dns:     service.FromContext[adapter.DNSRouter](b.Context()),
	})
}

// RoutedConnection keeps TCP as it is: a TCP connection has one
// destination, checked by the route rules.
func (g *udpGuard) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	return conn
}

// RoutedFlow keeps flows (ICMP) as they are: a flow has one destination.
func (g *udpGuard) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

// RoutedPacketConnection wraps sessions that egress through the direct
// outbound. Sessions routed to an overlay outbound (chained inbounds) egress
// on the exit, whose gateway inbound is guarded there.
func (g *udpGuard) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) N.PacketConn {
	target := g.outTag
	if target == "" {
		target = directOutboundTag
	}
	if out == nil || out.Tag() != target {
		return conn
	}
	// The route rules checked (or, for the probe sink, redirected) the
	// session's first destination as the client sent it.
	first := metadata.Destination
	if metadata.RouteOriginalDestination.IsValid() {
		first = metadata.RouteOriginalDestination
	}
	return &guardedPacketConn{PacketConn: conn, guard: g, ctx: ctx, first: first}
}

// isBlocked reports whether a is a destination clients never reach.
// IPv4-mapped addresses are checked in both forms and zoned addresses are
// rejected outright.
func (g *udpGuard) isBlocked(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return true
	}
	unmapped := a.Unmap()
	for _, p := range g.blocked {
		if p.Contains(a) || p.Contains(unmapped) {
			return true
		}
	}
	return false
}

// allow decides one client packet of a session whose first destination is
// first. It returns the destination to send the packet to and false when the
// packet must be dropped.
func (g *udpGuard) allow(ctx context.Context, first, dst M.Socksaddr) (M.Socksaddr, bool) {
	if first.IsValid() {
		// The first destination passed the route rules: the outbound sends
		// it to the checked (resolved or redirected) address.
		if dst == first || (first.IsDomain() && !dst.IsIP() && dst.Fqdn == first.Fqdn) {
			return dst, true
		}
	}
	if dst.IsIP() {
		return dst, !g.isBlocked(dst.Addr)
	}
	if !dst.IsDomain() || g.dns == nil {
		return dst, false
	}
	// Another domain: resolve it here and send to a checked address (the
	// direct outbound drops domain destinations it did not resolve itself).
	addrs, err := g.dns.Lookup(ctx, dst.Fqdn, adapter.DNSQueryOptions{})
	if err != nil || len(addrs) == 0 {
		return dst, false
	}
	for _, a := range addrs {
		if g.isBlocked(a) {
			return dst, false
		}
	}
	return M.SocksaddrFrom(addrs[0], dst.Port), true
}

// guardedPacketConn drops client packets to blocked destinations. It hides
// the read-side fast paths of the wrapped connection (read waiters, cached
// packets) so that every packet passes ReadPacket, and exposes Upstream for
// handshake reporting.
type guardedPacketConn struct {
	N.PacketConn
	guard *udpGuard
	ctx   context.Context
	first M.Socksaddr
}

func (c *guardedPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	start := buffer.Start()
	for {
		dst, err := c.PacketConn.ReadPacket(buffer)
		if err != nil {
			return dst, err
		}
		if to, ok := c.guard.allow(c.ctx, c.first, dst); ok {
			return to, nil
		}
		buffer.Resize(start, 0) // drop the packet, read the next one
	}
}

func (c *guardedPacketConn) Upstream() any { return c.PacketConn }

// WriterReplaceable lets the copy loop write responses to the wrapped
// connection directly: only the client-to-destination direction is checked.
func (c *guardedPacketConn) WriterReplaceable() bool { return true }
