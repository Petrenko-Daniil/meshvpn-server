package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

var loopbackIPv4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// seatACL is the client-side access control list for one gateway seat's inner
// SOCKS5 hop. It mirrors the allow rules emitted by extPlan so the adapter can
// terminate former holders' live Hop-1 sessions after an online rule swap even
// when the seat's provider outbound stays the same.
type seatACL struct {
	exitAddr     netip.Addr
	exitPort     uint16
	authInbounds map[string]struct{}
	authUsers    map[string]struct{}
	awgInbounds  map[string]struct{}
	awgCIDRs     []netip.Prefix
}

func (a seatACL) allows(inbound, authUser string, srcAddr netip.Addr, origDst netip.AddrPort) bool {
	if origDst.IsValid() {
		if origDst.Addr().Unmap() != a.exitAddr.Unmap() || origDst.Port() != a.exitPort {
			return false
		}
	}
	if _, ok := a.authInbounds[inbound]; ok {
		_, allowed := a.authUsers[authUser]
		return allowed
	}
	if _, ok := a.awgInbounds[inbound]; ok {
		if !srcAddr.IsValid() {
			return false
		}
		unmapped := srcAddr.Unmap().WithZone("")
		for _, p := range a.awgCIDRs {
			if p.Contains(srcAddr) || p.Contains(unmapped) {
				return true
			}
		}
	}
	return false
}

type trackedSeatSession struct {
	seatTag  string
	inbound  string
	authUser string
	srcAddr  netip.Addr
	origDst  netip.AddrPort
	closeFn  func()
}

// seatSessionTracker tracks live Hop-1 connections redirected from client
// inbounds to a seat's loopback SOCKS5 inbound ("__seat-<tag>"). It allows
// closing former holders' sessions after an online rule swap without touching
// unrelated users or unrelated sessions of the same user, and closes any
// in-flight connection that matched an older rule table just before the swap.
type seatSessionTracker struct {
	nextID atomic.Uint64

	mu         sync.Mutex
	portToSeat map[uint16]string
	policies   map[string][]seatACL
	sessions   map[uint64]*trackedSeatSession
}

var _ adapter.ConnectionTracker = (*seatSessionTracker)(nil)

func newSeatSessionTracker(portToSeat map[uint16]string, acls map[string]seatACL) *seatSessionTracker {
	pts := make(map[uint16]string, len(portToSeat))
	for p, tag := range portToSeat {
		pts[p] = tag
	}
	pol := make(map[string][]seatACL, len(acls))
	for tag, acl := range acls {
		pol[tag] = []seatACL{acl}
	}
	return &seatSessionTracker{
		portToSeat: pts,
		policies:   pol,
		sessions:   make(map[uint64]*trackedSeatSession),
	}
}

// prepare registers any newly added seat ports and widens each seat's tracker
// policy to old ∪ new before ApplyRouting swaps the router's rule table. The
// router itself continues enforcing strictly old rules before the atomic swap
// and strictly new rules after it; widening here prevents freshly-allowed new
// holders from being falsely closed in the window between the router swap and
// enforce.
func (t *seatSessionTracker) prepare(addedPorts map[uint16]string, oldACLs, newACLs map[string]seatACL) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for p, tag := range addedPorts {
		t.portToSeat[p] = tag
	}
	pol := make(map[string][]seatACL, len(oldACLs)+len(newACLs))
	for tag, acl := range oldACLs {
		pol[tag] = append(pol[tag], acl)
	}
	for tag, acl := range newACLs {
		pol[tag] = append(pol[tag], acl)
	}
	t.policies = pol
}

// enforce narrows tracker policies strictly to newACLs (called immediately
// after ApplyRouting swapped the rule table) and closes every tracked Hop-1
// session that is no longer permitted or belongs to a seat in forceKillSeats.
func (t *seatSessionTracker) enforce(newACLs map[string]seatACL, forceKillSeats map[string]bool) int {
	t.mu.Lock()
	pol := make(map[string][]seatACL, len(newACLs))
	for tag, acl := range newACLs {
		pol[tag] = []seatACL{acl}
	}
	t.policies = pol

	var toKill []*trackedSeatSession
	for id, s := range t.sessions {
		if forceKillSeats[s.seatTag] || !t.allowedLocked(s.seatTag, s.inbound, s.authUser, s.srcAddr, s.origDst) {
			toKill = append(toKill, s)
			delete(t.sessions, id)
		}
	}
	t.mu.Unlock()

	for _, s := range toKill {
		s.closeFn()
	}
	return len(toKill)
}

func (t *seatSessionTracker) removePorts(ports []uint16) {
	if len(ports) == 0 {
		return
	}
	t.mu.Lock()
	for _, p := range ports {
		delete(t.portToSeat, p)
	}
	t.mu.Unlock()
}

func (t *seatSessionTracker) replacePort(oldPort, newPort uint16, seatTag string) {
	t.mu.Lock()
	delete(t.portToSeat, oldPort)
	t.portToSeat[newPort] = seatTag
	t.mu.Unlock()
}

// restore undoes prepare if an online update fails before the box is replaced.
func (t *seatSessionTracker) restore(addedPorts map[uint16]string, oldACLs map[string]seatACL) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for p := range addedPorts {
		delete(t.portToSeat, p)
	}
	pol := make(map[string][]seatACL, len(oldACLs))
	for tag, acl := range oldACLs {
		pol[tag] = []seatACL{acl}
	}
	t.policies = pol
}

func (t *seatSessionTracker) allowedLocked(seatTag, inbound, authUser string, srcAddr netip.Addr, origDst netip.AddrPort) bool {
	acls := t.policies[seatTag]
	for _, acl := range acls {
		if acl.allows(inbound, authUser, srcAddr, origDst) {
			return true
		}
	}
	return false
}

func (t *seatSessionTracker) remove(id uint64) {
	t.mu.Lock()
	delete(t.sessions, id)
	t.mu.Unlock()
}

func (t *seatSessionTracker) matchSeatTarget(md adapter.InboundContext, out adapter.Outbound) (uint16, netip.AddrPort, bool) {
	if out == nil || out.Tag() != directOutboundTag {
		return 0, netip.AddrPort{}, false
	}
	if !md.Destination.IsIP() || md.Destination.Addr.Unmap() != loopbackIPv4 {
		return 0, netip.AddrPort{}, false
	}
	var origDst netip.AddrPort
	if md.RouteOriginalDestination.IsIP() {
		origDst = netip.AddrPortFrom(md.RouteOriginalDestination.Addr.Unmap(), md.RouteOriginalDestination.Port)
	}
	return md.Destination.Port, origDst, true
}

func (t *seatSessionTracker) RoutedConnection(_ context.Context, conn net.Conn, md adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) net.Conn {
	port, origDst, ok := t.matchSeatTarget(md, out)
	if !ok {
		return conn
	}
	t.mu.Lock()
	seatTag, isSeat := t.portToSeat[port]
	if !isSeat {
		t.mu.Unlock()
		return conn
	}
	if !t.allowedLocked(seatTag, md.Inbound, md.User, md.Source.Addr, origDst) {
		t.mu.Unlock()
		_ = conn.Close()
		return conn
	}
	id := t.nextID.Add(1)
	tc := &trackedSeatConn{
		Conn:    conn,
		onClose: func() { t.remove(id) },
	}
	t.sessions[id] = &trackedSeatSession{
		seatTag:  seatTag,
		inbound:  md.Inbound,
		authUser: md.User,
		srcAddr:  md.Source.Addr,
		origDst:  origDst,
		closeFn:  func() { _ = tc.Close() },
	}
	t.mu.Unlock()
	return tc
}

func (t *seatSessionTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, md adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) N.PacketConn {
	port, origDst, ok := t.matchSeatTarget(md, out)
	if !ok {
		return conn
	}
	t.mu.Lock()
	seatTag, isSeat := t.portToSeat[port]
	if !isSeat {
		t.mu.Unlock()
		return conn
	}
	if !t.allowedLocked(seatTag, md.Inbound, md.User, md.Source.Addr, origDst) {
		t.mu.Unlock()
		_ = conn.Close()
		return conn
	}
	id := t.nextID.Add(1)
	tc := &trackedSeatPacketConn{
		PacketConn: conn,
		onClose:    func() { t.remove(id) },
	}
	t.sessions[id] = &trackedSeatSession{
		seatTag:  seatTag,
		inbound:  md.Inbound,
		authUser: md.User,
		srcAddr:  md.Source.Addr,
		origDst:  origDst,
		closeFn:  func() { _ = tc.Close() },
	}
	t.mu.Unlock()
	return tc
}

func (t *seatSessionTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

type trackedSeatConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *trackedSeatConn) Close() error {
	c.closeOnce.Do(c.onClose)
	return common.Close(c.Conn)
}

func (c *trackedSeatConn) Upstream() any { return c.Conn }

type trackedSeatPacketConn struct {
	N.PacketConn
	closeOnce sync.Once
	onClose   func()
}

func (c *trackedSeatPacketConn) Close() error {
	c.closeOnce.Do(c.onClose)
	return common.Close(c.PacketConn)
}

func (c *trackedSeatPacketConn) Upstream() any { return c.PacketConn }
