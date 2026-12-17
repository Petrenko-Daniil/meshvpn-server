package engine

import (
	"net/netip"
	"slices"

	"meshvpn.local/core/node"
)

// Node-local destinations (issue #20).
//
// A client connection terminated by a client-facing inbound (Reality, XHTTP,
// Hysteria2, AmneziaWG) or by an exit's overlay gateway must not reach the
// node itself: loopback services (the authority API, meshd's probe-sink
// listener, the gateway inbound), link-local addresses (cloud metadata),
// multicast, the node's own addresses, the overlay and the AWG pools, and
// private ranges unless Options.AllowPrivateEgress. The only exception is
// the probe sink, whose redirect rule comes first (planFor).
//
// The guard has two parts.
//
// Route rules check the first destination of every connection. They name
// no inbound and follow the probe-sink, overlay and chained egress rules,
// so they see only client connections that egress here: those of client
// inbounds and of the exit's gateway inbound.
//
//  1. resolve: a domain destination is resolved here, so "localhost" or a
//     name that resolves to a local address meets the ip_cidr rule, and the
//     direct outbound dials exactly the checked addresses.
//  2. reject: ip_cidr of the blocked ranges.
//
// A UDP session is not pinned to that first destination: XUDP over VLESS,
// Hysteria2 UDP and UDP over TCP carry a destination per packet, and
// WebRTC (ICE/STUN to several peers and TURN from one socket), games and
// other full-cone users need it. Instead udpGuard (udpguard.go), a
// connection tracker of the box, wraps the client side of every UDP session
// routed to the direct outbound and checks each packet the client sends:
//
//   - a packet to the session's first destination passes: the rules above
//     checked it, or redirected it to the probe sink (the client's original
//     address and port, exactly). A packet to the first destination's domain
//     on any port passes too: the direct outbound sends it to the address
//     that domain resolved to for the rules.
//   - a packet to an IP address in the blocked ranges is dropped.
//   - a packet to another domain is resolved by the box's DNS router; it is
//     dropped when the lookup fails or any address is blocked, otherwise it
//     goes to the first address.
//
// Responses are not filtered: they come only from addresses the session
// sent to. TCP has one destination per connection and keeps the rules
// alone.
//
// Inbounds chained to an exit are not filtered on the entry, by rule or per
// packet: their connections egress on the exit, whose gateway inbound
// applies the guard with the exit's own addresses. Filtering loopback or
// overlay destinations on the entry would also break the exit's probe sink,
// which clients address as a loopback or exit overlay address.
//
// The rules name no inbound tag and drop ranges covered by wider ones, so
// adding or removing inbounds keeps the box (no rebuild) unless it brings a
// listen address or AWG pool outside the blocked ranges. udpGuard gets the
// same ranges; a change to them changes the rules and rebuilds the box.

// alwaysBlocked are destinations no client reaches.
var alwaysBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network": 0.0.0.0 dials the host
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, cloud metadata
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, limited broadcast
	netip.MustParsePrefix("::/128"),         // unspecified
	netip.MustParsePrefix("::1/128"),        // loopback
	netip.MustParsePrefix("::ffff:0:0/96"),  // IPv4-mapped: no way around the IPv4 ranges
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("ff00::/8"),       // multicast
}

// privateBlocked are rejected unless Options.AllowPrivateEgress.
var privateBlocked = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // RFC 6598 shared address space
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), // ULA
}

// blockedDestinations returns the sorted, deduplicated destination ranges
// clients of desired never reach. ovNets are the overlay networks.
func blockedDestinations(desired node.DesiredNode, opts Options, ovNets []string) []string {
	ps := slices.Clone(alwaysBlocked)
	if !opts.AllowPrivateEgress {
		ps = append(ps, privateBlocked...)
	}
	host := func(a netip.Addr) {
		if a.IsValid() {
			a = a.Unmap().WithZone("")
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, a := range opts.LocalAddrs {
		host(a)
	}
	for _, in := range desired.Inbounds {
		if !in.ListenAddr.IsUnspecified() {
			host(in.ListenAddr)
		}
		if aw := in.Params.AWG; aw != nil {
			for _, pool := range []netip.Prefix{aw.Pool4, aw.Pool6} {
				if pool.IsValid() {
					ps = append(ps, pool.Masked())
				}
			}
			host(aw.Addr4)
			host(aw.Addr6)
		}
	}
	for _, n := range ovNets {
		if p, err := netip.ParsePrefix(n); err == nil {
			ps = append(ps, p.Masked())
		}
	}
	// Drop ranges inside wider ones; sort by string for a stable plan key.
	var out []string
	for i, p := range ps {
		p = p.Masked()
		covered := false
		for j, q := range ps {
			q = q.Masked()
			if i != j && q.Bits() <= p.Bits() && q.Contains(p.Addr()) && (q.Bits() < p.Bits() || j < i) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p.String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// blockedExtDestinations returns the blocked destination CIDRs for provider
// endpoints: the same node-local, overlay, and private/reserved set as
// blockedDestinations with AllowPrivateEgress forced off.
func blockedExtDestinations(desired node.DesiredNode, opts Options, ovNets []string) []string {
	opts.AllowPrivateEgress = false
	return blockedDestinations(desired, opts, ovNets)
}

// egressGuardRules returns the resolve and reject guard rules (see above)
// for the blocked ranges.
func egressGuardRules(blocked []string) []map[string]any {
	return []map[string]any{
		{"action": "resolve"},
		{"ip_cidr": blocked, "action": "reject"},
	}
}

// parsePrefixes parses the output of blockedDestinations.
func parsePrefixes(ss []string) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}
