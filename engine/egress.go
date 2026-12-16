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
// the node's own addresses, the overlay and the AWG pools. The only
// exception is the probe sink, whose redirect rule comes first (planFor).
//
// The guard is three route rules without an inbound matcher. They follow
// the probe-sink and overlay rules, so they see only client connections:
// those of client inbounds and of the exit's gateway inbound.
//
//  1. route-options udp_connect (before the chained egress rules): a UDP
//     session is pinned to the destination the rules checked. Without it
//     the direct outbound writes every later packet of a multi-destination
//     session (XUDP, Hysteria2, UDP over TCP) to its own destination,
//     unchecked.
//  2. resolve (after the chained egress rules): a domain destination is
//     resolved here, so "localhost" or a name that resolves to a local
//     address meets the ip_cidr rule, and the direct outbound dials exactly
//     the checked addresses.
//  3. reject: ip_cidr of the blocked ranges.
//
// Inbounds chained to an exit are not filtered on the entry: their
// connections egress on the exit, whose gateway inbound applies the guard
// with the exit's own addresses. Filtering loopback or overlay
// destinations on the entry would also break the exit's probe sink, which
// clients address as a loopback or exit overlay address.
//
// The rules name no inbound tag and drop ranges covered by wider ones, so
// adding or removing inbounds keeps the box (no rebuild) unless it brings a
// listen address or AWG pool outside the blocked ranges.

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

// egressGuardRules returns the resolve and reject guard rules (see above).
func egressGuardRules(desired node.DesiredNode, opts Options, ovNets []string) []map[string]any {
	return []map[string]any{
		{"action": "resolve"},
		{"ip_cidr": blockedDestinations(desired, opts, ovNets), "action": "reject"},
	}
}
