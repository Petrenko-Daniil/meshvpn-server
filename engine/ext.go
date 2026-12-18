package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"

	"meshvpn.local/core/node"
)

// Gateway seats (ADR-0032 §6, spec/bundle §4.2.3).
//
// A client reaches the logical exit of a seat through this node: inside its
// outer hop (any client inbound of this node) it opens an unauthenticated
// SOCKS5 hop to the synthetic (ExitAddr, ExitPort). Data path:
//
//	client inbound ─▶ rule: dst = (ExitAddr, ExitPort) ─▶ redirect to the
//	  seat's loopback SOCKS5 inbound "__seat-<tag>"
//	  ─▶ rule: inbound = seat inbound ─▶ the seat's provider outbound <tag>
//	  ─▶ detour "__ext_guard_out" ─▶ loopback SOCKS5 inbound "__ext_guard_in"
//	  ─▶ resolve (disable_cache) + reject blockedExt ─▶ "__ext_direct".
//
// Routing provider dials through "__ext_guard_in" ensures endpoint hostnames
// are re-resolved on every dial and checked against the blocked set before
// connecting, preventing SSRF to loopback, link-local, private, overlay, or
// node-own addresses.
//
// When a seat has multiple mappable endpoints, <tag> is a meshbox urltest
// group in failover mode over all mappable endpoints ("<tag>-0", "<tag>-1",
// ...), providing automatic failover in Ref order.
//
// Per-seat holder ACL (spec/bundle §4.2.3, spec/extsub §4.4):
//
// Each ExtOutbound carries AllowedUsers (the beneficiary's active
// "<uid_N hex>:<d decimal>" keys). Before redirecting to the seat's inner
// SOCKS5 hop, extPlan emits:
//   - an auth_user allow rule on proxy inbounds that populate metadata.User
//     (vless, hysteria2), matching meshboxUserKey(u.Key, c) for AllowedUsers;
//   - a source_ip_cidr allow rule on awg inbounds, matching AllowedAddrs
//     of AllowedUsers' active AWG peers;
//   - an explicit reject catch-all rule on (ExitAddr, ExitPort) across all
//     client inbounds and any overlay inbound, so empty AllowedUsers,
//     non-holders, or unattributed inbounds fail closed.
//
// Because auth_user and source_ip_cidr rules live in boxPlan, any change to
// AllowedUsers or a holder's credentials/leases changes plan.key(), triggers
// rebuildLocked, and immediately closes the removed user's live sessions.
//
// Connections from the seat inbound to ExitAddr itself are the client's
// probes of the exit (it probes (exit.Overlay, ProbeSink.Port)): they go
// through the provider outbound to Options.ExtProbeTarget, or are rejected
// when no target is configured, so a probe always crosses the provider.
//
// Outbounds and route rules live in the box's base config (meshbox has no
// live outbound API, meshbox#2): adding, changing or removing a seat
// rebuilds the box and ends every session of the node.

const (
	seatInboundPrefix    = "__seat-"
	extGuardInboundTag   = "__ext_guard_in"
	extGuardOutboundTag  = "__ext_guard_out"
	extDirectOutboundTag = "__ext_direct"
	extDNSServerTag      = "__ext_dns"
)

// seatPlan is one seat's routing in a boxPlan.
type seatPlan struct {
	Inbound string `json:"inbound"` // loopback SOCKS5 inbound tag
	Tag     string `json:"tag"`     // provider outbound tag
}

// ExtSkip reports a seat endpoint the node cannot run (unsupported protocol
// or transport, forbidden address). Reason never contains credentials.
type ExtSkip struct {
	Tag    string // seat outbound tag
	Ref    string // endpoint ref (hex)
	Reason string
}

// extPlan adds the seats of desired to p: provider outbounds over all mappable
// endpoints of each seat (with failover when > 1), the seat inbounds, the
// dial-time SSRF guard rules for provider outbounds, and the rules. It returns
// the rules that must precede every other rule, and the skipped endpoints.
func extPlan(p *boxPlan, desired node.DesiredNode, opts Options, blockedExt []netip.Prefix) (rules []map[string]any, skipped []ExtSkip) {
	var authInbounds, awgInbounds, clientIns []string
	for _, in := range desired.Inbounds {
		clientIns = append(clientIns, in.Tag)
		if in.Transport == node.AmneziaWG {
			awgInbounds = append(awgInbounds, in.Tag)
		} else {
			authInbounds = append(authInbounds, in.Tag)
		}
	}
	slices.Sort(authInbounds)
	slices.Sort(awgInbounds)
	slices.Sort(clientIns)
	rejectIns := slices.Clone(clientIns)
	if p.OverlayTag != "" {
		rejectIns = append(rejectIns, p.OverlayTag)
		slices.Sort(rejectIns)
		rejectIns = slices.Compact(rejectIns)
	}
	for _, x := range desired.ExtOutbounds {
		var mapped []map[string]any
		for _, e := range x.Endpoints {
			o, err := extOutboundWithBlocked(x.Tag, e, opts, blockedExt)
			if err != nil {
				skipped = append(skipped, ExtSkip{Tag: x.Tag, Ref: e.Ref, Reason: err.Error()})
				continue
			}
			delete(o, "inet4_bind_address")
			delete(o, "inet6_bind_address")
			o["detour"] = extGuardOutboundTag
			mapped = append(mapped, o)
		}
		exit := netip.PrefixFrom(x.ExitAddr, x.ExitAddr.BitLen()).String()
		if len(mapped) == 0 || len(clientIns) == 0 {
			if len(rejectIns) > 0 {
				rules = append(rules, map[string]any{
					"inbound": rejectIns, "ip_cidr": []string{exit}, "port": []uint16{x.ExitPort},
					"action": "reject",
				})
			}
			continue
		}
		if len(mapped) == 1 {
			mapped[0]["tag"] = x.Tag
			p.Outbounds = append(p.Outbounds, mapped[0])
		} else {
			memberTags := make([]string, len(mapped))
			for i, o := range mapped {
				mtag := fmt.Sprintf("%s-%d", x.Tag, i)
				o["tag"] = mtag
				memberTags[i] = mtag
				p.Outbounds = append(p.Outbounds, o)
			}
			grp := map[string]any{
				"type":      "urltest",
				"tag":       x.Tag,
				"mode":      "failover",
				"outbounds": memberTags,
			}
			if opts.ExtProbeTarget.IsValid() {
				grp["url"] = fmt.Sprintf("http://%s/generate_204", opts.ExtProbeTarget.String())
			}
			p.Outbounds = append(p.Outbounds, grp)
		}
		in := seatInboundPrefix + x.Tag
		p.Seats = append(p.Seats, seatPlan{Inbound: in, Tag: x.Tag})

		allowedSet := make(map[string]bool, len(x.AllowedUsers))
		for _, u := range x.AllowedUsers {
			allowedSet[u] = true
		}
		var authUsers, awgCIDRs []string
		if len(allowedSet) > 0 {
			for _, inbound := range desired.Inbounds {
				for _, u := range inbound.Users {
					if !allowedSet[u.Key] {
						continue
					}
					for _, c := range u.Creds {
						if inbound.Transport == node.AmneziaWG {
							for _, pfx := range c.AllowedAddrs {
								awgCIDRs = append(awgCIDRs, pfx.String())
							}
						} else {
							authUsers = append(authUsers, meshboxUserKey(u.Key, c))
						}
					}
				}
			}
			slices.Sort(authUsers)
			authUsers = slices.Compact(authUsers)
			slices.Sort(awgCIDRs)
			awgCIDRs = slices.Compact(awgCIDRs)
		}
		if len(authInbounds) > 0 && len(authUsers) > 0 {
			rules = append(rules, map[string]any{
				"inbound": authInbounds, "auth_user": authUsers,
				"ip_cidr": []string{exit}, "port": []uint16{x.ExitPort},
				"action": "route", "outbound": directOutboundTag,
				"override_address": "127.0.0.1", "override_port": uint16(0), seatPortKey: in,
			})
		}
		if len(awgInbounds) > 0 && len(awgCIDRs) > 0 {
			rules = append(rules, map[string]any{
				"inbound": awgInbounds, "source_ip_cidr": awgCIDRs,
				"ip_cidr": []string{exit}, "port": []uint16{x.ExitPort},
				"action": "route", "outbound": directOutboundTag,
				"override_address": "127.0.0.1", "override_port": uint16(0), seatPortKey: in,
			})
		}
		rules = append(rules, map[string]any{
			"inbound": rejectIns, "ip_cidr": []string{exit}, "port": []uint16{x.ExitPort},
			"action": "reject",
		})

		probe := map[string]any{"inbound": []string{in}, "ip_cidr": []string{exit}, "action": "reject"}
		if t := opts.ExtProbeTarget; t.IsValid() {
			probe = map[string]any{
				"inbound": []string{in}, "ip_cidr": []string{exit},
				"action": "route", "outbound": x.Tag,
				"override_address": t.Addr().String(), "override_port": t.Port(),
			}
		}
		rules = append(rules, probe, map[string]any{"inbound": []string{in}, "action": "route", "outbound": x.Tag})
	}
	if len(p.Seats) > 0 {
		p.ExtGuard = true
		p.ExtBind4 = opts.ExtBind4
		p.ExtBind6 = opts.ExtBind6
		p.ExtDNSAddr = opts.extDNSAddr
		dnsServer := "local"
		if p.ExtDNSAddr.IsValid() {
			dnsServer = extDNSServerTag
		}
		rules = append(rules, map[string]any{
			"inbound": []string{extGuardInboundTag}, "action": "resolve",
			"server": dnsServer, "disable_cache": true,
		})
		if !opts.AllowPrivateExt {
			cidrs := make([]string, len(blockedExt))
			for i, p := range blockedExt {
				cidrs[i] = p.String()
			}
			rules = append(rules, map[string]any{
				"inbound": []string{extGuardInboundTag}, "ip_cidr": cidrs, "action": "reject",
			})
			p.ExtUDPGuard = blockedExt
		}
		rules = append(rules, map[string]any{
			"inbound": []string{extGuardInboundTag}, "action": "route", "outbound": extDirectOutboundTag,
		})
	}
	return rules, skipped
}

// seatPortKey marks a rule whose override_port is the port of a seat
// inbound, filled in when the box is built.
const seatPortKey = "__seat"

// extOutbound maps one provider endpoint to a sing-box outbound. Key names
// of Transport and Creds follow core/extsub/parse (External): "uuid",
// "password", "method", "obfs_password"; "flow", "transport.*", "tls.*",
// "hysteria2.*".
func extOutbound(tag string, e node.ExtEndpoint, opts Options) (map[string]any, error) {
	return extOutboundWithBlocked(tag, e, opts, nil)
}

func extOutboundWithBlocked(tag string, e node.ExtEndpoint, opts Options, blocked []netip.Prefix) (map[string]any, error) {
	if a, err := netip.ParseAddr(e.Host); err == nil && !opts.AllowPrivateExt {
		if a.Zone() != "" || !publicAddr(a) || isBlockedAddr(a, blocked) {
			return nil, errors.New("endpoint address is not public")
		}
	}
	tr, cr := e.Transport, e.Creds
	ob := map[string]any{"tag": tag, "server": e.Host, "server_port": e.Port}
	if opts.ExtBind4.IsValid() {
		ob["inet4_bind_address"] = opts.ExtBind4.String()
	}
	if opts.ExtBind6.IsValid() {
		ob["inet6_bind_address"] = opts.ExtBind6.String()
	}
	need := func(m map[string]any, k string) (string, error) {
		if v := str(m, k); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s: missing %s", e.Protocol, k)
	}
	var err error
	switch e.Protocol {
	case "vless":
		ob["type"] = "vless"
		if ob["uuid"], err = need(cr, "uuid"); err != nil {
			return nil, err
		}
		if f := str(tr, "flow"); f != "" {
			if f != "xtls-rprx-vision" {
				return nil, fmt.Errorf("vless flow %q unsupported", f)
			}
			ob["flow"] = f
		}
		if err := setTLS(ob, tr, e.Host, true); err != nil {
			return nil, err
		}
		if err := setTransport(ob, tr); err != nil {
			return nil, err
		}
	case "trojan":
		ob["type"] = "trojan"
		if ob["password"], err = need(cr, "password"); err != nil {
			return nil, err
		}
		if err := setTLS(ob, tr, e.Host, true); err != nil {
			return nil, err
		}
		if err := setTransport(ob, tr); err != nil {
			return nil, err
		}
	case "vmess":
		ob["type"] = "vmess"
		if ob["uuid"], err = need(cr, "uuid"); err != nil {
			return nil, err
		}
		ob["security"] = "auto"
		if m := str(cr, "method"); m != "" {
			ob["security"] = m
		}
		if err := setTLS(ob, tr, e.Host, false); err != nil {
			return nil, err
		}
		if err := setTransport(ob, tr); err != nil {
			return nil, err
		}
	case "shadowsocks":
		ob["type"] = "shadowsocks"
		if ob["method"], err = need(cr, "method"); err != nil {
			return nil, err
		}
		if ob["password"], err = need(cr, "password"); err != nil {
			return nil, err
		}
		if str(tr, "tls.security") != "" || str(tr, "transport.type") != "" {
			return nil, errors.New("shadowsocks with tls or transport unsupported")
		}
	case "hysteria2":
		ob["type"] = "hysteria2"
		if ob["password"], err = need(cr, "password"); err != nil {
			return nil, err
		}
		if o := str(tr, "hysteria2.obfs"); o != "" {
			if o != "salamander" {
				return nil, fmt.Errorf("hysteria2 obfs %q unsupported", o)
			}
			ob["obfs"] = map[string]any{"type": o, "password": str(cr, "obfs_password")}
		}
		if ports := str(tr, "hysteria2.ports"); ports != "" {
			var sp []string
			for _, r := range strings.Split(ports, ",") {
				sp = append(sp, strings.ReplaceAll(strings.TrimSpace(r), "-", ":"))
			}
			ob["server_ports"] = sp
		}
		if s := str(tr, "tls.security"); s != "" && s != "tls" {
			return nil, fmt.Errorf("hysteria2 security %q unsupported", s)
		}
		tr2 := map[string]any{"tls.security": "tls"}
		for k, v := range tr {
			tr2[k] = v
		}
		tr2["tls.security"] = "tls"
		if err := setTLS(ob, tr2, e.Host, true); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("protocol %q unsupported by the gateway", e.Protocol)
	}
	return ob, nil
}

func setTLS(ob map[string]any, tr map[string]any, host string, required bool) error {
	sec := str(tr, "tls.security")
	if sec == "" || sec == "none" {
		if required {
			return errors.New("tls required")
		}
		return nil
	}
	sni := str(tr, "tls.sni")
	if sni == "" {
		if _, err := netip.ParseAddr(host); err != nil {
			sni = host
		}
	}
	t := map[string]any{"enabled": true}
	if sni != "" {
		t["server_name"] = sni
	}
	if a := str(tr, "tls.alpn"); a != "" {
		t["alpn"] = strings.Split(a, ",")
	}
	fp := str(tr, "tls.fingerprint")
	switch sec {
	case "tls":
		if b, _ := tr["tls.insecure"].(bool); b {
			t["insecure"] = true
		}
	case "reality":
		pk := str(tr, "tls.public_key")
		if pk == "" {
			return errors.New("reality without public key")
		}
		t["reality"] = map[string]any{"enabled": true, "public_key": pk, "short_id": str(tr, "tls.short_id")}
		if fp == "" {
			fp = "chrome"
		}
	default:
		return fmt.Errorf("security %q unsupported", sec)
	}
	if fp != "" {
		t["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	ob["tls"] = t
	return nil
}

func setTransport(ob map[string]any, tr map[string]any) error {
	switch typ := str(tr, "transport.type"); typ {
	case "", "tcp":
		if h := str(tr, "transport.header_type"); h != "" && h != "none" {
			return fmt.Errorf("tcp header %q unsupported", h)
		}
	case "ws":
		t := map[string]any{"type": "ws", "path": str(tr, "transport.path")}
		if h := str(tr, "transport.host"); h != "" {
			t["headers"] = map[string]any{"Host": h}
		}
		ob["transport"] = t
	case "grpc":
		ob["transport"] = map[string]any{"type": "grpc", "service_name": str(tr, "transport.service_name")}
	case "httpupgrade":
		ob["transport"] = map[string]any{"type": "httpupgrade", "host": str(tr, "transport.host"), "path": str(tr, "transport.path")}
	default:
		return fmt.Errorf("transport %q unsupported", typ)
	}
	return nil
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func isBlockedAddr(a netip.Addr, blocked []netip.Prefix) bool {
	unmapped := a.Unmap().WithZone("")
	for _, p := range blocked {
		if p.Contains(a) || p.Contains(unmapped) {
			return true
		}
	}
	return false
}

// publicAddr reports whether a provider endpoint address may be dialled
// (spec/extsub §5.3: no private, loopback, link-local, shared or
// multicast addresses).
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	return !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// SeatCounters are the trusted byte counters of one gateway seat since the
// adapter started: Up is client → provider, Down provider → client.
type SeatCounters struct {
	Up, Down int64
}

type seatCounter struct{ up, down atomic.Int64 }

// seatUsage counts the bytes of connections routed to seat outbounds. It is
// a connection tracker installed in every box; counters survive rebuilds.
type seatUsage struct {
	mu   sync.Mutex
	tags map[string]*seatCounter
}

var _ adapter.ConnectionTracker = (*seatUsage)(nil)

func (u *seatUsage) counter(tag string) *seatCounter {
	if !strings.HasPrefix(tag, "ext-") {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.tags == nil {
		u.tags = map[string]*seatCounter{}
	}
	c := u.tags[tag]
	if c == nil {
		c = &seatCounter{}
		u.tags[tag] = c
	}
	return c
}

func (u *seatUsage) snapshot() map[string]SeatCounters {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[string]SeatCounters, len(u.tags))
	for t, c := range u.tags {
		out[t] = SeatCounters{Up: c.up.Load(), Down: c.down.Load()}
	}
	return out
}

func (u *seatUsage) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) net.Conn {
	if out == nil {
		return conn
	}
	if c := u.counter(out.Tag()); c != nil {
		return bufio.NewInt64CounterConn(conn, []*atomic.Int64{&c.up}, []*atomic.Int64{&c.down})
	}
	return conn
}

func (u *seatUsage) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) N.PacketConn {
	if out == nil {
		return conn
	}
	if c := u.counter(out.Tag()); c != nil {
		return bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{&c.up}, nil, []*atomic.Int64{&c.down}, nil)
	}
	return conn
}

func (u *seatUsage) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

// SeatUsage returns the byte counters of the gateway seats, keyed by seat
// outbound tag (NodeExtOutbound.OutboundTag).
func (a *Adapter) SeatUsage() map[string]SeatCounters { return a.usage.snapshot() }

// ExtSkipped returns the seat endpoints the last applied DesiredNode could
// not run.
func (a *Adapter) ExtSkipped() []ExtSkip {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]ExtSkip(nil), a.extSkipped...)
}
