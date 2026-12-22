package engine

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"meshvpn.local/core/node"
	"meshvpn.local/engine/meshbox"
)

// Routing of the entry→exit hop (contract C8 Overlay/Outbounds, issue #7).
//
// meshbox has no API to add outbounds or route rules to a running box
// (meshbox issue #2), so everything that is routing — outbounds, route
// rules and the exit's overlay gateway inbound — goes into the box's base
// config. When it changes, the adapter rebuilds the box (see rebuildLocked):
// listeners are rebound and every live session ends. Peers, users and
// credentials still change in place.
//
// Data path of a chained connection:
//
//	client ─(public inbound on the entry)─▶ entry route rule
//	  ─▶ socks5 outbound to <exit overlay addr>:OverlayGatewayPort,
//	     detour = the overlay AWG endpoint (no nested TLS: the inner hop is
//	     plain SOCKS5 inside the WireGuard tunnel)
//	  ─▶ exit overlay endpoint (gVisor) rewrites its own address to loopback
//	  ─▶ exit route rule: direct to the loopback gateway SOCKS5 inbound
//	  ─▶ exit final direct egress.
//
// The probe sink is served the same way: connections to the sink's
// addresses and port (or, from the overlay, to loopback and that port) are
// redirected to ProbeSinkTarget, the local listener meshd runs.
//
// Client connections never reach the node itself: see egress.go.

// OverlayGatewayPort is the TCP port on its overlay address at which an
// exit (Overlay.Gateway) accepts the entry→exit hop. It exists only inside
// the overlay netstack and binds no host socket.
const OverlayGatewayPort = 1080

const (
	gatewayInboundTag = "__gateway"
	directOutboundTag = "direct"
)

// boxPlan is the routing part of a box config. Two plans with equal keys
// give equivalent boxes.
type boxPlan struct {
	Outbounds []map[string]any `json:"outbounds"`
	Rules     []map[string]any `json:"rules"`
	// Gateway asks for the loopback SOCKS5 gateway inbound.
	Gateway bool `json:"gateway,omitempty"`
	// Overlay is the overlay listener identity: the detour of the overlay
	// outbounds resolves to the endpoint object once, so replacing the
	// endpoint needs a new box.
	Overlay string `json:"overlay,omitempty"`
	// OverlayTag and OverlayAddrs describe the placeholder endpoint (see
	// rawConfig).
	OverlayTag   string   `json:"overlay_tag,omitempty"`
	OverlayAddrs []string `json:"overlay_addrs,omitempty"`
	// UDPGuard are the blocked ranges the per-packet UDP guard checks
	// (egress.go); nil without the guard. The guard reject rule carries the
	// same ranges, so the key leaves them out.
	UDPGuard []netip.Prefix `json:"-"`
	// Seats are the gateway seats (ext.go): their loopback SOCKS5 inbounds
	// and provider outbounds.
	Seats []seatPlan `json:"seats,omitempty"`
	// ExtGuard enables the guarded loopback SOCKS5 detour for provider
	// outbounds so every hostname dial is re-resolved and checked.
	ExtGuard   bool           `json:"ext_guard,omitempty"`
	ExtBind4   netip.Addr     `json:"ext_bind4,omitempty"`
	ExtBind6   netip.Addr     `json:"ext_bind6,omitempty"`
	ExtDNSAddr netip.AddrPort `json:"ext_dns_addr,omitempty"`
	// ExtUDPGuard are the blocked ranges for extDirectOutboundTag UDP packets.
	ExtUDPGuard []netip.Prefix `json:"-"`
	// seatPorts are the loopback ports of the seat inbounds, picked when
	// the box is built.
	seatPorts    map[string]uint16
	extGuardPort uint16
	// skipped are the seat endpoints that could not be mapped.
	skipped []ExtSkip

	// Unexported split between rebuild-only base routing and online-updatable
	// gateway seat routing (ignored by key()'s JSON marshaling).
	baseOutbounds         []map[string]any
	baseRules             []map[string]any
	extSeatRules          []map[string]any
	extGuardRules         []map[string]any
	extSeats              []extSeatSpec
	seatEngineTags        map[string]string
	seatOutboundsRendered []map[string]any
	omitSeatInbounds      bool
	// seatPassword, when set, makes the seat SOCKS5 inbounds require the
	// username seatSocksUser and this password (Options.LocalSocksPassword).
	seatPassword string
}

// placeholderKey returns a throwaway WireGuard private key for the
// placeholder overlay endpoint; the placeholder never has peers.
func placeholderKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

func (p boxPlan) key() string {
	b, _ := json.Marshal(p)
	return string(b)
}

// baseKey identifies everything in p other than gateway seat outbounds, seat
// rules, and ExtGuard configuration. Two plans with equal baseKey can differ
// only in seats and ExtGuard.
func (p boxPlan) baseKey() string {
	udp := make([]string, len(p.UDPGuard))
	for i, pfx := range p.UDPGuard {
		udp[i] = pfx.String()
	}
	b, _ := json.Marshal(struct {
		Outbounds    []map[string]any `json:"outbounds"`
		Rules        []map[string]any `json:"rules"`
		Gateway      bool             `json:"gateway,omitempty"`
		Overlay      string           `json:"overlay,omitempty"`
		OverlayTag   string           `json:"overlay_tag,omitempty"`
		OverlayAddrs []string         `json:"overlay_addrs,omitempty"`
		UDPGuard     []string         `json:"udp_guard,omitempty"`
	}{
		Outbounds:    p.baseOutbounds,
		Rules:        p.baseRules,
		Gateway:      p.Gateway,
		Overlay:      p.Overlay,
		OverlayTag:   p.OverlayTag,
		OverlayAddrs: p.OverlayAddrs,
		UDPGuard:     udp,
	})
	return string(b)
}

// extGuardKey identifies the immutable-without-rebuild ExtGuard settings
// (bind addresses, ext DNS server, and ExtUDPGuard ranges).
func (p boxPlan) extGuardKey() string {
	udp := make([]string, len(p.ExtUDPGuard))
	for i, pfx := range p.ExtUDPGuard {
		udp[i] = pfx.String()
	}
	b, _ := json.Marshal(struct {
		ExtBind4    netip.Addr     `json:"ext_bind4,omitempty"`
		ExtBind6    netip.Addr     `json:"ext_bind6,omitempty"`
		ExtDNSAddr  netip.AddrPort `json:"ext_dns_addr,omitempty"`
		ExtUDPGuard []string       `json:"ext_udp_guard,omitempty"`
	}{
		ExtBind4:    p.ExtBind4,
		ExtBind6:    p.ExtBind6,
		ExtDNSAddr:  p.ExtDNSAddr,
		ExtUDPGuard: udp,
	})
	return string(b)
}

// empty reports whether the plan equals a default meshbox server config
// (direct outbound, final direct): the box the caller of NewAdapter made.
func (p boxPlan) empty() bool {
	return len(p.Outbounds) == 0 && len(p.Rules) == 0 && !p.Gateway && p.Overlay == "" && len(p.Seats) == 0
}

// planFor derives the routing plan of desired. desired must be valid.
func planFor(desired node.DesiredNode, opts Options) (boxPlan, error) {
	sink := opts.ProbeSinkTarget
	var p boxPlan
	p.seatPassword = opts.LocalSocksPassword
	ov := desired.Overlay
	ovTag := ""
	var ovNets []string
	if ov != nil {
		ovTag = overlayTagPrefix + ov.Interface
		p.OverlayTag = ovTag
		for _, a := range []netip.Prefix{ov.Addr4, ov.Addr6} {
			if a.IsValid() {
				ovNets = append(ovNets, a.Masked().String())
				p.OverlayAddrs = append(p.OverlayAddrs, a.String())
			}
		}
		for _, r := range ov.Routes {
			ovNets = append(ovNets, r.Dst.String())
		}
		id, _ := json.Marshal([]any{ov.Interface, ov.ListenPort, ov.PrivateKey, ov.Addr4, ov.Addr6, ov.MTU, ov.Obfs})
		p.Overlay = string(id)
	}

	// Outbounds.
	outTag := map[string]string{}
	for _, o := range desired.Outbounds {
		switch o.Kind {
		case node.OutboundDirect:
			outTag[o.Tag] = directOutboundTag
		case node.OutboundOverlay:
			addr, err := peerOverlayAddr(ov, o.Peer)
			if err != nil {
				return boxPlan{}, fmt.Errorf("server/engine: outbound %q: %w", o.Tag, err)
			}
			outTag[o.Tag] = o.Tag
			ob := map[string]any{
				"type": "socks", "tag": o.Tag, "version": "5",
				"server": addr.String(), "server_port": OverlayGatewayPort,
				"detour":       ovTag,
				"udp_over_tcp": map[string]any{"enabled": true, "version": 2},
			}
			p.Outbounds = append(p.Outbounds, ob)
			p.baseOutbounds = append(p.baseOutbounds, ob)
		default:
			return boxPlan{}, fmt.Errorf("server/engine: outbound %q: unknown kind %q", o.Tag, o.Kind)
		}
	}

	var blockedExt []netip.Prefix
	if len(desired.ExtOutbounds) > 0 && !opts.AllowPrivateExt {
		blockedExt = parsePrefixes(blockedExtDestinations(desired, opts, ovNets))
	}

	// 0. Gateway seats (ext.go): before every other rule.
	extRules, skipped := extPlan(&p, desired, opts, blockedExt)
	p.Rules = append(p.Rules, extRules...)
	p.skipped = skipped

	var baseRules []map[string]any
	// 1. Probe sink: redirect to the local sink listener.
	if ps := desired.ProbeSink; ps.Enabled && sink.IsValid() {
		var cidrs []string
		for _, a := range ps.Addrs {
			cidrs = append(cidrs, netip.PrefixFrom(a, a.BitLen()).String())
		}
		if ov != nil {
			// The overlay endpoint rewrites its own address to loopback.
			cidrs = append(cidrs, "127.0.0.1/32", "::1/128")
		}
		slices.Sort(cidrs)
		cidrs = slices.Compact(cidrs)
		baseRules = append(baseRules, map[string]any{
			"ip_cidr": cidrs, "port": []uint16{ps.Port},
			"action": "route", "outbound": directOutboundTag,
			"override_address": sink.Addr().String(), "override_port": sink.Port(),
		})
	}
	// 2. Connections arriving from the overlay: only the gateway (exit role)
	// and the probe sink above; nothing else of the node is reachable.
	if ov != nil {
		if ov.Gateway {
			p.Gateway = true
			baseRules = append(baseRules, map[string]any{
				"inbound": []string{ovTag}, "port": []uint16{OverlayGatewayPort},
				"action": "route", "outbound": directOutboundTag,
				"override_address": "127.0.0.1",
				// override_port is filled in at box build time.
			})
		}
		baseRules = append(baseRules, map[string]any{"inbound": []string{ovTag}, "action": "reject"})
	}

	// 3. Per-inbound egress.
	byOut := map[string][]string{}
	var order []string
	for _, in := range desired.Inbounds {
		if in.Outbound == "" {
			continue
		}
		t, ok := outTag[in.Outbound]
		if !ok {
			return boxPlan{}, fmt.Errorf("server/engine: inbound %q: unknown outbound %q", in.Tag, in.Outbound)
		}
		if t == directOutboundTag {
			continue // the final rule
		}
		if _, seen := byOut[t]; !seen {
			order = append(order, t)
		}
		byOut[t] = append(byOut[t], in.Tag)
	}
	slices.Sort(order)
	for _, t := range order {
		baseRules = append(baseRules, map[string]any{"inbound": byOut[t], "action": "route", "outbound": t})
	}
	// 4. Direct egress of client connections (client inbounds and the
	// exit's gateway) never reaches the node itself: the rules check the
	// first destination, udpGuard every later UDP packet (issue #20,
	// egress.go).
	if len(desired.Inbounds) > 0 || (ov != nil && ov.Gateway) {
		blocked := blockedDestinations(desired, opts, ovNets)
		baseRules = append(baseRules, egressGuardRules(blocked)...)
		p.UDPGuard = parsePrefixes(blocked)
	}
	// 5. Open-proxy guard: other connections never reach overlay addresses
	// from the host network.
	if len(ovNets) > 0 {
		baseRules = append(baseRules, map[string]any{"ip_cidr": ovNets, "action": "reject"})
	}
	p.baseRules = baseRules
	p.Rules = append(p.Rules, baseRules...)
	return p, nil
}

func peerOverlayAddr(ov *node.Overlay, peer string) (netip.Addr, error) {
	if ov == nil {
		return netip.Addr{}, errors.New("no overlay")
	}
	for _, pr := range ov.Peers {
		if pr.NodeID != peer {
			continue
		}
		var best netip.Addr
		for _, a := range pr.AllowedAddrs {
			if !best.IsValid() || (a.Addr().Is4() && !best.Is4()) {
				best = a.Addr()
			}
		}
		if best.IsValid() {
			return best, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("overlay peer %s has no overlay address", peer)
}

// renderRule resolves dynamic port placeholders (seatPortKey, gateway override
// port) and logical-seat-to-engine outbound tags on a copy of r.
func renderRule(r map[string]any, seatPorts map[string]uint16, gwPort uint16, engineTagBySeat map[string]string) map[string]any {
	c := cloneMap(r)
	if in, ok := c[seatPortKey].(string); ok {
		delete(c, seatPortKey)
		c["override_port"] = seatPorts[in]
	}
	if c["override_address"] == "127.0.0.1" && c["override_port"] == nil {
		c["override_port"] = gwPort
	}
	if out, ok := c["outbound"].(string); ok && len(engineTagBySeat) > 0 {
		if eng, mapped := engineTagBySeat[out]; mapped {
			c["outbound"] = eng
		}
	}
	return c
}

// rawConfig renders the base sing-box config of plan with the gateway
// inbound on 127.0.0.1:gwPort.
func (p boxPlan) rawConfig(logLevel string, gwPort uint16) (json.RawMessage, error) {
	if logLevel == "" {
		logLevel = "warn"
	}
	outbounds := []any{map[string]any{"type": "direct", "tag": directOutboundTag}}
	if p.ExtGuard {
		extDirect := map[string]any{"type": "direct", "tag": extDirectOutboundTag}
		if p.ExtBind4.IsValid() {
			extDirect["inet4_bind_address"] = p.ExtBind4.String()
		}
		if p.ExtBind6.IsValid() {
			extDirect["inet6_bind_address"] = p.ExtBind6.String()
		}
		outbounds = append(outbounds, extDirect, map[string]any{
			"type":        "socks",
			"tag":         extGuardOutboundTag,
			"version":     "5",
			"server":      "127.0.0.1",
			"server_port": p.extGuardPort,
		})
	}
	if p.seatOutboundsRendered != nil {
		for _, o := range p.baseOutbounds {
			outbounds = append(outbounds, o)
		}
		for _, o := range p.seatOutboundsRendered {
			outbounds = append(outbounds, o)
		}
	} else {
		for _, o := range p.Outbounds {
			outbounds = append(outbounds, o)
		}
	}
	rules := make([]any, 0, len(p.Rules))
	for _, r := range p.Rules {
		rules = append(rules, renderRule(r, p.seatPorts, gwPort, p.seatEngineTags))
	}
	cfg := map[string]any{
		"log":       map[string]any{"level": logLevel},
		"outbounds": outbounds,
		"route":     map[string]any{"rules": rules, "final": directOutboundTag},
	}
	if p.OverlayTag != "" {
		key, err := placeholderKey()
		if err != nil {
			return nil, err
		}
		// sing-box checks outbound dependencies (the overlay outbounds'
		// detour) when the box is created, but meshbox creates endpoints only
		// after start (UpsertInbound). A placeholder endpoint with the
		// overlay tag satisfies the check; the adapter removes it and
		// upserts the real overlay before any inbound exists, and the
		// detour resolves on first dial.
		cfg["endpoints"] = []any{map[string]any{
			"type": "wireguard", "tag": p.OverlayTag, "system": false,
			"address": p.OverlayAddrs, "private_key": key, "peers": []any{},
		}}
	}
	var inbounds []any
	if p.Gateway {
		inbounds = append(inbounds, map[string]any{
			"type": "socks", "tag": gatewayInboundTag, "listen": "127.0.0.1", "listen_port": gwPort,
		})
	}
	if p.ExtGuard {
		servers := []any{map[string]any{"type": "local", "tag": "local"}}
		if p.ExtDNSAddr.IsValid() {
			servers = append(servers, map[string]any{
				"type":        "udp",
				"tag":         extDNSServerTag,
				"server":      p.ExtDNSAddr.Addr().String(),
				"server_port": p.ExtDNSAddr.Port(),
			})
		}
		cfg["dns"] = map[string]any{
			"disable_cache": true,
			"servers":       servers,
			"final":         "local",
		}
		inbounds = append(inbounds, map[string]any{
			"type":        "socks",
			"tag":         extGuardInboundTag,
			"listen":      "127.0.0.1",
			"listen_port": p.extGuardPort,
		})
	}
	if !p.omitSeatInbounds {
		for _, s := range p.Seats {
			ib := map[string]any{
				"type": "socks", "tag": s.Inbound, "listen": "127.0.0.1", "listen_port": p.seatPorts[s.Inbound],
			}
			if p.seatPassword != "" {
				ib["users"] = seatSocksUsers(p.seatPassword)
			}
			inbounds = append(inbounds, ib)
		}
	}
	if inbounds != nil {
		cfg["inbounds"] = inbounds
	}
	return json.Marshal(cfg)
}

func pickLoopbackTCPPort() (uint16, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = l.Close() }()
	return uint16(l.Addr().(*net.TCPAddr).Port), nil //nolint:gosec // port from net.TCPAddr
}

// defaultBackend creates and starts a meshbox server from raw. A non-nil
// udpGuard installs the per-packet UDP guard for those ranges (egress.go).
func defaultBackend(raw json.RawMessage, udpGuard []netip.Prefix, trackers ...adapter.ConnectionTracker) (meshboxBackend, error) {
	srv, err := meshbox.NewServer(meshbox.ServerConfig{RawConfig: raw})
	if err != nil {
		return nil, err
	}
	dnsRouter := service.FromContext[adapter.DNSRouter](srv.Box().Context())
	for _, t := range trackers {
		if s, ok := t.(interface{ setDNSRouter(adapter.DNSRouter) }); ok {
			s.setDNSRouter(dnsRouter)
		}
		srv.Box().Router().AppendTracker(t)
	}
	if udpGuard != nil {
		installUDPGuard(srv, udpGuard)
	}
	if err := srv.Start(); err != nil {
		_ = srv.Close()
		return nil, err
	}
	return srv, nil
}
