// Package engine adapts engine/meshbox.Server to the core/node.ServerEngine
// contract (C8, ADR-0029).
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"

	"meshvpn.local/core/node"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/keys"
)

const overlayTagPrefix = "__overlay_"

// DefaultHy2MasqueradeHTML is the neutral static HTML page served to
// unauthenticated HTTP/3 probes on Hysteria2 inbounds when masquerading is
// enabled without a custom directory.
const DefaultHy2MasqueradeHTML = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Welcome</title></head><body><h1>Welcome</h1></body></html>\n"

// meshboxBackend is the subset of *meshbox.Server used by Adapter.
// Abstracted for unit testing rollback and ErrApplyPartial.
type meshboxBackend interface {
	Start() error
	Close() error
	UpsertInbound(spec meshbox.InboundSpec) error
	RemoveInbound(tag string) error
	ReplaceUsers(tag string, users []meshbox.User) error
	ReplaceAWGPeers(tag string, peers []meshbox.AWGPeer) error
	ApplyRouting(u meshbox.RoutingUpdate) error
	Sessions() map[string][]meshbox.SessionInfo
	KillSessions(userKey string) int
}

var _ node.ServerEngine = (*Adapter)(nil)

// runningSeat records one runnable gateway seat currently installed in srv.
type runningSeat struct {
	seatTag      string
	inboundTag   string
	port         uint16
	outboundKey  string
	topEngineTag string
	allOutTags   []string // removal order: group before members
	acl          seatACL
}

// runningState records the live routing state of the running meshbox instance.
type runningState struct {
	baseKey       string
	gwPort        uint16
	extGuard      bool
	extGuardKey   string
	extGuardRules []map[string]any
	seats         map[string]*runningSeat
	seatTracker   *seatSessionTracker
}

// Adapter implements node.ServerEngine over an in-process *meshbox.Server.
type Adapter struct {
	srv      meshboxBackend
	resolver keys.KeyResolver
	opts     Options
	// newBackend creates and starts a box from a base config (rebuilds).
	newBackend func(raw json.RawMessage, udpGuard []netip.Prefix, trackers ...adapter.ConnectionTracker) (meshboxBackend, error)
	// applyRoutingFn, if non-nil, overrides srv.ApplyRouting (for tests).
	applyRoutingFn func(meshbox.RoutingUpdate) error
	// usage counts the bytes of gateway seats across rebuilds and online swaps (ext.go).
	usage seatUsage
	// planKey is the routing plan of the running box (boxPlan.key).
	planKey string

	mu         sync.Mutex
	closed     bool
	hasApplied bool
	dirty      bool
	lastGood   node.DesiredNode
	// obGen monotonically numbers seat engine outbound tags ("<seat>@<gen>").
	obGen uint64
	// running records the live routing state installed in srv.
	running *runningState
	// activeCredKeys tracks inboundTag -> userKey -> meshboxKey -> Credential.
	activeCredKeys map[string]map[string]map[string]node.Credential
	// extSkipped are the seat endpoints of lastGood the box cannot run.
	extSkipped []ExtSkip
	// extDNS runs an in-process DNS server when Options.ExtResolver is set.
	extDNS *extDNSServer
}

// Options configures an Adapter.
type Options struct {
	// LogLevel is the sing-box log level of rebuilt boxes. Default "warn".
	LogLevel string
	// ProbeSinkTarget is the local probe-sink listener (meshd's
	// probesink.Server). When set, connections to DesiredNode.ProbeSink are
	// redirected to it; when zero the probe sink is not served by the box.
	ProbeSinkTarget netip.AddrPort
	// AllowPrivateEgress lets clients reach private destinations: RFC 1918,
	// RFC 6598 shared address space and IPv6 ULA. By default they are
	// rejected (issue #20). Loopback, link-local, multicast, the node's own
	// addresses, the overlay and the AWG pools are rejected regardless.
	AllowPrivateEgress bool
	// LocalAddrs are the node's own addresses (interface addresses, a
	// public address behind 1:1 NAT). Client connections never reach them.
	// Listen addresses of inbounds are added automatically.
	LocalAddrs []netip.Addr
	// ExtBind4 and ExtBind6, when set, are the fixed local addresses that
	// every gateway seat outbound dials from (ADR-0032 §5 invariant 3: one
	// egress address per seat on multi-address hosts).
	ExtBind4, ExtBind6 netip.Addr
	// ExtProbeTarget is the upstream probe target (an HTTP server answering
	// /generate_204) that clients' probes of a gateway exit are sent to
	// through the provider. Zero: such probes are rejected and the exit is
	// never promoted by clients.
	ExtProbeTarget netip.AddrPort
	// AllowPrivateExt lets seat outbounds dial private and loopback
	// provider addresses (tests and labs only).
	AllowPrivateExt bool
	// LocalSocksPassword, when non-empty, requires SOCKS5 username/password
	// auth (username seatSocksUser) on the seat loopback inbounds, which local
	// processes use. Default empty: no authentication, as before. The gateway
	// (overlay hop from other nodes) and the ext guard (internal detour)
	// never require it.
	LocalSocksPassword string
	// Hy2MasqueradeEnabled serves an HTTP/3 masquerade response to
	// unauthenticated probes on Hysteria2 inbounds instead of an empty 404.
	// When Hy2MasqueradeDir is empty, DefaultHy2MasqueradeHTML is served.
	Hy2MasqueradeEnabled bool
	// Hy2MasqueradeDir is an optional directory of static files (must contain
	// index.html) served for Hysteria2 masquerade when Hy2MasqueradeEnabled is
	// true.
	Hy2MasqueradeDir string
	// ExtResolver, if non-nil, overrides hostname resolution for gateway
	// seat provider outbounds (for tests).
	ExtResolver func(ctx context.Context, host string) ([]netip.Addr, error)
	extDNSAddr  netip.AddrPort
}

// NewAdapter constructs a ServerEngine adapter around a started (or startable)
// *meshbox.Server and starts it if not already started. srv must use the
// default base config (ServerConfig.RawConfig empty): the adapter replaces
// it with a rebuilt box when DesiredNode needs routing (Outbounds, overlay,
// probe sink).
func NewAdapter(srv *meshbox.Server, resolver keys.KeyResolver) (*Adapter, error) {
	return NewAdapterWithOptions(srv, resolver, Options{})
}

// NewAdapterWithOptions is NewAdapter with Options.
func NewAdapterWithOptions(srv *meshbox.Server, resolver keys.KeyResolver, opts Options) (*Adapter, error) {
	if srv == nil {
		return nil, errors.New("server/engine: nil meshbox.Server")
	}
	if err := validateHy2Masquerade(opts.Hy2MasqueradeEnabled, opts.Hy2MasqueradeDir); err != nil {
		return nil, err
	}
	if err := srv.Start(); err != nil {
		return nil, fmt.Errorf("server/engine: start meshbox: %w", err)
	}
	a := newAdapterWithBackend(srv, resolver)
	a.opts = opts
	return a, nil
}

func newAdapterWithBackend(b meshboxBackend, resolver keys.KeyResolver) *Adapter {
	return &Adapter{
		srv:            b,
		resolver:       resolver,
		newBackend:     defaultBackend,
		planKey:        boxPlan{}.key(),
		activeCredKeys: make(map[string]map[string]map[string]node.Credential),
	}
}

type builtInbound struct {
	desired    node.Inbound
	spec       meshbox.InboundSpec
	users      []meshbox.User
	awgPeers   []meshbox.AWGPeer
	credKeyMap map[string]map[string]node.Credential // userKey -> meshboxKey -> Credential
}

// Apply converges the running meshbox server to desired per contract C8.
func (a *Adapter) Apply(ctx context.Context, desired node.DesiredNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := desired.Validate(); err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return node.ErrEngineClosed
	}
	if a.hasApplied && !a.dirty && equalDesired(a.lastGood, desired) {
		return nil
	}

	if len(desired.ExtOutbounds) > 0 && a.opts.ExtResolver != nil && a.extDNS == nil {
		srv, err := startExtDNSServer(a.opts.ExtResolver)
		if err != nil {
			return fmt.Errorf("server/engine: start ext dns: %w", err)
		}
		a.extDNS = srv
		a.opts.extDNSAddr = srv.addr
	}

	plan, err := planFor(desired, a.opts)
	if err != nil {
		return err
	}

	builtIn, err := a.buildInbounds(desired.Inbounds)
	if err != nil {
		return err
	}
	var builtOverlay *meshbox.AWGInbound
	if desired.Overlay != nil {
		ov, err := a.buildOverlay(*desired.Overlay)
		if err != nil {
			return err
		}
		builtOverlay = &ov
	}

	switch {
	case !a.dirty && plan.key() == a.planKey:
		if err := a.applyPlanLocked(builtIn, builtOverlay); err != nil {
			if rbErr := a.rollbackLocked(); rbErr != nil {
				a.dirty = true
				a.running = nil
				a.planKey = ""
				return fmt.Errorf("%w: apply (%w); rollback (%w)", node.ErrApplyPartial, err, rbErr)
			}
			return err
		}
		// Terminate sessions for credentials/slots/inbounds that left desired.
		a.killRemovedSessionsLocked(builtIn, desired.Overlay)

	case a.canApplyOnlineLocked(plan, desired):
		if err := a.applySeatUpdateLocked(plan, desired, builtIn, builtOverlay); err != nil {
			// Fall back to the full rebuild/rollback path on any online routing failure.
			if fbErr := a.rebuildWithRollbackLocked(plan, builtIn, builtOverlay); fbErr != nil {
				return fbErr
			}
		}

	default:
		if err := a.rebuildWithRollbackLocked(plan, builtIn, builtOverlay); err != nil {
			return err
		}
	}

	a.lastGood = desired.Clone()
	a.hasApplied = true
	a.dirty = false
	a.extSkipped = plan.skipped
	a.rebuildActiveCredKeysLocked(builtIn)
	return nil
}

func (a *Adapter) nextOutboundGenLocked() uint64 {
	a.obGen++
	return a.obGen
}

func (a *Adapter) callApplyRoutingLocked(u meshbox.RoutingUpdate) error {
	if a.applyRoutingFn != nil {
		return a.applyRoutingFn(u)
	}
	return a.srv.ApplyRouting(u)
}

func isAddrInUse(err error) bool {
	return err != nil && strings.Contains(err.Error(), "address already in use")
}

const loopbackBindAttempts = 8

// upsertSeatInboundWithRetryLocked binds a seat loopback SOCKS5 inbound,
// retrying with a fresh ephemeral loopback port if another process or
// goroutine claimed the port in the brief window after pickLoopbackTCPPort.
func (a *Adapter) upsertSeatInboundWithRetryLocked(tag string, initialPort uint16) (uint16, error) {
	port := initialPort
	var lastErr error
	for attempt := range loopbackBindAttempts {
		if port == 0 || attempt > 0 {
			p, err := pickLoopbackTCPPort()
			if err != nil {
				return 0, fmt.Errorf("server/engine: seat port: %w", err)
			}
			port = p
		}
		spec, err := seatInboundSpec(tag, port, a.opts.LocalSocksPassword)
		if err != nil {
			return 0, fmt.Errorf("server/engine: build seat inbound %q: %w", tag, err)
		}
		if err := a.srv.UpsertInbound(spec); err != nil {
			lastErr = err
			if isAddrInUse(err) {
				continue
			}
			return 0, fmt.Errorf("server/engine: upsert seat inbound %q: %w", tag, err)
		}
		return port, nil
	}
	return 0, fmt.Errorf("server/engine: upsert seat inbound %q: %w", tag, lastErr)
}

func (a *Adapter) rebuildWithRollbackLocked(plan boxPlan, builtIn []builtInbound, builtOverlay *meshbox.AWGInbound) error {
	if err := a.rebuildLocked(plan, builtIn, builtOverlay); err != nil {
		if rbErr := a.rebuildLastGoodLocked(); rbErr != nil {
			a.dirty = true
			a.running = nil
			a.planKey = ""
			return fmt.Errorf("%w: rebuild (%w); rollback (%w)", node.ErrApplyPartial, err, rbErr)
		}
		a.dirty = false
		return err
	}
	return nil
}

// canApplyOnlineLocked reports whether desired differs from the running box
// only in gateway seats (outbounds, holders/ACLs, seat rules) and live
// inbound/overlay-peer updates, so it can be applied via ApplyRouting without
// restarting the box.
func (a *Adapter) canApplyOnlineLocked(plan boxPlan, desired node.DesiredNode) bool {
	if !a.hasApplied || a.dirty || a.running == nil {
		return false
	}
	if a.running.baseKey != plan.baseKey() {
		return false
	}
	if plan.ExtGuard {
		if !a.running.extGuard || a.running.extGuardKey != plan.extGuardKey() {
			return false
		}
	}
	if hasAWGIPReassignment(a.lastGood, desired) {
		return false
	}
	return true
}

// hasAWGIPReassignment reports whether any AWG AllowedAddrs prefix moved from
// one user key to a different user key on the same inbound while seats exist.
// Falling back to rebuild avoids any window between AWG peer updates and
// source_ip_cidr rule updates where an old peer holds an IP allowed for a new
// holder.
func hasAWGIPReassignment(prev, next node.DesiredNode) bool {
	if len(prev.ExtOutbounds) == 0 && len(next.ExtOutbounds) == 0 {
		return false
	}
	prevOwners := make(map[string]map[netip.Prefix]string)
	for _, in := range prev.Inbounds {
		if in.Transport != node.AmneziaWG {
			continue
		}
		m := make(map[netip.Prefix]string)
		for _, u := range in.Users {
			for _, c := range u.Creds {
				for _, p := range c.AllowedAddrs {
					m[p.Masked()] = u.Key
				}
			}
		}
		prevOwners[in.Tag] = m
	}
	for _, in := range next.Inbounds {
		if in.Transport != node.AmneziaWG {
			continue
		}
		m := prevOwners[in.Tag]
		if len(m) == 0 {
			continue
		}
		for _, u := range in.Users {
			for _, c := range u.Creds {
				for _, p := range c.AllowedAddrs {
					if oldOwner, existed := m[p.Masked()]; existed && oldOwner != u.Key {
						return true
					}
				}
			}
		}
	}
	return false
}

// applySeatUpdateLocked applies a seat-only routing diff online through
// ApplyRouting, keeping unrelated users' live sessions open. Any error causes
// the caller to fall back to rebuildWithRollbackLocked.
func (a *Adapter) applySeatUpdateLocked(plan boxPlan, desired node.DesiredNode, builtIn []builtInbound, builtOverlay *meshbox.AWGInbound) error {
	run := a.running

	newSeats := make(map[string]*runningSeat, len(plan.extSeats))
	seatPorts := make(map[string]uint16, len(plan.extSeats))
	engineTagBySeat := make(map[string]string, len(plan.extSeats))
	newACLs := make(map[string]seatACL, len(plan.extSeats))
	oldACLs := make(map[string]seatACL, len(run.seats))
	for tag, rs := range run.seats {
		oldACLs[tag] = rs.acl
	}

	var (
		addOutbounds     []json.RawMessage
		removeOutbounds  []string
		addedInbounds    []string
		inboundsToRemove []string
		portsToRemove    []uint16
		oldTagsToUnbind  []string
		newBindings      = make(map[string]string)
		addedPortToSeat  = make(map[uint16]string)
		forceKillSeats   = make(map[string]bool)
		committed        bool
	)
	defer func() {
		if !committed {
			for eng := range newBindings {
				a.usage.unbind(eng)
			}
			for _, inTag := range addedInbounds {
				_ = a.srv.RemoveInbound(inTag)
			}
			run.seatTracker.restore(addedPortToSeat, oldACLs)
		}
	}()

	// Diff desired runnable seats against currently running seats. For newly
	// added seats, bind the loopback SOCKS5 inbound now so its actual listening
	// port is fixed before route rules are rendered.
	for _, spec := range plan.extSeats {
		prev, existed := run.seats[spec.Tag]
		var port uint16
		if existed {
			port = prev.port
		} else {
			p, err := a.upsertSeatInboundWithRetryLocked(spec.Inbound, 0)
			if err != nil {
				return err
			}
			port = p
			addedInbounds = append(addedInbounds, spec.Inbound)
			addedPortToSeat[port] = spec.Tag
		}
		seatPorts[spec.Inbound] = port
		newACLs[spec.Tag] = spec.ACL

		if existed && prev.outboundKey == spec.OutboundKey {
			engineTagBySeat[spec.Tag] = prev.topEngineTag
			newSeats[spec.Tag] = &runningSeat{
				seatTag:      spec.Tag,
				inboundTag:   spec.Inbound,
				port:         port,
				outboundKey:  spec.OutboundKey,
				topEngineTag: prev.topEngineTag,
				allOutTags:   slices.Clone(prev.allOutTags),
				acl:          spec.ACL,
			}
			continue
		}

		gen := a.nextOutboundGenLocked()
		topTag, removeOrder, obs := spec.renderOutbounds(gen)
		for _, ob := range obs {
			raw, err := json.Marshal(ob)
			if err != nil {
				return fmt.Errorf("server/engine: marshal seat outbound %q: %w", spec.Tag, err)
			}
			addOutbounds = append(addOutbounds, raw)
		}
		newBindings[topTag] = spec.Tag
		engineTagBySeat[spec.Tag] = topTag
		newSeats[spec.Tag] = &runningSeat{
			seatTag:      spec.Tag,
			inboundTag:   spec.Inbound,
			port:         port,
			outboundKey:  spec.OutboundKey,
			topEngineTag: topTag,
			allOutTags:   removeOrder,
			acl:          spec.ACL,
		}
		if existed {
			removeOutbounds = append(removeOutbounds, prev.allOutTags...)
			oldTagsToUnbind = append(oldTagsToUnbind, prev.topEngineTag)
			forceKillSeats[spec.Tag] = true
		}
	}

	for tag, prev := range run.seats {
		if _, kept := newSeats[tag]; kept {
			continue
		}
		removeOutbounds = append(removeOutbounds, prev.allOutTags...)
		oldTagsToUnbind = append(oldTagsToUnbind, prev.topEngineTag)
		inboundsToRemove = append(inboundsToRemove, prev.inboundTag)
		portsToRemove = append(portsToRemove, prev.port)
		forceKillSeats[tag] = true
	}
	slices.Sort(inboundsToRemove)

	// Assemble the complete route rule list (fail-closed):
	// seat ACL/reject/probe/egress rules, ExtGuard rules (kept alive even when
	// 0 seats remain), optional reject guard for seat inbounds being retired,
	// and all base rules (probe sink, overlay, per-inbound, egress guard).
	var guardRules []map[string]any
	if plan.ExtGuard {
		guardRules = plan.extGuardRules
	} else if run.extGuard {
		guardRules = run.extGuardRules
	}
	marshalRules := func(extraGuard []map[string]any) ([]json.RawMessage, error) {
		total := len(plan.extSeatRules) + len(extraGuard) + len(guardRules) + len(plan.baseRules)
		out := make([]json.RawMessage, 0, total)
		appendRendered := func(src []map[string]any) error {
			for _, r := range src {
				raw, err := json.Marshal(renderRule(r, seatPorts, run.gwPort, engineTagBySeat))
				if err != nil {
					return fmt.Errorf("server/engine: marshal route rule: %w", err)
				}
				out = append(out, raw)
			}
			return nil
		}
		if err := appendRendered(plan.extSeatRules); err != nil {
			return nil, err
		}
		if err := appendRendered(extraGuard); err != nil {
			return nil, err
		}
		if err := appendRendered(guardRules); err != nil {
			return nil, err
		}
		if err := appendRendered(plan.baseRules); err != nil {
			return nil, err
		}
		return out, nil
	}

	var retireGuard []map[string]any
	if len(inboundsToRemove) > 0 {
		retireGuard = []map[string]any{
			{"inbound": inboundsToRemove, "action": "reject"},
		}
	}
	renderedRules, err := marshalRules(retireGuard)
	if err != nil {
		return err
	}
	var cleanRules []json.RawMessage
	if len(inboundsToRemove) > 0 {
		cleanRules, err = marshalRules(nil)
		if err != nil {
			return err
		}
	}

	// Identify client inbounds leaving desired so they are closed before their
	// tags leave the seat catch-all reject rules.
	newClientSet := make(map[string]bool, len(builtIn))
	for _, b := range builtIn {
		newClientSet[b.desired.Tag] = true
	}
	var removedClientInbounds []string
	for _, prevIn := range a.lastGood.Inbounds {
		if !newClientSet[prevIn.Tag] {
			removedClientInbounds = append(removedClientInbounds, prevIn.Tag)
		}
	}

	// 1. Bind new engine tags for usage accounting and widen Hop-1 tracker ACLs
	// to old ∪ new before ApplyRouting swaps the route rules.
	for eng, seat := range newBindings {
		a.usage.bind(eng, seat)
	}
	run.seatTracker.prepare(addedPortToSeat, oldACLs, newACLs)

	// 2. Remove deleted client inbounds and kill their sessions before
	// ApplyRouting drops their tags from the seat reject rules.
	for _, tag := range removedClientInbounds {
		if err := a.srv.RemoveInbound(tag); err != nil {
			return fmt.Errorf("server/engine: remove inbound %q: %w", tag, err)
		}
		for _, credsMap := range a.activeCredKeys[tag] {
			for meshboxKey := range credsMap {
				a.srv.KillSessions(meshboxKey)
			}
		}
	}

	// 3. Atomically install new seat outbounds, swap all route rules, close
	// Hop-2 sessions on retired outbounds, and remove retired outbounds.
	if err := a.callApplyRoutingLocked(meshbox.RoutingUpdate{
		Outbounds: addOutbounds,
		Rules:     renderedRules,
		Remove:    removeOutbounds,
	}); err != nil {
		return fmt.Errorf("server/engine: apply routing: %w", err)
	}

	// 4. AFTER the rule swap, narrow Hop-1 tracker policies strictly to newACLs
	// and close former holders' live sessions through kept or retired seats so
	// they cannot reconnect under old rules.
	run.seatTracker.enforce(newACLs, forceKillSeats)

	// 5. Close retired seat loopback inbounds and unbind retired engine tags.
	for _, inTag := range inboundsToRemove {
		if err := a.srv.RemoveInbound(inTag); err != nil {
			return fmt.Errorf("server/engine: remove seat inbound %q: %w", inTag, err)
		}
	}
	run.seatTracker.removePorts(portsToRemove)
	for _, oldTag := range oldTagsToUnbind {
		a.usage.unbind(oldTag)
	}
	if len(cleanRules) > 0 {
		// Best-effort cleanup of the temporary reject rule for closed seat
		// inbounds; if it fails, keeping the reject rule remains fail-closed.
		_ = a.callApplyRoutingLocked(meshbox.RoutingUpdate{Rules: cleanRules})
	}

	// 6. Apply any simultaneous client inbound / user / overlay peer updates
	// and kill sessions for credentials that left desired.
	if err := a.applyPlanLocked(builtIn, builtOverlay); err != nil {
		return err
	}
	a.killRemovedSessionsLocked(builtIn, desired.Overlay)

	run.seats = newSeats
	if plan.ExtGuard {
		run.extGuard = true
		run.extGuardKey = plan.extGuardKey()
		run.extGuardRules = plan.extGuardRules
	}
	a.planKey = plan.key()
	committed = true
	return nil
}

func (a *Adapter) applyPlanLocked(builtIn []builtInbound, builtOverlay *meshbox.AWGInbound) error {
	prevMap := make(map[string]node.Inbound)
	if a.hasApplied {
		for _, in := range a.lastGood.Inbounds {
			prevMap[in.Tag] = in
		}
	}
	newSet := make(map[string]bool, len(builtIn))
	for _, b := range builtIn {
		newSet[b.desired.Tag] = true
	}

	// 1. Bind new/changed inbounds first, and update users in place on kept listeners.
	for _, b := range builtIn {
		prev, existed := prevMap[b.desired.Tag]
		if existed && listenerConfigEqual(prev, b.desired) {
			if b.desired.Transport == node.AmneziaWG {
				if err := a.srv.ReplaceAWGPeers(b.desired.Tag, b.awgPeers); err != nil {
					return fmt.Errorf("server/engine: replace awg peers %q: %w", b.desired.Tag, err)
				}
			} else {
				if err := a.srv.ReplaceUsers(b.desired.Tag, b.users); err != nil {
					return fmt.Errorf("server/engine: replace users %q: %w", b.desired.Tag, err)
				}
			}
			continue
		}
		if err := a.srv.UpsertInbound(b.spec); err != nil {
			return fmt.Errorf("server/engine: upsert inbound %q: %w", b.desired.Tag, err)
		}
	}

	// 2. Apply overlay endpoint changes.
	if err := a.applyOverlayLocked(builtOverlay); err != nil {
		return err
	}

	// 3. Remove inbounds that are no longer in desired.
	for tag := range prevMap {
		if !newSet[tag] {
			if err := a.srv.RemoveInbound(tag); err != nil {
				return fmt.Errorf("server/engine: remove inbound %q: %w", tag, err)
			}
		}
	}
	return nil
}

func (a *Adapter) applyOverlayLocked(builtOverlay *meshbox.AWGInbound) error {
	var prevOv *node.Overlay
	if a.hasApplied {
		prevOv = a.lastGood.Overlay
	}
	if builtOverlay == nil {
		if prevOv != nil {
			if err := a.srv.RemoveInbound(overlayTagPrefix + prevOv.Interface); err != nil {
				return fmt.Errorf("server/engine: remove overlay %q: %w", prevOv.Interface, err)
			}
		}
		return nil
	}
	if prevOv != nil && prevOv.Interface != builtOverlay.Name {
		if err := a.srv.RemoveInbound(overlayTagPrefix + prevOv.Interface); err != nil {
			return fmt.Errorf("server/engine: remove old overlay %q: %w", prevOv.Interface, err)
		}
	}
	if prevOv != nil && overlayListenerEqual(*prevOv, builtOverlay) {
		if err := a.srv.ReplaceAWGPeers(builtOverlay.Tag, builtOverlay.Peers); err != nil {
			return fmt.Errorf("server/engine: replace overlay peers: %w", err)
		}
		return nil
	}
	if err := a.upsertOverlayLocked(*builtOverlay); err != nil {
		return fmt.Errorf("server/engine: upsert overlay %q: %w", builtOverlay.Name, err)
	}
	return nil
}

// rebuildLocked replaces the running box with a new one whose base config
// carries plan, then installs the seat loopback inbounds, overlay (first: the
// overlay outbounds resolve their detour on first use), and all client inbounds.
func (a *Adapter) rebuildLocked(plan boxPlan, builtIn []builtInbound, builtOverlay *meshbox.AWGInbound) error {
	plan.seatPorts = make(map[string]uint16, len(plan.extSeats))
	plan.seatEngineTags = make(map[string]string, len(plan.extSeats))
	plan.omitSeatInbounds = true

	newSeats := make(map[string]*runningSeat, len(plan.extSeats))
	portToSeat := make(map[uint16]string, len(plan.extSeats))
	acls := make(map[string]seatACL, len(plan.extSeats))
	usageBindings := make(map[string]string, len(plan.extSeats))
	var renderedSeatObs []map[string]any

	for _, spec := range plan.extSeats {
		p, err := pickLoopbackTCPPort()
		if err != nil {
			return fmt.Errorf("server/engine: seat port: %w", err)
		}
		plan.seatPorts[spec.Inbound] = p
		portToSeat[p] = spec.Tag
		acls[spec.Tag] = spec.ACL

		gen := a.nextOutboundGenLocked()
		topTag, removeOrder, obs := spec.renderOutbounds(gen)
		plan.seatEngineTags[spec.Tag] = topTag
		usageBindings[topTag] = spec.Tag
		renderedSeatObs = append(renderedSeatObs, obs...)
		newSeats[spec.Tag] = &runningSeat{
			seatTag:      spec.Tag,
			inboundTag:   spec.Inbound,
			port:         p,
			outboundKey:  spec.OutboundKey,
			topEngineTag: topTag,
			allOutTags:   removeOrder,
			acl:          spec.ACL,
		}
	}
	if len(plan.extSeats) > 0 {
		plan.seatOutboundsRendered = renderedSeatObs
	}

	var gw uint16
	if plan.Gateway {
		p, err := pickLoopbackTCPPort()
		if err != nil {
			return fmt.Errorf("server/engine: gateway port: %w", err)
		}
		gw = p
	}
	if plan.ExtGuard {
		p, err := pickLoopbackTCPPort()
		if err != nil {
			return fmt.Errorf("server/engine: ext guard port: %w", err)
		}
		plan.extGuardPort = p
	}
	raw, err := plan.rawConfig(a.opts.LogLevel, gw)
	if err != nil {
		return err
	}
	// The listeners of the new box take the same ports: kill all active
	// sessions so removed users/seats terminate immediately, then close the
	// old box (new-before-old binding is impossible here).
	a.killAllSessionsLocked()
	_ = a.srv.Close()
	a.running = nil
	a.planKey = ""
	a.activeCredKeys = make(map[string]map[string]map[string]node.Credential)
	a.usage.resetAliases(usageBindings)

	seatTracker := newSeatSessionTracker(portToSeat, acls)
	trackers := []adapter.ConnectionTracker{&a.usage, seatTracker}
	if len(plan.ExtUDPGuard) > 0 {
		trackers = append(trackers, &udpGuard{blocked: plan.ExtUDPGuard, outTag: extDirectOutboundTag})
	}
	// If another goroutine or process claimed the ephemeral port picked for
	// __gateway or __ext_guard_in between pickLoopbackTCPPort and box.Start,
	// pick a fresh port for the colliding inbound and retry.
	var srv meshboxBackend
	for attempt := range loopbackBindAttempts {
		if attempt > 0 {
			raw, err = plan.rawConfig(a.opts.LogLevel, gw)
			if err != nil {
				return err
			}
		}
		srv, err = a.newBackend(raw, plan.UDPGuard, trackers...)
		if err == nil {
			break
		}
		if !isAddrInUse(err) || attempt+1 == loopbackBindAttempts {
			return fmt.Errorf("server/engine: rebuild meshbox: %w", err)
		}
		msg := err.Error()
		retryGW := plan.Gateway && strings.Contains(msg, "["+gatewayInboundTag+"]")
		retryExtGuard := plan.ExtGuard && strings.Contains(msg, "["+extGuardInboundTag+"]")
		if !retryGW && !retryExtGuard {
			return fmt.Errorf("server/engine: rebuild meshbox: %w", err)
		}
		if retryGW {
			p, pErr := pickLoopbackTCPPort()
			if pErr != nil {
				return fmt.Errorf("server/engine: gateway port: %w", pErr)
			}
			gw = p
		}
		if retryExtGuard {
			p, pErr := pickLoopbackTCPPort()
			if pErr != nil {
				return fmt.Errorf("server/engine: ext guard port: %w", pErr)
			}
			plan.extGuardPort = p
		}
	}
	a.srv = srv
	if plan.OverlayTag != "" {
		if err := a.removePlaceholderLocked(plan.OverlayTag); err != nil {
			return err
		}
	}
	// Upsert seat loopback SOCKS5 inbounds via UpsertInbound before any client
	// inbound binds so RemoveInbound can retire them online later. If a seat's
	// provisional loopback port was claimed while the new box was starting,
	// bind a fresh port and update the route rules before any client inbound opens.
	portChanged := false
	for _, spec := range plan.extSeats {
		origPort := plan.seatPorts[spec.Inbound]
		boundPort, err := a.upsertSeatInboundWithRetryLocked(spec.Inbound, origPort)
		if err != nil {
			return err
		}
		if boundPort != origPort {
			portChanged = true
			plan.seatPorts[spec.Inbound] = boundPort
			newSeats[spec.Tag].port = boundPort
			seatTracker.replacePort(origPort, boundPort, spec.Tag)
		}
	}
	if portChanged {
		rules := make([]json.RawMessage, 0, len(plan.Rules))
		for _, r := range plan.Rules {
			rawRule, err := json.Marshal(renderRule(r, plan.seatPorts, gw, plan.seatEngineTags))
			if err != nil {
				return fmt.Errorf("server/engine: marshal rebuilt route rule: %w", err)
			}
			rules = append(rules, rawRule)
		}
		if err := a.srv.ApplyRouting(meshbox.RoutingUpdate{Rules: rules}); err != nil {
			return fmt.Errorf("server/engine: update seat ports after rebuild: %w", err)
		}
	}
	if builtOverlay != nil {
		if err := a.upsertOverlayLocked(*builtOverlay); err != nil {
			return fmt.Errorf("server/engine: upsert overlay %q: %w", builtOverlay.Name, err)
		}
	}
	for _, b := range builtIn {
		if err := a.srv.UpsertInbound(b.spec); err != nil {
			return fmt.Errorf("server/engine: upsert inbound %q: %w", b.desired.Tag, err)
		}
	}
	a.running = &runningState{
		baseKey:       plan.baseKey(),
		gwPort:        gw,
		extGuard:      plan.ExtGuard,
		extGuardKey:   plan.extGuardKey(),
		extGuardRules: plan.extGuardRules,
		seats:         newSeats,
		seatTracker:   seatTracker,
	}
	a.planKey = plan.key()
	return nil
}

// removePlaceholderLocked removes the placeholder overlay endpoint of a
// rebuilt box (boxPlan.rawConfig).
func (a *Adapter) removePlaceholderLocked(tag string) error {
	mb, ok := a.srv.(interface{ Box() *meshbox.Box })
	if !ok {
		return nil // test backends have no box
	}
	rm, ok := mb.Box().Endpoint().(interface{ Remove(string) error })
	if !ok {
		return errors.New("server/engine: meshbox endpoint manager cannot remove endpoints")
	}
	if err := rm.Remove(tag); err != nil {
		return fmt.Errorf("server/engine: remove placeholder overlay: %w", err)
	}
	return nil
}

// rebuildLastGoodLocked restores lastGood in a rebuilt box after a failed
// rebuild. Without a previous Apply there is nothing to restore.
func (a *Adapter) rebuildLastGoodLocked() error {
	if !a.hasApplied {
		return nil
	}
	plan, err := planFor(a.lastGood, a.opts)
	if err != nil {
		return err
	}
	builtIn, err := a.buildInbounds(a.lastGood.Inbounds)
	if err != nil {
		return err
	}
	var builtOv *meshbox.AWGInbound
	if a.lastGood.Overlay != nil {
		ov, err := a.buildOverlay(*a.lastGood.Overlay)
		if err != nil {
			return err
		}
		builtOv = &ov
	}
	if err := a.rebuildLocked(plan, builtIn, builtOv); err != nil {
		return err
	}
	a.extSkipped = plan.skipped
	a.rebuildActiveCredKeysLocked(builtIn)
	return nil
}

func (a *Adapter) rollbackLocked() error {
	if !a.hasApplied {
		return nil
	}
	builtIn, err := a.buildInbounds(a.lastGood.Inbounds)
	if err != nil {
		return err
	}
	var builtOv *meshbox.AWGInbound
	if a.lastGood.Overlay != nil {
		ov, err := a.buildOverlay(*a.lastGood.Overlay)
		if err != nil {
			return err
		}
		builtOv = &ov
	}

	// Restore every inbound from lastGood.
	wantTags := make(map[string]bool, len(builtIn))
	for _, b := range builtIn {
		wantTags[b.desired.Tag] = true
		if err := a.srv.UpsertInbound(b.spec); err != nil {
			return err
		}
	}
	if builtOv != nil {
		if err := a.upsertOverlayLocked(*builtOv); err != nil {
			return err
		}
	}
	// Best-effort removal of any extra inbound tags created during the failed Apply.
	if mb, ok := a.srv.(interface{ Inbounds() []string }); ok {
		for _, tag := range mb.Inbounds() {
			if strings.HasPrefix(tag, overlayTagPrefix) {
				if builtOv == nil || tag != builtOv.Tag {
					if err := a.srv.RemoveInbound(tag); err != nil {
						return err
					}
				}
				continue
			}
			if strings.HasPrefix(tag, seatInboundPrefix) {
				continue
			}
			if !wantTags[tag] {
				if err := a.srv.RemoveInbound(tag); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (a *Adapter) killAllSessionsLocked() {
	seen := make(map[string]struct{})
	for _, users := range a.activeCredKeys {
		for _, credsMap := range users {
			for meshboxKey := range credsMap {
				if _, dup := seen[meshboxKey]; !dup {
					seen[meshboxKey] = struct{}{}
					a.srv.KillSessions(meshboxKey)
				}
			}
		}
	}
	for k := range a.srv.Sessions() {
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			a.srv.KillSessions(k)
		}
	}
}

func (a *Adapter) killRemovedSessionsLocked(builtIn []builtInbound, newOverlay *node.Overlay) {
	newByInbound := make(map[string]map[string]map[string]node.Credential, len(builtIn))
	for _, b := range builtIn {
		newByInbound[b.desired.Tag] = b.credKeyMap
	}
	for inboundTag, users := range a.activeCredKeys {
		newUsers := newByInbound[inboundTag]
		for _, credsMap := range users {
			for meshboxKey, oldCred := range credsMap {
				stillAllowed := false
				for _, newCreds := range newUsers {
					if newCred, ok := newCreds[meshboxKey]; ok && oldCred.Equal(newCred) {
						stillAllowed = true
						break
					}
				}
				if !stillAllowed {
					a.srv.KillSessions(meshboxKey)
				}
			}
		}
	}
	if a.hasApplied && a.lastGood.Overlay != nil {
		var newPeers map[string]node.OverlayPeer
		if newOverlay != nil {
			newPeers = make(map[string]node.OverlayPeer, len(newOverlay.Peers))
			for _, p := range newOverlay.Peers {
				newPeers[p.NodeID] = p
			}
		}
		for _, oldPeer := range a.lastGood.Overlay.Peers {
			np, ok := newPeers[oldPeer.NodeID]
			if !ok || np.PublicKey != oldPeer.PublicKey || !slices.Equal(np.AllowedAddrs, oldPeer.AllowedAddrs) {
				a.srv.KillSessions(overlayPeerKey(oldPeer.NodeID))
			}
		}
	}
}

func (a *Adapter) rebuildActiveCredKeysLocked(builtIn []builtInbound) {
	m := make(map[string]map[string]map[string]node.Credential, len(builtIn))
	for _, b := range builtIn {
		m[b.desired.Tag] = b.credKeyMap
	}
	a.activeCredKeys = m
}

// KillSessions terminates all live sessions belonging to userKey across all inbounds.
func (a *Adapter) KillSessions(ctx context.Context, userKey string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return 0, node.ErrEngineClosed
	}

	seen := make(map[string]struct{})
	killed := 0
	for _, users := range a.activeCredKeys {
		if credsMap, ok := users[userKey]; ok {
			for meshboxKey := range credsMap {
				if _, dup := seen[meshboxKey]; dup {
					continue
				}
				seen[meshboxKey] = struct{}{}
				killed += a.srv.KillSessions(meshboxKey)
			}
		}
	}
	// Also check live sessions in case a key exists directly.
	for k := range a.srv.Sessions() {
		if base, _, _ := strings.Cut(k, "#"); base == userKey {
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				killed += a.srv.KillSessions(k)
			}
		}
	}
	return killed, nil
}

// Sessions returns a snapshot of currently active sessions without client IPs.
func (a *Adapter) Sessions(ctx context.Context) ([]node.SessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, node.ErrEngineClosed
	}

	raw := a.srv.Sessions()
	var out []node.SessionInfo
	for meshboxKey, list := range raw {
		userKey, _, _ := strings.Cut(meshboxKey, "#")
		for _, s := range list {
			if strings.HasPrefix(s.Inbound, overlayTagPrefix) || strings.HasPrefix(s.Inbound, seatInboundPrefix) {
				continue
			}
			out = append(out, node.SessionInfo{
				UserKey:      userKey,
				Inbound:      s.Inbound,
				RemoteFamily: node.AddrFamilyUnknown,
			})
		}
	}
	slices.SortFunc(out, func(x, y node.SessionInfo) int {
		if x.Inbound != y.Inbound {
			return strings.Compare(x.Inbound, y.Inbound)
		}
		return strings.Compare(x.UserKey, y.UserKey)
	})
	return out, nil
}

// Server returns the running meshbox server, or nil when the backend is not
// one. It changes when a routing change rebuilds the box: the first Apply
// with client inbounds always does (egress guard, issue #20), so callers
// must not keep the *meshbox.Server passed to NewAdapter.
func (a *Adapter) Server() *meshbox.Server {
	a.mu.Lock()
	defer a.mu.Unlock()
	srv, _ := a.srv.(*meshbox.Server)
	return srv
}

// Close closes the underlying meshbox Server.
func (a *Adapter) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	extDNS := a.extDNS
	a.extDNS = nil
	a.mu.Unlock()
	if extDNS != nil {
		_ = extDNS.close()
	}
	return a.srv.Close()
}

func (a *Adapter) buildInbounds(inbounds []node.Inbound) ([]builtInbound, error) {
	out := make([]builtInbound, 0, len(inbounds))
	for _, in := range inbounds {
		b, err := a.buildInbound(in)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func (a *Adapter) buildInbound(in node.Inbound) (builtInbound, error) {
	credKeyMap := make(map[string]map[string]node.Credential, len(in.Users))
	listenAddr := "0.0.0.0"
	if in.ListenAddr.IsValid() && !in.ListenAddr.IsUnspecified() {
		listenAddr = in.ListenAddr.String()
	}

	switch in.Transport {
	case node.RealityVision, node.XHTTP:
		if a.resolver == nil {
			return builtInbound{}, errors.New("server/engine: nil key resolver")
		}
		priv, err := a.resolver.ResolvePrivateKey(in.Params.Reality.PrivateKey)
		if err != nil {
			return builtInbound{}, err
		}
		hsHost, hsPortStr, err := net.SplitHostPort(in.Params.Reality.Dest)
		if err != nil {
			return builtInbound{}, err
		}
		hsPort, err := strconv.ParseUint(hsPortStr, 10, 16)
		if err != nil {
			return builtInbound{}, err
		}
		flow := "xtls-rprx-vision"
		var tr *meshbox.V2RayTransportSpec
		if in.Transport == node.XHTTP {
			flow = ""
			rawTr, err := json.Marshal(map[string]any{
				"type": "xhttp",
				"path": in.Params.XHTTP.Path,
				"mode": string(in.Params.XHTTP.Mode),
			})
			if err != nil {
				return builtInbound{}, err
			}
			tr = &meshbox.V2RayTransportSpec{Raw: rawTr}
		}

		var users []meshbox.User
		for _, u := range in.Users {
			cm := make(map[string]node.Credential, len(u.Creds))
			for _, c := range u.Creds {
				mk := meshboxUserKey(u.Key, c)
				cm[mk] = c
				users = append(users, meshbox.User{
					Key:  mk,
					UUID: c.UUID,
					Flow: flow,
				})
			}
			credKeyMap[u.Key] = cm
		}
		spec := meshbox.VLESSRealityInbound{
			Tag:        in.Tag,
			ListenAddr: listenAddr,
			ListenPort: in.ListenPort,
			Users:      users,
			Reality: meshbox.RealityConfig{
				ServerName:          in.Params.Reality.ServerNames[0],
				HandshakeServer:     hsHost,
				HandshakeServerPort: uint16(hsPort),
				PrivateKey:          priv,
				ShortIDs:            slices.Clone(in.Params.Reality.ShortIDs),
			},
			Transport: tr,
		}
		return builtInbound{desired: in, spec: spec, users: users, credKeyMap: credKeyMap}, nil

	case node.Hysteria2:
		if a.resolver == nil {
			return builtInbound{}, errors.New("server/engine: nil key resolver")
		}
		certPEM, keyPEM, err := a.resolver.ResolveTLSCert(in.Params.Hysteria2.Cert)
		if err != nil {
			return builtInbound{}, err
		}
		var obfsType, obfsPass string
		if in.Params.Hysteria2.Obfs == node.Hysteria2ObfsSalamander {
			obfsType = "salamander"
			obfsPass, err = a.resolver.ResolveSecret(in.Params.Hysteria2.ObfsPassword)
			if err != nil {
				return builtInbound{}, err
			}
		}
		var users []meshbox.User
		for _, u := range in.Users {
			cm := make(map[string]node.Credential, len(u.Creds))
			for _, c := range u.Creds {
				mk := meshboxUserKey(u.Key, c)
				cm[mk] = c
				users = append(users, meshbox.User{
					Key:      mk,
					Password: c.Password,
				})
			}
			credKeyMap[u.Key] = cm
		}
		spec, err := a.buildHy2InboundSpec(in, listenAddr, certPEM, keyPEM, obfsType, obfsPass, users)
		if err != nil {
			return builtInbound{}, err
		}
		return builtInbound{desired: in, spec: spec, users: users, credKeyMap: credKeyMap}, nil

	case node.AmneziaWG:
		if a.resolver == nil {
			return builtInbound{}, errors.New("server/engine: nil key resolver")
		}
		priv, err := a.resolver.ResolvePrivateKey(in.Params.AWG.PrivateKey)
		if err != nil {
			return builtInbound{}, err
		}
		var addrs []netip.Prefix
		if in.Params.AWG.Pool4.IsValid() {
			addrs = append(addrs, netip.PrefixFrom(in.Params.AWG.Addr4, in.Params.AWG.Pool4.Bits()))
		}
		if in.Params.AWG.Pool6.IsValid() {
			addrs = append(addrs, netip.PrefixFrom(in.Params.AWG.Addr6, in.Params.AWG.Pool6.Bits()))
		}
		var peers []meshbox.AWGPeer
		for _, u := range in.Users {
			cm := make(map[string]node.Credential, len(u.Creds))
			for _, c := range u.Creds {
				mk := meshboxUserKey(u.Key, c)
				cm[mk] = c
				peers = append(peers, meshbox.AWGPeer{
					UserKey:      mk,
					PublicKey:    c.AWGPublicKey,
					PreSharedKey: c.AWGPresharedKey,
					AllowedIPs:   slices.Clone(c.AllowedAddrs),
				})
			}
			credKeyMap[u.Key] = cm
		}
		spec := meshbox.AWGInbound{
			Tag:        in.Tag,
			Addresses:  addrs,
			PrivateKey: priv,
			ListenPort: in.ListenPort,
			MTU:        uint32(in.Params.AWG.MTU),
			Peers:      peers,
			AWG:        toMeshboxAWGObfs(in.Params.AWG.Obfs),
		}
		return builtInbound{desired: in, spec: spec, awgPeers: peers, credKeyMap: credKeyMap}, nil

	default:
		return builtInbound{}, fmt.Errorf("server/engine: unsupported transport %q", in.Transport)
	}
}

func (a *Adapter) buildOverlay(o node.Overlay) (meshbox.AWGInbound, error) {
	if a.resolver == nil {
		return meshbox.AWGInbound{}, errors.New("server/engine: nil key resolver")
	}
	priv, err := a.resolver.ResolvePrivateKey(o.PrivateKey)
	if err != nil {
		return meshbox.AWGInbound{}, err
	}
	var addrs []netip.Prefix
	if o.Addr4.IsValid() {
		addrs = append(addrs, o.Addr4)
	}
	if o.Addr6.IsValid() {
		addrs = append(addrs, o.Addr6)
	}
	peers := make([]meshbox.AWGPeer, 0, len(o.Peers))
	for _, p := range o.Peers {
		var ep string
		if p.Endpoint.IsValid() {
			ep = p.Endpoint.String()
		}
		var ka string
		if p.KeepaliveSec > 0 {
			ka = strconv.FormatUint(uint64(p.KeepaliveSec), 10) // AWGRange: plain seconds
		}
		peers = append(peers, meshbox.AWGPeer{
			UserKey:             overlayPeerKey(p.NodeID),
			PublicKey:           p.PublicKey,
			AllowedIPs:          slices.Clone(p.AllowedAddrs),
			Endpoint:            ep,
			PersistentKeepalive: ka,
		})
	}
	return meshbox.AWGInbound{
		Tag:        overlayTagPrefix + o.Interface,
		Name:       o.Interface,
		Addresses:  addrs,
		PrivateKey: priv,
		ListenPort: o.ListenPort,
		MTU:        uint32(o.MTU),
		Peers:      peers,
		AWG:        toMeshboxAWGObfs(o.Obfs),
	}, nil
}

// upsertOverlayLocked creates the overlay endpoint. meshbox's UpsertInbound
// renders a peer endpoint "ip:port" into the peer address field without a
// port (meshbox bug, see issue #7 notes), while ReplaceAWGPeers parses it
// correctly: the endpoint is created without peer endpoints and the peers
// are then replaced in place.
func (a *Adapter) upsertOverlayLocked(ov meshbox.AWGInbound) error {
	bare := ov
	bare.Peers = make([]meshbox.AWGPeer, len(ov.Peers))
	withEndpoint := false
	for i, p := range ov.Peers {
		withEndpoint = withEndpoint || p.Endpoint != ""
		p.Endpoint = ""
		bare.Peers[i] = p
	}
	if err := a.srv.UpsertInbound(bare); err != nil {
		return err
	}
	if withEndpoint {
		return a.srv.ReplaceAWGPeers(ov.Tag, ov.Peers)
	}
	return nil
}

func overlayPeerKey(nodeID string) string { return "peer:" + nodeID }

func toMeshboxAWGObfs(o node.AWGObfs) *meshbox.AWGOptions {
	if o == (node.AWGObfs{}) {
		return nil
	}
	opts := &meshbox.AWGOptions{
		Jc:   uint32(o.Jc),
		Jmin: uint32(o.Jmin),
		Jmax: uint32(o.Jmax),
		S1:   uint32(o.S1),
		S2:   uint32(o.S2),
	}
	if o.H1 != 0 {
		opts.H1 = strconv.FormatUint(uint64(o.H1), 10)
		opts.H2 = strconv.FormatUint(uint64(o.H2), 10)
		opts.H3 = strconv.FormatUint(uint64(o.H3), 10)
		opts.H4 = strconv.FormatUint(uint64(o.H4), 10)
	}
	return opts
}

func validateHy2Masquerade(enabled bool, dir string) error {
	if !enabled {
		if dir != "" {
			return errors.New("server/engine: hy2 masquerade dir requires Hy2MasqueradeEnabled")
		}
		return nil
	}
	if dir == "" {
		return nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("server/engine: hy2 masquerade dir: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("server/engine: hy2 masquerade dir %q is not a directory", dir)
	}
	indexPath := filepath.Join(dir, "index.html")
	idxInfo, err := os.Stat(indexPath)
	if err != nil {
		return fmt.Errorf("server/engine: hy2 masquerade dir requires index.html: %w", err)
	}
	if idxInfo.IsDir() {
		return fmt.Errorf("server/engine: hy2 masquerade %q must be a file", indexPath)
	}
	return nil
}

func (a *Adapter) buildHy2InboundSpec(in node.Inbound, listenAddr, certPEM, keyPEM, obfsType, obfsPass string, users []meshbox.User) (meshbox.InboundSpec, error) {
	if err := validateHy2Masquerade(a.opts.Hy2MasqueradeEnabled, a.opts.Hy2MasqueradeDir); err != nil {
		return nil, err
	}
	if a.opts.Hy2MasqueradeEnabled && a.opts.Hy2MasqueradeDir != "" {
		return buildHy2FileInboundSpec(in.Tag, listenAddr, in.ListenPort, certPEM, keyPEM, obfsType, obfsPass, users, a.opts.Hy2MasqueradeDir)
	}
	spec := meshbox.Hysteria2Inbound{
		Tag:        in.Tag,
		ListenAddr: listenAddr,
		ListenPort: in.ListenPort,
		Users:      users,
		TLS: meshbox.TLSServerConfig{
			Certificate: splitPEMLines(certPEM),
			Key:         splitPEMLines(keyPEM),
		},
		ObfsType:              obfsType,
		ObfsPassword:          obfsPass,
		IgnoreClientBandwidth: true,
	}
	if a.opts.Hy2MasqueradeEnabled {
		spec.MasqueradeString = DefaultHy2MasqueradeHTML
	}
	return spec, nil
}

func buildHy2FileInboundSpec(tag, listenAddr string, listenPort uint16, certPEM, keyPEM, obfsType, obfsPass string, users []meshbox.User, dir string) (meshbox.RawInboundSpec, error) {
	if tag == "" {
		return meshbox.RawInboundSpec{}, errors.New("server/engine: hysteria2 inbound requires a tag")
	}
	if listenPort == 0 {
		pc, err := net.ListenPacket("udp", net.JoinHostPort(listenAddr, "0"))
		if err != nil {
			return meshbox.RawInboundSpec{}, fmt.Errorf("server/engine: pick hysteria2 udp port: %w", err)
		}
		listenPort = uint16(pc.LocalAddr().(*net.UDPAddr).Port) //nolint:gosec // port from net.UDPAddr
		_ = pc.Close()
	}
	seen := make(map[string]struct{}, len(users))
	userJSON := make([]map[string]any, 0, len(users))
	for _, u := range users {
		if u.Key == "" {
			return meshbox.RawInboundSpec{}, errors.New("server/engine: hysteria2 user requires Key")
		}
		if u.Password == "" {
			return meshbox.RawInboundSpec{}, fmt.Errorf("server/engine: hysteria2 user %q requires Password", u.Key)
		}
		if _, dup := seen[u.Key]; dup {
			return meshbox.RawInboundSpec{}, fmt.Errorf("server/engine: duplicate user key %q", u.Key)
		}
		seen[u.Key] = struct{}{}
		userJSON = append(userJSON, map[string]any{"name": u.Key, "password": u.Password})
	}
	cfg := map[string]any{
		"type":                    "hysteria2",
		"tag":                     tag,
		"listen":                  listenAddr,
		"listen_port":             listenPort,
		"users":                   userJSON,
		"ignore_client_bandwidth": true,
		"tls": map[string]any{
			"enabled":     true,
			"certificate": splitPEMLines(certPEM),
			"key":         splitPEMLines(keyPEM),
		},
		"masquerade": map[string]any{
			"type":      "file",
			"directory": dir,
		},
	}
	if obfsType != "" {
		cfg["obfs"] = map[string]any{"type": obfsType, "password": obfsPass}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return meshbox.RawInboundSpec{}, err
	}
	return meshbox.RawInboundSpec{
		Tag:  tag,
		Type: "hysteria2",
		Raw:  raw,
	}, nil
}

func splitPEMLines(pemStr string) []string {
	s := strings.TrimSpace(pemStr)
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// meshboxUserKey assigns a unique per-credential key inside meshbox while
// encoding no secret material and preserving the uid_N:d prefix before '#'.
func meshboxUserKey(userKey string, c node.Credential) string {
	h := sha256.New()
	h.Write([]byte(c.UUID))
	h.Write([]byte{0})
	h.Write([]byte(c.Password))
	h.Write([]byte{0})
	h.Write([]byte(c.AWGPublicKey))
	h.Write([]byte{0})
	h.Write([]byte(c.AWGPresharedKey))
	for _, p := range c.AllowedAddrs {
		h.Write([]byte{1})
		h.Write([]byte(p.String()))
	}
	sum := h.Sum(nil)
	return userKey + "#" + hex.EncodeToString(sum[:8])
}

func listenerConfigEqual(a, b node.Inbound) bool {
	if a.Tag != b.Tag || a.Transport != b.Transport || a.ListenAddr != b.ListenAddr ||
		a.ListenPort != b.ListenPort || a.Outbound != b.Outbound {
		return false
	}
	return paramsEqual(a.Params, b.Params)
}

func paramsEqual(a, b node.TransportParams) bool {
	if (a.Reality == nil) != (b.Reality == nil) ||
		(a.XHTTP == nil) != (b.XHTTP == nil) ||
		(a.Hysteria2 == nil) != (b.Hysteria2 == nil) ||
		(a.AWG == nil) != (b.AWG == nil) {
		return false
	}
	if a.Reality != nil {
		if a.Reality.Dest != b.Reality.Dest ||
			a.Reality.PrivateKey != b.Reality.PrivateKey ||
			!slices.Equal(a.Reality.ServerNames, b.Reality.ServerNames) ||
			!slices.Equal(a.Reality.ShortIDs, b.Reality.ShortIDs) {
			return false
		}
	}
	if a.XHTTP != nil && *a.XHTTP != *b.XHTTP {
		return false
	}
	if a.Hysteria2 != nil && *a.Hysteria2 != *b.Hysteria2 {
		return false
	}
	if a.AWG != nil && *a.AWG != *b.AWG {
		return false
	}
	return true
}

func overlayListenerEqual(prev node.Overlay, built *meshbox.AWGInbound) bool {
	if prev.Interface != built.Name || prev.ListenPort != built.ListenPort || uint32(prev.MTU) != built.MTU {
		return false
	}
	// Check obfs and addresses match; simplify by comparing fields.
	var prevAddrs []netip.Prefix
	if prev.Addr4.IsValid() {
		prevAddrs = append(prevAddrs, prev.Addr4)
	}
	if prev.Addr6.IsValid() {
		prevAddrs = append(prevAddrs, prev.Addr6)
	}
	if !slices.Equal(prevAddrs, built.Addresses) {
		return false
	}
	prevObfs := toMeshboxAWGObfs(prev.Obfs)
	if (prevObfs == nil) != (built.AWG == nil) {
		return false
	}
	if prevObfs != nil && *prevObfs != *built.AWG {
		return false
	}
	return true
}

func equalDesired(a, b node.DesiredNode) bool {
	if a.NodeID != b.NodeID || a.Generation != b.Generation || a.BundleDigest != b.BundleDigest {
		return false
	}
	if len(a.Inbounds) != len(b.Inbounds) {
		return false
	}
	for i := range a.Inbounds {
		if !inboundEqual(a.Inbounds[i], b.Inbounds[i]) {
			return false
		}
	}
	if !overlayEqual(a.Overlay, b.Overlay) {
		return false
	}
	if !slices.Equal(a.Outbounds, b.Outbounds) {
		return false
	}
	if !reflect.DeepEqual(a.ExtOutbounds, b.ExtOutbounds) {
		return false
	}
	return probeSinkEqual(a.ProbeSink, b.ProbeSink)
}

func inboundEqual(a, b node.Inbound) bool {
	if !listenerConfigEqual(a, b) || len(a.Users) != len(b.Users) {
		return false
	}
	for i := range a.Users {
		if a.Users[i].Key != b.Users[i].Key || len(a.Users[i].Creds) != len(b.Users[i].Creds) {
			return false
		}
		for j := range a.Users[i].Creds {
			if !a.Users[i].Creds[j].Equal(b.Users[i].Creds[j]) {
				return false
			}
		}
	}
	return true
}

func overlayEqual(a, b *node.Overlay) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	if a.Interface != b.Interface || a.ListenPort != b.ListenPort || a.PrivateKey != b.PrivateKey ||
		a.Addr4 != b.Addr4 || a.Addr6 != b.Addr6 || a.MTU != b.MTU || a.Obfs != b.Obfs ||
		a.Gateway != b.Gateway || len(a.Peers) != len(b.Peers) || !slices.Equal(a.Routes, b.Routes) {
		return false
	}
	for i := range a.Peers {
		pa, pb := a.Peers[i], b.Peers[i]
		if pa.NodeID != pb.NodeID || pa.PublicKey != pb.PublicKey || pa.Endpoint != pb.Endpoint ||
			pa.KeepaliveSec != pb.KeepaliveSec || !slices.Equal(pa.AllowedAddrs, pb.AllowedAddrs) {
			return false
		}
	}
	return true
}

func probeSinkEqual(a, b node.ProbeSink) bool {
	return a.Enabled == b.Enabled && a.Port == b.Port &&
		slices.Equal(a.Addrs, b.Addrs) && slices.Equal(a.Paths, b.Paths)
}
