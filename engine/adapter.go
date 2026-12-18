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

// meshboxBackend is the subset of *meshbox.Server used by Adapter.
// Abstracted for unit testing rollback and ErrApplyPartial.
type meshboxBackend interface {
	Start() error
	Close() error
	UpsertInbound(spec meshbox.InboundSpec) error
	RemoveInbound(tag string) error
	ReplaceUsers(tag string, users []meshbox.User) error
	ReplaceAWGPeers(tag string, peers []meshbox.AWGPeer) error
	Sessions() map[string][]meshbox.SessionInfo
	KillSessions(userKey string) int
}

var _ node.ServerEngine = (*Adapter)(nil)

// Adapter implements node.ServerEngine over an in-process *meshbox.Server.
type Adapter struct {
	srv      meshboxBackend
	resolver keys.KeyResolver
	opts     Options
	// newBackend creates and starts a box from a base config (rebuilds).
	newBackend func(raw json.RawMessage, udpGuard []netip.Prefix, trackers ...adapter.ConnectionTracker) (meshboxBackend, error)
	// usage counts the bytes of gateway seats across rebuilds (ext.go).
	usage seatUsage
	// planKey is the routing plan of the running box (boxPlan.key).
	planKey string

	mu         sync.Mutex
	closed     bool
	hasApplied bool
	lastGood   node.DesiredNode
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
	if a.hasApplied && equalDesired(a.lastGood, desired) {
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

	if plan.key() != a.planKey {
		// Routing changed: meshbox cannot change outbounds or route rules
		// live (meshbox issue #2), so the box is rebuilt and every session
		// ends.
		if err := a.rebuildLocked(plan, builtIn, builtOverlay); err != nil {
			if rbErr := a.rebuildLastGoodLocked(); rbErr != nil {
				return fmt.Errorf("%w: rebuild (%w); rollback (%w)", node.ErrApplyPartial, err, rbErr)
			}
			return err
		}
	} else {
		if err := a.applyPlanLocked(builtIn, builtOverlay); err != nil {
			if rbErr := a.rollbackLocked(); rbErr != nil {
				return fmt.Errorf("%w: apply (%w); rollback (%w)", node.ErrApplyPartial, err, rbErr)
			}
			return err
		}
		// Terminate sessions for credentials/slots/inbounds that left desired.
		a.killRemovedSessionsLocked(builtIn, desired.Overlay)
	}

	a.lastGood = desired.Clone()
	a.hasApplied = true
	a.extSkipped = plan.skipped
	a.rebuildActiveCredKeysLocked(builtIn)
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
// carries plan, then installs the overlay (first: the overlay outbounds
// resolve their detour on first use) and all inbounds.
func (a *Adapter) rebuildLocked(plan boxPlan, builtIn []builtInbound, builtOverlay *meshbox.AWGInbound) error {
	plan.seatPorts = map[string]uint16{}
	for _, s := range plan.Seats {
		p, err := pickLoopbackTCPPort()
		if err != nil {
			return fmt.Errorf("server/engine: seat port: %w", err)
		}
		plan.seatPorts[s.Inbound] = p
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
	a.activeCredKeys = make(map[string]map[string]map[string]node.Credential)
	trackers := []adapter.ConnectionTracker{&a.usage}
	if len(plan.ExtUDPGuard) > 0 {
		trackers = append(trackers, &udpGuard{blocked: plan.ExtUDPGuard, outTag: extDirectOutboundTag})
	}
	srv, err := a.newBackend(raw, plan.UDPGuard, trackers...)
	if err != nil {
		a.planKey = ""
		return fmt.Errorf("server/engine: rebuild meshbox: %w", err)
	}
	a.srv = srv
	a.planKey = plan.key()
	if plan.OverlayTag != "" {
		if err := a.removePlaceholderLocked(plan.OverlayTag); err != nil {
			return err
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
			if strings.HasPrefix(s.Inbound, overlayTagPrefix) {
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
