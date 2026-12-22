package authority

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	gosync "sync"
	"sync/atomic"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// DefaultCompiler compiles NetworkBundles and third-party subscriptions using
// core/compile and core/bundle from materialized authority state.
type DefaultCompiler struct {
	Rand io.Reader
	// Overlay supplies the entry→exit chains issued as two-hop candidate
	// paths in device views (compile.ChainPaths); nil issues none.
	Overlay *compile.Overlay
	// ProbeSink is the network's probe-sink convention issued in
	// ClientView.ProbeSink (spec/bundle §4.2.1); nil issues none, and
	// clients then have no probe target.
	ProbeSink *bundle.ProbeSink
	// Snapshots supplies the opened resource snapshots for gateway
	// delivery of external seats (ADR-0032 §6); nil delivers none.
	Snapshots SnapshotSource

	buildMu  gosync.Mutex
	cachedBC atomic.Pointer[cachedBundleCompiler]
}

type bundleCompilerKey struct {
	state           *compile.State
	secretGen       uint64
	gRotatedAtUnix  uint64
	gGraceSec       uint64
	hasCredSecret   bool
	credSecret      [32]byte
	prevCredActive  bool
	prevCredSecret  [32]byte
	hasPseudoSecret bool
	pseudoSecret    [32]byte
}

type cachedBundleCompiler struct {
	key          bundleCompilerKey
	chains       []compile.Chain // cloned snapshot of Overlay.Chains (only field read by compile.ChainPaths)
	probeSink    *bundle.ProbeSink
	hasTimerPlan bool
	nowUnixSec   int64
	mu           gosync.Mutex // compile.BundleCompiler lazily mutates nodeKeys/awgBooks
	bc           *compile.BundleCompiler
}

func (e *cachedBundleCompiler) matches(key bundleCompilerKey, ov *compile.Overlay, sink *bundle.ProbeSink, nowUnixSec int64) bool {
	return e != nil &&
		e.key == key &&
		overlayChainsEqual(e.chains, ov) &&
		probeSinkEqual(e.probeSink, sink) &&
		(!e.hasTimerPlan || e.nowUnixSec == nowUnixSec)
}

func (e *cachedBundleCompiler) compile(devID []byte) (*bundle.ClientView, *bundle.DeviceCreds, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bc.Compile(devID)
}

func cloneOverlayChains(ov *compile.Overlay) []compile.Chain {
	if ov == nil || len(ov.Chains) == 0 {
		return nil
	}
	out := make([]compile.Chain, len(ov.Chains))
	for i, ch := range ov.Chains {
		out[i] = compile.Chain{
			Entry: bytes.Clone(ch.Entry),
			Exit:  bytes.Clone(ch.Exit),
		}
	}
	return out
}

func overlayChainsEqual(cloned []compile.Chain, ov *compile.Overlay) bool {
	if ov == nil {
		return len(cloned) == 0
	}
	if len(cloned) != len(ov.Chains) {
		return false
	}
	for i, ch := range ov.Chains {
		if !bytes.Equal(cloned[i].Entry, ch.Entry) || !bytes.Equal(cloned[i].Exit, ch.Exit) {
			return false
		}
	}
	return true
}

func probeSinkEqual(a, b *bundle.ProbeSink) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Port == b.Port && bytes.Equal(a.Address, b.Address) && slices.Equal(a.Paths, b.Paths)
}

func hasTimerPlan(st *compile.State) bool {
	for i := range st.Users {
		if st.Users[i].Interval > 0 {
			return true
		}
	}
	return false
}

func (c *DefaultCompiler) bundleCompiler(st *compile.State, sec SecretsSnapshot, nowMs, nowUnixSec int64) (*cachedBundleCompiler, error) {
	prevCredActive := sec.HasCredSecret && isPrevCredSecretActive(sec, nowMs)
	var prevCred [32]byte
	if prevCredActive {
		prevCred = *sec.PrevCredSecret
		sec.PrevCredSecret = &prevCred
	}
	key := bundleCompilerKey{
		state:           st,
		secretGen:       sec.SecretGen,
		gRotatedAtUnix:  sec.GRotatedAtUnix,
		gGraceSec:       sec.GGraceSec,
		hasCredSecret:   sec.HasCredSecret,
		credSecret:      sec.CredSecret,
		prevCredActive:  prevCredActive,
		prevCredSecret:  prevCred,
		hasPseudoSecret: sec.HasPseudoSecret,
		pseudoSecret:    sec.PseudoSecret,
	}
	if entry := c.cachedBC.Load(); entry.matches(key, c.Overlay, c.ProbeSink, nowUnixSec) {
		return entry, nil
	}
	c.buildMu.Lock()
	defer c.buildMu.Unlock()
	if entry := c.cachedBC.Load(); entry.matches(key, c.Overlay, c.ProbeSink, nowUnixSec) {
		return entry, nil
	}
	chains := cloneOverlayChains(c.Overlay)
	vin, err := c.viewInput(st, bundle.VariantLogical)
	if err != nil {
		return nil, err
	}
	bc, err := compile.NewBundleCompiler(st, issuerSecretsFromSnapshot(sec, nowMs), vin, nowUnixSec)
	if err != nil {
		return nil, fmt.Errorf("authority: new bundle compiler: %w", err)
	}
	entry := &cachedBundleCompiler{
		key:          key,
		chains:       chains,
		probeSink:    vin.ProbeSink,
		hasTimerPlan: hasTimerPlan(st),
		nowUnixSec:   nowUnixSec,
		bc:           bc,
	}
	c.cachedBC.Store(entry)
	return entry, nil
}

// viewInput is defaultViewInput plus the chain paths of st and the probe
// sink.
func (c *DefaultCompiler) viewInput(st *compile.State, variant bundle.Variant) (compile.ViewInput, error) {
	in := defaultViewInput(variant)
	if c.ProbeSink != nil {
		ps := *c.ProbeSink
		ps.Address = bytes.Clone(ps.Address)
		ps.Paths = slices.Clone(ps.Paths)
		in.ProbeSink = &ps
	}
	paths, err := compile.ChainPaths(st, c.Overlay)
	if err != nil {
		return in, fmt.Errorf("authority: chain paths: %w", err)
	}
	in.Paths = paths
	return in, nil
}

// CompileBundle builds an unsigned NetworkBundle for a node or device audience.
func (c *DefaultCompiler) CompileBundle(_ context.Context, req BundleRequest) (*bundle.NetworkBundle, error) {
	if c.Rand == nil {
		return nil, errors.New("authority: nil random reader on DefaultCompiler")
	}
	if req.OplogState == nil {
		return nil, errors.New("authority: nil oplog state")
	}
	switch req.Audience.Kind {
	case bundle.AudienceNode:
		return c.compileNodeBundle(req)
	case bundle.AudienceDevice:
		return c.compileDeviceBundle(req)
	default:
		return nil, fmt.Errorf("authority: unknown audience kind %d", req.Audience.Kind)
	}
}

func (c *DefaultCompiler) compileNodeBundle(req BundleRequest) (*bundle.NetworkBundle, error) {
	if len(req.Audience.ID) != 32 {
		return nil, errors.New("authority: node_id must be 32 bytes")
	}
	nodeID := req.Audience.ID
	ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeID)}
	fields, ok := req.OplogState.Entities[ek]
	if !ok {
		return nil, errors.New("authority: target node not found in state")
	}
	var boxPubRaw []byte
	if raw, has := fields[oplog.NodeBoxKey]; has {
		if err := cbor.Unmarshal(raw, &boxPubRaw); err != nil {
			return nil, fmt.Errorf("authority: decode node box_key: %w", err)
		}
	}
	var boxPK crypto.BoxPublicKey
	if len(boxPubRaw) == crypto.BoxKeySize {
		copy(boxPK[:], boxPubRaw)
	}

	nowMs := hlc.FromUint64(req.NowHLC).Physical()
	var nodeKeys []bundle.NodeKeyBox
	if req.Secrets.HasCredSecret && len(boxPubRaw) == crypto.BoxKeySize {
		if isPrevCredSecretActive(req.Secrets, nowMs) {
			rawPrev, err := creds.NodeKey(req.Secrets.PrevCredSecret[:], nodeID)
			if err != nil {
				return nil, err
			}
			var knPrev [bundle.NodeKeySize]byte
			copy(knPrev[:], rawPrev)
			nkPrev, err := bundle.SealNodeKey(c.Rand, boxPK, req.NetworkID[:], nodeID, req.Secrets.SecretGen-1, knPrev)
			clear(knPrev[:])
			if err != nil {
				return nil, err
			}
			nodeKeys = append(nodeKeys, nkPrev)
		}
		rawCur, err := creds.NodeKey(req.Secrets.CredSecret[:], nodeID)
		if err != nil {
			return nil, err
		}
		var kn [bundle.NodeKeySize]byte
		copy(kn[:], rawCur)
		nk, err := bundle.SealNodeKey(c.Rand, boxPK, req.NetworkID[:], nodeID, req.Secrets.SecretGen, kn)
		clear(kn[:])
		if err != nil {
			return nil, err
		}
		nodeKeys = append(nodeKeys, nk)
	}

	st, err := compiledStateOf(req.OplogState, req.CompiledState)
	if err != nil {
		return nil, err
	}

	var nodeSlots *bundle.NodeSlots
	if req.Secrets.HasPseudoSecret {
		nowUnixSec := nowMs / 1000
		slots, err := compile.NodeSlots(st, issuerSecretsFromSnapshot(req.Secrets, nowMs), nodeID, nowUnixSec)
		if err != nil {
			return nil, fmt.Errorf("authority: compile node slots: %w", err)
		}
		nodeSlots = slots
	}

	seats, err := c.gatewaySeats(req)
	if err != nil {
		return nil, fmt.Errorf("authority: gateway seats: %w", err)
	}
	var pk *crypto.BoxPublicKey
	if len(boxPubRaw) == crypto.BoxKeySize {
		pk = &boxPK
	}
	extCreds, err := c.nodeExtCreds(req, seats, st, nodeID, pk)
	if err != nil {
		return nil, err
	}

	nodeOps := filterNodeOps(nodeID, req.RawOps)

	return &bundle.NetworkBundle{
		Version:   1,
		NetworkID: bytes.Clone(req.NetworkID[:]),
		Audience:  bundle.Audience{Kind: bundle.AudienceNode, ID: bytes.Clone(nodeID)},
		Seq:       req.Seq,
		Created:   req.NowHLC,
		NotAfter:  req.NotAfter,
		Chain:     req.Chain,
		ChainHead: bytes.Clone(req.ChainHead[:]),
		Ops:       nodeOps,
		NodeKeys:  nodeKeys,
		NodeSlots: nodeSlots,

		NodeExtCreds: extCreds,
	}, nil
}

// filterNodeOps builds the op list sent to a node using a strict allowlist:
// only EntityNetwork, EntityNode, EntityTransportProfile, and EntityAwgLease
// ops belonging to nodeID are kept. All other entity types (including
// EntityUser, EntityDevice, resource-layer entities, and any future unknown
// entity types) are dropped so user identities can never leak into node
// bundles. Nodes learn users only via NodeSlots and ext creds via
// NodeExtCreds.
func filterNodeOps(nodeID []byte, rawOps [][]byte) [][]byte {
	type parsedOp struct {
		raw []byte
		op  *oplog.Op
	}
	ops := make([]parsedOp, 0, len(rawOps))
	ownLeases := make(map[string]bool)
	for _, raw := range rawOps {
		op, err := oplog.Decode(raw)
		if err != nil {
			continue
		}
		if op.Body.Entity.Type == oplog.EntityAwgLease && op.Body.Action == oplog.ActionPut {
			if leaseNode, has := op.Body.Fields[oplog.AwgLeaseNode]; has {
				var ln []byte
				if cbor.Unmarshal(leaseNode, &ln) == nil && bytes.Equal(ln, nodeID) {
					ownLeases[string(op.Body.Entity.ID)] = true
				}
			}
		}
		ops = append(ops, parsedOp{raw: raw, op: op})
	}
	var nodeOps [][]byte
	for _, p := range ops {
		switch p.op.Body.Entity.Type {
		case oplog.EntityNetwork, oplog.EntityNode, oplog.EntityTransportProfile:
			nodeOps = append(nodeOps, p.raw)
		case oplog.EntityAwgLease:
			if p.op.Body.Action == oplog.ActionTombstone {
				if ownLeases[string(p.op.Body.Entity.ID)] {
					nodeOps = append(nodeOps, p.raw)
				}
				continue
			}
			if leaseNode, has := p.op.Body.Fields[oplog.AwgLeaseNode]; has {
				var ln []byte
				if cbor.Unmarshal(leaseNode, &ln) == nil && bytes.Equal(ln, nodeID) {
					nodeOps = append(nodeOps, p.raw)
				}
			}
		}
	}
	return nodeOps
}

func (c *DefaultCompiler) compileDeviceBundle(req BundleRequest) (*bundle.NetworkBundle, error) {
	devID := req.Audience.ID
	ek := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(devID)}
	fields, ok := req.OplogState.Entities[ek]
	if !ok {
		return nil, errors.New("authority: device not found in state")
	}
	var boxPubRaw, userID []byte
	var manual bool
	if raw, has := fields[oplog.DeviceBoxKey]; has {
		_ = cbor.Unmarshal(raw, &boxPubRaw)
	}
	if raw, has := fields[oplog.DeviceUser]; has {
		_ = cbor.Unmarshal(raw, &userID)
	}
	if raw, has := fields[oplog.DeviceManual]; has {
		_ = cbor.Unmarshal(raw, &manual)
	}
	if manual {
		return nil, errors.New("authority: manual device cannot receive device bundle")
	}
	if len(boxPubRaw) != crypto.BoxKeySize {
		return nil, errors.New("authority: device missing valid box_key")
	}
	var boxPK crypto.BoxPublicKey
	copy(boxPK[:], boxPubRaw)

	st, err := compiledStateOf(req.OplogState, req.CompiledState)
	if err != nil {
		return nil, err
	}
	nowMs := hlc.FromUint64(req.NowHLC).Physical()
	nowUnixSec := nowMs / 1000
	seats, err := c.gatewaySeats(req)
	if err != nil {
		return nil, fmt.Errorf("authority: gateway seats: %w", err)
	}
	var view *bundle.ClientView
	var dc *bundle.DeviceCreds
	if len(seats) == 0 && req.CompiledState != nil {
		entry, bcErr := c.bundleCompiler(req.CompiledState, req.Secrets, nowMs, nowUnixSec)
		if bcErr != nil {
			return nil, bcErr
		}
		view, dc, err = entry.compile(devID)
	} else {
		var vin compile.ViewInput
		vin, err = c.viewInput(st, bundle.VariantLogical)
		if err != nil {
			return nil, err
		}
		vin.Gateway = seats
		view, dc, err = compile.DeviceBundle(st, issuerSecretsFromSnapshot(req.Secrets, nowMs), devID, vin, nowUnixSec)
	}
	if err != nil {
		return nil, fmt.Errorf("authority: compile device bundle: %w", err)
	}
	if req.Secrets.HasSubSecret && len(userID) == creds.UserIDSize {
		tokRaw, _, err := deriveBundleToken(req.Secrets.SubSecret[:], userID, devID)
		if err != nil {
			return nil, err
		}
		dc.BundleToken = tokRaw
	}
	sealedView, err := bundle.SealDeviceView(c.Rand, boxPK, req.NetworkID[:], req.Seq, view)
	if err != nil {
		return nil, err
	}
	sealedCreds, err := bundle.SealDeviceCreds(c.Rand, boxPK, req.NetworkID[:], req.Seq, dc)
	if err != nil {
		return nil, err
	}
	return &bundle.NetworkBundle{
		Version:     1,
		NetworkID:   bytes.Clone(req.NetworkID[:]),
		Audience:    bundle.Audience{Kind: bundle.AudienceDevice, ID: bytes.Clone(devID)},
		Seq:         req.Seq,
		Created:     req.NowHLC,
		NotAfter:    req.NotAfter,
		Chain:       req.Chain,
		ChainHead:   bytes.Clone(req.ChainHead[:]),
		SealedView:  sealedView,
		DeviceCreds: sealedCreds,
	}, nil
}

// CompileSubscription renders a third-party client subscription payload.
func (c *DefaultCompiler) CompileSubscription(_ context.Context, req SubscriptionRequest) ([]byte, string, error) {
	if req.OplogState == nil {
		return nil, "", errors.New("authority: nil oplog state")
	}
	format := req.Format
	if format == "" {
		format = "links"
	}
	switch format {
	case "links", "xray", "singbox", "clash", "awg":
	default:
		return nil, "", fmt.Errorf("%w: %q", ErrBadFormat, format)
	}

	st, err := compiledStateOf(req.OplogState, req.CompiledState)
	if err != nil {
		return nil, "", err
	}
	devID := req.DeviceID
	if len(devID) == 0 {
		devID, err = resolveSubDeviceID(st, req.UserID)
		if err != nil {
			return nil, "", err
		}
	}
	nowMs := hlc.FromUint64(req.NowHLC).Physical()
	nowUnixSec := nowMs / 1000
	var view *bundle.ClientView
	var dc *bundle.DeviceCreds
	if req.CompiledState != nil {
		entry, bcErr := c.bundleCompiler(req.CompiledState, req.Secrets, nowMs, nowUnixSec)
		if bcErr != nil {
			return nil, "", bcErr
		}
		view, dc, err = entry.compile(devID)
	} else {
		var vin compile.ViewInput
		vin, err = c.viewInput(st, bundle.VariantLogical)
		if err != nil {
			return nil, "", err
		}
		view, dc, err = compile.DeviceBundle(st, issuerSecretsFromSnapshot(req.Secrets, nowMs), devID, vin, nowUnixSec)
	}
	if err != nil {
		return nil, "", fmt.Errorf("authority: compile subscription bundle: %w", err)
	}
	if format == "xray" || format == "clash" {
		payload, err := compile.RenderSubscription(view, dc, format)
		if err != nil {
			return nil, "", fmt.Errorf("authority: render %s subscription: %w", format, err)
		}
		if format == "xray" {
			return payload, "application/json; charset=utf-8", nil
		}
		return payload, "text/yaml; charset=utf-8", nil
	}
	sub, err := compile.Subscribe(view, dc)
	if err != nil {
		return nil, "", fmt.Errorf("authority: compile subscription: %w", err)
	}

	switch format {
	case "links":
		var buf bytes.Buffer
		for i, l := range sub.Links {
			if i > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(l)
		}
		payload := base64.StdEncoding.EncodeToString(buf.Bytes())
		return []byte(payload), "text/plain; charset=utf-8", nil
	case "singbox":
		return sub.SingBox, "application/json; charset=utf-8", nil
	case "awg":
		if len(sub.AWG) == 0 {
			return nil, "", errors.New("authority: no awg entries in subscription")
		}
		return []byte(sub.AWG[0].Conf), "text/plain; charset=utf-8", nil
	default:
		return nil, "", fmt.Errorf("%w: %q", ErrBadFormat, format)
	}
}

func compiledStateOf(ost *oplog.State, cached *compile.State) (*compile.State, error) {
	if cached != nil {
		return cached, nil
	}
	st, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		return nil, fmt.Errorf("authority: compile state: %w", err)
	}
	return st, nil
}

func resolveSubDeviceID(st *compile.State, userID []byte) ([]byte, error) {
	if len(userID) == 0 {
		return nil, errors.New("authority: missing user_id for subscription")
	}
	type cand struct {
		slot uint64
		id   []byte
	}
	var cands []cand
	for _, d := range st.Devices {
		if bytes.Equal(d.User, userID) {
			cands = append(cands, cand{slot: d.Slot, id: d.ID})
		}
	}
	if len(cands) == 0 {
		return nil, errors.New("authority: user has no active devices for subscription")
	}
	slices.SortFunc(cands, func(a, b cand) int {
		return cmp.Or(cmp.Compare(a.slot, b.slot), bytes.Compare(a.id, b.id))
	})
	return cands[0].id, nil
}

func issuerSecretsFromSnapshot(sec SecretsSnapshot, nowMs int64) compile.IssuerSecrets {
	cs := make(map[uint64][]byte, 2)
	if sec.HasCredSecret {
		cs[sec.SecretGen] = bytes.Clone(sec.CredSecret[:])
		if isPrevCredSecretActive(sec, nowMs) {
			cs[sec.SecretGen-1] = bytes.Clone(sec.PrevCredSecret[:])
		}
	}
	var pseudo []byte
	if sec.HasPseudoSecret {
		pseudo = bytes.Clone(sec.PseudoSecret[:])
	}
	return compile.IssuerSecrets{
		PseudoSecret: pseudo,
		CredSecrets:  cs,
		SecretGen:    sec.SecretGen,
		GRotatedAt:   sec.GRotatedAtUnix,
		GGrace:       sec.GGraceSec,
	}
}

func defaultViewInput(variant bundle.Variant) compile.ViewInput {
	return compile.ViewInput{
		Variant: variant,
		Bucket:  []byte("default"),
		Tactics: bundle.Tactics{
			SoftExpiryMs: 72 * 3600 * 1000,
			Probe: bundle.ProbeBudget{
				HandshakesPerHour: 12,
				BytesPerHour:      10 << 20,
				ParallelTLSPerSNI: 2,
				StaggerMs:         250,
				NewTLSIntervalMs:  60_000,
			},
			Switching: bundle.Switching{
				UpgradeGainPPM: 150_000,
				UpgradeHoldMs:  300_000,
				MinPathLifeMs:  600_000,
				FreezeMs:       15_000,
				MaxHops:        3,
			},
		},
	}
}
