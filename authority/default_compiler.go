package authority

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
)

// DefaultCompiler is a minimal Compiler implementation built over core/bundle,
// core/creds, and core/oplog for integration and standalone authority operation
// until core/compile is wired in.
type DefaultCompiler struct {
	Rand io.Reader
}

// CompileBundle builds an unsigned NetworkBundle for a node or device audience.
func (c *DefaultCompiler) CompileBundle(_ context.Context, req BundleRequest) (*bundle.NetworkBundle, error) {
	if c.Rand == nil {
		return nil, errors.New("authority: nil random reader on DefaultCompiler")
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

	var nodeKeys []bundle.NodeKeyBox
	if req.Secrets.HasCredSecret && len(boxPubRaw) == crypto.BoxKeySize {
		if req.Secrets.PrevCredSecret != nil && req.Secrets.SecretGen >= 1 {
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

	var nodeSlots *bundle.NodeSlots
	if req.Secrets.HasPseudoSecret {
		slots, err := buildNodeSlots(nodeID, req.OplogState, req.Secrets)
		if err != nil {
			return nil, err
		}
		nodeSlots = slots
	}

	// Filter ops for node slice: never include EntityUser or EntityDevice ops (carry user_id).
	var nodeOps [][]byte
	for _, raw := range req.RawOps {
		op, err := oplog.Decode(raw)
		if err != nil {
			continue
		}
		if op.Body.Entity.Type == oplog.EntityUser || op.Body.Entity.Type == oplog.EntityDevice {
			continue
		}
		if op.Body.Entity.Type == oplog.EntityAwgLease {
			if leaseNode, has := op.Body.Fields[oplog.AwgLeaseNode]; has {
				var ln []byte
				if cbor.Unmarshal(leaseNode, &ln) == nil && !bytes.Equal(ln, nodeID) {
					continue
				}
			}
		}
		nodeOps = append(nodeOps, raw)
	}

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
	}, nil
}

func buildNodeSlots(nodeID []byte, st *oplog.State, sec SecretsSnapshot) (*bundle.NodeSlots, error) {
	type userInfo struct {
		active    bool
		credGen   uint64
		credGrace uint64
	}
	users := make(map[string]userInfo)
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityUser {
			continue
		}
		var status uint64 = 1
		if raw, ok := fields[oplog.UserStatus]; ok {
			_ = cbor.Unmarshal(raw, &status)
		}
		var cg, cgrace uint64
		if raw, ok := fields[oplog.UserCredGen]; ok {
			_ = cbor.Unmarshal(raw, &cg)
		}
		if raw, ok := fields[oplog.UserCredGrace]; ok {
			_ = cbor.Unmarshal(raw, &cgrace)
		}
		users[ek.ID] = userInfo{active: status == 1, credGen: cg, credGrace: cgrace}
	}

	var slots []bundle.NodeSlot
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityDevice {
			continue
		}
		var userID []byte
		if raw, ok := fields[oplog.DeviceUser]; ok {
			_ = cbor.Unmarshal(raw, &userID)
		}
		if len(userID) != creds.UserIDSize {
			continue
		}
		u, ok := users[string(userID)]
		if !ok || !u.active {
			continue
		}
		var slot, slotGen, slotGrace uint64
		if raw, ok := fields[oplog.DeviceSlot]; ok {
			_ = cbor.Unmarshal(raw, &slot)
		}
		if raw, ok := fields[oplog.DeviceSlotGen]; ok {
			_ = cbor.Unmarshal(raw, &slotGen)
		}
		if raw, ok := fields[oplog.DeviceSlotGrace]; ok {
			_ = cbor.Unmarshal(raw, &slotGrace)
		}
		uid, err := creds.UID(sec.PseudoSecret[:], nodeID, userID)
		if err != nil {
			return nil, err
		}
		ns := bundle.NodeSlot{
			UID:       uid,
			Slot:      slot,
			CredGen:   u.credGen,
			CGrace:    u.credGrace,
			SlotGen:   slotGen,
			CdGrace:   slotGrace,
		}
		// Attach any matching AwgLease from state.
		for _, sg := range awgLeaseGens(slotGen, slotGrace) {
			lid := oplog.AwgLeaseID(nodeID, uid, slot, sg)
			if lf, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityAwgLease, ID: string(lid[:])}]; ok {
				var ipv4 []byte
				if raw, has := lf[oplog.AwgLeaseIPv4]; has {
					_ = cbor.Unmarshal(raw, &ipv4)
				}
				if len(ipv4) == 4 {
					ns.AWG = append(ns.AWG, bundle.NodeAwgPeer{
						SlotGen: sg,
						IPv4:    ipv4,
					})
				}
			}
		}
		slots = append(slots, ns)
	}
	slices.SortFunc(slots, func(a, b bundle.NodeSlot) int {
		if c := bytes.Compare(a.UID, b.UID); c != 0 {
			return c
		}
		if a.Slot < b.Slot {
			return -1
		}
		if a.Slot > b.Slot {
			return 1
		}
		return 0
	})
	return &bundle.NodeSlots{
		SecretGen:  sec.SecretGen,
		GRotatedAt: sec.GRotatedAtUnix,
		GGrace:     sec.GGraceSec,
		Slots:      slots,
	}, nil
}

func awgLeaseGens(cur, grace uint64) []uint64 {
	if cur >= 1 && grace > 0 {
		return []uint64{cur - 1, cur}
	}
	return []uint64{cur}
}

func (c *DefaultCompiler) compileDeviceBundle(req BundleRequest) (*bundle.NetworkBundle, error) {
	devID := req.Audience.ID
	ek := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(devID)}
	fields, ok := req.OplogState.Entities[ek]
	if !ok {
		return nil, errors.New("authority: device not found in state")
	}
	var boxPubRaw, userID []byte
	if raw, has := fields[oplog.DeviceBoxKey]; has {
		_ = cbor.Unmarshal(raw, &boxPubRaw)
	}
	if raw, has := fields[oplog.DeviceUser]; has {
		_ = cbor.Unmarshal(raw, &userID)
	}
	if len(boxPubRaw) != crypto.BoxKeySize {
		return nil, errors.New("authority: device missing valid box_key")
	}
	var boxPK crypto.BoxPublicKey
	copy(boxPK[:], boxPubRaw)

	model := buildModelFromState(req.OplogState)
	view, err := bundle.Project(model, bundle.VariantLogical, devID, []byte("default"))
	if err != nil {
		return nil, err
	}

	dc := &bundle.DeviceCreds{
		Version:  1,
		DeviceID: bytes.Clone(devID),
		Creds:    []bundle.NodeCred{},
	}
	if req.Secrets.HasSubSecret && len(userID) == creds.UserIDSize {
		tokRaw, _, err := deriveBundleToken(req.Secrets.SubSecret[:], userID, devID)
		if err != nil {
			return nil, err
		}
		dc.BundleToken = tokRaw
	}
	sealed, err := bundle.SealDeviceCreds(c.Rand, boxPK, req.NetworkID[:], req.Seq, dc)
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
		View:        view,
		DeviceCreds: sealed,
	}, nil
}

func buildModelFromState(st *oplog.State) *bundle.Model {
	m := &bundle.Model{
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
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityNode {
			continue
		}
		var overlay []byte
		if raw, ok := fields[oplog.NodeOverlay]; ok {
			_ = cbor.Unmarshal(raw, &overlay)
		}
		if len(overlay) != 4 && len(overlay) != 16 {
			overlay = []byte{10, 250, 0, 1}
		}
		mn := bundle.ModelNode{
			Ref:     []byte(ek.ID),
			Overlay: overlay,
		}
		if raw, ok := fields[oplog.NodeRegion]; ok {
			_ = cbor.Unmarshal(raw, &mn.Region)
		}
		m.Nodes = append(m.Nodes, mn)
	}
	return m
}

// CompileSubscription renders a third-party client subscription payload.
func (c *DefaultCompiler) CompileSubscription(_ context.Context, req SubscriptionRequest) ([]byte, string, error) {
	format := req.Format
	if format == "" {
		format = "links"
	}
	switch format {
	case "links":
		lines := []string{}
		for ek := range req.OplogState.Entities {
			if ek.Type == oplog.EntityNode {
				lines = append(lines, fmt.Sprintf("# node %x", []byte(ek.ID)[:4]))
			}
		}
		slices.Sort(lines)
		payload := base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
		return []byte(payload), "text/plain; charset=utf-8", nil
	case "xray":
		b, err := json.Marshal(map[string]any{"inbounds": []any{}, "outbounds": []any{}})
		return b, "application/json; charset=utf-8", err
	case "singbox":
		b, err := json.Marshal(map[string]any{"inbounds": []any{}, "outbounds": []any{}})
		return b, "application/json; charset=utf-8", err
	case "clash":
		return []byte("proxies: []\n"), "text/yaml; charset=utf-8", nil
	case "awg":
		return []byte("[Interface]\n"), "text/plain; charset=utf-8", nil
	default:
		return nil, "", fmt.Errorf("%w: %q", ErrBadFormat, format)
	}
}
