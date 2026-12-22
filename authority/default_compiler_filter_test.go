package authority

import (
	"bytes"
	"context"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// filterFixtureOp signs one op of the given entity type and action with fields
// and returns its wire encoding. The op is decoded back by the test so that a
// fixture the decoder rejects fails loudly instead of being silently dropped.
func filterFixtureOp(t *testing.T, key crypto.PrivateKey, seq uint64, typ uint8, action uint8, id []byte, fields map[uint64]any) []byte {
	t.Helper()
	pub := key.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	o := &oplog.Op{
		Version: 1, Network: make([]byte, 32), Author: oplog.SignerID{Key: kid[:], Incarnation: 1},
		Seq: seq, PrevByAuthor: make([]byte, 32), TrustHead: make([]byte, 32),
		Time: hlc.New(1_700_000_000_000, 0).Uint64(),
		Body: oplog.OpBody{Entity: oplog.EntityRef{Type: typ, ID: id}, Action: action},
	}
	if len(fields) > 0 {
		o.Body.Fields = map[uint64]cbor.RawMessage{}
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			o.Body.Fields[k] = b
		}
	}
	if err := o.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oplog.Decode(raw); err != nil {
		t.Fatalf("fixture for entity type %d does not decode: %v", typ, err)
	}
	return raw
}

func TestFilterNodeOps(t *testing.T) {
	key := makeKey(t, 7)
	nodeID := bytes.Repeat([]byte{0x11}, 32)
	otherNode := bytes.Repeat([]byte{0x22}, 32)
	id16 := bytes.Repeat([]byte{0x33}, 16)
	id32 := bytes.Repeat([]byte{0x44}, 32)
	otherLeaseID := bytes.Repeat([]byte{0x55}, 32)
	orphanLeaseID := bytes.Repeat([]byte{0x66}, 32)

	cases := []struct {
		name   string
		typ    uint8
		action uint8
		id     []byte
		// fields may be nil; fixtures are built with the minimal fields the
		// decoder needs, since filterNodeOps only inspects the entity type
		// and, for AwgLease, the lease node (or owning Put for tombstones).
		fields map[uint64]any
		keep   bool
	}{
		{"network", oplog.EntityNetwork, oplog.ActionPut, make([]byte, 32), map[uint64]any{oplog.NetworkName: "net"}, true},
		{"node", oplog.EntityNode, oplog.ActionPut, nodeID, map[uint64]any{oplog.NodeRoles: []string{"entry"}}, true},
		{"transport profile", oplog.EntityTransportProfile, oplog.ActionPut, id16, map[uint64]any{oplog.ProfileProtocol: "reality"}, true},
		{"user", oplog.EntityUser, oplog.ActionPut, id16, map[uint64]any{oplog.UserDisplayName: "x", oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(1)}, false},
		{"device", oplog.EntityDevice, oplog.ActionPut, id16, map[uint64]any{oplog.DeviceUser: id16}, false},
		{"awg lease of this node", oplog.EntityAwgLease, oplog.ActionPut, id32, map[uint64]any{oplog.AwgLeaseNode: nodeID}, true},
		{"awg lease tombstone of this node", oplog.EntityAwgLease, oplog.ActionTombstone, id32, nil, true},
		{"awg lease of other node", oplog.EntityAwgLease, oplog.ActionPut, otherLeaseID, map[uint64]any{oplog.AwgLeaseNode: otherNode}, false},
		{"awg lease tombstone of other node", oplog.EntityAwgLease, oplog.ActionTombstone, otherLeaseID, nil, false},
		{"awg lease without node", oplog.EntityAwgLease, oplog.ActionPut, orphanLeaseID, nil, false},
		{"resource", oplog.EntityResource, oplog.ActionPut, id16, map[uint64]any{oplog.ResourceOwnerUser: id16}, false},
		{"seat lease", oplog.EntitySeatLease, oplog.ActionPut, id32, map[uint64]any{oplog.SeatHolderID: id16}, false},
		{"resource policy", oplog.EntityResourcePolicy, oplog.ActionPut, id16, map[uint64]any{oplog.PolicyLabel: "p"}, false},
		{"quota pool", oplog.EntityQuotaPool, oplog.ActionPut, id16, map[uint64]any{oplog.PoolLabel: "q"}, false},
		{"group", oplog.EntityGroup, oplog.ActionPut, id16, map[uint64]any{oplog.GroupName: "g"}, false},
		{"unknown future entity", uint8(250), oplog.ActionPut, id16, map[uint64]any{1: id16}, false},
	}

	var raws [][]byte
	var want []bool
	for i, tc := range cases {
		raws = append(raws, filterFixtureOp(t, key, uint64(i+2), tc.typ, tc.action, tc.id, tc.fields))
		want = append(want, tc.keep)
	}

	got := filterNodeOps(nodeID, raws)

	kept := map[string]bool{}
	for _, raw := range got {
		kept[string(raw)] = true
	}
	for i, tc := range cases {
		if kept[string(raws[i])] != tc.keep {
			t.Errorf("%s (entity type %d): kept = %v, want %v", tc.name, tc.typ, kept[string(raws[i])], tc.keep)
		}
	}
	if len(got) != countTrue(want) {
		t.Errorf("filterNodeOps kept %d ops, want %d", len(got), countTrue(want))
	}
}

type stubSnapshots map[string]*extsub.ExternalSubSnapshot

func (s stubSnapshots) Snapshot(resourceID []byte) (*extsub.ExternalSubSnapshot, error) {
	return s[string(resourceID)], nil
}

func TestCompileNodeBundleNoUserIdentityLeak(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)

	// Use distinctive markers that cannot collide with random bytes or hashes.
	userID := []byte("USR_LEAK_MARKER!") // 16 bytes
	displayName := "Alice SecretDisplayName-42"
	deviceID := []byte("dev-leak-check")
	resID := []byte("RES_LEAK_MARKER!") // 16 bytes
	otherUserID := []byte("USR_OTHER_MARK!!")

	nowMs := int64(1_700_000_000_000)
	notAfterHLC := hlc.New(nowMs+3600_000, 0).Uint64()

	adminPub := tn.admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])

	// Build a chain where admin also has resource scopes so Resource and
	// SeatLease ops are actually accepted by oplog.Evaluator.
	root := makeKey(t, 1)
	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "leak-test", ChainThreshold: 100},
		Created: 1000,
	}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addAdmin := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key: mkDef(tn.admin, chain.RoleAdmin, 10,
			"awg:lease", "network:write", "nodes:revoke", "nodes:write",
			"res:lease", "res:policy", "res:write", "users:write"),
		Created: 1001,
	}
	_ = addAdmin.Sign(root)
	addAdminRaw, _ := addAdmin.Encode()
	head, _ := addAdmin.Hash()

	ch := chain.New()
	for _, aum := range [][]byte{genRaw, addAdminRaw} {
		if _, err := ch.Add(aum); err != nil {
			t.Fatal(err)
		}
	}

	var prev []byte
	var seq uint64
	rawOps := [][]byte{}
	set := oplog.NewSet()
	addOp := func(typ uint8, action uint8, id []byte, fields map[uint64]any, deps ...[]byte) []byte {
		seq++
		f := map[uint64]cbor.RawMessage{}
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			f[k] = b
		}
		o := &oplog.Op{
			Version: 1, Network: netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    head[:],
			Time:         hlc.New(nowMs+int64(seq), 0).Uint64(), //nolint:gosec // G115: small test seq
			Deps:         deps,
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: typ, ID: id},
				Action: action,
				Fields: f,
			},
		}
		if err := o.Sign(tn.admin); err != nil {
			t.Fatal(err)
		}
		raw, err := o.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := o.Hash()
		if err != nil {
			t.Fatal(err)
		}
		prev = h[:]
		if _, err := set.Add(raw); err != nil {
			t.Fatal(err)
		}
		rawOps = append(rawOps, raw)
		return h[:]
	}

	nodePub := tn.nodeSign.Public()
	addOp(oplog.EntityNetwork, oplog.ActionPut, netID[:], map[uint64]any{
		oplog.NetworkName: "leak-test",
	})
	addOp(oplog.EntityNode, oplog.ActionPut, tn.nodeID[:], map[uint64]any{
		oplog.NodeSignKey: nodePub[:],
		oplog.NodeBoxKey:  tn.nodeBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit", "gateway"},
		oplog.NodeOverlay: []byte{100, 64, 0, 1},
	})
	addOp(oplog.EntityTransportProfile, oplog.ActionPut, bytes.Repeat([]byte{0x0a}, 16), map[uint64]any{
		oplog.ProfileProtocol: "reality",
	})
	addOp(oplog.EntityUser, oplog.ActionPut, userID, map[uint64]any{
		oplog.UserDisplayName: displayName,
		oplog.UserStatus:      uint64(1),
		oplog.UserCredGen:     uint64(1),
	})
	addOp(oplog.EntityUser, oplog.ActionPut, otherUserID, map[uint64]any{
		oplog.UserDisplayName: "Bob OtherDisplayName-99",
		oplog.UserStatus:      uint64(1),
		oplog.UserCredGen:     uint64(1),
	})
	addOp(oplog.EntityDevice, oplog.ActionPut, deviceID, map[uint64]any{
		oplog.DeviceUser:    userID,
		oplog.DeviceBoxKey:  tn.deviceBoxPK[:],
		oplog.DeviceKind:    uint64(1),
		oplog.DeviceLabel:   displayName,
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	uid, err := creds.UID(tn.secrets.PseudoSecret[:], tn.nodeID[:], userID)
	if err != nil {
		t.Fatal(err)
	}
	leaseID := oplog.AwgLeaseID(tn.nodeID[:], uid, 0, 0)
	addOp(oplog.EntityAwgLease, oplog.ActionPut, leaseID[:], map[uint64]any{
		oplog.AwgLeaseNode:    tn.nodeID[:],
		oplog.AwgLeaseUID:     uid,
		oplog.AwgLeaseSlot:    uint64(0),
		oplog.AwgLeaseSlotGen: uint64(0),
		oplog.AwgLeaseIPv4:    []byte{100, 64, 1, 2},
	})
	resHash := addOp(oplog.EntityResource, oplog.ActionPut, resID, map[uint64]any{
		oplog.ResourceLabel:        "ext-res",
		oplog.ResourceProvider:     "prov",
		oplog.ResourceKind:         uint64(1),
		oplog.ResourceDelivery:     uint64(1),
		oplog.ResourceCapacityMode: uint64(1),
		oplog.ResourceCapacity:     uint64(2),
		oplog.ResourceOwnerUser:    userID,
		oplog.ResourceStatus:       uint64(1),
	})
	seatID := oplog.SeatLeaseID(resID, 0, 0)
	addOp(oplog.EntitySeatLease, oplog.ActionPut, seatID[:], map[uint64]any{
		oplog.SeatResource:    resID,
		oplog.SeatIdx:         uint64(0),
		oplog.SeatEpoch:       uint64(0),
		oplog.SeatHolderKind:  oplog.HolderNode,
		oplog.SeatHolderID:    tn.nodeID[:],
		oplog.SeatState:       oplog.SeatActive,
		oplog.SeatBeneficiary: userID,
	}, resHash)

	evalHLC := hlc.New(nowMs+1000, 0)
	ost := oplog.NewEvaluator(ch, set, evalHLC).State()

	snap := &extsub.ExternalSubSnapshot{
		Version:    1,
		ResourceID: resID,
		Health:     extsub.HealthActive,
		Endpoints: []extsub.ExternalEndpoint{{
			Ref:      bytes.Repeat([]byte{0x01}, 16),
			Protocol: "shadowsocks",
			Host:     "203.0.113.7",
			Port:     8388,
			Creds: map[string]extsub.Scalar{
				"method":   extsub.Text("2022-blake3-aes-128-gcm"),
				"password": extsub.Text("AAAAAAAAAAAAAAAAAAAAAA=="),
			},
		}},
	}
	compiler := &DefaultCompiler{
		Rand:      realRand{},
		Snapshots: stubSnapshots{string(resID): snap},
	}

	b, err := compiler.CompileBundle(context.Background(), BundleRequest{
		NetworkID:  netID,
		Audience:   bundle.Audience{Kind: bundle.AudienceNode, ID: tn.nodeID[:]},
		Seq:        1,
		NowHLC:     evalHLC.Uint64(),
		NotAfter:   notAfterHLC,
		Chain:      [][]byte{genRaw, addAdminRaw},
		ChainHead:  head,
		OplogState: ost,
		RawOps:     rawOps,
		Secrets:    tn.secrets,
	})
	if err != nil {
		t.Fatalf("CompileBundle: %v", err)
	}
	if len(b.Ops) == 0 {
		t.Fatal("node bundle Ops is empty")
	}
	if b.NodeSlots == nil {
		t.Fatal("node bundle NodeSlots is nil")
	}
	if len(b.NodeKeys) == 0 {
		t.Fatal("node bundle NodeKeys is empty")
	}
	if len(b.NodeExtCreds) == 0 {
		t.Fatal("node bundle NodeExtCreds is empty")
	}

	// Verify only allowlisted entity types appear in Ops.
	for i, raw := range b.Ops {
		op, err := oplog.Decode(raw)
		if err != nil {
			t.Fatalf("Ops[%d] decode: %v", i, err)
		}
		switch op.Body.Entity.Type {
		case oplog.EntityNetwork, oplog.EntityNode, oplog.EntityTransportProfile, oplog.EntityAwgLease:
		default:
			t.Fatalf("Ops[%d] has forbidden entity type %d", i, op.Body.Entity.Type)
		}
	}

	slotsRaw, err := cbor.Marshal(b.NodeSlots)
	if err != nil {
		t.Fatal(err)
	}
	keysRaw, err := cbor.Marshal(b.NodeKeys)
	if err != nil {
		t.Fatal(err)
	}
	extCredsRaw, err := cbor.Marshal(b.NodeExtCreds)
	if err != nil {
		t.Fatal(err)
	}
	fullRaw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}

	secrets := [][]byte{userID, otherUserID, []byte(displayName), []byte("Bob OtherDisplayName-99")}
	sections := map[string][]byte{
		"Ops":          bytes.Join(b.Ops, nil),
		"NodeSlots":    slotsRaw,
		"NodeKeys":     keysRaw,
		"NodeExtCreds": extCredsRaw,
		"FullBundle":   fullRaw,
	}
	for secName, data := range sections {
		for _, marker := range secrets {
			if bytes.Contains(data, marker) {
				t.Errorf("%s leaked marker %q", secName, marker)
			}
		}
	}
}

func countTrue(bs []bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}
