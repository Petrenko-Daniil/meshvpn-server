package authority

import (
	"bytes"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// filterFixtureOp signs one put op of the given entity type with fields and
// returns its wire encoding. The op is decoded back by the test so that a
// fixture the decoder rejects fails loudly instead of being silently dropped.
func filterFixtureOp(t *testing.T, key crypto.PrivateKey, seq uint64, typ uint8, id []byte, fields map[uint64]any) []byte {
	t.Helper()
	pub := key.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	o := &oplog.Op{
		Version: 1, Network: make([]byte, 32), Author: oplog.SignerID{Key: kid[:], Incarnation: 1},
		Seq: seq, PrevByAuthor: make([]byte, 32), TrustHead: make([]byte, 32),
		Time: hlc.New(1_700_000_000_000, 0).Uint64(),
		Body: oplog.OpBody{Entity: oplog.EntityRef{Type: typ, ID: id}, Action: oplog.ActionPut},
	}
	o.Body.Fields = map[uint64]cbor.RawMessage{}
	for k, v := range fields {
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		o.Body.Fields[k] = b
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

	cases := []struct {
		name string
		typ  uint8
		id   []byte
		// fields may be nil; fixtures are built with the minimal fields the
		// decoder needs, since filterNodeOps only inspects the entity type
		// and, for AwgLease, the lease node.
		fields map[uint64]any
		keep   bool
	}{
		{"user", oplog.EntityUser, id16, map[uint64]any{oplog.UserDisplayName: "x", oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(1)}, false},
		{"device", oplog.EntityDevice, id16, map[uint64]any{oplog.DeviceUser: id16}, false},
		{"awg lease of this node", oplog.EntityAwgLease, id32, map[uint64]any{oplog.AwgLeaseNode: nodeID}, true},
		{"awg lease of other node", oplog.EntityAwgLease, id32, map[uint64]any{oplog.AwgLeaseNode: otherNode}, false},
		{"resource", oplog.EntityResource, id16, map[uint64]any{oplog.ResourceOwnerUser: id16}, false},
		{"seat lease", oplog.EntitySeatLease, id32, map[uint64]any{oplog.SeatHolderID: id16}, false},
		{"resource policy", oplog.EntityResourcePolicy, id16, map[uint64]any{oplog.PolicyLabel: "p"}, false},
		{"quota pool", oplog.EntityQuotaPool, id16, map[uint64]any{oplog.PoolLabel: "q"}, false},
		{"group", oplog.EntityGroup, id16, map[uint64]any{oplog.GroupName: "g"}, false},
	}

	var raws [][]byte
	var want []bool
	for i, tc := range cases {
		raws = append(raws, filterFixtureOp(t, key, uint64(i+2), tc.typ, tc.id, tc.fields))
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

func countTrue(bs []bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}
