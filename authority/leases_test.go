package authority

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// maxRand is a Rand whose IntN always returns n-1 (the longest delay).
type maxRand struct{ realRand }

func (maxRand) IntN(n int) int { return n - 1 }

// adminOps signs admin ops continuing the admin's sequence in tn.
type adminOps struct {
	tn   *testNet
	seq  uint64
	prev []byte
}

func newAdminOps(t *testing.T, tn *testNet) *adminOps {
	last, err := oplog.Decode(tn.initialOps[len(tn.initialOps)-1])
	if err != nil {
		t.Fatal(err)
	}
	h, _ := last.Hash()
	return &adminOps{tn: tn, seq: last.Seq, prev: h[:]}
}

func (a *adminOps) op(t *testing.T, nowMs int64, typ uint8, id []byte, action uint8, fields map[uint64]any) []byte {
	t.Helper()
	pub := a.tn.admin.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	a.seq++
	o := &oplog.Op{
		Version: 1, Network: a.tn.netID[:], Author: oplog.SignerID{Key: kid[:], Incarnation: 1},
		Seq: a.seq, PrevByAuthor: a.prev, TrustHead: a.tn.head[:], Time: hlc.New(nowMs, 0).Uint64(),
		Body: oplog.OpBody{Entity: oplog.EntityRef{Type: typ, ID: id}, Action: action},
	}
	if action == oplog.ActionPut {
		o.Body.Fields = map[uint64]cbor.RawMessage{}
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			o.Body.Fields[k] = b
		}
	}
	if err := o.Sign(a.tn.admin); err != nil {
		t.Fatal(err)
	}
	raw, _ := o.Encode()
	h, _ := o.Hash()
	a.prev = h[:]
	return raw
}

func ingest(t *testing.T, netID chain.Hash, st sync.Store, raws ...[]byte) {
	t.Helper()
	for _, r := range raws {
		if _, err := st.IngestOp(netID, r); err != nil {
			t.Fatalf("IngestOp: %v", err)
		}
	}
}

// exchange copies every op of a to b and of b to a.
func exchange(t *testing.T, netID chain.Hash, a, b sync.Store) {
	t.Helper()
	for _, pair := range [][2]sync.Store{{a, b}, {b, a}} {
		for _, h := range pair[0].OpHashes() {
			copies, _ := pair[0].GetOps(h)
			ingest(t, netID, pair[1], copies...)
		}
	}
}

// awgPeers returns the AWG IPv4 of every slot of the node's NodeSlots
// computed from st, failing on duplicates.
func awgPeers(t *testing.T, s *Server, nodeID []byte) map[string]netip.Addr {
	t.Helper()
	ost, err := s.oplogState()
	if err != nil {
		t.Fatal(err)
	}
	cst, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		t.Fatal(err)
	}
	ns, err := compile.NodeSlots(cst, issuerSecretsFromSnapshot(s.secrets, s.cfg.Clock.Now()), nodeID, s.cfg.Clock.Now()/1000)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]netip.Addr{}
	seen := map[netip.Addr]bool{}
	for _, sl := range ns.Slots {
		for _, p := range sl.AWG {
			a, _ := netip.AddrFromSlice(p.IPv4)
			if seen[a] {
				t.Fatalf("address %v installed twice", a)
			}
			seen[a] = true
			out[string(sl.UID)+string(rune('0'+sl.Slot))] = a //nolint:gosec // G115: tiny test slots
		}
	}
	return out
}

func TestAuthorityLeaseAllocator(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	now := clk.Now()
	ad := newAdminOps(t, tn)
	user2 := bytes.Repeat([]byte{0x22}, 16)
	extra := [][]byte{
		ad.op(t, now, oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, map[uint64]any{oplog.ProfileProtocol: "awg"}),
		ad.op(t, now+1, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, map[uint64]any{
			oplog.NodeEndpoints: []any{map[uint64]any{1: []byte("e-awg"), 2: netip.MustParseAddr("192.0.2.10").AsSlice(),
				3: uint64(51820), 4: []byte("p-awg"), 5: []byte("default")}},
			oplog.NodeAWG: map[uint64]any{1: bytes.Repeat([]byte{0x33}, 32), 2: "10.77.0.0/16", 3: "fd6d:6573:6876::/64"},
		}),
		ad.op(t, now+2, oplog.EntityUser, user2, oplog.ActionPut, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)}),
		ad.op(t, now+3, oplog.EntityDevice, []byte("dev-2"), oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser: user2, oplog.DeviceBoxKey: bytes.Repeat([]byte{0x44}, 32), oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
		}),
	}
	st1, st2 := loadStore(t, tn, true), loadStore(t, tn, true)
	ingest(t, tn.netID, st1, extra...)
	ingest(t, tn.netID, st2, extra...)
	newSrv := func(st sync.Store, issuer int) *Server {
		cfg := ServerConfig{
			NetworkID: tn.netID, AuthorityID: tn.auth1ID, SignKey: tn.auth1Sign, IssuerKey: tn.issuer1,
			Store: st, Clock: clk, Rand: maxRand{}, Secrets: tn.secrets, LeaseInterval: -1,
		}
		if issuer == 2 {
			cfg.AuthorityID, cfg.SignKey, cfg.IssuerKey = tn.auth2ID, tn.auth2Sign, tn.issuer2
		}
		s, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s1, s2 := newSrv(st1, 1), newSrv(st2, 2)
	ctx := context.Background()
	run := func(s *Server, want LeaseReport) {
		t.Helper()
		got, err := s.AllocateLeasesOnce(ctx)
		if err != nil || got != want {
			t.Fatalf("AllocateLeasesOnce = %+v, %v; want %+v", got, err, want)
		}
	}

	// Both authorities allocate concurrently for the same two slots.
	run(s1, LeaseReport{Planned: 2, Submitted: 2})
	run(s1, LeaseReport{}) // idempotent
	run(s2, LeaseReport{Planned: 2, Submitted: 2})
	a1, a2 := awgPeers(t, s1, tn.nodeID[:]), awgPeers(t, s2, tn.nodeID[:])
	exchange(t, tn.netID, st1, st2)
	run(s1, LeaseReport{})
	run(s2, LeaseReport{})
	m1, m2 := awgPeers(t, s1, tn.nodeID[:]), awgPeers(t, s2, tn.nodeID[:])
	if len(m1) != 2 || len(a1) != 2 {
		t.Fatalf("AWG peers = %v (before merge %v), want 2", m1, a1)
	}
	for k, v := range m1 {
		if m2[k] != v || a1[k] != v || a2[k] != v {
			t.Fatalf("authorities disagree on %x: %v %v %v %v", k, v, m2[k], a1[k], a2[k])
		}
	}
	d1, _ := st1.OpsDigest()
	d2, _ := st2.OpsDigest()
	if d1 != d2 {
		t.Fatal("stores differ after exchange")
	}

	// A restarted authority re-plans from its store and writes nothing.
	run(newSrv(st1, 1), LeaseReport{})

	// Issuer 2 pins a new slot of user 2 onto dev-1's address without the
	// anchor (as a partitioned writer would). Authority 1 relocates the
	// loser after the random delay.
	pseudo := tn.secrets.PseudoSecret[:]
	uid1, _ := creds.UID(pseudo, tn.nodeID[:], tn.userID)
	uid2, _ := creds.UID(pseudo, tn.nodeID[:], user2)
	dev3 := ad.op(t, clk.Now(), oplog.EntityDevice, []byte("dev-3"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser: user2, oplog.DeviceBoxKey: bytes.Repeat([]byte{0x45}, 32), oplog.DeviceSlot: uint64(1), oplog.DeviceSlotGen: uint64(0),
	})
	ingest(t, tn.netID, st2, dev3)
	head, _ := st2.ChainHead()
	pub2 := tn.issuer2.Public()
	id := oplog.AwgLeaseID(tn.nodeID[:], uid2, 1, 0)
	bad := compile.LeaseAction{Kind: compile.LeaseGrant, ID: id[:], Node: tn.nodeID[:], UID: uid2, Slot: 1,
		IPv4: m1[string(uid1)+"0"]}
	if err := s2.submitLease(head, chain.KeyIDOf(chain.KeyTypeEd25519, pub2[:]), bad); err != nil {
		t.Fatal(err)
	}
	exchange(t, tn.netID, st1, st2)
	run(s1, LeaseReport{Planned: 1, Deferred: 1})
	run(s1, LeaseReport{Planned: 1, Deferred: 1}) // the delay is kept, not redrawn
	clk.offset.Add((DefaultLeaseRelocateMaxDelay + time.Second).Milliseconds())
	run(s1, LeaseReport{Planned: 1, Submitted: 1})
	run(s1, LeaseReport{})
	m1 = awgPeers(t, s1, tn.nodeID[:])
	if len(m1) != 3 || m1[string(uid2)+"1"] == bad.IPv4 {
		t.Fatalf("after relocation AWG peers = %v", m1)
	}

	// Revoking dev-1 releases its lease once it is LeaseReleaseAfter old.
	ingest(t, tn.netID, st1, ad.op(t, clk.Now(), oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, nil))
	run(s1, LeaseReport{})
	clk.offset.Add(DefaultLeaseReleaseAfter.Milliseconds())
	run(s1, LeaseReport{Planned: 1, Submitted: 1})
	run(s1, LeaseReport{})
	ost, _ := s1.oplogState()
	lid := oplog.AwgLeaseID(tn.nodeID[:], uid1, 0, 0)
	if _, ok := ost.Entities[oplog.EntityKey{Type: oplog.EntityAwgLease, ID: string(lid[:])}]; ok {
		t.Fatal("lease of the revoked device is still visible")
	}
}

// TestAuthorityLeaseAllocatorNeedsScope: an issuer key without awg:lease
// (or an authority without pseudo_secret) writes nothing.
func TestAuthorityLeaseAllocatorNeedsScope(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	ad := newAdminOps(t, tn)
	st := loadStore(t, tn, true)
	ingest(t, tn.netID, st,
		ad.op(t, clk.Now(), oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, map[uint64]any{oplog.ProfileProtocol: "awg"}),
		ad.op(t, clk.Now()+1, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, map[uint64]any{
			oplog.NodeEndpoints: []any{map[uint64]any{1: []byte("e-awg"), 2: netip.MustParseAddr("192.0.2.10").AsSlice(),
				3: uint64(51820), 4: []byte("p-awg"), 5: []byte("default")}},
			oplog.NodeAWG: map[uint64]any{1: bytes.Repeat([]byte{0x33}, 32), 2: "10.77.0.0/16"},
		}))
	noPseudo := tn.secrets
	noPseudo.HasPseudoSecret = false
	for _, c := range []ServerConfig{
		{IssuerKey: tn.admin, Secrets: tn.secrets}, // admin lacks awg:lease in this chain
		{IssuerKey: tn.issuer1, Secrets: noPseudo},
	} {
		c.NetworkID, c.AuthorityID, c.SignKey, c.Store, c.Clock, c.Rand, c.LeaseInterval =
			tn.netID, tn.auth1ID, tn.auth1Sign, st, clk, realRand{}, -1
		s, err := NewServer(c)
		if err != nil {
			t.Fatal(err)
		}
		if rep, err := s.AllocateLeasesOnce(context.Background()); err != nil || rep != (LeaseReport{}) {
			t.Fatalf("AllocateLeasesOnce = %+v, %v; want nothing", rep, err)
		}
	}
}
