package authority

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type leaseAuditTimer struct {
	clk     *leaseAuditClock
	stopped atomic.Bool
	fn      func()
}

func (t *leaseAuditTimer) Stop() bool {
	if t.stopped.CompareAndSwap(false, true) {
		t.clk.stopped.Add(1)
		return true
	}
	return false
}

type leaseAuditClock struct {
	nowMs     atomic.Int64
	scheduled atomic.Int64
	stopped   atomic.Int64
	mu        gosync.Mutex
	timers    []*leaseAuditTimer
	delays    []int64
}

func newLeaseAuditClock(ms int64) *leaseAuditClock {
	c := &leaseAuditClock{}
	c.nowMs.Store(ms)
	return c
}

func (c *leaseAuditClock) Now() int64 { return c.nowMs.Load() }

func (c *leaseAuditClock) AfterFunc(delay int64, f func()) env.Timer {
	c.scheduled.Add(1)
	t := &leaseAuditTimer{clk: c, fn: f}
	c.mu.Lock()
	c.timers = append(c.timers, t)
	c.delays = append(c.delays, delay)
	c.mu.Unlock()
	return t
}

func (c *leaseAuditClock) lastDelay() (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.delays) == 0 {
		return 0, false
	}
	return c.delays[len(c.delays)-1], true
}

func setupLeaseConflictServer(t *testing.T, clk *leaseAuditClock) (*Server, *testNet, *adminOps, sync.Store, *Server, sync.Store) {
	t.Helper()
	tn := newTestNet(t)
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
	return s1, tn, ad, st1, s2, st2
}

// TestLeaseRelocateSingleTimerAndBackwardClockSkew reproduces leases.go:136:
// repeated AllocateLeasesOnce calls leaked duplicate AfterFunc timers, and
// backward clock skew extended the pending relocation deadline past LeaseRelocateMaxDelay.
func TestLeaseRelocateSingleTimerAndBackwardClockSkew(t *testing.T) {
	t.Parallel()
	clk := newLeaseAuditClock(time.Now().UnixMilli())
	s1, tn, ad, st1, s2, st2 := setupLeaseConflictServer(t, clk)
	defer func() { _ = s1.Close(); _ = s2.Close() }()

	ctx := context.Background()
	if _, err := s1.AllocateLeasesOnce(ctx); err != nil {
		t.Fatal(err)
	}
	exchange(t, tn.netID, st1, st2)

	// Force a conflict by pinning user2 slot 1 onto user1 slot 0's address.
	pseudo := tn.secrets.PseudoSecret[:]
	user2 := bytes.Repeat([]byte{0x22}, 16)
	uid1, _ := creds.UID(pseudo, tn.nodeID[:], tn.userID)
	uid2, _ := creds.UID(pseudo, tn.nodeID[:], user2)
	m1 := awgPeers(t, s1, tn.nodeID[:])
	ingest(t, tn.netID, st2, ad.op(t, clk.Now(), oplog.EntityDevice, []byte("dev-3"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser: user2, oplog.DeviceBoxKey: bytes.Repeat([]byte{0x45}, 32), oplog.DeviceSlot: uint64(1), oplog.DeviceSlotGen: uint64(0),
	}))
	head, _ := st2.ChainHead()
	pub2 := tn.issuer2.Public()
	id := oplog.AwgLeaseID(tn.nodeID[:], uid2, 1, 0)
	if err := s2.submitLease(head, chain.KeyIDOf(chain.KeyTypeEd25519, pub2[:]), compile.LeaseAction{
		Kind: compile.LeaseGrant, ID: id[:], Node: tn.nodeID[:], UID: uid2, Slot: 1, IPv4: m1[string(uid1)+"0"],
	}); err != nil {
		t.Fatal(err)
	}
	exchange(t, tn.netID, st1, st2)

	// Five rounds while deferred must arm only ONE timer (no timer leak/storm).
	for range 5 {
		rep, err := s1.AllocateLeasesOnce(ctx)
		if err != nil || rep.Deferred != 1 {
			t.Fatalf("AllocateLeasesOnce = %+v, %v; want Deferred=1", rep, err)
		}
	}
	if got := clk.scheduled.Load(); got != 1 {
		t.Fatalf("AfterFunc called %d times while relocation pending, want 1", got)
	}

	// Step clock backwards by 1 hour: deadline must be clamped to <= LeaseRelocateMaxDelay.
	clk.nowMs.Add(-time.Hour.Milliseconds())
	if _, err := s1.AllocateLeasesOnce(ctx); err != nil {
		t.Fatal(err)
	}
	d, ok := clk.lastDelay()
	if !ok || d > DefaultLeaseRelocateMaxDelay.Milliseconds() {
		t.Fatalf("wake delay after backward clock skew = %dms, want <= %dms", d, DefaultLeaseRelocateMaxDelay.Milliseconds())
	}

	// Close must stop the pending wake timer.
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	if clk.stopped.Load() == 0 {
		t.Fatal("expected Close to stop pending lease wake timer")
	}
}

// TestLeaseDepsAheadDoesNotStarveOtherGrantsOrResetDelay reproduces leases.go:138-147:
// one relocate whose Deps are > MaxFuture ahead aborted the whole batch (starving
// healthy grants) and dropped s.leasePending so its random delay reset.
func TestLeaseDepsAheadDoesNotStarveOtherGrantsOrResetDelay(t *testing.T) {
	t.Parallel()
	clk := newLeaseAuditClock(time.Now().UnixMilli())
	s1, tn, ad, st1, s2, st2 := setupLeaseConflictServer(t, clk)
	defer func() { _ = s1.Close(); _ = s2.Close() }()

	ctx := context.Background()
	if _, err := s1.AllocateLeasesOnce(ctx); err != nil {
		t.Fatal(err)
	}
	exchange(t, tn.netID, st1, st2)

	pseudo := tn.secrets.PseudoSecret[:]
	user2 := bytes.Repeat([]byte{0x22}, 16)
	uid1, _ := creds.UID(pseudo, tn.nodeID[:], tn.userID)
	uid2, _ := creds.UID(pseudo, tn.nodeID[:], user2)
	m1 := awgPeers(t, s1, tn.nodeID[:])

	// Add dev-3 (conflicts with user1 slot 0) whose lease op has HLC at +295s
	// (within oplog.MaxFutureMs = 300s).
	ingest(t, tn.netID, st2, ad.op(t, clk.Now(), oplog.EntityDevice, []byte("dev-3"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser: user2, oplog.DeviceBoxKey: bytes.Repeat([]byte{0x45}, 32), oplog.DeviceSlot: uint64(1), oplog.DeviceSlotGen: uint64(0),
	}))
	head, _ := st2.ChainHead()
	pub2 := tn.issuer2.Public()
	kid2 := chain.KeyIDOf(chain.KeyTypeEd25519, pub2[:])
	conflictID := oplog.AwgLeaseID(tn.nodeID[:], uid2, 1, 0)
	nearFutureHLC := hlc.New(clk.Now()+hlc.DefaultMaxFuture-5_000, 0).Uint64()
	body, err := (compile.LeaseAction{
		Kind: compile.LeaseGrant, ID: conflictID[:], Node: tn.nodeID[:], UID: uid2, Slot: 1, IPv4: m1[string(uid1)+"0"],
	}).Body()
	if err != nil {
		t.Fatal(err)
	}
	op := &oplog.Op{
		Version: 1, Network: tn.netID[:], Author: oplog.SignerID{Key: kid2[:]}, Seq: 1,
		TrustHead: head[:], Time: nearFutureHLC, Body: body,
	}
	if err := op.Sign(tn.issuer2); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ingest(t, tn.netID, st2, raw)
	exchange(t, tn.netID, st1, st2)

	// First round defers the relocate (dev-3 is visible as a conflict loser).
	rep, err := s1.AllocateLeasesOnce(ctx)
	if err != nil || rep.Deferred != 1 {
		t.Fatalf("first round = %+v, %v; want Deferred=1", rep, err)
	}

	// Add dev-4 (healthy user3 slot 0 that needs a LeaseGrant) and advance past
	// the relocate delay while stepping s1's hlcClock back by 60s so dev-3's
	// MinHLC exceeds MaxFuture for Observe() while still visible in OplogState.
	user3 := bytes.Repeat([]byte{0x55}, 16)
	ingest(t, tn.netID, st1,
		ad.op(t, clk.Now()+10, oplog.EntityUser, user3, oplog.ActionPut, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)}),
		ad.op(t, clk.Now()+11, oplog.EntityDevice, []byte("dev-4"), oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser: user3, oplog.DeviceBoxKey: bytes.Repeat([]byte{0x46}, 32), oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
		}),
	)
	clk.nowMs.Add((DefaultLeaseRelocateMaxDelay + time.Second).Milliseconds())
	// Replace hlcClock time source to simulate NTP stepping back right after oplogState().
	s1.hlcClock = hlc.NewClock(func() int64 { return clk.Now() - 60_000 })
	rep, err = s1.AllocateLeasesOnce(ctx)
	if err == nil || !strings.Contains(err.Error(), "ahead of the clock") {
		t.Fatalf("second round err = %v, want ahead of the clock error", err)
	}
	if rep.Submitted != 1 {
		t.Fatalf("healthy grant starved by deferred relocate: Submitted=%d, want 1", rep.Submitted)
	}
	s1.leaseMu.Lock()
	at, kept := s1.leasePending[string(conflictID[:])]
	s1.leaseMu.Unlock()
	if !kept || at > clk.Now() {
		t.Fatalf("failed relocate lost its due entry: kept=%v at=%d now=%d", kept, at, clk.Now())
	}
}

// TestLeaseAllocateCanceledContext ensures AllocateLeasesOnce exits immediately
// on a canceled context without submitting ops.
func TestLeaseAllocateCanceledContext(t *testing.T) {
	t.Parallel()
	clk := newLeaseAuditClock(time.Now().UnixMilli())
	s1, _, _, _, s2, _ := setupLeaseConflictServer(t, clk)
	defer func() { _ = s1.Close(); _ = s2.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := s1.AllocateLeasesOnce(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("AllocateLeasesOnce(canceled) err = %v, want context.Canceled", err)
	}
	if rep.Submitted != 0 {
		t.Fatalf("submitted %d ops on canceled context", rep.Submitted)
	}
}
