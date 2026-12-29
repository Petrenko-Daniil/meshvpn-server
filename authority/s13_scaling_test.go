package authority

import (
	"bytes"
	"testing"
	"time"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/oplog"
)

func TestSeatProjectionCachedAcrossSecondsUntilNotAfterBoundary(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	nowMs := fx.clk.Now()
	nowSec := nowMs / 1000
	resID := bytes.Repeat([]byte{0x41}, 16)
	seatID := oplog.SeatLeaseID(resID, 0, 0)
	notAfterSec := uint64(nowSec + 10) //nolint:gosec // positive unix seconds

	resAdmin := makeKey(t, 0x99)
	resAdminPub := resAdmin.Public()
	addResAdmin := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    fx.tn.head[:],
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: resAdminPub[:],
			Role:   chain.RoleAdmin,
			Weight: 10,
			Scopes: []string{"res:lease", "res:write"},
		},
		Created: uint64(nowMs), //nolint:gosec // positive test ms
	}
	if err := addResAdmin.Sign(fx.tn.root); err != nil {
		t.Fatal(err)
	}
	addResAdminRaw, err := addResAdmin.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fx.store.AddAUM(addResAdminRaw); err != nil {
		t.Fatal(err)
	}
	newHead, err := addResAdmin.Hash()
	if err != nil {
		t.Fatal(err)
	}
	resAdminKID := chain.KeyIDOf(chain.KeyTypeEd25519, resAdminPub[:])
	resBuilder := &opBuilder{tn: fx.tn, adminKID: resAdminKID[:]}

	// Ingest an EntityResource (kind=1 ext_sub, status=1 active, capacity=4).
	resHash := resBuilder.ingestSigned(t, fx.store, resAdmin, newHead, oplog.EntityResource, resID, oplog.ActionPut, nowMs+10, nil, map[uint64]any{
		oplog.ResourceLabel:        "ext-res",
		oplog.ResourceProvider:     "prov",
		oplog.ResourceKind:         uint64(1),
		oplog.ResourceDelivery:     uint64(1),
		oplog.ResourceCapacityMode: uint64(1),
		oplog.ResourceCapacity:     uint64(4),
		oplog.ResourceOwnerUser:    fx.tn.userID,
		oplog.ResourceStatus:       uint64(1),
	})
	// Ingest an anchored EntitySeatLease expiring at notAfterSec.
	resBuilder.ingestSigned(t, fx.store, resAdmin, newHead, oplog.EntitySeatLease, seatID[:], oplog.ActionPut, nowMs+20, []oplog.Hash{resHash}, map[uint64]any{
		oplog.SeatResource:    resID,
		oplog.SeatIdx:         uint64(0),
		oplog.SeatEpoch:       uint64(0),
		oplog.SeatHolderKind:  uint64(oplog.HolderNode),
		oplog.SeatHolderID:    fx.tn.nodeID[:],
		oplog.SeatState:       uint64(oplog.SeatActive),
		oplog.SeatBeneficiary: fx.tn.userID,
		oplog.SeatNotAfter:    notAfterSec,
	})

	head, ok := fx.store.ChainHead()
	if !ok {
		t.Fatal("missing chain head")
	}
	opsDig, err := fx.store.OpsDigest()
	if err != nil {
		t.Fatal(err)
	}
	opCount := fx.store.OpCount()
	chainPath, err := fx.store.ChainPath(head)
	if err != nil {
		t.Fatal(err)
	}

	// Evaluate at nowSec+1..nowSec+9: must hit cache on every second before SeatNotAfter.
	first, err := fx.srv.seatProjectionCached(head, opsDig, opCount, (nowSec+1)*1000, chainPath)
	if err != nil {
		t.Fatalf("seatProjectionCached(t+1): %v", err)
	}
	if len(first.Seats) != 1 || !first.Seats[0].Compiled {
		t.Fatalf("expected 1 compiled seat before expiry, got %+v", first.Seats)
	}
	for dt := int64(2); dt <= 9; dt++ {
		got, err := fx.srv.seatProjectionCached(head, opsDig, opCount, (nowSec+dt)*1000, chainPath)
		if err != nil {
			t.Fatalf("seatProjectionCached(t+%d): %v", dt, err)
		}
		if got != first {
			t.Fatalf("seatProjectionCached recomputed at t+%d before SeatNotAfter (t+10)", dt)
		}
	}

	// At exact SeatNotAfter boundary (nowSec+10), cache must invalidate and mark seat Compiled=false.
	atExpiry, err := fx.srv.seatProjectionCached(head, opsDig, opCount, (nowSec+10)*1000, chainPath)
	if err != nil {
		t.Fatalf("seatProjectionCached(t+10): %v", err)
	}
	if atExpiry == first {
		t.Fatal("seatProjectionCached failed to invalidate at SeatNotAfter boundary")
	}
	if len(atExpiry.Seats) != 1 || atExpiry.Seats[0].Compiled {
		t.Fatalf("expected seat Compiled=false at expiry, got %+v", atExpiry.Seats)
	}

	// Subsequent seconds after expiry reuse the post-expiry cached projection.
	afterExpiry, err := fx.srv.seatProjectionCached(head, opsDig, opCount, (nowSec+11)*1000, chainPath)
	if err != nil {
		t.Fatalf("seatProjectionCached(t+11): %v", err)
	}
	if afterExpiry != atExpiry {
		t.Fatal("seatProjectionCached recomputed at t+11 with no further expiry")
	}
	_ = time.Second
}
