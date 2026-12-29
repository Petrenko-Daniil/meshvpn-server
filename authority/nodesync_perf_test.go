package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func makeMTLSRequest(pub ed25519.PublicKey) *http.Request {
	req, _ := http.NewRequest(http.MethodPost, "https://127.0.0.1"+sync.PathGetBundle, nil)
	req.RemoteAddr = "192.0.2.10:12345"
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{
			{PublicKey: pub},
		},
	}
	return req
}

func BenchmarkNodeCandidateOpsCold1000(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	opsDig, err := fx.store.OpsDigest()
	if err != nil {
		b.Fatal(err)
	}
	opCount := fx.store.OpCount()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		fx.srv.nodeOpCacheMu.Lock()
		fx.srv.nodeOpCache = nil
		fx.srv.nodeOpCacheMu.Unlock()
		ops := fx.srv.nodeCandidateOps(opsDig, opCount)
		if len(ops) == 0 {
			b.Fatal("expected non-empty node candidate ops")
		}
	}
}

func BenchmarkCompileNodeBundle1000(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	dc := &DefaultCompiler{Rand: realRand{}}
	fx.srv.cfg.Compiler = dc
	nowMs := fx.clk.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	notAfter := hlc.New(nowMs+fx.srv.cfg.BundleTTL.Milliseconds(), 0).Uint64()
	head, ok := fx.store.ChainHead()
	if !ok {
		b.Fatal("missing chain head")
	}
	opsDig, err := fx.store.OpsDigest()
	if err != nil {
		b.Fatal(err)
	}
	chainPath, err := fx.store.ChainPath(head)
	if err != nil {
		b.Fatal(err)
	}
	ost, err := fx.store.OplogStateSnapshot(hlc.New(nowMs, 0))
	if err != nil {
		b.Fatal(err)
	}
	snap, err := fx.srv.snapshot(nowMs)
	if err != nil {
		b.Fatal(err)
	}
	rawOps := fx.srv.nodeCandidateOps(opsDig, fx.store.OpCount())
	req := BundleRequest{
		NetworkID:     fx.tn.netID,
		Audience:      bundle.Audience{Kind: bundle.AudienceNode, ID: fx.tn.nodeID[:]},
		Seq:           1,
		NowHLC:        nowHLC,
		NotAfter:      notAfter,
		Chain:         chainPath,
		ChainHead:     head,
		OplogState:    ost,
		CompiledState: snap.compiledState,
		RawOps:        rawOps,
		Secrets:       fx.tn.secrets,
	}
	ctx := context.Background()
	if _, err := dc.CompileBundle(ctx, req); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		nb, err := dc.CompileBundle(ctx, req)
		if err != nil {
			b.Fatal(err)
		}
		if nb.NodeSlots == nil || len(nb.NodeSlots.Slots) != 1001 {
			b.Fatalf("unexpected slot count: %v", nb.NodeSlots)
		}
	}
}

func BenchmarkServeNodeBundle1000WithSnapshots(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	fx.srv.cfg.Compiler = &DefaultCompiler{
		Rand:      realRand{},
		Snapshots: stubSnapshots{},
	}
	ctx := context.Background()
	req := &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: fx.tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: fx.tn.nodeID[:]},
	}
	if _, err := fx.srv.serveGetBundle(ctx, req); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp, err := fx.srv.serveGetBundle(ctx, req)
		if err != nil {
			b.Fatal(err)
		}
		if resp.Status != sync.BundleOK {
			b.Fatalf("status = %d, want BundleOK", resp.Status)
		}
	}
}

func BenchmarkAuthenticateNodeMTLS1000(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	nodePub := fx.tn.nodeSign.Public()
	req := makeMTLSRequest(ed25519.PublicKey(nodePub[:]))
	if caller, _, err := fx.srv.authenticateRequestWithDevice(req, false); err != nil || caller.Role != sync.CallerNode {
		b.Fatalf("warmup auth = (%+v, %v), want CallerNode", caller, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		caller, _, err := fx.srv.authenticateRequestWithDevice(req, false)
		if err != nil || caller.Role != sync.CallerNode {
			b.Fatalf("auth = (%+v, %v), want CallerNode", caller, err)
		}
	}
}

func BenchmarkAuthenticateUnknownMTLS1000(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	unknownKey, err := crypto.GenerateKey(realRand{})
	if err != nil {
		b.Fatal(err)
	}
	unknownPub := unknownKey.Public()
	req := makeMTLSRequest(ed25519.PublicKey(unknownPub[:]))
	if _, _, err := fx.srv.authenticateRequestWithDevice(req, false); !errors.Is(err, sync.ErrUnauthorized) {
		b.Fatalf("warmup auth err = %v, want ErrUnauthorized", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, _, err := fx.srv.authenticateRequestWithDevice(req, false); !errors.Is(err, sync.ErrUnauthorized) {
			b.Fatalf("auth err = %v, want ErrUnauthorized", err)
		}
	}
}

var _ = oplog.EntityNode

func TestNodeRevocationTakesEffectImmediately(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(t, tn, true)
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         ms,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	a1Pub := tn.auth1Sign.Public()
	nodeClient := mTLSClient(t, tn.nodeSign, a1Pub[:])
	gbRaw, err := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	// Warm the snapshot and node auth index with a successful fetch.
	if status, _ := postCBOR(t, nodeClient, "https://"+srv.Addr()+sync.PathGetBundle, "", gbRaw); status != http.StatusOK {
		t.Fatalf("pre-revoke node GetBundle status = %d, want 200", status)
	}
	nodePub := tn.nodeSign.Public()
	authReq := makeMTLSRequest(ed25519.PublicKey(nodePub[:]))
	if caller, _, err := srv.authenticateRequestWithDevice(authReq, false); err != nil || caller.Role != sync.CallerNode || caller.ID != hex.EncodeToString(tn.nodeID[:]) {
		t.Fatalf("pre-revoke auth = (%+v, %v), want CallerNode %x", caller, err, tn.nodeID)
	}

	// Revoke the node WITHOUT advancing the clock; cache must invalidate immediately.
	ob := newOpBuilder(tn, 5, lastOpHash(t, tn))
	ob.ingest(t, ms, oplog.EntityNode, tn.nodeID[:], oplog.ActionRevoke, baseMs+1, nil)

	if _, _, err := srv.authenticateRequestWithDevice(authReq, false); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("post-revoke auth err = %v, want ErrForbidden", err)
	}
	if status, _ := postCBOR(t, nodeClient, "https://"+srv.Addr()+sync.PathGetBundle, "", gbRaw); status != http.StatusForbidden {
		t.Fatalf("post-revoke node GetBundle status = %d, want 403", status)
	}
}

func TestNodeAuthIndexTracksRoleKeyAndEmptySubSecrets(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(t, tn, true)
	sec := tn.secrets
	sec.HasSubSecret = false
	sec.PrevSubSecret = nil
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         ms,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       sec,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Even with no sub_secret, mTLS node auth must still work.
	nodePub := tn.nodeSign.Public()
	oldReq := makeMTLSRequest(ed25519.PublicKey(nodePub[:]))
	if caller, _, err := srv.authenticateRequestWithDevice(oldReq, false); err != nil || caller.Role != sync.CallerNode {
		t.Fatalf("empty sub_secret auth = (%+v, %v), want CallerNode", caller, err)
	}

	// Rotate node sign_key and promote to authority: old key rejected, new key gets CallerPeerAuthority.
	newKey := makeKey(t, 0x99)
	newPub := newKey.Public()
	ob := newOpBuilder(tn, 5, lastOpHash(t, tn))
	ob.ingest(t, ms, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, baseMs+1000, map[uint64]any{
		oplog.NodeSignKey: newPub[:],
		oplog.NodeRoles:   []string{"authority"},
	})
	if _, _, err := srv.authenticateRequestWithDevice(oldReq, false); !errors.Is(err, sync.ErrUnauthorized) {
		t.Fatalf("old rotated sign_key err = %v, want ErrUnauthorized", err)
	}
	newReq := makeMTLSRequest(ed25519.PublicKey(newPub[:]))
	if caller, _, err := srv.authenticateRequestWithDevice(newReq, false); err != nil || caller.Role != sync.CallerPeerAuthority {
		t.Fatalf("new rotated authority auth = (%+v, %v), want CallerPeerAuthority", caller, err)
	}
}

func TestNodeSlotsCacheInvalidationAndIsolation(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	dc := &DefaultCompiler{Rand: realRand{}}
	fx.srv.cfg.Compiler = dc
	nowMs := fx.clk.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	notAfter := hlc.New(nowMs+fx.srv.cfg.BundleTTL.Milliseconds(), 0).Uint64()
	head, _ := fx.store.ChainHead()
	chainPath, _ := fx.store.ChainPath(head)
	ost, _ := fx.store.OplogStateSnapshot(hlc.New(nowMs, 0))
	snap, err := fx.srv.snapshot(nowMs)
	if err != nil {
		t.Fatal(err)
	}

	req := BundleRequest{
		NetworkID:     fx.tn.netID,
		Audience:      bundle.Audience{Kind: bundle.AudienceNode, ID: fx.tn.nodeID[:]},
		Seq:           1,
		NowHLC:        nowHLC,
		NotAfter:      notAfter,
		Chain:         chainPath,
		ChainHead:     head,
		OplogState:    ost,
		CompiledState: snap.compiledState,
		Secrets:       fx.tn.secrets,
	}
	nb1, err := dc.CompileBundle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	wantSlots := len(nb1.NodeSlots.Slots)
	origUID0 := bytes.Clone(nb1.NodeSlots.Slots[0].UID)

	// Mutating returned NodeSlots must not poison the cache.
	nb1.NodeSlots.Slots[0].UID[0] ^= 0xff
	nb1.NodeSlots.Slots[0].Slot = 99999

	nb2, err := dc.CompileBundle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(nb2.NodeSlots.Slots[0].UID, origUID0) || nb2.NodeSlots.Slots[0].Slot == 99999 {
		t.Fatal("cached NodeSlots was mutated through returned bundle")
	}

	// Revoking a device invalidates the snapshot and removes the slot immediately.
	fx.clk.Advance(time.Second)
	fx.builder.ingest(t, fx.store, oplog.EntityDevice, fx.devices[0], oplog.ActionRevoke, fx.clk.Now(), nil)
	nowMs2 := fx.clk.Now()
	ost2, _ := fx.store.OplogStateSnapshot(hlc.New(nowMs2, 0))
	snap2, err := fx.srv.snapshot(nowMs2)
	if err != nil {
		t.Fatal(err)
	}
	req2 := req
	req2.NowHLC = hlc.New(nowMs2, 0).Uint64()
	req2.OplogState = ost2
	req2.CompiledState = snap2.compiledState
	nb3, err := dc.CompileBundle(context.Background(), req2)
	if err != nil {
		t.Fatal(err)
	}
	if len(nb3.NodeSlots.Slots) != wantSlots-1 {
		t.Fatalf("after device revoke slots = %d, want %d", len(nb3.NodeSlots.Slots), wantSlots-1)
	}

	// Changing PseudoSecret invalidates cached NodeSlots even for the same compiledState pointer.
	req3 := req2
	req3.Secrets.PseudoSecret[0] ^= 0xff
	nb4, err := dc.CompileBundle(context.Background(), req3)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(nb4.NodeSlots.Slots[0].UID, nb3.NodeSlots.Slots[0].UID) {
		t.Fatal("changing PseudoSecret returned stale NodeSlots UID")
	}

	// Concurrent calls stay race-free and return independent slices.
	var wg gosync.WaitGroup
	errCh := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				nb, err := dc.CompileBundle(context.Background(), req3)
				if err != nil {
					errCh <- err
					return
				}
				nb.NodeSlots.Slots[0].UID[0] ^= 0xaa
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestNodeSlotsCacheRespectsAWGSecondChange(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 2)
	now := fx.clk.Now()
	fx.builder.ingest(t, fx.store, oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, now+1000, map[uint64]any{
		oplog.ProfileProtocol: "awg",
	})
	fx.builder.ingest(t, fx.store, oplog.EntityNode, fx.tn.nodeID[:], oplog.ActionPut, now+1001, map[uint64]any{
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: netip.MustParseAddr("10.99.0.1").AsSlice(),
		oplog.NodeEndpoints: []any{map[uint64]any{
			1: []byte("e-awg"),
			2: netip.MustParseAddr("192.0.2.10").AsSlice(),
			3: uint64(51820),
			4: []byte("p-awg"),
			5: []byte("default"),
		}},
		oplog.NodeAWG: map[uint64]any{
			1: bytes.Repeat([]byte{0x33}, 32),
			2: "10.77.0.0/16",
			3: "fd6d:6573:6876::/64",
		},
	})
	fx.clk.Advance(2 * time.Second)
	nowMs := fx.clk.Now()
	snap, err := fx.srv.snapshot(nowMs)
	if err != nil {
		t.Fatal(err)
	}
	if !nodeHasAWG(snap.compiledState, fx.tn.nodeID[:]) {
		t.Fatal("expected nodeHasAWG to return true")
	}
	dc := &DefaultCompiler{Rand: realRand{}}
	if _, err := dc.compiledNodeSlots(snap.compiledState, fx.tn.secrets, nowMs, fx.tn.nodeID[:], nowMs/1000); err != nil {
		t.Fatal(err)
	}
	dc.nodeSlotsMu.Lock()
	firstEntry := dc.nodeSlotsCache.slots[string(fx.tn.nodeID[:])]
	dc.nodeSlotsMu.Unlock()
	// A different Unix second refreshes the cached entry for AWG nodes without
	// accumulating stale per-second entries.
	if _, err := dc.compiledNodeSlots(snap.compiledState, fx.tn.secrets, nowMs+1000, fx.tn.nodeID[:], nowMs/1000+1); err != nil {
		t.Fatal(err)
	}
	dc.nodeSlotsMu.Lock()
	gotLen := len(dc.nodeSlotsCache.slots)
	secondEntry := dc.nodeSlotsCache.slots[string(fx.tn.nodeID[:])]
	dc.nodeSlotsMu.Unlock()
	if gotLen != 1 {
		t.Fatalf("AWG nodeSlots cache entries = %d, want 1 (latest per node)", gotLen)
	}
	if secondEntry.awgNowSec != nowMs/1000+1 || secondEntry.slots == firstEntry.slots {
		t.Fatalf("AWG second change did not refresh cached entry: first=%d second=%d samePtr=%v",
			firstEntry.awgNowSec, secondEntry.awgNowSec, secondEntry.slots == firstEntry.slots)
	}
}

func TestPeekOpEntityTypeMatchesDecode(t *testing.T) {
	t.Parallel()
	key := makeKey(t, 0x33)
	id16 := bytes.Repeat([]byte{0x11}, 16)
	id32 := bytes.Repeat([]byte{0x22}, 32)
	samples := [][]byte{
		filterFixtureOp(t, key, 2, oplog.EntityNetwork, oplog.ActionPut, make([]byte, 32), map[uint64]any{oplog.NetworkName: "net"}),
		filterFixtureOp(t, key, 3, oplog.EntityNode, oplog.ActionPut, id32, map[uint64]any{oplog.NodeRoles: []string{"entry"}}),
		filterFixtureOp(t, key, 4, oplog.EntityTransportProfile, oplog.ActionPut, id16, map[uint64]any{oplog.ProfileProtocol: "reality"}),
		filterFixtureOp(t, key, 5, oplog.EntityUser, oplog.ActionPut, id16, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)}),
		filterFixtureOp(t, key, 6, oplog.EntityDevice, oplog.ActionPut, id16, map[uint64]any{oplog.DeviceUser: id16}),
		filterFixtureOp(t, key, 7, oplog.EntityAwgLease, oplog.ActionTombstone, id32, nil),
		filterFixtureOp(t, key, 8, oplog.EntityResource, oplog.ActionPut, id16, map[uint64]any{oplog.ResourceOwnerUser: id16}),
		filterFixtureOp(t, key, 9, oplog.EntitySeatLease, oplog.ActionPut, id32, map[uint64]any{oplog.SeatHolderID: id16}),
		filterFixtureOp(t, key, 10, oplog.EntityAuthorityList, oplog.ActionPut, id32, nil),
	}
	for i, raw := range samples {
		op, err := oplog.Decode(raw)
		if err != nil {
			t.Fatalf("sample %d decode: %v", i, err)
		}
		got, ok := peekOpEntityType(raw)
		if !ok || got != op.Body.Entity.Type {
			t.Fatalf("sample %d peekOpEntityType = (%d, %v), want (%d, true)", i, got, ok, op.Body.Entity.Type)
		}
		// Every truncation must fail cleanly.
		for trunc := range len(raw) {
			if _, ok := peekOpEntityType(raw[:trunc]); ok {
				t.Fatalf("sample %d truncation at %d unexpectedly succeeded", i, trunc)
			}
		}
	}
	// Non-canonical / indefinite-length CBOR must fall back to (0, false).
	bad := [][]byte{
		nil,
		{},
		{0xbf, 0xff},                         // indefinite map
		{0xa1, 0x09, 0xbf, 0xff},             // indefinite body map
		{0xa1, 0x09, 0xa1, 0x01, 0xbf, 0xff}, // indefinite entity map
		{0xa2, 0x09, 0xa1, 0x01, 0xa1, 0x01, 0x01, 0x01, 0x00}, // out-of-order root keys
		{0xa1, 0x09, 0xa1, 0x01, 0xa1, 0x01, 0x19, 0x01, 0x00}, // type > 255
		{0xa1, 0x09, 0xa1, 0x01, 0xa1, 0x01, 0x61, 'x'},        // non-uint type
		{0xa1, 0x09, 0xa1, 0x01, 0xa1, 0x01, 0x02},             // valid tiny map (smoke check below)
	}
	for i, raw := range bad[:len(bad)-1] {
		if _, ok := peekOpEntityType(raw); ok {
			t.Fatalf("bad[%d] %x unexpectedly succeeded", i, raw)
		}
	}
	if typ, ok := peekOpEntityType(bad[len(bad)-1]); !ok || typ != 2 {
		t.Fatalf("minimal map peek = (%d, %v), want (2, true)", typ, ok)
	}
	// Out-of-order / wrong-typed body key via cbor.Marshal fallback check.
	m, _ := cbor.Marshal(map[string]any{"body": "not-an-op"})
	if _, ok := peekOpEntityType(m); ok {
		t.Fatal("string-keyed map unexpectedly succeeded")
	}
}

func TestSeatProjectionCacheFetchesLiveSnapshots(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(t, tn, true)
	// Add a key with res:write and res:lease scopes so Resource and SeatLease
	// ops are accepted by oplog.Evaluator.
	resKey := makeKey(t, 0x51)
	resPub := resKey.Public()
	resKID := chain.KeyIDOf(chain.KeyTypeEd25519, resPub[:])
	addResKey := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: tn.head[:],
		Key: &chain.KeyDef{
			Type: chain.KeyTypeEd25519, Public: resPub[:], Role: chain.RoleAdmin, Weight: 10,
			Scopes: []string{"res:lease", "res:write"},
		},
		Created: 1010,
	}
	if err := addResKey.Sign(tn.root); err != nil {
		t.Fatal(err)
	}
	addResRaw, err := addResKey.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, head, err := ms.AddAUM(addResRaw)
	if err != nil {
		t.Fatal(err)
	}

	resID := bytes.Repeat([]byte{0x77}, 16)
	seatID := oplog.SeatLeaseID(resID, 0, 0)
	resBuilder := &opBuilder{tn: tn, adminKID: resKID[:]}
	resHash := resBuilder.ingestSigned(t, ms, resKey, head, oplog.EntityResource, resID, oplog.ActionPut, baseMs+10, nil, map[uint64]any{
		oplog.ResourceLabel:        "ext-res",
		oplog.ResourceProvider:     "prov",
		oplog.ResourceKind:         uint64(1),
		oplog.ResourceDelivery:     uint64(1),
		oplog.ResourceCapacityMode: uint64(1),
		oplog.ResourceCapacity:     uint64(2),
		oplog.ResourceStatus:       uint64(1),
		oplog.ResourceOwnerUser:    tn.userID,
	})
	resBuilder.ingestSigned(t, ms, resKey, head, oplog.EntitySeatLease, seatID[:], oplog.ActionPut, baseMs+20, []oplog.Hash{resHash}, map[uint64]any{
		oplog.SeatResource:    resID,
		oplog.SeatIdx:         uint64(0),
		oplog.SeatEpoch:       uint64(0),
		oplog.SeatState:       oplog.SeatActive,
		oplog.SeatHolderKind:  oplog.HolderNode,
		oplog.SeatHolderID:    tn.nodeID[:],
		oplog.SeatBeneficiary: tn.userID,
	})

	snaps := &countingSnapshots{m: map[string]*extsub.ExternalSubSnapshot{}}
	cs := &rawOpsCountingStore{Store: ms}
	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         cs,
		Compiler:      &DefaultCompiler{Rand: realRand{}, Snapshots: snaps},
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}
	if _, err := srv.serveGetBundle(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if snaps.calls != 1 {
		t.Fatalf("first fetch snapshot calls = %d, want 1", snaps.calls)
	}
	cs.opHashesCalls.Store(0)
	cs.getOpsCalls.Store(0)

	// Second fetch reuses both nodeCandidateOps and seatProjCache, yet still queries Snapshots live.
	if _, err := srv.serveGetBundle(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if snaps.calls != 2 {
		t.Fatalf("second fetch snapshot calls = %d, want 2 (must stay live)", snaps.calls)
	}
	if cs.opHashesCalls.Load() != 0 || cs.getOpsCalls.Load() != 0 {
		t.Fatalf("second fetch scanned store: OpHashes=%d GetOps=%d, want 0/0",
			cs.opHashesCalls.Load(), cs.getOpsCalls.Load())
	}
}

type countingSnapshots struct {
	calls int
	m     map[string]*extsub.ExternalSubSnapshot
}

func (s *countingSnapshots) Snapshot(resourceID []byte) (*extsub.ExternalSubSnapshot, error) {
	s.calls++
	return s.m[string(resourceID)], nil
}

func (b *opBuilder) ingestSigned(t *testing.T, st sync.Store, key crypto.PrivateKey, head chain.Hash, typ uint8, id []byte, action uint8, tsMs int64, deps []oplog.Hash, fields map[uint64]any) oplog.Hash {
	t.Helper()
	b.seq++
	f := map[uint64]cbor.RawMessage{}
	for k, v := range fields {
		raw, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		f[k] = raw
	}
	var rawDeps [][]byte
	for _, d := range deps {
		dd := d
		rawDeps = append(rawDeps, dd[:])
	}
	op := &oplog.Op{
		Version:      1,
		Network:      b.tn.netID[:],
		Author:       oplog.SignerID{Key: b.adminKID, Incarnation: 1},
		Seq:          b.seq,
		PrevByAuthor: b.prev,
		TrustHead:    head[:],
		Time:         hlc.New(tsMs, 0).Uint64(),
		Deps:         rawDeps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: typ, ID: id},
			Action: action,
			Fields: f,
		},
	}
	if err := op.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h, err := op.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutOp(raw); err != nil {
		t.Fatal(err)
	}
	b.prev = h[:]
	return h
}
