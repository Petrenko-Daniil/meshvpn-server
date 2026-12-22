package node_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvnode "meshvpn.local/server/node"
)

func TestNodeFailoverAcrossAuthoritiesDownStaleAndWrongPin(t *testing.T) {
	t.Parallel()
	f := newNodePersistenceFixture(t, 0x90)

	auth2Sign := makeSeedKey(t, 0x9a)
	auth2Pub := auth2Sign.Public()
	auth2IDBytes, _ := creds.NodeID(auth2Pub[:])
	var auth2ID [32]byte
	copy(auth2ID[:], auth2IDBytes)
	issuer2 := makeSeedKey(t, 0x9b)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	root := makeSeedKey(t, 0x90)
	addIss2 := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     mkDef(issuer2, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: 1003,
	}
	if err := addIss2.Sign(root); err != nil {
		t.Fatal(err)
	}
	addIss2Raw, err := addIss2.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.AddAUM(addIss2Raw); err != nil {
		t.Fatal(err)
	}
	newHead, _ := addIss2.Hash()
	f.head = newHead

	baseAUMs, err := f.st.ChainPath(f.head)
	if err != nil {
		t.Fatal(err)
	}

	cloneStore := func(src *sync.MemStore, extraAUMs ...[]byte) *sync.MemStore {
		dst := sync.NewMemStore()
		for _, raw := range baseAUMs {
			if _, _, aErr := dst.AddAUM(raw); aErr != nil {
				t.Fatal(aErr)
			}
		}
		for _, raw := range extraAUMs {
			if _, _, aErr := dst.AddAUM(raw); aErr != nil {
				t.Fatal(aErr)
			}
		}
		for _, h := range src.OpHashes() {
			copies, ok := src.GetOps(h)
			if !ok {
				continue
			}
			for _, raw := range copies {
				_, _ = dst.IngestOp(f.netID, raw)
			}
		}
		return dst
	}

	master := bytes.Repeat([]byte{0x96}, 32)
	credSec, _ := creds.CredSecret(master, f.netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, f.netID[:])
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)

	startAuth := func(id [32]byte, signK, issK crypto.PrivateKey, st sync.Store) *authority.Server {
		t.Helper()
		s, err := authority.NewServer(authority.ServerConfig{
			NetworkID:     f.netID,
			AuthorityID:   id,
			SignKey:       signK,
			IssuerKey:     issK,
			ListenAddr:    "127.0.0.1:0",
			Store:         st,
			Clock:         f.clk,
			Rand:          testRand{},
			Secrets:       sec,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		if err := s.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	// Empty authority (returns 503).
	authEmpty := startAuth(f.authID, f.authSign, makeSeedKey(t, 0x91), sync.NewMemStore())
	// Stale authority (at baseAUMs, missing extra AUM).
	stStale := cloneStore(f.st)
	authStale := startAuth(f.authID, f.authSign, makeSeedKey(t, 0x91), stStale)

	// Fresh authority gets a newer AUM and a second user+device.
	extraAdmin := makeSeedKey(t, 0x9c)
	extraAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     mkDef(extraAdmin, chain.RoleAdmin, 10, "users:write"),
		Created: 1004,
	}
	if err := extraAUM.Sign(root); err != nil {
		t.Fatal(err)
	}
	extraRaw, err := extraAUM.Encode()
	if err != nil {
		t.Fatal(err)
	}
	stFresh := cloneStore(f.st, extraRaw)
	freshHead, _ := extraAUM.Hash()

	user2 := bytes.Repeat([]byte{0x9d}, 16)
	var dev2BoxPK crypto.BoxPublicKey
	copy(dev2BoxPK[:], bytes.Repeat([]byte{0x9e}, 32))
	addOpTo := func(st *sync.MemStore, seq uint64, prev []byte, trustHead chain.Hash, entType uint8, entID []byte, action uint8, fields map[uint64]any) []byte {
		var encoded map[uint64]cbor.RawMessage
		if fields != nil {
			encoded = make(map[uint64]cbor.RawMessage, len(fields))
			for k, v := range fields {
				b, _ := cbor.Marshal(v)
				encoded[k] = b
			}
		}
		op := &oplog.Op{
			Version:      1,
			Network:      f.netID[:],
			Author:       oplog.SignerID{Key: f.admKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    trustHead[:],
			Time:         hlc.New(f.clk.Now()+int64(seq), 0).Uint64(), //nolint:gosec // small test seq
			Body:         oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: entID}, Action: action, Fields: encoded},
		}
		if err := op.Sign(f.admin); err != nil {
			t.Fatal(err)
		}
		raw, _ := op.Encode()
		h, _ := op.Hash()
		res, err := st.IngestOp(f.netID, raw)
		if err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp(seq=%d): res=%+v err=%v", seq, res, err)
		}
		return h[:]
	}
	prevFresh := addOpTo(stFresh, f.opSeq+1, f.prevOp, freshHead, oplog.EntityUser, user2, oplog.ActionPut, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	addOpTo(stFresh, f.opSeq+2, prevFresh, freshHead, oplog.EntityDevice, []byte("dev-fo-2"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser:    user2,
		oplog.DeviceBoxKey:  dev2BoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	authFresh := startAuth(auth2ID, auth2Sign, issuer2, stFresh)

	wrongKey := makeSeedKey(t, 0x9f)
	wrongPub := wrongKey.Public()

	newNode := func(stateDir string, peers []config.AuthorityPeer, eng corenode.ServerEngine) *srvnode.Daemon {
		d, err := srvnode.NewDaemon(srvnode.Config{
			NetworkID:    f.netID,
			NodeID:       f.nodeID,
			SignKey:      f.nodeSign,
			BoxKey:       f.nodeBoxSK,
			Authorities:  peers,
			PollInterval: time.Hour,
			StateDir:     stateDir,
			Engine:       eng,
			Compiler: &srvnode.StubCompiler{
				Inbounds: []srvnode.InboundTemplate{{
					Tag:        "hy2",
					Transport:  corenode.Hysteria2,
					ListenAddr: netip.MustParseAddr("127.0.0.1"),
					ListenPort: 4443,
					Params:     corenode.TransportParams{Hysteria2: &corenode.Hysteria2Params{Cert: "hy2/tls"}},
				}},
			},
			Clock: f.clk,
			Rand:  testRand{},
		})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	ctx := context.Background()
	freshPeer := config.AuthorityPeer{URL: "https://" + authFresh.Addr(), SignKey: hex.EncodeToString(auth2Pub[:])}
	stalePeer := config.AuthorityPeer{URL: "https://" + authStale.Addr(), SignKey: hex.EncodeToString(f.authPub[:])}
	emptyPeer := config.AuthorityPeer{URL: "https://" + authEmpty.Addr(), SignKey: hex.EncodeToString(f.authPub[:])}
	downPeer := config.AuthorityPeer{URL: "https://127.0.0.1:1", SignKey: hex.EncodeToString(f.authPub[:])}
	wrongPinPeer := config.AuthorityPeer{URL: "https://" + authFresh.Addr(), SignKey: hex.EncodeToString(wrongPub[:])}

	// 1. Order: down, wrong-pin, empty (503), fresh -> node syncs from fresh (2 users).
	stateDir := t.TempDir()
	d1 := newNode(stateDir, []config.AuthorityPeer{downPeer, wrongPinPeer, emptyPeer, freshPeer}, newSyncMockEngine())
	if err := d1.SyncOnce(ctx); err != nil {
		t.Fatalf("failover SyncOnce(1) failed: %v", err)
	}
	last, ok := d1.LastApplied()
	if !ok || len(last.Inbounds[0].Users) != 2 {
		t.Fatalf("after failover SyncOnce(1): ok=%v users=%d, want 2", ok, len(last.Inbounds[0].Users))
	}
	_ = d1.Close()

	// 2. Restart from persisted state at freshHead with [stale, fresh]:
	// stale returns BundleStale; node skips it and accepts BundleNotModified from fresh.
	eng2 := newSyncMockEngine()
	d2 := newNode(stateDir, []config.AuthorityPeer{stalePeer, freshPeer}, eng2)
	ctx2, cancel2 := context.WithCancel(ctx)
	done2 := make(chan error, 1)
	go func() { done2 <- d2.Run(ctx2) }()
	restored := eng2.waitApplied(t, 5*time.Second)
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("d2.Run: %v", err)
	}
	if len(restored.Inbounds[0].Users) != 2 {
		t.Fatalf("after [stale, fresh] restart: users=%d, want 2", len(restored.Inbounds[0].Users))
	}
	if err := d2.SyncOnce(ctx); err != nil {
		t.Fatalf("d2 SyncOnce([stale, fresh]) failed: %v", err)
	}
	_ = d2.Close()

	// 3. When fresh also gets a 3rd user, [stale, fresh] skips stale and pulls 3 users from fresh.
	user3 := bytes.Repeat([]byte{0xa1}, 16)
	var dev3BoxPK crypto.BoxPublicKey
	copy(dev3BoxPK[:], bytes.Repeat([]byte{0xa2}, 32))
	prevFresh2 := addOpTo(stFresh, f.opSeq+3, func() []byte {
		var bestSeq uint64
		var best []byte
		for _, h := range stFresh.OpHashes() {
			copies, _ := stFresh.GetOps(h)
			if len(copies) == 0 {
				continue
			}
			o, _ := oplog.Decode(copies[0])
			if o != nil && o.Seq >= bestSeq {
				bestSeq = o.Seq
				best = copies[0]
			}
		}
		o, _ := oplog.Decode(best)
		h, _ := o.Hash()
		return h[:]
	}(), freshHead, oplog.EntityUser, user3, oplog.ActionPut, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	addOpTo(stFresh, f.opSeq+4, prevFresh2, freshHead, oplog.EntityDevice, []byte("dev-fo-3"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser:    user3,
		oplog.DeviceBoxKey:  dev3BoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	eng3 := newSyncMockEngine()
	d3 := newNode(stateDir, []config.AuthorityPeer{stalePeer, freshPeer}, eng3)
	ctx3, cancel3 := context.WithCancel(ctx)
	done3 := make(chan error, 1)
	go func() { done3 <- d3.Run(ctx3) }()
	_ = eng3.waitApplied(t, 5*time.Second) // restored 2 users
	updated := eng3.waitApplied(t, 5*time.Second)
	cancel3()
	if err := <-done3; err != nil {
		t.Fatalf("d3.Run: %v", err)
	}
	if len(updated.Inbounds[0].Users) != 3 {
		t.Fatalf("after [stale, fresh] update: users=%d, want 3", len(updated.Inbounds[0].Users))
	}
	_ = d3.Close()
}
