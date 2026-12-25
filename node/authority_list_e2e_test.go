package node_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/netip"
	"slices"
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

func TestNodeLearnsNewAuthorityFromBundleAndSurvivesReplacement(t *testing.T) {
	t.Parallel()
	f := newNodePersistenceFixture(t, 0xb0)
	root := makeSeedKey(t, 0xb0)

	auth2Sign := makeSeedKey(t, 0xba)
	auth2Pub := auth2Sign.Public()
	auth2IDBytes, _ := creds.NodeID(auth2Pub[:])
	var auth2ID [32]byte
	copy(auth2ID[:], auth2IDBytes)
	issuer2 := makeSeedKey(t, 0xbb)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, label string, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Label: label, Scopes: scopes}
	}
	addIss2 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: f.head[:],
		Key:     mkDef(issuer2, chain.RoleService, 0, "authority "+hex.EncodeToString(auth2ID[:]), "awg:lease", "bundle:issue"),
		Created: 1003,
	}
	if err := addIss2.Sign(root); err != nil {
		t.Fatal(err)
	}
	addIss2Raw, _ := addIss2.Encode()
	if _, _, err := f.st.AddAUM(addIss2Raw); err != nil {
		t.Fatal(err)
	}
	newHead, _ := addIss2.Hash()
	f.head = newHead

	master := bytes.Repeat([]byte{0xb6}, 32)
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

	// Start auth2 first so we know its listen URL.
	st2 := sync.NewMemStore()
	baseAUMs, err := f.st.ChainPath(f.head)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range baseAUMs {
		if _, _, err := st2.AddAUM(raw); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range f.st.OpHashes() {
		copies, _ := f.st.GetOps(h)
		for _, raw := range copies {
			_, _ = st2.IngestOp(f.netID, raw)
		}
	}
	auth2 := startAuth(auth2ID, auth2Sign, issuer2, st2)
	auth1 := startAuth(f.authID, f.authSign, makeSeedKey(t, 0xb1), f.st)

	// Publish an AuthorityList naming auth2 (NOT auth1).
	entries := []oplog.AuthorityEntry{{
		NodeID:  bytes.Clone(auth2ID[:]),
		SignKey: bytes.Clone(auth2Pub[:]),
		URLs:    []oplog.AuthorityURL{{URL: "https://" + auth2.Addr()}},
	}}
	slices.SortFunc(entries, func(a, b oplog.AuthorityEntry) int { return bytes.Compare(a.NodeID, b.NodeID) })
	rawEntries, err := cbor.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	listOp := &oplog.Op{
		Version:      1,
		Network:      f.netID[:],
		Author:       oplog.SignerID{Key: f.admKID[:], Incarnation: 1},
		Seq:          f.opSeq + 1,
		PrevByAuthor: f.prevOp,
		TrustHead:    f.head[:],
		Time:         hlc.New(f.clk.Now()+1000, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityAuthorityList, ID: f.netID[:]},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.AuthorityListEntries: rawEntries},
		},
	}
	if err := listOp.Sign(f.admin); err != nil {
		t.Fatal(err)
	}
	listRaw, err := listOp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	listHash, _ := listOp.Hash()
	if res, err := f.st.IngestOp(f.netID, listRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(list) on auth1: res=%+v err=%v", res, err)
	}
	if res, err := st2.IngestOp(f.netID, listRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(list) on auth2: res=%+v err=%v", res, err)
	}

	// Add a second user on auth2 only, so we can prove the node fetched from auth2.
	user2 := bytes.Repeat([]byte{0xbd}, 16)
	var dev2BoxPK crypto.BoxPublicKey
	copy(dev2BoxPK[:], bytes.Repeat([]byte{0xbe}, 32))
	addOp := func(st *sync.MemStore, seq uint64, prev []byte, entType uint8, entID []byte, fields map[uint64]any) []byte {
		enc := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, _ := cbor.Marshal(v)
			enc[k] = b
		}
		op := &oplog.Op{
			Version:      1,
			Network:      f.netID[:],
			Author:       oplog.SignerID{Key: f.admKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    f.head[:],
			Time:         hlc.New(f.clk.Now()+int64(seq)*100, 0).Uint64(), //nolint:gosec // small test seq
			Body:         oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: entID}, Action: oplog.ActionPut, Fields: enc},
		}
		if err := op.Sign(f.admin); err != nil {
			t.Fatal(err)
		}
		raw, _ := op.Encode()
		h, _ := op.Hash()
		if res, err := st.IngestOp(f.netID, raw); err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp(seq=%d): res=%+v err=%v", seq, res, err)
		}
		return h[:]
	}
	u2Hash := addOp(st2, f.opSeq+2, listHash[:], oplog.EntityUser, user2, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	addOp(st2, f.opSeq+3, u2Hash, oplog.EntityDevice, []byte("dev-adr42-2"), map[uint64]any{
		oplog.DeviceUser:    user2,
		oplog.DeviceBoxKey:  dev2BoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})

	newNode := func(stateDir string, eng corenode.ServerEngine) *srvnode.Daemon {
		d, err := srvnode.NewDaemon(srvnode.Config{
			NetworkID:    f.netID,
			NodeID:       f.nodeID,
			SignKey:      f.nodeSign,
			BoxKey:       f.nodeBoxSK,
			Authorities:  []config.AuthorityPeer{{URL: "https://" + auth1.Addr(), SignKey: hex.EncodeToString(f.authPub[:])}},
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

	stateDir := t.TempDir()
	ctx := context.Background()

	// 1. Node starts knowing ONLY auth1; first sync receives AuthorityList naming auth2.
	d1 := newNode(stateDir, newSyncMockEngine())
	if err := d1.SyncOnce(ctx); err != nil {
		t.Fatalf("d1.SyncOnce: %v", err)
	}
	_ = d1.Close()

	// 2. Shut down auth1 completely. Restart node still configured with ONLY dead auth1.
	// It must restore authority_list.json, discover auth2, and pull user2!
	_ = auth1.Close()
	eng2 := newSyncMockEngine()
	d2 := newNode(stateDir, eng2)
	ctx2, cancel2 := context.WithCancel(ctx)
	done2 := make(chan error, 1)
	go func() { done2 <- d2.Run(ctx2) }()
	_ = eng2.waitApplied(t, 5*time.Second)        // restored bundle from auth1 (1 user)
	updated := eng2.waitApplied(t, 5*time.Second) // fetched bundle from auth2 (2 users)
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("d2.Run: %v", err)
	}
	if len(updated.Inbounds[0].Users) != 2 {
		t.Fatalf("after auth1 retired, node got %d users from auth2, want 2", len(updated.Inbounds[0].Users))
	}
	_ = d2.Close()

	// 3. All authorities blocked/down (even past NotAfter): node keeps working
	// on its installed bundle and can restart offline without losing users.
	_ = auth2.Close()
	f.clk.offset.Add((48 * time.Hour).Milliseconds()) // past 24h bundle NotAfter
	eng3 := newSyncMockEngine()
	d3 := newNode(stateDir, eng3)
	ctx3, cancel3 := context.WithCancel(ctx)
	done3 := make(chan error, 1)
	go func() { done3 <- d3.Run(ctx3) }()
	offlineApplied := eng3.waitApplied(t, 5*time.Second)
	if len(offlineApplied.Inbounds[0].Users) != 2 {
		t.Fatalf("offline restart with all authorities blocked got %d users, want 2", len(offlineApplied.Inbounds[0].Users))
	}
	// SyncOnce while all authorities are blocked fails cleanly and preserves
	// the last applied DesiredNode.
	if err := d3.SyncOnce(ctx3); err == nil {
		t.Fatal("expected SyncOnce to fail when all authorities are blocked")
	}
	last, ok := d3.LastApplied()
	if !ok || len(last.Inbounds[0].Users) != 2 {
		t.Fatalf("installed bundle state altered while all authorities blocked: ok=%v users=%d", ok, len(last.Inbounds[0].Users))
	}
	cancel3()
	if err := <-done3; err != nil {
		t.Fatalf("d3.Run: %v", err)
	}
	_ = d3.Close()
}
