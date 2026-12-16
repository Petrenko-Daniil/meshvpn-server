package node_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
)

type testClock struct {
	offset atomic.Int64
}

func (c *testClock) Now() int64 { return time.Now().UnixMilli() + c.offset.Load() }
func (c *testClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type testRand struct{}

func (testRand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}
func (r testRand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}
func (testRand) Read(p []byte) (int, error) { return rand.Read(p) }

func freeTCPAddr(t *testing.T) (netip.Addr, uint16, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := ln.Addr().(*net.TCPAddr)
	_ = ln.Close()
	return netip.MustParseAddr("127.0.0.1"), uint16(ap.Port), ap.String() //nolint:gosec // port from net.TCPAddr
}

func makeSeedKey(t *testing.T, seedByte byte) crypto.PrivateKey {
	t.Helper()
	k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAuthorityAndNodeConvergeUsersWithinOneSyncRound(t *testing.T) {
	t.Parallel()
	clk := &testClock{}

	// Initialize node keys via keys.InitKeys.
	nodeKeyDir := filepath.Join(t.TempDir(), "node-keys")
	if _, err := keys.InitKeys(nodeKeyDir, keys.InitOptions{Rand: rand.Reader}); err != nil {
		t.Fatal(err)
	}
	nodeKS, err := keys.LoadKeys(nodeKeyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeKS.Close()

	// Initialize authority keys.
	authKeyDir := filepath.Join(t.TempDir(), "auth-keys")
	if _, err := keys.InitKeys(authKeyDir, keys.InitOptions{WithAuthority: true, Rand: rand.Reader}); err != nil {
		t.Fatal(err)
	}
	authKS, err := keys.LoadKeys(authKeyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer authKS.Close()

	root := makeSeedKey(t, 0x01)
	admin := makeSeedKey(t, 0x02)
	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "loopback-net", ChainThreshold: 100},
		Created: 1000,
	}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addAdmin := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:write", "users:write"),
		Created: 1001,
	}
	_ = addAdmin.Sign(root)
	addAdminRaw, _ := addAdmin.Encode()
	h1, _ := addAdmin.Hash()

	addIss := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h1[:],
		Key:     mkDef(*authKS.IssuerKey, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: 1002,
	}
	_ = addIss.Sign(root)
	addIssRaw, _ := addIss.Encode()
	head, _ := addIss.Hash()

	st := sync.NewMemStore()
	for _, aum := range [][]byte{genRaw, addAdminRaw, addIssRaw} {
		if _, _, err := st.AddAUM(aum); err != nil {
			t.Fatal(err)
		}
	}

	master := bytes.Repeat([]byte{0x55}, 32)
	credSec, _ := creds.CredSecret(master, netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	subSec, _ := creds.SubSecret(master, netID[:], 1)
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	sec.HasSubSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)
	copy(sec.SubSecret[:], subSec)

	adminPub := admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	authSignPub := authKS.SignKey.Public()
	nodeSignPub := nodeKS.SignKey.Public()
	var seq uint64
	var prevOp []byte
	signOp := func(entType uint8, entID []byte, action uint8, fields map[uint64]any) []byte {
		seq++
		var f map[uint64]cbor.RawMessage
		if fields != nil {
			f = make(map[uint64]cbor.RawMessage, len(fields))
			for k, v := range fields {
				b, err := cbor.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				f[k] = b
			}
		}
		op := &oplog.Op{
			Version:      1,
			Network:      netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prevOp,
			TrustHead:    head[:],
			Time:         hlc.New(clk.Now()+int64(seq), 0).Uint64(), //nolint:gosec // small test seq
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: entType, ID: entID},
				Action: action,
				Fields: f,
			},
		}
		if err := op.Sign(admin); err != nil {
			t.Fatal(err)
		}
		raw, _ := op.Encode()
		h, _ := op.Hash()
		prevOp = h[:]
		return raw
	}

	// Register authority node and worker node in oplog.
	_, _ = st.IngestOp(netID, signOp(oplog.EntityNode, authKS.NodeID[:], oplog.ActionPut, map[uint64]any{
		oplog.NodeSignKey: authSignPub[:],
		oplog.NodeRoles:   []string{"authority"},
	}))
	nodeBoxPK := nodeKS.BoxKey.Public()
	_, _ = st.IngestOp(netID, signOp(oplog.EntityNode, nodeKS.NodeID[:], oplog.ActionPut, map[uint64]any{
		oplog.NodeSignKey: nodeSignPub[:],
		oplog.NodeBoxKey:  nodeBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
	}))

	authSrv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:   netID,
		AuthorityID: authKS.NodeID,
		SignKey:     authKS.SignKey,
		IssuerKey:   *authKS.IssuerKey,
		ListenAddr:  "127.0.0.1:0",
		Store:       st,
		Clock:       clk,
		Rand:        testRand{},
		Secrets:     sec,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := authSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = authSrv.Close() }()

	// Build real meshbox.Server + Adapter + Node Daemon with ProbeSink.
	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := srvengine.NewAdapter(mbSrv, nodeKS)
	if err != nil {
		t.Fatal(err)
	}

	inAddr, inPort, _ := freeTCPAddr(t)
	stub := &srvnode.StubCompiler{
		Inbounds: []srvnode.InboundTemplate{{
			Tag:        "xhttp-in",
			Transport:  corenode.XHTTP,
			ListenAddr: inAddr,
			ListenPort: inPort,
			Params: corenode.TransportParams{
				Reality: &corenode.RealityParams{
					Dest:        "127.0.0.1:443",
					ServerNames: []string{"example.test"},
					PrivateKey:  "reality/0",
					ShortIDs:    []string{"0a"},
				},
				XHTTP: &corenode.XHTTPParams{
					Path: "/xs",
					Mode: corenode.XHTTPStreamUp,
				},
			},
		}},
		ProbeSink: corenode.ProbeSink{
			Enabled: true,
			Port:    18480,
			Addrs:   []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		},
	}

	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID: netID,
		NodeID:    nodeKS.NodeID,
		SignKey:   nodeKS.SignKey,
		BoxKey:    nodeKS.BoxKey,
		Authorities: []config.AuthorityPeer{{
			NodeID:  hex.EncodeToString(authKS.NodeID[:]),
			URL:     "https://" + authSrv.Addr(),
			SignKey: hex.EncodeToString(authSignPub[:]),
		}},
		PollInterval: 40 * time.Millisecond,
		PollJitter:   0,
		ProbeSink: config.ProbeSinkConfig{
			Enabled:    true,
			ListenAddr: "127.0.0.1:0",
		},
		Engine:   eng,
		Compiler: stub,
		Clock:    clk,
		Rand:     testRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nd.StartProbeSink(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nd.Close() }()

	// Initial sync: 0 users.
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("initial SyncOnce: %v", err)
	}
	users, err := eng.Server().Users("xhttp-in")
	if err != nil || len(users) != 0 {
		t.Fatalf("initial users = (%+v, %v), want 0", users, err)
	}

	// Admin submits User + Device ops via HTTPS SubmitOp.
	adminCert, err := keys.Ed25519LeafCert(admin, rand.Reader, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	adminHTTP := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				Certificates:       []tls.Certificate{adminCert},
				InsecureSkipVerify: true, //nolint:gosec // loopback test
			},
		},
	}
	submitOp := func(rawOp []byte) {
		req := &sync.SubmitOpRequest{Version: 1, NetworkID: netID[:], Op: rawOp}
		b, _ := req.Encode()
		resp, err := adminHTTP.Post("https://"+authSrv.Addr()+sync.PathSubmitOp, "application/cbor", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("SubmitOp status=%d body=%x", resp.StatusCode, rb)
		}
		sr, err := sync.DecodeSubmitOpResponse(rb)
		if err != nil || sr.Status != sync.SubmitAccepted {
			t.Fatalf("SubmitOpResponse = (%+v, %v), want accepted", sr, err)
		}
	}

	userID := bytes.Repeat([]byte{0x22}, 16)
	devID := []byte("dev-slot-0")
	var devBoxPK crypto.BoxPublicKey
	copy(devBoxPK[:], bytes.Repeat([]byte{0x33}, 32))

	submitOp(signOp(oplog.EntityUser, userID, oplog.ActionPut, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	}))
	submitOp(signOp(oplog.EntityDevice, devID, oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser:    userID,
		oplog.DeviceBoxKey:  devBoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	}))

	// One node sync round must verify the bundle, decrypt K_N[1], derive uid_N:0,
	// and apply the user to meshbox.Server.
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce after SubmitOp: %v", err)
	}
	users, err = eng.Server().Users("xhttp-in")
	if err != nil || len(users) != 1 {
		t.Fatalf("users after 1 sync round = (%+v, %v), want 1 user", users, err)
	}
	wantUID, _ := creds.UID(pseudoSec, nodeKS.NodeID[:], userID)
	wantPrefix := hex.EncodeToString(wantUID) + ":0#"
	if !strings.HasPrefix(users[0].Key, wantPrefix) {
		t.Fatalf("user key = %q, want prefix %q", users[0].Key, wantPrefix)
	}

	// Revoke the device via SubmitOp -> one sync round removes user from meshbox.
	submitOp(signOp(oplog.EntityDevice, devID, oplog.ActionRevoke, nil))
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce after revoke: %v", err)
	}
	users, err = eng.Server().Users("xhttp-in")
	if err != nil || len(users) != 0 {
		t.Fatalf("users after revoke = (%+v, %v), want 0 users", users, err)
	}

	// Verify probe sink responds and counts.
	resp, err := http.Get("http://" + nd.ProbeSinkAddr() + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || nd.ProbeStats().Ping != 1 {
		t.Fatalf("probe sink status=%d stats=%+v", resp.StatusCode, nd.ProbeStats())
	}
}

type mockEngine struct {
	applied  []corenode.DesiredNode
	failWith error
	closed   bool
}

func (m *mockEngine) Apply(_ context.Context, d corenode.DesiredNode) error {
	if m.failWith != nil {
		err := m.failWith
		m.failWith = nil
		return err
	}
	m.applied = append(m.applied, d.Clone())
	return nil
}
func (m *mockEngine) KillSessions(context.Context, string) (int, error) { return 0, nil }
func (m *mockEngine) Sessions(context.Context) ([]corenode.SessionInfo, error) {
	return nil, nil
}
func (m *mockEngine) Close() error { m.closed = true; return nil }

type staticCompiler struct {
	gen atomic.Uint64
}

func (s *staticCompiler) CompileNode(_ context.Context, ver *bundle.Verified, nodeKeys map[uint64][bundle.NodeKeySize]byte, _ int64) (srvnode.CompileResult, error) {
	g := s.gen.Add(1)
	var users []corenode.User
	if len(nodeKeys) > 0 {
		users = []corenode.User{{
			Key:   strings.Repeat("a", 32) + ":0",
			Creds: []corenode.Credential{{Password: "pass-gen"}},
		}}
	}
	return srvnode.CompileResult{
		Desired: corenode.DesiredNode{
			NodeID:       hex.EncodeToString(ver.Bundle.Audience.ID),
			Generation:   g,
			BundleDigest: ver.BundleHash,
			Inbounds: []corenode.Inbound{{
				Tag:        "hy2",
				Transport:  corenode.Hysteria2,
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				ListenPort: 1443,
				Params:     corenode.TransportParams{Hysteria2: &corenode.Hysteria2Params{Cert: "hy2/tls"}},
				Users:      users,
			}},
		},
	}, nil
}

func TestNodeRollbackOnErrApplyPartialAndKeyExpiry(t *testing.T) {
	t.Parallel()
	clk := &testClock{}
	authSign := makeSeedKey(t, 0x10)
	issuer := makeSeedKey(t, 0x11)
	root := makeSeedKey(t, 0x12)
	nodeSign := makeSeedKey(t, 0x13)
	var boxSK crypto.BoxPrivateKey
	copy(boxSK[:], bytes.Repeat([]byte{0x14}, 32))
	boxPK := boxSK.Public()

	nodePub := nodeSign.Public()
	nodeIDBytes, _ := creds.NodeID(nodePub[:])
	var nodeID [32]byte
	copy(nodeID[:], nodeIDBytes)

	authPub := authSign.Public()
	authIDBytes, _ := creds.NodeID(authPub[:])
	var authID [32]byte
	copy(authID[:], authIDBytes)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	gen := &chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: mkDef(root, chain.RoleRoot, 100, chain.ScopeChain), Params: &chain.Params{NetworkName: "rb", ChainThreshold: 100}, Created: 1000}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addIss := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: netID[:], Key: mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"), Created: 1001}
	_ = addIss.Sign(root)
	addIssRaw, _ := addIss.Encode()
	head, _ := addIss.Hash()

	st := sync.NewMemStore()
	_, _, _ = st.AddAUM(genRaw)
	_, _, _ = st.AddAUM(addIssRaw)

	// Register node in oplog via root (wait: root needs nodes:write? No, add admin).
	admin := makeSeedKey(t, 0x15)
	addAdm := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: head[:], Key: mkDef(admin, chain.RoleAdmin, 10, "nodes:write"), Created: 1002}
	_ = addAdm.Sign(root)
	addAdmRaw, _ := addAdm.Encode()
	_, _, _ = st.AddAUM(addAdmRaw)
	head, _ = addAdm.Hash()

	admPub := admin.Public()
	admKID := chain.KeyIDOf(chain.KeyTypeEd25519, admPub[:])
	fSK, _ := cbor.Marshal(nodePub[:])
	fBK, _ := cbor.Marshal(boxPK[:])
	op := &oplog.Op{
		Version: 1, Network: netID[:], Author: oplog.SignerID{Key: admKID[:], Incarnation: 1}, Seq: 1,
		TrustHead: head[:], Time: hlc.New(clk.Now(), 0).Uint64(),
		Body: oplog.OpBody{Entity: oplog.EntityRef{Type: oplog.EntityNode, ID: nodeID[:]}, Action: oplog.ActionPut, Fields: map[uint64]cbor.RawMessage{
			oplog.NodeSignKey: fSK,
			oplog.NodeBoxKey:  fBK,
		}},
	}
	_ = op.Sign(admin)
	opHash, _ := op.Hash()
	opRaw, _ := op.Encode()
	if res, err := st.IngestOp(netID, opRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(1): res=%+v err=%v", res, err)
	}

	master := bytes.Repeat([]byte{0x77}, 32)
	credSec, _ := creds.CredSecret(master, netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)

	authSrv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:   netID,
		AuthorityID: authID,
		SignKey:     authSign,
		IssuerKey:   issuer,
		ListenAddr:  "127.0.0.1:0",
		Store:       st,
		Clock:       clk,
		Rand:        testRand{},
		Secrets:     sec,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := authSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = authSrv.Close() }()

	me := &mockEngine{}
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID: netID,
		NodeID:    nodeID,
		SignKey:   nodeSign,
		BoxKey:    boxSK,
		// The second authority is unreachable: its error must not hide the
		// apply failure reported for the first one.
		Authorities: []config.AuthorityPeer{
			{URL: "https://" + authSrv.Addr(), SignKey: hex.EncodeToString(authPub[:])},
			{URL: "https://127.0.0.1:1", SignKey: hex.EncodeToString(authPub[:])},
		},
		Engine:   me,
		Compiler: &staticCompiler{},
		Clock:    clk,
		Rand:     testRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nd.Close() }()

	// 1st sync succeeds -> Generation 1 applied.
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("1st SyncOnce: %v", err)
	}
	if len(me.applied) != 1 || me.applied[0].Generation != 1 {
		t.Fatalf("applied = %+v, want [gen=1]", me.applied)
	}

	// Force a new bundle by updating node tags and injecting ErrApplyPartial.
	fTags, _ := cbor.Marshal([]string{"v2"})
	op2 := &oplog.Op{
		Version: 1, Network: netID[:], Author: oplog.SignerID{Key: admKID[:], Incarnation: 1}, Seq: 2,
		PrevByAuthor: opHash[:],
		TrustHead:    head[:], Time: hlc.New(clk.Now()+10, 0).Uint64(),
		Body: oplog.OpBody{Entity: oplog.EntityRef{Type: oplog.EntityNode, ID: nodeID[:]}, Action: oplog.ActionPut, Fields: map[uint64]cbor.RawMessage{
			oplog.NodeTags: fTags,
		}},
	}
	_ = op2.Sign(admin)
	op2Raw, _ := op2.Encode()
	if res, err := st.IngestOp(netID, op2Raw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(2): res=%+v err=%v", res, err)
	}

	me.failWith = corenode.ErrApplyPartial
	err = nd.SyncOnce(ctx)
	if !errors.Is(err, corenode.ErrApplyPartial) {
		t.Fatalf("2nd SyncOnce err = %v, want ErrApplyPartial", err)
	}
	// Rollback should have re-applied lastGood (Generation 1).
	if len(me.applied) != 2 || me.applied[1].Generation != 1 {
		t.Fatalf("after rollback applied = %+v, want rollback to gen=1", me.applied)
	}
	last, ok := nd.LastApplied()
	if !ok || last.Generation != 1 {
		t.Fatalf("LastApplied = (%+v, %v), want gen=1", last, ok)
	}
}

func TestNodeDropsExpiredKeyGenerationOffline(t *testing.T) {
	t.Parallel()
	clk := &testClock{}
	authSign := makeSeedKey(t, 0x20)
	issuer := makeSeedKey(t, 0x21)
	root := makeSeedKey(t, 0x22)
	admin := makeSeedKey(t, 0x23)
	nodeSign := makeSeedKey(t, 0x24)
	var boxSK crypto.BoxPrivateKey
	copy(boxSK[:], bytes.Repeat([]byte{0x25}, 32))
	boxPK := boxSK.Public()

	nodePub := nodeSign.Public()
	nodeIDBytes, _ := creds.NodeID(nodePub[:])
	var nodeID [32]byte
	copy(nodeID[:], nodeIDBytes)

	authPub := authSign.Public()
	authIDBytes, _ := creds.NodeID(authPub[:])
	var authID [32]byte
	copy(authID[:], authIDBytes)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	gen := &chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: mkDef(root, chain.RoleRoot, 100, chain.ScopeChain), Params: &chain.Params{NetworkName: "exp", ChainThreshold: 100}, Created: 1000}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addIss := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: netID[:], Key: mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"), Created: 1001}
	_ = addIss.Sign(root)
	addIssRaw, _ := addIss.Encode()
	h1, _ := addIss.Hash()

	addAdm := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: h1[:], Key: mkDef(admin, chain.RoleAdmin, 10, "nodes:write", "users:write"), Created: 1002}
	_ = addAdm.Sign(root)
	addAdmRaw, _ := addAdm.Encode()
	head, _ := addAdm.Hash()

	st := sync.NewMemStore()
	_, _, _ = st.AddAUM(genRaw)
	_, _, _ = st.AddAUM(addIssRaw)
	_, _, _ = st.AddAUM(addAdmRaw)

	admPub := admin.Public()
	admKID := chain.KeyIDOf(chain.KeyTypeEd25519, admPub[:])
	var prevOp []byte
	addOp := func(seq uint64, entType uint8, entID []byte, fields map[uint64]any) {
		f := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, _ := cbor.Marshal(v)
			f[k] = b
		}
		op := &oplog.Op{
			Version: 1, Network: netID[:], Author: oplog.SignerID{Key: admKID[:], Incarnation: 1}, Seq: seq,
			PrevByAuthor: prevOp,
			TrustHead:    head[:], Time: hlc.New(clk.Now()+int64(seq), 0).Uint64(), //nolint:gosec // small test seq
			Body: oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: entID}, Action: oplog.ActionPut, Fields: f},
		}
		_ = op.Sign(admin)
		raw, _ := op.Encode()
		h, _ := op.Hash()
		prevOp = h[:]
		res, err := st.IngestOp(netID, raw)
		if err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp: res=%+v err=%v", res, err)
		}
	}

	userID := bytes.Repeat([]byte{0x26}, 16)
	devID := []byte("dev-exp")
	var devBoxPK crypto.BoxPublicKey
	copy(devBoxPK[:], bytes.Repeat([]byte{0x27}, 32))
	addOp(1, oplog.EntityNode, nodeID[:], map[uint64]any{oplog.NodeSignKey: nodePub[:], oplog.NodeBoxKey: boxPK[:]})
	addOp(2, oplog.EntityUser, userID, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)})
	addOp(3, oplog.EntityDevice, devID, map[uint64]any{oplog.DeviceUser: userID, oplog.DeviceBoxKey: devBoxPK[:], oplog.DeviceKind: uint64(3), oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0)})

	master := bytes.Repeat([]byte{0x88}, 32)
	prevCredSec, _ := creds.CredSecret(master, netID[:], 1)
	curCredSec, _ := creds.CredSecret(master, netID[:], 2)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	var prevArr [32]byte
	copy(prevArr[:], prevCredSec)

	nowSec := uint64(max(int64(0), clk.Now()/1000)) //nolint:gosec // non-negative Unix seconds
	var sec authority.SecretsSnapshot
	sec.SecretGen = 2
	sec.GRotatedAtUnix = nowSec
	sec.GGraceSec = 10
	sec.PrevCredSecret = &prevArr
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	copy(sec.CredSecret[:], curCredSec)
	copy(sec.PseudoSecret[:], pseudoSec)

	authSrv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:   netID,
		AuthorityID: authID,
		SignKey:     authSign,
		IssuerKey:   issuer,
		ListenAddr:  "127.0.0.1:0",
		Store:       st,
		Clock:       clk,
		Rand:        testRand{},
		Secrets:     sec,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := authSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}

	me := &mockEngine{}
	stub := &srvnode.StubCompiler{
		Inbounds: []srvnode.InboundTemplate{{
			Tag:        "hy2",
			Transport:  corenode.Hysteria2,
			ListenAddr: netip.MustParseAddr("127.0.0.1"),
			ListenPort: 2443,
			Params:     corenode.TransportParams{Hysteria2: &corenode.Hysteria2Params{Cert: "hy2/tls"}},
		}},
	}
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:   netID,
		NodeID:      nodeID,
		SignKey:     nodeSign,
		BoxKey:      boxSK,
		Authorities: []config.AuthorityPeer{{URL: "https://" + authSrv.Addr(), SignKey: hex.EncodeToString(authPub[:])}},
		Engine:      me,
		Compiler:    stub,
		Clock:       clk,
		Rand:        testRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nd.Close() }()

	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if len(me.applied) == 0 || len(me.applied[0].Inbounds) == 0 || len(me.applied[0].Inbounds[0].Users) == 0 {
		t.Fatalf("unexpected applied state: %+v", me.applied)
	}
	// During g_grace, slot must carry 2 credentials (g=1 and g=2).
	if got := len(me.applied[0].Inbounds[0].Users[0].Creds); got != 2 {
		t.Fatalf("creds during grace = %d, want 2", got)
	}

	// Shut down authority completely, advance clock past g_grace, and sync offline.
	_ = authSrv.Close()
	clk.offset.Store(20_000) // +20s > GGrace(10s)
	_ = nd.SyncOnce(ctx)

	if len(me.applied) != 2 {
		t.Fatalf("expected offline recompute after grace expiry, applied count = %d", len(me.applied))
	}
	if got := len(me.applied[1].Inbounds[0].Users[0].Creds); got != 1 {
		t.Fatalf("creds after grace expiry = %d, want 1", got)
	}
}

func TestDefaultCompilerOfflineGraceExpiry(t *testing.T) {
	t.Parallel()
	clk := &testClock{}

	root := makeSeedKey(t, 0x31)
	issuer := makeSeedKey(t, 0x32)
	admin := makeSeedKey(t, 0x33)
	authSign := makeSeedKey(t, 0x34)
	nodeSign := makeSeedKey(t, 0x35)
	var boxSK crypto.BoxPrivateKey
	copy(boxSK[:], bytes.Repeat([]byte{0x36}, 32))
	boxPK := boxSK.Public()

	nodePub := nodeSign.Public()
	nodeIDBytes, _ := creds.NodeID(nodePub[:])
	var nodeID [32]byte
	copy(nodeID[:], nodeIDBytes)

	authPub := authSign.Public()
	authIDBytes, _ := creds.NodeID(authPub[:])
	var authID [32]byte
	copy(authID[:], authIDBytes)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	gen := &chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: mkDef(root, chain.RoleRoot, 100, chain.ScopeChain), Params: &chain.Params{NetworkName: "exp-compile", ChainThreshold: 100}, Created: 1000}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addIss := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: netID[:], Key: mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"), Created: 1001}
	_ = addIss.Sign(root)
	addIssRaw, _ := addIss.Encode()
	h1, _ := addIss.Hash()

	addAdm := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: h1[:], Key: mkDef(admin, chain.RoleAdmin, 10, "nodes:write", "users:write"), Created: 1002}
	_ = addAdm.Sign(root)
	addAdmRaw, _ := addAdm.Encode()
	head, _ := addAdm.Hash()

	st := sync.NewMemStore()
	_, _, _ = st.AddAUM(genRaw)
	_, _, _ = st.AddAUM(addIssRaw)
	_, _, _ = st.AddAUM(addAdmRaw)

	admPub := admin.Public()
	admKID := chain.KeyIDOf(chain.KeyTypeEd25519, admPub[:])
	var prevOp []byte
	addOp := func(seq uint64, entType uint8, entID []byte, fields map[uint64]any) {
		f := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, _ := cbor.Marshal(v)
			f[k] = b
		}
		op := &oplog.Op{
			Version: 1, Network: netID[:], Author: oplog.SignerID{Key: admKID[:], Incarnation: 1}, Seq: seq,
			PrevByAuthor: prevOp,
			TrustHead:    head[:], Time: hlc.New(clk.Now()+int64(seq), 0).Uint64(), //nolint:gosec // small test seq
			Body: oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: entID}, Action: oplog.ActionPut, Fields: f},
		}
		_ = op.Sign(admin)
		raw, _ := op.Encode()
		h, _ := op.Hash()
		prevOp = h[:]
		res, err := st.IngestOp(netID, raw)
		if err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp: res=%+v err=%v", res, err)
		}
	}

	userID := bytes.Repeat([]byte{0x46}, 16)
	devID := []byte("dev-compile-exp")
	var devBoxPK crypto.BoxPublicKey
	copy(devBoxPK[:], bytes.Repeat([]byte{0x47}, 32))
	_, realityPK, _ := crypto.GenerateBoxKey(rand.Reader)

	addOp(1, oplog.EntityNetwork, netID[:], map[uint64]any{
		oplog.NetworkName:          "exp-compile",
		oplog.NetworkOverlayPrefix: "100.64.0.0/16",
	})
	addOp(2, oplog.EntityTransportProfile, []byte("reality-p"), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams:   map[string]any{"security": "reality", "sni": "www.example.com", "short_id": []byte{0x01, 0x02}},
	})
	addOp(3, oplog.EntityNode, nodeID[:], map[uint64]any{
		oplog.NodeSignKey: nodePub[:],
		oplog.NodeBoxKey:  boxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeEndpoints: []map[uint64]any{{
			1: []byte("ep1"),
			2: []byte{192, 0, 2, 10},
			3: uint64(443),
			4: []byte("reality-p"),
			5: []byte("default"),
		}},
		oplog.NodeReality: map[uint64]any{
			1: realityPK[:],
			2: [][]byte{{0x01, 0x02}},
		},
	})
	addOp(4, oplog.EntityUser, userID, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)})
	addOp(5, oplog.EntityDevice, devID, map[uint64]any{oplog.DeviceUser: userID, oplog.DeviceBoxKey: devBoxPK[:], oplog.DeviceKind: uint64(3), oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0)})

	master := bytes.Repeat([]byte{0x89}, 32)
	prevCredSec, _ := creds.CredSecret(master, netID[:], 1)
	curCredSec, _ := creds.CredSecret(master, netID[:], 2)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	var prevArr [32]byte
	copy(prevArr[:], prevCredSec)

	nowSec := uint64(max(int64(0), clk.Now()/1000)) //nolint:gosec // non-negative Unix seconds
	var sec authority.SecretsSnapshot
	sec.SecretGen = 2
	sec.GRotatedAtUnix = nowSec
	sec.GGraceSec = 10
	sec.PrevCredSecret = &prevArr
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	copy(sec.CredSecret[:], curCredSec)
	copy(sec.PseudoSecret[:], pseudoSec)

	authSrv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:   netID,
		AuthorityID: authID,
		SignKey:     authSign,
		IssuerKey:   issuer,
		ListenAddr:  "127.0.0.1:0",
		Store:       st,
		Clock:       clk,
		Rand:        testRand{},
		Secrets:     sec,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := authSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}

	me := &mockEngine{}
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:   netID,
		NodeID:      nodeID,
		SignKey:     nodeSign,
		BoxKey:      boxSK,
		Authorities: []config.AuthorityPeer{{URL: "https://" + authSrv.Addr(), SignKey: hex.EncodeToString(authPub[:])}},
		Engine:      me,
		Compiler:    &srvnode.DefaultCompiler{},
		Clock:       clk,
		Rand:        testRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nd.Close() }()

	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if len(me.applied) == 0 || len(me.applied[0].Inbounds) == 0 || len(me.applied[0].Inbounds[0].Users) == 0 {
		t.Fatalf("unexpected applied state: %+v", me.applied)
	}
	if got := len(me.applied[0].Inbounds[0].Users[0].Creds); got != 2 {
		t.Fatalf("creds during grace = %d, want 2", got)
	}

	_ = authSrv.Close()
	clk.offset.Store(20_000) // +20s > GGrace(10s)
	_ = nd.SyncOnce(ctx)

	if len(me.applied) != 2 {
		t.Fatalf("expected offline recompute after grace expiry, applied count = %d", len(me.applied))
	}
	if got := len(me.applied[1].Inbounds[0].Users[0].Creds); got != 1 {
		t.Fatalf("creds after grace expiry = %d, want 1", got)
	}
}
