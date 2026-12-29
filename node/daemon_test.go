package node_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/extsub"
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

	// Initial sync: 0 users. Re-pick the inbound port if another parallel test
	// or ephemeral socket claimed it between freeTCPAddr and eng.Apply.
	const maxPortAttempts = 16
	for attempt := 1; ; attempt++ {
		if err := nd.SyncOnce(ctx); err != nil {
			if attempt < maxPortAttempts && strings.Contains(err.Error(), "address already in use") {
				inAddr, inPort, _ = freeTCPAddr(t)
				stub.Inbounds[0].ListenAddr = inAddr
				stub.Inbounds[0].ListenPort = inPort
				continue
			}
			t.Fatalf("initial SyncOnce: %v", err)
		}
		break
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

type nodePersistenceFixture struct {
	clk       *testClock
	netID     chain.Hash
	nodeID    [32]byte
	nodeSign  crypto.PrivateKey
	nodeBoxSK crypto.BoxPrivateKey
	authID    [32]byte
	authSign  crypto.PrivateKey
	authPub   crypto.PublicKey
	admin     crypto.PrivateKey
	admKID    chain.KeyID
	head      chain.Hash
	st        *sync.MemStore
	authSrv   *authority.Server
	userID    []byte
	pseudoSec []byte

	opSeq  uint64
	prevOp []byte
}

func newNodePersistenceFixture(t *testing.T, seedBase byte) *nodePersistenceFixture {
	t.Helper()
	clk := &testClock{}
	root := makeSeedKey(t, seedBase)
	issuer := makeSeedKey(t, seedBase+1)
	admin := makeSeedKey(t, seedBase+2)
	authSign := makeSeedKey(t, seedBase+3)
	nodeSign := makeSeedKey(t, seedBase+4)
	var boxSK crypto.BoxPrivateKey
	copy(boxSK[:], bytes.Repeat([]byte{seedBase + 5}, 32))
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
	gen := &chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: mkDef(root, chain.RoleRoot, 100, chain.ScopeChain), Params: &chain.Params{NetworkName: "persist", ChainThreshold: 100}, Created: 1000}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addIss := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: netID[:], Key: mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"), Created: 1001}
	_ = addIss.Sign(root)
	addIssRaw, _ := addIss.Encode()
	h1, _ := addIss.Hash()

	addAdm := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: h1[:], Key: mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:write", "users:write"), Created: 1002}
	_ = addAdm.Sign(root)
	addAdmRaw, _ := addAdm.Encode()
	head, _ := addAdm.Hash()

	st := sync.NewMemStore()
	_, _, _ = st.AddAUM(genRaw)
	_, _, _ = st.AddAUM(addIssRaw)
	_, _, _ = st.AddAUM(addAdmRaw)

	admPub := admin.Public()
	admKID := chain.KeyIDOf(chain.KeyTypeEd25519, admPub[:])

	master := bytes.Repeat([]byte{seedBase + 6}, 32)
	credSec, _ := creds.CredSecret(master, netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)

	f := &nodePersistenceFixture{
		clk:       clk,
		netID:     netID,
		nodeID:    nodeID,
		nodeSign:  nodeSign,
		nodeBoxSK: boxSK,
		authID:    authID,
		authSign:  authSign,
		authPub:   authPub,
		admin:     admin,
		admKID:    admKID,
		head:      head,
		st:        st,
		userID:    bytes.Repeat([]byte{seedBase + 7}, 16),
		pseudoSec: pseudoSec,
	}
	var devBoxPK crypto.BoxPublicKey
	copy(devBoxPK[:], bytes.Repeat([]byte{seedBase + 8}, 32))
	f.addOp(t, oplog.EntityNode, nodeID[:], oplog.ActionPut, map[uint64]any{
		oplog.NodeSignKey: nodePub[:],
		oplog.NodeBoxKey:  boxPK[:],
	})
	f.addOp(t, oplog.EntityUser, f.userID, oplog.ActionPut, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	f.addOp(t, oplog.EntityDevice, []byte("dev-persist-0"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser:    f.userID,
		oplog.DeviceBoxKey:  devBoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})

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
	t.Cleanup(cancel)
	if err := authSrv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authSrv.Close() })
	f.authSrv = authSrv
	return f
}

func (f *nodePersistenceFixture) addOp(t *testing.T, entType uint8, entID []byte, action uint8, fields map[uint64]any) {
	t.Helper()
	f.opSeq++
	var encoded map[uint64]cbor.RawMessage
	if fields != nil {
		encoded = make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			encoded[k] = b
		}
	}
	op := &oplog.Op{
		Version: 1, Network: f.netID[:], Author: oplog.SignerID{Key: f.admKID[:], Incarnation: 1}, Seq: f.opSeq,
		PrevByAuthor: f.prevOp,
		TrustHead:    f.head[:], Time: hlc.New(f.clk.Now()+int64(f.opSeq), 0).Uint64(), //nolint:gosec // small test seq
		Body: oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: entID}, Action: action, Fields: encoded},
	}
	if err := op.Sign(f.admin); err != nil {
		t.Fatal(err)
	}
	raw, _ := op.Encode()
	h, _ := op.Hash()
	f.prevOp = h[:]
	res, err := f.st.IngestOp(f.netID, raw)
	if err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp: res=%+v err=%v", res, err)
	}
}

func (f *nodePersistenceFixture) stubCompiler() *srvnode.StubCompiler {
	return &srvnode.StubCompiler{
		Inbounds: []srvnode.InboundTemplate{{
			Tag:        "hy2",
			Transport:  corenode.Hysteria2,
			ListenAddr: netip.MustParseAddr("127.0.0.1"),
			ListenPort: 3443,
			Params:     corenode.TransportParams{Hysteria2: &corenode.Hysteria2Params{Cert: "hy2/tls"}},
		}},
	}
}

func (f *nodePersistenceFixture) newDaemon(t *testing.T, stateDir, authURL string, eng corenode.ServerEngine, logger *slog.Logger) *srvnode.Daemon {
	t.Helper()
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:    f.netID,
		NodeID:       f.nodeID,
		SignKey:      f.nodeSign,
		BoxKey:       f.nodeBoxSK,
		Authorities:  []config.AuthorityPeer{{URL: authURL, SignKey: hex.EncodeToString(f.authPub[:])}},
		PollInterval: time.Hour,
		StateDir:     stateDir,
		Engine:       eng,
		Compiler:     f.stubCompiler(),
		Clock:        f.clk,
		Rand:         testRand{},
		Logger:       logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return nd
}

type syncBuffer struct {
	mu  gosync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type syncMockEngine struct {
	mu      gosync.Mutex
	applied []corenode.DesiredNode
	notify  chan corenode.DesiredNode
}

func newSyncMockEngine() *syncMockEngine {
	return &syncMockEngine{notify: make(chan corenode.DesiredNode, 8)}
}

func (m *syncMockEngine) Apply(_ context.Context, d corenode.DesiredNode) error {
	cp := d.Clone()
	m.mu.Lock()
	m.applied = append(m.applied, cp)
	m.mu.Unlock()
	select {
	case m.notify <- cp:
	default:
	}
	return nil
}
func (m *syncMockEngine) KillSessions(context.Context, string) (int, error) { return 0, nil }
func (m *syncMockEngine) Sessions(context.Context) ([]corenode.SessionInfo, error) {
	return nil, nil
}
func (m *syncMockEngine) Close() error { return nil }

func (m *syncMockEngine) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.applied)
}

func (m *syncMockEngine) waitApplied(t *testing.T, timeout time.Duration) corenode.DesiredNode {
	t.Helper()
	select {
	case d := <-m.notify:
		return d
	case <-time.After(timeout):
		t.Fatal("timed out waiting for Engine.Apply")
		return corenode.DesiredNode{}
	}
}

func TestNodePersistsStateAndStartsOffline(t *testing.T) {
	t.Parallel()
	f := newNodePersistenceFixture(t, 0x50)
	stateDir := filepath.Join(t.TempDir(), "node-state")
	stateFile := filepath.Join(stateDir, "state.json")

	// First run fetches and persists the verified bundle and d.local.
	eng1 := newSyncMockEngine()
	nd1 := f.newDaemon(t, stateDir, "https://"+f.authSrv.Addr(), eng1, nil)
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { done1 <- nd1.Run(ctx1) }()
	first := eng1.waitApplied(t, 5*time.Second)
	cancel1()
	if err := <-done1; err != nil {
		t.Fatalf("nd1.Run: %v", err)
	}
	_ = nd1.Close()

	if len(first.Inbounds) != 1 || len(first.Inbounds[0].Users) != 1 {
		t.Fatalf("nd1 applied unexpected state: %+v", first)
	}
	wantUID, _ := creds.UID(f.pseudoSec, f.nodeID[:], f.userID)
	wantKey := hex.EncodeToString(wantUID) + ":0"
	if first.Inbounds[0].Users[0].Key != wantKey {
		t.Fatalf("nd1 user key = %q, want %q", first.Inbounds[0].Users[0].Key, wantKey)
	}

	// File must be written atomically with mode 0600 and no leftover temp files.
	info, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("state.json mode = %04o, want 0600", perm)
		}
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].Name() != "anti_rollback.json" || entries[1].Name() != "authority_list.json" || entries[2].Name() != "state.json" {
		t.Fatalf("unexpected files in state dir: %v", entries)
	}
	arInfo, err := os.Stat(filepath.Join(stateDir, "anti_rollback.json"))
	if err != nil {
		t.Fatalf("stat anti_rollback.json: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := arInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("anti_rollback.json mode = %04o, want 0600", perm)
		}
	}
	listInfo, err := os.Stat(filepath.Join(stateDir, "authority_list.json"))
	if err != nil {
		t.Fatalf("stat authority_list.json: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := listInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("authority_list.json mode = %04o, want 0600", perm)
		}
	}

	// State file must not store decrypted K_N keys separately.
	rawState, err := os.ReadFile(stateFile) //nolint:gosec // G304: test file inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(rawState, &fields); err != nil {
		t.Fatalf("unmarshal state.json: %v", err)
	}
	if _, ok := fields["node_keys"]; ok {
		t.Fatal("state.json must not persist decrypted node_keys")
	}

	// Stop authority completely and restart node offline.
	_ = f.authSrv.Close()

	eng2 := newSyncMockEngine()
	nd2 := f.newDaemon(t, stateDir, "https://127.0.0.1:1", eng2, nil)
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- nd2.Run(ctx2) }()
	restored := eng2.waitApplied(t, 5*time.Second)
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("nd2.Run: %v", err)
	}
	_ = nd2.Close()

	if len(restored.Inbounds) != 1 || len(restored.Inbounds[0].Users) != 1 {
		t.Fatalf("offline restart applied unexpected state: %+v", restored)
	}
	if restored.Inbounds[0].Users[0].Key != wantKey {
		t.Fatalf("offline restart user key = %q, want %q", restored.Inbounds[0].Users[0].Key, wantKey)
	}

	// Past NotAfter (BundleTTL = 24h), an already-persisted bundle must still start offline.
	f.clk.offset.Store((25 * time.Hour).Milliseconds())
	var logBuf syncBuffer
	eng3 := newSyncMockEngine()
	nd3 := f.newDaemon(t, stateDir, "https://127.0.0.1:1", eng3, slog.New(slog.NewTextHandler(&logBuf, nil)))
	ctx3, cancel3 := context.WithCancel(context.Background())
	done3 := make(chan error, 1)
	go func() { done3 <- nd3.Run(ctx3) }()
	restoredExpired := eng3.waitApplied(t, 5*time.Second)
	cancel3()
	if err := <-done3; err != nil {
		t.Fatalf("nd3.Run: %v", err)
	}
	_ = nd3.Close()

	if len(restoredExpired.Inbounds) != 1 || len(restoredExpired.Inbounds[0].Users) != 1 {
		t.Fatalf("expired offline restart applied unexpected state: %+v", restoredExpired)
	}
	if restoredExpired.Inbounds[0].Users[0].Key != wantKey {
		t.Fatalf("expired offline restart user key = %q, want %q", restoredExpired.Inbounds[0].Users[0].Key, wantKey)
	}
	if !strings.Contains(logBuf.String(), "not_after") {
		t.Fatalf("expected warning about expired persisted bundle, got logs: %s", logBuf.String())
	}
}

func TestNodeAntiRollbackAcrossRestart(t *testing.T) {
	t.Parallel()
	f := newNodePersistenceFixture(t, 0x60)
	stateDir := filepath.Join(t.TempDir(), "node-state")
	stateFile := filepath.Join(stateDir, "state.json")

	// Capture the signed Seq=1 GetBundleResponse from the real authority.
	var capturedSeq1 atomic.Value
	var lastKnownSeq, lastKnownOpCount atomic.Uint64
	replayed := make(chan struct{}, 4)

	authCert, err := keys.Ed25519LeafCert(f.authSign, rand.Reader, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var replayMode atomic.Bool
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{authCert},
		ClientAuth:   tls.RequestClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqBody, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if gbr, err := sync.DecodeGetBundleRequest(reqBody); err == nil {
				lastKnownSeq.Store(gbr.KnownSeq)
				lastKnownOpCount.Store(gbr.KnownOpCount)
			}
			if replayMode.Load() {
				respBody := capturedSeq1.Load().([]byte)
				w.Header().Set("Content-Type", "application/cbor")
				_, _ = w.Write(respBody)
				select {
				case replayed <- struct{}{}:
				default:
				}
				return
			}
			// Forward to real authority using node mTLS cert.
			nodeCert, err := keys.Ed25519LeafCert(f.nodeSign, rand.Reader, time.Now())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			fwdClient := &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						MinVersion:         tls.VersionTLS13,
						Certificates:       []tls.Certificate{nodeCert},
						InsecureSkipVerify: true, //nolint:gosec // loopback test
					},
				},
			}
			defer fwdClient.CloseIdleConnections()
			resp, err := fwdClient.Post("https://"+f.authSrv.Addr()+r.URL.Path, "application/cbor", bytes.NewReader(reqBody)) //nolint:gosec // G704: loopback test proxy forwards only to test authority
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			respBody, _ := io.ReadAll(resp.Body)
			if resp.StatusCode == http.StatusOK && capturedSeq1.Load() == nil {
				capturedSeq1.Store(bytes.Clone(respBody))
			}
			w.Header().Set("Content-Type", "application/cbor")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(respBody)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	proxyURL := "https://" + ln.Addr().String()

	// Node #1 fetches Seq=1, then after an oplog update fetches Seq=2.
	eng1 := newSyncMockEngine()
	nd1 := f.newDaemon(t, stateDir, proxyURL, eng1, nil)
	if err := nd1.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce(1): %v", err)
	}
	if capturedSeq1.Load() == nil {
		t.Fatal("did not capture Seq=1 response")
	}

	// Add a second user+device so Seq=2 has 2 active users.
	user2 := bytes.Repeat([]byte{0x6f}, 16)
	var dev2BoxPK crypto.BoxPublicKey
	copy(dev2BoxPK[:], bytes.Repeat([]byte{0x6e}, 32))
	f.addOp(t, oplog.EntityUser, user2, oplog.ActionPut, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	f.addOp(t, oplog.EntityDevice, []byte("dev-persist-1"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser:    user2,
		oplog.DeviceBoxKey:  dev2BoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	if err := nd1.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce(2): %v", err)
	}
	_ = nd1.Close()

	// Confirm persisted Seq is 2.
	readSeq := func() uint64 {
		raw, err := os.ReadFile(stateFile) //nolint:gosec // G304: test file inside t.TempDir()
		if err != nil {
			t.Fatal(err)
		}
		var st struct {
			Seq uint64 `json:"seq"`
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		return st.Seq
	}
	if got := readSeq(); got != 2 {
		t.Fatalf("persisted seq before restart = %d, want 2", got)
	}

	// Switch proxy to replay Seq=1 and restart node #2 with the persisted StateDir.
	replayMode.Store(true)
	var logBuf syncBuffer
	eng2 := newSyncMockEngine()
	nd2 := f.newDaemon(t, stateDir, proxyURL, eng2, slog.New(slog.NewTextHandler(&logBuf, nil)))
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- nd2.Run(ctx2) }()

	restored := eng2.waitApplied(t, 5*time.Second)
	select {
	case <-replayed:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for replay authority hit")
	}
	// Give SyncOnce a moment to finish rejecting the replayed bundle and logging.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(logBuf.String(), bundle.CodeRollback) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("nd2.Run: %v", err)
	}
	_ = nd2.Close()

	if got := lastKnownOpCount.Load(); got == 0 {
		t.Fatal("restart sent a zero KnownOpCount despite a signed node operation")
	}
	if got := lastKnownSeq.Load(); got != 2 {
		t.Fatalf("restarted node sent KnownSeq = %d, want 2", got)
	}
	if !strings.Contains(logBuf.String(), bundle.CodeRollback) {
		t.Fatalf("expected rollback rejection log, got: %s", logBuf.String())
	}
	if got := len(restored.Inbounds[0].Users); got != 2 {
		t.Fatalf("restored users = %d, want 2", got)
	}
	if got := eng2.count(); got != 1 {
		t.Fatalf("replayed Seq=1 must not overwrite engine state, apply count = %d, want 1", got)
	}
	if got := readSeq(); got != 2 {
		t.Fatalf("persisted seq after replay attempt = %d, want 2", got)
	}
}

func TestNodeCorruptOrMissingStateStartsAndSyncs(t *testing.T) {
	t.Parallel()
	f := newNodePersistenceFixture(t, 0x70)
	wantUID, _ := creds.UID(f.pseudoSec, f.nodeID[:], f.userID)
	wantKey := hex.EncodeToString(wantUID) + ":0"

	// Build a valid state.json once so tamper cases can mutate it.
	seedDir := filepath.Join(t.TempDir(), "seed-state")
	seedEng := newSyncMockEngine()
	seedND := f.newDaemon(t, seedDir, "https://"+f.authSrv.Addr(), seedEng, nil)
	if err := seedND.SyncOnce(context.Background()); err != nil {
		t.Fatalf("seed SyncOnce: %v", err)
	}
	_ = seedND.Close()
	validState, err := os.ReadFile(filepath.Join(seedDir, "state.json")) //nolint:gosec // G304: test file inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}

	var tamperedSeq map[string]any
	if err := json.Unmarshal(validState, &tamperedSeq); err != nil {
		t.Fatal(err)
	}
	tamperedSeq["seq"] = float64(99)
	tamperedSeqRaw, err := json.Marshal(tamperedSeq)
	if err != nil {
		t.Fatal(err)
	}

	var tamperedBundle struct {
		Version        int      `json:"version"`
		Bundle         []byte   `json:"bundle"`
		Seq            uint64   `json:"seq"`
		BundleHash     []byte   `json:"bundle_hash"`
		Chain          [][]byte `json:"chain"`
		KnownOpsDigest []byte   `json:"known_ops_digest,omitempty"`
		KnownOpCount   uint64   `json:"known_op_count,omitempty"`
	}
	if err := json.Unmarshal(validState, &tamperedBundle); err != nil {
		t.Fatal(err)
	}
	tamperedBundle.Bundle[len(tamperedBundle.Bundle)/2] ^= 0xff
	tamperedBundleRaw, err := json.Marshal(tamperedBundle)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		content []byte
		wantLog string
	}{
		{name: "missing"},
		{name: "corrupt_json", content: []byte("{not-json"), wantLog: "failed to restore persisted node state"},
		{name: "tampered_seq", content: tamperedSeqRaw, wantLog: "persisted seq 99 does not match"},
		{name: "tampered_bundle", content: tamperedBundleRaw, wantLog: "failed to restore persisted node state"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := filepath.Join(t.TempDir(), "node-state")
			stateFile := filepath.Join(stateDir, "state.json")
			if tc.content != nil {
				if err := os.MkdirAll(stateDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(stateFile, tc.content, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var logBuf syncBuffer
			eng := newSyncMockEngine()
			nd := f.newDaemon(t, stateDir, "https://"+f.authSrv.Addr(), eng, slog.New(slog.NewTextHandler(&logBuf, nil)))
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- nd.Run(ctx) }()
			applied := eng.waitApplied(t, 5*time.Second)
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("nd.Run: %v", err)
			}
			_ = nd.Close()

			if len(applied.Inbounds) != 1 || len(applied.Inbounds[0].Users) != 1 {
				t.Fatalf("unexpected applied state: %+v", applied)
			}
			if applied.Inbounds[0].Users[0].Key != wantKey {
				t.Fatalf("user key = %q, want %q", applied.Inbounds[0].Users[0].Key, wantKey)
			}
			if tc.wantLog != "" && !strings.Contains(logBuf.String(), tc.wantLog) {
				t.Fatalf("expected log containing %q, got: %s", tc.wantLog, logBuf.String())
			}
			info, err := os.Stat(stateFile)
			if err != nil {
				t.Fatalf("expected state.json to be written after sync: %v", err)
			}
			if runtime.GOOS != "windows" {
				if perm := info.Mode().Perm(); perm != 0o600 {
					t.Fatalf("state.json mode = %04o, want 0600", perm)
				}
			}
		})
	}
}

func TestNodeAntiRollbackSurvivesCorruptState(t *testing.T) {
	t.Parallel()
	f := newNodePersistenceFixture(t, 0x80)
	stateDir := filepath.Join(t.TempDir(), "node-state")
	stateFile := filepath.Join(stateDir, "state.json")
	arFile := filepath.Join(stateDir, "anti_rollback.json")

	// Capture Seq=1 response so we can replay it later.
	var capturedSeq1 atomic.Value
	var lastKnownSeq atomic.Uint64
	var replayMode atomic.Bool
	replayed := make(chan struct{}, 4)

	authCert, err := keys.Ed25519LeafCert(f.authSign, rand.Reader, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{authCert},
		ClientAuth:   tls.RequestClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqBody, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if gbr, err := sync.DecodeGetBundleRequest(reqBody); err == nil {
				lastKnownSeq.Store(gbr.KnownSeq)
			}
			if replayMode.Load() {
				respBody := capturedSeq1.Load().([]byte)
				w.Header().Set("Content-Type", "application/cbor")
				_, _ = w.Write(respBody)
				select {
				case replayed <- struct{}{}:
				default:
				}
				return
			}
			nodeCert, err := keys.Ed25519LeafCert(f.nodeSign, rand.Reader, time.Now())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			fwdClient := &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						MinVersion:         tls.VersionTLS13,
						Certificates:       []tls.Certificate{nodeCert},
						InsecureSkipVerify: true, //nolint:gosec // loopback test
					},
				},
			}
			defer fwdClient.CloseIdleConnections()
			resp, err := fwdClient.Post("https://"+f.authSrv.Addr()+r.URL.Path, "application/cbor", bytes.NewReader(reqBody)) //nolint:gosec // G704: loopback test proxy forwards only to test authority
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			respBody, _ := io.ReadAll(resp.Body)
			if resp.StatusCode == http.StatusOK && capturedSeq1.Load() == nil {
				capturedSeq1.Store(bytes.Clone(respBody))
			}
			w.Header().Set("Content-Type", "application/cbor")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(respBody)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	proxyURL := "https://" + ln.Addr().String()

	// Sync Seq=1 and snapshot the valid Seq=1 state.json.
	eng1 := newSyncMockEngine()
	nd1 := f.newDaemon(t, stateDir, proxyURL, eng1, nil)
	if err := nd1.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce(1): %v", err)
	}
	seq1State, err := os.ReadFile(stateFile) //nolint:gosec // G304: test file inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}

	// Advance to Seq=2.
	user2 := bytes.Repeat([]byte{0x8f}, 16)
	var dev2BoxPK crypto.BoxPublicKey
	copy(dev2BoxPK[:], bytes.Repeat([]byte{0x8e}, 32))
	f.addOp(t, oplog.EntityUser, user2, oplog.ActionPut, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	f.addOp(t, oplog.EntityDevice, []byte("dev-ar-1"), oplog.ActionPut, map[uint64]any{
		oplog.DeviceUser:    user2,
		oplog.DeviceBoxKey:  dev2BoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	if err := nd1.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce(2): %v", err)
	}
	_ = nd1.Close()

	seq2State, err := os.ReadFile(stateFile) //nolint:gosec // G304: test file inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	seq2AR, err := os.ReadFile(arFile) //nolint:gosec // G304: test file inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: corrupt state.json + intact anti_rollback.json rejects replayed Seq=1
	// and recovers cleanly from the live authority.
	t.Run("corrupt_state_blocks_rollback_and_heals", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "anti_rollback.json"), seq2AR, 0o600); err != nil { //nolint:gosec // G703: fixed filename in t.TempDir()
			t.Fatal(err)
		}

		replayMode.Store(true)
		var logBuf syncBuffer
		eng := newSyncMockEngine()
		nd := f.newDaemon(t, dir, proxyURL, eng, slog.New(slog.NewTextHandler(&logBuf, nil)))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- nd.Run(ctx) }()
		select {
		case <-replayed:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for replay hit")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !strings.Contains(logBuf.String(), bundle.CodeRollback) {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("nd.Run: %v", err)
		}
		_ = nd.Close()

		if got := lastKnownSeq.Load(); got != 2 {
			t.Fatalf("KnownSeq = %d, want 2", got)
		}
		if !strings.Contains(logBuf.String(), bundle.CodeRollback) {
			t.Fatalf("expected rollback rejection log, got: %s", logBuf.String())
		}
		if got := eng.count(); got != 0 {
			t.Fatalf("replayed Seq=1 must not be applied, apply count = %d", got)
		}

		// Recovery against the live authority succeeds and rewrites state.json.
		replayMode.Store(false)
		engOK := newSyncMockEngine()
		ndOK := f.newDaemon(t, dir, proxyURL, engOK, nil)
		ctxOK, cancelOK := context.WithCancel(context.Background())
		doneOK := make(chan error, 1)
		go func() { doneOK <- ndOK.Run(ctxOK) }()
		_ = engOK.waitApplied(t, 5*time.Second)
		cancelOK()
		if err := <-doneOK; err != nil {
			t.Fatalf("recovery ndOK.Run: %v", err)
		}
		_ = ndOK.Close()
		if got := engOK.count(); got != 1 {
			t.Fatalf("expected recovery apply, got %d", got)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "state.json")) //nolint:gosec // G304: test file inside t.TempDir()
		if err != nil {
			t.Fatal(err)
		}
		var st struct {
			Seq uint64 `json:"seq"`
		}
		if err := json.Unmarshal(raw, &st); err != nil || st.Seq <= 2 {
			t.Fatalf("healed state.json = (%s, %v), want seq > 2", raw, err)
		}
	})

	// Case 2: valid older state.json (Seq=1) + intact anti_rollback.json (Seq=2)
	// refuses to apply Seq=1 and keeps Seq=2 floor.
	t.Run("stale_state_behind_anti_rollback_rejected", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "state.json"), seq1State, 0o600); err != nil { //nolint:gosec // G703: fixed filename in t.TempDir()
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "anti_rollback.json"), seq2AR, 0o600); err != nil { //nolint:gosec // G703: fixed filename in t.TempDir()
			t.Fatal(err)
		}

		replayMode.Store(true)
		var logBuf syncBuffer
		eng := newSyncMockEngine()
		nd := f.newDaemon(t, dir, proxyURL, eng, slog.New(slog.NewTextHandler(&logBuf, nil)))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- nd.Run(ctx) }()
		select {
		case <-replayed:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for replay hit")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !strings.Contains(logBuf.String(), bundle.CodeRollback) {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("nd.Run: %v", err)
		}
		_ = nd.Close()

		if !strings.Contains(logBuf.String(), "older than anti-rollback seq 2") {
			t.Fatalf("expected stale state warning, got: %s", logBuf.String())
		}
		if !strings.Contains(logBuf.String(), bundle.CodeRollback) {
			t.Fatalf("expected rollback rejection log, got: %s", logBuf.String())
		}
		if got := eng.count(); got != 0 {
			t.Fatalf("stale state.json / replayed Seq=1 must not be applied, apply count = %d", got)
		}
	})

	// Case 3: corrupt anti_rollback.json + valid state.json (Seq=2) recovers
	// from verified state.json and rebuilds anti_rollback.json.
	t.Run("corrupt_anti_rollback_heals_from_verified_state", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "state.json"), seq2State, 0o600); err != nil { //nolint:gosec // G703: fixed filename in t.TempDir()
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "anti_rollback.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}

		var logBuf syncBuffer
		eng := newSyncMockEngine()
		nd := f.newDaemon(t, dir, "https://127.0.0.1:1", eng, slog.New(slog.NewTextHandler(&logBuf, nil)))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- nd.Run(ctx) }()
		restored := eng.waitApplied(t, 5*time.Second)
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("nd.Run: %v", err)
		}
		_ = nd.Close()

		if got := len(restored.Inbounds[0].Users); got != 2 {
			t.Fatalf("restored users = %d, want 2", got)
		}
		if !strings.Contains(logBuf.String(), "rebuilt corrupt anti-rollback metadata") {
			t.Fatalf("expected rebuild warning, got: %s", logBuf.String())
		}
		healedRaw, err := os.ReadFile(filepath.Join(dir, "anti_rollback.json")) //nolint:gosec // G304: test file inside t.TempDir()
		if err != nil {
			t.Fatalf("read healed anti_rollback.json: %v", err)
		}
		var healed struct {
			Seq uint64 `json:"seq"`
		}
		if err := json.Unmarshal(healedRaw, &healed); err != nil || healed.Seq != 2 {
			t.Fatalf("healed anti_rollback = (%s, %v), want seq 2", healedRaw, err)
		}
	})

	// Case 4: corrupt anti_rollback.json + corrupt/missing state.json fails
	// closed with a clear error message.
	for _, tc := range []struct {
		name      string
		stateData []byte
	}{
		{name: "corrupt_anti_rollback_missing_state", stateData: nil},
		{name: "corrupt_anti_rollback_and_corrupt_state", stateData: []byte("{bad")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "anti_rollback.json"), []byte("{corrupt"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.stateData != nil {
				if err := os.WriteFile(filepath.Join(dir, "state.json"), tc.stateData, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			eng := newSyncMockEngine()
			nd := f.newDaemon(t, dir, proxyURL, eng, nil)
			err := nd.Run(context.Background())
			_ = nd.Close()
			if err == nil || !strings.Contains(err.Error(), "corrupt anti-rollback metadata") || !strings.Contains(err.Error(), "anti_rollback.json") {
				t.Fatalf("Run error = %v, want corrupt anti-rollback metadata error mentioning anti_rollback.json", err)
			}
			if got := eng.count(); got != 0 {
				t.Fatalf("engine must not be applied on fail-closed error, got %d", got)
			}
		})
	}
}

type staticSnapshotSource struct {
	snaps map[string]*extsub.ExternalSubSnapshot
}

func (s staticSnapshotSource) Snapshot(resourceID []byte) (*extsub.ExternalSubSnapshot, error) {
	return s.snaps[string(resourceID)], nil
}

// TestGatewaySeatSurvivesPastBundleTTLWithoutChanges verifies that a gateway
// node keeps its external outbound active past BundleTTL (24h) when neither
// ops nor subscription snapshots change and the authority is not restarted.
func TestGatewaySeatSurvivesPastBundleTTLWithoutChanges(t *testing.T) {
	t.Parallel()
	clk := &testClock{}
	root := makeSeedKey(t, 0x81)
	issuer := makeSeedKey(t, 0x82)
	admin := makeSeedKey(t, 0x83)
	authSign := makeSeedKey(t, 0x84)
	nodeSign := makeSeedKey(t, 0x85)
	var nodeBoxSK crypto.BoxPrivateKey
	copy(nodeBoxSK[:], bytes.Repeat([]byte{0x86}, 32))
	nodeBoxPK := nodeBoxSK.Public()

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
	gen := &chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: mkDef(root, chain.RoleRoot, 100, chain.ScopeChain), Params: &chain.Params{NetworkName: "gw-ttl", ChainThreshold: 100}, Created: 1000}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addIss := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: netID[:], Key: mkDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue"), Created: 1001}
	_ = addIss.Sign(root)
	addIssRaw, _ := addIss.Encode()
	h1, _ := addIss.Hash()

	addAdm := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: h1[:], Key: mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:write", "res:lease", "res:write"), Created: 1002}
	_ = addAdm.Sign(root)
	addAdmRaw, _ := addAdm.Encode()
	head, _ := addAdm.Hash()

	st := sync.NewMemStore()
	for i, raw := range [][]byte{genRaw, addIssRaw, addAdmRaw} {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatalf("AddAUM[%d]: %v", i, err)
		}
	}

	admPub := admin.Public()
	admKID := chain.KeyIDOf(chain.KeyTypeEd25519, admPub[:])
	var opSeq uint64
	var prevOp []byte
	addOp := func(entType uint8, entID []byte, fields map[uint64]any, deps [][]byte) oplog.Hash {
		t.Helper()
		opSeq++
		encoded := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			encoded[k] = b
		}
		op := &oplog.Op{
			Version: 1, Network: netID[:], Author: oplog.SignerID{Key: admKID[:], Incarnation: 1}, Seq: opSeq,
			PrevByAuthor: prevOp, TrustHead: head[:], Time: hlc.New(clk.Now()+int64(opSeq), 0).Uint64(), //nolint:gosec // small test seq
			Body: oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: entID}, Action: oplog.ActionPut, Fields: encoded},
			Deps: deps,
		}
		if err := op.Sign(admin); err != nil {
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
		prevOp = h[:]
		res, err := st.IngestOp(netID, raw)
		if err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp: res=%+v err=%v", res, err)
		}
		return h
	}

	addOp(oplog.EntityNetwork, netID[:], map[uint64]any{
		oplog.NetworkName:          "gw-ttl",
		oplog.NetworkOverlayPrefix: "100.64.0.0/16",
	}, nil)
	addOp(oplog.EntityNode, nodeID[:], map[uint64]any{
		oplog.NodeSignKey: nodePub[:],
		oplog.NodeBoxKey:  nodeBoxPK[:],
		oplog.NodeRoles:   []string{"exit"},
	}, nil)
	resID := bytes.Repeat([]byte{0x77}, extsub.ResourceIDSize)
	resHash := addOp(oplog.EntityResource, resID, map[uint64]any{
		oplog.ResourceLabel:        "doc-sub",
		oplog.ResourceProvider:     "doc-provider",
		oplog.ResourceKind:         uint64(1),
		oplog.ResourceDelivery:     uint64(1),
		oplog.ResourceCapacityMode: uint64(1),
		oplog.ResourceCapacity:     uint64(2),
		oplog.ResourceStatus:       uint64(1),
	}, nil)
	leaseID := oplog.SeatLeaseID(resID, 0, 1)
	addOp(oplog.EntitySeatLease, leaseID[:], map[uint64]any{
		oplog.SeatResource:   resID,
		oplog.SeatIdx:        uint64(0),
		oplog.SeatEpoch:      uint64(1),
		oplog.SeatHolderKind: oplog.HolderNode,
		oplog.SeatHolderID:   nodeID[:],
		oplog.SeatState:      oplog.SeatActive,
	}, [][]byte{resHash[:]})

	snap := &extsub.ExternalSubSnapshot{
		Version:    1,
		ResourceID: bytes.Clone(resID),
		Health:     extsub.HealthActive,
		Endpoints: []extsub.ExternalEndpoint{{
			Ref:      bytes.Repeat([]byte{0x11}, 16),
			Protocol: "vless",
			Host:     "192.0.2.10",
			Port:     443,
		}},
	}

	master := bytes.Repeat([]byte{0x87}, 32)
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
		BundleTTL:   24 * time.Hour,
		Compiler: &authority.DefaultCompiler{
			Rand:      testRand{},
			Snapshots: staticSnapshotSource{snaps: map[string]*extsub.ExternalSubSnapshot{string(resID): snap}},
		},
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

	eng := newSyncMockEngine()
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID:   netID,
		NodeID:      nodeID,
		SignKey:     nodeSign,
		BoxKey:      nodeBoxSK,
		Authorities: []config.AuthorityPeer{{URL: "https://" + authSrv.Addr(), SignKey: hex.EncodeToString(authPub[:])}},
		Engine:      eng,
		Compiler:    &srvnode.DefaultCompiler{},
		Clock:       clk,
		Rand:        testRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nd.Close() }()

	// Initial sync at t0 installs the gateway seat outbound with NotAfter = t0 + 24h.
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("initial SyncOnce: %v", err)
	}
	d0, ok := nd.LastApplied()
	if !ok || len(d0.ExtOutbounds) != 1 {
		t.Fatalf("initial ExtOutbounds = %+v (ok=%v), want 1 outbound", d0.ExtOutbounds, ok)
	}
	na0 := d0.ExtOutbounds[0].NotAfter

	// Advance past half BundleTTL without any op/snapshot changes: seat NotAfter must extend.
	clk.offset.Store((13 * time.Hour).Milliseconds())
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("13h SyncOnce: %v", err)
	}
	d1, ok := nd.LastApplied()
	if !ok || len(d1.ExtOutbounds) != 1 {
		t.Fatalf("13h ExtOutbounds = %+v (ok=%v), want 1 outbound", d1.ExtOutbounds, ok)
	}
	if d1.ExtOutbounds[0].NotAfter <= na0 {
		t.Fatalf("13h ExtOutbounds[0].NotAfter = %d, want > %d", d1.ExtOutbounds[0].NotAfter, na0)
	}

	// Advance past original 24h BundleTTL: gateway seat must still be present.
	clk.offset.Store((25 * time.Hour).Milliseconds())
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("25h SyncOnce: %v", err)
	}
	d2, ok := nd.LastApplied()
	if !ok || len(d2.ExtOutbounds) != 1 {
		t.Fatalf("25h ExtOutbounds = %+v (ok=%v), want 1 outbound", d2.ExtOutbounds, ok)
	}
	if d2.ExtOutbounds[0].NotAfter <= d1.ExtOutbounds[0].NotAfter {
		t.Fatalf("25h ExtOutbounds[0].NotAfter = %d, want > %d", d2.ExtOutbounds[0].NotAfter, d1.ExtOutbounds[0].NotAfter)
	}
}
