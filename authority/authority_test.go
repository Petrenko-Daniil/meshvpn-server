package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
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
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

type realClock struct {
	offset atomic.Int64
}

func (c *realClock) Now() int64 { return time.Now().UnixMilli() + c.offset.Load() }
func (c *realClock) AfterFunc(delay int64, f func()) env.Timer {
	t := time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
	return t
}

type realRand struct{}

func (realRand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}
func (r realRand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}
func (realRand) Read(p []byte) (int, error) { return rand.Read(p) }

type testNet struct {
	netID       chain.Hash
	head        chain.Hash
	root        crypto.PrivateKey
	admin       crypto.PrivateKey
	issuer1     crypto.PrivateKey
	issuer2     crypto.PrivateKey
	auth1Sign   crypto.PrivateKey
	auth1ID     [32]byte
	auth2Sign   crypto.PrivateKey
	auth2ID     [32]byte
	nodeSign    crypto.PrivateKey
	nodeBoxSK   crypto.BoxPrivateKey
	nodeBoxPK   crypto.BoxPublicKey
	nodeID      [32]byte
	userID      []byte
	deviceID    []byte
	deviceBoxSK crypto.BoxPrivateKey
	deviceBoxPK crypto.BoxPublicKey
	secrets     SecretsSnapshot
	aums        [][]byte
	initialOps  [][]byte
}

func makeKey(t *testing.T, seedByte byte) crypto.PrivateKey {
	t.Helper()
	k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newTestNet(t *testing.T) *testNet {
	t.Helper()
	root := makeKey(t, 1)
	admin := makeKey(t, 2)
	issuer1 := makeKey(t, 3)
	issuer2 := makeKey(t, 4)
	auth1Sign := makeKey(t, 5)
	auth2Sign := makeKey(t, 6)
	nodeSign := makeKey(t, 7)

	var nodeBoxSK, deviceBoxSK crypto.BoxPrivateKey
	copy(nodeBoxSK[:], bytes.Repeat([]byte{8}, 32))
	copy(deviceBoxSK[:], bytes.Repeat([]byte{9}, 32))
	nodeBoxPK := nodeBoxSK.Public()
	deviceBoxPK := deviceBoxSK.Public()

	a1Pub := auth1Sign.Public()
	a1IDSlice, _ := creds.NodeID(a1Pub[:])
	a2Pub := auth2Sign.Public()
	a2IDSlice, _ := creds.NodeID(a2Pub[:])
	nPub := nodeSign.Public()
	nIDSlice, _ := creds.NodeID(nPub[:])

	var a1ID, a2ID, nID [32]byte
	copy(a1ID[:], a1IDSlice)
	copy(a2ID[:], a2IDSlice)
	copy(nID[:], nIDSlice)

	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}

	gen := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "test-net", ChainThreshold: 100},
		Created: 1000,
	}
	_ = gen.Sign(root)
	genRaw, _ := gen.Encode()
	netID, _ := gen.Hash()

	addAdmin := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(admin, chain.RoleAdmin, 10, "network:write", "nodes:revoke", "nodes:write", "users:write"),
		Created: 1001,
	}
	_ = addAdmin.Sign(root)
	addAdminRaw, _ := addAdmin.Encode()
	h1, _ := addAdmin.Hash()

	addIss1 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h1[:],
		Key:     mkDef(issuer1, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: 1002,
	}
	_ = addIss1.Sign(root)
	addIss1Raw, _ := addIss1.Encode()
	h2, _ := addIss1.Hash()

	addIss2 := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h2[:],
		Key:     mkDef(issuer2, chain.RoleService, 0, "awg:lease", "bundle:issue"),
		Created: 1003,
	}
	_ = addIss2.Sign(root)
	addIss2Raw, _ := addIss2.Encode()
	head, _ := addIss2.Hash()

	master := bytes.Repeat([]byte{0x42}, 32)
	credSec, _ := creds.CredSecret(master, netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, netID[:])
	subSec, _ := creds.SubSecret(master, netID[:], 1)
	var sec SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	sec.HasSubSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)
	copy(sec.SubSecret[:], subSec)

	tn := &testNet{
		netID:       netID,
		head:        head,
		root:        root,
		admin:       admin,
		issuer1:     issuer1,
		issuer2:     issuer2,
		auth1Sign:   auth1Sign,
		auth1ID:     a1ID,
		auth2Sign:   auth2Sign,
		auth2ID:     a2ID,
		nodeSign:    nodeSign,
		nodeBoxSK:   nodeBoxSK,
		nodeBoxPK:   nodeBoxPK,
		nodeID:      nID,
		userID:      bytes.Repeat([]byte{0x11}, 16),
		deviceID:    []byte("dev-1"),
		deviceBoxSK: deviceBoxSK,
		deviceBoxPK: deviceBoxPK,
		secrets:     sec,
		aums:        [][]byte{genRaw, addAdminRaw, addIss1Raw, addIss2Raw},
	}

	nowMs := time.Now().UnixMilli()
	adminPub := admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])

	var prev []byte
	addOp := func(seq uint64, entType uint8, entID []byte, fields map[uint64]any) {
		f := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			f[k] = b
		}
		op := &oplog.Op{
			Version:      1,
			Network:      netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    head[:],
			Time:         hlc.New(nowMs+int64(seq), 0).Uint64(), //nolint:gosec // small test seq
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: entType, ID: entID},
				Action: oplog.ActionPut,
				Fields: f,
			},
		}
		if err := op.Sign(admin); err != nil {
			t.Fatal(err)
		}
		raw, _ := op.Encode()
		h, _ := op.Hash()
		prev = h[:]
		tn.initialOps = append(tn.initialOps, raw)
	}

	addOp(1, oplog.EntityNode, a1ID[:], map[uint64]any{
		oplog.NodeSignKey: a1Pub[:],
		oplog.NodeRoles:   []string{"authority"},
	})
	addOp(2, oplog.EntityNode, a2ID[:], map[uint64]any{
		oplog.NodeSignKey: a2Pub[:],
		oplog.NodeRoles:   []string{"authority"},
	})
	addOp(3, oplog.EntityNode, nID[:], map[uint64]any{
		oplog.NodeSignKey: nPub[:],
		oplog.NodeBoxKey:  nodeBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
	})
	addOp(4, oplog.EntityUser, tn.userID, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	})
	addOp(5, oplog.EntityDevice, tn.deviceID, map[uint64]any{
		oplog.DeviceUser:    tn.userID,
		oplog.DeviceBoxKey:  deviceBoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	})
	return tn
}

func loadStore(t *testing.T, tn *testNet, withOps bool) *sync.MemStore {
	t.Helper()
	st := sync.NewMemStore()
	for _, a := range tn.aums {
		if _, _, err := st.AddAUM(a); err != nil {
			t.Fatalf("AddAUM: %v", err)
		}
	}
	if withOps {
		for _, op := range tn.initialOps {
			if _, err := st.IngestOp(tn.netID, op); err != nil {
				t.Fatalf("IngestOp: %v", err)
			}
		}
	}
	return st
}

func mTLSClient(t *testing.T, priv crypto.PrivateKey, serverSignPub ed25519.PublicKey) *http.Client {
	t.Helper()
	var certs []tls.Certificate
	if priv.Seed() != nil {
		c, err := keys.Ed25519LeafCert(priv, rand.Reader, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		certs = []tls.Certificate{c}
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				Certificates:       certs,
				InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(serverSignPub) == 0 {
						return nil
					}
					pk, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
					if !bytes.Equal(pk, serverSignPub) {
						return context.DeadlineExceeded
					}
					return nil
				},
			},
		},
	}
}

func TestTwoAuthoritiesConvergeOverHTTPS(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}

	st1 := loadStore(t, tn, true)
	// Authority 2 starts with Genesis only (no extra AUMs, no ops) and must
	// converge both Trust Chain and Op Log over HTTPS/mTLS!
	st2 := sync.NewMemStore()
	if _, _, err := st2.AddAUM(tn.aums[0]); err != nil {
		t.Fatal(err)
	}

	s1, err := NewServer(ServerConfig{
		NetworkID:   tn.netID,
		AuthorityID: tn.auth1ID,
		SignKey:     tn.auth1Sign,
		IssuerKey:   tn.issuer1,
		ListenAddr:  "127.0.0.1:0",
		Store:       st1,
		Clock:       clk,
		Rand:        realRand{},
		Secrets:     tn.secrets,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s1.Close() }()

	a1Pub := tn.auth1Sign.Public()
	s2, err := NewServer(ServerConfig{
		NetworkID:   tn.netID,
		AuthorityID: tn.auth2ID,
		SignKey:     tn.auth2Sign,
		IssuerKey:   tn.issuer2,
		ListenAddr:  "127.0.0.1:0",
		Peers: []config.AuthorityPeer{{
			NodeID:  hex.EncodeToString(tn.auth1ID[:]),
			URL:     "https://" + s1.Addr(),
			SignKey: hex.EncodeToString(a1Pub[:]),
		}},
		SyncInterval: 50 * time.Millisecond,
		Store:        st2,
		Clock:        clk,
		Rand:         realRand{},
		Secrets:      tn.secrets,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()

	// Wait until s2 converges to s1's ChainTreeDigest and OpsDigest.
	wantTree, _ := st1.ChainTreeDigest()
	wantOps, _ := st1.OpsDigest()
	deadline := time.Now().Add(5 * time.Second)
	for {
		gotTree, _ := st2.ChainTreeDigest()
		gotOps, _ := st2.OpsDigest()
		if gotTree == wantTree && gotOps == wantOps {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("authorities did not converge: tree=(%x vs %x) ops=(%x vs %x)", gotTree[:4], wantTree[:4], gotOps[:4], wantOps[:4])
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestAuthorityEndpointsHealthBundleAndSub(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	st := loadStore(t, tn, true)

	srv, err := NewServer(ServerConfig{
		NetworkID:   tn.netID,
		AuthorityID: tn.auth1ID,
		SignKey:     tn.auth1Sign,
		IssuerKey:   tn.issuer1,
		ListenAddr:  "127.0.0.1:0",
		Store:       st,
		Clock:       clk,
		Rand:        realRand{},
		Secrets:     tn.secrets,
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
	baseURL := "https://" + srv.Addr()

	// 1. Anonymous Health returns only Version + OK.
	anonClient := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	resp, err := anonClient.Get(baseURL + sync.PathHealth)
	if err != nil {
		t.Fatal(err)
	}
	hBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	hr, err := sync.DecodeHealthResponse(hBody)
	if err != nil {
		t.Fatal(err)
	}
	if !hr.OK || len(hr.NetworkID) != 0 {
		t.Fatalf("anonymous health leaked details: %+v", hr)
	}

	// 2. Node mTLS Health returns full metadata.
	nodeClient := mTLSClient(t, tn.nodeSign, a1Pub[:])
	resp, err = nodeClient.Get(baseURL + sync.PathHealth)
	if err != nil {
		t.Fatal(err)
	}
	hBody, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	hr, err = sync.DecodeHealthResponse(hBody)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hr.NetworkID, tn.netID[:]) || !bytes.Equal(hr.AuthorityID, tn.auth1ID[:]) {
		t.Fatalf("authenticated health = %+v", hr)
	}

	// 3. Node GetBundle returns signed node bundle verified by bundle.Verify.
	gbReq := &sync.GetBundleRequest{
		Version:   1,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}
	gbRaw, _ := gbReq.Encode()
	resp, err = nodeClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(gbRaw))
	if err != nil {
		t.Fatal(err)
	}
	gbBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GetBundle status = %d", resp.StatusCode)
	}
	gbResp, err := sync.DecodeGetBundleResponse(gbBody)
	if err != nil {
		t.Fatal(err)
	}
	if gbResp.Status != sync.BundleOK || gbResp.Seq != 1 {
		t.Fatalf("GetBundleResponse = %+v", gbResp)
	}
	ver, err := bundle.Verify(gbResp.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:],
		Kind:      bundle.AudienceNode,
		ID:        tn.nodeID[:],
		BoxKey:    tn.nodeBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify(node): %v", err)
	}
	if len(ver.NodeKeys) != 1 || ver.Bundle.NodeSlots == nil || len(ver.Bundle.NodeSlots.Slots) != 1 {
		t.Fatalf("unexpected verified node bundle: keys=%d slots=%+v", len(ver.NodeKeys), ver.Bundle.NodeSlots)
	}

	// 4. Node GetBundle conditional not_modified.
	gbReq2 := &sync.GetBundleRequest{
		Version:        1,
		NetworkID:      tn.netID[:],
		Audience:       sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
		KnownSeq:       gbResp.Seq,
		KnownChainHead: gbResp.ChainHead,
		KnownOpsDigest: gbResp.OpsDigest,
	}
	gbRaw2, _ := gbReq2.Encode()
	resp, err = nodeClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(gbRaw2))
	if err != nil {
		t.Fatal(err)
	}
	gbBody2, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	gbResp2, err := sync.DecodeGetBundleResponse(gbBody2)
	if err != nil || gbResp2.Status != sync.BundleNotModified {
		t.Fatalf("conditional GetBundle = (%+v, %v), want not_modified", gbResp2, err)
	}

	// 5. Device GetBundle requires PoP (ADR-0036): omitting Pop returns 401 pop_required,
	// then GetBundleChallenge + BundlePop succeeds and returns a sealed view.
	_, bTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	devReqNoPop := &sync.GetBundleRequest{
		Version:   1,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	}
	devRawNoPop, _ := devReqNoPop.Encode()
	httpReqNoPop, _ := http.NewRequest(http.MethodPost, baseURL+sync.PathGetBundle, bytes.NewReader(devRawNoPop))
	httpReqNoPop.Header.Set("Content-Type", "application/cbor")
	httpReqNoPop.Header.Set("Authorization", "Bearer "+bTok)
	resp, err = anonClient.Do(httpReqNoPop)
	if err != nil {
		t.Fatal(err)
	}
	errBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("device GetBundle without Pop status = %d, want 401", resp.StatusCode)
	}
	if er, err := sync.DecodeErrorResponse(errBody); err != nil || er.Code != sync.CodePopRequired {
		t.Fatalf("device GetBundle without Pop error = (%+v, %v), want pop_required", er, err)
	}

	chReq := &sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		DeviceID:  tn.deviceID,
	}
	chRaw, _ := chReq.Encode()
	httpChReq, _ := http.NewRequest(http.MethodPost, baseURL+sync.PathGetBundleChallenge, bytes.NewReader(chRaw))
	httpChReq.Header.Set("Content-Type", "application/cbor")
	httpChReq.Header.Set("Authorization", "Bearer "+bTok)
	resp, err = anonClient.Do(httpChReq)
	if err != nil {
		t.Fatal(err)
	}
	chBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GetBundleChallenge status = %d, want 200", resp.StatusCode)
	}
	chResp, err := sync.DecodeGetBundleChallengeResponse(chBody)
	if err != nil {
		t.Fatal(err)
	}

	proof, err := pop.BuildProof(tn.deviceBoxSK[:], chResp.Box, chResp.ChallengeID, chResp.ExpiresAt, pop.RequestBinding{
		NetworkID:    tn.netID[:],
		AudienceKind: sync.AudienceDevice,
		AudienceID:   tn.deviceID,
	})
	if err != nil {
		t.Fatalf("pop.BuildProof: %v", err)
	}
	devReq := &sync.GetBundleRequest{
		Version:   1,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop: &sync.BundlePop{
			ChallengeID: chResp.ChallengeID,
			Proof:       proof[:],
		},
	}
	devRaw, _ := devReq.Encode()
	httpReq, _ := http.NewRequest(http.MethodPost, baseURL+sync.PathGetBundle, bytes.NewReader(devRaw))
	httpReq.Header.Set("Content-Type", "application/cbor")
	httpReq.Header.Set("Authorization", "Bearer "+bTok)
	resp, err = anonClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	devBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device GetBundle status = %d", resp.StatusCode)
	}
	devResp, err := sync.DecodeGetBundleResponse(devBody)
	if err != nil {
		t.Fatal(err)
	}
	vbDev, err := bundle.Verify(devResp.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:],
		Kind:      bundle.AudienceDevice,
		ID:        tn.deviceID,
		BoxKey:    tn.deviceBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify(device): %v", err)
	}
	if vbDev.View == nil {
		t.Fatal("bundle.Verify(device) returned nil View")
	}

	// 6. GetSubscription with sub_token.
	_, subTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = anonClient.Get(baseURL + sync.PathGetSubscription + "/" + subTok + "?format=singbox")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GetSubscription status = %d, want 200", resp.StatusCode)
	}
	resp, err = anonClient.Get(baseURL + sync.PathGetSubscription + "/" + subTok + "?format=bogus")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("GetSubscription bogus format status = %d, want 400", resp.StatusCode)
	}
}

func TestAuthorityAuthzAndStaleBundle(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	st := loadStore(t, tn, true)

	srv, err := NewServer(ServerConfig{
		NetworkID:   tn.netID,
		AuthorityID: tn.auth1ID,
		SignKey:     tn.auth1Sign,
		IssuerKey:   tn.issuer1,
		ListenAddr:  "127.0.0.1:0",
		Store:       st,
		Clock:       clk,
		Rand:        realRand{},
		Secrets:     tn.secrets,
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
	baseURL := "https://" + srv.Addr()
	nodeClient := mTLSClient(t, tn.nodeSign, a1Pub[:])
	anonClient := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])

	// Node cannot fetch another node's bundle -> 403 forbidden.
	otherReq := &sync.GetBundleRequest{
		Version:   1,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.auth2ID[:]},
	}
	raw, _ := otherReq.Encode()
	resp, err := nodeClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-node GetBundle status = %d, want 403", resp.StatusCode)
	}

	// A Node with the "authority" role (authority,node meshd) fetches its own
	// node bundle; another node's bundle stays forbidden.
	peerClient := mTLSClient(t, tn.auth2Sign, a1Pub[:])
	ownReq := &sync.GetBundleRequest{
		Version:   1,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.auth2ID[:]},
	}
	raw, _ = ownReq.Encode()
	resp, err = peerClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	ownBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authority node own GetBundle status = %d, want 200", resp.StatusCode)
	}
	if ownResp, err := sync.DecodeGetBundleResponse(ownBody); err != nil || ownResp.Status != sync.BundleOK {
		t.Fatalf("authority node own GetBundle = (%+v, %v), want BundleOK", ownResp, err)
	}
	crossReq := &sync.GetBundleRequest{
		Version:   1,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}
	raw, _ = crossReq.Encode()
	resp, err = peerClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("authority node cross-node GetBundle status = %d, want 403", resp.StatusCode)
	}

	// Unknown KnownChainHead triggers BundleStale.
	staleReq := &sync.GetBundleRequest{
		Version:        1,
		NetworkID:      tn.netID[:],
		Audience:       sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
		KnownChainHead: bytes.Repeat([]byte{0xff}, 32),
	}
	raw, _ = staleReq.Encode()
	resp, err = nodeClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	gbResp, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbResp.Status != sync.BundleStale {
		t.Fatalf("stale GetBundle = (%+v, %v), want BundleStale", gbResp, err)
	}

	// Anonymous caller on SubmitOp -> 401 unauthorized.
	subReq := &sync.SubmitOpRequest{Version: 1, NetworkID: tn.netID[:], Op: []byte{0xa0}}
	sRaw, _ := subReq.Encode()
	resp, err = anonClient.Post(baseURL+sync.PathSubmitOp, "application/cbor", bytes.NewReader(sRaw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon SubmitOp status = %d, want 401", resp.StatusCode)
	}

	// Wrong Content-Type -> 415 unsupported_media_type.
	resp, err = nodeClient.Post(baseURL+sync.PathGetBundle, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content-type status = %d, want 415", resp.StatusCode)
	}
}

func TestAuthoritySubmitOpRetryAfterHeader(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	st := loadStore(t, tn, true)

	limits := sync.DefaultRateLimits()
	limits.SubmitOpAdmin = sync.RateLimitRule{RatePerMin: 1, Burst: 1}
	rl := sync.NewRateLimiter(clk, limits)

	srv, err := NewServer(ServerConfig{
		NetworkID:   tn.netID,
		AuthorityID: tn.auth1ID,
		SignKey:     tn.auth1Sign,
		IssuerKey:   tn.issuer1,
		ListenAddr:  "127.0.0.1:0",
		Store:       st,
		Clock:       clk,
		Rand:        realRand{},
		RateLimiter: rl,
		Secrets:     tn.secrets,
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

	authPub := tn.auth1Sign.Public()
	adminClient := mTLSClient(t, tn.admin, ed25519.PublicKey(authPub[:]))

	req := &sync.SubmitOpRequest{Version: 1, NetworkID: tn.netID[:], Op: tn.initialOps[0]}
	raw, _ := req.Encode()
	url := "https://" + srv.Addr() + sync.PathSubmitOp

	// First request consumes burst.
	resp1, err := adminClient.Post(url, "application/cbor", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first SubmitOp status = %d, want 200", resp1.StatusCode)
	}

	// Second request hits rate limiter and must surface Retry-After > 1 (60s for 1 req/min).
	resp2, err := adminClient.Post(url, "application/cbor", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != sync.HTTPStatusTooManyRequests {
		t.Fatalf("second SubmitOp status = %d, want 429", resp2.StatusCode)
	}
	ra, err := strconv.Atoi(resp2.Header.Get("Retry-After"))
	if err != nil || ra <= 1 {
		t.Fatalf("Retry-After header = %q (err=%v), want > 1", resp2.Header.Get("Retry-After"), err)
	}
}

func TestEmptyAuthorityBootstrapSubmitOp(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	srv, err := NewServer(ServerConfig{
		NetworkID:   tn.netID,
		AuthorityID: tn.auth1ID,
		SignKey:     tn.auth1Sign,
		IssuerKey:   tn.issuer1,
		ListenAddr:  "127.0.0.1:0",
		Store:       sync.NewMemStore(), // intentionally empty
		Clock:       clk,
		Rand:        realRand{},
		Secrets:     tn.secrets,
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

	authPub := tn.auth1Sign.Public()
	url := "https://" + srv.Addr() + sync.PathSubmitOp

	// Unrelated key (not in Genesis chain) must be rejected with 401.
	stranger := makeKey(t, 99)
	strangerClient := mTLSClient(t, stranger, ed25519.PublicKey(authPub[:]))
	reqValid := &sync.SubmitOpRequest{
		Version:   1,
		NetworkID: tn.netID[:],
		Op:        tn.initialOps[0],
		AUMs:      tn.aums,
	}
	rawValid, _ := reqValid.Encode()
	respBad, err := strangerClient.Post(url, "application/cbor", bytes.NewReader(rawValid))
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stranger SubmitOp status = %d, want 401", respBad.StatusCode)
	}

	// Valid admin key with Genesis-anchored AUMs bootstraps the empty authority.
	adminClient := mTLSClient(t, tn.admin, ed25519.PublicKey(authPub[:]))
	respOK, err := adminClient.Post(url, "application/cbor", bytes.NewReader(rawValid))
	if err != nil {
		t.Fatal(err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap SubmitOp status = %d (%q), want 200", respOK.StatusCode, bodyOK)
	}
	sResp, err := sync.DecodeSubmitOpResponse(bodyOK)
	if err != nil || sResp.Status != sync.SubmitAccepted {
		t.Fatalf("bootstrap SubmitOpResponse = (%+v, %v), want accepted", sResp, err)
	}
	if _, hasHead := srv.Store().ChainHead(); !hasHead {
		t.Fatal("expected ChainHead to be populated after bootstrap SubmitOp")
	}
}
