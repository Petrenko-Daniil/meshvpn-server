package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
)

type e2eClock struct {
	ms atomic.Int64
}

func (c *e2eClock) Now() int64 { return c.ms.Load() }
func (c *e2eClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type e2eRand struct{}

func (e2eRand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

func (r e2eRand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}

func (e2eRand) Read(p []byte) (int, error) { return rand.Read(p) }

func runMeshctl(t *testing.T, nowMs int64, args ...string) string {
	t.Helper()
	var out, errBuf bytes.Buffer
	app := &meshctl.App{
		Stdin:  bytes.NewReader(nil),
		Stdout: &out,
		Stderr: &errBuf,
		Now:    func() int64 { return nowMs },
		Rand:   rand.Reader,
	}
	if err := app.Execute(context.Background(), args); err != nil {
		t.Fatalf("meshctl %v failed: %v\nstderr: %s", args, err, errBuf.String())
	}
	return out.String()
}

func probeFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp ephemeral: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return uint16(port) //nolint:gosec // OS ephemeral TCP port fits uint16
}

func pinnedTLSClient(serverSignPub ed25519.PublicKey) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, //nolint:gosec // pinned via VerifyConnection
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return context.DeadlineExceeded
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

func TestEndToEndMeshctlAuthorityNodeMeshbox(t *testing.T) {
	nowMs := time.Now().UnixMilli()
	clk := &e2eClock{}
	clk.ms.Store(nowMs)
	rnd := e2eRand{}

	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "meshctl")
	authKeysDir := filepath.Join(tmp, "auth-keys")
	nodeKeysDir := filepath.Join(tmp, "node-keys")

	// 1. Generate authority and node keysets via meshd's key manager.
	authPub, err := keys.InitKeys(authKeysDir, keys.InitOptions{
		WithAuthority: true,
		Rand:          rand.Reader,
		Now:           clk.Now,
	})
	if err != nil {
		t.Fatalf("init authority keys: %v", err)
	}
	authKS, err := keys.LoadKeys(authKeysDir)
	if err != nil {
		t.Fatalf("load authority keys: %v", err)
	}

	nodePub, err := keys.InitKeys(nodeKeysDir, keys.InitOptions{
		WithAuthority: false,
		Rand:          rand.Reader,
		Now:           clk.Now,
	})
	if err != nil {
		t.Fatalf("init node keys: %v", err)
	}
	nodeKS, err := keys.LoadKeys(nodeKeysDir)
	if err != nil {
		t.Fatalf("load node keys: %v", err)
	}

	// 2. Initialize the network via meshctl and register the authority's issuer key.
	runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"init", "--name", "e2e-mesh", "--no-passphrase")

	nowMs += 1000
	clk.ms.Store(nowMs)
	runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"key", "add", "--authority-issuer", "--public-key", authPub.IssuerKey, "--label", "auth-e2e")

	// 3. Seed authority Store with the trust chain and initial Network op from meshctl.
	w, err := meshctl.OpenWorkspace(stateDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatalf("open meshctl workspace: %v", err)
	}
	owner, err := meshctl.LoadOwnerSecrets(stateDir, nil, io.Discard)
	if err != nil {
		t.Fatalf("load owner secrets: %v", err)
	}
	var netID chain.Hash
	netBytes, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(netBytes) != len(netID) {
		t.Fatalf("decode network id: %v", err)
	}
	copy(netID[:], netBytes)

	authStore := sync.NewMemStore()
	head, ok := w.Store.ChainHead()
	if !ok {
		t.Fatal("missing initial chain head in meshctl store")
	}
	aums, err := w.Store.ChainPath(head)
	if err != nil {
		t.Fatalf("meshctl chain path: %v", err)
	}
	for _, aum := range aums {
		if _, _, err := authStore.AddAUM(aum); err != nil {
			t.Fatalf("seed authority AUM: %v", err)
		}
	}
	for _, h := range w.Store.OpHashes() {
		copies, has := w.Store.GetOps(h)
		if !has {
			continue
		}
		for _, opRaw := range copies {
			if _, _, err := authStore.PutOp(opRaw); err != nil {
				t.Fatalf("seed authority op: %v", err)
			}
		}
	}

	credSec, err := creds.CredSecret(owner.MasterSecret, netID[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	pseudoSec, err := creds.PseudoSecret(owner.MasterSecret, netID[:])
	if err != nil {
		t.Fatal(err)
	}
	subSec, err := creds.SubSecret(owner.MasterSecret, netID[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	sec.HasSubSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)
	copy(sec.SubSecret[:], subSec)

	// 4. Start the real HTTPS/mTLS authority server with DefaultCompiler (core/compile).
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	authSrv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:   netID,
		AuthorityID: authKS.NodeID,
		SignKey:     authKS.SignKey,
		IssuerKey:   *authKS.IssuerKey,
		ListenAddr:  "127.0.0.1:0",
		Store:       authStore,
		Clock:       clk,
		Rand:        rnd,
		Secrets:     sec,
	})
	if err != nil {
		t.Fatalf("NewServer(authority): %v", err)
	}
	if err := authSrv.Start(ctx); err != nil {
		t.Fatalf("authSrv.Start: %v", err)
	}
	defer func() { _ = authSrv.Close() }()

	authURL := "https://" + authSrv.Addr()
	runMeshctl(t, nowMs, "--state-dir", stateDir,
		"authority", "add", "--url", authURL, "--sign-key", authPub.SignKey, "--node-id", authPub.NodeID)

	// 5. Provision profile, node, user, and device live via meshctl -> authority.
	nowMs += 1000
	clk.ms.Store(nowMs)
	profOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add",
		"--id", "reality-e2e",
		"--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni=www.example.com",
		"--param", "short_id=hex:0102")
	var profResp struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(profOut), &profResp); err != nil || profResp.Status != "accepted" {
		t.Fatalf("profile add resp = %q (%v), want accepted", profOut, err)
	}

	rawRealityPub, err := base64.RawURLEncoding.DecodeString(nodePub.RealityPublic)
	if err != nil || len(rawRealityPub) != 32 {
		t.Fatalf("decode node RealityPublic: %v", err)
	}
	epPort := probeFreeTCPPort(t)
	nowMs += 1000
	clk.ms.Store(nowMs)
	nodeOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", nodePub.SignKey,
		"--box-key", nodePub.BoxKey,
		"--role", "entry,exit",
		"--overlay", "100.64.0.10",
		"--endpoint", "ref=ep1,addr=192.0.2.10,port="+strconv.Itoa(int(epPort))+",profile=reality-e2e,bucket=default",
		"--region", "EU",
		"--reality-key", hex.EncodeToString(rawRealityPub),
		"--reality-short-id", "0102")
	var nodeResp struct {
		Status string `json:"status"`
		NodeID string `json:"node_id"`
	}
	if err := json.Unmarshal([]byte(nodeOut), &nodeResp); err != nil || nodeResp.Status != "accepted" {
		t.Fatalf("node add resp = %q (%v), want accepted", nodeOut, err)
	}

	nowMs += 1000
	clk.ms.Store(nowMs)
	userOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"user", "add", "--name", "Alice")
	var userResp struct {
		Status string `json:"status"`
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal([]byte(userOut), &userResp); err != nil || userResp.Status != "accepted" {
		t.Fatalf("user add resp = %q (%v), want accepted", userOut, err)
	}
	userIDBytes, _ := hex.DecodeString(userResp.UserID)

	devBoxPriv, devBoxPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowMs += 1000
	clk.ms.Store(nowMs)
	devOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"device", "add",
		"--user", userResp.UserID,
		"--box-key", hex.EncodeToString(devBoxPub[:]),
		"--kind", "linux",
		"--label", "alice-laptop")
	var devResp struct {
		Status   string `json:"status"`
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(devOut), &devResp); err != nil || devResp.Status != "accepted" {
		t.Fatalf("device add resp = %q (%v), want accepted", devOut, err)
	}
	devIDBytes, _ := hex.DecodeString(devResp.DeviceID)

	// 6. Start a real meshbox Server + server/engine Adapter + node Daemon with DefaultCompiler.
	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatalf("meshbox.NewServer: %v", err)
	}
	eng, err := srvengine.NewAdapter(mbSrv, nodeKS)
	if err != nil {
		_ = mbSrv.Close()
		t.Fatalf("srvengine.NewAdapter: %v", err)
	}
	defer func() { _ = eng.Close() }()

	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID: netID,
		NodeID:    nodeKS.NodeID,
		SignKey:   nodeKS.SignKey,
		BoxKey:    nodeKS.BoxKey,
		Authorities: []config.AuthorityPeer{{
			NodeID:  authPub.NodeID,
			URL:     authURL,
			SignKey: authPub.SignKey,
		}},
		Engine:   eng,
		Compiler: &srvnode.DefaultCompiler{},
		Clock:    clk,
		Rand:     rnd,
	})
	if err != nil {
		t.Fatalf("srvnode.NewDaemon: %v", err)
	}
	defer func() { _ = nd.Close() }()

	// Run one sync round: node fetches NodeBundle, compiles DesiredNode, applies to meshbox.
	nowMs += 1000
	clk.ms.Store(nowMs)
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("initial node SyncOnce: %v", err)
	}

	epTag := compile.InboundTag([]byte("ep1"))
	inbounds := mbSrv.Inbounds()
	if len(inbounds) != 1 || inbounds[0] != epTag {
		t.Fatalf("meshbox Inbounds() = %v, want [%s]", inbounds, epTag)
	}
	gotPort, err := mbSrv.InboundPort(epTag)
	if err != nil || gotPort != epPort {
		t.Fatalf("meshbox InboundPort(%s) = (%d, %v), want %d", epTag, gotPort, err, epPort)
	}
	mbUsers, err := mbSrv.Users(epTag)
	if err != nil || len(mbUsers) != 1 || mbUsers[0].UUID == "" {
		t.Fatalf("meshbox Users(%s) = (%+v, %v), want 1 active user", epTag, mbUsers, err)
	}

	// 7. Fetch device bundle from authority via bundle_token, verify it, and check UUID matches meshbox.
	_, bTok, err := sync.BundleToken(sec.SubSecret[:], userIDBytes, devIDBytes)
	if err != nil {
		t.Fatal(err)
	}
	authSignPK := authKS.SignKey.Public()
	authSignPub := ed25519.PublicKey(authSignPK[:])
	devClient := pinnedTLSClient(authSignPub)

	fetchDevBundle := func() (*http.Response, []byte) {
		gbReq := &sync.GetBundleRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: devIDBytes},
		}
		rawReq, encErr := gbReq.Encode()
		if encErr != nil {
			t.Fatal(encErr)
		}
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, authURL+sync.PathGetBundle, bytes.NewReader(rawReq))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		httpReq.Header.Set("Content-Type", "application/cbor")
		httpReq.Header.Set("Authorization", "Bearer "+bTok)
		resp, doErr := devClient.Do(httpReq)
		if doErr != nil {
			t.Fatal(doErr)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	resp, devBody := fetchDevBundle()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device GetBundle status = %d, want 200", resp.StatusCode)
	}
	devGBResp, err := sync.DecodeGetBundleResponse(devBody)
	if err != nil || devGBResp.Status != sync.BundleOK {
		t.Fatalf("decode device GetBundleResponse = (%+v, %v)", devGBResp, err)
	}
	verifiedDev, err := bundle.Verify(
		devGBResp.Bundle,
		bundle.Recipient{
			NetworkID: netID[:],
			Kind:      bundle.AudienceDevice,
			ID:        devIDBytes,
			BoxKey:    devBoxPriv[:],
		},
		nil,
		uint64(hlc.New(clk.Now(), 0)),
	)
	if err != nil {
		t.Fatalf("bundle.Verify(device): %v", err)
	}
	if verifiedDev.Bundle.View == nil || len(verifiedDev.Bundle.View.Entries) != 1 {
		t.Fatalf("expected 1 device ClientView entry, got %+v", verifiedDev.Bundle.View)
	}
	if verifiedDev.Creds == nil || len(verifiedDev.Creds.Creds) != 1 || len(verifiedDev.Creds.Creds[0].Secret) != 16 {
		t.Fatalf("expected 1 16-byte VLESS NodeCred, got %+v", verifiedDev.Creds)
	}
	credHex := hex.EncodeToString(verifiedDev.Creds.Creds[0].Secret)
	credUUID := credHex[0:8] + "-" + credHex[8:12] + "-" + credHex[12:16] + "-" + credHex[16:20] + "-" + credHex[20:32]
	if mbUsers[0].UUID != credUUID {
		t.Fatalf("meshbox user UUID %q != device bundle UUID %q", mbUsers[0].UUID, credUUID)
	}

	// Verify live GetSubscription returns real sing-box outbound containing the same UUID.
	_, subTok, err := sync.SubToken(sec.SubSecret[:], userIDBytes, devIDBytes)
	if err != nil {
		t.Fatal(err)
	}
	subResp, err := devClient.Get(authURL + sync.PathGetSubscription + "/" + subTok + "?format=singbox")
	if err != nil {
		t.Fatal(err)
	}
	subBody, _ := io.ReadAll(subResp.Body)
	_ = subResp.Body.Close()
	if subResp.StatusCode != http.StatusOK || !bytes.Contains(subBody, []byte(credUUID)) {
		t.Fatalf("GetSubscription status=%d body=%q missing UUID %s", subResp.StatusCode, subBody, credUUID)
	}

	// 8. Revoke device via meshctl -> one node SyncOnce -> user disappears from meshbox Server.
	nowMs += 2000
	clk.ms.Store(nowMs)
	revOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"device", "revoke", "--id", devResp.DeviceID)
	var revResp struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(revOut), &revResp); err != nil || revResp.Status != "accepted" {
		t.Fatalf("device revoke resp = %q (%v), want accepted", revOut, err)
	}

	nowMs += 1000
	clk.ms.Store(nowMs)
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("post-revoke node SyncOnce: %v", err)
	}

	mbUsersAfter, err := mbSrv.Users(epTag)
	if err != nil {
		t.Fatalf("meshbox Users(%s) after revoke: %v", epTag, err)
	}
	if len(mbUsersAfter) != 0 {
		t.Fatalf("expected 0 meshbox users after device revoke, got %+v", mbUsersAfter)
	}

	// Revoked device's bundle_token is now rejected (401 Unauthorized once Del removes entity).
	respAfter, _ := fetchDevBundle()
	if respAfter.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device GetBundle status = %d, want 401", respAfter.StatusCode)
	}
}
