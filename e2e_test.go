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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/pop"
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

	// 3. Export 0600 authority secrets via meshctl and load them via server/config.
	w, err := meshctl.OpenWorkspace(stateDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatalf("open meshctl workspace: %v", err)
	}
	var netID chain.Hash
	netBytes, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(netBytes) != len(netID) {
		t.Fatalf("decode network id: %v", err)
	}
	copy(netID[:], netBytes)

	secretsPath := filepath.Join(tmp, "authority-secrets.json")
	runMeshctl(t, nowMs, "--state-dir", stateDir,
		"authority", "secrets", "export", "--out", secretsPath)

	secGen, cfgSec, err := config.LoadAuthoritySecretsFile(secretsPath, netID)
	if err != nil {
		t.Fatalf("LoadAuthoritySecretsFile: %v", err)
	}
	var sec authority.SecretsSnapshot
	sec.SecretGen = secGen
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	sec.HasSubSecret = true
	credBytes, _ := hex.DecodeString(cfgSec.CredSecretHex)
	pseudoBytes, _ := hex.DecodeString(cfgSec.PseudoSecretHex)
	subBytes, _ := hex.DecodeString(cfgSec.SubSecretHex)
	copy(sec.CredSecret[:], credBytes)
	copy(sec.PseudoSecret[:], pseudoBytes)
	copy(sec.SubSecret[:], subBytes)

	// 4. Start the real HTTPS/mTLS authority server with an EMPTY store (no manual seeding).
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	authStore := sync.NewMemStore()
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

	// Push Genesis, AddKey(admin), AddKey(issuer), and initial Network op via `meshctl sync push`.
	pushOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "sync", "push")
	var pushResp struct {
		OK          bool `json:"ok"`
		Authorities []struct {
			Accepted int `json:"accepted"`
		} `json:"authorities"`
	}
	if err := json.Unmarshal([]byte(pushOut), &pushResp); err != nil || !pushResp.OK || len(pushResp.Authorities) != 1 || pushResp.Authorities[0].Accepted != 1 {
		t.Fatalf("sync push resp = %q (%v), want ok with 1 accepted Network op", pushOut, err)
	}

	// 5. Provision profile, node, user, and device live via meshctl -> authority.
	nowMs += 1000
	clk.ms.Store(nowMs)
	profOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add",
		"--id", "reality-e2e",
		"--protocol", "vless",
		"--param", "security=reality",
		"--param", "sni=www.example.com")
	var profResp struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(profOut), &profResp); err != nil || profResp.Status != "accepted" {
		t.Fatalf("profile add resp = %q (%v), want accepted", profOut, err)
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
		"--reality-key", nodePub.RealityPublic,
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
	inbounds := eng.Server().Inbounds()
	if len(inbounds) != 1 || inbounds[0] != epTag {
		t.Fatalf("meshbox Inbounds() = %v, want [%s]", inbounds, epTag)
	}
	gotPort, err := eng.Server().InboundPort(epTag)
	if err != nil || gotPort != epPort {
		t.Fatalf("meshbox InboundPort(%s) = (%d, %v), want %d", epTag, gotPort, err, epPort)
	}
	mbUsers, err := eng.Server().Users(epTag)
	if err != nil || len(mbUsers) != 1 || mbUsers[0].UUID == "" {
		t.Fatalf("meshbox Users(%s) = (%+v, %v), want 1 active user", epTag, mbUsers, err)
	}

	// 7. Fetch device bundle from authority with the bundle_token of the
	// `meshctl device invite` invite, verify it, and check UUID matches meshbox.
	_, wantTok, err := sync.BundleToken(sec.SubSecret[:], userIDBytes, devIDBytes)
	if err != nil {
		t.Fatal(err)
	}
	inviteOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "device", "invite", "--device", devResp.DeviceID)
	var inviteResp struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal([]byte(inviteOut), &inviteResp); err != nil {
		t.Fatalf("device invite output %q: %v", inviteOut, err)
	}
	inviteJSON, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(inviteResp.URI, "meshvpn-invite:"))
	if err != nil || !strings.HasPrefix(inviteResp.URI, "meshvpn-invite:") {
		t.Fatalf("device invite URI %q: %v", inviteResp.URI, err)
	}
	var invite struct {
		NetworkID   string `json:"network_id"`
		DeviceID    string `json:"device_id"`
		BundleToken string `json:"bundle_token"`
		Authorities []struct {
			URL    string `json:"url"`
			PinKey string `json:"pin_key"`
			PinID  string `json:"pin_id"`
		} `json:"authorities"`
	}
	if err := json.Unmarshal(inviteJSON, &invite); err != nil {
		t.Fatal(err)
	}
	if invite.BundleToken != wantTok || invite.NetworkID != w.Config.NetworkID || invite.DeviceID != devResp.DeviceID {
		t.Fatal("device invite carries the wrong bundle_token or ids")
	}
	if len(invite.Authorities) != 1 || invite.Authorities[0].URL != authURL ||
		invite.Authorities[0].PinKey != authPub.SignKey || invite.Authorities[0].PinID != authPub.NodeID {
		t.Fatalf("device invite authorities = %+v, want %s pinned to the authority keys", invite.Authorities, authURL)
	}
	bTok := invite.BundleToken
	authSignPK := authKS.SignKey.Public()
	authSignPub := ed25519.PublicKey(authSignPK[:])
	devClient := pinnedTLSClient(authSignPub)

	fetchDevBundle := func() (*http.Response, []byte) {
		chReq := &sync.GetBundleChallengeRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: netID[:],
			DeviceID:  devIDBytes,
		}
		chRaw, encErr := chReq.Encode()
		if encErr != nil {
			t.Fatal(encErr)
		}
		httpChReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, authURL+sync.PathGetBundleChallenge, bytes.NewReader(chRaw))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		httpChReq.Header.Set("Content-Type", "application/cbor")
		httpChReq.Header.Set("Authorization", "Bearer "+bTok)
		chHTTPResp, doErr := devClient.Do(httpChReq)
		if doErr != nil {
			t.Fatal(doErr)
		}
		chBody, _ := io.ReadAll(chHTTPResp.Body)
		_ = chHTTPResp.Body.Close()
		if chHTTPResp.StatusCode != http.StatusOK {
			return chHTTPResp, chBody
		}
		chResp, decErr := sync.DecodeGetBundleChallengeResponse(chBody)
		if decErr != nil {
			t.Fatal(decErr)
		}
		proof, popErr := pop.BuildProof(devBoxPriv[:], chResp.Box, chResp.ChallengeID, chResp.ExpiresAt, pop.RequestBinding{
			NetworkID:    netID[:],
			AudienceKind: sync.AudienceDevice,
			AudienceID:   devIDBytes,
		})
		if popErr != nil {
			t.Fatal(popErr)
		}

		gbReq := &sync.GetBundleRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: devIDBytes},
			Pop: &sync.BundlePop{
				ChallengeID: chResp.ChallengeID,
				Proof:       proof[:],
			},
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
	if verifiedDev.View == nil || len(verifiedDev.View.Entries) != 1 {
		t.Fatalf("expected 1 device ClientView entry, got %+v", verifiedDev.View)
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

	mbUsersAfter, err := eng.Server().Users(epTag)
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
