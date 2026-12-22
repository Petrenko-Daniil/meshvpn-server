package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	gosync "sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	"meshvpn.local/server/extsub/authfetch"
	"meshvpn.local/server/extsub/fetch"
	"meshvpn.local/server/internal/privfile"
	"meshvpn.local/server/keys"
)

func TestCLIInitKeysAndVersion(t *testing.T) {
	t.Parallel()
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "meshd") {
		t.Fatalf("version = (%d, %q, %q)", code, out.String(), errBuf.String())
	}

	dir := filepath.Join(t.TempDir(), "k")
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"init-keys", "--dir", dir, "--authority", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("init-keys = (%d, %q, %q)", code, out.String(), errBuf.String())
	}
	var info keys.PublicInfo
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("decode init-keys json: %v", err)
	}
	if len(info.NodeID) != 64 || len(info.IssuerKey) != 64 || len(info.RealityPublic) != 64 || len(info.AWGPublic) != 64 {
		t.Fatalf("unexpected public info: %+v", info)
	}
	st, err := os.Stat(filepath.Join(dir, "sign.key"))
	if err != nil {
		t.Fatalf("stat sign.key: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("sign.key mode = %04o, want 0600", st.Mode().Perm())
	}

	// Non-JSON init-keys prints all public values.
	dir2 := filepath.Join(t.TempDir(), "k2")
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"init-keys", "--dir", dir2, "--authority"}, &out, &errBuf); code != 0 {
		t.Fatalf("init-keys plain = (%d, %q, %q)", code, out.String(), errBuf.String())
	}
	plain := out.String()
	for _, field := range []string{
		"node_id=", "sign_key=", "box_key=", "issuer_key_id=", "issuer_key=",
		"reality_public=", "awg_public=", "overlay_public=",
		"hy2_cert_sha256=", "hy2_public_key=", "hy2_spki_sha256=",
	} {
		if !strings.Contains(plain, field) {
			t.Fatalf("plain init-keys output missing %q:\n%s", field, plain)
		}
	}
}

func TestRunDualRoleLoopback(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "k")
	if _, err := keys.InitKeys(dir, keys.InitOptions{WithAuthority: true, Rand: realRand{}}); err != nil {
		t.Fatal(err)
	}
	ks, err := keys.LoadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	authSignPub := ks.SignKey.Public()
	ks.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfgJSON := `{
		"roles": ["authority", "node"],
		"network_id": "` + strings.Repeat("a", 64) + `",
		"key_dir": ` + mustJSONString(t, dir) + `,
		"data_dir": ` + mustJSONString(t, filepath.Join(t.TempDir(), "data")) + `,
		"log_level": "error",
		"authority": {
			"listen_addr": ` + mustJSONString(t, addr) + `
		},
		"node": {
			"is_entry": true,
			"authorities": [{"sign_key": "` + hex.EncodeToString(authSignPub[:]) + `", "url": "https://` + addr + `"}],
			"poll_interval": "50ms",
			"poll_jitter": "0s",
			"log_level": "error"
		}
	}`
	cfg, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var stderr bytes.Buffer
	if err := runDaemon(ctx, cfg, &stderr); err != nil {
		t.Fatalf("runDaemon: %v (stderr=%s)", err, stderr.String())
	}
}

func TestRunPendingNetworkIDFileAndSecretsFile(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	keyDir := filepath.Join(tmp, "k")
	if _, err := keys.InitKeys(keyDir, keys.InitOptions{WithAuthority: true, Rand: realRand{}}); err != nil {
		t.Fatal(err)
	}
	ks, err := keys.LoadKeys(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	authSignPub := ks.SignKey.Public()
	ks.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	nidPath := filepath.Join(tmp, "network_id")
	secPath := filepath.Join(tmp, "authority-secrets.json")
	netIDHex := strings.Repeat("b", 64)
	secJSON := `{
		"version": 1,
		"network_id": "` + netIDHex + `",
		"secret_gen": 0,
		"cred_secret_hex": "` + strings.Repeat("1", 64) + `",
		"pseudo_secret_hex": "` + strings.Repeat("2", 64) + `",
		"sub_secret_hex": "` + strings.Repeat("3", 64) + `"
	}`
	if err := privfile.WriteAtomic(secPath, []byte(secJSON)); err != nil {
		t.Fatal(err)
	}

	cfgJSON := `{
		"roles": ["authority", "node"],
		"network_id_file": ` + mustJSONString(t, nidPath) + `,
		"key_dir": ` + mustJSONString(t, keyDir) + `,
		"data_dir": ` + mustJSONString(t, filepath.Join(tmp, "data")) + `,
		"log_level": "info",
		"authority": {
			"listen_addr": ` + mustJSONString(t, addr) + `,
			"secrets_file": ` + mustJSONString(t, secPath) + `
		},
		"node": {
			"is_entry": true,
			"authorities": [{"sign_key": "` + hex.EncodeToString(authSignPub[:]) + `", "url": "https://` + addr + `"}],
			"poll_interval": "50ms",
			"poll_jitter": "0s",
			"log_level": "error"
		}
	}`
	cfg, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- runDaemonWithPoll(ctx, cfg, &stderr, 20*time.Millisecond)
	}()

	time.Sleep(60 * time.Millisecond)
	if err := os.WriteFile(nidPath, []byte(netIDHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	cancel()

	if err := <-errCh; err != nil {
		t.Fatalf("runDaemonWithPoll: %v (stderr=%s)", err, stderr.String())
	}
	logs := stderr.String()
	if !strings.Contains(logs, "waiting for network_id") {
		t.Fatalf("expected 'waiting for network_id' log, got:\n%s", logs)
	}
	if !strings.Contains(logs, "authority started") {
		t.Fatalf("expected 'authority started' after network_id written, got:\n%s", logs)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNodeLocalAddrs(t *testing.T) {
	t.Parallel()
	self := bytes.Repeat([]byte{1}, 32)
	ov := &compile.Overlay{Nodes: []compile.OverlayNode{
		{ID: self, Endpoint: netip.MustParseAddrPort("203.0.113.5:51820")},
		{ID: bytes.Repeat([]byte{2}, 32), Endpoint: netip.MustParseAddrPort("203.0.113.6:51820")},
	}}
	cfg := &config.NodeConfig{LocalAddrs: []string{"198.51.100.7", "203.0.113.5"}}
	host := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("::ffff:192.0.2.11")}
	got := nodeLocalAddrs(cfg, ov, self, host)
	want := []netip.Addr{
		netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11"),
		netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.5"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("nodeLocalAddrs = %v, want %v", got, want)
	}
}

// TestIssuedProbeSink: the authority issues authority.probe_sink, else the
// node's probe sink; the port may come from listen_addr alone (issue #22).
func TestIssuedProbeSink(t *testing.T) {
	nodeSink := config.ProbeSinkConfig{Enabled: true, ListenAddr: "127.0.0.1:18490", Addrs: []string{"127.0.0.1"}}
	cfg := &config.Config{Authority: &config.AuthorityConfig{}, Node: &config.NodeConfig{ProbeSink: nodeSink}}
	ps := issuedProbeSink(cfg)
	if ps == nil || ps.Port != 18490 || !bytes.Equal(ps.Address, []byte{127, 0, 0, 1}) {
		t.Fatalf("node fallback = %+v", ps)
	}
	cfg.Authority.ProbeSink = &config.ProbeSinkConfig{Enabled: true, Port: 8080}
	if ps := issuedProbeSink(cfg); ps == nil || ps.Port != 8080 || ps.Address != nil {
		t.Fatalf("authority.probe_sink = %+v", ps)
	}
	if ps := issuedProbeSink(&config.Config{Authority: &config.AuthorityConfig{}}); ps != nil {
		t.Fatalf("no probe sink configured = %+v", ps)
	}
}

// testShareLink builds a share link without a literal scheme separator in source.
func testShareLink(scheme, rest string) string { return scheme + "://" + rest }

// TestAuthorityExtsubFetchAndGatewayBundle exercises the full authority path
// inside meshd: Resource + SeatLease ops submitted over HTTPS -> authfetch
// fetches from an httptest subscription server -> encrypted snapshot persisted
// to the local FileStore -> compiled node bundle for the gateway node carries
// sealed NodeExtCreds that open to the parsed endpoints.
func TestAuthorityExtsubFetchAndGatewayBundle(t *testing.T) {
	t.Parallel()

	// 1. Local httptest subscription server serving fake share links with
	// RFC 5737 documentation IPs only.
	const fakeUUID = "11111111-2222-4333-8444-555555555551"
	subBody := strings.Join([]string{
		testShareLink("vless", fakeUUID+"@198.51.100.10:443?security=tls&sni=edge1.example.net#DocEdge1"),
		testShareLink("hy2", "fake-pass@203.0.113.20:8443?sni=edge2.example.net#DocEdge2"),
	}, "\n")

	var fetchHits atomic.Int32
	var gotHWID atomic.Value
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchHits.Add(1)
		gotHWID.Store(r.Header.Get("x-hwid"))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, subBody)
	}))
	defer subSrv.Close()

	// 2. Initialize authority and gateway node keys.
	tmp := t.TempDir()
	authKeyDir := filepath.Join(tmp, "auth-keys")
	if _, err := keys.InitKeys(authKeyDir, keys.InitOptions{WithAuthority: true, Rand: realRand{}}); err != nil {
		t.Fatalf("init authority keys: %v", err)
	}
	authKeys, err := keys.LoadKeys(authKeyDir)
	if err != nil {
		t.Fatalf("load authority keys: %v", err)
	}
	defer authKeys.Close()

	gwKeyDir := filepath.Join(tmp, "gw-keys")
	if _, err := keys.InitKeys(gwKeyDir, keys.InitOptions{Rand: realRand{}}); err != nil {
		t.Fatalf("init gateway keys: %v", err)
	}
	gwKeys, err := keys.LoadKeys(gwKeyDir)
	if err != nil {
		t.Fatalf("load gateway keys: %v", err)
	}
	defer gwKeys.Close()

	// 3. Build trust chain: Genesis (root) -> AddKey (admin) -> AddKey (authority issuer).
	rootPriv, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	adminPriv, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	mkDef := func(pub crypto.PublicKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: bytes.Clone(pub[:]), Role: role, Weight: weight, Scopes: scopes}
	}

	nowMs := time.Now().UnixMilli()
	genAUM := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     mkDef(rootPriv.Public(), chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "doc-test-net", ChainThreshold: 100},
		Created: hlc.New(nowMs-5000, 0).Uint64(),
	}
	if err := genAUM.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	genRaw, err := genAUM.Encode()
	if err != nil {
		t.Fatal(err)
	}
	netID, err := genAUM.Hash()
	if err != nil {
		t.Fatal(err)
	}

	addAdminAUM := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     mkDef(adminPriv.Public(), chain.RoleAdmin, 10, "network:write", "nodes:write", "res:lease", "res:write"),
		Created: hlc.New(nowMs-4000, 0).Uint64(),
	}
	if err := addAdminAUM.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	addAdminRaw, err := addAdminAUM.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h1, err := addAdminAUM.Hash()
	if err != nil {
		t.Fatal(err)
	}

	addIssuerAUM := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: h1[:],
		Key:     mkDef(authKeys.IssuerKey.Public(), chain.RoleService, 0, "bundle:issue"),
		Created: hlc.New(nowMs-3000, 0).Uint64(),
	}
	if err := addIssuerAUM.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	addIssuerRaw, err := addIssuerAUM.Encode()
	if err != nil {
		t.Fatal(err)
	}
	head, err := addIssuerAUM.Hash()
	if err != nil {
		t.Fatal(err)
	}

	// 4. Derive authority secrets (including extsub_secret[0]) and write 0600 secrets file.
	master := bytes.Repeat([]byte{0x42}, 32)
	credSec, err := creds.CredSecret(master, netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	pseudoSec, err := creds.PseudoSecret(master, netID[:])
	if err != nil {
		t.Fatal(err)
	}
	subSec, err := creds.SubSecret(master, netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	extsubSec, err := extsub.Secret(master, netID[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	extsubSecHex := hex.EncodeToString(extsubSec)

	secPath := filepath.Join(tmp, "authority-secrets.json")
	secJSON := `{
		"version": 1,
		"network_id": "` + hex.EncodeToString(netID[:]) + `",
		"secret_gen": 0,
		"cred_secret_hex": "` + hex.EncodeToString(credSec) + `",
		"pseudo_secret_hex": "` + hex.EncodeToString(pseudoSec) + `",
		"sub_secret_hex": "` + hex.EncodeToString(subSec) + `",
		"extsub_secret_hex": "` + extsubSecHex + `"
	}`
	if err := privfile.WriteAtomic(secPath, []byte(secJSON)); err != nil {
		t.Fatal(err)
	}

	// 5. Start meshd in authority role.
	dataDir := filepath.Join(tmp, "data")
	cfgJSON := `{
		"roles": ["authority"],
		"network_id": "` + hex.EncodeToString(netID[:]) + `",
		"key_dir": ` + mustJSONString(t, authKeyDir) + `,
		"data_dir": ` + mustJSONString(t, dataDir) + `,
		"log_level": "debug",
		"authority": {
			"listen_addr": "127.0.0.1:1",
			"secrets_file": ` + mustJSONString(t, secPath) + `
		}
	}`
	// Replace ephemeral port cleanly via net.Listen.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := ln.Addr().String()
	_ = ln.Close()
	cfgJSON = strings.Replace(cfgJSON, `"127.0.0.1:1"`, mustJSONString(t, listenAddr), 1)

	cfg, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}

	readyCh := make(chan *authority.Server, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- runDaemonWithOptions(ctx, cfg, &stderr, daemonOptions{
			netIDPoll:   20 * time.Millisecond,
			extsubTick:  25 * time.Millisecond,
			extsubFetch: fetch.Options{AllowPrivate: true},
			onAuthority: func(s *authority.Server) { readyCh <- s },
		})
	}()

	var authSrv *authority.Server
	select {
	case authSrv = <-readyCh:
	case err := <-errCh:
		t.Fatalf("meshd exited early: %v (stderr=%s)", err, stderr.String())
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for authority to start")
	}

	// 6. Build and submit Network, Gateway Node, Resource (ext_sub), and SeatLease ops.
	adminPub := adminPriv.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	var seq uint64
	var prevHash []byte
	mkOp := func(entType uint8, entID []byte, fields map[uint64]any, deps [][]byte) ([]byte, oplog.Hash) {
		t.Helper()
		seq++
		rawFields := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, mErr := cbor.Marshal(v)
			if mErr != nil {
				t.Fatalf("marshal field %d: %v", k, mErr)
			}
			rawFields[k] = cbor.RawMessage(b)
		}
		op := &oplog.Op{
			Version:      1,
			Network:      bytes.Clone(netID[:]),
			Author:       oplog.SignerID{Key: bytes.Clone(adminKID[:])},
			Seq:          seq,
			PrevByAuthor: prevHash,
			TrustHead:    bytes.Clone(head[:]),
			Time:         hlc.New(nowMs+int64(seq), 0).Uint64(), //nolint:gosec // G115: small test sequence number
			Body:         oplog.OpBody{Entity: oplog.EntityRef{Type: entType, ID: bytes.Clone(entID)}, Action: oplog.ActionPut, Fields: rawFields},
			Deps:         deps,
		}
		if sErr := op.Sign(adminPriv); sErr != nil {
			t.Fatalf("sign op: %v", sErr)
		}
		raw, eErr := op.Encode()
		if eErr != nil {
			t.Fatalf("encode op: %v", eErr)
		}
		h, hErr := op.Hash()
		if hErr != nil {
			t.Fatalf("hash op: %v", hErr)
		}
		prevHash = bytes.Clone(h[:])
		return raw, h
	}

	netOpRaw, _ := mkOp(oplog.EntityNetwork, netID[:], map[uint64]any{
		oplog.NetworkName:          "doc-test-net",
		oplog.NetworkOverlayPrefix: "100.64.0.0/16",
	}, nil)

	gwSignPub := gwKeys.SignKey.Public()
	gwBoxPub := gwKeys.BoxKey.Public()
	gwOpRaw, _ := mkOp(oplog.EntityNode, gwKeys.NodeID[:], map[uint64]any{
		oplog.NodeSignKey: bytes.Clone(gwSignPub[:]),
		oplog.NodeBoxKey:  bytes.Clone(gwBoxPub[:]),
		oplog.NodeRoles:   []string{"exit"},
		oplog.NodeRegion:  "doc-region",
	}, nil)

	resID := bytes.Repeat([]byte{0x77}, extsub.ResourceIDSize)
	srcSealed, err := extsub.SealItem(rand.Reader, extsub.ItemContext{
		Secret:     extsubSec,
		NetworkID:  netID[:],
		ResourceID: resID,
		Gen:        0,
		Kind:       extsub.KindSource,
	}, &extsub.ExternalSourcePayload{
		Version: 1,
		URL:     subSrv.URL + "/sub",
	})
	if err != nil {
		t.Fatalf("SealItem source: %v", err)
	}
	resOpRaw, resOpHash := mkOp(oplog.EntityResource, resID, map[uint64]any{
		oplog.ResourceLabel:        "doc-sub",
		oplog.ResourceProvider:     "doc-provider",
		oplog.ResourceKind:         uint64(1), // ext_sub
		oplog.ResourceSourceKind:   uint64(authfetch.SourceHTTPURL),
		oplog.ResourceSourceSealed: srcSealed,
		oplog.ResourceSecretGen:    uint64(0),
		oplog.ResourceSourceGen:    uint64(1),
		oplog.ResourceDelivery:     uint64(1), // gateway
		oplog.ResourceCapacityMode: uint64(1), // fixed
		oplog.ResourceCapacity:     uint64(2),
		oplog.ResourceStatus:       uint64(authfetch.StatusActive),
	}, nil)

	leaseID := oplog.SeatLeaseID(resID, 0, 1)
	leaseOpRaw, _ := mkOp(oplog.EntitySeatLease, leaseID[:], map[uint64]any{
		oplog.SeatResource:   resID,
		oplog.SeatIdx:        uint64(0),
		oplog.SeatEpoch:      uint64(1),
		oplog.SeatHolderKind: oplog.HolderNode,
		oplog.SeatHolderID:   bytes.Clone(gwKeys.NodeID[:]),
		oplog.SeatState:      oplog.SeatActive,
	}, [][]byte{bytes.Clone(resOpHash[:])})

	adminClient := newMTLSClient(t, adminPriv)
	baseURL := "https://" + authSrv.Addr()
	aums := [][]byte{genRaw, addAdminRaw, addIssuerRaw}
	for i, opRaw := range [][]byte{netOpRaw, gwOpRaw, resOpRaw, leaseOpRaw} {
		req := &sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(netID[:]),
			Op:        opRaw,
		}
		if i == 0 {
			req.AUMs = aums
		}
		body, err := req.Encode()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := adminClient.Post(baseURL+sync.PathSubmitOp, "application/cbor", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("submit op[%d]: %v", i, err)
		}
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("submit op[%d] status=%d body=%x", i, resp.StatusCode, respBody)
		}
		subResp, err := sync.DecodeSubmitOpResponse(respBody)
		if err != nil || subResp.Status != sync.SubmitAccepted {
			t.Fatalf("submit op[%d] resp=(%+v, %v), want accepted", i, subResp, err)
		}
	}

	// 7. Wait for the fetcher loop to fetch and persist the encrypted snapshot.
	extsubDir := filepath.Join(dataDir, "extsub")
	snapKey := extsub.SnapKey(resID)
	deadline := time.Now().Add(5 * time.Second)
	var snapStore *authfetch.FileStore
	var snapRaw []byte
	for time.Now().Before(deadline) {
		if fetchHits.Load() >= 1 {
			if st, err := authfetch.OpenFileStore(extsubDir, nil); err == nil {
				if raw, _, ok := st.Get(snapKey); ok {
					snapStore = st
					snapRaw = raw
					break
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if snapStore == nil || len(snapRaw) == 0 {
		t.Fatalf("snapshot not persisted (fetchHits=%d, stderr=%s)", fetchHits.Load(), stderr.String())
	}
	if hwid, _ := gotHWID.Load().(string); len(hwid) != 32 {
		t.Fatalf("expected 32-char synthetic x-hwid header, got %q", hwid)
	}
	// Verify snapshot file permissions on disk are 0600.
	entries, err := os.ReadDir(extsubDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("extsub dir entries = (%d, %v), want 1", len(entries), err)
	}
	fi, err := entries[0].Info()
	if err != nil {
		t.Fatalf("snapshot file info: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot file mode = %04o, want 0600", fi.Mode().Perm())
	}
	snap, _, err := extsub.OpenSnapshot(func(uint64) ([]byte, error) { return extsubSec, nil }, netID[:], resID, snapRaw)
	if err != nil {
		t.Fatalf("OpenSnapshot: %v", err)
	}
	if snap.Health != extsub.HealthActive || len(snap.Endpoints) != 2 {
		t.Fatalf("stored snapshot = (health=%d, endpoints=%d), want active with 2 endpoints", snap.Health, len(snap.Endpoints))
	}

	// 8. Request the gateway node's bundle and verify NodeExtCreds are present and open cleanly.
	gwClient := newMTLSClient(t, gwKeys.SignKey)
	gbReq, err := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(netID[:]),
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: bytes.Clone(gwKeys.NodeID[:])},
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := gwClient.Post(baseURL+sync.PathGetBundle, "application/cbor", bytes.NewReader(gbReq))
	if err != nil {
		t.Fatalf("GetBundle: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GetBundle status=%d body=%x", resp.StatusCode, respBody)
	}
	gbResp, err := sync.DecodeGetBundleResponse(respBody)
	if err != nil || gbResp.Status != sync.BundleOK {
		t.Fatalf("GetBundle resp=(%+v, %v), want BundleOK", gbResp, err)
	}
	b, err := bundle.DecodeBundle(gbResp.Bundle)
	if err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	if len(b.NodeExtCreds) != 1 {
		t.Fatalf("len(b.NodeExtCreds) = %d, want 1", len(b.NodeExtCreds))
	}
	opened, err := bundle.OpenAllNodeExtCreds(gwKeys.BoxKey[:], b)
	if err != nil {
		t.Fatalf("OpenAllNodeExtCreds: %v", err)
	}
	if len(opened) != 1 {
		t.Fatalf("opened NodeExtCreds = %d, want 1", len(opened))
	}
	o := opened[0]
	if !bytes.Equal(o.ResourceID, resID) || o.SeatIdx != 0 || o.LeaseEpoch != 1 {
		t.Fatalf("unexpected NodeExtOutbound identity: %+v", o)
	}
	if o.OutboundTag != compile.ExtOutboundTag(resID, 0) {
		t.Fatalf("OutboundTag = %q, want %q", o.OutboundTag, compile.ExtOutboundTag(resID, 0))
	}
	if len(o.Endpoints) != 2 {
		t.Fatalf("len(Endpoints) = %d, want 2", len(o.Endpoints))
	}
	hosts := []string{o.Endpoints[0].Host, o.Endpoints[1].Host}
	slices.Sort(hosts)
	if !slices.Equal(hosts, []string{"198.51.100.10", "203.0.113.20"}) {
		t.Fatalf("opened endpoint hosts = %v, want [198.51.100.10 203.0.113.20]", hosts)
	}
	firstSeqPath := filepath.Join(dataDir, "authority", "first_seq.json")
	fsInfo, err := os.Stat(firstSeqPath)
	if err != nil {
		t.Fatalf("expected authority first_seq.json at %s: %v", firstSeqPath, err)
	}
	if runtime.GOOS != "windows" {
		if mode := fsInfo.Mode().Perm(); mode != 0o600 {
			t.Fatalf("first_seq.json mode = %04o, want 0600", mode)
		}
	}

	// 9. Clean shutdown and verify no secret leaked into logs.
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runDaemonWithOptions shutdown error: %v", err)
	}
	if strings.Contains(stderr.String(), extsubSecHex) {
		t.Fatal("extsub_secret_hex leaked to meshd stderr logs")
	}
}

func TestSecretsFromConfigPrevCredSecret(t *testing.T) {
	t.Parallel()
	prev := bytes.Repeat([]byte{0xab}, 32)
	cur := bytes.Repeat([]byte{0xcd}, 32)
	out, err := secretsFromConfig(2, &config.AuthoritySecrets{
		CredSecretHex:     hex.EncodeToString(cur),
		PrevCredSecretHex: hex.EncodeToString(prev),
		GRotatedAtUnixSec: 1700000000,
		GGraceSec:         3600,
	})
	if err != nil {
		t.Fatalf("secretsFromConfig: %v", err)
	}
	if out.SecretGen != 2 || out.GRotatedAtUnix != 1700000000 || out.GGraceSec != 3600 {
		t.Fatalf("unexpected generation/grace: gen=%d rotated=%d grace=%d", out.SecretGen, out.GRotatedAtUnix, out.GGraceSec)
	}
	if !out.HasCredSecret || !bytes.Equal(out.CredSecret[:], cur) {
		t.Fatalf("unexpected CredSecret: has=%v", out.HasCredSecret)
	}
	if out.PrevCredSecret == nil || !bytes.Equal(out.PrevCredSecret[:], prev) {
		t.Fatalf("unexpected PrevCredSecret: %v", out.PrevCredSecret)
	}

	empty, err := secretsFromConfig(2, &config.AuthoritySecrets{CredSecretHex: hex.EncodeToString(cur)})
	if err != nil {
		t.Fatalf("secretsFromConfig without prev: %v", err)
	}
	if empty.PrevCredSecret != nil {
		t.Fatalf("expected nil PrevCredSecret, got %v", empty.PrevCredSecret)
	}

	if _, err := secretsFromConfig(2, &config.AuthoritySecrets{PrevCredSecretHex: "bad"}); err == nil {
		t.Fatal("expected error for invalid prev_cred_secret_hex")
	}
	if _, err := secretsFromConfig(2, &config.AuthoritySecrets{PrevCredSecretHex: "0011"}); err == nil {
		t.Fatal("expected error for short prev_cred_secret_hex")
	}
}

func newMTLSClient(t *testing.T, signKey crypto.PrivateKey) *http.Client {
	t.Helper()
	cert, err := keys.Ed25519LeafCert(signKey, realRand{}, time.Now())
	if err != nil {
		t.Fatalf("Ed25519LeafCert: %v", err)
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				Certificates:       []tls.Certificate{cert},
				InsecureSkipVerify: true, //nolint:gosec // test loopback authority with self-signed Ed25519 leaf cert
			},
		},
	}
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

func TestHandleReloadSignal(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	var buf syncBuffer
	log := newLogger(&buf, "info")
	hup := make(chan os.Signal, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleReloadSignal(ctx, hup, log)
	}()

	hup <- syscall.SIGHUP
	hup <- syscall.SIGHUP
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Count(buf.String(), "SIGHUP received") >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleReloadSignal did not exit after cancel")
	}
	if got := strings.Count(buf.String(), "SIGHUP received"); got != 2 {
		t.Fatalf("got %d SIGHUP logs, want 2:\n%s", got, buf.String())
	}
}
