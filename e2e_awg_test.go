//go:build with_wireguard && with_awg && with_gvisor

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"meshvpn.local/client/engine"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/meshctl"
	"meshvpn.local/core/path"
	"meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
)

func probeFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp ephemeral: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return uint16(port) //nolint:gosec // OS ephemeral UDP port fits uint16
}

type fixedDecider struct{ d path.Decision }

func (f fixedDecider) Route(path.ConnMeta) path.Decision { return f.d }

func jsonStatus(t *testing.T, out string) {
	t.Helper()
	var r struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Status != "accepted" {
		t.Fatalf("meshctl resp = %q (%v), want accepted", out, err)
	}
}

// TestEndToEndAWGLease: meshctl provisions an AWG node, a user and a
// device on authority A1; A2 pulls them; both authorities allocate the
// device's AWG lease concurrently (issue #17) and converge over HTTPS sync
// to one address; the node installs the AWG peer in a real meshbox; the
// device bundle fetched from A2 carries Addr4/Addr6; and the client
// (core/compile -> pathconf -> client engine) fetches an httptest target
// through the AWG hop.
func TestEndToEndAWGLease(t *testing.T) {
	nowMs := time.Now().UnixMilli()
	clk := &e2eClock{}
	clk.ms.Store(nowMs)
	tick := func(ms int64) { nowMs += ms; clk.ms.Store(nowMs) }
	rnd := e2eRand{}
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "meshctl")

	initKeys := func(name string, auth bool) (*keys.PublicInfo, *keys.KeySet) {
		dir := filepath.Join(tmp, name)
		pub, err := keys.InitKeys(dir, keys.InitOptions{WithAuthority: auth, Rand: rand.Reader, Now: clk.Now})
		if err != nil {
			t.Fatalf("init %s keys: %v", name, err)
		}
		ks, err := keys.LoadKeys(dir)
		if err != nil {
			t.Fatalf("load %s keys: %v", name, err)
		}
		return pub, ks
	}
	a1Pub, a1KS := initKeys("auth1", true)
	a2Pub, a2KS := initKeys("auth2", true)
	nodePub, nodeKS := initKeys("node", false)

	runMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "init", "--name", "e2e-awg", "--no-passphrase")
	tick(1000)
	for i, p := range []*keys.PublicInfo{a1Pub, a2Pub} {
		runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
			"key", "add", "--authority-issuer", "--public-key", p.IssuerKey, "--label", "issuer-"+strconv.Itoa(i+1))
	}

	w, err := meshctl.OpenWorkspace(stateDir, clk.Now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var netID chain.Hash
	nb, err := hex.DecodeString(w.Config.NetworkID)
	if err != nil || len(nb) != len(netID) {
		t.Fatalf("network id: %v", err)
	}
	copy(netID[:], nb)
	secretsPath := filepath.Join(tmp, "authority-secrets.json")
	runMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "secrets", "export", "--out", secretsPath)
	secGen, cfgSec, err := config.LoadAuthoritySecretsFile(secretsPath, netID)
	if err != nil {
		t.Fatal(err)
	}
	sec := authority.SecretsSnapshot{SecretGen: secGen, HasCredSecret: true, HasPseudoSecret: true, HasSubSecret: true}
	for dst, h := range map[*[32]byte]string{&sec.CredSecret: cfgSec.CredSecretHex, &sec.PseudoSecret: cfgSec.PseudoSecretHex, &sec.SubSecret: cfgSec.SubSecretHex} {
		b, _ := hex.DecodeString(h)
		copy(dst[:], b)
	}

	// Two authorities that sync with each other; loops are driven by hand.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	port1, port2 := probeFreeTCPPort(t), probeFreeTCPPort(t)
	url1 := "https://127.0.0.1:" + strconv.Itoa(int(port1))
	url2 := "https://127.0.0.1:" + strconv.Itoa(int(port2))
	peer := func(p *keys.PublicInfo, u string) config.AuthorityPeer {
		return config.AuthorityPeer{NodeID: p.NodeID, URL: u, SignKey: p.SignKey}
	}
	startAuth := func(ks *keys.KeySet, port uint16, peers ...config.AuthorityPeer) *authority.Server {
		s, err := authority.NewServer(authority.ServerConfig{
			NetworkID: netID, AuthorityID: ks.NodeID, SignKey: ks.SignKey, IssuerKey: *ks.IssuerKey,
			ListenAddr: "127.0.0.1:" + strconv.Itoa(int(port)), Peers: peers, SyncInterval: time.Hour,
			Store: sync.NewMemStore(), Clock: clk, Rand: rnd, Secrets: sec, LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	auth1 := startAuth(a1KS, port1, peer(a2Pub, url2))
	auth2 := startAuth(a2KS, port2, peer(a1Pub, url1))

	runMeshctl(t, nowMs, "--state-dir", stateDir, "authority", "add", "--url", url1, "--sign-key", a1Pub.SignKey, "--node-id", a1Pub.NodeID)
	runMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "sync", "push")

	for _, p := range []*keys.PublicInfo{a1Pub, a2Pub} { // authorities accept peers that are authority nodes
		tick(1000)
		jsonStatus(t, runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
			"node", "add", "--sign-key", p.SignKey, "--box-key", p.BoxKey, "--role", "authority"))
	}
	tick(1000)
	jsonStatus(t, runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"profile", "add", "--id", "awg-e2e", "--protocol", "awg", "--param", "mtu=1380"))
	awgPort := probeFreeUDPPort(t)
	tick(1000)
	jsonStatus(t, runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"node", "add",
		"--sign-key", nodePub.SignKey, "--box-key", nodePub.BoxKey,
		"--role", "entry,exit", "--overlay", "100.64.0.10", "--region", "EU",
		"--endpoint", "ref=awg1,addr=127.0.0.1,port="+strconv.Itoa(int(awgPort))+",profile=awg-e2e,bucket=default",
		"--awg-key", nodePub.AWGPublic,
		"--awg-ipv4-pool", "10.77.0.0/16", "--awg-ipv6-pool", "fd6d:6573:6876::/64",
		"--awg-obfs", "Jc=4", "--awg-obfs", "Jmin=40", "--awg-obfs", "Jmax=70",
		"--awg-obfs", "S1=15", "--awg-obfs", "S2=30",
		"--awg-obfs", "H1=11", "--awg-obfs", "H2=22", "--awg-obfs", "H3=33", "--awg-obfs", "H4=44"))
	tick(1000)
	userOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json", "user", "add", "--name", "Alice")
	var userResp struct {
		UserID string `json:"user_id"`
	}
	jsonStatus(t, userOut)
	_ = json.Unmarshal([]byte(userOut), &userResp)
	userID, _ := hex.DecodeString(userResp.UserID)
	devBoxPriv, devBoxPub, err := crypto.GenerateBoxKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tick(1000)
	devOut := runMeshctl(t, nowMs, "--state-dir", stateDir, "--json",
		"device", "add", "--user", userResp.UserID, "--box-key", hex.EncodeToString(devBoxPub[:]), "--kind", "linux", "--label", "alice-laptop")
	var devResp struct {
		DeviceID string `json:"device_id"`
	}
	jsonStatus(t, devOut)
	_ = json.Unmarshal([]byte(devOut), &devResp)
	devID, _ := hex.DecodeString(devResp.DeviceID)

	// A2 pulls the provisioning; both authorities allocate before they see
	// each other's lease.
	tick(1000)
	if r := auth2.SyncOnce(ctx); len(r) != 1 || r[0].Err != nil {
		t.Fatalf("A2 sync = %+v", r)
	}
	for i, s := range []*authority.Server{auth1, auth2} {
		rep, err := s.AllocateLeasesOnce(ctx)
		if err != nil || rep.Submitted != 1 {
			t.Fatalf("authority %d AllocateLeasesOnce = %+v, %v; want 1 lease", i+1, rep, err)
		}
	}
	tick(1000)
	// A lease commit also wakes the background sync loop, so a manual round
	// may find the peer busy (empty result); retry until both converge.
	for deadline := time.Now().Add(10 * time.Second); ; {
		auth1.SyncOnce(ctx)
		auth2.SyncOnce(ctx)
		d1, _ := auth1.Store().OpsDigest()
		d2, _ := auth2.Store().OpsDigest()
		if d1 == d2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("authorities did not converge after sync")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i, s := range []*authority.Server{auth1, auth2} {
		if rep, err := s.AllocateLeasesOnce(ctx); err != nil || rep.Planned != 0 {
			t.Fatalf("authority %d after sync = %+v, %v; want nothing to do", i+1, rep, err)
		}
	}

	// The node fetches its bundle and installs the AWG inbound with the peer.
	mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := srvengine.NewAdapter(mbSrv, nodeKS)
	if err != nil {
		_ = mbSrv.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	nd, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID: netID, NodeID: nodeKS.NodeID, SignKey: nodeKS.SignKey, BoxKey: nodeKS.BoxKey,
		Authorities: []config.AuthorityPeer{peer(a1Pub, url1), peer(a2Pub, url2)},
		Engine:      eng, Compiler: &srvnode.DefaultCompiler{}, Clock: clk, Rand: rnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nd.Close() })
	tick(1000)
	if err := nd.SyncOnce(ctx); err != nil {
		t.Fatalf("node SyncOnce: %v", err)
	}
	if got := mbSrv.Inbounds(); len(got) != 1 {
		t.Fatalf("meshbox inbounds = %v, want the AWG inbound", got)
	}

	// The device bundle from A2 carries the leased addresses.
	_, bTok, err := sync.BundleToken(sec.SubSecret[:], userID, devID)
	if err != nil {
		t.Fatal(err)
	}
	a2SignPK := a2KS.SignKey.Public()
	gbReq := &sync.GetBundleRequest{Version: sync.ProtocolVersion, NetworkID: netID[:],
		Audience: sync.Audience{Kind: sync.AudienceDevice, ID: devID}}
	rawReq, err := gbReq.Encode()
	if err != nil {
		t.Fatal(err)
	}
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, url2+sync.PathGetBundle, bytes.NewReader(rawReq))
	httpReq.Header.Set("Content-Type", "application/cbor")
	httpReq.Header.Set("Authorization", "Bearer "+bTok)
	resp, err := pinnedTLSClient(ed25519.PublicKey(a2SignPK[:])).Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	gb, err := sync.DecodeGetBundleResponse(body)
	if resp.StatusCode != http.StatusOK || err != nil || gb.Status != sync.BundleOK {
		t.Fatalf("device GetBundle = %d %+v %v", resp.StatusCode, gb, err)
	}
	nowHLC := hlc.New(clk.Now(), 0).Uint64()
	vb, err := bundle.Verify(gb.Bundle, bundle.Recipient{NetworkID: netID[:], Kind: bundle.AudienceDevice, ID: devID, BoxKey: devBoxPriv[:]}, nil, nowHLC)
	if err != nil {
		t.Fatalf("bundle.Verify: %v", err)
	}
	if vb.Creds == nil || len(vb.Creds.Creds) != 1 {
		t.Fatalf("device creds = %+v, want one AWG credential", vb.Creds)
	}
	addr4, ok4 := netip.AddrFromSlice(vb.Creds.Creds[0].Addr4)
	if !ok4 || !netip.MustParsePrefix("10.77.0.0/16").Contains(addr4) || len(vb.Creds.Creds[0].Addr6) != 16 {
		t.Fatalf("AWG credential addresses = %x / %x", vb.Creds.Creds[0].Addr4, vb.Creds.Creds[0].Addr6)
	}

	// The client reaches an httptest target through the AWG hop. The node
	// maps its own tunnel address (pool host 1) to loopback.
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello-over-awg-lease") })
	target := httptest.NewServer(mux)
	t.Cleanup(target.Close)
	_, httpPort, _ := net.SplitHostPort(target.Listener.Addr().String())
	cfg, err := pathconf.FromBundle(vb.Bundle.View, vb.Creds, nowHLC)
	if err != nil {
		t.Fatalf("pathconf.FromBundle: %v", err)
	}
	if len(cfg.Paths) != 1 || cfg.Paths[0].Transport != pathconf.TrAWG {
		t.Fatalf("pathconf paths = %+v, want one awg path", cfg.Paths)
	}
	spec := cfg.Candidates()[0].Spec
	cli, err := engine.New(engine.Config{
		Decider:     fixedDecider{d: path.Decision{Path: spec.ID, Reason: path.ReasonPrimary}},
		Resolver:    cfg.MarkedResolver(0),
		DialTimeout: 5 * time.Second,
		LogLevel:    "error",
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	go func() {
		for range cli.Events() { //nolint:revive // drain
		}
	}()
	t.Cleanup(func() { _ = cli.Shutdown() })
	if err := cli.EnsurePaths(ctx, []path.PathSpec{spec}); err != nil {
		t.Fatalf("EnsurePaths: %v", err)
	}
	if err := cli.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	proxyURL, _ := url.Parse("http://" + cli.ProxyAddr())
	httpCli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	got, err := httpCli.Get("http://" + net.JoinHostPort("10.77.0.1", httpPort) + "/hello")
	if err != nil {
		t.Fatalf("HTTP GET over AWG: %v", err)
	}
	gotBody, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if got.StatusCode != http.StatusOK || string(gotBody) != "hello-over-awg-lease" {
		t.Fatalf("HTTP over AWG = %d %q", got.StatusCode, gotBody)
	}
	if len(mbSrv.Sessions()) == 0 {
		t.Fatal("meshbox recorded no AWG session")
	}
}
