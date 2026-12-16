package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/compile"
	"meshvpn.local/server/config"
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
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("sign.key stat = (%v, %v), want 0600", st, err)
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
			"authorities": [{"url": "https://` + addr + `"}],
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
	if err := os.WriteFile(secPath, []byte(secJSON), 0o600); err != nil {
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
			"authorities": [{"url": "https://` + addr + `"}],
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
