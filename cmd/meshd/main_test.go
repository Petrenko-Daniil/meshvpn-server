package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if len(info.NodeID) != 64 || len(info.IssuerKey) != 64 {
		t.Fatalf("unexpected public info: %+v", info)
	}
	st, err := os.Stat(filepath.Join(dir, "sign.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("sign.key stat = (%v, %v), want 0600", st, err)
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

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
