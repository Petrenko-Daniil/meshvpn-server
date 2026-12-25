package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/server/internal/privfile"
)

var testNetID = strings.Repeat("a", 64)

func validDualConfigJSON() string {
	return `{
		"roles": ["authority", "node"],
		"network_id": "` + testNetID + `",
		"key_dir": "/tmp/meshd-keys",
		"authority": {
			"listen_addr": "127.0.0.1:8443",
			"peers": [{"node_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "url": "https://127.0.0.1:8444"}]
		},
		"node": {
			"is_entry": true,
			"overlay_addr": "10.250.0.1",
			"authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}],
			"allow_private_egress": true,
			"local_addrs": ["198.51.100.7", "2001:db8::7"],
			"probe_sink": {
				"enabled": true,
				"listen_addr": "127.0.0.1:18480",
				"port": 18480,
				"addrs": ["127.0.0.1", "10.250.0.1"]
			}
		}
	}`
}

func TestParseValidDualConfig(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]byte(validDualConfigJSON()))
	if err != nil {
		t.Fatalf("Parse valid config: %v", err)
	}
	if !cfg.HasRole(RoleAuthority) || !cfg.HasRole(RoleNode) {
		t.Fatalf("roles = %v, want authority and node", cfg.Roles)
	}
	if cfg.Authority.SyncInterval.Duration() != DefaultSyncInterval {
		t.Fatalf("SyncInterval = %v, want %v", cfg.Authority.SyncInterval.Duration(), DefaultSyncInterval)
	}
	if cfg.Node.PollInterval.Duration() != DefaultPollInterval {
		t.Fatalf("PollInterval = %v, want %v", cfg.Node.PollInterval.Duration(), DefaultPollInterval)
	}
	if !cfg.Node.AllowPrivateEgress || len(cfg.Node.LocalAddrs) != 2 {
		t.Fatalf("egress settings = %v %v", cfg.Node.AllowPrivateEgress, cfg.Node.LocalAddrs)
	}
}

func TestPublicSubListenAddrTLSRequirement(t *testing.T) {
	t.Parallel()
	valid := []struct {
		name string
		json string
	}{
		{
			name: "loopback_v4_no_tls",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "127.0.0.1:8444"}}`,
		},
		{
			name: "loopback_v6_no_tls",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "[::1]:8444"}}`,
		},
		{
			name: "loopback_mapped_v4_no_tls",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "[::ffff:127.0.0.1]:8444"}}`,
		},
		{
			name: "localhost_no_tls",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "localhost:8444"}}`,
		},
		{
			name: "non_loopback_with_tls",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "192.0.2.10:8444", "tls_cert_path": "/etc/meshd/fullchain.pem", "tls_key_path": "/etc/meshd/privkey.pem"}}`,
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse([]byte(tc.json)); err != nil {
				t.Fatalf("Parse valid config %s: %v", tc.name, err)
			}
		})
	}

	raw := `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "192.0.2.10:8444"}}`
	_, err := Parse([]byte(raw))
	if err == nil {
		t.Fatal("expected error for non-loopback public_sub_listen_addr without TLS cert/key")
	}
	if !strings.Contains(err.Error(), "tls_cert_path") || !strings.Contains(err.Error(), "tls_key_path") {
		t.Fatalf("error %q should mention tls_cert_path and tls_key_path", err)
	}
}

func TestConfigValidationRejectsInvalid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		json string
	}{
		{
			name: "no roles",
			json: `{"roles": [], "network_id": "` + testNetID + `", "key_dir": "/tmp/k"}`,
		},
		{
			name: "unknown role",
			json: `{"roles": ["unknown"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k"}`,
		},
		{
			name: "duplicate role",
			json: `{"roles": ["node", "node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}]}}`,
		},
		{
			name: "unpinned authority",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"url": "https://127.0.0.1:8443"}]}}`,
		},
		{
			name: "bad network_id",
			json: `{"roles": ["authority"], "network_id": "abcd", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443"}}`,
		},
		{
			name: "uppercase network_id",
			json: `{"roles": ["authority"], "network_id": "` + strings.Repeat("A", 64) + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443"}}`,
		},
		{
			name: "missing key_dir",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "authority": {"listen_addr": "127.0.0.1:8443"}}`,
		},
		{
			name: "missing authority block",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k"}`,
		},
		{
			name: "missing node block",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k"}`,
		},
		{
			name: "authority port zero",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:0"}}`,
		},
		{
			name: "entry authority bound to public address",
			json: `{"roles": ["authority", "node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "192.0.2.10:8443"}, "node": {"is_entry": true, "overlay_addr": "10.250.0.1", "authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}]}}`,
		},
		{
			name: "entry authority with public_sub_listen_addr",
			json: `{"roles": ["authority", "node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "192.0.2.10:8444"}, "node": {"is_entry": true, "authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}]}}`,
		},
		{
			name: "non-loopback public_sub_listen_addr without tls cert",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "192.0.2.10:8444"}}`,
		},
		{
			name: "wildcard public_sub_listen_addr without tls cert",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "0.0.0.0:8444"}}`,
		},
		{
			name: "empty-host public_sub_listen_addr without tls cert",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": ":8444"}}`,
		},
		{
			name: "ipv6 wildcard public_sub_listen_addr without tls cert",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "[::]:8444"}}`,
		},
		{
			name: "node non-https authority url",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"url": "http://127.0.0.1:8443"}]}}`,
		},
		{
			name: "node empty authorities",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": []}}`,
		},
		{
			name: "probe sink public addr",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}], "probe_sink": {"enabled": true, "listen_addr": "192.0.2.1:18480"}}}`,
		},
		{
			name: "probe sink unknown path",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}], "probe_sink": {"enabled": true, "port": 18480, "paths": ["/admin"]}}}`,
		},
		{
			name: "disabled probe sink with settings",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}], "probe_sink": {"enabled": false, "port": 18480}}}`,
		},
		{
			name: "invalid local addr",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}], "local_addrs": ["198.51.100.300"]}}`,
		},
		{
			name: "poll jitter exceeds interval",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"node_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "url": "https://127.0.0.1:8443"}], "poll_interval": "5s", "poll_jitter": "10s"}}`,
		},
		{
			name: "missing network_id and network_id_file",
			json: `{"roles": ["authority"], "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443"}}`,
		},
		{
			name: "both network_id and network_id_file",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "network_id_file": "/tmp/nid", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443"}}`,
		},
		{
			name: "both secrets and secrets_file",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "secrets_file": "/tmp/sec.json", "secrets": {"cred_secret_hex": "` + testNetID + `"}}}`,
		},
		{
			name: "unknown json field",
			json: `{"roles": ["authority"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "extra": 1, "authority": {"listen_addr": "127.0.0.1:8443"}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse([]byte(tc.json)); err == nil {
				t.Fatalf("Parse(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestAuthoritySecretsRedacted(t *testing.T) {
	t.Parallel()
	s := AuthoritySecrets{
		CredSecretHex:       strings.Repeat("1", 64),
		PrevCredSecretHex:   strings.Repeat("6", 64),
		PseudoSecretHex:     strings.Repeat("2", 64),
		SubSecretHex:        strings.Repeat("3", 64),
		ExtsubSecretHex:     strings.Repeat("4", 64),
		PrevExtsubSecretHex: strings.Repeat("5", 64),
	}
	if strings.Contains(s.String(), "1111") || strings.Contains(s.GoString(), "2222") || strings.Contains(s.String(), "4444") || strings.Contains(s.String(), "6666") {
		t.Fatalf("AuthoritySecrets leaked secret in String/GoString")
	}
	if lv := s.LogValue(); lv.Kind() != slog.KindString || lv.String() != "[redacted]" {
		t.Fatalf("LogValue = %v, want [redacted]", lv)
	}
}

func TestResolveNetworkIDAndLoadSecretsFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	nidPath := filepath.Join(dir, "network_id")
	cfg, err := Parse([]byte(`{
		"roles": ["authority"],
		"network_id_file": "` + filepath.ToSlash(nidPath) + `",
		"key_dir": "/tmp/k",
		"authority": {
			"listen_addr": "127.0.0.1:8443",
			"secrets_file": "` + filepath.ToSlash(filepath.Join(dir, "secrets.json")) + `"
		}
	}`))
	if err != nil {
		t.Fatalf("Parse pending network_id_file config: %v", err)
	}
	if _, ready, err := ResolveNetworkID(cfg); err != nil || ready {
		t.Fatalf("missing file: got ready=%v err=%v, want (false, nil)", ready, err)
	}
	if err := os.WriteFile(nidPath, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ready, err := ResolveNetworkID(cfg); err != nil || ready {
		t.Fatalf("empty file: got ready=%v err=%v, want (false, nil)", ready, err)
	}
	if err := os.WriteFile(nidPath, []byte("not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveNetworkID(cfg); err == nil {
		t.Fatal("expected error for malformed network_id_file")
	}
	if err := os.WriteFile(nidPath, []byte(testNetID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	netHash, ready, err := ResolveNetworkID(cfg)
	if err != nil || !ready || netHash == (chain.Hash{}) {
		t.Fatalf("valid network_id_file: got (%x, %v, %v)", netHash, ready, err)
	}

	secPath := filepath.Join(dir, "secrets.json")
	secJSON := `{
		"version": 1,
		"network_id": "` + testNetID + `",
		"secret_gen": 2,
		"cred_secret_hex": "` + strings.Repeat("1", 64) + `",
		"prev_cred_secret_hex": "` + strings.Repeat("6", 64) + `",
		"pseudo_secret_hex": "` + strings.Repeat("2", 64) + `",
		"sub_secret_hex": "` + strings.Repeat("3", 64) + `",
		"extsub_secret_hex": "` + strings.Repeat("4", 64) + `",
		"prev_extsub_secret_hex": "` + strings.Repeat("5", 64) + `"
	}`
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(secPath, []byte(secJSON), 0o644); err != nil { //nolint:gosec // testing insecure permission check
			t.Fatal(err)
		}
		if _, _, err := LoadAuthoritySecretsFile(secPath, netHash); err == nil {
			t.Fatal("expected LoadAuthoritySecretsFile to reject 0644 permissions")
		}
	}
	// Write with owner-only ACLs (0600 on POSIX, protected DACL on Windows).
	if err := privfile.WriteAtomic(secPath, []byte(secJSON)); err != nil {
		t.Fatal(err)
	}
	wrongNet := chain.Hash{0xff}
	if _, _, err := LoadAuthoritySecretsFile(secPath, wrongNet); err == nil {
		t.Fatal("expected LoadAuthoritySecretsFile to reject mismatched network_id")
	}
	gen, sec, err := LoadAuthoritySecretsFile(secPath, netHash)
	if err != nil {
		t.Fatalf("LoadAuthoritySecretsFile: %v", err)
	}
	if gen != 2 || sec.CredSecretHex != strings.Repeat("1", 64) ||
		sec.PrevCredSecretHex != strings.Repeat("6", 64) ||
		sec.ExtsubSecretHex != strings.Repeat("4", 64) ||
		sec.PrevExtsubSecretHex != strings.Repeat("5", 64) {
		t.Fatalf("unexpected loaded secrets: gen=%d sec=%+v", gen, sec)
	}

	badPrevPath := filepath.Join(dir, "secrets-bad-prev.json")
	badPrevJSON := `{"version":1,"network_id":"` + testNetID + `","prev_cred_secret_hex":"not-hex"}`
	if err := privfile.WriteAtomic(badPrevPath, []byte(badPrevJSON)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAuthoritySecretsFile(badPrevPath, netHash); err == nil {
		t.Fatal("expected LoadAuthoritySecretsFile to reject invalid prev_cred_secret_hex")
	}
}

func TestAuthorityPeerValidatePinning(t *testing.T) {
	t.Parallel()
	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nidA, err := creds.NodeID(pubA)
	if err != nil {
		t.Fatal(err)
	}
	nidB, err := creds.NodeID(pubB)
	if err != nil {
		t.Fatal(err)
	}
	const peerURL = "https://127.0.0.1:8443"
	hexPubA := hex.EncodeToString(pubA)
	hexPubB := hex.EncodeToString(pubB)
	hexNidA := hex.EncodeToString(nidA)
	hexNidB := hex.EncodeToString(nidB)

	cases := []struct {
		name    string
		peer    AuthorityPeer
		wantErr bool
	}{
		{
			name: "matching node_id only",
			peer: AuthorityPeer{NodeID: hexNidA, URL: peerURL},
		},
		{
			name: "matching sign_key only",
			peer: AuthorityPeer{SignKey: hexPubA, URL: peerURL},
		},
		{
			name: "matching node_id and sign_key",
			peer: AuthorityPeer{NodeID: hexNidA, SignKey: hexPubA, URL: peerURL},
		},
		{
			name:    "neither node_id nor sign_key",
			peer:    AuthorityPeer{URL: peerURL},
			wantErr: true,
		},
		{
			name:    "malformed node_id",
			peer:    AuthorityPeer{NodeID: "abcd", URL: peerURL},
			wantErr: true,
		},
		{
			name:    "uppercase node_id",
			peer:    AuthorityPeer{NodeID: strings.ToUpper(hexNidA), URL: peerURL},
			wantErr: true,
		},
		{
			name:    "malformed sign_key",
			peer:    AuthorityPeer{SignKey: "abcd", URL: peerURL},
			wantErr: true,
		},
		{
			name:    "uppercase sign_key",
			peer:    AuthorityPeer{SignKey: strings.ToUpper(hexPubA), URL: peerURL},
			wantErr: true,
		},
		{
			name:    "inconsistent node_id A with sign_key B",
			peer:    AuthorityPeer{NodeID: hexNidA, SignKey: hexPubB, URL: peerURL},
			wantErr: true,
		},
		{
			name:    "inconsistent node_id B with sign_key A",
			peer:    AuthorityPeer{NodeID: hexNidB, SignKey: hexPubA, URL: peerURL},
			wantErr: true,
		},
		{
			name:    "arbitrary node_id with valid sign_key",
			peer:    AuthorityPeer{NodeID: strings.Repeat("0", 64), SignKey: hexPubA, URL: peerURL},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.peer.validate()
			if tc.wantErr && err == nil {
				t.Fatalf("validate(%+v) = nil, want error", tc.peer)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validate(%+v) unexpected error: %v", tc.peer, err)
			}
		})
	}
}

func TestConfigAndNodeRedacted(t *testing.T) {
	t.Parallel()
	const (
		secretAPIPath = "/secret-api-base-path-1234567890"
		secretSubPath = "/secret-sub-base-path-0987654321"
		secretHex     = "1111111111111111111111111111111111111111111111111111111111111111"
	)
	cfg := Config{
		Roles:     []string{RoleAuthority, RoleNode},
		NetworkID: testNetID,
		KeyDir:    "/tmp/k",
		Authority: &AuthorityConfig{
			ListenAddr: "127.0.0.1:8443",
			APIPaths:   []string{secretAPIPath},
			SubPaths:   []string{secretSubPath},
			Peers: []AuthorityPeer{{
				NodeID: testNetID,
				URL:    "https://198.51.100.10:8443" + secretAPIPath,
			}},
			Secrets: &AuthoritySecrets{CredSecretHex: secretHex},
		},
		Node: &NodeConfig{
			Authorities: []AuthorityPeer{{
				NodeID: testNetID,
				URL:    "https://198.51.100.10:8443" + secretAPIPath,
			}},
			LogLevel: "fatal",
		},
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("config dump", slog.Any("cfg", cfg), slog.Any("auth", *cfg.Authority), slog.Any("node", *cfg.Node))
	formatted := fmt.Sprintf("%s %#v %s %#v %s %#v %s",
		cfg, cfg, *cfg.Authority, *cfg.Authority, *cfg.Node, *cfg.Node, buf.String())

	for _, secret := range []string{secretAPIPath, secretSubPath, secretHex} {
		if strings.Contains(formatted, secret) {
			t.Fatalf("Config/AuthorityConfig/NodeConfig leaked %q in formatted/log output: %s", secret, formatted)
		}
	}
	if !strings.Contains(buf.String(), "https://198.51.100.10:8443") {
		t.Fatalf("expected redacted peer host in log output: %s", buf.String())
	}
}
