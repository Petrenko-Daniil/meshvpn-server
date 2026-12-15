package config

import (
	"log/slog"
	"strings"
	"testing"
)

var testNetID = strings.Repeat("a", 64)

func validDualConfigJSON() string {
	return `{
		"roles": ["authority", "node"],
		"network_id": "` + testNetID + `",
		"key_dir": "/tmp/meshd-keys",
		"authority": {
			"listen_addr": "127.0.0.1:8443",
			"peers": [{"url": "https://127.0.0.1:8444"}]
		},
		"node": {
			"is_entry": true,
			"overlay_addr": "10.250.0.1",
			"authorities": [{"url": "https://127.0.0.1:8443"}],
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
			json: `{"roles": ["node", "node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"url": "https://127.0.0.1:8443"}]}}`,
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
			json: `{"roles": ["authority", "node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "192.0.2.10:8443"}, "node": {"is_entry": true, "overlay_addr": "10.250.0.1", "authorities": [{"url": "https://127.0.0.1:8443"}]}}`,
		},
		{
			name: "entry authority with public_sub_listen_addr",
			json: `{"roles": ["authority", "node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "authority": {"listen_addr": "127.0.0.1:8443", "public_sub_listen_addr": "192.0.2.10:8444"}, "node": {"is_entry": true, "authorities": [{"url": "https://127.0.0.1:8443"}]}}`,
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
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"url": "https://127.0.0.1:8443"}], "probe_sink": {"enabled": true, "listen_addr": "192.0.2.1:18480"}}}`,
		},
		{
			name: "probe sink unknown path",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"url": "https://127.0.0.1:8443"}], "probe_sink": {"enabled": true, "port": 18480, "paths": ["/admin"]}}}`,
		},
		{
			name: "disabled probe sink with settings",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"url": "https://127.0.0.1:8443"}], "probe_sink": {"enabled": false, "port": 18480}}}`,
		},
		{
			name: "poll jitter exceeds interval",
			json: `{"roles": ["node"], "network_id": "` + testNetID + `", "key_dir": "/tmp/k", "node": {"authorities": [{"url": "https://127.0.0.1:8443"}], "poll_interval": "5s", "poll_jitter": "10s"}}`,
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
		CredSecretHex:   strings.Repeat("1", 64),
		PseudoSecretHex: strings.Repeat("2", 64),
		SubSecretHex:    strings.Repeat("3", 64),
	}
	if strings.Contains(s.String(), "1111") || strings.Contains(s.GoString(), "2222") {
		t.Fatalf("AuthoritySecrets leaked secret in String/GoString")
	}
	if lv := s.LogValue(); lv.Kind() != slog.KindString || lv.String() != "[redacted]" {
		t.Fatalf("LogValue = %v, want [redacted]", lv)
	}
}
