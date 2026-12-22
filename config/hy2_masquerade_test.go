package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeHy2MasqueradeValidation(t *testing.T) {
	t.Parallel()
	absDir := t.TempDir()
	relDir := filepath.Join("static", "site")

	cases := []struct {
		name    string
		cfg     *Hy2MasqueradeConfig
		wantErr string
	}{
		{name: "omitted", cfg: nil},
		{name: "disabled-empty", cfg: &Hy2MasqueradeConfig{Enabled: false}},
		{name: "disabled-with-dir", cfg: &Hy2MasqueradeConfig{Enabled: false, Dir: absDir}, wantErr: "hy2_masquerade"},
		{name: "enabled-without-dir", cfg: &Hy2MasqueradeConfig{Enabled: true}, wantErr: "hy2_masquerade"},
		{name: "enabled-whitespace-dir", cfg: &Hy2MasqueradeConfig{Enabled: true, Dir: "   "}, wantErr: "hy2_masquerade"},
		{name: "enabled-relative-dir", cfg: &Hy2MasqueradeConfig{Enabled: true, Dir: relDir}, wantErr: "hy2_masquerade"},
		{name: "enabled-abs-dir", cfg: &Hy2MasqueradeConfig{Enabled: true, Dir: absDir}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n := NodeConfig{
				Authorities: []AuthorityPeer{{
					NodeID: strings.Repeat("a", 64),
					URL:    "https://127.0.0.1:8443",
				}},
				PollInterval:  Duration(DefaultPollInterval),
				PollJitter:    Duration(DefaultPollJitter),
				LogLevel:      "warn",
				Hy2Masquerade: tc.cfg,
			}
			err := n.validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validate() err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseHy2Masquerade(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	raw := `{
		"roles": ["node"],
		"network_id": "` + testNetID + `",
		"key_dir": "/tmp/meshd-keys",
		"node": {
			"authorities": [{"node_id": "` + strings.Repeat("b", 64) + `", "url": "https://127.0.0.1:8443"}],
			"hy2_masquerade": {
				"enabled": true,
				"dir": "` + filepath.ToSlash(dir) + `"
			}
		}
	}`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if cfg.Node.Hy2Masquerade == nil || !cfg.Node.Hy2Masquerade.Enabled || cfg.Node.Hy2Masquerade.Dir != filepath.ToSlash(dir) {
		t.Fatalf("Hy2Masquerade = %+v, want enabled with dir %q", cfg.Node.Hy2Masquerade, filepath.ToSlash(dir))
	}
}
