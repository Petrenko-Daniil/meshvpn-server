package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/server/config"
)

func TestInitKeysAuthoritySecretBasePaths(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "auth-keys")
	var stdout, stderr bytes.Buffer
	code := dispatch([]string{"init-keys", "--dir", dir, "--authority", "--authority-url", "https://192.0.2.10:8443", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("dispatch init-keys failed (%d): %s", code, stderr.String())
	}

	var out struct {
		APIPath      string `json:"api_path"`
		SubPath      string `json:"sub_path"`
		AuthorityURL string `json:"authority_url"`
		SubURL       string `json:"sub_url"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("parse json output: %v (%s)", err, stdout.String())
	}
	if err := config.ValidateSecretBasePath(out.APIPath); err != nil || out.APIPath == "" {
		t.Fatalf("invalid api_path %q: %v", out.APIPath, err)
	}
	if err := config.ValidateSecretBasePath(out.SubPath); err != nil || out.SubPath == "" {
		t.Fatalf("invalid sub_path %q: %v", out.SubPath, err)
	}
	if out.APIPath == out.SubPath {
		t.Fatal("api_path and sub_path must be distinct")
	}
	if out.AuthorityURL != "https://192.0.2.10:8443"+out.APIPath {
		t.Fatalf("authority_url = %q, want prefix+api_path", out.AuthorityURL)
	}
	if out.SubURL != "https://192.0.2.10:8443"+out.SubPath+"/v1/sub" {
		t.Fatalf("sub_url = %q, want prefix+sub_path+/v1/sub", out.SubURL)
	}

	// Secret paths must NOT be written into world-readable public.json.
	pubRaw, err := os.ReadFile(filepath.Join(dir, "public.json")) //nolint:gosec // temp dir test file
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pubRaw), out.APIPath) || strings.Contains(string(pubRaw), out.SubPath) {
		t.Fatal("public.json must not contain secret base paths")
	}

	// Text mode prints api_path, sub_path, authority_url, and sub_url.
	dir2 := filepath.Join(t.TempDir(), "auth-keys-text")
	stdout.Reset()
	stderr.Reset()
	if code := dispatch([]string{"init-keys", "--dir", dir2, "--authority", "--authority-url", "https://198.51.100.5:8443"}, &stdout, &stderr); code != 0 {
		t.Fatalf("dispatch init-keys text failed (%d): %s", code, stderr.String())
	}
	txt := stdout.String()
	for _, want := range []string{"api_path=/", "sub_path=/", "authority_url=https://198.51.100.5:8443/", "sub_url=https://198.51.100.5:8443/"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("text output missing %q:\n%s", want, txt)
		}
	}

	// Node-only init-keys must not generate secret base paths.
	dir3 := filepath.Join(t.TempDir(), "node-keys")
	stdout.Reset()
	stderr.Reset()
	if code := dispatch([]string{"init-keys", "--dir", dir3, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("dispatch node init-keys failed (%d): %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "api_path") || strings.Contains(stdout.String(), "sub_path") {
		t.Fatalf("node-only init-keys emitted authority paths: %s", stdout.String())
	}
}
