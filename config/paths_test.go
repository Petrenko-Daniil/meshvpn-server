package config

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndValidateSecretBasePath(t *testing.T) {
	t.Parallel()
	p1, err := GenerateSecretBasePath(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateSecretBasePath: %v", err)
	}
	p2, err := GenerateSecretBasePath(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateSecretBasePath #2: %v", err)
	}
	if p1 == p2 {
		t.Fatalf("generated identical paths: %q", p1)
	}
	for _, p := range []string{p1, p2} {
		if len(p) != MinSecretBasePathLen || p[0] != '/' {
			t.Fatalf("generated path %q has len=%d, want %d starting with /", p, len(p), MinSecretBasePathLen)
		}
		if err := ValidateSecretBasePath(p); err != nil {
			t.Fatalf("generated path rejected: %v", err)
		}
	}

	valid := []string{
		"",
		"/EgijRRW-by_G5ho4L5LHkQ",
		"/a/b/EgijRRW-by_G5ho4L5LHkQ",
		"/0123456789._~-abcdefgh",
	}
	for _, p := range valid {
		if err := ValidateSecretBasePath(p); err != nil {
			t.Errorf("ValidateSecretBasePath(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []string{
		"EgijRRW-by_G5ho4L5LHkQ",
		"/too-short-secret",
		"/EgijRRW-by_G5ho4L5LHkQ/",
		"//EgijRRW-by_G5ho4L5LHkQ",
		"/./EgijRRW-by_G5ho4L5LHkQ",
		"/../EgijRRW-by_G5ho4L5LHkQ",
		"/EgijRRW-by_G5ho4L5LHkQ/.",
		"/EgijRRW-by_G5ho4L5LHkQ/..",
		"/%45gijRRW-by_G5ho4L5LHkQ",
		"/EgijRRW-by_G5ho4L5L HkQ",
		"/EgijRRW-by_G5ho4L5LHkQ?x=1",
		"/EgijRRW-by_G5ho4L5LHkQ#frag",
	}
	for _, p := range invalid {
		err := ValidateSecretBasePath(p)
		if err == nil {
			t.Errorf("ValidateSecretBasePath(%q) = nil, want error", p)
			continue
		}
		if strings.Contains(err.Error(), p) {
			t.Errorf("ValidateSecretBasePath error leaked path %q: %q", p, err.Error())
		}
	}
}

func TestConfigBasePathsAndSiteDirValidation(t *testing.T) {
	t.Parallel()
	const (
		apiA = "/EgijRRW-by_G5ho4L5LHkQ"
		apiB = "/sD_7Cq8zq6yUeMcrhtoCqQ"
		subA = "/d20tt69Cm5yw19K_nqWkBQ"
	)
	// Absolute on every platform; forward slashes keep the JSON literal valid on Windows.
	siteDir := filepath.ToSlash(t.TempDir())

	validCases := []struct {
		name string
		auth string
	}{
		{"omitted_legacy", `"listen_addr": "127.0.0.1:8443"`},
		{"secret_paths", `"listen_addr": "127.0.0.1:8443", "api_paths": ["` + apiA + `"], "sub_paths": ["` + subA + `"], "site_dir": "` + siteDir + `"`},
		{"rotation_two_paths", `"listen_addr": "127.0.0.1:8443", "api_paths": ["` + apiA + `", "` + apiB + `"], "sub_paths": ["` + subA + `", ""]`},
		{"both_root_migration", `"listen_addr": "127.0.0.1:8443", "api_paths": [""], "sub_paths": [""]`},
	}
	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			t.Parallel()
			raw := `{"roles":["authority"],"network_id":"` + testNetID + `","key_dir":"/tmp/k","authority":{` + tc.auth + `}}`
			if _, err := Parse([]byte(raw)); err != nil {
				t.Fatalf("Parse(%s): %v", tc.name, err)
			}
		})
	}

	invalidCases := []struct {
		name string
		auth string
		leak string
	}{
		{"empty_api_paths", `"listen_addr": "127.0.0.1:8443", "api_paths": []`, ""},
		{"empty_sub_paths", `"listen_addr": "127.0.0.1:8443", "sub_paths": []`, ""},
		{"short_api_path", `"listen_addr": "127.0.0.1:8443", "api_paths": ["/short-secret-value"]`, "/short-secret-value"},
		{"duplicate_api_path", `"listen_addr": "127.0.0.1:8443", "api_paths": ["` + apiA + `", "` + apiA + `"]`, apiA},
		{"duplicate_sub_path", `"listen_addr": "127.0.0.1:8443", "sub_paths": ["` + subA + `", "` + subA + `"]`, subA},
		{"api_equals_sub", `"listen_addr": "127.0.0.1:8443", "api_paths": ["` + apiA + `"], "sub_paths": ["` + apiA + `"]`, apiA},
		{"api_paths_only", `"listen_addr": "127.0.0.1:8443", "api_paths": ["` + apiA + `"]`, ""},
		{"sub_paths_only", `"listen_addr": "127.0.0.1:8443", "sub_paths": ["` + subA + `"]`, ""},
		{"relative_site_dir", `"listen_addr": "127.0.0.1:8443", "site_dir": "relative/site"`, ""},
		{"whitespace_site_dir", `"listen_addr": "127.0.0.1:8443", "site_dir": "   "`, ""},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			t.Parallel()
			raw := `{"roles":["authority"],"network_id":"` + testNetID + `","key_dir":"/tmp/k","authority":{` + tc.auth + `}}`
			_, err := Parse([]byte(raw))
			if err == nil {
				t.Fatalf("Parse(%s) = nil, want error", tc.name)
			}
			if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
				t.Fatalf("Parse(%s) error leaked secret path %q: %v", tc.name, tc.leak, err)
			}
		})
	}
}

func TestRedactURLAndSanitizeErrorAndPeer(t *testing.T) {
	t.Parallel()
	const baseSeg = "EgijRRW-by_G5ho4L5LHkQ"
	raw := "https://user:pass@198.51.100.10:8443/" + baseSeg + "/v1/bundle?x=1#f"
	if got := RedactURL(raw); got != "https://198.51.100.10:8443" {
		t.Fatalf("RedactURL = %q, want %q", got, "https://198.51.100.10:8443")
	}
	if got := RedactURL("not a url://bad"); got != "<redacted-url>" {
		t.Fatalf("RedactURL(invalid) = %q, want <redacted-url>", got)
	}

	sentinel := errors.New("boom")
	uerr := &url.Error{Op: "Post", URL: raw, Err: sentinel}
	joined := errors.Join(uerr, &url.Error{Op: "Get", URL: "https://auth.example.net/" + baseSeg, Err: errors.New("nope")})
	clean := SanitizeError(joined)
	if !errors.Is(clean, sentinel) {
		t.Fatal("SanitizeError broke errors.Is chain")
	}
	if strings.Contains(clean.Error(), baseSeg) {
		t.Fatalf("SanitizeError leaked path segment: %q", clean.Error())
	}
	if !strings.Contains(clean.Error(), "https://198.51.100.10:8443") || !strings.Contains(clean.Error(), "https://auth.example.net") {
		t.Fatalf("SanitizeError missing redacted host: %q", clean.Error())
	}

	peer := AuthorityPeer{NodeID: strings.Repeat("a", 64), URL: "https://198.51.100.10:8443/" + baseSeg}
	if strings.Contains(peer.String(), baseSeg) || strings.Contains(peer.GoString(), baseSeg) {
		t.Fatalf("AuthorityPeer leaked path segment in String/GoString")
	}
	lv := peer.LogValue()
	if lv.Kind() != slog.KindGroup || strings.Contains(lv.String(), baseSeg) {
		t.Fatalf("AuthorityPeer.LogValue leaked path segment: %v", lv)
	}
	badPeer := AuthorityPeer{NodeID: strings.Repeat("a", 64), URL: "http://198.51.100.10:8443/" + baseSeg}
	verr := badPeer.validate()
	if verr == nil || strings.Contains(verr.Error(), baseSeg) {
		t.Fatalf("AuthorityPeer.validate = %v, want non-nil redacted error", verr)
	}
}

func TestJoinAuthorityURLVectors(t *testing.T) {
	t.Parallel()
	vecPath := filepath.Join("..", "..", "spec", "vectors", "authority", "url.json")
	data, err := os.ReadFile(vecPath) //nolint:gosec // repo spec vector file
	if err != nil {
		t.Fatalf("read url vectors: %v", err)
	}
	var doc struct {
		Cases []struct {
			Name  string `json:"name"`
			Input struct {
				Kind     string `json:"kind"`
				Base     string `json:"base"`
				Endpoint string `json:"endpoint"`
			} `json:"input"`
			Expect struct {
				URL string `json:"url"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse url vectors: %v", err)
	}
	count := 0
	for _, tc := range doc.Cases {
		if tc.Input.Kind != "join" {
			continue
		}
		count++
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			got, err := JoinAuthorityURL(tc.Input.Base, tc.Input.Endpoint)
			if err != nil {
				t.Fatalf("JoinAuthorityURL(%q, %q): %v", tc.Input.Base, tc.Input.Endpoint, err)
			}
			if got != tc.Expect.URL {
				t.Fatalf("JoinAuthorityURL(%q, %q) = %q, want %q", tc.Input.Base, tc.Input.Endpoint, got, tc.Expect.URL)
			}
		})
	}
	if count == 0 {
		t.Fatal("no join vectors found in spec/vectors/authority/url.json")
	}
}
