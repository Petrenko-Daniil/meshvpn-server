package main

import (
	"bytes"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/server/config"
)

func TestDispatchEdgeCases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{"no arguments print usage", nil, 2, "", "usage:"},
		{"help prints usage to stdout", []string{"help"}, 0, "usage:", ""},
		{"-h prints usage to stdout", []string{"-h"}, 0, "usage:", ""},
		{"unknown command", []string{"frobnicate"}, 2, "", "usage:"},
		{"version", []string{"--version"}, 0, "meshd ", ""},
		{"init-keys without dir", []string{"init-keys"}, 1, "", "need --dir DIR"},
		{"init-keys with positional argument", []string{"init-keys", "--dir", "x", "extra"}, 1, "", "need --dir DIR"},
		{"init-keys unknown flag", []string{"init-keys", "--bogus"}, 1, "", "flag provided but not defined"},
		{"renew-hy2-cert without dir", []string{"renew-hy2-cert"}, 1, "", "need --dir DIR"},
		{"renew-hy2-cert on missing dir", []string{"renew-hy2-cert", "--dir", filepath.Join(t.TempDir(), "absent")}, 1, "", "meshd renew-hy2-cert:"},
		{"run without config", []string{"run"}, 1, "", "need --config FILE"},
		{"run with missing config file", []string{"run", "--config", filepath.Join(t.TempDir(), "absent.json")}, 1, "", "meshd run:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := dispatch(tc.args, &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr %q)", code, tc.wantCode, stderr.String())
			}
			if tc.wantOut != "" && !strings.Contains(stdout.String(), tc.wantOut) {
				t.Fatalf("stdout = %q, want it to contain %q", stdout.String(), tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want it to contain %q", stderr.String(), tc.wantErr)
			}
		})
	}
}

func TestDispatchInitKeysRefusesOverwriteWithoutForce(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "keys")
	var stdout, stderr bytes.Buffer
	if code := dispatch([]string{"init-keys", "--dir", dir}, &stdout, &stderr); code != 0 {
		t.Fatalf("first init-keys exit = %d, stderr %q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := dispatch([]string{"init-keys", "--dir", dir}, &stdout, &stderr); code != 1 {
		t.Fatalf("second init-keys exit = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "already exists") {
		t.Fatalf("stderr = %q, want it to say keys already exist", stderr.String())
	}
}

func TestProbeSinkTargetValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		cfg  config.ProbeSinkConfig
		want netip.AddrPort
	}{
		{"disabled ignores listen address", config.ProbeSinkConfig{Enabled: false, ListenAddr: "127.0.0.1:9000"}, netip.AddrPort{}},
		{"ipv4 loopback accepted", config.ProbeSinkConfig{Enabled: true, ListenAddr: "127.0.0.1:9000"}, netip.MustParseAddrPort("127.0.0.1:9000")},
		{"ipv6 loopback accepted", config.ProbeSinkConfig{Enabled: true, ListenAddr: "[::1]:9000"}, netip.MustParseAddrPort("[::1]:9000")},
		{"wildcard address rejected", config.ProbeSinkConfig{Enabled: true, ListenAddr: "0.0.0.0:9000"}, netip.AddrPort{}},
		{"public address rejected", config.ProbeSinkConfig{Enabled: true, ListenAddr: "198.51.100.7:9000"}, netip.AddrPort{}},
		{"port zero rejected", config.ProbeSinkConfig{Enabled: true, ListenAddr: "127.0.0.1:0"}, netip.AddrPort{}},
		{"hostname rejected", config.ProbeSinkConfig{Enabled: true, ListenAddr: "localhost:9000"}, netip.AddrPort{}},
		{"empty address rejected", config.ProbeSinkConfig{Enabled: true}, netip.AddrPort{}},
		{"garbage rejected", config.ProbeSinkConfig{Enabled: true, ListenAddr: "not an address"}, netip.AddrPort{}},
	}
	for _, tc := range cases {
		if got := probeSinkTarget(tc.cfg); got != tc.want {
			t.Errorf("%s: probeSinkTarget = %v, want %v", tc.name, got, tc.want)
		}
	}
}
