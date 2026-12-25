package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestContractDurationJSONForms(t *testing.T) {
	t.Parallel()
	var d Duration
	if err := json.Unmarshal([]byte(`"1m30s"`), &d); err != nil || d.Duration() != 90*time.Second {
		t.Fatalf("string form: got %v, %v", d.Duration(), err)
	}
	if err := json.Unmarshal([]byte(`""`), &d); err != nil || d.Duration() != 0 {
		t.Fatalf("empty string must be zero: got %v, %v", d.Duration(), err)
	}
	if err := json.Unmarshal([]byte(`1500`), &d); err != nil || d.Duration() != 1500*time.Millisecond {
		t.Fatalf("integer form is milliseconds: got %v, %v", d.Duration(), err)
	}
	if err := json.Unmarshal([]byte(`"ten seconds"`), &d); err == nil {
		t.Fatal("invalid duration string accepted")
	}
	if err := json.Unmarshal([]byte(`true`), &d); err == nil {
		t.Fatal("boolean accepted as duration")
	}
	if err := d.UnmarshalJSON(nil); err == nil {
		t.Fatal("empty input accepted")
	}

	out, err := json.Marshal(Duration(10 * time.Second))
	if err != nil || string(out) != `"10s"` {
		t.Fatalf("marshal = %s, %v; want \"10s\"", out, err)
	}
	// Round trip: the string written by MarshalJSON must parse back to the same value.
	var back Duration
	if err := json.Unmarshal(out, &back); err != nil || back != Duration(10*time.Second) {
		t.Fatalf("round trip = %v, %v", back.Duration(), err)
	}
}

func TestContractLoadReadsFileAndAppliesDefaults(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "meshd.json")
	if err := os.WriteFile(path, []byte(validDualConfigJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("LogLevel default = %q, want info", cfg.LogLevel)
	}
	if !cfg.HasRole(RoleNode) {
		t.Fatalf("roles lost on Load: %v", cfg.Roles)
	}
}

func TestContractLoadErrors(t *testing.T) {
	t.Parallel()
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil || !strings.Contains(err.Error(), "read") {
		t.Fatalf("missing file: err = %v", err)
	}
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"roles": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "parse json") {
		t.Fatalf("truncated JSON: err = %v", err)
	}
}

func TestContractParseRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	raw := strings.Replace(validDualConfigJSON(), `"roles"`, `"rolez"`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Fatal("unknown top-level field accepted; typos would silently disable a role")
	}
}

func TestContractApplyDefaultsJitterFollowsShortInterval(t *testing.T) {
	t.Parallel()
	c := &Config{Node: &NodeConfig{PollInterval: Duration(2 * time.Second)}}
	c.ApplyDefaults()
	if c.Node.PollJitter.Duration() != time.Second {
		t.Fatalf("jitter for 2s poll = %v, want 1s (half the interval)", c.Node.PollJitter.Duration())
	}
	if c.Node.LogLevel != "fatal" {
		t.Fatalf("node log level default = %q, want fatal", c.Node.LogLevel)
	}

	explicit := &Config{Node: &NodeConfig{PollInterval: Duration(2 * time.Second), PollJitter: Duration(time.Millisecond)}}
	explicit.ApplyDefaults()
	if explicit.Node.PollJitter.Duration() != time.Millisecond {
		t.Fatalf("explicit jitter overwritten: %v", explicit.Node.PollJitter.Duration())
	}
}

func TestContractNetworkIDHash(t *testing.T) {
	t.Parallel()
	c := &Config{NetworkID: testNetID}
	h, err := c.NetworkIDHash()
	if err != nil {
		t.Fatalf("valid id: %v", err)
	}
	if h[0] != 0xaa || h[31] != 0xaa {
		t.Fatalf("hash bytes = %x", h[:])
	}
	for _, bad := range []string{"", "zz", strings.Repeat("a", 62)} {
		if _, err := (&Config{NetworkID: bad}).NetworkIDHash(); err == nil {
			t.Fatalf("NetworkIDHash(%q) accepted", bad)
		}
	}
}

func TestContractResolveNetworkIDPendingAndErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if _, _, err := ResolveNetworkID(&Config{}); err == nil {
		t.Fatal("neither network_id nor network_id_file: want error")
	}
	if _, _, err := ResolveNetworkID(&Config{NetworkIDFile: "   "}); err == nil {
		t.Fatal("blank network_id_file: want error")
	}

	// Missing file means bootstrap is still pending, not an error.
	h, ok, err := ResolveNetworkID(&Config{NetworkIDFile: filepath.Join(dir, "absent")})
	if err != nil || ok || h != ([32]byte{}) {
		t.Fatalf("absent file: h=%x ok=%v err=%v; want pending", h[:4], ok, err)
	}

	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := ResolveNetworkID(&Config{NetworkIDFile: empty}); err != nil || ok {
		t.Fatalf("blank file: ok=%v err=%v; want pending", ok, err)
	}

	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveNetworkID(&Config{NetworkIDFile: bad}); err == nil {
		t.Fatal("malformed id file accepted")
	}

	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte(testNetID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, ok, err = ResolveNetworkID(&Config{NetworkIDFile: good})
	if err != nil || !ok || h[0] != 0xaa {
		t.Fatalf("valid file: h=%x ok=%v err=%v", h[:4], ok, err)
	}

	// An explicit network_id wins over the file, even if the file is absent.
	h, ok, err = ResolveNetworkID(&Config{NetworkID: testNetID, NetworkIDFile: filepath.Join(dir, "absent")})
	if err != nil || !ok || h[0] != 0xaa {
		t.Fatalf("explicit id: h=%x ok=%v err=%v", h[:4], ok, err)
	}
}

func TestContractExtOptionsParsesAndTolerates(t *testing.T) {
	t.Parallel()
	n := &NodeConfig{ExtBind4: "192.0.2.10", ExtBind6: "2001:db8::10", ExtProbeTarget: "198.51.100.9:443"}
	b4, b6, probe := n.ExtOptions()
	if b4.String() != "192.0.2.10" || b6.String() != "2001:db8::10" || probe.String() != "198.51.100.9:443" {
		t.Fatalf("ExtOptions = %v %v %v", b4, b6, probe)
	}

	// Unset or malformed values yield zero values instead of panicking.
	zero := &NodeConfig{ExtBind4: "not-an-ip", ExtProbeTarget: "no-port"}
	b4, b6, probe = zero.ExtOptions()
	if b4.IsValid() || b6.IsValid() || probe.IsValid() {
		t.Fatalf("malformed options not zeroed: %v %v %v", b4, b6, probe)
	}
}
