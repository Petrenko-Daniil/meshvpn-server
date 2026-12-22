package config

import (
	"strings"
	"testing"
)

func TestNodeLocalSocksPasswordLength(t *testing.T) {
	short := NodeConfig{LocalSocksPassword: "short"}
	if err := short.validate(); err == nil || !strings.Contains(err.Error(), "local_socks_password") {
		t.Fatalf("short password: err = %v, want local_socks_password error", err)
	}
	// An empty password is the default and must not trip the length check.
	none := NodeConfig{}
	if err := none.validate(); err == nil || strings.Contains(err.Error(), "local_socks_password") {
		t.Fatalf("empty password: err = %v, want authorities error only", err)
	}
}
