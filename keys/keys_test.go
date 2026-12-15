package keys

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInitAndLoadKeysPermissions(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "node-keys")
	info, err := InitKeys(dir, InitOptions{
		WithAuthority: true,
		Rand:          rand.Reader,
		Now:           func() int64 { return 1_700_000_000_000 },
	})
	if err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	if len(info.NodeID) != 64 || len(info.SignKey) != 64 || len(info.IssuerKey) != 64 {
		t.Fatalf("unexpected public info lengths: %+v", info)
	}

	// Refuses overwrite without Force.
	if _, err := InitKeys(dir, InitOptions{Rand: rand.Reader}); err == nil {
		t.Fatal("InitKeys without Force succeeded on existing dir")
	}

	// Verify all secret files have 0600 permissions.
	for _, name := range []string{fileSignKey, fileBoxKey, fileIssuerKey, fileRealityKey, fileAWGKey, fileOverlayKey, fileHy2Key} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("Stat(%s): %v", name, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %04o, want 0600", name, st.Mode().Perm())
		}
	}

	ks, err := LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	defer ks.Close()
	if ks.IssuerKey == nil {
		t.Fatal("expected IssuerKey to be loaded")
	}
	if _, err := ks.ResolvePrivateKey("reality/0"); err != nil {
		t.Fatalf("ResolvePrivateKey(reality/0): %v", err)
	}
	if _, _, err := ks.ResolveTLSCert("hy2/tls"); err != nil {
		t.Fatalf("ResolveTLSCert(hy2/tls): %v", err)
	}

	cert, err := Ed25519LeafCert(ks.SignKey, rand.Reader, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatalf("Ed25519LeafCert: %v", err)
	}
	if len(cert.Certificate) != 1 || cert.PrivateKey == nil {
		t.Fatalf("expected 1 leaf cert with key, got %d", len(cert.Certificate))
	}

	// Insecure permission check on LoadKeys.
	if err := os.Chmod(filepath.Join(dir, fileSignKey), 0o644); err != nil { //nolint:gosec // intentionally testing insecure permission rejection
		t.Fatal(err)
	}
	if _, err := LoadKeys(dir); err == nil {
		t.Fatal("LoadKeys accepted 0644 private key")
	}
}
