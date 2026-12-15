package keys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	for name, val := range map[string]string{
		"node_id":         info.NodeID,
		"sign_key":        info.SignKey,
		"box_key":         info.BoxKey,
		"issuer_key_id":   info.IssuerKeyID,
		"issuer_key":      info.IssuerKey,
		"reality_public":  info.RealityPublic,
		"awg_public":      info.AWGPublic,
		"overlay_public":  info.OverlayPublic,
		"hy2_cert_sha256": info.Hy2CertSHA256,
		"hy2_spki_sha256": info.Hy2SPKISHA256,
	} {
		b, err := hex.DecodeString(val)
		if err != nil || len(b) != 32 {
			t.Fatalf("field %s = %q (err=%v, len=%d), want 64-char hex (32 bytes)", name, val, err, len(b))
		}
	}
	spkiBytes, err := hex.DecodeString(info.Hy2PublicKey)
	if err != nil || len(spkiBytes) == 0 || len(spkiBytes) > 256 {
		t.Fatalf("hy2_public_key invalid hex/len: err=%v len=%d", err, len(spkiBytes))
	}
	spkiSum := sha256.Sum256(spkiBytes)
	if hex.EncodeToString(spkiSum[:]) != info.Hy2SPKISHA256 {
		t.Fatalf("hy2_spki_sha256 = %s, want %x", info.Hy2SPKISHA256, spkiSum)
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
	if ks.RealityPub != info.RealityPublic || ks.AWGPub != info.AWGPublic || ks.OverlayPub != info.OverlayPublic {
		t.Fatalf("LoadKeys pub mismatch vs InitKeys: got (%s,%s,%s), want (%s,%s,%s)",
			ks.RealityPub, ks.AWGPub, ks.OverlayPub, info.RealityPublic, info.AWGPublic, info.OverlayPublic)
	}
	if hex.EncodeToString(ks.Hy2SPKISHA256[:]) != info.Hy2SPKISHA256 {
		t.Fatalf("LoadKeys Hy2SPKISHA256 = %x, want %s", ks.Hy2SPKISHA256, info.Hy2SPKISHA256)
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
