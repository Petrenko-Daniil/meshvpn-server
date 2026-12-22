package keys

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

	if runtime.GOOS != "windows" {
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

	if runtime.GOOS != "windows" {
		// Insecure permission check on LoadKeys (Windows ACL rejection is tested in internal/privfile).
		if err := os.Chmod(filepath.Join(dir, fileSignKey), 0o644); err != nil { //nolint:gosec // intentionally testing insecure permission rejection
			t.Fatal(err)
		}
		if _, err := LoadKeys(dir); err == nil {
			t.Fatal("LoadKeys accepted 0644 private key")
		}
	}
}

func TestHy2CertHasServerNameSAN(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, err := InitKeys(dir, InitOptions{Rand: rand.Reader, Now: func() int64 { return 1_700_000_000_000 }})
	if err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	cert := readHy2Cert(t, dir)
	if !slices.Equal(cert.DNSNames, []string{Hy2ServerName}) {
		t.Fatalf("DNSNames = %v, want [%s]", cert.DNSNames, Hy2ServerName)
	}
	if err := cert.VerifyHostname(Hy2ServerName); err != nil {
		t.Fatalf("VerifyHostname(%s): %v", Hy2ServerName, err)
	}
	ks, err := LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	if !ks.Hy2CertHasSANs {
		t.Fatal("LoadKeys: certificate reported without SAN")
	}
	// Already has SANs: RenewHy2Cert is a no-op and reports the same pins.
	ri, err := RenewHy2Cert(dir, rand.Reader, time.Now(), false)
	if err != nil {
		t.Fatalf("RenewHy2Cert: %v", err)
	}
	if ri.Renewed || ri.Hy2CertSHA256 != info.Hy2CertSHA256 || ri.Hy2SPKISHA256 != info.Hy2SPKISHA256 {
		t.Fatalf("RenewHy2Cert on SAN cert = %+v, want unchanged %s", ri, info.Hy2CertSHA256)
	}
}

func TestRenewHy2CertLegacyCommonNameOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, err := InitKeys(dir, InitOptions{Rand: rand.Reader, Now: func() int64 { return 1_700_000_000_000 }})
	if err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	// Replace hy2.crt with a legacy CommonName-only certificate for the same key.
	keyRaw, err := os.ReadFile(filepath.Join(dir, fileHy2Key)) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(keyRaw)
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: Hy2ServerName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fileHy2Cert), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // test cert
		t.Fatal(err)
	}
	ks, err := LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	if ks.Hy2CertHasSANs {
		t.Fatal("LoadKeys: CommonName-only certificate reported with SAN")
	}

	ri, err := RenewHy2Cert(dir, rand.Reader, time.Now(), false)
	if err != nil {
		t.Fatalf("RenewHy2Cert: %v", err)
	}
	if !ri.Renewed {
		t.Fatal("RenewHy2Cert: Renewed = false for a CommonName-only cert")
	}
	if ri.Hy2SPKISHA256 != info.Hy2SPKISHA256 || ri.Hy2PublicKey != info.Hy2PublicKey {
		t.Fatalf("SPKI changed: %+v, want %s", ri, info.Hy2SPKISHA256)
	}
	cert := readHy2Cert(t, dir)
	if !slices.Contains(cert.DNSNames, Hy2ServerName) {
		t.Fatalf("renewed DNSNames = %v", cert.DNSNames)
	}
	leaf := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(leaf[:]) != ri.Hy2CertSHA256 {
		t.Fatalf("Hy2CertSHA256 = %s, want %x", ri.Hy2CertSHA256, leaf)
	}
	ks, err = LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys after renew: %v", err)
	}
	if !ks.Hy2CertHasSANs || hex.EncodeToString(ks.Hy2CertSHA256[:]) != ri.Hy2CertSHA256 {
		t.Fatalf("LoadKeys after renew: sans=%t cert=%x want %s", ks.Hy2CertHasSANs, ks.Hy2CertSHA256, ri.Hy2CertSHA256)
	}
	pubRaw, err := os.ReadFile(filepath.Join(dir, filePublicJSON)) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	var pub PublicInfo
	if err := json.Unmarshal(pubRaw, &pub); err != nil {
		t.Fatal(err)
	}
	if pub.Hy2CertSHA256 != ri.Hy2CertSHA256 || pub.NodeID != info.NodeID {
		t.Fatalf("public.json = %+v, want hy2_cert_sha256 %s", pub, ri.Hy2CertSHA256)
	}
}

func readHy2Cert(t *testing.T, dir string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, fileHy2Cert)) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		t.Fatal("hy2.crt: no PEM block")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
