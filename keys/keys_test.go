package keys

import (
	"bytes"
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
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func assertNeutralCertName(t *testing.T, name string) {
	t.Helper()
	if name == "" {
		t.Fatal("certificate name is empty")
	}
	lower := strings.ToLower(name)
	for _, forbidden := range []string{"meshvpn", "meshbox", "meshd", "hy2", "hysteria", "vpn"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("certificate name %q contains forbidden token %q", name, forbidden)
		}
	}
}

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
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	now := func() int64 { return 1_700_000_000_000 }
	info, err := InitKeys(dir1, InitOptions{Rand: rand.Reader, Now: now})
	if err != nil {
		t.Fatalf("InitKeys(dir1): %v", err)
	}
	if _, err := InitKeys(dir2, InitOptions{Rand: rand.Reader, Now: now}); err != nil {
		t.Fatalf("InitKeys(dir2): %v", err)
	}
	cert1 := readHy2Cert(t, dir1)
	cert2 := readHy2Cert(t, dir2)
	if len(cert1.DNSNames) != 1 || cert1.Subject.CommonName != cert1.DNSNames[0] {
		t.Fatalf("cert1 CN=%q DNSNames=%v, want single matching DNS SAN", cert1.Subject.CommonName, cert1.DNSNames)
	}
	if len(cert2.DNSNames) != 1 || cert2.Subject.CommonName != cert2.DNSNames[0] {
		t.Fatalf("cert2 CN=%q DNSNames=%v, want single matching DNS SAN", cert2.Subject.CommonName, cert2.DNSNames)
	}
	assertNeutralCertName(t, cert1.DNSNames[0])
	assertNeutralCertName(t, cert2.DNSNames[0])
	if cert1.DNSNames[0] == cert2.DNSNames[0] {
		t.Fatalf("two installs generated identical Hy2 cert DNS name %q", cert1.DNSNames[0])
	}
	if err := cert1.VerifyHostname(cert1.DNSNames[0]); err != nil {
		t.Fatalf("VerifyHostname(%s): %v", cert1.DNSNames[0], err)
	}
	assertNeutralCertName(t, Hy2ServerName)

	ks, err := LoadKeys(dir1)
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	if !ks.Hy2CertHasSANs {
		t.Fatal("LoadKeys: certificate reported without SAN")
	}
	if ks.Hy2CertLegacyName {
		t.Fatal("LoadKeys: fresh certificate reported with legacy project name")
	}
	// Already has neutral SANs: RenewHy2Cert is a no-op and reports the same pins.
	ri, err := RenewHy2Cert(dir1, rand.Reader, time.Now(), false)
	if err != nil {
		t.Fatalf("RenewHy2Cert: %v", err)
	}
	if ri.Renewed || ri.Hy2CertSHA256 != info.Hy2CertSHA256 || ri.Hy2SPKISHA256 != info.Hy2SPKISHA256 {
		t.Fatalf("RenewHy2Cert on SAN cert = %+v, want unchanged %s", ri, info.Hy2CertSHA256)
	}
	// Force renewal keeps key/SPKI pins while issuing a fresh neutral name.
	fi, err := RenewHy2Cert(dir1, rand.Reader, time.Now(), true)
	if err != nil {
		t.Fatalf("RenewHy2Cert(force): %v", err)
	}
	if !fi.Renewed {
		t.Fatal("RenewHy2Cert(force): Renewed = false")
	}
	if fi.Hy2SPKISHA256 != info.Hy2SPKISHA256 || fi.Hy2PublicKey != info.Hy2PublicKey {
		t.Fatalf("force renew changed SPKI: %+v, want %s", fi, info.Hy2SPKISHA256)
	}
	renewed := readHy2Cert(t, dir1)
	if len(renewed.DNSNames) != 1 || renewed.Subject.CommonName != renewed.DNSNames[0] {
		t.Fatalf("renewed CN=%q DNSNames=%v, want single matching DNS SAN", renewed.Subject.CommonName, renewed.DNSNames)
	}
	assertNeutralCertName(t, renewed.DNSNames[0])
	if renewed.DNSNames[0] == cert1.DNSNames[0] {
		t.Fatalf("force renew reused DNS name %q", renewed.DNSNames[0])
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
		Subject:      pkix.Name{CommonName: "meshvpn-hy2"},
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
	if len(cert.DNSNames) != 1 || cert.Subject.CommonName != cert.DNSNames[0] {
		t.Fatalf("renewed CN=%q DNSNames=%v, want single matching DNS SAN", cert.Subject.CommonName, cert.DNSNames)
	}
	assertNeutralCertName(t, cert.DNSNames[0])
	leaf := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(leaf[:]) != ri.Hy2CertSHA256 {
		t.Fatalf("Hy2CertSHA256 = %s, want %x", ri.Hy2CertSHA256, leaf)
	}
	ks, err = LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys after renew: %v", err)
	}
	if !ks.Hy2CertHasSANs || ks.Hy2CertLegacyName || hex.EncodeToString(ks.Hy2CertSHA256[:]) != ri.Hy2CertSHA256 {
		t.Fatalf("LoadKeys after renew: sans=%t legacy=%t cert=%x want %s", ks.Hy2CertHasSANs, ks.Hy2CertLegacyName, ks.Hy2CertSHA256, ri.Hy2CertSHA256)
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

func TestRenewHy2CertLegacyProjectName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, err := InitKeys(dir, InitOptions{Rand: rand.Reader, Now: func() int64 { return 1_700_000_000_000 }})
	if err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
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
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "meshvpn-hy2"},
		DNSNames:     []string{"meshvpn-hy2"},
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
	if !ks.Hy2CertHasSANs || !ks.Hy2CertLegacyName {
		t.Fatalf("LoadKeys: sans=%t legacy=%t, want true/true", ks.Hy2CertHasSANs, ks.Hy2CertLegacyName)
	}
	ri, err := RenewHy2Cert(dir, rand.Reader, time.Now(), false)
	if err != nil {
		t.Fatalf("RenewHy2Cert: %v", err)
	}
	if !ri.Renewed {
		t.Fatal("RenewHy2Cert: Renewed = false for a legacy meshvpn-hy2 cert")
	}
	if ri.Hy2SPKISHA256 != info.Hy2SPKISHA256 || ri.Hy2PublicKey != info.Hy2PublicKey {
		t.Fatalf("SPKI changed: %+v, want %s", ri, info.Hy2SPKISHA256)
	}
	cert := readHy2Cert(t, dir)
	if len(cert.DNSNames) != 1 || cert.Subject.CommonName != cert.DNSNames[0] {
		t.Fatalf("renewed CN=%q DNSNames=%v, want single matching DNS SAN", cert.Subject.CommonName, cert.DNSNames)
	}
	assertNeutralCertName(t, cert.DNSNames[0])
	ks, err = LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys after renew: %v", err)
	}
	if !ks.Hy2CertHasSANs || ks.Hy2CertLegacyName || hex.EncodeToString(ks.Hy2CertSHA256[:]) != ri.Hy2CertSHA256 {
		t.Fatalf("LoadKeys after renew: sans=%t legacy=%t cert=%x want %s", ks.Hy2CertHasSANs, ks.Hy2CertLegacyName, ks.Hy2CertSHA256, ri.Hy2CertSHA256)
	}
}

func TestEd25519LeafCertNeutralPerInstallName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := InitKeys(dir, InitOptions{Rand: rand.Reader, Now: func() int64 { return 1_700_000_000_000 }}); err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	ks, err := LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	defer ks.Close()
	now := time.Unix(1_700_000_000, 0)
	c1, err := Ed25519LeafCert(ks.SignKey, rand.Reader, now)
	if err != nil {
		t.Fatalf("Ed25519LeafCert(1): %v", err)
	}
	c2, err := Ed25519LeafCert(ks.SignKey, rand.Reader, now)
	if err != nil {
		t.Fatalf("Ed25519LeafCert(2): %v", err)
	}
	x1, err := x509.ParseCertificate(c1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	x2, err := x509.ParseCertificate(c2.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	assertNeutralCertName(t, x1.Subject.CommonName)
	assertNeutralCertName(t, x2.Subject.CommonName)
	if x1.Subject.CommonName == x2.Subject.CommonName {
		t.Fatalf("Ed25519LeafCert reused CN %q", x1.Subject.CommonName)
	}
	if !slices.Equal(x1.RawSubjectPublicKeyInfo, x2.RawSubjectPublicKeyInfo) {
		t.Fatal("Ed25519LeafCert SPKI changed between issuances")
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

type deterministicRand struct {
	state uint64
}

func (d *deterministicRand) Read(p []byte) (int, error) {
	for i := range p {
		// SplitMix64 step for reproducible pseudo-random bytes.
		d.state += 0x9e3779b97f4a7c15
		z := d.state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		p[i] = byte((z ^ (z >> 31)) & 0xff) //nolint:gosec // masked to byte
	}
	return len(p), nil
}

var validDNSNameRE = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:-[a-z0-9]+)*)*$`)

func TestGeneratedCertsVaryShapeAndDropECDSAKeyEncipherment(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0).UTC()
	nowFn := func() int64 { return now.UnixMilli() }

	const samples = 48
	hy2Names := make(map[string]struct{}, samples)
	hy2Suffixes := make(map[string]struct{})
	hy2Backdates := make(map[time.Duration]struct{}, samples)
	hy2Lives := make(map[time.Duration]struct{}, samples)
	hasDot, noDot := false, false
	sawHy2DigitName := false

	for i := range samples {
		dir := t.TempDir()
		rng := &deterministicRand{state: uint64(i + 1)}
		if _, err := InitKeys(dir, InitOptions{Rand: rng, Now: nowFn}); err != nil {
			t.Fatalf("InitKeys(%d): %v", i, err)
		}
		cert := readHy2Cert(t, dir)
		if len(cert.DNSNames) != 1 || cert.Subject.CommonName != cert.DNSNames[0] {
			t.Fatalf("sample %d: CN=%q DNSNames=%v, want single matching DNS SAN", i, cert.Subject.CommonName, cert.DNSNames)
		}
		name := cert.DNSNames[0]
		assertNeutralCertName(t, name)
		if !validDNSNameRE.MatchString(name) || len(name) > 253 {
			t.Fatalf("sample %d: invalid DNS name %q", i, name)
		}
		if err := cert.VerifyHostname(name); err != nil {
			t.Fatalf("sample %d: VerifyHostname(%q): %v", i, name, err)
		}
		hy2Names[name] = struct{}{}
		if dot := strings.IndexByte(name, '.'); dot >= 0 {
			hasDot = true
			hy2Suffixes[name[strings.LastIndexByte(name, '.'):]] = struct{}{}
		} else {
			noDot = true
		}
		if strings.ContainsAny(name, "0123456789") && strings.Contains(name, "-") {
			sawHy2DigitName = true
		}

		backdate := now.Sub(cert.NotBefore)
		life := cert.NotAfter.Sub(now)
		if backdate < minCertBackdate || backdate > maxCertBackdate {
			t.Fatalf("sample %d: hy2 backdate %v out of [%v, %v]", i, backdate, minCertBackdate, maxCertBackdate)
		}
		if life < minHy2CertLife || life > maxHy2CertLife {
			t.Fatalf("sample %d: hy2 lifetime %v out of [%v, %v]", i, life, minHy2CertLife, maxHy2CertLife)
		}
		hy2Backdates[backdate] = struct{}{}
		hy2Lives[life] = struct{}{}

		if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			t.Fatalf("sample %d: hy2 missing KeyUsageDigitalSignature", i)
		}
		if cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
			t.Fatalf("sample %d: hy2 ECDSA cert unexpectedly sets KeyUsageKeyEncipherment", i)
		}
		if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			t.Fatalf("sample %d: hy2 ExtKeyUsage = %v, want [ServerAuth]", i, cert.ExtKeyUsage)
		}
	}

	if len(hy2Names) != samples {
		t.Fatalf("got %d distinct hy2 names across %d samples", len(hy2Names), samples)
	}
	if !hasDot || !noDot || len(hy2Suffixes) < 3 || !sawHy2DigitName {
		t.Fatalf("insufficient name shape variety: hasDot=%t noDot=%t suffixes=%v sawHy2DigitName=%t",
			hasDot, noDot, hy2Suffixes, sawHy2DigitName)
	}
	if len(hy2Backdates) < samples/2 || len(hy2Lives) < samples/2 {
		t.Fatalf("insufficient validity variation: backdates=%d lives=%d", len(hy2Backdates), len(hy2Lives))
	}

	// Verify Ed25519 leaf certificates also vary names and validity bounds and keep mTLS EKUs.
	dir := t.TempDir()
	if _, err := InitKeys(dir, InitOptions{Rand: &deterministicRand{state: 999}, Now: nowFn}); err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	ks, err := LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	defer ks.Close()

	edNames := make(map[string]struct{}, samples)
	edBackdates := make(map[time.Duration]struct{}, samples)
	edLives := make(map[time.Duration]struct{}, samples)
	for i := range samples {
		tc, err := Ed25519LeafCert(ks.SignKey, &deterministicRand{state: uint64(1000 + i)}, now)
		if err != nil {
			t.Fatalf("Ed25519LeafCert(%d): %v", i, err)
		}
		xc, err := x509.ParseCertificate(tc.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		assertNeutralCertName(t, xc.Subject.CommonName)
		if !validDNSNameRE.MatchString(xc.Subject.CommonName) {
			t.Fatalf("sample %d: invalid Ed25519 CN %q", i, xc.Subject.CommonName)
		}
		backdate := now.Sub(xc.NotBefore)
		life := xc.NotAfter.Sub(now)
		if backdate < minCertBackdate || backdate > maxCertBackdate {
			t.Fatalf("sample %d: ed25519 backdate %v out of [%v, %v]", i, backdate, minCertBackdate, maxCertBackdate)
		}
		if life < minEd25519LeafLife || life > maxEd25519LeafLife {
			t.Fatalf("sample %d: ed25519 lifetime %v out of [%v, %v]", i, life, minEd25519LeafLife, maxEd25519LeafLife)
		}
		if xc.KeyUsage != x509.KeyUsageDigitalSignature {
			t.Fatalf("sample %d: ed25519 KeyUsage = %v, want DigitalSignature only", i, xc.KeyUsage)
		}
		if !slices.Equal(xc.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) {
			t.Fatalf("sample %d: ed25519 ExtKeyUsage = %v, want [ServerAuth ClientAuth]", i, xc.ExtKeyUsage)
		}
		edNames[xc.Subject.CommonName] = struct{}{}
		edBackdates[backdate] = struct{}{}
		edLives[life] = struct{}{}
	}
	if len(edNames) != samples || len(edBackdates) < samples/2 || len(edLives) < samples/2 {
		t.Fatalf("insufficient ed25519 variety: names=%d backdates=%d lives=%d", len(edNames), len(edBackdates), len(edLives))
	}
}

func TestCertGenerationDeterministicWithInjectedRandAndTime(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0).UTC()
	nowFn := func() int64 { return now.UnixMilli() }

	// Helpers must be completely deterministic for injected Rand and Now.
	name1, err := randomNeutralServerName(&deterministicRand{state: 42})
	if err != nil {
		t.Fatalf("randomNeutralServerName(1): %v", err)
	}
	name2, err := randomNeutralServerName(&deterministicRand{state: 42})
	if err != nil {
		t.Fatalf("randomNeutralServerName(2): %v", err)
	}
	if name1 != name2 {
		t.Fatalf("randomNeutralServerName differed with identical Rand: %q vs %q", name1, name2)
	}
	nb1, na1, err := randomCertValidity(&deterministicRand{state: 42}, now, minHy2CertLife, maxHy2CertLife)
	if err != nil {
		t.Fatalf("randomCertValidity(1): %v", err)
	}
	nb2, na2, err := randomCertValidity(&deterministicRand{state: 42}, now, minHy2CertLife, maxHy2CertLife)
	if err != nil {
		t.Fatalf("randomCertValidity(2): %v", err)
	}
	if !nb1.Equal(nb2) || !na1.Equal(na2) {
		t.Fatalf("randomCertValidity differed with identical Rand/Now: (%v,%v) vs (%v,%v)", nb1, na1, nb2, na2)
	}

	// Note: stdlib crypto/ecdsa.GenerateKey calls randutil.MaybeReadByte internally,
	// so InitKeys is not asserted byte-identical across runs; Ed25519LeafCert is.
	dir := t.TempDir()
	if _, err := InitKeys(dir, InitOptions{Rand: &deterministicRand{state: 42}, Now: nowFn}); err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	ks, err := LoadKeys(dir)
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	defer ks.Close()
	c1, err := Ed25519LeafCert(ks.SignKey, &deterministicRand{state: 77}, now)
	if err != nil {
		t.Fatalf("Ed25519LeafCert(1): %v", err)
	}
	c2, err := Ed25519LeafCert(ks.SignKey, &deterministicRand{state: 77}, now)
	if err != nil {
		t.Fatalf("Ed25519LeafCert(2): %v", err)
	}
	if !bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Fatal("Ed25519LeafCert DER differed with identical Rand/Now")
	}
}

func TestRenewHy2CertKeepsExistingNeutralInternalCert(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, err := InitKeys(dir, InitOptions{Rand: rand.Reader, Now: func() int64 { return 1_700_000_000_000 }})
	if err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	keyRaw, err := os.ReadFile(filepath.Join(dir, fileHy2Key)) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(keyRaw)
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an existing install generated before these shape changes:
	// 16-hex .internal CN/SAN and KeyUsageKeyEncipherment.
	const legacyName = "abcdef0123456789.internal"
	now := time.Unix(1_700_000_000, 0).UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: legacyName},
		DNSNames:     []string{legacyName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fileHy2Cert), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // test cert
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(der)
	ri, err := RenewHy2Cert(dir, rand.Reader, now, false)
	if err != nil {
		t.Fatalf("RenewHy2Cert: %v", err)
	}
	if ri.Renewed {
		t.Fatal("RenewHy2Cert renewed existing non-legacy SAN certificate without --force")
	}
	if ri.Hy2CertSHA256 != hex.EncodeToString(wantSHA[:]) {
		t.Fatalf("Hy2CertSHA256 = %s, want %x", ri.Hy2CertSHA256, wantSHA)
	}
	if ri.Hy2SPKISHA256 != info.Hy2SPKISHA256 {
		t.Fatalf("Hy2SPKISHA256 = %s, want %s", ri.Hy2SPKISHA256, info.Hy2SPKISHA256)
	}
}
