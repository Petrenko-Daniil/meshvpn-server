package authority

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	realClock
	ms atomic.Int64
}

func newFakeClock(t time.Time) *fakeClock {
	c := &fakeClock{}
	c.ms.Store(t.UnixMilli())
	return c
}

func (c *fakeClock) Now() int64 { return c.ms.Load() }

func (c *fakeClock) Advance(d time.Duration) { c.ms.Add(d.Milliseconds()) }

type failRand struct {
	realRand
	fail atomic.Bool
}

func (r *failRand) Read(p []byte) (int, error) {
	if r.fail.Load() {
		return 0, errors.New("injected rng failure")
	}
	return rand.Read(p)
}

func writeTestCertPair(t *testing.T, certPath, keyPath string, serial int64, now time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "test-sub.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	// Ensure mtime strictly changes even on coarse filesystems.
	bump := now.Add(time.Duration(serial) * time.Second)
	if err := os.Chtimes(certPath, bump, bump); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyPath, bump, bump); err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}

func leafSerial(t *testing.T, c *tls.Certificate) *big.Int {
	t.Helper()
	parsed, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return parsed.SerialNumber
}

func dialTLSLeaf(t *testing.T, addr string) *x509.Certificate {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // test inspects self-signed leaf certificate
	})
	if err != nil {
		t.Fatalf("tls dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Fatal("server presented no peer certificates")
	}
	return state.PeerCertificates[0]
}

func dialTLSSerial(t *testing.T, addr string) *big.Int {
	t.Helper()
	return dialTLSLeaf(t, addr).SerialNumber
}

func TestFileCertReloaderHotReloadAndCorruptFallback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	base := time.Now().Truncate(time.Second)
	clk := newFakeClock(base)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	cert1PEM, _ := writeTestCertPair(t, certPath, keyPath, 1, base)
	r, err := newFileCertReloader(certPath, keyPath, clk, logger, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	got, err := r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 1 {
		t.Fatalf("initial cert serial = %v (err=%v), want 1", leafSerial(t, got), err)
	}

	// Replace with pair 2 before the check interval elapses: cached cert stays.
	_, key2PEM := writeTestCertPair(t, certPath, keyPath, 2, base)
	clk.Advance(4 * time.Second)
	got, err = r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 1 {
		t.Fatalf("before interval cert serial = %v (err=%v), want 1", leafSerial(t, got), err)
	}

	// Once the interval elapses, pair 2 is loaded.
	clk.Advance(time.Second)
	got, err = r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 2 {
		t.Fatalf("after interval cert serial = %v (err=%v), want 2", leafSerial(t, got), err)
	}

	// Corrupt cert file: keeps serving pair 2 and logs a warning.
	logBuf.Reset()
	if err := os.WriteFile(certPath, []byte("not-a-pem-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	bump := base.Add(10 * time.Second)
	_ = os.Chtimes(certPath, bump, bump)
	clk.Advance(5 * time.Second)
	got, err = r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 2 {
		t.Fatalf("after corrupt cert serial = %v (err=%v), want 2", leafSerial(t, got), err)
	}
	if !strings.Contains(logBuf.String(), "WARN") {
		t.Fatalf("expected warning log on corrupt cert, got %q", logBuf.String())
	}

	// Mismatched cert/key pair: keeps serving pair 2 and logs a warning.
	logBuf.Reset()
	if err := os.WriteFile(certPath, cert1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	bump = base.Add(20 * time.Second)
	_ = os.Chtimes(certPath, bump, bump)
	_ = os.Chtimes(keyPath, bump, bump)
	clk.Advance(5 * time.Second)
	got, err = r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 2 {
		t.Fatalf("after mismatched pair serial = %v (err=%v), want 2", leafSerial(t, got), err)
	}
	if !strings.Contains(logBuf.String(), "WARN") {
		t.Fatalf("expected warning log on mismatched pair, got %q", logBuf.String())
	}

	// Recovery with valid pair 3.
	writeTestCertPair(t, certPath, keyPath, 3, base)
	clk.Advance(5 * time.Second)
	got, err = r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 3 {
		t.Fatalf("after recovery cert serial = %v (err=%v), want 3", leafSerial(t, got), err)
	}
}

func TestEd25519CertReloaderAutoReissue(t *testing.T) {
	t.Parallel()
	signKey := makeKey(t, 42)
	wantPub := signKey.Public()
	base := time.Now().Truncate(time.Second)
	clk := newFakeClock(base)
	rng := &failRand{}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	r, err := newEd25519CertReloader(signKey, rng, clk, logger, defaultEd25519RenewBefore)
	if err != nil {
		t.Fatal(err)
	}

	c1, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := x509.ParseCertificate(c1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	// Before renewal window: cert is unchanged.
	untilRenew := p1.NotAfter.Add(-defaultEd25519RenewBefore).Sub(base)
	clk.Advance(untilRenew - time.Hour)
	c2, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if leafSerial(t, c2).Cmp(p1.SerialNumber) != 0 {
		t.Fatal("cert reissued before renewal window")
	}

	// Entering renewal window with transient RNG failure keeps previous cert.
	rng.fail.Store(true)
	clk.Advance(2 * time.Hour)
	cFail, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if leafSerial(t, cFail).Cmp(p1.SerialNumber) != 0 {
		t.Fatal("expected previous cert to be kept on reissue error")
	}
	if !strings.Contains(logBuf.String(), "WARN") {
		t.Fatalf("expected warning log on reissue failure, got %q", logBuf.String())
	}

	// Once RNG recovers, a fresh cert with the same Ed25519 identity is issued.
	rng.fail.Store(false)
	c3, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	p3, err := x509.ParseCertificate(c3.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if p3.SerialNumber.Cmp(p1.SerialNumber) == 0 {
		t.Fatal("cert was not reissued inside renewal window")
	}
	if !p3.NotAfter.After(p1.NotAfter) {
		t.Fatalf("reissued NotAfter %v is not after previous %v", p3.NotAfter, p1.NotAfter)
	}
	edPub, ok := p3.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(edPub, wantPub[:]) {
		t.Fatal("reissued cert public key does not match authority sign key")
	}
}

func TestServerTLSRotatesWithoutRestart(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	base := time.Now().Truncate(time.Second)
	clk := newFakeClock(base)

	writeTestCertPair(t, certPath, keyPath, 10, base)

	srv, err := NewServer(ServerConfig{
		NetworkID:           tn.netID,
		AuthorityID:         tn.auth1ID,
		SignKey:             tn.auth1Sign,
		IssuerKey:           tn.issuer1,
		ListenAddr:          "127.0.0.1:0",
		PublicSubListenAddr: "127.0.0.1:0",
		PublicTLSCertPath:   certPath,
		PublicTLSKeyPath:    keyPath,
		Clock:               clk,
		Rand:                realRand{},
		Secrets:             tn.secrets,
		LeaseInterval:       -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	srv.mu.Lock()
	pubAddr := srv.pubLn.Addr().String()
	srv.mu.Unlock()
	mainAddr := srv.Addr()

	// Initial handshakes see cert 10 on public sub and leaf E1 on primary.
	if got := dialTLSSerial(t, pubAddr).Int64(); got != 10 {
		t.Fatalf("initial public sub serial = %d, want 10", got)
	}
	leaf1 := dialTLSLeaf(t, mainAddr)

	// Hot-swap disk pair to serial 20 without restarting server.
	writeTestCertPair(t, certPath, keyPath, 20, base)
	clk.Advance(defaultTLSCertCheckInterval + time.Second)
	if got := dialTLSSerial(t, pubAddr).Int64(); got != 20 {
		t.Fatalf("reloaded public sub serial = %d, want 20", got)
	}

	// Corrupt disk cert: public sub keeps serving serial 20.
	if err := os.WriteFile(certPath, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	bump := base.Add(60 * time.Second)
	_ = os.Chtimes(certPath, bump, bump)
	clk.Advance(defaultTLSCertCheckInterval + time.Second)
	if got := dialTLSSerial(t, pubAddr).Int64(); got != 20 {
		t.Fatalf("corrupt fallback public sub serial = %d, want 20", got)
	}

	// Advance fake clock into Ed25519 renewal window: primary listener rotates leaf.
	untilRenew := leaf1.NotAfter.Add(-defaultEd25519RenewBefore).Sub(base)
	clk.Advance(untilRenew + time.Hour)
	leaf2 := dialTLSSerial(t, mainAddr)
	if leaf2.Cmp(leaf1.SerialNumber) == 0 {
		t.Fatal("primary listener did not reissue Ed25519 leaf cert after clock advance")
	}
}
