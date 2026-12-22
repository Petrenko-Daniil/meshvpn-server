package authority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/sync"
)

func createTestCA(t *testing.T, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "meshvpn-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return caCert, priv, pool
}

func issueCASignedPair(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, now time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "sub.example"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func atomicWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	for range 20 {
		err = os.Rename(tmp, path)
		if err == nil || runtime.GOOS != "windows" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestHotTLSReloadWhileClientsPollConcurrently(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	st := loadStore(t, tn, true)
	base := time.Now().Truncate(time.Second)
	clk := newFakeClock(base)

	caCert, caKey, pool := createTestCA(t, base)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")

	cert1, key1 := issueCASignedPair(t, caCert, caKey, 100, base)
	cert2, key2 := issueCASignedPair(t, caCert, caKey, 200, base)
	cert3, key3 := issueCASignedPair(t, caCert, caKey, 300, base)
	if err := os.WriteFile(certPath, cert1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key1, 0o600); err != nil {
		t.Fatal(err)
	}

	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 600_000, Burst: 10_000}
	limits.GetBundle = sync.RateLimitRule{RatePerMin: 600_000, Burst: 10_000}
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 600_000, Burst: 10_000}
	srv, err := NewServer(ServerConfig{
		NetworkID:           tn.netID,
		AuthorityID:         tn.auth1ID,
		SignKey:             tn.auth1Sign,
		IssuerKey:           tn.issuer1,
		ListenAddr:          "127.0.0.1:0",
		PublicSubListenAddr: "127.0.0.1:0",
		PublicTLSCertPath:   certPath,
		PublicTLSKeyPath:    keyPath,
		Store:               st,
		Clock:               clk,
		Rand:                realRand{},
		RateLimiter:         sync.NewRateLimiter(clk, limits),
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
	a1Pub := tn.auth1Sign.Public()

	_, subTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	subURL := "https://" + pubAddr + sync.PathGetSubscription + "/" + subTok + "?format=links"

	// Force fresh TLS handshakes on every request so clients observe rotated certs.
	newFreshSubClient := func() *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13,
					RootCAs:    pool,
				},
			},
		}
	}
	fetchSerialAndStatus := func(hc *http.Client) (int, int64) {
		resp, doErr := hc.Get(subURL)
		if doErr != nil {
			t.Errorf("concurrent GET %s failed: %v", subURL, doErr)
			return 0, 0
		}
		status := resp.StatusCode
		var serial int64
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			serial = resp.TLS.PeerCertificates[0].SerialNumber.Int64()
		}
		_ = resp.Body.Close()
		return status, serial
	}

	var (
		saw100, saw200, saw300 atomic.Bool
		stopPoll               atomic.Bool
		wg                     gosync.WaitGroup
		polls                  atomic.Int64
	)

	// Start 4 concurrent pollers hitting PublicSubListenAddr with fresh TLS handshakes.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hc := newFreshSubClient()
			for !stopPoll.Load() {
				status, serial := fetchSerialAndStatus(hc)
				if status != http.StatusOK {
					t.Errorf("poll status = %d, want 200", status)
				}
				switch serial {
				case 100:
					saw100.Store(true)
				case 200:
					saw200.Store(true)
				case 300:
					saw300.Store(true)
				default:
					if serial != 0 {
						t.Errorf("unexpected TLS cert serial %d", serial)
					}
				}
				polls.Add(1)
			}
		}()
	}

	// Start 2 concurrent node pollers hitting primary listener while leaf rotates.
	leafSerials := make(chan int64, 64)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hc := mTLSClient(t, tn.nodeSign, a1Pub[:])
			hc.Transport.(*http.Transport).DisableKeepAlives = true
			reqRaw, _ := (&sync.GetBundleRequest{
				Version:   sync.ProtocolVersion,
				NetworkID: tn.netID[:],
				Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
			}).Encode()
			for !stopPoll.Load() {
				status, _ := postCBOR(t, hc, "https://"+mainAddr+sync.PathGetBundle, "", reqRaw)
				if status != http.StatusOK {
					t.Errorf("node GetBundle status = %d, want 200", status)
				}
				select {
				case leafSerials <- dialTLSSerial(t, mainAddr).Int64():
				default:
				}
			}
		}()
	}

	waitFor := func(cond func() bool, msg string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatal(msg)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	waitFor(saw100.Load, "pollers never saw initial cert serial 100")

	// 1. Atomic swap to cert 200 (with distinct mtime bump on coarse FS).
	atomicWriteFile(t, certPath, cert2)
	atomicWriteFile(t, keyPath, key2)
	bump2 := base.Add(10 * time.Second)
	_ = os.Chtimes(certPath, bump2, bump2)
	_ = os.Chtimes(keyPath, bump2, bump2)
	clk.Advance(defaultTLSCertCheckInterval + time.Second)
	waitFor(saw200.Load, "pollers never saw reloaded cert serial 200")

	// 2. Mid-update mismatched pair (cert3 with key2): keeps serving cert 200 with zero errors.
	atomicWriteFile(t, certPath, cert3)
	bumpMis := base.Add(20 * time.Second)
	_ = os.Chtimes(certPath, bumpMis, bumpMis)
	clk.Advance(defaultTLSCertCheckInterval + time.Second)
	beforeMis := polls.Load()
	waitFor(func() bool { return polls.Load() >= beforeMis+10 }, "pollers stalled during mismatched cert window")

	// 3. Complete update with matching key3: pollers pick up cert 300.
	atomicWriteFile(t, keyPath, key3)
	bump3 := base.Add(30 * time.Second)
	_ = os.Chtimes(keyPath, bump3, bump3)
	clk.Advance(defaultTLSCertCheckInterval + time.Second)
	waitFor(saw300.Load, "pollers never saw recovered cert serial 300")

	// 4. Advance injected clock into Ed25519 leaf renewal window while node pollers run.
	firstCert := dialTLSLeaf(t, mainAddr)
	firstLeaf := firstCert.SerialNumber.Int64()
	untilRenew := firstCert.NotAfter.Add(-defaultEd25519RenewBefore).Sub(base)
	clk.Advance(untilRenew + time.Hour)
	waitFor(func() bool {
		for {
			select {
			case s := <-leafSerials:
				if s != firstLeaf {
					return true
				}
			default:
				return false
			}
		}
	}, "primary listener did not rotate Ed25519 leaf while node pollers ran")

	stopPoll.Store(true)
	wg.Wait()
}

func TestFileCertReloaderSymlinkAndSameStampSwap(t *testing.T) {
	t.Parallel()
	base := time.Now().Truncate(time.Second)
	clk := newFakeClock(base)
	caCert, caKey, _ := createTestCA(t, base)

	dir := t.TempDir()
	arch1Cert := filepath.Join(dir, "fullchain1.pem")
	arch1Key := filepath.Join(dir, "privkey1.pem")
	arch2Cert := filepath.Join(dir, "fullchain2.pem")
	arch2Key := filepath.Join(dir, "privkey2.pem")
	certLink := filepath.Join(dir, "fullchain.pem")
	keyLink := filepath.Join(dir, "privkey.pem")

	c1, k1 := issueCASignedPair(t, caCert, caKey, 1, base)
	c2, k2 := issueCASignedPair(t, caCert, caKey, 2, base)

	for _, f := range []struct {
		path string
		data []byte
	}{
		{arch1Cert, c1}, {arch1Key, k1},
		{arch2Cert, c2}, {arch2Key, k2},
	} {
		if err := os.WriteFile(f.path, f.data, 0o600); err != nil {
			t.Fatal(err)
		}
		// Force identical mtime across archive1 and archive2 to catch
		// same-mtime + same-size symlink swaps (ACME/ECDSA P-256).
		if err := os.Chtimes(f.path, base, base); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.Symlink(arch1Cert, certLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows: %v", err)
		}
		t.Fatal(err)
	}
	if err := os.Symlink(arch1Key, keyLink); err != nil {
		t.Fatal(err)
	}

	r, err := newFileCertReloader(certLink, keyLink, clk, nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 1 {
		t.Fatalf("initial symlink cert serial = %v (err=%v), want 1", leafSerial(t, got), err)
	}

	// Atomically repoint symlinks to archive2 (same size and same mtime!).
	certTmp := certLink + ".new"
	keyTmp := keyLink + ".new"
	if err := os.Symlink(arch2Cert, certTmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(arch2Key, keyTmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(certTmp, certLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(keyTmp, keyLink); err != nil {
		t.Fatal(err)
	}

	clk.Advance(5 * time.Second)
	got, err = r.GetCertificate(nil)
	if err != nil || leafSerial(t, got).Int64() != 2 {
		t.Fatalf("reloaded symlink cert serial = %v (err=%v), want 2", leafSerial(t, got), err)
	}
}
