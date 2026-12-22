package authority

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	gosync "sync"
	"sync/atomic"
	"time"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/server/keys"
)

const (
	defaultTLSCertCheckInterval = 5 * time.Second
	defaultEd25519RenewBefore   = 30 * 24 * time.Hour
	maxTLSCertFileBytes         = 1 << 20 // 1 MiB
)

func readFileWithDigest(path string) ([]byte, [sha256.Size]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: operator-configured TLS cert/key path
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxTLSCertFileBytes+1))
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if len(data) > maxTLSCertFileBytes {
		return nil, [sha256.Size]byte{}, fmt.Errorf("file exceeds %d bytes", maxTLSCertFileBytes)
	}
	return data, sha256.Sum256(data), nil
}

// fileCertReloader caches a TLS certificate/key pair loaded from disk and
// compares SHA-256 content digests at most once per checkInterval so atomic
// symlink swaps and same-mtime/same-size replacements are always detected.
// On reload errors it keeps serving the last valid certificate and logs a
// warning.
type fileCertReloader struct {
	certPath      string
	keyPath       string
	clock         env.Clock
	log           *slog.Logger
	checkInterval time.Duration

	cur       atomic.Pointer[tls.Certificate]
	lastCheck atomic.Int64 // unix ms from clock.Now()

	mu         gosync.Mutex
	certDigest [sha256.Size]byte
	keyDigest  [sha256.Size]byte
}

func newFileCertReloader(certPath, keyPath string, clock env.Clock, log *slog.Logger, checkInterval time.Duration) (*fileCertReloader, error) {
	if clock == nil {
		return nil, errors.New("authority: nil clock for tls reloader")
	}
	if checkInterval <= 0 {
		checkInterval = defaultTLSCertCheckInterval
	}
	if log == nil {
		log = slog.Default()
	}
	certPEM, cd, err := readFileWithDigest(certPath)
	if err != nil {
		return nil, fmt.Errorf("authority: read public tls cert: %w", err)
	}
	keyPEM, kd, err := readFileWithDigest(keyPath)
	if err != nil {
		return nil, fmt.Errorf("authority: read public tls key: %w", err)
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("authority: load public tls cert: %w", err)
	}
	r := &fileCertReloader{
		certPath:      certPath,
		keyPath:       keyPath,
		clock:         clock,
		log:           log,
		checkInterval: checkInterval,
		certDigest:    cd,
		keyDigest:     kd,
	}
	r.cur.Store(&cert)
	r.lastCheck.Store(clock.Now())
	return r, nil
}

func (r *fileCertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := r.clock.Now()
	intervalMs := r.checkInterval.Milliseconds()
	if prev := r.lastCheck.Load(); now >= prev && now-prev < intervalMs {
		return r.cur.Load(), nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if prev := r.lastCheck.Load(); now >= prev && now-prev < intervalMs {
		return r.cur.Load(), nil
	}
	r.lastCheck.Store(now)

	certPEM, cd, err := readFileWithDigest(r.certPath)
	if err != nil {
		r.log.Warn("authority: read public tls cert failed, keeping previous", "err", err)
		return r.cur.Load(), nil
	}
	keyPEM, kd, err := readFileWithDigest(r.keyPath)
	if err != nil {
		r.log.Warn("authority: read public tls key failed, keeping previous", "err", err)
		return r.cur.Load(), nil
	}
	defer clear(keyPEM)
	if cd == r.certDigest && kd == r.keyDigest {
		return r.cur.Load(), nil
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		r.log.Warn("authority: reload public tls cert failed, keeping previous", "err", err)
		return r.cur.Load(), nil
	}
	r.certDigest = cd
	r.keyDigest = kd
	r.cur.Store(&cert)
	return &cert, nil
}

type ed25519Leaf struct {
	cert     tls.Certificate
	notAfter time.Time
}

func buildEd25519Leaf(signKey crypto.PrivateKey, rand env.Rand, now time.Time) (*ed25519Leaf, error) {
	cert, err := keys.Ed25519LeafCert(signKey, rand, now)
	if err != nil {
		return nil, err
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("authority: empty ed25519 leaf certificate")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("authority: parse ed25519 leaf certificate: %w", err)
	}
	cert.Leaf = parsed
	return &ed25519Leaf{cert: cert, notAfter: parsed.NotAfter}, nil
}

// ed25519CertReloader caches an in-memory self-signed Ed25519 leaf certificate
// and reissues it via Clock and Rand once within renewBefore of NotAfter.
type ed25519CertReloader struct {
	signKey     crypto.PrivateKey
	rand        env.Rand
	clock       env.Clock
	log         *slog.Logger
	renewBefore time.Duration

	cur atomic.Pointer[ed25519Leaf]
	mu  gosync.Mutex
}

func newEd25519CertReloader(signKey crypto.PrivateKey, rand env.Rand, clock env.Clock, log *slog.Logger, renewBefore time.Duration) (*ed25519CertReloader, error) {
	if clock == nil {
		return nil, errors.New("authority: nil clock for ed25519 cert reloader")
	}
	if rand == nil {
		return nil, errors.New("authority: nil rand for ed25519 cert reloader")
	}
	if renewBefore <= 0 {
		renewBefore = defaultEd25519RenewBefore
	}
	if log == nil {
		log = slog.Default()
	}
	leaf, err := buildEd25519Leaf(signKey, rand, time.UnixMilli(clock.Now()))
	if err != nil {
		return nil, err
	}
	r := &ed25519CertReloader{
		signKey:     signKey,
		rand:        rand,
		clock:       clock,
		log:         log,
		renewBefore: renewBefore,
	}
	r.cur.Store(leaf)
	return r, nil
}

func (r *ed25519CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.UnixMilli(r.clock.Now())
	if cur := r.cur.Load(); cur != nil && now.Before(cur.notAfter.Add(-r.renewBefore)) {
		return &cur.cert, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	cur := r.cur.Load()
	if cur != nil && now.Before(cur.notAfter.Add(-r.renewBefore)) {
		return &cur.cert, nil
	}
	next, err := buildEd25519Leaf(r.signKey, r.rand, now)
	if err != nil {
		if cur != nil {
			r.log.Warn("authority: reissue ed25519 leaf cert failed, keeping previous", "err", err)
			return &cur.cert, nil
		}
		return nil, err
	}
	r.cur.Store(next)
	return &next.cert, nil
}
