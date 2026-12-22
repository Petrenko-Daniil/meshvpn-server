package authority

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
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
)

type fileStamp struct {
	modTime time.Time
	size    int64
}

func (a fileStamp) equal(b fileStamp) bool {
	return a.size == b.size && a.modTime.Equal(b.modTime)
}

func statFileStamp(path string) (fileStamp, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{modTime: info.ModTime(), size: info.Size()}, nil
}

// fileCertReloader caches a TLS certificate/key pair loaded from disk and
// checks mtime/size at most once per checkInterval. On reload errors it keeps
// serving the last valid certificate and logs a warning.
type fileCertReloader struct {
	certPath      string
	keyPath       string
	clock         env.Clock
	log           *slog.Logger
	checkInterval time.Duration

	cur       atomic.Pointer[tls.Certificate]
	lastCheck atomic.Int64 // unix ms from clock.Now()

	mu        gosync.Mutex
	certStamp fileStamp
	keyStamp  fileStamp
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
	// Stat before loading so any write racing with the initial read is caught
	// on the next check instead of being masked by a post-read stamp.
	cs, err := statFileStamp(certPath)
	if err != nil {
		return nil, fmt.Errorf("authority: stat public tls cert: %w", err)
	}
	ks, err := statFileStamp(keyPath)
	if err != nil {
		return nil, fmt.Errorf("authority: stat public tls key: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("authority: load public tls cert: %w", err)
	}
	r := &fileCertReloader{
		certPath:      certPath,
		keyPath:       keyPath,
		clock:         clock,
		log:           log,
		checkInterval: checkInterval,
		certStamp:     cs,
		keyStamp:      ks,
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

	cs, err := statFileStamp(r.certPath)
	if err != nil {
		r.log.Warn("authority: stat public tls cert failed, keeping previous", "err", err)
		return r.cur.Load(), nil
	}
	ks, err := statFileStamp(r.keyPath)
	if err != nil {
		r.log.Warn("authority: stat public tls key failed, keeping previous", "err", err)
		return r.cur.Load(), nil
	}
	if cs.equal(r.certStamp) && ks.equal(r.keyStamp) {
		return r.cur.Load(), nil
	}

	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		r.log.Warn("authority: reload public tls cert failed, keeping previous", "err", err)
		return r.cur.Load(), nil
	}
	r.certStamp = cs
	r.keyStamp = ks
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
