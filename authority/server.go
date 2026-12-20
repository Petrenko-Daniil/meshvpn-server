// Package authority implements the v1 HTTPS/TLS 1.3 + canonical CBOR
// authority server and peer anti-entropy sync loop (ADR-0031,
// spec/proto/authority/README.md).
package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	gosync "sync"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

// ServerConfig configures the authority HTTPS server and peer sync loop.
type ServerConfig struct {
	NetworkID           chain.Hash
	AuthorityID         [32]byte
	SignKey             crypto.PrivateKey
	IssuerKey           crypto.PrivateKey
	ListenAddr          string
	PublicSubListenAddr string
	PublicTLSCertPath   string
	PublicTLSKeyPath    string
	Peers               []config.AuthorityPeer
	SyncInterval        time.Duration
	RequestTimeout      time.Duration
	SyncOpsTimeout      time.Duration
	BundleTTL           time.Duration
	ChallengeTTL        time.Duration
	ChallengeStore      *pop.Store
	Store               sync.Store
	Clock               env.Clock
	Rand                env.Rand
	RateLimiter         *sync.RateLimiter
	NegCache            *sync.NegativeCache
	Compiler            Compiler
	Secrets             SecretsSnapshot
	Logger              *slog.Logger
	// LeaseInterval is the period of the AWG lease allocator (issue #17);
	// 0 means DefaultLeaseInterval, a negative value disables the loop
	// (AllocateLeasesOnce still works).
	LeaseInterval time.Duration
	// LeaseReleaseAfter: 0 means DefaultLeaseReleaseAfter.
	LeaseReleaseAfter time.Duration
	// LeaseRelocateMaxDelay: 0 means DefaultLeaseRelocateMaxDelay, a
	// negative value relocates conflict losers without delay.
	LeaseRelocateMaxDelay time.Duration
	// OnOpAccepted is invoked asynchronously (non-blocking) when a new op is
	// accepted by the authority, e.g. to wake background loops such as the
	// external subscription fetcher.
	OnOpAccepted func()
}

// Server serves the six v1 authority endpoints over HTTPS/TLS 1.3 and runs
// periodic and triggered anti-entropy sync against peer authorities.
type Server struct {
	cfg      ServerConfig
	auth     *sync.Authority
	hlcClock *hlc.Clock
	popStore *pop.Store
	log      *slog.Logger

	mu      gosync.Mutex
	secrets SecretsSnapshot
	lastSeq map[string]uint64 // audienceKey -> monotonic Seq
	// firstSeq is the Seq of the first bundle this process issued to an
	// audience. Compile inputs outside the log (overlay, chains, probe
	// sink: meshd config) are fixed for the process, so only a bundle with
	// Seq >= firstSeq is known to reflect them (issue #22).
	firstSeq map[string]uint64

	ln        net.Listener
	httpSrv   *http.Server
	pubLn     net.Listener
	pubSrv    *http.Server
	syncCh    chan struct{}
	syncMu    gosync.Mutex
	inFlight  map[string]bool
	wg        gosync.WaitGroup
	stopOnce  gosync.Once
	cancelRun context.CancelFunc

	leaseMu      gosync.Mutex
	leaseCh      chan struct{}
	leasePending map[string]int64 // lease id -> clock ms a relocation is due
}

// NewServer constructs an authority Server. Call Start to bind listeners and
// launch peer synchronization.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Store == nil {
		cfg.Store = sync.NewMemStore()
	}
	if cfg.Clock == nil {
		return nil, errors.New("authority: nil Clock")
	}
	if cfg.Rand == nil {
		return nil, errors.New("authority: nil Rand")
	}
	if cfg.RateLimiter == nil {
		cfg.RateLimiter = sync.NewRateLimiter(cfg.Clock, sync.DefaultRateLimits())
	}
	if cfg.NegCache == nil {
		cfg.NegCache = sync.NewNegativeCache(sync.DefaultNegativeCacheCap)
	}
	if cfg.Compiler == nil {
		cfg.Compiler = &DefaultCompiler{Rand: cfg.Rand}
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = config.DefaultSyncInterval
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.DefaultRequestTimeout
	}
	if cfg.SyncOpsTimeout <= 0 {
		cfg.SyncOpsTimeout = config.DefaultSyncOpsTimeout
	}
	if cfg.BundleTTL <= 0 {
		cfg.BundleTTL = DefaultBundleTTL
	}
	if cfg.LeaseInterval == 0 {
		cfg.LeaseInterval = DefaultLeaseInterval
	}
	if cfg.LeaseReleaseAfter <= 0 {
		cfg.LeaseReleaseAfter = DefaultLeaseReleaseAfter
	}
	if cfg.LeaseRelocateMaxDelay == 0 {
		cfg.LeaseRelocateMaxDelay = DefaultLeaseRelocateMaxDelay
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	popStore := cfg.ChallengeStore
	if popStore == nil {
		var ttlSec uint64
		if cfg.ChallengeTTL > 0 {
			if cfg.ChallengeTTL < time.Second {
				return nil, errors.New("authority: ChallengeTTL must be >= 1s")
			}
			ttlSec = uint64(cfg.ChallengeTTL / time.Second)
		}
		var err error
		popStore, err = pop.NewStore(pop.StoreConfig{
			Clock:      cfg.Clock,
			Rand:       cfg.Rand,
			TTLSeconds: ttlSec,
		})
		if err != nil {
			return nil, fmt.Errorf("authority: pop store: %w", err)
		}
	}

	s := &Server{
		cfg:      cfg,
		hlcClock: hlc.NewClock(cfg.Clock.Now),
		popStore: popStore,
		log:      cfg.Logger,
		secrets:  cfg.Secrets,
		lastSeq:  make(map[string]uint64),
		firstSeq: make(map[string]uint64),
		syncCh:   make(chan struct{}, 1),
		inFlight: make(map[string]bool),
		leaseCh:  make(chan struct{}, 1),
	}
	s.auth = sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   cfg.NetworkID,
		AuthorityID: cfg.AuthorityID,
		Store:       cfg.Store,
		Clock:       cfg.Clock,
		HLC:         s.hlcClock,
		RateLimiter: cfg.RateLimiter,
		NegCache:    cfg.NegCache,
		OnAccepted: func(oplog.Hash) {
			s.NotifySync()
			s.notifyLeases()
			if cfg.OnOpAccepted != nil {
				cfg.OnOpAccepted()
			}
		},
	})
	return s, nil
}

// Store returns the underlying sync.Store.
func (s *Server) Store() sync.Store { return s.cfg.Store }

// CoreAuthority returns the underlying core/sync.Authority.
func (s *Server) CoreAuthority() *sync.Authority { return s.auth }

// PopStore returns the authority's bounded in-memory PoP challenge store.
func (s *Server) PopStore() *pop.Store { return s.popStore }

// UpdateSecrets updates the authority's active secret generation material.
func (s *Server) UpdateSecrets(sec SecretsSnapshot) {
	s.mu.Lock()
	s.secrets = sec
	s.mu.Unlock()
}

// ExtsubSecret returns extsub_secret[g] from the authority's active secrets.
func (s *Server) ExtsubSecret(g uint64) ([]byte, error) {
	s.mu.Lock()
	sec := s.secrets
	s.mu.Unlock()
	return sec.LookupExtsubSecret(g)
}

// InvalidateBundles forces subsequent GetBundle calls to recompile bundles
// rather than returning BundleNotModified, even when the Config Log digest has
// not changed (for example after an external subscription snapshot refresh).
func (s *Server) InvalidateBundles() {
	s.mu.Lock()
	s.firstSeq = make(map[string]uint64)
	s.mu.Unlock()
}

// Addr returns the primary HTTPS listener address, or "" if not started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// NotifySync wakes the background peer sync loop immediately.
func (s *Server) NotifySync() {
	select {
	case s.syncCh <- struct{}{}:
	default:
	}
}

// Start binds the TLS 1.3 HTTPS listener(s) and starts the peer sync loop.
func (s *Server) Start(ctx context.Context) error {
	now := time.UnixMilli(s.cfg.Clock.Now())
	leafCert, err := keys.Ed25519LeafCert(s.cfg.SignKey, s.cfg.Rand, now)
	if err != nil {
		return fmt.Errorf("authority: build tls cert: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leafCert},
		ClientAuth:   tls.RequestClientCert,
	}
	ln, err := tls.Listen("tcp", s.cfg.ListenAddr, tlsCfg)
	if err != nil {
		return fmt.Errorf("authority: listen %s: %w", s.cfg.ListenAddr, err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.ln = ln
	s.cancelRun = cancel
	s.httpSrv = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         tlsCfg,
	}
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Warn("authority http serve error", "err", err)
		}
	}()

	if s.cfg.PublicSubListenAddr != "" {
		if err := s.startPublicSubListener(); err != nil {
			_ = s.Close()
			return err
		}
	}

	if len(s.cfg.Peers) > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.peerSyncLoop(runCtx)
		}()
	}
	if s.cfg.LeaseInterval > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.leaseLoop(runCtx)
		}()
	}
	return nil
}

func (s *Server) startPublicSubListener() error {
	var pubTLSCfg *tls.Config
	if s.cfg.PublicTLSCertPath != "" && s.cfg.PublicTLSKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(s.cfg.PublicTLSCertPath, s.cfg.PublicTLSKeyPath)
		if err != nil {
			return fmt.Errorf("authority: load public tls cert: %w", err)
		}
		pubTLSCfg = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		}
	} else {
		cert, err := keys.Ed25519LeafCert(s.cfg.SignKey, s.cfg.Rand, time.UnixMilli(s.cfg.Clock.Now()))
		if err != nil {
			return err
		}
		pubTLSCfg = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		}
	}
	ln, err := tls.Listen("tcp", s.cfg.PublicSubListenAddr, pubTLSCfg)
	if err != nil {
		return fmt.Errorf("authority: listen public sub %s: %w", s.cfg.PublicSubListenAddr, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(sync.PathGetSubscription, s.handleGetSubscription)
	mux.HandleFunc(sync.PathGetSubscription+"/", s.handleGetSubscription)

	s.mu.Lock()
	s.pubLn = ln
	s.pubSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         pubTLSCfg,
	}
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.pubSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Warn("authority public sub serve error", "err", err)
		}
	}()
	return nil
}

// Close shuts down the HTTP servers and stops the sync loop.
func (s *Server) Close() error {
	var err error
	s.stopOnce.Do(func() {
		s.mu.Lock()
		if s.cancelRun != nil {
			s.cancelRun()
		}
		httpSrv := s.httpSrv
		pubSrv := s.pubSrv
		s.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if httpSrv != nil {
			err = httpSrv.Shutdown(ctx)
		}
		if pubSrv != nil {
			if perr := pubSrv.Shutdown(ctx); err == nil {
				err = perr
			}
		}
		s.wg.Wait()
	})
	return err
}

// Handler returns the HTTP handler for all v1 authority endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(sync.PathSubmitOp, s.handleSubmitOp)
	mux.HandleFunc(sync.PathSyncDigest, s.handleSyncDigest)
	mux.HandleFunc(sync.PathSyncOps, s.handleSyncOps)
	mux.HandleFunc(sync.PathGetBundle, s.handleGetBundle)
	mux.HandleFunc(sync.PathGetBundleChallenge, s.handleGetBundleChallenge)
	mux.HandleFunc(sync.PathGetSubscription, s.handleGetSubscription)
	mux.HandleFunc(sync.PathGetSubscription+"/", s.handleGetSubscription)
	mux.HandleFunc(sync.PathHealth, s.handleHealth)
	mux.HandleFunc("/", s.handleNotFound)
	return mux
}

func (s *Server) handleNotFound(w http.ResponseWriter, _ *http.Request) {
	writeCBORError(w, sync.ErrNotFound)
}

func (s *Server) handleSubmitOp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed, Detail: "method must be POST"})
		return
	}
	if !isCBORContentType(r.Header.Get("Content-Type")) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType, Detail: "expected application/cbor"})
		return
	}
	caller, authErr := s.authenticateRequest(r, false)
	if authErr != nil && !errors.Is(authErr, sync.ErrUnauthorized) {
		writeCBORError(w, authErr)
		return
	}
	body, err := readLimitedBody(r.Body, sync.MaxSubmitOpRequestBytes)
	if err != nil {
		writeCBORError(w, err)
		return
	}
	if authErr != nil {
		var ok bool
		if caller, ok = s.authenticateBootstrapSubmitOp(r, body); !ok {
			writeCBORError(w, authErr)
			return
		}
	}
	res := s.auth.HandleSubmitOpRawResult(caller, body)
	setRetryAfter(w, res.Status, res.RetryAfter)
	writeCBORRaw(w, res.Status, res.Body)
}

// authenticateBootstrapSubmitOp authorizes the initial SubmitOp carrying the
// Genesis AUM (matching s.cfg.NetworkID) when this authority's store has no
// chain head yet, provided the mTLS leaf Ed25519 key is active in that chain.
func (s *Server) authenticateBootstrapSubmitOp(r *http.Request, body []byte) (sync.Caller, bool) {
	if _, hasHead := s.cfg.Store.ChainHead(); hasHead {
		return sync.Caller{}, false
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return sync.Caller{}, false
	}
	edPub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return sync.Caller{}, false
	}
	req, err := sync.DecodeSubmitOpRequest(body)
	if err != nil || !bytes.Equal(req.NetworkID, s.cfg.NetworkID[:]) {
		return sync.Caller{}, false
	}
	if len(req.AUMs) == 0 || len(req.AUMs) > sync.MaxSubmitOpAUMs {
		return sync.Caller{}, false
	}
	ch := chain.New()
	for i, rawAUM := range req.AUMs {
		a, err := chain.Decode(rawAUM)
		if err != nil {
			return sync.Caller{}, false
		}
		if i == 0 {
			ah, err := a.Hash()
			if err != nil || a.Kind != chain.KindGenesis || ah != s.cfg.NetworkID {
				return sync.Caller{}, false
			}
		}
		if _, err := ch.Add(rawAUM); err != nil {
			return sync.Caller{}, false
		}
	}
	head, ok := ch.Head()
	if !ok {
		return sync.Caller{}, false
	}
	cs, ok := ch.State(head)
	if !ok {
		return sync.Caller{}, false
	}
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, edPub)
	if _, rev := cs.Revoked(kid); rev {
		return sync.Caller{}, false
	}
	if _, active := cs.Key(kid); !active {
		return sync.Caller{}, false
	}
	return sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}, true
}

func (s *Server) handleSyncDigest(w http.ResponseWriter, r *http.Request) {
	s.handleCBORPost(w, r, sync.MaxSyncDigestRequestBytes, s.auth.HandleSyncDigestRawResult)
}

func (s *Server) handleSyncOps(w http.ResponseWriter, r *http.Request) {
	s.handleCBORPost(w, r, sync.MaxSyncOpsRequestBytes, s.auth.HandleSyncOpsRawResult)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed, Detail: "method must be GET"})
		return
	}
	caller, _ := s.authenticateRequest(r, false)
	res := s.auth.HandleHealthRawResult(caller)
	setRetryAfter(w, res.Status, res.RetryAfter)
	writeCBORRaw(w, res.Status, res.Body)
}

func (s *Server) handleCBORPost(w http.ResponseWriter, r *http.Request, maxBytes int, fn func(sync.Caller, []byte) sync.RawResult) {
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed, Detail: "method must be POST"})
		return
	}
	if !isCBORContentType(r.Header.Get("Content-Type")) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType, Detail: "expected application/cbor"})
		return
	}
	caller, authErr := s.authenticateRequest(r, false)
	if authErr != nil {
		writeCBORError(w, authErr)
		return
	}
	body, err := readLimitedBody(r.Body, maxBytes)
	if err != nil {
		writeCBORError(w, err)
		return
	}
	res := fn(caller, body)
	setRetryAfter(w, res.Status, res.RetryAfter)
	writeCBORRaw(w, res.Status, res.Body)
}

func setRetryAfter(w http.ResponseWriter, status, retryAfter int) {
	if retryAfter > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
	} else if status == sync.HTTPStatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
}

func (s *Server) handleGetBundleChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed, Detail: "method must be POST"})
		return
	}
	if !isCBORContentType(r.Header.Get("Content-Type")) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType, Detail: "expected application/cbor"})
		return
	}
	// Pre-auth per-source-IP guard (§6.2) runs before token HMAC scanning or
	// challenge allocation so unauthenticated floods cannot exhaust CPU or memory.
	if s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetBundleChallengePreAuth, sync.CallerAnonymous, "ip:"+remoteHost(r.RemoteAddr)); !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
			writeCBORError(w, &sync.Error{Code: sync.CodeRateLimited, HTTPStatus: sync.HTTPStatusTooManyRequests, RetryAfter: retry})
			return
		}
	}

	dev, authErr := s.authenticateDeviceBearer(r)
	if authErr != nil {
		writeCBORError(w, authErr)
		return
	}
	devHex := hex.EncodeToString(dev.deviceID)
	if s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetBundleChallenge, sync.CallerDevice, devHex); !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
			writeCBORError(w, &sync.Error{Code: sync.CodeRateLimited, HTTPStatus: sync.HTTPStatusTooManyRequests, RetryAfter: retry})
			return
		}
	}

	raw, err := readLimitedBody(r.Body, sync.MaxGetBundleChallengeRequestBytes)
	if err != nil {
		writeCBORError(w, err)
		return
	}
	req, err := sync.DecodeGetBundleChallengeRequest(raw)
	if err != nil {
		writeCBORError(w, err)
		return
	}
	if !bytes.Equal(req.NetworkID, s.cfg.NetworkID[:]) {
		writeCBORError(w, sync.ErrWrongNetwork)
		return
	}
	if subtle.ConstantTimeCompare(req.DeviceID, dev.deviceID) != 1 {
		writeCBORError(w, sync.ErrForbidden)
		return
	}
	if dev.manual || len(dev.boxKey) != crypto.BoxKeySize {
		writeCBORError(w, sync.ErrForbidden)
		return
	}

	var boxPK crypto.BoxPublicKey
	copy(boxPK[:], dev.boxKey)
	ch, err := s.popStore.Issue(s.cfg.NetworkID[:], dev.deviceID, boxPK)
	if err != nil {
		if errors.Is(err, crypto.ErrBoxLowOrder) {
			writeCBORError(w, sync.ErrForbidden)
			return
		}
		writeCBORError(w, sync.ErrUnavailable)
		return
	}

	resp := &sync.GetBundleChallengeResponse{
		Version:     sync.ProtocolVersion,
		ChallengeID: bytes.Clone(ch.ChallengeID[:]),
		Box:         ch.Box,
		ExpiresAt:   ch.ExpiresAt,
	}
	out, err := resp.Encode()
	if err != nil {
		writeCBORError(w, sync.ErrUnavailable)
		return
	}
	if len(out) > sync.MaxGetBundleChallengeResponseBytes {
		writeCBORError(w, &sync.Error{Code: sync.CodePayloadTooLarge, HTTPStatus: sync.HTTPStatusPayloadTooLarge})
		return
	}
	writeCBORRaw(w, sync.HTTPStatusOK, out)
}

func (s *Server) handleGetBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed, Detail: "method must be POST"})
		return
	}
	if !isCBORContentType(r.Header.Get("Content-Type")) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType, Detail: "expected application/cbor"})
		return
	}
	if (r.TLS == nil || len(r.TLS.PeerCertificates) == 0) && s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetBundleChallengePreAuth, sync.CallerAnonymous, "bundle-ip:"+remoteHost(r.RemoteAddr)); !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
			writeCBORError(w, &sync.Error{Code: sync.CodeRateLimited, HTTPStatus: sync.HTTPStatusTooManyRequests, RetryAfter: retry})
			return
		}
	}
	caller, dev, authErr := s.authenticateRequestWithDevice(r, true)
	if authErr != nil {
		writeCBORError(w, authErr)
		return
	}
	switch caller.Role {
	case sync.CallerNode, sync.CallerPeerAuthority, sync.CallerDevice, sync.CallerAdmin:
	case sync.CallerAnonymous:
		writeCBORError(w, sync.ErrUnauthorized)
		return
	default:
		writeCBORError(w, sync.ErrForbidden)
		return
	}
	if s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetBundle, caller.Role, caller.ID); !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
			writeCBORError(w, &sync.Error{Code: sync.CodeRateLimited, HTTPStatus: sync.HTTPStatusTooManyRequests, RetryAfter: retry})
			return
		}
	}

	raw, err := readLimitedBody(r.Body, sync.MaxGetBundleRequestBytes)
	if err != nil {
		writeCBORError(w, err)
		return
	}
	req, err := sync.DecodeGetBundleRequest(raw)
	if err != nil {
		writeCBORError(w, err)
		return
	}
	if !bytes.Equal(req.NetworkID, s.cfg.NetworkID[:]) {
		writeCBORError(w, sync.ErrWrongNetwork)
		return
	}

	// §4.4: node only for own node_id; device only for own device_id with
	// single-use PoP; admin any (Pop forbidden for node and admin mTLS).
	switch caller.Role {
	case sync.CallerNode, sync.CallerPeerAuthority:
		if req.Pop != nil {
			writeCBORError(w, sync.ErrBadFields)
			return
		}
		if req.Audience.Kind != sync.AudienceNode || hex.EncodeToString(req.Audience.ID) != caller.ID {
			writeCBORError(w, sync.ErrForbidden)
			return
		}
	case sync.CallerAdmin:
		if req.Pop != nil {
			writeCBORError(w, sync.ErrBadFields)
			return
		}
	case sync.CallerDevice:
		if dev == nil || req.Audience.Kind != sync.AudienceDevice || subtle.ConstantTimeCompare(req.Audience.ID, dev.deviceID) != 1 {
			writeCBORError(w, sync.ErrForbidden)
			return
		}
		if dev.manual || len(dev.boxKey) != crypto.BoxKeySize {
			writeCBORError(w, sync.ErrForbidden)
			return
		}
		if req.Pop == nil {
			writeCBORError(w, sync.ErrPopRequired)
			return
		}
		binding := pop.RequestBinding{
			NetworkID:       req.NetworkID,
			AudienceKind:    req.Audience.Kind,
			AudienceID:      req.Audience.ID,
			KnownSeq:        req.KnownSeq,
			KnownBundleHash: req.KnownBundleHash,
			KnownChainHead:  req.KnownChainHead,
			KnownOpsDigest:  req.KnownOpsDigest,
			KnownOpCount:    req.KnownOpCount,
		}
		if err := s.popStore.Verify(req.Pop.ChallengeID, req.Pop.Proof, binding); err != nil {
			writeCBORError(w, mapPopError(err))
			return
		}
	}

	resp, err := s.serveGetBundle(r.Context(), req)
	if err != nil {
		writeCBORError(w, err)
		return
	}
	out, err := resp.Encode()
	if err != nil {
		writeCBORError(w, err)
		return
	}
	if len(out) > sync.MaxGetBundleResponseBytes {
		writeCBORError(w, &sync.Error{Code: sync.CodePayloadTooLarge, HTTPStatus: sync.HTTPStatusPayloadTooLarge, Detail: "bundle response exceeds 8 MiB"})
		return
	}
	writeCBORRaw(w, sync.HTTPStatusOK, out)
}

func mapPopError(err error) error {
	switch {
	case errors.Is(err, pop.ErrPopExpired):
		return sync.ErrPopExpired
	case errors.Is(err, pop.ErrPopInvalid):
		return sync.ErrPopInvalid
	case errors.Is(err, pop.ErrPopRequired):
		return sync.ErrPopRequired
	case errors.Is(err, pop.ErrBadValue):
		return sync.ErrBadValue
	case errors.Is(err, pop.ErrBadLength):
		return sync.ErrBadLength
	default:
		return sync.ErrPopInvalid
	}
}

func (s *Server) serveGetBundle(ctx context.Context, req *sync.GetBundleRequest) (*sync.GetBundleResponse, error) {
	head, hasHead := s.cfg.Store.ChainHead()
	if !hasHead {
		return nil, sync.ErrUnavailable
	}
	opsDig, err := s.cfg.Store.OpsDigest()
	if err != nil {
		return nil, err
	}
	opCount := s.cfg.Store.OpCount()

	// §4.4 rule 1: stale authority check.
	if len(req.KnownChainHead) == crypto.HashSize {
		knownHead := chain.Hash(req.KnownChainHead)
		if _, _, _, ok := s.cfg.Store.GetAUM(knownHead); !ok {
			return &sync.GetBundleResponse{
				Version:   sync.ProtocolVersion,
				Status:    sync.BundleStale,
				ChainHead: bytes.Clone(head[:]),
				OpsDigest: bytes.Clone(opsDig[:]),
			}, nil
		}
		if knownHead == head && len(req.KnownOpsDigest) == crypto.HashSize &&
			!bytes.Equal(req.KnownOpsDigest, opsDig[:]) && req.KnownOpCount > opCount {
			return &sync.GetBundleResponse{
				Version:   sync.ProtocolVersion,
				Status:    sync.BundleStale,
				ChainHead: bytes.Clone(head[:]),
				OpsDigest: bytes.Clone(opsDig[:]),
			}, nil
		}
	}

	ost, err := s.oplogState()
	if err != nil {
		return nil, err
	}

	// Verify target audience entity exists and is not revoked.
	if err := checkAudienceStatus(ost, req.Audience); err != nil {
		return nil, err
	}

	// §4.4 rule 2: not modified check. The authority's state includes its
	// local compile inputs: a caller whose bundle predates this process
	// gets a fresh one even when the log is unchanged.
	audKey := fmt.Sprintf("%d:%x", req.Audience.Kind, req.Audience.ID)
	s.mu.Lock()
	first, issuedHere := s.firstSeq[audKey]
	s.mu.Unlock()
	if issuedHere && req.KnownSeq >= first &&
		len(req.KnownChainHead) == crypto.HashSize && len(req.KnownOpsDigest) == crypto.HashSize &&
		bytes.Equal(req.KnownChainHead, head[:]) && bytes.Equal(req.KnownOpsDigest, opsDig[:]) {
		return &sync.GetBundleResponse{
			Version:   sync.ProtocolVersion,
			Status:    sync.BundleNotModified,
			ChainHead: bytes.Clone(head[:]),
			OpsDigest: bytes.Clone(opsDig[:]),
		}, nil
	}

	chainPath, err := s.cfg.Store.ChainPath(head)
	if err != nil {
		return nil, err
	}
	chainState, _ := s.cfg.Store.ChainState(head)
	// Node bundles carry the ops; device bundles need them for the seat
	// projection of gateway exits (ADR-0032 §6) and never include them.
	rawOps := s.rawOps()

	// §4.4 rule 3: monotonic Seq across authorities.
	s.mu.Lock()
	seq := max(s.lastSeq[audKey], req.KnownSeq) + 1
	s.lastSeq[audKey] = seq
	sec := s.secrets
	s.mu.Unlock()

	nowMs := s.cfg.Clock.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	notAfterHLC := hlc.New(nowMs+s.cfg.BundleTTL.Milliseconds(), 0).Uint64()

	b, err := s.cfg.Compiler.CompileBundle(ctx, BundleRequest{
		NetworkID: s.cfg.NetworkID,
		Audience: bundle.Audience{
			Kind: req.Audience.Kind,
			ID:   bytes.Clone(req.Audience.ID),
		},
		Seq:        seq,
		NowHLC:     nowHLC,
		NotAfter:   notAfterHLC,
		Chain:      chainPath,
		ChainHead:  head,
		ChainState: chainState,
		OplogState: ost,
		RawOps:     rawOps,
		Secrets:    sec,
	})
	if err != nil {
		return nil, err
	}
	if err := b.Sign(s.cfg.IssuerKey); err != nil {
		return nil, err
	}
	bRaw, err := b.Encode()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if _, ok := s.firstSeq[audKey]; !ok {
		s.firstSeq[audKey] = seq
	}
	s.mu.Unlock()
	return &sync.GetBundleResponse{
		Version:   sync.ProtocolVersion,
		Status:    sync.BundleOK,
		ChainHead: bytes.Clone(head[:]),
		OpsDigest: bytes.Clone(opsDig[:]),
		Bundle:    bRaw,
		Seq:       seq,
	}, nil
}

func checkAudienceStatus(st *oplog.State, aud sync.Audience) error {
	var entType uint8
	switch aud.Kind {
	case sync.AudienceNode:
		entType = oplog.EntityNode
	case sync.AudienceDevice:
		entType = oplog.EntityDevice
	default:
		return sync.ErrBadValue
	}
	ek := oplog.EntityKey{Type: entType, ID: string(aud.ID)}
	if st.Revoked[ek] {
		return sync.ErrForbidden
	}
	fields, ok := st.Entities[ek]
	if !ok {
		return sync.ErrNotFound
	}
	if aud.Kind == sync.AudienceDevice {
		if raw, has := fields[oplog.DeviceUser]; has {
			var uid []byte
			if cbor.Unmarshal(raw, &uid) == nil {
				uKey := oplog.EntityKey{Type: oplog.EntityUser, ID: string(uid)}
				if st.Revoked[uKey] {
					return sync.ErrForbidden
				}
				uf, uok := st.Entities[uKey]
				if !uok {
					return sync.ErrNotFound
				}
				var status uint64 = 1
				if sRaw, hasS := uf[oplog.UserStatus]; hasS {
					_ = cbor.Unmarshal(sRaw, &status)
				}
				if status != 1 {
					return sync.ErrForbidden
				}
			}
		}
	}
	return nil
}

func (s *Server) handleGetSubscription(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetSubscription, sync.CallerAnonymous, "ip:"+remoteHost(r.RemoteAddr)); !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
	}

	token := strings.TrimPrefix(r.URL.Path, sync.PathGetSubscription)
	token = strings.TrimPrefix(token, "/")
	if token == "" {
		token = parseBearerToken(r.Header.Get("Authorization"))
	}
	if token == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}

	if s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetSubscription, sync.CallerAnonymous, "tok:"+hash32Hex([]byte(token))); !ok {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
	}

	format := r.URL.Query().Get("format")
	if format == "" {
		format = "links"
	}
	switch format {
	case "links", "xray", "singbox", "clash", "awg":
	default:
		http.Error(w, "unknown format", http.StatusBadRequest)
		return
	}

	ost, err := s.oplogState()
	if err != nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}

	s.mu.Lock()
	sec := s.secrets
	s.mu.Unlock()

	userID, devID, matched := s.matchSubToken(ost, sec, token)
	if !matched {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	body, ct, err := s.cfg.Compiler.CompileSubscription(r.Context(), SubscriptionRequest{
		NetworkID:  s.cfg.NetworkID,
		UserID:     userID,
		DeviceID:   devID,
		Format:     format,
		NowHLC:     nowHLCFromMs(s.cfg.Clock.Now()),
		OplogState: ost,
		Secrets:    sec,
	})
	if err != nil {
		if errors.Is(err, ErrBadFormat) {
			http.Error(w, "unknown format", http.StatusBadRequest)
			return
		}
		http.Error(w, "subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	if len(body) > sync.MaxGetSubscriptionResponseBytes {
		http.Error(w, "subscription too large", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Authorization")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

type deviceAuth struct {
	deviceID []byte
	manual   bool
	boxKey   []byte
}

func (s *Server) authenticateRequest(r *http.Request, allowBearer bool) (sync.Caller, error) {
	caller, _, err := s.authenticateRequestWithDevice(r, allowBearer)
	return caller, err
}

func (s *Server) authenticateDeviceBearer(r *http.Request) (*deviceAuth, error) {
	tok := parseBearerToken(r.Header.Get("Authorization"))
	if tok == "" {
		return nil, sync.ErrUnauthorized
	}
	ost, err := s.oplogState()
	if err != nil {
		return nil, sync.ErrUnavailable
	}
	s.mu.Lock()
	sec := s.secrets
	s.mu.Unlock()
	dev, ok := s.matchBundleToken(ost, sec, tok)
	if !ok {
		return nil, sync.ErrUnauthorized
	}
	return dev, nil
}

func (s *Server) authenticateRequestWithDevice(r *http.Request, allowBearer bool) (sync.Caller, *deviceAuth, error) {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf := r.TLS.PeerCertificates[0]
		edPub, ok := leaf.PublicKey.(ed25519.PublicKey)
		if !ok || len(edPub) != ed25519.PublicKeySize {
			return sync.Caller{}, nil, sync.ErrUnauthorized
		}
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, edPub)

		if head, hasHead := s.cfg.Store.ChainHead(); hasHead {
			if cs, ok := s.cfg.Store.ChainState(head); ok {
				if _, rev := cs.Revoked(kid); rev {
					return sync.Caller{}, nil, sync.ErrForbidden
				}
				if _, active := cs.Key(kid); active {
					return sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}, nil, nil
				}
			}
		}

		if ost, err := s.oplogState(); err == nil && ost != nil {
			if derivedID, dErr := creds.NodeID(edPub); dErr == nil {
				if ost.Revoked[oplog.EntityKey{Type: oplog.EntityNode, ID: string(derivedID)}] {
					return sync.Caller{}, nil, sync.ErrForbidden
				}
			}
			for ek, fields := range ost.Entities {
				if ek.Type != oplog.EntityNode {
					continue
				}
				rawSK, has := fields[oplog.NodeSignKey]
				if !has {
					continue
				}
				var pk []byte
				if cbor.Unmarshal(rawSK, &pk) == nil && bytes.Equal(pk, edPub) {
					role := sync.CallerNode
					if rawRoles, hasR := fields[oplog.NodeRoles]; hasR {
						var roles []string
						if cbor.Unmarshal(rawRoles, &roles) == nil {
							for _, rn := range roles {
								if rn == config.RoleAuthority {
									role = sync.CallerPeerAuthority
									break
								}
							}
						}
					}
					return sync.Caller{Role: role, ID: hex.EncodeToString([]byte(ek.ID))}, nil, nil
				}
			}
		}
		return sync.Caller{Role: sync.CallerAnonymous, ID: "ip:" + remoteHost(r.RemoteAddr)}, nil, sync.ErrUnauthorized
	}

	if allowBearer {
		if tok := parseBearerToken(r.Header.Get("Authorization")); tok != "" {
			ost, err := s.oplogState()
			if err != nil {
				return sync.Caller{}, nil, sync.ErrUnavailable
			}
			s.mu.Lock()
			sec := s.secrets
			s.mu.Unlock()
			dev, ok := s.matchBundleToken(ost, sec, tok)
			if !ok {
				return sync.Caller{}, nil, sync.ErrUnauthorized
			}
			return sync.Caller{Role: sync.CallerDevice, ID: hex.EncodeToString(dev.deviceID)}, dev, nil
		}
	}

	return sync.Caller{Role: sync.CallerAnonymous, ID: "ip:" + remoteHost(r.RemoteAddr)}, nil, nil
}

const bundleTokenEncodedLen = 32 // base64url_nopad of 24-byte token (§5.4)

func (s *Server) activeSubSecrets(sec SecretsSnapshot) [][]byte {
	var list [][]byte
	if sec.HasSubSecret {
		list = append(list, sec.SubSecret[:])
	}
	if sec.PrevSubSecret != nil && sec.SecretGen >= 1 {
		nowMs := s.cfg.Clock.Now()
		var nowSec uint64
		if nowMs > 0 {
			nowSec = uint64(nowMs / 1000)
		}
		if nowSec < sec.GRotatedAtUnix+sec.GGraceSec {
			list = append(list, sec.PrevSubSecret[:])
		}
	}
	return list
}

// matchBundleToken scans every device entity without early exit and compares
// tokens in constant time. Unknown, revoked-device, and suspended-user tokens
// all yield (nil, false) so callers cannot distinguish whether a token or
// device exists.
func (s *Server) matchBundleToken(st *oplog.State, sec SecretsSnapshot, tok string) (*deviceAuth, bool) {
	if len(tok) != bundleTokenEncodedLen {
		return nil, false
	}
	secrets := s.activeSubSecrets(sec)
	if len(secrets) == 0 {
		return nil, false
	}
	tokBytes := []byte(tok)
	var matched *deviceAuth
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityDevice {
			continue
		}
		var userID []byte
		if raw, has := fields[oplog.DeviceUser]; has {
			_ = cbor.Unmarshal(raw, &userID)
		}
		if len(userID) != creds.UserIDSize {
			continue
		}
		devID := []byte(ek.ID)
		for _, ss := range secrets {
			_, candidate, err := sync.BundleToken(ss, userID, devID)
			if err != nil || len(candidate) != bundleTokenEncodedLen {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(candidate), tokBytes) != 1 {
				continue
			}
			uKey := oplog.EntityKey{Type: oplog.EntityUser, ID: string(userID)}
			if st.Revoked[ek] || st.Revoked[uKey] {
				continue
			}
			uf, uok := st.Entities[uKey]
			if !uok {
				continue
			}
			var status uint64 = 1
			if rawS, hasS := uf[oplog.UserStatus]; hasS {
				_ = cbor.Unmarshal(rawS, &status)
			}
			if status != 1 {
				continue
			}
			var manual bool
			if rawM, hasM := fields[oplog.DeviceManual]; hasM {
				_ = cbor.Unmarshal(rawM, &manual)
			}
			var boxKey []byte
			if rawB, hasB := fields[oplog.DeviceBoxKey]; hasB {
				_ = cbor.Unmarshal(rawB, &boxKey)
			}
			matched = &deviceAuth{
				deviceID: bytes.Clone(devID),
				manual:   manual,
				boxKey:   bytes.Clone(boxKey),
			}
		}
	}
	return matched, matched != nil
}

func (s *Server) matchSubToken(st *oplog.State, sec SecretsSnapshot, tok string) (userID, devID []byte, ok bool) {
	secrets := s.activeSubSecrets(sec)
	if len(secrets) == 0 {
		return nil, nil, false
	}
	// Check active users (user-level subscription, device_id = b"").
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityUser {
			continue
		}
		var status uint64 = 1
		if rawS, hasS := fields[oplog.UserStatus]; hasS {
			_ = cbor.Unmarshal(rawS, &status)
		}
		if status != 1 {
			continue
		}
		uid := []byte(ek.ID)
		if len(uid) != creds.UserIDSize {
			continue
		}
		for _, ss := range secrets {
			_, candidate, err := sync.SubToken(ss, uid, nil)
			if err == nil && len(candidate) == len(tok) && subtle.ConstantTimeCompare([]byte(candidate), []byte(tok)) == 1 {
				return uid, nil, true
			}
		}
	}
	// Check active devices of active users.
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityDevice {
			continue
		}
		var uid []byte
		if raw, has := fields[oplog.DeviceUser]; has {
			_ = cbor.Unmarshal(raw, &uid)
		}
		if len(uid) != creds.UserIDSize {
			continue
		}
		uFields, uok := st.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(uid)}]
		if !uok {
			continue
		}
		var status uint64 = 1
		if rawS, hasS := uFields[oplog.UserStatus]; hasS {
			_ = cbor.Unmarshal(rawS, &status)
		}
		if status != 1 {
			continue
		}
		did := []byte(ek.ID)
		for _, ss := range secrets {
			_, candidate, err := sync.SubToken(ss, uid, did)
			if err == nil && len(candidate) == len(tok) && subtle.ConstantTimeCompare([]byte(candidate), []byte(tok)) == 1 {
				return uid, did, true
			}
		}
	}
	return nil, nil, false
}

func (s *Server) oplogState() (*oplog.State, error) {
	st, err := s.cfg.Store.OplogState(hlc.New(s.cfg.Clock.Now(), 0))
	if err != nil {
		return nil, sync.ErrUnavailable
	}
	return st, nil
}

func (s *Server) rawOps() [][]byte {
	hashes := s.cfg.Store.OpHashes()
	rawOps := make([][]byte, 0, len(hashes))
	for _, h := range hashes {
		copies, ok := s.cfg.Store.GetOps(h)
		if !ok || len(copies) == 0 {
			continue
		}
		rawOps = append(rawOps, copies[0])
	}
	return rawOps
}

func deriveBundleToken(subSecret, userID, deviceID []byte) ([]byte, string, error) {
	return sync.BundleToken(subSecret, userID, deviceID)
}

func isCBORContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && mt == "application/cbor"
}

func parseBearerToken(authHdr string) string {
	const prefix = "Bearer "
	if len(authHdr) <= len(prefix) || !strings.EqualFold(authHdr[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(authHdr[len(prefix):])
}

func readLimitedBody(r io.Reader, maxBytes int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, &sync.Error{Code: sync.CodeBadCBOR, HTTPStatus: sync.HTTPStatusBadRequest, Detail: "read body failed"}
	}
	if len(b) > maxBytes {
		return nil, sync.ErrPayloadTooLarge
	}
	return b, nil
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func writeCBORRaw(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/cbor")
	w.WriteHeader(status)
	_, _ = w.Write(body) //nolint:gosec // G705: application/cbor binary payload, not HTML
}

func writeCBORError(w http.ResponseWriter, err error) {
	status := sync.HTTPStatusOf(err)
	code := sync.Code(err)
	var detail string
	if c := cbor.ErrorCode(err); c != "" && code == c {
		code = sync.CodeBadCBOR
		detail = c
	} else {
		var se *sync.Error
		if errors.As(err, &se) {
			detail = se.Detail
		}
	}
	if code == "" {
		code = sync.CodeUnavailable
	}
	er := &sync.ErrorResponse{
		Version: sync.ProtocolVersion,
		Code:    code,
		Detail:  detail,
	}
	b, encErr := er.Encode()
	if encErr != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	writeCBORRaw(w, status, b)
}
