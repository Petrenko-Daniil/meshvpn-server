// Package authority implements the v1 HTTPS/TLS 1.3 + canonical CBOR
// authority server and peer anti-entropy sync loop (ADR-0031,
// spec/proto/authority/README.md).
package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	gosync "sync"
	"sync/atomic"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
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
	// RateLimiter enforces authenticated endpoint limits and per-token
	// subscription limits; nil uses sync.DefaultRateLimits().
	RateLimiter *sync.RateLimiter
	// PreAuthRateLimits configures the isolated pre-auth and failed-auth
	// limiter; nil uses sync.DefaultRateLimits(). It does not inherit custom
	// rules from RateLimiter.
	PreAuthRateLimits *sync.RateLimits
	NegCache          *sync.NegativeCache
	Compiler          Compiler
	Secrets           SecretsSnapshot
	Logger            *slog.Logger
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
	// DataDir optionally persists authority-local metadata (per-audience
	// firstSeq thresholds) in SQLite so restarts with unchanged
	// compile inputs do not force every device to recompile its bundle.
	// When empty, firstSeq is kept in memory only.
	DataDir string
	// SubscriptionUpdateIntervalHours sets the profile-update-interval header
	// returned by handleGetSubscription; <= 0 defaults to 12 hours.
	SubscriptionUpdateIntervalHours int
	// APIPaths lists accepted secret base paths for the authority API (current
	// first, for rotation; ADR-0043, spec/proto/authority/README.md §2.6).
	// Must be set together with SubPaths, or nil together with it, in which
	// case both keep serving at the root ("") with a warning.
	APIPaths []string
	// SubPaths lists accepted secret base paths for GetSubscription (current
	// first, for rotation). Must be set together with APIPaths, or nil
	// together with it; see APIPaths.
	SubPaths []string
	// SiteDir is an optional absolute path to a static site served for
	// requests outside API and subscription paths. Empty serves a plain 404.
	SiteDir string
	// MaxConcurrentCompiles caps simultaneous bundle/subscription compilations
	// to bound peak memory during reconnect storms; <= 0 uses a sensible default.
	MaxConcurrentCompiles int
	// MaxCompileQueue caps requests waiting for a compile slot before returning
	// 503 Service Unavailable with Retry-After; <= 0 uses a sensible default.
	MaxCompileQueue int
}

const (
	defaultSubUpdateIntervalHours = 12
	defaultReadHeaderTimeout      = 5 * time.Second
	defaultReadTimeout            = 15 * time.Second
	defaultWriteTimeout           = 45 * time.Second
	defaultIdleTimeout            = 60 * time.Second
	defaultMaxHeaderBytes         = 32 << 10
	defaultMaxCompileQueue        = 256
	defaultCompileQueueWait       = 2 * time.Second
	defaultMaxInFlightRequests    = 1024
	// maxConnections bounds live connections per listener, including TLS
	// handshakes and idle keep-alive clients. It stays well above the polling
	// population (1000+ users) and below the unit's LimitNOFILE.
	maxConnections = 8192
)

// Server serves the six v1 authority endpoints over HTTPS/TLS 1.3 and runs
// periodic and triggered anti-entropy sync against peer authorities.
type Server struct {
	cfg               ServerConfig
	auth              *sync.Authority
	hlcClock          *hlc.Clock
	popStore          *pop.Store
	failedAuthLimiter *preAuthLimiter
	compileSem        chan struct{}
	compileQueueSem   chan struct{}
	compileQueueWait  time.Duration
	inFlightSem       chan struct{}
	log               *slog.Logger
	apiPaths          []string
	subPaths          []string
	site              http.Handler

	mu               gosync.Mutex
	secrets          SecretsSnapshot
	secretsVer       uint64
	secretsVerAtomic atomic.Uint64
	lastSeq          map[string]uint64 // audienceKey -> monotonic Seq
	// firstSeq is the Seq of the first bundle this process issued to an
	// audience. Compile inputs outside the log (overlay, chains, probe
	// sink: meshd config) are fixed for the process, so only a bundle with
	// Seq >= firstSeq is known to reflect them (issue #22).
	// firstIssuedAt records the earliest authority timestamp (Unix ms) at
	// which a bundle with Seq >= firstSeq[audKey] was issued, so
	// BundleNotModified stops once half of BundleTTL has elapsed.
	firstSeq          map[string]uint64
	firstIssuedAt     map[string]int64
	firstSeqVer       uint64
	bundleEpoch       uint64
	pendingClearFirst bool
	pendingSeqUpserts map[string]seqRowUpdate
	pendingSeqDeletes map[string]struct{}
	lastPruneOpsDig   crypto.Hash
	hasPrunedSeq      bool

	// metaMu serializes seqStore write leadership and coordinates group
	// commit; never acquire mu while holding metaMu.
	compileConfigDigest string
	secretsDigest       string // guarded by mu
	seqStore            *seqStore
	metaMu              gosync.Mutex
	metaCond            *gosync.Cond
	persistedVer        uint64
	persistActive       bool
	persistTarget       uint64
	persistDoneGen      uint64
	writeSeqBatchFn     func(batch seqBatch) error // test hook; nil uses seqStore.ApplyBatch

	// snap caches compiled compile.State and O(1) token indexes; never
	// acquire mu while holding snapMu or snapFlightMu. Lock order:
	// snapFlightMu -> snapMu.
	indexKey            [32]byte
	snapMu              gosync.RWMutex
	snap                *authoritySnapshot
	snapFlightMu        gosync.Mutex
	snapFlights         map[snapshotKey]*snapshotFlight
	lastDepletedCheckMs atomic.Int64

	// nodeOpCache caches op entity classification for DefaultCompiler node
	// bundles so node sync does not re-decode user/device ops on every fetch;
	// leaf lock, never acquire mu or snapMu while holding nodeOpCacheMu.
	nodeOpCacheMu gosync.Mutex
	nodeOpCache   *nodeOpCache

	// seatProjCache caches oplog.SeatProjection for DefaultCompiler node
	// bundles when Snapshots != nil so gateway seat evaluation does not
	// re-decode the full oplog on every node bundle fetch; leaf lock, never
	// acquire mu or snapMu while holding seatProjMu.
	seatProjMu    gosync.Mutex
	seatProjCache *seatProjCache

	// authListCache caches candidate EntityAuthorityList ops and the winning
	// valid op bytes (ADR-0042); leaf lock, never acquire mu or snapMu while
	// holding authListMu.
	authListMu    gosync.Mutex
	authListCache *authorityListCache

	ln      net.Listener
	httpSrv *http.Server
	pubLn   net.Listener
	pubSrv  *http.Server
	// Unexported HTTP server timeout overrides for loopback tests.
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	idleTimeout       time.Duration
	syncCh            chan struct{}
	syncMu            gosync.Mutex
	syncStart         int
	inFlight          map[string]bool
	wg                gosync.WaitGroup
	stopOnce          gosync.Once
	cancelRun         context.CancelFunc

	leaseMu        gosync.Mutex
	leaseCh        chan struct{}
	leasePending   map[string]int64 // lease id -> clock ms a relocation is due
	leaseWakeTimer env.Timer
	leaseWakeAt    int64
	leaseWakeFired atomic.Bool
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
	if cfg.SubscriptionUpdateIntervalHours <= 0 {
		cfg.SubscriptionUpdateIntervalHours = defaultSubUpdateIntervalHours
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
	apiPaths, subPaths, err := resolveServerBasePaths(cfg.APIPaths, cfg.SubPaths, cfg.Logger)
	if err != nil {
		return nil, err
	}
	if cfg.SiteDir != "" {
		if strings.TrimSpace(cfg.SiteDir) == "" {
			return nil, errors.New("authority: site_dir cannot be whitespace")
		}
		if !filepath.IsAbs(cfg.SiteDir) {
			return nil, errors.New("authority: site_dir must be an absolute path")
		}
	}
	site := newSiteHandler(cfg.SiteDir, cfg.Logger)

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

	var indexKey [32]byte
	if _, err := io.ReadFull(cfg.Rand, indexKey[:]); err != nil {
		return nil, fmt.Errorf("authority: token index key: %w", err)
	}

	cfgDigest := compileConfigDigest(cfg.Compiler)
	secDigest := secretsConfigDigest(cfg.Secrets)
	firstSeq := make(map[string]uint64)
	firstIssuedAt := make(map[string]int64)
	lastSeq := make(map[string]uint64)
	var ss *seqStore
	if cfg.DataDir != "" {
		ss, firstSeq, firstIssuedAt, lastSeq = openSeqStore(cfg.DataDir, cfg.NetworkID, cfgDigest, secDigest, cfg.BundleTTL.Milliseconds(), cfg.Logger)
		if ss == nil {
			return nil, errors.New("authority: cannot load durable audience sequences")
		}
		for k, v := range firstSeq {
			if lastSeq[k] < v {
				lastSeq[k] = v
			}
		}
	}

	preAuthLimits := sync.DefaultRateLimits()
	if cfg.PreAuthRateLimits != nil {
		preAuthLimits = *cfg.PreAuthRateLimits
	}
	maxCompiles := cfg.MaxConcurrentCompiles
	if maxCompiles <= 0 {
		maxCompiles = min(max(runtime.GOMAXPROCS(0)*2, 16), 32)
	}
	maxCompileQueue := cfg.MaxCompileQueue
	if maxCompileQueue <= 0 {
		maxCompileQueue = defaultMaxCompileQueue
	}

	s := &Server{
		cfg:                 cfg,
		hlcClock:            hlc.NewClock(cfg.Clock.Now),
		popStore:            popStore,
		failedAuthLimiter:   newPreAuthLimiter(cfg.Clock, preAuthLimits, sync.DefaultMaxRateLimitBuckets),
		compileSem:          make(chan struct{}, maxCompiles),
		compileQueueSem:     make(chan struct{}, maxCompileQueue),
		compileQueueWait:    defaultCompileQueueWait,
		inFlightSem:         make(chan struct{}, defaultMaxInFlightRequests),
		log:                 cfg.Logger,
		apiPaths:            apiPaths,
		subPaths:            subPaths,
		site:                site,
		secrets:             cfg.Secrets,
		secretsDigest:       secDigest,
		seqStore:            ss,
		lastSeq:             lastSeq,
		firstSeq:            firstSeq,
		firstIssuedAt:       firstIssuedAt,
		pendingSeqUpserts:   make(map[string]seqRowUpdate),
		pendingSeqDeletes:   make(map[string]struct{}),
		compileConfigDigest: cfgDigest,
		indexKey:            indexKey,
		syncCh:              make(chan struct{}, 1),
		inFlight:            make(map[string]bool),
		leaseCh:             make(chan struct{}, 1),
	}
	s.metaCond = gosync.NewCond(&s.metaMu)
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
	secDigest := secretsConfigDigest(sec)
	s.mu.Lock()
	s.secrets = sec
	s.secretsDigest = secDigest
	s.secretsVer++
	s.secretsVerAtomic.Store(s.secretsVer)
	// Invalidate firstSeq so callers holding pre-rotation bundles receive a
	// fresh BundleOK carrying the new generation's credentials/tokens.
	s.firstSeq = make(map[string]uint64)
	s.firstIssuedAt = make(map[string]int64)
	s.markClearFirstSeqLocked()
	var ver uint64
	if s.cfg.DataDir != "" {
		s.firstSeqVer++
		ver = s.firstSeqVer
	}
	s.mu.Unlock()
	s.snapMu.Lock()
	s.snap = nil
	s.snapMu.Unlock()
	if s.cfg.DataDir != "" {
		s.persistFirstSeq(ver)
	}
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
	s.firstIssuedAt = make(map[string]int64)
	s.markClearFirstSeqLocked()
	var ver uint64
	if s.cfg.DataDir != "" {
		s.firstSeqVer++
		ver = s.firstSeqVer
	}
	s.mu.Unlock()
	if s.cfg.DataDir != "" {
		s.persistFirstSeq(ver)
	}
}

func (s *Server) markClearFirstSeqLocked() {
	s.bundleEpoch++
	s.pendingClearFirst = true
	for k, u := range s.pendingSeqUpserts {
		if u.hasLast {
			u.hasFirst = false
			u.firstSeq = 0
			u.firstIssuedAt = 0
			s.pendingSeqUpserts[k] = u
		} else {
			delete(s.pendingSeqUpserts, k)
		}
	}
}

func (s *Server) queueFirstSeqUpsertLocked(audKey string, seq uint64, issuedAt int64) {
	if s.pendingSeqUpserts == nil {
		s.pendingSeqUpserts = make(map[string]seqRowUpdate)
	}
	u := s.pendingSeqUpserts[audKey]
	u.firstSeq = seq
	u.firstIssuedAt = issuedAt
	u.hasFirst = true
	s.pendingSeqUpserts[audKey] = u
	delete(s.pendingSeqDeletes, audKey)
}

func (s *Server) queueLastSeqUpsertLocked(audKey string, seq uint64) {
	if s.pendingSeqUpserts == nil {
		s.pendingSeqUpserts = make(map[string]seqRowUpdate)
	}
	u := s.pendingSeqUpserts[audKey]
	if !u.hasLast || seq > u.lastSeq {
		u.lastSeq = seq
		u.hasLast = true
	}
	s.pendingSeqUpserts[audKey] = u
	delete(s.pendingSeqDeletes, audKey)
}

func (s *Server) pruneAudienceSeq(ost *oplog.State, opsDig crypto.Hash) {
	if ost == nil {
		return
	}
	s.mu.Lock()
	if s.hasPrunedSeq && s.lastPruneOpsDig == opsDig {
		s.mu.Unlock()
		return
	}
	s.lastPruneOpsDig = opsDig
	s.hasPrunedSeq = true

	var toDelete []string
	seen := make(map[string]struct{})
	check := func(k string) {
		if _, done := seen[k]; done {
			return
		}
		seen[k] = struct{}{}
		if isAudiencePermanentlyGone(ost, k) {
			toDelete = append(toDelete, k)
		}
	}
	for k := range s.firstSeq {
		check(k)
	}
	for k := range s.firstIssuedAt {
		check(k)
	}
	for k := range s.lastSeq {
		check(k)
	}
	if len(toDelete) == 0 {
		s.mu.Unlock()
		return
	}
	if s.pendingSeqDeletes == nil {
		s.pendingSeqDeletes = make(map[string]struct{}, len(toDelete))
	}
	for _, k := range toDelete {
		delete(s.firstSeq, k)
		delete(s.firstIssuedAt, k)
		delete(s.lastSeq, k)
		delete(s.pendingSeqUpserts, k)
		s.pendingSeqDeletes[k] = struct{}{}
	}
	var ver uint64
	if s.cfg.DataDir != "" {
		s.firstSeqVer++
		ver = s.firstSeqVer
	}
	s.mu.Unlock()
	if s.cfg.DataDir != "" {
		s.persistFirstSeq(ver)
	}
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

func (s *Server) newHTTPServer(handler http.Handler, tlsCfg *tls.Config) *http.Server {
	rht := s.readHeaderTimeout
	if rht <= 0 {
		rht = defaultReadHeaderTimeout
	}
	rt := s.readTimeout
	if rt <= 0 {
		rt = defaultReadTimeout
	}
	wt := s.writeTimeout
	if wt <= 0 {
		wt = max(defaultWriteTimeout, s.cfg.SyncOpsTimeout+15*time.Second)
	}
	it := s.idleTimeout
	if it <= 0 {
		it = defaultIdleTimeout
	}
	// Bound live connections including TLS handshakes and idle clients.
	// Keep the listener's concrete *tls.Conn for net/http HTTP/2 support.
	var connMu gosync.Mutex
	connections := make(map[net.Conn]struct{})
	return &http.Server{
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				connMu.Lock()
				if len(connections) >= maxConnections {
					connMu.Unlock()
					_ = c.Close()
					return
				}
				connections[c] = struct{}{}
				connMu.Unlock()
			case http.StateClosed, http.StateHijacked:
				connMu.Lock()
				delete(connections, c)
				connMu.Unlock()
			}
		},
		Handler:           handler,
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: rht,
		ReadTimeout:       rt,
		WriteTimeout:      wt,
		IdleTimeout:       it,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
		TLSConfig:         tlsCfg,
	}
}

func (s *Server) acquireCompileSlot(ctx context.Context) (func(), bool) {
	if s.compileSem == nil {
		return func() {}, true
	}
	select {
	case s.compileSem <- struct{}{}:
		return func() { <-s.compileSem }, true
	default:
	}
	if s.compileQueueSem != nil {
		select {
		case s.compileQueueSem <- struct{}{}:
		default:
			return nil, false
		}
		defer func() { <-s.compileQueueSem }()
	}
	waitDur := s.compileQueueWait
	if waitDur <= 0 {
		waitDur = defaultCompileQueueWait
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case s.compileSem <- struct{}{}:
		return func() { <-s.compileSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func (s *Server) tryAcquireInFlight() bool {
	if s.inFlightSem == nil {
		return true
	}
	select {
	case s.inFlightSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) releaseInFlight() {
	if s.inFlightSem == nil {
		return
	}
	<-s.inFlightSem
}

const depletedSnapshotRefreshInterval = 5 * time.Second

func (s *Server) cachedSnapshot() *authoritySnapshot {
	s.snapMu.RLock()
	snap := s.snap
	s.snapMu.RUnlock()
	return snap
}

// snapshotPossiblyStale reports whether cheap O(1) store/secret signals
// indicate snap may no longer reflect the latest committed ops, chain head,
// or secret generation, without invoking Store.OpsDigest or StateDigest.
func (s *Server) snapshotPossiblyStale(snap *authoritySnapshot) bool {
	if snap == nil {
		return true
	}
	if s.secretsVerAtomic.Load() != snap.key.secretsVer {
		return true
	}
	if s.cfg.Store != nil {
		head, hasHead := s.cfg.Store.ChainHead()
		if hasHead != snap.key.hasHead || head != snap.key.chainHead {
			return true
		}
		if s.cfg.Store.OpCount() != snap.key.opCount {
			return true
		}
	}
	return false
}

// snapshotForDepletedAuth refreshes s.snap when a credential misses the cached
// snapshot behind an exhausted IP/subnet bucket and either O(1) store signals
// changed (OpCount, ChainHead, secretsVer) or a bounded refresh interval has
// elapsed (catching future-dated op activations). Steady-state unknown floods
// incur zero OpsDigest/StateDigest calls.
func (s *Server) snapshotForDepletedAuth(snap *authoritySnapshot) *authoritySnapshot {
	if snap == nil || s.cfg.Store == nil {
		return snap
	}
	nowMs := s.cfg.Clock.Now()
	if !s.snapshotPossiblyStale(snap) {
		prev := s.lastDepletedCheckMs.Load()
		last := max(snap.builtAtMs, prev)
		if nowMs <= last || nowMs-last < depletedSnapshotRefreshInterval.Milliseconds() {
			return snap
		}
		if !s.lastDepletedCheckMs.CompareAndSwap(prev, nowMs) {
			return snap
		}
	}
	fresh, err := s.snapshot(nowMs)
	if err != nil {
		return snap
	}
	return fresh
}

// cachedCredentialKnown checks whether the request presents a credential that
// is known in the in-memory chain state or authoritySnapshot. When the cached
// snapshot misses, it refreshes via singleflight only if cheap O(1) signals
// indicate store mutations (new ops/AUMs/secrets) or the bounded periodic
// interval elapsed, so new devices, unsuspended users, and newly registered
// nodes behind an exhausted NAT/CDN IP are not stuck behind 429 while steady-
// state unknown-credential floods never touch OpsDigest. Returns true when no
// snapshot has been built yet so cold-start legitimate requests are never
// dropped.
func (s *Server) cachedCredentialKnown(r *http.Request, allowBearer, checkSubToken bool, rawSubToken string) bool {
	if checkSubToken {
		if len(rawSubToken) != subTokenEncodedLen {
			return false
		}
		snap := s.cachedSnapshot()
		if snap == nil {
			return true
		}
		if _, _, ok := snap.matchSubToken(rawSubToken); ok {
			return true
		}
		fresh := s.snapshotForDepletedAuth(snap)
		if fresh == snap {
			return false
		}
		_, _, ok := fresh.matchSubToken(rawSubToken)
		return ok
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		edPub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || len(edPub) != ed25519.PublicKeySize {
			return false
		}
		if s.cfg.Store != nil {
			if head, hasHead := s.cfg.Store.ChainHead(); hasHead {
				if cs, ok := s.cfg.Store.ChainState(head); ok {
					kid := chain.KeyIDOf(chain.KeyTypeEd25519, edPub)
					if _, rev := cs.Revoked(kid); !rev {
						if kd, active := cs.Key(kid); active {
							if kd.NotAfter == 0 || nowHLCFromMs(s.cfg.Clock.Now()) <= kd.NotAfter {
								return true
							}
						}
					}
				}
			}
		}
		snap := s.cachedSnapshot()
		if snap == nil {
			return true
		}
		if _, err := snap.matchNodeSignKey(edPub); err == nil {
			return true
		}
		fresh := s.snapshotForDepletedAuth(snap)
		if fresh == snap {
			return false
		}
		_, err := fresh.matchNodeSignKey(edPub)
		return err == nil
	}
	return allowBearer && s.cachedBearerKnown(r)
}

func (s *Server) cachedBearerKnown(r *http.Request) bool {
	tok := parseBearerToken(r.Header.Get("Authorization"))
	if len(tok) != bundleTokenEncodedLen {
		return false
	}
	snap := s.cachedSnapshot()
	if snap == nil {
		return true
	}
	if _, ok := snap.matchBundleToken(tok); ok {
		return true
	}
	fresh := s.snapshotForDepletedAuth(snap)
	if fresh == snap {
		return false
	}
	_, ok := fresh.matchBundleToken(tok)
	return ok
}

// Start binds the TLS 1.3 HTTPS listener(s) and starts the peer sync loop.
func (s *Server) Start(ctx context.Context) error {
	leafReloader, err := newEd25519CertReloader(s.cfg.SignKey, s.cfg.Rand, s.cfg.Clock, s.log, defaultEd25519RenewBefore)
	if err != nil {
		return fmt.Errorf("authority: build tls cert: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: leafReloader.GetCertificate,
		ClientAuth:     tls.RequestClientCert,
	}
	ln, err := tls.Listen("tcp", s.cfg.ListenAddr, tlsCfg)
	if err != nil {
		return fmt.Errorf("authority: listen %s: %w", s.cfg.ListenAddr, err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.ln = ln
	s.cancelRun = cancel
	s.httpSrv = s.newHTTPServer(s.Handler(), tlsCfg)
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Warn("authority http serve error", "err", err)
		}
	}()

	if s.cfg.PublicSubListenAddr != "" {
		if err := s.startPublicSubListener(leafReloader); err != nil {
			_ = s.Close()
			return err
		}
	}

	// Always run the peer sync loop so an authority with no static
	// authority.peers starts syncing automatically once an AuthorityList op
	// adds peers (ADR-0042 §2.5).
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.peerSyncLoop(runCtx)
	}()
	if s.cfg.LeaseInterval > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.leaseLoop(runCtx)
		}()
	}
	return nil
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func resolveServerBasePaths(apiCfg, subCfg []string, log *slog.Logger) (apiPaths, subPaths []string, err error) {
	checkList := func(name string, in []string) error {
		if in == nil {
			return nil
		}
		if len(in) == 0 {
			return fmt.Errorf("authority: %s must not be empty when set", name)
		}
		seen := make(map[string]struct{}, len(in))
		for i, p := range in {
			if err := config.ValidateSecretBasePath(p); err != nil {
				return fmt.Errorf("authority: %s[%d]: %w", name, i, err)
			}
			if _, dup := seen[p]; dup {
				return fmt.Errorf("authority: %s[%d]: duplicate path", name, i)
			}
			seen[p] = struct{}{}
		}
		return nil
	}
	if err := checkList("api_paths", apiCfg); err != nil {
		return nil, nil, err
	}
	if err := checkList("sub_paths", subCfg); err != nil {
		return nil, nil, err
	}
	apiSet := make(map[string]struct{}, len(apiCfg))
	for _, p := range apiCfg {
		if p != "" {
			apiSet[p] = struct{}{}
		}
	}
	for i, q := range subCfg {
		if q == "" {
			continue
		}
		if _, conflict := apiSet[q]; conflict {
			return nil, nil, fmt.Errorf("authority: sub_paths[%d] must not equal an api_paths entry", i)
		}
	}

	// ADR-0043 §2.6 lets an *existing* configuration that predates the ADR and
	// has neither list set keep serving at the root across an upgrade, so that
	// upgrading cuts nobody off. Setting only one of the two lists is never
	// that case: it is a new installation that only partly adopted ADR-0043,
	// which would otherwise fall back to silently serving the unset side at
	// the root with nothing but a log line (the defect the project lead asked
	// to close). Require both to be configured, or neither.
	if (apiCfg == nil) != (subCfg == nil) {
		return nil, nil, errors.New("authority: api_paths and sub_paths must both be configured, or both left unset for legacy root serving (ADR-0043 §2.6); setting only one is not supported")
	}

	if apiCfg == nil {
		apiPaths = []string{""}
		log.Warn("authority.api_paths is not configured; serving API at root (legacy compatibility, does not meet ADR-0043)")
	} else {
		apiPaths = slices.Clone(apiCfg)
		if slices.Contains(apiPaths, "") {
			log.Warn("authority.api_paths includes the root path for migration (ADR-0043 §2.6); remove \"\" after migrating callers")
		}
	}
	if subCfg == nil {
		subPaths = []string{""}
		log.Warn("authority.sub_paths is not configured; serving subscriptions at root (legacy compatibility, does not meet ADR-0043)")
	} else {
		subPaths = slices.Clone(subCfg)
		if slices.Contains(subPaths, "") {
			log.Warn("authority.sub_paths includes the root path for migration (ADR-0043 §2.6); remove \"\" after migrating callers")
		}
	}
	return apiPaths, subPaths, nil
}

func (s *Server) publicSubHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		class, endpoint := classifyRequestPath(nil, s.subPaths, listenerSub, rawRequestPath(r))
		if class == routeClassSubscription {
			if !s.tryAcquireInFlight() {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}
			defer s.releaseInFlight()
			s.handleGetSubscription(w, cloneRequestWithEndpoint(r, endpoint))
			return
		}
		s.site.ServeHTTP(w, r)
	})
}

func (s *Server) startPublicSubListener(leafReloader *ed25519CertReloader) error {
	if (s.cfg.PublicTLSCertPath != "") != (s.cfg.PublicTLSKeyPath != "") {
		return errors.New("authority: public_sub_listen_addr requires both tls_cert_path and tls_key_path or neither")
	}
	var pubTLSCfg *tls.Config
	if s.cfg.PublicTLSCertPath != "" && s.cfg.PublicTLSKeyPath != "" {
		reloader, err := newFileCertReloader(s.cfg.PublicTLSCertPath, s.cfg.PublicTLSKeyPath, s.cfg.Clock, s.log, defaultTLSCertCheckInterval)
		if err != nil {
			return err
		}
		pubTLSCfg = &tls.Config{
			MinVersion:     tls.VersionTLS13,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: reloader.GetCertificate,
		}
	} else {
		if !isLoopbackListenAddr(s.cfg.PublicSubListenAddr) {
			return fmt.Errorf("authority: public_sub_listen_addr %q requires tls_cert_path and tls_key_path on a non-loopback address", s.cfg.PublicSubListenAddr)
		}
		pubTLSCfg = &tls.Config{
			MinVersion:     tls.VersionTLS13,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: leafReloader.GetCertificate,
		}
	}
	ln, err := tls.Listen("tcp", s.cfg.PublicSubListenAddr, pubTLSCfg)
	if err != nil {
		return fmt.Errorf("authority: listen public sub %s: %w", s.cfg.PublicSubListenAddr, err)
	}

	s.mu.Lock()
	s.pubLn = ln
	s.pubSrv = s.newHTTPServer(s.publicSubHandler(), pubTLSCfg)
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
		s.stopLeaseWake()
		if s.seqStore != nil {
			if cerr := s.seqStore.Close(); err == nil {
				err = cerr
			}
		}
	})
	return err
}

// Handler returns the HTTP handler for all v1 authority endpoints, wrapped by
// the constant-time secret base path router (ADR-0043, spec §2.6).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(sync.PathSubmitOp, s.handleSubmitOp)
	mux.HandleFunc(sync.PathSyncDigest, s.handleSyncDigest)
	mux.HandleFunc(sync.PathSyncOps, s.handleSyncOps)
	mux.HandleFunc(sync.PathGetBundle, s.handleGetBundle)
	mux.HandleFunc(sync.PathGetBundleChallenge, s.handleGetBundleChallenge)
	mux.HandleFunc(sync.PathHealth, s.handleHealth)
	// GetSubscription is deliberately not registered on this mux: it is never
	// an API endpoint (ADR-0043 §2.1). classifyRequestPath never classifies a
	// subscription-shaped path as API, so requests reach handleGetSubscription
	// only through the routeClassSubscription case below, under a subscription
	// base path.
	mux.HandleFunc("/", s.handleNotFound)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		class, endpoint := classifyRequestPath(s.apiPaths, s.subPaths, listenerMain, rawRequestPath(r))
		switch class {
		case routeClassAPI:
			if !isKnownAPIEndpoint(endpoint) {
				s.handleNotFound(w, r)
				return
			}
			if !s.tryAcquireInFlight() {
				w.Header().Set("Retry-After", "1")
				writeCBORError(w, sync.ErrUnavailable)
				return
			}
			defer s.releaseInFlight()
			mux.ServeHTTP(w, cloneRequestWithEndpoint(r, endpoint))
		case routeClassSubscription:
			if !s.tryAcquireInFlight() {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}
			defer s.releaseInFlight()
			s.handleGetSubscription(w, cloneRequestWithEndpoint(r, endpoint))
		default:
			s.site.ServeHTTP(w, r)
		}
	})
}

func (s *Server) handleNotFound(w http.ResponseWriter, _ *http.Request) {
	writeCBORError(w, sync.ErrNotFound)
}

func (s *Server) handleSubmitOp(w http.ResponseWriter, r *http.Request) {
	if depleted, retry := s.failedAuthDepleted(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); depleted && !s.cachedCredentialKnown(r, false, false, "") {
		writeRateLimitedCBOR(w, retry)
		return
	}
	caller, authErr := s.authenticateRequest(r, false)
	if authErr != nil && !errors.Is(authErr, sync.ErrUnauthorized) {
		if !errors.Is(authErr, sync.ErrUnavailable) {
			if ok, retry := s.allowFailedAuth(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); !ok {
				writeRateLimitedCBOR(w, retry)
				return
			}
		}
		writeCBORError(w, authErr)
		return
	}
	// Reject unauthenticated/unauthorized callers before revealing accepted
	// method/content-type or reading the body; bootstrap is only possible
	// with an mTLS cert while the store has no head.
	if authErr == nil {
		switch caller.Role {
		case sync.CallerAdmin, sync.CallerPeerAuthority:
		case sync.CallerAnonymous:
			if ok, retry := s.allowFailedAuth(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); !ok {
				writeRateLimitedCBOR(w, retry)
				return
			}
			writeCBORError(w, sync.ErrUnauthorized)
			return
		default:
			writeCBORError(w, sync.ErrForbidden)
			return
		}
	} else if _, hasHead := s.cfg.Store.ChainHead(); hasHead || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		if ok, retry := s.allowFailedAuth(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
		writeCBORError(w, authErr)
		return
	} else {
		// Bootstrap window (!hasHead with client cert): enforce pre-auth rate
		// limiting BEFORE reading up to 256 KiB or verifying CBOR/Ed25519.
		if ok, retry := s.allowFailedAuth(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
	}
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed})
		return
	}
	if !hasSingleCBORContentType(r.Header) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType})
		return
	}
	body, err := readLimitedBody(w, r, sync.MaxSubmitOpRequestBytes)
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
	kd, active := cs.Key(kid)
	if !active {
		return sync.Caller{}, false
	}
	if kd.NotAfter != 0 && nowHLCFromMs(s.cfg.Clock.Now()) > kd.NotAfter {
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
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed})
		return
	}
	host := remoteHost(r.RemoteAddr)
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		if ok, retry := s.allowAnonymousHealth(host); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
		b, err := s.auth.Health(sync.Caller{Role: sync.CallerAnonymous}).Encode()
		if err != nil {
			writeCBORError(w, err)
			return
		}
		writeCBORRaw(w, sync.HTTPStatusOK, b)
		return
	}
	if depleted, retry := s.failedAuthDepleted(sync.EndpointHealth, "health-ip", "health-subnet", host); depleted && !s.cachedCredentialKnown(r, false, false, "") {
		writeRateLimitedCBOR(w, retry)
		return
	}
	caller, authErr := s.authenticateRequest(r, false)
	if authErr != nil || caller.Role == sync.CallerAnonymous {
		if ok, retry := s.allowFailedAuth(sync.EndpointHealth, "health-ip", "health-subnet", host); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
		b, err := s.auth.Health(sync.Caller{Role: sync.CallerAnonymous}).Encode()
		if err != nil {
			writeCBORError(w, err)
			return
		}
		writeCBORRaw(w, sync.HTTPStatusOK, b)
		return
	}
	res := s.auth.HandleHealthRawResult(caller)
	setRetryAfter(w, res.Status, res.RetryAfter)
	writeCBORRaw(w, res.Status, res.Body)
}

func (s *Server) handleCBORPost(w http.ResponseWriter, r *http.Request, maxBytes int, fn func(sync.Caller, []byte) sync.RawResult) {
	if depleted, retry := s.failedAuthDepleted(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); depleted && !s.cachedCredentialKnown(r, false, false, "") {
		writeRateLimitedCBOR(w, retry)
		return
	}
	caller, authErr := s.authenticateRequest(r, false)
	if authErr != nil {
		if !errors.Is(authErr, sync.ErrUnavailable) {
			if ok, retry := s.allowFailedAuth(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); !ok {
				writeRateLimitedCBOR(w, retry)
				return
			}
		}
		writeCBORError(w, authErr)
		return
	}
	switch caller.Role {
	case sync.CallerAdmin, sync.CallerPeerAuthority:
	case sync.CallerAnonymous:
		if ok, retry := s.allowFailedAuth(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(r.RemoteAddr)); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
		writeCBORError(w, sync.ErrUnauthorized)
		return
	default:
		writeCBORError(w, sync.ErrForbidden)
		return
	}
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed})
		return
	}
	if !hasSingleCBORContentType(r.Header) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType})
		return
	}
	body, err := readLimitedBody(w, r, maxBytes)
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
	// Authenticate first when a bearer token is present so known active
	// devices are not blocked by unrelated strangers exhausting the IP or
	// subnet failed-auth budget. Only missing or invalid tokens charge them.
	host := remoteHost(r.RemoteAddr)
	if depleted, retry := s.failedAuthDepleted(sync.EndpointGetBundleChallengePreAuth, "ip", "subnet", host); depleted && !s.cachedBearerKnown(r) {
		writeRateLimitedCBOR(w, retry)
		return
	}
	var (
		dev     *deviceAuth
		authErr error = sync.ErrUnauthorized
	)
	if s.cfg.Store != nil && parseBearerToken(r.Header.Get("Authorization")) != "" {
		dev, authErr = s.authenticateDeviceBearer(r)
		if authErr != nil && !errors.Is(authErr, sync.ErrUnauthorized) {
			writeCBORError(w, authErr)
			return
		}
	}
	if authErr != nil {
		if ok, retry := s.allowFailedAuth(sync.EndpointGetBundleChallengePreAuth, "ip", "subnet", host); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
		writeCBORError(w, authErr)
		return
	}
	devHex := hex.EncodeToString(dev.deviceID)
	if s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetBundleChallenge, sync.CallerDevice, devHex); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
	}
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed})
		return
	}
	if !hasSingleCBORContentType(r.Header) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType})
		return
	}

	raw, err := readLimitedBody(w, r, sync.MaxGetBundleChallengeRequestBytes)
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
	// Authenticate first when credentials are presented so known active
	// devices, nodes, peer authorities, and admins are not blocked by
	// unrelated strangers exhausting the IP or subnet failed-auth budget.
	host := remoteHost(r.RemoteAddr)
	if depleted, retry := s.failedAuthDepleted(sync.EndpointGetBundle, "bundle-ip", "bundle-subnet", host); depleted && !s.cachedCredentialKnown(r, true, false, "") {
		writeRateLimitedCBOR(w, retry)
		return
	}
	var (
		caller  sync.Caller
		dev     *deviceAuth
		authErr error = sync.ErrUnauthorized
	)
	if s.cfg.Store != nil && hasRequestCredentials(r, true) {
		caller, dev, authErr = s.authenticateRequestWithDevice(r, true)
		if errors.Is(authErr, sync.ErrUnavailable) {
			writeCBORError(w, authErr)
			return
		}
	}
	if authErr != nil {
		if ok, retry := s.allowFailedAuth(sync.EndpointGetBundle, "bundle-ip", "bundle-subnet", host); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
		writeCBORError(w, authErr)
		return
	}
	switch caller.Role {
	case sync.CallerNode, sync.CallerPeerAuthority, sync.CallerDevice, sync.CallerAdmin:
	case sync.CallerAnonymous:
		if ok, retry := s.allowFailedAuth(sync.EndpointGetBundle, "bundle-ip", "bundle-subnet", host); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
		writeCBORError(w, sync.ErrUnauthorized)
		return
	default:
		writeCBORError(w, sync.ErrForbidden)
		return
	}
	if s.cfg.RateLimiter != nil {
		if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetBundle, caller.Role, caller.ID); !ok {
			writeRateLimitedCBOR(w, retry)
			return
		}
	}
	if r.Method != http.MethodPost {
		writeCBORError(w, &sync.Error{Code: sync.CodeBadFormat, HTTPStatus: http.StatusMethodNotAllowed})
		return
	}
	if !hasSingleCBORContentType(r.Header) {
		writeCBORError(w, &sync.Error{Code: sync.CodeUnsupportedMediaType, HTTPStatus: sync.HTTPStatusUnsupportedMediaType})
		return
	}

	raw, err := readLimitedBody(w, r, sync.MaxGetBundleRequestBytes)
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
		var se *sync.Error
		if errors.As(err, &se) && se.RetryAfter > 0 {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", se.RetryAfter))
		}
		writeCBORError(w, err)
		return
	}
	out, err := resp.Encode()
	if err != nil {
		writeCBORError(w, err)
		return
	}
	s.warnLargeBundle(req.Audience, len(out))
	if len(out) > sync.MaxGetBundleResponseBytes {
		writeCBORError(w, &sync.Error{Code: sync.CodePayloadTooLarge, HTTPStatus: sync.HTTPStatusPayloadTooLarge, Detail: "bundle response exceeds 8 MiB"})
		return
	}
	writeCBORRaw(w, sync.HTTPStatusOK, out)
}

// bundleSizeWarnBytes is the GetBundle response size above which the authority
// warns: the hard limit is sync.MaxGetBundleResponseBytes, past which the
// audience stops receiving updates, revocations included.
const bundleSizeWarnBytes = 4 << 20

func (s *Server) warnLargeBundle(aud sync.Audience, size int) {
	if size <= bundleSizeWarnBytes {
		return
	}
	audID := hex.EncodeToString(aud.ID)
	if aud.Kind == sync.AudienceDevice {
		// Pseudonymize device_id with the per-process random indexKey so device
		// identities and bundle-fetch timestamps are never correlated in logs.
		audID = "dev:" + shortKeyedAudienceID(s.indexKey, aud.ID)
	}
	s.log.Warn("authority bundle response is large",
		"audience_kind", aud.Kind,
		"audience_id", audID,
		"bytes", size,
		"limit_bytes", sync.MaxGetBundleResponseBytes)
}

func shortKeyedAudienceID(key [32]byte, id []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("meshvpn/authority/log/device/v1\x00"))
	_, _ = h.Write(key[:])
	_, _ = h.Write(id)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:8])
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

	nowMs := s.cfg.Clock.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	notAfterHLC := hlc.New(nowMs+s.cfg.BundleTTL.Milliseconds(), 0).Uint64()

	ost, err := s.cfg.Store.OplogStateSnapshot(hlc.New(nowMs, 0))
	if err != nil || ost == nil {
		return nil, sync.ErrUnavailable
	}

	// Verify target audience entity exists and is not revoked.
	if err := checkAudienceStatus(ost, req.Audience); err != nil {
		return nil, err
	}
	s.pruneAudienceSeq(ost, opsDig)

	// Look up the winning valid AuthorityList op (ADR-0042, spec §4.8). If a
	// future-dated op crossed into now + MaxFutureMs without changing head or
	// opsDig, invalidate firstSeq so callers receive the new list immediately.
	authListRaw, _, _, _, authListTransition := s.authorityListCached(head, opsDig, opCount, nowMs, ost)
	if authListTransition {
		s.InvalidateBundles()
	}

	// §4.4 rule 2: not modified check. The authority's state includes its
	// local compile inputs and bundle freshness: a caller whose bundle
	// predates this process or has passed half of BundleTTL gets a fresh
	// bundle even when the log is unchanged so NotAfter keeps advancing.
	audKey := fmt.Sprintf("%d:%x", req.Audience.Kind, req.Audience.ID)
	halfTTLMs := s.cfg.BundleTTL.Milliseconds() / 2
	s.mu.Lock()
	first, issuedHere := s.firstSeq[audKey]
	firstIssuedAt, hasIssuedAt := s.firstIssuedAt[audKey]
	s.mu.Unlock()
	if issuedHere && hasIssuedAt && req.KnownSeq >= first &&
		bundleFresh(nowMs, firstIssuedAt, halfTTLMs) &&
		len(req.KnownChainHead) == crypto.HashSize && len(req.KnownOpsDigest) == crypto.HashSize &&
		bytes.Equal(req.KnownChainHead, head[:]) && bytes.Equal(req.KnownOpsDigest, opsDig[:]) {
		return &sync.GetBundleResponse{
			Version:   sync.ProtocolVersion,
			Status:    sync.BundleNotModified,
			ChainHead: bytes.Clone(head[:]),
			OpsDigest: bytes.Clone(opsDig[:]),
		}, nil
	}

	releaseCompile, ok := s.acquireCompileSlot(ctx)
	if !ok {
		return nil, &sync.Error{
			Code:       sync.CodeUnavailable,
			HTTPStatus: http.StatusServiceUnavailable,
			RetryAfter: 1,
		}
	}
	defer releaseCompile()

	chainPath, err := s.cfg.Store.ChainPath(head)
	if err != nil {
		return nil, err
	}
	chainState, _ := s.cfg.Store.ChainState(head)

	// §4.4 rule 3: monotonic Seq across authorities and restarts.
	s.mu.Lock()
	floor := max(s.lastSeq[audKey], s.firstSeq[audKey], req.KnownSeq)
	if floor >= math.MaxInt64 {
		s.mu.Unlock()
		return nil, sync.ErrBadValue
	}
	seq := floor + 1
	epoch := s.bundleEpoch
	s.lastSeq[audKey] = seq
	sec := s.secrets
	secVer := s.secretsVer
	s.mu.Unlock()

	var (
		compiled    *compile.State
		hasResource bool
		haveSnap    bool
	)
	if snap, snapErr := s.snapshot(nowMs); snapErr == nil && snap != nil &&
		snap.key.hasHead && snap.key.chainHead == head && snap.key.opsDigest == opsDig &&
		snap.key.secretsVer == secVer && s.snapshotMatchesKey(snap.key, nowMs) {
		compiled = snap.compiledState
		hasResource = snap.hasResource
		haveSnap = true
	}

	// Node bundles carry only allowlisted ops; gateway seats (ADR-0032 §6)
	// reuse a cached SeatProjection when a snapshot source is active while
	// snapshots themselves are still fetched live per resource.
	var (
		rawOps             [][]byte
		preFilteredNodeOps bool
		seatProj           *oplog.SeatProjection
	)
	if dc, ok := s.cfg.Compiler.(*DefaultCompiler); ok && req.Audience.Kind == sync.AudienceNode {
		rawOps = s.nodeCandidateOps(opsDig, opCount)
		preFilteredNodeOps = true
		if dc.Snapshots != nil {
			if haveSnap && !hasResource {
				seatProj = &oplog.SeatProjection{Network: bytes.Clone(s.cfg.NetworkID[:])}
			} else {
				var spErr error
				seatProj, spErr = s.seatProjectionCached(head, opsDig, opCount, nowMs, chainPath)
				if spErr != nil {
					return nil, spErr
				}
			}
		}
	} else if s.needsRawOps(req.Audience.Kind) {
		rawOps = s.rawOps()
	}

	b, err := s.cfg.Compiler.CompileBundle(ctx, BundleRequest{
		NetworkID: s.cfg.NetworkID,
		Audience: bundle.Audience{
			Kind: req.Audience.Kind,
			ID:   bytes.Clone(req.Audience.ID),
		},
		Seq:                seq,
		NowHLC:             nowHLC,
		NotAfter:           notAfterHLC,
		Chain:              chainPath,
		ChainHead:          head,
		ChainState:         chainState,
		OplogState:         ost,
		CompiledState:      compiled,
		RawOps:             rawOps,
		AuthorityList:      authListRaw,
		Secrets:            sec,
		preFilteredNodeOps: preFilteredNodeOps,
		seatProjection:     seatProj,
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
	// A refresh or rotation during compilation must not repopulate
	// invalidated freshness metadata or return stale secrets. A concurrent
	// op is harmless: the response carries the old digest, so the next poll
	// recompiles.
	s.mu.Lock()
	if s.secretsVer != secVer || s.bundleEpoch != epoch || s.lastSeq[audKey] < seq {
		s.mu.Unlock()
		return nil, sync.ErrUnavailable
	}
	if s.cfg.DataDir != "" {
		s.queueLastSeqUpsertLocked(audKey, seq)
	}

	curIssued, hasCur := s.firstIssuedAt[audKey]
	if _, ok := s.firstSeq[audKey]; !ok || !hasCur || (curIssued == firstIssuedAt && !bundleFresh(nowMs, curIssued, halfTTLMs)) {
		s.firstSeq[audKey] = seq
		s.firstIssuedAt[audKey] = nowMs
		if s.cfg.DataDir != "" {
			s.queueFirstSeqUpsertLocked(audKey, seq, nowMs)
		}
	}
	var ver uint64
	if s.cfg.DataDir != "" {
		s.firstSeqVer++
		ver = s.firstSeqVer
	}
	s.mu.Unlock()
	if s.cfg.DataDir != "" {
		s.persistFirstSeq(ver)
		s.metaMu.Lock()
		durable := s.persistedVer >= ver
		s.metaMu.Unlock()
		if !durable && s.seqStore.persistFloor(audKey, seq) != nil {
			return nil, sync.ErrUnavailable
		}
	}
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
		raw, has := fields[oplog.DeviceUser]
		if !has {
			return sync.ErrForbidden
		}
		var uid []byte
		if cbor.Unmarshal(raw, &uid) != nil || len(uid) != creds.UserIDSize {
			return sync.ErrForbidden
		}
		uKey := oplog.EntityKey{Type: oplog.EntityUser, ID: string(uid)}
		if st.Revoked[uKey] {
			return sync.ErrForbidden
		}
		uf, uok := st.Entities[uKey]
		if !uok {
			return sync.ErrNotFound
		}
		if !userActive(uf) {
			return sync.ErrForbidden
		}
	}
	return nil
}

// rejectSubscription answers a subscription request that did not present a
// valid token. It charges the per-IP and per-subnet budgets first, so token
// guessing from one address or subnet is limited strictly; it returns 429 once
// either budget is exhausted.
func (s *Server) rejectSubscription(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if ok, retry := s.allowFailedAuth(sync.EndpointGetSubscription, "ip", "subnet", remoteHost(r.RemoteAddr)); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	http.Error(w, msg, code)
}

func (s *Server) handleGetSubscription(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.rejectSubscription(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// The per-IP budget is charged only by requests that do not end in a valid
	// token (rejectSubscription); a valid token is limited per token below, so
	// users behind one CGNAT address do not block each other.
	token := strings.TrimPrefix(r.URL.Path, sync.PathGetSubscription)
	token = strings.TrimPrefix(token, "/")
	if token == "" {
		token = parseBearerToken(r.Header.Get("Authorization"))
	}
	if token == "" {
		s.rejectSubscription(w, r, http.StatusUnauthorized, "missing token")
		return
	}

	if len(token) != subTokenEncodedLen {
		s.rejectSubscription(w, r, http.StatusNotFound, "not found")
		return
	}
	if depleted, retry := s.failedAuthDepleted(sync.EndpointGetSubscription, "ip", "subnet", remoteHost(r.RemoteAddr)); depleted && !s.cachedCredentialKnown(r, false, true, token) {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}

	nowMs := s.cfg.Clock.Now()
	var (
		snap        *authoritySnapshot
		userID      []byte
		devID       []byte
		ost         *oplog.State
		compiled    *compile.State
		rateCharged bool
		verified    bool
	)
	for range maxSnapshotRetries {
		var err error
		snap, err = s.snapshot(nowMs)
		if err != nil {
			// Answer an unbootstrapped store the same as an unknown token.
			if _, hasHead := s.cfg.Store.ChainHead(); !hasHead {
				s.rejectSubscription(w, r, http.StatusNotFound, "not found")
				return
			}
			s.rejectSubscription(w, r, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		var matched bool
		userID, devID, matched = snap.matchSubToken(token)
		if !matched {
			s.rejectSubscription(w, r, http.StatusNotFound, "not found")
			return
		}

		// Charge per-token rate limit only once for active tokens so arbitrary
		// probes cannot grow core/sync.RateLimiter.buckets without bound.
		if !rateCharged && s.cfg.RateLimiter != nil {
			if ok, retry := s.cfg.RateLimiter.Allow(sync.EndpointGetSubscription, sync.CallerAnonymous, "tok:"+hash32Hex([]byte(token))); !ok {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
				http.Error(w, "rate limited", http.StatusTooManyRequests)
				return
			}
			rateCharged = true
		}

		ost, err = s.cfg.Store.OplogStateSnapshot(hlc.New(nowMs, 0))
		if err != nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if s.snapshotMatchesKey(snap.key, nowMs) {
			compiled = snap.compiledState
			verified = true
			break
		}
	}
	if !verified {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}

	// Validate format only after confirming a valid active token so
	// unauthenticated requests cannot distinguish valid format names.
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

	// Only the default compiler has a cache identity that includes the
	// compiled state, credential grace, timers and local compile inputs.
	// Look up a validator only after authenticating and charging the token.
	validatorKey := subValidatorKey{string(userID), string(devID), format}
	currentCompiler := func() *cachedBundleCompiler {
		dc, ok := s.cfg.Compiler.(*DefaultCompiler)
		if !ok || compiled == nil {
			return nil
		}
		entry := dc.cachedBC.Load()
		if entry.matches(compilerKey(compiled, snap.secrets, nowMs), dc.Overlay, dc.ProbeSink, nowMs/1000) {
			return entry
		}
		return nil
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		if entry := currentCompiler(); entry != nil {
			if tag, ok := entry.validators.Load(validatorKey); ok && ifNoneMatchMatches(inm, tag.(string)) {
				s.setSubscriptionHeaders(w, tag.(string))
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}

	releaseCompile, ok := s.acquireCompileSlot(r.Context())
	if !ok {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer releaseCompile()

	body, ct, err := s.cfg.Compiler.CompileSubscription(r.Context(), SubscriptionRequest{
		NetworkID:     s.cfg.NetworkID,
		UserID:        userID,
		DeviceID:      devID,
		Format:        format,
		NowHLC:        nowHLCFromMs(nowMs),
		OplogState:    ost,
		CompiledState: compiled,
		Secrets:       snap.secrets,
	})
	if err != nil {
		if errors.Is(err, ErrBadFormat) {
			http.Error(w, "unknown format", http.StatusBadRequest)
			return
		}
		if errors.Is(err, ErrNoActiveDevices) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		http.Error(w, "subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	if len(body) > sync.MaxGetSubscriptionResponseBytes {
		http.Error(w, "subscription too large", http.StatusServiceUnavailable)
		return
	}

	etag := subscriptionETag(body)
	if entry := currentCompiler(); entry != nil {
		entry.validators.Store(validatorKey, etag)
	}
	s.setSubscriptionHeaders(w, etag)
	if ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) setSubscriptionHeaders(w http.ResponseWriter, etag string) {
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Authorization")
	w.Header().Set("Profile-Update-Interval", strconv.Itoa(s.cfg.SubscriptionUpdateIntervalHours))
}

func subscriptionETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// ifNoneMatchMatches implements RFC 9110 §13.1.2 weak comparison for
// If-None-Match headers, supporting "*", single tags, weak tags, and
// comma-separated tag lists.
func ifNoneMatchMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	target := strings.TrimPrefix(etag, "W/")
	for header != "" {
		header = strings.TrimLeft(header, " \t,")
		if header == "" {
			return false
		}
		if header[0] == '*' && (len(header) == 1 || header[1] == ' ' || header[1] == '\t' || header[1] == ',') {
			return true
		}
		if strings.HasPrefix(header, "W/") {
			header = header[2:]
			if !strings.HasPrefix(header, `"`) {
				return false
			}
		}
		var cand string
		if strings.HasPrefix(header, `"`) {
			end := strings.IndexByte(header[1:], '"')
			if end < 0 {
				return false
			}
			cand = header[:end+2]
			header = header[end+2:]
		} else {
			comma := strings.IndexByte(header, ',')
			if comma < 0 {
				cand = strings.TrimSpace(header)
				header = ""
			} else {
				cand = strings.TrimSpace(header[:comma])
				header = header[comma+1:]
			}
		}
		if cand == target {
			return true
		}
	}
	return false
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
	if len(tok) != bundleTokenEncodedLen {
		return nil, sync.ErrUnauthorized
	}
	snap, err := s.snapshot(s.cfg.Clock.Now())
	if err != nil {
		return nil, sync.ErrUnavailable
	}
	dev, ok := snap.matchBundleToken(tok)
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

		head, hasHead := s.cfg.Store.ChainHead()
		if hasHead {
			if cs, ok := s.cfg.Store.ChainState(head); ok {
				if _, rev := cs.Revoked(kid); rev {
					return sync.Caller{}, nil, sync.ErrForbidden
				}
				if kd, active := cs.Key(kid); active {
					if kd.NotAfter != 0 && nowHLCFromMs(s.cfg.Clock.Now()) > kd.NotAfter {
						return sync.Caller{}, nil, sync.ErrForbidden
					}
					return sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}, nil, nil
				}
			}
		}

		anonCaller := sync.Caller{Role: sync.CallerAnonymous, ID: "ip:" + rateLimitIP(remoteHost(r.RemoteAddr))}
		if !hasHead {
			return anonCaller, nil, sync.ErrUnauthorized
		}
		snap, err := s.snapshot(s.cfg.Clock.Now())
		if err != nil {
			return sync.Caller{}, nil, sync.ErrUnavailable
		}
		caller, authErr := snap.matchNodeSignKey(edPub)
		if authErr == nil {
			return caller, nil, nil
		}
		if errors.Is(authErr, sync.ErrForbidden) {
			return sync.Caller{}, nil, sync.ErrForbidden
		}
		return anonCaller, nil, sync.ErrUnauthorized
	}

	if allowBearer {
		if tok := parseBearerToken(r.Header.Get("Authorization")); tok != "" {
			if len(tok) != bundleTokenEncodedLen {
				return sync.Caller{}, nil, sync.ErrUnauthorized
			}
			snap, err := s.snapshot(s.cfg.Clock.Now())
			if err != nil {
				return sync.Caller{}, nil, sync.ErrUnavailable
			}
			dev, ok := snap.matchBundleToken(tok)
			if !ok {
				return sync.Caller{}, nil, sync.ErrUnauthorized
			}
			return sync.Caller{Role: sync.CallerDevice, ID: hex.EncodeToString(dev.deviceID)}, dev, nil
		}
	}

	return sync.Caller{Role: sync.CallerAnonymous, ID: "ip:" + rateLimitIP(remoteHost(r.RemoteAddr))}, nil, nil
}

func (s *Server) oplogState() (*oplog.State, error) {
	st, err := s.cfg.Store.OplogStateSnapshot(hlc.New(s.cfg.Clock.Now(), 0))
	if err != nil {
		return nil, sync.ErrUnavailable
	}
	return st, nil
}

func (s *Server) needsRawOps(kind uint8) bool {
	if kind != sync.AudienceDevice {
		return true
	}
	dc, ok := s.cfg.Compiler.(*DefaultCompiler)
	return !ok || dc.Snapshots != nil
}

type keptNodeOp struct {
	copiesHash crypto.Hash
	raw        []byte
}

type nodeOpCache struct {
	hasDigest bool
	opsDigest crypto.Hash
	opCount   uint64
	skip      map[oplog.Hash]struct{}
	kept      map[oplog.Hash]keptNodeOp
	rawOps    [][]byte
}

type seatProjKey struct {
	head      chain.Hash
	opsDigest crypto.Hash
	opCount   uint64
	stateDig  crypto.Hash
}

type seatProjCache struct {
	key           seatProjKey
	minSec        uint64
	validUntilSec uint64 // earliest SeatNotAfter > minSec, or 0 if none
	proj          *oplog.SeatProjection
}

func seatNextExpirySec(ost *oplog.State, nowSec uint64) uint64 {
	if ost == nil {
		return 0
	}
	var earliest uint64
	for ek, fields := range ost.Entities {
		if ek.Type != oplog.EntitySeatLease || ost.Revoked[ek] {
			continue
		}
		raw, ok := fields[oplog.SeatNotAfter]
		if !ok {
			continue
		}
		var na uint64
		if cbor.Unmarshal(raw, &na) != nil || na <= nowSec {
			continue
		}
		if earliest == 0 || na < earliest {
			earliest = na
		}
	}
	return earliest
}

// seatProjectionCached evaluates oplog.Evaluator.Seats() over the store and
// caches the result until chain head, ops digest, op count, state digest, or
// the nearest SeatNotAfter expiry boundary changes. External subscription
// snapshots are never cached here and are fetched live in gatewaySeats.
func (s *Server) seatProjectionCached(head chain.Hash, opsDig crypto.Hash, opCount uint64, nowMs int64, chainPath [][]byte) (*oplog.SeatProjection, error) {
	now := hlc.New(nowMs, 0)
	stateDig, err := s.cfg.Store.StateDigest(now)
	if err != nil {
		return nil, sync.ErrUnavailable
	}
	var nowSec uint64
	if nowMs > 0 {
		nowSec = uint64(nowMs / 1000)
	}
	key := seatProjKey{
		head:      head,
		opsDigest: opsDig,
		opCount:   opCount,
		stateDig:  stateDig,
	}

	s.seatProjMu.Lock()
	if c := s.seatProjCache; c != nil && c.key == key &&
		nowSec >= c.minSec && (c.validUntilSec == 0 || nowSec < c.validUntilSec) {
		proj := c.proj
		s.seatProjMu.Unlock()
		return proj, nil
	}
	s.seatProjMu.Unlock()

	ost, err := s.cfg.Store.OplogStateSnapshot(now)
	if err != nil || ost == nil {
		return nil, sync.ErrUnavailable
	}
	validUntilSec := seatNextExpirySec(ost, nowSec)

	ch := chain.New()
	for i, raw := range chainPath {
		if _, err := ch.Add(raw); err != nil {
			return nil, fmt.Errorf("authority: gateway seats: chain aum[%d]: %w", i, err)
		}
	}
	set := oplog.NewSet()
	for _, raw := range s.rawOps() {
		_, _ = set.Add(raw)
	}
	proj := oplog.NewEvaluator(ch, set, now).Seats()

	headAfter, hasHead := s.cfg.Store.ChainHead()
	opsDigAfter, errOps := s.cfg.Store.OpsDigest()
	opCountAfter := s.cfg.Store.OpCount()
	stateDigAfter, errState := s.cfg.Store.StateDigest(now)
	if hasHead && errOps == nil && errState == nil &&
		headAfter == head && opsDigAfter == opsDig && opCountAfter == opCount && stateDigAfter == stateDig {
		s.seatProjMu.Lock()
		s.seatProjCache = &seatProjCache{
			key:           key,
			minSec:        nowSec,
			validUntilSec: validUntilSec,
			proj:          proj,
		}
		s.seatProjMu.Unlock()
	}
	return proj, nil
}

// peekOpEntityType extracts Op.Body.Entity.Type (CBOR path root[9][1][1]) from
// a canonical definite-length CBOR op without running full schema validation.
// It returns (0, false) on any unexpected encoding so callers fall back to
// oplog.Decode.
func peekOpEntityType(raw []byte) (uint8, bool) {
	n, pos, ok := cborReadHeader(raw, 0, 5)
	if !ok {
		return 0, false
	}
	var (
		prev  uint64
		found bool
		typ   uint8
	)
	for i := range n {
		k, p, ok := cborReadUint(raw, pos)
		if !ok || (i > 0 && k <= prev) {
			return 0, false
		}
		prev = k
		if k == 9 {
			t, next, ok := peekBodyEntityType(raw, p)
			if !ok {
				return 0, false
			}
			typ = t
			found = true
			pos = next
			continue
		}
		next, ok := cborSkipItem(raw, p, 0)
		if !ok {
			return 0, false
		}
		pos = next
	}
	if !found || pos != len(raw) {
		return 0, false
	}
	return typ, true
}

func peekBodyEntityType(b []byte, pos int) (uint8, int, bool) {
	n, pos, ok := cborReadHeader(b, pos, 5)
	if !ok {
		return 0, 0, false
	}
	var (
		prev  uint64
		found bool
		typ   uint8
	)
	for i := range n {
		k, p, ok := cborReadUint(b, pos)
		if !ok || (i > 0 && k <= prev) {
			return 0, 0, false
		}
		prev = k
		if k == 1 {
			t, next, ok := peekEntityRefType(b, p)
			if !ok {
				return 0, 0, false
			}
			typ = t
			found = true
			pos = next
			continue
		}
		next, ok := cborSkipItem(b, p, 0)
		if !ok {
			return 0, 0, false
		}
		pos = next
	}
	if !found {
		return 0, 0, false
	}
	return typ, pos, true
}

func peekEntityRefType(b []byte, pos int) (uint8, int, bool) {
	n, pos, ok := cborReadHeader(b, pos, 5)
	if !ok {
		return 0, 0, false
	}
	var (
		prev  uint64
		found bool
		typ   uint8
	)
	for i := range n {
		k, p, ok := cborReadUint(b, pos)
		if !ok || (i > 0 && k <= prev) {
			return 0, 0, false
		}
		prev = k
		if k == 1 {
			v, next, ok := cborReadUint(b, p)
			if !ok || v > 255 {
				return 0, 0, false
			}
			typ = uint8(v)
			found = true
			pos = next
			continue
		}
		next, ok := cborSkipItem(b, p, 0)
		if !ok {
			return 0, 0, false
		}
		pos = next
	}
	if !found {
		return 0, 0, false
	}
	return typ, pos, true
}

func cborReadArg(b []byte, pos int) (major byte, val uint64, next int, ok bool) {
	if pos >= len(b) {
		return 0, 0, 0, false
	}
	ib := b[pos]
	major = ib >> 5
	ai := ib & 0x1f
	pos++
	switch {
	case ai < 24:
		return major, uint64(ai), pos, true
	case ai == 24:
		if pos+1 > len(b) {
			return 0, 0, 0, false
		}
		return major, uint64(b[pos]), pos + 1, true
	case ai == 25:
		if pos+2 > len(b) {
			return 0, 0, 0, false
		}
		return major, uint64(b[pos])<<8 | uint64(b[pos+1]), pos + 2, true
	case ai == 26:
		if pos+4 > len(b) {
			return 0, 0, 0, false
		}
		v := uint64(b[pos])<<24 | uint64(b[pos+1])<<16 | uint64(b[pos+2])<<8 | uint64(b[pos+3])
		return major, v, pos + 4, true
	case ai == 27:
		if pos+8 > len(b) {
			return 0, 0, 0, false
		}
		v := uint64(b[pos])<<56 | uint64(b[pos+1])<<48 | uint64(b[pos+2])<<40 | uint64(b[pos+3])<<32 |
			uint64(b[pos+4])<<24 | uint64(b[pos+5])<<16 | uint64(b[pos+6])<<8 | uint64(b[pos+7])
		return major, v, pos + 8, true
	default:
		return 0, 0, 0, false
	}
}

func cborReadHeader(b []byte, pos int, wantMajor byte) (uint64, int, bool) {
	major, val, next, ok := cborReadArg(b, pos)
	if !ok || major != wantMajor {
		return 0, 0, false
	}
	return val, next, true
}

func cborReadUint(b []byte, pos int) (uint64, int, bool) {
	return cborReadHeader(b, pos, 0)
}

const maxCBORPeekDepth = 16

func cborSkipItem(b []byte, pos, depth int) (int, bool) {
	if depth >= maxCBORPeekDepth {
		return 0, false
	}
	if pos >= len(b) {
		return 0, false
	}
	ib := b[pos]
	major := ib >> 5
	ai := ib & 0x1f
	if major == 7 {
		switch {
		case ai < 24:
			return pos + 1, true
		case ai == 24:
			if pos+2 > len(b) {
				return 0, false
			}
			return pos + 2, true
		case ai == 25:
			if pos+3 > len(b) {
				return 0, false
			}
			return pos + 3, true
		case ai == 26:
			if pos+5 > len(b) {
				return 0, false
			}
			return pos + 5, true
		case ai == 27:
			if pos+9 > len(b) {
				return 0, false
			}
			return pos + 9, true
		default:
			return 0, false
		}
	}
	_, val, next, ok := cborReadArg(b, pos)
	if !ok || next < 0 || next > len(b) {
		return 0, false
	}
	rem := uint64(len(b) - next) //nolint:gosec // G115: next <= len(b) checked above
	switch major {
	case 0, 1:
		return next, true
	case 2, 3:
		if val > rem {
			return 0, false
		}
		return next + int(val), true //nolint:gosec // G115: val <= rem <= len(b)-next
	case 4:
		if val > rem {
			return 0, false
		}
		p := next
		for range val {
			p, ok = cborSkipItem(b, p, depth+1)
			if !ok {
				return 0, false
			}
		}
		return p, true
	case 5:
		if val > rem/2 {
			return 0, false
		}
		p := next
		for range val {
			p, ok = cborSkipItem(b, p, depth+1)
			if !ok {
				return 0, false
			}
			p, ok = cborSkipItem(b, p, depth+1)
			if !ok {
				return 0, false
			}
		}
		return p, true
	case 6:
		return cborSkipItem(b, next, depth+1)
	default:
		return 0, false
	}
}

func isNodeAllowlistedEntity(typ uint8) bool {
	switch typ {
	case oplog.EntityNetwork, oplog.EntityNode, oplog.EntityTransportProfile:
		return true
	default:
		return false
	}
}

// nodeCandidateOps returns stored ops whose entity type passes the node bundle
// allowlist (EntityNetwork, EntityNode, EntityTransportProfile)
// in strictly ascending op_hash order, caching classification per op_hash.
// The returned slice is shared and immutable; callers must not mutate it.
func (s *Server) nodeCandidateOps(opsDig crypto.Hash, opCount uint64) [][]byte {
	s.nodeOpCacheMu.Lock()
	defer s.nodeOpCacheMu.Unlock()

	if c := s.nodeOpCache; c != nil && c.hasDigest && c.opsDigest == opsDig && c.opCount == opCount {
		return c.rawOps
	}
	opsDig1, err1 := s.cfg.Store.OpsDigest()
	opCount1 := s.cfg.Store.OpCount()
	if err1 == nil {
		if c := s.nodeOpCache; c != nil && c.hasDigest && c.opsDigest == opsDig1 && c.opCount == opCount1 {
			return c.rawOps
		}
	}

	c := s.nodeOpCache
	if c == nil {
		c = &nodeOpCache{
			skip: make(map[oplog.Hash]struct{}),
			kept: make(map[oplog.Hash]keptNodeOp),
		}
		s.nodeOpCache = c
	}

	hashes := s.cfg.Store.OpHashes()
	rawOps := make([][]byte, 0, len(c.kept))
	needPrune := len(c.skip)+len(c.kept) > len(hashes)
	var live map[oplog.Hash]struct{}
	if needPrune {
		live = make(map[oplog.Hash]struct{}, len(hashes))
	}

	for _, h := range hashes {
		if needPrune {
			live[h] = struct{}{}
		}
		if _, isSkip := c.skip[h]; isSkip {
			continue
		}
		ch, hasCH := s.cfg.Store.CopiesHash(h)
		if k, isKept := c.kept[h]; isKept && hasCH && k.copiesHash == ch {
			rawOps = append(rawOps, k.raw)
			continue
		}
		copies, ok := s.cfg.Store.GetOps(h)
		if !ok || len(copies) == 0 {
			continue
		}
		raw := copies[0]
		if typ, peekOK := peekOpEntityType(raw); peekOK && !isNodeAllowlistedEntity(typ) {
			if hasCH {
				c.skip[h] = struct{}{}
			}
			continue
		}
		op, err := oplog.Decode(raw)
		if err != nil {
			continue
		}
		if isNodeAllowlistedEntity(op.Body.Entity.Type) {
			if hasCH {
				c.kept[h] = keptNodeOp{copiesHash: ch, raw: raw}
			}
			rawOps = append(rawOps, raw)
		} else if hasCH {
			c.skip[h] = struct{}{}
		}
	}

	if needPrune {
		for h := range c.skip {
			if _, ok := live[h]; !ok {
				delete(c.skip, h)
			}
		}
		for h := range c.kept {
			if _, ok := live[h]; !ok {
				delete(c.kept, h)
			}
		}
	}

	opsDig2, err2 := s.cfg.Store.OpsDigest()
	opCount2 := s.cfg.Store.OpCount()
	if err1 == nil && err2 == nil && opsDig1 == opsDig2 && opCount1 == opCount2 {
		c.hasDigest = true
		c.opsDigest = opsDig1
		c.opCount = opCount1
		c.rawOps = rawOps
	} else {
		// Store changed mid-scan; keep per-hash entries but do not pin a digest.
		c.hasDigest = false
		c.opsDigest = crypto.Hash{}
		c.opCount = 0
		c.rawOps = nil
	}
	return rawOps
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

func hasSingleCBORContentType(h http.Header) bool {
	vals := h.Values("Content-Type")
	if len(vals) != 1 {
		return false
	}
	return isCBORContentType(vals[0])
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

func readLimitedBody(w http.ResponseWriter, r *http.Request, maxBytes int) ([]byte, error) {
	if r.ContentLength > int64(maxBytes) {
		if r.ProtoMajor < 2 {
			w.Header().Set("Connection", "close")
		}
		return nil, sync.ErrPayloadTooLarge
	}
	if r.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(maxBytes)))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, sync.ErrPayloadTooLarge
		}
		return nil, &sync.Error{Code: sync.CodeBadCBOR, HTTPStatus: sync.HTTPStatusBadRequest, Detail: "read body failed"}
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

const (
	firstSeqFileName    = "first_seq.json"
	firstSeqFileVersion = 1
	maxFirstSeqFileSize = 128 << 20 // allow legacy files beyond the old 16 MiB read cap
)

type persistedFirstSeq struct {
	Version       int               `json:"version"`
	NetworkID     string            `json:"network_id"`
	ConfigDigest  string            `json:"config_digest,omitempty"`
	SecretsDigest string            `json:"secrets_digest,omitempty"`
	BundleTTLMs   int64             `json:"bundle_ttl_ms,omitempty"`
	FirstSeq      map[string]uint64 `json:"first_seq"`
	FirstIssuedAt map[string]int64  `json:"first_issued_at,omitempty"`
}

func bundleFresh(nowMs, issuedAtMs, halfTTLMs int64) bool {
	return halfTTLMs > 0 && nowMs >= issuedAtMs && nowMs-issuedAtMs < halfTTLMs
}

// secretsConfigDigest returns an irreversible SHA-256 digest of all
// bundle-affecting secret generation parameters and active secret material so
// rotating secrets across restarts resets persisted firstSeq without writing
// secrets or secret metadata to first_seq.json or logs.
func secretsConfigDigest(sec SecretsSnapshot) string {
	h := sha256.New()
	_, _ = h.Write([]byte("meshvpn/authority/first_seq/secrets/v1\x00"))
	var u64 [8]byte
	for _, v := range []uint64{sec.SecretGen, sec.GRotatedAtUnix, sec.GGraceSec} {
		binary.LittleEndian.PutUint64(u64[:], v)
		_, _ = h.Write(u64[:])
	}
	writeKey := func(present bool, key *[32]byte) {
		if !present || key == nil {
			_, _ = h.Write([]byte{0})
			return
		}
		_, _ = h.Write([]byte{1})
		_, _ = h.Write(key[:])
	}
	writeKey(sec.HasCredSecret, &sec.CredSecret)
	writeKey(sec.PrevCredSecret != nil, sec.PrevCredSecret)
	writeKey(sec.HasPseudoSecret, &sec.PseudoSecret)
	writeKey(sec.HasSubSecret, &sec.SubSecret)
	writeKey(sec.PrevSubSecret != nil, sec.PrevSubSecret)
	writeKey(sec.HasExtsubSecret, &sec.ExtsubSecret)
	writeKey(sec.PrevExtsubSecret != nil, sec.PrevExtsubSecret)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return "v1:" + hex.EncodeToString(sum[:])
}

func compileConfigDigest(c Compiler) string {
	dc, ok := c.(*DefaultCompiler)
	if !ok || dc == nil {
		return ""
	}
	payload := struct {
		HasSnapshots bool              `json:"has_snapshots"`
		ProbeSink    *bundle.ProbeSink `json:"probe_sink,omitempty"`
		Overlay      any               `json:"overlay,omitempty"`
	}{
		HasSnapshots: dc.Snapshots != nil,
		ProbeSink:    dc.ProbeSink,
		Overlay:      dc.Overlay,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return "default:" + hex.EncodeToString(sum[:])
}

func loadFirstSeqFile(path string) (*persistedFirstSeq, error) {
	f, err := os.Open(path) //nolint:gosec // configured authority directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var st persistedFirstSeq
	dec := json.NewDecoder(io.LimitReader(f, maxFirstSeqFileSize+1))
	if err := dec.Decode(&st); err != nil {
		return nil, err
	}
	if st.Version != firstSeqFileVersion || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("authority: invalid legacy sequence file")
	}
	if info, err := f.Stat(); err != nil || info.Size() > maxFirstSeqFileSize {
		return nil, errors.New("authority: invalid legacy sequence file size")
	}
	return &st, nil
}

// persistFirstSeq ensures the on-disk SQLite seqStore reflects at least ver
// before returning. Concurrent callers coalesce via group commit: at most one
// goroutine drains the dirty delta and commits a single SQLite transaction
// (O(batch size)), while callers whose ver is covered by that batch wait for
// it to finish (preserving durability before the response is sent).
//
// Write failures follow the existing best-effort contract: a warning is logged,
// unpersisted deltas are re-queued so a later retry does not lose updates, and
// callers covered by the failed attempt return without spinning.
func (s *Server) persistFirstSeq(ver uint64) {
	s.metaMu.Lock()
	if s.metaCond == nil {
		s.metaCond = gosync.NewCond(&s.metaMu)
	}
	for s.persistedVer < ver {
		if s.persistActive {
			if s.persistTarget >= ver {
				waitGen := s.persistDoneGen + 1
				for s.persistActive && s.persistDoneGen < waitGen {
					s.metaCond.Wait()
				}
				s.metaMu.Unlock()
				return
			}
			s.metaCond.Wait()
			continue
		}
		s.persistActive = true
		s.persistTarget = ver
		writeFn := s.writeSeqBatchFn
		s.metaMu.Unlock()

		// Drain only the pending delta outside metaMu so lock ordering stays
		// independent of mu and work is O(batch size) rather than O(total devices).
		s.mu.Lock()
		target := s.firstSeqVer
		batch := seqBatch{
			clearFirst: s.pendingClearFirst,
			secDigest:  s.secretsDigest,
			upserts:    s.pendingSeqUpserts,
			deletes:    s.pendingSeqDeletes,
		}
		s.pendingClearFirst = false
		s.pendingSeqUpserts = make(map[string]seqRowUpdate)
		s.pendingSeqDeletes = make(map[string]struct{})
		s.mu.Unlock()

		s.metaMu.Lock()
		if target > s.persistTarget {
			s.persistTarget = target
		}
		s.metaMu.Unlock()

		var err error
		if !batch.empty() {
			err = s.applySeqBatch(batch, writeFn)
			if err != nil {
				// Re-queue failed delta under newer changes so a future retry persists it.
				s.mu.Lock()
				newerClear := s.pendingClearFirst
				s.pendingClearFirst = newerClear || batch.clearFirst
				if s.pendingSeqUpserts == nil {
					s.pendingSeqUpserts = make(map[string]seqRowUpdate)
				}
				if s.pendingSeqDeletes == nil {
					s.pendingSeqDeletes = make(map[string]struct{})
				}
				for k, u := range batch.upserts {
					if _, del := s.pendingSeqDeletes[k]; del {
						continue
					}
					if cur, exists := s.pendingSeqUpserts[k]; exists {
						if !cur.hasFirst && u.hasFirst && !newerClear {
							cur.hasFirst = true
							cur.firstSeq = u.firstSeq
							cur.firstIssuedAt = u.firstIssuedAt
						}
						if u.hasLast && (!cur.hasLast || u.lastSeq > cur.lastSeq) {
							cur.hasLast = true
							cur.lastSeq = u.lastSeq
						}
						s.pendingSeqUpserts[k] = cur
					} else {
						if newerClear {
							u.hasFirst = false
							u.firstSeq = 0
							u.firstIssuedAt = 0
						}
						if u.hasFirst || u.hasLast {
							s.pendingSeqUpserts[k] = u
						}
					}
				}
				for k := range batch.deletes {
					if _, up := s.pendingSeqUpserts[k]; !up {
						s.pendingSeqDeletes[k] = struct{}{}
					}
				}
				s.mu.Unlock()
			}
		}

		s.metaMu.Lock()
		if err == nil && target > s.persistedVer {
			s.persistedVer = target
		}
		s.persistActive = false
		s.persistTarget = 0
		s.persistDoneGen++
		s.metaCond.Broadcast()
		s.metaMu.Unlock()
		return
	}
	s.metaMu.Unlock()
}

func (s *Server) applySeqBatch(batch seqBatch, writeFn func(batch seqBatch) error) error {
	if writeFn != nil {
		if err := writeFn(batch); err != nil {
			s.log.Warn("authority: persist first_seq failed", "err", err)
			return err
		}
		return nil
	}
	if s.seqStore == nil {
		return nil
	}
	if err := s.seqStore.ApplyBatch(batch); err != nil {
		s.log.Warn("authority: persist first_seq failed", "path", s.seqStore.path, "err", err)
		return err
	}
	return nil
}
