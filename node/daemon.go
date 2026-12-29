// Package node implements the meshd node role: polling authorities for
// NetworkBundles over TLS 1.3 mTLS, verifying them with core/bundle, compiling
// DesiredNode via an injected Compiler, managing K_N[g] lifetimes, running the
// probe sink, and converging meshbox via core/node.ServerEngine.
package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	gosync "sync"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
	"meshvpn.local/server/probesink"
)

// CompileResult is the output of Compiler.CompileNode.
type CompileResult struct {
	Desired        corenode.DesiredNode
	NextChangeUnix int64 // earliest Unix seconds when installed_set changes; 0 if none
}

// Compiler abstracts core/compile so server/node can build DesiredNode from a
// verified NetworkBundle and decrypted K_N[g] keys.
type Compiler interface {
	CompileNode(ctx context.Context, verified *bundle.Verified, nodeKeys map[uint64][bundle.NodeKeySize]byte, nowUnixSec int64) (CompileResult, error)
}

// Config configures a node Daemon.
type Config struct {
	NetworkID    chain.Hash
	NodeID       [32]byte
	SignKey      crypto.PrivateKey
	BoxKey       crypto.BoxPrivateKey
	Authorities  []config.AuthorityPeer
	PollInterval time.Duration
	PollJitter   time.Duration
	OverlayAddr  *netip.Addr
	ProbeSink    config.ProbeSinkConfig
	StateDir     string
	Engine       corenode.ServerEngine
	Compiler     Compiler
	Clock        env.Clock
	Rand         env.Rand
	Logger       *slog.Logger
}

// Daemon runs the node control-plane reconciliation loop against authorities
// and converges the local ServerEngine.
type Daemon struct {
	cfg      Config
	log      *slog.Logger
	probeSrv *probesink.Server

	mu              gosync.Mutex
	applyMu         gosync.Mutex
	restored        bool // guarded by applyMu
	stateMu         gosync.Mutex
	lastSavedSeq    uint64
	closed          bool
	local           *bundle.Local
	progress        opProgress
	lastVerified    *bundle.Verified
	activeKeys      map[uint64][bundle.NodeKeySize]byte
	lastGood        corenode.DesiredNode
	hasLastGood     bool
	nextChangeUnix  int64
	recomputeFailed bool
	authList        authorityListState
	roundTimeout    time.Duration // defaults to authorityRoundTimeout; overridable in tests

	authBackoff map[string]*authorityRateLimit
}

type authorityRateLimit struct {
	streak  int
	backoff time.Duration
	untilMs int64
}

const (
	minRateLimitRetry   = time.Second
	maxRateLimitBackoff = 5 * time.Minute
)

// NewDaemon constructs a node Daemon.
func NewDaemon(cfg Config) (*Daemon, error) {
	if cfg.Engine == nil {
		return nil, errors.New("node: nil ServerEngine")
	}
	if cfg.Compiler == nil {
		return nil, errors.New("node: nil Compiler")
	}
	if cfg.Clock == nil {
		return nil, errors.New("node: nil Clock")
	}
	if cfg.Rand == nil {
		return nil, errors.New("node: nil Rand")
	}
	if len(cfg.Authorities) == 0 {
		return nil, errors.New("node: at least one authority is required")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = config.DefaultPollInterval
	}
	if cfg.PollJitter < 0 {
		cfg.PollJitter = 0
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	var ps *probesink.Server
	if cfg.ProbeSink.Enabled && cfg.ProbeSink.ListenAddr != "" {
		ps = probesink.NewServer(probesink.NewHandler(cfg.ProbeSink.Paths))
	}
	return &Daemon{
		cfg:         cfg,
		log:         cfg.Logger,
		probeSrv:    ps,
		activeKeys:  make(map[uint64][bundle.NodeKeySize]byte),
		authBackoff: make(map[string]*authorityRateLimit),
	}, nil
}

// ProbeStats returns aggregate probe-sink counters (zero if probe sink not enabled).
func (d *Daemon) ProbeStats() probesink.StatsSnapshot {
	if d.probeSrv == nil {
		return probesink.StatsSnapshot{}
	}
	return d.probeSrv.Handler().Stats()
}

// ProbeSinkAddr returns the bound address of the probe-sink listener, or "".
func (d *Daemon) ProbeSinkAddr() string {
	if d.probeSrv == nil {
		return ""
	}
	return d.probeSrv.Addr()
}

// LastApplied returns a clone of the last successfully applied DesiredNode.
func (d *Daemon) LastApplied() (corenode.DesiredNode, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.hasLastGood {
		return corenode.DesiredNode{}, false
	}
	return d.lastGood.Clone(), true
}

// StartProbeSink starts the probe-sink HTTP listener if configured.
func (d *Daemon) StartProbeSink() error {
	if d.probeSrv == nil {
		return nil
	}
	return d.probeSrv.Start(d.cfg.ProbeSink.ListenAddr, d.cfg.OverlayAddr)
}

// Run starts the probe sink (if configured) and runs the periodic bundle
// fetch, verification, key-expiry, and engine apply loop until ctx is canceled.
func (d *Daemon) Run(ctx context.Context) error {
	if err := d.StartProbeSink(); err != nil {
		return err
	}
	defer func() {
		if d.probeSrv != nil {
			_ = d.probeSrv.Close()
		}
	}()

	if err := d.ensureRestored(ctx); err != nil {
		return err
	}

	if err := d.syncRound(ctx); err != nil {
		d.log.Warn("initial node sync failed", "err", err)
	}

	for {
		delay := d.nextWakeDelay()
		tickCh := make(chan struct{}, 1)
		timer := d.cfg.Clock.AfterFunc(delay.Milliseconds(), func() {
			select {
			case tickCh <- struct{}{}:
			default:
			}
		})
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-tickCh:
			if err := d.syncRound(ctx); err != nil {
				d.log.Warn("node sync failed", "err", err)
			}
		}
	}
}

// syncRound bounds one sync round to authorityRoundTimeout (ADR-0042 §1, §2.5)
// so unresponsive first entries cannot starve later ones or delay local key and
// window expiry enforcement.
func (d *Daemon) syncRound(ctx context.Context) error {
	timeout := d.roundTimeout
	if timeout <= 0 {
		timeout = authorityRoundTimeout
	}
	roundCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := d.SyncOnce(roundCtx)
	if err != nil && roundCtx.Err() != nil && ctx.Err() == nil {
		if rErr := d.recomputeIfDue(ctx); rErr != nil {
			err = errors.Join(err, rErr)
		}
	}
	return err
}

func (d *Daemon) nextWakeDelay() time.Duration {
	delay := d.cfg.PollInterval
	if d.cfg.PollJitter > 0 {
		span := max(int(d.cfg.PollJitter.Milliseconds())*2, 1)
		offsetMs := int64(d.cfg.Rand.IntN(span)) - d.cfg.PollJitter.Milliseconds()
		delay += time.Duration(offsetMs) * time.Millisecond
		if delay < 10*time.Millisecond {
			delay = 10 * time.Millisecond
		}
	}

	nowMs := d.cfg.Clock.Now()
	d.mu.Lock()
	nextUnix := d.nextChangeUnix
	skipNext := d.recomputeFailed || d.closed
	allBackedOffUntilMs := d.allAuthoritiesBackoffUntilLocked(nowMs)
	d.mu.Unlock()
	if allBackedOffUntilMs > nowMs {
		untilMs := allBackedOffUntilMs - nowMs
		if rlDelay := time.Duration(untilMs) * time.Millisecond; rlDelay > delay {
			delay = rlDelay
		}
	}
	// Never let HTTP 429 backoff delay local K_N[g-1] expiration or user window
	// recomputation: SyncOnce skips backed-off authorities while still running
	// recomputeIfDue on time.
	if !skipNext && nextUnix > 0 && nextUnix <= math.MaxInt64/1000 {
		untilMs := nextUnix*1000 - nowMs
		if untilMs < 10 {
			untilMs = 10
		}
		if time.Duration(untilMs)*time.Millisecond < delay {
			delay = time.Duration(untilMs) * time.Millisecond
		}
	}
	return delay
}

func (d *Daemon) allAuthoritiesBackoffUntilLocked(nowMs int64) int64 {
	if len(d.authBackoff) == 0 {
		return 0
	}
	seen := make(map[string]struct{}, len(d.cfg.Authorities))
	addKey := func(cand authorityCandidate) {
		seen[authorityCandidateKey(cand)] = struct{}{}
	}
	for _, p := range d.cfg.Authorities {
		addKey(authorityCandidate{peer: p})
	}
	addList := func(list *oplog.AuthorityList) {
		if list == nil {
			return
		}
		for _, c := range candidatesFromList(list, d.authList.lastChain, make(map[string]struct{})) {
			addKey(c)
		}
	}
	addList(d.authList.activeList)
	addList(d.authList.fallbackList)

	if len(seen) == 0 {
		return 0
	}
	var earliest int64
	for key := range seen {
		st, ok := d.authBackoff[key]
		if !ok || st.untilMs <= nowMs {
			return 0
		}
		if earliest == 0 || st.untilMs < earliest {
			earliest = st.untilMs
		}
	}
	return earliest
}

func (d *Daemon) authorityRateLimitRemaining(key string, nowMs int64) (int, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.authBackoff[key]
	if !ok || st.untilMs <= nowMs {
		return 0, false
	}
	remMs := st.untilMs - nowMs
	sec := int((remMs + 999) / 1000)
	if sec < 1 {
		sec = 1
	}
	return sec, true
}

func (d *Daemon) recordAuthorityRateLimit(key string, retryAfter int, nowMs int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.authBackoff == nil {
		d.authBackoff = make(map[string]*authorityRateLimit)
	}
	st, ok := d.authBackoff[key]
	if !ok {
		st = &authorityRateLimit{}
		d.authBackoff[key] = st
	}
	base := max(time.Duration(retryAfter)*time.Second, minRateLimitRetry)
	pause := base
	if st.backoff > 0 {
		if st.backoff > maxRateLimitBackoff/2 {
			pause = maxRateLimitBackoff
		} else if doubled := st.backoff * 2; doubled > pause {
			pause = doubled
		}
	}
	if pause > maxRateLimitBackoff {
		pause = maxRateLimitBackoff
	}
	st.streak++
	st.backoff = pause
	pauseMs := pause.Milliseconds()
	if nowMs > math.MaxInt64-pauseMs {
		st.untilMs = math.MaxInt64
	} else {
		st.untilMs = nowMs + pauseMs
	}
	if len(d.authBackoff) > 64 {
		for k, v := range d.authBackoff {
			if k != key && v.untilMs <= nowMs {
				delete(d.authBackoff, k)
			}
		}
	}
}

func (d *Daemon) clearAuthorityRateLimit(key string) {
	d.mu.Lock()
	delete(d.authBackoff, key)
	d.mu.Unlock()
}

func rateLimitRetryAfter(err error) (int, bool) {
	if err == nil {
		return 0, false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		found := false
		minRetry := 0
		for _, sub := range joined.Unwrap() {
			r, rl := rateLimitRetryAfter(sub)
			if !rl {
				continue
			}
			if !found || (r > 0 && (minRetry == 0 || r < minRetry)) {
				minRetry = r
			}
			found = true
		}
		return minRetry, found
	}
	var se *sync.Error
	if errors.As(err, &se) && se.Code == sync.CodeRateLimited {
		return se.RetryAfter, true
	}
	return 0, false
}

func parseRetryAfter(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	sec, err := strconv.Atoi(raw)
	if err != nil || sec <= 0 {
		return 0
	}
	maxSec := int(maxRateLimitBackoff / time.Second)
	if sec > maxSec {
		return maxSec
	}
	return sec
}

// SyncOnce executes one poll/reconcile pass against authorities and applies any
// updated bundle or expired key/window transition to the engine.
func (d *Daemon) SyncOnce(ctx context.Context) error {
	if err := d.ensureRestored(ctx); err != nil {
		return err
	}

	d.mu.Lock()
	closed := d.closed
	var localCopy *bundle.Local
	if d.local != nil {
		cp := *d.local
		cp.Chain = append([]bundle.Hash(nil), d.local.Chain...)
		localCopy = &cp
	}
	progress := d.progress
	installed := d.hasLastGood
	d.mu.Unlock()

	if closed {
		return corenode.ErrEngineClosed
	}

	req := &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(d.cfg.NetworkID[:]),
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: bytes.Clone(d.cfg.NodeID[:])},
	}
	if localCopy != nil {
		req.KnownSeq = localCopy.Seq
		req.KnownBundleHash = bytes.Clone(localCopy.BundleHash[:])
		if n := len(localCopy.Chain); n > 0 {
			h := localCopy.Chain[n-1]
			req.KnownChainHead = bytes.Clone(h[:])
		}
		// Do not solicit NotModified when only the rollback floor survived.
		if installed {
			req.KnownOpsDigest = bytes.Clone(progress.KnownOpsDigest)
		}
		req.KnownOpCount = progress.KnownOpCount
	}

	// errs keeps every authority's failure: the last one alone (often an
	// unreachable authority) would hide e.g. a compile error from another.
	ordered := d.orderedAuthorities(d.cfg.Clock.Now())
	if len(ordered) == 0 {
		err := errors.New("node: no authorities available")
		if rErr := d.recomputeIfDue(ctx); rErr != nil {
			return rErr
		}
		return err
	}
	var errs []error
	for i, cand := range ordered {
		if ctx.Err() != nil {
			d.recordTimedOutAuthorities(ordered, i)
			return ctx.Err()
		}
		candKey := authorityCandidateKey(cand)
		if retrySec, backedOff := d.authorityRateLimitRemaining(candKey, d.cfg.Clock.Now()); backedOff {
			errs = append(errs, &sync.Error{
				Code:       sync.CodeRateLimited,
				HTTPStatus: sync.HTTPStatusTooManyRequests,
				RetryAfter: retrySec,
			})
			continue
		}
		peer := cand.peer
		resp, err := d.fetchBundle(ctx, cand, req)
		if err != nil {
			if ctx.Err() != nil {
				d.recordTimedOutAuthorities(ordered, i+1)
				return ctx.Err()
			}
			if retryAfter, rl := rateLimitRetryAfter(err); rl {
				d.recordAuthorityRateLimit(candKey, retryAfter, d.cfg.Clock.Now())
			}
			errs = append(errs, err)
			continue
		}
		switch resp.Status {
		case sync.BundleStale:
			errs = append(errs, fmt.Errorf("node: authority %s reported stale", config.RedactURL(peer.URL)))
			continue
		case sync.BundleNotModified:
			if !installed || localCopy == nil {
				errs = append(errs, fmt.Errorf("node: authority %s returned not_modified without local bundle", config.RedactURL(peer.URL)))
				continue
			}
			d.clearAuthorityRateLimit(candKey)
			d.recordAuthoritySuccess(cand, d.cfg.Clock.Now())
			return d.recomputeIfDue(ctx)
		case sync.BundleOK:
			if err := d.processBundleFrom(ctx, resp, &cand); err != nil {
				errs = append(errs, fmt.Errorf("node: bundle from %s: %w", config.RedactURL(peer.URL), err))
				continue
			}
			d.clearAuthorityRateLimit(candKey)
			return nil
		default:
			errs = append(errs, fmt.Errorf("node: unexpected GetBundle status %d from %s", resp.Status, config.RedactURL(peer.URL)))
		}
	}
	d.clearTriedAuthorities()
	joined := errors.Join(errs...)
	// Even if all authorities are unreachable or rate-limited, enforce local K_N[g-1] and window expiry.
	if err := d.recomputeIfDue(ctx); err != nil {
		return err
	}
	return joined
}

func (d *Daemon) processBundle(ctx context.Context, resp *sync.GetBundleResponse) error {
	return d.processBundleFrom(ctx, resp, nil)
}

func (d *Daemon) processBundleFrom(ctx context.Context, resp *sync.GetBundleResponse, cand *authorityCandidate) error {
	d.applyMu.Lock()
	defer d.applyMu.Unlock()

	nowMs := d.cfg.Clock.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	nowSec := max(int64(0), nowMs/1000)

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return corenode.ErrEngineClosed
	}
	var localCopy *bundle.Local
	if d.local != nil {
		cp := *d.local
		cp.Chain = append([]bundle.Hash(nil), d.local.Chain...)
		localCopy = &cp
	}
	prev, progress, installed := d.lastVerified, d.progress, d.hasLastGood
	boxKey := d.cfg.BoxKey
	d.mu.Unlock()
	defer keys.Zeroize(boxKey[:])

	rec := bundle.Recipient{
		NetworkID: d.cfg.NetworkID[:],
		Kind:      bundle.AudienceNode,
		ID:        d.cfg.NodeID[:],
		BoxKey:    boxKey[:],
	}
	ver, err := verifyWithForkResolution(resp.Bundle, rec, localCopy, prev, nowHLC)
	if err != nil {
		return fmt.Errorf("node: verify bundle: %w", err)
	}
	if ver.Result == bundle.ResultDuplicate && installed {
		d.applyBundleAuthorityList(ver, cand, nowMs)
		return d.recomputeIfDueLocked(ctx)
	}

	progress, err = progress.advance(localCopy, ver, resp.OpsDigest)
	if err != nil {
		return err
	}

	keysSnap := candidateKeys(ver, nowSec)
	defer zeroKeyMap(keysSnap)

	res, err := d.cfg.Compiler.CompileNode(ctx, ver, keysSnap, nowSec)
	if err != nil {
		return fmt.Errorf("node: compile desired: %w", err)
	}
	res.Desired.Canonicalize()
	if err := res.Desired.Validate(); err != nil {
		return fmt.Errorf("node: compiled DesiredNode invalid: %w", err)
	}

	if err := d.applyWithRollback(ctx, res.Desired); err != nil {
		return err
	}

	d.mu.Lock()
	d.replaceKeysLocked(ver, nowSec)
	local := &bundle.Local{
		Seq:        ver.Bundle.Seq,
		BundleHash: ver.BundleHash,
		Chain:      append([]bundle.Hash(nil), ver.ChainPath...),
	}
	d.local = local
	d.progress = progress
	d.lastVerified = ver
	d.nextChangeUnix = computeNextChangeUnix(ver.Bundle.NodeSlots, res.NextChangeUnix, nowSec)
	d.recomputeFailed = false
	d.mu.Unlock()

	if err := d.saveState(resp.Bundle, local, progress); err != nil {
		d.log.Warn("failed to persist node state", "err", err)
	}
	d.applyBundleAuthorityList(ver, cand, nowMs)
	return nil
}

func (d *Daemon) recomputeIfDue(ctx context.Context) error {
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	return d.recomputeIfDueLocked(ctx)
}

func (d *Daemon) recomputeIfDueLocked(ctx context.Context) error {
	nowSec := max(int64(0), d.cfg.Clock.Now()/1000)

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return corenode.ErrEngineClosed
	}
	ver := d.lastVerified
	nextUnix := d.nextChangeUnix
	if ver == nil || nextUnix == 0 || nowSec < nextUnix {
		d.mu.Unlock()
		return nil
	}
	d.pruneExpiredKeysLocked(ver.Bundle.NodeSlots, nowSec)
	keysSnap := d.cloneKeysLocked()
	d.mu.Unlock()
	defer zeroKeyMap(keysSnap)

	res, err := d.cfg.Compiler.CompileNode(ctx, ver, keysSnap, nowSec)
	if err != nil {
		d.mu.Lock()
		d.recomputeFailed = true
		d.mu.Unlock()
		return fmt.Errorf("node: recompute desired: %w", err)
	}
	res.Desired.Canonicalize()
	if err := res.Desired.Validate(); err != nil {
		d.mu.Lock()
		d.recomputeFailed = true
		d.mu.Unlock()
		return fmt.Errorf("node: recomputed DesiredNode invalid: %w", err)
	}
	if err := d.applyWithRollback(ctx, res.Desired); err != nil {
		d.mu.Lock()
		d.recomputeFailed = true
		d.mu.Unlock()
		return err
	}

	d.mu.Lock()
	d.nextChangeUnix = computeNextChangeUnix(ver.Bundle.NodeSlots, res.NextChangeUnix, nowSec)
	d.recomputeFailed = false
	d.mu.Unlock()
	return nil
}

func (d *Daemon) applyWithRollback(ctx context.Context, desired corenode.DesiredNode) error {
	err := d.cfg.Engine.Apply(ctx, desired)
	if err == nil {
		d.mu.Lock()
		d.lastGood = desired.Clone()
		d.hasLastGood = true
		d.mu.Unlock()
		return nil
	}
	if errors.Is(err, corenode.ErrApplyPartial) {
		d.mu.Lock()
		hasPrev := d.hasLastGood
		var prev corenode.DesiredNode
		if hasPrev {
			prev = d.lastGood.Clone()
		}
		d.mu.Unlock()
		if hasPrev {
			if rbErr := d.cfg.Engine.Apply(ctx, prev); rbErr != nil {
				return fmt.Errorf("%w: rollback to last good failed: %w", err, rbErr)
			}
			d.log.Warn("node rolled back engine to last good state after ErrApplyPartial")
		}
	}
	return err
}

func candidateKeys(ver *bundle.Verified, nowSec int64) map[uint64][bundle.NodeKeySize]byte {
	out := make(map[uint64][bundle.NodeKeySize]byte, len(ver.NodeKeys))
	for _, nk := range ver.NodeKeys {
		out[nk.Generation] = nk.Key
	}
	pruneExpiredKeys(out, ver.Bundle.NodeSlots, nowSec)
	return out
}

func (d *Daemon) replaceKeysLocked(ver *bundle.Verified, nowSec int64) {
	// Retain only K_N generations present in the newest bundle's NodeKeys (§4.1.1).
	present := candidateKeys(ver, nowSec)
	for g, k := range d.activeKeys {
		if _, ok := present[g]; !ok {
			keys.Zeroize(k[:])
			delete(d.activeKeys, g)
		}
	}
	for g, k := range present {
		d.activeKeys[g] = k
	}
	zeroKeyMap(present)
}

func (d *Daemon) pruneExpiredKeysLocked(ns *bundle.NodeSlots, nowSec int64) {
	pruneExpiredKeys(d.activeKeys, ns, nowSec)
}

func pruneExpiredKeys(m map[uint64][bundle.NodeKeySize]byte, ns *bundle.NodeSlots, nowSec int64) {
	if ns == nil || ns.SecretGen == 0 || nowSec < 0 {
		return
	}
	if ns.GRotatedAt > math.MaxUint64-ns.GGrace {
		return
	}
	if uint64(nowSec) >= ns.GRotatedAt+ns.GGrace { //nolint:gosec // non-negative Unix seconds
		if k, ok := m[ns.SecretGen-1]; ok {
			keys.Zeroize(k[:])
			delete(m, ns.SecretGen-1)
		}
	}
}

func (d *Daemon) cloneKeysLocked() map[uint64][bundle.NodeKeySize]byte {
	out := make(map[uint64][bundle.NodeKeySize]byte, len(d.activeKeys))
	for g, k := range d.activeKeys {
		out[g] = k
	}
	return out
}

func zeroKeyMap(m map[uint64][bundle.NodeKeySize]byte) {
	for g, k := range m {
		keys.Zeroize(k[:])
		delete(m, g)
	}
}

func computeNextChangeUnix(ns *bundle.NodeSlots, compilerNext, nowSec int64) int64 {
	var best int64
	if compilerNext > nowSec {
		best = compilerNext
	}
	if ns != nil && ns.SecretGen >= 1 && ns.GGrace > 0 && ns.GRotatedAt <= math.MaxUint64-ns.GGrace {
		sum := ns.GRotatedAt + ns.GGrace
		if sum <= math.MaxInt64 {
			exp := int64(sum)
			if exp > nowSec && (best == 0 || exp < best) {
				best = exp
			}
		}
	}
	return best
}

// authorityTLSHandshakeTimeout bounds the TLS handshake with an authority.
// It is a variable only so tests can shorten it.
var authorityTLSHandshakeTimeout = authorityConnectTimeout

func (d *Daemon) fetchBundle(ctx context.Context, cand authorityCandidate, req *sync.GetBundleRequest) (*sync.GetBundleResponse, error) {
	peer := cand.peer
	raw, err := req.Encode()
	if err != nil {
		return nil, err
	}
	cert, err := keys.Ed25519LeafCert(d.cfg.SignKey, d.cfg.Rand, time.UnixMilli(d.cfg.Clock.Now()))
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if !cand.webpki {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // verified in VerifyConnection via Ed25519 SPKI
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return verifyAuthorityConn(cs, peer)
		}
	}
	// A peer that accepts TCP and then stays silent must not hold the node
	// for the whole client timeout: bound the handshake and the wait for
	// response headers so the next authority is tried promptly.
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: authorityConnectTimeout}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   authorityTLSHandshakeTimeout,
		ResponseHeaderTimeout: authorityResponseHeaderTimeout,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second}

	endpoint, err := config.JoinAuthorityURL(peer.URL, sync.PathGetBundle)
	if err != nil {
		return nil, fmt.Errorf("node: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, config.SanitizeError(err)
	}
	httpReq.Header.Set("Content-Type", "application/cbor")
	httpReq.Header.Set("Accept", "application/cbor")

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, config.SanitizeError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, sync.MaxGetBundleResponseBytes+1))
	if err != nil {
		return nil, config.SanitizeError(err)
	}
	if len(body) > sync.MaxGetBundleResponseBytes {
		return nil, sync.ErrPayloadTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		if er, derr := sync.DecodeErrorResponse(body); derr == nil {
			return nil, &sync.Error{Code: er.Code, Detail: er.Detail, HTTPStatus: resp.StatusCode, RetryAfter: retryAfter}
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			return nil, &sync.Error{Code: sync.CodeRateLimited, HTTPStatus: resp.StatusCode, RetryAfter: retryAfter}
		}
		return nil, fmt.Errorf("node: authority HTTP %d", resp.StatusCode)
	}
	return sync.DecodeGetBundleResponse(body)
}

func verifyAuthorityConn(cs tls.ConnectionState, peer config.AuthorityPeer) error {
	if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) == 0 {
		return errors.New("node: authority must use TLS 1.3 with leaf certificate")
	}
	edPub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return errors.New("node: authority cert is not Ed25519")
	}
	if peer.SignKey == "" && peer.NodeID == "" {
		// Fail closed: an unpinned authority must never be accepted.
		return errors.New("node: authority is not pinned (node_id or sign_key required)")
	}
	if peer.SignKey != "" {
		want, err := hex.DecodeString(peer.SignKey)
		if err != nil || !bytes.Equal(want, edPub) {
			return errors.New("node: authority sign_key mismatch")
		}
	}
	if peer.NodeID != "" {
		nid, err := creds.NodeID(edPub)
		if err != nil {
			return err
		}
		if hex.EncodeToString(nid) != peer.NodeID {
			return errors.New("node: authority node_id mismatch")
		}
	}
	return nil
}

// Close zeroizes held node keys, stops the probe sink, and closes the engine.
func (d *Daemon) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	zeroKeyMap(d.activeKeys)
	keys.Zeroize(d.cfg.BoxKey[:])
	d.mu.Unlock()

	var err error
	if d.probeSrv != nil {
		err = d.probeSrv.Close()
	}
	if eErr := d.cfg.Engine.Close(); err == nil {
		err = eErr
	}
	return err
}

// Resolve only genuine forks, using both verified branches (authority §4.4).
// A hash-only recovery floor cannot prove a competing branch wins.
func verifyWithForkResolution(raw []byte, rec bundle.Recipient, local *bundle.Local, prev *bundle.Verified, now uint64) (*bundle.Verified, error) {
	ver, err := bundle.Verify(raw, rec, local, now)
	if err == nil || bundle.Code(err) != bundle.CodeChainDiverged || prev == nil || local == nil {
		return ver, err
	}
	ch, err := chainFromBundle(prev.Bundle.Chain)
	if err != nil {
		return nil, err
	}
	b, err := bundle.DecodeBundle(raw)
	if err != nil {
		return nil, err
	}
	for _, aum := range b.Chain {
		if _, err := ch.Add(aum); err != nil {
			return nil, err
		}
	}
	head, ok := ch.Head()
	if !ok || !bytes.Equal(head[:], b.ChainHead) {
		return nil, &bundle.Error{Code: bundle.CodeStaleChain}
	}
	// Keep the sequence and hash checks when replacing the losing head.
	resolved := *local
	resolved.Chain = []bundle.Hash{head}
	return bundle.Verify(raw, rec, &resolved, now)
}
