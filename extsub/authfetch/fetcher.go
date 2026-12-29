package authfetch

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"meshvpn.local/core/extsub"
	"meshvpn.local/server/extsub/fetch"
)

// Defaults of Config.
const (
	DefaultRefresh      = time.Hour
	DefaultBanThreshold = 3
	DefaultDegradedHold = 48 * time.Hour // ADR-0032 §12: last valid snapshot kept 24..72 h
	MinRefresh          = 15 * time.Minute
	MaxRefresh          = 24 * time.Hour
	JitterPermille      = 200 // ±20 %
)

// HTTPFunc performs one bounded, SSRF-checked fetch (fetch.Raw by default).
type HTTPFunc func(ctx context.Context, rawURL string, opts fetch.Options) (fetch.RawResponse, error)

// Config configures a Fetcher.
type Config struct {
	Self      []byte // node_id of this authority
	NetworkID []byte // 32 bytes
	Clock     Clock
	Rand      io.Reader // jitter and AEAD nonces
	Store     Store
	Secrets   Secrets
	Parser    Parser

	// Overlay lists the network's overlay prefixes: blocked at dial time
	// and passed to the parser.
	Overlay []netip.Prefix
	// FetchOptions is the base of every request (timeouts, size limits,
	// TLS roots, resolver). URL-specific fields are overwritten. AllowHTTP
	// is always set (ADR-0032 Q6: plain http:// with a warning).
	FetchOptions fetch.Options
	// HTTP overrides fetch.Raw (tests only).
	HTTP HTTPFunc

	DefaultRefresh time.Duration // refresh when neither provider nor refresh_sec set it; 0 = 1 h
	BanThreshold   int           // consecutive 401/403/404/410 or device-limit responses; 0 = 3
	DegradedHold   time.Duration // degraded -> dead_suspected after this; 0 = 48 h
	Alert          Alert
	Logger         *slog.Logger
}

// Fetcher refreshes the external subscriptions this authority is
// responsible for. It is safe for concurrent use.
type Fetcher struct {
	cfg Config
	mu  sync.Mutex
	st  map[string]*resState
}

// io.Reader does not promise concurrent access. Jitter and sealing
// share this source across workers.
type lockedRand struct {
	mu sync.Mutex
	r  io.Reader
}

func (r *lockedRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.r.Read(p)
}

type resState struct {
	sourceGen    uint64
	next         time.Time
	failures     int
	banHits      int
	firstFailure time.Time
}

// New returns a Fetcher. Self, NetworkID, Clock, Rand, Store, Secrets and
// Parser are required.
func New(cfg Config) (*Fetcher, error) {
	if len(cfg.Self) == 0 || len(cfg.NetworkID) != extsub.NetworkIDSize || cfg.Clock == nil || cfg.Rand == nil ||
		cfg.Store == nil || cfg.Secrets == nil || cfg.Parser == nil {
		return nil, errors.New("authfetch: incomplete config")
	}
	if cfg.HTTP == nil {
		cfg.HTTP = fetch.Raw
	}
	if cfg.DefaultRefresh <= 0 {
		cfg.DefaultRefresh = DefaultRefresh
	}
	if cfg.BanThreshold <= 0 {
		cfg.BanThreshold = DefaultBanThreshold
	}
	if cfg.DegradedHold <= 0 {
		cfg.DegradedHold = DefaultDegradedHold
	}
	cfg.Rand = &lockedRand{r: cfg.Rand}
	cfg.Overlay = slices.Clone(cfg.Overlay)
	return &Fetcher{cfg: cfg, st: map[string]*resState{}}, nil
}

// SetOverlay replaces the network overlay prefixes blocked at dial time and
// passed to the parser. Safe for concurrent use.
func (f *Fetcher) SetOverlay(prefixes []netip.Prefix) {
	f.mu.Lock()
	f.cfg.Overlay = slices.Clone(prefixes)
	f.mu.Unlock()
}

func (f *Fetcher) overlay() []netip.Prefix {
	f.mu.Lock()
	out := slices.Clone(f.cfg.Overlay)
	f.mu.Unlock()
	return out
}

// Result describes one refresh attempt.
type Result struct {
	Health   uint8
	Fetched  bool // the provider (or the inline payload) was contacted/parsed
	Changed  bool // endpoints differ from the previous snapshot
	Next     time.Time
	Err      error // the fetch or parse error, redacted
	Snapshot *extsub.ExternalSubSnapshot
}

// Tick refreshes every resource that is active, for which this authority is
// Responsible, and whose refresh is due. live lists the live authority
// node_ids. It returns the results of the attempts made.
func (f *Fetcher) Tick(ctx context.Context, resources []Resource, live [][]byte) []Result {
	now := f.cfg.Clock.Now()
	type job struct {
		res  Resource
		prev *extsub.ExternalSubSnapshot
	}
	var jobs []job
	active := make(map[string]bool, len(resources))
	for _, res := range resources {
		if res.Status != 0 && res.Status != StatusActive {
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		id := string(res.ID)
		if active[id] {
			continue
		}
		active[id] = true
		prev, version, have := f.load(res)
		fresh := have && now.Sub(version) < FailoverAge(f.interval(res, prev))
		if !Responsible(res, f.cfg.Self, live, fresh) {
			f.forget(res.ID)
			continue
		}
		if !f.due(res, prev, version, have, now) {
			continue
		}
		jobs = append(jobs, job{res, prev})
	}
	f.mu.Lock()
	for id := range f.st {
		if !active[id] {
			delete(f.st, id)
		}
	}
	f.mu.Unlock()
	if len(jobs) == 0 {
		return nil
	}
	// Preserve input order and bound both workers and in-flight responses.
	const maxWorkers = 4
	out := make([]Result, len(jobs))
	work := make(chan int)
	var wg sync.WaitGroup
	for range min(len(jobs), maxWorkers) {
		wg.Go(func() {
			for i := range work {
				j := jobs[i]
				out[i] = f.refresh(ctx, j.res, j.prev)
			}
		})
	}
	n := 0
dispatch:
	for i := range jobs {
		select {
		case work <- i:
			n++
		case <-ctx.Done():
			break dispatch
		}
	}
	close(work)
	wg.Wait()
	return out[:n]
}

// Refresh refreshes one resource now, regardless of schedule and
// responsibility (meshctl res refresh on an authority).
func (f *Fetcher) Refresh(ctx context.Context, res Resource) Result {
	prev, _, _ := f.load(res)
	return f.refresh(ctx, res, prev)
}

// NextDue returns when res is next due on this authority (zero if unknown).
func (f *Fetcher) NextDue(resourceID []byte) time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.st[string(resourceID)]; s != nil {
		return s.next
	}
	return time.Time{}
}

func (f *Fetcher) forget(id []byte) {
	f.mu.Lock()
	delete(f.st, string(id))
	f.mu.Unlock()
}

func (f *Fetcher) state(res Resource) *resState {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.st[string(res.ID)]
	if s == nil || s.sourceGen != res.SourceGen {
		s = &resState{sourceGen: res.SourceGen}
		f.st[string(res.ID)] = s
	}
	return s
}

func (f *Fetcher) due(res Resource, prev *extsub.ExternalSubSnapshot, version time.Time, have bool, now time.Time) bool {
	s := f.state(res)
	f.mu.Lock()
	defer f.mu.Unlock()
	if s.next.IsZero() {
		// After a restart or a takeover, continue from the stored snapshot
		// of the current source instead of fetching at once.
		if have && prev != nil && prev.SourceGen == res.SourceGen {
			s.next = version.Add(f.jitter(f.interval(res, prev)))
		} else {
			s.next = now
		}
	}
	return !now.Before(s.next)
}

// load returns the stored snapshot of res if it can be opened, with the
// version time of its StateRecord.
func (f *Fetcher) load(res Resource) (*extsub.ExternalSubSnapshot, time.Time, bool) {
	raw, version, ok := f.cfg.Store.Get(extsub.SnapKey(res.ID))
	if !ok {
		return nil, time.Time{}, false
	}
	snap, _, err := extsub.OpenSnapshot(f.cfg.Secrets.ExtsubSecret, f.cfg.NetworkID, res.ID, raw)
	if err != nil {
		f.log().Warn("extsub snapshot unreadable", slog.String("resource", hexID(res.ID)), slog.String("err", err.Error()))
		return nil, version, true
	}
	return snap, version, true
}

// interval is the base refresh interval: the provider's
// profile-update-interval if known, else refresh_sec, else the default.
func (f *Fetcher) interval(res Resource, prev *extsub.ExternalSubSnapshot) time.Duration {
	if prev != nil && prev.SourceGen == res.SourceGen && prev.UpdateIntervalS != 0 {
		return clampRefresh(time.Duration(prev.UpdateIntervalS) * time.Second)
	}
	if res.RefreshSec != 0 {
		return clampRefresh(time.Duration(res.RefreshSec) * time.Second)
	}
	return clampRefresh(f.cfg.DefaultRefresh)
}

func clampRefresh(d time.Duration) time.Duration { return min(max(d, MinRefresh), MaxRefresh) }

// jitter returns d scaled by a uniform factor in [0.8, 1.2] from Rand.
func (f *Fetcher) jitter(d time.Duration) time.Duration {
	var b [8]byte
	if _, err := io.ReadFull(f.cfg.Rand, b[:]); err != nil {
		return d
	}
	pm := 1000 - JitterPermille + int64(binary.BigEndian.Uint64(b[:])%uint64(2*JitterPermille+1)) //nolint:gosec // G115: bounded by 401
	return time.Duration(int64(d) / 1000 * pm)
}

// backoff returns the retry delay after n consecutive failures: 15 min,
// doubled per failure, never above the refresh interval.
func backoff(n int, interval time.Duration) time.Duration {
	d := MinRefresh
	for i := 1; i < n && d < interval; i++ {
		d *= 2
	}
	return min(d, max(interval, MinRefresh))
}

// outcome classifies a refresh attempt.
type outcome int

const (
	okFetched outcome = iota
	okNotModified
	banSignal
	transient
)

func (f *Fetcher) refresh(ctx context.Context, res Resource, prev *extsub.ExternalSubSnapshot) Result {
	now := f.cfg.Clock.Now()
	s := f.state(res)
	if prev != nil && prev.SourceGen != res.SourceGen {
		prev = nil // a replaced source starts from scratch (ADR-0032 §2)
	}
	secret, err := f.cfg.Secrets.ExtsubSecret(res.SecretGen)
	if err != nil {
		return f.finish(res, s, prev, nil, transient, fmt.Errorf("authfetch: extsub secret: %w", err), now)
	}
	var src extsub.ExternalSourcePayload
	if err := extsub.OpenItem(extsub.ItemContext{Secret: secret, NetworkID: f.cfg.NetworkID, ResourceID: res.ID,
		Gen: res.SecretGen, Kind: extsub.KindSource}, res.SourceSealed, &src); err != nil {
		return f.finish(res, s, prev, nil, transient, fmt.Errorf("authfetch: open source: %w", err), now)
	}

	ov := f.overlay()
	in := ParseInput{FileName: src.FileName, AllowInsecureTLS: res.AllowInsecureTLS, Forbidden: ov}
	var body []byte
	var meta fetch.Metadata
	var plainHTTP bool
	switch {
	case res.SourceKind == SourceInline || (len(src.InlineData) > 0 && src.URL == ""):
		body = src.InlineData
	case src.URL != "":
		opts, err := f.requestOptions(res, secret, &src, prev)
		if err != nil {
			return f.finish(res, s, prev, nil, transient, err, now)
		}
		raw, err := f.cfg.HTTP(ctx, src.URL, opts)
		meta, plainHTTP = raw.Metadata, raw.InsecureTransport
		var st *fetch.HTTPStatusError
		switch {
		case errors.Is(err, fetch.ErrNotModified) && prev != nil:
			return f.finish(res, s, prev, &attempt{meta: meta, plainHTTP: plainHTTP}, okNotModified, nil, now)
		case errors.As(err, &st) && isBanStatus(st.StatusCode):
			return f.finish(res, s, prev, nil, banSignal, err, now)
		case err != nil:
			return f.finish(res, s, prev, nil, transient, err, now)
		}
		body = raw.Body
		in.ContentType = meta.ContentType
		if meta.FileName != "" {
			in.FileName = meta.FileName
		}
	default:
		return f.finish(res, s, prev, nil, transient, errors.New("authfetch: source has neither URL nor inline data"), now)
	}

	pr, err := f.cfg.Parser.Parse(body, in)
	if err != nil {
		return f.finish(res, s, prev, nil, transient, fmt.Errorf("authfetch: parse: %w", err), now)
	}
	a := &attempt{meta: meta, plainHTTP: plainHTTP, parsed: &pr}
	if pr.DeviceLimit {
		return f.finish(res, s, prev, a, banSignal, errors.New("authfetch: provider signals a device limit"), now)
	}
	return f.finish(res, s, prev, a, okFetched, nil, now)
}

type attempt struct {
	meta      fetch.Metadata
	plainHTTP bool
	parsed    *ParseResult
}

func isBanStatus(code int) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return true
	}
	return false
}

// requestOptions builds the request: stable synthetic identity, allowlisted
// static headers, conditional ETag, SSRF settings.
func (f *Fetcher) requestOptions(res Resource, secret []byte, src *extsub.ExternalSourcePayload,
	prev *extsub.ExternalSubSnapshot,
) (fetch.Options, error) {
	opts := f.cfg.FetchOptions
	opts.AllowHTTP = true
	opts.ForbiddenPrefixes = append(slices.Clone(opts.ForbiddenPrefixes), f.overlay()...)
	opts.Clock = f.cfg.Clock
	opts.IfModifiedSince = ""
	opts.IfNoneMatch = ""
	if prev != nil && prev.ETag != "" {
		opts.IfNoneMatch = prev.ETag
	}
	h, err := Identity(res, secret, src)
	if err != nil {
		return opts, err
	}
	opts.UserAgent = h.UserAgent
	opts.ExtraHeaders = h.Headers
	return opts, nil
}

// SyntheticIdentity is what the fetcher presents to the provider.
type SyntheticIdentity struct {
	UserAgent string
	Headers   map[string]string
}

// allowedStaticHeaders are the ExternalSourcePayload.ExtraHeader keys the
// fetcher sends (non-identifying, spec/extsub §4.1). Identity headers come
// only from the synthetic profile.
var allowedStaticHeaders = map[string]bool{"Accept-Language": true}

// Identity returns the synthetic identity of res: a pure function of the
// resource, its source_gen and the operator's payload. It never depends on
// past responses, so limits and bans are never evaded by rotation.
func Identity(res Resource, secret []byte, src *extsub.ExternalSourcePayload) (SyntheticIdentity, error) {
	p := res.Profile
	if p == nil {
		h, err := extsub.DefaultHWID(secret, res.ID, res.SourceGen, 0, 0)
		if err != nil {
			return SyntheticIdentity{}, err
		}
		p = &extsub.DeviceProfile{Version: 1, HWID: h}
	}
	id := SyntheticIdentity{UserAgent: fetch.DefaultUserAgent, Headers: map[string]string{"x-hwid": p.HWID}}
	if p.UserAgent != "" {
		id.UserAgent = fetch.ResolveUserAgent(p.UserAgent)
	}
	if src.UserAgent != "" {
		id.UserAgent = fetch.ResolveUserAgent(src.UserAgent)
	}
	for k, v := range map[string]string{"x-device-os": p.DeviceOS, "x-ver-os": p.OSVersion, "x-device-model": p.DeviceModel} {
		if v != "" {
			id.Headers[k] = v
		}
	}
	for k, v := range src.ExtraHeader {
		if allowedStaticHeaders[http.CanonicalHeaderKey(k)] {
			id.Headers[http.CanonicalHeaderKey(k)] = v
		}
	}
	return id, nil
}

// finish derives health, writes the snapshot, schedules the next attempt.
func (f *Fetcher) finish(res Resource, s *resState, prev *extsub.ExternalSubSnapshot, a *attempt, kind outcome,
	cause error, now time.Time,
) Result {
	snap := &extsub.ExternalSubSnapshot{Version: 1, ResourceID: res.ID, SourceGen: res.SourceGen,
		Endpoints: []extsub.ExternalEndpoint{}}
	if prev != nil {
		cp := *prev
		snap = &cp
	}
	prevHealth := snap.Health
	changed := false

	f.mu.Lock()
	switch kind {
	case okFetched, okNotModified:
		s.failures, s.banHits, s.firstFailure = 0, 0, time.Time{}
	case banSignal:
		s.banHits++
		s.failures++
	case transient:
		s.failures++
	}
	if kind == banSignal || kind == transient {
		if s.firstFailure.IsZero() {
			s.firstFailure = now
		}
	}
	banHits, firstFailure, failures := s.banHits, s.firstFailure, s.failures
	f.mu.Unlock()

	switch kind {
	case okFetched, okNotModified:
		snap.FetchedAt = unix(now)
		applyMeta(snap, a.meta)
		snap.Warnings &^= extsub.WarnPlainHTTPSource
		if a.plainHTTP {
			snap.Warnings |= extsub.WarnPlainHTTPSource
		}
		if a.parsed != nil {
			eps, truncated := normalize(a.parsed.Endpoints)
			changed = !sameEndpoints(snap.Endpoints, eps)
			snap.Endpoints = eps
			snap.SkippedInvalid, snap.Unsupported = a.parsed.SkippedInvalid, a.parsed.Unsupported
			snap.ObservedCapacity = a.parsed.ObservedCapacity
			snap.Warnings &= extsub.WarnPlainHTTPSource
			if a.parsed.InsecureTLS {
				snap.Warnings |= extsub.WarnInsecureTLSAllowed
			}
			if truncated || a.parsed.Truncated {
				snap.Warnings |= extsub.WarnTruncatedEndpoints
			}
			if a.parsed.Unsupported > 0 {
				snap.Warnings |= extsub.WarnUnsupportedByEngine
			}
		}
		snap.Health = contentHealth(snap, now)
		if kind == okFetched && len(snap.Endpoints) == 0 && snap.Health == extsub.HealthActive {
			snap.Health = extsub.HealthDegraded // a 2xx without endpoints is not a working source
		}
	case banSignal:
		if banHits >= f.cfg.BanThreshold {
			snap.Health = extsub.HealthBannedSuspected
		} else {
			snap.Health = f.failureHealth(prev, firstFailure, now)
		}
	case transient:
		snap.Health = f.failureHealth(prev, firstFailure, now)
	}

	interval := f.interval(res, snap)
	next := now.Add(f.jitter(interval))
	if kind == banSignal || kind == transient {
		next = now.Add(f.jitter(backoff(failures, interval)))
	}
	f.mu.Lock()
	s.next = next
	f.mu.Unlock()

	cause = fetch.SanitizeError(cause)

	r := Result{Health: snap.Health, Fetched: kind == okFetched || kind == okNotModified, Changed: changed,
		Next: next, Err: cause, Snapshot: snap}
	if err := f.store(res, snap); err != nil {
		r.Err = errors.Join(cause, err)
	}
	if snap.Health != prevHealth && f.cfg.Alert != nil &&
		(snap.Health == extsub.HealthBannedSuspected || snap.Health == extsub.HealthDeadSuspected) {
		f.cfg.Alert(res.ID, snap.Health, reason(kind, cause))
	}
	f.log().Info("extsub refresh", slog.String("resource", hexID(res.ID)), slog.Int("health", int(snap.Health)),
		slog.Int("endpoints", len(snap.Endpoints)), slog.Bool("changed", changed), slog.Time("next", next),
		slog.Any("err", cause))
	return r
}

// failureHealth keeps banned_suspected until a successful fetch, keeps the
// last valid snapshot as degraded for DegradedHold, then dead_suspected.
func (f *Fetcher) failureHealth(prev *extsub.ExternalSubSnapshot, firstFailure, now time.Time) uint8 {
	if prev != nil && prev.Health == extsub.HealthBannedSuspected {
		return extsub.HealthBannedSuspected
	}
	since := firstFailure
	if prev != nil && prev.FetchedAt != 0 {
		since = time.Unix(int64(prev.FetchedAt), 0) //nolint:gosec // G115: Unix seconds fit int64
	}
	if now.Sub(since) >= f.cfg.DegradedHold {
		return extsub.HealthDeadSuspected
	}
	return extsub.HealthDegraded
}

// contentHealth derives health from subscription-userinfo.
func contentHealth(s *extsub.ExternalSubSnapshot, now time.Time) uint8 {
	if s.ExpireAt != 0 && s.ExpireAt <= unix(now) {
		return extsub.HealthExpired
	}
	if s.QuotaTotal != 0 && sat(s.QuotaUpload, s.QuotaDownload) >= s.QuotaTotal {
		return extsub.HealthQuotaExhausted
	}
	return extsub.HealthActive
}

func sat(a, b uint64) uint64 {
	if a > ^uint64(0)-b {
		return ^uint64(0)
	}
	return a + b
}

func applyMeta(s *extsub.ExternalSubSnapshot, m fetch.Metadata) {
	if m.ETag != "" {
		s.ETag = m.ETag
	}
	if m.UpdateInterval > 0 {
		s.UpdateIntervalS = uint32(clampRefresh(m.UpdateInterval) / time.Second) //nolint:gosec // G115: <= 86400
	}
	u := m.UserInfo
	if u.HasUpload || u.HasDownload || u.HasTotal {
		s.QuotaUpload, s.QuotaDownload, s.QuotaTotal = u.Upload, u.Download, 0
		if u.HasTotal {
			s.QuotaTotal = u.Total
		}
	}
	if u.HasExpire {
		s.ExpireAt = unix(u.ExpireAt)
	}
}

// normalize sorts endpoints by Ref, drops duplicate refs and caps the list.
func normalize(eps []extsub.ExternalEndpoint) ([]extsub.ExternalEndpoint, bool) {
	out := slices.Clone(eps)
	slices.SortStableFunc(out, func(a, b extsub.ExternalEndpoint) int { return bytes.Compare(a.Ref, b.Ref) })
	out = slices.CompactFunc(out, func(a, b extsub.ExternalEndpoint) bool { return bytes.Equal(a.Ref, b.Ref) })
	if out == nil {
		out = []extsub.ExternalEndpoint{}
	}
	if len(out) > extsub.MaxEndpoints {
		return out[:extsub.MaxEndpoints], true
	}
	return out, false
}

func sameEndpoints(a, b []extsub.ExternalEndpoint) bool {
	if len(a) != len(b) {
		return false
	}
	ea, err1 := extsub.Encode(&extsub.ExternalSubSnapshot{Version: 1, ResourceID: make([]byte, 16), Health: 1, Endpoints: a})
	eb, err2 := extsub.Encode(&extsub.ExternalSubSnapshot{Version: 1, ResourceID: make([]byte, 16), Health: 1, Endpoints: b})
	return err1 == nil && err2 == nil && bytes.Equal(ea, eb)
}

func (f *Fetcher) store(res Resource, snap *extsub.ExternalSubSnapshot) error {
	secret, err := f.cfg.Secrets.ExtsubSecret(res.SecretGen)
	if err != nil {
		return err
	}
	env, err := extsub.SealSnapshot(f.cfg.Rand, secret, f.cfg.NetworkID, res.SecretGen, snap)
	if err != nil {
		return fmt.Errorf("authfetch: seal snapshot: %w", err)
	}
	return f.cfg.Store.Put(extsub.SnapKey(res.ID), env)
}

func reason(kind outcome, cause error) string {
	var st *fetch.HTTPStatusError
	switch {
	case errors.As(cause, &st):
		return fmt.Sprintf("http status %d", st.StatusCode)
	case kind == banSignal:
		return "device limit"
	case cause != nil:
		return "fetch failing"
	}
	return ""
}

func unix(t time.Time) uint64 {
	if t.Unix() < 0 {
		return 0
	}
	return uint64(t.Unix()) //nolint:gosec // G115: checked non-negative above
}

func hexID(id []byte) string { return fmt.Sprintf("%x", id) }

func (f *Fetcher) log() *slog.Logger {
	if f.cfg.Logger != nil {
		return f.cfg.Logger
	}
	return slog.New(slog.DiscardHandler)
}
