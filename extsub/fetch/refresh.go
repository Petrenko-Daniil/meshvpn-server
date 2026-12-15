package fetch

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"time"
)

// Default refresh and error backoff parameters.
const (
	DefaultRefreshInterval   = 1 * time.Hour
	DefaultBackoffInitial    = 30 * time.Second
	DefaultBackoffMax        = 1 * time.Hour
	DefaultBackoffMultiplier = 2.0
)

// BackoffConfig configures exponential error backoff for [Refresher].
type BackoffConfig struct {
	// Initial is the delay after the first consecutive failure. Zero uses DefaultBackoffInitial.
	Initial time.Duration
	// Max caps the backoff delay. Zero uses DefaultBackoffMax.
	Max time.Duration
	// Multiplier scales each consecutive failure. Values <= 1 use DefaultBackoffMultiplier.
	Multiplier float64
}

func (c BackoffConfig) normalize() BackoffConfig {
	out := c
	if out.Initial <= 0 {
		out.Initial = DefaultBackoffInitial
	}
	if out.Max <= 0 {
		out.Max = DefaultBackoffMax
	}
	if out.Max < out.Initial {
		out.Max = out.Initial
	}
	if out.Multiplier <= 1.0 || math.IsNaN(out.Multiplier) || math.IsInf(out.Multiplier, 0) {
		out.Multiplier = DefaultBackoffMultiplier
	}
	return out
}

// ComputeBackoff returns the backoff delay for the given count of consecutive
// failures (>= 1). Non-positive counts return 0.
func ComputeBackoff(consecutiveFailures int, cfg BackoffConfig) time.Duration {
	if consecutiveFailures <= 0 {
		return 0
	}
	n := cfg.normalize()
	delay := float64(n.Initial)
	maxDelay := float64(n.Max)
	for i := 1; i < consecutiveFailures; i++ {
		if delay >= maxDelay {
			return n.Max
		}
		delay *= n.Multiplier
	}
	if delay >= maxDelay || math.IsNaN(delay) || math.IsInf(delay, 0) {
		return n.Max
	}
	d := time.Duration(math.Round(delay))
	if d < n.Initial {
		return n.Initial
	}
	if d > n.Max {
		return n.Max
	}
	return d
}

// Changed reports whether curr represents a different normalized endpoint set
// than prev. A zero-value prev is always treated as changed relative to any
// fetched snapshot.
func Changed(prev, curr Snapshot) bool {
	return prev.ContentHash != curr.ContentHash
}

// MetadataChanged reports whether provider metadata (quota, expiry, interval,
// title, filename, informational URLs, or caching validators) changed between
// prev and curr.
func MetadataChanged(prev, curr Snapshot) bool {
	a, b := prev.Metadata, curr.Metadata
	return a.UserInfo.Upload != b.UserInfo.Upload ||
		a.UserInfo.Download != b.UserInfo.Download ||
		a.UserInfo.HasUpload != b.UserInfo.HasUpload ||
		a.UserInfo.HasDownload != b.UserInfo.HasDownload ||
		a.UserInfo.Total != b.UserInfo.Total ||
		a.UserInfo.HasTotal != b.UserInfo.HasTotal ||
		a.UserInfo.HasExpire != b.UserInfo.HasExpire ||
		!a.UserInfo.ExpireAt.Equal(b.UserInfo.ExpireAt) ||
		a.UpdateInterval != b.UpdateInterval ||
		a.ProfileTitle != b.ProfileTitle ||
		a.FileName != b.FileName ||
		a.SupportURL != b.SupportURL ||
		a.WebPageURL != b.WebPageURL ||
		a.ETag != b.ETag ||
		a.LastModified != b.LastModified
}

// RefresherConfig configures a [Refresher].
type RefresherConfig struct {
	// Options are passed to Fetch on each refresh attempt.
	Options Options
	// Clock provides the current time for backoff and scheduling. Nil uses wall-clock time.
	Clock Clock
	// DefaultInterval is the refresh interval used when the server does not
	// send a valid profile-update-interval header. Zero uses DefaultRefreshInterval.
	DefaultInterval time.Duration
	// Backoff configures exponential error backoff.
	Backoff BackoffConfig
	// DisableConditionalGET disables sending If-None-Match / If-Modified-Since
	// from the previous snapshot.
	DisableConditionalGET bool
	// Logger optionally receives redacted structured refresh logs.
	Logger *slog.Logger
	// FetchFunc optionally overrides [Fetch] (primarily for unit tests).
	FetchFunc func(ctx context.Context, rawURL string, opts Options) (Snapshot, error)
}

// RefreshState is a point-in-time snapshot of a [Refresher]'s scheduling and
// failure state.
type RefreshState struct {
	ConsecutiveFailures int
	LastAttemptAt       time.Time
	LastSuccessAt       time.Time
	NextAttemptAt       time.Time
	LastError           string
}

// RefreshResult describes the outcome of a single [Refresher.Refresh] call.
type RefreshResult struct {
	Snapshot         Snapshot
	Changed          bool
	MetadataChanged  bool
	NotModified      bool
	NextRefreshAfter time.Duration
	NextAttemptAt    time.Time
}

// Refresher coordinates subscription refreshes, change detection against a
// caller-supplied previous [Snapshot], conditional GETs, and exponential
// backoff on errors using an injectable [Clock].
//
// Refresher is safe for concurrent use and stores no persistent entities or
// subscription credentials.
type Refresher struct {
	cfg      RefresherConfig
	clock    Clock
	fetchFn  func(ctx context.Context, rawURL string, opts Options) (Snapshot, error)
	interval time.Duration
	backoff  BackoffConfig
	logger   *slog.Logger

	mu    sync.Mutex
	state RefreshState
}

// NewRefresher constructs a [Refresher] with normalized defaults.
func NewRefresher(cfg RefresherConfig) *Refresher {
	clk := cfg.Clock
	if clk == nil {
		clk = ClockFunc(func() time.Time { return time.Now().UTC() })
	}
	interval := cfg.DefaultInterval
	if interval <= 0 {
		interval = DefaultRefreshInterval
	}
	fetchFn := cfg.FetchFunc
	if fetchFn == nil {
		fetchFn = Fetch
	}
	return &Refresher{
		cfg:      cfg,
		clock:    clk,
		fetchFn:  fetchFn,
		interval: interval,
		backoff:  cfg.Backoff.normalize(),
		logger:   cfg.Logger,
	}
}

// State returns a copy of the refresher's current backoff and schedule state.
func (r *Refresher) State() RefreshState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// ShouldRefresh reports whether the refresher is due to attempt a refresh at
// the current clock time.
func (r *Refresher) ShouldRefresh() bool {
	return r.NextDelay() == 0
}

// NextDelay returns the remaining duration until the next scheduled attempt
// (0 if an attempt is due immediately).
func (r *Refresher) NextDelay() time.Duration {
	r.mu.Lock()
	next := r.state.NextAttemptAt
	r.mu.Unlock()

	if next.IsZero() {
		return 0
	}
	now := r.clock.Now().UTC()
	if !now.Before(next) {
		return 0
	}
	return next.Sub(now)
}

// ResetBackoff clears accumulated failure state so the next refresh is due
// immediately.
func (r *Refresher) ResetBackoff() {
	r.mu.Lock()
	r.state.ConsecutiveFailures = 0
	r.state.NextAttemptAt = time.Time{}
	r.state.LastError = ""
	r.mu.Unlock()
}

// Refresh fetches rawURL, compares the result against prev (which may be nil
// on the first fetch), updates backoff and next-attempt state, and returns a
// [RefreshResult]. Neither the full URL path/query nor endpoint credentials
// are ever written to logs or returned errors.
func (r *Refresher) Refresh(ctx context.Context, rawURL string, prev *Snapshot) (RefreshResult, error) {
	opts := r.cfg.Options
	if opts.Clock == nil {
		opts.Clock = r.clock
	}
	if !r.cfg.DisableConditionalGET && prev != nil {
		if opts.IfNoneMatch == "" && prev.Metadata.ETag != "" {
			opts.IfNoneMatch = prev.Metadata.ETag
		}
		if opts.IfModifiedSince == "" && prev.Metadata.LastModified != "" {
			opts.IfModifiedSince = prev.Metadata.LastModified
		}
	}

	snap, err := r.fetchFn(ctx, rawURL, opts)
	now := r.clock.Now().UTC()

	if errors.Is(err, ErrNotModified) {
		if prev == nil {
			return r.recordFailure(rawURL, now, err)
		}
		merged := mergeNotModified(*prev, snap, now)
		metaChanged := MetadataChanged(*prev, merged)
		nextDelay := r.pickInterval(merged.Metadata)
		nextAt := now.Add(nextDelay)

		r.mu.Lock()
		r.state.ConsecutiveFailures = 0
		r.state.LastAttemptAt = now
		r.state.LastSuccessAt = now
		r.state.NextAttemptAt = nextAt
		r.state.LastError = ""
		r.mu.Unlock()

		if r.logger != nil {
			r.logger.Info("subscription refresh not modified",
				slog.String("url", RedactURL(rawURL)),
				slog.Bool("metadata_changed", metaChanged),
				slog.Int("endpoints", len(merged.Endpoints)),
				slog.Duration("next_refresh", nextDelay),
			)
		}
		return RefreshResult{
			Snapshot:         merged,
			Changed:          false,
			MetadataChanged:  metaChanged,
			NotModified:      true,
			NextRefreshAfter: nextDelay,
			NextAttemptAt:    nextAt,
		}, nil
	}

	if err != nil {
		return r.recordFailure(rawURL, now, err)
	}

	changed := prev == nil || Changed(*prev, snap)
	metaChanged := prev == nil || MetadataChanged(*prev, snap)
	nextDelay := r.pickInterval(snap.Metadata)
	nextAt := now.Add(nextDelay)

	r.mu.Lock()
	r.state.ConsecutiveFailures = 0
	r.state.LastAttemptAt = now
	r.state.LastSuccessAt = now
	r.state.NextAttemptAt = nextAt
	r.state.LastError = ""
	r.mu.Unlock()

	if r.logger != nil {
		r.logger.Info("subscription refreshed",
			slog.String("url", RedactURL(rawURL)),
			slog.Bool("changed", changed),
			slog.Bool("metadata_changed", metaChanged),
			slog.Int("endpoints", len(snap.Endpoints)),
			slog.Int("rejected", len(snap.Rejected)),
			slog.Bool("insecure_transport", snap.InsecureTransport),
			slog.Duration("next_refresh", nextDelay),
		)
	}

	return RefreshResult{
		Snapshot:         snap,
		Changed:          changed,
		MetadataChanged:  metaChanged,
		NotModified:      false,
		NextRefreshAfter: nextDelay,
		NextAttemptAt:    nextAt,
	}, nil
}

func (r *Refresher) recordFailure(rawURL string, now time.Time, err error) (RefreshResult, error) {
	redactedErr := wrapRedacted("refresh", rawURL, err)

	r.mu.Lock()
	r.state.ConsecutiveFailures++
	failures := r.state.ConsecutiveFailures
	delay := ComputeBackoff(failures, r.backoff)
	nextAt := now.Add(delay)
	r.state.LastAttemptAt = now
	r.state.NextAttemptAt = nextAt
	r.state.LastError = redactedErr.Error()
	r.mu.Unlock()

	if r.logger != nil {
		r.logger.Warn("subscription refresh failed",
			slog.String("url", RedactURL(rawURL)),
			slog.Int("consecutive_failures", failures),
			slog.Duration("backoff", delay),
			slog.String("error", redactedErr.Error()),
		)
	}

	return RefreshResult{
		NextRefreshAfter: delay,
		NextAttemptAt:    nextAt,
	}, redactedErr
}

func (r *Refresher) pickInterval(meta Metadata) time.Duration {
	if meta.UpdateInterval > 0 {
		return meta.UpdateInterval
	}
	return r.interval
}

func mergeNotModified(prev, partial Snapshot, now time.Time) Snapshot {
	out := prev
	out.FetchedAt = now
	out.StatusCode = partial.StatusCode
	out.RedirectCount = partial.RedirectCount
	out.InsecureTransport = partial.InsecureTransport

	// Merge any fresh metadata headers carried on the 304 response.
	if partial.Metadata.UserInfo.HasQuota() || partial.Metadata.UserInfo.HasExpire {
		out.Metadata.UserInfo = partial.Metadata.UserInfo
	}
	if partial.Metadata.UpdateInterval > 0 {
		out.Metadata.UpdateInterval = partial.Metadata.UpdateInterval
	}
	if partial.Metadata.ProfileTitle != "" {
		out.Metadata.ProfileTitle = partial.Metadata.ProfileTitle
	}
	if partial.Metadata.FileName != "" {
		out.Metadata.FileName = partial.Metadata.FileName
	}
	if partial.Metadata.SupportURL != "" {
		out.Metadata.SupportURL = partial.Metadata.SupportURL
	}
	if partial.Metadata.WebPageURL != "" {
		out.Metadata.WebPageURL = partial.Metadata.WebPageURL
	}
	if partial.Metadata.ETag != "" {
		out.Metadata.ETag = partial.Metadata.ETag
	}
	if partial.Metadata.LastModified != "" {
		out.Metadata.LastModified = partial.Metadata.LastModified
	}
	return out
}
