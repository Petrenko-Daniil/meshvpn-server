package fetch

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"meshvpn.local/core/extsub"
	"meshvpn.local/core/extsub/parse"
)

// Default limits and timeouts matching spec/extsub §5.1 and core/extsub/parse.
const (
	DefaultConnectTimeout  = 5 * time.Second
	DefaultTotalTimeout    = 15 * time.Second
	DefaultMaxRedirects    = 3
	DefaultMaxRawBytes     = parse.DefaultMaxBodyBytes
	DefaultMaxDecodedBytes = parse.DefaultMaxDecodedBytes

	// MinUpdateInterval and MaxUpdateInterval clamp provider
	// profile-update-interval headers to [15m, 24h] (900s..86400s).
	MinUpdateInterval = 15 * time.Minute
	MaxUpdateInterval = 24 * time.Hour

	// DefaultAccept prefers plain text and JSON subscription bodies over HTML.
	DefaultAccept = "text/plain, application/json;q=0.9, */*;q=0.1"
)

// Warning identifiers recorded in [Snapshot.Warnings].
const (
	WarningInsecureTransport  = "insecure_transport"
	WarningTruncatedEndpoints = "truncated_endpoints"
	WarningInsecureTLS        = "insecure_tls_allowed"
	WarningMalformedUserInfo  = "malformed_userinfo"
)

// Client-like User-Agent presets for subscription servers that vary response
// format by User-Agent.
const (
	UserAgentV2RayN     = "v2rayN/7.12.7"
	UserAgentThrone     = "Throne/1.0.10"
	UserAgentSingBox    = "sing-box/1.11.4"
	UserAgentClashVerge = "clash-verge/2.2.3"

	// DefaultUserAgent mimics a widely supported client that receives standard
	// URI-list / base64 feeds from third-party subscription panels.
	DefaultUserAgent = UserAgentV2RayN
)

// Preset names accepted by [ResolveUserAgent] and [Options.UserAgent].
const (
	PresetV2RayN     = "v2rayn"
	PresetThrone     = "throne"
	PresetSingBox    = "sing-box"
	PresetClashVerge = "clash-verge"
)

// Sentinel errors returned by [Fetch] and [Refresher.Refresh].
var (
	ErrInvalidURL       = errors.New("fetch: invalid subscription URL")
	ErrSchemeNotAllowed = errors.New("fetch: URL scheme not allowed")
	ErrSSRFBlocked      = errors.New("fetch: target address blocked by SSRF policy")
	ErrTooManyRedirects = errors.New("fetch: redirect limit exceeded")
	ErrResponseTooLarge = errors.New("fetch: response body exceeds size limit")
	ErrHTTPStatus       = errors.New("fetch: unexpected HTTP status")
	ErrNotModified      = errors.New("fetch: subscription not modified")
	ErrFetchTimeout     = errors.New("fetch: request timed out")
)

// HTTPStatusError reports a non-2xx HTTP status from a subscription server.
// URL is always redacted to scheme + host.
type HTTPStatusError struct {
	StatusCode int
	URL        string
}

// Error implements the error interface.
func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("%s: status %d from %s", ErrHTTPStatus, e.StatusCode, e.URL)
}

// Unwrap allows errors.Is(err, ErrHTTPStatus).
func (e *HTTPStatusError) Unwrap() error {
	return ErrHTTPStatus
}

// HostResolver resolves hostnames to IP addresses for the SSRF-checked dialer.
// [*net.Resolver] satisfies this interface.
type HostResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Clock provides the current time for timestamps and refresh backoff.
type Clock interface {
	Now() time.Time
}

// ClockFunc adapts a plain function to [Clock].
type ClockFunc func() time.Time

// Now implements [Clock].
func (f ClockFunc) Now() time.Time { return f() }

// Options configures a single [Fetch] call.
//
// Use [DefaultOptions] for standard defaults (which enable AllowHTTP: true per
// ADR-0032 Q6, flagging plain http:// fetches in [Snapshot.InsecureTransport]).
// Passing a zero-value Options{} enforces strict HTTPS-only fetching
// (AllowHTTP: false) while still applying default timeouts, redirect limit,
// size caps, User-Agent, and Accept headers.
type Options struct {
	// AllowHTTP permits plain http:// subscription URLs. When an http:// URL is
	// fetched, Snapshot.InsecureTransport is set to true and WarningInsecureTransport
	// is added to Snapshot.Warnings. Redirect downgrades from https:// to http://
	// are always rejected regardless of AllowHTTP.
	AllowHTTP bool

	// AllowPrivate permits dialing loopback, RFC 1918 private, IPv6 ULA,
	// link-local, CGNAT, multicast, unspecified, and reserved addresses.
	// Intended strictly for tests and isolated lab environments.
	AllowPrivate bool

	// ForbiddenPrefixes specifies additional IP prefixes that are always
	// blocked by the dialer (even when AllowPrivate is true), such as a
	// MeshVPN network's overlay prefix. Also forwarded to parse.Parse.
	ForbiddenPrefixes []netip.Prefix

	// ConnectTimeout bounds TCP+DNS dial time per attempt. Zero uses DefaultConnectTimeout.
	ConnectTimeout time.Duration

	// TotalTimeout bounds the full HTTP fetch including redirects and body read.
	// Zero uses DefaultTotalTimeout.
	TotalTimeout time.Duration

	// MaxRedirects caps the number of HTTP redirects followed.
	// Zero uses DefaultMaxRedirects (3); a negative value disables redirects.
	MaxRedirects int

	// MaxRawBytes caps raw wire response bytes. Zero uses DefaultMaxRawBytes (2 MiB).
	MaxRawBytes int

	// MaxDecodedBytes caps decompressed response bytes (after gzip) and is
	// forwarded to parse.Parse for base64 decoding. Zero uses DefaultMaxDecodedBytes (4 MiB).
	MaxDecodedBytes int

	// UserAgent selects either a preset name ("v2rayn", "throne", "sing-box",
	// "clash-verge") or an explicit User-Agent header value. Empty uses DefaultUserAgent.
	UserAgent string

	// Accept overrides the HTTP Accept header. Empty uses DefaultAccept.
	Accept string

	// ExtraHeaders adds optional static headers (for example synthetic device
	// profile headers x-hwid, x-device-os, x-ver-os, x-device-model).
	// Hop-by-hop headers and Host/Content-Length/Accept-Encoding are ignored.
	ExtraHeaders map[string]string

	// IfNoneMatch sets the conditional If-None-Match request header.
	IfNoneMatch string

	// IfModifiedSince sets the conditional If-Modified-Since request header.
	IfModifiedSince string

	// ParseOptions configures the underlying core/extsub/parse.Parse call.
	// ForbiddenPrefixes are merged with Options.ForbiddenPrefixes; zero
	// Limits.MaxBodyBytes and Limits.MaxDecodedBytes use MaxDecodedBytes (the
	// wire size is already capped by MaxRawBytes).
	ParseOptions parse.Options

	// TLSConfig optionally customizes TLS verification (for example custom
	// RootCAs in tests). A shallow clone is used; MinVersion defaults to TLS 1.2.
	TLSConfig *tls.Config

	// Resolver optionally overrides DNS resolution used by the SSRF-checked dialer.
	// Nil uses net.DefaultResolver.
	Resolver HostResolver

	// Clock optionally supplies the current time for Snapshot.FetchedAt.
	// Nil uses wall-clock time.
	Clock Clock

	// Logger optionally receives redacted structured diagnostics. Nil discards logs.
	Logger *slog.Logger
}

// DefaultOptions returns the standard fetcher configuration, including
// AllowHTTP: true (plain http:// is allowed but flagged in the snapshot).
func DefaultOptions() Options {
	return Options{
		AllowHTTP:       true,
		ConnectTimeout:  DefaultConnectTimeout,
		TotalTimeout:    DefaultTotalTimeout,
		MaxRedirects:    DefaultMaxRedirects,
		MaxRawBytes:     DefaultMaxRawBytes,
		MaxDecodedBytes: DefaultMaxDecodedBytes,
		UserAgent:       DefaultUserAgent,
		Accept:          DefaultAccept,
	}
}

func (o Options) connectTimeout() time.Duration {
	if o.ConnectTimeout > 0 {
		return o.ConnectTimeout
	}
	return DefaultConnectTimeout
}

func (o Options) totalTimeout() time.Duration {
	if o.TotalTimeout > 0 {
		return o.TotalTimeout
	}
	return DefaultTotalTimeout
}

func (o Options) maxRedirects() int {
	if o.MaxRedirects < 0 {
		return 0
	}
	if o.MaxRedirects == 0 {
		return DefaultMaxRedirects
	}
	return o.MaxRedirects
}

func (o Options) maxRawBytes() int {
	if o.MaxRawBytes > 0 {
		return o.MaxRawBytes
	}
	return DefaultMaxRawBytes
}

func (o Options) maxDecodedBytes() int {
	if o.MaxDecodedBytes > 0 {
		return o.MaxDecodedBytes
	}
	return DefaultMaxDecodedBytes
}

func (o Options) now() time.Time {
	if o.Clock != nil {
		return o.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

// ResolveUserAgent maps a preset key (case-insensitive) or custom string to a
// concrete User-Agent header value, stripping control characters.
func ResolveUserAgent(spec string) string {
	s := sanitizeHeaderValue(spec)
	if s == "" {
		return DefaultUserAgent
	}
	switch strings.ToLower(s) {
	case PresetV2RayN:
		return UserAgentV2RayN
	case PresetThrone:
		return UserAgentThrone
	case PresetSingBox, "singbox":
		return UserAgentSingBox
	case PresetClashVerge, "clashverge", "clash":
		return UserAgentClashVerge
	default:
		return s
	}
}

// UserInfo holds quota and expiry metadata parsed from a subscription-userinfo
// HTTP header.
type UserInfo struct {
	// Upload and Download are the consumed bytes reported by the provider.
	Upload      uint64
	Download    uint64
	HasUpload   bool
	HasDownload bool

	// Total is the quota limit in bytes. HasTotal is false when omitted or 0
	// (unlimited / unknown).
	Total    uint64
	HasTotal bool

	// ExpireAt is the UTC subscription expiry timestamp. HasExpire is false
	// when omitted or 0 (unknown / no expiry).
	ExpireAt  time.Time
	HasExpire bool

	// Malformed is true if one or more tokens in subscription-userinfo could
	// not be parsed. Valid fields in the same header are still populated.
	Malformed bool
}

// UsedBytes returns the saturating sum of Upload and Download bytes.
func (u UserInfo) UsedBytes() uint64 {
	if u.Upload > ^uint64(0)-u.Download {
		return ^uint64(0)
	}
	return u.Upload + u.Download
}

// HasQuota reports whether any traffic counter or total quota was parsed.
func (u UserInfo) HasQuota() bool {
	return u.HasUpload || u.HasDownload || u.HasTotal
}

// Metadata holds sanitized provider metadata extracted from HTTP response
// headers.
type Metadata struct {
	UserInfo       UserInfo
	UpdateInterval time.Duration // clamped to [MinUpdateInterval, MaxUpdateInterval]; 0 if absent/invalid
	ProfileTitle   string        // decoded from base64: prefix if present, sanitized
	FileName       string        // sanitized filename from Content-Disposition
	SupportURL     string        // validated http(s) URL from support-url
	WebPageURL     string        // validated http(s) URL from profile-web-page-url
	ETag           string        // raw ETag header for conditional GET
	LastModified   string        // raw Last-Modified header for conditional GET
	ContentType    string        // raw Content-Type header
}

// Snapshot is the immutable result of fetching and parsing a subscription.
// String, GoString, and LogValue redact endpoint credentials.
type Snapshot struct {
	Format            parse.Format
	Endpoints         []extsub.ExternalEndpoint // sorted by Ref, one per Ref (spec/extsub §4.3)
	Rejected          []parse.ItemError
	Unsupported       int // parsed endpoints the engine does not run
	Truncated         int
	Metadata          Metadata
	FetchedAt         time.Time
	ContentHash       [32]byte // SHA-256 of canonical normalized endpoints
	RawHash           [32]byte // SHA-256 of raw response bytes
	InsecureTransport bool     // true when fetched over plain http://
	Warnings          []string
	StatusCode        int
	RedirectCount     int
	RawBytes          int
}

// ContentHashHex returns the lowercase hex encoding of ContentHash.
func (s Snapshot) ContentHashHex() string {
	return hex.EncodeToString(s.ContentHash[:])
}

// String returns a credential-safe summary of the snapshot.
func (s Snapshot) String() string {
	return fmt.Sprintf(
		"Snapshot{format=%s endpoints=%d rejected=%d hash=%s insecure_transport=%t fetched_at=%s}",
		s.Format, len(s.Endpoints), len(s.Rejected), s.ContentHashHex()[:16],
		s.InsecureTransport, s.FetchedAt.UTC().Format(time.RFC3339),
	)
}

// GoString returns a credential-safe representation of the snapshot.
func (s Snapshot) GoString() string { return s.String() }

// LogValue implements slog.LogValuer without exposing endpoint credentials.
func (s Snapshot) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("format", string(s.Format)),
		slog.Int("endpoints", len(s.Endpoints)),
		slog.Int("rejected", len(s.Rejected)),
		slog.Int("truncated", s.Truncated),
		slog.String("content_hash", s.ContentHashHex()),
		slog.Bool("insecure_transport", s.InsecureTransport),
		slog.Time("fetched_at", s.FetchedAt.UTC()),
	)
}

func sanitizeHeaderValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}
