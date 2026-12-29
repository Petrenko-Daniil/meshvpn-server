package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"meshvpn.local/core/extsub"
	"meshvpn.local/core/extsub/parse"
)

// RawResponse is the HTTP layer result of [Raw]: a bounded, decoded body
// and sanitized provider metadata, before any parsing.
type RawResponse struct {
	Body              []byte   // decoded body (after Content-Encoding), at most MaxDecodedBytes
	Metadata          Metadata // sanitized provider metadata headers
	FetchedAt         time.Time
	StatusCode        int
	RedirectCount     int
	RawBytes          int      // wire bytes read
	RawHash           [32]byte // SHA-256 of the wire bytes
	WasCompressed     bool
	InsecureTransport bool // fetched over plain http:// (directly or after a redirect)
}

// Raw performs the HTTP part of [Fetch]: SSRF-checked dialing (also for
// every redirect target), the redirect, timeout and size limits, conditional
// headers and metadata parsing. It does not parse the body.
//
// On 304 Not Modified it returns the partial response with [ErrNotModified];
// on a non-2xx status it returns the response metadata with an
// [*HTTPStatusError]. Errors redact the URL to scheme and host.
func Raw(ctx context.Context, rawURL string, opts Options) (RawResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	parsedURL, err := validateTargetURL(rawURL, opts.AllowHTTP, opts.AllowPrivate, opts.ForbiddenPrefixes)
	if err != nil {
		return RawResponse{}, wrapRedacted("fetch", rawURL, err)
	}

	usedPlainHTTP := strings.EqualFold(parsedURL.Scheme, "http")
	redirectCount := 0
	finalURL := parsedURL

	maxRedirects := opts.maxRedirects()
	maxRaw := opts.maxRawBytes()
	maxDecoded := opts.maxDecodedBytes()
	connectTimeout := opts.connectTimeout()
	totalTimeout := opts.totalTimeout()

	userAgent := ResolveUserAgent(opts.UserAgent)
	accept := sanitizeHeaderValue(opts.Accept)
	if accept == "" {
		accept = DefaultAccept
	}

	var tlsCfg *tls.Config
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	transport := &http.Transport{
		Proxy:                 nil, // Never allow env proxy to bypass SSRF dialer.
		DialContext:           newSafeDialContext(connectTimeout, opts.AllowPrivate, opts.ForbiddenPrefixes, opts.Resolver),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   connectTimeout,
		ResponseHeaderTimeout: totalTimeout,
		DisableCompression:    true, // Enforce both raw wire cap and gunzip decoded cap.
		DisableKeepAlives:     true,
		MaxIdleConns:          1,
		ForceAttemptHTTP2:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Jar:       nil,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("%w (max %d)", ErrTooManyRedirects, maxRedirects)
			}
			// Never allow downgrading from https:// to http://.
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
					return fmt.Errorf("%w: https to http redirect downgrade forbidden", ErrSchemeNotAllowed)
				}
			}
			if err := validateParsedTargetURL(req.URL, opts.AllowHTTP, opts.AllowPrivate, opts.ForbiddenPrefixes); err != nil {
				return err
			}
			if strings.EqualFold(req.URL.Scheme, "http") {
				usedPlainHTTP = true
			}
			redirectCount = len(via)
			finalURL = req.URL

			stripRedirectHeaders(req, via, opts.ExtraHeaders)
			req.Header.Set("User-Agent", userAgent)
			req.Header.Set("Accept", accept)
			req.Header.Set("Accept-Encoding", "gzip")
			return nil
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return RawResponse{}, wrapRedacted("fetch", rawURL, fmt.Errorf("%w: %w", ErrInvalidURL, err))
	}
	applyRequestHeaders(req, userAgent, accept, opts)

	resp, err := client.Do(req) //nolint:gosec // G704: URL scheme, host, redirects, and dialed IP are SSRF-validated
	if err != nil {
		err = classifyTransportError(reqCtx, err)
		logFetchError(opts.Logger, rawURL, err)
		return RawResponse{}, wrapRedacted("fetch", rawURL, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	out := RawResponse{
		Metadata:          ParseMetadata(resp.Header),
		FetchedAt:         opts.now(),
		StatusCode:        resp.StatusCode,
		RedirectCount:     redirectCount,
		InsecureTransport: usedPlainHTTP,
	}

	if resp.StatusCode == http.StatusNotModified {
		return out, ErrNotModified
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		statusErr := &HTTPStatusError{
			StatusCode: resp.StatusCode,
			URL:        redactParsedURL(finalURL),
		}
		logFetchError(opts.Logger, rawURL, statusErr)
		return out, statusErr
	}

	if resp.ContentLength > int64(maxRaw) {
		sizeErr := fmt.Errorf("%w (Content-Length %d > %d bytes)", ErrResponseTooLarge, resp.ContentLength, maxRaw)
		logFetchError(opts.Logger, rawURL, sizeErr)
		return RawResponse{}, wrapRedacted("fetch", rawURL, sizeErr)
	}

	rawWire, err := readBounded(resp.Body, maxRaw)
	if err != nil {
		err = classifyTransportError(reqCtx, err)
		logFetchError(opts.Logger, rawURL, err)
		return RawResponse{}, wrapRedacted("fetch", rawURL, err)
	}
	out.RawHash = sha256.Sum256(rawWire)
	out.RawBytes = len(rawWire)

	body, wasCompressed, err := decodeContentEncoding(resp.Header.Get("Content-Encoding"), rawWire, maxDecoded)
	if err != nil {
		logFetchError(opts.Logger, rawURL, err)
		return RawResponse{}, wrapRedacted("fetch", rawURL, err)
	}
	out.Body = body
	out.WasCompressed = wasCompressed
	return out, nil
}

// Fetch downloads a subscription from rawURL under opts, enforces SSRF,
// redirect, timeout, and size limits, parses provider metadata headers, and
// parses the response body through core/extsub/parse.Parse.
//
// If conditional headers (IfNoneMatch / IfModifiedSince) are set and the
// server responds with 304 Not Modified, Fetch returns a partial Snapshot
// (carrying StatusCode, FetchedAt, Metadata, and transport flags) together
// with [ErrNotModified].
//
// All returned errors and log messages redact credentials, paths, and query
// parameters from the subscription URL.
func Fetch(ctx context.Context, rawURL string, opts Options) (Snapshot, error) {
	raw, err := Raw(ctx, rawURL, opts)
	if errors.Is(err, ErrNotModified) {
		return Snapshot{
			Metadata:          raw.Metadata,
			FetchedAt:         raw.FetchedAt,
			InsecureTransport: raw.InsecureTransport,
			Warnings:          buildWarnings(raw.InsecureTransport, false, false, raw.Metadata.UserInfo.Malformed),
			StatusCode:        raw.StatusCode,
			RedirectCount:     raw.RedirectCount,
		}, err
	}
	if err != nil {
		return Snapshot{}, err
	}
	meta := raw.Metadata

	parsed, err := parse.Parse(raw.Body, buildParseOptions(opts, opts.maxDecodedBytes()))
	if err != nil {
		logFetchError(opts.Logger, rawURL, err)
		return Snapshot{}, wrapRedacted("parse", rawURL, err)
	}
	endpoints := parse.ExternalEndpoints(parsed)
	hasInsecureTLS := parsed.Warnings&parse.WarnInsecureTLS != 0

	snap := Snapshot{
		Format:            parsed.Format,
		Endpoints:         endpoints,
		Rejected:          parsed.Errors,
		Unsupported:       len(parsed.Unsupported),
		Truncated:         parsed.Truncated,
		Metadata:          meta,
		FetchedAt:         raw.FetchedAt,
		ContentHash:       computeContentHash(parsed.Format, endpoints),
		RawHash:           raw.RawHash,
		InsecureTransport: raw.InsecureTransport,
		Warnings:          buildWarnings(raw.InsecureTransport, parsed.Truncated > 0, hasInsecureTLS, meta.UserInfo.Malformed),
		StatusCode:        raw.StatusCode,
		RedirectCount:     raw.RedirectCount,
		RawBytes:          raw.RawBytes,
	}

	if opts.Logger != nil {
		opts.Logger.Info("subscription fetched",
			slog.String("url", RedactURL(rawURL)),
			slog.Int("status", snap.StatusCode),
			slog.String("format", string(snap.Format)),
			slog.Int("endpoints", len(snap.Endpoints)),
			slog.Int("rejected", len(snap.Rejected)),
			slog.Bool("insecure_transport", snap.InsecureTransport),
			slog.Int("redirects", snap.RedirectCount),
		)
	}

	return snap, nil
}

func applyRequestHeaders(req *http.Request, userAgent, accept string, opts Options) {
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Encoding", "gzip")

	if v := sanitizeHeaderValue(opts.IfNoneMatch); v != "" {
		req.Header.Set("If-None-Match", v)
	}
	if v := sanitizeHeaderValue(opts.IfModifiedSince); v != "" {
		req.Header.Set("If-Modified-Since", v)
	}

	for k, v := range opts.ExtraHeaders {
		key := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if key == "" || isForbiddenExtraHeader(key) {
			continue
		}
		val := sanitizeHeaderValue(v)
		if val == "" {
			continue
		}
		req.Header.Set(key, val)
	}
}

func isForbiddenExtraHeader(canonicalKey string) bool {
	switch canonicalKey {
	case "Host", "Content-Length", "Transfer-Encoding", "Connection",
		"Keep-Alive", "Proxy-Connection", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Upgrade",
		"Accept-Encoding", "User-Agent", "Accept":
		return true
	default:
		return false
	}
}

// net/http copies the initial headers on each hop. Never reintroduce
// provider identifiers or conditional validators after crossing an origin.
func stripRedirectHeaders(req *http.Request, via []*http.Request, extra map[string]string) {
	req.Header.Del("Referer")
	for _, prev := range via {
		if sameOrigin(prev.URL, req.URL) {
			continue
		}
		for _, k := range []string{"Authorization", "Cookie", "If-None-Match", "If-Modified-Since"} {
			req.Header.Del(k)
		}
		for k := range extra {
			req.Header.Del(strings.TrimSpace(k))
		}
		return
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func classifyTransportError(reqCtx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrFetchTimeout) || errors.Is(err, ErrSSRFBlocked) ||
		errors.Is(err, ErrTooManyRedirects) || errors.Is(err, ErrSchemeNotAllowed) ||
		errors.Is(err, ErrResponseTooLarge) {
		return err
	}
	if errors.Is(reqCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrFetchTimeout, err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w: %w", ErrFetchTimeout, err)
	}
	return err
}

func readBounded(r io.Reader, maxBytes int) ([]byte, error) {
	lr := io.LimitReader(r, int64(maxBytes)+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w (> %d bytes)", ErrResponseTooLarge, maxBytes)
	}
	return data, nil
}

func decodeContentEncoding(encoding string, raw []byte, maxDecoded int) ([]byte, bool, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "", "identity":
		return raw, false, nil
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, true, fmt.Errorf("invalid gzip body: %w", err)
		}
		defer func() { _ = gr.Close() }()
		decoded, err := readBounded(gr, maxDecoded)
		if err != nil {
			return nil, true, err
		}
		return decoded, true, nil
	default:
		return nil, false, fmt.Errorf("unsupported Content-Encoding %q", enc)
	}
}

func buildParseOptions(opts Options, maxDecoded int) parse.Options {
	po := opts.ParseOptions
	if po.Limits.MaxBodyBytes <= 0 {
		po.Limits.MaxBodyBytes = maxDecoded
	}
	if po.Limits.MaxDecodedBytes <= 0 {
		po.Limits.MaxDecodedBytes = maxDecoded
	}
	if len(opts.ForbiddenPrefixes) > 0 {
		po.ForbiddenPrefixes = append(slices.Clip(po.ForbiddenPrefixes), opts.ForbiddenPrefixes...)
	}
	return po
}

func buildWarnings(insecureTransport, truncated, insecureTLS, malformedUserInfo bool) []string {
	var warnings []string
	if insecureTransport {
		warnings = append(warnings, WarningInsecureTransport)
	}
	if truncated {
		warnings = append(warnings, WarningTruncatedEndpoints)
	}
	if insecureTLS {
		warnings = append(warnings, WarningInsecureTLS)
	}
	if malformedUserInfo {
		warnings = append(warnings, WarningMalformedUserInfo)
	}
	return warnings
}

func logFetchError(logger *slog.Logger, rawURL string, err error) {
	if logger == nil {
		return
	}
	logger.Warn("subscription fetch failed",
		slog.String("url", RedactURL(rawURL)),
		slog.String("error", sanitizeError(err).Error()),
	)
}

// computeContentHash computes a deterministic SHA-256 digest over the
// snapshot endpoints (sorted by Ref, one per Ref) plus format, using
// length-prefixed encoding.
//
// Because it hashes normalized endpoints rather than raw response bytes,
// inconsequential server-side differences (reordered lines, timestamp comments,
// whitespace, base64 padding) do not cause spurious change notifications, while
// any endpoint addition, removal, rename, or parameter change alters the hash.
func computeContentHash(format parse.Format, endpoints []extsub.ExternalEndpoint) [32]byte {
	h := sha256.New()
	writeLPString(h, "meshvpn-extsub-snapshot-v2")
	writeLPString(h, string(format))
	writeUint64(h, uint64(len(endpoints)))
	for _, ep := range endpoints {
		writeLPBytes(h, ep.Ref)
		writeLPString(h, ep.Label)
		writeLPString(h, ep.Protocol)
		writeLPString(h, ep.Host)
		writeUint64(h, uint64(ep.Port))
		writeScalarMap(h, ep.Transport)
		writeScalarMap(h, ep.Creds)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func writeScalarMap(w io.Writer, m map[string]extsub.Scalar) {
	writeUint64(w, uint64(len(m)))
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		writeLPString(w, k)
		switch v := m[k].Value().(type) {
		case string:
			_, _ = w.Write([]byte{'s'})
			writeLPString(w, v)
		case []byte:
			_, _ = w.Write([]byte{'b'})
			writeLPBytes(w, v)
		case uint64:
			_, _ = w.Write([]byte{'u'})
			writeUint64(w, v)
		case bool:
			_, _ = w.Write([]byte{'t'})
			writeBool(w, v)
		default:
			_, _ = w.Write([]byte{'n'})
		}
	}
}

func writeUint64(w io.Writer, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = w.Write(buf[:])
}

func writeBool(w io.Writer, v bool) {
	if v {
		_, _ = w.Write([]byte{1})
	} else {
		_, _ = w.Write([]byte{0})
	}
}

func writeLPBytes(w io.Writer, b []byte) {
	writeUint64(w, uint64(len(b)))
	_, _ = w.Write(b)
}

func writeLPString(w io.Writer, s string) {
	writeUint64(w, uint64(len(s)))
	_, _ = io.WriteString(w, s)
}
