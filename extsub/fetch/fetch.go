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
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"meshvpn.local/core/extsub/importer"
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

			// Strip sensitive headers on cross-origin redirects.
			if len(via) > 0 && !sameOrigin(via[len(via)-1].URL, req.URL) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
			}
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
// parses the response body through core/extsub/importer.Parse.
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

	parseOpts := buildImporterOptions(opts, meta.ContentType, opts.maxRawBytes(), opts.maxDecodedBytes(), raw.WasCompressed)
	parsed, err := importer.Parse(raw.Body, parseOpts)
	if err != nil {
		logFetchError(opts.Logger, rawURL, err)
		return Snapshot{}, wrapRedacted("parse", rawURL, err)
	}

	hasInsecureTLS := false
	for _, ep := range parsed.Endpoints {
		if ep.Security.Insecure {
			hasInsecureTLS = true
			break
		}
	}

	snap := Snapshot{
		Format:            parsed.Format,
		Endpoints:         parsed.Endpoints,
		Rejected:          parsed.Rejected,
		Truncated:         parsed.Truncated,
		Metadata:          meta,
		FetchedAt:         raw.FetchedAt,
		ContentHash:       computeContentHash(parsed.Format, parsed.Endpoints),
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

func buildImporterOptions(
	opts Options,
	contentType string,
	maxRaw int,
	maxDecoded int,
	wasCompressed bool,
) importer.Options {
	imp := opts.ImporterOptions
	if imp.ContentType == "" {
		imp.ContentType = contentType
	}
	if wasCompressed {
		// Wire size was already capped at maxRaw and gunzipped size at maxDecoded.
		if imp.MaxRawBytes <= 0 || imp.MaxRawBytes < maxDecoded {
			imp.MaxRawBytes = maxDecoded
		}
	} else if imp.MaxRawBytes <= 0 {
		imp.MaxRawBytes = maxRaw
	}
	if imp.MaxDecodedBytes <= 0 {
		imp.MaxDecodedBytes = maxDecoded
	}
	if len(opts.ForbiddenPrefixes) > 0 {
		merged := make([]netip.Prefix, 0, len(imp.ForbiddenPrefixes)+len(opts.ForbiddenPrefixes))
		merged = append(merged, imp.ForbiddenPrefixes...)
		merged = append(merged, opts.ForbiddenPrefixes...)
		imp.ForbiddenPrefixes = merged
	}
	return imp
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
// normalized endpoint slice (already deduplicated and sorted by Ref ascending
// by importer.Parse) plus format, using length-prefixed encoding.
//
// Because it hashes normalized endpoints rather than raw response bytes,
// inconsequential server-side differences (reordered lines, timestamp comments,
// whitespace, base64 padding) do not cause spurious change notifications, while
// any endpoint addition, removal, rename, or parameter change alters the hash.
func computeContentHash(format importer.Format, endpoints []importer.Endpoint) [32]byte {
	h := sha256.New()
	writeLPString(h, "meshvpn-extsub-snapshot-v1")
	writeLPString(h, string(format))
	writeUint64(h, uint64(len(endpoints)))

	for _, ep := range endpoints {
		writeLPBytes(h, ep.Ref[:])
		writeLPString(h, ep.Name)
		writeLPString(h, string(ep.Protocol))
		writeLPString(h, ep.Server)
		writeUint64(h, uint64(ep.Port))

		// Credentials
		writeLPString(h, ep.Credentials.UUID)
		writeLPString(h, ep.Credentials.Password)
		writeLPString(h, ep.Credentials.Username)
		writeLPString(h, ep.Credentials.Method)
		writeLPString(h, ep.Credentials.PrivateKey)
		writeLPString(h, ep.Credentials.PublicKey)
		writeLPString(h, ep.Credentials.PresharedKey)

		// Transport
		writeLPString(h, ep.Transport.Type)
		writeLPString(h, ep.Transport.Host)
		writeLPString(h, ep.Transport.Path)
		writeLPString(h, ep.Transport.ServiceName)
		writeLPString(h, ep.Transport.Mode)
		writeLPString(h, ep.Transport.HeaderType)
		writeLPStringMap(h, ep.Transport.Headers)
		writeLPString(h, ep.Transport.Flow)
		writeLPString(h, ep.Transport.Encryption)
		writeLPString(h, ep.Transport.Obfs)
		writeLPString(h, ep.Transport.ObfsPass)
		writeLPString(h, ep.Transport.Ports)
		writeUint64(h, uint64(ep.Transport.UpMbps))
		writeUint64(h, uint64(ep.Transport.DownMbps))
		writeLPString(h, ep.Transport.Congestion)
		writeLPString(h, ep.Transport.UDPRelay)
		writeBool(h, ep.Transport.ZeroRTT)

		// Security
		writeLPString(h, ep.Security.Type)
		writeLPString(h, ep.Security.SNI)
		writeLPStringSlice(h, ep.Security.ALPN)
		writeLPString(h, ep.Security.Fingerprint)
		writeLPString(h, ep.Security.PublicKey)
		writeLPString(h, ep.Security.ShortID)
		writeLPString(h, ep.Security.SpiderX)
		writeLPString(h, ep.Security.PinSHA256)
		writeLPStringSlice(h, ep.Security.SPKISHA256)
		writeBool(h, ep.Security.Insecure)

		// WireGuard / AWG
		writeBool(h, ep.WireGuard != nil)
		if ep.WireGuard != nil {
			wg := ep.WireGuard
			writeUint64(h, uint64(len(wg.Addresses)))
			for _, p := range wg.Addresses {
				writeLPString(h, p.String())
			}
			writeUint64(h, uint64(wg.MTU))
			writeBool(h, wg.HasReserved)
			writeLPBytes(h, wg.Reserved[:])
			writeUint64(h, uint64(wg.PersistentKeepalive))
			writeBool(h, wg.HasAWG)
			writeUint64(h, uint64(wg.Jc))
			writeUint64(h, uint64(wg.Jmin))
			writeUint64(h, uint64(wg.Jmax))
			writeUint64(h, uint64(wg.S1))
			writeUint64(h, uint64(wg.S2))
			writeUint64(h, uint64(wg.H1))
			writeUint64(h, uint64(wg.H2))
			writeUint64(h, uint64(wg.H3))
			writeUint64(h, uint64(wg.H4))
			writeLPStringMap(h, wg.RawAWGParams)
		}
	}

	var out [32]byte
	h.Sum(out[:0])
	return out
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

func writeLPStringSlice(w io.Writer, ss []string) {
	writeUint64(w, uint64(len(ss)))
	for _, s := range ss {
		writeLPString(w, s)
	}
}

func writeLPStringMap(w io.Writer, m map[string]string) {
	writeUint64(w, uint64(len(m)))
	if len(m) == 0 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		writeLPString(w, k)
		writeLPString(w, m[k])
	}
}
