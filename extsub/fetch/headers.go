package fetch

import (
	"encoding/base64"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxTitleHeaderBytes = 1024
	maxTitleRunes       = 128
	maxFileNameRunes    = 128
	maxMetaURLBytes     = 2048
	maxHeaderCopyBytes  = 512
	// maxUnixExpire caps parsed expire= Unix seconds at 9999-12-31T23:59:59Z so
	// timestamps always format cleanly as RFC 3339 and never overflow int64.
	maxUnixExpire uint64 = 253402300799
)

// ParseUserInfo parses a subscription-userinfo HTTP header value of the form
// "upload=123; download=456; total=10000; expire=1767225600".
//
// Parsing is lenient: malformed tokens set [UserInfo.Malformed] to true while
// preserving all valid fields found in the same header. Unknown keys are
// ignored. A total=0 or omitted total leaves HasTotal=false (unlimited/unknown);
// an expire=0 or omitted expire leaves HasExpire=false (unknown/no expiry).
func ParseUserInfo(raw string) UserInfo {
	var ui UserInfo
	s := strings.TrimSpace(raw)
	if s == "" {
		return ui
	}

	for part := range strings.SplitSeq(s, ";") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		key, val, ok := strings.Cut(tok, "=")
		if !ok {
			ui.Malformed = true
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if key == "" {
			ui.Malformed = true
			continue
		}

		switch key {
		case "upload":
			n, err := parseUintStrict(val)
			if err != nil {
				ui.Malformed = true
				continue
			}
			ui.Upload = n
			ui.HasUpload = true
		case "download":
			n, err := parseUintStrict(val)
			if err != nil {
				ui.Malformed = true
				continue
			}
			ui.Download = n
			ui.HasDownload = true
		case "total":
			n, err := parseUintStrict(val)
			if err != nil {
				ui.Malformed = true
				continue
			}
			if n > 0 {
				ui.Total = n
				ui.HasTotal = true
			} else {
				ui.Total = 0
				ui.HasTotal = false
			}
		case "expire":
			n, err := parseUintStrict(val)
			if err != nil || n > maxUnixExpire {
				ui.Malformed = true
				continue
			}
			if n > 0 {
				ui.ExpireAt = time.Unix(int64(n), 0).UTC() //nolint:gosec // G115: bounded by maxUnixExpire <= math.MaxInt64
				ui.HasExpire = true
			} else {
				ui.ExpireAt = time.Time{}
				ui.HasExpire = false
			}
		default:
			// Ignore unknown keys for forward compatibility.
		}
	}
	return ui
}

func parseUintStrict(s string) (uint64, error) {
	if s == "" || !isAllDigits(s) {
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseUint(s, 10, 64)
}

// ParseMetadata extracts and sanitizes provider metadata headers from an HTTP
// response header map.
func ParseMetadata(h http.Header) Metadata {
	var m Metadata
	if h == nil {
		return m
	}

	if v := h.Get("Subscription-Userinfo"); v != "" {
		m.UserInfo = ParseUserInfo(v)
	}
	if v := h.Get("Profile-Update-Interval"); v != "" {
		m.UpdateInterval = parseUpdateInterval(v)
	}
	if v := h.Get("Profile-Title"); v != "" {
		m.ProfileTitle = parseProfileTitle(v)
	}
	if v := h.Get("Content-Disposition"); v != "" {
		m.FileName = parseContentDispositionFileName(v)
	}
	if v := h.Get("Support-Url"); v != "" {
		m.SupportURL = parseMetaURL(v)
	}
	if v := h.Get("Profile-Web-Page-Url"); v != "" {
		m.WebPageURL = parseMetaURL(v)
	}
	m.ETag = capHeaderCopy(h.Get("ETag"))
	m.LastModified = capHeaderCopy(h.Get("Last-Modified"))
	m.ContentType = capHeaderCopy(h.Get("Content-Type"))
	return m
}

// parseUpdateInterval parses profile-update-interval (hours, integer or
// positive decimal) and clamps it to [MinUpdateInterval, MaxUpdateInterval].
// Invalid, zero, or negative values return 0.
func parseUpdateInterval(raw string) time.Duration {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	hours, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(hours) || math.IsInf(hours, 0) || hours <= 0 {
		return 0
	}
	maxHours := MaxUpdateInterval.Hours()
	if hours >= maxHours {
		return MaxUpdateInterval
	}
	minHours := MinUpdateInterval.Hours()
	if hours <= minHours {
		return MinUpdateInterval
	}
	d := time.Duration(math.Round(hours * float64(time.Hour)))
	if d < MinUpdateInterval {
		return MinUpdateInterval
	}
	if d > MaxUpdateInterval {
		return MaxUpdateInterval
	}
	return d
}

// parseProfileTitle decodes an optional "base64:" prefix (case-insensitive) and
// returns sanitized printable UTF-8 text bounded to maxTitleRunes.
func parseProfileTitle(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxTitleHeaderBytes {
		return ""
	}
	if len(s) >= 7 && strings.EqualFold(s[:7], "base64:") {
		encoded := strings.TrimSpace(s[7:])
		decoded, ok := decodeBase64Header(encoded)
		if !ok || !utf8.Valid(decoded) {
			return ""
		}
		return sanitizePrintableText(string(decoded), maxTitleRunes)
	}
	if !utf8.ValidString(s) {
		return ""
	}
	return sanitizePrintableText(s, maxTitleRunes)
}

func decodeBase64Header(s string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	var clean strings.Builder
	clean.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '=':
			continue
		case c == '-':
			clean.WriteByte('+')
		case c == '_':
			clean.WriteByte('/')
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/':
			clean.WriteByte(c)
		default:
			return nil, false
		}
	}
	if clean.Len() == 0 {
		return nil, false
	}
	out, err := base64.RawStdEncoding.DecodeString(clean.String())
	if err != nil {
		return nil, false
	}
	return out, true
}

// parseContentDispositionFileName extracts a safe base filename from a
// Content-Disposition header, stripping any directory components or control
// characters.
func parseContentDispositionFileName(raw string) string {
	_, params, err := mime.ParseMediaType(raw)
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(params["filename"])
	if name == "" || !utf8.ValidString(name) {
		return ""
	}
	// Strip Windows and POSIX directory separators to avoid path traversal.
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	if name == "." || name == "/" || name == ".." {
		return ""
	}
	return sanitizePrintableText(name, maxFileNameRunes)
}

// parseMetaURL validates an informational metadata URL (support-url,
// profile-web-page-url), accepting only http:// or https:// URLs with a host.
func parseMetaURL(raw string) string {
	s := sanitizeHeaderValue(raw)
	if s == "" || len(s) > maxMetaURLBytes {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return u.String()
}

func capHeaderCopy(raw string) string {
	s := sanitizeHeaderValue(raw)
	if len(s) > maxHeaderCopyBytes {
		return s[:maxHeaderCopyBytes]
	}
	return s
}

// sanitizePrintableText strips ANSI CSI/OSC escape sequences and non-printable
// control runes, collapses runs of whitespace to single spaces, and caps length
// at maxRunes.
func sanitizePrintableText(s string, maxRunes int) string {
	// Strip ANSI escape sequences (ESC '[' ... final byte).
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
			if i < len(s) {
				i++
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.IsControl(r) {
			if r == '\t' || r == '\n' || r == '\r' {
				cleaned.WriteByte(' ')
			}
			continue
		}
		cleaned.WriteRune(r)
	}

	out := strings.TrimSpace(cleaned.String())
	if maxRunes <= 0 {
		return out
	}
	runes := []rune(out)
	if len(runes) > maxRunes {
		return strings.TrimSpace(string(runes[:maxRunes]))
	}
	return out
}
