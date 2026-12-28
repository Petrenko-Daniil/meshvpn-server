package fetch

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// RedactURL reduces a subscription URL to its scheme and host, stripping any
// userinfo (credentials), path, query parameters, and fragment so that secret
// subscription tokens never appear in logs or error messages.
//
// If rawURL cannot be parsed or lacks a valid scheme/host, a fixed placeholder
// is returned so the raw string is never echoed back.
func RedactURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted-url>"
	}
	return redactParsedURL(u)
}

func redactParsedURL(u *url.URL) string {
	if u == nil || u.Scheme == "" || u.Host == "" {
		return "<redacted-url>"
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Host
	// If path/query/fragment/userinfo were present, indicate redaction explicitly.
	hasSensitive := u.User != nil ||
		(u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" ||
		u.Fragment != ""
	if hasSensitive {
		return scheme + "://" + host + "/<redacted>"
	}
	return scheme + "://" + host
}

// SanitizeError redacts the URL of every *url.Error found in err's unwrap tree
// in place, preserving errors.Is / errors.As behavior while ensuring secret
// paths, queries, and credentials never appear in Error().
func SanitizeError(err error) error {
	sanitizeErrNode(err)
	return err
}

func sanitizeError(err error) error {
	return SanitizeError(err)
}

func sanitizeErrNode(err error) {
	if err == nil {
		return
	}
	// Walk the full unwrap tree directly (not errors.As, which stops at the
	// first match) so every *url.Error in wrapped or joined errors is redacted.
	switch e := err.(type) { //nolint:errorlint // intentional full-tree walk
	case *url.Error:
		e.URL = RedactURL(e.URL)
		if e.Err != nil && strings.Contains(e.Err.Error(), "failed to parse Location header ") {
			e.Err = fmt.Errorf("%w: malformed redirect Location header", ErrInvalidURL)
		} else {
			sanitizeErrNode(e.Err)
		}
	case interface{ Unwrap() []error }:
		for _, sub := range e.Unwrap() {
			sanitizeErrNode(sub)
		}
	case interface{ Unwrap() error }:
		sanitizeErrNode(e.Unwrap())
	}
}

// wrapRedacted formats a fetch error with a redacted URL while preserving err
// for errors.Is / errors.As.
func wrapRedacted(op, rawURL string, err error) error {
	clean := sanitizeError(err)
	if clean == nil {
		return nil
	}
	var uerr *url.Error
	if errors.As(clean, &uerr) {
		// The *url.Error already names the (redacted) URL.
		return clean
	}
	return fmt.Errorf("%s %s: %w", op, RedactURL(rawURL), clean)
}
