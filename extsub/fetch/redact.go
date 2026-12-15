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

// sanitizeError redacts the URL of every *url.Error in err's chain in place,
// so that the full chain (including sentinel wrappers such as ErrFetchTimeout
// added around it) is preserved for errors.Is / errors.As while the subscription
// path, query, and credentials never appear in Error().
func sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	cur := err
	for {
		var uerr *url.Error
		if !errors.As(cur, &uerr) {
			return err
		}
		uerr.URL = RedactURL(uerr.URL)
		if uerr.Err == nil {
			return err
		}
		cur = uerr.Err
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
