package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// MinSecretBasePathLen is the minimum length in bytes of a non-empty secret
// base path: "/" followed by 22 unpadded base64url characters (16 random bytes;
// ADR-0043 §2.1, spec/proto/authority/README.md §2.6).
const MinSecretBasePathLen = 23

// SecretBasePathBytes is the number of CSPRNG bytes encoded into each generated
// secret base path (ADR-0043 §2.1).
const SecretBasePathBytes = 16

// GenerateSecretBasePath returns "/" followed by the unpadded base64url
// encoding of 16 bytes read from rand (23 bytes total).
func GenerateSecretBasePath(rand io.Reader) (string, error) {
	if rand == nil {
		return "", errors.New("config: nil random reader")
	}
	var b [SecretBasePathBytes]byte
	if _, err := io.ReadFull(rand, b[:]); err != nil {
		return "", err
	}
	return "/" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ValidateSecretBasePath checks a configured authority API or subscription base
// path against spec/proto/authority/README.md §2.6. The empty string means the
// root (migration only) and is valid here. Error messages never echo p.
func ValidateSecretBasePath(p string) error {
	if p == "" {
		return nil
	}
	if len(p) < MinSecretBasePathLen {
		return fmt.Errorf("must be at least %d bytes", MinSecretBasePathLen)
	}
	if p[0] != '/' {
		return errors.New("must start with /")
	}
	for seg := range strings.SplitSeq(p[1:], "/") {
		if seg == "" {
			return errors.New("must not contain empty segments or a trailing slash")
		}
		if seg == "." || seg == ".." {
			return errors.New("must not contain dot segments")
		}
		for i := range len(seg) {
			c := seg[i]
			ok := (c >= 'A' && c <= 'Z') ||
				(c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == '~' || c == '-'
			if !ok {
				return errors.New("contains invalid character (allowed: A-Z, a-z, 0-9, ., _, ~, -)")
			}
		}
	}
	return nil
}

func validateBasePathList(name string, paths []string) error {
	if paths == nil {
		return nil
	}
	if len(paths) == 0 {
		return fmt.Errorf("config: authority.%s must not be empty when set", name)
	}
	seen := make(map[string]struct{}, len(paths))
	for i, p := range paths {
		if err := ValidateSecretBasePath(p); err != nil {
			return fmt.Errorf("config: authority.%s[%d]: %w", name, i, err)
		}
		if _, dup := seen[p]; dup {
			return fmt.Errorf("config: authority.%s[%d]: duplicate path", name, i)
		}
		seen[p] = struct{}{}
	}
	return nil
}

// validatePairedBasePaths requires authority.api_paths and authority.sub_paths
// to be configured together, or both left unset. ADR-0043 §2.6 allows an
// existing (pre-ADR) configuration with neither list set to keep serving at
// the root across an upgrade, so upgrading cuts nobody off. Setting only one
// of the two is a different case -- a partial, presumably unintentional
// adoption of ADR-0043 -- and must not silently default the other to root.
func validatePairedBasePaths(apiPaths, subPaths []string) error {
	if (apiPaths == nil) != (subPaths == nil) {
		return errors.New("config: authority.api_paths and authority.sub_paths must both be set, or both left unset for legacy root serving (ADR-0043 §2.6)")
	}
	return nil
}

func validateDisjointBasePaths(apiPaths, subPaths []string) error {
	if len(apiPaths) == 0 || len(subPaths) == 0 {
		return nil
	}
	apiSet := make(map[string]struct{}, len(apiPaths))
	for _, p := range apiPaths {
		if p != "" {
			apiSet[p] = struct{}{}
		}
	}
	for i, q := range subPaths {
		if q == "" {
			continue
		}
		if _, conflict := apiSet[q]; conflict {
			return fmt.Errorf("config: authority.sub_paths[%d] must not equal an authority.api_paths entry", i)
		}
	}
	return nil
}

// RedactURL reduces rawURL to scheme://host[:port], dropping userinfo, path,
// query, and fragment so secret base paths are never exposed in logs, errors,
// or status output (ADR-0043 §2.2, spec/proto/authority/README.md §2.6).
// Invalid URLs return a fixed placeholder.
func RedactURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted-url>"
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

// JoinAuthorityURL builds a request URL by removing every trailing '/' from
// base's path and appending endpoint, keeping scheme, host, port and base path
// while dropping userinfo, query and fragment (spec/proto/authority/README.md §2.6).
func JoinAuthorityURL(base, endpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid authority URL")
	}
	basePath := u.Path
	if u.RawPath != "" {
		basePath = u.RawPath
	}
	cleanBase := strings.TrimRight(basePath, "/")
	return strings.ToLower(u.Scheme) + "://" + u.Host + cleanBase + endpoint, nil
}

// SanitizeError redacts the URL of every *url.Error found in err's unwrap
// tree in place while preserving errors.Is / errors.As behavior. Call it on
// errors returned by net/http before wrapping with fmt.Errorf, because
// fmt.Errorf captures Error() strings eagerly.
func SanitizeError(err error) error {
	sanitizeErrNode(err)
	return err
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
		sanitizeErrNode(e.Err)
	case interface{ Unwrap() []error }:
		for _, sub := range e.Unwrap() {
			sanitizeErrNode(sub)
		}
	case interface{ Unwrap() error }:
		sanitizeErrNode(e.Unwrap())
	}
}
