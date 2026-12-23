package authority

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"

	"meshvpn.local/core/sync"
)

const (
	routeClassAPI          = "api"
	routeClassSubscription = "subscription"
	routeClassSite         = "site"

	listenerMain = "main"
	listenerSub  = "sub"
)

// classifyRequestPath classifies rawPath against configured API and
// subscription base paths per spec/proto/authority/README.md §2.6 and
// ADR-0043 §2.1: the API path serves every API endpoint except GetSubscription,
// and the subscription path serves only GetSubscription. The two are mutually
// exclusive classes, independent of which of the two secret paths the request
// happens to match textually.
//
// Comparison uses rawPath as received (no percent-decoding, no cleaning) and
// runs subtle.ConstantTimeCompare over each configured secret base path without
// returning early on the first match. API paths are tried before subscription
// paths on the main listener; the public subscription listener accepts only
// subscription paths.
func classifyRequestPath(apiPaths, subPaths []string, listener, rawPath string) (class, endpoint string) {
	if listener == listenerMain {
		apiMatched := false
		var apiEndpoint string
		for _, p := range apiPaths {
			rest, ok := matchSecretBasePath(rawPath, p)
			// A remainder shaped like the subscription endpoint is never an API
			// endpoint, even under an API base path: GetSubscription is served
			// only through a configured subscription base path (ADR-0043 §2.1).
			// Without this, a request matching an API base path whose remainder
			// is "/v1/sub[/{token}]" would be classified as API and reach the
			// API mux, letting the subscription audience use the API path.
			if ok && strings.HasPrefix(rest, "/v1/") && !isSubEndpoint(rest) && !apiMatched {
				apiMatched = true
				apiEndpoint = rest
			}
		}
		if apiMatched {
			return routeClassAPI, apiEndpoint
		}
	}

	subMatched := false
	var subEndpoint string
	for _, q := range subPaths {
		rest, ok := matchSecretBasePath(rawPath, q)
		if ok && isSubEndpoint(rest) && !subMatched {
			subMatched = true
			subEndpoint = rest
		}
	}
	if subMatched {
		return routeClassSubscription, subEndpoint
	}
	return routeClassSite, ""
}

// matchSecretBasePath compares the leading len(prefix) bytes of rawPath
// against prefix in constant time.
func matchSecretBasePath(rawPath, prefix string) (rest string, ok bool) {
	if prefix == "" {
		return rawPath, true
	}
	if len(rawPath) < len(prefix) {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(rawPath[:len(prefix)]), []byte(prefix)) == 1 {
		return rawPath[len(prefix):], true
	}
	return "", false
}

// isSubEndpoint reports whether rest is "/v1/sub" or "/v1/sub/{token}" with a
// single segment other than "." or ".." (it may be empty).
func isSubEndpoint(rest string) bool {
	if rest == sync.PathGetSubscription {
		return true
	}
	const prefix = sync.PathGetSubscription + "/"
	if !strings.HasPrefix(rest, prefix) {
		return false
	}
	token := rest[len(prefix):]
	return !strings.ContainsRune(token, '/') && token != "." && token != ".."
}

// isKnownAPIEndpoint reports whether endpoint is an exact registered path of
// the inner API mux. Unknown or uncleaned paths inside an API base path are
// answered directly with CBOR 404 rather than letting http.ServeMux clean or
// redirect them. GetSubscription is deliberately excluded: it is never an API
// endpoint (ADR-0043 §2.1), and classifyRequestPath never classifies a
// subscription-shaped remainder as API, so this never needs to accept it.
func isKnownAPIEndpoint(endpoint string) bool {
	switch endpoint {
	case sync.PathSubmitOp,
		sync.PathSyncDigest,
		sync.PathSyncOps,
		sync.PathGetBundle,
		sync.PathGetBundleChallenge,
		sync.PathHealth:
		return true
	default:
		return false
	}
}

// rawRequestPath returns the request path as received on the wire, without
// percent-decoding or cleaning.
func rawRequestPath(r *http.Request) string {
	if uri := r.RequestURI; uri != "" {
		if i := strings.IndexByte(uri, '#'); i >= 0 {
			uri = uri[:i]
		}
		if i := strings.IndexByte(uri, '?'); i >= 0 {
			uri = uri[:i]
		}
		if strings.HasPrefix(uri, "/") {
			return uri
		}
		if u, err := url.ParseRequestURI(uri); err == nil {
			if u.RawPath != "" {
				return u.RawPath
			}
			return u.Path
		}
	}
	if r.URL != nil {
		if r.URL.RawPath != "" {
			return r.URL.RawPath
		}
		return r.URL.Path
	}
	return ""
}

func cloneRequestWithEndpoint(r *http.Request, endpoint string) *http.Request {
	r2 := r.Clone(r.Context())
	r2.URL.Path = endpoint
	r2.URL.RawPath = ""
	r2.RequestURI = endpoint
	return r2
}
