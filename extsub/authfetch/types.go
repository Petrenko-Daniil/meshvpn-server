package authfetch

import (
	"bytes"
	"net/netip"
	"time"

	"meshvpn.local/core/extsub"
)

// Resource source kinds and statuses (spec/oplog Resource fields 4 and 28).
const (
	SourceHTTPURL uint8 = 1
	SourceInline  uint8 = 2

	StatusActive  uint8 = 1
	StatusPaused  uint8 = 2
	StatusDrained uint8 = 3
)

// Resource is the fetcher's view of a spec/oplog `7 Resource` entity of kind
// ext_sub. The authority maps its merged oplog state into it.
type Resource struct {
	ID               []byte // resource_id, 16 bytes
	SourceKind       uint8  // SourceHTTPURL or SourceInline
	SourceSealed     []byte // field 5
	SecretGen        uint64 // field 6
	SourceGen        uint64 // field 7
	FetcherNode      []byte // field 25, 32 bytes or nil
	RefreshSec       uint32 // field 26, 0 = default
	AllowInsecureTLS bool   // field 27
	Status           uint8  // field 28, 0 is treated as active

	// Profile optionally overrides the synthetic device presented on
	// refresh (for example the opened profile of an existing SeatLease).
	// Nil: DefaultHWID(extsub_secret[SecretGen], ID, SourceGen, 0, 0).
	Profile *extsub.DeviceProfile
}

// ParseInput carries the context the parser needs besides the body.
type ParseInput struct {
	ContentType      string         // response Content-Type ("" for inline sources)
	FileName         string         // Content-Disposition or ExternalSourcePayload.FileName
	AllowInsecureTLS bool           // Resource.allow_insecure_tls
	Forbidden        []netip.Prefix // overlay prefixes, rejected in addition to private ranges
}

// ParseResult is the parser output (spec/extsub §5).
type ParseResult struct {
	Endpoints      []extsub.ExternalEndpoint // validated, deduplicated, Ref set
	SkippedInvalid uint32
	Unsupported    uint32
	Truncated      bool // more than 256 endpoints after deduplication
	InsecureTLS    bool // at least one endpoint allows insecure TLS
	// DeviceLimit reports a provider response that signals a device or IP
	// limit (an info stub instead of endpoints). It counts as a ban signal.
	DeviceLimit bool
	// ObservedCapacity is the device limit announced by the provider, if any.
	ObservedCapacity uint16
}

// Parser turns a subscription body into endpoints. It must be pure and
// I/O-free (core/extsub/parse).
type Parser interface {
	Parse(body []byte, in ParseInput) (ParseResult, error)
}

// ParserFunc adapts a function to Parser.
type ParserFunc func(body []byte, in ParseInput) (ParseResult, error)

// Parse implements Parser.
func (f ParserFunc) Parse(body []byte, in ParseInput) (ParseResult, error) { return f(body, in) }

// Store is the State Gossip store of the authority. Put publishes a
// StateRecord of this authority; Get returns the latest record for key from
// any origin and the time of its version.
type Store interface {
	Get(key string) (value []byte, version time.Time, ok bool)
	Put(key string, value []byte) error
}

// Secrets returns extsub_secret[g].
type Secrets interface {
	ExtsubSecret(g uint64) ([]byte, error)
}

// SecretsFunc adapts a function to Secrets.
type SecretsFunc func(g uint64) ([]byte, error)

// ExtsubSecret implements Secrets.
func (f SecretsFunc) ExtsubSecret(g uint64) ([]byte, error) { return f(g) }

// Clock is the injected time source.
type Clock interface {
	Now() time.Time
}

// Alert is called when a resource enters banned_suspected or dead_suspected
// (ADR-0032 §12). reason never contains the source URL or credentials.
type Alert func(resourceID []byte, health uint8, reason string)

// Responsible reports whether self is the single fetcher of res now
// (ADR-0032 §13). live is the set of live authority node_ids (self
// included). snapFresh reports whether a res/<id>/snap record was written
// within max(2 × refresh, 30 min).
func Responsible(res Resource, self []byte, live [][]byte, snapFresh bool) bool {
	preferred := res.FetcherNode
	if len(preferred) == 0 {
		preferred = lowest(live, nil)
	}
	if bytes.Equal(preferred, self) {
		return true
	}
	if snapFresh {
		return false
	}
	// Failover: the lowest live authority other than the preferred one.
	return bytes.Equal(lowest(live, preferred), self)
}

func lowest(ids [][]byte, except []byte) []byte {
	var out []byte
	for _, id := range ids {
		if except != nil && bytes.Equal(id, except) {
			continue
		}
		if out == nil || bytes.Compare(id, out) < 0 {
			out = id
		}
	}
	return out
}

// FailoverAge is max(2 × refresh, 30 min) for a resource refresh interval.
func FailoverAge(refresh time.Duration) time.Duration {
	return max(2*refresh, 30*time.Minute)
}
