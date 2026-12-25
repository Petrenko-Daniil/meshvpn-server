package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// SecretsSnapshot carries the authority's current secret generation material
// used to derive K_N[g], uid_N, bundle_token, sub_token, and extsub_secret[g].
// Redacted in logs and formatted strings.
type SecretsSnapshot struct {
	SecretGen        uint64
	GRotatedAtUnix   uint64
	GGraceSec        uint64
	CredSecret       [32]byte
	PrevCredSecret   *[32]byte
	PseudoSecret     [32]byte
	SubSecret        [32]byte
	PrevSubSecret    *[32]byte
	ExtsubSecret     [32]byte
	PrevExtsubSecret *[32]byte
	HasCredSecret    bool
	HasPseudoSecret  bool
	HasSubSecret     bool
	HasExtsubSecret  bool
}

// String redacts all secret material.
func (s SecretsSnapshot) String() string { return "SecretsSnapshot{[redacted]}" }

// GoString redacts all secret material.
func (s SecretsSnapshot) GoString() string { return s.String() }

// LogValue redacts all secret material for slog.
func (s SecretsSnapshot) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// LookupExtsubSecret returns extsub_secret[g] if available in s.
func (s SecretsSnapshot) LookupExtsubSecret(g uint64) ([]byte, error) {
	if s.HasExtsubSecret && g == s.SecretGen {
		return bytes.Clone(s.ExtsubSecret[:]), nil
	}
	if s.PrevExtsubSecret != nil && s.SecretGen >= 1 && g == s.SecretGen-1 {
		return bytes.Clone(s.PrevExtsubSecret[:]), nil
	}
	return nil, fmt.Errorf("authority: extsub_secret[%d] not available", g)
}

// BundleRequest carries the verified chain/oplog inputs passed to Compiler.CompileBundle.
type BundleRequest struct {
	NetworkID  chain.Hash
	Audience   bundle.Audience
	Seq        uint64
	NowHLC     uint64
	NotAfter   uint64
	Chain      [][]byte
	ChainHead  chain.Hash
	ChainState *chain.State
	// OplogState may be an immutable shared snapshot; compilers must not mutate it.
	OplogState    *oplog.State
	CompiledState *compile.State
	RawOps        [][]byte
	// AuthorityList is the winning valid signed AuthorityList op bytes
	// (ADR-0042, spec/proto/authority/README.md §4.8), or nil if none.
	// Attached to ClientView field 11 (sealed) for devices and NetworkBundle
	// field 18 over mTLS for nodes; never placed in Ops.
	AuthorityList []byte
	Secrets       SecretsSnapshot

	// Unexported fast-path hints populated by Server.serveGetBundle.
	// preFilteredNodeOps indicates RawOps already passed the node bundle
	// allowlist and decode check (nodeCandidateOps). seatProjection supplies
	// a cached SeatProjection for DefaultCompiler.gatewaySeats so repeated
	// node bundle fetches avoid re-decoding the full oplog; snapshots are
	// still fetched live per resource.
	preFilteredNodeOps bool
	seatProjection     *oplog.SeatProjection
}

// SubscriptionRequest carries the inputs passed to Compiler.CompileSubscription.
type SubscriptionRequest struct {
	NetworkID chain.Hash
	UserID    []byte
	DeviceID  []byte
	Format    string
	NowHLC    uint64
	// OplogState may be an immutable shared snapshot; compilers must not mutate it.
	OplogState    *oplog.State
	CompiledState *compile.State
	Secrets       SecretsSnapshot
}

// Compiler abstracts core/compile for building NetworkBundles and third-party
// subscription payloads from materialized authority state.
type Compiler interface {
	CompileBundle(ctx context.Context, req BundleRequest) (*bundle.NetworkBundle, error)
	CompileSubscription(ctx context.Context, req SubscriptionRequest) (body []byte, contentType string, err error)
}

// ErrBadFormat indicates an unsupported subscription format query parameter.
var ErrBadFormat = errors.New("authority: unsupported subscription format")

// ErrNoActiveDevices indicates a user-scoped subscription matched an active
// user who currently has no active devices.
var ErrNoActiveDevices = errors.New("authority: user has no active devices for subscription")

// DefaultBundleTTL is the default freshness window for issued bundles.
const DefaultBundleTTL = 24 * time.Hour

func nowHLCFromMs(ms int64) uint64 {
	if ms < 0 {
		ms = 0
	}
	return hlc.New(ms, 0).Uint64()
}

func hash32Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

var _ = crypto.HashSize
