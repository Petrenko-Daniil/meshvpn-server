package authority

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// SecretsSnapshot carries the authority's current secret generation material
// used to derive K_N[g], uid_N, bundle_token, and sub_token.
type SecretsSnapshot struct {
	SecretGen        uint64
	GRotatedAtUnix   uint64
	GGraceSec        uint64
	CredSecret       [32]byte
	PrevCredSecret   *[32]byte
	PseudoSecret     [32]byte
	SubSecret        [32]byte
	PrevSubSecret    *[32]byte
	HasCredSecret    bool
	HasPseudoSecret  bool
	HasSubSecret     bool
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
	OplogState *oplog.State
	RawOps     [][]byte
	Secrets    SecretsSnapshot
}

// SubscriptionRequest carries the inputs passed to Compiler.CompileSubscription.
type SubscriptionRequest struct {
	NetworkID  chain.Hash
	UserID     []byte
	DeviceID   []byte
	Format     string
	NowHLC     uint64
	OplogState *oplog.State
	Secrets    SecretsSnapshot
}

// Compiler abstracts core/compile for building NetworkBundles and third-party
// subscription payloads from materialized authority state.
type Compiler interface {
	CompileBundle(ctx context.Context, req BundleRequest) (*bundle.NetworkBundle, error)
	CompileSubscription(ctx context.Context, req SubscriptionRequest) (body []byte, contentType string, err error)
}

// ErrBadFormat indicates an unsupported subscription format query parameter.
var ErrBadFormat = errors.New("authority: unsupported subscription format")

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
