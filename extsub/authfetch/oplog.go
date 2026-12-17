package authfetch

import (
	"bytes"
	"math"
	"net/netip"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/oplog"
)

// ResourceKindExtSub is the spec/oplog Resource.kind value for third-party
// VPN subscriptions (ADR-0032 §1).
const ResourceKindExtSub uint64 = 1

// ResourcesFromState extracts all active/paused/drained ext_sub resources that
// have a valid sealed source from a materialized oplog.State (spec/oplog §5,
// ADR-0032 §1–§2). Revoked resources, non-ext_sub resources, and resources
// missing required source fields are omitted. The returned slice is sorted
// bytewise by Resource.ID.
func ResourcesFromState(st *oplog.State) []Resource {
	if st == nil {
		return nil
	}
	var out []Resource
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityResource || st.Revoked[ek] {
			continue
		}
		if len(ek.ID) != extsub.ResourceIDSize {
			continue
		}
		res, ok := resourceFromFields([]byte(ek.ID), fields)
		if !ok {
			continue
		}
		out = append(out, res)
	}
	slices.SortFunc(out, func(a, b Resource) int {
		return bytes.Compare(a.ID, b.ID)
	})
	return out
}

func resourceFromFields(id []byte, fields map[uint64]cbor.RawMessage) (Resource, bool) {
	var kind uint64
	if !unmarshalField(fields, oplog.ResourceKind, &kind) || kind != ResourceKindExtSub {
		return Resource{}, false
	}

	var srcKind uint64
	if !unmarshalField(fields, oplog.ResourceSourceKind, &srcKind) {
		return Resource{}, false
	}
	if srcKind != uint64(SourceHTTPURL) && srcKind != uint64(SourceInline) {
		return Resource{}, false
	}

	var srcSealed []byte
	if !unmarshalField(fields, oplog.ResourceSourceSealed, &srcSealed) || len(srcSealed) < extsub.MinWireSize {
		return Resource{}, false
	}

	res := Resource{
		ID:           bytes.Clone(id),
		SourceKind:   uint8(srcKind), //nolint:gosec // G115: checked to be 1 or 2 above
		SourceSealed: bytes.Clone(srcSealed),
	}

	var secretGen uint64
	if unmarshalField(fields, oplog.ResourceSecretGen, &secretGen) {
		res.SecretGen = secretGen
	}

	var sourceGen uint64
	if unmarshalField(fields, oplog.ResourceSourceGen, &sourceGen) {
		res.SourceGen = sourceGen
	}

	var fetcherNode []byte
	if unmarshalField(fields, oplog.ResourceFetcherNode, &fetcherNode) && len(fetcherNode) == 32 {
		res.FetcherNode = bytes.Clone(fetcherNode)
	}

	var refreshSec uint64
	if unmarshalField(fields, oplog.ResourceRefreshSec, &refreshSec) && refreshSec <= math.MaxUint32 {
		res.RefreshSec = uint32(refreshSec) //nolint:gosec // G115: checked <= MaxUint32
	}

	var allowInsecure bool
	if unmarshalField(fields, oplog.ResourceAllowInsecureTLS, &allowInsecure) {
		res.AllowInsecureTLS = allowInsecure
	}

	var status uint64
	if unmarshalField(fields, oplog.ResourceStatus, &status) && status <= math.MaxUint8 {
		res.Status = uint8(status) //nolint:gosec // G115: checked <= MaxUint8
	}

	return res, true
}

// OverlayPrefixesFromState extracts any valid Network.overlay_prefix prefixes
// from a materialized oplog.State so the fetcher's SSRF dialer and parser can
// reject addresses inside the network's overlay range (spec/extsub §5.3).
func OverlayPrefixesFromState(st *oplog.State) []netip.Prefix {
	if st == nil {
		return nil
	}
	var out []netip.Prefix
	for ek, fields := range st.Entities {
		if ek.Type != oplog.EntityNetwork || st.Revoked[ek] {
			continue
		}
		var s string
		if !unmarshalField(fields, oplog.NetworkOverlayPrefix, &s) || s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}

func unmarshalField(fields map[uint64]cbor.RawMessage, id uint64, dst any) bool {
	raw, ok := fields[id]
	if !ok {
		return false
	}
	return cbor.Unmarshal(raw, dst) == nil
}
