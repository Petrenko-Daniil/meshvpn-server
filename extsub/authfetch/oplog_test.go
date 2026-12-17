package authfetch

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/oplog"
)

func mustCBOR(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("cbor.Marshal(%T): %v", v, err)
	}
	return cbor.RawMessage(b)
}

func TestResourcesFromState(t *testing.T) {
	t.Parallel()
	if got := ResourcesFromState(nil); got != nil {
		t.Fatalf("ResourcesFromState(nil) = %v, want nil", got)
	}

	idA := bytes.Repeat([]byte{0x01}, 16)
	idB := bytes.Repeat([]byte{0x02}, 16)
	idNodeTraffic := bytes.Repeat([]byte{0x03}, 16)
	idRevoked := bytes.Repeat([]byte{0x04}, 16)
	idNoSource := bytes.Repeat([]byte{0x05}, 16)
	idShortSealed := bytes.Repeat([]byte{0x06}, 16)
	idBadKind := bytes.Repeat([]byte{0x07}, 16)

	sealedA := bytes.Repeat([]byte{0xaa}, 64)
	sealedB := bytes.Repeat([]byte{0xbb}, 48)
	fetcherNode := bytes.Repeat([]byte{0x55}, 32)

	ekRevoked := oplog.EntityKey{Type: oplog.EntityResource, ID: string(idRevoked)}

	st := &oplog.State{
		Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
			// Valid HTTP URL resource with all fields set (inserted out of order to test sorting).
			{Type: oplog.EntityResource, ID: string(idB)}: {
				oplog.ResourceKind:             mustCBOR(t, uint64(1)),
				oplog.ResourceSourceKind:       mustCBOR(t, uint64(SourceHTTPURL)),
				oplog.ResourceSourceSealed:     mustCBOR(t, sealedB),
				oplog.ResourceSecretGen:        mustCBOR(t, uint64(2)),
				oplog.ResourceSourceGen:        mustCBOR(t, uint64(5)),
				oplog.ResourceFetcherNode:      mustCBOR(t, fetcherNode),
				oplog.ResourceRefreshSec:       mustCBOR(t, uint64(1800)),
				oplog.ResourceAllowInsecureTLS: mustCBOR(t, true),
				oplog.ResourceStatus:           mustCBOR(t, uint64(StatusPaused)),
			},
			// Valid inline resource with minimal fields (defaults).
			{Type: oplog.EntityResource, ID: string(idA)}: {
				oplog.ResourceKind:         mustCBOR(t, uint64(1)),
				oplog.ResourceSourceKind:   mustCBOR(t, uint64(SourceInline)),
				oplog.ResourceSourceSealed: mustCBOR(t, sealedA),
			},
			// Non-ext_sub resource (kind 2 = node_traffic): skipped.
			{Type: oplog.EntityResource, ID: string(idNodeTraffic)}: {
				oplog.ResourceKind:         mustCBOR(t, uint64(2)),
				oplog.ResourceSourceKind:   mustCBOR(t, uint64(SourceHTTPURL)),
				oplog.ResourceSourceSealed: mustCBOR(t, sealedA),
			},
			// Revoked resource: skipped.
			ekRevoked: {
				oplog.ResourceKind:         mustCBOR(t, uint64(1)),
				oplog.ResourceSourceKind:   mustCBOR(t, uint64(SourceHTTPURL)),
				oplog.ResourceSourceSealed: mustCBOR(t, sealedA),
			},
			// Missing source_sealed: skipped.
			{Type: oplog.EntityResource, ID: string(idNoSource)}: {
				oplog.ResourceKind:       mustCBOR(t, uint64(1)),
				oplog.ResourceSourceKind: mustCBOR(t, uint64(SourceHTTPURL)),
			},
			// Ciphertext shorter than 40 bytes: skipped.
			{Type: oplog.EntityResource, ID: string(idShortSealed)}: {
				oplog.ResourceKind:         mustCBOR(t, uint64(1)),
				oplog.ResourceSourceKind:   mustCBOR(t, uint64(SourceHTTPURL)),
				oplog.ResourceSourceSealed: mustCBOR(t, bytes.Repeat([]byte{0xcc}, 39)),
			},
			// Invalid source_kind: skipped.
			{Type: oplog.EntityResource, ID: string(idBadKind)}: {
				oplog.ResourceKind:         mustCBOR(t, uint64(1)),
				oplog.ResourceSourceKind:   mustCBOR(t, uint64(9)),
				oplog.ResourceSourceSealed: mustCBOR(t, sealedA),
			},
			// Wrong entity ID length: skipped.
			{Type: oplog.EntityResource, ID: "short"}: {
				oplog.ResourceKind:         mustCBOR(t, uint64(1)),
				oplog.ResourceSourceKind:   mustCBOR(t, uint64(SourceHTTPURL)),
				oplog.ResourceSourceSealed: mustCBOR(t, sealedA),
			},
			// Non-resource entity: skipped.
			{Type: oplog.EntityNode, ID: string(bytes.Repeat([]byte{0x09}, 32))}: {
				oplog.NodeRegion: mustCBOR(t, "eu-test"),
			},
		},
		Revoked: map[oplog.EntityKey]bool{
			ekRevoked: true,
		},
	}

	got := ResourcesFromState(st)
	if len(got) != 2 {
		t.Fatalf("len(ResourcesFromState) = %d, want 2: %+v", len(got), got)
	}

	// Sorted by ID: idA first, idB second.
	a, b := got[0], got[1]
	if !bytes.Equal(a.ID, idA) || a.SourceKind != SourceInline || !bytes.Equal(a.SourceSealed, sealedA) ||
		a.SecretGen != 0 || a.SourceGen != 0 || a.FetcherNode != nil || a.RefreshSec != 0 ||
		a.AllowInsecureTLS || a.Status != 0 {
		t.Fatalf("resource[0] = %+v, unexpected fields", a)
	}
	if !bytes.Equal(b.ID, idB) || b.SourceKind != SourceHTTPURL || !bytes.Equal(b.SourceSealed, sealedB) ||
		b.SecretGen != 2 || b.SourceGen != 5 || !bytes.Equal(b.FetcherNode, fetcherNode) ||
		b.RefreshSec != 1800 || !b.AllowInsecureTLS || b.Status != StatusPaused {
		t.Fatalf("resource[1] = %+v, unexpected fields", b)
	}
}

func TestOverlayPrefixesFromState(t *testing.T) {
	t.Parallel()
	if got := OverlayPrefixesFromState(nil); got != nil {
		t.Fatalf("OverlayPrefixesFromState(nil) = %v, want nil", got)
	}
	revKey := oplog.EntityKey{Type: oplog.EntityNetwork, ID: "revoked"}
	st := &oplog.State{
		Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{
			{Type: oplog.EntityNetwork, ID: "net1"}: {
				oplog.NetworkOverlayPrefix: mustCBOR(t, "100.64.0.5/16"),
			},
			{Type: oplog.EntityNetwork, ID: "net2"}: {
				oplog.NetworkOverlayPrefix: mustCBOR(t, "fd00:1234::1/48"),
			},
			{Type: oplog.EntityNetwork, ID: "bad"}: {
				oplog.NetworkOverlayPrefix: mustCBOR(t, "not-a-cidr"),
			},
			revKey: {
				oplog.NetworkOverlayPrefix: mustCBOR(t, "10.0.0.0/8"),
			},
		},
		Revoked: map[oplog.EntityKey]bool{revKey: true},
	}
	got := OverlayPrefixesFromState(st)
	want := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/16"),
		netip.MustParsePrefix("fd00:1234::/48"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("OverlayPrefixesFromState = %v, want %v", got, want)
	}
}
