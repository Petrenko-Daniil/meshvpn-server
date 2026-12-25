package authority

import (
	"errors"
	"fmt"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/server/extsub/authfetch"
)

// SnapshotSource returns the opened latest snapshot (res/<id>/snap) of a
// resource, or nil when there is none (ADR-0032 §6, gateway delivery).
type SnapshotSource interface {
	Snapshot(resourceID []byte) (*extsub.ExternalSubSnapshot, error)
}

// StoreSnapshots opens res/<id>/snap records of the authority's State
// Gossip store with extsub_secret[g].
type StoreSnapshots struct {
	Store     authfetch.Store
	Secrets   authfetch.Secrets
	NetworkID []byte
}

// Snapshot implements SnapshotSource.
func (s StoreSnapshots) Snapshot(resourceID []byte) (*extsub.ExternalSubSnapshot, error) {
	env, _, ok := s.Store.Get(extsub.SnapKey(resourceID))
	if !ok {
		return nil, nil
	}
	snap, _, err := extsub.OpenSnapshot(s.Secrets.ExtsubSecret, s.NetworkID, resourceID, env)
	return snap, err
}

// gatewaySeats computes the delivered gateway seats of req (spec/bundle
// §4.2.3): the seat projection is evaluated from the request's chain and
// ops, snapshots come from c.Snapshots. Without Snapshots there are none.
// A snapshot that does not open leaves its resource undelivered.
func (c *DefaultCompiler) gatewaySeats(req BundleRequest) ([]compile.GatewaySeat, error) {
	if c.Snapshots == nil {
		return nil, nil
	}
	proj := req.seatProjection
	if proj == nil {
		if len(req.RawOps) == 0 {
			return nil, nil
		}
		ch := chain.New()
		for i, raw := range req.Chain {
			if _, err := ch.Add(raw); err != nil {
				return nil, fmt.Errorf("authority: gateway seats: chain aum[%d]: %w", i, err)
			}
		}
		set := oplog.NewSet()
		for _, raw := range req.RawOps {
			_, _ = set.Add(raw) // invalid copies are ignored by the evaluator as well
		}
		ev := oplog.NewEvaluator(ch, set, hlc.FromUint64(req.NowHLC))
		proj = ev.Seats()
	}
	if len(proj.Seats) == 0 {
		return nil, nil
	}
	snaps := map[string]*extsub.ExternalSubSnapshot{}
	for _, sv := range proj.Seats {
		k := string(sv.Resource)
		if _, done := snaps[k]; done || !sv.Compiled {
			continue
		}
		snap, err := c.Snapshots.Snapshot(sv.Resource)
		if err != nil {
			snap = nil // undecryptable or corrupt: not delivered
		}
		snaps[k] = snap
	}
	now := hlc.FromUint64(req.NowHLC).Physical() / 1000
	if now < 0 {
		now = 0
	}
	return compile.GatewaySeats(req.OplogState, proj, snaps, uint64(now))
}

// nodeExtCreds seals the NodeExtOutbounds of node nodeID (NetworkBundle
// field 16) for its box key.
func (c *DefaultCompiler) nodeExtCreds(req BundleRequest, seats []compile.GatewaySeat, st *compile.State, nodeID []byte, boxPK *crypto.BoxPublicKey) ([]bundle.NodeExtCredBox, error) {
	xs, err := compile.ExtOutbounds(seats, st, issuerSecretsFromSnapshot(req.Secrets, hlc.FromUint64(req.NowHLC).Physical()), nodeID, req.NotAfter)
	if err != nil || len(xs) == 0 {
		return nil, err
	}
	if boxPK == nil {
		return nil, errors.New("authority: gateway node has no box_key for its seat credentials")
	}
	out := make([]bundle.NodeExtCredBox, 0, len(xs))
	for _, x := range xs {
		b, err := bundle.SealNodeExtCreds(c.Rand, *boxPK, req.NetworkID[:], nodeID, req.Seq, x)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
