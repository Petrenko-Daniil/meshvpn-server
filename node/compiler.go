package node

import (
	"context"
	"errors"
	"fmt"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// DefaultCompiler implements Compiler on top of core/compile.DesiredNodeWithNext
// and core/compile.FromOplog using the verified NetworkBundle's Chain, Ops,
// NodeSlots, and decrypted K_N[g] keys.
type DefaultCompiler struct {
	Overlay   *compile.Overlay
	ProbeSink *bundle.ProbeSink
}

// CompileNode compiles a verified node NetworkBundle and its decrypted K_N[g]
// keys into a canonical DesiredNode and the next scheduled transition timestamp.
func (c *DefaultCompiler) CompileNode(ctx context.Context, verified *bundle.Verified, nodeKeys map[uint64][bundle.NodeKeySize]byte, nowUnixSec int64) (CompileResult, error) {
	if err := ctx.Err(); err != nil {
		return CompileResult{}, err
	}
	if verified == nil || verified.Bundle == nil {
		return CompileResult{}, errors.New("node: nil verified bundle")
	}
	b := verified.Bundle

	ch := chain.New()
	for i, raw := range b.Chain {
		if _, err := ch.Add(raw); err != nil {
			return CompileResult{}, fmt.Errorf("node: replay chain aum[%d]: %w", i, err)
		}
	}
	set := oplog.NewSet()
	for i, raw := range b.Ops {
		if _, err := set.Add(raw); err != nil {
			return CompileResult{}, fmt.Errorf("node: replay op[%d]: %w", i, err)
		}
	}
	var evalMs int64
	if nowUnixSec > 0 {
		evalMs = nowUnixSec * 1000
	}
	evalHLC := hlc.New(evalMs, 0)
	if createdHLC := hlc.FromUint64(b.Created); evalHLC.Less(createdHLC) {
		evalHLC = createdHLC
	}
	ost := oplog.NewEvaluator(ch, set, evalHLC).State()
	st, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		return CompileResult{}, fmt.Errorf("node: compile oplog state: %w", err)
	}

	rawNodeKeys := make(map[uint64][]byte, len(nodeKeys))
	for gen, key := range nodeKeys {
		k := make([]byte, len(key))
		copy(k, key[:])
		rawNodeKeys[gen] = k
	}
	defer func() {
		for _, k := range rawNodeKeys {
			clear(k)
		}
	}()

	out, err := compile.DesiredNodeWithNext(compile.NodeInput{
		State:        st,
		NodeID:       b.Audience.ID,
		Generation:   b.Seq,
		BundleDigest: verified.BundleHash,
		Slots:        b.NodeSlots,
		NodeKeys:     rawNodeKeys,
		Now:          nowUnixSec,
		Overlay:      c.Overlay,
		ProbeSink:    c.ProbeSink,
		Ext:          verified.ExtOutbounds,
	})
	if err != nil {
		return CompileResult{}, fmt.Errorf("node: compile desired node: %w", err)
	}
	return CompileResult{
		Desired:        out.Desired,
		NextChangeUnix: out.NextChangeAt,
	}, nil
}
