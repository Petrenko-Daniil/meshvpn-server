package node

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/sync"
)

func (e *auditBundleEnv) logResponse(t *testing.T, seq, gen uint64, digest byte, visibleOp, active bool) *sync.GetBundleResponse {
	t.Helper()
	r := e.makeResp(t, seq, 1700000000000, gen, byte(gen), 0, 0) //nolint:gosec // small test value
	b, err := bundle.DecodeBundle(r.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if visibleOp {
		b.Ops = [][]byte{{0xa1, 0x01, 0x01}} // canonical record for the stub compiler
	}
	if active {
		b.NodeSlots.Slots = []bundle.NodeSlot{{UID: bytes.Repeat([]byte{1}, 16)}}
	}
	b.Signatures = nil
	if err := b.Sign(e.issuer); err != nil {
		t.Fatal(err)
	}
	r.Bundle, err = b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	r.OpsDigest[0] = digest
	return r
}

func TestNodeLogRollback(t *testing.T) {
	ctx := context.Background()
	e := newAuditBundleEnv(t)
	clk := newAuditClock(1700000000000)
	for _, mode := range []string{"live", "restart", "missing state", "legacy", "apply failure", "sync once"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			compiler := &StubCompiler{Inbounds: []InboundTemplate{{
				Tag: "hy2", Transport: corenode.Hysteria2,
				ListenAddr: netip.MustParseAddr("127.0.0.1"), ListenPort: 4443,
				Params: corenode.TransportParams{Hysteria2: &corenode.Hysteria2Params{Cert: "hy2/tls"}},
			}}}
			start := func() *Daemon {
				d := e.newDaemon(t, clk, &auditEngine{}, compiler)
				d.cfg.StateDir = dir
				t.Cleanup(func() { _ = d.Close() })
				return d
			}
			d := start()
			if err := d.processBundle(ctx, e.logResponse(t, 1, 1, 1, true, true)); err != nil {
				t.Fatal(err)
			}
			if last, ok := d.LastApplied(); !ok || len(last.Inbounds[0].Users) != 1 {
				t.Fatal("expected an installed user before revocation")
			}
			// A revoke changes the full log digest and removes a slot, but the
			// authority never sends user/device operations to a node.
			if err := d.processBundle(ctx, e.logResponse(t, 2, 1, 2, true, false)); err != nil {
				t.Fatal(err)
			}
			if mode == "legacy" {
				st, err := readPersistedState(d.statePath())
				if err != nil {
					t.Fatal(err)
				}
				st.KnownOpCount = 0
				st.Previous = nil
				raw, err := json.Marshal(st)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(d.statePath(), raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(d.antiRollbackPath()); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "missing state" {
				if err := os.Remove(d.statePath()); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "sync once" {
				d = start()
				d.cfg.Authorities = nil // exercise startup without dialing
				_ = d.SyncOnce(ctx)
			} else if mode == "apply failure" {
				d = start()
				d.cfg.Engine.(*auditEngine).failNext = context.Canceled
				if err := d.restoreState(ctx); err == nil {
					t.Fatal("expected engine failure")
				}
			} else if mode != "live" {
				d = start()
				if err := d.restoreState(ctx); err != nil && mode != "missing state" {
					t.Fatal(err)
				}
			}
			if d.progress.KnownOpCount != 1 {
				t.Errorf("known count = %d, want 1", d.progress.KnownOpCount)
			}
			if err := d.processBundle(ctx, e.logResponse(t, 3, 1, 3, false, false)); err == nil {
				t.Error("accepted a shorter visible log")
			}
			if mode != "legacy" {
				if err := d.processBundle(ctx, e.logResponse(t, 4, 1, 1, true, true)); err == nil {
					t.Error("accepted a reissued pre-revoke log")
				}
			}
			if d.local == nil || d.local.Seq != 2 {
				t.Error("rollback floor lost or advanced")
			}
			if last, ok := d.LastApplied(); ok && len(last.Inbounds[0].Users) != 0 {
				t.Fatal("stale snapshot restored a revoked user")
			}
			// A key rotation can reissue the current log without any new ops.
			if err := d.processBundle(ctx, e.logResponse(t, 5, 2, 2, true, false)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNodeForkResolution(t *testing.T) {
	ctx := context.Background()
	e := newAuditBundleEnv(t)
	root, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	makeBranch := func(seed byte) *auditBundleEnv {
		k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{seed}, crypto.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		pub := k.Public()
		a := chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: e.chainHd[:], Created: 1002,
			Key: &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: chain.RoleAdmin, Weight: 10, Scopes: []string{"users:write"}}}
		if err := a.Sign(root); err != nil {
			t.Fatal(err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		branch := *e
		branch.chainRaw = append(branch.chainRaw, raw)
		branch.chainHd, err = a.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return &branch
	}
	winner, loser := makeBranch(0x71), makeBranch(0x72)
	ch, err := chainFromBundle(winner.chainRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Add(loser.chainRaw[2]); err != nil {
		t.Fatal(err)
	}
	if head, _ := ch.Head(); head == loser.chainHd {
		winner, loser = loser, winner
	}
	d := e.newDaemon(t, newAuditClock(1700000000000), &auditEngine{}, &auditCompiler{})
	defer func() { _ = d.Close() }()
	if err := d.processBundle(ctx, loser.logResponse(t, 2, 1, 1, true, false)); err != nil {
		t.Fatal(err)
	}
	if err := d.processBundle(ctx, winner.logResponse(t, 1, 1, 2, false, false)); err == nil {
		t.Fatal("fork bypassed sequence check")
	}
	if err := d.processBundle(ctx, winner.logResponse(t, 3, 1, 2, false, false)); err != nil {
		t.Fatal(err)
	}
	if err := d.processBundle(ctx, loser.logResponse(t, 4, 1, 1, true, false)); err == nil {
		t.Fatal("accepted losing fork")
	}
}
