package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
)

func TestLastSeqPersistedAcrossRestartAndReset(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)
	dir := t.TempDir()

	newSrv := func(sec SecretsSnapshot, sink *bundle.ProbeSink) *Server {
		s, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         st,
			Clock:         clk,
			Rand:          realRand{},
			Compiler:      &DefaultCompiler{Rand: realRand{}, ProbeSink: sink},
			Secrets:       sec,
			DataDir:       dir,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	ctx := context.Background()
	aud := sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID}
	recip := bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}

	// 1. Issue bundle with KnownSeq=49 -> Seq=50, then refresh -> Seq=51.
	s1 := newSrv(tn.secrets, nil)
	r1, err := s1.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  aud,
		KnownSeq:  49,
	})
	if err != nil || r1.Status != sync.BundleOK || r1.Seq != 50 {
		t.Fatalf("r1 = (%+v, %v), want BundleOK seq=50", r1, err)
	}
	v1, err := bundle.Verify(r1.Bundle, recip, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatal(err)
	}

	// Issue a second bundle without resetting firstSeq (KnownSeq=0 while in-memory).
	r2, err := s1.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  aud,
		KnownSeq:  0,
	})
	if err != nil || r2.Status != sync.BundleOK || r2.Seq != 51 {
		t.Fatalf("r2 = (%+v, %v), want BundleOK seq=51", r2, err)
	}
	local51 := &bundle.Local{Seq: r2.Seq, BundleHash: v1.BundleHash, Chain: v1.ChainPath}
	v2, err := bundle.Verify(r2.Bundle, recip, &bundle.Local{Seq: v1.Bundle.Seq, BundleHash: v1.BundleHash, Chain: v1.ChainPath}, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatal(err)
	}
	local51.BundleHash = v2.BundleHash
	local51.Chain = v2.ChainPath
	_ = s1.Close()

	// 2. Restart authority and request with KnownSeq=0 (e.g. meshctl bundle export):
	// Seq MUST stay monotonic (> 51) and pass anti-rollback verification against local51.
	s2 := newSrv(tn.secrets, nil)
	r3, err := s2.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  aud,
		KnownSeq:  0,
	})
	if err != nil || r3.Status != sync.BundleOK {
		t.Fatalf("r3 = (%+v, %v), want BundleOK", r3, err)
	}
	if r3.Seq <= 51 {
		t.Fatalf("Seq regressed after restart with KnownSeq=0: got %d, want > 51", r3.Seq)
	}
	v3, err := bundle.Verify(r3.Bundle, recip, local51, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle after restart failed anti-rollback verify: %v", err)
	}
	local3 := &bundle.Local{Seq: v3.Bundle.Seq, BundleHash: v3.BundleHash, Chain: v3.ChainPath}
	_ = s2.Close()

	// 3. Restart authority with changed compile config (resets first_seq) and
	// request with KnownSeq=0: last_seq MUST STILL be preserved and never regress.
	s3 := newSrv(tn.secrets, &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 18499})
	r4, err := s3.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  aud,
		KnownSeq:  0,
	})
	if err != nil || r4.Status != sync.BundleOK {
		t.Fatalf("r4 = (%+v, %v), want BundleOK", r4, err)
	}
	if r4.Seq <= r3.Seq {
		t.Fatalf("Seq regressed after config-reset restart with KnownSeq=0: got %d, want > %d", r4.Seq, r3.Seq)
	}
	if _, err := bundle.Verify(r4.Bundle, recip, local3, hlc.New(clk.Now(), 0).Uint64()); err != nil {
		t.Fatalf("bundle after config-reset restart failed anti-rollback verify: %v", err)
	}
}

func TestSequenceBoundariesAndDurability(t *testing.T) {
	tn := newTestNet(t)
	cfg := ServerConfig{NetworkID: tn.netID, AuthorityID: tn.auth1ID, SignKey: tn.auth1Sign, IssuerKey: tn.issuer1, Store: loadStore(t, tn, true), Clock: newFixedClock(time.Now().UnixMilli()), Rand: realRand{}, Secrets: tn.secrets, DataDir: t.TempDir()}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	req := &sync.GetBundleRequest{Version: 1, NetworkID: tn.netID[:], Audience: sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID}, KnownSeq: math.MaxInt64}
	if resp, err := s.serveGetBundle(t.Context(), req); resp != nil || !errors.Is(err, sync.ErrBadValue) {
		t.Fatalf("overflow: %v %v", resp, err)
	}
	req.KnownSeq = 20
	resp, err := s.serveGetBundle(t.Context(), req)
	if err != nil || resp.Seq != 21 {
		t.Fatalf("ordinary request poisoned: %v %v", resp, err)
	}
	s.pruneAudienceSeq(&oplog.State{}, crypto.Hash{})
	if len(s.lastSeq) != 1 {
		t.Fatal("pruned floor on incomplete snapshot")
	}
	if err := s.seqStore.Close(); err != nil {
		t.Fatal(err)
	}
	if resp, err := s.serveGetBundle(t.Context(), req); resp != nil || !errors.Is(err, sync.ErrUnavailable) {
		t.Fatalf("undurable response: %v %v", resp, err)
	}
}

func TestLegacySequenceFloorSurvivesConfigChangeAndStaleJSON(t *testing.T) {
	tn := newTestNet(t)
	dir := t.TempDir()
	path := filepath.Join(dir, firstSeqFileName)
	key := fmt.Sprintf("1:%x", tn.deviceID)
	raw, _ := json.Marshal(persistedFirstSeq{Version: 1, NetworkID: fmt.Sprintf("%x", tn.netID[:]), ConfigDigest: "old", FirstSeq: map[string]uint64{key: 48}})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	open := func() (*seqStore, map[string]uint64, map[string]int64, map[string]uint64) {
		return openSeqStore(dir, tn.netID, "new", "secret", 1000, slog.Default())
	}
	store, first, _, last := open()
	if store == nil || last[key] != 48 || len(first) != 0 {
		t.Fatal("legacy floor lost or stale cache retained")
	}
	if err := store.ApplyBatch(seqBatch{secDigest: "secret", upserts: map[string]seqRowUpdate{key: {hasFirst: true, firstSeq: 50, hasLast: true, lastSeq: 51}}}); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	store, first, _, last = open()
	defer func() { _ = store.Close() }()
	if first[key] != 50 || last[key] != 51 {
		t.Fatalf("stale JSON replayed: %v %v", first, last)
	}
}
