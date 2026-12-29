package authority

import (
	"context"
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
