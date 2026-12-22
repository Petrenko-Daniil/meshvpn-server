package authority

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
)

func TestSecretsSnapshotExtsubAndRedaction(t *testing.T) {
	t.Parallel()
	var cur, prev [32]byte
	copy(cur[:], bytes.Repeat([]byte{0x44}, 32))
	copy(prev[:], bytes.Repeat([]byte{0x33}, 32))

	sec := SecretsSnapshot{
		SecretGen:        2,
		ExtsubSecret:     cur,
		PrevExtsubSecret: &prev,
		HasExtsubSecret:  true,
	}

	gotCur, err := sec.LookupExtsubSecret(2)
	if err != nil || !bytes.Equal(gotCur, cur[:]) {
		t.Fatalf("LookupExtsubSecret(2) = (%x, %v), want cur", gotCur, err)
	}
	gotCur[0] ^= 0xff // must return a copy
	gotCur2, _ := sec.LookupExtsubSecret(2)
	if !bytes.Equal(gotCur2, cur[:]) {
		t.Fatal("LookupExtsubSecret returned aliased slice")
	}

	gotPrev, err := sec.LookupExtsubSecret(1)
	if err != nil || !bytes.Equal(gotPrev, prev[:]) {
		t.Fatalf("LookupExtsubSecret(1) = (%x, %v), want prev", gotPrev, err)
	}
	if _, err := sec.LookupExtsubSecret(0); err == nil {
		t.Fatal("LookupExtsubSecret(0) succeeded, want error")
	}
	if _, err := (SecretsSnapshot{}).LookupExtsubSecret(0); err == nil {
		t.Fatal("empty SecretsSnapshot.LookupExtsubSecret(0) succeeded, want error")
	}

	curHex := hex.EncodeToString(cur[:])
	if strings.Contains(sec.String(), curHex) || strings.Contains(sec.GoString(), curHex) {
		t.Fatal("SecretsSnapshot leaked secret in String/GoString")
	}
	if lv := sec.LogValue(); lv.Kind() != slog.KindString || lv.String() != "[redacted]" {
		t.Fatalf("LogValue = %v, want [redacted]", lv)
	}
}

func TestInvalidateBundlesForcesRecompile(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	srv := newIssue22Server(t, tn, clk, &DefaultCompiler{Rand: realRand{}})
	ctx := context.Background()
	aud := sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]}

	get := func(known *sync.GetBundleResponse) *sync.GetBundleResponse {
		t.Helper()
		req := &sync.GetBundleRequest{Version: 1, NetworkID: tn.netID[:], Audience: aud}
		if known != nil {
			req.KnownSeq, req.KnownChainHead, req.KnownOpsDigest = known.Seq, known.ChainHead, known.OpsDigest
		}
		resp, err := srv.serveGetBundle(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	b1 := get(nil)
	if b1.Status != sync.BundleOK {
		t.Fatalf("first GetBundle = status %d, want BundleOK", b1.Status)
	}
	if got := get(b1); got.Status != sync.BundleNotModified {
		t.Fatalf("second GetBundle = status %d, want BundleNotModified", got.Status)
	}
	srv.InvalidateBundles()
	b2 := get(b1)
	if b2.Status != sync.BundleOK || b2.Seq <= b1.Seq {
		t.Fatalf("after InvalidateBundles GetBundle = (status %d, seq %d), want BundleOK with higher seq", b2.Status, b2.Seq)
	}
}

func TestNotModifiedRefreshesAfterHalfBundleTTL(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	st := loadStore(t, tn, true)
	clk := &realClock{}
	ttl := 24 * time.Hour
	dir := t.TempDir()

	newSrv := func(bundleTTL time.Duration) *Server {
		t.Helper()
		s, err := NewServer(ServerConfig{
			NetworkID:   tn.netID,
			AuthorityID: tn.auth1ID,
			SignKey:     tn.auth1Sign,
			IssuerKey:   tn.issuer1,
			ListenAddr:  "127.0.0.1:0",
			Store:       st,
			Clock:       clk,
			Rand:        realRand{},
			Secrets:     tn.secrets,
			BundleTTL:   bundleTTL,
			DataDir:     dir,
			Compiler:    &DefaultCompiler{Rand: realRand{}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	ctx := context.Background()
	aud := sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]}
	get := func(s *Server, known *sync.GetBundleResponse) *sync.GetBundleResponse {
		t.Helper()
		req := &sync.GetBundleRequest{Version: 1, NetworkID: tn.netID[:], Audience: aud}
		if known != nil {
			req.KnownSeq, req.KnownChainHead, req.KnownOpsDigest = known.Seq, known.ChainHead, known.OpsDigest
		}
		resp, err := s.serveGetBundle(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	decodeNotAfterMs := func(resp *sync.GetBundleResponse) int64 {
		t.Helper()
		b, err := bundle.DecodeBundle(resp.Bundle)
		if err != nil {
			t.Fatalf("bundle.DecodeBundle: %v", err)
		}
		return hlc.FromUint64(b.NotAfter).Physical()
	}

	srv := newSrv(ttl)
	b1 := get(srv, nil)
	if b1.Status != sync.BundleOK {
		t.Fatalf("initial GetBundle status = %d, want BundleOK", b1.Status)
	}
	na1 := decodeNotAfterMs(b1)

	// Just before half TTL: still NotModified.
	clk.offset.Store((ttl/2 - time.Second).Milliseconds())
	if got := get(srv, b1); got.Status != sync.BundleNotModified {
		t.Fatalf("before half TTL GetBundle status = %d, want BundleNotModified", got.Status)
	}

	// Restart with same config before half TTL: persisted issued_at keeps NotModified.
	srv = newSrv(ttl)
	if got := get(srv, b1); got.Status != sync.BundleNotModified {
		t.Fatalf("after restart before half TTL GetBundle status = %d, want BundleNotModified", got.Status)
	}

	// At half TTL: authority must reissue to extend NotAfter.
	clk.offset.Store((ttl / 2).Milliseconds())
	b2 := get(srv, b1)
	if b2.Status != sync.BundleOK || b2.Seq <= b1.Seq {
		t.Fatalf("at half TTL GetBundle = (status %d, seq %d), want BundleOK with seq > %d", b2.Status, b2.Seq, b1.Seq)
	}
	na2 := decodeNotAfterMs(b2)
	if na2 <= na1 {
		t.Fatalf("reissued bundle NotAfter = %d, want > %d", na2, na1)
	}

	// Fresh caller with b2 gets NotModified; stale caller still holding b1 gets a fresh bundle.
	clk.offset.Store((ttl/2 + time.Minute).Milliseconds())
	if got := get(srv, b2); got.Status != sync.BundleNotModified {
		t.Fatalf("with refreshed bundle GetBundle status = %d, want BundleNotModified", got.Status)
	}
	if stale := get(srv, b1); stale.Status != sync.BundleOK || stale.Seq <= b2.Seq {
		t.Fatalf("stale caller holding b1 got (status %d, seq %d), want BundleOK with seq > %d", stale.Status, stale.Seq, b2.Seq)
	}

	// Backward clock jump must reissue once and then stabilize on NotModified.
	clk.offset.Store((ttl/2 - time.Minute).Milliseconds())
	b3 := get(srv, b2)
	if b3.Status != sync.BundleOK || b3.Seq <= b2.Seq {
		t.Fatalf("after backward clock jump GetBundle = (status %d, seq %d), want BundleOK with seq > %d", b3.Status, b3.Seq, b2.Seq)
	}
	if got := get(srv, b3); got.Status != sync.BundleNotModified {
		t.Fatalf("after backward clock jump stabilized GetBundle status = %d, want BundleNotModified", got.Status)
	}

	// Restart with a different BundleTTL invalidates the persisted threshold.
	srvShort := newSrv(2 * ttl)
	if got := get(srvShort, b3); got.Status != sync.BundleOK || got.Seq <= b3.Seq {
		t.Fatalf("after BundleTTL change GetBundle = (status %d, seq %d), want BundleOK with seq > %d", got.Status, got.Seq, b3.Seq)
	}
}
