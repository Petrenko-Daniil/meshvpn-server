package authority

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"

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
