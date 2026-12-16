package authority

import (
	"bytes"
	"context"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
)

// TestDeviceBundleCarriesProbeSink: the authority issues its probe-sink
// convention in ClientView.ProbeSink (issue #22).
func TestDeviceBundleCarriesProbeSink(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 18490}
	srv := newIssue22Server(t, tn, clk, &DefaultCompiler{Rand: realRand{}, ProbeSink: sink})
	resp, err := srv.serveGetBundle(context.Background(), &sync.GetBundleRequest{
		Version: 1, NetworkID: tn.netID[:], Audience: sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	})
	if err != nil || resp.Status != sync.BundleOK {
		t.Fatalf("device GetBundle = %+v, %v", resp, err)
	}
	vb, err := bundle.Verify(resp.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify: %v", err)
	}
	ps := vb.Bundle.View.ProbeSink
	if ps == nil || ps.Port != sink.Port || !bytes.Equal(ps.Address, sink.Address) {
		t.Fatalf("ClientView.ProbeSink = %+v, want %+v", ps, sink)
	}
}

func newIssue22Server(t *testing.T, tn *testNet, clk *realClock, c Compiler) *Server {
	t.Helper()
	s, err := NewServer(ServerConfig{
		NetworkID: tn.netID, AuthorityID: tn.auth1ID, SignKey: tn.auth1Sign, IssuerKey: tn.issuer1,
		ListenAddr: "127.0.0.1:0", Store: loadStore(t, tn, true), Clock: clk, Rand: realRand{}, Secrets: tn.secrets,
		Compiler: c,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}
