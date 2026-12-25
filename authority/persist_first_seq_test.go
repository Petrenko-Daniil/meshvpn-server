package authority

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
)

func TestDeviceBundleSurvivesFirstSeqWriteFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		bearer     bool
		revokedErr *sync.Error
	}{
		{name: "device bearer", bearer: true, revokedErr: sync.ErrUnauthorized},
		{name: "admin mTLS", revokedErr: sync.ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tn := newTestNet(t)
			clk := newFixedClock(time.Now().UnixMilli())
			store := loadStore(t, tn, true)
			var logs bytes.Buffer
			srv, err := NewServer(ServerConfig{
				NetworkID:     tn.netID,
				AuthorityID:   tn.auth1ID,
				SignKey:       tn.auth1Sign,
				IssuerKey:     tn.issuer1,
				APIPaths:      []string{testAPIPath},
				SubPaths:      []string{testSubPath},
				Store:         store,
				Clock:         clk,
				Rand:          realRand{},
				Secrets:       tn.secrets,
				DataDir:       t.TempDir(),
				Logger:        slog.New(slog.NewTextHandler(&logs, nil)),
				LeaseInterval: -1,
			})
			if err != nil {
				t.Fatal(err)
			}
			writeAttempts := 0
			srv.writeFirstSeqFn = func(string, []byte) error {
				writeAttempts++
				return errors.New("injected first_seq write failure")
			}

			var token string
			var leaf *x509.Certificate
			if tc.bearer {
				_, token, err = sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				leaf = mustParseLeafCert(t, tn.admin, clk.Now())
			}
			handler := srv.Handler()
			post := func(path string, raw []byte) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, testAPIPath+path, bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/cbor")
				if tc.bearer {
					r.Header.Set("Authorization", "Bearer "+token)
				} else {
					r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			postBundle := func(req sync.GetBundleRequest) *httptest.ResponseRecorder {
				t.Helper()
				raw, err := req.Encode()
				if err != nil {
					t.Fatal(err)
				}
				return post(sync.PathGetBundle, raw)
			}
			getBundle := func(req sync.GetBundleRequest, wantStatus uint8) *sync.GetBundleResponse {
				t.Helper()
				if tc.bearer {
					req.Pop = firstSeqTestProof(t, tn, post, req)
				}
				w := postBundle(req)
				if w.Code != http.StatusOK {
					t.Fatalf("GetBundle HTTP status = %d, want 200", w.Code)
				}
				resp, err := sync.DecodeGetBundleResponse(w.Body.Bytes())
				if err != nil {
					t.Fatal(err)
				}
				if resp.Status != wantStatus {
					t.Fatalf("GetBundle status = %d, want %d", resp.Status, wantStatus)
				}
				return resp
			}

			req := sync.GetBundleRequest{
				Version:   sync.ProtocolVersion,
				NetworkID: tn.netID[:],
				Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
				KnownSeq:  40,
			}
			recipient := bundle.Recipient{
				NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
			}
			first := getBundle(req, sync.BundleOK)
			verified, err := bundle.Verify(first.Bundle, recipient, nil, hlc.New(clk.Now(), 0).Uint64())
			if err != nil {
				t.Fatal(err)
			}
			if first.Seq != req.KnownSeq+1 || verified.Bundle.Seq != first.Seq {
				t.Fatalf("first response and signed bundle seq = %d and %d, want %d", first.Seq, verified.Bundle.Seq, req.KnownSeq+1)
			}
			if writeAttempts != 1 || !strings.Contains(logs.String(), "authority: persist first_seq failed") ||
				!strings.Contains(logs.String(), "injected first_seq write failure") {
				t.Fatalf("expected one logged first_seq write failure, got %d attempts and logs %q", writeAttempts, logs.String())
			}

			// With the caller still reporting its older sequence, the authority must use its in-memory last sequence.
			req.KnownChainHead, req.KnownOpsDigest = first.ChainHead, first.OpsDigest
			second := getBundle(req, sync.BundleOK)
			local := &bundle.Local{Seq: first.Seq, BundleHash: verified.BundleHash, Chain: verified.ChainPath}
			verified, err = bundle.Verify(second.Bundle, recipient, local, hlc.New(clk.Now(), 0).Uint64())
			if err != nil {
				t.Fatal(err)
			}
			if second.Seq != first.Seq+1 || verified.Bundle.Seq != second.Seq {
				t.Fatalf("second response and signed bundle seq = %d and %d, want %d", second.Seq, verified.Bundle.Seq, first.Seq+1)
			}
			local = &bundle.Local{Seq: second.Seq, BundleHash: verified.BundleHash, Chain: verified.ChainPath}
			if _, err := bundle.Verify(first.Bundle, recipient, local, hlc.New(clk.Now(), 0).Uint64()); bundle.Code(err) != bundle.CodeRollback {
				t.Fatalf("verifying older delivered bundle = %v, want rollback", err)
			}

			req.KnownSeq = second.Seq
			getBundle(req, sync.BundleNotModified)
			staleReq := req
			staleReq.KnownChainHead = bytes.Repeat([]byte{0xff}, len(tn.head))
			getBundle(staleReq, sync.BundleStale)

			// A refresh attempts another write while persistence is still failing.
			clk.Advance(srv.cfg.BundleTTL / 2)
			writesBeforeRefresh := writeAttempts
			refreshed := getBundle(req, sync.BundleOK)
			if writeAttempts <= writesBeforeRefresh || refreshed.Seq != second.Seq+1 {
				t.Fatalf("refresh = seq %d with %d new write attempts, want seq %d and a retry", refreshed.Seq, writeAttempts-writesBeforeRefresh, second.Seq+1)
			}

			req.KnownSeq = refreshed.Seq
			if tc.bearer {
				req.Pop = firstSeqTestProof(t, tn, post, req)
			}
			builder := newOpBuilder(tn, uint64(len(tn.initialOps)), lastOpHash(t, tn))
			builder.ingest(t, store, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now(), nil)
			if !tc.bearer {
				// Match the authority's current digest to exercise revocation before its conditional cache check.
				digest, err := store.OpsDigest()
				if err != nil {
					t.Fatal(err)
				}
				req.KnownOpsDigest = digest[:]
			}
			writesBeforeRevokeCheck := writeAttempts
			w := postBundle(req)
			if w.Code != tc.revokedErr.HTTPStatus || mustDecodeErrResp(t, w.Body.Bytes()).Code != tc.revokedErr.Code {
				t.Fatalf("revoked GetBundle HTTP status = %d, want %d with %s", w.Code, tc.revokedErr.HTTPStatus, tc.revokedErr.Code)
			}
			if writeAttempts != writesBeforeRevokeCheck {
				t.Fatalf("revoked request attempted %d first_seq writes", writeAttempts-writesBeforeRevokeCheck)
			}
		})
	}
}

func firstSeqTestProof(t *testing.T, tn *testNet, post func(string, []byte) *httptest.ResponseRecorder, req sync.GetBundleRequest) *sync.BundlePop {
	t.Helper()
	raw, err := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: req.NetworkID,
		DeviceID:  req.Audience.ID,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	w := post(sync.PathGetBundleChallenge, raw)
	if w.Code != http.StatusOK {
		t.Fatalf("GetBundleChallenge HTTP status = %d, want 200", w.Code)
	}
	ch, err := sync.DecodeGetBundleChallengeResponse(w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := pop.BuildProof(tn.deviceBoxSK[:], ch.Box, ch.ChallengeID, ch.ExpiresAt, pop.RequestBinding{
		NetworkID:       req.NetworkID,
		AudienceKind:    req.Audience.Kind,
		AudienceID:      req.Audience.ID,
		KnownSeq:        req.KnownSeq,
		KnownBundleHash: req.KnownBundleHash,
		KnownChainHead:  req.KnownChainHead,
		KnownOpsDigest:  req.KnownOpsDigest,
		KnownOpCount:    req.KnownOpCount,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &sync.BundlePop{ChallengeID: ch.ChallengeID, Proof: proof[:]}
}

func newPersistBenchServer(tb testing.TB, n int) *Server {
	tb.Helper()
	fx := newScaledFixture(tb, 1)
	srv, err := NewServer(ServerConfig{
		NetworkID:     fx.tn.netID,
		AuthorityID:   fx.tn.auth1ID,
		SignKey:       fx.tn.auth1Sign,
		IssuerKey:     fx.tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         sync.NewMemStore(),
		Clock:         fx.clk,
		Rand:          realRand{},
		Secrets:       fx.tn.secrets,
		DataDir:       tb.TempDir(),
		LeaseInterval: -1,
	})
	if err != nil {
		tb.Fatal(err)
	}
	now := fx.clk.Now()
	srv.mu.Lock()
	for i := range n {
		k := fmt.Sprintf("2:%064x", i)
		srv.firstSeq[k] = uint64(i + 1) //nolint:gosec // non-negative bench index
		srv.firstIssuedAt[k] = now
	}
	srv.mu.Unlock()
	return srv
}

func TestPersistFirstSeqCoalescesAndGuaranteesDurability(t *testing.T) {
	t.Parallel()
	srv := newPersistBenchServer(t, 10)
	now := srv.cfg.Clock.Now()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var writes atomic.Int64
	var durMu gosync.Mutex
	durable := make(map[string]uint64)

	srv.writeFirstSeqFn = func(path string, data []byte) error {
		n := writes.Add(1)
		if n == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		var st persistedFirstSeq
		if err := json.Unmarshal(data, &st); err != nil {
			return err
		}
		if err := writeFileAtomic0600(path, data); err != nil {
			return err
		}
		durMu.Lock()
		for k, v := range st.FirstSeq {
			if v > durable[k] {
				durable[k] = v
			}
		}
		durMu.Unlock()
		return nil
	}

	const workers = 32
	var wg gosync.WaitGroup
	// Leader enters first and blocks in writeFirstSeqFn.
	wg.Add(1)
	k0 := fmt.Sprintf("2:%064x", 100)
	go func() {
		defer wg.Done()
		srv.mu.Lock()
		srv.firstSeq[k0] = 1
		srv.firstIssuedAt[k0] = now
		srv.firstSeqVer++
		ver := srv.firstSeqVer
		srv.mu.Unlock()
		srv.persistFirstSeq(ver)
		durMu.Lock()
		got := durable[k0]
		durMu.Unlock()
		if got < 1 {
			t.Errorf("caller 0 returned before durable: got %d, want >= 1", got)
		}
	}()
	<-firstStarted

	// All remaining callers arrive while the first write is in flight and must
	// coalesce into a single follow-up write without returning before durable.
	queued := make(chan struct{}, workers-1)
	for i := 1; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			k := fmt.Sprintf("2:%064x", 100+idx)
			wantSeq := uint64(idx + 1) //nolint:gosec // non-negative test index
			srv.mu.Lock()
			srv.firstSeq[k] = wantSeq
			srv.firstIssuedAt[k] = now
			srv.firstSeqVer++
			ver := srv.firstSeqVer
			srv.mu.Unlock()
			queued <- struct{}{}
			srv.persistFirstSeq(ver)
			durMu.Lock()
			got := durable[k]
			durMu.Unlock()
			if got < wantSeq {
				t.Errorf("caller %d returned before durable: got %d, want >= %d", idx, got, wantSeq)
			}
		}(i)
	}
	for range workers - 1 {
		<-queued
	}
	// Give queued callers a moment to park on metaCond so the coalescing check
	// reliably exercises group commit.
	time.Sleep(15 * time.Millisecond)
	close(releaseFirst)
	wg.Wait()

	if got := writes.Load(); got > 2 {
		t.Logf("writes=%d (non-deterministic scheduling may occasionally split before entering metaMu)", got)
	}
	if got := writes.Load(); got >= workers {
		t.Fatalf("expected write coalescing, got %d writes for %d callers", got, workers)
	}

	// Verify on-disk file has every single update.
	raw, err := os.ReadFile(srv.cfg.DataDir + "/" + firstSeqFileName)
	if err != nil {
		t.Fatal(err)
	}
	var st persistedFirstSeq
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	for i := range workers {
		k := fmt.Sprintf("2:%064x", 100+i)
		want := uint64(i + 1) //nolint:gosec // non-negative test index
		if st.FirstSeq[k] != want {
			t.Fatalf("on-disk first_seq[%s] = %d, want %d", k, st.FirstSeq[k], want)
		}
	}
}

func TestPersistFirstSeqWriteErrorDoesNotSpin(t *testing.T) {
	t.Parallel()
	srv := newPersistBenchServer(t, 4)
	var fail atomic.Bool
	fail.Store(true)
	var writes atomic.Int64
	srv.writeFirstSeqFn = func(path string, data []byte) error {
		writes.Add(1)
		if fail.Load() {
			return errors.New("disk full")
		}
		return writeFileAtomic0600(path, data)
	}

	var wg gosync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			srv.mu.Lock()
			srv.firstSeq[fmt.Sprintf("2:%064x", 200+idx)] = uint64(idx + 1) //nolint:gosec // non-negative test index
			srv.firstIssuedAt[fmt.Sprintf("2:%064x", 200+idx)] = srv.cfg.Clock.Now()
			srv.firstSeqVer++
			ver := srv.firstSeqVer
			srv.mu.Unlock()
			srv.persistFirstSeq(ver)
		}(i)
	}
	wg.Wait()

	srv.metaMu.Lock()
	pvAfterFail := srv.persistedVer
	srv.metaMu.Unlock()
	if pvAfterFail != 0 {
		t.Fatalf("persistedVer after failures = %d, want 0", pvAfterFail)
	}

	// Recovery: once writes succeed again, persistedVer advances to latest.
	fail.Store(false)
	srv.mu.Lock()
	srv.firstSeqVer++
	ver := srv.firstSeqVer
	srv.mu.Unlock()
	srv.persistFirstSeq(ver)

	srv.metaMu.Lock()
	pvAfterOK := srv.persistedVer
	srv.metaMu.Unlock()
	if pvAfterOK != ver {
		t.Fatalf("persistedVer after recovery = %d, want %d", pvAfterOK, ver)
	}
}

func TestPersistFirstSeqInvalidateWins(t *testing.T) {
	t.Parallel()
	srv := newPersistBenchServer(t, 5)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var writes atomic.Int64
	srv.writeFirstSeqFn = func(path string, data []byte) error {
		if writes.Add(1) == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		return writeFileAtomic0600(path, data)
	}

	var wg gosync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv.mu.Lock()
		srv.firstSeq["2:stale"] = 99
		srv.firstIssuedAt["2:stale"] = srv.cfg.Clock.Now()
		srv.firstSeqVer++
		ver := srv.firstSeqVer
		srv.mu.Unlock()
		srv.persistFirstSeq(ver)
	}()
	<-firstStarted

	invDone := make(chan struct{})
	go func() {
		srv.InvalidateBundles()
		close(invDone)
	}()
	close(releaseFirst)
	wg.Wait()
	<-invDone

	raw, err := os.ReadFile(srv.cfg.DataDir + "/" + firstSeqFileName)
	if err != nil {
		t.Fatal(err)
	}
	var st persistedFirstSeq
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.FirstSeq) != 0 {
		t.Fatalf("expected empty first_seq after InvalidateBundles, got %d entries", len(st.FirstSeq))
	}
}

func BenchmarkPersistFirstSeqSequential(b *testing.B) {
	srv := newPersistBenchServer(b, 1000)
	now := srv.cfg.Clock.Now()
	b.ResetTimer()
	for i := range b.N {
		k := fmt.Sprintf("2:%064x", 1000+i%1000)
		srv.mu.Lock()
		srv.firstSeq[k] = uint64(i + 1) //nolint:gosec // non-negative bench index
		srv.firstIssuedAt[k] = now
		srv.firstSeqVer++
		ver := srv.firstSeqVer
		srv.mu.Unlock()
		srv.persistFirstSeq(ver)
	}
}

func BenchmarkPersistFirstSeqParallel(b *testing.B) {
	srv := newPersistBenchServer(b, 1000)
	now := srv.cfg.Clock.Now()
	var writes atomic.Int64
	srv.writeFirstSeqFn = func(path string, data []byte) error {
		writes.Add(1)
		return writeFileAtomic0600(path, data)
	}
	var counter atomic.Uint64
	b.SetParallelism(16)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := counter.Add(1)
			k := fmt.Sprintf("2:%064x", 1000+i%1000)
			srv.mu.Lock()
			srv.firstSeq[k] = i
			srv.firstIssuedAt[k] = now
			srv.firstSeqVer++
			ver := srv.firstSeqVer
			srv.mu.Unlock()
			srv.persistFirstSeq(ver)
		}
	})
	b.ReportMetric(float64(writes.Load())/float64(b.N), "writes/op")
}
