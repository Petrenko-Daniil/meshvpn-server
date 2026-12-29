package authority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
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
			t.Cleanup(func() { _ = srv.Close() })
			writeAttempts := 0
			srv.writeSeqBatchFn = func(seqBatch) error {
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
	tb.Cleanup(func() { _ = srv.Close() })
	now := fx.clk.Now()
	srv.mu.Lock()
	for i := range n {
		k := fmt.Sprintf("2:%064x", i)
		srv.firstSeq[k] = uint64(i + 1) //nolint:gosec // non-negative bench index
		srv.firstIssuedAt[k] = now
		srv.queueFirstSeqUpsertLocked(k, uint64(i+1), now) //nolint:gosec // non-negative bench index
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

	srv.writeSeqBatchFn = func(batch seqBatch) error {
		n := writes.Add(1)
		if n == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		if err := srv.seqStore.ApplyBatch(batch); err != nil {
			return err
		}
		durMu.Lock()
		for k, u := range batch.upserts {
			if u.hasFirst && u.firstSeq > durable[k] {
				durable[k] = u.firstSeq
			}
		}
		durMu.Unlock()
		return nil
	}

	const workers = 32
	var wg gosync.WaitGroup
	// Leader enters first and blocks in writeSeqBatchFn.
	wg.Add(1)
	k0 := fmt.Sprintf("2:%064x", 100)
	go func() {
		defer wg.Done()
		srv.mu.Lock()
		srv.firstSeq[k0] = 1
		srv.firstIssuedAt[k0] = now
		srv.queueFirstSeqUpsertLocked(k0, 1, now)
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
			srv.queueFirstSeqUpsertLocked(k, wantSeq, now)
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

	// Verify on-disk SQLite DB has every single update.
	onDisk, err := srv.seqStore.loadFirstSeqMap()
	if err != nil {
		t.Fatal(err)
	}
	for i := range workers {
		k := fmt.Sprintf("2:%064x", 100+i)
		want := uint64(i + 1) //nolint:gosec // non-negative test index
		if onDisk[k] != want {
			t.Fatalf("on-disk first_seq[%s] = %d, want %d", k, onDisk[k], want)
		}
	}
}

func TestPersistFirstSeqWriteErrorDoesNotSpin(t *testing.T) {
	t.Parallel()
	srv := newPersistBenchServer(t, 4)
	var fail atomic.Bool
	fail.Store(true)
	var writes atomic.Int64
	srv.writeSeqBatchFn = func(batch seqBatch) error {
		writes.Add(1)
		if fail.Load() {
			return errors.New("disk full")
		}
		return srv.seqStore.ApplyBatch(batch)
	}

	var wg gosync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			srv.mu.Lock()
			k := fmt.Sprintf("2:%064x", 200+idx)
			srv.firstSeq[k] = uint64(idx + 1) //nolint:gosec // non-negative test index
			srv.firstIssuedAt[k] = srv.cfg.Clock.Now()
			srv.queueFirstSeqUpsertLocked(k, uint64(idx+1), srv.cfg.Clock.Now()) //nolint:gosec // non-negative test index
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
	srv.writeSeqBatchFn = func(batch seqBatch) error {
		if writes.Add(1) == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		return srv.seqStore.ApplyBatch(batch)
	}

	var wg gosync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv.mu.Lock()
		srv.firstSeq["2:stale"] = 99
		srv.firstIssuedAt["2:stale"] = srv.cfg.Clock.Now()
		srv.queueFirstSeqUpsertLocked("2:stale", 99, srv.cfg.Clock.Now())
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

	onDisk, err := srv.seqStore.loadFirstSeqMap()
	if err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != 0 {
		t.Fatalf("expected empty first_seq after InvalidateBundles, got %d entries", len(onDisk))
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
		srv.queueFirstSeqUpsertLocked(k, uint64(i+1), now) //nolint:gosec // non-negative bench index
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
	srv.writeSeqBatchFn = func(batch seqBatch) error {
		writes.Add(1)
		return srv.seqStore.ApplyBatch(batch)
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
			srv.queueFirstSeqUpsertLocked(k, i, now)
			srv.firstSeqVer++
			ver := srv.firstSeqVer
			srv.mu.Unlock()
			srv.persistFirstSeq(ver)
		}
	})
	b.ReportMetric(float64(writes.Load())/float64(b.N), "writes/op")
}

func TestFirstSeqResetsOnSecretsChangeAcrossRestarts(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseSec := time.Now().Unix()
	clk := newFixedClock(baseSec * 1000)
	st := loadStore(t, tn, true)
	dir := t.TempDir()

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	newSrv := func(sec SecretsSnapshot) *Server {
		s, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         st,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       sec,
			DataDir:       dir,
			Logger:        logger,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	ctx := context.Background()
	audDev := sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID}
	audNode := sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]}
	devRecip := bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}
	nodeRecip := bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceNode, ID: tn.nodeID[:], BoxKey: tn.nodeBoxSK[:],
	}

	get := func(s *Server, aud sync.Audience, known *sync.GetBundleResponse) *sync.GetBundleResponse {
		t.Helper()
		req := &sync.GetBundleRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: tn.netID[:],
			Audience:  aud,
		}
		if known != nil {
			req.KnownSeq = known.Seq
			req.KnownChainHead = known.ChainHead
			req.KnownOpsDigest = known.OpsDigest
		}
		resp, err := s.serveGetBundle(ctx, req)
		if err != nil {
			t.Fatalf("serveGetBundle: %v", err)
		}
		return resp
	}

	// Gen 1 initial issuance.
	s1 := newSrv(tn.secrets)
	devB1 := get(s1, audDev, nil)
	if devB1.Status != sync.BundleOK {
		t.Fatalf("initial device GetBundle status = %d, want BundleOK", devB1.Status)
	}
	nodeB1 := get(s1, audNode, nil)
	if nodeB1.Status != sync.BundleOK {
		t.Fatalf("initial node GetBundle status = %d, want BundleOK", nodeB1.Status)
	}

	// Restart with identical secrets -> NotModified for both device and node.
	s2 := newSrv(tn.secrets)
	if got := get(s2, audDev, devB1); got.Status != sync.BundleNotModified {
		t.Fatalf("device GetBundle after restart with unchanged secrets = %d, want BundleNotModified", got.Status)
	}
	if got := get(s2, audNode, nodeB1); got.Status != sync.BundleNotModified {
		t.Fatalf("node GetBundle after restart with unchanged secrets = %d, want BundleNotModified", got.Status)
	}

	// Rotate secrets (gen 1 -> gen 2 with prev_* + grace window) and restart with same DataDir and unchanged oplog.
	master2 := bytes.Repeat([]byte{0x99}, 32)
	cred2, err := creds.CredSecret(master2, tn.netID[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	sub2, err := creds.SubSecret(master2, tn.netID[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	var extsub1, extsub2 [32]byte
	copy(extsub1[:], bytes.Repeat([]byte{0x31}, 32))
	copy(extsub2[:], bytes.Repeat([]byte{0x32}, 32))

	prevCred1 := tn.secrets.CredSecret
	prevSub1 := tn.secrets.SubSecret
	sec2 := tn.secrets
	sec2.SecretGen = 2
	sec2.GRotatedAtUnix = uint64(baseSec) //nolint:gosec // test unix seconds
	sec2.GGraceSec = 60
	copy(sec2.CredSecret[:], cred2)
	sec2.PrevCredSecret = &prevCred1
	copy(sec2.SubSecret[:], sub2)
	sec2.PrevSubSecret = &prevSub1
	sec2.ExtsubSecret = extsub2
	sec2.PrevExtsubSecret = &extsub1
	sec2.HasExtsubSecret = true

	s3 := newSrv(sec2)
	devB2 := get(s3, audDev, devB1)
	if devB2.Status != sync.BundleOK || devB2.Seq <= devB1.Seq {
		t.Fatalf("device GetBundle after secrets rotation + restart = (status %d, seq %d), want BundleOK with seq > %d", devB2.Status, devB2.Seq, devB1.Seq)
	}
	verDev2, err := bundle.Verify(devB2.Bundle, devRecip, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("verify rotated device bundle: %v", err)
	}
	wantDevTok2, _, err := sync.BundleToken(sec2.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if verDev2.Creds == nil || !bytes.Equal(verDev2.Creds.BundleToken, wantDevTok2) {
		t.Fatal("rotated device bundle does not carry new generation bundle_token")
	}

	nodeB2 := get(s3, audNode, nodeB1)
	if nodeB2.Status != sync.BundleOK || nodeB2.Seq <= nodeB1.Seq {
		t.Fatalf("node GetBundle after secrets rotation + restart = (status %d, seq %d), want BundleOK with seq > %d", nodeB2.Status, nodeB2.Seq, nodeB1.Seq)
	}
	verNode2, err := bundle.Verify(nodeB2.Bundle, nodeRecip, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("verify rotated node bundle: %v", err)
	}
	ns2 := verNode2.Bundle.NodeSlots
	if ns2 == nil || ns2.SecretGen != 2 || ns2.GRotatedAt != sec2.GRotatedAtUnix || ns2.GGrace != sec2.GGraceSec {
		t.Fatalf("rotated NodeSlots = %+v, want secret_gen=2 g_rotated_at=%d g_grace=%d", ns2, sec2.GRotatedAtUnix, sec2.GGraceSec)
	}
	wantKN1, err := creds.NodeKey(prevCred1[:], tn.nodeID[:])
	if err != nil {
		t.Fatal(err)
	}
	wantKN2, err := creds.NodeKey(sec2.CredSecret[:], tn.nodeID[:])
	if err != nil {
		t.Fatal(err)
	}
	nodeKeys := make(map[uint64][]byte, len(verNode2.NodeKeys))
	for _, nk := range verNode2.NodeKeys {
		k := nk.Key
		nodeKeys[nk.Generation] = k[:]
	}
	if len(nodeKeys) != 2 || !bytes.Equal(nodeKeys[1], wantKN1) || !bytes.Equal(nodeKeys[2], wantKN2) {
		t.Fatalf("rotated NodeKeys mismatch: got gens %v, want gen 1 and gen 2 K_N", nodeKeys)
	}

	// Restart again with unchanged sec2 -> NotModified.
	s4 := newSrv(sec2)
	if got := get(s4, audDev, devB2); got.Status != sync.BundleNotModified {
		t.Fatalf("device GetBundle after restart with unchanged sec2 = %d, want BundleNotModified", got.Status)
	}
	if got := get(s4, audNode, nodeB2); got.Status != sync.BundleNotModified {
		t.Fatalf("node GetBundle after restart with unchanged sec2 = %d, want BundleNotModified", got.Status)
	}

	// Changing grace parameters, clearing prev_* fields, or rotating pseudo/extsub
	// each reset firstSeq across restarts.
	secGrace := sec2
	secGrace.GGraceSec = 120
	sGrace := newSrv(secGrace)
	devGrace := get(sGrace, audDev, devB2)
	if devGrace.Status != sync.BundleOK {
		t.Fatalf("device GetBundle after GGraceSec change = %d, want BundleOK", devGrace.Status)
	}
	nodeGrace := get(sGrace, audNode, nodeB2)
	if nodeGrace.Status != sync.BundleOK {
		t.Fatalf("node GetBundle after GGraceSec change = %d, want BundleOK", nodeGrace.Status)
	}

	secRotAt := secGrace
	secRotAt.GRotatedAtUnix++
	sRotAt := newSrv(secRotAt)
	devRotAt := get(sRotAt, audDev, devGrace)
	if devRotAt.Status != sync.BundleOK {
		t.Fatalf("device GetBundle after GRotatedAtUnix change = %d, want BundleOK", devRotAt.Status)
	}
	nodeRotAt := get(sRotAt, audNode, nodeGrace)
	if nodeRotAt.Status != sync.BundleOK {
		t.Fatalf("node GetBundle after GRotatedAtUnix change = %d, want BundleOK", nodeRotAt.Status)
	}

	secNoPrev := secRotAt
	secNoPrev.PrevCredSecret = nil
	secNoPrev.PrevSubSecret = nil
	secNoPrev.PrevExtsubSecret = nil
	sNoPrev := newSrv(secNoPrev)
	devNoPrev := get(sNoPrev, audDev, devRotAt)
	if devNoPrev.Status != sync.BundleOK {
		t.Fatalf("device GetBundle after clearing prev_* = %d, want BundleOK", devNoPrev.Status)
	}
	nodeNoPrev := get(sNoPrev, audNode, nodeRotAt)
	if nodeNoPrev.Status != sync.BundleOK {
		t.Fatalf("node GetBundle after clearing prev_* = %d, want BundleOK", nodeNoPrev.Status)
	}

	secPseudo := secNoPrev
	secPseudo.PseudoSecret[0] ^= 0xff
	sPseudo := newSrv(secPseudo)
	devPseudo := get(sPseudo, audDev, devNoPrev)
	if devPseudo.Status != sync.BundleOK {
		t.Fatalf("device GetBundle after PseudoSecret change = %d, want BundleOK", devPseudo.Status)
	}
	nodePseudo := get(sPseudo, audNode, nodeNoPrev)
	if nodePseudo.Status != sync.BundleOK {
		t.Fatalf("node GetBundle after PseudoSecret change = %d, want BundleOK", nodePseudo.Status)
	}

	secExtsub := secPseudo
	secExtsub.ExtsubSecret[0] ^= 0xff
	sExtsub := newSrv(secExtsub)
	devExtsub := get(sExtsub, audDev, devPseudo)
	if devExtsub.Status != sync.BundleOK {
		t.Fatalf("device GetBundle after ExtsubSecret change = %d, want BundleOK", devExtsub.Status)
	}

	// Compatibility with legacy first_seq.json lacking secrets_digest:
	// resets cleanly once on upgrade, then returns NotModified on subsequent restarts.
	legacyJSON, err := json.Marshal(persistedFirstSeq{
		Version:      firstSeqFileVersion,
		NetworkID:    hex.EncodeToString(tn.netID[:]),
		ConfigDigest: compileConfigDigest(&DefaultCompiler{Rand: realRand{}}),
		BundleTTLMs:  DefaultBundleTTL.Milliseconds(),
		FirstSeq: map[string]uint64{
			fmt.Sprintf("%d:%x", audDev.Kind, audDev.ID): 1,
		},
		FirstIssuedAt: map[string]int64{
			fmt.Sprintf("%d:%x", audDev.Kind, audDev.ID): clk.Now(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir() // actual legacy installation without SQLite metadata
	metaPath := filepath.Join(dir, firstSeqFileName)
	if err := os.WriteFile(metaPath, legacyJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	sLegacy := newSrv(secExtsub)
	devLegacy := get(sLegacy, audDev, devExtsub)
	if devLegacy.Status != sync.BundleOK {
		t.Fatalf("device GetBundle with legacy first_seq.json = %d, want BundleOK", devLegacy.Status)
	}
	sAfterLegacy := newSrv(secExtsub)
	if got := get(sAfterLegacy, audDev, devLegacy); got.Status != sync.BundleNotModified {
		t.Fatalf("device GetBundle after legacy upgrade restart = %d, want BundleNotModified", got.Status)
	}

	// Neither first_seq.db nor logs may contain raw/hex secret material.
	diskBytes, err := os.ReadFile(filepath.Join(dir, seqDBFileName)) //nolint:gosec // G304: test TempDir path
	if err != nil {
		t.Fatal(err)
	}
	diskAndLogs := string(diskBytes) + "\n" + logs.String()
	for _, secretBytes := range [][]byte{
		tn.secrets.CredSecret[:], tn.secrets.PseudoSecret[:], tn.secrets.SubSecret[:],
		sec2.CredSecret[:], sec2.SubSecret[:], sec2.ExtsubSecret[:], extsub1[:],
		secPseudo.PseudoSecret[:], secExtsub.ExtsubSecret[:],
	} {
		if hexStr := hex.EncodeToString(secretBytes); strings.Contains(diskAndLogs, hexStr) {
			t.Fatalf("secret hex %s leaked into first_seq.json or logs", hexStr)
		}
	}

	// In-process UpdateSecrets also updates persisted secrets digest for subsequent restarts.
	dirUpd := t.TempDir()
	newSrvDir := func(d string, sec SecretsSnapshot) *Server {
		s, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         st,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       sec,
			DataDir:       d,
			Logger:        logger,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	su1 := newSrvDir(dirUpd, tn.secrets)
	bu1 := get(su1, audDev, nil)
	if bu1.Status != sync.BundleOK {
		t.Fatalf("UpdateSecrets test initial = %d, want BundleOK", bu1.Status)
	}
	su1.UpdateSecrets(sec2)
	bu1AfterUpd := get(su1, audDev, bu1)
	if bu1AfterUpd.Status != sync.BundleOK {
		t.Fatalf("GetBundle after UpdateSecrets = %d, want BundleOK", bu1AfterUpd.Status)
	}
	// Restarting with sec2 preserves firstSeq written under sec2.
	su2 := newSrvDir(dirUpd, sec2)
	if got := get(su2, audDev, bu1AfterUpd); got.Status != sync.BundleNotModified {
		t.Fatalf("GetBundle after restart with unchanged sec2 = %d, want BundleNotModified", got.Status)
	}
	// Rolling back to gen-1 secrets on restart resets firstSeq written under sec2.
	su3 := newSrvDir(dirUpd, tn.secrets)
	if got := get(su3, audDev, bu1AfterUpd); got.Status != sync.BundleOK {
		t.Fatalf("GetBundle after rollback to gen-1 secrets = %d, want BundleOK", got.Status)
	}
}
