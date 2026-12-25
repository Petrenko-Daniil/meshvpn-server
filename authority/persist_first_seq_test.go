package authority

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/sync"
)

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
