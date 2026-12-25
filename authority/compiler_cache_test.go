package authority

import (
	"bytes"
	"context"
	"net/netip"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

func setupAWGCompilerBench(b *testing.B) (*scaledFixture, *DefaultCompiler, *cachedBundleCompiler, uint64) {
	b.Helper()
	fx := newScaledFixture(b, 1000)
	now := fx.clk.Now()
	var maxSeq uint64
	var lastHash []byte
	for _, h := range fx.store.OpHashes() {
		copies, ok := fx.store.GetOps(h)
		if !ok || len(copies) == 0 {
			continue
		}
		op, decErr := oplog.Decode(copies[0])
		if decErr != nil {
			continue
		}
		if op.Seq > maxSeq {
			maxSeq = op.Seq
			hh := h
			lastHash = hh[:]
		}
	}
	ob := newOpBuilder(fx.tn, maxSeq, lastHash)
	ob.ingest(b, fx.store, oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, now+2000, map[uint64]any{
		oplog.ProfileProtocol: "awg",
	})
	ob.ingest(b, fx.store, oplog.EntityNode, fx.tn.nodeID[:], oplog.ActionPut, now+2001, map[uint64]any{
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: netip.MustParseAddr("10.99.0.1").AsSlice(),
		oplog.NodeEndpoints: []any{map[uint64]any{
			1: []byte("e-awg"),
			2: netip.MustParseAddr("192.0.2.10").AsSlice(),
			3: uint64(51820),
			4: []byte("p-awg"),
			5: []byte("default"),
		}},
		oplog.NodeAWG: map[uint64]any{
			1: bytes.Repeat([]byte{0x33}, 32),
			2: "10.77.0.0/16",
			3: "fd6d:6573:6876::/64",
		},
	})
	fx.clk.Set(now + 5000)
	rep, err := fx.srv.AllocateLeasesOnce(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	if rep.Submitted == 0 {
		b.Fatalf("expected AWG leases to be allocated, got %+v", rep)
	}
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		b.Fatal(err)
	}
	nowMs := fx.clk.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	compiler := &DefaultCompiler{Rand: realRand{}}
	entry, err := compiler.bundleCompiler(snap.compiledState, fx.tn.secrets, nowMs, nowMs/1000)
	if err != nil {
		b.Fatal(err)
	}
	view, dc, err := entry.compile(fx.devices[0])
	if err != nil || len(view.Entries) == 0 || len(dc.Creds) == 0 {
		b.Fatalf("expected non-empty AWG device bundle, got entries=%d creds=%d err=%v", len(view.Entries), len(dc.Creds), err)
	}
	return fx, compiler, entry, nowHLC
}

func BenchmarkCachedBundleCompilerAWGDiffKeysParallel(b *testing.B) {
	fx, _, entry, _ := setupAWGCompilerBench(b)
	var counter atomic.Uint64
	b.SetParallelism(4)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := counter.Add(1)
			dev := fx.devices[int(i)%len(fx.devices)] //nolint:gosec // bounded by len
			if _, _, err := entry.compile(dev); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkCachedBundleCompilerAWGSameKeyParallel(b *testing.B) {
	fx, _, entry, _ := setupAWGCompilerBench(b)
	dev := fx.devices[0]
	b.SetParallelism(4)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, _, err := entry.compile(dev); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkCompileDeviceBundle1000AWGParallel(b *testing.B) {
	fx, compiler, _, nowHLC := setupAWGCompilerBench(b)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		b.Fatal(err)
	}
	ost, err := fx.store.OplogState(hlc.New(fx.clk.Now(), 0))
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	var counter atomic.Uint64
	b.SetParallelism(4)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := counter.Add(1)
			dev := fx.devices[int(i)%len(fx.devices)] //nolint:gosec // bounded by len
			if _, err := compiler.CompileBundle(ctx, BundleRequest{
				NetworkID:     fx.tn.netID,
				Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: dev},
				Seq:           i,
				NowHLC:        nowHLC,
				NotAfter:      nowHLC + 1000,
				OplogState:    ost,
				CompiledState: snap.compiledState,
				Secrets:       fx.tn.secrets,
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestCachedBundleCompilerConcurrentDiffKeys(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	nowMs := fx.clk.Now()
	compiler := &DefaultCompiler{Rand: realRand{}}
	entry, err := compiler.bundleCompiler(snap.compiledState, fx.tn.secrets, nowMs, nowMs/1000)
	if err != nil {
		t.Fatal(err)
	}

	// Prove two different keys can borrow distinct BundleCompiler instances and
	// run concurrently without blocking each other on a global mutex.
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	origNewBC := entry.newBC
	var created atomic.Int32
	entry.newBC = func() (*compile.BundleCompiler, error) {
		created.Add(1)
		entered <- struct{}{}
		<-release
		return origNewBC()
	}
	// Drain the pre-seeded compiler so both callers invoke newBC concurrently.
	entry.poolMu.Lock()
	entry.idle = nil
	entry.poolMu.Unlock()

	var wg gosync.WaitGroup
	errCh := make(chan error, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, err := entry.compile(fx.devices[idx])
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("timed out waiting for concurrent builds of different keys")
		}
	}
	close(release)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("compile error: %v", err)
	}
	if created.Load() < 2 {
		t.Fatalf("expected 2 concurrent BundleCompiler creations, got %d", created.Load())
	}
}

func TestCachedBundleCompilerSingleFlightSameKey(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	nowMs := fx.clk.Now()
	compiler := &DefaultCompiler{Rand: realRand{}}
	entry, err := compiler.bundleCompiler(snap.compiledState, fx.tn.secrets, nowMs, nowMs/1000)
	if err != nil {
		t.Fatal(err)
	}

	// Drain pre-seeded compiler and gate newBC so all callers arrive in flight.
	entry.poolMu.Lock()
	entry.idle = nil
	entry.poolMu.Unlock()
	started := make(chan struct{})
	release := make(chan struct{})
	origNewBC := entry.newBC
	var builds atomic.Int32
	entry.newBC = func() (*compile.BundleCompiler, error) {
		if builds.Add(1) == 1 {
			close(started)
			<-release
		}
		return origNewBC()
	}

	const waiters = 16
	var wg gosync.WaitGroup
	errCh := make(chan error, waiters)
	dev := fx.devices[0]
	for i := range waiters {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			v, dc, err := entry.compile(dev)
			if err != nil {
				errCh <- err
				return
			}
			// Mutate top-level fields concurrently to verify shallow copies.
			v.AuthorityList = []byte{byte(idx & 0xff)}
			dc.BundleToken = []byte{byte(idx & 0xff)}
		}(i)
	}
	<-started
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("compile error: %v", err)
	}
	if got := builds.Load(); got != 1 {
		t.Fatalf("expected single-flight to invoke newBC once for same key, got %d", got)
	}
}

func TestDefaultCompilerNoStaleCacheAfterConcurrentInvalidation(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	nowMs := fx.clk.Now()
	nowSec := nowMs / 1000
	compiler := &DefaultCompiler{Rand: realRand{}}

	sec1 := fx.tn.secrets
	sec2 := fx.tn.secrets
	sec2.SecretGen = sec1.SecretGen + 1

	// Build a key1 flight directly in flight, then complete a newer key2 flight
	// before key1 finishes, proving key1 never overwrites cachedBC with stale data.
	fk1 := bcFlightKey{
		key: bundleCompilerKey{
			state:           snap.compiledState,
			secretGen:       sec1.SecretGen,
			hasCredSecret:   sec1.HasCredSecret,
			credSecret:      sec1.CredSecret,
			hasPseudoSecret: sec1.HasPseudoSecret,
			pseudoSecret:    sec1.PseudoSecret,
		},
		overlayDigest: digestOverlayChains(nil),
		sinkDigest:    digestProbeSink(nil),
	}
	f1 := &bcFlight{done: make(chan struct{})}
	compiler.buildMu.Lock()
	compiler.buildGen = 1
	compiler.buildFlights = map[bcFlightKey]*bcFlight{fk1: f1}
	compiler.buildMu.Unlock()

	// Newer key2 runs concurrently without waiting on key1 and installs itself.
	entry2, err := compiler.bundleCompiler(snap.compiledState, sec2, nowMs, nowSec)
	if err != nil {
		t.Fatalf("bundleCompiler(sec2): %v", err)
	}
	if entry2 == nil || compiler.cachedBC.Load() != entry2 {
		t.Fatal("expected sec2 entry to be installed in cachedBC")
	}

	// Simulate key1 finishing late with myGen=1 < buildGen=2: must not clobber entry2.
	staleEntry := &cachedBundleCompiler{key: fk1.key}
	compiler.buildMu.Lock()
	myGen := uint64(1)
	f1.entry = staleEntry
	delete(compiler.buildFlights, fk1)
	if myGen == compiler.buildGen {
		compiler.cachedBC.Store(staleEntry)
	}
	close(f1.done)
	compiler.buildMu.Unlock()

	if got := compiler.cachedBC.Load(); got != entry2 {
		t.Fatal("stale key1 entry overwrote newer key2 entry in cachedBC")
	}
}
