package authority

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"reflect"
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

var scalarReflectType = reflect.TypeOf(bundle.Scalar{})

// populateForDeepCopyTest recursively populates every exported field (and
// bundle.Scalar) of v with non-nil, non-empty values so that any uncloned
// reference-typed field added to ClientView or DeviceCreds (or any nested
// struct) is guaranteed to be caught by findSharedRefs.
func populateForDeepCopyTest(t *testing.T, v reflect.Value, path string, depth int) {
	t.Helper()
	if depth > 16 {
		t.Fatalf("%s: recursion depth exceeded", path)
	}
	if v.Type() == scalarReflectType {
		v.Set(reflect.ValueOf(bundle.Bytes([]byte{0x41, 0x42})))
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(11)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	case reflect.String:
		v.SetString("val:" + path)
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		populateForDeepCopyTest(t, p.Elem(), "*"+path, depth+1)
		v.Set(p)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			s := reflect.MakeSlice(v.Type(), 2, 2)
			s.Index(0).SetUint(0x11)
			s.Index(1).SetUint(0x22)
			v.Set(s)
			return
		}
		s := reflect.MakeSlice(v.Type(), 2, 2)
		for i := range 2 {
			populateForDeepCopyTest(t, s.Index(i), fmt.Sprintf("%s[%d]", path, i), depth+1)
		}
		v.Set(s)
	case reflect.Array:
		for i := range v.Len() {
			populateForDeepCopyTest(t, v.Index(i), fmt.Sprintf("%s[%d]", path, i), depth+1)
		}
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		k := reflect.New(v.Type().Key()).Elem()
		populateForDeepCopyTest(t, k, path+".<key>", depth+1)
		elem := reflect.New(v.Type().Elem()).Elem()
		populateForDeepCopyTest(t, elem, path+".<val>", depth+1)
		m.SetMapIndex(k, elem)
		// Also populate a string Scalar entry alongside the []byte Scalar entry.
		if v.Type().Key().Kind() == reflect.String && v.Type().Elem() == scalarReflectType {
			m.SetMapIndex(reflect.ValueOf("text"), reflect.ValueOf(bundle.Text("hello")))
		}
		v.Set(m)
	case reflect.Struct:
		rt := v.Type()
		for i := range rt.NumField() {
			f := rt.Field(i)
			if !f.IsExported() {
				t.Fatalf("%s.%s: unexpected unexported field of type %s; update deep-copy helpers and test", path, f.Name, f.Type)
			}
			populateForDeepCopyTest(t, v.Field(i), path+"."+f.Name, depth+1)
		}
	default:
		t.Fatalf("%s: unsupported kind %s (%s); update deep-copy helpers and test", path, v.Kind(), v.Type())
	}
}

// findSharedRefs walks a and b in lockstep and reports any pointer, slice
// backing array, or map shared between them. When requirePopulated is true it
// also fails if any pointer, slice, or map is nil/empty so no field can escape
// verification.
func findSharedRefs(t *testing.T, path string, a, b reflect.Value, requirePopulated bool) []string {
	t.Helper()
	if a.Type() != b.Type() {
		t.Fatalf("%s: type mismatch %s vs %s", path, a.Type(), b.Type())
	}
	if a.Type() == scalarReflectType {
		av := a.Interface().(bundle.Scalar).Value()
		bv := b.Interface().(bundle.Scalar).Value()
		if (av == nil) != (bv == nil) {
			return []string{fmt.Sprintf("%s: scalar nil mismatch", path)}
		}
		if av == nil {
			if requirePopulated {
				t.Fatalf("%s: scalar value unexpectedly nil", path)
			}
			return nil
		}
		return findSharedRefs(t, path+".Value()", reflect.ValueOf(av), reflect.ValueOf(bv), requirePopulated)
	}
	var shared []string
	switch a.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.String:
		return nil
	case reflect.Pointer:
		if a.IsNil() != b.IsNil() {
			return []string{fmt.Sprintf("%s: pointer nil mismatch", path)}
		}
		if a.IsNil() {
			if requirePopulated {
				t.Fatalf("%s: pointer unexpectedly nil", path)
			}
			return nil
		}
		if a.Pointer() == b.Pointer() {
			shared = append(shared, fmt.Sprintf("%s: shared pointer %#x", path, a.Pointer()))
		}
		shared = append(shared, findSharedRefs(t, "*"+path, a.Elem(), b.Elem(), requirePopulated)...)
	case reflect.Slice:
		if a.IsNil() != b.IsNil() {
			return []string{fmt.Sprintf("%s: slice nil mismatch", path)}
		}
		if a.IsNil() {
			if requirePopulated {
				t.Fatalf("%s: slice unexpectedly nil", path)
			}
			return nil
		}
		if requirePopulated && (a.Len() == 0 || a.Cap() == 0) {
			t.Fatalf("%s: slice unexpectedly empty", path)
		}
		if a.Len() != b.Len() {
			return []string{fmt.Sprintf("%s: slice len mismatch %d vs %d", path, a.Len(), b.Len())}
		}
		if a.Cap() > 0 && a.Pointer() == b.Pointer() {
			shared = append(shared, fmt.Sprintf("%s: shared slice backing array %#x", path, a.Pointer()))
		}
		for i := range a.Len() {
			shared = append(shared, findSharedRefs(t, fmt.Sprintf("%s[%d]", path, i), a.Index(i), b.Index(i), requirePopulated)...)
		}
	case reflect.Array:
		for i := range a.Len() {
			shared = append(shared, findSharedRefs(t, fmt.Sprintf("%s[%d]", path, i), a.Index(i), b.Index(i), requirePopulated)...)
		}
	case reflect.Map:
		if a.IsNil() != b.IsNil() {
			return []string{fmt.Sprintf("%s: map nil mismatch", path)}
		}
		if a.IsNil() {
			if requirePopulated {
				t.Fatalf("%s: map unexpectedly nil", path)
			}
			return nil
		}
		if requirePopulated && a.Len() == 0 {
			t.Fatalf("%s: map unexpectedly empty", path)
		}
		if a.Len() != b.Len() {
			return []string{fmt.Sprintf("%s: map len mismatch %d vs %d", path, a.Len(), b.Len())}
		}
		if a.Pointer() == b.Pointer() {
			shared = append(shared, fmt.Sprintf("%s: shared map %#x", path, a.Pointer()))
		}
		iter := a.MapRange()
		for iter.Next() {
			k := iter.Key()
			bv := b.MapIndex(k)
			if !bv.IsValid() {
				shared = append(shared, fmt.Sprintf("%s[%v]: missing key in clone", path, k.Interface()))
				continue
			}
			shared = append(shared, findSharedRefs(t, fmt.Sprintf("%s[%v]", path, k.Interface()), iter.Value(), bv, requirePopulated)...)
		}
	case reflect.Struct:
		rt := a.Type()
		for i := range rt.NumField() {
			f := rt.Field(i)
			if !f.IsExported() {
				t.Fatalf("%s.%s: unexpected unexported field of type %s; update deep-copy helpers and test", path, f.Name, f.Type)
			}
			shared = append(shared, findSharedRefs(t, path+"."+f.Name, a.Field(i), b.Field(i), requirePopulated)...)
		}
	case reflect.Interface:
		if a.IsNil() != b.IsNil() {
			return []string{fmt.Sprintf("%s: interface nil mismatch", path)}
		}
		if a.IsNil() {
			if requirePopulated {
				t.Fatalf("%s: interface unexpectedly nil", path)
			}
			return nil
		}
		shared = append(shared, findSharedRefs(t, path, a.Elem(), b.Elem(), requirePopulated)...)
	default:
		t.Fatalf("%s: unsupported kind %s (%s); update deep-copy helpers and test", path, a.Kind(), a.Type())
	}
	return shared
}

func TestCloneClientViewAndDeviceCredsDeepCopy(t *testing.T) {
	t.Parallel()

	if cloneClientView(nil) != nil {
		t.Fatal("cloneClientView(nil) != nil")
	}
	if cloneDeviceCreds(nil) != nil {
		t.Fatal("cloneDeviceCreds(nil) != nil")
	}

	var emptyView bundle.ClientView
	if got := cloneClientView(&emptyView); !reflect.DeepEqual(&emptyView, got) {
		t.Fatalf("empty ClientView clone mismatch: got %+v, want %+v", got, &emptyView)
	}
	var emptyCreds bundle.DeviceCreds
	if got := cloneDeviceCreds(&emptyCreds); !reflect.DeepEqual(&emptyCreds, got) {
		t.Fatalf("empty DeviceCreds clone mismatch: got %+v, want %+v", got, &emptyCreds)
	}

	var origView bundle.ClientView
	populateForDeepCopyTest(t, reflect.ValueOf(&origView).Elem(), "ClientView", 0)
	shallowView := origView
	if got := findSharedRefs(t, "ClientView", reflect.ValueOf(&origView), reflect.ValueOf(&shallowView), true); len(got) == 0 {
		t.Fatal("reflection checker failed to detect shallow copy of ClientView")
	}
	clonedView := cloneClientView(&origView)
	if !reflect.DeepEqual(&origView, clonedView) {
		t.Fatalf("cloneClientView altered value:\ngot:  %+v\nwant: %+v", clonedView, &origView)
	}
	if shared := findSharedRefs(t, "ClientView", reflect.ValueOf(&origView), reflect.ValueOf(clonedView), true); len(shared) > 0 {
		t.Fatalf("cloneClientView left shared references:\n%v", shared)
	}

	var origCreds bundle.DeviceCreds
	populateForDeepCopyTest(t, reflect.ValueOf(&origCreds).Elem(), "DeviceCreds", 0)
	shallowCreds := origCreds
	if got := findSharedRefs(t, "DeviceCreds", reflect.ValueOf(&origCreds), reflect.ValueOf(&shallowCreds), true); len(got) == 0 {
		t.Fatal("reflection checker failed to detect shallow copy of DeviceCreds")
	}
	clonedCreds := cloneDeviceCreds(&origCreds)
	if !reflect.DeepEqual(&origCreds, clonedCreds) {
		t.Fatalf("cloneDeviceCreds altered value:\ngot:  %+v\nwant: %+v", clonedCreds, &origCreds)
	}
	if shared := findSharedRefs(t, "DeviceCreds", reflect.ValueOf(&origCreds), reflect.ValueOf(clonedCreds), true); len(shared) > 0 {
		t.Fatalf("cloneDeviceCreds left shared references:\n%v", shared)
	}
}

func TestCachedBundleCompilerSingleFlightDeepCopy(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	now := fx.clk.Now()
	fx.builder.ingest(t, fx.store, oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, now+2000, map[uint64]any{
		oplog.ProfileProtocol: "awg",
	})
	fx.builder.ingest(t, fx.store, oplog.EntityNode, fx.tn.nodeID[:], oplog.ActionPut, now+2001, map[uint64]any{
		oplog.NodeRoles:   []string{"entry", "exit"},
		oplog.NodeOverlay: netip.MustParseAddr("10.99.0.1").AsSlice(),
		oplog.NodeTags:    []string{"eu", "fast"},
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
	if _, err := fx.srv.AllocateLeasesOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	nowMs := fx.clk.Now()
	compiler := &DefaultCompiler{
		Rand: realRand{},
		ProbeSink: &bundle.ProbeSink{
			Address: netip.MustParseAddr("10.99.0.1").AsSlice(),
			Port:    8080,
			Paths:   []string{"/generate_204", "/ping"},
		},
	}
	entry, err := compiler.bundleCompiler(snap.compiledState, fx.tn.secrets, nowMs, nowMs/1000)
	if err != nil {
		t.Fatal(err)
	}

	// Gate newBC so the leader and all followers coalesce on one compile flight.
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

	const callers = 8
	views := make([]*bundle.ClientView, callers)
	credsList := make([]*bundle.DeviceCreds, callers)
	errCh := make(chan error, callers)
	var wg gosync.WaitGroup
	dev := fx.devices[0]
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			v, dc, compileErr := entry.compile(dev)
			if compileErr != nil {
				errCh <- compileErr
				return
			}
			views[idx] = v
			credsList[idx] = dc
		}(i)
	}
	<-started
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errCh)
	for compileErr := range errCh {
		t.Fatalf("compile error: %v", compileErr)
	}
	if got := builds.Load(); got != 1 {
		t.Fatalf("expected single-flight to invoke newBC once, got %d", got)
	}

	// Capture an independent baseline before any caller mutates its copies.
	baseView := cloneClientView(views[0])
	baseCreds := cloneDeviceCreds(credsList[0])
	if len(baseView.Entries) == 0 || len(baseView.Nodes) == 0 || baseView.ProbeSink == nil || len(baseCreds.Creds) == 0 {
		t.Fatalf("expected populated view/creds, got entries=%d nodes=%d probeSink=%v creds=%d",
			len(baseView.Entries), len(baseView.Nodes), baseView.ProbeSink != nil, len(baseCreds.Creds))
	}

	// Verify every caller received equal values with zero shared references.
	for i := range callers {
		if !reflect.DeepEqual(baseView, views[i]) {
			t.Fatalf("caller %d ClientView differs from baseline", i)
		}
		if !reflect.DeepEqual(baseCreds, credsList[i]) {
			t.Fatalf("caller %d DeviceCreds differs from baseline", i)
		}
		for j := i + 1; j < callers; j++ {
			if shared := findSharedRefs(t, "ClientView", reflect.ValueOf(views[i]), reflect.ValueOf(views[j]), false); len(shared) > 0 {
				t.Fatalf("callers %d and %d share ClientView references:\n%v", i, j, shared)
			}
			if shared := findSharedRefs(t, "DeviceCreds", reflect.ValueOf(credsList[i]), reflect.ValueOf(credsList[j]), false); len(shared) > 0 {
				t.Fatalf("callers %d and %d share DeviceCreds references:\n%v", i, j, shared)
			}
		}
	}

	// Mutate nested slices, byte slices, maps, and ProbeSink concurrently across
	// all returned copies under -race and verify isolation.
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			b := byte((idx + 1) & 0xff)
			v := views[idx]
			dc := credsList[idx]
			v.DeviceID[0] ^= b
			v.Bucket[0] ^= b
			v.Entries[0].Ref[0] ^= b
			v.Entries[0].Address[0] ^= b
			if v.Entries[0].Transport.Params == nil {
				v.Entries[0].Transport.Params = map[string]bundle.Scalar{}
			}
			v.Entries[0].Transport.Params["caller"] = bundle.Bytes([]byte{b})
			for _, sv := range v.Entries[0].Transport.Params {
				if raw, ok := sv.Value().([]byte); ok && len(raw) > 0 {
					raw[0] ^= b
				}
			}
			v.Nodes[0].Ref[0] ^= b
			v.Nodes[0].Overlay[0] ^= b
			v.Nodes[0].Tags[0] = fmt.Sprintf("tag-%d", idx)
			v.ProbeSink.Port = uint16(9000 + idx) //nolint:gosec // idx < callers
			v.ProbeSink.Address[0] ^= b
			v.ProbeSink.Paths[0] = fmt.Sprintf("/mut-%d", idx)
			dc.DeviceID[0] ^= b
			dc.Creds[0].Target[0] ^= b
			dc.Creds[0].Secret[0] ^= b
			dc.Creds[0].Addr4[0] ^= b
			dc.Creds[0].Addr6[0] ^= b
		}(i)
	}
	wg.Wait()

	for i := range callers {
		b := byte((i + 1) & 0xff)
		if views[i].ProbeSink.Port != uint16(9000+i) { //nolint:gosec // i < callers
			t.Fatalf("caller %d ProbeSink.Port clobbered: got %d, want %d", i, views[i].ProbeSink.Port, 9000+i)
		}
		if views[i].Entries[0].Address[0] != baseView.Entries[0].Address[0]^b {
			t.Fatalf("caller %d Entries[0].Address[0] clobbered", i)
		}
		if credsList[i].Creds[0].Secret[0] != baseCreds.Creds[0].Secret[0]^b {
			t.Fatalf("caller %d Creds[0].Secret[0] clobbered", i)
		}
	}

	// Subsequent compile must still return unmutated baseline values.
	freshView, freshCreds, err := entry.compile(dev)
	if err != nil {
		t.Fatalf("fresh compile error: %v", err)
	}
	if !reflect.DeepEqual(baseView, freshView) {
		t.Fatal("cached compiler state was mutated by caller edits to ClientView")
	}
	if !reflect.DeepEqual(baseCreds, freshCreds) {
		t.Fatal("cached compiler state was mutated by caller edits to DeviceCreds")
	}
}

func TestNodeSlotsCacheBoundedPerNodeAWG(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	now := fx.clk.Now()
	fx.builder.ingest(t, fx.store, oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, now+2000, map[uint64]any{
		oplog.ProfileProtocol: "awg",
	})
	fx.builder.ingest(t, fx.store, oplog.EntityNode, fx.tn.nodeID[:], oplog.ActionPut, now+2001, map[uint64]any{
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
	if _, err := fx.srv.AllocateLeasesOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	compiler := &DefaultCompiler{Rand: realRand{}}
	baseMs := fx.clk.Now()
	baseSec := baseMs / 1000

	for i := range int64(25) {
		sec := baseSec + i
		if _, err := compiler.compiledNodeSlots(snap.compiledState, fx.tn.secrets, sec*1000, fx.tn.nodeID[:], sec); err != nil {
			t.Fatalf("compiledNodeSlots(sec+%d): %v", i, err)
		}
	}

	compiler.nodeSlotsMu.Lock()
	cacheLen := len(compiler.nodeSlotsCache.slots)
	cachedSec := compiler.nodeSlotsCache.slots[string(fx.tn.nodeID[:])].awgNowSec
	compiler.nodeSlotsMu.Unlock()
	if cacheLen != 1 {
		t.Fatalf("nodeSlotsCache.slots grew to %d entries for 1 AWG node across 25 seconds, want 1", cacheLen)
	}
	if cachedSec != baseSec+24 {
		t.Fatalf("cached awgNowSec = %d, want %d", cachedSec, baseSec+24)
	}

	// An older timestamp must not evict a newer cached entry.
	if _, err := compiler.compiledNodeSlots(snap.compiledState, fx.tn.secrets, baseSec*1000, fx.tn.nodeID[:], baseSec); err != nil {
		t.Fatalf("compiledNodeSlots(stale): %v", err)
	}
	compiler.nodeSlotsMu.Lock()
	cachedSecAfter := compiler.nodeSlotsCache.slots[string(fx.tn.nodeID[:])].awgNowSec
	cacheLenAfter := len(compiler.nodeSlotsCache.slots)
	compiler.nodeSlotsMu.Unlock()
	if cacheLenAfter != 1 || cachedSecAfter != baseSec+24 {
		t.Fatalf("stale call mutated cache: len=%d sec=%d, want len=1 sec=%d", cacheLenAfter, cachedSecAfter, baseSec+24)
	}
}
