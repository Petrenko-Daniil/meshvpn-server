package authority

import (
	"crypto/rand"
	"errors"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func TestSnapshotSingleflightDeduplicatesBuilds(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	ms := loadStore(t, tn, true)

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce gosync.Once
	var oplogCalls atomic.Int32
	var digestCalls atomic.Int32

	hs := &hookedStore{
		Store: ms,
		onStateDigest: func() {
			digestCalls.Add(1)
		},
		onOplogState: func() {
			n := oplogCalls.Add(1)
			if n == 1 {
				startOnce.Do(func() { close(started) })
				<-release
			}
		},
	}

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         hs,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	snaps := make([]*authoritySnapshot, workers)
	errs := make([]error, workers)
	var wg gosync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			snaps[idx], errs[idx] = srv.snapshot(clk.Now())
		}(i)
	}

	<-started
	// Wait briefly for concurrent callers to reach the snapshot rebuild path.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) && digestCalls.Load() < workers {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if snaps[i] == nil {
			t.Fatalf("worker %d returned nil snapshot", i)
		}
		if snaps[i] != snaps[0] {
			t.Fatalf("worker %d got distinct snapshot pointer (want single shared snapshot)", i)
		}
	}
	if got := oplogCalls.Load(); got != 1 {
		t.Fatalf("OplogStateSnapshot calls = %d, want 1", got)
	}
}

func TestSnapshotSingleflightRevokeDuringBuildNotDelayed(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(t, tn, true)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	_, bTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce gosync.Once
	var digestCalls atomic.Int32
	var oplogCalls atomic.Int32

	hs := &hookedStore{
		Store: ms,
		onStateDigest: func() {
			digestCalls.Add(1)
		},
		onOplogState: func() {
			if oplogCalls.Add(1) == 1 {
				startOnce.Do(func() { close(started) })
				<-release
			}
		},
	}

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         hs,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 4
	snaps := make([]*authoritySnapshot, workers)
	errs := make([]error, workers)
	var wg gosync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			snaps[idx], errs[idx] = srv.snapshot(clk.Now())
		}(i)
	}

	<-started
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) && digestCalls.Load() < workers {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)

	// Revoke the device while the snapshot flight is in progress.
	b.ingest(t, ms, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+1000, nil)
	close(release)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if _, ok := snaps[i].matchBundleToken(bTok); ok {
			t.Fatalf("worker %d returned stale snapshot still accepting revoked device token", i)
		}
	}
}

func TestSnapshotSingleflightSecretRotationDuringBuild(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(t, tn, true)

	_, oldTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	var newSub [32]byte
	if _, err := rand.Read(newSub[:]); err != nil {
		t.Fatal(err)
	}
	rotated := tn.secrets
	rotated.SecretGen = tn.secrets.SecretGen + 1
	rotated.SubSecret = newSub
	rotated.PrevSubSecret = nil
	rotated.GGraceSec = 0
	rotated.GRotatedAtUnix = uint64(baseMs / 1000) //nolint:gosec // test unix seconds
	_, newTok, err := sync.BundleToken(newSub[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce gosync.Once
	var digestCalls atomic.Int32
	var oplogCalls atomic.Int32

	hs := &hookedStore{
		Store: ms,
		onStateDigest: func() {
			digestCalls.Add(1)
		},
		onOplogState: func() {
			if oplogCalls.Add(1) == 1 {
				startOnce.Do(func() { close(started) })
				<-release
			}
		},
	}

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         hs,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 4
	snaps := make([]*authoritySnapshot, workers)
	errs := make([]error, workers)
	var wg gosync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			snaps[idx], errs[idx] = srv.snapshot(clk.Now())
		}(i)
	}

	<-started
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) && digestCalls.Load() < workers {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)

	srv.UpdateSecrets(rotated)
	close(release)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if _, ok := snaps[i].matchBundleToken(oldTok); ok {
			t.Fatalf("worker %d returned stale snapshot accepting pre-rotation token", i)
		}
		if _, ok := snaps[i].matchBundleToken(newTok); !ok {
			t.Fatalf("worker %d snapshot does not accept post-rotation token", i)
		}
	}
}

func TestSnapshotSingleflightPropagatesStoreError(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	ms := loadStore(t, tn, true)

	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce gosync.Once
	var digestCalls atomic.Int32
	var oplogCalls atomic.Int32

	hs := &errOplogStore{
		hookedStore: hookedStore{
			Store: ms,
			onStateDigest: func() {
				digestCalls.Add(1)
			},
			onOplogState: func() {
				if oplogCalls.Add(1) == 1 {
					startOnce.Do(func() { close(started) })
					<-release
				}
			},
		},
		err: errors.New("boom"),
	}

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         hs,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 4
	errs := make([]error, workers)
	var wg gosync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = srv.snapshot(clk.Now())
		}(i)
	}

	<-started
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) && digestCalls.Load() < workers {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	for i := range workers {
		if !errors.Is(errs[i], sync.ErrUnavailable) {
			t.Fatalf("worker %d err = %v, want ErrUnavailable", i, errs[i])
		}
	}
	if got := oplogCalls.Load(); got != 1 {
		t.Fatalf("OplogStateSnapshot calls = %d, want 1", got)
	}
}

type errOplogStore struct {
	hookedStore
	err error
}

func (s *errOplogStore) OplogStateSnapshot(_ hlc.Timestamp) (*oplog.State, error) {
	if s.onOplogState != nil {
		s.onOplogState()
	}
	return nil, s.err
}
