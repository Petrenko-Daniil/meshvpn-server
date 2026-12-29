package main

import (
	"context"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/extsub/authfetch"
)

type countingStateStore struct {
	sync.Store
	cloneCalls    atomic.Int64
	snapshotCalls atomic.Int64
}

func (s *countingStateStore) OplogState(now hlc.Timestamp) (*oplog.State, error) {
	s.cloneCalls.Add(1)
	return s.Store.OplogState(now)
}

func (s *countingStateStore) OplogStateSnapshot(now hlc.Timestamp) (*oplog.State, error) {
	s.snapshotCalls.Add(1)
	return s.Store.OplogStateSnapshot(now)
}

type noopExtsubSecrets struct{}

func (noopExtsubSecrets) ExtsubSecret(uint64) ([]byte, error) { return make([]byte, 32), nil }

func TestRunExtsubFetchLoopUsesSnapshotAndDebouncesNotify(t *testing.T) {
	cs := &countingStateStore{Store: sync.NewMemStore()}
	fetcher, err := authfetch.New(authfetch.Config{
		Self:      make([]byte, 32),
		NetworkID: make([]byte, 32),
		Clock:     wallTimeClock{},
		Rand:      rand.Reader,
		Store:     authfetch.NewMemStore(wallTimeClock{}),
		Secrets:   noopExtsubSecrets{},
		Parser:    authfetch.CoreParser{},
	})
	if err != nil {
		t.Fatal(err)
	}

	notify := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)
		runExtsubFetchLoop(ctx, fetcher, nil, cs, realClock{}, make([]byte, 32), notify, time.Hour)
	}()

	// Wait for the initial tick.
	deadline := time.Now().Add(2 * time.Second)
	for cs.cloneCalls.Load()+cs.snapshotCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// Fire a burst of 20 notifications spaced 2ms apart; debounce must coalesce
	// them into far fewer ticks than 20, and OplogState must never be called.
	for range 20 {
		select {
		case notify <- struct{}{}:
		default:
		}
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(250 * time.Millisecond)
	cancel()
	<-done

	if clones := cs.cloneCalls.Load(); clones != 0 {
		t.Fatalf("runExtsubFetchLoop called full-clone OplogState %d times, want 0 (use OplogStateSnapshot)", clones)
	}
	if snaps := cs.snapshotCalls.Load(); snaps < 2 || snaps > 5 {
		t.Fatalf("runExtsubFetchLoop OplogStateSnapshot calls = %d for initial + 20 burst notifies, want in [2, 5]", snaps)
	}
}
