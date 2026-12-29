package usage

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/extsub"
	"meshvpn.local/server/extsub/authfetch"
)

var testRes = bytes.Repeat([]byte{0xab}, 16)

const (
	periodA uint64 = 1797724800 // 2026-12-18T00:00:00Z
	periodB uint64 = 1800316800 // 2027-01-17T00:00:00Z
)

// fakeSource is an engine stand-in whose counters the test sets.
type fakeSource struct {
	mu sync.Mutex
	c  map[string]Counters
}

func (f *fakeSource) SeatCounters() map[string]Counters {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]Counters, len(f.c))
	for k, v := range f.c {
		out[k] = v
	}
	return out
}

func (f *fakeSource) set(tag string, up, down uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.c == nil {
		f.c = map[string]Counters{}
	}
	f.c[tag] = Counters{Up: up, Down: down}
}

// memStore is an in-memory Store.
type memStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memStore) Get(key string) ([]byte, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	return v, time.Time{}, ok
}

func (s *memStore) Put(key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[key] = append([]byte(nil), value...)
	return nil
}

// recorder is a Publisher that keeps what it was given.
type recorder struct {
	mu   sync.Mutex
	fail bool
	got  []string
	vals map[string][]byte
}

func (r *recorder) Publish(_ context.Context, key string, value []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("no channel")
	}
	r.got = append(r.got, key)
	if r.vals == nil {
		r.vals = map[string][]byte{}
	}
	r.vals[key] = value
	return nil
}

// periodOf maps instants before 2027-01-17 to periodA and later ones to periodB.
func periodOf(_ []byte, now time.Time) (uint64, error) {
	if now.Unix() < int64(periodB) {
		return periodA, nil
	}
	return periodB, nil
}

func seatA() Seat { return Seat{Tag: "ext-aa", Resource: testRes, Idx: 2} }

func at(sec int64) time.Time { return time.Unix(sec, 0) }

func decodeUsage(t *testing.T, v []byte) extsub.SeatUsage {
	t.Helper()
	var u extsub.SeatUsage
	if err := extsub.Decode(v, &u); err != nil {
		t.Fatalf("decode SeatUsage: %v", err)
	}
	return u
}

func openWith(t *testing.T, st Store, src Source, pub Publisher) *Collector {
	t.Helper()
	c, err := Open(Config{Store: st, Source: src, PeriodStart: periodOf, Publisher: pub})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTickCountsMonotonicWithinPeriod(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	rec := &recorder{}
	c := openWith(t, st, src, rec)
	if err := c.SetSeats(context.Background(), at(int64(periodA)+10), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	steps := []struct{ up, down, wantUp, wantDown uint64 }{
		{100, 1000, 100, 1000},
		{100, 1000, 100, 1000}, // no traffic in between: nothing added
		{350, 1500, 350, 1500},
	}
	for i, s := range steps {
		src.set("ext-aa", s.up, s.down)
		if err := c.Tick(context.Background(), at(int64(periodA)+int64(i+1)*900)); err != nil {
			t.Fatal(err)
		}
		key := extsub.UsageKey(testRes, periodA, 2)
		u := decodeUsage(t, st.m[key])
		if u.Up != s.wantUp || u.Down != s.wantDown {
			t.Fatalf("step %d: up/down %d/%d, want %d/%d", i, u.Up, u.Down, s.wantUp, s.wantDown)
		}
	}
	if len(rec.got) != 3 {
		t.Fatalf("published %d records, want one per tick", len(rec.got))
	}
}

func TestRolloverClosesPreviousPeriodWithoutDoubleCounting(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	rec := &recorder{}
	c := openWith(t, st, src, rec)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 100, 200)
	if err := c.Tick(context.Background(), at(int64(periodA)+900)); err != nil {
		t.Fatal(err)
	}
	// Traffic 100/200 -> 150/260 straddles the rollover: the whole interval
	// goes to the closing period, the new period starts at zero.
	src.set("ext-aa", 150, 260)
	if err := c.Tick(context.Background(), at(int64(periodB)+5)); err != nil {
		t.Fatal(err)
	}
	closed := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if closed.Up != 150 || closed.Down != 260 {
		t.Fatalf("closed period %d/%d, want 150/260", closed.Up, closed.Down)
	}
	if u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodB, 2)]); u.Up != 0 || u.Down != 0 {
		t.Fatalf("new period starts at %d/%d", u.Up, u.Down)
	}
	src.set("ext-aa", 170, 300)
	if err := c.Tick(context.Background(), at(int64(periodB)+1800)); err != nil {
		t.Fatal(err)
	}
	if u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodB, 2)]); u.Up != 20 || u.Down != 40 {
		t.Fatalf("new period %d/%d, want 20/40", u.Up, u.Down)
	}
	if u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)]); u.Up != 150 {
		t.Fatalf("closed period changed to %d", u.Up)
	}
}

func TestRestartContinuesPeriodWithoutLoss(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	c := openWith(t, st, src, nil)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 1000, 5000)
	if err := c.Shutdown(context.Background(), at(int64(periodA)+900)); err != nil {
		t.Fatal(err)
	}
	// New process: the engine counters start at zero. The collector must add
	// the new traffic to the persisted totals, not to the old counter values.
	src2 := &fakeSource{}
	c2 := openWith(t, st, src2, nil)
	if err := c2.SetSeats(context.Background(), at(int64(periodA)+1000), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src2.set("ext-aa", 30, 70)
	if err := c2.Tick(context.Background(), at(int64(periodA)+1800)); err != nil {
		t.Fatal(err)
	}
	u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if u.Up != 1030 || u.Down != 5070 {
		t.Fatalf("after restart %d/%d, want 1030/5070", u.Up, u.Down)
	}
	// A second restart without traffic changes nothing.
	c3 := openWith(t, st, &fakeSource{}, nil)
	if err := c3.SetSeats(context.Background(), at(int64(periodA)+1100), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	if err := c3.Tick(context.Background(), at(int64(periodA)+2000)); err != nil {
		t.Fatal(err)
	}
	u = decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if u.Up != 1030 || u.Down != 5070 {
		t.Fatalf("idle restart changed totals to %d/%d", u.Up, u.Down)
	}
}

func TestEngineRebuildKeepsBaseline(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	c := openWith(t, st, src, nil)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 500, 500)
	if err := c.Tick(context.Background(), at(int64(periodA)+900)); err != nil {
		t.Fatal(err)
	}
	// The engine rebuild keeps the counters (the Adapter owns them): the
	// same cumulative values must not be counted again.
	if err := c.Tick(context.Background(), at(int64(periodA)+1800)); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 600, 700)
	if err := c.Tick(context.Background(), at(int64(periodA)+2700)); err != nil {
		t.Fatal(err)
	}
	u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if u.Up != 600 || u.Down != 700 {
		t.Fatalf("rebuild changed totals to %d/%d", u.Up, u.Down)
	}
}

func TestCounterGoingBackwardsIsARestart(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	c := openWith(t, st, src, nil)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 900, 900)
	_ = c.Tick(context.Background(), at(int64(periodA)+900))
	src.set("ext-aa", 40, 10)
	if err := c.Tick(context.Background(), at(int64(periodA)+1800)); err != nil {
		t.Fatal(err)
	}
	u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if u.Up != 940 || u.Down != 910 {
		t.Fatalf("after counter reset %d/%d, want 940/910", u.Up, u.Down)
	}
}

func TestSeatRemovalClosesPeriod(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	rec := &recorder{}
	c := openWith(t, st, src, rec)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 70, 80)
	if err := c.SetSeats(context.Background(), at(int64(periodA)+60), nil); err != nil {
		t.Fatal(err)
	}
	u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if u.Up != 70 || u.Down != 80 {
		t.Fatalf("removed seat closed at %d/%d", u.Up, u.Down)
	}
	if len(rec.got) != 1 {
		t.Fatalf("closed record published %d times", len(rec.got))
	}
}

func TestPublishFailureIsRetried(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	rec := &recorder{fail: true}
	c := openWith(t, st, src, rec)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 10, 10)
	if err := c.SetSeats(context.Background(), at(int64(periodA)+60), nil); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	rec.fail = false
	rec.mu.Unlock()
	if err := c.Tick(context.Background(), at(int64(periodA)+120)); err != nil {
		t.Fatal(err)
	}
	if len(rec.got) != 1 || rec.got[0] != extsub.UsageKey(testRes, periodA, 2) {
		t.Fatalf("pending closed record not retried: %v", rec.got)
	}
}

func TestStatePersistsAcrossOpenOnFileStore(t *testing.T) {
	t.Parallel()
	fs, err := authfetch.OpenFileStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	src := &fakeSource{}
	c := openWith(t, fs, src, nil)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 5, 6)
	if err := c.Shutdown(context.Background(), at(int64(periodA)+900)); err != nil {
		t.Fatal(err)
	}
	c2 := openWith(t, fs, &fakeSource{}, nil)
	if err := c2.SetSeats(context.Background(), at(int64(periodA)+1000), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	raw, _, ok := fs.Get(extsub.UsageKey(testRes, periodA, 2))
	if !ok {
		t.Fatal("record missing from file store")
	}
	if u := decodeUsage(t, raw); u.Up != 5 || u.Down != 6 {
		t.Fatalf("file store record %d/%d", u.Up, u.Down)
	}
}

func TestCorruptStateIsAnError(t *testing.T) {
	t.Parallel()
	st := &memStore{m: map[string][]byte{stateKey: []byte("{")}}
	if _, err := Open(Config{Store: st, Source: &fakeSource{}, PeriodStart: periodOf}); err == nil {
		t.Fatal("corrupt state opened")
	}
}

func TestUnknownPeriodKeepsBaseline(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	fail := false
	c, err := Open(Config{Store: st, Source: src, PeriodStart: func(r []byte, now time.Time) (uint64, error) {
		if fail {
			return 0, errors.New("no period")
		}
		return periodOf(r, now)
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 100, 100)
	fail = true
	if err := c.Tick(context.Background(), at(int64(periodA)+900)); err != nil {
		t.Fatal(err)
	}
	fail = false
	if err := c.Tick(context.Background(), at(int64(periodA)+1800)); err != nil {
		t.Fatal(err)
	}
	u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if u.Up != 100 || u.Down != 100 {
		t.Fatalf("bytes lost while period unknown: %d/%d", u.Up, u.Down)
	}
}

func TestRunShutdownFlushes(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	c := openWith(t, st, src, nil)
	if err := c.SetSeats(context.Background(), at(time.Now().Unix()), []Seat{{Tag: "ext-aa", Resource: testRes, Idx: 2}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, time.Hour) }()
	src.set("ext-aa", 77, 88)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	key := extsub.UsageKey(testRes, periodOf0(t), 2)
	if u := decodeUsage(t, st.m[key]); u.Up != 77 || u.Down != 88 {
		t.Fatalf("shutdown flush %d/%d", u.Up, u.Down)
	}
}

func periodOf0(t *testing.T) uint64 {
	t.Helper()
	p, err := periodOf(nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConcurrentTicksAndSeatChanges(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	c := openWith(t, st, src, &recorder{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 20 {
				src.set("ext-aa", 7, 9)
				_ = c.Tick(context.Background(), at(int64(periodA)+int64(j)))
				_ = c.SetSeats(context.Background(), at(int64(periodA)+int64(j)), []Seat{seatA()})
			}
		}()
	}
	wg.Wait()
}

func TestRecordRejectsBadResource(t *testing.T) {
	t.Parallel()
	if _, _, err := Record(Totals{Seat: Seat{Resource: []byte{1}}, Period: periodA}); err == nil {
		t.Fatal("short resource_id accepted")
	}
}

func TestReheldSeatInSamePeriodKeepsTotals(t *testing.T) {
	t.Parallel()
	src, st := &fakeSource{}, &memStore{}
	rec := &recorder{}
	c := openWith(t, st, src, rec)
	if err := c.SetSeats(context.Background(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 100, 100)
	if err := c.SetSeats(context.Background(), at(int64(periodA)+60), nil); err != nil {
		t.Fatal(err)
	}
	// Held again in the same period: the engine counter 100/100 belongs to
	// the earlier holding and must not be counted a second time.
	if err := c.SetSeats(context.Background(), at(int64(periodA)+120), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set("ext-aa", 130, 110)
	if err := c.Tick(context.Background(), at(int64(periodA)+900)); err != nil {
		t.Fatal(err)
	}
	u := decodeUsage(t, st.m[extsub.UsageKey(testRes, periodA, 2)])
	if u.Up != 130 || u.Down != 110 {
		t.Fatalf("re-held seat totals %d/%d, want 130/110", u.Up, u.Down)
	}
}

func TestLocalUsageReleasesExpiredSeats(t *testing.T) {
	st := &memStore{}
	src := &fakeSource{}
	c := openWith(t, st, src, nil)
	if err := c.SetSeats(t.Context(), at(int64(periodA)), []Seat{seatA()}); err != nil {
		t.Fatal(err)
	}
	src.set(seatA().Tag, 42, 18)
	if err := c.SetSeats(t.Context(), at(int64(periodA)+60), nil); err != nil {
		t.Fatal(err)
	}
	if len(c.pending) != 0 || len(c.acc.seats) != 1 {
		t.Fatal("unexpected pending queue or prematurely pruned seat")
	}
	if err := c.Tick(t.Context(), at(int64(periodB))); err != nil {
		t.Fatal(err)
	}
	if len(c.acc.seats) != 0 {
		t.Fatal("expired seat retained")
	}
	k, _, err := Record(Totals{Seat: seatA(), Period: periodA})
	if err != nil {
		t.Fatal(err)
	}
	b, _, ok := st.Get(k)
	if !ok || decodeUsage(t, b).Up != 42 {
		t.Fatal("local record lost")
	}
}
