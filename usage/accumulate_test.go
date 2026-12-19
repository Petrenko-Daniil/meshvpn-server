package usage

import "testing"

func TestObserveAccumulatesDeltas(t *testing.T) {
	t.Parallel()
	a := NewAccumulator()
	s := seatA()
	a.Register(s, Counters{})
	for _, c := range []Counters{{10, 20}, {10, 20}, {25, 50}} {
		closed, err := a.Observe(s, periodA, c)
		if err != nil || len(closed) != 0 {
			t.Fatalf("observe %+v: closed=%v err=%v", c, closed, err)
		}
	}
	cur, ok := a.Current(s.Tag)
	if !ok || cur.Up != 25 || cur.Down != 50 || cur.Period != periodA {
		t.Fatalf("current %+v ok=%v", cur, ok)
	}
}

func TestObserveRejectsZeroPeriod(t *testing.T) {
	t.Parallel()
	if _, err := NewAccumulator().Observe(seatA(), 0, Counters{}); err == nil {
		t.Fatal("zero period accepted")
	}
}

func TestObserveRolloverClosesOldPeriod(t *testing.T) {
	t.Parallel()
	a := NewAccumulator()
	s := seatA()
	a.Register(s, Counters{})
	if _, err := a.Observe(s, periodA, Counters{5, 5}); err != nil {
		t.Fatal(err)
	}
	closed, err := a.Observe(s, periodB, Counters{9, 8})
	if err != nil {
		t.Fatal(err)
	}
	if len(closed) != 1 || closed[0].Period != periodA || closed[0].Up != 9 || closed[0].Down != 8 {
		t.Fatalf("closed %+v", closed)
	}
	cur, _ := a.Current(s.Tag)
	if cur.Period != periodB || cur.Up != 0 || cur.Down != 0 {
		t.Fatalf("new period %+v", cur)
	}
}
