// Package usage turns the cumulative per-seat byte counters of the gateway
// engine into per-period SeatUsage records (spec/extsub §4.5,
// usage/res/<id>/<period>/<seat>).
//
// The engine counters (server/engine SeatUsage) are cumulative since the
// engine process started and survive engine rebuilds. This package keeps the
// per-period totals, so that a period rollover or a process restart neither
// double counts nor drops more than one reporting interval.
package usage

import (
	"errors"
	"fmt"
	"time"

	"meshvpn.local/core/extsub"
)

// Counters are cumulative byte counters of one seat outbound as the engine
// reports them: Up is client → provider, Down is provider → client.
type Counters struct {
	Up, Down uint64
}

// Seat identifies one held gateway seat.
type Seat struct {
	// Tag is the seat outbound tag, the key of the engine counters.
	Tag string `json:"tag"`
	// Resource is the 16-byte resource_id.
	Resource []byte `json:"resource"`
	// Idx is the seat_idx.
	Idx uint16 `json:"idx"`
}

// Totals are the bytes of one seat in one period.
type Totals struct {
	Seat
	Period   uint64
	Up, Down uint64
}

// accState is the per-seat state of the accumulator. Period, Up and Down are
// persisted; last is the engine value observed at the previous tick of this
// process and starts at zero, because the engine counters of a new process
// start at zero.
type accState struct {
	Seat
	Period   uint64 `json:"period"`
	Up       uint64 `json:"up"`
	Down     uint64 `json:"down"`
	last     Counters
	observed bool
}

// Accumulator keeps the per-period totals of every held seat. It is a pure
// data structure: time enters only as the period start passed to Observe.
// It is not safe for concurrent use.
type Accumulator struct {
	seats map[string]*accState
}

// NewAccumulator returns an empty accumulator.
func NewAccumulator() *Accumulator {
	return &Accumulator{seats: map[string]*accState{}}
}

// restore loads the persisted totals of seats. The engine counters of the
// new process start at zero, so the restored seats have no baseline.
func (a *Accumulator) restore(states []accState) {
	for i := range states {
		s := states[i]
		s.last = Counters{}
		a.seats[s.Tag] = &s
	}
}

// Observe folds the engine counters cum of seat s into its totals for period
// (the period start that covers now). It returns the totals of the previous
// period when period differs from the stored one: the bytes since the last
// observation are attributed to the previous period, the new period starts
// at zero. A counter that goes backwards is taken as a restart of the
// counter (the delta is the new value).
func (a *Accumulator) Observe(s Seat, period uint64, cum Counters) (closed []Totals, err error) {
	if period == 0 {
		return nil, errors.New("usage: period start is zero")
	}
	st := a.seats[s.Tag]
	if st == nil {
		// First sight: the engine counter is the baseline, the bytes before
		// it belong to an earlier holding and are not counted again.
		a.seats[s.Tag] = &accState{Seat: s, last: cum}
		st = a.seats[s.Tag]
	}
	dUp, dDown := delta(cum.Up, st.last.Up), delta(cum.Down, st.last.Down)
	st.last = cum
	st.observed = true
	st.Up += dUp
	st.Down += dDown
	if st.Period != 0 && st.Period != period {
		// The bytes since the previous observation are attributed to the
		// period that was open at that observation; the new period starts at
		// zero. Nothing is counted twice and nothing is dropped.
		closed = append(closed, st.totals())
		st.Period = period
		st.Up, st.Down = 0, 0
		return closed, nil
	}
	st.Period = period
	return closed, nil
}

// Register sets the baseline of seat s to cur when the seat is (again) held.
// Bytes the engine counted before cur belong to an earlier holding and are
// not counted. A seat restored from the state file has not been observed in
// this process yet: its baseline stays zero, because the engine counters of
// this process start at zero.
func (a *Accumulator) Register(s Seat, cur Counters) {
	st := a.seats[s.Tag]
	switch {
	case st == nil:
		a.seats[s.Tag] = &accState{Seat: s, last: cur}
	case st.observed:
		st.last = cur
	}
}

// Current returns the totals of seat s in its open period, if any.
func (a *Accumulator) Current(tag string) (Totals, bool) {
	st := a.seats[tag]
	if st == nil || st.Period == 0 {
		return Totals{}, false
	}
	return st.totals(), true
}

// open returns the state of every seat.
func (a *Accumulator) open() []*accState {
	out := make([]*accState, 0, len(a.seats))
	for _, st := range a.seats {
		out = append(out, st)
	}
	return out
}

func (s *accState) totals() Totals {
	return Totals{Seat: s.Seat, Period: s.Period, Up: s.Up, Down: s.Down}
}

func delta(cur, last uint64) uint64 {
	if cur < last {
		return cur
	}
	return cur - last
}

// Record encodes the totals t as the SeatUsage value of its StateRecord
// (spec/extsub §4.5). Probe bytes, per-consumer usage and last activity are
// not tracked yet and are omitted.
func Record(t Totals) (key string, value []byte, err error) {
	if len(t.Resource) != 16 {
		return "", nil, fmt.Errorf("usage: resource_id is %d bytes", len(t.Resource))
	}
	if t.Up > extsub.MaxInt || t.Down > extsub.MaxInt {
		return "", nil, errors.New("usage: byte total above 2^63-1")
	}
	v, err := extsub.Encode(&extsub.SeatUsage{Version: 1, Up: t.Up, Down: t.Down})
	if err != nil {
		return "", nil, err
	}
	return extsub.UsageKey(t.Resource, t.Period, t.Idx), v, nil
}

// PeriodStart maps a resource and an instant to the start of the period that
// covers it (the decimal Unix second of the period start).
type PeriodStart func(resource []byte, now time.Time) (uint64, error)
