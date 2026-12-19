package engine

import "meshvpn.local/server/usage"

// SeatCounters returns the cumulative byte counters of the gateway seats for
// the usage collector (server/usage), keyed by seat outbound tag.
func (a *Adapter) SeatCounters() map[string]usage.Counters {
	src := a.SeatUsage()
	out := make(map[string]usage.Counters, len(src))
	for tag, c := range src {
		out[tag] = usage.Counters{Up: uint64(max(c.Up, 0)), Down: uint64(max(c.Down, 0))}
	}
	return out
}
