package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"sync"
	"time"
)

// DefaultInterval is the reporting interval of SeatUsage (spec/extsub §4.5).
const DefaultInterval = 15 * time.Minute

// stateKey is the key of the collector state in the local store.
const stateKey = "usage/state"

// Source reports the cumulative engine counters of every seat outbound by tag.
// A tag that is absent has no traffic yet.
type Source interface {
	SeatCounters() map[string]Counters
}

// Store is the local record store of the node state directory (for example
// authfetch.FileStore: atomic writes, mode 0600). Keys are the StateRecord
// keys.
type Store interface {
	Get(key string) ([]byte, time.Time, bool)
	Put(key string, value []byte) error
}

// Publisher sends one StateRecord to the authorities. No such channel exists
// yet (State Gossip is not implemented); a nil Publisher keeps the records in
// the local store only.
type Publisher interface {
	Publish(ctx context.Context, key string, value []byte) error
}

// Config configures a Collector.
type Config struct {
	Store       Store
	Source      Source
	PeriodStart PeriodStart
	// Publisher is optional; nil keeps records local.
	Publisher Publisher
	Logger    *slog.Logger
}

// Collector turns the engine counters into per-period SeatUsage records,
// persists them in the local store, and publishes them when a Publisher is
// configured. Tick runs every DefaultInterval (Run) and on shutdown
// (Shutdown). All methods are safe for concurrent use.
type Collector struct {
	cfg Config
	log *slog.Logger

	mu      sync.Mutex
	acc     *Accumulator
	held    map[string]Seat
	pending []pendingRecord
}

// pendingRecord is a record of a closed period that is not published yet.
type pendingRecord struct {
	Key   string `json:"key"`
	Value []byte `json:"value"`
}

// persistedState is the collector state in the local store.
type persistedState struct {
	Version int             `json:"version"`
	Seats   []accState      `json:"seats"`
	Pending []pendingRecord `json:"pending"`
}

// Open loads the collector state from cfg.Store (an empty store starts with
// no seats). A state that does not decode is an error: the totals in it
// cannot be rebuilt, so the operator must decide.
func Open(cfg Config) (*Collector, error) {
	if cfg.Store == nil || cfg.Source == nil || cfg.PeriodStart == nil {
		return nil, errors.New("usage: Store, Source and PeriodStart are required")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c := &Collector{cfg: cfg, log: log, acc: NewAccumulator(), held: map[string]Seat{}}
	var raw []byte
	if checked, ok := cfg.Store.(interface {
		ReadRecord(string) ([]byte, time.Time, error)
	}); ok {
		var err error
		raw, _, err = checked.ReadRecord(stateKey)
		if errors.Is(err, fs.ErrNotExist) {
			return c, nil
		}
		if err != nil {
			return nil, fmt.Errorf("usage: read state: %w", err)
		}
	} else {
		var found bool
		raw, _, found = cfg.Store.Get(stateKey)
		if !found {
			return c, nil
		}
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("usage: decode state: %w", err)
	}
	if st.Version != 1 {
		return nil, fmt.Errorf("usage: state version %d", st.Version)
	}
	c.acc.restore(st.Seats)
	c.pending = st.Pending
	return c, nil
}

// SetSeats sets the seats the node holds now. A seat that is no longer held
// is observed once more; its open period stays in the state, so a later
// holding in the same period continues it.
func (c *Collector) SetSeats(ctx context.Context, now time.Time, seats []Seat) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	want := make(map[string]Seat, len(seats))
	for _, s := range seats {
		want[s.Tag] = s
	}
	counters := c.cfg.Source.SeatCounters()
	for tag, s := range c.held {
		if _, ok := want[tag]; ok {
			continue
		}
		if err := c.observeLocked(now, s, counters[tag]); err != nil {
			c.log.Warn("usage: final observation", "tag", tag, "err", err)
		}
		if t, ok := c.acc.Current(tag); ok {
			key, value, err := Record(t)
			if err != nil {
				return err
			}
			if err := c.cfg.Store.Put(key, value); err != nil {
				return fmt.Errorf("usage: store record: %w", err)
			}
			c.queueLocked(pendingRecord{Key: key, Value: value})
		}
	}
	for tag, s := range want {
		if _, ok := c.held[tag]; !ok {
			c.acc.Register(s, counters[tag])
		}
	}
	c.held = want
	c.pruneReleased(now)
	c.publishPendingLocked(ctx)
	return c.persistLocked()
}

// Tick observes the counters of every held seat, writes the current records
// to the store, publishes them, and retries pending records of closed
// periods.
func (c *Collector) Tick(ctx context.Context, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneReleased(now)
	counters := c.cfg.Source.SeatCounters()
	for _, s := range c.held {
		if err := c.observeLocked(now, s, counters[s.Tag]); err != nil {
			c.log.Warn("usage: observe seat", "tag", s.Tag, "err", err)
		}
	}
	if err := c.persistLocked(); err != nil {
		return err
	}
	for _, s := range c.held {
		t, ok := c.acc.Current(s.Tag)
		if !ok {
			continue
		}
		key, value, err := Record(t)
		if err != nil {
			return err
		}
		if err := c.cfg.Store.Put(key, value); err != nil {
			return fmt.Errorf("usage: store record: %w", err)
		}
		// The current value supersedes a pending value of the same key.
		c.dropPendingLocked(key)
		c.publishLocked(ctx, pendingRecord{Key: key, Value: value})
	}
	c.publishPendingLocked(ctx)
	return c.persistLocked()
}

// Shutdown writes a final tick. Open periods stay open: the next process
// continues them.
func (c *Collector) Shutdown(ctx context.Context, now time.Time) error {
	return c.Tick(ctx, now)
}

// Run ticks every interval until ctx is done, then calls Shutdown.
func (c *Collector) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return c.Shutdown(context.WithoutCancel(ctx), time.Now())
		case now := <-t.C:
			if err := c.Tick(ctx, now); err != nil {
				c.log.Warn("usage: tick", "err", err)
			}
		}
	}
}

// observeLocked folds the counters of seat s at now into its totals. A seat
// whose period cannot be determined keeps its baseline, so the bytes are
// counted at the next observation.
func (c *Collector) observeLocked(now time.Time, s Seat, cur Counters) error {
	period, err := c.cfg.PeriodStart(s.Resource, now)
	if err != nil {
		return err
	}
	closed, err := c.acc.Observe(s, period, cur)
	if err != nil {
		return err
	}
	return c.closeLocked(closed)
}

// closeLocked stores the records of closed periods and queues them for
// publication.
func (c *Collector) closeLocked(closed []Totals) error {
	for _, t := range closed {
		key, value, err := Record(t)
		if err != nil {
			return err
		}
		if err := c.cfg.Store.Put(key, value); err != nil {
			return fmt.Errorf("usage: store closed record: %w", err)
		}
		c.queueLocked(pendingRecord{Key: key, Value: value})
	}
	return nil
}

// Released seats already have a durable record. Keep the accumulator
// until the period advances so a re-held seat continues the same total.
func (c *Collector) pruneReleased(now time.Time) {
	for tag, s := range c.acc.seats {
		if _, held := c.held[tag]; held {
			continue
		}
		if p, err := c.cfg.PeriodStart(s.Resource, now); err == nil && p > s.Period {
			delete(c.acc.seats, tag)
		}
	}
}

// queueLocked adds r to the pending records, replacing one with the same key.
func (c *Collector) queueLocked(r pendingRecord) {
	if c.cfg.Publisher == nil {
		return
	} // the local record is already durable
	c.dropPendingLocked(r.Key)
	c.pending = append(c.pending, r)
}

func (c *Collector) dropPendingLocked(key string) {
	left := c.pending[:0]
	for _, p := range c.pending {
		if p.Key != key {
			left = append(left, p)
		}
	}
	clear(c.pending[len(left):])
	c.pending = left
}

// publishLocked publishes a current record; a failure is logged and the
// record is sent again at the next tick (records are last-writer-wins).
func (c *Collector) publishLocked(ctx context.Context, r pendingRecord) {
	if c.cfg.Publisher == nil {
		return
	}
	if err := c.cfg.Publisher.Publish(ctx, r.Key, r.Value); err != nil {
		c.log.Warn("usage: publish", "key", r.Key, "err", err)
	}
}

// publishPendingLocked publishes the records of closed periods; those that
// fail stay pending.
func (c *Collector) publishPendingLocked(ctx context.Context) {
	if c.cfg.Publisher == nil {
		return
	}
	var left []pendingRecord
	for _, r := range c.pending {
		if err := c.cfg.Publisher.Publish(ctx, r.Key, r.Value); err != nil {
			c.log.Warn("usage: publish closed record", "key", r.Key, "err", err)
			left = append(left, r)
		}
	}
	c.pending = left
}

func (c *Collector) persistLocked() error {
	st := persistedState{Version: 1, Pending: c.pending}
	for _, s := range c.acc.open() {
		st.Seats = append(st.Seats, *s)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return c.cfg.Store.Put(stateKey, raw)
}
