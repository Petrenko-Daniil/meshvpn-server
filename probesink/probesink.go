// Package probesink implements the plaintext in-tunnel HTTP probe sink
// (ADR-0030 §4, spec/bundle/README.md §4.2.1).
//
// It accepts probe requests, serves deterministic responses, and maintains only
// aggregate atomic counters. It never logs or stores client IP addresses or
// request metadata.
package probesink

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"meshvpn.local/core/node"
)

const (
	// MaxBytesProbe is the maximum size allowed by GET /bytes/<n> (256 MiB, ADR-0030 §4).
	MaxBytesProbe = 256 << 20
	// MaxHoldSeconds caps GET /hold duration (2 minutes).
	MaxHoldSeconds = 120.0
	// MaxHoldRate caps GET /hold rate (10 MiB/s).
	MaxHoldRate = 10 << 20

	defaultHoldSeconds        = 30.0
	defaultHoldRate           = 1024
	maxHoldInitialBurst       = 64 * 1024
	holdTickInterval          = 50 * time.Millisecond
	chunkSize                 = 32 * 1024
	defaultReadHeaderTimeout  = 5 * time.Second
	defaultReadTimeout        = 10 * time.Second
	defaultIdleTimeout        = 60 * time.Second
	defaultWriteStepTimeout   = 10 * time.Second
	defaultMaxBytesDuration   = 120 * time.Second
	defaultMaxHeaderBytes     = 8 << 10
	defaultMaxConcurrentTotal = 256
	defaultMaxConcurrentBytes = 32
	defaultMaxConcurrentHold  = 32
	defaultMaxBytesPerSec     = 32 << 20
	defaultMaxBytesBurst      = 1 << 20
)

// byteLimiter is a simple aggregate token bucket limiting bytes/second across
// all active probe streams on a Handler without tracking client identities.
type byteLimiter struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64 // max tokens
	tokens float64
	last   time.Time
}

func newByteLimiter(rateBytesPerSec, burstBytes int64) *byteLimiter {
	if rateBytesPerSec <= 0 {
		return nil
	}
	if burstBytes < chunkSize {
		burstBytes = chunkSize
	}
	return &byteLimiter{
		rate:   float64(rateBytesPerSec),
		burst:  float64(burstBytes),
		tokens: float64(burstBytes),
		last:   time.Now(),
	}
}

func (l *byteLimiter) wait(ctx context.Context, n int) error {
	if l == nil || n <= 0 {
		return nil
	}
	need := float64(n)
	for {
		l.mu.Lock()
		now := time.Now()
		if dt := now.Sub(l.last).Seconds(); dt > 0 {
			l.tokens = min(l.burst, l.tokens+dt*l.rate)
			l.last = now
		}
		if l.tokens >= need || (need > l.burst && l.tokens >= l.burst) {
			take := min(need, l.tokens)
			l.tokens -= take
			need -= take
			l.mu.Unlock()
			if need <= 0 {
				return nil
			}
			continue
		}
		deficit := min(need, l.burst) - l.tokens
		waitDur := time.Duration(deficit / l.rate * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		l.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// StatsSnapshot holds privacy-preserving aggregate counters (no IPs or PII).
type StatsSnapshot struct {
	RequestsTotal uint64
	Generate204   uint64
	Ping          uint64
	Bytes         uint64
	Hold          uint64
	BytesServed   uint64
	Errors        uint64
}

// Handler serves the ADR-0030 probe-sink endpoints and counts requests without
// storing any client-identifying information.
type Handler struct {
	allowed          map[string]bool
	chunk            []byte
	tickEvery        time.Duration
	writeStepTimeout time.Duration
	maxBytesDuration time.Duration
	totalSem         chan struct{}
	bytesSem         chan struct{}
	holdSem          chan struct{}
	bwLimiter        *byteLimiter
	requestsTot      atomic.Uint64
	gen204           atomic.Uint64
	ping             atomic.Uint64
	bytesCnt         atomic.Uint64
	holdCnt          atomic.Uint64
	bytesServed      atomic.Uint64
	errCnt           atomic.Uint64
}

// NewHandler creates a probe-sink Handler allowing the given path templates
// (empty means node.DefaultProbePaths()).
func NewHandler(paths []string) *Handler {
	if len(paths) == 0 {
		paths = node.DefaultProbePaths()
	}
	allowed := make(map[string]bool, len(paths))
	for _, p := range paths {
		allowed[p] = true
	}
	return &Handler{
		allowed:          allowed,
		chunk:            bytes.Repeat([]byte("M"), chunkSize),
		tickEvery:        holdTickInterval,
		writeStepTimeout: defaultWriteStepTimeout,
		maxBytesDuration: defaultMaxBytesDuration,
		totalSem:         make(chan struct{}, defaultMaxConcurrentTotal),
		bytesSem:         make(chan struct{}, defaultMaxConcurrentBytes),
		holdSem:          make(chan struct{}, defaultMaxConcurrentHold),
		bwLimiter:        newByteLimiter(defaultMaxBytesPerSec, defaultMaxBytesBurst),
	}
}

// Stats returns a snapshot of the aggregate probe counters.
func (h *Handler) Stats() StatsSnapshot {
	return StatsSnapshot{
		RequestsTotal: h.requestsTot.Load(),
		Generate204:   h.gen204.Load(),
		Ping:          h.ping.Load(),
		Bytes:         h.bytesCnt.Load(),
		Hold:          h.holdCnt.Load(),
		BytesServed:   h.bytesServed.Load(),
		Errors:        h.errCnt.Load(),
	}
}

func (h *Handler) tryAcquire(sem chan struct{}) bool {
	if sem == nil {
		return true
	}
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (h *Handler) release(sem chan struct{}) {
	if sem == nil {
		return
	}
	<-sem
}

func (h *Handler) busy(w http.ResponseWriter) {
	h.errCnt.Add(1)
	w.Header().Set("Retry-After", "1")
	http.Error(w, "probe sink busy", http.StatusServiceUnavailable)
}

func (h *Handler) stepTimeout() time.Duration {
	if h.writeStepTimeout > 0 {
		return h.writeStepTimeout
	}
	return defaultWriteStepTimeout
}

func (h *Handler) bytesMaxDuration() time.Duration {
	if h.maxBytesDuration > 0 {
		return h.maxBytesDuration
	}
	return defaultMaxBytesDuration
}

func setWriteDeadline(rc *http.ResponseController, d time.Duration) {
	_ = rc.SetWriteDeadline(time.Now().Add(d))
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.tryAcquire(h.totalSem) {
		h.busy(w)
		return
	}
	defer h.release(h.totalSem)

	if r.Method != http.MethodGet {
		h.errCnt.Add(1)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := r.URL.Path
	switch {
	case path == node.ProbePathGenerate204:
		if !h.allowed[node.ProbePathGenerate204] {
			h.notFound(w)
			return
		}
		h.requestsTot.Add(1)
		h.gen204.Add(1)
		setWriteDeadline(http.NewResponseController(w), h.stepTimeout())
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)

	case path == node.ProbePathPing:
		if !h.allowed[node.ProbePathPing] {
			h.notFound(w)
			return
		}
		h.requestsTot.Add(1)
		h.ping.Add(1)
		setWriteDeadline(http.NewResponseController(w), h.stepTimeout())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write([]byte("ok\n"))
		if n > 0 {
			h.bytesServed.Add(uint64(n))
		}

	case path == "/bytes" || strings.HasPrefix(path, "/bytes/"):
		if !h.allowed[node.ProbePathBytes] {
			h.notFound(w)
			return
		}
		h.handleBytes(w, r)

	case path == node.ProbePathHold:
		if !h.allowed[node.ProbePathHold] {
			h.notFound(w)
			return
		}
		h.handleHold(w, r)

	default:
		h.notFound(w)
	}
}

func (h *Handler) notFound(w http.ResponseWriter) {
	h.errCnt.Add(1)
	http.NotFound(w, &http.Request{})
}

func (h *Handler) handleBytes(w http.ResponseWriter, r *http.Request) {
	var rawN string
	if strings.HasPrefix(r.URL.Path, "/bytes/") {
		rawN = strings.TrimPrefix(r.URL.Path, "/bytes/")
	} else {
		rawN = r.URL.Query().Get("n")
	}
	if rawN == "" || strings.Contains(rawN, "/") {
		h.errCnt.Add(1)
		http.Error(w, "bad byte count", http.StatusBadRequest)
		return
	}
	n, err := strconv.ParseInt(rawN, 10, 64)
	if err != nil || n < 0 || n > MaxBytesProbe {
		h.errCnt.Add(1)
		http.Error(w, "byte count out of range", http.StatusBadRequest)
		return
	}
	if !h.tryAcquire(h.bytesSem) {
		h.busy(w)
		return
	}
	defer h.release(h.bytesSem)

	ctx, cancel := context.WithTimeout(r.Context(), h.bytesMaxDuration())
	defer cancel()

	rc := http.NewResponseController(w)
	stepTimeout := h.stepTimeout()
	setWriteDeadline(rc, stepTimeout)

	h.requestsTot.Add(1)
	h.bytesCnt.Add(1)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	rem := n
	for rem > 0 {
		select {
		case <-ctx.Done():
			return
		default:
		}
		step := int(min(rem, int64(len(h.chunk))))
		if err := h.bwLimiter.wait(ctx, step); err != nil {
			return
		}
		setWriteDeadline(rc, stepTimeout)
		written, wErr := w.Write(h.chunk[:step])
		if written > 0 {
			h.bytesServed.Add(uint64(written))
		}
		if wErr != nil {
			return
		}
		rem -= int64(written)
	}
}

func (h *Handler) handleHold(w http.ResponseWriter, r *http.Request) {
	seconds := defaultHoldSeconds
	if raw := r.URL.Query().Get("seconds"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(parsed) || parsed <= 0 || parsed > MaxHoldSeconds {
			h.errCnt.Add(1)
			http.Error(w, "invalid seconds", http.StatusBadRequest)
			return
		}
		seconds = parsed
	}
	rate := defaultHoldRate
	if raw := r.URL.Query().Get("rate"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > MaxHoldRate {
			h.errCnt.Add(1)
			http.Error(w, "invalid rate", http.StatusBadRequest)
			return
		}
		rate = parsed
	}
	if !h.tryAcquire(h.holdSem) {
		h.busy(w)
		return
	}
	defer h.release(h.holdSem)

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(seconds*float64(time.Second))+h.stepTimeout())
	defer cancel()

	rc := http.NewResponseController(w)
	stepTimeout := h.stepTimeout()
	setWriteDeadline(rc, stepTimeout)

	h.requestsTot.Add(1)
	h.holdCnt.Add(1)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	if err := rc.Flush(); err != nil {
		return
	}

	writeChunk := func(size int) bool {
		for size > 0 {
			step := min(size, len(h.chunk))
			if err := h.bwLimiter.wait(ctx, step); err != nil {
				return false
			}
			setWriteDeadline(rc, stepTimeout)
			written, err := w.Write(h.chunk[:step])
			if written > 0 {
				h.bytesServed.Add(uint64(written))
			}
			if err != nil {
				return false
			}
			size -= written
		}
		setWriteDeadline(rc, stepTimeout)
		return rc.Flush() == nil
	}

	initial := min(max(rate/20, 1), maxHoldInitialBurst)
	if !writeChunk(initial) {
		return
	}

	deadline := time.NewTimer(time.Duration(seconds * float64(time.Second)))
	defer deadline.Stop()
	ticker := time.NewTicker(h.tickEvery)
	defer ticker.Stop()

	var budget float64
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-ticker.C:
			budget += float64(rate) * h.tickEvery.Seconds()
			toWrite := int(budget)
			if toWrite <= 0 {
				continue
			}
			budget -= float64(toWrite)
			if !writeChunk(toWrite) {
				return
			}
		}
	}
}

// Server wraps an HTTP listener for the probe sink, restricted to loopback or
// overlay addresses (never public interfaces).
type Server struct {
	handler *Handler
	mu      sync.Mutex
	srv     *http.Server
	ln      net.Listener
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	// Unexported HTTP server timeout overrides for loopback tests.
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	idleTimeout       time.Duration
}

// NewServer constructs a probe-sink Server backed by handler.
func NewServer(handler *Handler) *Server {
	if handler == nil {
		handler = NewHandler(nil)
	}
	return &Server{handler: handler}
}

// Handler returns the underlying Handler and its Stats.
func (s *Server) Handler() *Handler { return s.handler }

// Start binds listenAddr (must be loopback or allowedOverlay) and serves HTTP
// until Close is called.
func (s *Server) Start(listenAddr string, allowedOverlay *netip.Addr) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("probesink: invalid listen_addr %q: %w", listenAddr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || (!ip.IsLoopback() && (allowedOverlay == nil || ip != *allowedOverlay)) {
		return fmt.Errorf("probesink: listen host %q must be loopback or node overlay address", host)
	}
	s.mu.Lock()
	if s.srv != nil {
		s.mu.Unlock()
		return errors.New("probesink: server already started")
	}
	s.mu.Unlock()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("probesink: listen %s: %w", listenAddr, err)
	}
	rht := s.readHeaderTimeout
	if rht <= 0 {
		rht = defaultReadHeaderTimeout
	}
	rt := s.readTimeout
	if rt <= 0 {
		rt = defaultReadTimeout
	}
	it := s.idleTimeout
	if it <= 0 {
		it = defaultIdleTimeout
	}
	runCtx, cancel := context.WithCancel(context.Background())
	srv := &http.Server{
		Handler:  s.handler,
		ErrorLog: log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context {
			return runCtx
		},
		ReadHeaderTimeout: rht,
		ReadTimeout:       rt,
		IdleTimeout:       it,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
		// WriteTimeout is intentionally unset because GET /hold streams up to MaxHoldSeconds;
		// per-write deadlines are enforced via http.ResponseController.SetWriteDeadline.
	}
	s.mu.Lock()
	if s.srv != nil {
		s.mu.Unlock()
		cancel()
		_ = ln.Close()
		return errors.New("probesink: server already started")
	}
	s.ln = ln
	s.srv = srv
	s.cancel = cancel
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return nil
}

// Addr returns the bound listener address, or "" if not started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Close gracefully shuts down the probe-sink server.
func (s *Server) Close() error {
	s.mu.Lock()
	srv := s.srv
	cancel := s.cancel
	s.srv = nil
	s.ln = nil
	s.cancel = nil
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	if cancel != nil {
		cancel()
	}
	ctx, cancelTimeout := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelTimeout()
	err := srv.Shutdown(ctx)
	s.wg.Wait()
	return err
}

// CheckPaths validates that paths is a valid subset of node.DefaultProbePaths.
func CheckPaths(paths []string) error {
	allowed := node.DefaultProbePaths()
	for _, p := range paths {
		if !slices.Contains(allowed, p) {
			return fmt.Errorf("probesink: unknown path %q", p)
		}
	}
	return nil
}
