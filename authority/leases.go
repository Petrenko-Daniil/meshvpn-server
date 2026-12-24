package authority

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// AWG lease allocator (issue #17; ADR-0018, ADR-0030, spec/oplog §5.1). An
// authority whose issuer key holds awg:lease runs compile.PlanLeases over
// its own view, signs the planned AwgLease ops with the issuer key, commits
// them to its store and lets anti-entropy sync carry them to the other
// authorities. The plan is a pure function of the state, so the allocator
// keeps no state of its own besides pending relocations: after a restart it
// re-plans from the store and writes only what is still missing.

// Lease allocator defaults.
const (
	// DefaultLeaseInterval is the period of the allocator loop.
	DefaultLeaseInterval = 30 * time.Second
	// DefaultLeaseReleaseAfter is how old a lease no slot needs must be
	// before it is released (compile.LeasePlanOptions.ReleaseAfter).
	DefaultLeaseReleaseAfter = 10 * time.Minute
	// DefaultLeaseRelocateMaxDelay bounds the random delay before a
	// conflict loser is re-leased (spec/oplog §5.1: 0-30 s).
	DefaultLeaseRelocateMaxDelay = 30 * time.Second
)

const scopeAWGLease = "awg:lease"

var errLeaseDepsAhead = errors.New("authority: lease deps are ahead of the clock")

// LeaseReport says what one allocator round did.
type LeaseReport struct {
	Planned   int // actions in the plan
	Submitted int // ops committed to the store
	Deferred  int // relocations waiting for their random delay
}

func (s *Server) notifyLeases() {
	select {
	case s.leaseCh <- struct{}{}:
	default:
	}
}

func (s *Server) stopLeaseWake() {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	if s.leaseWakeTimer != nil {
		s.leaseWakeTimer.Stop()
		s.leaseWakeTimer = nil
		s.leaseWakeAt = 0
	}
}

func (s *Server) rearmLeaseWakeLocked(earliest int64, hasEarliest bool, nowMs int64) {
	if !hasEarliest {
		if s.leaseWakeTimer != nil {
			s.leaseWakeTimer.Stop()
			s.leaseWakeTimer = nil
			s.leaseWakeAt = 0
		}
		return
	}
	if s.leaseWakeTimer != nil && !s.leaseWakeFired.Load() && s.leaseWakeAt == earliest {
		return
	}
	if s.leaseWakeTimer != nil {
		s.leaseWakeTimer.Stop()
	}
	s.leaseWakeAt = earliest
	s.leaseWakeFired.Store(false)
	s.leaseWakeTimer = s.cfg.Clock.AfterFunc(earliest-nowMs, func() {
		s.leaseWakeFired.Store(true)
		s.notifyLeases()
	})
}

func (s *Server) leaseLoop(ctx context.Context) {
	defer s.stopLeaseWake()
	for {
		if ctx.Err() != nil {
			return
		}
		tickCh := make(chan struct{}, 1)
		timer := s.cfg.Clock.AfterFunc(s.cfg.LeaseInterval.Milliseconds(), func() {
			select {
			case tickCh <- struct{}{}:
			default:
			}
		})
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.leaseCh:
			timer.Stop()
		case <-tickCh:
		}
		if ctx.Err() != nil {
			return
		}
		if _, err := s.AllocateLeasesOnce(ctx); err != nil {
			s.log.Warn("awg lease allocation failed", "err", err)
		}
	}
}

// AllocateLeasesOnce runs one allocator round: plan, then sign and commit
// every due action. Relocations of conflict losers are deferred by a random
// delay in [0, LeaseRelocateMaxDelay] and written only if a later round
// still plans them. A round is a no-op when the authority has no
// pseudo_secret or its issuer key is not a valid awg:lease key of the
// chain. Rounds are serialized.
func (s *Server) AllocateLeasesOnce(ctx context.Context) (LeaseReport, error) {
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	var rep LeaseReport
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	s.mu.Lock()
	sec := s.secrets
	s.mu.Unlock()
	if !sec.HasPseudoSecret {
		return rep, nil
	}
	head, ok := s.cfg.Store.ChainHead()
	if !ok {
		return rep, nil
	}
	pub := s.cfg.IssuerKey.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	if !s.issuerMayLease(head, kid) {
		return rep, nil
	}
	ost, err := s.oplogState()
	if err != nil {
		return rep, err
	}
	st, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		return rep, fmt.Errorf("authority: lease state: %w", err)
	}
	nowMs := s.cfg.Clock.Now()
	acts, planErr := compile.PlanLeases(st, issuerSecretsFromSnapshot(sec, nowMs), nowMs/1000, compile.LeasePlanOptions{
		ReleaseAfter: uint64(s.cfg.LeaseReleaseAfter / time.Second), //nolint:gosec // G115: positive duration
	})
	if planErr != nil {
		s.log.Warn("awg lease plan incomplete", "err", planErr)
	}
	rep.Planned = len(acts)

	due := make([]compile.LeaseAction, 0, len(acts))
	dueAt := make(map[string]int64)
	pending := make(map[string]int64, len(s.leasePending))
	maxDelayMs := max(s.cfg.LeaseRelocateMaxDelay.Milliseconds(), 0)
	for _, a := range acts {
		if a.Kind != compile.LeaseRelocate {
			due = append(due, a)
			continue
		}
		key := string(a.ID)
		at, seen := s.leasePending[key]
		if !seen {
			at = nowMs + s.relocateDelayMs()
		} else if at-nowMs > maxDelayMs {
			// Clock stepped backwards: keep the wait bounded by LeaseRelocateMaxDelay.
			at = nowMs + maxDelayMs
		}
		if nowMs >= at {
			due = append(due, a)
			dueAt[key] = at
			continue
		}
		pending[key] = at
		rep.Deferred++
	}

	var submitErrs []error
	for i, a := range due {
		if err := ctx.Err(); err != nil {
			for _, rem := range due[i:] {
				if rem.Kind == compile.LeaseRelocate {
					key := string(rem.ID)
					pending[key] = dueAt[key]
				}
			}
			submitErrs = append(submitErrs, err)
			break
		}
		if err := s.submitLease(head, kid, a); err != nil {
			if errors.Is(err, errLeaseDepsAhead) {
				if a.Kind == compile.LeaseRelocate {
					key := string(a.ID)
					pending[key] = dueAt[key]
				}
				submitErrs = append(submitErrs, err)
				continue
			}
			for _, rem := range due[i:] {
				if rem.Kind == compile.LeaseRelocate {
					key := string(rem.ID)
					pending[key] = dueAt[key]
				}
			}
			submitErrs = append(submitErrs, err)
			break
		}
		rep.Submitted++
	}

	s.leasePending = pending
	var earliest int64
	hasEarliest := false
	for _, at := range pending {
		if at > nowMs && (!hasEarliest || at < earliest) {
			earliest = at
			hasEarliest = true
		}
	}
	s.rearmLeaseWakeLocked(earliest, hasEarliest, nowMs)

	if rep.Submitted > 0 {
		s.log.Info("awg leases written", "submitted", rep.Submitted, "deferred", rep.Deferred)
	}
	return rep, errors.Join(submitErrs...)
}

func (s *Server) relocateDelayMs() int64 {
	span := s.cfg.LeaseRelocateMaxDelay.Milliseconds()
	if span <= 0 {
		return 0
	}
	return int64(s.cfg.Rand.IntN(int(span) + 1))
}

// issuerMayLease reports whether kid is a live key of the chain at head
// with the awg:lease scope.
func (s *Server) issuerMayLease(head chain.Hash, kid chain.KeyID) bool {
	cs, ok := s.cfg.Store.ChainState(head)
	if !ok {
		return false
	}
	kd, ok := cs.Key(kid)
	if !ok || !kd.HasScope(scopeAWGLease) {
		return false
	}
	if _, revoked := cs.Revoked(kid); revoked {
		return false
	}
	return true
}

// submitLease signs action a as the issuer's next op and commits it.
func (s *Server) submitLease(head chain.Hash, kid chain.KeyID, a compile.LeaseAction) error {
	body, err := a.Body()
	if err != nil {
		return err
	}
	var seq uint64 = 1
	var prev []byte
	if mine := s.cfg.Store.OpsByAuthorAfter(kid, 0, 0, nil); len(mine) > 0 {
		last := mine[len(mine)-1] // sorted by seq
		seq, prev = last.Seq+1, bytes.Clone(last.Hash[:])
	}
	ts := s.hlcClock.Now()
	if ts.Uint64() <= a.MinHLC {
		var deferred bool
		if ts, deferred = s.hlcClock.Observe(hlc.FromUint64(a.MinHLC)); deferred {
			return fmt.Errorf("%w (hlc %d)", errLeaseDepsAhead, a.MinHLC)
		}
	}
	op := &oplog.Op{
		Version:      1,
		Network:      bytes.Clone(s.cfg.NetworkID[:]),
		Author:       oplog.SignerID{Key: bytes.Clone(kid[:])},
		Seq:          seq,
		PrevByAuthor: prev,
		TrustHead:    bytes.Clone(head[:]),
		Time:         ts.Uint64(),
		Body:         body,
		Deps:         a.Deps,
	}
	if err := op.Sign(s.cfg.IssuerKey); err != nil {
		return err
	}
	raw, err := op.Encode()
	if err != nil {
		return err
	}
	res, err := s.cfg.Store.SubmitAndCommitOp(s.cfg.NetworkID, nil, raw, s.hlcClock.Now())
	if err != nil {
		return fmt.Errorf("authority: commit lease op: %w", err)
	}
	switch res.Status {
	case sync.SubmitRejected:
		return errors.New("authority: lease op rejected: " + res.Reason)
	case sync.SubmitStored:
		return errors.New("authority: lease op stored but not valid: " + res.Reason)
	}
	// Deliberately omit a.IPv4: the assigned overlay address is already
	// recorded where it's operationally needed (the signed AwgLease op
	// itself, in the oplog as account/entitlement state). Logging it here
	// too would create a second, log-stream copy tying a specific address
	// to a specific moment with no added operational value — the kind of
	// person-linkable connection metadata an entry node should not retain
	// beyond what routing/leasing actually requires (see docs/CONTROL_PLANE.md §12).
	s.log.Debug("awg lease op", "kind", a.Kind.String(), "lease", hex.EncodeToString(a.ID), "seq", seq)
	if res.TriggerSync {
		s.NotifySync()
	}
	return nil
}
