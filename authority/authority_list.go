package authority

import (
	"bytes"
	"math"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

type keptListOp struct {
	copiesHash crypto.Hash
	copies     [][]byte
	opTimes    []uint64
}

// authorityListCache caches the EntityAuthorityList ops in the store (skipping
// all other entity types) and the winning evaluated list within its HLC
// future-window validity bounds (spec/proto/authority/README.md §4.8).
type authorityListCache struct {
	hasScan   bool
	opsDigest crypto.Hash
	opCount   uint64
	skip      map[oplog.Hash]struct{}
	kept      map[oplog.Hash]keptListOp

	hasEval   bool
	evalHead  chain.Hash
	evalOps   crypto.Hash
	evalCount uint64
	minValid  hlc.Timestamp
	maxValid  hlc.Timestamp
	raw       []byte
	hash      oplog.Hash
	hasList   bool
	entries   []oplog.AuthorityEntry
	chain     *chain.Chain
}

// tightenListTimeBound narrows [minValid, maxValid] around the only
// now-dependent boundary in oplog.Evaluator.AuthorityList(): op.Time vs
// now + oplog.MaxFutureMs.
func tightenListTimeBound(opTime uint64, nowPhys int64, minValid, maxValid *hlc.Timestamp) {
	threshold := hlc.FromUint64(opTime).Physical() - oplog.MaxFutureMs
	if threshold <= 0 {
		return
	}
	if threshold <= nowPhys {
		if lo := hlc.New(threshold, 0); lo > *minValid {
			*minValid = lo
		}
		return
	}
	if hi := hlc.New(threshold-1, hlc.MaxLogical); hi < *maxValid {
		*maxValid = hi
	}
}

func chainFromPath(path [][]byte) (*chain.Chain, error) {
	ch := chain.New()
	for _, raw := range path {
		if _, err := ch.Add(raw); err != nil {
			return nil, err
		}
	}
	return ch, nil
}

// authorityList returns the winning valid signed AuthorityList op bytes, its
// decoded entries, and the chain at head used to evaluate it (nil values if no
// valid AuthorityList op exists). The returned byte slice and entries slice
// are shared and immutable; callers must not mutate them.
func (s *Server) authorityList(head chain.Hash, opsDig crypto.Hash, opCount uint64, nowMs int64) (raw []byte, entries []oplog.AuthorityEntry, ch *chain.Chain) {
	raw, _, entries, ch, _ = s.authorityListCached(head, opsDig, opCount, nowMs)
	return raw, entries, ch
}

// authorityListCached also reports whether the winning list hash changed while
// (head, opsDig, opCount) stayed the same (i.e. a future-dated op crossed into
// now + MaxFutureMs).
func (s *Server) authorityListCached(head chain.Hash, opsDig crypto.Hash, opCount uint64, nowMs int64) (raw []byte, listHash oplog.Hash, entries []oplog.AuthorityEntry, ch *chain.Chain, transition bool) {
	if nowMs < 0 {
		nowMs = 0
	}
	now := hlc.New(nowMs, 0)

	s.authListMu.Lock()
	defer s.authListMu.Unlock()

	c := s.authListCache
	if c == nil {
		c = &authorityListCache{
			skip: make(map[oplog.Hash]struct{}),
			kept: make(map[oplog.Hash]keptListOp),
		}
		s.authListCache = c
	}

	if c.hasEval && c.evalHead == head && c.evalOps == opsDig && c.evalCount == opCount &&
		now >= c.minValid && now <= c.maxValid {
		return c.raw, c.hash, c.entries, c.chain, false
	}

	prevSameInputs := c.hasEval && c.evalHead == head && c.evalOps == opsDig && c.evalCount == opCount
	prevHasList := c.hasList
	prevHash := c.hash

	// Refresh candidate EntityAuthorityList ops when the op set changed.
	if !c.hasScan || c.opsDigest != opsDig || c.opCount != opCount {
		s.refreshAuthorityListCandidatesLocked(c)
	}

	minValid := hlc.Timestamp(0)
	maxValid := hlc.Timestamp(math.MaxUint64)
	nowPhys := now.Physical()
	for _, k := range c.kept {
		for _, t := range k.opTimes {
			tightenListTimeBound(t, nowPhys, &minValid, &maxValid)
		}
	}

	if len(c.kept) == 0 {
		c.hasEval = true
		c.evalHead = head
		c.evalOps = opsDig
		c.evalCount = opCount
		c.minValid = minValid
		c.maxValid = maxValid
		c.raw = nil
		c.hash = oplog.Hash{}
		c.hasList = false
		c.entries = nil
		c.chain = nil
		return nil, oplog.Hash{}, nil, nil, prevSameInputs && prevHasList
	}

	chainPath, err := s.cfg.Store.ChainPath(head)
	if err != nil {
		return nil, oplog.Hash{}, nil, nil, false
	}
	ch, err = chainFromPath(chainPath)
	if err != nil {
		return nil, oplog.Hash{}, nil, nil, false
	}
	set := oplog.NewSet()
	for _, k := range c.kept {
		for _, rawCopy := range k.copies {
			_, _ = set.Add(rawCopy)
		}
	}
	list, ok := oplog.NewEvaluator(ch, set, now).AuthorityList()

	c.hasEval = true
	c.evalHead = head
	c.evalOps = opsDig
	c.evalCount = opCount
	c.minValid = minValid
	c.maxValid = maxValid
	c.chain = ch
	if ok && list != nil {
		c.raw = list.Raw
		c.hash = list.Hash
		c.hasList = true
		c.entries = list.Entries
	} else {
		c.raw = nil
		c.hash = oplog.Hash{}
		c.hasList = false
		c.entries = nil
	}
	changed := prevSameInputs && (prevHasList != c.hasList || (c.hasList && prevHash != c.hash))
	return c.raw, c.hash, c.entries, c.chain, changed
}

func (s *Server) refreshAuthorityListCandidatesLocked(c *authorityListCache) {
	opsDig1, err1 := s.cfg.Store.OpsDigest()
	opCount1 := s.cfg.Store.OpCount()

	hashes := s.cfg.Store.OpHashes()
	needPrune := len(c.skip)+len(c.kept) > len(hashes)
	var live map[oplog.Hash]struct{}
	if needPrune {
		live = make(map[oplog.Hash]struct{}, len(hashes))
	}

	for _, h := range hashes {
		if needPrune {
			live[h] = struct{}{}
		}
		if _, isSkip := c.skip[h]; isSkip {
			continue
		}
		ch, hasCH := s.cfg.Store.CopiesHash(h)
		if k, isKept := c.kept[h]; isKept && hasCH && k.copiesHash == ch {
			continue
		}
		copies, ok := s.cfg.Store.GetOps(h)
		if !ok || len(copies) == 0 {
			continue
		}
		op, err := oplog.Decode(copies[0])
		if err != nil {
			continue
		}
		if op.Body.Entity.Type != oplog.EntityAuthorityList {
			if hasCH {
				c.skip[h] = struct{}{}
			}
			continue
		}
		times := make([]uint64, 0, len(copies))
		cloned := make([][]byte, 0, len(copies))
		for _, raw := range copies {
			if decoded, derr := oplog.Decode(raw); derr == nil {
				times = append(times, decoded.Time)
				cloned = append(cloned, bytes.Clone(raw))
			}
		}
		if len(cloned) > 0 && hasCH {
			c.kept[h] = keptListOp{
				copiesHash: ch,
				copies:     cloned,
				opTimes:    times,
			}
		}
	}

	if needPrune {
		for h := range c.skip {
			if _, ok := live[h]; !ok {
				delete(c.skip, h)
			}
		}
		for h := range c.kept {
			if _, ok := live[h]; !ok {
				delete(c.kept, h)
			}
		}
	}

	opsDig2, err2 := s.cfg.Store.OpsDigest()
	opCount2 := s.cfg.Store.OpCount()
	if err1 == nil && err2 == nil && opsDig1 == opsDig2 && opCount1 == opCount2 {
		c.hasScan = true
		c.opsDigest = opsDig1
		c.opCount = opCount1
	} else {
		c.hasScan = false
		c.opsDigest = crypto.Hash{}
		c.opCount = 0
	}
}
