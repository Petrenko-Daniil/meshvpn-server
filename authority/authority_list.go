package authority

import (
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// authorityListCache caches the winning valid signed AuthorityList op bytes
// and decoded entries (spec/proto/authority/README.md §4.8). Lookup uses
// oplog.State.Winners so steady-state GetBundle never scans OpHashes or
// unrelated ops.
type authorityListCache struct {
	hasEval   bool
	evalHead  chain.Hash
	evalOps   crypto.Hash
	evalCount uint64
	raw       []byte
	hash      oplog.Hash
	hasList   bool
	entries   []oplog.AuthorityEntry
	chain     *chain.Chain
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
	if nowMs < 0 {
		nowMs = 0
	}
	ost, err := s.cfg.Store.OplogStateSnapshot(hlc.New(nowMs, 0))
	if err != nil {
		return nil, nil, nil
	}
	var transition bool
	raw, _, entries, ch, transition = s.authorityListCached(head, opsDig, opCount, nowMs, ost)
	if transition {
		s.InvalidateBundles()
	}
	return raw, entries, ch
}

// authorityListCached resolves the winning valid AuthorityList op from ost's
// winner map (no OpHashes scan) and reports whether the winning list hash
// changed while (head, opsDig, opCount) stayed the same (for example when a
// future-dated op crossed into now + MaxFutureMs).
func (s *Server) authorityListCached(head chain.Hash, opsDig crypto.Hash, opCount uint64, nowMs int64, ost *oplog.State) (raw []byte, listHash oplog.Hash, entries []oplog.AuthorityEntry, ch *chain.Chain, transition bool) {
	if nowMs < 0 {
		nowMs = 0
	}
	var (
		hasWinner bool
		winHash   oplog.Hash
	)
	if ost != nil {
		ek := oplog.EntityKey{Type: oplog.EntityAuthorityList, ID: string(s.cfg.NetworkID[:])}
		if wm := ost.Winners[ek]; wm != nil {
			if w, ok := wm[oplog.AuthorityListEntries]; ok {
				hasWinner = true
				winHash = w.OpHash
			}
		}
	}

	s.authListMu.Lock()
	defer s.authListMu.Unlock()

	c := s.authListCache
	if c == nil {
		c = &authorityListCache{}
		s.authListCache = c
	}

	prevSameInputs := c.hasEval && c.evalHead == head && c.evalOps == opsDig && c.evalCount == opCount
	prevHasList := c.hasList
	prevHash := c.hash

	if prevSameInputs && c.hasList == hasWinner && (!hasWinner || c.hash == winHash) {
		return c.raw, c.hash, c.entries, c.chain, false
	}

	if !hasWinner {
		c.hasEval = true
		c.evalHead = head
		c.evalOps = opsDig
		c.evalCount = opCount
		c.raw = nil
		c.hash = oplog.Hash{}
		c.hasList = false
		c.entries = nil
		c.chain = nil
		return nil, oplog.Hash{}, nil, nil, prevSameInputs && prevHasList
	}

	copies, ok := s.cfg.Store.GetOps(winHash)
	if !ok || len(copies) == 0 {
		return nil, oplog.Hash{}, nil, nil, false
	}
	chainPath, err := s.cfg.Store.ChainPath(head)
	if err != nil {
		return nil, oplog.Hash{}, nil, nil, false
	}
	ch, err = chainFromPath(chainPath)
	if err != nil {
		return nil, oplog.Hash{}, nil, nil, false
	}
	// ost.Winners already validated the winning op with the full Evaluator
	// (including PrevByAuthor and Deps); pick the first stored copy that
	// passes AcceptAuthorityList against ch at nowMs (spec §4.8).
	var (
		list   *oplog.AuthorityList
		listOK bool
	)
	now := hlc.New(nowMs, 0)
	for _, cp := range copies {
		if l, _, err := oplog.AcceptAuthorityList(ch, cp, nil, now); err == nil && l != nil {
			list = l
			listOK = true
			break
		}
	}

	if !listOK || list == nil {
		// ost.Winners already validated winHash; failing AcceptAuthorityList
		// here indicates a transient race between reading head and ost. Avoid
		// caching a stale negative entry under (head, opsDig, opCount).
		return nil, oplog.Hash{}, nil, nil, false
	}

	c.hasEval = true
	c.evalHead = head
	c.evalOps = opsDig
	c.evalCount = opCount
	c.chain = ch
	c.raw = list.Raw
	c.hash = list.Hash
	c.hasList = true
	c.entries = list.Entries
	changed := prevSameInputs && (!prevHasList || prevHash != c.hash)
	return c.raw, c.hash, c.entries, c.chain, changed
}
