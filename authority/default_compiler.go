package authority

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	gosync "sync"
	"sync/atomic"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// DefaultCompiler compiles NetworkBundles and third-party subscriptions using
// core/compile and core/bundle from materialized authority state.
type DefaultCompiler struct {
	Rand io.Reader
	// Overlay supplies the entry→exit chains issued as two-hop candidate
	// paths in device views (compile.ChainPaths); nil issues none.
	Overlay *compile.Overlay
	// ProbeSink is the network's probe-sink convention issued in
	// ClientView.ProbeSink (spec/bundle §4.2.1); nil issues none, and
	// clients then have no probe target.
	ProbeSink *bundle.ProbeSink
	// Snapshots supplies the opened resource snapshots for gateway
	// delivery of external seats (ADR-0032 §6); nil delivers none.
	Snapshots SnapshotSource

	buildMu      gosync.Mutex
	buildGen     uint64
	buildFlights map[bcFlightKey]*bcFlight
	cachedBC     atomic.Pointer[cachedBundleCompiler]

	nodeSlotsMu    gosync.Mutex
	nodeSlotsCache *nodeSlotsCache
}

type nodeSlotsBaseKey struct {
	state          *compile.State
	secretGen      uint64
	gRotatedAtUnix uint64
	gGraceSec      uint64
	pseudoSecret   [32]byte
}

type nodeSlotsEntryKey struct {
	nodeID    string
	awgNowSec int64 // nowUnixSec when node has an AWG pool, else 0
}

type nodeSlotsFlight struct {
	done  chan struct{}
	slots *bundle.NodeSlots
	err   error
}

type cachedNodeSlotEntry struct {
	awgNowSec int64
	slots     *bundle.NodeSlots
}

type nodeSlotsCache struct {
	key     nodeSlotsBaseKey
	slots   map[string]cachedNodeSlotEntry
	flights map[nodeSlotsEntryKey]*nodeSlotsFlight
}

func nodeHasAWG(st *compile.State, nodeID []byte) bool {
	// Iterate backwards to match compile.newIndex's last-wins behavior.
	for i := len(st.Nodes) - 1; i >= 0; i-- {
		if bytes.Equal(st.Nodes[i].ID, nodeID) {
			n := &st.Nodes[i]
			return n.AWG != nil && (n.AWG.Pool4.IsValid() || n.AWG.Pool6.IsValid())
		}
	}
	return false
}

func cloneNodeSlots(src *bundle.NodeSlots) *bundle.NodeSlots {
	if src == nil {
		return nil
	}
	out := *src
	out.Unknown = cloneUnknown(src.Unknown)
	if src.Slots == nil {
		return &out
	}
	out.Slots = make([]bundle.NodeSlot, len(src.Slots))
	var uidBytes int
	for i := range src.Slots {
		uidBytes += len(src.Slots[i].UID)
	}
	var uidSlab []byte
	if uidBytes > 0 {
		uidSlab = make([]byte, 0, uidBytes)
	}
	for i := range src.Slots {
		s := src.Slots[i]
		if len(s.UID) > 0 {
			off := len(uidSlab)
			uidSlab = append(uidSlab, s.UID...)
			s.UID = uidSlab[off : off+len(s.UID) : off+len(s.UID)]
		} else if s.UID != nil {
			s.UID = []byte{}
		}
		if s.AWG != nil {
			awg := make([]bundle.NodeAwgPeer, len(s.AWG))
			for j := range s.AWG {
				p := s.AWG[j]
				p.IPv4 = bytes.Clone(p.IPv4)
				p.IPv6 = bytes.Clone(p.IPv6)
				p.Unknown = cloneUnknown(p.Unknown)
				awg[j] = p
			}
			s.AWG = awg
		}
		s.Unknown = cloneUnknown(s.Unknown)
		out.Slots[i] = s
	}
	return &out
}

func (c *DefaultCompiler) compiledNodeSlots(st *compile.State, sec SecretsSnapshot, nowMs int64, nodeID []byte, nowUnixSec int64) (*bundle.NodeSlots, error) {
	baseKey := nodeSlotsBaseKey{
		state:          st,
		secretGen:      sec.SecretGen,
		gRotatedAtUnix: sec.GRotatedAtUnix,
		gGraceSec:      sec.GGraceSec,
		pseudoSecret:   sec.PseudoSecret,
	}
	var awgNow int64
	if nodeHasAWG(st, nodeID) {
		awgNow = nowUnixSec
	}
	nodeKey := string(nodeID)
	ek := nodeSlotsEntryKey{nodeID: nodeKey, awgNowSec: awgNow}

	c.nodeSlotsMu.Lock()
	cache := c.nodeSlotsCache
	if cache == nil || cache.key != baseKey {
		cache = &nodeSlotsCache{
			key:   baseKey,
			slots: make(map[string]cachedNodeSlotEntry),
		}
		c.nodeSlotsCache = cache
	}
	if cached, ok := cache.slots[nodeKey]; ok && cached.awgNowSec == awgNow {
		c.nodeSlotsMu.Unlock()
		return cloneNodeSlots(cached.slots), nil
	}
	if f, ok := cache.flights[ek]; ok {
		c.nodeSlotsMu.Unlock()
		<-f.done
		if f.err != nil {
			return nil, f.err
		}
		return cloneNodeSlots(f.slots), nil
	}
	if cache.flights == nil {
		cache.flights = make(map[nodeSlotsEntryKey]*nodeSlotsFlight)
	}
	f := &nodeSlotsFlight{done: make(chan struct{})}
	cache.flights[ek] = f
	c.nodeSlotsMu.Unlock()

	slots, err := compile.NodeSlots(st, issuerSecretsFromSnapshot(sec, nowMs), nodeID, nowUnixSec)

	c.nodeSlotsMu.Lock()
	f.slots = slots
	f.err = err
	delete(cache.flights, ek)
	if err == nil && slots != nil {
		if cur, ok := cache.slots[nodeKey]; !ok || awgNow >= cur.awgNowSec {
			cache.slots[nodeKey] = cachedNodeSlotEntry{awgNowSec: awgNow, slots: slots}
		}
	}
	close(f.done)
	c.nodeSlotsMu.Unlock()

	if err != nil {
		return nil, err
	}
	return cloneNodeSlots(slots), nil
}

type bundleCompilerKey struct {
	state           *compile.State
	secretGen       uint64
	gRotatedAtUnix  uint64
	gGraceSec       uint64
	hasCredSecret   bool
	credSecret      [32]byte
	prevCredActive  bool
	prevCredSecret  [32]byte
	hasPseudoSecret bool
	pseudoSecret    [32]byte
}

type bcFlightKey struct {
	key           bundleCompilerKey
	overlayDigest [sha256.Size]byte
	sinkDigest    [sha256.Size]byte
	timerSec      int64 // nowUnixSec when hasTimerPlan(st), else 0
}

type bcFlight struct {
	done  chan struct{}
	entry *cachedBundleCompiler
	err   error
}

type compileFlight struct {
	done chan struct{}
	view *bundle.ClientView
	dc   *bundle.DeviceCreds
	err  error
}

type subValidatorKey struct{ userID, deviceID, format string }

type cachedBundleCompiler struct {
	validators   gosync.Map // subValidatorKey -> strong ETag, bounded by active devices and formats
	key          bundleCompilerKey
	chains       []compile.Chain // cloned snapshot of Overlay.Chains (only field read by compile.ChainPaths)
	probeSink    *bundle.ProbeSink
	hasTimerPlan bool
	nowUnixSec   int64

	// idle holds reusable *compile.BundleCompiler instances because
	// compile.BundleCompiler lazily mutates nodeKeys/awgBooks. Unlike
	// sync.Pool, a bounded freelist survives GC cycles so newBC is not rerun
	// after every collection; different devices still compile concurrently
	// without holding poolMu.
	poolMu  gosync.Mutex
	idle    []*compile.BundleCompiler
	maxIdle int
	newBC   func() (*compile.BundleCompiler, error)

	// flightMu guards only the in-flight map for single-flight per devID.
	flightMu gosync.Mutex
	flights  map[string]*compileFlight
}

func (e *cachedBundleCompiler) matches(key bundleCompilerKey, ov *compile.Overlay, sink *bundle.ProbeSink, nowUnixSec int64) bool {
	return e != nil &&
		e.key == key &&
		overlayChainsEqual(e.chains, ov) &&
		probeSinkEqual(e.probeSink, sink) &&
		(!e.hasTimerPlan || e.nowUnixSec == nowUnixSec)
}

func (e *cachedBundleCompiler) acquireBC() (*compile.BundleCompiler, error) {
	e.poolMu.Lock()
	if n := len(e.idle); n > 0 {
		bc := e.idle[n-1]
		e.idle[n-1] = nil
		e.idle = e.idle[:n-1]
		e.poolMu.Unlock()
		return bc, nil
	}
	e.poolMu.Unlock()
	return e.newBC()
}

func (e *cachedBundleCompiler) releaseBC(bc *compile.BundleCompiler) {
	e.poolMu.Lock()
	if len(e.idle) < e.maxIdle {
		e.idle = append(e.idle, bc)
	}
	e.poolMu.Unlock()
}

func (e *cachedBundleCompiler) runCompile(devID []byte) (*bundle.ClientView, *bundle.DeviceCreds, error) {
	bc, err := e.acquireBC()
	if err != nil {
		return nil, nil, err
	}
	defer e.releaseBC(bc)
	return bc.Compile(devID)
}

// compile returns the compiled ClientView and DeviceCreds for devID.
// Different devIDs compile concurrently using separate BundleCompiler
// instances from e.pool; concurrent calls for the same devID are coalesced
// via single-flight. Returned structs are deep copies so callers receive
// independent views and credentials without sharing nested slices, maps or
// pointers.
func (e *cachedBundleCompiler) compile(devID []byte) (*bundle.ClientView, *bundle.DeviceCreds, error) {
	devKey := string(devID)
	e.flightMu.Lock()
	if f, ok := e.flights[devKey]; ok {
		e.flightMu.Unlock()
		<-f.done
		if f.err != nil {
			return nil, nil, f.err
		}
		return cloneClientView(f.view), cloneDeviceCreds(f.dc), nil
	}
	if e.flights == nil {
		e.flights = make(map[string]*compileFlight)
	}
	f := &compileFlight{done: make(chan struct{})}
	e.flights[devKey] = f
	e.flightMu.Unlock()

	var view *bundle.ClientView
	var dc *bundle.DeviceCreds
	var err error
	defer func() {
		e.flightMu.Lock()
		f.view = view
		f.dc = dc
		f.err = err
		delete(e.flights, devKey)
		close(f.done)
		e.flightMu.Unlock()
	}()
	view, dc, err = e.runCompile(devID)
	if err != nil {
		return nil, nil, err
	}
	return cloneClientView(view), cloneDeviceCreds(dc), nil
}

func cloneUnknown(u cbor.Unknown) cbor.Unknown {
	if u == nil {
		return nil
	}
	out := make(cbor.Unknown, len(u))
	for k, v := range u {
		out[k] = bytes.Clone(v)
	}
	return out
}

func cloneByteSlices(s [][]byte) [][]byte {
	if s == nil {
		return nil
	}
	out := make([][]byte, len(s))
	for i, b := range s {
		out[i] = bytes.Clone(b)
	}
	return out
}

func cloneScalar(s bundle.Scalar) bundle.Scalar {
	if b, ok := s.Value().([]byte); ok && b != nil {
		return bundle.Bytes(b)
	}
	return s
}

func cloneTransport(t bundle.Transport) bundle.Transport {
	out := t
	if t.Params != nil {
		out.Params = make(map[string]bundle.Scalar, len(t.Params))
		for k, v := range t.Params {
			out.Params[k] = cloneScalar(v)
		}
	}
	out.Unknown = cloneUnknown(t.Unknown)
	return out
}

func cloneEntryPoint(ep bundle.EntryPoint) bundle.EntryPoint {
	out := ep
	out.Ref = bytes.Clone(ep.Ref)
	out.Node = bytes.Clone(ep.Node)
	out.Bucket = bytes.Clone(ep.Bucket)
	out.Address = bytes.Clone(ep.Address)
	out.Transport = cloneTransport(ep.Transport)
	out.Unknown = cloneUnknown(ep.Unknown)
	return out
}

func cloneOverlayInbound(in bundle.OverlayInbound) bundle.OverlayInbound {
	out := in
	out.Ref = bytes.Clone(in.Ref)
	out.Transport = cloneTransport(in.Transport)
	out.Unknown = cloneUnknown(in.Unknown)
	return out
}

func cloneLogicalNode(n bundle.LogicalNode) bundle.LogicalNode {
	out := n
	out.Ref = bytes.Clone(n.Ref)
	out.Overlay = bytes.Clone(n.Overlay)
	if n.Inbounds != nil {
		out.Inbounds = make([]bundle.OverlayInbound, len(n.Inbounds))
		for i, in := range n.Inbounds {
			out.Inbounds[i] = cloneOverlayInbound(in)
		}
	}
	out.Tags = slices.Clone(n.Tags)
	out.Provider = bytes.Clone(n.Provider)
	out.Unknown = cloneUnknown(n.Unknown)
	return out
}

func cloneEstimate(est bundle.Estimate) bundle.Estimate {
	out := est
	out.Unknown = cloneUnknown(est.Unknown)
	return out
}

func cloneCandidatePath(p bundle.CandidatePath) bundle.CandidatePath {
	out := p
	out.ID = bytes.Clone(p.ID)
	out.Entry = bytes.Clone(p.Entry)
	out.Exit = bytes.Clone(p.Exit)
	out.Hops = cloneByteSlices(p.Hops)
	out.Token = bytes.Clone(p.Token)
	if p.Estimate != nil {
		est := cloneEstimate(*p.Estimate)
		out.Estimate = &est
	}
	out.Unknown = cloneUnknown(p.Unknown)
	return out
}

func cloneEdgeEstimate(ee bundle.EdgeEstimate) bundle.EdgeEstimate {
	out := ee
	out.From = bytes.Clone(ee.From)
	out.To = bytes.Clone(ee.To)
	out.Estimate = cloneEstimate(ee.Estimate)
	out.Unknown = cloneUnknown(ee.Unknown)
	return out
}

func cloneExitClass(ec bundle.ExitClass) bundle.ExitClass {
	out := ec
	out.Exits = cloneByteSlices(ec.Exits)
	out.Unknown = cloneUnknown(ec.Unknown)
	return out
}

func cloneTactics(t bundle.Tactics) bundle.Tactics {
	out := t
	out.Probe.Unknown = cloneUnknown(t.Probe.Unknown)
	out.Switching.Unknown = cloneUnknown(t.Switching.Unknown)
	if t.Classes != nil {
		out.Classes = make([]bundle.ClassPolicy, len(t.Classes))
		for i, cp := range t.Classes {
			cp.Unknown = cloneUnknown(cp.Unknown)
			out.Classes[i] = cp
		}
	}
	out.FirstHop = slices.Clone(t.FirstHop)
	out.Nesting = slices.Clone(t.Nesting)
	out.Unknown = cloneUnknown(t.Unknown)
	return out
}

func cloneClientView(v *bundle.ClientView) *bundle.ClientView {
	if v == nil {
		return nil
	}
	out := *v
	out.DeviceID = bytes.Clone(v.DeviceID)
	out.Bucket = bytes.Clone(v.Bucket)
	if v.Entries != nil {
		out.Entries = make([]bundle.EntryPoint, len(v.Entries))
		for i, ep := range v.Entries {
			out.Entries[i] = cloneEntryPoint(ep)
		}
	}
	if v.Nodes != nil {
		out.Nodes = make([]bundle.LogicalNode, len(v.Nodes))
		for i, n := range v.Nodes {
			out.Nodes[i] = cloneLogicalNode(n)
		}
	}
	if v.Paths != nil {
		out.Paths = make([]bundle.CandidatePath, len(v.Paths))
		for i, p := range v.Paths {
			out.Paths[i] = cloneCandidatePath(p)
		}
	}
	if v.Edges != nil {
		out.Edges = make([]bundle.EdgeEstimate, len(v.Edges))
		for i, ee := range v.Edges {
			out.Edges[i] = cloneEdgeEstimate(ee)
		}
	}
	if v.ExitClasses != nil {
		out.ExitClasses = make([]bundle.ExitClass, len(v.ExitClasses))
		for i, ec := range v.ExitClasses {
			out.ExitClasses[i] = cloneExitClass(ec)
		}
	}
	out.Tactics = cloneTactics(v.Tactics)
	out.ProbeSink = cloneProbeSink(v.ProbeSink)
	out.AuthorityList = bytes.Clone(v.AuthorityList)
	out.Unknown = cloneUnknown(v.Unknown)
	return &out
}

func cloneNodeCred(nc bundle.NodeCred) bundle.NodeCred {
	out := nc
	out.Target = bytes.Clone(nc.Target)
	out.Secret = bytes.Clone(nc.Secret)
	out.Addr4 = bytes.Clone(nc.Addr4)
	out.Addr6 = bytes.Clone(nc.Addr6)
	out.Unknown = cloneUnknown(nc.Unknown)
	return out
}

func cloneDeviceCreds(dc *bundle.DeviceCreds) *bundle.DeviceCreds {
	if dc == nil {
		return nil
	}
	out := *dc
	out.DeviceID = bytes.Clone(dc.DeviceID)
	if dc.Creds != nil {
		out.Creds = make([]bundle.NodeCred, len(dc.Creds))
		for i, nc := range dc.Creds {
			out.Creds[i] = cloneNodeCred(nc)
		}
	}
	out.BundleToken = bytes.Clone(dc.BundleToken)
	out.Unknown = cloneUnknown(dc.Unknown)
	return &out
}

func cloneProbeSink(s *bundle.ProbeSink) *bundle.ProbeSink {
	if s == nil {
		return nil
	}
	ps := *s
	ps.Address = bytes.Clone(s.Address)
	ps.Paths = slices.Clone(s.Paths)
	ps.Unknown = cloneUnknown(s.Unknown)
	return &ps
}

func writeLenBytes(h io.Writer, b []byte) {
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

func digestOverlayChains(chains []compile.Chain) [sha256.Size]byte {
	h := sha256.New()
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(chains)))
	_, _ = h.Write(lenBuf[:])
	for _, ch := range chains {
		writeLenBytes(h, ch.Entry)
		writeLenBytes(h, ch.Exit)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

func digestProbeSink(s *bundle.ProbeSink) [sha256.Size]byte {
	h := sha256.New()
	if s == nil {
		_, _ = h.Write([]byte{0})
	} else {
		var hdr [3]byte
		hdr[0] = 1
		binary.LittleEndian.PutUint16(hdr[1:], s.Port)
		_, _ = h.Write(hdr[:])
		writeLenBytes(h, s.Address)
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(s.Paths)))
		_, _ = h.Write(lenBuf[:])
		for _, p := range s.Paths {
			writeLenBytes(h, []byte(p))
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

func cloneOverlayChains(ov *compile.Overlay) []compile.Chain {
	if ov == nil || len(ov.Chains) == 0 {
		return nil
	}
	out := make([]compile.Chain, len(ov.Chains))
	for i, ch := range ov.Chains {
		out[i] = compile.Chain{
			Entry: bytes.Clone(ch.Entry),
			Exit:  bytes.Clone(ch.Exit),
		}
	}
	return out
}

func overlayChainsEqual(cloned []compile.Chain, ov *compile.Overlay) bool {
	if ov == nil {
		return len(cloned) == 0
	}
	if len(cloned) != len(ov.Chains) {
		return false
	}
	for i, ch := range ov.Chains {
		if !bytes.Equal(cloned[i].Entry, ch.Entry) || !bytes.Equal(cloned[i].Exit, ch.Exit) {
			return false
		}
	}
	return true
}

func probeSinkEqual(a, b *bundle.ProbeSink) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Port == b.Port && bytes.Equal(a.Address, b.Address) && slices.Equal(a.Paths, b.Paths)
}

func hasTimerPlan(st *compile.State) bool {
	for i := range st.Users {
		if st.Users[i].Interval > 0 {
			return true
		}
	}
	return false
}

func compilerKey(st *compile.State, sec SecretsSnapshot, nowMs int64) bundleCompilerKey {
	prevCredActive := sec.HasCredSecret && isPrevCredSecretActive(sec, nowMs)
	var prevCred [32]byte
	if prevCredActive {
		prevCred = *sec.PrevCredSecret
	}
	return bundleCompilerKey{
		state:           st,
		secretGen:       sec.SecretGen,
		gRotatedAtUnix:  sec.GRotatedAtUnix,
		gGraceSec:       sec.GGraceSec,
		hasCredSecret:   sec.HasCredSecret,
		credSecret:      sec.CredSecret,
		prevCredActive:  prevCredActive,
		prevCredSecret:  prevCred,
		hasPseudoSecret: sec.HasPseudoSecret,
		pseudoSecret:    sec.PseudoSecret,
	}
}

func (c *DefaultCompiler) bundleCompiler(st *compile.State, sec SecretsSnapshot, nowMs, nowUnixSec int64) (*cachedBundleCompiler, error) {
	key := compilerKey(st, sec, nowMs)
	if key.prevCredActive {
		sec.PrevCredSecret = &key.prevCredSecret
	}
	if entry := c.cachedBC.Load(); entry.matches(key, c.Overlay, c.ProbeSink, nowUnixSec) {
		return entry, nil
	}
	chains := cloneOverlayChains(c.Overlay)
	var ovSnap *compile.Overlay
	if c.Overlay != nil {
		ovSnap = &compile.Overlay{Chains: chains}
	}
	sinkSnap := cloneProbeSink(c.ProbeSink)
	hasTimer := hasTimerPlan(st)
	var timerSec int64
	if hasTimer {
		timerSec = nowUnixSec
	}
	fk := bcFlightKey{
		key:           key,
		overlayDigest: digestOverlayChains(chains),
		sinkDigest:    digestProbeSink(sinkSnap),
		timerSec:      timerSec,
	}

	c.buildMu.Lock()
	if entry := c.cachedBC.Load(); entry.matches(key, ovSnap, sinkSnap, nowUnixSec) {
		c.buildMu.Unlock()
		return entry, nil
	}
	if f, ok := c.buildFlights[fk]; ok {
		c.buildMu.Unlock()
		<-f.done
		return f.entry, f.err
	}
	if c.buildFlights == nil {
		c.buildFlights = make(map[bcFlightKey]*bcFlight)
	}
	c.buildGen++
	myGen := c.buildGen
	f := &bcFlight{done: make(chan struct{})}
	c.buildFlights[fk] = f
	c.buildMu.Unlock()

	var entry *cachedBundleCompiler
	var err error
	defer func() {
		c.buildMu.Lock()
		f.entry = entry
		f.err = err
		delete(c.buildFlights, fk)
		if err == nil && entry != nil && myGen == c.buildGen {
			c.cachedBC.Store(entry)
		}
		close(f.done)
		c.buildMu.Unlock()
	}()

	vin := defaultViewInput(bundle.VariantLogical)
	vin.ProbeSink = sinkSnap
	paths, pathErr := compile.ChainPaths(st, ovSnap)
	if pathErr != nil {
		err = fmt.Errorf("authority: chain paths: %w", pathErr)
		return nil, err
	}
	vin.Paths = paths
	issuerSec := issuerSecretsFromSnapshot(sec, nowMs)
	newBC := func() (*compile.BundleCompiler, error) {
		bc, bcErr := compile.NewBundleCompiler(st, issuerSec, vin, nowUnixSec)
		if bcErr != nil {
			return nil, fmt.Errorf("authority: new bundle compiler: %w", bcErr)
		}
		return bc, nil
	}
	bc, bcErr := newBC()
	if bcErr != nil {
		err = bcErr
		return nil, err
	}
	entry = &cachedBundleCompiler{
		key:          key,
		chains:       chains,
		probeSink:    vin.ProbeSink,
		hasTimerPlan: hasTimer,
		nowUnixSec:   nowUnixSec,
		idle:         []*compile.BundleCompiler{bc},
		maxIdle:      max(runtime.GOMAXPROCS(0)*2, 4),
		newBC:        newBC,
	}
	return entry, nil
}

// viewInput is defaultViewInput plus the chain paths of st and the probe
// sink.
func (c *DefaultCompiler) viewInput(st *compile.State, variant bundle.Variant) (compile.ViewInput, error) {
	in := defaultViewInput(variant)
	if c.ProbeSink != nil {
		ps := *c.ProbeSink
		ps.Address = bytes.Clone(ps.Address)
		ps.Paths = slices.Clone(ps.Paths)
		in.ProbeSink = &ps
	}
	paths, err := compile.ChainPaths(st, c.Overlay)
	if err != nil {
		return in, fmt.Errorf("authority: chain paths: %w", err)
	}
	in.Paths = paths
	return in, nil
}

// CompileBundle builds an unsigned NetworkBundle for a node or device audience.
func (c *DefaultCompiler) CompileBundle(_ context.Context, req BundleRequest) (*bundle.NetworkBundle, error) {
	if c.Rand == nil {
		return nil, errors.New("authority: nil random reader on DefaultCompiler")
	}
	if req.OplogState == nil {
		return nil, errors.New("authority: nil oplog state")
	}
	switch req.Audience.Kind {
	case bundle.AudienceNode:
		return c.compileNodeBundle(req)
	case bundle.AudienceDevice:
		return c.compileDeviceBundle(req)
	default:
		return nil, fmt.Errorf("authority: unknown audience kind %d", req.Audience.Kind)
	}
}

func (c *DefaultCompiler) compileNodeBundle(req BundleRequest) (*bundle.NetworkBundle, error) {
	if len(req.Audience.ID) != 32 {
		return nil, errors.New("authority: node_id must be 32 bytes")
	}
	nodeID := req.Audience.ID
	ek := oplog.EntityKey{Type: oplog.EntityNode, ID: string(nodeID)}
	fields, ok := req.OplogState.Entities[ek]
	if !ok {
		return nil, errors.New("authority: target node not found in state")
	}
	var boxPubRaw []byte
	if raw, has := fields[oplog.NodeBoxKey]; has {
		if err := cbor.Unmarshal(raw, &boxPubRaw); err != nil {
			return nil, fmt.Errorf("authority: decode node box_key: %w", err)
		}
	}
	var boxPK crypto.BoxPublicKey
	if len(boxPubRaw) == crypto.BoxKeySize {
		copy(boxPK[:], boxPubRaw)
	}

	nowMs := hlc.FromUint64(req.NowHLC).Physical()
	var nodeKeys []bundle.NodeKeyBox
	if req.Secrets.HasCredSecret && len(boxPubRaw) == crypto.BoxKeySize {
		if isPrevCredSecretActive(req.Secrets, nowMs) {
			rawPrev, err := creds.NodeKey(req.Secrets.PrevCredSecret[:], nodeID)
			if err != nil {
				return nil, err
			}
			var knPrev [bundle.NodeKeySize]byte
			copy(knPrev[:], rawPrev)
			nkPrev, err := bundle.SealNodeKey(c.Rand, boxPK, req.NetworkID[:], nodeID, req.Secrets.SecretGen-1, knPrev)
			clear(knPrev[:])
			if err != nil {
				return nil, err
			}
			nodeKeys = append(nodeKeys, nkPrev)
		}
		rawCur, err := creds.NodeKey(req.Secrets.CredSecret[:], nodeID)
		if err != nil {
			return nil, err
		}
		var kn [bundle.NodeKeySize]byte
		copy(kn[:], rawCur)
		nk, err := bundle.SealNodeKey(c.Rand, boxPK, req.NetworkID[:], nodeID, req.Secrets.SecretGen, kn)
		clear(kn[:])
		if err != nil {
			return nil, err
		}
		nodeKeys = append(nodeKeys, nk)
	}

	st, err := compiledStateOf(req.OplogState, req.CompiledState)
	if err != nil {
		return nil, err
	}

	var nodeSlots *bundle.NodeSlots
	if req.Secrets.HasPseudoSecret {
		nowUnixSec := nowMs / 1000
		var slots *bundle.NodeSlots
		if req.CompiledState != nil {
			slots, err = c.compiledNodeSlots(req.CompiledState, req.Secrets, nowMs, nodeID, nowUnixSec)
		} else {
			slots, err = compile.NodeSlots(st, issuerSecretsFromSnapshot(req.Secrets, nowMs), nodeID, nowUnixSec)
		}
		if err != nil {
			return nil, fmt.Errorf("authority: compile node slots: %w", err)
		}
		nodeSlots = slots
	}

	seats, err := c.gatewaySeats(req)
	if err != nil {
		return nil, fmt.Errorf("authority: gateway seats: %w", err)
	}
	var pk *crypto.BoxPublicKey
	if len(boxPubRaw) == crypto.BoxKeySize {
		pk = &boxPK
	}
	extCreds, err := c.nodeExtCreds(req, seats, st, nodeID, pk)
	if err != nil {
		return nil, err
	}

	nodeOps := req.RawOps
	if !req.preFilteredNodeOps {
		nodeOps = filterNodeOps(req.RawOps)
	}

	return &bundle.NetworkBundle{
		Version:       1,
		NetworkID:     bytes.Clone(req.NetworkID[:]),
		Audience:      bundle.Audience{Kind: bundle.AudienceNode, ID: bytes.Clone(nodeID)},
		Seq:           req.Seq,
		Created:       req.NowHLC,
		NotAfter:      req.NotAfter,
		Chain:         req.Chain,
		ChainHead:     bytes.Clone(req.ChainHead[:]),
		Ops:           nodeOps,
		NodeKeys:      nodeKeys,
		NodeSlots:     nodeSlots,
		NodeExtCreds:  extCreds,
		AuthorityList: bytes.Clone(req.AuthorityList),
	}, nil
}

// filterNodeOps builds the op list sent to a node using a strict allowlist:
// only EntityNetwork, EntityNode and EntityTransportProfile ops are kept. All
// other entity types (including EntityUser, EntityDevice, EntityAuthorityList,
// resource-layer entities, and any future unknown entity types) are dropped so
// user identities can never leak into node bundles and AuthorityList ops never
// appear in Ops (spec/bundle §4). AwgLease ops are dropped too: their history
// grows without bound, and the node takes its current AWG peers from NodeSlots
// (spec/bundle §4.1.1). Nodes learn users only via NodeSlots and ext creds via
// NodeExtCreds.
func filterNodeOps(rawOps [][]byte) [][]byte {
	var nodeOps [][]byte
	for _, raw := range rawOps {
		op, err := oplog.Decode(raw)
		if err != nil {
			continue
		}
		switch op.Body.Entity.Type {
		case oplog.EntityNetwork, oplog.EntityNode, oplog.EntityTransportProfile:
			nodeOps = append(nodeOps, raw)
		}
	}
	return nodeOps
}

func (c *DefaultCompiler) compileDeviceBundle(req BundleRequest) (*bundle.NetworkBundle, error) {
	devID := req.Audience.ID
	ek := oplog.EntityKey{Type: oplog.EntityDevice, ID: string(devID)}
	fields, ok := req.OplogState.Entities[ek]
	if !ok {
		return nil, errors.New("authority: device not found in state")
	}
	var boxPubRaw, userID []byte
	var manual bool
	if raw, has := fields[oplog.DeviceBoxKey]; has {
		_ = cbor.Unmarshal(raw, &boxPubRaw)
	}
	if raw, has := fields[oplog.DeviceUser]; has {
		_ = cbor.Unmarshal(raw, &userID)
	}
	if raw, has := fields[oplog.DeviceManual]; has {
		_ = cbor.Unmarshal(raw, &manual)
	}
	if manual {
		return nil, errors.New("authority: manual device cannot receive device bundle")
	}
	if len(boxPubRaw) != crypto.BoxKeySize {
		return nil, errors.New("authority: device missing valid box_key")
	}
	var boxPK crypto.BoxPublicKey
	copy(boxPK[:], boxPubRaw)

	st, err := compiledStateOf(req.OplogState, req.CompiledState)
	if err != nil {
		return nil, err
	}
	nowMs := hlc.FromUint64(req.NowHLC).Physical()
	nowUnixSec := nowMs / 1000
	seats, err := c.gatewaySeats(req)
	if err != nil {
		return nil, fmt.Errorf("authority: gateway seats: %w", err)
	}
	var view *bundle.ClientView
	var dc *bundle.DeviceCreds
	if len(seats) == 0 && req.CompiledState != nil {
		entry, bcErr := c.bundleCompiler(req.CompiledState, req.Secrets, nowMs, nowUnixSec)
		if bcErr != nil {
			return nil, bcErr
		}
		view, dc, err = entry.compile(devID)
	} else {
		var vin compile.ViewInput
		vin, err = c.viewInput(st, bundle.VariantLogical)
		if err != nil {
			return nil, err
		}
		vin.Gateway = seats
		view, dc, err = compile.DeviceBundle(st, issuerSecretsFromSnapshot(req.Secrets, nowMs), devID, vin, nowUnixSec)
	}
	if err != nil {
		return nil, fmt.Errorf("authority: compile device bundle: %w", err)
	}
	if req.Secrets.HasSubSecret && len(userID) == creds.UserIDSize {
		tokRaw, _, err := deriveBundleToken(req.Secrets.SubSecret[:], userID, devID)
		if err != nil {
			return nil, err
		}
		dc.BundleToken = tokRaw
	}
	// Devices receive the signed AuthorityList only inside SealedView
	// (ClientView field 11), never in NetworkBundle field 18 (ADR-0042).
	view.AuthorityList = bytes.Clone(req.AuthorityList)
	sealedView, err := bundle.SealDeviceView(c.Rand, boxPK, req.NetworkID[:], req.Seq, view)
	if err != nil {
		return nil, err
	}
	sealedCreds, err := bundle.SealDeviceCreds(c.Rand, boxPK, req.NetworkID[:], req.Seq, dc)
	if err != nil {
		return nil, err
	}
	return &bundle.NetworkBundle{
		Version:     1,
		NetworkID:   bytes.Clone(req.NetworkID[:]),
		Audience:    bundle.Audience{Kind: bundle.AudienceDevice, ID: bytes.Clone(devID)},
		Seq:         req.Seq,
		Created:     req.NowHLC,
		NotAfter:    req.NotAfter,
		Chain:       req.Chain,
		ChainHead:   bytes.Clone(req.ChainHead[:]),
		SealedView:  sealedView,
		DeviceCreds: sealedCreds,
	}, nil
}

// CompileSubscription renders a third-party client subscription payload.
func (c *DefaultCompiler) CompileSubscription(_ context.Context, req SubscriptionRequest) ([]byte, string, error) {
	if req.OplogState == nil {
		return nil, "", errors.New("authority: nil oplog state")
	}
	format := req.Format
	if format == "" {
		format = "links"
	}
	switch format {
	case "links", "xray", "singbox", "clash", "awg":
	default:
		return nil, "", fmt.Errorf("%w: %q", ErrBadFormat, format)
	}

	st, err := compiledStateOf(req.OplogState, req.CompiledState)
	if err != nil {
		return nil, "", err
	}
	devID := req.DeviceID
	if len(devID) == 0 {
		devID, err = resolveSubDeviceID(st, req.UserID)
		if err != nil {
			return nil, "", err
		}
	}
	nowMs := hlc.FromUint64(req.NowHLC).Physical()
	nowUnixSec := nowMs / 1000
	var view *bundle.ClientView
	var dc *bundle.DeviceCreds
	if req.CompiledState != nil {
		entry, bcErr := c.bundleCompiler(req.CompiledState, req.Secrets, nowMs, nowUnixSec)
		if bcErr != nil {
			return nil, "", bcErr
		}
		view, dc, err = entry.compile(devID)
	} else {
		var vin compile.ViewInput
		vin, err = c.viewInput(st, bundle.VariantLogical)
		if err != nil {
			return nil, "", err
		}
		view, dc, err = compile.DeviceBundle(st, issuerSecretsFromSnapshot(req.Secrets, nowMs), devID, vin, nowUnixSec)
	}
	if err != nil {
		return nil, "", fmt.Errorf("authority: compile subscription bundle: %w", err)
	}
	if format == "xray" || format == "clash" {
		payload, err := compile.RenderSubscription(view, dc, format)
		if err != nil {
			return nil, "", fmt.Errorf("authority: render %s subscription: %w", format, err)
		}
		if format == "xray" {
			return payload, "application/json; charset=utf-8", nil
		}
		return payload, "text/yaml; charset=utf-8", nil
	}
	sub, err := compile.Subscribe(view, dc)
	if err != nil {
		return nil, "", fmt.Errorf("authority: compile subscription: %w", err)
	}

	switch format {
	case "links":
		var buf bytes.Buffer
		for i, l := range sub.Links {
			if i > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(l)
		}
		payload := base64.StdEncoding.EncodeToString(buf.Bytes())
		return []byte(payload), "text/plain; charset=utf-8", nil
	case "singbox":
		return sub.SingBox, "application/json; charset=utf-8", nil
	case "awg":
		if len(sub.AWG) == 0 {
			return nil, "", errors.New("authority: no awg entries in subscription")
		}
		return []byte(sub.AWG[0].Conf), "text/plain; charset=utf-8", nil
	default:
		return nil, "", fmt.Errorf("%w: %q", ErrBadFormat, format)
	}
}

func compiledStateOf(ost *oplog.State, cached *compile.State) (*compile.State, error) {
	if cached != nil {
		return cached, nil
	}
	st, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		return nil, fmt.Errorf("authority: compile state: %w", err)
	}
	return st, nil
}

func resolveSubDeviceID(st *compile.State, userID []byte) ([]byte, error) {
	if len(userID) == 0 {
		return nil, errors.New("authority: missing user_id for subscription")
	}
	type cand struct {
		slot uint64
		id   []byte
	}
	var cands []cand
	for _, d := range st.Devices {
		if bytes.Equal(d.User, userID) {
			cands = append(cands, cand{slot: d.Slot, id: d.ID})
		}
	}
	if len(cands) == 0 {
		return nil, ErrNoActiveDevices
	}
	slices.SortFunc(cands, func(a, b cand) int {
		return cmp.Or(cmp.Compare(a.slot, b.slot), bytes.Compare(a.id, b.id))
	})
	return cands[0].id, nil
}

func issuerSecretsFromSnapshot(sec SecretsSnapshot, nowMs int64) compile.IssuerSecrets {
	cs := make(map[uint64][]byte, 2)
	if sec.HasCredSecret {
		cs[sec.SecretGen] = bytes.Clone(sec.CredSecret[:])
		if isPrevCredSecretActive(sec, nowMs) {
			cs[sec.SecretGen-1] = bytes.Clone(sec.PrevCredSecret[:])
		}
	}
	var pseudo []byte
	if sec.HasPseudoSecret {
		pseudo = bytes.Clone(sec.PseudoSecret[:])
	}
	return compile.IssuerSecrets{
		PseudoSecret: pseudo,
		CredSecrets:  cs,
		SecretGen:    sec.SecretGen,
		GRotatedAt:   sec.GRotatedAtUnix,
		GGrace:       sec.GGraceSec,
	}
}

func defaultViewInput(variant bundle.Variant) compile.ViewInput {
	return compile.ViewInput{
		Variant: variant,
		Bucket:  []byte("default"),
		Tactics: bundle.Tactics{
			SoftExpiryMs: 72 * 3600 * 1000,
			Probe: bundle.ProbeBudget{
				HandshakesPerHour: 12,
				BytesPerHour:      10 << 20,
				ParallelTLSPerSNI: 2,
				StaggerMs:         250,
				NewTLSIntervalMs:  60_000,
			},
			Switching: bundle.Switching{
				UpgradeGainPPM: 150_000,
				UpgradeHoldMs:  300_000,
				MinPathLifeMs:  600_000,
				FreezeMs:       15_000,
				MaxHops:        3,
			},
		},
	}
}
