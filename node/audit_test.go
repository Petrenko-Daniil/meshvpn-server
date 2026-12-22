package node

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/netip"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
)

type auditClock struct {
	ms atomic.Int64
}

func newAuditClock(ms int64) *auditClock {
	c := &auditClock{}
	c.ms.Store(ms)
	return c
}

func (c *auditClock) Now() int64 { return c.ms.Load() }
func (c *auditClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type auditRand struct{}

func (auditRand) Uint64() uint64 { return 42 }
func (auditRand) IntN(int) int   { return 0 }
func (auditRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i + 1)
	}
	return len(p), nil
}

type auditEngine struct {
	mu       gosync.Mutex
	applied  []corenode.DesiredNode
	failNext error
	onApply  func(corenode.DesiredNode)
}

func (e *auditEngine) Apply(_ context.Context, d corenode.DesiredNode) error {
	e.mu.Lock()
	err := e.failNext
	e.failNext = nil
	cb := e.onApply
	if err == nil {
		e.applied = append(e.applied, d.Clone())
	}
	e.mu.Unlock()
	if cb != nil {
		cb(d.Clone())
	}
	return err
}
func (e *auditEngine) KillSessions(context.Context, string) (int, error) { return 0, nil }
func (e *auditEngine) Sessions(context.Context) ([]corenode.SessionInfo, error) {
	return nil, nil
}
func (e *auditEngine) Close() error { return nil }

type auditCompiler struct {
	mu       gosync.Mutex
	seenKeys []map[uint64][bundle.NodeKeySize]byte
	nextUnix int64
	failNext error
}

func (c *auditCompiler) CompileNode(_ context.Context, ver *bundle.Verified, nodeKeys map[uint64][bundle.NodeKeySize]byte, _ int64) (CompileResult, error) {
	cp := make(map[uint64][bundle.NodeKeySize]byte, len(nodeKeys))
	for g, k := range nodeKeys {
		cp[g] = k
	}
	c.mu.Lock()
	c.seenKeys = append(c.seenKeys, cp)
	err := c.failNext
	c.failNext = nil
	next := c.nextUnix
	c.mu.Unlock()
	if err != nil {
		return CompileResult{}, err
	}
	return CompileResult{
		Desired: corenode.DesiredNode{
			NodeID:       strings.Repeat("11", 32),
			Generation:   ver.Bundle.Seq,
			BundleDigest: ver.BundleHash,
			Inbounds: []corenode.Inbound{{
				Tag:        "hy2",
				Transport:  corenode.Hysteria2,
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				ListenPort: 4443,
				Params:     corenode.TransportParams{Hysteria2: &corenode.Hysteria2Params{Cert: "hy2/tls"}},
			}},
		},
		NextChangeUnix: next,
	}, nil
}

type auditBundleEnv struct {
	netID    chain.Hash
	nodeID   [32]byte
	nodeSign crypto.PrivateKey
	boxSK    crypto.BoxPrivateKey
	boxPK    crypto.BoxPublicKey
	issuer   crypto.PrivateKey
	issKID   chain.KeyID
	chainRaw [][]byte
	chainHd  chain.Hash
}

func newAuditBundleEnv(t *testing.T) *auditBundleEnv {
	t.Helper()
	mkKey := func(b byte) crypto.PrivateKey {
		k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{b}, crypto.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	mkDef := func(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	root := mkKey(0x61)
	issuer := mkKey(0x62)
	nodeSign := mkKey(0x63)
	var boxSK crypto.BoxPrivateKey
	copy(boxSK[:], bytes.Repeat([]byte{0x64}, 32))
	nodePub := nodeSign.Public()
	nidBytes, err := creds.NodeID(nodePub[:])
	if err != nil {
		t.Fatal(err)
	}
	var nodeID [32]byte
	copy(nodeID[:], nidBytes)

	gen := &chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: mkDef(root, chain.RoleRoot, 100, chain.ScopeChain), Params: &chain.Params{NetworkName: "audit", ChainThreshold: 100}, Created: 1000}
	if err := gen.Sign(root); err != nil {
		t.Fatal(err)
	}
	genRaw, err := gen.Encode()
	if err != nil {
		t.Fatal(err)
	}
	netID, err := gen.Hash()
	if err != nil {
		t.Fatal(err)
	}
	addIss := &chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: netID[:], Key: mkDef(issuer, chain.RoleService, 0, "bundle:issue"), Created: 1001}
	if err := addIss.Sign(root); err != nil {
		t.Fatal(err)
	}
	addRaw, err := addIss.Encode()
	if err != nil {
		t.Fatal(err)
	}
	hd, err := addIss.Hash()
	if err != nil {
		t.Fatal(err)
	}
	issPub := issuer.Public()
	return &auditBundleEnv{
		netID:    netID,
		nodeID:   nodeID,
		nodeSign: nodeSign,
		boxSK:    boxSK,
		boxPK:    boxSK.Public(),
		issuer:   issuer,
		issKID:   chain.KeyIDOf(chain.KeyTypeEd25519, issPub[:]),
		chainRaw: [][]byte{genRaw, addRaw},
		chainHd:  hd,
	}
}

func (e *auditBundleEnv) makeResp(t *testing.T, seq uint64, nowMs int64, keyGen uint64, keyByte byte, gRotatedAt, gGrace uint64) *sync.GetBundleResponse {
	t.Helper()
	var kn [bundle.NodeKeySize]byte
	for i := range kn {
		kn[i] = keyByte
	}
	nkBox, err := bundle.SealNodeKey(auditRand{}, e.boxPK, e.netID[:], e.nodeID[:], keyGen, kn)
	if err != nil {
		t.Fatal(err)
	}
	b := &bundle.NetworkBundle{
		Version:   1,
		NetworkID: bytes.Clone(e.netID[:]),
		Audience:  bundle.Audience{Kind: bundle.AudienceNode, ID: bytes.Clone(e.nodeID[:])},
		Seq:       seq,
		Created:   hlc.New(nowMs, 0).Uint64(),
		NotAfter:  hlc.New(nowMs+3_600_000, 0).Uint64(),
		ChainHead: bytes.Clone(e.chainHd[:]),
		Chain:     e.chainRaw,
		NodeKeys:  []bundle.NodeKeyBox{nkBox},
		NodeSlots: &bundle.NodeSlots{
			SecretGen:  keyGen,
			GRotatedAt: gRotatedAt,
			GGrace:     gGrace,
		},
	}
	bh, err := b.Hash()
	if err != nil {
		t.Fatal(err)
	}
	sig := e.issuer.Sign(bundle.SigMsg(bh))
	b.Signatures = []chain.Signature{{KeyID: bytes.Clone(e.issKID[:]), Sig: bytes.Clone(sig[:])}}
	raw, err := cbor.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var opsDig [32]byte
	opsDig[0] = byte(seq & 0xff)
	return &sync.GetBundleResponse{
		Status:    sync.BundleOK,
		Bundle:    raw,
		ChainHead: bytes.Clone(e.chainHd[:]),
		OpsDigest: opsDig[:],
	}
}

func (e *auditBundleEnv) newDaemon(t *testing.T, clk *auditClock, eng corenode.ServerEngine, comp Compiler) *Daemon {
	t.Helper()
	d, err := NewDaemon(Config{
		NetworkID:    e.netID,
		NodeID:       e.nodeID,
		SignKey:      e.nodeSign,
		BoxKey:       e.boxSK,
		Authorities:  []config.AuthorityPeer{{URL: "https://127.0.0.1:1"}},
		PollInterval: 30 * time.Second,
		Engine:       eng,
		Compiler:     comp,
		Clock:        clk,
		Rand:         auditRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestProcessBundlePreservesActiveKeysOnApplyFailure reproduces daemon.go:330:
// activeKeys was mutated before CompileNode/Validate/Engine.Apply succeeded,
// wiping the old bundle's key when a newer bundle failed to apply.
func TestProcessBundlePreservesActiveKeysOnApplyFailure(t *testing.T) {
	t.Parallel()
	env := newAuditBundleEnv(t)
	nowMs := int64(1_700_000_000_000)
	clk := newAuditClock(nowMs)
	eng := &auditEngine{}
	comp := &auditCompiler{}
	d := env.newDaemon(t, clk, eng, comp)
	defer func() { _ = d.Close() }()

	// Apply seq 1 with key gen 1 (byte 0xA1).
	r1 := env.makeResp(t, 1, nowMs, 1, 0xA1, 0, 0)
	if err := d.processBundle(context.Background(), r1); err != nil {
		t.Fatalf("processBundle seq 1: %v", err)
	}

	// Seq 2 carries only key gen 2 (byte 0xB2) and fails Engine.Apply.
	eng.failNext = errors.New("apply boom")
	r2 := env.makeResp(t, 2, nowMs+1000, 2, 0xB2, 0, 0)
	if err := d.processBundle(context.Background(), r2); err == nil {
		t.Fatal("expected processBundle seq 2 to fail")
	}

	d.mu.Lock()
	_, hasGen1 := d.activeKeys[1]
	_, hasGen2 := d.activeKeys[2]
	localSeq := d.local.Seq
	d.mu.Unlock()
	if localSeq != 1 {
		t.Fatalf("local.Seq = %d, want 1", localSeq)
	}
	if !hasGen1 || hasGen2 {
		t.Fatalf("activeKeys corrupted on failed apply: hasGen1=%v hasGen2=%v, want true/false", hasGen1, hasGen2)
	}
}

// TestNextWakeDelayBackoffOnRecomputeFailureAndOverflow reproduces daemon.go:216:
// failed recomputeIfDue left nextChangeUnix <= nowSec so nextWakeDelay clamped
// to 10 ms (retry storm), and large nextChangeUnix overflowed int64 ms to negative.
func TestNextWakeDelayBackoffOnRecomputeFailureAndOverflow(t *testing.T) {
	t.Parallel()
	env := newAuditBundleEnv(t)
	nowMs := int64(1_700_000_000_000)
	nowSec := nowMs / 1000
	clk := newAuditClock(nowMs)
	eng := &auditEngine{}
	comp := &auditCompiler{nextUnix: nowSec + 5}
	d := env.newDaemon(t, clk, eng, comp)
	defer func() { _ = d.Close() }()

	if err := d.processBundle(context.Background(), env.makeResp(t, 1, nowMs, 1, 0xA1, 0, 0)); err != nil {
		t.Fatalf("processBundle: %v", err)
	}

	// Advance past nextChangeUnix and fail recomputeIfDue.
	clk.ms.Store((nowSec + 10) * 1000)
	comp.mu.Lock()
	comp.failNext = errors.New("compile boom")
	comp.mu.Unlock()
	if err := d.recomputeIfDue(context.Background()); err == nil {
		t.Fatal("expected recomputeIfDue error")
	}
	if got := d.nextWakeDelay(); got < 30*time.Second {
		t.Fatalf("nextWakeDelay after failed recompute = %v, want >= 30s (no 10ms storm)", got)
	}

	// Large nextChangeUnix must not overflow int64 ms into a 10 ms delay.
	d2 := env.newDaemon(t, clk, &auditEngine{}, &auditCompiler{})
	defer func() { _ = d2.Close() }()
	d2.mu.Lock()
	d2.nextChangeUnix = math.MaxInt64
	d2.mu.Unlock()
	if got := d2.nextWakeDelay(); got < 30*time.Second {
		t.Fatalf("nextWakeDelay with MaxInt64 = %v, want >= 30s", got)
	}
}

// TestPruneAndNextChangeUint64Overflow reproduces daemon.go:451,478:
// GRotatedAt + GGrace overflow wrapped to a small number, dropping K_N[g-1] early.
func TestPruneAndNextChangeUint64Overflow(t *testing.T) {
	t.Parallel()
	env := newAuditBundleEnv(t)
	nowMs := int64(1_700_000_000_000)
	nowSec := nowMs / 1000
	clk := newAuditClock(nowMs)
	d := env.newDaemon(t, clk, &auditEngine{}, &auditCompiler{})
	defer func() { _ = d.Close() }()

	d.activeKeys[1] = [bundle.NodeKeySize]byte{0xAA}
	ns := &bundle.NodeSlots{
		SecretGen:  2,
		GRotatedAt: uint64(nowSec) - 10, //nolint:gosec // test timestamp
		GGrace:     math.MaxUint64,
	}
	d.pruneExpiredKeysLocked(ns, nowSec)
	if _, ok := d.activeKeys[1]; !ok {
		t.Fatal("pruneExpiredKeysLocked wrapped uint64 and dropped K_N[1] prematurely")
	}
	if got := computeNextChangeUnix(ns, 0, nowSec); got != 0 {
		t.Fatalf("computeNextChangeUnix wrapped to %d, want 0", got)
	}
}

// TestConcurrentProcessBundleNoRegressionAndBoxKeyRace reproduces:
// 1. Out-of-order concurrent processBundle regressing seq 3 back to seq 2.
// 2. Data race on d.cfg.BoxKey between processBundle and Close().
func TestConcurrentProcessBundleNoRegressionAndBoxKeyRace(t *testing.T) {
	t.Parallel()
	env := newAuditBundleEnv(t)
	nowMs := int64(1_700_000_000_000)
	clk := newAuditClock(nowMs)
	eng := &auditEngine{}
	comp := &auditCompiler{}
	d := env.newDaemon(t, clk, eng, comp)
	defer func() { _ = d.Close() }()

	r2 := env.makeResp(t, 2, nowMs, 1, 0xA2, 0, 0)
	r3 := env.makeResp(t, 3, nowMs+1000, 1, 0xA3, 0, 0)

	// Hold seq 2 inside Engine.Apply while seq 3 runs concurrently.
	seq2Entered := make(chan struct{})
	releaseSeq2 := make(chan struct{})
	var once syncOnceHelper
	eng.onApply = func(dn corenode.DesiredNode) {
		if dn.Generation == 2 {
			once.Do(func() {
				close(seq2Entered)
				<-releaseSeq2
			})
		}
	}

	errCh := make(chan error, 2)
	go func() { errCh <- d.processBundle(context.Background(), r2) }()
	<-seq2Entered
	seq3Done := make(chan error, 1)
	go func() { seq3Done <- d.processBundle(context.Background(), r3) }()
	// Give seq 3 a chance to race past seq 2 if processBundle is unserialized.
	time.Sleep(30 * time.Millisecond)
	close(releaseSeq2)
	if err := <-errCh; err != nil {
		t.Fatalf("seq 2 processBundle: %v", err)
	}
	if err := <-seq3Done; err != nil {
		t.Fatalf("seq 3 processBundle: %v", err)
	}

	d.mu.Lock()
	localSeq := d.local.Seq
	d.mu.Unlock()
	if localSeq != 3 {
		t.Fatalf("local.Seq = %d, want 3", localSeq)
	}

	// Test race between processBundle reading BoxKey and Close zeroizing it.
	d2 := env.newDaemon(t, clk, &auditEngine{}, &auditCompiler{})
	r4 := env.makeResp(t, 4, nowMs+2000, 1, 0xA4, 0, 0)
	var wg gosync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = d2.processBundle(context.Background(), r4)
	}()
	go func() {
		defer wg.Done()
		_ = d2.Close()
	}()
	wg.Wait()
}

type syncOnceHelper struct{ gosync.Once }
