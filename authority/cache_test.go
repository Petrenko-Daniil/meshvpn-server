package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedClock struct {
	ms atomic.Int64
}

func newFixedClock(ms int64) *fixedClock {
	c := &fixedClock{}
	c.ms.Store(ms)
	return c
}

func (c *fixedClock) Now() int64                        { return c.ms.Load() }
func (c *fixedClock) Set(ms int64)                      { c.ms.Store(ms) }
func (c *fixedClock) Advance(d time.Duration)           { c.ms.Add(d.Milliseconds()) }
func (c *fixedClock) AfterFunc(int64, func()) env.Timer { return nil }

type countingStore struct {
	sync.Store
	oplogStateCalls atomic.Int64
}

func (s *countingStore) OplogState(now hlc.Timestamp) (*oplog.State, error) {
	s.oplogStateCalls.Add(1)
	return s.Store.OplogState(now)
}

func (s *countingStore) OplogStateSnapshot(now hlc.Timestamp) (*oplog.State, error) {
	s.oplogStateCalls.Add(1)
	return s.Store.OplogStateSnapshot(now)
}

type recordingCompiler struct {
	inner           Compiler
	mu              gosync.Mutex
	bundleStates    []*compile.State
	subStates       []*compile.State
	compileSubCalls int
}

func (c *recordingCompiler) CompileBundle(ctx context.Context, req BundleRequest) (*bundle.NetworkBundle, error) {
	c.mu.Lock()
	c.bundleStates = append(c.bundleStates, req.CompiledState)
	c.mu.Unlock()
	return c.inner.CompileBundle(ctx, req)
}

func (c *recordingCompiler) CompileSubscription(ctx context.Context, req SubscriptionRequest) ([]byte, string, error) {
	c.mu.Lock()
	c.compileSubCalls++
	c.subStates = append(c.subStates, req.CompiledState)
	c.mu.Unlock()
	return c.inner.CompileSubscription(ctx, req)
}

type opBuilder struct {
	tn       *testNet
	adminKID []byte
	seq      uint64
	prev     []byte
}

func newOpBuilder(tn *testNet, startSeq uint64, prevHash []byte) *opBuilder {
	pub := tn.admin.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	return &opBuilder{
		tn:       tn,
		adminKID: kid[:],
		seq:      startSeq,
		prev:     bytes.Clone(prevHash),
	}
}

func (b *opBuilder) ingest(tb testing.TB, st sync.Store, entType uint8, entID []byte, action uint8, tsMs int64, fields map[uint64]any) {
	tb.Helper()
	b.seq++
	f := make(map[uint64]cbor.RawMessage, len(fields))
	for k, v := range fields {
		raw, err := cbor.Marshal(v)
		if err != nil {
			tb.Fatal(err)
		}
		f[k] = raw
	}
	op := &oplog.Op{
		Version:      1,
		Network:      b.tn.netID[:],
		Author:       oplog.SignerID{Key: b.adminKID, Incarnation: 1},
		Seq:          b.seq,
		PrevByAuthor: b.prev,
		TrustHead:    b.tn.head[:],
		Time:         hlc.New(tsMs, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: entType, ID: entID},
			Action: action,
			Fields: f,
		},
	}
	if err := op.Sign(b.tn.admin); err != nil {
		tb.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		tb.Fatal(err)
	}
	h, err := op.Hash()
	if err != nil {
		tb.Fatal(err)
	}
	b.prev = h[:]
	if _, err := st.IngestOp(b.tn.netID, raw); err != nil {
		tb.Fatalf("IngestOp seq=%d: %v", b.seq, err)
	}
}

func lastOpHash(tb testing.TB, tn *testNet) []byte {
	tb.Helper()
	op, err := oplog.Decode(tn.initialOps[len(tn.initialOps)-1])
	if err != nil {
		tb.Fatal(err)
	}
	h, err := op.Hash()
	if err != nil {
		tb.Fatal(err)
	}
	return h[:]
}

type scaledFixture struct {
	tn      *testNet
	store   *countingStore
	srv     *Server
	clk     *fixedClock
	builder *opBuilder
	users   [][]byte
	devices [][]byte
	devUser map[string][]byte
}

func newScaledFixture(tb testing.TB, numDevices int) *scaledFixture {
	tb.Helper()
	tn := newTestNet(&testing.T{})
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(&testing.T{}, tn, true)
	b := newOpBuilder(tn, 5, lastOpHash(tb, tn))

	const numUsers = 100
	users := make([][]byte, 0, numUsers)
	for i := range numUsers {
		uid := make([]byte, creds.UserIDSize)
		uid[0] = 0x55
		binary.BigEndian.PutUint32(uid[12:], uint32(i+1))
		b.ingest(tb, ms, oplog.EntityUser, uid, oplog.ActionPut, baseMs+int64(i), map[uint64]any{
			oplog.UserStatus:  uint64(1),
			oplog.UserCredGen: uint64(0),
		})
		users = append(users, uid)
	}

	devices := make([][]byte, 0, numDevices)
	devUser := make(map[string][]byte, numDevices)
	for i := range numDevices {
		uid := users[i%len(users)]
		did := fmt.Appendf(nil, "bulk-dev-%04d", i)
		b.ingest(tb, ms, oplog.EntityDevice, did, oplog.ActionPut, baseMs+int64(numUsers+i), map[uint64]any{
			oplog.DeviceUser:    uid,
			oplog.DeviceBoxKey:  tn.deviceBoxPK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(i / len(users)),
			oplog.DeviceSlotGen: uint64(0),
		})
		devices = append(devices, did)
		devUser[string(did)] = uid
	}

	cs := &countingStore{Store: ms}
	highRule := sync.RateLimitRule{RatePerMin: 1_000_000, Burst: 10_000}
	highLimits := sync.RateLimits{
		SubmitOpAdmin:             highRule,
		SubmitOpPeer:              highRule,
		SyncDigest:                highRule,
		SyncOps:                   highRule,
		GetBundle:                 highRule,
		GetBundleChallenge:        highRule,
		GetBundleChallengePreAuth: highRule,
		GetSubscription:           highRule,
		Health:                    highRule,
	}
	rl := sync.NewRateLimiter(clk, highLimits)
	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             cs,
		Clock:             clk,
		Rand:              realRand{},
		RateLimiter:       rl,
		PreAuthRateLimits: &highLimits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		tb.Fatal(err)
	}
	return &scaledFixture{
		tn:      tn,
		store:   cs,
		srv:     srv,
		clk:     clk,
		builder: b,
		users:   users,
		devices: devices,
		devUser: devUser,
	}
}

func TestTokenIndex1000DevicesAndInvalidRejection(t *testing.T) {
	t.Parallel()
	const numDevices = 1000
	fx := newScaledFixture(t, numDevices)
	rec := &recordingCompiler{inner: &DefaultCompiler{Rand: realRand{}}}
	fx.srv.cfg.Compiler = rec

	// Warm the snapshot cache.
	snap1, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snap1.compiledState == nil {
		t.Fatal("expected non-nil cached compile.State")
	}
	callsAfterWarm := fx.store.oplogStateCalls.Load()

	// Verify valid bundle token, user sub token, and device sub token.
	pickDev := fx.devices[777]
	pickUser := fx.devUser[string(pickDev)]
	_, validBundleTok, err := sync.BundleToken(fx.tn.secrets.SubSecret[:], pickUser, pickDev)
	if err != nil {
		t.Fatal(err)
	}
	_, validUserSubTok, err := sync.SubToken(fx.tn.secrets.SubSecret[:], pickUser, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, validDevSubTok, err := sync.SubToken(fx.tn.secrets.SubSecret[:], pickUser, pickDev)
	if err != nil {
		t.Fatal(err)
	}

	gotAuth, ok := snap1.matchBundleToken(validBundleTok)
	if !ok || !bytes.Equal(gotAuth.deviceID, pickDev) {
		t.Fatalf("matchBundleToken(valid) = %+v, %v", gotAuth, ok)
	}
	gotU, gotD, ok := snap1.matchSubToken(validUserSubTok)
	if !ok || !bytes.Equal(gotU, pickUser) || len(gotD) != 0 {
		t.Fatalf("matchSubToken(user) = %x, %x, %v", gotU, gotD, ok)
	}
	gotU, gotD, ok = snap1.matchSubToken(validDevSubTok)
	if !ok || !bytes.Equal(gotU, pickUser) || !bytes.Equal(gotD, pickDev) {
		t.Fatalf("matchSubToken(device) = %x, %x, %v", gotU, gotD, ok)
	}

	// Mutating the returned deviceAuth must not corrupt the cached index.
	gotAuth.deviceID[0] ^= 0xff
	gotAuth2, ok := snap1.matchBundleToken(validBundleTok)
	if !ok || !bytes.Equal(gotAuth2.deviceID, pickDev) {
		t.Fatal("cached deviceAuth was mutated through caller reference")
	}

	// Reject many invalid tokens over HTTP without calling OplogState or
	// rebuilding the snapshot.
	handler := fx.srv.Handler()
	for i := range 50 {
		garbage := fmt.Sprintf("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%02d", i)
		if i%2 == 0 {
			garbage = fmt.Sprintf("bad-%d", i)
		}
		req := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+garbage, nil)
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		if rw.Code != http.StatusNotFound {
			t.Fatalf("sub garbage %q status = %d, want 404", garbage, rw.Code)
		}

		req2 := httptest.NewRequest(http.MethodPost, sync.PathGetBundleChallenge, bytes.NewReader(nil))
		req2.Header.Set("Content-Type", "application/cbor")
		req2.Header.Set("Authorization", "Bearer "+garbage)
		rw2 := httptest.NewRecorder()
		handler.ServeHTTP(rw2, req2)
		if rw2.Code != http.StatusUnauthorized {
			t.Fatalf("bundle challenge garbage %q status = %d, want 401", garbage, rw2.Code)
		}
	}
	if got := fx.store.oplogStateCalls.Load(); got != callsAfterWarm {
		t.Fatalf("OplogState called %d times during invalid token rejections", got-callsAfterWarm)
	}
	snap2, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snap2 != snap1 {
		t.Fatal("expected cached snapshot pointer to be reused on unchanged state")
	}

	// Repeated GetBundle calls reuse the exact same *compile.State pointer.
	ctx := context.Background()
	for _, dev := range fx.devices[:3] {
		resp, err := fx.srv.serveGetBundle(ctx, &sync.GetBundleRequest{
			Version:   1,
			NetworkID: fx.tn.netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: dev},
		})
		if err != nil || resp.Status != sync.BundleOK {
			t.Fatalf("serveGetBundle(%s) = %+v, %v", dev, resp, err)
		}
	}
	rec.mu.Lock()
	if len(rec.bundleStates) != 3 {
		t.Fatalf("len(bundleStates) = %d, want 3", len(rec.bundleStates))
	}
	for i, st := range rec.bundleStates {
		if st != snap1.compiledState {
			t.Fatalf("bundleStates[%d] did not reuse cached compile.State", i)
		}
	}
	rec.mu.Unlock()

	// Subscription lookup reuses the same *compile.State pointer too.
	subReq := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+validDevSubTok+"?format=singbox", nil)
	subRW := httptest.NewRecorder()
	handler.ServeHTTP(subRW, subReq)
	rec.mu.Lock()
	if rec.compileSubCalls != 1 || rec.subStates[0] != snap1.compiledState {
		t.Fatalf("CompileSubscription calls=%d reused=%v", rec.compileSubCalls, len(rec.subStates) > 0 && rec.subStates[0] == snap1.compiledState)
	}
	rec.mu.Unlock()

	// A log mutation invalidates the snapshot and yields a new *compile.State.
	fx.builder.ingest(t, fx.store, oplog.EntityDevice, fx.devices[0], oplog.ActionRevoke, fx.clk.Now()+1000, nil)
	snap3, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snap3 == snap1 || snap3.compiledState == snap1.compiledState {
		t.Fatal("expected snapshot and compile.State rebuild after oplog mutation")
	}
}

func TestTokenIndexInvalidationOnRevokeSuspendAndSecrets(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(t, tn, true)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         ms,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()

	_, bTok1, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	_, uSub1, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, dSub1, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	unknownTok := strings.Repeat("Z", bundleTokenEncodedLen)

	// Warm cache and confirm active tokens work.
	snap, err := srv.snapshot(clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.matchBundleToken(bTok1); !ok {
		t.Fatal("expected initial bundle token to match")
	}
	if _, _, ok := snap.matchSubToken(dSub1); !ok {
		t.Fatal("expected initial device sub token to match")
	}

	// Rotate secrets with a 60s g_grace window.
	oldSub := tn.secrets.SubSecret
	var newSub [32]byte
	if _, err := rand.Read(newSub[:]); err != nil {
		t.Fatal(err)
	}
	rotated := tn.secrets
	rotated.SecretGen = 2
	rotated.PrevSubSecret = &oldSub
	rotated.SubSecret = newSub
	rotated.GRotatedAtUnix = uint64(baseMs / 1000)
	rotated.GGraceSec = 60
	srv.UpdateSecrets(rotated)

	_, bTok2, err := sync.BundleToken(newSub[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	snapGrace, err := srv.snapshot(clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snapGrace.matchBundleToken(bTok1); !ok {
		t.Fatal("old token must still be accepted within g_grace")
	}
	if _, ok := snapGrace.matchBundleToken(bTok2); !ok {
		t.Fatal("new token must be accepted after rotation")
	}

	// Advance clock past g_grace: old token must be invalidated immediately.
	clk.Advance(60 * time.Second)
	snapExpired, err := srv.snapshot(clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snapExpired == snapGrace {
		t.Fatal("expected snapshot rebuild once g_grace elapsed")
	}
	if _, ok := snapExpired.matchBundleToken(bTok1); ok {
		t.Fatal("expired prev secret token must be rejected after g_grace")
	}
	if _, ok := snapExpired.matchBundleToken(bTok2); !ok {
		t.Fatal("current secret token must remain accepted after g_grace")
	}

	// Revoking the same secret generation via grace update invalidates cache.
	shortened := rotated
	shortened.GGraceSec = 0
	srv.UpdateSecrets(shortened)
	clk.Set(baseMs)
	snapShort, err := srv.snapshot(clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snapShort.matchBundleToken(bTok1); ok {
		t.Fatal("old token must be rejected immediately when GGraceSec is set to 0")
	}

	// Overflow guard for GGraceSec = math.MaxUint64.
	if !isPrevSubSecretActive(SecretsSnapshot{
		SecretGen:      2,
		PrevSubSecret:  &oldSub,
		GRotatedAtUnix: uint64(baseMs / 1000),
		GGraceSec:      math.MaxUint64,
	}, baseMs) {
		t.Fatal("expected prev sub secret active with MaxUint64 grace")
	}

	// Restore gen 1 secrets for revoke/suspend HTTP non-enumeration checks.
	srv.UpdateSecrets(tn.secrets)

	subStatus := func(tok string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+tok, nil)
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		return rw.Code, rw.Body.String()
	}
	bundleStatus := func(tok string) (int, []byte) {
		req := httptest.NewRequest(http.MethodPost, sync.PathGetBundleChallenge, bytes.NewReader(nil))
		req.Header.Set("Content-Type", "application/cbor")
		req.Header.Set("Authorization", "Bearer "+tok)
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		return rw.Code, rw.Body.Bytes()
	}

	unknownSubCode, unknownSubBody := subStatus(unknownTok)
	unknownBunCode, unknownBunBody := bundleStatus(unknownTok)

	// Revoke device: its bundle_token and device sub_token must match unknown.
	b.ingest(t, ms, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+1000, nil)
	if code, body := bundleStatus(bTok1); code != unknownBunCode || !bytes.Equal(body, unknownBunBody) {
		t.Fatalf("revoked device bundle challenge = (%d, %q), want (%d, %q)", code, body, unknownBunCode, unknownBunBody)
	}
	if code, body := subStatus(dSub1); code != unknownSubCode || body != unknownSubBody {
		t.Fatalf("revoked device sub = (%d, %q), want (%d, %q)", code, body, unknownSubCode, unknownSubBody)
	}

	// Suspend user: user-level sub_token must also match unknown.
	b.ingest(t, ms, oplog.EntityUser, tn.userID, oplog.ActionPut, clk.Now()+2000, map[uint64]any{
		oplog.UserStatus: uint64(2),
	})
	if code, body := subStatus(uSub1); code != unknownSubCode || body != unknownSubBody {
		t.Fatalf("suspended user sub = (%d, %q), want (%d, %q)", code, body, unknownSubCode, unknownSubBody)
	}
}

func TestTokenIndexInvalidationOnFutureOpThreshold(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	baseMs := time.Now().UnixMilli()
	clk := newFixedClock(baseMs)
	ms := loadStore(t, tn, true)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         ms,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, bTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	// Add a revoke op beyond oplog.MaxFutureMs so it is stored now but not
	// active until time advances.
	futureOpTime := baseMs + oplog.MaxFutureMs + 5_000
	b.ingest(t, ms, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, futureOpTime, nil)

	headBefore, _ := ms.ChainHead()
	opsBefore, _ := ms.OpsDigest()

	snapBefore, err := srv.snapshot(clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snapBefore.matchBundleToken(bTok); !ok {
		t.Fatal("device must remain valid before future revoke op activates")
	}

	// Advance clock across op.Time - oplog.MaxFutureMs without mutating the store.
	clk.Set(futureOpTime - oplog.MaxFutureMs + 1)
	headAfter, _ := ms.ChainHead()
	opsAfter, _ := ms.OpsDigest()
	if headAfter != headBefore || opsAfter != opsBefore {
		t.Fatal("expected ChainHead and OpsDigest to remain unchanged")
	}

	snapAfter, err := srv.snapshot(clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snapAfter == snapBefore {
		t.Fatal("expected snapshot invalidation when future revoke op becomes active")
	}
	if _, ok := snapAfter.matchBundleToken(bTok); ok {
		t.Fatal("device revoked by newly-active future op must be rejected")
	}
}

func TestFirstSeqPersistenceAcrossRestarts(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)
	dir := t.TempDir()

	newSrv := func(c Compiler) *Server {
		s, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         st,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			Compiler:      c,
			DataDir:       dir,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	ctx := context.Background()
	aud := sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID}
	get := func(s *Server, known *sync.GetBundleResponse) *sync.GetBundleResponse {
		t.Helper()
		req := &sync.GetBundleRequest{Version: 1, NetworkID: tn.netID[:], Audience: aud}
		if known != nil {
			req.KnownSeq, req.KnownChainHead, req.KnownOpsDigest = known.Seq, known.ChainHead, known.OpsDigest
		}
		resp, err := s.serveGetBundle(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// First issuance writes first_seq.db.
	sinkA := &bundle.ProbeSink{Address: []byte{192, 0, 2, 1}, Port: 18490}
	s1 := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkA})
	b1 := get(s1, nil)
	if b1.Status != sync.BundleOK {
		t.Fatalf("first GetBundle status = %d, want BundleOK", b1.Status)
	}
	metaPath := filepath.Join(dir, seqDBFileName)
	info, err := os.Stat(metaPath)
	if err != nil {
		t.Fatalf("stat %s: %v", seqDBFileName, err)
	}
	if runtime.GOOS != "windows" {
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", seqDBFileName, mode)
		}
	}

	// Restart with identical compile config: persisted firstSeq avoids rebuild.
	s2 := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkA})
	if got := get(s2, b1); got.Status != sync.BundleNotModified {
		t.Fatalf("GetBundle after restart with same config = %d, want BundleNotModified", got.Status)
	}

	// Restart with changed ProbeSink: resets persisted firstSeq (issue #22).
	sinkB := &bundle.ProbeSink{Address: []byte{192, 0, 2, 1}, Port: 18491}
	s3 := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB})
	b3 := get(s3, b1)
	if b3.Status != sync.BundleOK || b3.Seq <= b1.Seq {
		t.Fatalf("GetBundle after config change = status %d seq %d, want fresh bundle > %d", b3.Status, b3.Seq, b1.Seq)
	}

	// Restart with changed Overlay (chains/endpoint): resets persisted firstSeq (issue #22).
	entryID := bytes.Repeat([]byte{0x01}, 32)
	exitID := bytes.Repeat([]byte{0x02}, 32)
	ovA := &compile.Overlay{
		Nodes: []compile.OverlayNode{
			{ID: entryID, PublicKey: bytes.Repeat([]byte{0x11}, 32), ListenPort: 51820, Endpoint: netip.MustParseAddrPort("192.0.2.10:51820")},
			{ID: exitID, PublicKey: bytes.Repeat([]byte{0x22}, 32), ListenPort: 51820},
		},
		Chains: []compile.Chain{{Entry: entryID, Exit: exitID}},
	}
	s3a := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovA})
	b3a := get(s3a, b3)
	if b3a.Status != sync.BundleOK || b3a.Seq <= b3.Seq {
		t.Fatalf("GetBundle after overlay add = status %d seq %d, want fresh bundle > %d", b3a.Status, b3a.Seq, b3.Seq)
	}
	s3aRestart := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovA})
	if got := get(s3aRestart, b3a); got.Status != sync.BundleNotModified {
		t.Fatalf("GetBundle after restart with same overlay = %d, want BundleNotModified", got.Status)
	}
	ovB := &compile.Overlay{
		Nodes: []compile.OverlayNode{
			{ID: entryID, PublicKey: bytes.Repeat([]byte{0x11}, 32), ListenPort: 51820, Endpoint: netip.MustParseAddrPort("192.0.2.11:51820")},
			{ID: exitID, PublicKey: bytes.Repeat([]byte{0x22}, 32), ListenPort: 51820},
		},
		Chains: []compile.Chain{{Entry: entryID, Exit: exitID}},
	}
	s3b := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovB})
	b3b := get(s3b, b3a)
	if b3b.Status != sync.BundleOK || b3b.Seq <= b3a.Seq {
		t.Fatalf("GetBundle after overlay edit = status %d seq %d, want fresh bundle > %d", b3b.Status, b3b.Seq, b3a.Seq)
	}
	ovC := &compile.Overlay{Nodes: ovB.Nodes}
	s3c := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovC})
	b3c := get(s3c, b3b)
	if b3c.Status != sync.BundleOK || b3c.Seq <= b3b.Seq {
		t.Fatalf("GetBundle after overlay chain removal = status %d seq %d, want fresh bundle > %d", b3c.Status, b3c.Seq, b3b.Seq)
	}

	// InvalidateBundles persists the cleared threshold across restarts.
	s3c.InvalidateBundles()
	s4 := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovC})
	b4 := get(s4, b3c)
	if b4.Status != sync.BundleOK || b4.Seq <= b3c.Seq {
		t.Fatalf("GetBundle after InvalidateBundles + restart = status %d seq %d, want fresh bundle > %d", b4.Status, b4.Seq, b3c.Seq)
	}
	// Fresh bundle issued by s4 survives another restart.
	s5 := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovC})
	if got := get(s5, b4); got.Status != sync.BundleNotModified {
		t.Fatalf("GetBundle after restart with b4 = %d, want BundleNotModified", got.Status)
	}

	// Close active servers before corrupting/replacing the SQLite file.
	_ = s1.Close()
	_ = s2.Close()
	_ = s3.Close()
	_ = s3a.Close()
	_ = s3aRestart.Close()
	_ = s3b.Close()
	_ = s3c.Close()
	_ = s4.Close()
	_ = s5.Close()
	removeSeqDB := func() {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			_ = os.Remove(metaPath + suffix)
		}
	}

	// Corrupt file falls back gracefully to empty map.
	removeSeqDB()
	if err := os.WriteFile(metaPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	s6 := newSrv(&DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovC})
	if got := get(s6, b4); got.Status != sync.BundleOK {
		t.Fatalf("GetBundle after corrupt file = %d, want BundleOK", got.Status)
	}
	_ = s6.Close()

	// Mismatched NetworkID is ignored.
	removeSeqDB()
	var badNetID chain.Hash
	copy(badNetID[:], bytes.Repeat([]byte{0xee}, 32))
	comp := &DefaultCompiler{Rand: realRand{}, ProbeSink: sinkB, Overlay: ovC}
	otherStore, _, _, _ := openSeqStore(dir, badNetID, compileConfigDigest(comp), secretsConfigDigest(tn.secrets), s5.cfg.BundleTTL.Milliseconds(), s5.log)
	if otherStore == nil {
		t.Fatal("openSeqStore for mismatched network_id returned nil")
	}
	audKey := fmt.Sprintf("%d:%x", aud.Kind, aud.ID)
	if err := otherStore.ApplyBatch(seqBatch{
		secDigest: secretsConfigDigest(tn.secrets),
		upserts: map[string]seqRowUpdate{
			audKey: {firstSeq: 1, firstIssuedAt: clk.Now(), hasFirst: true, lastSeq: 1, hasLast: true},
		},
	}); err != nil {
		_ = otherStore.Close()
		t.Fatal(err)
	}
	if err := otherStore.Close(); err != nil {
		t.Fatal(err)
	}
	s7 := newSrv(comp)
	if got := get(s7, b4); got.Status != sync.BundleOK {
		t.Fatalf("GetBundle after mismatched network_id = %d, want BundleOK", got.Status)
	}

	// Concurrent GetBundle calls with DataDir must stay race-free.
	var wg gosync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s7.serveGetBundle(ctx, &sync.GetBundleRequest{
				Version: 1, NetworkID: tn.netID[:], Audience: aud,
			})
		}()
	}
	wg.Wait()
}

type hookedStore struct {
	sync.Store
	onOplogState  func()
	onStateDigest func()
}

func (s *hookedStore) OplogState(now hlc.Timestamp) (*oplog.State, error) {
	st, err := s.Store.OplogState(now)
	if s.onOplogState != nil {
		s.onOplogState()
	}
	return st, err
}

func (s *hookedStore) OplogStateSnapshot(now hlc.Timestamp) (*oplog.State, error) {
	st, err := s.Store.OplogStateSnapshot(now)
	if s.onOplogState != nil {
		s.onOplogState()
	}
	return st, err
}

func (s *hookedStore) StateDigest(now hlc.Timestamp) (crypto.Hash, error) {
	if s.onStateDigest != nil {
		s.onStateDigest()
	}
	return s.Store.StateDigest(now)
}

func TestSnapshotFailsClosedOnConcurrentMutations(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	ms := loadStore(t, tn, true)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	var calls atomic.Uint32
	hs := &hookedStore{
		Store: ms,
		onOplogState: func() {
			n := calls.Add(1)
			uid := make([]byte, creds.UserIDSize)
			uid[0] = 0x99
			binary.BigEndian.PutUint32(uid[12:], n)
			b.ingest(t, ms, oplog.EntityUser, uid, oplog.ActionPut, clk.Now()+int64(n), map[uint64]any{
				oplog.UserStatus:  uint64(1),
				oplog.UserCredGen: uint64(0),
			})
		},
	}

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         hs,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	snap, err := srv.snapshot(clk.Now())
	if !errors.Is(err, sync.ErrUnavailable) || snap != nil {
		t.Fatalf("snapshot under continuous writes = (%v, %v), want (nil, ErrUnavailable)", snap, err)
	}
	if got := calls.Load(); got != maxSnapshotRetries {
		t.Fatalf("OplogState calls = %d, want %d", got, maxSnapshotRetries)
	}
	srv.snapMu.RLock()
	cached := srv.snap
	srv.snapMu.RUnlock()
	if cached != nil {
		t.Fatal("failed snapshot must not populate cache")
	}
}

func TestSnapshotRechecksKeyOnCacheHitAndRotation(t *testing.T) {
	t.Parallel()
	newRotated := func(base SecretsSnapshot, baseMs int64) (SecretsSnapshot, [32]byte) {
		var newSub [32]byte
		if _, err := rand.Read(newSub[:]); err != nil {
			t.Fatal(err)
		}
		rot := base
		rot.SecretGen = base.SecretGen + 1
		rot.SubSecret = newSub
		rot.PrevSubSecret = nil
		if baseMs > 0 {
			rot.GRotatedAtUnix = uint64(baseMs / 1000)
		}
		rot.GGraceSec = 0
		return rot, newSub
	}

	t.Run("revoke_during_cache_hit_recheck", func(t *testing.T) {
		tn := newTestNet(t)
		baseMs := time.Now().UnixMilli()
		clk := newFixedClock(baseMs)
		ms := loadStore(t, tn, true)
		b := newOpBuilder(tn, 5, lastOpHash(t, tn))

		var armed atomic.Bool
		var digestCalls atomic.Int32
		hs := &hookedStore{
			Store: ms,
			onStateDigest: func() {
				if !armed.Load() {
					return
				}
				if digestCalls.Add(1) == 2 {
					armed.Store(false)
					b.ingest(t, ms, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+1000, nil)
				}
			},
		}
		srv, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         hs,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, bTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
		if err != nil {
			t.Fatal(err)
		}
		snap1, err := srv.snapshot(clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := snap1.matchBundleToken(bTok); !ok {
			t.Fatal("expected initial token to match")
		}

		armed.Store(true)
		snap2, err := srv.snapshot(clk.Now())
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		if snap2 == snap1 {
			t.Fatal("must not return stale cached snapshot after concurrent revoke")
		}
		if _, ok := snap2.matchBundleToken(bTok); ok {
			t.Fatal("revoked device token must not match returned snapshot")
		}
	})

	t.Run("rotate_during_cache_hit_recheck", func(t *testing.T) {
		tn := newTestNet(t)
		baseMs := time.Now().UnixMilli()
		clk := newFixedClock(baseMs)
		ms := loadStore(t, tn, true)
		rot, newSub := newRotated(tn.secrets, baseMs)

		var srv *Server
		var armed atomic.Bool
		var digestCalls atomic.Int32
		hs := &hookedStore{
			Store: ms,
			onStateDigest: func() {
				if !armed.Load() {
					return
				}
				if digestCalls.Add(1) == 2 {
					armed.Store(false)
					srv.UpdateSecrets(rot)
				}
			},
		}
		var err error
		srv, err = NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         hs,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, oldTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
		if err != nil {
			t.Fatal(err)
		}
		_, newTok, err := sync.BundleToken(newSub[:], tn.userID, tn.deviceID)
		if err != nil {
			t.Fatal(err)
		}
		snap1, err := srv.snapshot(clk.Now())
		if err != nil {
			t.Fatal(err)
		}

		armed.Store(true)
		snap2, err := srv.snapshot(clk.Now())
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		if snap2 == snap1 {
			t.Fatal("must not return stale cached snapshot after concurrent secret rotation")
		}
		if _, ok := snap2.matchBundleToken(oldTok); ok {
			t.Fatal("old secret token must be rejected after rotation")
		}
		if _, ok := snap2.matchBundleToken(newTok); !ok {
			t.Fatal("new secret token must match after rotation")
		}
	})

	t.Run("rotate_during_build_does_not_cache_stale", func(t *testing.T) {
		tn := newTestNet(t)
		baseMs := time.Now().UnixMilli()
		clk := newFixedClock(baseMs)
		ms := loadStore(t, tn, true)
		rot, newSub := newRotated(tn.secrets, baseMs)

		var srv *Server
		var once atomic.Bool
		hs := &hookedStore{
			Store: ms,
			onOplogState: func() {
				if once.CompareAndSwap(false, true) {
					srv.UpdateSecrets(rot)
				}
			},
		}
		var err error
		srv, err = NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         hs,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, oldTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
		if err != nil {
			t.Fatal(err)
		}
		_, newTok, err := sync.BundleToken(newSub[:], tn.userID, tn.deviceID)
		if err != nil {
			t.Fatal(err)
		}

		snap, err := srv.snapshot(clk.Now())
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		if _, ok := snap.matchBundleToken(oldTok); ok {
			t.Fatal("old secret token must be rejected")
		}
		if _, ok := snap.matchBundleToken(newTok); !ok {
			t.Fatal("new secret token must match")
		}
		srv.snapMu.RLock()
		cached := srv.snap
		srv.snapMu.RUnlock()
		if cached == nil || cached.key.secretsVer != srv.secretsVerAtomic.Load() {
			t.Fatalf("cached secretsVer mismatch: cached=%v cur=%d", cached, srv.secretsVerAtomic.Load())
		}
	})
}

func BenchmarkRejectInvalidBundleToken(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		b.Fatal(err)
	}
	tok := strings.Repeat("A", bundleTokenEncodedLen)
	b.ResetTimer()
	for b.Loop() {
		if _, ok := snap.matchBundleToken(tok); ok {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkRejectInvalidSubToken(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		b.Fatal(err)
	}
	tok := strings.Repeat("B", subTokenEncodedLen)
	b.ResetTimer()
	for b.Loop() {
		if _, _, ok := snap.matchSubToken(tok); ok {
			b.Fatal("unexpected match")
		}
	}
}

func TestNodeBundlePrevCredSecretGraceWindow(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 1)
	baseSec := fx.clk.Now() / 1000
	fx.clk.Set(baseSec * 1000)

	master := bytes.Repeat([]byte{0x77}, 32)
	prevCred, err := creds.CredSecret(master, fx.tn.netID[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	curCred, err := creds.CredSecret(master, fx.tn.netID[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	var prevArr [32]byte
	copy(prevArr[:], prevCred)

	rotated := fx.tn.secrets
	rotated.SecretGen = 2
	rotated.HasCredSecret = true
	rotated.PrevCredSecret = &prevArr
	copy(rotated.CredSecret[:], curCred)
	rotated.GRotatedAtUnix = uint64(baseSec) //nolint:gosec // Unix seconds from test clock
	rotated.GGraceSec = 60
	fx.srv.UpdateSecrets(rotated)

	fetchKeys := func(t *testing.T, atSec int64) map[uint64][]byte {
		t.Helper()
		fx.clk.Set(atSec * 1000)
		resp, err := fx.srv.serveGetBundle(context.Background(), &sync.GetBundleRequest{
			Version:   1,
			NetworkID: fx.tn.netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceNode, ID: fx.tn.nodeID[:]},
		})
		if err != nil || resp.Status != sync.BundleOK {
			t.Fatalf("serveGetBundle(at=%d) = %+v, %v", atSec, resp, err)
		}
		ver, err := bundle.Verify(resp.Bundle, bundle.Recipient{
			NetworkID: fx.tn.netID[:],
			Kind:      bundle.AudienceNode,
			ID:        fx.tn.nodeID[:],
			BoxKey:    fx.tn.nodeBoxSK[:],
		}, nil, hlc.New(fx.clk.Now(), 0).Uint64())
		if err != nil {
			t.Fatalf("bundle.Verify(at=%d): %v", atSec, err)
		}
		out := make(map[uint64][]byte, len(ver.NodeKeys))
		for _, nk := range ver.NodeKeys {
			k := nk.Key
			out[nk.Generation] = k[:]
		}
		return out
	}

	wantPrevKey, err := creds.NodeKey(prevCred, fx.tn.nodeID[:])
	if err != nil {
		t.Fatal(err)
	}
	wantCurKey, err := creds.NodeKey(curCred, fx.tn.nodeID[:])
	if err != nil {
		t.Fatal(err)
	}

	// Before expiry (last active second: rotated_at + grace - 1).
	if got := fetchKeys(t, baseSec+59); len(got) != 2 || !bytes.Equal(got[1], wantPrevKey) || !bytes.Equal(got[2], wantCurKey) {
		t.Fatalf("keys before expiry = %v, want gens 1 and 2 matching derived K_N", got)
	}
	if cs := issuerSecretsFromSnapshot(rotated, (baseSec+59)*1000).CredSecrets; len(cs) != 2 || !bytes.Equal(cs[1], prevCred) {
		t.Fatalf("issuerSecretsFromSnapshot before expiry missing prev gen: len=%d", len(cs))
	}

	// At exact expiry (exclusive bound: now == rotated_at + grace).
	if got := fetchKeys(t, baseSec+60); len(got) != 1 || !bytes.Equal(got[2], wantCurKey) {
		t.Fatalf("keys at exact expiry = %v, want only gen 2", got)
	}
	if cs := issuerSecretsFromSnapshot(rotated, (baseSec+60)*1000).CredSecrets; len(cs) != 1 {
		t.Fatalf("issuerSecretsFromSnapshot at exact expiry = %d entries, want 1", len(cs))
	}

	// After expiry.
	if got := fetchKeys(t, baseSec+120); len(got) != 1 || !bytes.Equal(got[2], wantCurKey) {
		t.Fatalf("keys after expiry = %v, want only gen 2", got)
	}

	// Zero grace immediately omits K_N[g-1].
	noGrace := rotated
	noGrace.GGraceSec = 0
	fx.srv.UpdateSecrets(noGrace)
	if got := fetchKeys(t, baseSec); len(got) != 1 || !bytes.Equal(got[2], wantCurKey) {
		t.Fatalf("keys with zero grace = %v, want only gen 2", got)
	}

	// Overflow guard for GGraceSec = math.MaxUint64.
	maxGrace := rotated
	maxGrace.GGraceSec = math.MaxUint64
	if !isPrevCredSecretActive(maxGrace, baseSec*1000) {
		t.Fatal("expected prev cred secret active with MaxUint64 grace")
	}
}

func BenchmarkLookupValidBundleToken(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		b.Fatal(err)
	}
	dev := fx.devices[500]
	_, tok, err := sync.BundleToken(fx.tn.secrets.SubSecret[:], fx.devUser[string(dev)], dev)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, ok := snap.matchBundleToken(tok); !ok {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkLookupValidSubToken(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		b.Fatal(err)
	}
	dev := fx.devices[500]
	_, tok, err := sync.SubToken(fx.tn.secrets.SubSecret[:], fx.devUser[string(dev)], dev)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, _, ok := snap.matchSubToken(tok); !ok {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkCompileDeviceBundle1000(b *testing.B) {
	fx := newScaledFixture(b, 1000)
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		b.Fatal(err)
	}
	ost, err := fx.store.OplogState(hlc.New(fx.clk.Now(), 0))
	if err != nil {
		b.Fatal(err)
	}
	nowHLC := hlc.New(fx.clk.Now(), 0).Uint64()
	compiler := &DefaultCompiler{Rand: realRand{}}
	ctx := context.Background()
	b.ResetTimer()
	var i int
	for b.Loop() {
		dev := fx.devices[i%len(fx.devices)]
		i++
		if _, err := compiler.CompileBundle(ctx, BundleRequest{
			NetworkID:     fx.tn.netID,
			Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: dev},
			Seq:           uint64(i),
			NowHLC:        nowHLC,
			NotAfter:      nowHLC + 1000,
			OplogState:    ost,
			CompiledState: snap.compiledState,
			Secrets:       fx.tn.secrets,
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDefaultCompilerBundleCompilerCache(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 20)
	compiler := &DefaultCompiler{Rand: realRand{}}
	fx.srv.cfg.Compiler = compiler
	ctx := context.Background()

	// Warm snapshot and compile bundles for two devices + one subscription.
	snap1, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, dev := range fx.devices[:2] {
		resp, err := fx.srv.serveGetBundle(ctx, &sync.GetBundleRequest{
			Version:   1,
			NetworkID: fx.tn.netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: dev},
		})
		if err != nil || resp.Status != sync.BundleOK {
			t.Fatalf("serveGetBundle(%s) = %+v, %v", dev, resp, err)
		}
	}
	bc1 := compiler.cachedBC.Load()
	if bc1 == nil {
		t.Fatal("expected cached BundleCompiler after device bundles")
	}
	if bc1.key.state != snap1.compiledState {
		t.Fatal("cached BundleCompiler did not bind to snap1.compiledState")
	}

	// Subscription shares the exact same cached BundleCompiler.
	ost, err := fx.store.OplogState(hlc.New(fx.clk.Now(), 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := compiler.CompileSubscription(ctx, SubscriptionRequest{
		NetworkID:     fx.tn.netID,
		UserID:        fx.devUser[string(fx.devices[3])],
		DeviceID:      fx.devices[3],
		Format:        "links",
		NowHLC:        hlc.New(fx.clk.Now(), 0).Uint64(),
		OplogState:    ost,
		CompiledState: snap1.compiledState,
		Secrets:       fx.tn.secrets,
	}); err != nil {
		t.Fatalf("CompileSubscription: %v", err)
	}
	if got := compiler.cachedBC.Load(); got != bc1 {
		t.Fatal("expected CompileSubscription to reuse cached BundleCompiler")
	}

	// Revoking a device takes effect immediately and replaces the cached BundleCompiler.
	revokedDev := fx.devices[0]
	fx.builder.ingest(t, fx.store, oplog.EntityDevice, revokedDev, oplog.ActionRevoke, fx.clk.Now()+1000, nil)
	if _, err := fx.srv.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   1,
		NetworkID: fx.tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: revokedDev},
	}); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("serveGetBundle(revoked) err = %v, want ErrForbidden", err)
	}
	if resp, err := fx.srv.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   1,
		NetworkID: fx.tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: fx.devices[2]},
	}); err != nil || resp.Status != sync.BundleOK {
		t.Fatalf("serveGetBundle(active after revoke) = %+v, %v", resp, err)
	}
	bc2 := compiler.cachedBC.Load()
	if bc2 == nil || bc2 == bc1 {
		t.Fatal("expected cached BundleCompiler to be rebuilt after revoke")
	}
	if _, _, err := bc2.compile(revokedDev); !errors.Is(err, compile.ErrNoDevice) {
		t.Fatalf("revoked device in rebuilt BundleCompiler err = %v, want ErrNoDevice", err)
	}

	// Secret rotation invalidates the cached BundleCompiler even on the same state pointer.
	rotSec := fx.tn.secrets
	rotSec.SecretGen++
	snap2, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	ost2, err := fx.store.OplogState(hlc.New(fx.clk.Now(), 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compiler.CompileBundle(ctx, BundleRequest{
		NetworkID:     fx.tn.netID,
		Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: fx.devices[2]},
		Seq:           99,
		NowHLC:        hlc.New(fx.clk.Now(), 0).Uint64(),
		OplogState:    ost2,
		CompiledState: snap2.compiledState,
		Secrets:       rotSec,
	}); err != nil {
		t.Fatalf("CompileBundle(rotated secrets): %v", err)
	}
	bc3 := compiler.cachedBC.Load()
	if bc3 == nil || bc3 == bc2 {
		t.Fatal("expected cached BundleCompiler to rebuild on secret rotation")
	}

	// ProbeSink change invalidates the cached BundleCompiler.
	compiler.ProbeSink = &bundle.ProbeSink{Address: []byte{192, 0, 2, 1}, Port: 18490}
	if _, err := compiler.CompileBundle(ctx, BundleRequest{
		NetworkID:     fx.tn.netID,
		Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: fx.devices[2]},
		Seq:           100,
		NowHLC:        hlc.New(fx.clk.Now(), 0).Uint64(),
		OplogState:    ost2,
		CompiledState: snap2.compiledState,
		Secrets:       rotSec,
	}); err != nil {
		t.Fatalf("CompileBundle(changed ProbeSink): %v", err)
	}
	bc4 := compiler.cachedBC.Load()
	if bc4 == nil || bc4 == bc3 {
		t.Fatal("expected cached BundleCompiler to rebuild on ProbeSink change")
	}

	// Mutating Overlay.Chains in place (slice replacement and byte mutation)
	// invalidates the cached BundleCompiler instead of keying only on pointer identity.
	entryID := bytes.Repeat([]byte{0x01}, 32)
	exitID := bytes.Repeat([]byte{0x02}, 32)
	ov := &compile.Overlay{Chains: []compile.Chain{{Entry: entryID, Exit: exitID}}}
	compiler.Overlay = ov
	callOv := func(seq uint64) *cachedBundleCompiler {
		t.Helper()
		if _, err := compiler.CompileBundle(ctx, BundleRequest{
			NetworkID:     fx.tn.netID,
			Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: fx.devices[2]},
			Seq:           seq,
			NowHLC:        hlc.New(fx.clk.Now(), 0).Uint64(),
			OplogState:    ost2,
			CompiledState: snap2.compiledState,
			Secrets:       rotSec,
		}); err != nil {
			t.Fatalf("CompileBundle(overlay seq=%d): %v", seq, err)
		}
		return compiler.cachedBC.Load()
	}
	bcOv1 := callOv(101)
	if bcOv1 == nil || bcOv1 == bc4 {
		t.Fatal("expected cached BundleCompiler to rebuild when Overlay is set")
	}
	if bcOv1Again := callOv(102); bcOv1Again != bcOv1 {
		t.Fatal("expected unchanged Overlay to reuse cached BundleCompiler")
	}
	ov.Chains[0].Exit[0] ^= 0xff // in-place byte mutation with same Overlay pointer
	bcOv2 := callOv(103)
	if bcOv2 == nil || bcOv2 == bcOv1 {
		t.Fatal("expected cached BundleCompiler to rebuild on in-place Overlay.Chains byte mutation")
	}
	ov.Chains = nil // in-place slice clear with same Overlay pointer
	bcOv3 := callOv(104)
	if bcOv3 == nil || bcOv3 == bcOv2 {
		t.Fatal("expected cached BundleCompiler to rebuild on in-place Overlay.Chains clear")
	}

	// Timer plans reuse within the same Unix second and rebuild on the next second.
	timerState := *snap2.compiledState
	timerState.Users = slices.Clone(timerState.Users)
	timerState.Users[0].Interval = 60
	timerSec := fx.clk.Now() / 1000
	timerCompiler := &DefaultCompiler{Rand: realRand{}}
	callTimer := func(sec int64) *cachedBundleCompiler {
		t.Helper()
		if _, err := timerCompiler.CompileBundle(ctx, BundleRequest{
			NetworkID:     fx.tn.netID,
			Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: fx.devices[2]},
			Seq:           1,
			NowHLC:        hlc.New(sec*1000, 0).Uint64(),
			OplogState:    ost2,
			CompiledState: &timerState,
			Secrets:       fx.tn.secrets,
		}); err != nil {
			t.Fatalf("CompileBundle(timer sec=%d): %v", sec, err)
		}
		return timerCompiler.cachedBC.Load()
	}
	tbc1 := callTimer(timerSec)
	if !tbc1.hasTimerPlan {
		t.Fatal("expected hasTimerPlan=true")
	}
	if tbc2 := callTimer(timerSec); tbc2 != tbc1 {
		t.Fatal("expected timer plan BundleCompiler reuse within same second")
	}
	if tbc3 := callTimer(timerSec + 1); tbc3 == tbc1 {
		t.Fatal("expected timer plan BundleCompiler rebuild when second advances")
	}

	// Concurrent CompileBundle and CompileSubscription calls stay safe.
	var seq atomic.Uint64
	var wg gosync.WaitGroup
	errCh := make(chan error, 16)
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 20 {
				dev := fx.devices[2+(id+j)%(len(fx.devices)-2)]
				if (id+j)%2 == 0 {
					if _, err := compiler.CompileBundle(ctx, BundleRequest{
						NetworkID:     fx.tn.netID,
						Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: dev},
						Seq:           seq.Add(1),
						NowHLC:        hlc.New(fx.clk.Now(), 0).Uint64(),
						OplogState:    ost2,
						CompiledState: snap2.compiledState,
						Secrets:       rotSec,
					}); err != nil {
						errCh <- err
						return
					}
				} else {
					if _, _, err := compiler.CompileSubscription(ctx, SubscriptionRequest{
						NetworkID:     fx.tn.netID,
						UserID:        fx.devUser[string(dev)],
						DeviceID:      dev,
						Format:        "links",
						NowHLC:        hlc.New(fx.clk.Now(), 0).Uint64(),
						OplogState:    ost2,
						CompiledState: snap2.compiledState,
						Secrets:       rotSec,
					}); err != nil {
						errCh <- err
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent compile error: %v", err)
	}
}

type rawOpsCountingStore struct {
	sync.Store
	opHashesCalls atomic.Int64
	getOpsCalls   atomic.Int64
}

func (s *rawOpsCountingStore) OpHashes() []oplog.Hash {
	s.opHashesCalls.Add(1)
	return s.Store.OpHashes()
}

func (s *rawOpsCountingStore) GetOps(h oplog.Hash) ([][]byte, bool) {
	s.getOpsCalls.Add(1)
	return s.Store.GetOps(h)
}

type noopSnapshotSource struct{}

func (noopSnapshotSource) Snapshot([]byte) (*extsub.ExternalSubSnapshot, error) {
	return nil, nil
}

func TestServeGetBundleSkipsRawOpsForDeviceWithoutSnapshots(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 2)
	cs := &rawOpsCountingStore{Store: fx.store}

	// Device bundle with DefaultCompiler.Snapshots == nil skips rawOps().
	srvNoSnap, err := NewServer(ServerConfig{
		NetworkID:     fx.tn.netID,
		AuthorityID:   fx.tn.auth1ID,
		SignKey:       fx.tn.auth1Sign,
		IssuerKey:     fx.tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         cs,
		Compiler:      &DefaultCompiler{Rand: realRand{}},
		Clock:         fx.clk,
		Rand:          realRand{},
		Secrets:       fx.tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	devID := fx.devices[0]
	if _, err := srvNoSnap.serveGetBundle(context.Background(), &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: fx.tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: devID},
	}); err != nil {
		t.Fatalf("device serveGetBundle (no snapshots): %v", err)
	}
	if cs.opHashesCalls.Load() != 0 || cs.getOpsCalls.Load() != 0 {
		t.Fatalf("device bundle without Snapshots called OpHashes=%d GetOps=%d, want 0/0",
			cs.opHashesCalls.Load(), cs.getOpsCalls.Load())
	}

	// Node bundle still fetches rawOps() even without Snapshots.
	if _, err := srvNoSnap.serveGetBundle(context.Background(), &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: fx.tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: fx.tn.nodeID[:]},
	}); err != nil {
		t.Fatalf("node serveGetBundle: %v", err)
	}
	if cs.opHashesCalls.Load() == 0 || cs.getOpsCalls.Load() == 0 {
		t.Fatalf("node bundle skipped rawOps: OpHashes=%d GetOps=%d",
			cs.opHashesCalls.Load(), cs.getOpsCalls.Load())
	}

	// Device bundle WITH DefaultCompiler.Snapshots != nil still fetches rawOps().
	cs.opHashesCalls.Store(0)
	cs.getOpsCalls.Store(0)
	srvWithSnap, err := NewServer(ServerConfig{
		NetworkID:     fx.tn.netID,
		AuthorityID:   fx.tn.auth1ID,
		SignKey:       fx.tn.auth1Sign,
		IssuerKey:     fx.tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         cs,
		Compiler:      &DefaultCompiler{Rand: realRand{}, Snapshots: noopSnapshotSource{}},
		Clock:         fx.clk,
		Rand:          realRand{},
		Secrets:       fx.tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srvWithSnap.serveGetBundle(context.Background(), &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: fx.tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: devID},
	}); err != nil {
		t.Fatalf("device serveGetBundle (with snapshots): %v", err)
	}
	if cs.opHashesCalls.Load() == 0 || cs.getOpsCalls.Load() == 0 {
		t.Fatalf("device bundle with Snapshots skipped rawOps: OpHashes=%d GetOps=%d",
			cs.opHashesCalls.Load(), cs.getOpsCalls.Load())
	}
}

func TestAuthoritySnapshotConcurrencyAndRevocation(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	revDev := fx.devices[0]
	ctrlDev := fx.devices[1]
	_, revTok, err := sync.SubToken(fx.tn.secrets.SubSecret[:], fx.devUser[string(revDev)], revDev)
	if err != nil {
		t.Fatal(err)
	}
	_, ctrlTok, err := sync.SubToken(fx.tn.secrets.SubSecret[:], fx.devUser[string(ctrlDev)], ctrlDev)
	if err != nil {
		t.Fatal(err)
	}
	getSub := func(tok string) int {
		req := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+tok+"?format=links", nil)
		rec := httptest.NewRecorder()
		fx.srv.handleGetSubscription(rec, req)
		return rec.Code
	}

	done := make(chan struct{})
	errCh := make(chan error, 8)
	var wg gosync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				if (id+i)%2 == 0 {
					if code := getSub(ctrlTok); code != http.StatusOK {
						errCh <- fmt.Errorf("ctrl sub status = %d, want 200", code)
						return
					}
				} else {
					_, err := fx.srv.serveGetBundle(context.Background(), &sync.GetBundleRequest{
						Version:   sync.ProtocolVersion,
						NetworkID: fx.tn.netID[:],
						Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: ctrlDev},
					})
					if err != nil {
						errCh <- fmt.Errorf("ctrl bundle: %w", err)
						return
					}
				}
			}
		}(g)
	}

	// Concurrently revoke revDev.
	fx.clk.Advance(time.Second)
	fx.builder.ingest(t, fx.store, oplog.EntityDevice, revDev, oplog.ActionRevoke, fx.clk.Now(), nil)

	// Revoked device must immediately return 404 for subscription and ErrForbidden for bundle.
	if code := getSub(revTok); code != http.StatusNotFound {
		close(done)
		wg.Wait()
		t.Fatalf("revoked sub status = %d, want 404", code)
	}
	if _, err := fx.srv.serveGetBundle(context.Background(), &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: fx.tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: revDev},
	}); !errors.Is(err, sync.ErrForbidden) {
		close(done)
		wg.Wait()
		t.Fatalf("revoked bundle err = %v, want ErrForbidden", err)
	}

	close(done)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestNodeCandidateOpsIncrementalAndMatchesFilter(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 4)
	cs := &rawOpsCountingStore{Store: fx.store}
	srv, err := NewServer(ServerConfig{
		NetworkID:     fx.tn.netID,
		AuthorityID:   fx.tn.auth1ID,
		SignKey:       fx.tn.auth1Sign,
		IssuerKey:     fx.tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         cs,
		Compiler:      &DefaultCompiler{Rand: realRand{}},
		Clock:         fx.clk,
		Rand:          realRand{},
		Secrets:       fx.tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	assertMatches := func() {
		t.Helper()
		opsDig, err := cs.OpsDigest()
		if err != nil {
			t.Fatal(err)
		}
		got := filterNodeOps(srv.nodeCandidateOps(opsDig, cs.OpCount()))
		want := filterNodeOps(srv.rawOps())
		if len(got) != len(want) {
			t.Fatalf("filtered node ops len = %d, want %d", len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("filtered node ops[%d] mismatch", i)
			}
		}
	}

	// Cold call scans all ops once.
	opsDig, err := cs.OpsDigest()
	if err != nil {
		t.Fatal(err)
	}
	first := srv.nodeCandidateOps(opsDig, cs.OpCount())
	if cs.opHashesCalls.Load() != 1 {
		t.Fatalf("cold OpHashes calls = %d, want 1", cs.opHashesCalls.Load())
	}
	if got := cs.getOpsCalls.Load(); got < 0 || uint64(got) != cs.OpCount() {
		t.Fatalf("cold GetOps calls = %d, want %d", got, cs.OpCount())
	}
	assertMatches()

	// Repeated call at the same digest hits the fast path with zero store scans.
	cs.opHashesCalls.Store(0)
	cs.getOpsCalls.Store(0)
	again := srv.nodeCandidateOps(opsDig, cs.OpCount())
	if cs.opHashesCalls.Load() != 0 || cs.getOpsCalls.Load() != 0 {
		t.Fatalf("warm call hit store: OpHashes=%d GetOps=%d", cs.opHashesCalls.Load(), cs.getOpsCalls.Load())
	}
	if len(again) != len(first) {
		t.Fatalf("warm len = %d, want %d", len(again), len(first))
	}

	// Adding a single revoke op decodes only the 1 new op.
	fx.clk.Advance(time.Second)
	fx.builder.ingest(t, fx.store, oplog.EntityDevice, fx.devices[0], oplog.ActionRevoke, fx.clk.Now(), nil)
	opsDig2, err := cs.OpsDigest()
	if err != nil {
		t.Fatal(err)
	}
	cs.opHashesCalls.Store(0)
	cs.getOpsCalls.Store(0)
	_ = srv.nodeCandidateOps(opsDig2, cs.OpCount())
	if cs.opHashesCalls.Load() != 1 || cs.getOpsCalls.Load() != 1 {
		t.Fatalf("after 1 revoke op: OpHashes=%d GetOps=%d, want 1/1",
			cs.opHashesCalls.Load(), cs.getOpsCalls.Load())
	}
	assertMatches()

	// An AwgLease op is scanned once and never enters the node candidates.
	fx.clk.Advance(time.Second)
	uid, err := creds.UID(fx.tn.secrets.PseudoSecret[:], fx.tn.nodeID[:], fx.devUser[string(fx.devices[1])])
	if err != nil {
		t.Fatal(err)
	}
	leaseID := oplog.AwgLeaseID(fx.tn.nodeID[:], uid, 0, 0)
	fx.builder.ingest(t, fx.store, oplog.EntityAwgLease, leaseID[:], oplog.ActionPut, fx.clk.Now(), map[uint64]any{
		oplog.AwgLeaseNode:    fx.tn.nodeID[:],
		oplog.AwgLeaseUID:     uid,
		oplog.AwgLeaseSlot:    uint64(0),
		oplog.AwgLeaseSlotGen: uint64(0),
		oplog.AwgLeaseIPv4:    []byte{100, 64, 1, 2},
	})
	opsDig3, err := cs.OpsDigest()
	if err != nil {
		t.Fatal(err)
	}
	cs.getOpsCalls.Store(0)
	afterLease := srv.nodeCandidateOps(opsDig3, cs.OpCount())
	if cs.getOpsCalls.Load() != 1 {
		t.Fatalf("after 1 lease op: GetOps=%d, want 1", cs.getOpsCalls.Load())
	}
	if len(afterLease) != len(first) {
		t.Fatalf("after lease len = %d, want %d", len(afterLease), len(first))
	}
	assertMatches()

	// Concurrent node bundle fetches stay race-free.
	var wg gosync.WaitGroup
	errCh := make(chan error, 8)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if _, err := srv.serveGetBundle(context.Background(), &sync.GetBundleRequest{
					Version:   sync.ProtocolVersion,
					NetworkID: fx.tn.netID[:],
					Audience:  sync.Audience{Kind: sync.AudienceNode, ID: fx.tn.nodeID[:]},
				}); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent node serveGetBundle: %v", err)
	}
}

func TestDefaultCompilerBundleCompilerGraceExpiry(t *testing.T) {
	t.Parallel()
	fx := newScaledFixture(t, 2)
	baseSec := fx.clk.Now() / 1000
	fx.clk.Set(baseSec * 1000)

	compiler := &DefaultCompiler{Rand: realRand{}}
	fx.srv.cfg.Compiler = compiler
	snap, err := fx.srv.snapshot(fx.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if hasTimerPlan(snap.compiledState) {
		t.Fatal("expected fixture state without timer plans")
	}
	ost, err := fx.store.OplogState(hlc.New(fx.clk.Now(), 0))
	if err != nil {
		t.Fatal(err)
	}

	master := bytes.Repeat([]byte{0x55}, 32)
	prevCred, err := creds.CredSecret(master, fx.tn.netID[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	curCred, err := creds.CredSecret(master, fx.tn.netID[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	var prevArr [32]byte
	copy(prevArr[:], prevCred)

	rotated := fx.tn.secrets
	rotated.SecretGen = 2
	rotated.HasCredSecret = true
	rotated.PrevCredSecret = &prevArr
	copy(rotated.CredSecret[:], curCred)
	rotated.GRotatedAtUnix = uint64(baseSec) //nolint:gosec // test unix seconds
	rotated.GGraceSec = 60

	ctx := context.Background()
	var seq uint64
	compileAt := func(atSec int64, sec SecretsSnapshot) *cachedBundleCompiler {
		t.Helper()
		fx.clk.Set(atSec * 1000)
		seq++
		if _, err := compiler.CompileBundle(ctx, BundleRequest{
			NetworkID:     fx.tn.netID,
			Audience:      bundle.Audience{Kind: bundle.AudienceDevice, ID: fx.devices[0]},
			Seq:           seq,
			NowHLC:        hlc.New(fx.clk.Now(), 0).Uint64(),
			OplogState:    ost,
			CompiledState: snap.compiledState,
			Secrets:       sec,
		}); err != nil {
			t.Fatalf("CompileBundle(at=%d): %v", atSec, err)
		}
		return compiler.cachedBC.Load()
	}

	// Before expiry: compiles and caches without timer plans.
	bcBefore := compileAt(baseSec+1, rotated)
	if bcBefore == nil {
		t.Fatal("expected cached BundleCompiler")
	}
	if bcBefore.hasTimerPlan {
		t.Fatal("expected hasTimerPlan=false")
	}
	// Last active second still within grace: reuses cached compiler.
	if got := compileAt(baseSec+59, rotated); got != bcBefore {
		t.Fatal("expected cached BundleCompiler reuse while g_grace is still active")
	}

	// Exact expiry with the same state and SecretsSnapshot must rebuild.
	bcExpired := compileAt(baseSec+60, rotated)
	if bcExpired == bcBefore {
		t.Fatal("expected cached BundleCompiler rebuild once g_grace expired")
	}
	// Subsequent calls after expiry reuse the rebuilt compiler.
	if got := compileAt(baseSec+120, rotated); got != bcExpired {
		t.Fatal("expected cached BundleCompiler reuse after g_grace expiry")
	}

	// Changing PrevCredSecret while active invalidates the cache.
	bcActive2 := compileAt(baseSec+1, rotated)
	if bcActive2 == bcExpired {
		t.Fatal("expected cached BundleCompiler rebuild when clock returns inside g_grace")
	}
	prevArr2 := prevArr
	prevArr2[0] ^= 0xff
	rotPrev := rotated
	rotPrev.PrevCredSecret = &prevArr2
	bcPrevChanged := compileAt(baseSec+1, rotPrev)
	if bcPrevChanged == bcActive2 {
		t.Fatal("expected cached BundleCompiler rebuild when PrevCredSecret changes")
	}

	// Mutating the bytes behind the same PrevCredSecret pointer also invalidates.
	prevArr2[0] ^= 0x55
	bcPrevInPlace := compileAt(baseSec+1, rotPrev)
	if bcPrevInPlace == bcPrevChanged {
		t.Fatal("expected cached BundleCompiler rebuild on in-place PrevCredSecret mutation")
	}

	// Changing GRotatedAtUnix while still active invalidates the cache.
	rotAt := rotPrev
	rotAt.GRotatedAtUnix = uint64(baseSec + 1) //nolint:gosec // test unix seconds
	bcRotAt := compileAt(baseSec+1, rotAt)
	if bcRotAt == bcPrevInPlace {
		t.Fatal("expected cached BundleCompiler rebuild when GRotatedAtUnix changes")
	}

	// Changing GGraceSec while still active invalidates the cache.
	rotGrace := rotAt
	rotGrace.GGraceSec = 120
	bcGrace := compileAt(baseSec+1, rotGrace)
	if bcGrace == bcRotAt {
		t.Fatal("expected cached BundleCompiler rebuild when GGraceSec changes")
	}

	// Setting GGraceSec to 0 expires immediately and invalidates the cache.
	rotZero := rotGrace
	rotZero.GGraceSec = 0
	bcZero := compileAt(baseSec+1, rotZero)
	if bcZero == bcGrace {
		t.Fatal("expected cached BundleCompiler rebuild when GGraceSec becomes 0")
	}
}
