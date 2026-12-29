package authority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type readCountingBody struct {
	data  []byte
	off   int
	reads atomic.Int32
}

func (b *readCountingBody) Read(p []byte) (int, error) {
	b.reads.Add(1)
	if b.off >= len(b.data) {
		return 0, io.EOF
	}
	n := copy(p, b.data[b.off:])
	b.off += n
	return n, nil
}

func (b *readCountingBody) Close() error { return nil }

func TestBootstrapSubmitOpRateLimitedBeforeBodyRead(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 2}

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             sync.NewMemStore(), // empty store: bootstrap window open
		Clock:             clk,
		Rand:              realRand{},
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	unknownLeaf := mustParseLeafCert(t, makeKey(t, 0x91), clk.Now())
	payload := bytes.Repeat([]byte{0xa0}, 4096)

	call := func() (int, int32) {
		body := &readCountingBody{data: payload}
		r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathSubmitOp, body)
		r.RemoteAddr = "192.0.2.40:5000"
		r.Header.Set("Content-Type", "application/cbor")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		w := httptest.NewRecorder()
		srv.handleSubmitOp(w, r)
		return w.Code, body.reads.Load()
	}

	// First 2 attempts consume burst.
	for i := range 2 {
		code, _ := call()
		if code != http.StatusUnauthorized {
			t.Fatalf("bootstrap attempt %d = %d, want 401", i+1, code)
		}
	}
	// 3rd attempt must be rate limited BEFORE reading the body.
	code, reads := call()
	if code != http.StatusTooManyRequests {
		t.Fatalf("3rd bootstrap attempt = %d, want 429", code)
	}
	if reads != 0 {
		t.Fatalf("rate-limited bootstrap SubmitOp read body %d times, want 0", reads)
	}
}

func TestExhaustedFailedAuthSkipsSnapshotForUnknownCreds(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	cs := &countingOpsDigestStore{Store: loadStore(t, tn, true)}

	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	limits.Health = sync.RateLimitRule{RatePerMin: 1, Burst: 2}

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             cs,
		Clock:             clk,
		Rand:              realRand{},
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Warm the snapshot once.
	if _, err := srv.snapshot(clk.Now()); err != nil {
		t.Fatal(err)
	}

	const natIP = "192.0.2.50:4444"
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xee}, 24))
	unknownLeaf := mustParseLeafCert(t, makeKey(t, 0x92), clk.Now())
	chBody, _ := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		DeviceID:  tn.deviceID,
	}).Encode()
	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()

	// Exhaust failed-auth budgets on challenge, bundle, subscription, and health.
	for range 3 {
		r1 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
		r1.RemoteAddr = natIP
		r1.Header.Set("Content-Type", "application/cbor")
		r1.Header.Set("Authorization", "Bearer "+bogusTok)
		srv.handleGetBundleChallenge(httptest.NewRecorder(), r1)

		r2 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
		r2.RemoteAddr = natIP
		r2.Header.Set("Content-Type", "application/cbor")
		r2.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		srv.handleGetBundle(httptest.NewRecorder(), r2)

		r3 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+bogusTok, nil)
		r3.RemoteAddr = natIP
		srv.handleGetSubscription(httptest.NewRecorder(), r3)

		r4 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathHealth, nil)
		r4.RemoteAddr = natIP
		r4.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		srv.handleHealth(httptest.NewRecorder(), r4)
	}

	for range 2 {
		srv.allowFailedAuth(sync.EndpointSubmitOp, "admin-ip", "admin-subnet", remoteHost(natIP))
	}
	opsCallsBefore := cs.opsDigestCalls.Load()
	for _, path := range []string{sync.PathSubmitOp, sync.PathSyncDigest, sync.PathSyncOps} {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.RemoteAddr = natIP
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		w := httptest.NewRecorder()
		switch path {
		case sync.PathSubmitOp:
			srv.handleSubmitOp(w, r)
		case sync.PathSyncDigest:
			srv.handleSyncDigest(w, r)
		default:
			srv.handleSyncOps(w, r)
		}
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s unknown peer = %d", path, w.Code)
		}
	}
	for i := range 10 {
		tok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(0x10 + i)}, 24))

		r1 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
		r1.RemoteAddr = natIP
		r1.Header.Set("Content-Type", "application/cbor")
		r1.Header.Set("Authorization", "Bearer "+tok)
		w1 := httptest.NewRecorder()
		srv.handleGetBundleChallenge(w1, r1)
		if w1.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus challenge %d = %d, want 429", i, w1.Code)
		}

		r2 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
		r2.RemoteAddr = natIP
		r2.Header.Set("Content-Type", "application/cbor")
		r2.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		w2 := httptest.NewRecorder()
		srv.handleGetBundle(w2, r2)
		if w2.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus bundle %d = %d, want 429", i, w2.Code)
		}

		r3 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+tok, nil)
		r3.RemoteAddr = natIP
		w3 := httptest.NewRecorder()
		srv.handleGetSubscription(w3, r3)
		if w3.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus subscription %d = %d, want 429", i, w3.Code)
		}

		r4 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathHealth, nil)
		r4.RemoteAddr = natIP
		r4.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		w4 := httptest.NewRecorder()
		srv.handleHealth(w4, r4)
		if w4.Code != http.StatusTooManyRequests {
			t.Fatalf("exhausted bogus health cert %d = %d, want 429", i, w4.Code)
		}
	}
	if got := cs.opsDigestCalls.Load() - opsCallsBefore; got != 0 {
		t.Fatalf("exhausted unknown-credential flood called OpsDigest %d times, want 0", got)
	}

	// Legitimate callers behind the SAME exhausted NAT IP must still succeed!
	_, devTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	rDev := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBody))
	rDev.RemoteAddr = natIP
	rDev.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}} // challenge authenticates only the bearer
	rDev.Header.Set("Content-Type", "application/cbor")
	rDev.Header.Set("Authorization", "Bearer "+devTok)
	wDev := httptest.NewRecorder()
	srv.handleGetBundleChallenge(wDev, rDev)
	if wDev.Code != http.StatusOK {
		t.Fatalf("legitimate device behind exhausted NAT IP = %d, want 200", wDev.Code)
	}

	nodeLeaf := mustParseLeafCert(t, tn.nodeSign, clk.Now())
	rNode := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
	rNode.RemoteAddr = natIP
	rNode.Header.Set("Content-Type", "application/cbor")
	rNode.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{nodeLeaf}}
	wNode := httptest.NewRecorder()
	srv.handleGetBundle(wNode, rNode)
	if wNode.Code != http.StatusOK {
		t.Fatalf("legitimate node behind exhausted NAT IP = %d, want 200", wNode.Code)
	}

	_, subTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	rSub := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+subTok, nil)
	rSub.RemoteAddr = natIP
	wSub := httptest.NewRecorder()
	srv.handleGetSubscription(wSub, rSub)
	if wSub.Code != http.StatusOK {
		t.Fatalf("legitimate subscription behind exhausted NAT IP = %d, want 200", wSub.Code)
	}
}

type blockingCompiler struct {
	inner   Compiler
	entered chan struct{}
	release chan struct{}
	active  atomic.Int32
	peak    atomic.Int32
}

func (c *blockingCompiler) CompileBundle(ctx context.Context, req BundleRequest) (*bundle.NetworkBundle, error) {
	cur := c.active.Add(1)
	for {
		p := c.peak.Load()
		if cur <= p || c.peak.CompareAndSwap(p, cur) {
			break
		}
	}
	defer c.active.Add(-1)
	select {
	case c.entered <- struct{}{}:
	default:
	}
	<-c.release
	return c.inner.CompileBundle(ctx, req)
}

func (c *blockingCompiler) CompileSubscription(ctx context.Context, req SubscriptionRequest) ([]byte, string, error) {
	return c.inner.CompileSubscription(ctx, req)
}

func TestHTTPServerMaxHeaderBytesAndCompileConcurrencyLimit(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	bc := &blockingCompiler{
		inner:   &DefaultCompiler{Rand: realRand{}},
		entered: make(chan struct{}, 16),
		release: make(chan struct{}),
	}
	limits := sync.DefaultRateLimits()
	limits.GetBundle = sync.RateLimitRule{RatePerMin: 6000, Burst: 100}

	srv, err := NewServer(ServerConfig{
		NetworkID:             tn.netID,
		AuthorityID:           tn.auth1ID,
		SignKey:               tn.auth1Sign,
		IssuerKey:             tn.issuer1,
		ListenAddr:            "127.0.0.1:0",
		Store:                 st,
		Clock:                 clk,
		Rand:                  realRand{},
		RateLimiter:           sync.NewRateLimiter(clk, limits),
		Compiler:              bc,
		Secrets:               tn.secrets,
		LeaseInterval:         -1,
		MaxConcurrentCompiles: 2,
		MaxCompileQueue:       2,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := srv.newHTTPServer(srv.Handler(), nil)
	if httpSrv.MaxHeaderBytes <= 0 || httpSrv.MaxHeaderBytes > 32<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want in (0, 32KiB]", httpSrv.MaxHeaderBytes)
	}

	gbBody, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	adminLeaf := mustParseLeafCert(t, tn.admin, clk.Now())

	// Launch 6 concurrent bundle requests: 2 compile concurrently, 2 queue and
	// succeed after release, and 2 overflow the queue with 503 + Retry-After.
	const total = 6
	codes := make([]int, total)
	retryAfters := make([]string, total)
	var wg gosync.WaitGroup
	for i := range total {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBody))
			r.RemoteAddr = "192.0.2.60:5555"
			r.Header.Set("Content-Type", "application/cbor")
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminLeaf}}
			w := httptest.NewRecorder()
			srv.handleGetBundle(w, r)
			codes[idx] = w.Code
			retryAfters[idx] = w.Header().Get("Retry-After")
		}(i)
	}

	// Wait until 2 requests enter CompileBundle and give the remaining 4 a brief
	// moment to either queue or be rejected.
	for range 2 {
		select {
		case <-bc.entered:
		case <-time.After(2 * time.Second):
			close(bc.release)
			t.Fatal("timed out waiting for active compiles")
		}
	}
	time.Sleep(40 * time.Millisecond)
	close(bc.release)
	wg.Wait()

	if peak := bc.peak.Load(); peak > 2 {
		t.Fatalf("peak concurrent CompileBundle = %d, want <= 2", peak)
	}
	var okCnt, busyCnt int
	for i, c := range codes {
		switch c {
		case http.StatusOK:
			okCnt++
		case http.StatusServiceUnavailable:
			busyCnt++
			if retryAfters[i] == "" {
				t.Fatalf("503 response %d missing Retry-After header", i)
			}
		default:
			t.Fatalf("unexpected status %d at index %d (all=%v)", c, i, codes)
		}
	}
	if okCnt < 2 || busyCnt < 1 {
		t.Fatalf("expected both queued successes and 503 overflow rejections, got ok=%d busy=%d codes=%v", okCnt, busyCnt, codes)
	}
}

func TestExhaustedFailedAuthRefreshesForNewAndUnsuspendedCredentials(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli() + 1000 // after initialOps HLC timestamps
	clk := newFixedClock(nowMs)
	mem := loadStore(t, tn, true)
	cs := &countingOpsDigestStore{Store: mem}

	adminPub := tn.admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	// Chain our new ops after the last initialOp (seq=5).
	lastInitial, err := oplog.Decode(tn.initialOps[len(tn.initialOps)-1])
	if err != nil {
		t.Fatal(err)
	}
	prevHash, err := lastInitial.Hash()
	if err != nil {
		t.Fatal(err)
	}
	seq := uint64(len(tn.initialOps))
	mkOp := func(tsMs int64, entType uint8, entID []byte, fields map[uint64]any) []byte {
		seq++
		f := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			f[k] = b
		}
		op := &oplog.Op{
			Version:      1,
			Network:      tn.netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prevHash[:],
			TrustHead:    tn.head[:],
			Time:         hlc.New(tsMs, 0).Uint64(),
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: entType, ID: entID},
				Action: oplog.ActionPut,
				Fields: f,
			},
		}
		if err := op.Sign(tn.admin); err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		prevHash = h
		return raw
	}

	// Pre-populate a suspended user + device before warming the snapshot.
	suspUserID := bytes.Repeat([]byte{0x22}, 16)
	suspDevID := []byte("dev-susp")
	for _, raw := range [][]byte{
		mkOp(nowMs-50, oplog.EntityUser, suspUserID, map[uint64]any{
			oplog.UserStatus:  uint64(2), // suspended
			oplog.UserCredGen: uint64(0),
		}),
		mkOp(nowMs-40, oplog.EntityDevice, suspDevID, map[uint64]any{
			oplog.DeviceUser:    suspUserID,
			oplog.DeviceBoxKey:  tn.deviceBoxPK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(0),
			oplog.DeviceSlotGen: uint64(0),
		}),
	} {
		if res, err := mem.IngestOp(tn.netID, raw); err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp setup: res=%+v err=%v", res, err)
		}
	}

	limits := sync.DefaultRateLimits()
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 1, Burst: 2}
	limits.Health = sync.RateLimitRule{RatePerMin: 1, Burst: 2}

	srv, err := NewServer(ServerConfig{
		NetworkID:         tn.netID,
		AuthorityID:       tn.auth1ID,
		SignKey:           tn.auth1Sign,
		IssuerKey:         tn.issuer1,
		ListenAddr:        "127.0.0.1:0",
		Store:             cs,
		Clock:             clk,
		Rand:              realRand{},
		PreAuthRateLimits: &limits,
		Secrets:           tn.secrets,
		LeaseInterval:     -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Warm the snapshot while suspUserID is suspended and before new entities exist.
	if _, err := srv.snapshot(clk.Now()); err != nil {
		t.Fatal(err)
	}

	const natIP = "192.0.2.55:4444"
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xee}, 24))
	unknownLeaf := mustParseLeafCert(t, makeKey(t, 0x93), clk.Now())
	adminLeaf := mustParseLeafCert(t, tn.admin, clk.Now())

	submitOp := func(rawOp []byte) {
		t.Helper()
		reqBody, err := (&sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: tn.netID[:],
			Op:        rawOp,
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathSubmitOp, bytes.NewReader(reqBody))
		r.RemoteAddr = "198.51.100.10:5000"
		r.Header.Set("Content-Type", "application/cbor")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminLeaf}}
		w := httptest.NewRecorder()
		srv.handleSubmitOp(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("SubmitOp = %d, want 200", w.Code)
		}
	}

	// Exhaust all failed-auth buckets on natIP.
	chBogusBody, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: tn.deviceID,
	}).Encode()
	gbBogusBody, _ := (&sync.GetBundleRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:],
		Audience: sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	for range 3 {
		r1 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chBogusBody))
		r1.RemoteAddr = natIP
		r1.Header.Set("Content-Type", "application/cbor")
		r1.Header.Set("Authorization", "Bearer "+bogusTok)
		srv.handleGetBundleChallenge(httptest.NewRecorder(), r1)

		r2 := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbBogusBody))
		r2.RemoteAddr = natIP
		r2.Header.Set("Content-Type", "application/cbor")
		r2.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		srv.handleGetBundle(httptest.NewRecorder(), r2)

		r3 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+bogusTok, nil)
		r3.RemoteAddr = natIP
		srv.handleGetSubscription(httptest.NewRecorder(), r3)

		r4 := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathHealth, nil)
		r4.RemoteAddr = natIP
		r4.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		srv.handleHealth(httptest.NewRecorder(), r4)
	}

	// 1. Add a brand-new user + device via SubmitOp while natIP stays exhausted.
	newUserID := bytes.Repeat([]byte{0x33}, 16)
	newDevID := []byte("dev-new")
	submitOp(mkOp(clk.Now(), oplog.EntityUser, newUserID, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	}))
	submitOp(mkOp(clk.Now(), oplog.EntityDevice, newDevID, map[uint64]any{
		oplog.DeviceUser:    newUserID,
		oplog.DeviceBoxKey:  tn.deviceBoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(0),
		oplog.DeviceSlotGen: uint64(0),
	}))

	_, newSubTok, err := sync.SubToken(tn.secrets.SubSecret[:], newUserID, newDevID)
	if err != nil {
		t.Fatal(err)
	}
	rNewSub := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+newSubTok, nil)
	rNewSub.RemoteAddr = natIP
	wNewSub := httptest.NewRecorder()
	srv.handleGetSubscription(wNewSub, rNewSub)
	if wNewSub.Code != http.StatusOK {
		t.Fatalf("new device subscription behind exhausted NAT IP = %d, want 200", wNewSub.Code)
	}

	_, newBundleTok, err := sync.BundleToken(tn.secrets.SubSecret[:], newUserID, newDevID)
	if err != nil {
		t.Fatal(err)
	}
	chNewBody, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: newDevID,
	}).Encode()
	rNewCh := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chNewBody))
	rNewCh.RemoteAddr = natIP
	rNewCh.Header.Set("Content-Type", "application/cbor")
	rNewCh.Header.Set("Authorization", "Bearer "+newBundleTok)
	wNewCh := httptest.NewRecorder()
	srv.handleGetBundleChallenge(wNewCh, rNewCh)
	if wNewCh.Code != http.StatusOK {
		t.Fatalf("new device bundle challenge behind exhausted NAT IP = %d, want 200", wNewCh.Code)
	}

	// 2. Unsuspend the previously suspended user via SubmitOp while natIP stays exhausted.
	submitOp(mkOp(clk.Now(), oplog.EntityUser, suspUserID, map[uint64]any{
		oplog.UserStatus:  uint64(1),
		oplog.UserCredGen: uint64(0),
	}))
	_, suspSubTok, err := sync.SubToken(tn.secrets.SubSecret[:], suspUserID, suspDevID)
	if err != nil {
		t.Fatal(err)
	}
	rUnsuspSub := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+suspSubTok, nil)
	rUnsuspSub.RemoteAddr = natIP
	wUnsuspSub := httptest.NewRecorder()
	srv.handleGetSubscription(wUnsuspSub, rUnsuspSub)
	if wUnsuspSub.Code != http.StatusOK {
		t.Fatalf("unsuspended user subscription behind exhausted NAT IP = %d, want 200", wUnsuspSub.Code)
	}
	_, suspBundleTok, err := sync.BundleToken(tn.secrets.SubSecret[:], suspUserID, suspDevID)
	if err != nil {
		t.Fatal(err)
	}
	chSuspBody, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: suspDevID,
	}).Encode()
	rUnsuspCh := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundleChallenge, bytes.NewReader(chSuspBody))
	rUnsuspCh.RemoteAddr = natIP
	rUnsuspCh.Header.Set("Content-Type", "application/cbor")
	rUnsuspCh.Header.Set("Authorization", "Bearer "+suspBundleTok)
	wUnsuspCh := httptest.NewRecorder()
	srv.handleGetBundleChallenge(wUnsuspCh, rUnsuspCh)
	if wUnsuspCh.Code != http.StatusOK {
		t.Fatalf("unsuspended user bundle challenge behind exhausted NAT IP = %d, want 200", wUnsuspCh.Code)
	}

	// 3. Register a brand-new EntityNode via SubmitOp while natIP stays exhausted.
	newNodeSign := makeKey(t, 0x77)
	newNodePub := newNodeSign.Public()
	newNodeID, err := creds.NodeID(newNodePub[:])
	if err != nil {
		t.Fatal(err)
	}
	submitOp(mkOp(clk.Now(), oplog.EntityNode, newNodeID, map[uint64]any{
		oplog.NodeSignKey: newNodePub[:],
		oplog.NodeBoxKey:  tn.nodeBoxPK[:],
		oplog.NodeRoles:   []string{"entry", "exit"},
	}))
	newNodeLeaf := mustParseLeafCert(t, newNodeSign, clk.Now())

	rNewHealth := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathHealth, nil)
	rNewHealth.RemoteAddr = natIP
	rNewHealth.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{newNodeLeaf}}
	wNewHealth := httptest.NewRecorder()
	srv.handleHealth(wNewHealth, rNewHealth)
	if wNewHealth.Code != http.StatusOK {
		t.Fatalf("new node health behind exhausted NAT IP = %d, want 200", wNewHealth.Code)
	}

	gbNewNodeBody, _ := (&sync.GetBundleRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:],
		Audience: sync.Audience{Kind: sync.AudienceNode, ID: newNodeID},
	}).Encode()
	rNewNodeBundle := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbNewNodeBody))
	rNewNodeBundle.RemoteAddr = natIP
	rNewNodeBundle.Header.Set("Content-Type", "application/cbor")
	rNewNodeBundle.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{newNodeLeaf}}
	wNewNodeBundle := httptest.NewRecorder()
	srv.handleGetBundle(wNewNodeBundle, rNewNodeBundle)
	if wNewNodeBundle.Code != http.StatusOK {
		t.Fatalf("new node GetBundle behind exhausted NAT IP = %d, want 200", wNewNodeBundle.Code)
	}

	// 4. After snapshot catches up, repeated unknown probes on natIP stay 429
	//    with zero OpsDigest calls.
	opsCallsBefore := cs.opsDigestCalls.Load()
	for i := range 10 {
		tok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(0x40 + i)}, 24))
		rSub := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+tok, nil)
		rSub.RemoteAddr = natIP
		wSub := httptest.NewRecorder()
		srv.handleGetSubscription(wSub, rSub)
		if wSub.Code != http.StatusTooManyRequests {
			t.Fatalf("post-refresh unknown sub %d = %d, want 429", i, wSub.Code)
		}
		rNode := httptest.NewRequest(http.MethodPost, "https://authority"+sync.PathGetBundle, bytes.NewReader(gbNewNodeBody))
		rNode.RemoteAddr = natIP
		rNode.Header.Set("Content-Type", "application/cbor")
		rNode.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{unknownLeaf}}
		wNode := httptest.NewRecorder()
		srv.handleGetBundle(wNode, rNode)
		if wNode.Code != http.StatusTooManyRequests {
			t.Fatalf("post-refresh unknown node %d = %d, want 429", i, wNode.Code)
		}
	}
	if got := cs.opsDigestCalls.Load() - opsCallsBefore; got != 0 {
		t.Fatalf("steady-state unknown probes after refresh called OpsDigest %d times, want 0", got)
	}

	// 5. A future-dated device op activates once the clock passes its
	//    (op.Time - oplog.MaxFutureMs) threshold and the bounded refresh
	//    interval elapses, even though OpCount does not change at activation.
	futDevID := []byte("dev-future")
	futTs := clk.Now() + oplog.MaxFutureMs + depletedSnapshotRefreshInterval.Milliseconds() + 1000
	futRaw := mkOp(futTs, oplog.EntityDevice, futDevID, map[uint64]any{
		oplog.DeviceUser:    newUserID,
		oplog.DeviceBoxKey:  tn.deviceBoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(1),
		oplog.DeviceSlotGen: uint64(0),
	})
	if res, err := mem.IngestOp(tn.netID, futRaw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp future device: res=%+v err=%v", res, err)
	}
	_, futSubTok, err := sync.SubToken(tn.secrets.SubSecret[:], newUserID, futDevID)
	if err != nil {
		t.Fatal(err)
	}
	// Before activation time, the token is not yet active and stays 429.
	rFutEarly := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+futSubTok, nil)
	rFutEarly.RemoteAddr = natIP
	wFutEarly := httptest.NewRecorder()
	srv.handleGetSubscription(wFutEarly, rFutEarly)
	if wFutEarly.Code != http.StatusTooManyRequests {
		t.Fatalf("future device before activation = %d, want 429", wFutEarly.Code)
	}
	// Advance clock past activation + refresh interval and keep bucket depleted
	// via one bogus probe, then verify the activated device succeeds.
	clk.Advance(depletedSnapshotRefreshInterval + 2*time.Second)
	for range 3 {
		rBog := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+bogusTok, nil)
		rBog.RemoteAddr = natIP
		srv.handleGetSubscription(httptest.NewRecorder(), rBog)
	}
	rFutActive := httptest.NewRequest(http.MethodGet, "https://authority"+sync.PathGetSubscription+"/"+futSubTok, nil)
	rFutActive.RemoteAddr = natIP
	wFutActive := httptest.NewRecorder()
	srv.handleGetSubscription(wFutActive, rFutActive)
	if wFutActive.Code != http.StatusOK {
		t.Fatalf("future device after activation behind exhausted NAT IP = %d, want 200", wFutActive.Code)
	}
}

func TestSubscriptionConditionalHitSkipsBusyCompilerAfterAuth(t *testing.T) {
	fx := newScaledFixture(t, 1)
	s := fx.srv
	id := fx.devices[0]
	_, tok, err := sync.SubToken(fx.tn.secrets.SubSecret[:], fx.devUser[string(id)], id)
	if err != nil {
		t.Fatal(err)
	}
	get := func(token, format, tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, sync.PathGetSubscription+"/"+token+"?format="+format, nil)
		r.Header.Set("If-None-Match", tag)
		w := httptest.NewRecorder()
		s.handleGetSubscription(w, r)
		return w
	}
	w := get(tok, "links", "")
	tag := w.Header().Get("ETag")
	if w.Code != 200 || tag == "" {
		t.Fatalf("first response: %d", w.Code)
	}
	s.compileSem = make(chan struct{}, 1)
	s.compileSem <- struct{}{}
	s.compileQueueWait = time.Millisecond
	if got := get(tok, "links", tag); got.Code != 304 || got.Header().Get("ETag") != tag {
		t.Fatalf("cached response = %d", got.Code)
	}
	if got := get(tok, "clash", tag); got.Code != 503 {
		t.Fatalf("wrong format cache hit %d", got.Code)
	}
	sec := fx.tn.secrets
	sec.SubSecret[0] ^= 1
	s.UpdateSecrets(sec)
	if got := get(tok, "links", tag); got.Code != 404 {
		t.Fatalf("stale credential = %d", got.Code)
	}
}

func TestInvalidationDuringBundleCompilation(t *testing.T) {
	fx := newScaledFixture(t, 1)
	s := fx.srv
	bc := &blockingCompiler{inner: &DefaultCompiler{Rand: realRand{}}, entered: make(chan struct{}, 1), release: make(chan struct{})}
	s.cfg.Compiler = bc
	done := make(chan error, 1)
	go func() {
		_, err := s.serveGetBundle(t.Context(), &sync.GetBundleRequest{Version: 1, NetworkID: fx.tn.netID[:], Audience: sync.Audience{Kind: sync.AudienceDevice, ID: fx.devices[0]}})
		done <- err
	}()
	select {
	case <-bc.entered:
	case err := <-done:
		t.Fatalf("did not enter compiler: %v", err)
	case <-time.After(5 * time.Second):
		close(bc.release)
		t.Fatal("timeout")
	}
	s.InvalidateBundles()
	close(bc.release)
	if err := <-done; !errors.Is(err, sync.ErrUnavailable) || len(s.firstSeq) != 0 {
		t.Fatalf("stale result: %v", err)
	}
}
