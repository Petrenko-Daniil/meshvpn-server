package authfetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/extsub"
	"meshvpn.local/server/extsub/fetch"
)

// ---- fakes -------------------------------------------------------------------------

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type rec struct {
	v       []byte
	version time.Time
}

type store struct {
	mu  sync.Mutex
	clk *clock
	m   map[string]rec
	put int
}

func (s *store) Get(k string) ([]byte, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[k]
	return r.v, r.version, ok
}

func (s *store) Put(k string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = rec{v, s.clk.Now()}
	s.put++
	return nil
}

type secrets map[uint64][]byte

func (s secrets) ExtsubSecret(g uint64) ([]byte, error) {
	if v, ok := s[g]; ok {
		return v, nil
	}
	return nil, fmt.Errorf("no secret %d", g)
}

// parser: one endpoint per line "<protocol> <host> <port>"; "DEVICE-LIMIT" sets DeviceLimit.
var lineParser = ParserFunc(func(body []byte, _ ParseInput) (ParseResult, error) {
	var r ParseResult
	for _, l := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 1 && f[0] == "DEVICE-LIMIT":
			r.DeviceLimit = true
		case len(f) == 3:
			port, err := strconv.Atoi(f[2])
			if err != nil {
				return r, err
			}
			sum := sha256.Sum256([]byte(l))
			r.Endpoints = append(r.Endpoints, extsub.ExternalEndpoint{Ref: sum[:16], Protocol: f[0], Host: f[1],
				Port: uint16(port), Creds: map[string]extsub.Scalar{"password": extsub.Text("example")}})
		default:
			r.SkippedInvalid++
		}
	}
	return r, nil
})

var (
	netID  = bytes.Repeat([]byte{0x11}, 32)
	resID  = bytes.Repeat([]byte{0x22}, 16)
	nodeA  = bytes.Repeat([]byte{0x0a}, 32)
	nodeB  = bytes.Repeat([]byte{0x0b}, 32)
	secret = bytes.Repeat([]byte{0x33}, 32)
	t0     = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
)

type env struct {
	clk   *clock
	store *store
	f     *Fetcher
	srv   *httptest.Server
	mu    sync.Mutex
	reqs  []*http.Request
	h     http.HandlerFunc
	alert []uint8
}

func newEnv(t *testing.T, self []byte, h http.HandlerFunc) *env {
	t.Helper()
	e := &env{clk: &clock{t: t0}, h: h}
	e.store = &store{clk: e.clk, m: map[string]rec{}}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.reqs = append(e.reqs, r.Clone(context.Background()))
		h := e.h
		e.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(e.srv.Close)
	e.f = e.fetcher(t, self, e.store)
	return e
}

func (e *env) fetcher(t *testing.T, self []byte, st Store) *Fetcher {
	t.Helper()
	opts := fetch.DefaultOptions()
	opts.AllowPrivate = true // httptest listens on loopback
	f, err := New(Config{Self: self, NetworkID: netID, Clock: e.clk, Rand: rand.NewChaCha8([32]byte{self[0]}),
		Store: st, Secrets: secrets{1: secret}, Parser: lineParser, FetchOptions: opts,
		Alert: func(_ []byte, h uint8, _ string) { e.mu.Lock(); e.alert = append(e.alert, h); e.mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (e *env) handle(h http.HandlerFunc) { e.mu.Lock(); e.h = h; e.mu.Unlock() }

func (e *env) requests() []*http.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.reqs)
}

func source(t *testing.T, p extsub.ExternalSourcePayload, sourceGen uint64) Resource {
	t.Helper()
	p.Version = 1
	sealed, err := extsub.SealItem(rand.NewChaCha8([32]byte{9}), extsub.ItemContext{Secret: secret, NetworkID: netID,
		ResourceID: resID, Gen: 1, Kind: extsub.KindSource}, &p)
	if err != nil {
		t.Fatal(err)
	}
	kind := SourceHTTPURL
	if p.URL == "" {
		kind = SourceInline
	}
	return Resource{ID: resID, SourceKind: kind, SourceSealed: sealed, SecretGen: 1, SourceGen: sourceGen}
}

func (e *env) res(t *testing.T) Resource {
	return source(t, extsub.ExternalSourcePayload{URL: e.srv.URL + "/sub/0123456789abcdef"}, 0)
}

func (e *env) stored(t *testing.T) *extsub.ExternalSubSnapshot {
	t.Helper()
	raw, _, ok := e.store.Get(extsub.SnapKey(resID))
	if !ok {
		t.Fatal("no snapshot stored")
	}
	s, g, err := extsub.OpenSnapshot(secrets{1: secret}.ExtsubSecret, netID, resID, raw)
	if err != nil || g != 1 {
		t.Fatalf("open stored snapshot: %v (gen %d)", err, g)
	}
	return s
}

const body2 = "vless b.example.net 443\ntrojan a.example.net 8443\n"

func okHandler(etag string, extra map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if etag != "" && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		for k, v := range extra {
			w.Header().Set(k, v)
		}
		_, _ = w.Write([]byte(body2))
	}
}

func within(t *testing.T, got, base time.Time, d time.Duration) {
	t.Helper()
	lo, hi := base.Add(d*8/10), base.Add(d*12/10)
	if got.Before(lo) || got.After(hi) {
		t.Fatalf("next = %v, want within [%v, %v]", got, lo, hi)
	}
}

// ---- tests ---------------------------------------------------------------------------

func TestRefreshStoresEncryptedSnapshotAndHonoursETag(t *testing.T) {
	e := newEnv(t, nodeA, okHandler(`"v1"`, map[string]string{
		"subscription-userinfo":   "upload=100; download=200; total=10000; expire=1799999999",
		"profile-update-interval": "2",
	}))
	res := e.res(t)
	live := [][]byte{nodeA, nodeB}

	out := e.f.Tick(context.Background(), []Resource{res}, live)
	if len(out) != 1 || out[0].Err != nil || out[0].Health != extsub.HealthActive || !out[0].Changed {
		t.Fatalf("first tick: %+v", out)
	}
	s := e.stored(t)
	if len(s.Endpoints) != 2 || bytes.Compare(s.Endpoints[0].Ref, s.Endpoints[1].Ref) >= 0 {
		t.Fatalf("endpoints not sorted: %+v", s.Endpoints)
	}
	if s.ETag != `"v1"` || s.UpdateIntervalS != 7200 || s.QuotaUpload != 100 || s.QuotaDownload != 200 ||
		s.QuotaTotal != 10000 || s.ExpireAt != 1799999999 || s.FetchedAt != unix(t0) {
		t.Fatalf("snapshot metadata: %+v", s)
	}
	within(t, out[0].Next, t0, 2*time.Hour)

	// The stored value is ciphertext: no host or credential in clear.
	raw, _, _ := e.store.Get(extsub.SnapKey(resID))
	if bytes.Contains(raw, []byte("example.net")) || bytes.Contains(raw, []byte("example")) {
		t.Fatal("snapshot stored in clear")
	}

	// Not due yet: no request.
	e.clk.add(time.Hour)
	if out := e.f.Tick(context.Background(), []Resource{res}, live); len(out) != 0 || len(e.requests()) != 1 {
		t.Fatalf("early tick fetched: %+v", out)
	}

	// Due: conditional request, 304 keeps the endpoints.
	e.clk.set(out[0].Next)
	out2 := e.f.Tick(context.Background(), []Resource{res}, live)
	reqs := e.requests()
	if len(out2) != 1 || len(reqs) != 2 || reqs[1].Header.Get("If-None-Match") != `"v1"` {
		t.Fatalf("second tick: %+v, %d requests", out2, len(reqs))
	}
	if out2[0].Changed || out2[0].Health != extsub.HealthActive || len(e.stored(t).Endpoints) != 2 ||
		e.stored(t).FetchedAt != unix(e.clk.Now()) {
		t.Fatalf("304 result: %+v", out2[0])
	}
}

func TestSyntheticIdentityIsStableAcrossBans(t *testing.T) {
	e := newEnv(t, nodeA, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	res := e.res(t)
	wantHWID, err := extsub.DefaultHWID(secret, resID, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var healths []uint8
	var delays []time.Duration
	for range 4 {
		r := e.f.Refresh(context.Background(), res)
		healths = append(healths, r.Health)
		delays = append(delays, r.Next.Sub(e.clk.Now()))
		e.clk.set(r.Next)
	}
	want := []uint8{extsub.HealthDegraded, extsub.HealthDegraded, extsub.HealthBannedSuspected, extsub.HealthBannedSuspected}
	if !slices.Equal(healths, want) {
		t.Fatalf("healths = %v, want %v", healths, want)
	}
	if !slices.Equal(e.alert, []uint8{extsub.HealthBannedSuspected}) {
		t.Fatalf("alerts = %v", e.alert)
	}
	for i, d := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour} {
		if delays[i] < d*8/10 || delays[i] > d*12/10 {
			t.Fatalf("backoff %d = %v, want about %v", i, delays[i], d)
		}
	}
	for _, r := range e.requests() {
		if r.Header.Get("X-Hwid") != wantHWID || r.Header.Get("User-Agent") != fetch.DefaultUserAgent {
			t.Fatalf("identity changed: hwid=%q ua=%q", r.Header.Get("X-Hwid"), r.Header.Get("User-Agent"))
		}
	}

	// Provider reinstates the account: active again.
	e.handle(okHandler("", nil))
	if r := e.f.Refresh(context.Background(), res); r.Health != extsub.HealthActive {
		t.Fatalf("after recovery: %+v", r)
	}
}

func TestDeviceLimitCountsAsBanSignal(t *testing.T) {
	e := newEnv(t, nodeA, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("DEVICE-LIMIT\n")) })
	res := e.res(t)
	var last Result
	for range DefaultBanThreshold {
		last = e.f.Refresh(context.Background(), res)
	}
	if last.Health != extsub.HealthBannedSuspected {
		t.Fatalf("health = %d", last.Health)
	}
}

func TestTransientFailuresDegradeThenDead(t *testing.T) {
	e := newEnv(t, nodeA, okHandler("", nil))
	res := e.res(t)
	if r := e.f.Refresh(context.Background(), res); r.Health != extsub.HealthActive {
		t.Fatalf("first: %+v", r)
	}
	e.handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	e.clk.add(time.Hour)
	r := e.f.Refresh(context.Background(), res)
	if r.Health != extsub.HealthDegraded || len(e.stored(t).Endpoints) != 2 {
		t.Fatalf("degraded must keep the last endpoints: %+v", r)
	}
	e.clk.set(t0.Add(DefaultDegradedHold))
	if r := e.f.Refresh(context.Background(), res); r.Health != extsub.HealthDeadSuspected {
		t.Fatalf("after hold: %+v", r)
	}
	if !slices.Equal(e.alert, []uint8{extsub.HealthDeadSuspected}) {
		t.Fatalf("alerts = %v", e.alert)
	}
}

func TestQuotaAndExpiry(t *testing.T) {
	e := newEnv(t, nodeA, okHandler("", map[string]string{"subscription-userinfo": "upload=600; download=400; total=1000"}))
	res := e.res(t)
	if r := e.f.Refresh(context.Background(), res); r.Health != extsub.HealthQuotaExhausted {
		t.Fatalf("quota: %+v", r)
	}
	e.handle(okHandler("", map[string]string{"subscription-userinfo": fmt.Sprintf("expire=%d", t0.Unix()-1)}))
	if r := e.f.Refresh(context.Background(), res); r.Health != extsub.HealthExpired {
		t.Fatalf("expiry: %+v", r)
	}
}

type mapResolver map[string]string

func (m mapResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ip, ok := m[host]; ok {
		return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
	}
	return nil, fmt.Errorf("no such host %s", host)
}

func TestSSRFBlockedAfterResolution(t *testing.T) {
	for _, tc := range []struct{ name, url, ip string }{
		{"loopback-literal", "", ""},
		{"metadata", "http://meta.example.net/latest", "169.254.169.254"},
		{"private", "https://sub.example.net:8443/sub/x", "10.0.0.7"},
		{"loopback-dns", "http://local.example.net/x", "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nodeA, okHandler("", nil))
			opts := fetch.DefaultOptions()
			opts.Resolver = mapResolver{"meta.example.net": tc.ip, "sub.example.net": tc.ip, "local.example.net": tc.ip}
			e.f.cfg.FetchOptions = opts // AllowPrivate false
			u := tc.url
			if u == "" {
				u = e.srv.URL + "/sub/x"
			}
			r := e.f.Refresh(context.Background(), source(t, extsub.ExternalSourcePayload{URL: u}, 0))
			if !errors.Is(r.Err, fetch.ErrSSRFBlocked) || r.Health != extsub.HealthDegraded {
				t.Fatalf("result: %+v", r)
			}
			if n := len(e.requests()); n != 0 {
				t.Fatalf("%d requests reached the server", n)
			}
		})
	}
}

func TestRedirectTargetsChecked(t *testing.T) {
	// The front server is reachable (loopback allowed for the test); its
	// redirect points into the network's overlay prefix, as a literal or via
	// DNS, and must be refused before any connection to the target.
	for _, tc := range []struct{ name, target string }{
		{"literal", "http://127.0.0.2:%s/sub"},
		{"after-dns", "http://overlay.example.net:%s/sub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nodeA, okHandler("", nil))
			_, port, _ := net.SplitHostPort(strings.TrimPrefix(e.srv.URL, "http://"))
			e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/front" {
					http.Redirect(w, r, fmt.Sprintf(tc.target, port), http.StatusFound)
					return
				}
				t.Errorf("redirect target reached: %s", r.URL)
			})
			opts := fetch.DefaultOptions()
			opts.AllowPrivate = true
			opts.Resolver = mapResolver{"overlay.example.net": "127.0.0.2"}
			e.f.cfg.FetchOptions = opts
			e.f.cfg.Overlay = []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}
			r := e.f.Refresh(context.Background(), source(t, extsub.ExternalSourcePayload{URL: e.srv.URL + "/front"}, 0))
			if !errors.Is(r.Err, fetch.ErrSSRFBlocked) || r.Health != extsub.HealthDegraded {
				t.Fatalf("result: %+v", r)
			}
		})
	}
}

func TestBodyLimit(t *testing.T) {
	e := newEnv(t, nodeA, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 4096))
	})
	opts := fetch.DefaultOptions()
	opts.AllowPrivate = true
	opts.MaxRawBytes = 1024
	e.f.cfg.FetchOptions = opts
	r := e.f.Refresh(context.Background(), e.res(t))
	if !errors.Is(r.Err, fetch.ErrResponseTooLarge) || r.Health != extsub.HealthDegraded {
		t.Fatalf("result: %+v", r)
	}
}

func TestResponsible(t *testing.T) {
	live := [][]byte{nodeB, nodeA}
	for _, tc := range []struct {
		name    string
		fetcher []byte
		self    []byte
		fresh   bool
		want    bool
	}{
		{"lowest live fetches", nil, nodeA, true, true},
		{"others wait", nil, nodeB, true, false},
		{"preferred fetcher_node", nodeB, nodeB, true, true},
		{"lowest defers to fetcher_node", nodeB, nodeA, true, false},
		{"failover when stale", nodeB, nodeA, false, true},
		{"preferred lowest stale: next lowest", nil, nodeB, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Responsible(Resource{ID: resID, FetcherNode: tc.fetcher}, tc.self, live, tc.fresh)
			if got != tc.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestSingleFetcherAndFailover(t *testing.T) {
	e := newEnv(t, nodeA, okHandler("", nil))
	b := e.fetcher(t, nodeB, e.store)
	res := e.res(t)
	res.RefreshSec = 3600
	live := [][]byte{nodeA, nodeB}
	for range 6 {
		e.f.Tick(context.Background(), []Resource{res}, live)
		b.Tick(context.Background(), []Resource{res}, live)
		e.clk.add(20 * time.Minute)
	}
	n := len(e.requests())
	if n < 1 || n > 2 {
		t.Fatalf("%d requests in 2 h with a 1 h interval", n)
	}
	// A stops refreshing (still listed as live): B waits until the snapshot
	// is older than max(2 × refresh, 30 min), then takes over.
	before := len(e.requests())
	_, last, _ := e.store.Get(extsub.SnapKey(resID))
	e.clk.set(last.Add(FailoverAge(time.Hour) - time.Minute))
	b.Tick(context.Background(), []Resource{res}, live)
	if len(e.requests()) != before {
		t.Fatal("B fetched while A's snapshot was fresh")
	}
	e.clk.set(last.Add(FailoverAge(time.Hour) + time.Minute))
	if out := b.Tick(context.Background(), []Resource{res}, live); len(out) != 1 || len(e.requests()) != before+1 {
		t.Fatalf("B did not take over: %+v", out)
	}
}

func TestSourceReplacementResetsIdentityAndETag(t *testing.T) {
	e := newEnv(t, nodeA, okHandler(`"v1"`, nil))
	res := e.res(t)
	e.f.Refresh(context.Background(), res)
	res2 := source(t, extsub.ExternalSourcePayload{URL: e.srv.URL + "/sub/new"}, 1)
	out := e.f.Tick(context.Background(), []Resource{res2}, [][]byte{nodeA})
	reqs := e.requests()
	if len(out) != 1 || len(reqs) != 2 {
		t.Fatalf("replaced source not fetched at once: %+v", out)
	}
	h0, _ := extsub.DefaultHWID(secret, resID, 0, 0, 0)
	h1, _ := extsub.DefaultHWID(secret, resID, 1, 0, 0)
	if reqs[0].Header.Get("X-Hwid") != h0 || reqs[1].Header.Get("X-Hwid") != h1 || h0 == h1 {
		t.Fatal("HWID not re-derived with source_gen")
	}
	if reqs[1].Header.Get("If-None-Match") != "" {
		t.Fatal("ETag of the old source sent to the new one")
	}
	if e.stored(t).SourceGen != 1 {
		t.Fatal("snapshot source_gen not updated")
	}
}

func TestInlineSourceNeedsNoNetwork(t *testing.T) {
	e := newEnv(t, nodeA, okHandler("", nil))
	res := source(t, extsub.ExternalSourcePayload{InlineData: []byte(body2), FileName: "sub.txt"}, 0)
	r := e.f.Refresh(context.Background(), res)
	if r.Health != extsub.HealthActive || len(e.stored(t).Endpoints) != 2 || len(e.requests()) != 0 {
		t.Fatalf("inline: %+v", r)
	}
}

func TestIdentityHeaders(t *testing.T) {
	src := &extsub.ExternalSourcePayload{Version: 1, UserAgent: "throne",
		ExtraHeader: map[string]string{"accept-language": "en", "X-Hwid": "ffffffffffffffffffffffffffffffff", "Cookie": "a=b"}}
	res := Resource{ID: resID, Profile: &extsub.DeviceProfile{Version: 1, HWID: "0123456789abcdef0123456789abcdef",
		DeviceOS: "Linux", DeviceModel: "server-gw"}}
	id, err := Identity(res, secret, src)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"x-hwid": "0123456789abcdef0123456789abcdef", "x-device-os": "Linux",
		"x-device-model": "server-gw", "Accept-Language": "en"}
	if fmt.Sprint(id.Headers) != fmt.Sprint(want) || id.UserAgent != fetch.UserAgentThrone {
		t.Fatalf("identity = %+v", id)
	}
}

func TestFetcherSanitizesJoinedErrorsInLogsAndResult(t *testing.T) {
	const secretTok = "AUTH_FETCH_SECRET_TOK_999" //nolint:gosec // G101: fake test token
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	st := NewMemStore(clk)
	f, err := New(Config{
		Self:      nodeA,
		NetworkID: netID,
		Clock:     clk,
		Rand:      rand.NewChaCha8([32]byte{1}),
		Store:     st,
		Secrets:   SecretsFunc(func(uint64) ([]byte, error) { return secret, nil }),
		Parser:    CoreParser{},
		Logger:    logger,
		HTTP: func(context.Context, string, fetch.Options) (fetch.RawResponse, error) {
			return fetch.RawResponse{}, errors.Join(
				errors.New("first failure"),
				&url.Error{Op: "Get", URL: "https://provider.example.test/sub/" + secretTok, Err: errors.New("dial boom")},
			)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := source(t, extsub.ExternalSourcePayload{URL: "https://provider.example.test/sub/" + secretTok}, 0)
	got := f.Refresh(context.Background(), res)
	if got.Err == nil {
		t.Fatal("expected error from Refresh")
	}
	if strings.Contains(got.Err.Error(), secretTok) {
		t.Fatalf("Result.Err leaked secret token: %q", got.Err.Error())
	}
	if strings.Contains(logBuf.String(), secretTok) {
		t.Fatalf("Fetcher logger leaked secret token: %q", logBuf.String())
	}
}

func TestTickBoundedWorkersAndPruning(t *testing.T) {
	e := &env{clk: &clock{t: t0}}
	e.store = &store{clk: e.clk, m: map[string]rec{}}
	self := bytes.Repeat([]byte{1}, 32)
	f := e.fetcher(t, self, e.store)
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	f.cfg.HTTP = func(ctx context.Context, _ string, _ fetch.Options) (fetch.RawResponse, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return fetch.RawResponse{}, errors.New("offline")
	}
	var resources []Resource
	for i := range 8 {
		id := bytes.Repeat([]byte{byte(i + 1)}, 16)
		sealed, err := extsub.SealItem(rand.NewChaCha8([32]byte{9}), extsub.ItemContext{Secret: secret, NetworkID: netID, ResourceID: id, Gen: 1, Kind: extsub.KindSource}, &extsub.ExternalSourcePayload{Version: 1, URL: "https://source.example/sub"})
		if err != nil {
			t.Fatal(err)
		}
		resources = append(resources, Resource{ID: id, SourceKind: SourceHTTPURL, SourceSealed: sealed, SecretGen: 1})
	}
	done := make(chan []Result, 1)
	go func() { done <- f.Tick(t.Context(), resources, [][]byte{self}) }()
	for range 4 {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("workers did not run concurrently")
		}
	}
	if len(started) > 0 {
		t.Error("too many workers")
	}
	close(release)
	out := <-done
	if len(out) != len(resources) {
		t.Fatalf("got %d results", len(out))
	}
	for i, r := range out {
		if r.Snapshot == nil || !bytes.Equal(r.Snapshot.ResourceID, resources[i].ID) {
			t.Fatalf("order %d", i)
		}
	}
	resources[0].Status = StatusPaused
	f.Tick(t.Context(), resources[:2], [][]byte{self})
	if len(f.st) != 1 || f.NextDue(resources[1].ID).IsZero() {
		t.Fatal("stale schedule")
	}
	f.Tick(t.Context(), nil, nil)
	if len(f.st) != 0 {
		t.Fatal("stale schedules after final removal")
	}
}
