package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"

	"meshvpn.local/core/node"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/keys"
)

const (
	testPortMin = 24000
	testPortMax = 30000
)

var (
	usedTestPortsMu sync.Mutex
	nextTestPort    uint16 = testPortMin
	usedTestPorts          = map[uint16]bool{}
)

// reserveTestPort reserves a free port outside the kernel's ephemeral outbound
// range (32768..60999) from a single pool shared across TCP and UDP callers.
// Dual-protocol inbounds (shadowsocks, mixed) bind both TCP and UDP on the
// port returned by freeTCPPort, so sharing the pool and probing both protocols
// prevents freeUDPPort from handing the same port to a concurrent WireGuard or
// Hysteria2 listener. The reservation is released on test cleanup.
func reserveTestPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestPort
		nextTestPort++
		if nextTestPort >= testPortMax {
			nextTestPort = testPortMin
		}
		if usedTestPorts[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = pc.Close()
		usedTestPorts[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestPorts, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free test port in reserved range")
	return 0
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	return reserveTestPort(t)
}

func testKeySet(t *testing.T) *keys.KeySet {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := keys.InitKeys(dir, keys.InitOptions{Rand: rand.Reader}); err != nil {
		t.Fatal(err)
	}
	ks, err := keys.LoadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ks.Close)
	return ks
}

func TestAdapterApplyWithRealMeshbox(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "error"})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewAdapter(srv, ks)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Close() }()

	ctx := context.Background()
	keyA := strings.Repeat("a", 32) + ":0"
	keyB := strings.Repeat("b", 32) + ":1"
	uuid1 := node.Credential{UUID: "00000000-0000-4000-8000-000000000001"}
	uuid2 := node.Credential{UUID: "00000000-0000-4000-8000-000000000002"}
	pw1 := node.Credential{Password: "hy2-pass-1"}

	d := node.DesiredNode{
		NodeID:     strings.Repeat("1", 64),
		Generation: 1,
		Inbounds: []node.Inbound{
			{
				Tag:        "xhttp-in",
				Transport:  node.XHTTP,
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				ListenPort: freeTCPPort(t),
				Params: node.TransportParams{
					Reality: &node.RealityParams{
						Dest:        "127.0.0.1:443",
						ServerNames: []string{"example.test"},
						PrivateKey:  "reality/0",
						ShortIDs:    []string{"0a"},
					},
					XHTTP: &node.XHTTPParams{
						Path: "/xs",
						Mode: node.XHTTPStreamUp,
					},
				},
				Users: []node.User{
					{Key: keyA, Creds: []node.Credential{uuid1, uuid2}},
				},
			},
			{
				Tag:        "hy2-in",
				Transport:  node.Hysteria2,
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				ListenPort: freeUDPPort(t),
				Params:     node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users: []node.User{
					{Key: keyB, Creds: []node.Credential{pw1}},
				},
			},
		},
	}
	d.Canonicalize()

	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	// Idempotent second Apply.
	if err := eng.Apply(ctx, d); err != nil {
		t.Fatalf("idempotent Apply: %v", err)
	}

	// Update users in place (end grace window for keyA).
	d2 := d.Clone()
	d2.Generation = 2
	d2.Inbounds[0].Users[0].Creds = []node.Credential{uuid2}
	if err := eng.Apply(ctx, d2); err != nil {
		t.Fatalf("update users Apply: %v", err)
	}
	// The first Apply rebuilt the box with the egress guard (issue #20).
	users, err := eng.srv.(*meshbox.Server).Users("xhttp-in")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].UUID != uuid2.UUID {
		t.Fatalf("meshbox users = %+v, want only uuid2", users)
	}

	// Invalid DesiredNode must return ErrInvalidNode and leave state intact.
	bad := d2.Clone()
	bad.NodeID = "bad"
	if err := eng.Apply(ctx, bad); !errors.Is(err, node.ErrInvalidNode) {
		t.Fatalf("invalid Apply err = %v, want ErrInvalidNode", err)
	}
	if s, err := eng.Sessions(ctx); err != nil || len(s) != 0 {
		t.Fatalf("Sessions = (%+v, %v), want empty", s, err)
	}
}

type faultBackend struct {
	failUpsertTag   string
	failRollbackTag string
	upserts         []string
	users           map[string][]meshbox.User
	sessions        map[string][]meshbox.SessionInfo
	killed          []string
}

func (f *faultBackend) Start() error { return nil }
func (f *faultBackend) Close() error { return nil }
func (f *faultBackend) UpsertInbound(spec meshbox.InboundSpec) error {
	tag := spec.InboundTag()
	if tag == f.failUpsertTag {
		f.failUpsertTag = "" // only fail the forward attempt
		return errors.New("boom upsert")
	}
	if tag == f.failRollbackTag {
		return errors.New("boom rollback")
	}
	f.upserts = append(f.upserts, tag)
	return nil
}
func (f *faultBackend) RemoveInbound(string) error { return nil }
func (f *faultBackend) ReplaceUsers(tag string, users []meshbox.User) error {
	if f.users == nil {
		f.users = make(map[string][]meshbox.User)
	}
	f.users[tag] = users
	return nil
}
func (f *faultBackend) ReplaceAWGPeers(string, []meshbox.AWGPeer) error { return nil }
func (f *faultBackend) ApplyRouting(meshbox.RoutingUpdate) error        { return nil }
func (f *faultBackend) Sessions() map[string][]meshbox.SessionInfo      { return f.sessions }
func (f *faultBackend) KillSessions(k string) int {
	f.killed = append(f.killed, k)
	return 1
}

func TestAdapterRollbackAndErrApplyPartial(t *testing.T) {
	t.Parallel()
	ks := testKeySet(t)
	ctx := context.Background()
	keyA := strings.Repeat("a", 32) + ":0"

	makeDesired := func(gen uint64, port1, port2 uint16) node.DesiredNode {
		d := node.DesiredNode{
			NodeID:     strings.Repeat("1", 64),
			Generation: gen,
			Inbounds: []node.Inbound{
				{
					Tag:        "in1",
					Transport:  node.Hysteria2,
					ListenAddr: netip.MustParseAddr("127.0.0.1"),
					ListenPort: port1,
					Params:     node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
					Users:      []node.User{{Key: keyA, Creds: []node.Credential{{Password: "pw1"}}}},
				},
			},
		}
		if port2 != 0 {
			d.Inbounds = append(d.Inbounds, node.Inbound{
				Tag:        "in2",
				Transport:  node.Hysteria2,
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				ListenPort: port2,
				Params:     node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
				Users:      []node.User{{Key: keyA, Creds: []node.Credential{{Password: "pw2"}}}},
			})
		}
		d.Canonicalize()
		return d
	}

	fb := &faultBackend{}
	eng := newAdapterWithBackend(fb, ks)
	// The first Apply rebuilds the box (egress guard rules): keep fb.
	eng.newBackend = func(json.RawMessage, []netip.Prefix, ...adapter.ConnectionTracker) (meshboxBackend, error) {
		return fb, nil
	}
	d1 := makeDesired(1, 10001, 0)
	if err := eng.Apply(ctx, d1); err != nil {
		t.Fatalf("d1 Apply: %v", err)
	}

	// Failed forward apply with successful rollback must NOT wrap ErrApplyPartial.
	fb.failUpsertTag = "in2"
	d2 := makeDesired(2, 10002, 10003)
	err := eng.Apply(ctx, d2)
	if err == nil || errors.Is(err, node.ErrApplyPartial) {
		t.Fatalf("Apply err = %v, want non-ErrApplyPartial failure", err)
	}

	// Failed forward apply AND failed rollback MUST wrap ErrApplyPartial.
	fb.failUpsertTag = "in2"
	fb.failRollbackTag = "in1"
	err = eng.Apply(ctx, d2)
	if !errors.Is(err, node.ErrApplyPartial) {
		t.Fatalf("Apply err = %v, want ErrApplyPartial", err)
	}
}

func TestRebuildRetriesCollidingLoopbackPorts(t *testing.T) {
	t.Parallel()
	inboundPort := func(t *testing.T, raw json.RawMessage, tag string) uint16 {
		t.Helper()
		var cfg struct {
			Inbounds []struct {
				Tag        string `json:"tag"`
				ListenPort uint16 `json:"listen_port"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal rawConfig: %v", err)
		}
		for _, in := range cfg.Inbounds {
			if in.Tag == tag {
				return in.ListenPort
			}
		}
		t.Fatalf("inbound %q not found in rawConfig", tag)
		return 0
	}

	cases := []struct {
		name      string
		tag       string
		plan      boxPlan
		errMsg    string
		wantRetry bool
	}{
		{
			name:      "ext_guard_collision",
			tag:       extGuardInboundTag,
			plan:      boxPlan{ExtGuard: true},
			errMsg:    "meshbox: box.Start: start inbound: start inbound/socks[__ext_guard_in]: listen tcp 127.0.0.1:0: bind: address already in use",
			wantRetry: true,
		},
		{
			name:      "gateway_collision",
			tag:       gatewayInboundTag,
			plan:      boxPlan{Gateway: true},
			errMsg:    "meshbox: box.Start: start inbound: start inbound/socks[__gateway]: listen tcp 127.0.0.1:0: bind: address already in use",
			wantRetry: true,
		},
		{
			name:      "unrelated_addr_in_use",
			tag:       extGuardInboundTag,
			plan:      boxPlan{ExtGuard: true},
			errMsg:    "meshbox: box.Start: start inbound: start inbound/hysteria2[hy2-in]: listen udp 0.0.0.0:443: bind: address already in use",
			wantRetry: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ks := testKeySet(t)
			fb := &faultBackend{}
			eng := newAdapterWithBackend(fb, ks)
			var attempts int
			var firstPort, secondPort uint16
			eng.newBackend = func(raw json.RawMessage, _ []netip.Prefix, _ ...adapter.ConnectionTracker) (meshboxBackend, error) {
				attempts++
				p := inboundPort(t, raw, tc.tag)
				if attempts == 1 {
					firstPort = p
					return nil, errors.New(tc.errMsg)
				}
				secondPort = p
				return fb, nil
			}
			eng.mu.Lock()
			err := eng.rebuildLocked(tc.plan, nil, nil)
			eng.mu.Unlock()
			if tc.wantRetry {
				if err != nil {
					t.Fatalf("rebuildLocked failed: %v", err)
				}
				if attempts != 2 {
					t.Fatalf("attempts = %d, want 2", attempts)
				}
				if firstPort == 0 || secondPort == 0 {
					t.Fatalf("expected non-zero ports: first=%d second=%d", firstPort, secondPort)
				}
			} else {
				if err == nil {
					t.Fatal("rebuildLocked succeeded, want error")
				}
				if attempts != 1 {
					t.Fatalf("attempts = %d, want 1 (no retry for unrelated listener)", attempts)
				}
			}
		})
	}
}

func TestKillRemovedSessionsLocked(t *testing.T) {
	t.Parallel()
	fb := &faultBackend{}
	a := &Adapter{srv: fb, hasApplied: true}

	credKeep := node.Credential{Password: "keep"}
	credDrop := node.Credential{Password: "drop"}
	credOld := node.Credential{Password: "old"}
	credNew := node.Credential{Password: "new"}
	credMoved := node.Credential{Password: "moved"}
	credRemovedInbound := node.Credential{Password: "gone"}

	userKeep := strings.Repeat("a", 32) + ":0"
	userDrop := strings.Repeat("b", 32) + ":0"
	userChange := strings.Repeat("c", 32) + ":0"
	userMoveFrom := strings.Repeat("d", 32) + ":0"
	userMoveTo := strings.Repeat("e", 32) + ":0"

	mkKeep := meshboxUserKey(userKeep, credKeep)
	mkDrop := meshboxUserKey(userDrop, credDrop)
	mkChange := meshboxUserKey(userChange, credOld)
	mkMoved := meshboxUserKey(userMoveFrom, credMoved)
	mkRemovedInbound := meshboxUserKey(userKeep, credRemovedInbound)

	peerKeepID := strings.Repeat("1", 64)
	peerDropID := strings.Repeat("2", 64)
	peerChangeID := strings.Repeat("3", 64)

	a.activeCredKeys = map[string]map[string]map[string]node.Credential{
		"in1": {
			userKeep:     {mkKeep: credKeep},
			userDrop:     {mkDrop: credDrop},
			userChange:   {mkChange: credOld},
			userMoveFrom: {mkMoved: credMoved},
		},
		"in-removed": {
			userKeep: {mkRemovedInbound: credRemovedInbound},
		},
	}
	a.lastGood.Overlay = &node.Overlay{
		Peers: []node.OverlayPeer{
			{NodeID: peerKeepID, PublicKey: "pk-keep", AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}},
			{NodeID: peerDropID, PublicKey: "pk-drop", AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}},
			{NodeID: peerChangeID, PublicKey: "pk-old", AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.4/32")}},
		},
	}

	builtIn := []builtInbound{
		{
			desired: node.Inbound{Tag: "in1"},
			credKeyMap: map[string]map[string]node.Credential{
				userKeep:   {mkKeep: credKeep},
				userChange: {mkChange: credNew},
				userMoveTo: {mkMoved: credMoved},
			},
		},
	}
	newOverlay := &node.Overlay{
		Peers: []node.OverlayPeer{
			{NodeID: peerKeepID, PublicKey: "pk-keep", AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}},
			{NodeID: peerChangeID, PublicKey: "pk-new", AllowedAddrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.4/32")}},
		},
	}

	a.killRemovedSessionsLocked(builtIn, newOverlay)

	want := []string{
		mkDrop,
		mkChange,
		mkMoved,
		mkRemovedInbound,
		overlayPeerKey(peerDropID),
		overlayPeerKey(peerChangeID),
	}
	got := slices.Clone(fb.killed)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("killed = %v, want %v", got, want)
	}
}

func BenchmarkKillRemovedSessionsLocked(b *testing.B) {
	for _, n := range []int{100, 1000, 2000, 5000} {
		b.Run(fmt.Sprintf("users=%d", n), func(b *testing.B) {
			oldUsers := make(map[string]map[string]node.Credential, n)
			newUsers := make(map[string]map[string]node.Credential, n-1)
			for i := range n {
				uk := fmt.Sprintf("%032x:0", i)
				c := node.Credential{Password: fmt.Sprintf("pw-%d", i)}
				mk := meshboxUserKey(uk, c)
				oldUsers[uk] = map[string]node.Credential{mk: c}
				if i != n-1 {
					newUsers[uk] = map[string]node.Credential{mk: c}
				}
			}
			fb := &faultBackend{}
			a := &Adapter{
				srv:            fb,
				activeCredKeys: map[string]map[string]map[string]node.Credential{"in1": oldUsers},
			}
			builtIn := []builtInbound{{desired: node.Inbound{Tag: "in1"}, credKeyMap: newUsers}}
			b.ResetTimer()
			for range b.N {
				fb.killed = fb.killed[:0]
				a.killRemovedSessionsLocked(builtIn, nil)
			}
		})
	}
}
