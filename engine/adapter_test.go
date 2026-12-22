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
	nextTestTCPPort uint16 = testPortMin
	nextTestUDPPort uint16 = testPortMin
	usedTestTCP            = map[uint16]bool{}
	usedTestUDP            = map[uint16]bool{}
)

// freeTCPPort reserves a free loopback TCP port outside the kernel's ephemeral
// outbound range (32768..60999) so parallel tests and client dials cannot steal
// it before sing-box binds it. The reservation is released on test cleanup.
func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestTCPPort
		nextTestTCPPort++
		if nextTestTCPPort >= testPortMax {
			nextTestTCPPort = testPortMin
		}
		if usedTestTCP[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = ln.Close()
		usedTestTCP[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestTCP, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free TCP test port in reserved range")
	return 0
}

// freeUDPPort reserves a free IPv4 UDP port outside the kernel's ephemeral
// outbound range (32768..60999) so parallel tests and QUIC/WireGuard sockets
// cannot steal it before sing-box binds it. The reservation is released on test
// cleanup.
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	for range testPortMax - testPortMin {
		usedTestPortsMu.Lock()
		p := nextTestUDPPort
		nextTestUDPPort++
		if nextTestUDPPort >= testPortMax {
			nextTestUDPPort = testPortMin
		}
		if usedTestUDP[p] {
			usedTestPortsMu.Unlock()
			continue
		}
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			usedTestPortsMu.Unlock()
			continue
		}
		_ = pc.Close()
		usedTestUDP[p] = true
		usedTestPortsMu.Unlock()
		t.Cleanup(func() {
			usedTestPortsMu.Lock()
			delete(usedTestUDP, p)
			usedTestPortsMu.Unlock()
		})
		return p
	}
	t.Fatal("no free UDP test port in reserved range")
	return 0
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
