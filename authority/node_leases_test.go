package authority

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/node"
)

// awgNodeFields returns the Node fields that give a node an AWG inbound.
func awgNodeFields() map[uint64]any {
	return map[uint64]any{
		oplog.NodeEndpoints: []any{map[uint64]any{1: []byte("e-awg"), 2: netip.MustParseAddr("192.0.2.10").AsSlice(),
			3: uint64(51820), 4: []byte("p-awg"), 5: []byte("default")}},
		oplog.NodeAWG: map[uint64]any{1: bytes.Repeat([]byte{0x33}, 32), 2: "10.77.0.0/16", 3: "fd6d:6573:6876::/64"},
	}
}

func TestNodeBundleWith20kAWGSlotsFitsLimit(t *testing.T) {
	t.Parallel()
	const slots = 20_000
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli()
	ad := newAdminOps(t, tn)

	rawOps := [][]byte{
		ad.op(t, nowMs, oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, map[uint64]any{oplog.ProfileProtocol: "awg"}),
		ad.op(t, nowMs, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, awgNodeFields()),
	}
	// The state is assembled directly: evaluating 60k signed ops is not what
	// is measured here.
	ost := &oplog.State{Entities: map[oplog.EntityKey]map[uint64]cbor.RawMessage{}}
	put := func(typ uint8, id []byte, fields map[uint64]any) {
		f := map[uint64]cbor.RawMessage{}
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			f[k] = b
		}
		ost.Entities[oplog.EntityKey{Type: typ, ID: string(id)}] = f
	}
	node1 := awgNodeFields()
	node1[oplog.NodeBoxKey] = tn.nodeBoxPK[:]
	node1[oplog.NodeRoles] = []string{"entry", "exit"}
	put(oplog.EntityNode, tn.nodeID[:], node1)
	put(oplog.EntityTransportProfile, []byte("p-awg"), map[uint64]any{oplog.ProfileProtocol: "awg"})

	addr := netip.MustParseAddr("10.77.1.0")
	for i := range slots {
		userID := make([]byte, creds.UserIDSize)
		binary.BigEndian.PutUint64(userID, uint64(i)+1) //nolint:gosec // G115: small test index
		uid, err := creds.UID(tn.secrets.PseudoSecret[:], tn.nodeID[:], userID)
		if err != nil {
			t.Fatal(err)
		}
		put(oplog.EntityUser, userID, map[uint64]any{oplog.UserStatus: uint64(1), oplog.UserCredGen: uint64(0)})
		put(oplog.EntityDevice, userID, map[uint64]any{
			oplog.DeviceUser: userID, oplog.DeviceBoxKey: tn.deviceBoxPK[:],
			oplog.DeviceSlot: uint64(0), oplog.DeviceSlotGen: uint64(0),
		})
		id := oplog.AwgLeaseID(tn.nodeID[:], uid, 0, 0)
		lease := map[uint64]any{
			oplog.AwgLeaseNode: tn.nodeID[:], oplog.AwgLeaseUID: uid,
			oplog.AwgLeaseSlot: uint64(0), oplog.AwgLeaseSlotGen: uint64(0),
			oplog.AwgLeaseIPv4: addr.AsSlice(),
		}
		addr = addr.Next()
		put(oplog.EntityAwgLease, id[:], lease)
		rawOps = append(rawOps, ad.op(t, nowMs, oplog.EntityAwgLease, id[:], oplog.ActionPut, lease))
	}

	compiler := &DefaultCompiler{Rand: realRand{}}
	b, err := compiler.CompileBundle(context.Background(), BundleRequest{
		NetworkID:  tn.netID,
		Audience:   bundle.Audience{Kind: bundle.AudienceNode, ID: tn.nodeID[:]},
		Seq:        1,
		NowHLC:     hlc.New(nowMs, 0).Uint64(),
		NotAfter:   hlc.New(nowMs+3600_000, 0).Uint64(),
		Chain:      tn.aums,
		ChainHead:  tn.head,
		OplogState: ost,
		RawOps:     rawOps,
		Secrets:    tn.secrets,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Ops) != 2 {
		t.Fatalf("node bundle Ops = %d, want 2 (profile and node, no leases)", len(b.Ops))
	}
	peers := 0
	for _, sl := range b.NodeSlots.Slots {
		peers += len(sl.AWG)
	}
	if peers != slots {
		t.Fatalf("AWG peers = %d, want %d", peers, slots)
	}
	if err := b.Sign(tn.issuer1); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	out, err := (&sync.GetBundleResponse{
		Version: sync.ProtocolVersion, Status: sync.BundleOK,
		ChainHead: tn.head[:], OpsDigest: tn.head[:], Bundle: raw, Seq: 1,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	leaseBytes := 0
	for _, op := range rawOps[2:] {
		leaseBytes += len(op)
	}
	t.Logf("lease ops left out of the bundle: %d bytes", leaseBytes)
	t.Logf("node bundle with %d AWG slots: %d bytes, response %d bytes", slots, len(raw), len(out))
	if len(out) > bundleSizeWarnBytes {
		t.Fatalf("response = %d bytes, want <= %d", len(out), bundleSizeWarnBytes)
	}
}

func TestWarnLargeBundle(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	s := &Server{
		log:      slog.New(slog.NewTextHandler(&buf, nil)),
		indexKey: [32]byte{0x42},
	}
	aud := sync.Audience{Kind: sync.AudienceNode, ID: []byte{1}}
	s.warnLargeBundle(aud, bundleSizeWarnBytes)
	if buf.Len() != 0 {
		t.Fatalf("warned at the threshold: %s", buf.String())
	}
	s.warnLargeBundle(aud, bundleSizeWarnBytes+1)
	if !bytes.Contains(buf.Bytes(), []byte("level=WARN")) {
		t.Fatalf("no warning above the threshold: %q", buf.String())
	}

	buf.Reset()
	rawDevID := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 4)
	devAud := sync.Audience{Kind: sync.AudienceDevice, ID: rawDevID}
	s.warnLargeBundle(devAud, bundleSizeWarnBytes+1)
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "dev:") {
		t.Fatalf("expected pseudonymized device warning, got %q", out)
	}
	if strings.Contains(out, fmt.Sprintf("%x", rawDevID)) {
		t.Fatalf("warnLargeBundle leaked raw device_id in logs: %q", out)
	}
}

// recEngine records the last applied DesiredNode.
type recEngine struct {
	mu   gosync.Mutex
	last corenode.DesiredNode
}

func (e *recEngine) Apply(_ context.Context, d corenode.DesiredNode) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.last = d.Clone()
	return nil
}

func (e *recEngine) KillSessions(context.Context, string) (int, error) { return 0, nil }
func (e *recEngine) Sessions(context.Context) ([]corenode.SessionInfo, error) {
	return nil, nil
}
func (e *recEngine) Close() error { return nil }

// awgUsers returns the number of AWG peers in the last applied state.
func (e *recEngine) awgUsers() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, in := range e.last.Inbounds {
		for _, u := range in.Users {
			for _, c := range u.Creds {
				if len(c.AllowedAddrs) > 0 {
					n++
				}
			}
		}
	}
	return n
}

func TestNodeAppliesAndRevokesAWGPeersWithoutLeaseOps(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	now := clk.Now()
	ad := newAdminOps(t, tn)
	st := loadStore(t, tn, true)
	ingest(t, tn.netID, st,
		ad.op(t, now, oplog.EntityTransportProfile, []byte("p-awg"), oplog.ActionPut, map[uint64]any{oplog.ProfileProtocol: "awg"}),
		ad.op(t, now+1, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, awgNodeFields()),
	)
	srv, err := NewServer(ServerConfig{
		NetworkID: tn.netID, AuthorityID: tn.auth1ID, SignKey: tn.auth1Sign, IssuerKey: tn.issuer1,
		ListenAddr: "127.0.0.1:0", Store: st, Clock: clk, Rand: realRand{}, Secrets: tn.secrets, LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if rep, err := srv.AllocateLeasesOnce(ctx); err != nil || rep.Submitted != 1 {
		t.Fatalf("AllocateLeasesOnce = %+v, %v", rep, err)
	}

	stateDir := filepath.Join(t.TempDir(), "node-state")
	authPub := tn.auth1Sign.Public()
	newNode := func(url string) (*node.Daemon, *recEngine) {
		eng := &recEngine{}
		d, err := node.NewDaemon(node.Config{
			NetworkID: tn.netID, NodeID: tn.nodeID, SignKey: tn.nodeSign, BoxKey: tn.nodeBoxSK,
			Authorities: []config.AuthorityPeer{{URL: url, SignKey: hex.EncodeToString(authPub[:])}},
			StateDir:    stateDir, Engine: eng, Compiler: &node.DefaultCompiler{}, Clock: clk, Rand: realRand{},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		return d, eng
	}
	// restart runs a node with no reachable authority until it has applied
	// its persisted bundle, and returns the number of AWG peers.
	restart := func(want int) {
		t.Helper()
		d, eng := newNode("https://127.0.0.1:1")
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- d.Run(runCtx) }()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, ok := d.LastApplied(); ok {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("persisted bundle was not applied")
			}
			time.Sleep(10 * time.Millisecond)
		}
		stop()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v", err)
		}
		if got := eng.awgUsers(); got != want {
			t.Fatalf("AWG peers after restart = %d, want %d", got, want)
		}
	}

	url := "https://" + srv.Addr()
	d1, eng1 := newNode(url)
	if err := d1.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := eng1.awgUsers(); got != 1 {
		t.Fatalf("AWG peers = %d, want 1", got)
	}
	_ = d1.Close()
	restart(1)

	d2, eng2 := newNode(url)
	if err := d2.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	ingest(t, tn.netID, st, ad.op(t, clk.Now(), oplog.EntityDevice, tn.deviceID, oplog.ActionTombstone, nil))
	if err := d2.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := eng2.awgUsers(); got != 0 {
		t.Fatalf("AWG peers after revocation = %d, want 0", got)
	}
	_ = d2.Close()
	restart(0)
}
