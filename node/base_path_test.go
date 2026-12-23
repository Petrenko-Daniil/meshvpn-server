package node_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/creds"
	corenode "meshvpn.local/core/node"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvnode "meshvpn.local/server/node"
)

func TestDaemonKeepsAuthorityBasePathAndRedactsErrors(t *testing.T) {
	t.Parallel()
	const (
		apiPath = "/EgijRRW-by_G5ho4L5LHkQ"
		subPath = "/d20tt69Cm5yw19K_nqWkBQ"
	)
	f := newNodePersistenceFixture(t, 0xb0)
	master := bytes.Repeat([]byte{0xb6}, 32)
	credSec, _ := creds.CredSecret(master, f.netID[:], 1)
	pseudoSec, _ := creds.PseudoSecret(master, f.netID[:])
	var sec authority.SecretsSnapshot
	sec.SecretGen = 1
	sec.HasCredSecret = true
	sec.HasPseudoSecret = true
	copy(sec.CredSecret[:], credSec)
	copy(sec.PseudoSecret[:], pseudoSec)

	authSrv, err := authority.NewServer(authority.ServerConfig{
		NetworkID:     f.netID,
		AuthorityID:   f.authID,
		SignKey:       f.authSign,
		IssuerKey:     makeSeedKey(t, 0xb1),
		ListenAddr:    "127.0.0.1:0",
		APIPaths:      []string{apiPath},
		SubPaths:      []string{subPath},
		Store:         f.st,
		Clock:         f.clk,
		Rand:          testRand{},
		Secrets:       sec,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := authSrv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = authSrv.Close() }()

	authPub := f.authSign.Public()
	compiler := &srvnode.StubCompiler{
		Inbounds: []srvnode.InboundTemplate{{
			Tag:        "hy2",
			Transport:  corenode.Hysteria2,
			ListenAddr: netip.MustParseAddr("127.0.0.1"),
			ListenPort: 4443,
			Params:     corenode.TransportParams{Hysteria2: &corenode.Hysteria2Params{Cert: "hy2/tls"}},
		}},
	}
	d, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID: f.netID,
		NodeID:    f.nodeID,
		SignKey:   f.nodeSign,
		BoxKey:    f.nodeBoxSK,
		Authorities: []config.AuthorityPeer{{
			NodeID:  hex.EncodeToString(f.authID[:]),
			SignKey: hex.EncodeToString(authPub[:]),
			URL:     "https://" + authSrv.Addr() + apiPath + "/",
		}},
		Engine:   newSyncMockEngine(),
		Compiler: compiler,
		Clock:    f.clk,
		Rand:     testRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	if err := d.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce with base path failed: %v", err)
	}

	// Wrong secret path produces a redacted error (never leaking the path).
	const wrongPath = "/5Cr-lWA9WYZ_uNM4SZxdbQ"
	bad, err := srvnode.NewDaemon(srvnode.Config{
		NetworkID: f.netID,
		NodeID:    f.nodeID,
		SignKey:   f.nodeSign,
		BoxKey:    f.nodeBoxSK,
		Authorities: []config.AuthorityPeer{{
			NodeID:  hex.EncodeToString(f.authID[:]),
			SignKey: hex.EncodeToString(authPub[:]),
			URL:     "https://" + authSrv.Addr() + wrongPath,
		}},
		Engine:   newSyncMockEngine(),
		Compiler: compiler,
		Clock:    f.clk,
		Rand:     testRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bad.Close() }()
	err = bad.SyncOnce(context.Background())
	if err == nil {
		t.Fatal("expected SyncOnce with wrong path to fail")
	}
	if strings.Contains(err.Error(), wrongPath) {
		t.Fatalf("wrong-path error leaked secret path: %v", err)
	}

	// Transport failure (closed listener) must also redact the URL path.
	_ = authSrv.Close()
	err = d.SyncOnce(context.Background())
	if err == nil {
		t.Fatal("expected SyncOnce after close to fail")
	}
	if strings.Contains(err.Error(), apiPath) {
		t.Fatalf("transport error leaked secret path: %v", err)
	}
}
