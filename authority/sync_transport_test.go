package authority

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

func TestAuthoritySyncStartsNextRoundAtNextAddressWhenSyncOpsStalls(t *testing.T) {
	t.Parallel()
	const roundBudget = 4 * time.Second
	tn := newTestNet(t)
	now := time.Now()
	clk := newFixedClock(now.UnixMilli())
	working := startTestAuthority(t, tn, tn.auth2ID, tn.auth2Sign, tn.issuer2, loadStore(t, tn, true), clk, nil)

	cert, err := keys.Ed25519LeafCert(tn.auth2Sign, realRand{}, now)
	if err != nil {
		t.Fatal(err)
	}
	var delayedDigest, sawOps atomic.Bool
	stop := make(chan struct{})
	handler := working.Handler()
	silent := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == sync.PathSyncDigest && delayedDigest.CompareAndSwap(false, true) {
			time.Sleep(roundBudget/2 + 100*time.Millisecond)
		}
		if r.URL.Path == sync.PathSyncOps {
			sawOps.Store(true)
			<-stop
			return
		}
		handler.ServeHTTP(w, r)
	}))
	silent.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
	}
	silent.StartTLS()
	t.Cleanup(func() {
		close(stop)
		silent.Close()
	})

	first := config.AuthorityPeer{URL: silent.URL, NodeID: hex.EncodeToString(tn.auth2ID[:])}
	second := first
	second.URL = "https://" + working.Addr()
	client, err := NewServer(ServerConfig{
		NetworkID:      tn.netID,
		AuthorityID:    tn.auth1ID,
		SignKey:        tn.auth1Sign,
		Store:          loadStore(t, tn, false),
		Clock:          clk,
		Rand:           realRand{},
		Peers:          []config.AuthorityPeer{first, second},
		SyncOpsTimeout: roundBudget,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), roundBudget)
	results := client.SyncOnce(ctx)
	cancel()
	if !sawOps.Load() {
		t.Fatalf("first address never received SyncOps: %+v", results)
	}
	if len(results) != 1 || !errors.Is(results[0].Err, context.DeadlineExceeded) {
		t.Fatalf("want the first address to exhaust the round deadline, got %+v", results)
	}

	nextCtx, nextCancel := context.WithTimeout(context.Background(), roundBudget)
	defer nextCancel()
	results = client.SyncOnce(nextCtx)
	if len(results) == 0 || !results[0].Converged || results[0].OpsAdded == 0 {
		t.Fatalf("want the next round to reconcile missing ops from the second address first, got %+v", results)
	}
}

func TestPeerTransportResponseHeaderTimeoutUsesSyncOpsBudget(t *testing.T) {
	const opsBudget = 24 * time.Second
	srv, err := NewServer(ServerConfig{
		SignKey:        makeKey(t, 0x55),
		Clock:          newFixedClock(time.Now().UnixMilli()),
		Rand:           realRand{},
		SyncOpsTimeout: opsBudget,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := srv.newPeerTransport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	for name, client := range map[string]*http.Client{"pinned": tr.client, "WebPKI": tr.webpkiClient} {
		if got := client.Transport.(*http.Transport).ResponseHeaderTimeout; got != opsBudget {
			t.Errorf("%s response header timeout = %v, want %v", name, got, opsBudget)
		}
	}
}

// newTransportTestServer returns a transport pointed at an httptest server whose
// handler replies with the given status and body, and a counter of requests seen.
func newTransportTestServer(t *testing.T, status int, body []byte) (*httpPeerTransport, *int) {
	t.Helper()
	hits := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*hits++
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	tr := &httpPeerTransport{
		ctx:        context.Background(),
		reqTimeout: 5 * time.Second,
		opsTimeout: 5 * time.Second,
		client:     srv.Client(),
	}
	tr.setPeer("peer", config.AuthorityPeer{URL: srv.URL})
	return tr, hits
}

func validDigestRequest() *sync.SyncDigestRequest {
	return &sync.SyncDigestRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Repeat([]byte{0x11}, 32),
		Mode:      sync.DigestSummary,
	}
}

func validOpsRequest() *sync.SyncOpsRequest {
	return &sync.SyncOpsRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Repeat([]byte{0x11}, 32),
		AUMIDs:    [][]byte{bytes.Repeat([]byte{0x22}, 32)},
	}
}

func encodeErrResp(t *testing.T, code, detail string) []byte {
	t.Helper()
	raw, err := (&sync.ErrorResponse{Version: sync.ProtocolVersion, Code: code, Detail: detail}).Encode()
	if err != nil {
		t.Fatalf("encode error response: %v", err)
	}
	return raw
}

func TestDecodeErrorResponseMapsSpecCodeAndStatus(t *testing.T) {
	err := decodeErrorResponse(http.StatusTooManyRequests, encodeErrResp(t, sync.CodeRateLimited, "slow down"))
	var se *sync.Error
	if !errors.As(err, &se) {
		t.Fatalf("want *sync.Error, got %T %v", err, err)
	}
	if se.Code != sync.CodeRateLimited || se.Detail != "slow down" || se.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("unexpected sync.Error: %+v", se)
	}
}

func TestDecodeErrorResponseGarbageBodyWrapsStatus(t *testing.T) {
	err := decodeErrorResponse(http.StatusBadGateway, []byte{0xff, 0x00, 0x01})
	if err == nil {
		t.Fatal("want error for undecodable body")
	}
	var se *sync.Error
	if errors.As(err, &se) {
		t.Fatalf("garbage body must not produce a protocol error: %+v", se)
	}
	if !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("error should carry HTTP status, got %q", err)
	}
}

func TestPeerTransportSyncDigestErrorAndDecodePaths(t *testing.T) {
	okBody := []byte{0xff} // not a valid SyncDigestResponse
	cases := []struct {
		name    string
		status  int
		body    []byte
		wantSE  string // expected sync.Error code, if any
		wantErr bool
	}{
		{"protocol error from peer", http.StatusTooManyRequests, encodeErrResp(t, sync.CodeRateLimited, ""), sync.CodeRateLimited, true},
		{"undecodable error body", http.StatusInternalServerError, []byte("oops"), "", true},
		{"undecodable 200 body", http.StatusOK, okBody, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, hits := newTransportTestServer(t, tc.status, tc.body)
			var gotResp *sync.SyncDigestResponse
			var gotErr error
			called := 0
			tr.SyncDigest("peer", validDigestRequest(), func(r *sync.SyncDigestResponse, err error) {
				called++
				gotResp, gotErr = r, err
			})
			if called != 1 {
				t.Fatalf("callback invoked %d times, want 1", called)
			}
			if *hits != 1 {
				t.Fatalf("peer hit %d times, want 1", *hits)
			}
			if tc.wantErr && gotErr == nil {
				t.Fatal("want error")
			}
			if gotResp != nil {
				t.Fatalf("unexpected response: %+v", gotResp)
			}
			if tc.wantSE != "" {
				var se *sync.Error
				if !errors.As(gotErr, &se) || se.Code != tc.wantSE {
					t.Fatalf("want sync.Error code %q, got %v", tc.wantSE, gotErr)
				}
			}
		})
	}
}

func TestPeerTransportSyncOpsErrorAndDecodePaths(t *testing.T) {
	tr, _ := newTransportTestServer(t, http.StatusServiceUnavailable, encodeErrResp(t, sync.CodeUnavailable, "warming up"))
	var gotErr error
	tr.SyncOps("peer", validOpsRequest(), func(r *sync.SyncOpsResponse, err error) {
		if r != nil {
			t.Fatalf("unexpected response: %+v", r)
		}
		gotErr = err
	})
	var se *sync.Error
	if !errors.As(gotErr, &se) || se.Code != sync.CodeUnavailable || se.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("want unavailable sync.Error with 503, got %v", gotErr)
	}

	tr2, _ := newTransportTestServer(t, http.StatusOK, []byte{0xff})
	tr2.SyncOps("peer", validOpsRequest(), func(r *sync.SyncOpsResponse, err error) {
		if err == nil || r != nil {
			t.Fatalf("want decode error, got resp=%v err=%v", r, err)
		}
	})
}

func TestPeerTransportRejectsInvalidRequestWithoutContactingPeer(t *testing.T) {
	tr, hits := newTransportTestServer(t, http.StatusOK, nil)
	bad := validDigestRequest()
	bad.Version = 0 // fails semantic validation in Encode
	called := false
	tr.SyncDigest("peer", bad, func(_ *sync.SyncDigestResponse, err error) {
		called = true
		if err == nil {
			t.Fatal("want encode error for invalid digest request")
		}
	})
	if !called || *hits != 0 {
		t.Fatalf("called=%v hits=%d; invalid request must fail locally", called, *hits)
	}

	badOps := validOpsRequest()
	badOps.NetworkID = []byte{1, 2, 3} // wrong length
	tr.SyncOps("peer", badOps, func(_ *sync.SyncOpsResponse, err error) {
		if err == nil {
			t.Fatal("want encode error for invalid ops request")
		}
	})
	if *hits != 0 {
		t.Fatalf("invalid ops request reached the peer (%d hits)", *hits)
	}
}

func TestPeerTransportTransportFailureIsReported(t *testing.T) {
	tr, _ := newTransportTestServer(t, http.StatusOK, nil)
	tr.peer.URL = "http://127.0.0.1:1" // nothing listens here
	tr.SyncDigest("peer", validDigestRequest(), func(_ *sync.SyncDigestResponse, err error) {
		if err == nil {
			t.Fatal("want connection error")
		}
	})
}

func TestPostCBOREnforcesResponseSizeLimit(t *testing.T) {
	big := bytes.Repeat([]byte{0x01}, 64)
	tr, _ := newTransportTestServer(t, http.StatusOK, big)
	_, _, err := tr.postCBOR(sync.PathSyncDigest, []byte{0x00}, 16, time.Second)
	if err == nil || !strings.Contains(err.Error(), "exceeds 16 bytes") {
		t.Fatalf("want size-limit error, got %v", err)
	}
	status, body, err := tr.postCBOR(sync.PathSyncDigest, []byte{0x00}, 1024, time.Second)
	if err != nil || status != http.StatusOK || !bytes.Equal(body, big) {
		t.Fatalf("within-limit read: status=%d len=%d err=%v", status, len(body), err)
	}
}

// peerCertState builds a TLS 1.3 connection state whose leaf carries pub.
func peerCertState(version uint16, pub any) tls.ConnectionState {
	return tls.ConnectionState{
		Version:          version,
		PeerCertificates: []*x509.Certificate{{PublicKey: pub}},
	}
}

func TestVerifyPeerServerRejectsBadTLSAndKeys(t *testing.T) {
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	tr := &httpPeerTransport{peer: config.AuthorityPeer{SignKey: hex.EncodeToString(pub)}}

	if err := tr.verifyPeerServer(tls.ConnectionState{Version: tls.VersionTLS12}); err == nil {
		t.Fatal("TLS 1.2 peer must be rejected")
	}
	if err := tr.verifyPeerServer(tls.ConnectionState{Version: tls.VersionTLS13}); err == nil {
		t.Fatal("peer without certificate must be rejected")
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.verifyPeerServer(peerCertState(tls.VersionTLS13, &ecKey.PublicKey)); err == nil {
		t.Fatal("non-Ed25519 peer cert must be rejected")
	}
}

func TestVerifyPeerServerPinnedSignKey(t *testing.T) {
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	state := peerCertState(tls.VersionTLS13, pub)

	ok := &httpPeerTransport{server: &Server{cfg: ServerConfig{Store: sync.NewMemStore()}}, peer: config.AuthorityPeer{SignKey: hex.EncodeToString(pub)}}
	if err := ok.verifyPeerServer(state); err != nil {
		t.Fatalf("matching pinned sign_key rejected: %v", err)
	}
	mismatch := &httpPeerTransport{peer: config.AuthorityPeer{SignKey: hex.EncodeToString(other)}}
	if err := mismatch.verifyPeerServer(state); err == nil || !strings.Contains(err.Error(), "sign_key mismatch") {
		t.Fatalf("want sign_key mismatch, got %v", err)
	}
	malformed := &httpPeerTransport{peer: config.AuthorityPeer{SignKey: "not-hex"}}
	if err := malformed.verifyPeerServer(state); err == nil {
		t.Fatal("malformed pinned sign_key must be rejected")
	}
}

func TestVerifyPeerServerPinnedNodeID(t *testing.T) {
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	nid, err := creds.NodeID(pub)
	if err != nil {
		t.Fatal(err)
	}
	state := peerCertState(tls.VersionTLS13, pub)

	ok := &httpPeerTransport{server: &Server{cfg: ServerConfig{Store: sync.NewMemStore()}}, peer: config.AuthorityPeer{NodeID: hex.EncodeToString(nid)}}
	if err := ok.verifyPeerServer(state); err != nil {
		t.Fatalf("matching pinned node_id rejected: %v", err)
	}
	wrong := &httpPeerTransport{peer: config.AuthorityPeer{NodeID: strings.Repeat("00", len(nid))}}
	if err := wrong.verifyPeerServer(state); err == nil || !strings.Contains(err.Error(), "node_id mismatch") {
		t.Fatalf("want node_id mismatch, got %v", err)
	}
}

func ed25519Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	t.Helper()
	return ed25519.GenerateKey(rand.Reader)
}

func TestVerifyPeerServerRejectsRevokedStaticPeer(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         st,
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	a2Pub := tn.auth2Sign.Public()
	state := peerCertState(tls.VersionTLS13, ed25519.PublicKey(a2Pub[:]))

	trByKey := &httpPeerTransport{
		server:        srv,
		requireEntity: false,
		peer:          config.AuthorityPeer{SignKey: hex.EncodeToString(a2Pub[:])},
	}
	trByID := &httpPeerTransport{
		server:        srv,
		requireEntity: false,
		peer:          config.AuthorityPeer{NodeID: hex.EncodeToString(tn.auth2ID[:])},
	}

	// Active static peer is accepted before revocation.
	if err := trByKey.verifyPeerServer(state); err != nil {
		t.Fatalf("active static peer (SignKey) rejected: %v", err)
	}
	if err := trByID.verifyPeerServer(state); err != nil {
		t.Fatalf("active static peer (NodeID) rejected: %v", err)
	}

	trByKey.lastTLS = &state
	trByKey.ctx = context.Background()
	trByKey.client = &http.Client{}
	trByKey.peer.URL = "https://peer.example"
	srv.cfg.Store = &staleRevokedStore{Store: st}
	if err := trByKey.verifyPeerServer(state); err == nil {
		t.Fatal("accepted peer without a readable revocation snapshot")
	}
	srv.cfg.Store = st
	trByKey.peer.NodeID = strings.Repeat("00", 32)
	if err := trByKey.verifyPeerServer(state); err == nil {
		t.Fatal("matching sign key shadowed mismatched node ID")
	}
	trByKey.peer.NodeID = ""
	// Revoke peer authority's EntityNode in the oplog.
	ob := newOpBuilder(tn, uint64(len(tn.initialOps)), lastOpHash(t, tn))
	ob.ingest(t, st, oplog.EntityNode, tn.auth2ID[:], oplog.ActionRevoke, clk.Now()+1000, nil)

	if _, _, err := trByKey.postCBOR(sync.PathSyncOps, nil, 1, time.Second); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("pooled connection after revocation: %v", err)
	}
	// Static peers MUST now be rejected fail-closed once revoked in oplog.
	if err := trByKey.verifyPeerServer(state); err == nil {
		t.Fatal("revoked static peer (SignKey) was accepted")
	}
	if err := trByID.verifyPeerServer(state); err == nil {
		t.Fatal("revoked static peer (NodeID) was accepted")
	}
}

func TestVerifyPeerNodeEntityRejectsDuplicateSignKeyIfAnyRevoked(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	ms := loadStore(t, tn, true)
	ost, err := ms.OplogState(hlc.New(clk.Now(), 0))
	if err != nil {
		t.Fatal(err)
	}

	sharedKey := makeKey(t, 0x6b)
	sharedPub := sharedKey.Public()
	skRaw, _ := cbor.Marshal(sharedPub[:])
	rolesRaw, _ := cbor.Marshal([]string{config.RoleAuthority})

	ekRevoked := oplog.EntityKey{Type: oplog.EntityNode, ID: string(bytes.Repeat([]byte{0x11}, 32))}
	ekActive := oplog.EntityKey{Type: oplog.EntityNode, ID: string(bytes.Repeat([]byte{0x22}, 32))}
	ost.Entities[ekRevoked] = map[uint64]cbor.RawMessage{
		oplog.NodeSignKey: skRaw,
		oplog.NodeRoles:   rolesRaw,
	}
	ost.Revoked[ekRevoked] = true
	ost.Entities[ekActive] = map[uint64]cbor.RawMessage{
		oplog.NodeSignKey: skRaw,
		oplog.NodeRoles:   rolesRaw,
	}

	srv, err := NewServer(ServerConfig{
		NetworkID:     tn.netID,
		AuthorityID:   tn.auth1ID,
		SignKey:       tn.auth1Sign,
		IssuerKey:     tn.issuer1,
		ListenAddr:    "127.0.0.1:0",
		Store:         &staleRevokedStore{Store: ms, ost: ost},
		Clock:         clk,
		Rand:          realRand{},
		Secrets:       tn.secrets,
		LeaseInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	tr := &httpPeerTransport{server: srv, requireEntity: true}
	for i := range 20 {
		if err := tr.verifyPeerNodeEntity(ed25519.PublicKey(sharedPub[:])); err == nil {
			t.Fatalf("iteration %d: verifyPeerNodeEntity accepted sign_key with a revoked duplicate EntityNode", i)
		}
	}
}
