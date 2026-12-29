package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/env"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

const authorityConnectTimeout = 5 * time.Second

type peerTarget struct {
	peer          config.AuthorityPeer
	webpki        bool
	requireEntity bool // peers from AuthorityList authenticate via Node entity, not the list
}

func peerTargetKey(t peerTarget) string {
	wp := "0"
	if t.webpki {
		wp = "1"
	}
	return strings.TrimRight(t.peer.URL, "/") + "\x00" +
		strings.ToLower(t.peer.NodeID) + "\x00" +
		strings.ToLower(t.peer.SignKey) + "\x00" + wp
}

func (s *Server) peerSyncLoop(ctx context.Context) {
	for {
		delay := s.nextSyncDelay()
		tickCh := make(chan struct{}, 1)
		timer := s.cfg.Clock.AfterFunc(delay.Milliseconds(), func() {
			select {
			case tickCh <- struct{}{}:
			default:
			}
		})
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.syncCh:
			if timer != nil {
				timer.Stop()
			}
			s.SyncOnce(ctx)
		case <-tickCh:
			s.SyncOnce(ctx)
		}
	}
}

func (s *Server) nextSyncDelay() time.Duration {
	base := s.cfg.SyncInterval
	jitterSpan := max(int(base.Milliseconds()/5), 1)
	jitter := time.Duration(s.cfg.Rand.IntN(jitterSpan)) * time.Millisecond
	return base + jitter
}

// effectivePeers returns the union of configured authority.peers and usable
// peers from the winning valid AuthorityList op (excluding this authority).
// Listed peers keep requireEntity=true so TLS authentication checks the Node
// entity in the oplog, not just the list (ADR-0042 §2.5).
func (s *Server) effectivePeers(nowMs int64) []peerTarget {
	out := make([]peerTarget, 0, len(s.cfg.Peers))
	seen := make(map[string]struct{}, len(s.cfg.Peers))
	for _, p := range s.cfg.Peers {
		t := peerTarget{peer: p}
		key := peerTargetKey(t)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	head, hasHead := s.cfg.Store.ChainHead()
	if !hasHead {
		return out
	}
	opsDig, err := s.cfg.Store.OpsDigest()
	if err != nil {
		return out
	}
	_, entries, ch := s.authorityList(head, opsDig, s.cfg.Store.OpCount(), nowMs)
	if len(entries) == 0 || ch == nil {
		return out
	}
	for _, en := range oplog.UsableAuthorityEntries(ch, entries) {
		if bytes.Equal(en.NodeID, s.cfg.AuthorityID[:]) {
			continue
		}
		nidHex := hex.EncodeToString(en.NodeID)
		skHex := hex.EncodeToString(en.SignKey)
		for _, u := range en.URLs {
			t := peerTarget{
				peer: config.AuthorityPeer{
					NodeID:  nidHex,
					URL:     u.URL,
					SignKey: skHex,
				},
				webpki:        u.WebPKI,
				requireEntity: true,
			}
			key := peerTargetKey(t)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

// SyncOnce runs one anti-entropy reconciliation round against every configured
// peer authority and usable peer from the published AuthorityList.
func (s *Server) SyncOnce(ctx context.Context) []sync.Result {
	peers := s.effectivePeers(s.cfg.Clock.Now())
	if len(peers) == 0 || ctx.Err() != nil {
		return nil
	}
	transport, err := s.newPeerTransport(ctx)
	if err != nil {
		s.log.Warn("authority peer transport init failed", "err", err)
		return nil
	}
	defer transport.Close()

	// Rotate the starting address so a peer that exhausts the round deadline
	// cannot starve the peers that follow it.
	s.syncMu.Lock()
	start := s.syncStart % len(peers)
	s.syncStart = (start + 1) % len(peers)
	s.syncMu.Unlock()

	var results []sync.Result
	for i := range peers {
		if ctx.Err() != nil {
			break
		}
		target := peers[(start+i)%len(peers)]
		peer := target.peer
		flightKey := peerTargetKey(target)
		pid := env.NodeID(config.RedactURL(peer.URL))
		s.syncMu.Lock()
		busy := s.inFlight[flightKey]
		if !busy {
			s.inFlight[flightKey] = true
		}
		s.syncMu.Unlock()
		if busy {
			continue
		}

		transport.setTarget(pid, target)
		var res sync.Result
		ps := sync.NewPeerSession(s.cfg.NetworkID, pid, s.cfg.Store, transport).WithNegativeCache(s.cfg.NegCache)
		ps.Start(func(r sync.Result) {
			res = r
		})

		s.syncMu.Lock()
		delete(s.inFlight, flightKey)
		s.syncMu.Unlock()

		if res.Err != nil {
			s.log.Warn("authority peer sync failed", "peer", config.RedactURL(peer.URL), "err", config.SanitizeError(res.Err))
		}
		results = append(results, res)
	}
	return results
}

type httpPeerTransport struct {
	ctx           context.Context
	reqTimeout    time.Duration
	opsTimeout    time.Duration
	client        *http.Client
	webpkiClient  *http.Client
	server        *Server
	peer          config.AuthorityPeer
	webpki        bool
	requireEntity bool
	peerID        env.NodeID
	lastTLS       *tls.ConnectionState
}

func (s *Server) newPeerTransport(ctx context.Context) (*httpPeerTransport, error) {
	now := time.UnixMilli(s.cfg.Clock.Now())
	cert, err := keys.Ed25519LeafCert(s.cfg.SignKey, s.cfg.Rand, now)
	if err != nil {
		return nil, err
	}
	t := &httpPeerTransport{
		ctx:        ctx,
		reqTimeout: s.cfg.RequestTimeout,
		opsTimeout: s.cfg.SyncOpsTimeout,
		server:     s,
	}
	dialer := &net.Dialer{Timeout: authorityConnectTimeout}
	// SyncOps prepares its response before writing headers. The per-request
	// deadline also covers reading the body and keeps SyncDigest bounded.
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   authorityConnectTimeout,
		ResponseHeaderTimeout: t.opsTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{cert},
			InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection via Ed25519 SPKI
			VerifyConnection: func(cs tls.ConnectionState) error {
				return t.verifyPeerServer(cs)
			},
		},
	}
	webpkiTr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   authorityConnectTimeout,
		ResponseHeaderTimeout: t.opsTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		},
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.client = &http.Client{Transport: tr, CheckRedirect: noRedirect}
	t.webpkiClient = &http.Client{Transport: webpkiTr, CheckRedirect: noRedirect}
	return t, nil
}

func (t *httpPeerTransport) setPeer(id env.NodeID, peer config.AuthorityPeer) {
	t.setTarget(id, peerTarget{peer: peer})
}

func (t *httpPeerTransport) setTarget(id env.NodeID, target peerTarget) {
	// Close pooled TLS connections before switching targets so two targets
	// sharing host:port (e.g. different pins, base paths, or requireEntity
	// settings) never reuse a connection verified under a previous target.
	if t.client != nil {
		t.client.CloseIdleConnections()
	}
	if t.webpkiClient != nil {
		t.webpkiClient.CloseIdleConnections()
	}
	t.lastTLS = nil
	// A cancelled request can still have a dial in progress. Give each
	// target its own pool and immutable TLS verification parameters.
	if t.server != nil {
		tr := t.client.Transport.(*http.Transport).Clone()
		verifier := &httpPeerTransport{server: t.server, peer: target.peer, requireEntity: target.requireEntity}
		tr.TLSClientConfig.VerifyConnection = verifier.verifyPeerServer
		t.client.Transport = tr
	}
	t.peerID = id
	t.peer = target.peer
	t.webpki = target.webpki
	t.requireEntity = target.requireEntity
}

func (t *httpPeerTransport) Close() {
	t.client.CloseIdleConnections()
	if t.webpkiClient != nil {
		t.webpkiClient.CloseIdleConnections()
	}
}

func (t *httpPeerTransport) verifyPeerServer(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) == 0 {
		return errors.New("authority: peer must present TLS 1.3 leaf cert")
	}
	edPub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return errors.New("authority: peer cert is not Ed25519")
	}
	if t.peer.SignKey != "" {
		want, err := hex.DecodeString(t.peer.SignKey)
		if err != nil || !bytes.Equal(want, edPub) {
			return errors.New("authority: peer sign_key mismatch")
		}
	}
	if t.peer.NodeID != "" {
		nid, err := creds.NodeID(edPub)
		if err != nil {
			return err
		}
		if hex.EncodeToString(nid) != t.peer.NodeID {
			return errors.New("authority: peer node_id mismatch")
		}
	}
	if !t.requireEntity && (t.peer.SignKey != "" || t.peer.NodeID != "") {
		return t.checkStaticPeerNotRevoked(edPub)
	}
	// Verify against active authority Node.sign_key in oplog state.
	return t.verifyPeerNodeEntity(edPub)
}

// checkStaticPeerNotRevoked fails closed if a statically pinned peer is
// explicitly marked revoked in the current oplog state (once bootstrapped).
func (t *httpPeerTransport) checkStaticPeerNotRevoked(edPub ed25519.PublicKey) error {
	if t.server == nil || t.server.cfg.Store == nil {
		return errors.New("authority: no store to verify peer revocation")
	}
	if _, hasHead := t.server.cfg.Store.ChainHead(); !hasHead {
		return nil
	}
	return t.checkPeerEntity(edPub, false)
}

func (t *httpPeerTransport) verifyPeerNodeEntity(edPub ed25519.PublicKey) error {
	return t.checkPeerEntity(edPub, true)
}

func (t *httpPeerTransport) checkPeerEntity(edPub ed25519.PublicKey, requireEntity bool) error {
	if t.server == nil || t.server.cfg.Store == nil {
		return errors.New("authority: no state to verify peer cert")
	}
	var wantNodeID []byte
	if t.peer.NodeID != "" {
		dec, err := hex.DecodeString(t.peer.NodeID)
		if err != nil {
			return errors.New("authority: invalid peer node_id")
		}
		wantNodeID = dec
	}
	ost, err := t.server.oplogState()
	if err != nil || ost == nil {
		return errors.New("authority: no state to verify peer cert")
	}
	if nid, err := creds.NodeID(edPub); err == nil {
		if ost.Revoked[oplog.EntityKey{Type: oplog.EntityNode, ID: string(nid)}] {
			return errors.New("authority: peer authority is revoked")
		}
	}
	if len(wantNodeID) > 0 && ost.Revoked[oplog.EntityKey{Type: oplog.EntityNode, ID: string(wantNodeID)}] {
		return errors.New("authority: peer authority is revoked")
	}
	// Scan every EntityNode matching edPub before accepting so a revoked
	// duplicate entry is never bypassed due to map iteration order.
	authorized := false
	for ek, fields := range ost.Entities {
		if ek.Type != oplog.EntityNode {
			continue
		}
		rawSK, has := fields[oplog.NodeSignKey]
		if !has {
			continue
		}
		var pk []byte
		if cbor.Unmarshal(rawSK, &pk) != nil || !bytes.Equal(pk, edPub) {
			continue
		}
		if ost.Revoked[ek] {
			return errors.New("authority: peer authority is revoked")
		}
		if len(wantNodeID) > 0 && !bytes.Equal([]byte(ek.ID), wantNodeID) {
			continue
		}
		if rawR, hasR := fields[oplog.NodeRoles]; hasR {
			var roles []string
			if cbor.Unmarshal(rawR, &roles) == nil {
				for _, rn := range roles {
					if rn == config.RoleAuthority {
						authorized = true
						break
					}
				}
			}
		}
	}
	if authorized || !requireEntity {
		return nil
	}
	return errors.New("authority: peer cert is not an authorized authority")
}

// verifyPeerTargetEntity checks that a WebPKI listed peer corresponds to an
// active, non-revoked authority Node entity in the oplog before dialing
// (ADR-0042 §2.5: peers authenticate by the Node entity, not by the list).
func (t *httpPeerTransport) verifyPeerTargetEntity() error {
	if !t.requireEntity {
		return nil
	}
	sk, err := hex.DecodeString(t.peer.SignKey)
	if err != nil || len(sk) != ed25519.PublicKeySize {
		return errors.New("authority: peer cert is not an authorized authority")
	}
	return t.verifyPeerNodeEntity(ed25519.PublicKey(sk))
}

func (t *httpPeerTransport) SyncDigest(_ env.NodeID, req *sync.SyncDigestRequest, cb func(*sync.SyncDigestResponse, error)) {
	raw, err := req.Encode()
	if err != nil {
		cb(nil, err)
		return
	}
	status, body, err := t.postCBOR(sync.PathSyncDigest, raw, sync.MaxSyncDigestResponseBytes, t.reqTimeout)
	if err != nil {
		cb(nil, err)
		return
	}
	if status != sync.HTTPStatusOK {
		cb(nil, decodeErrorResponse(status, body))
		return
	}
	resp, err := sync.DecodeSyncDigestResponse(body)
	cb(resp, err)
}

func (t *httpPeerTransport) SyncOps(_ env.NodeID, req *sync.SyncOpsRequest, cb func(*sync.SyncOpsResponse, error)) {
	raw, err := req.Encode()
	if err != nil {
		cb(nil, err)
		return
	}
	status, body, err := t.postCBOR(sync.PathSyncOps, raw, sync.MaxSyncOpsResponseBytes, t.opsTimeout)
	if err != nil {
		cb(nil, err)
		return
	}
	if status != sync.HTTPStatusOK {
		cb(nil, decodeErrorResponse(status, body))
		return
	}
	resp, err := sync.DecodeSyncOpsResponse(body)
	cb(resp, err)
}

func (t *httpPeerTransport) postCBOR(path string, payload []byte, maxResp int, timeout time.Duration) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(t.ctx, timeout)
	defer cancel()
	endpoint, err := config.JoinAuthorityURL(t.peer.URL, path)
	if err != nil {
		return 0, nil, fmt.Errorf("authority: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, config.SanitizeError(err)
	}
	req.Header.Set("Content-Type", "application/cbor")
	req.Header.Set("Accept", "application/cbor")
	client := t.client
	if t.webpki && t.webpkiClient != nil {
		if err := t.verifyPeerTargetEntity(); err != nil {
			return 0, nil, err
		}
		client = t.webpkiClient
	} else if t.lastTLS != nil {
		// SyncDigest may have learned a revocation since this connection's
		// handshake. Recheck before sending SyncOps on a pooled connection.
		if err := t.verifyPeerServer(*t.lastTLS); err != nil {
			return 0, nil, err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, config.SanitizeError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if !t.webpki {
		t.lastTLS = resp.TLS
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxResp)+1))
	if err != nil {
		return 0, nil, config.SanitizeError(err)
	}
	if len(body) > maxResp {
		return 0, nil, fmt.Errorf("authority: peer response exceeds %d bytes", maxResp)
	}
	return resp.StatusCode, body, nil
}

func decodeErrorResponse(status int, body []byte) error {
	er, err := sync.DecodeErrorResponse(body)
	if err != nil {
		return fmt.Errorf("authority: HTTP %d: %w", status, err)
	}
	return &sync.Error{Code: er.Code, Detail: er.Detail, HTTPStatus: status}
}
