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
	"net/http"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/env"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
)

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
			timer.Stop()
			return
		case <-s.syncCh:
			timer.Stop()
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

// SyncOnce runs one anti-entropy reconciliation round against every configured
// peer authority and returns the results.
func (s *Server) SyncOnce(ctx context.Context) []sync.Result {
	if len(s.cfg.Peers) == 0 {
		return nil
	}
	transport, err := s.newPeerTransport(ctx)
	if err != nil {
		s.log.Warn("authority peer transport init failed", "err", err)
		return nil
	}
	defer transport.Close()

	var results []sync.Result
	for _, peer := range s.cfg.Peers {
		if ctx.Err() != nil {
			break
		}
		pid := env.NodeID(peer.URL)
		s.syncMu.Lock()
		busy := s.inFlight[peer.URL]
		if !busy {
			s.inFlight[peer.URL] = true
		}
		s.syncMu.Unlock()
		if busy {
			continue
		}

		transport.setPeer(pid, peer)
		var res sync.Result
		ps := sync.NewPeerSession(s.cfg.NetworkID, pid, s.cfg.Store, transport).WithNegativeCache(s.cfg.NegCache)
		ps.Start(func(r sync.Result) {
			res = r
		})

		s.syncMu.Lock()
		delete(s.inFlight, peer.URL)
		s.syncMu.Unlock()

		if res.Err != nil {
			s.log.Warn("authority peer sync failed", "peer", config.RedactURL(peer.URL), "err", config.SanitizeError(res.Err))
		}
		results = append(results, res)
	}
	return results
}

type httpPeerTransport struct {
	ctx        context.Context
	reqTimeout time.Duration
	opsTimeout time.Duration
	client     *http.Client
	server     *Server
	peer       config.AuthorityPeer
	peerID     env.NodeID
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
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{cert},
			InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection via Ed25519 SPKI
			VerifyConnection: func(cs tls.ConnectionState) error {
				return t.verifyPeerServer(cs)
			},
		},
	}
	t.client = &http.Client{Transport: tr}
	return t, nil
}

func (t *httpPeerTransport) setPeer(id env.NodeID, peer config.AuthorityPeer) {
	t.peerID = id
	t.peer = peer
}

func (t *httpPeerTransport) Close() {
	t.client.CloseIdleConnections()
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
		return nil
	}
	if t.peer.NodeID != "" {
		nid, err := creds.NodeID(edPub)
		if err != nil {
			return err
		}
		if hex.EncodeToString(nid) != t.peer.NodeID {
			return errors.New("authority: peer node_id mismatch")
		}
		return nil
	}
	// Fall back to verifying against active authority Node.sign_key in oplog state.
	ost, err := t.server.oplogState()
	if err != nil || ost == nil {
		return errors.New("authority: no state to verify peer cert")
	}
	for ek, fields := range ost.Entities {
		if ek.Type != oplog.EntityNode {
			continue
		}
		rawSK, has := fields[oplog.NodeSignKey]
		if !has {
			continue
		}
		var pk []byte
		if cbor.Unmarshal(rawSK, &pk) == nil && bytes.Equal(pk, edPub) {
			if ost.Revoked[ek] {
				return errors.New("authority: peer authority is revoked")
			}
			if rawR, hasR := fields[oplog.NodeRoles]; hasR {
				var roles []string
				if cbor.Unmarshal(rawR, &roles) == nil {
					for _, rn := range roles {
						if rn == config.RoleAuthority {
							return nil
						}
					}
				}
			}
		}
	}
	return errors.New("authority: peer cert is not an authorized authority")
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
	resp, err := t.client.Do(req)
	if err != nil {
		return 0, nil, config.SanitizeError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxResp)+1))
	if err != nil {
		return 0, nil, err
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
