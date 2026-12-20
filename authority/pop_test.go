package authority

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/pop"
	"meshvpn.local/core/sync"
)

func addExtraTestOps(t *testing.T, tn *testNet, st *sync.MemStore, ops []struct {
	seq     uint64
	entType uint8
	entID   []byte
	action  uint8
	fields  map[uint64]any
}) {
	t.Helper()
	adminPub := tn.admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])

	// Find last op hash from tn.initialOps to continue the author chain.
	lastOp, err := oplog.Decode(tn.initialOps[len(tn.initialOps)-1])
	if err != nil {
		t.Fatal(err)
	}
	prevH, err := lastOp.Hash()
	if err != nil {
		t.Fatal(err)
	}
	prev := prevH[:]
	baseMs := hlc.FromUint64(lastOp.Time).Physical()

	for i, spec := range ops {
		var f map[uint64]cbor.RawMessage
		if len(spec.fields) > 0 {
			f = make(map[uint64]cbor.RawMessage, len(spec.fields))
			for k, v := range spec.fields {
				b, err := cbor.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				f[k] = b
			}
		}
		op := &oplog.Op{
			Version:      1,
			Network:      tn.netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          spec.seq,
			PrevByAuthor: prev,
			TrustHead:    tn.head[:],
			Time:         hlc.New(baseMs+int64(i+1), 0).Uint64(),
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: spec.entType, ID: spec.entID},
				Action: spec.action,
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
		if _, err := st.IngestOp(tn.netID, raw); err != nil {
			t.Fatalf("IngestOp seq=%d: %v", spec.seq, err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		prev = h[:]
	}
}

func postCBOR(t *testing.T, client *http.Client, url, bearer string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/cbor")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, b
}

func mustDecodeErrResp(t *testing.T, raw []byte) *sync.ErrorResponse {
	t.Helper()
	er, err := sync.DecodeErrorResponse(raw)
	if err != nil {
		t.Fatalf("DecodeErrorResponse(%x): %v", raw, err)
	}
	return er
}

func requestChallenge(t *testing.T, client *http.Client, baseURL, bearer string, netID, devID []byte) *sync.GetBundleChallengeResponse {
	t.Helper()
	raw, err := (&sync.GetBundleChallengeRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID,
		DeviceID:  devID,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	status, body := postCBOR(t, client, baseURL+sync.PathGetBundleChallenge, bearer, raw)
	if status != http.StatusOK {
		t.Fatalf("GetBundleChallenge status = %d, body = %x", status, body)
	}
	resp, err := sync.DecodeGetBundleChallengeResponse(body)
	if err != nil {
		t.Fatalf("DecodeGetBundleChallengeResponse: %v", err)
	}
	return resp
}

func TestAuthorityDevicePopEndToEndAndSecurity(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	st1 := loadStore(t, tn, true)

	// Add device 2 (active), manual device (manual=true, no box_key),
	// suspended user + device, and revoked device.
	var dev2SK crypto.BoxPrivateKey
	copy(dev2SK[:], bytes.Repeat([]byte{0x22}, 32))
	dev2PK := dev2SK.Public()
	dev2ID := []byte("dev-2")

	manualDevID := []byte("dev-manual")
	suspUserID := bytes.Repeat([]byte{0x55}, 16)
	suspDevID := []byte("dev-susp")
	var suspSK crypto.BoxPrivateKey
	copy(suspSK[:], bytes.Repeat([]byte{0x56}, 32))
	suspPK := suspSK.Public()

	revDevID := []byte("dev-revoked")
	var revSK crypto.BoxPrivateKey
	copy(revSK[:], bytes.Repeat([]byte{0x66}, 32))
	revPK := revSK.Public()

	addExtraTestOps(t, tn, st1, []struct {
		seq     uint64
		entType uint8
		entID   []byte
		action  uint8
		fields  map[uint64]any
	}{
		{6, oplog.EntityDevice, dev2ID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    tn.userID,
			oplog.DeviceBoxKey:  dev2PK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(1),
			oplog.DeviceSlotGen: uint64(0),
		}},
		{7, oplog.EntityDevice, manualDevID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    tn.userID,
			oplog.DeviceKind:    uint64(4),
			oplog.DeviceSlot:    uint64(2),
			oplog.DeviceSlotGen: uint64(0),
			oplog.DeviceManual:  true,
		}},
		{8, oplog.EntityUser, suspUserID, oplog.ActionPut, map[uint64]any{
			oplog.UserStatus:  uint64(2), // suspended
			oplog.UserCredGen: uint64(0),
		}},
		{9, oplog.EntityDevice, suspDevID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    suspUserID,
			oplog.DeviceBoxKey:  suspPK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(0),
			oplog.DeviceSlotGen: uint64(0),
		}},
		{10, oplog.EntityDevice, revDevID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    tn.userID,
			oplog.DeviceBoxKey:  revPK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(3),
			oplog.DeviceSlotGen: uint64(0),
		}},
		{11, oplog.EntityDevice, revDevID, oplog.ActionRevoke, nil},
	})

	// Clone st1 into st2 for a second independent authority on the same network.
	st2 := loadStore(t, tn, true)
	for _, h := range st1.OpHashes() {
		if copies, ok := st1.GetOps(h); ok {
			for _, raw := range copies {
				_, _ = st2.IngestOp(tn.netID, raw)
			}
		}
	}

	// Generous rate limits so this multi-scenario test exercises every path cleanly.
	limits := sync.DefaultRateLimits()
	limits.GetBundle = sync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallenge = sync.RateLimitRule{RatePerMin: 600, Burst: 100}
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 600, Burst: 100}

	srv1, err := NewServer(ServerConfig{
		NetworkID:    tn.netID,
		AuthorityID:  tn.auth1ID,
		SignKey:      tn.auth1Sign,
		IssuerKey:    tn.issuer1,
		ListenAddr:   "127.0.0.1:0",
		Store:        st1,
		Clock:        clk,
		Rand:         realRand{},
		RateLimiter:  sync.NewRateLimiter(clk, limits),
		ChallengeTTL: 30 * time.Second,
		Secrets:      tn.secrets,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(ServerConfig{
		NetworkID:    tn.netID,
		AuthorityID:  tn.auth2ID,
		SignKey:      tn.auth2Sign,
		IssuerKey:    tn.issuer2,
		ListenAddr:   "127.0.0.1:0",
		Store:        st2,
		Clock:        clk,
		Rand:         realRand{},
		RateLimiter:  sync.NewRateLimiter(clk, limits),
		ChallengeTTL: 30 * time.Second,
		Secrets:      tn.secrets,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv1.Close() }()
	if err := srv2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Close() }()

	a1Pub := tn.auth1Sign.Public()
	a2Pub := tn.auth2Sign.Public()
	c1 := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	c2 := mTLSClient(t, crypto.PrivateKey{}, a2Pub[:])
	adminClient := mTLSClient(t, tn.admin, a1Pub[:])
	nodeClient := mTLSClient(t, tn.nodeSign, a1Pub[:])
	url1 := "https://" + srv1.Addr()
	url2 := "https://" + srv2.Addr()

	_, tok1, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, dev2ID)
	if err != nil {
		t.Fatal(err)
	}
	_, tokManual, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, manualDevID)
	if err != nil {
		t.Fatal(err)
	}
	_, tokSusp, err := sync.BundleToken(tn.secrets.SubSecret[:], suspUserID, suspDevID)
	if err != nil {
		t.Fatal(err)
	}
	_, tokRev, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, revDevID)
	if err != nil {
		t.Fatal(err)
	}
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xde}, 24))

	// 1. Honest device fetches challenge, proves possession, opens SealedView.
	ch := requestChallenge(t, c1, url1, tok1, tn.netID[:], tn.deviceID)
	binding1 := pop.RequestBinding{
		NetworkID:    tn.netID[:],
		AudienceKind: sync.AudienceDevice,
		AudienceID:   tn.deviceID,
	}
	proof1, err := pop.BuildProof(tn.deviceBoxSK[:], ch.Box, ch.ChallengeID, ch.ExpiresAt, binding1)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}
	req1 := &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: ch.ChallengeID, Proof: proof1[:]},
	}
	raw1, _ := req1.Encode()
	status, body := postCBOR(t, c1, url1+sync.PathGetBundle, tok1, raw1)
	if status != http.StatusOK {
		t.Fatalf("honest GetBundle status = %d, body = %x", status, body)
	}
	gbResp, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbResp.Status != sync.BundleOK {
		t.Fatalf("honest GetBundle resp = (%+v, %v)", gbResp, err)
	}
	vb, err := bundle.Verify(gbResp.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("bundle.Verify honest: %v", err)
	}
	if vb.View == nil || !bytes.Equal(vb.View.DeviceID, tn.deviceID) {
		t.Fatalf("unexpected opened view: %+v", vb.View)
	}

	// Another device cannot open device 1's SealedView.
	if _, err := bundle.Verify(gbResp.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: dev2SK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64()); bundle.Code(err) != bundle.CodeViewOpenFailed {
		t.Fatalf("device 2 opening device 1 bundle = %q (%v), want view_open_failed", bundle.Code(err), err)
	}

	// Conditional not_modified fetch also requires and verifies a fresh PoP.
	chCond := requestChallenge(t, c1, url1, tok1, tn.netID[:], tn.deviceID)
	condBinding := pop.RequestBinding{
		NetworkID:      tn.netID[:],
		AudienceKind:   sync.AudienceDevice,
		AudienceID:     tn.deviceID,
		KnownSeq:       gbResp.Seq,
		KnownChainHead: gbResp.ChainHead,
		KnownOpsDigest: gbResp.OpsDigest,
	}
	condProof, err := pop.BuildProof(tn.deviceBoxSK[:], chCond.Box, chCond.ChallengeID, chCond.ExpiresAt, condBinding)
	if err != nil {
		t.Fatalf("BuildProof conditional: %v", err)
	}
	condRaw, _ := (&sync.GetBundleRequest{
		Version:        sync.ProtocolVersion,
		NetworkID:      tn.netID[:],
		Audience:       sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		KnownSeq:       gbResp.Seq,
		KnownChainHead: gbResp.ChainHead,
		KnownOpsDigest: gbResp.OpsDigest,
		Pop:            &sync.BundlePop{ChallengeID: chCond.ChallengeID, Proof: condProof[:]},
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundle, tok1, condRaw)
	if status != http.StatusOK {
		t.Fatalf("conditional GetBundle status = %d", status)
	}
	if condResp, err := sync.DecodeGetBundleResponse(body); err != nil || condResp.Status != sync.BundleNotModified {
		t.Fatalf("conditional GetBundle = (%+v, %v), want not_modified", condResp, err)
	}

	// 2. Replayed proof is refused as 401 pop_invalid with empty Detail.
	status, body = postCBOR(t, c1, url1+sync.PathGetBundle, tok1, raw1)
	if status != http.StatusUnauthorized {
		t.Fatalf("replayed GetBundle status = %d, want 401", status)
	}
	if er := mustDecodeErrResp(t, body); er.Code != sync.CodePopInvalid || er.Detail != "" {
		t.Fatalf("replayed error = %+v, want pop_invalid with empty detail", er)
	}

	// 3. Stolen token without device key: attacker gets challenge, cannot open
	// box, sends forged proof -> 401 pop_invalid; challenge is burned.
	chStolen := requestChallenge(t, c1, url1, tok1, tn.netID[:], tn.deviceID)
	if _, err := pop.OpenChallenge(dev2SK[:], chStolen.Box, tn.netID[:], tn.deviceID, chStolen.ExpiresAt); err == nil {
		t.Fatal("attacker key unexpectedly opened device 1 challenge box")
	}
	forgedReq, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: chStolen.ChallengeID, Proof: bytes.Repeat([]byte{0xaa}, 32)},
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundle, tok1, forgedReq)
	if status != http.StatusUnauthorized || mustDecodeErrResp(t, body).Code != sync.CodePopInvalid {
		t.Fatalf("forged proof = (%d, %x), want 401 pop_invalid", status, body)
	}
	// Even the real device cannot reuse the burned challenge.
	realProofForBurned, err := pop.BuildProof(tn.deviceBoxSK[:], chStolen.Box, chStolen.ChallengeID, chStolen.ExpiresAt, binding1)
	if err != nil {
		t.Fatal(err)
	}
	burnedReq, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: chStolen.ChallengeID, Proof: realProofForBurned[:]},
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundle, tok1, burnedReq)
	if status != http.StatusUnauthorized || mustDecodeErrResp(t, body).Code != sync.CodePopInvalid {
		t.Fatalf("burned challenge reuse = (%d, %x), want 401 pop_invalid", status, body)
	}

	// 4. Proof for another device is refused (device 1's challenge presented by device 2).
	chForDev1 := requestChallenge(t, c1, url1, tok1, tn.netID[:], tn.deviceID)
	nonceDev1, err := pop.OpenChallenge(tn.deviceBoxSK[:], chForDev1.Box, tn.netID[:], tn.deviceID, chForDev1.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	crossDevProof, err := pop.BuildProofFromNonce(nonceDev1, chForDev1.ChallengeID, chForDev1.ExpiresAt, pop.RequestBinding{
		NetworkID: tn.netID[:], AudienceKind: sync.AudienceDevice, AudienceID: dev2ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	crossDevReq, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: dev2ID},
		Pop:       &sync.BundlePop{ChallengeID: chForDev1.ChallengeID, Proof: crossDevProof[:]},
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundle, tok2, crossDevReq)
	if status != http.StatusUnauthorized || mustDecodeErrResp(t, body).Code != sync.CodePopInvalid {
		t.Fatalf("other-device challenge = (%d, %x), want 401 pop_invalid", status, body)
	}

	// 5. Proof for another authority (challenge from srv1 presented to srv2) is refused.
	chAuth1 := requestChallenge(t, c1, url1, tok1, tn.netID[:], tn.deviceID)
	proofAuth1, err := pop.BuildProof(tn.deviceBoxSK[:], chAuth1.Box, chAuth1.ChallengeID, chAuth1.ExpiresAt, binding1)
	if err != nil {
		t.Fatal(err)
	}
	auth1Req, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: chAuth1.ChallengeID, Proof: proofAuth1[:]},
	}).Encode()
	status, body = postCBOR(t, c2, url2+sync.PathGetBundle, tok1, auth1Req)
	if status != http.StatusUnauthorized || mustDecodeErrResp(t, body).Code != sync.CodePopInvalid {
		t.Fatalf("other-authority proof = (%d, %x), want 401 pop_invalid", status, body)
	}

	// 6. Proof for another network is refused (both wrong NetworkID -> 400 wrong_network,
	// and proof computed for other network sent with srv1's NetworkID -> 401 pop_invalid).
	otherNetID := bytes.Repeat([]byte{0xee}, 32)
	wrongNetChRaw, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: otherNetID, DeviceID: tn.deviceID,
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundleChallenge, tok1, wrongNetChRaw)
	if status != http.StatusBadRequest || mustDecodeErrResp(t, body).Code != sync.CodeWrongNetwork {
		t.Fatalf("wrong-network challenge = (%d, %x), want 400 wrong_network", status, body)
	}
	chNet := requestChallenge(t, c1, url1, tok1, tn.netID[:], tn.deviceID)
	nonceNet, err := pop.OpenChallenge(tn.deviceBoxSK[:], chNet.Box, tn.netID[:], tn.deviceID, chNet.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	wrongNetProof, err := pop.BuildProofFromNonce(nonceNet, chNet.ChallengeID, chNet.ExpiresAt, pop.RequestBinding{
		NetworkID: otherNetID, AudienceKind: sync.AudienceDevice, AudienceID: tn.deviceID,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongNetProofReq, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: chNet.ChallengeID, Proof: wrongNetProof[:]},
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundle, tok1, wrongNetProofReq)
	if status != http.StatusUnauthorized || mustDecodeErrResp(t, body).Code != sync.CodePopInvalid {
		t.Fatalf("proof bound to other network = (%d, %x), want 401 pop_invalid", status, body)
	}

	// 7. Expired challenge is refused with 401 pop_expired.
	chExp := requestChallenge(t, c1, url1, tok1, tn.netID[:], tn.deviceID)
	proofExp, err := pop.BuildProof(tn.deviceBoxSK[:], chExp.Box, chExp.ChallengeID, chExp.ExpiresAt, binding1)
	if err != nil {
		t.Fatal(err)
	}
	clk.offset.Add(31_000)
	expReq, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: chExp.ChallengeID, Proof: proofExp[:]},
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundle, tok1, expReq)
	if status != http.StatusUnauthorized || mustDecodeErrResp(t, body).Code != sync.CodePopExpired {
		t.Fatalf("expired challenge = (%d, %x), want 401 pop_expired", status, body)
	}

	// 8. Admin and node mTLS callers MUST omit Pop (400 bad_fields if present);
	// admin without Pop can still fetch device bundle (sealed).
	adminWithPop, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: chExp.ChallengeID, Proof: proofExp[:]},
	}).Encode()
	status, body = postCBOR(t, adminClient, url1+sync.PathGetBundle, "", adminWithPop)
	if status != http.StatusBadRequest || mustDecodeErrResp(t, body).Code != sync.CodeBadFields {
		t.Fatalf("admin with Pop = (%d, %x), want 400 bad_fields", status, body)
	}
	adminNoPop, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	}).Encode()
	status, body = postCBOR(t, adminClient, url1+sync.PathGetBundle, "", adminNoPop)
	if status != http.StatusOK {
		t.Fatalf("admin GetBundle without Pop status = %d, want 200", status)
	}
	if adminResp, err := sync.DecodeGetBundleResponse(body); err != nil || adminResp.Status != sync.BundleOK {
		t.Fatalf("admin GetBundle resp = (%+v, %v), want BundleOK", adminResp, err)
	} else if _, err := bundle.Verify(adminResp.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64()); err != nil {
		t.Fatalf("bundle.Verify(admin-fetched device bundle): %v", err)
	}
	// Node mTLS GetBundle without Pop still works.
	nodeNoPop, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	status, _ = postCBOR(t, nodeClient, url1+sync.PathGetBundle, "", nodeNoPop)
	if status != http.StatusOK {
		t.Fatalf("node GetBundle without Pop status = %d, want 200", status)
	}

	// 9. Anti-enumeration: unknown, revoked-device, and suspended-user tokens
	// produce identical 401 unauthorized responses (empty Detail) on both endpoints.
	chReqSelf, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: tn.deviceID,
	}).Encode()
	var baselineErr []byte
	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"missing", ""},
		{"bogus", bogusTok},
		{"revoked", tokRev},
		{"suspended", tokSusp},
	} {
		stCh, bCh := postCBOR(t, c1, url1+sync.PathGetBundleChallenge, tc.tok, chReqSelf)
		if stCh != http.StatusUnauthorized {
			t.Fatalf("%s challenge status = %d, want 401", tc.name, stCh)
		}
		er := mustDecodeErrResp(t, bCh)
		if er.Code != sync.CodeUnauthorized || er.Detail != "" || er.Message != "" {
			t.Fatalf("%s challenge error = %+v, want bare unauthorized", tc.name, er)
		}
		if baselineErr == nil {
			baselineErr = bCh
		} else if !bytes.Equal(bCh, baselineErr) {
			t.Fatalf("%s challenge error bytes %x != baseline %x", tc.name, bCh, baselineErr)
		}

		stGB, bGB := postCBOR(t, c1, url1+sync.PathGetBundle, tc.tok, raw1)
		if stGB != http.StatusUnauthorized || !bytes.Equal(bGB, baselineErr) {
			t.Fatalf("%s GetBundle error = (%d, %x), want identical 401 unauthorized", tc.name, stGB, bGB)
		}
	}

	// Cross-device requests (existing vs nonexistent device) produce identical 403 forbidden.
	chExistingOther, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: dev2ID,
	}).Encode()
	chNonexistent, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: []byte("dev-does-not-exist"),
	}).Encode()
	stA, bodyA := postCBOR(t, c1, url1+sync.PathGetBundleChallenge, tok1, chExistingOther)
	stB, bodyB := postCBOR(t, c1, url1+sync.PathGetBundleChallenge, tok1, chNonexistent)
	if stA != http.StatusForbidden || stB != http.StatusForbidden || !bytes.Equal(bodyA, bodyB) {
		t.Fatalf("cross-device enumeration diff: (%d,%x) vs (%d,%x)", stA, bodyA, stB, bodyB)
	}

	// 10. Manual device is refused on GetBundleChallenge and GetBundle (403 forbidden),
	// while legacy GetSubscription keeps working unchanged.
	chManual, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: manualDevID,
	}).Encode()
	status, body = postCBOR(t, c1, url1+sync.PathGetBundleChallenge, tokManual, chManual)
	if status != http.StatusForbidden || mustDecodeErrResp(t, body).Code != sync.CodeForbidden {
		t.Fatalf("manual device challenge = (%d, %x), want 403 forbidden", status, body)
	}
	_, manualSubTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, manualDevID)
	if err != nil {
		t.Fatal(err)
	}
	subResp, err := c1.Get(url1 + sync.PathGetSubscription + "/" + manualSubTok + "?format=links")
	if err != nil {
		t.Fatal(err)
	}
	_ = subResp.Body.Close()
	if subResp.StatusCode != http.StatusOK {
		t.Fatalf("manual device GetSubscription status = %d, want 200", subResp.StatusCode)
	}
}

func TestAuthorityChallengeFloodProtection(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := &realClock{}
	st := loadStore(t, tn, true)

	var dev2SK crypto.BoxPrivateKey
	copy(dev2SK[:], bytes.Repeat([]byte{0x44}, 32))
	dev2PK := dev2SK.Public()
	dev2ID := []byte("dev-flooder")
	addExtraTestOps(t, tn, st, []struct {
		seq     uint64
		entType uint8
		entID   []byte
		action  uint8
		fields  map[uint64]any
	}{
		{6, oplog.EntityDevice, dev2ID, oplog.ActionPut, map[uint64]any{
			oplog.DeviceUser:    tn.userID,
			oplog.DeviceBoxKey:  dev2PK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(1),
			oplog.DeviceSlotGen: uint64(0),
		}},
	})

	popStore, err := pop.NewStore(pop.StoreConfig{
		Clock:        clk,
		Rand:         realRand{},
		TTLSeconds:   60,
		MaxPerDevice: 8,
		MaxEntries:   16,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Keep pre-auth IP burst small enough to test 429, while allowing honest + flooder tests.
	limits := sync.DefaultRateLimits()
	limits.GetBundleChallenge = sync.RateLimitRule{RatePerMin: 6000, Burst: 100}
	limits.GetBundleChallengePreAuth = sync.RateLimitRule{RatePerMin: 120, Burst: 30}
	srv, err := NewServer(ServerConfig{
		NetworkID:      tn.netID,
		AuthorityID:    tn.auth1ID,
		SignKey:        tn.auth1Sign,
		IssuerKey:      tn.issuer1,
		ListenAddr:     "127.0.0.1:0",
		Store:          st,
		Clock:          clk,
		Rand:           realRand{},
		RateLimiter:    sync.NewRateLimiter(clk, limits),
		ChallengeStore: popStore,
		Secrets:        tn.secrets,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	a1Pub := tn.auth1Sign.Public()
	client := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	baseURL := "https://" + srv.Addr()

	_, honestTok, _ := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	_, floodTok, _ := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, dev2ID)

	// Honest device obtains a challenge.
	honestCh := requestChallenge(t, client, baseURL, honestTok, tn.netID[:], tn.deviceID)
	if srv.PopStore().Len() != 1 {
		t.Fatalf("PopStore.Len = %d, want 1", srv.PopStore().Len())
	}

	// Single authenticated device floods 20 challenge requests: capped at 8, never evicts honest device.
	floodBody, _ := (&sync.GetBundleChallengeRequest{
		Version: sync.ProtocolVersion, NetworkID: tn.netID[:], DeviceID: dev2ID,
	}).Encode()
	for range 20 {
		status, _ := postCBOR(t, client, baseURL+sync.PathGetBundleChallenge, floodTok, floodBody)
		if status != http.StatusOK {
			t.Fatalf("flooder challenge status = %d, want 200", status)
		}
	}
	if got := srv.PopStore().DeviceLen(dev2ID); got != 8 {
		t.Fatalf("flooder DeviceLen = %d, want 8", got)
	}
	if got := srv.PopStore().Len(); got != 9 {
		t.Fatalf("PopStore.Len = %d, want 9 (1 honest + 8 flooder)", got)
	}

	// Unauthenticated flood hits 429 pre-auth limit and never adds to PopStore.
	bogusTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 24))
	saw429 := false
	for range 25 {
		status, _ := postCBOR(t, client, baseURL+sync.PathGetBundleChallenge, bogusTok, floodBody)
		if status == http.StatusTooManyRequests {
			saw429 = true
		} else if status != http.StatusUnauthorized {
			t.Fatalf("unauthenticated flood status = %d, want 401 or 429", status)
		}
	}
	if !saw429 {
		t.Fatal("expected pre-auth IP rate limiter to return 429 under unauthenticated flood")
	}
	if got := srv.PopStore().Len(); got != 9 {
		t.Fatalf("unauthenticated flood changed PopStore.Len to %d, want 9", got)
	}

	// Honest device's original challenge STILL verifies cleanly.
	binding := pop.RequestBinding{
		NetworkID:    tn.netID[:],
		AudienceKind: sync.AudienceDevice,
		AudienceID:   tn.deviceID,
	}
	proof, err := pop.BuildProof(tn.deviceBoxSK[:], honestCh.Box, honestCh.ChallengeID, honestCh.ExpiresAt, binding)
	if err != nil {
		t.Fatal(err)
	}
	gbRaw, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		Pop:       &sync.BundlePop{ChallengeID: honestCh.ChallengeID, Proof: proof[:]},
	}).Encode()
	status, _ := postCBOR(t, client, baseURL+sync.PathGetBundle, honestTok, gbRaw)
	if status != http.StatusOK {
		t.Fatalf("honest device GetBundle after floods status = %d, want 200", status)
	}
}
