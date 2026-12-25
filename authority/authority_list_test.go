package authority

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"slices"
	"testing"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func buildSignedAuthorityListOp(t *testing.T, netID, trustHead chain.Hash, author crypto.PrivateKey, seq uint64, prev []byte, timeMs int64, entries []oplog.AuthorityEntry) ([]byte, oplog.Hash) {
	t.Helper()
	slices.SortFunc(entries, func(a, b oplog.AuthorityEntry) int {
		return bytes.Compare(a.NodeID, b.NodeID)
	})
	rawEntries, err := cbor.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	pub := author.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	op := &oplog.Op{
		Version:      1,
		Network:      netID[:],
		Author:       oplog.SignerID{Key: kid[:], Incarnation: 1},
		Seq:          seq,
		PrevByAuthor: prev,
		TrustHead:    trustHead[:],
		Time:         hlc.New(timeMs, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityAuthorityList, ID: netID[:]},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.AuthorityListEntries: rawEntries,
			},
		},
	}
	if err := op.Sign(author); err != nil {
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
	return raw, h
}

func makeAuthorityListEntry(nodeID [32]byte, signKey crypto.PrivateKey, url string) oplog.AuthorityEntry {
	pub := signKey.Public()
	return oplog.AuthorityEntry{
		NodeID:  bytes.Clone(nodeID[:]),
		SignKey: bytes.Clone(pub[:]),
		URLs:    []oplog.AuthorityURL{{URL: url}},
	}
}

func TestAuthorityListBundleDeliveryByAudience(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)

	a1Pub := tn.auth1Sign.Public()
	srv := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st, clk, nil)
	baseURL := "https://" + srv.Addr()
	devClient := mTLSClient(t, crypto.PrivateKey{}, a1Pub[:])
	nodeClient := mTLSClient(t, tn.nodeSign, a1Pub[:])
	_, bTok, err := sync.BundleToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Without an AuthorityList op, both device and node bundles omit it.
	status, body := fetchDeviceBundleWithPoP(t, devClient, baseURL, bTok, tn, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	})
	if status != http.StatusOK {
		t.Fatalf("device GetBundle(empty list) status = %d", status)
	}
	gbDev0, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbDev0.Status != sync.BundleOK {
		t.Fatalf("device GetBundle(empty list) = (%+v, %v)", gbDev0, err)
	}
	verDev0, err := bundle.Verify(gbDev0.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("verify device bundle(empty list): %v", err)
	}
	if verDev0.AuthorityList() != nil {
		t.Fatalf("expected nil AuthorityList before publish, got %d bytes", len(verDev0.AuthorityList()))
	}

	nodeReq0, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	status, body = postCBOR(t, nodeClient, baseURL+sync.PathGetBundle, "", nodeReq0)
	if status != http.StatusOK {
		t.Fatalf("node GetBundle(empty list) status = %d", status)
	}
	gbNode0, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbNode0.Status != sync.BundleOK {
		t.Fatalf("node GetBundle(empty list) = (%+v, %v)", gbNode0, err)
	}
	verNode0, err := bundle.Verify(gbNode0.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceNode, ID: tn.nodeID[:], BoxKey: tn.nodeBoxSK[:],
	}, nil, hlc.New(clk.Now(), 0).Uint64())
	if err != nil {
		t.Fatalf("verify node bundle(empty list): %v", err)
	}
	if verNode0.AuthorityList() != nil {
		t.Fatalf("expected nil node AuthorityList before publish, got %d bytes", len(verNode0.AuthorityList()))
	}

	// 2. Publish a valid AuthorityList op (plus a future-dated op not yet valid).
	nowMs := clk.Now()
	list1Raw, list1Hash := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 6, lastOpHash(t, tn), nowMs, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth1ID, tn.auth1Sign, "https://192.0.2.10:8443/secret-path-aaaaaaa1"),
		makeAuthorityListEntry(tn.auth2ID, tn.auth2Sign, "https://192.0.2.20:8443/secret-path-bbbbbbb2"),
	})
	if res, err := st.IngestOp(tn.netID, list1Raw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(list1): res=%+v err=%v", res, err)
	}
	// Future op beyond MaxFutureMs: must NOT win yet.
	futureMs := nowMs + oplog.MaxFutureMs + 60_000
	list2Raw, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 7, list1Hash[:], futureMs, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth2ID, tn.auth2Sign, "https://198.51.100.20:8443/secret-path-ccccccc3"),
	})
	if res, err := st.IngestOp(tn.netID, list2Raw); err != nil || res.RejectReason != "" {
		t.Fatalf("IngestOp(list2): res=%+v err=%v", res, err)
	}

	// 3. Device bundle receives list1 in ClientView field 11 (inside SealedView),
	// never in NetworkBundle field 18.
	status, body = fetchDeviceBundleWithPoP(t, devClient, baseURL, bTok, tn, &sync.GetBundleRequest{
		Version:         sync.ProtocolVersion,
		NetworkID:       tn.netID[:],
		Audience:        sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
		KnownSeq:        verDev0.Bundle.Seq,
		KnownBundleHash: verDev0.BundleHash[:],
		KnownChainHead:  gbDev0.ChainHead,
		KnownOpsDigest:  gbDev0.OpsDigest,
		KnownOpCount:    1,
	})
	if status != http.StatusOK {
		t.Fatalf("device GetBundle(list1) status = %d", status)
	}
	gbDev1, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbDev1.Status != sync.BundleOK {
		t.Fatalf("device GetBundle(list1) = (%+v, %v)", gbDev1, err)
	}
	verDev1, err := bundle.Verify(gbDev1.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceDevice, ID: tn.deviceID, BoxKey: tn.deviceBoxSK[:],
	}, &bundle.Local{Seq: verDev0.Bundle.Seq, BundleHash: verDev0.BundleHash, Chain: verDev0.ChainPath}, hlc.New(nowMs, 0).Uint64())
	if err != nil {
		t.Fatalf("verify device bundle(list1): %v", err)
	}
	if verDev1.Bundle.AuthorityList != nil {
		t.Fatal("device bundle must never carry NetworkBundle field 18")
	}
	if !bytes.Equal(verDev1.View.AuthorityList, list1Raw) {
		t.Fatalf("device ClientView.AuthorityList mismatch: got %d bytes, want %d", len(verDev1.View.AuthorityList), len(list1Raw))
	}
	ch, err := chainFromPath(verDev1.Bundle.Chain)
	if err != nil {
		t.Fatal(err)
	}
	if _, result, err := oplog.AcceptAuthorityList(ch, verDev1.AuthorityList(), nil, hlc.New(nowMs, 0)); err != nil || result != oplog.ListAccepted {
		t.Fatalf("AcceptAuthorityList(device list1) = (%q, %v)", result, err)
	}

	// 4. Node bundle receives list1 in NetworkBundle field 18 and never in Ops.
	nodeReq1, _ := (&sync.GetBundleRequest{
		Version:         sync.ProtocolVersion,
		NetworkID:       tn.netID[:],
		Audience:        sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
		KnownSeq:        verNode0.Bundle.Seq,
		KnownBundleHash: verNode0.BundleHash[:],
		KnownChainHead:  gbNode0.ChainHead,
		KnownOpsDigest:  gbNode0.OpsDigest,
	}).Encode()
	status, body = postCBOR(t, nodeClient, baseURL+sync.PathGetBundle, "", nodeReq1)
	if status != http.StatusOK {
		t.Fatalf("node GetBundle(list1) status = %d", status)
	}
	gbNode1, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbNode1.Status != sync.BundleOK {
		t.Fatalf("node GetBundle(list1) = (%+v, %v)", gbNode1, err)
	}
	verNode1, err := bundle.Verify(gbNode1.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceNode, ID: tn.nodeID[:], BoxKey: tn.nodeBoxSK[:],
	}, &bundle.Local{Seq: verNode0.Bundle.Seq, BundleHash: verNode0.BundleHash, Chain: verNode0.ChainPath}, hlc.New(nowMs, 0).Uint64())
	if err != nil {
		t.Fatalf("verify node bundle(list1): %v", err)
	}
	if !bytes.Equal(verNode1.Bundle.AuthorityList, list1Raw) {
		t.Fatalf("node NetworkBundle.AuthorityList mismatch: got %d bytes, want %d", len(verNode1.Bundle.AuthorityList), len(list1Raw))
	}
	for i, raw := range verNode1.Bundle.Ops {
		op, err := oplog.Decode(raw)
		if err != nil {
			t.Fatalf("node Ops[%d] decode: %v", i, err)
		}
		if op.Body.Entity.Type == oplog.EntityAuthorityList {
			t.Fatalf("node Ops[%d] must never contain EntityAuthorityList", i)
		}
	}

	// 5. Advance clock past futureMs - MaxFutureMs: list2 becomes valid and
	// supersedes list1 even though head and opsDigest did not change.
	srv.cfg.Clock.(*failoverClock).Set(futureMs)
	nodeReq2, _ := (&sync.GetBundleRequest{
		Version:         sync.ProtocolVersion,
		NetworkID:       tn.netID[:],
		Audience:        sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
		KnownSeq:        verNode1.Bundle.Seq,
		KnownBundleHash: verNode1.BundleHash[:],
		KnownChainHead:  gbNode1.ChainHead,
		KnownOpsDigest:  gbNode1.OpsDigest,
		KnownOpCount:    st.OpCount(),
	}).Encode()
	status, body = postCBOR(t, nodeClient, baseURL+sync.PathGetBundle, "", nodeReq2)
	if status != http.StatusOK {
		t.Fatalf("node GetBundle(list2) status = %d", status)
	}
	gbNode2, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gbNode2.Status != sync.BundleOK {
		t.Fatalf("node GetBundle(list2) = (%+v, %v), want BundleOK after future op activates", gbNode2, err)
	}
	verNode2, err := bundle.Verify(gbNode2.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceNode, ID: tn.nodeID[:], BoxKey: tn.nodeBoxSK[:],
	}, &bundle.Local{Seq: verNode1.Bundle.Seq, BundleHash: verNode1.BundleHash, Chain: verNode1.ChainPath}, hlc.New(futureMs, 0).Uint64())
	if err != nil {
		t.Fatalf("verify node bundle(list2): %v", err)
	}
	if !bytes.Equal(verNode2.Bundle.AuthorityList, list2Raw) {
		t.Fatalf("expected activated list2 in node bundle, got %x", verNode2.Bundle.AuthorityList)
	}
}

func TestAuthorityListSkipsRevokedSigner(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli()
	clk := newFixedClock(nowMs)
	st := loadStore(t, tn, true)

	badAdmin := makeKey(t, 0x51)
	badPub := badAdmin.Public()
	badKID := chain.KeyIDOf(chain.KeyTypeEd25519, badPub[:])
	addBad := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    tn.head[:],
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: badPub[:],
			Role:   chain.RoleAdmin,
			Weight: 10,
			Scopes: []string{"network:write"},
		},
		Created: hlc.New(nowMs-1000, 0).Uint64(),
	}
	if err := addBad.Sign(tn.root); err != nil {
		t.Fatal(err)
	}
	addBadRaw, _ := addBad.Encode()
	addBadHead, _ := addBad.Hash()
	if _, _, err := st.AddAUM(addBadRaw); err != nil {
		t.Fatal(err)
	}

	goodRaw, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 6, lastOpHash(t, tn), nowMs, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth1ID, tn.auth1Sign, "https://192.0.2.10:8443/good-authority-path-001"),
	})
	badRaw, _ := buildSignedAuthorityListOp(t, tn.netID, addBadHead, badAdmin, 1, nil, nowMs+1000, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth2ID, tn.auth2Sign, "https://198.51.100.99:8443/bad-authority-path-001"),
	})
	for _, raw := range [][]byte{goodRaw, badRaw} {
		if res, err := st.IngestOp(tn.netID, raw); err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp: res=%+v err=%v", res, err)
		}
	}

	srv := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st, clk, nil)
	opsDig, _ := st.OpsDigest()
	// Before revocation: badRaw has newer Time and wins.
	gotBefore, _, _ := srv.authorityList(addBadHead, opsDig, st.OpCount(), nowMs+2000)
	if !bytes.Equal(gotBefore, badRaw) {
		t.Fatalf("before revocation: got %s, want badRaw", hex.EncodeToString(gotBefore[:min(8, len(gotBefore))]))
	}

	// Revoke badAdmin in full mode: goodRaw must win now.
	rev := &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    addBadHead[:],
		KeyID:   badKID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: hlc.New(nowMs+2000, 0).Uint64(),
	}
	if err := rev.Sign(tn.root); err != nil {
		t.Fatal(err)
	}
	revRaw, _ := rev.Encode()
	revHead, _ := rev.Hash()
	if _, _, err := st.AddAUM(revRaw); err != nil {
		t.Fatal(err)
	}

	gotAfter, _, _ := srv.authorityList(revHead, opsDig, st.OpCount(), nowMs+2000)
	if !bytes.Equal(gotAfter, goodRaw) {
		t.Fatalf("after full revocation: expected goodRaw fallback, got %d bytes", len(gotAfter))
	}

	// Sanity: Ensure filterNodeOps drops EntityAuthorityList.
	if kept := filterNodeOps([][]byte{goodRaw}); len(kept) != 0 {
		t.Fatalf("filterNodeOps kept %d AuthorityList ops, want 0", len(kept))
	}
}

func TestAuthorityListTransitionViaPeerSyncInvalidatesBundles(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	nowMs := time.Now().UnixMilli()
	clk := newFixedClock(nowMs)
	st := loadStore(t, tn, true)

	list1Raw, list1Hash := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 6, lastOpHash(t, tn), nowMs, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth1ID, tn.auth1Sign, "https://192.0.2.10:8443/path-a1-aaaaaaaaaaaa1"),
	})
	futureMs := nowMs + oplog.MaxFutureMs + 60_000
	list2Raw, _ := buildSignedAuthorityListOp(t, tn.netID, tn.head, tn.admin, 7, list1Hash[:], futureMs, []oplog.AuthorityEntry{
		makeAuthorityListEntry(tn.auth1ID, tn.auth1Sign, "https://192.0.2.10:8443/path-a2-bbbbbbbbbbbb2"),
	})
	for _, raw := range [][]byte{list1Raw, list2Raw} {
		if res, err := st.IngestOp(tn.netID, raw); err != nil || res.RejectReason != "" {
			t.Fatalf("IngestOp: res=%+v err=%v", res, err)
		}
	}

	a1Pub := tn.auth1Sign.Public()
	srv := startTestAuthority(t, tn, tn.auth1ID, tn.auth1Sign, tn.issuer1, st, clk, nil)
	baseURL := "https://" + srv.Addr()
	nodeClient := mTLSClient(t, tn.nodeSign, a1Pub[:])

	// First GetBundle caches list1 and sets firstSeq.
	req1, _ := (&sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
	}).Encode()
	status, body := postCBOR(t, nodeClient, baseURL+sync.PathGetBundle, "", req1)
	if status != http.StatusOK {
		t.Fatalf("GetBundle(1) status = %d", status)
	}
	gb1, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gb1.Status != sync.BundleOK {
		t.Fatalf("GetBundle(1) = (%+v, %v)", gb1, err)
	}
	ver1, err := bundle.Verify(gb1.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceNode, ID: tn.nodeID[:], BoxKey: tn.nodeBoxSK[:],
	}, nil, hlc.New(nowMs, 0).Uint64())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ver1.Bundle.AuthorityList, list1Raw) {
		t.Fatal("expected list1 in initial bundle")
	}

	// Advance clock so list2 activates, then trigger effectivePeers() BEFORE
	// GetBundle (simulating peerSyncLoop waking up first).
	srv.cfg.Clock.(*failoverClock).Set(futureMs)
	_ = srv.effectivePeers(futureMs)

	// Next GetBundle must NOT return NotModified; it must deliver list2.
	req2, _ := (&sync.GetBundleRequest{
		Version:         sync.ProtocolVersion,
		NetworkID:       tn.netID[:],
		Audience:        sync.Audience{Kind: sync.AudienceNode, ID: tn.nodeID[:]},
		KnownSeq:        ver1.Bundle.Seq,
		KnownBundleHash: ver1.BundleHash[:],
		KnownChainHead:  gb1.ChainHead,
		KnownOpsDigest:  gb1.OpsDigest,
		KnownOpCount:    st.OpCount(),
	}).Encode()
	status, body = postCBOR(t, nodeClient, baseURL+sync.PathGetBundle, "", req2)
	if status != http.StatusOK {
		t.Fatalf("GetBundle(2) status = %d", status)
	}
	gb2, err := sync.DecodeGetBundleResponse(body)
	if err != nil || gb2.Status != sync.BundleOK {
		t.Fatalf("GetBundle(2) = (%+v, %v), want BundleOK after peerSyncLoop-observed transition", gb2, err)
	}
	ver2, err := bundle.Verify(gb2.Bundle, bundle.Recipient{
		NetworkID: tn.netID[:], Kind: bundle.AudienceNode, ID: tn.nodeID[:], BoxKey: tn.nodeBoxSK[:],
	}, &bundle.Local{Seq: ver1.Bundle.Seq, BundleHash: ver1.BundleHash, Chain: ver1.ChainPath}, hlc.New(futureMs, 0).Uint64())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ver2.Bundle.AuthorityList, list2Raw) {
		t.Fatal("expected activated list2 after peerSyncLoop-observed transition")
	}
}

var _ = context.Background
