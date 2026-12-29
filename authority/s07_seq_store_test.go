package authority

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func TestAudienceSeqPrunedOnRevocation(t *testing.T) {
	t.Parallel()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)
	dir := t.TempDir()

	// Add 20 extra devices.
	adminPub := tn.admin.Public()
	adminKID := chain.KeyIDOf(chain.KeyTypeEd25519, adminPub[:])
	prev := lastOpHash(t, tn)
	nowMs := clk.Now()
	seqNum := uint64(len(tn.initialOps))
	var extraDevs [][]byte
	for i := range 20 {
		id := []byte(fmt.Sprintf("prune-dev-%02d", i))
		var boxSK crypto.BoxPrivateKey
		boxSK[0] = byte(i + 1)
		boxSK[1] = 0x71
		boxPK := boxSK.Public()
		fields := map[uint64]any{
			oplog.DeviceUser:    tn.userID,
			oplog.DeviceBoxKey:  boxPK[:],
			oplog.DeviceKind:    uint64(3),
			oplog.DeviceSlot:    uint64(i + 2),
			oplog.DeviceSlotGen: uint64(0),
		}
		enc := make(map[uint64]cbor.RawMessage, len(fields))
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			enc[k] = b
		}
		seqNum++
		op := &oplog.Op{
			Version:      1,
			Network:      tn.netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seqNum,
			PrevByAuthor: prev,
			TrustHead:    tn.head[:],
			Time:         hlc.New(nowMs+int64(seqNum), 0).Uint64(), //nolint:gosec // small test seq
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: id},
				Action: oplog.ActionPut,
				Fields: enc,
			},
		}
		if err := op.Sign(tn.admin); err != nil {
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
		prev = h[:]
		if _, err := st.IngestOp(tn.netID, raw); err != nil {
			t.Fatal(err)
		}
		extraDevs = append(extraDevs, id)
	}

	newSrv := func() *Server {
		s, err := NewServer(ServerConfig{
			NetworkID:     tn.netID,
			AuthorityID:   tn.auth1ID,
			SignKey:       tn.auth1Sign,
			IssuerKey:     tn.issuer1,
			ListenAddr:    "127.0.0.1:0",
			Store:         st,
			Clock:         clk,
			Rand:          realRand{},
			Secrets:       tn.secrets,
			DataDir:       dir,
			LeaseInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	s1 := newSrv()
	ctx := context.Background()
	// Issue bundles to the original device + all 20 extra devices.
	for _, devID := range append([][]byte{tn.deviceID}, extraDevs...) {
		resp, err := s1.serveGetBundle(ctx, &sync.GetBundleRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: tn.netID[:],
			Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: devID},
		})
		if err != nil || resp.Status != sync.BundleOK {
			t.Fatalf("issue bundle for %x: resp=%+v err=%v", devID, resp, err)
		}
	}

	// Verify SQLite DB is used (not monolithic first_seq.json).
	if _, err := os.Stat(filepath.Join(dir, seqDBFileName)); err != nil {
		t.Fatalf("expected SQLite seq DB %s to exist: %v", seqDBFileName, err)
	}

	// Revoke all 20 extra devices.
	for _, devID := range extraDevs {
		seqNum++
		op := &oplog.Op{
			Version:      1,
			Network:      tn.netID[:],
			Author:       oplog.SignerID{Key: adminKID[:], Incarnation: 1},
			Seq:          seqNum,
			PrevByAuthor: prev,
			TrustHead:    tn.head[:],
			Time:         hlc.New(nowMs+int64(seqNum)+100, 0).Uint64(), //nolint:gosec // small test seq
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: devID},
				Action: oplog.ActionRevoke,
			},
		}
		if err := op.Sign(tn.admin); err != nil {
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
		prev = h[:]
		if _, err := st.IngestOp(tn.netID, raw); err != nil {
			t.Fatal(err)
		}
	}

	// Next GetBundle for the live device triggers pruning of revoked entries.
	if _, err := s1.serveGetBundle(ctx, &sync.GetBundleRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: tn.netID[:],
		Audience:  sync.Audience{Kind: sync.AudienceDevice, ID: tn.deviceID},
	}); err != nil {
		t.Fatal(err)
	}

	s1.mu.Lock()
	firstLen := len(s1.firstSeq)
	issuedLen := len(s1.firstIssuedAt)
	lastLen := len(s1.lastSeq)
	s1.mu.Unlock()
	if firstLen != 1 || issuedLen != 1 || lastLen != 1 {
		t.Fatalf("revoked entries not pruned: firstSeq=%d firstIssuedAt=%d lastSeq=%d, want 1 each", firstLen, issuedLen, lastLen)
	}

	// Restart: SQLite must also retain only the 1 live entry.
	_ = s1.Close()
	s2 := newSrv()
	s2.mu.Lock()
	firstLen2 := len(s2.firstSeq)
	issuedLen2 := len(s2.firstIssuedAt)
	s2.mu.Unlock()
	if firstLen2 != 1 || issuedLen2 != 1 {
		t.Fatalf("after restart: firstSeq=%d firstIssuedAt=%d, want 1 each", firstLen2, issuedLen2)
	}
	_ = bytes.Equal(nil, nil)
}

func TestSeqStoreWritesOnlyDirtyDelta(t *testing.T) {
	t.Parallel()
	srv := newPersistBenchServer(t, 500)
	// Flush initial 500 entries once.
	srv.mu.Lock()
	srv.firstSeqVer++
	initVer := srv.firstSeqVer
	srv.mu.Unlock()
	srv.persistFirstSeq(initVer)

	// Updating 1 audience must only pass a 1-entry delta batch (O(1), not O(N)).
	var batchSizes []int
	srv.writeSeqBatchFn = func(batch seqBatch) error {
		batchSizes = append(batchSizes, len(batch.upserts))
		return srv.seqStore.ApplyBatch(batch)
	}
	k := fmt.Sprintf("2:%064x", 9999)
	now := srv.cfg.Clock.Now()
	srv.mu.Lock()
	srv.firstSeq[k] = 42
	srv.firstIssuedAt[k] = now
	srv.queueFirstSeqUpsertLocked(k, 42, now)
	srv.firstSeqVer++
	ver := srv.firstSeqVer
	srv.mu.Unlock()
	srv.persistFirstSeq(ver)

	if len(batchSizes) != 1 || batchSizes[0] != 1 {
		t.Fatalf("delta batch sizes = %v, want [1] (incremental upsert, not full O(N) rewrite)", batchSizes)
	}
}
