package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
)

const (
	stateFileName    = "state.json"
	stateVersion     = 1
	maxStateFileSize = sync.MaxGetBundleResponseBytes * 2
)

type persistedState struct {
	Version        int      `json:"version"`
	Bundle         []byte   `json:"bundle"`
	Seq            uint64   `json:"seq"`
	BundleHash     []byte   `json:"bundle_hash"`
	Chain          [][]byte `json:"chain"`
	KnownOpsDigest []byte   `json:"known_ops_digest,omitempty"`
	KnownOpCount   uint64   `json:"known_op_count,omitempty"`
}

func (d *Daemon) statePath() string {
	return filepath.Join(d.cfg.StateDir, stateFileName)
}

func (d *Daemon) saveState(rawBundle []byte, local *bundle.Local, knownOpsDigest []byte, knownOpCount uint64) error {
	if d.cfg.StateDir == "" || local == nil || len(rawBundle) == 0 {
		return nil
	}
	chainRaw := make([][]byte, len(local.Chain))
	for i, h := range local.Chain {
		chainRaw[i] = bytes.Clone(h[:])
	}
	st := persistedState{
		Version:        stateVersion,
		Bundle:         rawBundle,
		Seq:            local.Seq,
		BundleHash:     bytes.Clone(local.BundleHash[:]),
		Chain:          chainRaw,
		KnownOpsDigest: bytes.Clone(knownOpsDigest),
		KnownOpCount:   knownOpCount,
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("node: encode state: %w", err)
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if d.lastSavedSeq > local.Seq {
		return nil
	}
	if err := os.MkdirAll(d.cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("node: mkdir state dir: %w", err)
	}
	if err := writeAtomic0600(d.statePath(), data); err != nil {
		return err
	}
	d.lastSavedSeq = local.Seq
	return nil
}

func (d *Daemon) restoreState(ctx context.Context) error {
	if d.cfg.StateDir == "" {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil
	}

	st, err := readPersistedState(d.statePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Version != stateVersion {
		return fmt.Errorf("node: unsupported state version %d", st.Version)
	}
	if len(st.Bundle) == 0 {
		return errors.New("node: persisted state has empty bundle")
	}
	if len(st.KnownOpsDigest) != 0 && len(st.KnownOpsDigest) != crypto.HashSize {
		return errors.New("node: persisted known_ops_digest has invalid length")
	}

	nowMs := d.cfg.Clock.Now()
	nowHLC := hlc.New(nowMs, 0).Uint64()
	nowSec := max(int64(0), nowMs/1000)

	decoded, err := bundle.DecodeBundle(st.Bundle)
	if err != nil {
		return fmt.Errorf("node: decode persisted bundle: %w", err)
	}
	verifyNow := nowHLC
	if verifyNow > decoded.NotAfter {
		// Already-installed bundles stay usable offline after NotAfter (spec/bundle §6 step 6);
		// still run full signature, chain, network, audience, and box checks.
		d.log.Warn("persisted node bundle is past not_after; keeping for offline operation",
			"seq", decoded.Seq,
			"not_after", decoded.NotAfter,
			"now", nowHLC)
		verifyNow = decoded.NotAfter
	}

	rec := bundle.Recipient{
		NetworkID: d.cfg.NetworkID[:],
		Kind:      bundle.AudienceNode,
		ID:        d.cfg.NodeID[:],
		BoxKey:    d.cfg.BoxKey[:],
	}
	ver, err := bundle.Verify(st.Bundle, rec, nil, verifyNow)
	if err != nil {
		return fmt.Errorf("node: verify persisted bundle: %w", err)
	}
	if err := checkPersistedMetadata(st, ver); err != nil {
		return err
	}

	local := &bundle.Local{
		Seq:        ver.Bundle.Seq,
		BundleHash: ver.BundleHash,
		Chain:      append([]bundle.Hash(nil), ver.ChainPath...),
	}

	d.mu.Lock()
	d.updateKeysLocked(ver, nowSec)
	keysSnap := d.cloneKeysLocked()
	d.mu.Unlock()

	res, err := d.cfg.Compiler.CompileNode(ctx, ver, keysSnap, nowSec)
	zeroKeyMap(keysSnap)
	if err != nil {
		d.retainVerifiedLocal(local, ver)
		return fmt.Errorf("node: compile persisted bundle: %w", err)
	}
	res.Desired.Canonicalize()
	if err := res.Desired.Validate(); err != nil {
		d.retainVerifiedLocal(local, ver)
		return fmt.Errorf("node: compiled persisted DesiredNode invalid: %w", err)
	}
	if err := d.applyWithRollback(ctx, res.Desired); err != nil {
		d.retainVerifiedLocal(local, ver)
		return fmt.Errorf("node: apply persisted bundle: %w", err)
	}

	d.mu.Lock()
	d.local = local
	d.knownOpsDigest = bytes.Clone(st.KnownOpsDigest)
	d.knownOpCount = st.KnownOpCount
	d.lastVerified = ver
	d.nextChangeUnix = computeNextChangeUnix(ver.Bundle.NodeSlots, res.NextChangeUnix, nowSec)
	d.mu.Unlock()

	d.stateMu.Lock()
	if local.Seq > d.lastSavedSeq {
		d.lastSavedSeq = local.Seq
	}
	d.stateMu.Unlock()
	return nil
}

// retainVerifiedLocal preserves anti-rollback state from a verified persisted
// bundle even when compiling or applying it fails, while leaving knownOpsDigest
// unset so the next sync fetches a fresh bundle instead of NotModified.
func (d *Daemon) retainVerifiedLocal(local *bundle.Local, ver *bundle.Verified) {
	d.mu.Lock()
	d.local = local
	d.lastVerified = ver
	d.mu.Unlock()

	d.stateMu.Lock()
	if local.Seq > d.lastSavedSeq {
		d.lastSavedSeq = local.Seq
	}
	d.stateMu.Unlock()
}

func checkPersistedMetadata(st *persistedState, ver *bundle.Verified) error {
	if st.Seq != ver.Bundle.Seq {
		return fmt.Errorf("node: persisted seq %d does not match bundle seq %d", st.Seq, ver.Bundle.Seq)
	}
	if len(st.BundleHash) != crypto.HashSize || !bytes.Equal(st.BundleHash, ver.BundleHash[:]) {
		return errors.New("node: persisted bundle_hash does not match verified bundle")
	}
	if len(st.Chain) != len(ver.ChainPath) {
		return errors.New("node: persisted chain length does not match verified bundle")
	}
	for i, h := range ver.ChainPath {
		if len(st.Chain[i]) != crypto.HashSize || !bytes.Equal(st.Chain[i], h[:]) {
			return fmt.Errorf("node: persisted chain[%d] does not match verified bundle", i)
		}
	}
	return nil
}

func readPersistedState(path string) (*persistedState, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxStateFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("node: read state file: %w", err)
	}
	if len(data) > maxStateFileSize {
		return nil, errors.New("node: state file too large")
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("node: decode state file: %w", err)
	}
	return &st, nil
}

func writeAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("node: create temp state file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("node: chmod temp state file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("node: write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("node: sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("node: close temp state file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("node: rename state file: %w", err)
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("node: sync state dir: %w", err)
	}
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
