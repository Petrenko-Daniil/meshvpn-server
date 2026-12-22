package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"meshvpn.local/core/env"
	"meshvpn.local/server/internal/privfile"
	"meshvpn.local/server/storage"
)

const legacyImportedMarker = ".legacy-dir-imported"

// importLegacyDirStorage copies the per-key files written by the former
// directory store (one file per key, the key hex-encoded as the file name)
// into st. It runs only once: after a successful import and sync it writes a
// durable marker file in dir so deleting and recreating state.db never
// re-imports stale legacy credentials. The legacy files are left in place as
// a backup and are no longer read.
func importLegacyDirStorage(dir string, st *storage.SQLite) error {
	markerPath := filepath.Join(dir, legacyImportedMarker)
	markerExists := false
	if _, err := os.Stat(markerPath); err == nil {
		markerExists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("authority: check legacy import marker %s: %w", markerPath, err)
	}
	empty, err := st.IsEmpty()
	if err != nil {
		return fmt.Errorf("authority: check state store before legacy import from %s: %w", dir, err)
	}
	if markerExists {
		if empty {
			slog.Warn("authority: skipping legacy state import; import marker already exists", "dir", dir, "marker", markerPath)
		}
		return nil
	}
	if !empty {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("authority: read legacy state dir %s: %w", dir, err)
	}
	var b env.Batch
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		rawKey, err := hex.DecodeString(e.Name())
		if err != nil {
			continue
		}
		val, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // G304: e.Name() is a hex-decoded entry from ReadDir(dir)
		if err != nil {
			return fmt.Errorf("authority: read legacy state file in %s (fix permissions or restore backup; no data was imported): %w", dir, err)
		}
		b.Put(string(rawKey), val)
	}
	if b.Len() == 0 {
		return nil
	}
	if err := st.Apply(&b); err != nil {
		return fmt.Errorf("authority: legacy state import from %s failed and was rolled back (legacy files preserved): %w", dir, err)
	}
	if err := st.Sync(); err != nil {
		return fmt.Errorf("authority: sync after legacy state import from %s failed: %w", dir, err)
	}
	if err := privfile.WriteAtomic(markerPath, []byte("imported\n")); err != nil {
		return fmt.Errorf("authority: write legacy import marker %s after importing state: %w", markerPath, err)
	}
	if err := privfile.SyncDir(dir); err != nil {
		return fmt.Errorf("authority: sync dir after writing legacy import marker %s: %w", markerPath, err)
	}
	slog.Info("authority: imported legacy state files", "count", b.Len(), "dir", dir)
	return nil
}
