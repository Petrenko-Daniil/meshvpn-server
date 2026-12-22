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
	"meshvpn.local/server/storage"
)

// importLegacyDirStorage copies the per-key files written by the former
// directory store (one file per key, the key hex-encoded as the file name)
// into st. It runs only while st is empty, so it imports at most once. The
// legacy files are left in place as a backup and are no longer read.
func importLegacyDirStorage(dir string, st *storage.SQLite) error {
	empty, err := st.IsEmpty()
	if err != nil {
		return fmt.Errorf("authority: check state store before legacy import from %s: %w", dir, err)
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
	slog.Info("authority: imported legacy state files", "count", b.Len(), "dir", dir)
	return nil
}
