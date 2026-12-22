//go:build !windows

// Package privfile reads and atomically writes secret files while enforcing
// owner-only access (POSIX 0600 on Unix, protected owner/SYSTEM/Administrators
// DACL on Windows).
package privfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Read verifies that path is not accessible to group or other users (mode
// & 0o077 == 0) on the open file descriptor, then returns its contents.
func Read(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // caller-supplied secret file path
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has insecure permissions %04o (want 0600)", path, info.Mode().Perm())
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, nil
}

// WriteAtomic writes data to path atomically with mode 0600.
func WriteAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// SyncDir fsyncs dir so preceding renames and creates are durable on POSIX
// filesystems. On Windows directory fsync is unsupported and returns nil.
func SyncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // G304: caller-configured directory path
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
