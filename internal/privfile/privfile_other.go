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
	f, err := OpenChecked(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, nil
}

// Check opens path and verifies on the open file descriptor that it is not
// accessible to group or other users (mode & 0o077 == 0).
func Check(path string) error {
	f, err := OpenChecked(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// OpenChecked checks access permissions on the returned file handle. The caller closes it.
func OpenChecked(path string) (*os.File, error) {
	f, err := os.Open(path) //nolint:gosec // caller-supplied secret file path
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%s has insecure permissions %04o (want 0600)", path, info.Mode().Perm())
	}
	return f, nil
}

// CreateExclusive creates path exclusively for writing with mode 0600.
func CreateExclusive(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: caller-supplied secret file path
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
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
	// The rename is durable only once the directory entry is synced.
	if err := SyncDir(dir); err != nil {
		return fmt.Errorf("sync dir %s: %w", dir, err)
	}
	cleanup = false
	return nil
}

// MkdirAll creates dir (and any missing parents) and enforces owner-only mode
// 0700 on dir.
func MkdirAll(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700) //nolint:gosec // G302: private directory requires owner execute bit 0700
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
