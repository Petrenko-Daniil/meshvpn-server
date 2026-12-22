package storage

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Open must fail cleanly, not panic or create anything, when the parent path
// is a regular file so its directory cannot be created.
func TestOpenFailsWhenParentIsAFile(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(blocker, "state.db"))
	if err == nil {
		_ = s.Close()
		t.Fatal("Open under a regular file must fail")
	}
}

// Open must refuse a path that is an existing directory rather than treat it
// as a database file.
func TestOpenFailsWhenPathIsDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err == nil {
		_ = s.Close()
		t.Fatal("Open on a directory path must fail")
	}
}

// A zero-byte file is a valid empty SQLite database: Open must initialise the
// kv table in it and report the store as empty.
func TestOpenInitialisesEmptyExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open empty file: %v", err)
	}
	defer func() { _ = s.Close() }()
	empty, err := s.IsEmpty()
	if err != nil || !empty {
		t.Fatalf("IsEmpty = %v, %v; want true, nil", empty, err)
	}
}

// IsEmpty on a closed store must surface the database error, not report
// an empty store (which would let callers re-import over live data).
func TestIsEmptyAfterCloseReturnsError(t *testing.T) {
	s, _ := openTemp(t)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	empty, err := s.IsEmpty()
	if err == nil {
		t.Fatalf("IsEmpty on closed store returned (%v, nil); want error", empty)
	}
	if empty {
		t.Fatal("IsEmpty on closed store must not report empty")
	}
}

// Reopening a store with data keeps IsEmpty false across processes.
func TestIsEmptyFalseAfterReopen(t *testing.T) {
	s, path := openTemp(t)
	s.Put("authority/state", []byte("v"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = r.Close() }()
	empty, err := r.IsEmpty()
	if err != nil || empty {
		t.Fatalf("IsEmpty after reopen = %v, %v; want false, nil", empty, err)
	}
}

func TestOpenedFileModeIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not enforced on Windows")
	}
	_, path := openTemp(t)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("database mode = %o, want 600", mode)
	}
}
