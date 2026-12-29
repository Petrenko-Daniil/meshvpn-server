//go:build !windows

package privfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAtomicAndRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")

	if err := WriteAtomic(path, []byte("top-secret")); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", st.Mode().Perm())
	}
	got, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != "top-secret" {
		t.Fatalf("Read = %q, want %q", got, "top-secret")
	}

	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // testing insecure permission rejection
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil {
		t.Fatal("Read accepted 0644 file")
	}

	if err := WriteAtomic(path, []byte("rotated")); err != nil {
		t.Fatalf("WriteAtomic overwrite: %v", err)
	}
	got, err = Read(path)
	if err != nil {
		t.Fatalf("Read after overwrite: %v", err)
	}
	if string(got) != "rotated" {
		t.Fatalf("Read after overwrite = %q, want %q", got, "rotated")
	}
}

func TestCreateExclusiveAndCheck(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "archive.tar")

	f, err := CreateExclusive(path)
	if err != nil {
		t.Fatalf("CreateExclusive: %v", err)
	}
	if _, err := f.WriteString("secret-data"); err != nil {
		_ = f.Close()
		t.Fatalf("WriteString: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := CreateExclusive(path); err == nil {
		t.Fatal("CreateExclusive overwrote existing file")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", st.Mode().Perm())
	}
	if err := Check(path); err != nil {
		t.Fatalf("Check(0600): %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // testing insecure permission rejection
		t.Fatal(err)
	}
	if err := Check(path); err == nil {
		t.Fatal("Check accepted 0644 file")
	}
}

func TestSyncDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir(existing dir): %v", err)
	}
	if err := SyncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("SyncDir(missing dir) returned nil, want error")
	}
}

func TestMkdirAllRestrictsMode(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // test setup
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // test setup
		t.Fatal(err)
	}
	if err := MkdirAll(dir); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("MkdirAll mode = %04o, want 0700", st.Mode().Perm())
	}
}
