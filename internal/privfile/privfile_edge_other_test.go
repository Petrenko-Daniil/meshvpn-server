//go:build !windows

package privfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRejectsMissingAndGroupReadableFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if _, err := Read(filepath.Join(dir, "absent.key")); err == nil {
		t.Fatal("Read of missing file succeeded")
	}

	path := filepath.Join(dir, "group.key")
	if err := WriteAtomic(path, []byte("secret")); err != nil {
		t.Fatalf("WriteAtomic: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil { //nolint:gosec // testing group-readable rejection
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("Read of 0640 file: err = %v, want insecure permissions", err)
	}
}

func TestReadDirectoryReturnsError(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "secrets")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil {
		t.Fatal("Read of a directory succeeded")
	}
}

func TestWriteAtomicEmptyDataRoundTrip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "empty.key")
	if err := WriteAtomic(path, nil); err != nil {
		t.Fatalf("WriteAtomic(nil): %v", err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Read = %q, want empty", got)
	}
}

func TestWriteAtomicFailuresLeaveNoTempFile(t *testing.T) {
	t.Parallel()

	if err := WriteAtomic(filepath.Join(t.TempDir(), "missing", "k"), []byte("x")); err == nil {
		t.Fatal("WriteAtomic into missing directory succeeded")
	}

	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(target, []byte("x")); err == nil {
		t.Fatal("WriteAtomic over a directory succeeded")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp file %q left behind after failed rename", e.Name())
		}
	}
}
