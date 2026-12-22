//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A symlinked reference directory must not be used to choose an owner.
func TestAdoptOwnerRefusesSymlinkedReference(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	realTarget := filepath.Join(base, "real")
	if err := os.Mkdir(realTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realTarget, link); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "file")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := adoptOwner(target, link); err == nil {
		t.Fatal("adoptOwner accepted a symlinked reference directory")
	}
}

// Running as root, the restored files take the owner of the existing target
// directory, and a symlink at the file position is re-owned itself, never its
// target. Skipped unless the test runs as root.
func TestAdoptOwnerKeepsExistingOwnerAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to change ownership")
	}
	base := t.TempDir()
	ref := filepath.Join(base, "keys")
	if err := os.Mkdir(ref, 0o700); err != nil {
		t.Fatal(err)
	}
	const uid, gid = 65534, 65534
	if err := os.Chown(ref, uid, gid); err != nil {
		t.Fatal(err)
	}

	// Victim outside the target directory, owned by root.
	victim := filepath.Join(base, "victim")
	if err := os.WriteFile(victim, []byte("v"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(ref, "sign.key")
	if err := os.WriteFile(file, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := adoptOwner(file, ref); err != nil {
		t.Fatalf("adoptOwner: %v", err)
	}
	fi, err := os.Lstat(file)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != uid || st.Gid != gid {
		t.Fatalf("file owner = %d:%d, want %d:%d", st.Uid, st.Gid, uid, gid)
	}

	// A symlink in the target position must be re-owned, not its target.
	link := filepath.Join(ref, "link.key")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := adoptOwner(link, ref); err != nil {
		t.Fatalf("adoptOwner on symlink: %v", err)
	}
	vi, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if st := vi.Sys().(*syscall.Stat_t); st.Uid != 0 {
		t.Fatalf("symlink target was re-owned to %d", st.Uid)
	}
}
