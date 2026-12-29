package node

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/server/internal/privfile"
)

func TestNodeStateFilesAndDirRestrictedPermissions(t *testing.T) {
	t.Parallel()
	// Pre-create StateDir with loose 0755 permissions to verify persistence
	// tightens the directory permissions (0700 on Unix, protected DACL on Windows).
	stateDir := filepath.Join(t.TempDir(), "node-state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil { //nolint:gosec // test setup for loose dir hardening
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(stateDir, 0o755); err != nil { //nolint:gosec // test setup for loose dir hardening
			t.Fatal(err)
		}
	}

	d := &Daemon{
		cfg: Config{StateDir: stateDir},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	local := &bundle.Local{
		Seq:        1,
		BundleHash: bundle.Hash{0xaa},
		Chain:      []bundle.Hash{{0xbb}},
	}
	if err := d.saveState([]byte{0xa0}, local, opProgress{}); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	d.saveAuthorityListSnapshot(persistedAuthorityList{Version: authorityListVersion})

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("StateDir mode = %04o, want 0700", fi.Mode().Perm())
		}
	}
	for _, name := range []string{stateFileName, antiRollbackFileName, authorityListFileName} {
		p := filepath.Join(stateDir, name)
		if err := privfile.Check(p); err != nil {
			t.Fatalf("privfile.Check(%s) failed: %v", name, err)
		}
	}
}
