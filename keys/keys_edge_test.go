package keys

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func newEdgeKeyDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := InitKeys(dir, InitOptions{
		WithAuthority: true,
		Rand:          rand.Reader,
		Now:           func() int64 { return 1_700_000_000_000 },
	}); err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	return dir
}

func TestCloseZeroesBoxKeyAndAcceptsNil(t *testing.T) {
	t.Parallel()
	var nilSet *KeySet
	nilSet.Close() // must not panic

	ks := &KeySet{}
	for i := range ks.BoxKey {
		ks.BoxKey[i] = 0xff
	}
	ks.Close()
	for i, b := range ks.BoxKey {
		if b != 0 {
			t.Fatalf("BoxKey[%d] = %#x after Close, want 0", i, b)
		}
	}
}

func TestInitKeysRequiresRandomReader(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := InitKeys(dir, InitOptions{}); err == nil {
		t.Fatal("InitKeys with nil Rand succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, fileSignKey)); err == nil {
		t.Fatal("InitKeys with nil Rand wrote key material")
	}
}

func TestLoadKeysRejectsBrokenDirectories(t *testing.T) {
	t.Parallel()

	t.Run("missing directory", func(t *testing.T) {
		t.Parallel()
		if _, err := LoadKeys(filepath.Join(t.TempDir(), "absent")); err == nil {
			t.Fatal("LoadKeys on missing directory succeeded")
		}
	})

	corrupt := []struct {
		name    string
		file    string
		content string
		mode    os.FileMode
		errPart string
	}{
		{"box key not hex", fileBoxKey, "zz-not-hex\n", 0o600, "decode"},
		{"box key wrong length", fileBoxKey, strings.Repeat("ab", 16) + "\n", 0o600, "bytes, want"},
		{"box key world readable", fileBoxKey, strings.Repeat("ab", 32) + "\n", 0o644, "insecure permissions"},
	}
	for _, tc := range corrupt {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.name == "box key world readable" && runtime.GOOS == "windows" {
				t.Skip("POSIX mode bits; Windows access is checked through the DACL")
			}
			dir := newEdgeKeyDir(t)
			path := filepath.Join(dir, tc.file)
			if err := writeSecretFile(path, []byte(tc.content)); err != nil {
				t.Fatalf("writeSecretFile: %v", err)
			}
			if err := os.Chmod(path, tc.mode); err != nil { //nolint:gosec // testing insecure permission rejection
				t.Fatal(err)
			}
			_, err := LoadKeys(dir)
			if err == nil {
				t.Fatal("LoadKeys accepted corrupt key file")
			}
			if !strings.Contains(err.Error(), tc.errPart) {
				t.Fatalf("LoadKeys error = %v, want it to mention %q", err, tc.errPart)
			}
		})
	}
}

func TestWriteFileAtomicFailureLeavesNoTempFile(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "missing", "file.json")
	if err := writeFileAtomic(missing, []byte("x"), 0o644); err == nil {
		t.Fatal("writeFileAtomic into missing directory succeeded")
	}

	// Renaming a file over an existing directory must fail and clean up the temp file.
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(target, []byte("x"), 0o644); err == nil {
		t.Fatal("writeFileAtomic over a directory succeeded")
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
