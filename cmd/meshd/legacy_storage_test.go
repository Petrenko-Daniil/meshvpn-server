package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"meshvpn.local/core/env"
	"meshvpn.local/server/config"
	"meshvpn.local/server/keys"
	"meshvpn.local/server/storage"
)

func TestImportLegacyDirStorageOnce(t *testing.T) {
	dir := t.TempDir()
	legacy := map[string]string{"aum/1": "one", "meta": "m"}
	for k, v := range legacy {
		if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString([]byte(k))), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Files that are not legacy keys must be ignored.
	if err := os.WriteFile(filepath.Join(dir, ".tmp-123"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := storage.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := importLegacyDirStorage(dir, st); err != nil {
		t.Fatalf("import: %v", err)
	}
	if got := st.Keys(""); !reflect.DeepEqual(got, []string{"aum/1", "meta"}) {
		t.Fatalf("Keys after import = %q", got)
	}
	if v, _ := st.Get("aum/1"); string(v) != "one" {
		t.Fatalf("aum/1 = %q", v)
	}

	// A non-empty store is never overwritten from the legacy files.
	var b env.Batch
	b.Put("meta", []byte("new"))
	if err := st.Apply(&b); err != nil {
		t.Fatal(err)
	}
	if err := importLegacyDirStorage(dir, st); err != nil {
		t.Fatalf("second import: %v", err)
	}
	if v, _ := st.Get("meta"); string(v) != "new" {
		t.Fatalf("meta overwritten by legacy import: %q", v)
	}
}

func TestImportLegacyDirStorageMissingDir(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(filepath.Join(dir, "sub", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := importLegacyDirStorage(filepath.Join(dir, "absent"), st); err != nil {
		t.Fatalf("missing legacy dir: %v", err)
	}
}

func TestImportLegacyDirStorageRollbackOnApplyFailure(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Write two legacy key files; inject an ABORT trigger on the second key.
	goodName := hex.EncodeToString([]byte("aum/1"))
	badName := hex.EncodeToString([]byte("op/fail"))
	if err := os.WriteFile(filepath.Join(dir, goodName), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, badName), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}

	rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()
	if _, err := rawDB.Exec(`CREATE TRIGGER fail_import BEFORE INSERT ON kv WHEN NEW.k = 'op/fail'
		BEGIN SELECT RAISE(ABORT, 'injected migration failure'); END;`); err != nil {
		t.Fatal(err)
	}

	err = importLegacyDirStorage(dir, st)
	if err == nil {
		t.Fatal("importLegacyDirStorage succeeded despite failing insert")
	}
	msg := err.Error()
	if !strings.Contains(msg, dir) || !strings.Contains(strings.ToLower(msg), "rolled back") {
		t.Errorf("error %q is not actionable (want dir and rollback note)", msg)
	}
	empty, err := st.IsEmpty()
	if err != nil || !empty {
		t.Fatalf("store after failed import: empty=%v err=%v; want true, nil", empty, err)
	}
	// Legacy files must remain untouched.
	if got, err := os.ReadFile(filepath.Join(dir, goodName)); err != nil || string(got) != "one" { //nolint:gosec // test temp dir
		t.Fatalf("legacy file %s = %q, %v; want one, nil", goodName, got, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, badName)); err != nil || string(got) != "two" { //nolint:gosec // test temp dir
		t.Fatalf("legacy file %s = %q, %v; want two, nil", badName, got, err)
	}
}

func TestImportLegacyDirStorageUnreadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("0000 file mode is only read-only on Windows and remains readable")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses 0000 file mode")
	}
	dir := t.TempDir()
	st, err := storage.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	goodName := hex.EncodeToString([]byte("aum/1"))
	badName := hex.EncodeToString([]byte("aum/2"))
	if err := os.WriteFile(filepath.Join(dir, goodName), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(dir, badName)
	if err := os.WriteFile(badPath, []byte("two"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(badPath, 0o600) })

	err = importLegacyDirStorage(dir, st)
	if err == nil {
		t.Fatal("importLegacyDirStorage succeeded with unreadable legacy file")
	}
	if !strings.Contains(err.Error(), "no data was imported") {
		t.Errorf("error %q does not state no data was imported", err.Error())
	}
	empty, err := st.IsEmpty()
	if err != nil || !empty {
		t.Fatalf("store after unreadable legacy file: empty=%v err=%v; want true, nil", empty, err)
	}
}

func TestRunDaemonRejectsCorruptAuthorityDBAndPayload(t *testing.T) {
	setup := func(t *testing.T) (*config.Config, string) {
		t.Helper()
		base := t.TempDir()
		keyDir := filepath.Join(base, "keys")
		if _, err := keys.InitKeys(keyDir, keys.InitOptions{WithAuthority: true, Rand: realRand{}}); err != nil {
			t.Fatal(err)
		}
		dataDir := filepath.Join(base, "data")
		authDir := filepath.Join(dataDir, "authority")
		if err := os.MkdirAll(authDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			Roles:     []string{config.RoleAuthority},
			NetworkID: strings.Repeat("aa", 32),
			KeyDir:    keyDir,
			DataDir:   dataDir,
			LogLevel:  "error",
			Authority: &config.AuthorityConfig{
				ListenAddr:     "127.0.0.1:0",
				SyncInterval:   config.Duration(config.DefaultSyncInterval),
				RequestTimeout: config.Duration(config.DefaultRequestTimeout),
				SyncOpsTimeout: config.Duration(config.DefaultSyncOpsTimeout),
				BundleTTL:      config.Duration(config.DefaultBundleTTL),
			},
		}
		return cfg, filepath.Join(authDir, "state.db")
	}

	t.Run("corrupt sqlite file", func(t *testing.T) {
		cfg, dbPath := setup(t)
		orig := []byte("corrupt-db-contents")
		if err := os.WriteFile(dbPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		var errBuf bytes.Buffer
		err := runDaemon(context.Background(), cfg, &errBuf)
		if err == nil {
			t.Fatal("runDaemon started with corrupt state.db")
		}
		if !strings.Contains(err.Error(), dbPath) || !strings.Contains(strings.ToLower(err.Error()), "backup") {
			t.Errorf("error %q is not actionable", err.Error())
		}
		got, err := os.ReadFile(dbPath) //nolint:gosec // test temp dir
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, orig) {
			t.Fatalf("corrupt state.db was modified")
		}
	})

	t.Run("corrupt aum record inside valid sqlite", func(t *testing.T) {
		cfg, dbPath := setup(t)
		st, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		st.Put("aum/bad", []byte("not-valid-cbor"))
		if err := st.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		var errBuf bytes.Buffer
		err = runDaemon(context.Background(), cfg, &errBuf)
		if err == nil {
			t.Fatal("runDaemon started with corrupt aum record")
		}
		if !strings.Contains(err.Error(), dbPath) || !strings.Contains(strings.ToLower(err.Error()), "backup") {
			t.Errorf("error %q is not actionable", err.Error())
		}
		reopen, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reopen.Close() }()
		if v, ok := reopen.Get("aum/bad"); !ok || string(v) != "not-valid-cbor" {
			t.Fatalf("corrupt record altered or removed: %q, %v", v, ok)
		}
	})
}
