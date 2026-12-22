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
	"time"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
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
	// Files that are not legacy keys (including state.db opened below) must be ignored.
	if err := os.WriteFile(filepath.Join(dir, ".tmp-123"), []byte("x"), 0o600); err != nil {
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

func TestImportLegacyDirStorageOriginMainShapes(t *testing.T) {
	dir := t.TempDir()

	// Build a real Genesis AUM and signed op matching what origin/main wrote
	// through core/sync into dirStorage.
	rootPriv, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	rootPub := rootPriv.Public()
	nowMs := time.Now().UnixMilli()
	genAUM := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: bytes.Clone(rootPub[:]),
			Role:   chain.RoleRoot,
			Weight: 100,
			Scopes: []string{chain.ScopeChain},
		},
		Params:  &chain.Params{NetworkName: "legacy-net", ChainThreshold: 100},
		Created: hlc.New(nowMs-1000, 0).Uint64(),
	}
	if err := genAUM.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	genRaw, err := genAUM.Encode()
	if err != nil {
		t.Fatal(err)
	}
	netID, err := genAUM.Hash()
	if err != nil {
		t.Fatal(err)
	}
	rootKID := genAUM.Key.ID()
	nameRaw, err := cbor.Marshal("legacy-net")
	if err != nil {
		t.Fatal(err)
	}
	op := &oplog.Op{
		Version:   1,
		Network:   bytes.Clone(netID[:]),
		Author:    oplog.SignerID{Key: bytes.Clone(rootKID[:])},
		Seq:       1,
		TrustHead: bytes.Clone(netID[:]),
		Time:      hlc.New(nowMs, 0).Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityNetwork, ID: bytes.Clone(netID[:])},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{oplog.NetworkName: nameRaw},
		},
	}
	if err := op.Sign(rootPriv); err != nil {
		t.Fatal(err)
	}
	opRaw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	opHash, err := op.Hash()
	if err != nil {
		t.Fatal(err)
	}
	copyHash := crypto.Sum(opRaw)

	aumKey := "aum/" + hex.EncodeToString(netID[:])
	opKey := "op/" + hex.EncodeToString(opHash[:]) + "/" + hex.EncodeToString(copyHash[:8])
	binVal := []byte{0x00, 0x01, 0xfe, 0xff}
	upperOnlyKey := "z/upper"

	legacyFiles := map[string][]byte{
		hex.EncodeToString([]byte(aumKey)):                        genRaw,
		hex.EncodeToString([]byte(opKey)):                         opRaw,
		hex.EncodeToString([]byte("empty")):                       {},
		hex.EncodeToString([]byte("bin")):                         binVal,
		strings.ToUpper(hex.EncodeToString([]byte(upperOnlyKey))): []byte("upper"),
		strings.ToUpper(hex.EncodeToString([]byte("dup"))):        []byte("from-upper"),
		hex.EncodeToString([]byte("dup")):                         []byte("from-lower"),
	}
	for name, val := range legacyFiles {
		if err := os.WriteFile(filepath.Join(dir, name), val, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Entries that must be ignored without blocking migration.
	if err := os.Mkdir(filepath.Join(dir, hex.EncodeToString([]byte("aum/subdir"))), 0o700); err != nil {
		t.Fatal(err)
	}
	tmpDot := filepath.Join(dir, ".tmp-leftover")
	if err := os.WriteFile(tmpDot, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Chmod(tmpDot, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(tmpDot, 0o600) })
	}
	for name, val := range map[string]string{
		".first_seq-1.tmp": "x",
		"first_seq.json":   "{}",
		"notes.txt":        "ignored",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	dbPath := filepath.Join(dir, "state.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := importLegacyDirStorage(dir, st); err != nil {
		t.Fatalf("import: %v", err)
	}

	if v, ok := st.Get("empty"); !ok || len(v) != 0 {
		t.Fatalf("empty = %q, %v; want [], true", v, ok)
	}
	if v, ok := st.Get("bin"); !ok || !bytes.Equal(v, binVal) {
		t.Fatalf("bin = %x, %v; want %x, true", v, ok, binVal)
	}
	if v, ok := st.Get(upperOnlyKey); !ok || string(v) != "upper" {
		t.Fatalf("%s = %q, %v; want upper, true", upperOnlyKey, v, ok)
	}
	// When both uppercase and lowercase hex filenames exist, lowercase (the
	// canonical dirStorage.keyPath form) wins.
	if v, ok := st.Get("dup"); !ok || string(v) != "from-lower" {
		t.Fatalf("dup = %q, %v; want from-lower, true", v, ok)
	}
	if _, ok := st.Get("aum/subdir"); ok {
		t.Fatal("hex-named subdirectory was imported")
	}

	ms, err := sync.OpenStorageStore(st)
	if err != nil {
		t.Fatalf("OpenStorageStore after import: %v", err)
	}
	gotNet, ok := ms.NetworkID()
	if !ok || gotNet != netID {
		t.Fatalf("NetworkID = %x, %v; want %x, true", gotNet, ok, netID)
	}
	gotHead, ok := ms.ChainHead()
	if !ok || gotHead != netID {
		t.Fatalf("ChainHead = %x, %v; want %x, true", gotHead, ok, netID)
	}
	if hashes := ms.OpHashes(); len(hashes) != 1 || hashes[0] != opHash {
		t.Fatalf("OpHashes = %x; want [%x]", hashes, opHash)
	}

	// Source files must remain intact on disk.
	for name, want := range legacyFiles {
		got, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // test temp dir
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("legacy file %s changed or missing: err=%v len=%d want=%d", name, err, len(got), len(want))
		}
	}

	// Reopening after a restart must not re-import or overwrite newer state.
	st.Put("empty", []byte("updated"))
	if err := st.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString([]byte("empty"))), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if err := importLegacyDirStorage(dir, reopened); err != nil {
		t.Fatalf("re-import after restart: %v", err)
	}
	if v, ok := reopened.Get("empty"); !ok || string(v) != "updated" {
		t.Fatalf("after restart empty = %q, %v; want updated, true", v, ok)
	}
}

func TestImportLegacyDirStorageRestartAfterFailures(t *testing.T) {
	t.Run("retry after fixing unreadable file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("0000 file mode is only read-only on Windows and remains readable")
		}
		if os.Geteuid() == 0 {
			t.Skip("running as root bypasses 0000 file mode")
		}
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "state.db")
		k1 := hex.EncodeToString([]byte("aum/1"))
		k2 := hex.EncodeToString([]byte("aum/2"))
		if err := os.WriteFile(filepath.Join(dir, k1), []byte("one"), 0o600); err != nil {
			t.Fatal(err)
		}
		p2 := filepath.Join(dir, k2)
		if err := os.WriteFile(p2, []byte("two"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p2, 0o600) })

		st, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := importLegacyDirStorage(dir, st); err == nil {
			t.Fatal("expected error for unreadable file")
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(p2, 0o600); err != nil {
			t.Fatal(err)
		}
		st, err = storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := importLegacyDirStorage(dir, st); err != nil {
			t.Fatalf("retry import after chmod: %v", err)
		}
		if got := st.Keys(""); !reflect.DeepEqual(got, []string{"aum/1", "aum/2"}) {
			t.Fatalf("Keys after retry = %q", got)
		}
	})

	t.Run("retry after apply rollback", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "state.db")
		k1 := hex.EncodeToString([]byte("aum/1"))
		k2 := hex.EncodeToString([]byte("op/fail"))
		if err := os.WriteFile(filepath.Join(dir, k1), []byte("one"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, k2), []byte("two"), 0o600); err != nil {
			t.Fatal(err)
		}

		st, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rawDB.Close() }()
		if _, err := rawDB.Exec(`CREATE TRIGGER fail_once BEFORE INSERT ON kv WHEN NEW.k = 'op/fail'
			BEGIN SELECT RAISE(ABORT, 'simulated crash'); END;`); err != nil {
			t.Fatal(err)
		}
		if err := importLegacyDirStorage(dir, st); err == nil {
			t.Fatal("expected error with failing trigger")
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.Exec(`DROP TRIGGER fail_once`); err != nil {
			t.Fatal(err)
		}

		st, err = storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := importLegacyDirStorage(dir, st); err != nil {
			t.Fatalf("retry import after rollback: %v", err)
		}
		if got := st.Keys(""); !reflect.DeepEqual(got, []string{"aum/1", "op/fail"}) {
			t.Fatalf("Keys after retry = %q", got)
		}
	})
}

func TestImportLegacyDirStorageDoesNotReimportAfterDBDelete(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	legacyName := hex.EncodeToString([]byte("aum/1"))
	if err := os.WriteFile(filepath.Join(dir, legacyName), []byte("old-cred"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := importLegacyDirStorage(dir, st); err != nil {
		_ = st.Close()
		t.Fatalf("first import: %v", err)
	}
	if v, ok := st.Get("aum/1"); !ok || string(v) != "old-cred" {
		_ = st.Close()
		t.Fatalf("after first import aum/1 = %q, %v; want old-cred, true", v, ok)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate state.db (and WAL side files) being deleted after credentials were revoked.
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}

	recreated, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = recreated.Close() }()
	if err := importLegacyDirStorage(dir, recreated); err != nil {
		t.Fatalf("import after db delete: %v", err)
	}
	empty, err := recreated.IsEmpty()
	if err != nil || !empty {
		t.Fatalf("recreated store after db delete: empty=%v err=%v keys=%q; legacy files must not be re-imported", empty, err, recreated.Keys(""))
	}
	if got, err := os.ReadFile(filepath.Join(dir, legacyName)); err != nil || string(got) != "old-cred" { //nolint:gosec // test temp dir
		t.Fatalf("legacy backup file %s = %q, %v; want old-cred, nil", legacyName, got, err)
	}
}

func TestImportLegacyDirStorageNoMarkerWhenNothingImported(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	markerPath := filepath.Join(dir, legacyImportedMarker)

	// Non-legacy files must not trigger writing the import marker.
	for name, val := range map[string]string{
		".tmp-123":  "x",
		"notes.txt": "ignored",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	if err := importLegacyDirStorage(dir, st); err != nil {
		t.Fatalf("import with no legacy files: %v", err)
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("import marker state after empty import = %v; want not exist", err)
	}
	if empty, err := st.IsEmpty(); err != nil || !empty {
		t.Fatalf("store after empty import: empty=%v err=%v; want true, nil", empty, err)
	}

	// Restoring legacy files later into the still-empty DB must import them
	// and only then write the marker.
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString([]byte("aum/1"))), []byte("restored"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := importLegacyDirStorage(dir, st); err != nil {
		t.Fatalf("import after restoring legacy file: %v", err)
	}
	if v, ok := st.Get("aum/1"); !ok || string(v) != "restored" {
		t.Fatalf("aum/1 after restored import = %q, %v; want restored, true", v, ok)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("import marker missing after importing restored legacy file: %v", err)
	}
}
