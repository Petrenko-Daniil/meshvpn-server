package storage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"meshvpn.local/core/env"
	"meshvpn.local/core/sync"
)

func openTemp(t *testing.T) (*SQLite, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authority", "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func TestPutGetDelete(t *testing.T) {
	s, _ := openTemp(t)
	if _, ok := s.Get("missing"); ok {
		t.Fatal("Get on missing key reported ok")
	}
	s.Put("k", []byte("v1"))
	s.Put("k", []byte("v2"))
	if v, ok := s.Get("k"); !ok || string(v) != "v2" {
		t.Fatalf("Get after overwrite = %q, %v; want v2, true", v, ok)
	}
	s.Put("empty", nil)
	if v, ok := s.Get("empty"); !ok || len(v) != 0 {
		t.Fatalf("Get empty value = %v, %v; want empty, true", v, ok)
	}
	s.Delete("k")
	if _, ok := s.Get("k"); ok {
		t.Fatal("key still present after Delete")
	}
	if err := s.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
}

func TestKeysPrefixAscending(t *testing.T) {
	s, _ := openTemp(t)
	for _, k := range []string{"b/2", "a/1", "a/10", "a/2", "ab", "a\xff", "a\xff\xff", "c"} {
		s.Put(k, []byte(k))
	}
	cases := map[string][]string{
		"a/":    {"a/1", "a/10", "a/2"},
		"a":     {"a/1", "a/10", "a/2", "ab", "a\xff", "a\xff\xff"},
		"":      {"a/1", "a/10", "a/2", "ab", "a\xff", "a\xff\xff", "b/2", "c"},
		"a\xff": {"a\xff", "a\xff\xff"},
		"zz":    nil,
	}
	for prefix, want := range cases {
		got := s.Keys(prefix)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Keys(%q) = %q, want %q", prefix, got, want)
		}
	}
}

func TestApplyIsAtomic(t *testing.T) {
	s, _ := openTemp(t)
	s.Put("keep", []byte("old"))

	// Make one specific write fail inside the transaction.
	if _, err := s.db.Exec(`CREATE TRIGGER fail_boom BEFORE INSERT ON kv WHEN NEW.k = 'boom'
		BEGIN SELECT RAISE(ABORT, 'injected failure'); END;`); err != nil {
		t.Fatal(err)
	}

	var b env.Batch
	b.Put("a", []byte("1"))
	b.Put("keep", []byte("new"))
	b.Put("boom", []byte("x"))
	b.Put("c", []byte("3"))
	if err := s.Apply(&b); err == nil {
		t.Fatal("Apply with failing op returned nil error")
	}
	if _, ok := s.Get("a"); ok {
		t.Error("partial batch: key a was applied before the failure")
	}
	if _, ok := s.Get("c"); ok {
		t.Error("partial batch: key c was applied after the failure")
	}
	if v, _ := s.Get("keep"); string(v) != "old" {
		t.Errorf("partial batch: keep = %q, want old", v)
	}

	// The connection must be usable again after the rollback.
	var ok env.Batch
	ok.Put("d", []byte("4"))
	ok.Delete("keep")
	if err := s.Apply(&ok); err != nil {
		t.Fatalf("Apply after rollback: %v", err)
	}
	if _, found := s.Get("d"); !found {
		t.Error("batch after rollback not applied")
	}
	if _, found := s.Get("keep"); found {
		t.Error("delete in batch after rollback not applied")
	}
}

func TestApplyEmptyIsNoop(t *testing.T) {
	s, _ := openTemp(t)
	if err := s.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(&env.Batch{}); err != nil {
		t.Fatal(err)
	}
}

func TestReopenKeepsDataAndModes(t *testing.T) {
	s, path := openTemp(t)
	var b env.Batch
	b.Put("aum/1", []byte("one"))
	b.Put("aum/2", []byte("two"))
	if err := s.Apply(&b); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = r.Close() }()
	if got := r.Keys("aum/"); !reflect.DeepEqual(got, []string{"aum/1", "aum/2"}) {
		t.Fatalf("Keys after reopen = %q", got)
	}
	if v, _ := r.Get("aum/2"); string(v) != "two" {
		t.Fatalf("value after reopen = %q", v)
	}
	var mode string
	if err := r.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v; want wal", mode, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("database mode = %o, want 600", perm)
		}
	}
}

func TestEmptyStoreIsEmpty(t *testing.T) {
	s, _ := openTemp(t)
	empty, err := s.IsEmpty()
	if err != nil || !empty {
		t.Fatalf("IsEmpty on new store = %v, %v; want true", empty, err)
	}
	s.Put("x", []byte("y"))
	if empty, _ = s.IsEmpty(); empty {
		t.Fatal("IsEmpty after Put = true")
	}
}

func TestOpenStorageStoreIntegration(t *testing.T) {
	s, path := openTemp(t)
	if _, err := sync.OpenStorageStore(s); err != nil {
		t.Fatalf("OpenStorageStore on empty store: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := sync.OpenStorageStore(r); err != nil {
		t.Fatalf("OpenStorageStore after reopen: %v", err)
	}
}

func TestOpenRejectsGarbageFileWithoutReplacing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	orig := []byte("not a sqlite database file\x00\x01\x02\x03")
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded on garbage file")
	}
	msg := err.Error()
	if !strings.Contains(msg, path) {
		t.Errorf("error %q does not include database path %q", msg, path)
	}
	if !strings.Contains(strings.ToLower(msg), "restore") && !strings.Contains(strings.ToLower(msg), "backup") {
		t.Errorf("error %q is not actionable (expected backup/restore guidance)", msg)
	}
	got, err := os.ReadFile(path) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("corrupt file was modified: len %d -> %d", len(orig), len(got))
	}
}

func TestOpenRejectsTruncatedDBWithoutReplacing(t *testing.T) {
	s, path := openTemp(t)
	s.Put("aum/1", bytes.Repeat([]byte("A"), 4096))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	full, err := os.ReadFile(path) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	if len(full) <= 512 {
		t.Fatalf("expected db > 512 bytes, got %d", len(full))
	}
	truncated := full[:512]
	if err := os.WriteFile(path, truncated, 0o600); err != nil { //nolint:gosec // test temp file
		t.Fatal(err)
	}

	r, err := Open(path)
	if err == nil {
		_ = r.Close()
		t.Fatal("Open succeeded on truncated database")
	}
	msg := err.Error()
	if !strings.Contains(msg, path) {
		t.Errorf("error %q does not include database path %q", msg, path)
	}
	got, err := os.ReadFile(path) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, truncated) {
		t.Fatalf("truncated file was modified: len %d -> %d", len(truncated), len(got))
	}
}

func TestOpenRejectsCorruptDataPage(t *testing.T) {
	s, path := openTemp(t)
	for i := range 200 {
		s.Put(fmt.Sprintf("aum/%04d", i), bytes.Repeat([]byte{byte(i)}, 1024))
	}
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	var pageSize int
	pageSize = int(raw[16])<<8 | int(raw[17])
	if pageSize == 1 {
		pageSize = 65536
	}
	if len(raw) < pageSize*4 {
		t.Fatalf("expected at least 4 pages, got %d bytes (pageSize=%d)", len(raw), pageSize)
	}
	// Corrupt bytes well inside a later data page while leaving the header
	// and sqlite_master (page 1) intact.
	corrupted := bytes.Clone(raw)
	for i := pageSize * 3; i < pageSize*4; i++ {
		corrupted[i] ^= 0xFF
	}
	if err := os.WriteFile(path, corrupted, 0o600); err != nil { //nolint:gosec // test temp file
		t.Fatal(err)
	}

	r, err := Open(path)
	if err == nil {
		keys := r.Keys("aum/")
		_ = r.Close()
		t.Fatalf("Open succeeded on database with corrupt data page (Keys returned %d entries)", len(keys))
	}
	msg := err.Error()
	if !strings.Contains(msg, path) {
		t.Errorf("error %q does not include database path %q", msg, path)
	}
	if !strings.Contains(strings.ToLower(msg), "corrupt") && !strings.Contains(strings.ToLower(msg), "integrity") {
		t.Errorf("error %q does not explain corruption", msg)
	}
	got, err := os.ReadFile(path) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, corrupted) {
		t.Fatalf("corrupt database file was modified on failed Open")
	}
}

func TestOpenRejectsIncompatibleKVSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wrong-schema.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE kv; CREATE TABLE kv (id INTEGER PRIMARY KEY, payload TEXT); INSERT INTO kv VALUES (1, 'keep-me');`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := Open(path)
	if err == nil {
		_ = r.Close()
		t.Fatal("Open succeeded on incompatible kv schema")
	}
	msg := err.Error()
	if !strings.Contains(msg, path) {
		t.Errorf("error %q does not include database path %q", msg, path)
	}
	if !strings.Contains(strings.ToLower(msg), "schema") {
		t.Errorf("error %q does not mention schema mismatch", msg)
	}
}

func TestGetReadErrorIsStickyAndBlocksApply(t *testing.T) {
	s, _ := openTemp(t)
	s.Put("k", []byte("v"))
	if _, ok := s.Get("missing"); ok {
		t.Fatal("Get on missing key reported ok")
	}
	if err := s.Sync(); err != nil {
		t.Fatalf("Sync after normal miss: %v", err)
	}

	// Hide kv so the next SELECT fails with a real SQL error, not sql.ErrNoRows.
	if _, err := s.db.Exec(`ALTER TABLE kv RENAME TO kv_hidden`); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("k"); ok {
		t.Fatal("Get succeeded with missing kv table")
	}
	if err := s.Sync(); err == nil {
		t.Fatal("Sync returned nil after Get read error")
	}

	// Restore kv: the error must remain sticky and block subsequent writes so
	// callers never overwrite state or re-initialize a chain after a read error.
	if _, err := s.db.Exec(`ALTER TABLE kv_hidden RENAME TO kv`); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err == nil {
		t.Fatal("read error did not remain sticky in Sync")
	}
	var b env.Batch
	b.Put("regen", []byte("new-chain"))
	if err := s.Apply(&b); err == nil {
		t.Fatal("Apply succeeded after sticky Get read error")
	}
	if _, found := s.Get("regen"); found {
		t.Fatal("Apply wrote key despite sticky Get read error")
	}
}

func TestKeysReadErrorIsStickyAndBlocksApply(t *testing.T) {
	s, _ := openTemp(t)
	s.Put("aum/1", []byte("one"))
	if got := s.Keys("missing/"); got != nil {
		t.Fatalf("Keys on empty prefix = %q, want nil", got)
	}
	if err := s.Sync(); err != nil {
		t.Fatalf("Sync after empty Keys: %v", err)
	}

	if _, err := s.db.Exec(`ALTER TABLE kv RENAME TO kv_hidden`); err != nil {
		t.Fatal(err)
	}
	if got := s.Keys("aum/"); got != nil {
		t.Fatalf("Keys succeeded with missing kv table: %q", got)
	}
	if err := s.Sync(); err == nil {
		t.Fatal("Sync returned nil after Keys read error")
	}

	if _, err := s.db.Exec(`ALTER TABLE kv_hidden RENAME TO kv`); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(); err == nil {
		t.Fatal("read error did not remain sticky in Sync")
	}
	var b env.Batch
	b.Put("regen", []byte("new-chain"))
	if err := s.Apply(&b); err == nil {
		t.Fatal("Apply succeeded after sticky Keys read error")
	}
	if _, found := s.Get("regen"); found {
		t.Fatal("Apply wrote key despite sticky Keys read error")
	}
}

func TestKeysClosedDBErrorIsSticky(t *testing.T) {
	s, _ := openTemp(t)
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if got := s.Keys(""); got != nil {
		t.Fatalf("Keys on closed db = %q, want nil", got)
	}
	if err := s.Err(); err == nil {
		t.Fatal("Err returned nil after Keys on closed db")
	}
	if err := s.Sync(); err == nil {
		t.Fatal("Sync returned nil after Keys on closed db")
	}
}

func TestApplyClosedDatabaseSticky(t *testing.T) {
	s, _ := openTemp(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var b env.Batch
	b.Put("test", nil)
	if err := s.Apply(&b); err == nil || !errors.Is(s.Sync(), err) || !errors.Is(s.Err(), err) {
		t.Fatalf("Apply failure not recorded: %v", err)
	}
}

func TestSnapshotModeAndAmbiguousPath(t *testing.T) {
	s, path := openTemp(t)
	s.Put("test", []byte("ok"))
	dst := path + ".copy"
	if err := s.Snapshot(dst); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dst); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot: %v %v", info, err)
	}
	if err := s.Snapshot(dst); err == nil {
		t.Fatal("overwrote existing snapshot")
	}
	if bad, err := Open(path + "?other"); err == nil {
		_ = bad.Close()
		t.Fatal("accepted ambiguous DSN")
	}
	if err := SnapshotFile(path+".absent", dst+"2"); err == nil {
		t.Fatal("missing source created")
	}
	if err := SnapshotFile(path, dst+"3"); err != nil {
		t.Fatal(err)
	}
}
