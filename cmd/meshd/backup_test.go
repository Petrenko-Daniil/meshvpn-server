package main

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/env"
	"meshvpn.local/server/keys"
	"meshvpn.local/server/storage"
)

// backupFixture builds a data dir with a seeded authority state and a key dir
// with an authority key set, and returns a config file that points at both.
func backupFixture(t *testing.T, base string) (cfgPath, keyDir, dbPath string) {
	t.Helper()
	dataDir := filepath.Join(base, "data")
	keyDir = filepath.Join(base, "keys")
	if _, err := keys.InitKeys(keyDir, keys.InitOptions{WithAuthority: true, Rand: rand.Reader}); err != nil {
		t.Fatalf("InitKeys: %v", err)
	}
	dbPath = filepath.Join(dataDir, "authority", "state.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	b := &env.Batch{}
	b.Put("authority/test-key", []byte("state-value-1"))
	b.Put("authority/other", []byte("state-value-2"))
	if err := st.Apply(b); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	cfgPath = filepath.Join(base, "meshd.json")
	cfg := `{"roles":["authority"],"network_id":"` + testNetworkID + `","authority":{"listen_addr":"127.0.0.1:9443"},"key_dir":"` + filepath.ToSlash(keyDir) + `","data_dir":"` + filepath.ToSlash(dataDir) + `"}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, keyDir, dbPath
}

func TestBackupRestoreRoundTrip(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	cfgPath, keyDir, dbPath := backupFixture(t, base)
	archive := filepath.Join(base, "backup.tar")

	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code != 0 {
		t.Fatalf("backup = (%d, %q)", code, errBuf.String())
	}
	assertPrivateFile(t, archive)
	// Secrets must never be printed.
	signKey, err := os.ReadFile(filepath.Join(keyDir, "sign.key")) //nolint:gosec // G304: test fixture path
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String()+errBuf.String(), strings.TrimSpace(string(signKey))) {
		t.Fatal("backup output contains key material")
	}

	// Restore into a fresh base with the same layout.
	base2 := t.TempDir()
	cfg2, keyDir2, dbPath2 := restoreTarget(t, base2)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"restore", "--config", cfg2, archive}, &out, &errBuf); code != 0 {
		t.Fatalf("restore = (%d, %q)", code, errBuf.String())
	}
	for _, name := range []string{"sign.key", "box.key", "issuer.key", "public.json"} {
		want, err := os.ReadFile(filepath.Join(keyDir, name)) //nolint:gosec // G304: test fixture path
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(keyDir2, name)) //nolint:gosec // G304: test fixture path
		if err != nil {
			t.Fatalf("restored %s: %v", name, err)
		}
		if !bytes.Equal(want, got) {
			t.Fatalf("%s differs after round trip", name)
		}
	}
	for _, name := range []string{"sign.key", "box.key", "issuer.key"} {
		assertPrivateFile(t, filepath.Join(keyDir2, name))
	}
	st, err := storage.Open(dbPath2)
	if err != nil {
		t.Fatalf("open restored state: %v", err)
	}
	defer func() { _ = st.Close() }()
	if v, ok := st.Get("authority/test-key"); !ok || string(v) != "state-value-1" {
		t.Fatalf("restored value = %q, %v", v, ok)
	}
	_ = dbPath
}

func TestBackupRefusesOverwriteAndRestoreRefusesNonEmpty(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	cfgPath, _, _ := backupFixture(t, base)
	archive := filepath.Join(base, "backup.tar")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code != 0 {
		t.Fatalf("backup = (%d, %q)", code, errBuf.String())
	}
	// Second backup to the same file must not overwrite it.
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code == 0 {
		t.Fatal("backup overwrote an existing archive")
	}
	// Restoring over the source (non-empty state, existing keys) must refuse.
	if code := dispatch([]string{"restore", "--config", cfgPath, archive}, &out, &errBuf); code == 0 {
		t.Fatal("restore overwrote a non-empty state")
	}
}

// restoreTarget returns a config for an empty layout under base.
func restoreTarget(t *testing.T, base string) (cfgPath, keyDir, dbPath string) {
	t.Helper()
	dataDir := filepath.Join(base, "data")
	keyDir = filepath.Join(base, "keys")
	dbPath = filepath.Join(dataDir, "authority", "state.db")
	cfgPath = filepath.Join(base, "meshd.json")
	cfg := `{"roles":["authority"],"network_id":"` + testNetworkID + `","authority":{"listen_addr":"127.0.0.1:9443"},"key_dir":"` + filepath.ToSlash(keyDir) + `","data_dir":"` + filepath.ToSlash(dataDir) + `"}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, keyDir, dbPath
}

const testNetworkID = "0000000000000000000000000000000000000000000000000000000000000000"

func TestBackupSequenceRoundTrip(t *testing.T) {
	base := t.TempDir()
	cfg, _, dbPath := backupFixture(t, base)
	source := filepath.Join(filepath.Dir(dbPath), backupSeqEntry)
	db, err := sql.Open("sqlite", source)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`PRAGMA journal_mode=WAL;
		CREATE TABLE seq_meta(k TEXT, v TEXT);
		INSERT INTO seq_meta VALUES('network_id','network');
		CREATE TABLE audience_seq(first_seq INTEGER,first_issued_at INTEGER,last_seq INTEGER);
		INSERT INTO audience_seq VALUES(4,100,17)`)
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(base, "backup.tar")
	var out bytes.Buffer
	if err := cmdBackup([]string{"--config", cfg, archive}, &out, &out); err != nil {
		t.Fatal(err)
	}
	cfg2, _, dst := restoreTarget(t, t.TempDir())
	if err := cmdRestore([]string{"--config", cfg2, archive}, &out, &out); err != nil {
		t.Fatal(err)
	}
	restored, err := sql.Open("sqlite", filepath.Join(filepath.Dir(dst), backupSeqEntry))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restored.Close() }()
	var first, last int
	if err := restored.QueryRow("SELECT first_seq,last_seq FROM audience_seq").Scan(&first, &last); err != nil || last != 17 || first != 0 {
		t.Fatalf("restored floors %d %d %v", first, last, err)
	}
}

func TestRestoreReplaceableSequenceDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), backupSeqEntry)
	if err := checkReplaceableSequenceDB(path); err != nil {
		t.Fatalf("missing: %v", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE audience_seq(last_seq INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := checkReplaceableSequenceDB(path); err != nil {
		t.Fatalf("empty: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO audience_seq VALUES(1)`); err != nil {
		t.Fatal(err)
	}
	if checkReplaceableSequenceDB(path) == nil {
		t.Fatal("overwrote sequence floors")
	}
}

func TestBackupLimitsAndSidecars(t *testing.T) {
	var l archiveLimits
	if l.add(backupSecretsEntry, maxBackupFileBytes+1) == nil || l.add(backupStateEntry, maxBackupDBBytes+1) == nil {
		t.Fatal("oversized entry allowed")
	}
	l.bytes = maxBackupBytes
	if l.add("keys/key", 1) == nil {
		t.Fatal("aggregate overflow")
	}
	l = archiveLimits{count: maxBackupEntries}
	if l.add("keys/key", 0) == nil {
		t.Fatal("entry overflow")
	}
	dst := filepath.Join(t.TempDir(), backupStateEntry)
	if err := os.WriteFile(dst+"-wal", []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if checkNoSidecars(dst) == nil {
		t.Fatal("ignored WAL")
	}
}
