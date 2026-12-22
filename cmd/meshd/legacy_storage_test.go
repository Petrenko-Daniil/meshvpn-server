package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"meshvpn.local/core/env"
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
