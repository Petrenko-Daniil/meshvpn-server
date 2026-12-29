package authfetch

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/extsub"
)

func TestFileStorePersistenceAndPermissions(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "extsub-store")
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 123456789, time.UTC)
	clk := &clock{t: t0}

	st, err := OpenFileStore(dir, clk)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat store dir: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("store dir mode = %04o, want 0700", info.Mode().Perm())
	}

	if _, err := OpenFileStore("", clk); err == nil {
		t.Fatal("OpenFileStore('') succeeded, want error")
	}

	key := extsub.SnapKey(resID)
	if _, _, ok := st.Get(key); ok {
		t.Fatal("Get on empty store returned ok=true")
	}
	if _, _, ok := st.Get(""); ok {
		t.Fatal("Get('') returned ok=true")
	}
	if err := st.Put("", []byte("x")); err == nil {
		t.Fatal("Put('') succeeded, want error")
	}

	want := []byte("sealed-snapshot-envelope-v1")
	if err := st.Put(key, want); err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Verify 0600 permissions and no leftover temp files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("dir entries = %d, want 1", len(entries))
	}
	fi, err := entries[0].Info()
	if err != nil {
		t.Fatalf("entry info: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("record mode = %04o, want 0600", fi.Mode().Perm())
	}

	got, ver, ok := st.Get(key)
	if !ok || !bytes.Equal(got, want) || !ver.Equal(t0) {
		t.Fatalf("Get = (%q, %v, %v), want (%q, %v, true)", got, ver, ok, want, t0)
	}
	// Mutating caller's slice must not affect stored data.
	got[0] ^= 0xff

	// Reopen from disk and verify value + exact version timestamp survive restart.
	st2, err := OpenFileStore(dir, clk)
	if err != nil {
		t.Fatalf("reopen FileStore: %v", err)
	}
	got2, ver2, ok2 := st2.Get(key)
	if !ok2 || !bytes.Equal(got2, want) || !ver2.Equal(t0) {
		t.Fatalf("reopened Get = (%q, %v, %v), want (%q, %v, true)", got2, ver2, ok2, want, t0)
	}

	// Overwrite atomically at a later timestamp.
	t1 := t0.Add(15 * time.Minute)
	clk.set(t1)
	want2 := []byte("sealed-snapshot-envelope-v2-longer")
	if err := st2.Put(key, want2); err != nil {
		t.Fatalf("overwrite Put: %v", err)
	}
	got3, ver3, ok3 := st2.Get(key)
	if !ok3 || !bytes.Equal(got3, want2) || !ver3.Equal(t1) {
		t.Fatalf("after overwrite Get = (%q, %v, %v), want (%q, %v, true)", got3, ver3, ok3, want2, t1)
	}

	// Corrupt record file is treated as missing rather than panicking.
	if err := os.WriteFile(st2.pathFor("res/corrupt/snap"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := st2.Get("res/corrupt/snap"); ok {
		t.Fatal("corrupt record returned ok=true")
	}

	// Concurrent readers and writers must be race-free.
	var wg sync.WaitGroup
	for i := range byte(8) {
		wg.Add(1)
		go func(id byte) {
			defer wg.Done()
			k := extsub.SnapKey(bytes.Repeat([]byte{id + 1}, 16))
			payload := bytes.Repeat([]byte{id}, 64)
			for range 10 {
				if err := st2.Put(k, payload); err != nil {
					t.Errorf("concurrent Put: %v", err)
				}
				v, _, ok := st2.Get(k)
				if !ok || !bytes.Equal(v, payload) {
					t.Errorf("concurrent Get(%d) = (%d bytes, %v)", id, len(v), ok)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestMemStore(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	clk := &clock{t: t0}
	st := NewMemStore(clk)

	key := extsub.SnapKey(resID)
	if _, _, ok := st.Get(key); ok {
		t.Fatal("Get on empty MemStore returned ok=true")
	}
	if err := st.Put("", []byte("x")); err == nil {
		t.Fatal("Put('') succeeded, want error")
	}
	in := []byte("mem-payload")
	if err := st.Put(key, in); err != nil {
		t.Fatalf("Put: %v", err)
	}
	in[0] ^= 0xff // mutating input must not affect store

	got, ver, ok := st.Get(key)
	if !ok || string(got) != "mem-payload" || !ver.Equal(t0) {
		t.Fatalf("Get = (%q, %v, %v), want (%q, %v, true)", got, ver, ok, "mem-payload", t0)
	}
	got[0] ^= 0xff // mutating output must not affect store
	got2, _, ok2 := st.Get(key)
	if !ok2 || string(got2) != "mem-payload" {
		t.Fatalf("second Get = (%q, %v), want mem-payload", got2, ok2)
	}
}

func TestFileStoreRejectsOversizeAndPublicRecord(t *testing.T) {
	s, err := OpenFileStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put("key", []byte("ok")); err != nil {
		t.Fatal(err)
	}
	path := s.pathFor("key")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil { //nolint:gosec // the test needs a too-open file
			t.Fatal(err)
		} //nolint:gosec // deliberately unsafe test record
		if _, _, ok := s.Get("key"); ok {
			t.Fatal("read public record")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Truncate(path, maxRecordSize+fileHeaderSize+1); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Get("key"); ok {
		t.Fatal("read oversized record")
	}
}
