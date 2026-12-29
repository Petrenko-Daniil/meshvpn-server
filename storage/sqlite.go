// Package storage implements env.Storage on a single SQLite database in WAL
// mode (ADR-0010). The driver is modernc.org/sqlite, which is pure Go, so
// builds do not need cgo.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"meshvpn.local/server/internal/privfile"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"meshvpn.local/core/env"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// SQLite is a durable env.Storage backed by one database file.
//
// Every write is a single SQLite transaction. With synchronous=FULL in WAL
// mode a committed transaction survives a crash, so Put and Delete are
// durable as soon as they return. Read and write failures (Get, Keys, Put,
// Delete) are sticky and reported by Err and Sync.
type SQLite struct {
	db *sql.DB

	mu       sync.Mutex
	writeErr error // first Get/Keys/Put/Delete failure; reported by Err and Sync (sticky)
}

var _ env.Storage = (*SQLite)(nil)

// Open opens or creates the database at path. The file is kept at mode 0600
// and its parent directory is created with mode 0700 if missing.
func Open(path string) (*SQLite, error) {
	if strings.Contains(path, "?") || strings.HasPrefix(path, "file:") {
		return nil, errors.New("storage: ambiguous sqlite database path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Create the file with the right mode before SQLite touches it; the
	// -wal and -shm side files inherit the database file's mode.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: caller-configured database path
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}

	// Pass the native filesystem path (not a file: URI) so Windows drive
	// letters, backslashes, spaces, '#', and '%' are not misinterpreted by
	// SQLite's URI parser; modernc.org/sqlite strips ?_pragma=... before open.
	dsn := path +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(FULL)" +
		"&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: SQLite has a single writer, and it keeps every
	// statement, including each Apply transaction, serialized.
	db.SetMaxOpenConns(1)

	if err := checkIntegrity(db, path); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := ensureKVTable(db, path); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: open %s: %w", path, err)
	}
	return &SQLite{db: db}, nil
}

func checkIntegrity(db *sql.DB, path string) error {
	rows, err := db.Query(`PRAGMA integrity_check(5)`)
	if err != nil {
		return fmt.Errorf("storage: %s is corrupt or unreadable (%w); refusing to overwrite — preserve the file and restore from a verified backup", path, err)
	}
	defer func() { _ = rows.Close() }()

	var problems []string
	for rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return fmt.Errorf("storage: %s integrity check scan failed (%w); refusing to overwrite — preserve the file and restore from a verified backup", path, err)
		}
		if msg != "ok" {
			problems = append(problems, msg)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("storage: %s is corrupt or unreadable (%w); refusing to overwrite — preserve the file and restore from a verified backup", path, err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("storage: %s failed SQLite integrity check (%s); refusing to overwrite — preserve the file and restore from a verified backup", path, strings.Join(problems, "; "))
	}
	return nil
}

func ensureKVTable(db *sql.DB, path string) error {
	rows, err := db.Query(`PRAGMA table_info(kv)`)
	if err != nil {
		return fmt.Errorf("storage: inspect schema of %s (%w); refusing to overwrite — preserve the file and restore from a verified backup", path, err)
	}
	defer func() { _ = rows.Close() }()

	type col struct {
		name string
		typ  string
		pk   int
	}
	var cols []col
	for rows.Next() {
		var (
			cid     int
			c       col
			notNull int
			dflt    sql.NullString
		)
		if err := rows.Scan(&cid, &c.name, &c.typ, &notNull, &dflt, &c.pk); err != nil {
			return fmt.Errorf("storage: inspect schema of %s (%w); refusing to overwrite — preserve the file and restore from a verified backup", path, err)
		}
		cols = append(cols, c)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("storage: inspect schema of %s (%w); refusing to overwrite — preserve the file and restore from a verified backup", path, err)
	}
	if len(cols) == 0 {
		if _, err := db.Exec(`CREATE TABLE kv (k TEXT PRIMARY KEY, v BLOB NOT NULL)`); err != nil {
			return fmt.Errorf("storage: initialize %s (%w); refusing to overwrite — preserve the file and restore from a verified backup", path, err)
		}
		return nil
	}
	if len(cols) != 2 ||
		cols[0].name != "k" || !strings.EqualFold(cols[0].typ, "TEXT") || cols[0].pk != 1 ||
		cols[1].name != "v" || !strings.EqualFold(cols[1].typ, "BLOB") || cols[1].pk != 0 {
		return fmt.Errorf("storage: %s has incompatible kv table schema (found %d columns); refusing to modify — verify the database version or restore from a verified backup", path, len(cols))
	}
	return nil
}

// Close releases the database. The store must not be used afterwards.
func (s *SQLite) Close() error {
	return s.db.Close()
}

// IsEmpty reports whether the store holds no keys.
func (s *SQLite) IsEmpty() (bool, error) {
	var exists bool
	if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM kv)`).Scan(&exists); err != nil {
		return false, err
	}
	return !exists, nil
}

// Get returns a copy of the value stored under key. Non-ErrNoRows read errors
// are recorded as sticky errors (reported by Err and Sync) and block future
// Apply calls so callers never treat an I/O failure as a missing key.
func (s *SQLite) Get(key string) ([]byte, bool) {
	var v []byte
	err := s.db.QueryRow(`SELECT v FROM kv WHERE k = ?`, key).Scan(&v)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.recordErr(err)
		}
		return nil, false
	}
	if v == nil {
		v = []byte{}
	}
	return v, true
}

// Put stores a copy of val under key. A failure is reported by Sync.
func (s *SQLite) Put(key string, val []byte) {
	_, err := s.db.Exec(upsertSQL, key, blob(val))
	s.recordErr(err)
}

// Delete removes key. A failure is reported by Sync.
func (s *SQLite) Delete(key string) {
	_, err := s.db.Exec(`DELETE FROM kv WHERE k = ?`, key)
	s.recordErr(err)
}

// Keys returns all keys with the given prefix in ascending byte order. Read
// errors are recorded as sticky errors (reported by Err and Sync) and block
// future Apply calls so callers never treat an I/O failure as an empty store.
func (s *SQLite) Keys(prefix string) []string {
	var (
		rows *sql.Rows
		err  error
	)
	if upper, bounded := prefixUpperBound(prefix); bounded {
		rows, err = s.db.Query(`SELECT k FROM kv WHERE k >= ? AND k < ? ORDER BY k`, prefix, upper)
	} else {
		rows, err = s.db.Query(`SELECT k FROM kv WHERE k >= ? ORDER BY k`, prefix)
	}
	if err != nil {
		s.recordErr(err)
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			s.recordErr(err)
			return nil
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		s.recordErr(err)
		return nil
	}
	return out
}

// Apply performs all operations of b in one transaction. Either every
// operation is applied or none is. Once a sticky read/write error has been
// recorded, Apply refuses to write so state is never overwritten after an I/O
// failure.
func (s *SQLite) Apply(b *env.Batch) (err error) {
	defer func() {
		// Constraint failures roll back the batch but leave the connection
		// usable. Do not retry after an I/O failure or a lost connection.
		var coded interface{ Code() int }
		const sqliteConstraint = 19
		if errors.As(err, &coded) && coded.Code()&0xff == sqliteConstraint {
			return
		}
		s.recordErr(err)
	}()
	if b == nil || b.Len() == 0 {
		return nil
	}
	if err := s.Err(); err != nil {
		return err
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	// BEGIN IMMEDIATE takes the write lock up front, so the batch never
	// fails halfway because another writer got in first.
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	for _, op := range b.Ops {
		var execErr error
		if op.Delete {
			_, execErr = conn.ExecContext(ctx, `DELETE FROM kv WHERE k = ?`, op.Key)
		} else {
			_, execErr = conn.ExecContext(ctx, upsertSQL, op.Key, blob(op.Val))
		}
		if execErr != nil {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
			return execErr
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	return nil
}

// Err reports the first read, write or batch I/O failure since the store was
// opened. The error is sticky.
func (s *SQLite) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeErr
}

// Sync reports the first read, write or batch I/O failure since the store was
// opened. Committed writes are already durable (synchronous=FULL), so Sync
// itself does not flush anything. The error is sticky: once a read or write
// failed, the caller must not keep treating the store as healthy.
func (s *SQLite) Sync() error {
	return s.Err()
}

func (s *SQLite) recordErr(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr == nil {
		s.writeErr = err
	}
}

// blob turns a nil slice into an empty BLOB: a NULL would violate the NOT NULL
// constraint on v, and env.Storage allows storing an empty value.
func blob(v []byte) []byte {
	if v == nil {
		return []byte{}
	}
	return v
}

const upsertSQL = `INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`

// prefixUpperBound returns the smallest string greater than every string
// with the given prefix. ok is false when no such bound exists (the prefix
// is empty or consists only of 0xff bytes).
func prefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for len(b) > 0 {
		if b[len(b)-1] < 0xff {
			b[len(b)-1]++
			return string(b), true
		}
		b = b[:len(b)-1]
	}
	return "", false
}

// Snapshot writes a consistent copy of the database to path, which must not
// exist yet. It uses VACUUM INTO, which reads through the single connection
// and so sees a transaction-consistent state even while the daemon runs.
func (s *SQLite) Snapshot(path string) error {
	if err := s.Err(); err != nil {
		return err
	}
	f, err := privfile.CreateExclusive(path)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	if _, err := s.db.Exec(`VACUUM INTO ?`, path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("storage: snapshot to %s: %w", path, err)
	}
	return nil
}

// SnapshotFile opens an existing SQLite database read-only, including
// committed WAL frames. Never create a missing source or change its mode.
func SnapshotFile(src, dst string) error {
	abs, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if err := checkIntegrity(db, src); err != nil {
		return err
	}
	return (&SQLite{db: db}).Snapshot(dst)
}
