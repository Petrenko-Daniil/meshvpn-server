package authority

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/oplog"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

const seqDBFileName = "first_seq.db"

type seqRowUpdate struct {
	firstSeq      uint64
	firstIssuedAt int64
	hasFirst      bool
	lastSeq       uint64
	hasLast       bool
}

type seqBatch struct {
	clearFirst bool
	secDigest  string
	upserts    map[string]seqRowUpdate
	deletes    map[string]struct{}
}

func (b seqBatch) empty() bool {
	return !b.clearFirst && len(b.upserts) == 0 && len(b.deletes) == 0
}

type seqStore struct {
	db          *sql.DB
	path        string
	networkID   string
	cfgDigest   string
	bundleTTLMs string
}

func openSeqStore(
	dataDir string,
	netID chain.Hash,
	cfgDigest, secDigest string,
	bundleTTLMs int64,
	log *slog.Logger,
) (*seqStore, map[string]uint64, map[string]int64, map[string]uint64) {
	firstSeq := make(map[string]uint64)
	firstIssuedAt := make(map[string]int64)
	lastSeq := make(map[string]uint64)

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Warn("authority: mkdir data_dir for seq store failed", "dir", dataDir, "err", err)
		return nil, firstSeq, firstIssuedAt, lastSeq
	}
	dbPath := filepath.Join(dataDir, seqDBFileName)
	if strings.Contains(dbPath, "?") || strings.HasPrefix(dbPath, "file:") {
		log.Warn("authority: ambiguous sqlite path")
		return nil, nil, nil, nil
	}
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: authority-configured DataDir path
	if err != nil {
		log.Warn("authority: open seq db file failed", "path", dbPath, "err", err)
		return nil, firstSeq, firstIssuedAt, lastSeq
	}
	if err := errors.Join(f.Chmod(0o600), f.Close()); err != nil {
		log.Warn("authority: securing sequence database failed", "err", err)
		return nil, nil, nil, nil
	}

	dsn := dbPath +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(FULL)" +
		"&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Warn("authority: open sqlite seq store failed", "path", dbPath, "err", err)
		return nil, firstSeq, firstIssuedAt, lastSeq
	}
	db.SetMaxOpenConns(1)

	if err := initSeqSchema(db); err != nil {
		log.Warn("authority: init seq store schema failed", "path", dbPath, "err", err)
		_ = db.Close()
		return nil, firstSeq, firstIssuedAt, lastSeq
	}

	netIDHex := hex.EncodeToString(netID[:])
	ttlStr := strconv.FormatInt(bundleTTLMs, 10)
	ss := &seqStore{
		db:          db,
		path:        dbPath,
		networkID:   netIDHex,
		cfgDigest:   cfgDigest,
		bundleTTLMs: ttlStr,
	}

	// A committed metadata row is also the migration marker. A crash
	// between COMMIT and unlink must never replay old cache thresholds.
	loaded := false
	defer func() {
		if !loaded {
			_ = db.Close()
		}
	}()
	meta, err := ss.readMeta()
	if err != nil {
		log.Warn("authority: read seq store meta failed", "err", err)
		return nil, nil, nil, nil
	}
	if len(meta) == 0 {
		legacyPath := filepath.Join(dataDir, firstSeqFileName)
		legacy, err := loadFirstSeqFile(legacyPath)
		if err != nil {
			log.Warn("authority: cannot migrate first_seq.json", "err", err)
			return nil, nil, nil, nil
		}
		batch := seqBatch{clearFirst: true, secDigest: secDigest}
		if legacy != nil && legacy.NetworkID == netIDHex {
			matches := legacy.ConfigDigest == cfgDigest && legacy.SecretsDigest == secDigest && legacy.BundleTTLMs == bundleTTLMs
			batch.upserts = make(map[string]seqRowUpdate, len(legacy.FirstSeq))
			for k, v := range legacy.FirstSeq {
				batch.upserts[k] = seqRowUpdate{firstSeq: v, firstIssuedAt: legacy.FirstIssuedAt[k], hasFirst: matches, lastSeq: v, hasLast: true}
			}
		}
		if err := ss.ApplyBatch(batch); err != nil {
			log.Warn("authority: migrate first_seq.json failed", "err", err)
			return nil, nil, nil, nil
		}
		if legacy != nil && legacy.NetworkID == netIDHex {
			if err := os.Remove(legacyPath); err != nil {
				log.Warn("authority: remove migrated legacy metadata failed", "err", err)
			}
		}
		meta, err = ss.readMeta()
		if err != nil {
			return nil, nil, nil, nil
		}
	}

	resetAll := meta["network_id"] != "" && meta["network_id"] != netIDHex
	resetFirst := meta["network_id"] == "" ||
		meta["config_digest"] != cfgDigest ||
		meta["secrets_digest"] != secDigest ||
		meta["bundle_ttl_ms"] != ttlStr

	if resetAll {
		log.Warn("authority: seq store network_id mismatch, resetting", "path", dbPath)
		if err := ss.resetAll(secDigest); err != nil {
			log.Warn("authority: reset seq store failed", "err", err)
			return nil, nil, nil, nil
		}
		loaded = true
		return ss, firstSeq, firstIssuedAt, lastSeq
	}
	if resetFirst {
		if meta["network_id"] != "" {
			log.Info("authority: compile config, secrets, or bundle_ttl changed, resetting persisted first_seq", "path", dbPath)
		}
		if err := ss.ApplyBatch(seqBatch{clearFirst: true, secDigest: secDigest}); err != nil {
			log.Warn("authority: reset first_seq in seq store failed", "err", err)
			return nil, nil, nil, nil
		}
	}

	rows, err := db.Query(`SELECT aud_key, first_seq, first_issued_at, last_seq FROM audience_seq`)
	if err != nil {
		log.Warn("authority: load audience_seq failed", "path", dbPath, "err", err)
		return nil, nil, nil, nil
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			audKey    string
			fSeq      int64
			fIssuedAt int64
			lSeq      int64
		)
		if err := rows.Scan(&audKey, &fSeq, &fIssuedAt, &lSeq); err != nil {
			log.Warn("authority: scan audience_seq row failed", "err", err)
			return nil, nil, nil, nil
		}
		if fSeq < 0 || lSeq < 0 {
			return nil, nil, nil, nil
		}
		if !resetFirst && fSeq > 0 {
			firstSeq[audKey] = uint64(fSeq)
			if fIssuedAt > 0 {
				firstIssuedAt[audKey] = fIssuedAt
			}
		}
		if lSeq > 0 {
			lastSeq[audKey] = uint64(lSeq)
		}
	}
	if err := rows.Err(); err != nil {
		log.Warn("authority: iterate audience_seq failed", "err", err)
		return nil, nil, nil, nil
	}
	loaded = true
	return ss, firstSeq, firstIssuedAt, lastSeq
}

func initSeqSchema(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS seq_meta (
			k TEXT PRIMARY KEY,
			v TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS audience_seq (
			aud_key         TEXT PRIMARY KEY,
			first_seq       INTEGER NOT NULL DEFAULT 0,
			first_issued_at INTEGER NOT NULL DEFAULT 0,
			last_seq        INTEGER NOT NULL DEFAULT 0
		);
	`)
	return err
}

func (s *seqStore) readMeta() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT k, v FROM seq_meta`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]string, 4)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (s *seqStore) writeMetaTx(tx *sql.Tx, secDigest string) error {
	pairs := [][2]string{
		{"network_id", s.networkID},
		{"config_digest", s.cfgDigest},
		{"secrets_digest", secDigest},
		{"bundle_ttl_ms", s.bundleTTLMs},
	}
	for _, kv := range pairs {
		if _, err := tx.Exec(`INSERT INTO seq_meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func (s *seqStore) resetAll(secDigest string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM audience_seq`); err != nil {
		return err
	}
	if err := s.writeMetaTx(tx, secDigest); err != nil {
		return err
	}
	return tx.Commit()
}

// ApplyBatch persists an incremental delta of audience sequence updates and
// deletions in a single SQLite transaction (O(batch size), never O(total users)).
func (s *seqStore) ApplyBatch(batch seqBatch) error {
	if s == nil || s.db == nil {
		return errors.New("authority: nil seq store")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.writeMetaTx(tx, batch.secDigest); err != nil {
		return err
	}
	if batch.clearFirst {
		if _, err := tx.Exec(`UPDATE audience_seq SET first_seq = 0, first_issued_at = 0`); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM audience_seq WHERE last_seq = 0`); err != nil {
			return err
		}
	}
	if len(batch.deletes) > 0 {
		delStmt, err := tx.Prepare(`DELETE FROM audience_seq WHERE aud_key = ?`)
		if err != nil {
			return err
		}
		for k := range batch.deletes {
			if _, err := delStmt.Exec(k); err != nil {
				_ = delStmt.Close()
				return err
			}
		}
		if err := delStmt.Close(); err != nil {
			return err
		}
	}
	if len(batch.upserts) > 0 {
		upsertFirstStmt, err := tx.Prepare(`
			INSERT INTO audience_seq(aud_key, first_seq, first_issued_at, last_seq)
			VALUES(?, ?, ?, ?)
			ON CONFLICT(aud_key) DO UPDATE SET
				first_seq = excluded.first_seq,
				first_issued_at = excluded.first_issued_at,
				last_seq = MAX(audience_seq.last_seq, excluded.last_seq)
		`)
		if err != nil {
			return err
		}
		upsertLastOnlyStmt, err := tx.Prepare(`
			INSERT INTO audience_seq(aud_key, first_seq, first_issued_at, last_seq)
			VALUES(?, 0, 0, ?)
			ON CONFLICT(aud_key) DO UPDATE SET
				last_seq = MAX(audience_seq.last_seq, excluded.last_seq)
		`)
		if err != nil {
			_ = upsertFirstStmt.Close()
			return err
		}
		for k, u := range batch.upserts {
			if u.firstSeq > math.MaxInt64 || u.lastSeq > math.MaxInt64 {
				return errors.New("authority: invalid persisted sequence")
			}
			var execErr error
			if u.hasFirst {
				var lSeq int64
				if u.hasLast {
					lSeq = int64(u.lastSeq) //nolint:gosec // seq fits in int64
				}
				_, execErr = upsertFirstStmt.Exec(k, int64(u.firstSeq), u.firstIssuedAt, lSeq) //nolint:gosec // seq fits in int64
			} else if u.hasLast {
				_, execErr = upsertLastOnlyStmt.Exec(k, int64(u.lastSeq)) //nolint:gosec // seq fits in int64
			}
			if execErr != nil {
				_ = upsertFirstStmt.Close()
				_ = upsertLastOnlyStmt.Close()
				return execErr
			}
		}
		if err := upsertFirstStmt.Close(); err != nil {
			_ = upsertLastOnlyStmt.Close()
			return err
		}
		if err := upsertLastOnlyStmt.Close(); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *seqStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func parseAudKey(audKey string) (kind uint8, id []byte, ok bool) {
	if len(audKey) < 3 || audKey[1] != ':' {
		return 0, nil, false
	}
	switch audKey[0] {
	case '1':
		kind = 1
	case '2':
		kind = 2
	default:
		return 0, nil, false
	}
	dec, err := hex.DecodeString(audKey[2:])
	if err != nil || len(dec) == 0 {
		return 0, nil, false
	}
	return kind, dec, true
}

func isAudiencePermanentlyGone(ost *oplog.State, audKey string) bool {
	if ost == nil {
		return false
	}
	kind, id, ok := parseAudKey(audKey)
	if !ok {
		return false
	}
	var entType uint8
	switch kind {
	case 1:
		entType = oplog.EntityDevice
	case 2:
		entType = oplog.EntityNode
	default:
		return false
	}
	ek := oplog.EntityKey{Type: entType, ID: string(id)}
	if ost.Revoked[ek] {
		return true
	}
	fields, exists := ost.Entities[ek]
	// An older snapshot, a partial sync or clock rollback can hide an
	// audience temporarily. Only a tombstone proves revocation.
	if !exists {
		return false
	}
	if entType == oplog.EntityDevice {
		raw, has := fields[oplog.DeviceUser]
		if !has {
			return false
		}
		var uid []byte
		if err := cbor.Unmarshal(raw, &uid); err != nil {
			return false
		}
		uKey := oplog.EntityKey{Type: oplog.EntityUser, ID: string(uid)}
		if ost.Revoked[uKey] {
			return true
		}
	}
	return false
}

// loadFirstSeqCount is a helper for tests to inspect rows stored in SQLite.
func (s *seqStore) loadFirstSeqMap() (map[string]uint64, error) {
	rows, err := s.db.Query(`SELECT aud_key, first_seq FROM audience_seq WHERE first_seq > 0`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]uint64)
	for rows.Next() {
		var k string
		var v int64
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if v > 0 {
			out[k] = uint64(v)
		}
	}
	return out, rows.Err()
}

// persistFloor is a last-resort write when a cache update failed. Do not
// change any metadata or mark the pending cache batch as committed.
func (s *seqStore) persistFloor(key string, seq uint64) error {
	if s == nil || seq > math.MaxInt64 {
		return errors.New("authority: cannot persist sequence")
	}
	_, err := s.db.Exec(`INSERT INTO audience_seq(aud_key, last_seq) VALUES(?, ?)
		ON CONFLICT(aud_key) DO UPDATE SET last_seq = MAX(audience_seq.last_seq, excluded.last_seq)`, key, seq)
	return err
}
