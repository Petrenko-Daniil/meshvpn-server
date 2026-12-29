package authfetch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"time"

	"meshvpn.local/server/internal/privfile"
)

const (
	maxRecordSize     = 64 << 20
	fileRecordMagic   = "MXST"
	fileRecordVersion = byte(1)
	fileHeaderSize    = 4 + 1 + 8 // magic(4) + version(1) + unix_nano(8)
)

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

// FileStore is a local file-backed implementation of [Store] under an
// authority's state directory.
//
// Single-authority scope: records are persisted only on the local disk of this
// authority and are not replicated across authorities. It serves as the
// durable snapshot store until State Gossip (docs/CONTROL_PLANE.md §6) is
// implemented.
//
// Each record is written atomically via temp file + fsync + rename with mode
// 0600 inside a 0700 directory. Safe for concurrent use.
type FileStore struct {
	dir string
	clk Clock
	mu  sync.RWMutex
}

// OpenFileStore opens (creating if needed with mode 0700) a local file-backed
// snapshot store at dir. A nil clk defaults to wall-clock time.
func OpenFileStore(dir string, clk Clock) (*FileStore, error) {
	if dir == "" {
		return nil, errors.New("authfetch: empty store directory")
	}
	if err := privfile.MkdirAll(dir); err != nil {
		return nil, fmt.Errorf("authfetch: create store dir: %w", err)
	}
	if clk == nil {
		clk = wallClock{}
	}
	return &FileStore{dir: dir, clk: clk}, nil
}

func (s *FileStore) pathFor(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:])+".rec")
}

// Get implements [Store].
func (s *FileStore) Get(key string) ([]byte, time.Time, bool) {
	data, version, err := s.ReadRecord(key)
	return data, version, err == nil
}

// ReadRecord distinguishes missing records from damaged or inaccessible
// files for callers such as usage accounting that must not silently reset.
func (s *FileStore) ReadRecord(key string) ([]byte, time.Time, error) {
	if key == "" {
		return nil, time.Time{}, errors.New("authfetch: empty store key")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, err := privfile.OpenChecked(s.pathFor(key))
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRecordSize+fileHeaderSize {
		return nil, time.Time{}, errors.New("authfetch: invalid record size or type")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordSize+fileHeaderSize+1))
	if err != nil {
		return nil, time.Time{}, err
	}
	if len(raw) < fileHeaderSize || len(raw) > maxRecordSize+fileHeaderSize || string(raw[:4]) != fileRecordMagic || raw[4] != fileRecordVersion {
		return nil, time.Time{}, errors.New("authfetch: invalid record")
	}
	unixNano := int64(binary.BigEndian.Uint64(raw[5:13])) //nolint:gosec // G115: round-tripped int64 UnixNano
	return raw[fileHeaderSize:], time.Unix(0, unixNano).UTC(), nil
}

// Put implements [Store], atomically persisting value with mode 0600.
func (s *FileStore) Put(key string, value []byte) error {
	if key == "" {
		return errors.New("authfetch: empty store key")
	}
	if len(value) > maxRecordSize {
		return errors.New("authfetch: record too large")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clk.Now().UTC().UnixNano()
	buf := make([]byte, fileHeaderSize+len(value))
	copy(buf[:4], fileRecordMagic)
	buf[4] = fileRecordVersion
	binary.BigEndian.PutUint64(buf[5:13], uint64(now)) //nolint:gosec // G115: serialized int64 UnixNano
	copy(buf[fileHeaderSize:], value)

	return privfile.WriteAtomic(s.pathFor(key), buf)
}

// MemStore is an in-memory single-authority implementation of [Store] used
// when meshd runs without a persistent data_dir. Safe for concurrent use.
type MemStore struct {
	clk Clock
	mu  sync.RWMutex
	m   map[string]memRecord
}

type memRecord struct {
	val     []byte
	version time.Time
}

// NewMemStore returns an empty in-memory [Store]. A nil clk defaults to
// wall-clock time.
func NewMemStore(clk Clock) *MemStore {
	if clk == nil {
		clk = wallClock{}
	}
	return &MemStore{clk: clk, m: make(map[string]memRecord)}
}

// Get implements [Store].
func (s *MemStore) Get(key string) ([]byte, time.Time, bool) {
	if key == "" {
		return nil, time.Time{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.m[key]
	if !ok {
		return nil, time.Time{}, false
	}
	return bytes.Clone(r.val), r.version, true
}

// Put implements [Store].
func (s *MemStore) Put(key string, value []byte) error {
	if key == "" {
		return errors.New("authfetch: empty store key")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = memRecord{
		val:     bytes.Clone(value),
		version: s.clk.Now().UTC(),
	}
	return nil
}
