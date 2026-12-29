package main

import (
	"archive/tar"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"meshvpn.local/server/config"
	"meshvpn.local/server/internal/privfile"
	"meshvpn.local/server/storage"
)

// Backup archive layout (tar, written with mode 0600):
//
//	state.db                 consistent SQLite snapshot of the authority state
//	first_seq.db             audience sequence floors when present
//	keys/<name>              every regular file of key_dir (secret and public)
//	authority-secrets.json   authority.secrets_file, when one is configured
//
// The archive contains private keys. It is never printed; the command only
// reports entry names and counts. Anything the daemon needs that cannot be
// archived (inline authority.secrets lives in the config file, symlinks and
// subdirectories in key_dir) makes backup fail instead of being skipped.
const (
	backupStateEntry   = "state.db"
	backupSeqEntry     = "first_seq.db"
	maxBackupDBBytes   = 16 << 30
	maxBackupFileBytes = 16 << 20
	maxBackupBytes     = 2*maxBackupDBBytes + (64 << 20)
	maxBackupEntries   = 1024
	backupKeyPrefix    = "keys/"
	backupSecretsEntry = "authority-secrets.json"
)

// authorityDBPath returns where the authority state lives for cfg, the same
// location the daemon opens.
func authorityDBPath(cfg *config.Config) (string, error) {
	if cfg.DataDir == "" {
		return "", errors.New("config has no data_dir; nothing to back up")
	}
	return filepath.Join(cfg.DataDir, "authority", "state.db"), nil
}

// authoritySecretsFile returns authority.secrets_file of cfg, or "" if none is
// configured.
func authoritySecretsFile(cfg *config.Config) string {
	if cfg.Authority == nil {
		return ""
	}
	return cfg.Authority.SecretsFile
}

func loadBackupConfig(cfgPath string) (*config.Config, error) {
	if strings.TrimSpace(cfgPath) == "" {
		return nil, errors.New("need --config FILE")
	}
	return config.Load(cfgPath)
}

// cmdBackup writes a consistent snapshot of the authority storage, the key
// directory and the authority secrets file to a new archive file restricted to
// the owner (mode 0600 on Unix, protected owner/SYSTEM/Administrators DACL on
// Windows). An existing file is never overwritten.
func cmdBackup(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "meshd JSON config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("need --config FILE and one output FILE")
	}
	out := fs.Arg(0)
	cfg, err := loadBackupConfig(*cfgPath)
	if err != nil {
		return err
	}
	dbPath, err := authorityDBPath(cfg)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("authority state %s: %w", dbPath, err)
	}
	if cfg.KeyDir == "" {
		return errors.New("config has no key_dir")
	}
	if cfg.Authority != nil && cfg.Authority.Secrets != nil {
		return errors.New("authority.secrets is inline in the config file, which is not archived; " +
			"move the secrets to an authority.secrets_file (see docs/PILOT.md section 9) and retry")
	}
	secretsPath := authoritySecretsFile(cfg)
	if secretsPath != "" {
		fi, err := os.Lstat(secretsPath)
		if err != nil {
			return fmt.Errorf("authority secrets_file %s: %w", secretsPath, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("authority secrets_file %s is not a regular file (symlinks are refused)", secretsPath)
		}
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("refusing to overwrite existing %s", out)
	}

	tmpDir, err := os.MkdirTemp(filepath.Dir(out), ".meshd-backup-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	snap := filepath.Join(tmpDir, backupStateEntry)
	if err := storage.SnapshotFile(dbPath, snap); err != nil {
		return err
	}

	seqSrc := filepath.Join(filepath.Dir(dbPath), backupSeqEntry)
	seqSnap := ""
	if fi, err := os.Lstat(seqSrc); err == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("backup: invalid sequence database")
		}
		seqSnap = filepath.Join(tmpDir, backupSeqEntry)
		if err := storage.SnapshotFile(seqSrc, seqSnap); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Validate every key entry before anything is written, so a bad key_dir
	// leaves no partial archive behind.
	keyFiles, err := regularFiles(cfg.KeyDir)
	if err != nil {
		return err
	}

	tmpName := out + ".tmp"
	f, err := privfile.CreateExclusive(tmpName)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmpName)
		}
	}()
	tw := tar.NewWriter(f)
	var limits archiveLimits
	add := func(name, src string) error {
		return addFileToTar(tw, name, src, &limits)
	}
	if err := add(backupStateEntry, snap); err != nil {
		return err
	}
	if seqSnap != "" {
		if err := add(backupSeqEntry, seqSnap); err != nil {
			return err
		}
	}
	for _, name := range keyFiles {
		if err := add(backupKeyPrefix+name, filepath.Join(cfg.KeyDir, name)); err != nil {
			return err
		}
	}
	secretsLine := "authority_secrets=none (no authority.secrets_file configured)"
	if secretsPath != "" {
		if err := add(backupSecretsEntry, secretsPath); err != nil {
			return err
		}
		secretsLine = "authority_secrets=included"
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpName, out); err != nil { // Link fails if out appeared meanwhile
		return err
	}
	ok = true
	_ = os.Remove(tmpName)
	if err := privfile.SyncDir(filepath.Dir(out)); err != nil {
		return err
	}
	entries := limits.count
	_, _ = fmt.Fprintf(stdout, "backup written: %s (mode 0600)\nentries=%d keys=%d\n%s\n", out, entries, len(keyFiles), secretsLine)
	return nil
}

// stagedBackup lists what extractBackup unpacked into the staging directory.
type stagedBackup struct {
	keys    []string // key file names, relative to key_dir
	db      string   // staged state database
	seq     string   // optional sequence database
	secrets string   // staged authority secrets file, "" if absent
}

// cmdRestore loads an archive produced by cmdBackup into an empty authority
// state. It refuses if the state database already holds data, if any key file
// already exists in key_dir, or if the archive carries authority secrets but
// no authority.secrets_file is configured. Restored files take the owner of
// the existing target directory, so a root-run restore does not leave the
// daemon unable to read its own state.
func cmdRestore(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "meshd JSON config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("need --config FILE and one archive FILE")
	}
	in := fs.Arg(0)
	cfg, err := loadBackupConfig(*cfgPath)
	if err != nil {
		return err
	}
	dbPath, err := authorityDBPath(cfg)
	if err != nil {
		return err
	}
	if cfg.KeyDir == "" {
		return errors.New("config has no key_dir")
	}

	// Unpack into a staging directory next to the destinations first.
	if err := mkdirAllOwned(filepath.Dir(dbPath)); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dbPath), ".meshd-restore-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	sb, err := extractBackup(in, stage)
	if err != nil {
		return err
	}

	// The staged database must open and pass the integrity check.
	chk, err := storage.Open(sb.db)
	if err != nil {
		return fmt.Errorf("restore: archive state is not a valid database: %w", err)
	}
	empty, err := chk.IsEmpty()
	err = errors.Join(err, chk.Close())
	if err != nil {
		return err
	}
	if empty {
		return errors.New("restore: archive contains an empty authority state")
	}

	if err := checkNoSidecars(sb.db); err != nil {
		return err
	}
	seqDst := filepath.Join(filepath.Dir(dbPath), backupSeqEntry)
	if sb.seq != "" {
		if err := checkNoSidecars(seqDst); err != nil {
			return err
		}
		if err := checkReplaceableSequenceDB(seqDst); err != nil {
			return err
		}
		if err := validateSequenceDB(sb.seq); err != nil {
			return err
		}
	}
	if _, err := os.Stat(dbPath); err == nil {
		existing, err := storage.Open(dbPath)
		if err != nil {
			return fmt.Errorf("restore: existing state %s: %w", dbPath, err)
		}
		empty, err := existing.IsEmpty()
		err = errors.Join(err, existing.Close())
		if err != nil {
			return err
		}
		if !empty {
			return fmt.Errorf("restore: refusing to overwrite non-empty state %s", dbPath)
		}
		// An empty database file is replaced.
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := checkNoSidecars(dbPath); err != nil {
		return err
	}
	for _, name := range sb.keys {
		if _, err := os.Lstat(filepath.Join(cfg.KeyDir, name)); err == nil {
			return fmt.Errorf("restore: refusing to overwrite existing key file %s", filepath.Join(cfg.KeyDir, name))
		}
	}
	secretsDst := authoritySecretsFile(cfg)
	if sb.secrets != "" {
		if secretsDst == "" {
			return errors.New("restore: archive contains authority secrets but the config has no authority.secrets_file")
		}
		if _, err := os.Lstat(secretsDst); err == nil {
			return fmt.Errorf("restore: refusing to overwrite existing authority secrets file %s", secretsDst)
		}
	} else if secretsDst != "" {
		_, _ = fmt.Fprintf(stderr, "warning: archive has no authority secrets; %s was not restored\n", secretsDst)
	}

	if err := mkdirAllOwned(cfg.KeyDir); err != nil {
		return err
	}
	if err := mkdirAllOwned(filepath.Dir(dbPath)); err != nil {
		return err
	}
	if sb.secrets != "" {
		if err := mkdirAllOwned(filepath.Dir(secretsDst)); err != nil {
			return err
		}
		data, err := os.ReadFile(sb.secrets) //nolint:gosec // G304: staged file this command just wrote
		if err != nil {
			return err
		}
		if err := privfile.WriteAtomic(secretsDst, data); err != nil {
			return err
		}
		if err := adoptOwner(secretsDst, cfg.KeyDir); err != nil {
			return err
		}
	}
	for _, name := range sb.keys {
		src := filepath.Join(stage, backupKeyPrefix+name)
		if err := adoptOwner(src, cfg.KeyDir); err != nil {
			return err
		}
		if err := os.Rename(src, filepath.Join(cfg.KeyDir, name)); err != nil {
			return err
		}
	}
	if err := privfile.SyncDir(cfg.KeyDir); err != nil {
		return err
	}
	if sb.seq != "" {
		if err := adoptOwner(sb.seq, filepath.Dir(dbPath)); err != nil {
			return err
		}
		if err := os.Rename(sb.seq, seqDst); err != nil {
			return err
		}
	}
	if err := adoptOwner(sb.db, filepath.Dir(dbPath)); err != nil {
		return err
	}
	if err := os.Rename(sb.db, dbPath); err != nil {
		return err
	}
	if err := privfile.SyncDir(filepath.Dir(dbPath)); err != nil {
		return err
	}
	secretsLine := "authority_secrets=not in archive"
	if sb.secrets != "" {
		secretsLine = "authority_secrets=" + secretsDst
	}
	_, _ = fmt.Fprintf(stdout, "restored: state=%s\nkeys=%d\n%s\n", dbPath, len(sb.keys), secretsLine)
	return nil
}

// mkdirAllOwned creates dir and any missing parents with mode 0700. Each
// directory it creates takes the owner of its parent, so a root-run restore
// does not leave a directory the daemon cannot enter.
func mkdirAllOwned(dir string) error {
	var missing []string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		_, err := os.Lstat(d)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		missing = append(missing, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// missing is ordered leaf first; parents are adopted before children.
	for i := len(missing) - 1; i >= 0; i-- {
		if err := adoptOwner(missing[i], filepath.Dir(missing[i])); err != nil {
			return err
		}
	}
	return nil
}

// extractBackup unpacks the archive into stage. Only the known entry shapes are
// accepted.
func extractBackup(in, stage string) (stagedBackup, error) {
	var sb stagedBackup
	f, err := os.Open(in) //nolint:gosec // G304: operator-chosen archive path
	if err != nil {
		return sb, err
	}
	defer func() { _ = f.Close() }()
	tr := tar.NewReader(f)
	var limits archiveLimits
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return sb, fmt.Errorf("restore: read archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return sb, fmt.Errorf("restore: unexpected archive entry %q", h.Name)
		}
		if err := limits.add(h.Name, h.Size); err != nil {
			return sb, err
		}
		var dst string
		switch {
		case h.Name == backupSeqEntry:
			dst = filepath.Join(stage, backupSeqEntry)
			sb.seq = dst
		case h.Name == backupStateEntry:
			dst = filepath.Join(stage, backupStateEntry)
			sb.db = dst
		case h.Name == backupSecretsEntry:
			dst = filepath.Join(stage, backupSecretsEntry)
			sb.secrets = dst
		case strings.HasPrefix(h.Name, backupKeyPrefix):
			name := strings.TrimPrefix(h.Name, backupKeyPrefix)
			if name == "" || name != path.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				return sb, fmt.Errorf("restore: unsafe key entry %q", h.Name)
			}
			dst = filepath.Join(stage, backupKeyPrefix+name)
			sb.keys = append(sb.keys, name)
		default:
			return sb, fmt.Errorf("restore: unexpected archive entry %q", h.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return sb, err
		}
		if err := writeStaged(dst, tr); err != nil {
			return sb, err
		}
	}
	if sb.db == "" {
		return sb, errors.New("restore: archive has no state.db")
	}
	return sb, nil
}

func writeStaged(dst string, r io.Reader) error {
	out, err := privfile.CreateExclusive(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, r); err != nil {
		_ = out.Close()
		return err
	}
	return errors.Join(out.Sync(), out.Close())
}

func checkNoSidecars(db string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(db + suffix); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("restore: cannot replace database with sidecar %s", db+suffix)
		}
	}
	return nil
}

// checkReplaceableSequenceDB allows a missing database or one without any
// floors, which an authority started on empty state leaves behind.
func checkReplaceableSequenceDB(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("restore: invalid existing sequence database")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	var rows int
	err = db.QueryRow("SELECT COUNT(*) FROM audience_seq").Scan(&rows)
	if err := errors.Join(err, db.Close()); err != nil {
		return fmt.Errorf("restore: existing sequence database: %w", err)
	}
	if rows != 0 {
		return errors.New("restore: refusing to overwrite sequence database")
	}
	return checkNoSidecars(path)
}

func validateSequenceDB(path string) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var status string
	if err := db.QueryRow("PRAGMA integrity_check(1)").Scan(&status); err != nil || status != "ok" {
		return errors.New("restore: invalid sequence database")
	}
	var network string
	if err := db.QueryRow("SELECT v FROM seq_meta WHERE k='network_id'").Scan(&network); err != nil {
		return err
	}
	_, err = db.Exec("UPDATE audience_seq SET first_seq=0, first_issued_at=0")
	if err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	return checkNoSidecars(path)
}

type archiveLimits struct {
	count int
	bytes int64
}

func (l *archiveLimits) add(name string, size int64) error {
	maxSize := int64(maxBackupFileBytes)
	if name == backupStateEntry || name == backupSeqEntry {
		maxSize = maxBackupDBBytes
	}
	if size < 0 || size > maxSize || size > maxBackupBytes-l.bytes || l.count >= maxBackupEntries {
		return errors.New("backup archive exceeds size or entry limit")
	}
	l.count++
	l.bytes += size
	return nil
}

func addFileToTar(tw *tar.Writer, name, src string, limits *archiveLimits) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := limits.add(name, fi.Size()); err != nil {
		return err
	}
	h := &tar.Header{Name: name, Mode: 0o600, Size: fi.Size(), Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	f, err := os.Open(src) //nolint:gosec // G304: files from the configured key or data directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = io.Copy(tw, f)
	return err
}

// regularFiles lists the archivable files of dir. Dot-prefixed regular files
// are leftovers of atomic writes and are skipped. Symlinks, subdirectories and
// other special entries are an error: they would otherwise be left out of the
// archive without notice.
func regularFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		mode := e.Type()
		if mode.IsRegular() {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			names = append(names, e.Name())
			continue
		}
		return nil, fmt.Errorf("key_dir entry %s is not a regular file (%s); refusing to back up without it",
			filepath.Join(dir, e.Name()), describeFileType(mode))
	}
	return names, nil
}

func describeFileType(mode fs.FileMode) string {
	switch {
	case mode&fs.ModeSymlink != 0:
		return "symlink"
	case mode.IsDir():
		return "directory"
	default:
		return "special file"
	}
}
