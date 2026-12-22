package main

import (
	"archive/tar"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"meshvpn.local/server/config"
	"meshvpn.local/server/storage"
)

// Backup archive layout (tar, written with mode 0600):
//
//	state.db      consistent SQLite snapshot of the authority state
//	keys/<name>   every regular file of key_dir (secret and public)
//
// The archive contains private keys. It is never printed; the command only
// reports entry names and counts.
const (
	backupStateEntry = "state.db"
	backupKeyPrefix  = "keys/"
)

// authorityDBPath returns where the authority state lives for cfg, the same
// location the daemon opens.
func authorityDBPath(cfg *config.Config) (string, error) {
	if cfg.DataDir == "" {
		return "", errors.New("config has no data_dir; nothing to back up")
	}
	return filepath.Join(cfg.DataDir, "authority", "state.db"), nil
}

func loadBackupConfig(cfgPath string) (*config.Config, error) {
	if strings.TrimSpace(cfgPath) == "" {
		return nil, errors.New("need --config FILE")
	}
	return config.Load(cfgPath)
}

// cmdBackup writes a consistent snapshot of the authority storage and key
// directory to a new archive file at mode 0600. An existing file is never
// overwritten.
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
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("refusing to overwrite existing %s", out)
	}

	st, err := storage.Open(dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	tmpDir, err := os.MkdirTemp(filepath.Dir(out), ".meshd-backup-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	snap := filepath.Join(tmpDir, backupStateEntry)
	if err := st.Snapshot(snap); err != nil {
		return err
	}

	f, err := os.OpenFile(out+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: operator-chosen output path
	if err != nil {
		return err
	}
	tmpName := out + ".tmp"
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	tw := tar.NewWriter(f)
	if err := addFileToTar(tw, backupStateEntry, snap); err != nil {
		return err
	}
	keyFiles, err := regularFiles(cfg.KeyDir)
	if err != nil {
		return err
	}
	for _, name := range keyFiles {
		if err := addFileToTar(tw, backupKeyPrefix+name, filepath.Join(cfg.KeyDir, name)); err != nil {
			return err
		}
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
	_, _ = fmt.Fprintf(stdout, "backup written: %s (mode 0600)\nentries=%d keys=%d\n", out, 1+len(keyFiles), len(keyFiles))
	return nil
}

// cmdRestore loads an archive produced by cmdBackup into an empty authority
// state. It refuses if the state database already holds data or if any key
// file already exists in key_dir.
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
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dbPath), ".meshd-restore-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	stagedKeys, stagedDB, err := extractBackup(in, stage)
	if err != nil {
		return err
	}

	// The staged database must open and pass the integrity check.
	chk, err := storage.Open(stagedDB)
	if err != nil {
		return fmt.Errorf("restore: archive state is not a valid database: %w", err)
	}
	empty, err := chk.IsEmpty()
	_ = chk.Close()
	if err != nil {
		return err
	}
	if empty {
		return errors.New("restore: archive contains an empty authority state")
	}

	if _, err := os.Stat(dbPath); err == nil {
		existing, err := storage.Open(dbPath)
		if err != nil {
			return fmt.Errorf("restore: existing state %s: %w", dbPath, err)
		}
		nonEmpty, err := existing.IsEmpty()
		_ = existing.Close()
		if err != nil {
			return err
		}
		if !nonEmpty {
			return fmt.Errorf("restore: refusing to overwrite non-empty state %s", dbPath)
		}
		// An empty database file is replaced.
	}
	for _, name := range stagedKeys {
		if _, err := os.Lstat(filepath.Join(cfg.KeyDir, name)); err == nil {
			return fmt.Errorf("restore: refusing to overwrite existing key file %s", filepath.Join(cfg.KeyDir, name))
		}
	}

	if err := os.MkdirAll(cfg.KeyDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return err
	}
	for _, name := range stagedKeys {
		if err := os.Rename(filepath.Join(stage, backupKeyPrefix+name), filepath.Join(cfg.KeyDir, name)); err != nil {
			return err
		}
	}
	// Remove stale WAL side files of an empty database before swapping it in.
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := os.Rename(stagedDB, dbPath); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "restored: state=%s\nkeys=%d\n", dbPath, len(stagedKeys))
	return nil
}

// extractBackup unpacks the archive into stage and returns the key file names
// and the staged database path. Only the two known entry shapes are accepted.
func extractBackup(in, stage string) ([]string, string, error) {
	f, err := os.Open(in) //nolint:gosec // G304: operator-chosen archive path
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()
	tr := tar.NewReader(f)
	var keysOut []string
	var dbOut string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("restore: read archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, "", fmt.Errorf("restore: unexpected archive entry %q", h.Name)
		}
		var dst string
		switch {
		case h.Name == backupStateEntry:
			dst = filepath.Join(stage, backupStateEntry)
			dbOut = dst
		case strings.HasPrefix(h.Name, backupKeyPrefix):
			name := strings.TrimPrefix(h.Name, backupKeyPrefix)
			if name == "" || name != path.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				return nil, "", fmt.Errorf("restore: unsafe key entry %q", h.Name)
			}
			dst = filepath.Join(stage, backupKeyPrefix+name)
			keysOut = append(keysOut, name)
		default:
			return nil, "", fmt.Errorf("restore: unexpected archive entry %q", h.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, "", err
		}
		if err := writeStaged(dst, tr); err != nil {
			return nil, "", err
		}
	}
	if dbOut == "" {
		return nil, "", errors.New("restore: archive has no state.db")
	}
	return keysOut, dbOut, nil
}

func writeStaged(dst string, r io.Reader) error {
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: staging path built from validated name
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, r); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func addFileToTar(tw *tar.Writer, name, src string) error {
	fi, err := os.Stat(src)
	if err != nil {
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

func regularFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.Type()&os.ModeType != 0 {
			continue
		}
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names = append(names, e.Name())
	}
	return names, nil
}
