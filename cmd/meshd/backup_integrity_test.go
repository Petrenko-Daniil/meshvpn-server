package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// writeConfigWithSecrets writes a meshd config for an authority layout under
// base whose authority block carries extra JSON fragment (e.g. secrets_file).
func writeConfigWithSecrets(t *testing.T, base, keyDir, dataDir, extra string) string {
	t.Helper()
	cfgPath := filepath.Join(base, "meshd-secrets.json")
	cfg := `{"roles":["authority"],"network_id":"` + testNetworkID + `","authority":{"listen_addr":"127.0.0.1:9443"` + extra + `},"key_dir":"` + filepath.ToSlash(keyDir) + `","data_dir":"` + filepath.ToSlash(dataDir) + `"}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

const testSecretsDoc = `{"version":1,"network_id":"` + testNetworkID + `","secret_gen":1,"secrets":{"cred_secret_hex":"1111111111111111111111111111111111111111111111111111111111111111"}}`

// S2: the authority secrets file is part of the backup and comes back on restore.
func TestBackupRestoreIncludesAuthoritySecretsFile(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	_, keyDir, _ := backupFixture(t, base)
	dataDir := filepath.Join(base, "data")
	secretsPath := filepath.Join(base, "secrets", "authority-secrets.json")
	if err := os.MkdirAll(filepath.Dir(secretsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, []byte(testSecretsDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeConfigWithSecrets(t, base, keyDir, dataDir,
		`,"secrets_file":"`+filepath.ToSlash(secretsPath)+`"`)
	archive := filepath.Join(base, "backup-secrets.tar")

	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code != 0 {
		t.Fatalf("backup = (%d, %q)", code, errBuf.String())
	}

	base2 := t.TempDir()
	keyDir2 := filepath.Join(base2, "keys")
	dataDir2 := filepath.Join(base2, "data")
	secrets2 := filepath.Join(base2, "secrets2", "authority-secrets.json")
	cfg2 := writeConfigWithSecrets(t, base2, keyDir2, dataDir2,
		`,"secrets_file":"`+filepath.ToSlash(secrets2)+`"`)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"restore", "--config", cfg2, archive}, &out, &errBuf); code != 0 {
		t.Fatalf("restore = (%d, %q)", code, errBuf.String())
	}
	got, err := os.ReadFile(secrets2) //nolint:gosec // G304: test fixture path
	if err != nil {
		t.Fatalf("restored secrets file: %v", err)
	}
	if !bytes.Equal(got, []byte(testSecretsDoc)) {
		t.Fatal("authority secrets differ after round trip")
	}
	assertPrivateFile(t, secrets2)
}

// S2: inline authority secrets live in the config file, which the archive does
// not contain, so backup must fail instead of silently dropping them.
func TestBackupFailsOnInlineAuthoritySecrets(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	_, keyDir, _ := backupFixture(t, base)
	dataDir := filepath.Join(base, "data")
	cfgPath := writeConfigWithSecrets(t, base, keyDir, dataDir,
		`,"secrets":{"cred_secret_hex":"1111111111111111111111111111111111111111111111111111111111111111"}`)
	archive := filepath.Join(base, "inline.tar")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code == 0 {
		t.Fatal("backup succeeded with inline authority secrets that the archive would not contain")
	}
	if _, err := os.Lstat(archive); err == nil {
		t.Fatal("failed backup left an archive behind")
	}
}

// S2: a secrets file that is a symlink is refused, not followed or skipped.
func TestBackupFailsOnSymlinkedAuthoritySecrets(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on Windows")
	}
	base := t.TempDir()
	_, keyDir, _ := backupFixture(t, base)
	dataDir := filepath.Join(base, "data")
	realTarget := filepath.Join(base, "real-secrets.json")
	if err := os.WriteFile(realTarget, []byte(testSecretsDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link-secrets.json")
	if err := os.Symlink(realTarget, link); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeConfigWithSecrets(t, base, keyDir, dataDir,
		`,"secrets_file":"`+filepath.ToSlash(link)+`"`)
	archive := filepath.Join(base, "symlink-secrets.tar")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code == 0 {
		t.Fatal("backup followed a symlinked secrets_file")
	}
}

// S2: restoring an archive that holds secrets into a config without a
// secrets_file path must fail before anything is written.
func TestRestoreRefusesSecretsWithoutConfiguredPath(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	_, keyDir, _ := backupFixture(t, base)
	dataDir := filepath.Join(base, "data")
	secretsPath := filepath.Join(base, "secrets.json")
	if err := os.WriteFile(secretsPath, []byte(testSecretsDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeConfigWithSecrets(t, base, keyDir, dataDir,
		`,"secrets_file":"`+filepath.ToSlash(secretsPath)+`"`)
	archive := filepath.Join(base, "with-secrets.tar")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code != 0 {
		t.Fatalf("backup = (%d, %q)", code, errBuf.String())
	}

	base2 := t.TempDir()
	cfg2, keyDir2, dbPath2 := restoreTarget(t, base2)
	out.Reset()
	errBuf.Reset()
	if code := dispatch([]string{"restore", "--config", cfg2, archive}, &out, &errBuf); code == 0 {
		t.Fatal("restore accepted secrets with no secrets_file configured")
	}
	if _, err := os.Lstat(dbPath2); err == nil {
		t.Fatal("refused restore still wrote the state database")
	}
	if _, err := os.Lstat(filepath.Join(keyDir2, "sign.key")); err == nil {
		t.Fatal("refused restore still wrote key files")
	}
}

// S3: a symlinked key is an error, not a silent omission from the archive.
func TestBackupFailsOnSymlinkedKey(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on Windows")
	}
	base := t.TempDir()
	cfgPath, keyDir, _ := backupFixture(t, base)
	realTarget := filepath.Join(base, "elsewhere.key")
	if err := os.WriteFile(realTarget, []byte("0000"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, filepath.Join(keyDir, "extra.key")); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(base, "symlink-key.tar")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"backup", "--config", cfgPath, archive}, &out, &errBuf); code == 0 {
		t.Fatal("backup silently skipped a symlinked key")
	}
	if _, err := os.Lstat(archive); err == nil {
		t.Fatal("failed backup left an archive behind")
	}
}
