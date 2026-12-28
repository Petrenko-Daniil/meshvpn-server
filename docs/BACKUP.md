# Backup and Restore (`meshd`)

This guide covers backing up and restoring a `meshd` server based strictly on what `server/storage`, `server/keys`, `server/config`, `server/authority`, `server/node`, `server/extsub/authfetch`, and `server/cmd/meshd` read and write on disk.

All paths below use the defaults from `server/deploy/install.sh` (`/etc/meshd` and `/var/lib/meshd`). Adjust them if you use custom paths or run `meshd` directly.

## What to back up

| Path | Mode | Required | Purpose |
|---|---|---|---|
| `/etc/meshd/config.json` | `0640` (`root:meshd`) | Yes | Daemon roles, addresses, pins, `key_dir`, `data_dir`, `overlay` config. |
| `/etc/meshd/network_id` | `0644` or `0600` | If `network_id_file` is set | 64-char lowercase hex network ID. |
| `/etc/meshd/authority-secrets.json` | `0600` | If `authority.secrets_file` is set | Authority secrets (`cred`, `pseudo`, `sub`, `extsub`, `secret_gen`). `meshd` rejects files with any group/other permission bits. |
| `authority.tls_cert_path`, `authority.tls_key_path` | cert `0644`, key `0600` | If configured | Public subscription listener TLS certificate and key. |
| `/var/lib/meshd/keys/` | dir `0700` | Yes | `sign.key`, `box.key`, optional `issuer.key`, `reality.key`, `awg.key`, `overlay.key`, `hy2.key` (all must have no group/other permission bits; `0600`), plus `hy2.crt` and `public.json` (`0644`). |
| `/var/lib/meshd/authority/state.db` | `0600` | Yes (authority role with `data_dir`) | SQLite WAL database holding the single table `kv (k TEXT PRIMARY KEY, v BLOB NOT NULL)` with `aum/` and `op/` records. Stop `meshd` before copying (so the WAL is flushed) or use SQLite online backup (see below). |
| `/var/lib/meshd/authority/first_seq.json` | `0600` | Optional (authority) | Cached per-audience `firstSeq` thresholds. Safe to omit; if missing or mismatched, `meshd` starts with an empty cache and devices recompile bundles on next fetch. |
| `/var/lib/meshd/extsub/` | dir `0700`, files `0600` | Optional (authority with `extsub_secret_hex`) | Local `*.rec` external-subscription snapshot cache (not replicated across authorities). |
| `/var/lib/meshd/node/state.json` | `0600` | Optional (node) | Last verified node bundle and metadata. |
| `/var/lib/meshd/node/anti_rollback.json` | `0600` | Optional (node) | Verified sequence floor, chain head, visible operation count and recent log digests. Keep together with `state.json`. |
| `/etc/meshd/.install-manifest` | `0600` (root) | Optional | Installation and uninstall records. Never import an old manifest from the data directory. |

If `config.json` leaves `data_dir` empty, `meshd` keeps authority state and external-subscription snapshots in memory and persists no node state.

**Do not back up unencrypted private material to untrusted storage.** Encrypt the archive at rest before moving it off the host.

## Backup procedure

### Option A: Cold backup (recommended — simplest and exact)

1. Stop `meshd` so SQLite flushes its WAL and no files change mid-copy:

   ```sh
   sudo systemctl stop meshd
   ```

2. Archive config, keys, and state while preserving ownership and permissions (`-p`):

   ```sh
   umask 077
   sudo tar -cpzf /secure/path/meshd-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz \
     -C / etc/meshd var/lib/meshd
   ```

   If the directory still contains legacy hex-named state files from before SQLite storage, `tar` preserves them too.

3. Start `meshd` again:

   ```sh
   sudo systemctl start meshd
   ```

4. Verify the archive lists all expected files and can be inspected without errors:

   ```sh
   tar -tzf /secure/path/meshd-backup-*.tar.gz
   ```

### Option B: Online backup of `state.db` (authority running)

Copying `state.db` directly while `meshd` is writing in WAL mode can capture an inconsistent file. If you cannot stop `meshd`, use SQLite's online backup command to produce a self-contained snapshot of `state.db` (no `-wal`/`-shm` needed):

```sh
umask 077
sudo -u meshd sqlite3 /var/lib/meshd/authority/state.db ".backup '/var/tmp/state.db.bak'"
sudo -u meshd sqlite3 /var/tmp/state.db.bak "PRAGMA integrity_check;"
```

Confirm the output is exactly `ok`, then archive `/var/tmp/state.db.bak` (saved as `state.db`) together with `/etc/meshd`, `/var/lib/meshd/keys`, and any optional files (`node/`, `extsub/`, `authority/first_seq.json`), and delete the temporary copy.

### Option C: Built-in `meshd backup` and `meshd restore`

`meshd` provides built-in `backup` and `restore` subcommands (`cmd/meshd/backup.go`, `docs/PILOT.md` §9):

```sh
meshd backup  --config /etc/meshd/config.json /secure/path/meshd-backup.tar
meshd restore --config /etc/meshd/config.json /secure/path/meshd-backup.tar
```

- `backup` writes a mode-`0600` tar archive containing a consistent SQLite snapshot of `data_dir/authority/state.db`, every regular file in `key_dir`, and `authority.secrets_file` (when configured). It never overwrites an existing archive and fails if `authority.secrets` is inline in `config.json` or if `key_dir` contains symlinks or subdirectories.
- `backup` does **not** include `config.json` or `network_id_file` — back those up separately.
- `restore` unpacks into a staging directory, checks SQLite integrity, and refuses to overwrite non-empty state, existing key files, or an existing `secrets_file`. Restored files adopt the owner of their target directories.

## Verifying a backup before relying on it

Extract the archive into a disposable directory (never over the live directories) and check SQLite integrity, schema, and key/secrets permissions:

```sh
TMP=$(mktemp -d)
tar -xpzf /secure/path/meshd-backup-*.tar.gz -C "$TMP"

# 1. SQLite integrity and schema
sqlite3 "$TMP/var/lib/meshd/authority/state.db" "PRAGMA integrity_check(5);"
# expect: ok
sqlite3 "$TMP/var/lib/meshd/authority/state.db" "PRAGMA table_info(kv);"
# expect columns k (TEXT, pk=1) and v (BLOB, notnull=1, pk=0)

# 2. Private file permissions (no group/other bits allowed)
stat -c '%a %n' \
  "$TMP/var/lib/meshd/keys/"*.key \
  "$TMP/etc/meshd/authority-secrets.json" 2>/dev/null || true

# 3. Clean up
rm -rf "$TMP"
```

## Restore procedure

1. Stop `meshd` if running:

   ```sh
   sudo systemctl stop meshd
   ```

2. Preserve the current (broken or suspect) data directory before replacing anything — never delete a corrupt `state.db` until you have saved a copy for investigation:

   ```sh
   sudo mv /var/lib/meshd /var/lib/meshd.broken-$(date -u +%Y%m%dT%H%M%SZ)
   sudo mv /etc/meshd /etc/meshd.broken-$(date -u +%Y%m%dT%H%M%SZ)
   ```

3. Extract the verified backup, preserving permissions:

   ```sh
   sudo tar -xpzf /secure/path/meshd-backup-<timestamp>.tar.gz -C /
   ```

   If restoring an online backup created with `sqlite3 .backup`, place it at `/var/lib/meshd/authority/state.db` and make sure no stale `state.db-wal` or `state.db-shm` files from the broken database remain in `/var/lib/meshd/authority/`.

4. Enforce ownership and required modes (`meshd` refuses private keys and `secrets_file` with any group/other permission bits, and `storage.Open` enforces `0600` on `state.db` and `0700` on its parent directory):

   ```sh
   sudo chown -R meshd:meshd /var/lib/meshd
   sudo chmod 0700 /var/lib/meshd /var/lib/meshd/keys /var/lib/meshd/authority
   sudo chmod 0600 /var/lib/meshd/keys/*.key /var/lib/meshd/authority/state.db
   sudo chmod 0644 /var/lib/meshd/keys/hy2.crt /var/lib/meshd/keys/public.json
   sudo chown meshd:meshd /etc/meshd/authority-secrets.json /etc/meshd/network_id 2>/dev/null || true
   sudo chmod 0600 /etc/meshd/authority-secrets.json 2>/dev/null || true
   ```

   If `/var/lib/meshd/extsub` or `/var/lib/meshd/node` exist, keep the directories at `0700` and files at `0600`.

5. Start `meshd` and check its logs:

   ```sh
   sudo systemctl start meshd
   sudo journalctl -u meshd -n 50 --no-pager
   ```

## What `meshd` does on corrupt state or failed migration

`meshd` refuses to start and does **not** overwrite or replace data when:

- `authority/state.db` is not a valid SQLite file, is truncated, or fails `PRAGMA integrity_check(5)` (`storage.Open` returns an error naming the path and instructing you to preserve the file and restore from a verified backup).
- `authority/state.db` has an incompatible `kv` table schema (`storage.Open` fails without modifying the table).
- `authority/state.db` passes SQLite integrity checks, but an `aum/` or `op/` value fails decoding/verification in `sync.OpenStorageStore` (`meshd run` returns an error naming `state.db` and leaves the record intact).
- Legacy directory-store migration (`importLegacyDirStorage`, which runs only when `state.db` is empty) fails to read a hex-named file or fails to commit its batch: the SQLite transaction rolls back, `state.db` stays empty, and the legacy files are left untouched.
- `node/anti_rollback.json` is corrupt alongside a missing or unusable `node/state.json`, or `node/state.json` fails verification against `box.key`, `network_id`, `node_id`, or `anti_rollback.json`.

To recover from a corrupt `state.db`, preserve the broken file and restore from a verified backup using the steps above. Do **not** delete `state.db` to "fix" startup errors unless you intentionally want to lose local state (and, for a multi-authority network, re-sync from peers).

## Rollback after a bad restore

Because step 2 moved the previous `/var/lib/meshd` and `/etc/meshd` aside rather than deleting them:

```sh
sudo systemctl stop meshd
sudo mv /var/lib/meshd /var/lib/meshd.failed-restore
sudo mv /etc/meshd /etc/meshd.failed-restore
sudo mv /var/lib/meshd.broken-<timestamp> /var/lib/meshd
sudo mv /etc/meshd.broken-<timestamp> /etc/meshd
sudo systemctl start meshd
```
