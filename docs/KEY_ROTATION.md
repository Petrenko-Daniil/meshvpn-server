# Server Key Rotation (`meshd`)

This document describes what `server/` actually supports for rotating each key, certificate, and secret read by `meshd`, strictly based on `server/keys`, `server/config`, `server/authority`, `server/node`, and `server/cmd/meshd`.

## Summary

| Material | File / config field | Rotation supported in `server/`? | Reload behavior |
|---|---|---|---|
| Public subscription TLS cert/key | `authority.tls_cert_path`, `authority.tls_key_path` | **Yes** | Automatic hot reload (checked at most every 5s on TLS handshake). No restart. |
| Control-plane Ed25519 TLS leaf cert | in-memory only (derived from `sign.key`) | **Automatic** (same `sign.key`) | Reissued in memory within 30 days of 365-day expiry. Does **not** re-read `sign.key`. |
| Hysteria2 certificate (same `hy2.key`) | `hy2.crt` (`public.json` updated) | **Yes** (`meshd renew-hy2-cert`) | Restart required. |
| Hysteria2 private key | `hy2.key` | **No dedicated command** (manual key replacement + `renew-hy2-cert --force`) | Restart required. No dual-key overlap. |
| Reality X25519 key | `reality.key` | **No** (no subcommand, no dual-key overlap) | Restart required. |
| AmneziaWG X25519 key | `awg.key` | **No** (no subcommand, no dual-key overlap) | Restart required. |
| Overlay X25519 key | `overlay.key` | **No** (no subcommand, no dual-key overlap) | Restart required (rebuilds meshbox, drops sessions). |
| Node / authority identity key | `sign.key` | **No** (derives `node_id`; pinned by peers) | Restart required. Changing it creates a new identity. |
| Node bundle decryption key | `box.key` | **No** (no subcommand, no dual-key overlap) | Restart required. Breaks existing `node/state.json`. |
| Authority issuer key | `issuer.key` | **No** (single key loaded; no subcommand) | Restart required. |
| `sub_secret_hex` | `authority.secrets_file` / `authority.secrets` | **Partial** (one previous gen via `prev_sub_secret_hex` + grace window) | Restart required. |
| `extsub_secret_hex` | `authority.secrets_file` / `authority.secrets` | **Partial** (one previous gen via `prev_extsub_secret_hex`) | Restart required. |
| `cred_secret_hex` | `authority.secrets_file` / `authority.secrets` | **Partial** (one previous gen via `prev_cred_secret_hex` + grace window) | Restart required. |
| `pseudo_secret_hex` | `authority.secrets_file` / `authority.secrets` | **No grace period** (not generation-scoped; no `prev_pseudo_secret_hex` specified) | Restart required. |

> **Warning:** Do **not** run `meshd init-keys --dir DIR --force` to rotate a single key. `--force` overwrites **every** key file in `DIR` (`sign.key`, `box.key`, `reality.key`, `awg.key`, `overlay.key`, `hy2.key`, `hy2.crt`, `public.json`, and `issuer.key` when `--authority` is passed). That changes `node_id`, invalidates peer/node pins, and prevents decrypting existing `node/state.json`.

## Reload and signals

- `meshd run` traps `SIGINT`, `SIGTERM`, and `SIGHUP`. `SIGHUP` is caught and ignored (so the default OS disposition does not terminate the daemon; it logs `"SIGHUP received; ignoring (config reload requires restart; TLS certs auto-reload)"`). There is **no** hot reload for `config.json`, `key_dir`, or `authority-secrets.json`.
- `keys.LoadKeys` and `config.LoadAuthoritySecretsFile` run once at process startup. Both reject any private file whose permissions have group or other bits set (`mode & 0o077 != 0`; use `0600`).
- Only `authority.tls_cert_path` / `authority.tls_key_path` reload automatically while `meshd` is running (`fileCertReloader` in `server/authority/tls_reload.go`).

---

## 1. Public subscription TLS cert/key (`authority.tls_cert_path`, `authority.tls_key_path`)

Supported with automatic hot reload. `fileCertReloader` checks file `mtime` and `size` at most once every 5 seconds on incoming TLS handshakes. If loading the new pair fails, `meshd` logs a warning (`authority: reload public tls cert failed, keeping previous`) and keeps serving the previous valid certificate.

**Rotate:**

1. Back up the current cert and key:

   ```sh
   cp -p "$TLS_CERT" "$TLS_CERT.bak"
   cp -p "$TLS_KEY" "$TLS_KEY.bak"
   ```

2. Stage the new cert and key on the same filesystem, set mode (`0644` cert, `0600` key), and atomically rename them into place (`mv`).
3. Wait at least 5 seconds and make a TLS connection to `authority.public_sub_listen_addr` to trigger and verify the reload. No restart is required.

**Rollback:**

Move `$TLS_CERT.bak` and `$TLS_KEY.bak` back into place (ensure `mtime` or `size` differs from the bad pair if swapped within the same filesystem timestamp tick). Wait at least 5 seconds and verify with a TLS handshake, or restart `meshd`.

---

## 2. Control-plane Ed25519 TLS leaf cert

When `authority.listen_addr` serves TLS (and a loopback `authority.public_sub_listen_addr` when `tls_cert_path`/`tls_key_path` are empty; non-loopback `authority.public_sub_listen_addr` requires both files), `ed25519CertReloader` builds a self-signed X.509 certificate in memory from the `sign.key` loaded at startup. It is valid from `now - 1h` to `now + 365d` and is automatically reissued in memory once within 30 days of `NotAfter`.

No files on disk are read or written, and no operator action is needed for leaf renewal. Replacing `sign.key` on disk does **not** trigger reissue; see section 5.

---

## 3. Hysteria2 certificate (`hy2.crt`, keeping `hy2.key`)

Supported via `meshd renew-hy2-cert`. It keeps `hy2.key`, `hy2_public_key`, and `hy2_spki_sha256` unchanged, re-issues `hy2.crt` (`0644`) with a fresh neutral per-install DNS name (chosen from several hostname shapes with suffixes such as `.internal`, `.local`, `.lan`, `.localdomain`, `.home.arpa`, or a single-label hostname) as CN and DNS SAN, and updates `public.json` if present.

Without `--force`, it is a no-op (`renewed=false`) when `hy2.crt` already has a non-legacy DNS SAN and matches `hy2.key`. Legacy certificates without a SAN or with a project-specific name (`meshvpn-hy2`) are re-issued automatically.

**Rotate:**

1. Back up `hy2.crt` and `public.json` (if present):

   ```sh
   cp -p /var/lib/meshd/keys/hy2.crt /var/lib/meshd/keys/hy2.crt.bak
   [ -f /var/lib/meshd/keys/public.json ] && cp -p /var/lib/meshd/keys/public.json /var/lib/meshd/keys/public.json.bak
   ```

2. Re-issue `hy2.crt` (omit `--force` when migrating a legacy CN-only cert; add `--force` to re-issue an already-valid SAN cert):

   ```sh
   sudo -u meshd meshd renew-hy2-cert --dir /var/lib/meshd/keys --force --json
   ```

3. `hy2_cert_sha256` changes. Update the node record via `meshctl node add` (same flags, new `--hy2-cert-sha256`) and push state so clients pinning the leaf certificate (`pinSHA256`) accept the new certificate.
4. Restart `meshd` so `LoadKeys` reads the new `hy2.crt`:

   ```sh
   sudo systemctl restart meshd
   ```

**Rollback:**

Restore `hy2.crt.bak` (and `public.json.bak` if present), republish the previous `hy2_cert_sha256` if you already updated the node record, and restart `meshd`.

---

## 4. `hy2.key`, `reality.key`, `awg.key`, `overlay.key`

**Not supported as built-in `meshd` commands.** `server/` has no per-key rotation subcommand and no dual-key overlap (`LoadKeys` reads one private file per key ref: `hy2/tls`, `reality/0`, `awg/0`, `overlay/0`).

If you must manually replace one of these files (losing compatibility with the old key immediately upon restart):

- **Encoding and permissions** (all must have mode `0600` before `meshd` starts):
  - `reality.key`: X25519 private scalar, **base64 raw URL encoding** (no padding) + newline.
  - `awg.key`: X25519 private scalar, **base64 standard encoding** + newline.
  - `overlay.key`: X25519 private scalar, **base64 standard encoding** + newline.
  - `hy2.key`: ECDSA P-256 private key, PEM block type **`EC PRIVATE KEY`**.
- **Steps:** back up the existing key dir, atomically replace the single key file with mode `0600`, and:
  - For `hy2.key`: while the existing `hy2.crt` file is still present, run `meshd renew-hy2-cert --dir /var/lib/meshd/keys --force` so `hy2.crt` and `public.json` match the new `hy2.key` (note: `renew-hy2-cert` returns an error if `hy2.crt` does not exist). Update `hy2_cert_sha256` and `hy2_public_key` in the node record.
  - For `reality.key`, `awg.key`: update the node record with the new public key (`public.json` is not updated automatically by `meshd` for these keys).
  - For `overlay.key`: update `overlay.nodes[].public_key` in `config.json` on every authority and chain node (`public.json` is not updated automatically). Changing overlay configuration rebuilds meshbox and ends live sessions.
- Restart `meshd`.

**Rollback:** restore the backed-up file(s) with mode `0600` (and `hy2.crt`/`public.json` for Hysteria2), restore the previous public key in the node record / `config.json`, and restart `meshd`.

---

## 5. `sign.key`, `box.key`, and `issuer.key`

**Rotation is not supported in `server/`.**

- **`sign.key`** (32-byte Ed25519 seed, lowercase hex, `0600`): `node_id` is derived from `sign.key`'s public key. Peer authorities and nodes pin `node_id` and/or `sign_key` in `config.json`. Changing `sign.key` produces a different `node_id`; provision a new node/authority identity instead of rotating this file in place.
- **`box.key`** (32-byte X25519 private key, lowercase hex, `0600`): used to verify and decrypt persisted `node/state.json`. There is no dual-key loading; changing `box.key` causes `node/state.json` verification to fail on startup.
- **`issuer.key`** (32-byte Ed25519 seed, lowercase hex, `0600`, required for `authority` role): `LoadKeys` loads a single `issuer.key`, and `authority/leases.go` signs `AwgLease` ops with it. There is no `meshd` rotation command or dual-issuer support. Trust-chain admission/revocation of issuer keys is performed outside `server/` via `meshctl`; any manual swap requires backing up `issuer.key`, replacing it with mode `0600`, and restarting `meshd`.

**Rollback (if manually swapped):** stop `meshd`, restore the backed-up key file with mode `0600`, and restart `meshd`.

---

## 6. Authority secrets (`authority.secrets_file` / `authority.secrets`)

Secrets are loaded once at startup (`cmd/meshd/main.go`); there is **no** hot reload (`SIGHUP` is caught and ignored with a log message). `authority.secret_gen` in `config.json` and `secret_gen` in `secrets_file` must not conflict when both are non-zero.

All secret hex values are 64 lowercase hex characters (32 bytes). `secrets_file` must have mode `0600` (no group/other bits).

### Fields with previous-generation overlap

- **`cred_secret_hex` / `prev_cred_secret_hex`** (+ `g_rotated_at_unix`, `g_grace_sec`): when `secret_gen >= 1` and `prev_cred_secret_hex` is set, `authority/default_compiler.go` seals `K_N[g-1]` alongside `K_N[g]` into node bundle `NodeKeys` (and populates `CredSecrets[g-1]`) only while `now < g_rotated_at_unix + g_grace_sec`. Nodes delete `K_N[g-1]` once `now >= g_rotated_at_unix + g_grace_sec` (`node/daemon.go`), and `g_grace` does not apply to `awg` (ADR-0030).
- **`sub_secret_hex` / `prev_sub_secret_hex`** (+ `g_rotated_at_unix`, `g_grace_sec`): `authority/token_index.go` accepts `prev_sub_secret_hex` for generation `secret_gen - 1` only when `secret_gen >= 1`, `g_grace_sec > 0`, and `g_rotated_at_unix <= now < g_rotated_at_unix + g_grace_sec`.
- **`extsub_secret_hex` / `prev_extsub_secret_hex`**: `LookupExtsubSecret` returns `prev_extsub_secret_hex` when queried for generation `secret_gen - 1` (`secret_gen >= 1`).

### Fields without previous-generation overlap in `meshd`

- **`pseudo_secret_hex`**: **Not supported.** By design `pseudo_secret` has no generation `g` and does not rotate with `RotateSecret` (ADR-0004, `CONTROL_PLANE.md` §4.8/§5.1a); no `prev_pseudo_secret_hex` field is specified in `spec/`, docs, or ADRs, and none exists in `core/`, `config/`, or `authority/`.

### Rotate (for `authority-secrets.json`)

1. Back up the current file with restricted permissions:

   ```sh
   umask 077
   cp -p /etc/meshd/authority-secrets.json /etc/meshd/authority-secrets.json.bak
   ```

2. On the admin laptop, run `meshctl authority secrets rotate --grace-sec SECONDS` once,
   then `meshctl authority secrets export --out NEW_FILE`. Grace starts at rotation and
   defaults to zero. During grace the export includes `prev_cred_secret_hex` and
   `prev_sub_secret_hex` with the rotation time and grace duration. For `secret_gen > 0`,
   it also includes `prev_extsub_secret_hex` for exactly `secret_gen - 1` by default,
   even after grace. An authority may have sources or seat profiles missing from the
   local journal. Keeping this key does not extend device credential or subscription URL grace.
   Install the file as `/etc/meshd/authority-secrets.json` on each remaining authority
   with mode `0600` and owner `meshd:meshd`. Remove `authority.secret_gen` from
   `config.json` or set it to match the export.
3. Restart `meshd`:

   ```sh
   sudo systemctl restart meshd
   ```

4. After grace, export again to a fresh file to omit the previous credential and
   subscription URL keys. Before rotating again, sync with all authorities and replace
   any external sources or seat profiles that still need `secret_gen - 1`. Once sync
   confirms none remain, you can add `--drop-prev-extsub` to the export command to
   omit the previous external subscription key. The CLI warns when dropping it.
   Install the new export and restart `meshd` again.

### Rollback

```sh
sudo cp -p /etc/meshd/authority-secrets.json.bak /etc/meshd/authority-secrets.json
sudo chown meshd:meshd /etc/meshd/authority-secrets.json
sudo chmod 0600 /etc/meshd/authority-secrets.json
sudo systemctl restart meshd
```
