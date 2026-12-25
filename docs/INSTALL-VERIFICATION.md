# Install Documentation Verification

Verification of `server/docs/INSTALL.md` (and linked `server/docs/BACKUP.md`, `server/docs/KEY_ROTATION.md`, `server/deploy/install.sh`, `server/deploy/bootstrap-admin.sh`) for the MVP scenario: clean Linux VPS + Linux admin laptop + Linux client device.

- **Worktree / branch:** `server-install-verify` (`install-verify`, base `a19e182`)
- **Build environment:** umbrella `go.work`, `CGO_ENABLED=0`, `flock /tmp/meshvpn-build.lock nice -n 19 go build -p 2`, binaries built into a fresh `mktemp` directory (`/tmp/meshvpn-verify-bin.*`)
- **Runtime isolation:** temporary `HOME`, temporary `MESHD_ROOT`, temporary `meshctl` and `meshvpn` state directories; live `meshd` started only on `127.0.0.1` ports `18501` and `18503` (authority-only role) and stopped by its own PID. No real servers, host state, root privileges, firewall rules, systemd units, or TUN interfaces were touched.

## Result Table

| Step | Command / section | Verified how | Status |
|---|---|---|---|
| §1 | `./engine/third_party/fetch.sh` (engine sources prerequisite) | Checked `go.mod` `replace` directives and `Makefile` (`engine-src`) | **fixed** (missing from `INSTALL.md` §1) |
| §1 | `go build ... ./cmd/meshctl` (`core/`) | Ran build into `mktemp` dir (succeeded, 14 MB) | OK |
| §1 | `go build ... ./cmd/meshvpn` (`client/`) | Ran build into `mktemp` dir (succeeded, 68 MB) | **fixed** (missing from `INSTALL.md` §1) |
| §1 | `go build ... ./cmd/meshd` (`server/`) | Built with temporary `go.work` including `server-install-verify` (succeeded, 76 MB). Standalone `GOWORK=off` fails (`go: updates to go.mod needed`). | OK (with umbrella `go.work`) |
| §2 | `install.sh --dry-run` (all flags from §2) | Ran with `MESHD_ROOT` and `--authority-listen 127.0.0.1:18501` (`rc=0`) | OK |
| §2 | `install.sh` (non-dry-run, `MESHD_ROOT`) | Ran with `--role authority --authority-listen 127.0.0.1:18501 --firewall none --no-start`; generated keys, `config.json`, `api_paths`, `sub_paths`, `.install-manifest`, unit file; then exited `rc=1` at `systemctl daemon-reload` because container PID 1 is not systemd (`deploy/test.sh` stubs `systemctl`). | unverified (needs systemd host; `install.sh` flags verified in source) |
| §2 | `install.sh` `role=authority,node --entry`, `ufw`/`nft`, `useradd`/`chown`, `systemctl` | Verified against `deploy/install.sh` source and `deploy/test.sh` (not run as root) | OK (source verified) |
| §2 | `meshd init-keys --dir DIR --authority --authority-url URL` | Ran locally (`rc=0`); verified output fields match §2 example | OK |
| §3 | `bootstrap-admin.sh` (without `--device-box-key`) | Ran with temp `HOME` and `--offline` (`rc=0`); creates `--manual` device with **no** invite and **no** bundle, contradicting previous doc text | **fixed** (doc now states `--device-box-key` is required for invite/bundle) |
| §3 | `bootstrap-admin.sh` (with `--device-box-key`) | Ran with temp `HOME`/`--state-dir` and key from `meshvpn keygen --json` (`rc=0`); produced `authority-secrets.json` (`0600`), `network_id` (`0600`), `first-device.invite.json` (`0600`), `first-device.bundle`, and `meshvpn-invite:` URI | **fixed** (script hints for SSH port and `meshvpn up --bundle --network-id --device-id`) |
| §3 | `bootstrap-admin.sh` printed SSH tunnel hint | Previously hardcoded port `8443` regardless of `--authority-url` | **fixed** (now extracts port from `--authority-url`) |
| §3 | `bootstrap-admin.sh` printed `meshvpn up --bundle` hint | Previously omitted `--network-id` and `--device-id`, which fails on an un-enrolled device (`client/enroll/authority.go`) | **fixed** (now includes `--network-id` and `--device-id`) |
| §3 | `meshctl --offline profile add` ordering | Ran before `meshctl init` → failed (`workspace not initialized`); ran after `bootstrap-admin.sh` → succeeded (`rc=0`) | **fixed** (doc previously said to run before `bootstrap-admin.sh`) |
| §3 | `meshvpn keygen --json` | Ran with temp `--state-dir` (`rc=0`); returned `{"box_public_key":"..."}` | OK |
| §3 | `meshctl device add` / `device invite` / `bundle export` | Verified flags via `-h` and executed via `bootstrap-admin.sh` and standalone `bundle export` (`rc=0`) | OK |
| §3 | `meshvpn paths dump --bundle` (before vs after `profile add`) | Verified bundle without profile is smaller (1277 B) and bundle after `profile add` (1500 B) compiles a valid VLESS+Reality outbound (`seq=2`) | OK |
| §3 | `meshvpn up --bundle ... --network-id ... --device-id ...` | Verified flags via `-h` and `client/cmd/meshvpn/up.go` + `client/enroll/authority.go` (`ImportFileWithPin`); not run (needs root/TUN) | **fixed** (doc now notes `sudo` and matching state dir) |
| §3 | `meshctl sub export` (manual device) | Ran against `laptop1` manual device (`rc=0`); emitted base64 VLESS Reality URI | OK |
| §3 | `meshd renew-hy2-cert` (without and with `--force --json`) | Ran on copy of generated keys: `renewed=false` on fresh SAN cert; `renewed=true` with `--force`, keeping `hy2_public_key` and `hy2_spki_sha256` and rotating `hy2_cert_sha256` | OK |
| §3 | `hy2_masquerade` config fields | Verified against `config/config.go` and `engine/adapter.go` + `engine/masquerade.go` | OK (source verified) |
| §4 | `scp` / `ssh` / `chown` / `chmod` / `systemctl start meshd` | Not run (remote/root); flags and paths verified against `config/config.go` and `deploy/install.sh` | **fixed** (`admin@` vs `root@` inconsistency; note custom port/`--state-dir`) |
| §4 | `meshd run --config FILE` (authority-only on `127.0.0.1:18501`) | Started with PID recorded, logged `authority started`, served requests, stopped cleanly via `SIGTERM` | OK |
| §4 | `waiting for network_id` log behavior | Verified in `cmd/meshd/main.go:581` and `main_test.go` | OK (source verified) |
| §4 | `meshctl sync push` | Ran against live `127.0.0.1:18501` authority (`rc=0`, `aums=3 accepted=5`, URL secret path redacted) | OK |
| §4 | `meshctl status` | Ran against live `127.0.0.1:18501` authority (`rc=0`) | OK |
| §4 | `meshctl doctor` | Ran against live `127.0.0.1:18501` authority (`rc=0`; reported `[WARN] authority_list` not yet published) | OK |
| §4 | `meshvpn enroll <invite-file>` (against `127.0.0.1:18501`) | Ran with temp `--state-dir` (`rc=0`, `seq=1 status=updated`) | OK |
| §4 | Secret base paths (`api_paths`, `sub_paths`, `site_dir`) & 404 behavior | Verified in `config/paths.go`, `authority/router_test.go`, `authority/hardening_test.go`, and live `install.sh` config output | OK |
| §4 | Authority rate limit defaults table | Verified against `core/sync/limits.go` `DefaultRateLimits()` | OK |
| §5 | Option A `--node-authority` URL | Missing `/<vps1_api_path>` (new installs never serve root per ADR-0043) and assumed VPS 1 listens on `100.64.0.1:8443` instead of §2's `127.0.0.1:8443` | **fixed** |
| §5 | Option B `--authority-peer` and `meshctl authority add --url` | Missing `/<vps1_api_path>` / `/<vps2_api_path>` and note about VPS 1 listen address | **fixed** |
| §5 | `--public-sub-listen`, `--tls-cert-path`, `--tls-key-path`, hot reload | Verified in `config/config.go`, `deploy/install.sh`, `authority/tls_reload.go`, `authority/server.go:584` | OK (source verified) |
| §5 | `meshctl authority list/add/remove/publish` flags | Verified via `meshctl authority <sub> -h` | OK |
| §6 | `install.sh uninstall --dry-run` and `uninstall` | Ran with `MESHD_ROOT` (`rc=0`); removed binary, config, pending `network_id`/`authority-secrets.json`, keys, unit file, manifest, and empty dirs | OK |
| §6 | Two-hop `overlay` config JSON schema | Verified against `config/overlay.go` | OK (source verified) |
| Linked | `docs/BACKUP.md` (`meshd backup` / `meshd restore`) | Doc falsely stated `meshd` has no built-in backup subcommand. Ran `meshd backup` (`rc=0`, mode `0600`, 11 entries), `meshd restore` into a fresh dir (`rc=0`), started restored `meshd` on `127.0.0.1:18503`, verified `meshctl status` returned `OK` with identical `chain_head`/`ops_digest`, and stopped by PID. | **fixed** |
| Linked | `docs/KEY_ROTATION.md` (`SIGHUP` behavior) | Doc stated twice there is no `SIGHUP` handler; `cmd/meshd/main.go:257,276` traps `SIGHUP` and logs that it is ignored. | **fixed** |
| Linked | `deploy/test.sh` | Ran full suite after editing `bootstrap-admin.sh` | OK |

## Blockers That Would Stop a New User

### Fixed in this branch
1. **§3 `bootstrap-admin.sh` example omitted `--device-box-key`** while the text immediately below promised an invite URI and `./first-device.invite.json` — a new user got a `--manual` device with no invite and no bundle.
2. **§3 `meshctl --offline profile add` ordering was backwards** — running it before `bootstrap-admin.sh` fails immediately with `workspace not initialized ... (run 'meshctl init' first)`.
3. **`bootstrap-admin.sh` offline bundle hint omitted `--network-id` and `--device-id`**, which fails on an un-enrolled device (`enroll: client is not enrolled`). It also hardcoded SSH tunnel port `8443` instead of using the port from `--authority-url`.
4. **§5 Option A and Option B authority/peer URLs omitted the secret `/<api_path>` suffix** (ADR-0043) and assumed VPS 1 was reachable at `100.64.0.1:8443` even though §2 bound VPS 1 to loopback `127.0.0.1:8443` without an overlay section — causing immediate `404` or connection refused on VPS 2.
5. **§1 omitted `./engine/third_party/fetch.sh` and building `meshvpn`**, both required on a fresh clone for the rest of the guide.
6. **`docs/BACKUP.md` denied `meshd backup`/`meshd restore` existed**, contradicting `docs/INSTALL.md`, `docs/CONTROL_PLANE.md`, `docs/PILOT.md`, and `cmd/meshd/backup.go`.
7. **`docs/KEY_ROTATION.md` denied `SIGHUP` was trapped**, contradicting `cmd/meshd/main.go`.

### Remaining / out-of-scope observations (not modified here)
1. **Standalone `server/` build fails without umbrella `go.work`:** running `GOWORK=off go build` in `server-install-verify/` fails with `go: updates to go.mod needed; to update it: go mod tidy`. Building through the umbrella `go.work` works.
2. **No root-key recovery in the documented flow:** `INSTALL.md` §3 already notes plainly that `bootstrap-admin.sh` creates zero recovery keys and `owner.key` must be backed up separately.
3. **`install.sh` with `MESHD_ROOT` still calls `systemctl daemon-reload` / `enable`:** on non-systemd environments (containers/WSL), it exits non-zero before printing the public identity block. (`uninstall` already guards `systemctl` calls.)
4. **Second-device enrollment on single combined `authority,node` VPS:** `INSTALL.md` §3 accurately documents that `meshvpn enroll` cannot reach the loopback-only authority from a second device and gives the offline bundle path instead.
5. **`meshctl doctor` warns `authority_list: no AuthorityList published`** immediately after bootstrap until an admin runs `meshctl authority publish` (non-blocking warning, good to be aware of).
6. **Full `meshvpn up` / `systemctl` / `ufw` / `nft` / two-VPS overlay link** were not executed because they require root, network changes, or remote servers.
