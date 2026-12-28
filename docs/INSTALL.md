# MeshVPN 15-Minute Network Install Guide

This guide walks through setting up a private MeshVPN network in ~15 minutes with:
- **Admin laptop** running `meshctl` (holds `owner.key` and `master_secret` — never copied to servers).
- **VPS 1** (`192.0.2.10` / `2001:db8::10`) running `meshd` as a combined `authority,node`.
- **Optional VPS 2** (`192.0.2.20` / `2001:db8::20`) added as a second authority and/or node.

All examples below use RFC 5737 / RFC 3849 documentation IP addresses and placeholder keys.

---

## 1. Build binaries

From the umbrella workspace root (using `go.work`). On a fresh clone, fetch the pinned engine sources once first:

```sh
./engine/third_party/fetch.sh   # or: make engine-src

# Admin laptop CLI
cd core && CGO_ENABLED=0 go build -trimpath -o ../bin/meshctl ./cmd/meshctl

# Client CLI (needed for device key generation and enrollment)
cd ../client && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -tags 'with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor' \
  -o ../bin/meshvpn ./cmd/meshvpn

# Server daemon (Linux amd64)
cd ../server && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -tags 'with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor' \
  -o ../bin/meshd ./cmd/meshd
```

Copy `bin/meshd`, `server/deploy/install.sh`, and `server/deploy/meshd.service` to VPS 1. Keep `bin/meshctl` and `server/deploy/bootstrap-admin.sh` on your laptop, and copy `bin/meshvpn` to each Linux client device.

---

## 2. Install VPS 1 in one pass (`authority,node`)

Per ADR-0031 §2.5, when an authority runs on a public `entry` node, its control-plane listener **must** bind to loopback (`127.0.0.1:8443`) or the node overlay address (`100.64.0.1:8443`), never a public IP.

Preview every step first with `--dry-run`:

```sh
sudo ./install.sh --dry-run \
  --binary ./meshd \
  --role authority,node \
  --entry \
  --overlay-addr 100.64.0.1 \
  --authority-listen 127.0.0.1:8443 \
  --port 443/tcp \
  --port 8443/udp
```

Run the installer once (no `--network-id` needed):

```sh
sudo ./install.sh \
  --binary ./meshd \
  --role authority,node \
  --entry \
  --overlay-addr 100.64.0.1 \
  --authority-listen 127.0.0.1:8443 \
  --port 443/tcp \
  --port 8443/udp
```

What `install.sh` does in this single pass:
- Verifies none of the requested ports (`127.0.0.1:8443`, `443/tcp`, `8443/udp`) are already in use.
- Creates system user/group `meshd`, `/etc/meshd`, and `/var/lib/meshd`.
- Installs `/usr/local/bin/meshd` (`0755`) and runs `meshd init-keys --dir /var/lib/meshd/keys --authority --json` (generating an issuer key plus two independent secret base paths: `api_path` and `sub_path`, per ADR-0043).
- Writes `/etc/meshd/config.json` (mode `0640`, owner `root:meshd`) with `authority.api_paths`, `authority.sub_paths`, referencing `/etc/meshd/network_id` (`network_id_file`) and `/etc/meshd/authority-secrets.json` (`secrets_file`). On combined `authority,node` installs, `node.authorities[0].url` includes the generated API base path.
- Installs and enables the hardened systemd unit `/etc/systemd/system/meshd.service` (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `StateDirectory=meshd`, `CAP_NET_BIND_SERVICE` + `CAP_NET_ADMIN` only).
- Opens only `443/tcp` and `8443/udp` in `ufw` (if active) or its own `nftables` table `inet meshd` (never flushing existing rules).
- Prints `authority_listen`, `authority_api_path`, `authority_url`, `authority_sub_path`, `sub_url`, and all public keys in lowercase hex (`node_id`, `sign_key`, `box_key`, `issuer_key`, `reality_public`, `awg_public`, `overlay_public`, `hy2_cert_sha256`, `hy2_public_key`, `hy2_spki_sha256`).

**Reinstalling or upgrading.** The installer keeps existing JSON settings unless you supply the corresponding flags. Repeatable peer and path flags replace the whole list. When rotating the local authority URL, the installer also updates a matching first local node endpoint and keeps its pins. Use the same `--config-dir` on subsequent installs and uninstall.

The installer stores its private manifest at `/etc/meshd/.install-manifest` (root, `0600`). Keep the configuration directory owned by `root:meshd` with mode `0750` and restrict the service group to the daemon. The daemon can read `config.json` through that group, including any inline secrets. Prefer a separate `0600` secrets file.

For an older installation with daemon-owned configuration, stop the service and restore reviewed configuration in a fresh root-controlled directory with the permissions above before upgrading. Keep the network ID and secrets files readable by the service. Never copy the legacy manifest from the data directory. A managed systemd unit lets the installer recognize the reviewed config. The new manifest cannot reconstruct ownership of older keys, accounts, pending files or firewall rules. Review those separately on uninstall.

Example output (fake values):

```text
authority_listen=127.0.0.1:8443
authority_api_path=/EgijRRW-by_G5ho4L5LHkQ
authority_url=https://127.0.0.1:8443/EgijRRW-by_G5ho4L5LHkQ
authority_sub_path=/d20tt69Cm5yw19K_nqWkBQ
sub_url=https://127.0.0.1:8443/d20tt69Cm5yw19K_nqWkBQ/v1/sub
node_id=1111111111111111111111111111111111111111111111111111111111111111
sign_key=2222222222222222222222222222222222222222222222222222222222222222
box_key=3333333333333333333333333333333333333333333333333333333333333333
issuer_key_id=4444444444444444444444444444444444444444444444444444444444444444
issuer_key=5555555555555555555555555555555555555555555555555555555555555555
reality_public=8888888888888888888888888888888888888888888888888888888888888888
awg_public=9999999999999999999999999999999999999999999999999999999999999999
overlay_public=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
hy2_cert_sha256=6666666666666666666666666666666666666666666666666666666666666666
hy2_public_key=3059301306072a8648ce3d020106082a8648ce3d030107034200...
hy2_spki_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

---

## 3. Bootstrap the network on your laptop

Run `bootstrap-admin.sh` on your **admin laptop** (`owner.key` stays on the laptop; never copy it to the VPS):

```sh
export MESHCTL_PASSPHRASE="choose-a-strong-passphrase"

./bootstrap-admin.sh \
  --meshctl ./bin/meshctl \
  --offline \
  --network-name my-mesh \
  --authority-url https://127.0.0.1:8443/EgijRRW-by_G5ho4L5LHkQ \
  --sign-key 2222222222222222222222222222222222222222222222222222222222222222 \
  --box-key 3333333333333333333333333333333333333333333333333333333333333333 \
  --issuer-key 5555555555555555555555555555555555555555555555555555555555555555 \
  --roles authority,entry,exit \
  --node-overlay 100.64.0.1 \
  --endpoint "ref=vps1-v4,addr=192.0.2.10,port=443,profile=reality" \
  --reality-key 8888888888888888888888888888888888888888888888888888888888888888 \
  --reality-short-id 0102 \
  --hy2-cert-sha256 6666666666666666666666666666666666666666666666666666666666666666 \
  --hy2-pubkey 3059301306072a8648ce3d020106082a8648ce3d030107034200... \
  --user-name alice \
  --device-label laptop \
  --device-kind linux \
  --secrets-out ./authority-secrets.json \
  --network-id-out ./network_id
```

**No root-key recovery today.** The command above does not pass `--recovery`, so `meshctl init`
generates zero recovery keys. `owner.key` (step 1) is the network's entire root of trust: if it is
lost or compromised, there is currently no way to ever sign a new chain mutation for this network
again (new devices, revocations, key rotation) — already-enrolled devices keep working, but the
network can never change. ADR-0045 proposes a recovery-key quorum for this; it is not yet
implemented. `meshd backup`/`meshd restore` ([BACKUP.md](BACKUP.md), `docs/CONTROL_PLANE.md` §7) backs up the *server's*
own state (`key_dir`, `data_dir`, the authority secrets file) and does not cover `owner.key` at
all, by design, since `owner.key` must never leave the admin laptop (see above). The only
mitigation available right now is to back up `owner.key` separately yourself — an ordinary,
securely stored copy of the file on the admin laptop — since nothing server-side can substitute
for it.

This runs:
1. `meshctl init` (creates offline `owner.key`, admin key, and `Network` op; prints `network_id`, e.g. `7777...`)
2. `meshctl authority add` (pins `sign_key`)
3. `meshctl key add --authority-issuer` (admits `issuer_key` on the trust chain)
4. `meshctl node add`
5. `meshctl user add`
6. `meshctl device add`
7. `meshctl authority secrets export --out ./authority-secrets.json` (derives `cred_secret`, `pseudo_secret`, and `sub_secret` into a `0600` JSON file without printing secrets)
8. `meshctl device invite` and `meshctl bundle export` (when `--device-box-key` is supplied; manual devices use `meshctl sub export`)

To get an enrollment invite and offline bundle for the first device in this same step, first run `meshvpn keygen --json` on that device and pass `--device-box-key <box_public_key>` to `bootstrap-admin.sh`. Without `--device-box-key`, the command above creates a **manual** device (`--manual`) and prints no invite and exports no bundle (use `meshctl sub export` for manual devices).

When `--device-box-key` is supplied, the device invite is printed as a `meshvpn-invite:` URI and written to `./first-device.invite.json` (mode `0600`, `--invite-out`), and the offline bundle is written to `./first-device.bundle` (`--bundle-out`). The invite carries the device's `bundle_token`, a bearer secret: hand it only to the device owner. For later devices: `meshctl device invite --device <device_id> [--out FILE]`.

**On the single combined `authority,node` VPS of section 2, `meshvpn enroll '<invite>'` only works on the admin's own laptop (through the SSH tunnel of section 4).** Per ADR-0031 §2.5 the authority's control-plane listener is bound to loopback (`127.0.0.1:8443`) whenever it runs on a public-facing `entry` node, and `install.sh` refuses `--public-sub-listen` on an entry node (section 5's public subscription listener needs a separate, non-entry authority). So there is no `--client-authority-url` a second device could reach: the loopback address answers only on the VPS itself, and the public IP has nothing listening on that port. Do not tell a second device to `meshvpn enroll` against the public IP; it will time out.

**Enroll a second device offline instead**, with no network path to the authority at all:

1. On the second device, generate its own device key (never shared, never leaves the device) and send only the printed public key to the admin out-of-band (chat, QR code, a copied line — any channel; the key is public):
   ```sh
   meshvpn keygen --json
   # {"box_public_key": "<64-hex>"}
   ```
2. On the admin laptop, register the device with that key, then export its invite and a signed bundle for it (all three commands run entirely against the admin's local `meshctl` state; none of them needs to reach the VPS over the network beyond the one `device add` call, which only needs *the admin's* access, not the second device's):
   ```sh
   ./bin/meshctl device add --user <user_id> --box-key <device_box_public_key> \
     --kind linux --label phone --json
   # {"device_id": "<hex>", ...}

   ./bin/meshctl device invite --device <device_id> --out ./device2-invite.json
   ./bin/meshctl bundle export --audience device --id <device_id> --out ./device2.bundle
   ```
3. Copy only `device2.bundle` to the second device (the invite JSON is not needed for this path; keep it only if you want the `network_id`/`device_id`/`bundle_token` it records). Any out-of-band transport works: the bundle is signed and the device's own key already encrypts its credentials inside it, so the transport does not need to be secret or trusted.
4. On the second device, bring the tunnel up directly from the bundle file (as root/`sudo` on Linux, using the same state directory where `meshvpn keygen` created `device.key`) — this never calls the authority's HTTP API:
   ```sh
   sudo meshvpn up --bundle ./device2.bundle \
     --network-id <network_id> --device-id <device_id>
   ```
   `--network-id` and `--device-id` are only needed this first time, to pin what the bundle is allowed to enroll into; once `meshvpn up` has verified and installed it, later runs of `meshvpn up` (and the background bundle updater) use the stored state and need neither flag nor `--bundle` again. The background updater then tries to reach an authority for newer bundles on its own schedule and degrades gracefully (it logs and retries) when none of the device's known authority addresses are reachable — the already-installed bundle keeps the device connected either way; see "Devices that were offline during the move" below for the same behavior during an authority migration.

This is the same `--bundle`/`--network-id`/`--device-id` path `meshvpn up` already documents in its own `-h` output; it needs no code change, only using it instead of `enroll` for devices that cannot reach the authority. Use plain `meshvpn enroll '<invite>'` only for a device that truly can reach an authority address directly (a second, non-loopback authority per section 5, or the admin's own SSH-tunneled session).

*(Transport profiles are required so exported bundles and subscriptions include endpoints. `meshctl --offline profile add` requires an initialized workspace: either add profiles right **after** `bootstrap-admin.sh` — and re-run `meshctl bundle export` if you already exported a bundle — or run `meshctl init` first, then `meshctl --offline profile add`, and then `bootstrap-admin.sh`, which reuses the existing workspace. For example: `meshctl --offline profile add --id reality --protocol vless --param security=reality --param sni=www.example.com`. `profile add` accepts only the parameter keys of `spec/bundle/README.md` §4.2.2 for the protocol; values that belong to the node are set with `meshctl node add` instead: Reality short ids with `--reality-short-id`, and AmneziaWG obfuscation (`jc`, `jmin`, `jmax`, `s1`, `s2`, `h1`..`h4`) with `--awg-obfs key=value`, because `meshd` reads them from the node record only.)*

**Hysteria2 server name.** Each node's self-signed `hy2.crt` carries a random, neutral per-install DNS name chosen from several shapes (using neutral suffixes such as `.internal`, `.local`, `.lan`, `.localdomain`, `.home.arpa`, or a single-label hostname) as its Common Name and its only DNS subjectAltName (no project name). Hysteria2 profiles are authenticated by the `pinSHA256` / SPKI pin, not by the name: when a pin is set, the client skips the certificate chain and server-name checks and accepts the node only if the leaf public key matches the pin. The `sni` value is therefore not checked by pinned clients. It is sent in clear in the first QUIC packet, so an on-path filter can read it. Set a neutral name on the profile, for example `--param sni=www.example.com`. This needs no wire format change. Do not use an empty `sni` as a workaround: it falls back to the server address and is not tested. Older installs whose `hy2.crt` carries the legacy `meshvpn-hy2` name can migrate via `meshd renew-hy2-cert`, which keeps `hy2.key`, `hy2_public_key`, and `hy2_spki_sha256` unchanged (update the node's `--hy2-cert-sha256` afterwards).

**Hysteria2 masquerade (optional).** Off by default: unauthenticated HTTP/3 probes to a Hysteria2 listener receive a plain `404`, as from many other Hysteria2 servers. To serve a site instead, set `"hy2_masquerade": {"enabled": true, "dir": "/path/to/static-site"}` under `"node"` in `config.json`. `dir` is required, must be an absolute path and should contain `index.html`, readable by the `meshd` user. There is no built-in page: use content of your own, different on each node, because identical pages identify the nodes. Everything in `dir` is public, so never point it at a directory with keys or data. Dotfiles, symlinks inside `dir` and directory listings are not served (`dir` itself may be a symlink). If the directory or `index.html` is missing or unreadable, `meshd` logs a warning and answers `404`; user changes still apply. No client or wire format changes are needed.

**Key directories created before SANs were added (issue #21).** Older `hy2.crt` files carry only a Common Name, which current clients reject (`x509: certificate relies on legacy Common Name field, use SANs instead`); `meshd run` logs a warning for them. Re-issue the certificate from the existing key:

```sh
sudo -u meshd meshd renew-hy2-cert --dir /var/lib/meshd/keys
```

It does nothing (`renewed=false`) when the certificate already has the SAN. `hy2_public_key` and `hy2_spki_sha256` stay the same, but `hy2_cert_sha256` changes: re-publish the node record with `meshctl node add` (same flags, new `--hy2-cert-sha256`) and restart `meshd`, or clients that pin the leaf certificate (`pinSHA256` in `hysteria2://` links) reject the node.

---

## 4. Copy secrets file, start `meshd`, and push initial state

Copy the exported `authority-secrets.json` and `network_id` to VPS 1, fix ownership/mode, and start `meshd`:

```sh
scp ./authority-secrets.json ./network_id root@192.0.2.10:/etc/meshd/
ssh root@192.0.2.10 'chown meshd:meshd /etc/meshd/authority-secrets.json /etc/meshd/network_id && chmod 0600 /etc/meshd/authority-secrets.json && systemctl start meshd'
```

*(If `meshd` was started earlier before `/etc/meshd/network_id` existed, `meshd run` logs `"waiting for network_id"` and begins serving automatically once `authority-secrets.json` and `network_id` are in place.)*

On your laptop, open an SSH tunnel to the loopback authority listener (using the port from `authority_listen` if not `8443`), push all locally created AUMs and ops (`Genesis`, `AddKey`, `Network`, `Node`, `User`, `Device`, `TransportProfile`), and verify health (pass `--state-dir` if you used a non-default one in section 3):

```sh
ssh -N -L 8443:127.0.0.1:8443 root@192.0.2.10 &
./bin/meshctl sync push
./bin/meshctl status
```

### Secret base paths and static site (ADR-0043)

New authority installs generate two independent secret base paths (`authority.api_paths` and `authority.sub_paths`), each `/` followed by 22 unpadded base64url characters (16 CSPRNG bytes), and never serve the root:

- **API path** (`{api}/v1/...`): all authority API endpoints (main listener only).
- **Subscription path** (`{sub}/v1/sub` and `{sub}/v1/sub/{token}`): `GetSubscription` (served on both the main listener and `public_sub_listen_addr`).
- **Site requests** (everything outside those paths, compared raw without percent-decoding, cleaning, or redirects): answered only by the operator's static site at `authority.site_dir` (absolute path; dotfiles, symlinks below `site_dir`, and directory listings are refused), or a plain `404` (`text/plain; charset=utf-8`, body `404 page not found\n`) for every path and method when `site_dir` is unset or unreadable. No API status codes, headers, rate limits, or redirects are emitted for site requests.

`install.sh` accepts repeatable `--api-path PATH`, repeatable `--sub-path PATH`, and `--site-dir DIR`. On reinstall, existing `api_paths`, `sub_paths`, and `site_dir` values in `config.json` are preserved. You can also generate paths manually with `meshd init-keys --dir DIR --authority [--authority-url https://host:port]`; generated paths are printed on stdout and are not written to world-readable `public.json`.

**Redaction.** `meshd` redacts authority URLs to `scheme://host[:port]` in logs and error messages.

**Rotation.** Both `authority.api_paths` and `authority.sub_paths` accept a list (current first). Add the new path while keeping the old one, update callers (`node.authorities`, `authority.peers`, invites, subscription links), and remove the old path after the transition.

**Existing configs without `api_paths`/`sub_paths`.** If an existing `config.json` omits `api_paths` or `sub_paths`, `meshd` keeps serving at the root and logs a warning at startup (and `install.sh` preserves the omission on reinstall with a warning). To migrate, add the new secret path alongside `""` (e.g. `["/new...", ""]`), update callers, then remove `""`.

### Authority rate limits

The authority rate-limits every endpoint with per-caller token buckets (`spec/proto/authority/README.md` §6.2). Defaults:

| Endpoint | Used by | Limit (per caller) |
|---|---|---|
| `SubmitOp` | `meshctl` ops (`node add`, `user add`, ...) | 60/min, burst 20 per admin key (300/min, burst 50 per peer authority) |
| `SyncDigest` / `SyncOps` | `meshctl sync push`, peer authorities, nodes | 120/min, burst 30 |
| `GetBundle` | `meshvpn enroll`, `meshvpn bundle update`, nodes | 30/min, burst 5 per device or node |
| `GetSubscription` | third-party clients (`/v1/sub/...`) | 30/min, burst 5 per token and per source IP |
| `Health` | `meshctl status` | 60/min, burst 15 |

A caller over its limit gets `HTTP 429 Too Many Requests` (`rate_limited`) with a `Retry-After` header in seconds. Fast retry loops are what hit it: re-running `meshvpn bundle update` or `meshvpn enroll` more than a few times in a row, scripting `meshctl status` in a tight loop, or a third-party client refreshing its subscription every few seconds. Back off instead of retrying at once: wait at least `Retry-After`, then double the pause on each further `429`. Retrying before `Retry-After` has passed only produces more `429`s. A `429` says nothing about the health of the authority; `meshctl status` from another admin key or a minute later shows it.

---

## 5. Add a second authority or node (VPS 2)

### Option A: Regular `node` (no authority role)

On VPS 2 (`192.0.2.20` / `2001:db8::20`), install with `--role node` pointing at VPS 1's overlay authority URL — **including VPS 1's secret `authority_api_path`** (new installs never serve the root, per ADR-0043). Note that section 2 bound VPS 1's authority listener to loopback `127.0.0.1:8443`; for VPS 2 to reach `100.64.0.1:8443`, VPS 1 must instead bind `--authority-listen 100.64.0.1:8443` with the overlay configured (see "Two-hop chains" below):

```sh
sudo ./install.sh \
  --binary ./meshd \
  --network-id 7777777777777777777777777777777777777777777777777777777777777777 \
  --role node \
  --entry \
  --overlay-addr 100.64.0.2 \
  --node-authority "https://100.64.0.1:8443/<vps1_api_path>|signkey=2222222222222222222222222222222222222222222222222222222222222222|nodeid=1111111111111111111111111111111111111111111111111111111111111111" \
  --port 443/tcp \
  --port 8443/udp
```

Then on your laptop (via the tunnel to VPS 1):

```sh
./bin/meshctl node add \
  --sign-key <vps2_sign_key> \
  --box-key <vps2_box_key> \
  --role entry,exit \
  --overlay 100.64.0.2 \
  --reality-key <vps2_reality_public> \
  --reality-short-id 0102 \
  --endpoint "ref=vps2-v4,addr=192.0.2.20,port=443,profile=reality"
```

### Option B: Second `authority` (dedicated or non-entry node)

For high availability (ADR-0031), copy `authority-secrets.json` (`0600`, owner `meshd:meshd`) to `/etc/meshd/authority-secrets.json` on VPS 2 and deploy a dedicated authority (`--role authority` or `--role authority,node --no-entry`) with peer sync to VPS 1 (include each authority's secret `authority_api_path`, per ADR-0043, and ensure VPS 1 listens on `100.64.0.1:8443` or another address reachable from VPS 2):

```sh
sudo ./install.sh \
  --binary ./meshd \
  --network-id 7777777777777777777777777777777777777777777777777777777777777777 \
  --secrets-file /etc/meshd/authority-secrets.json \
  --role authority \
  --authority-listen 192.0.2.20:8443 \
  --authority-peer "https://100.64.0.1:8443/<vps1_api_path>|signkey=2222222222222222222222222222222222222222222222222222222222222222|nodeid=1111111111111111111111111111111111111111111111111111111111111111" \
  --port 8443/tcp
```

Then on your laptop (never copying `owner.key` to VPS 2):

```sh
# 1. Admit VPS 2's authority issuer key to the trust chain
./bin/meshctl key add --authority-issuer --public-key <vps2_issuer_key> --label vps2-issuer

# 2. Register VPS 2 as an authority node
./bin/meshctl node add \
  --sign-key <vps2_sign_key> \
  --box-key <vps2_box_key> \
  --role authority \
  --overlay 100.64.0.2

# 3. Add VPS 2 to your local meshctl authority list (with its secret api_path), push chain/ops, and check convergence
./bin/meshctl authority add --url https://192.0.2.20:8443/<vps2_api_path> --sign-key <vps2_sign_key> --node-id <vps2_node_id>
./bin/meshctl sync push
./bin/meshctl status
```

To also push from VPS 1 to VPS 2, re-run `install.sh` on VPS 1 adding `--authority-peer "https://192.0.2.20:8443/<vps2_api_path>|signkey=<vps2_sign_key>|nodeid=<vps2_node_id>"`.

**Public subscription listener (optional, non-entry authorities only).** To expose `GET {sub}/v1/sub/{token}` (or `GET /v1/sub/{token}` on legacy configs) on a separate TLS 1.3 port on a dedicated or non-entry authority, pass `--public-sub-listen ADDR`. Non-loopback addresses require an operator-provided certificate and key via `--tls-cert-path PATH` and `--tls-key-path PATH` (both must be set together; both are written to `config.json` and preserved across reinstalls when omitted):

```sh
sudo ./install.sh \
  --binary ./meshd \
  --network-id 7777777777777777777777777777777777777777777777777777777777777777 \
  --secrets-file /etc/meshd/authority-secrets.json \
  --role authority \
  --authority-listen 192.0.2.20:8443 \
  --public-sub-listen 192.0.2.20:8444 \
  --tls-cert-path /etc/ssl/fullchain.pem \
  --tls-key-path /etc/ssl/privkey.pem \
  --port 8443/tcp \
  --port 8444/tcp
```

`--tls-cert-path` and `--tls-key-path` are reloaded automatically when the files change (see [KEY_ROTATION.md](KEY_ROTATION.md) §1). On a loopback `--public-sub-listen` (e.g. `127.0.0.1:8444`), they may be omitted.

### Moving or replacing an authority

A device also learns the current authority list from its signed bundle (ADR-0042, `AuthorityList`), published with `meshctl authority publish`: once an admin publishes a new list, enrolled devices pick it up automatically through ordinary bundle updates, no re-enrollment needed. `meshd` nodes and peer authorities still use static lists in `/etc/meshd/config.json` (`node.authorities`, `authority.peers`), which this bundle-delivered list does not replace.

1. **Put at least two addresses in invites.** When you run more than one authority, add every active authority on your admin laptop with `meshctl authority add --url <https://...> --sign-key <hex> [--node-id <hex>]` before running `meshctl device invite`. `meshctl` fills each invite from its configured authority list, and clients try those addresses in order during `enroll` and `bundle update`.
2. **Stand up the new authority before retiring the old one.** Deploy the new authority as in Option B (same `authority-secrets.json` and `network_id`), admit its `issuer_key`, register its `node add --role authority` record, configure peer sync, add it to `meshctl`, run `meshctl sync push`, and check `meshctl status`. Update `node.authorities` and `authority.peers` on remaining `meshd` hosts (re-run `install.sh` with the updated `--node-authority` / `--authority-peer` flags) and restart `meshd` (there is no hot reload of `config.json`).
3. **Re-enroll devices with a new invite (without `--force`).** After removing the retired address from `meshctl` (`meshctl authority remove --url <old-url>`), issue a fresh invite with `meshctl device invite --device <device_id>` and run `meshvpn enroll <invite>` on the device **without `--force`**. For the same network and device, `enroll` replaces the stored `authorities` list (and `bundle_token`) while keeping the stored bundle metadata for rollback protection; if the new authority returns an older or invalid bundle, `enroll` fails and leaves the previous `state.json` and `bundle.cbor` untouched. Do not pass `--force` for a move, because `--force` drops the stored bundle metadata and skips anti-rollback. `meshvpn enroll` contacts the invite's authorities directly (it does not use the tunnel fallback of `bundle update`).
4. **Retire the old authority** once nodes, peers, and active devices have moved.

**Devices that were offline during the move:**

- If **at least one** address already in the device's `state.json` is still reachable (directly, or through a running `up`/`run` tunnel fallback for `meshvpn bundle update`), the device keeps updating. An authority behind the device's chain head (or at the same head with fewer ops) answers `stale` and the client tries the next address; when an authority issues a fresh bundle, it sets `seq = max(last_seq, known_seq) + 1`.
- If **none** of the addresses in `state.json` are reachable anymore, `meshvpn bundle update` fails. The already-installed `bundle.cbor` keeps working offline (even past `not_after`, which is only reported as soft expiry for installed bundles), so the device keeps its last endpoints and keys, but receives no updates or revocations until you send it a new invite and re-run `meshvpn enroll <invite>` (without `--force`) against a directly reachable authority.
- **A device offline while *every* authority it knows was replaced** (the bundle-delivered `AuthorityList` moved on, but the device never received an updated bundle before all its old addresses went away) needs a new invite or an imported bundle (ADR-0042 §4) — the same recovery as the "none reachable" case above. To avoid this during a migration, keep at least one old authority address reachable until active devices have confirmed the new list (seen a fresh bundle from an entry in it), not just until you retire the old authority's process.

---

## 6. Uninstall

To cleanly remove only the binary, config, keys, systemd unit, user, and firewall rules created by `install.sh`. In the one-pass (pending) install, `install.sh` also records `/etc/meshd/network_id` and `/etc/meshd/authority-secrets.json` in its manifest when they did not exist yet, so uninstall removes them too; files that existed before the first install (for example a `--secrets-file` you supplied) are left in place:

```sh
sudo ./install.sh uninstall --dry-run
sudo ./install.sh uninstall
```

## Two-hop chains (entry → exit)

A two-hop chain separates client ingress from internet egress:
`client → entry node → AWG overlay → exit node → internet`.
The entry terminates client connections and forwards all egress of its inbounds over an in-process AmneziaWG (gVisor, no host interface) overlay to the exit, which performs direct egress.

### Configuration (`meshctl` + `meshd`)

1. Set the overlay CIDR at network init (default `100.64.0.0/10`):
   `meshctl init --overlay-prefix 100.64.0.0/10`
2. Register the entry and exit nodes with their roles and overlay IPs, then push:
   ```sh
   meshctl node add --sign-key <entry_sign> --box-key <entry_box> \
     --role entry --overlay 100.64.0.1 \
     --endpoint "ref=entry-v4,addr=192.0.2.10,port=443,profile=reality" ...
   meshctl node add --sign-key <exit_sign> --box-key <exit_box> \
     --role exit --overlay 100.64.0.2
   meshctl sync push
   ```
   (`meshctl` has no chain or overlay-link subcommands in v0; those live in `meshd` config.)
3. Enable `probe_sink` on the exit (e.g. `install.sh --probe-sink-listen 127.0.0.1:8080`) so native clients can probe end-to-end, and add the identical `overlay` section to `/etc/meshd/config.json` on every authority and chain node (`public_key` is `overlay_public` from `meshd init-keys`):
   ```json
   "overlay": {
     "nodes": [
       { "node_id": "<entry_node_id>", "public_key": "<entry_overlay_public>", "listen_port": 18900, "keepalive_sec": 25 },
       { "node_id": "<exit_node_id>", "public_key": "<exit_overlay_public>", "listen_port": 18900, "endpoint": "198.51.100.20:18900" }
     ],
     "chains": [{ "entry": "<entry_node_id>", "exit": "<exit_node_id>" }]
   }
   ```

### Ports

- **Overlay UDP (`listen_port`, e.g. `18900/udp`):** AWG link between entry and exit; open in the host firewall for peers when `endpoint` is set.
- **Overlay hop (`exit_overlay:1080`):** plain SOCKS5 (UDP-over-TCP, no nested TLS) inside the AWG netstack; binds no host socket, and all other overlay destinations are rejected except the probe sink.
- **Probe sink (e.g. `8080/tcp` inside overlay):** redirected on the exit to `node.probe_sink.listen_addr`.
- **Issued probe sink:** the authority tells clients where the sink is (`ClientView.ProbeSink`) from `authority.probe_sink` (`port`, optional loopback `addrs[0]`, `paths`), else from `node.probe_sink` of the same `meshd`. Without either, native clients have no probe target. Use the same port on every exit. Without an `overlay` section both need the loopback `addrs` entry; `install.sh --probe-sink-listen` writes it for a loopback listen address.

### Limitations

- **Routing changes drop sessions:** changing `overlay` or `chains` rebuilds `meshbox` and ends live sessions (user, credential, and peer changes stay live).
- **One chain per entry:** `overlay.chains` allows at most one exit per entry (and `entry != exit`).
- **Fail-closed:** if the exit is down, the entry does not leak traffic directly to the internet.
- **Client failover:** native clients run end-to-end probes to each exit's probe sink and fail over to another working chain; third-party clients dial the entry as usual and inherit its chained egress.
