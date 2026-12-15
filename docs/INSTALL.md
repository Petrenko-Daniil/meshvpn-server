# MeshVPN 15-Minute Network Install Guide

This guide walks through setting up a private MeshVPN network in ~15 minutes with:
- **Admin laptop** running `meshctl` (holds `owner.key` and `master_secret` — never copied to servers).
- **VPS 1** (`192.0.2.10` / `2001:db8::10`) running `meshd` as a combined `authority,node`.
- **Optional VPS 2** (`192.0.2.20` / `2001:db8::20`) added as a second authority and/or node.

All examples below use RFC 5737 / RFC 3849 documentation IP addresses and placeholder keys.

---

## 1. Build binaries

From the umbrella workspace root:

```sh
# Admin laptop CLI
cd core && CGO_ENABLED=0 go build -trimpath -o ../bin/meshctl ./cmd/meshctl

# Server daemon (Linux amd64)
cd ../server && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -tags 'with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor' \
  -o ../bin/meshd ./cmd/meshd
```

Copy `bin/meshd`, `server/deploy/install.sh`, and `server/deploy/meshd.service` to VPS 1. Keep `bin/meshctl` and `server/deploy/bootstrap-admin.sh` on your laptop.

---

## 2. Install VPS 1 (`authority,node`)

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

Run the installer (pass `--network-id` if you already ran `meshctl init`, or omit it on the first pass to generate the node keys first):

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

What `install.sh` does:
- Verifies none of the requested ports (`127.0.0.1:8443`, `443/tcp`, `8443/udp`) are already in use.
- Creates system user/group `meshd`, `/etc/meshd`, and `/var/lib/meshd`.
- Installs `/usr/local/bin/meshd` (`0755`) and runs `meshd init-keys --dir /var/lib/meshd/keys --authority --json`.
- Installs the hardened systemd unit `/etc/systemd/system/meshd.service` (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `StateDirectory=meshd`, `CAP_NET_BIND_SERVICE` + `CAP_NET_ADMIN` only).
- Opens only `443/tcp` and `8443/udp` in `ufw` (if active) or its own `nftables` table `inet meshd` (never flushing existing rules).
- Prints the node's public identity (`node_id`, `sign_key`, `box_key`, `issuer_key`, `hy2_cert_sha256`).

Example output (fake values):

```text
node_id=1111111111111111111111111111111111111111111111111111111111111111
sign_key=2222222222222222222222222222222222222222222222222222222222222222
box_key=3333333333333333333333333333333333333333333333333333333333333333
issuer_key_id=4444444444444444444444444444444444444444444444444444444444444444
issuer_key=5555555555555555555555555555555555555555555555555555555555555555
hy2_cert_sha256=6666666666666666666666666666666666666666666666666666666666666666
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
  --authority-url https://127.0.0.1:8443 \
  --sign-key 2222222222222222222222222222222222222222222222222222222222222222 \
  --box-key 3333333333333333333333333333333333333333333333333333333333333333 \
  --issuer-key 5555555555555555555555555555555555555555555555555555555555555555 \
  --roles authority,entry,exit \
  --node-overlay 100.64.0.1 \
  --endpoint "ref=vps1-v4,addr=192.0.2.10,port=443,profile=reality" \
  --hy2-cert-sha256 6666666666666666666666666666666666666666666666666666666666666666 \
  --user-name alice \
  --device-label laptop \
  --device-kind linux \
  --bundle-out ./alice-laptop.bundle
```

This runs:
1. `meshctl init` (creates offline `owner.key` and admin key, prints `network_id`, e.g. `7777...`)
2. `meshctl authority add` (pins `sign_key`)
3. `meshctl key add --authority-issuer` (admits `issuer_key` on the trust chain)
4. `meshctl node add`
5. `meshctl user add`
6. `meshctl device add`
7. `meshctl bundle export`

*(If you run `meshctl init` first to obtain `network_id` and start `meshd` on VPS 1 before running `bootstrap-admin.sh`, open an SSH tunnel `ssh -N -L 8443:127.0.0.1:8443 admin@192.0.2.10` and omit `--offline` so `bootstrap-admin.sh` submits every operation live.)*

---

## 4. Finalize VPS 1 config and start `meshd`

Back on VPS 1, re-run `install.sh` with the `network_id` printed by `bootstrap-admin.sh`. Existing keys are preserved (idempotent):

```sh
sudo ./install.sh \
  --binary ./meshd \
  --network-id 7777777777777777777777777777777777777777777777777777777777777777 \
  --role authority,node \
  --entry \
  --overlay-addr 100.64.0.1 \
  --authority-listen 127.0.0.1:8443 \
  --port 443/tcp \
  --port 8443/udp
```

On your laptop, open an SSH tunnel to the loopback authority listener and verify health:

```sh
ssh -N -L 8443:127.0.0.1:8443 admin@192.0.2.10 &
./bin/meshctl status
```

---

## 5. Add a second authority or node (VPS 2)

### Option A: Regular `node` (no authority role)

On VPS 2 (`192.0.2.20` / `2001:db8::20`), install with `--role node` pointing at VPS 1's overlay authority URL:

```sh
sudo ./install.sh \
  --binary ./meshd \
  --network-id 7777777777777777777777777777777777777777777777777777777777777777 \
  --role node \
  --entry \
  --overlay-addr 100.64.0.2 \
  --node-authority "https://100.64.0.1:8443|signkey=2222222222222222222222222222222222222222222222222222222222222222|nodeid=1111111111111111111111111111111111111111111111111111111111111111" \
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
  --endpoint "ref=vps2-v4,addr=192.0.2.20,port=443,profile=reality"
```

### Option B: Second `authority` (dedicated or non-entry node)

For high availability (ADR-0031), deploy a dedicated authority on VPS 2 (`--role authority` or `--role authority,node --no-entry`) with peer sync to VPS 1:

```sh
sudo ./install.sh \
  --binary ./meshd \
  --network-id 7777777777777777777777777777777777777777777777777777777777777777 \
  --role authority \
  --authority-listen 192.0.2.20:8443 \
  --authority-peer "https://100.64.0.1:8443|signkey=2222222222222222222222222222222222222222222222222222222222222222|nodeid=1111111111111111111111111111111111111111111111111111111111111111" \
  --port 8443/tcp
```

Then on your laptop (never copying `owner.key` to VPS 2):

```sh
# 1. Admit VPS 2's authority issuer key to the trust chain
./bin/meshctl key add --authority-issuer --public-key <vps2_issuer_key> --label vps2-issuer

# 2. Register VPS 2 as an authority node (sends missing trust-chain AUMs via SubmitOp)
./bin/meshctl node add \
  --sign-key <vps2_sign_key> \
  --box-key <vps2_box_key> \
  --role authority \
  --overlay 100.64.0.2

# 3. Add VPS 2 to your local meshctl authority list and check convergence
./bin/meshctl authority add --url https://192.0.2.20:8443 --sign-key <vps2_sign_key> --node-id <vps2_node_id>
./bin/meshctl status
```

To also push from VPS 1 to VPS 2, re-run `install.sh` on VPS 1 adding `--authority-peer "https://192.0.2.20:8443|signkey=<vps2_sign_key>|nodeid=<vps2_node_id>"`.

---

## 6. Uninstall

To cleanly remove only the binary, config, keys, systemd unit, user, and firewall rules created by `install.sh`:

```sh
sudo ./install.sh uninstall --dry-run
sudo ./install.sh uninstall
```

---

## 7. Current CLI / wiring notes

- `meshctl bundle export` and `meshctl sub export` currently return `not implemented yet: core/compile is not available` until `core/compile` is wired into `meshctl` (`bootstrap-admin.sh` warns and prints next steps).
- `meshd` requires `network_id` in `/etc/meshd/config.json` before starting (`server/config`); run `install.sh` once to generate keys, then re-run with `--network-id` after `meshctl init`.
- `meshctl` currently has no `sync push` command to upload local ops created offline (`Network` op from `meshctl init`) after `authority add`, and no secret-export command for `authority.secrets` (`cred_secret_hex`, `pseudo_secret_hex`, `sub_secret_hex`).
- `meshd init-keys --json` outputs `reality_public` and `awg_public` in base64, whereas `meshctl node add --reality-key` and `--awg-key` expect 64-char hex.
