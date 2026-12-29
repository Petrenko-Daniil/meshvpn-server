#!/usr/bin/env bash
# Self-contained test suite for server/deploy/{install.sh,bootstrap-admin.sh,meshd.service}.
# Runs strictly inside temporary directories via MESHD_ROOT and stubbed system tools on PATH.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="${DEPLOY_DIR}/install.sh"
BOOTSTRAP_SH="${DEPLOY_DIR}/bootstrap-admin.sh"

TMP_BASE="$(mktemp -d)"
trap 'rm -rf "$TMP_BASE"' EXIT

PASS=0
FAIL=0

assert_eq() {
  local want="$1" got="$2" msg="$3"
  if [[ "$want" != "$got" ]]; then
    printf 'FAIL: %s (want=%q, got=%q)\n' "$msg" "$want" "$got" >&2
    FAIL=$((FAIL + 1))
    return 1
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    printf 'FAIL: %s (expected substring %q)\n' "$msg" "$needle" >&2
    FAIL=$((FAIL + 1))
    return 1
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    printf 'FAIL: %s (unexpected substring %q)\n' "$msg" "$needle" >&2
    FAIL=$((FAIL + 1))
    return 1
  fi
}

assert_file_exists() {
  local path="$1" msg="$2"
  if [[ ! -e "$path" ]]; then
    printf 'FAIL: %s (missing %s)\n' "$msg" "$path" >&2
    FAIL=$((FAIL + 1))
    return 1
  fi
}

assert_file_missing() {
  local path="$1" msg="$2"
  if [[ -e "$path" ]]; then
    printf 'FAIL: %s (unexpectedly exists: %s)\n' "$msg" "$path" >&2
    FAIL=$((FAIL + 1))
    return 1
  fi
}

make_env() {
  local name="$1"
  local env_dir="${TMP_BASE}/${name}"
  mkdir -p "${env_dir}/bin" "${env_dir}/root" "${env_dir}/logs" "${env_dir}/state"
  printf '%s\n' "$env_dir"
}

write_stubs() {
  local env_dir="$1"
  local bin_dir="${env_dir}/bin"
  local log_dir="${env_dir}/logs"
  local state_dir="${env_dir}/state"

  cat >"${bin_dir}/meshd" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "init-keys" ]]; then
  shift
  dir=""
  auth=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dir) dir="$2"; shift 2 ;;
      --authority) auth=1; shift ;;
      --json|--force) shift ;;
      *) shift ;;
    esac
  done
  mkdir -p "$dir"
  for f in sign.key box.key reality.key awg.key overlay.key hy2.key; do
    printf 'stub-secret-%s\n' "$f" >"${dir}/${f}"
    chmod 0600 "${dir}/${f}"
  done
  printf 'stub-cert\n' >"${dir}/hy2.crt"
  if [[ "$auth" -eq 1 ]]; then
    printf 'stub-secret-issuer\n' >"${dir}/issuer.key"
    chmod 0600 "${dir}/issuer.key"
  fi
  nid="1111111111111111111111111111111111111111111111111111111111111111"
  sk="2222222222222222222222222222222222222222222222222222222222222222"
  bk="3333333333333333333333333333333333333333333333333333333333333333"
  ikid="4444444444444444444444444444444444444444444444444444444444444444"
  ik="5555555555555555555555555555555555555555555555555555555555555555"
  hy2="6666666666666666666666666666666666666666666666666666666666666666"
  rpub="8888888888888888888888888888888888888888888888888888888888888888"
  apub="9999999999999999999999999999999999999999999999999999999999999999"
  opub="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  hy2pub="3059301306072a8648ce3d020106082a8648ce3d03010703420004"
  hy2spki="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  if [[ "$auth" -eq 1 ]]; then
    cat >"${dir}/public.json" <<JSON
{
  "node_id": "${nid}",
  "sign_key": "${sk}",
  "box_key": "${bk}",
  "issuer_key_id": "${ikid}",
  "issuer_key": "${ik}",
  "reality_public": "${rpub}",
  "awg_public": "${apub}",
  "overlay_public": "${opub}",
  "hy2_cert_sha256": "${hy2}",
  "hy2_public_key": "${hy2pub}",
  "hy2_spki_sha256": "${hy2spki}"
}
JSON
    cat <<JSON
{
  "node_id": "${nid}",
  "sign_key": "${sk}",
  "box_key": "${bk}",
  "issuer_key_id": "${ikid}",
  "issuer_key": "${ik}",
  "reality_public": "${rpub}",
  "awg_public": "${apub}",
  "overlay_public": "${opub}",
  "hy2_cert_sha256": "${hy2}",
  "hy2_public_key": "${hy2pub}",
  "hy2_spki_sha256": "${hy2spki}",
  "api_path": "/EgijRRW-by_G5ho4L5LHkQ",
  "sub_path": "/d20tt69Cm5yw19K_nqWkBQ"
}
JSON
  else
    cat >"${dir}/public.json" <<JSON
{
  "node_id": "${nid}",
  "sign_key": "${sk}",
  "box_key": "${bk}",
  "reality_public": "${rpub}",
  "awg_public": "${apub}",
  "overlay_public": "${opub}",
  "hy2_cert_sha256": "${hy2}",
  "hy2_public_key": "${hy2pub}",
  "hy2_spki_sha256": "${hy2spki}"
}
JSON
    cat "${dir}/public.json"
  fi
  exit 0
fi
exit 0
EOF
  chmod +x "${bin_dir}/meshd"

  cat >"${bin_dir}/systemctl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'systemctl %s\n' "\$*" >>"${log_dir}/systemctl.log"
if [[ "\${1:-}" == "is-active" ]]; then
  if [[ -f "${state_dir}/meshd.active" ]]; then
    exit 0
  fi
  exit 3
fi
if [[ "\${1:-}" == "start" || "\${1:-}" == "restart" ]]; then
  touch "${state_dir}/meshd.active"
elif [[ "\${1:-}" == "stop" ]]; then
  rm -f "${state_dir}/meshd.active"
fi
exit 0
EOF
  chmod +x "${bin_dir}/systemctl"

  cat >"${bin_dir}/nft" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'nft %s\n' "\$*" >>"${log_dir}/nft.log"
rules_file="${state_dir}/nft_inet_meshd.txt"
if [[ "\${1:-}" == "list" && "\${2:-}" == "table" && "\${3:-}" == "inet" && "\${4:-}" == "meshd" ]]; then
  if [[ -f "\$rules_file" ]]; then
    cat "\$rules_file"
    exit 0
  fi
  exit 1
fi
if [[ "\${1:-}" == "add" && "\${2:-}" == "table" && "\${3:-}" == "inet" && "\${4:-}" == "meshd" ]]; then
  printf 'table inet meshd {\n  chain input {\n' >"\$rules_file"
  exit 0
fi
if [[ "\${1:-}" == "add" && "\${2:-}" == "chain" && "\${3:-}" == "inet" && "\${4:-}" == "meshd" ]]; then
  exit 0
fi
if [[ "\${1:-}" == "add" && "\${2:-}" == "rule" && "\${3:-}" == "inet" && "\${4:-}" == "meshd" && "\${5:-}" == "input" ]]; then
  shift 5
  printf '    %s\n' "\$*" >>"\$rules_file"
  exit 0
fi
if [[ "\${1:-}" == "delete" && "\${2:-}" == "table" && "\${3:-}" == "inet" && "\${4:-}" == "meshd" ]]; then
  rm -f "\$rules_file"
  exit 0
fi
echo "unexpected nft invocation: \$*" >&2
exit 1
EOF
  chmod +x "${bin_dir}/nft"

  cat >"${bin_dir}/ufw" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'ufw %s\n' "\$*" >>"${log_dir}/ufw.log"
ufw_file="${state_dir}/ufw_rules.txt"
if [[ "\${1:-}" == "status" ]]; then
  if [[ -f "${state_dir}/ufw.active" ]]; then
    printf 'Status: active\n\nTo                         Action      From\n--                         ------      ----\n'
    [[ -f "\$ufw_file" ]] && cat "\$ufw_file"
    exit 0
  fi
  printf 'Status: inactive\n'
  exit 0
fi
if [[ "\${1:-}" == "allow" ]]; then
  printf '%-26s ALLOW       Anywhere\n' "\$2" >>"\$ufw_file"
  exit 0
fi
if [[ "\${1:-}" == "delete" && "\${2:-}" == "allow" ]]; then
  grep -vxF "\$(printf '%-26s ALLOW       Anywhere' "\$3")" "\$ufw_file" >"\${ufw_file}.tmp" || true
  mv "\${ufw_file}.tmp" "\$ufw_file"
  exit 0
fi
exit 0
EOF
  chmod +x "${bin_dir}/ufw"

  cat >"${bin_dir}/ss" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [[ -f "${state_dir}/ss.out" ]]; then
  cat "${state_dir}/ss.out"
fi
exit 0
EOF
  chmod +x "${bin_dir}/ss"
}

run_test() {
  local name="$1"
  shift
  local rc=0
  set +e
  ( set -euo pipefail; "$@" )
  rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    printf 'PASS: %s\n' "$name"
    PASS=$((PASS + 1))
  else
    printf 'FAIL: %s\n' "$name" >&2
    FAIL=$((FAIL + 1))
  fi
}

NET_ID="7777777777777777777777777777777777777777777777777777777777777777"

test_dry_run() {
  local env_dir
  env_dir="$(make_env dryrun)"
  write_stubs "$env_dir"
  local out
  out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --dry-run \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --authority-listen 127.0.0.1:8443 \
    --port 443/tcp \
    --port 8443/udp \
    --firewall nft)"
  assert_contains "$out" "[dry-run] check port not in use: tcp/127.0.0.1/8443" "dry-run port check"
  assert_contains "$out" "[dry-run] install -m 0755" "dry-run binary install"
  assert_contains "$out" "[dry-run] write ${env_dir}/root/etc/meshd/config.json" "dry-run config write"
  assert_contains "$out" "[dry-run] nft add rule inet meshd input tcp dport 443 accept" "dry-run nft tcp rule"
  assert_contains "$out" "[dry-run] nft add rule inet meshd input udp dport 8443 accept" "dry-run nft udp rule"
  assert_not_contains "$out" "tcp dport 8443" "loopback 8443/tcp must not be opened in firewall"
  assert_contains "$out" "[dry-run] systemctl enable meshd.service" "dry-run systemctl enable"
  assert_contains "$out" "[dry-run] systemctl start meshd.service" "dry-run systemctl start"
  assert_file_missing "${env_dir}/root/etc/meshd/config.json" "dry-run must not write config"
  assert_file_missing "${env_dir}/root/usr/local/bin/meshd" "dry-run must not copy binary"
  assert_file_missing "${env_dir}/logs/systemctl.log" "dry-run must not invoke systemctl"
  assert_file_missing "${env_dir}/logs/nft.log" "dry-run must not invoke nft"
}

test_install_idempotent_and_uninstall_nft() {
  local env_dir
  env_dir="$(make_env nft_full)"
  write_stubs "$env_dir"

  # Create pre-existing unrelated files that uninstall must leave untouched.
  mkdir -p "${env_dir}/root/etc/meshd" "${env_dir}/root/etc/systemd/system"
  printf 'keep-me=1\n' >"${env_dir}/root/etc/meshd/custom.conf"
  printf '[Unit]\nDescription=Other\n' >"${env_dir}/root/etc/systemd/system/other.service"

  local out
  out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --overlay-addr 100.64.0.1 \
    --authority-listen 127.0.0.1:8443 \
    --port 443/tcp \
    --port 8443/udp \
    --firewall nft)"

  assert_contains "$out" "node_id=1111111111111111111111111111111111111111111111111111111111111111" "prints node_id"
  assert_contains "$out" "issuer_key=5555555555555555555555555555555555555555555555555555555555555555" "prints issuer_key"
  assert_contains "$out" "reality_public=8888888888888888888888888888888888888888888888888888888888888888" "prints reality_public hex"
  assert_contains "$out" "hy2_spki_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "prints hy2_spki_sha256"
  assert_file_exists "${env_dir}/root/usr/local/bin/meshd" "binary installed"
  assert_file_exists "${env_dir}/root/etc/meshd/config.json" "config installed"
  assert_file_exists "${env_dir}/root/var/lib/meshd/keys/sign.key" "keys initialized"
  assert_file_exists "${env_dir}/root/etc/systemd/system/meshd.service" "systemd unit installed"

  local unit_txt cfg_txt nft_log sys_log
  unit_txt="$(cat "${env_dir}/root/etc/systemd/system/meshd.service")"
  assert_contains "$unit_txt" "NoNewPrivileges=yes" "unit NoNewPrivileges"
  assert_contains "$unit_txt" "ProtectSystem=strict" "unit ProtectSystem=strict"
  assert_contains "$unit_txt" "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN" "unit minimal caps"
  assert_contains "$unit_txt" "StateDirectory=meshd" "unit StateDirectory"

  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" "\"network_id\": \"${NET_ID}\"" "config network_id"
  assert_contains "$cfg_txt" "\"is_entry\": true" "config is_entry"
  assert_contains "$cfg_txt" "\"listen_addr\": \"127.0.0.1:8443\"" "config authority listen_addr"

  nft_log="$(cat "${env_dir}/logs/nft.log")"
  assert_contains "$nft_log" "nft add table inet meshd" "nft creates inet meshd"
  assert_contains "$nft_log" "nft add rule inet meshd input tcp dport 443 accept" "nft opens 443/tcp"
  assert_contains "$nft_log" "nft add rule inet meshd input udp dport 8443 accept" "nft opens 8443/udp"
  assert_not_contains "$nft_log" "flush" "nft must never flush"
  assert_not_contains "$nft_log" "inet filter" "nft must not touch other tables"
  assert_not_contains "$nft_log" "tcp dport 8443" "nft must not open loopback port"

  sys_log="$(cat "${env_dir}/logs/systemctl.log")"
  assert_contains "$sys_log" "systemctl daemon-reload" "systemctl daemon-reload"
  assert_contains "$sys_log" "systemctl enable meshd.service" "systemctl enable meshd"
  assert_contains "$sys_log" "systemctl start meshd.service" "systemctl start meshd"
  assert_not_contains "$sys_log" "other.service" "must never touch other services"

  # Idempotency check: simulate meshd listening on its ports & active.
  cat >"${env_dir}/state/ss.out" <<'SS'
tcp LISTEN 0 4096 127.0.0.1:8443 0.0.0.0:* users:(("meshd",pid=100,fd=3))
tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("meshd",pid=100,fd=4))
udp UNCONN 0 0 0.0.0.0:8443 0.0.0.0:* users:(("meshd",pid=100,fd=5))
SS
  printf 'MARKER\n' >>"${env_dir}/logs/nft.log"
  printf 'MARKER\n' >>"${env_dir}/logs/systemctl.log"
  printf 'orig-sign-key\n' >"${env_dir}/root/var/lib/meshd/keys/sign.key"

  local out2
  out2="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --overlay-addr 100.64.0.1 \
    --authority-listen 127.0.0.1:8443 \
    --port 443/tcp \
    --port 8443/udp \
    --firewall nft)"
  assert_contains "$out2" "Existing keys found" "idempotent re-run preserves keys"
  assert_eq "orig-sign-key" "$(cat "${env_dir}/root/var/lib/meshd/keys/sign.key")" "sign.key untouched on re-run"

  local nft_after sys_after
  nft_after="$(sed -n '/^MARKER$/,$p' "${env_dir}/logs/nft.log")"
  sys_after="$(sed -n '/^MARKER$/,$p' "${env_dir}/logs/systemctl.log")"
  assert_not_contains "$nft_after" "nft add rule" "idempotent re-run adds no duplicate nft rules"
  assert_not_contains "$sys_after" "systemctl restart" "idempotent re-run does not restart unchanged service"

  # Uninstall: removes only its own artefacts.
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall >/dev/null
  assert_file_missing "${env_dir}/root/usr/local/bin/meshd" "uninstall removes binary"
  assert_file_missing "${env_dir}/root/etc/meshd/config.json" "uninstall removes config.json"
  assert_file_missing "${env_dir}/root/etc/systemd/system/meshd.service" "uninstall removes unit"
  assert_file_missing "${env_dir}/root/var/lib/meshd/keys/sign.key" "uninstall removes keys"
  assert_file_exists "${env_dir}/root/etc/meshd/custom.conf" "uninstall preserves unrelated config file"
  assert_file_exists "${env_dir}/root/etc/systemd/system/other.service" "uninstall preserves other unit"

  nft_log="$(cat "${env_dir}/logs/nft.log")"
  assert_contains "$nft_log" "nft delete table inet meshd" "uninstall deletes inet meshd table"
  sys_log="$(cat "${env_dir}/logs/systemctl.log")"
  assert_contains "$sys_log" "systemctl stop meshd.service" "uninstall stops meshd"
  assert_contains "$sys_log" "systemctl disable meshd.service" "uninstall disables meshd"

  # Second uninstall is idempotent.
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall >/dev/null
}

# Without a loopback probe_sink.addrs a node outside a chain overlay serves no
# probe sink and clients get no sink address: every path stays 'suspect'.
test_probe_sink_loopback_addr() {
  local listen addr env_dir i=0
  for listen in '127.0.0.1:18490' '[::1]:18490'; do
    i=$((i + 1))
    addr="${listen%:*}"
    addr="${addr#\[}"
    addr="${addr%\]}"
    env_dir="$(make_env "probe_sink_${i}")"
    write_stubs "$env_dir"
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
      --binary "${env_dir}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority,node \
      --entry \
      --probe-sink-listen "$listen" \
      --firewall none \
      --no-start >/dev/null
    assert_contains "$(cat "${env_dir}/root/etc/meshd/config.json")" "\"addrs\": [\"${addr}\"]" "probe_sink addrs for ${listen}"
  done
}

test_port_in_use_refusal() {
  local env_dir
  env_dir="$(make_env port_conflict)"
  write_stubs "$env_dir"
  cat >"${env_dir}/state/ss.out" <<'SS'
tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=42,fd=6))
SS
  local rc=0
  local err_out
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --port 443/tcp \
    --firewall nft 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected non-zero exit when port 443 is in use\n' >&2
    return 1
  fi
  assert_contains "$err_out" "tcp/443" "mentions conflicting port"
  assert_contains "$err_out" "already in use" "explains port conflict"
  assert_file_missing "${env_dir}/root/usr/local/bin/meshd" "port conflict leaves no binary"
  assert_file_missing "${env_dir}/root/etc/meshd/config.json" "port conflict leaves no config"
  assert_file_missing "${env_dir}/logs/nft.log" "port conflict leaves no firewall changes"
}

test_unmanaged_service_refusal_and_adr0031() {
  local env_dir
  env_dir="$(make_env safety)"
  write_stubs "$env_dir"
  mkdir -p "${env_dir}/root/etc/systemd/system"
  printf '[Unit]\nDescription=Preexisting custom meshd\n' >"${env_dir}/root/etc/systemd/system/meshd.service"

  local rc=0 err_out=""
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --firewall none 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected refusal on unmanaged meshd.service\n' >&2
    return 1
  fi
  assert_contains "$err_out" "unmanaged unit" "refuses unmanaged unit"

  # ADR-0031 §2.5: entry node authority cannot bind public IP.
  rm -f "${env_dir}/root/etc/systemd/system/meshd.service"
  rc=0
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --authority-listen 192.0.2.10:8443 \
    --firewall none 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected ADR-0031 refusal for public listen_addr on entry node\n' >&2
    return 1
  fi
  assert_contains "$err_out" "ADR-0031" "enforces ADR-0031 placement"
}

test_ufw_install_and_uninstall() {
  local env_dir
  env_dir="$(make_env ufw_mode)"
  write_stubs "$env_dir"
  touch "${env_dir}/state/ufw.active"
  printf '%-26s ALLOW       Anywhere\n' "22/tcp" >"${env_dir}/state/ufw_rules.txt"

  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --port 443/tcp \
    --port 8443/udp >/dev/null

  local ufw_rules
  ufw_rules="$(cat "${env_dir}/state/ufw_rules.txt")"
  assert_contains "$ufw_rules" "22/tcp" "preserves ssh ufw rule"
  assert_contains "$ufw_rules" "443/tcp" "adds 443/tcp ufw rule"
  assert_contains "$ufw_rules" "8443/udp" "adds 8443/udp ufw rule"

  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall >/dev/null
  ufw_rules="$(cat "${env_dir}/state/ufw_rules.txt")"
  assert_contains "$ufw_rules" "22/tcp" "uninstall preserves pre-existing 22/tcp rule"
  assert_not_contains "$ufw_rules" "443/tcp" "uninstall removes 443/tcp rule"
  assert_not_contains "$ufw_rules" "8443/udp" "uninstall removes 8443/udp rule"
}

test_one_pass_pending_install() {
  local env_dir
  env_dir="$(make_env one_pass)"
  write_stubs "$env_dir"

  local out
  out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --role authority,node \
    --entry \
    --overlay-addr 100.64.0.1 \
    --authority-listen 127.0.0.1:8443 \
    --port 443/tcp \
    --firewall nft)"

  assert_file_exists "${env_dir}/root/etc/meshd/config.json" "one-pass writes config.json without network_id"
  assert_file_exists "${env_dir}/root/var/lib/meshd/keys/sign.key" "one-pass initializes keys"
  assert_contains "$out" "pending network bootstrap" "prints pending bootstrap instructions"
  assert_contains "$out" "meshctl sync push" "mentions meshctl sync push"
  assert_contains "$out" "reality_public=8888888888888888888888888888888888888888888888888888888888888888" "prints hex reality_public"

  local cfg_txt sys_log
  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" "\"network_id_file\": \"${env_dir}/root/etc/meshd/network_id\"" "config uses network_id_file"
  assert_contains "$cfg_txt" "\"secrets_file\": \"${env_dir}/root/etc/meshd/authority-secrets.json\"" "config uses secrets_file"
  assert_not_contains "$cfg_txt" "\"network_id\":" "config omits inline network_id"

  sys_log="$(cat "${env_dir}/logs/systemctl.log")"
  assert_contains "$sys_log" "systemctl enable meshd.service" "enables meshd.service"
  assert_not_contains "$sys_log" "systemctl start meshd.service" "does not start before secrets and network_id exist"
}

test_pending_files_uninstall() {
  local env_dir
  env_dir="$(make_env pending_uninstall)"
  write_stubs "$env_dir"

  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --role authority,node \
    --entry \
    --authority-listen 127.0.0.1:8443 \
    --firewall nft >/dev/null

  local manifest
  manifest="$(cat "${env_dir}/root/etc/meshd/.install-manifest")"
  assert_contains "$manifest" "network_id_file=/etc/meshd/network_id" "manifest tracks pending network_id"
  assert_contains "$manifest" "secrets_file=/etc/meshd/authority-secrets.json" "manifest tracks pending authority-secrets.json"

  # The admin copies the bootstrap outputs in; a re-run keeps them tracked.
  printf '%s\n' "$NET_ID" >"${env_dir}/root/etc/meshd/network_id"
  printf '{"version":1}\n' >"${env_dir}/root/etc/meshd/authority-secrets.json"
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --role authority,node \
    --entry \
    --authority-listen 127.0.0.1:8443 \
    --firewall nft >/dev/null
  manifest="$(cat "${env_dir}/root/etc/meshd/.install-manifest")"
  assert_eq "1" "$(grep -c '^secrets_file=' <<<"$manifest")" "re-install records secrets_file once"

  local dry
  dry="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall --dry-run)"
  assert_contains "$dry" "rm -f ${env_dir}/root/etc/meshd/authority-secrets.json" "dry-run uninstall lists authority-secrets.json"
  assert_file_exists "${env_dir}/root/etc/meshd/authority-secrets.json" "dry-run uninstall keeps authority-secrets.json"

  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall >/dev/null
  assert_file_missing "${env_dir}/root/etc/meshd/network_id" "uninstall removes network_id"
  assert_file_missing "${env_dir}/root/etc/meshd/authority-secrets.json" "uninstall removes authority-secrets.json"
  assert_file_missing "${env_dir}/root/etc/meshd" "uninstall removes the emptied config dir"

  # Files that existed before the install are not install.sh's to remove.
  local env2
  env2="$(make_env pending_preexisting)"
  write_stubs "$env2"
  mkdir -p "${env2}/root/etc/meshd"
  printf '%s\n' "$NET_ID" >"${env2}/root/etc/meshd/network_id"
  printf '{"version":1}\n' >"${env2}/root/etc/meshd/authority-secrets.json"
  PATH="${env2}/bin:$PATH" MESHD_ROOT="${env2}/root" "$INSTALL_SH" \
    --binary "${env2}/bin/meshd" \
    --role authority,node \
    --entry \
    --authority-listen 127.0.0.1:8443 \
    --firewall nft \
    --no-start >/dev/null
  manifest="$(cat "${env2}/root/etc/meshd/.install-manifest")"
  assert_not_contains "$manifest" "secrets_file=" "pre-existing secrets file is not tracked"
  assert_not_contains "$manifest" "network_id_file=" "pre-existing network_id is not tracked"
  PATH="${env2}/bin:$PATH" MESHD_ROOT="${env2}/root" "$INSTALL_SH" uninstall >/dev/null
  assert_file_exists "${env2}/root/etc/meshd/network_id" "uninstall keeps pre-existing network_id"
  assert_file_exists "${env2}/root/etc/meshd/authority-secrets.json" "uninstall keeps pre-existing authority-secrets.json"
}

test_bootstrap_admin() {
  local env_dir
  env_dir="$(make_env bootstrap)"
  write_stubs "$env_dir"

  cat >"${env_dir}/bin/meshctl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'meshctl %s\n' "\$*" >>"${env_dir}/logs/meshctl.log"
state=""
args=("\$@")
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    --state-dir) state="\$2"; shift 2 ;;
    --passphrase-file) shift 2 ;;
    --offline|--json) shift ;;
    init|authority|key|node|user|device|bundle|sync) cmd="\$1"; shift; break ;;
    *) shift ;;
  esac
done
case "\$cmd" in
  init)
    mkdir -p "\$state"
    printf '{"network_id":"%s"}\n' "${NET_ID}" >"${env_dir}/state/cfg.tmp"
    mv "${env_dir}/state/cfg.tmp" "\${state}/config.json"
    printf 'secret-owner\n' >"\${state}/owner.key"
    printf '{"network_id":"%s","owner_key_file":"%s/owner.key"}\n' "${NET_ID}" "\$state"
    ;;
  authority)
    if [[ "\${1:-}" == "secrets" && "\${2:-}" == "export" ]]; then
      out_file=""
      while [[ \$# -gt 0 ]]; do
        case "\$1" in
          --out) out_file="\$2"; shift 2 ;;
          *) shift ;;
        esac
      done
      printf '{"version":1,"network_id":"%s"}\n' "${NET_ID}" >"\$out_file"
      chmod 0600 "\$out_file"
      printf 'Exported authority secrets\n'
    else
      printf '{"ok":true}\n'
    fi
    ;;
  key|sync)
    printf '{"ok":true}\n'
    ;;
  node)
    printf '{"node_id":"1111111111111111111111111111111111111111111111111111111111111111"}\n'
    ;;
  user)
    printf '{"user_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n'
    ;;
  device)
    if [[ "\${1:-}" == "invite" ]]; then
      out_file=""
      while [[ \$# -gt 0 ]]; do
        case "\$1" in
          --out) out_file="\$2"; shift 2 ;;
          *) shift ;;
        esac
      done
      if [[ -n "\$out_file" ]]; then
        printf '{"version":1}\n' >"\$out_file"
        chmod 0600 "\$out_file"
      fi
      printf 'meshvpn-invite:eyJ2ZXJzaW9uIjoxfQ\n'
    else
      printf '{"device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}\n'
    fi
    ;;
  bundle)
    if [[ "\${BUNDLE_MODE:-ok}" == "unimpl" ]]; then
      echo "meshctl: bundle export: not implemented yet: core/compile is not available" >&2
      exit 1
    fi
    out_file=""
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        --out) out_file="\$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    printf 'BUNDLE' >"\$out_file"
    ;;
esac
EOF
  chmod +x "${env_dir}/bin/meshctl"

  local dry_out
  dry_out="$("$BOOTSTRAP_SH" \
    --dry-run \
    --meshctl "${env_dir}/bin/meshctl" \
    --state-dir "${env_dir}/ctl" \
    --no-passphrase \
    --authority-url https://127.0.0.1:8443 \
    --sign-key 2222222222222222222222222222222222222222222222222222222222222222 \
    --box-key 3333333333333333333333333333333333333333333333333333333333333333 \
    --issuer-key 5555555555555555555555555555555555555555555555555555555555555555 \
    --secrets-out "${env_dir}/authority-secrets.json" \
    --network-id-out "${env_dir}/network_id" \
    --bundle-out "${env_dir}/out.bundle")"
  assert_contains "$dry_out" "[dry-run]" "bootstrap dry-run prints commands"
  assert_contains "$dry_out" "[dry-run] ${env_dir}/bin/meshctl --state-dir ${env_dir}/ctl authority add" "bootstrap dry-run prints authority add"
  assert_contains "$dry_out" "[dry-run] ${env_dir}/bin/meshctl --state-dir ${env_dir}/ctl key add --authority-issuer" "bootstrap dry-run prints key add"
  assert_contains "$dry_out" "[dry-run] ${env_dir}/bin/meshctl --state-dir ${env_dir}/ctl authority secrets export" "bootstrap dry-run prints secrets export"
  assert_contains "$dry_out" "[dry-run] ${env_dir}/bin/meshctl --state-dir ${env_dir}/ctl sync push" "bootstrap dry-run prints sync push"
  assert_file_missing "${env_dir}/logs/meshctl.log" "bootstrap dry-run invokes nothing"

  local out
  out="$("$BOOTSTRAP_SH" \
    --meshctl "${env_dir}/bin/meshctl" \
    --state-dir "${env_dir}/ctl" \
    --no-passphrase \
    --offline \
    --authority-url https://127.0.0.1:8443 \
    --sign-key 2222222222222222222222222222222222222222222222222222222222222222 \
    --box-key 3333333333333333333333333333333333333333333333333333333333333333 \
    --issuer-key 5555555555555555555555555555555555555555555555555555555555555555 \
    --reality-key 8888888888888888888888888888888888888888888888888888888888888888 \
    --reality-short-id 0102 \
    --awg-key 9999999999999999999999999999999999999999999999999999999999999999 \
    --hy2-cert-sha256 6666666666666666666666666666666666666666666666666666666666666666 \
    --hy2-pubkey 3059301306072a8648ce3d020106082a8648ce3d03010703420004 \
    --node-overlay 100.64.0.1 \
    --endpoint "ref=vps1,addr=192.0.2.10,port=443,profile=reality" \
    --device-box-key cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc \
    --secrets-out "${env_dir}/authority-secrets.json" \
    --network-id-out "${env_dir}/network_id" \
    --bundle-out "${env_dir}/out.bundle" \
    --invite-out "${env_dir}/invite.json" \
    --client-authority-url https://192.0.2.10:8443)"

  assert_file_exists "${env_dir}/out.bundle" "bundle exported"
  assert_file_exists "${env_dir}/invite.json" "first-device invite written"
  assert_contains "$out" "invite:         meshvpn-invite:eyJ2ZXJzaW9uIjoxfQ" "prints the first-device invite"
  assert_contains "$out" "meshvpn enroll" "prints the enroll next step"
  assert_file_exists "${env_dir}/authority-secrets.json" "authority secrets exported"
  assert_file_exists "${env_dir}/network_id" "network_id file written"
  assert_contains "$out" "NEVER copy to the server" "warns owner.key stays on laptop"
  assert_contains "$out" "sync push" "prints sync push next step"

  local ctl_log
  ctl_log="$(cat "${env_dir}/logs/meshctl.log")"
  assert_contains "$ctl_log" "init --name meshvpn" "runs init"
  assert_contains "$ctl_log" "authority add --url https://127.0.0.1:8443" "runs authority add"
  assert_contains "$ctl_log" "key add --authority-issuer" "runs key add issuer"
  assert_contains "$ctl_log" "--reality-key 8888888888888888888888888888888888888888888888888888888888888888" "passes hex reality-key"
  assert_contains "$ctl_log" "--awg-key 9999999999999999999999999999999999999999999999999999999999999999" "passes hex awg-key"
  assert_contains "$ctl_log" "authority secrets export --out ${env_dir}/authority-secrets.json" "runs secrets export"
  assert_contains "$ctl_log" "user add" "runs user add"
  assert_contains "$ctl_log" "device add" "runs device add"
  assert_contains "$ctl_log" "bundle export" "runs bundle export"
  assert_contains "$ctl_log" "--authority https://192.0.2.10:8443|signkey=2222222222222222222222222222222222222222222222222222222222222222 device invite --device bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb --out ${env_dir}/invite.json" "runs device invite with the client authority URL"

  # Online run invokes sync push and manual device skips bundle export cleanly.
  local out_online
  out_online="$("$BOOTSTRAP_SH" \
    --meshctl "${env_dir}/bin/meshctl" \
    --state-dir "${env_dir}/ctl" \
    --no-passphrase \
    --authority-url https://127.0.0.1:8443 \
    --sign-key 2222222222222222222222222222222222222222222222222222222222222222 \
    --box-key 3333333333333333333333333333333333333333333333333333333333333333 \
    --secrets-out "${env_dir}/authority-secrets2.json" \
    --network-id-out "${env_dir}/network_id2" \
    --bundle-out "${env_dir}/out2.bundle")"
  assert_contains "$out_online" "sub export" "manual device points to sub export"
  assert_not_contains "$out_online" "meshvpn-invite:" "manual device gets no invite"
  ctl_log="$(cat "${env_dir}/logs/meshctl.log")"
  assert_contains "$ctl_log" "sync push" "online bootstrap runs sync push"
}

test_defects_regression() {
  local env_dir
  env_dir="$(make_env regressions)"
  write_stubs "$env_dir"

  # 1. Node-only install without --node-authority must fail before any side effects.
  local rc=0 err_out=""
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role node \
    --firewall none 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected error for --role node without --node-authority\n' >&2
    return 1
  fi
  assert_contains "$err_out" "--node-authority" "mentions missing --node-authority"
  assert_file_missing "${env_dir}/root/usr/local/bin/meshd" "no binary installed on early validation failure"
  assert_file_missing "${env_dir}/root/var/lib/meshd" "no data dir created on early validation failure"

  # 2. Pre-existing inet meshd nft table must NOT be deleted by uninstall.
  printf 'table inet meshd {\n  chain input {\n    tcp dport 22 accept\n  }\n}\n' >"${env_dir}/state/nft_inet_meshd.txt"
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --data-dir /srv/meshd-data \
    --port 443/tcp \
    --firewall nft \
    --no-start >/dev/null
  local unit_txt
  unit_txt="$(cat "${env_dir}/root/etc/systemd/system/meshd.service")"
  assert_contains "$unit_txt" "ReadWritePaths=/srv/meshd-data" "custom data-dir gets ReadWritePaths"
  assert_not_contains "$unit_txt" "StateDirectory=meshd" "custom data-dir replaces StateDirectory=meshd"
  assert_not_contains "$unit_txt" "StateDirectoryMode=0700" "custom non-/var/lib data-dir drops StateDirectoryMode"

  mkdir -p "${env_dir}/root/srv/meshd-data/node" "${env_dir}/root/srv/meshd-data/extsub"
  printf '{}\n' >"${env_dir}/root/srv/meshd-data/node/state.json"
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall --data-dir /srv/meshd-data >/dev/null
  assert_file_exists "${env_dir}/state/nft_inet_meshd.txt" "uninstall preserves pre-existing inet meshd table"
  assert_file_missing "${env_dir}/root/srv/meshd-data/node" "uninstall removes node state dir"
  assert_file_missing "${env_dir}/root/srv/meshd-data/extsub" "uninstall removes extsub cache dir"
  assert_file_missing "${env_dir}/root/srv/meshd-data" "uninstall removes emptied custom data dir"

  # 3. Unbracketed IPv6 listener in ss output must trigger port conflict check.
  local env2
  env2="$(make_env ipv6_conflict)"
  write_stubs "$env2"
  cat >"${env2}/state/ss.out" <<'SS'
tcp LISTEN 0 511 :::443 :::* users:(("nginx",pid=42,fd=6))
SS
  rc=0
  err_out="$(PATH="${env2}/bin:$PATH" MESHD_ROOT="${env2}/root" "$INSTALL_SH" \
    --binary "${env2}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --port 443/tcp \
    --firewall none 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected port conflict for unbracketed IPv6 listener\n' >&2
    return 1
  fi
  assert_contains "$err_out" "already in use" "detects unbracketed IPv6 conflict"

  # 4. Inline CLI secret flags (--*-secret-hex) are rejected so secrets never
  # appear in /proc/<pid>/cmdline or shell history; --secrets-stdin writes a
  # mode 0600 secrets_file instead.
  local env3
  env3="$(make_env inline_secrets)"
  write_stubs "$env3"
  for flag in --cred-secret-hex --pseudo-secret-hex --sub-secret-hex; do
    rc=0
    err_out="$(PATH="${env3}/bin:$PATH" MESHD_ROOT="${env3}/root" "$INSTALL_SH" \
      --binary "${env3}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      "$flag" 1111111111111111111111111111111111111111111111111111111111111111 \
      --firewall none \
      --no-start 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
      printf 'FAIL: expected error for CLI secret flag %s\n' "$flag" >&2
      return 1
    fi
    assert_contains "$err_out" "$flag" "reports rejected CLI secret flag name"
    assert_contains "$err_out" "--secrets-file" "guides operator to --secrets-file"
  done

  # 5. --secrets-stdin writes mode 0600 authority-secrets.json and keeps config.json
  # free of inline secrets; write_atomic_file with mode 0600 and service_config=1
  # never weakens 0600 to 0640 via chmod g+r.
  printf '{"cred_secret_hex":"%s","pseudo_secret_hex":"%s","sub_secret_hex":"%s"}\n' \
    "$NET_ID" "$NET_ID" "$NET_ID" | \
    PATH="${env3}/bin:$PATH" MESHD_ROOT="${env3}/root" "$INSTALL_SH" \
      --binary "${env3}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      --secrets-stdin \
      --firewall none \
      --no-start >/dev/null
  assert_file_exists "${env3}/root/etc/meshd/authority-secrets.json" "secrets-stdin creates authority-secrets.json"
  assert_eq "600" "$(stat -c '%a' "${env3}/root/etc/meshd/authority-secrets.json")" "authority-secrets.json mode 0600"
  local stdin_cfg
  stdin_cfg="$(cat "${env3}/root/etc/meshd/config.json")"
  assert_contains "$stdin_cfg" '"secrets_file":' "config.json references secrets_file"
  assert_not_contains "$stdin_cfg" '"cred_secret_hex"' "config.json does not inline secrets"

  # Test write_secrets_file and write_config_file with MESHD_ROOT="" and stubbed
  # chown so the production ownership policies are verified: secrets_file stays
  # strictly 0600 owned by service user, while config.json (even with legacy
  # inline "secrets") stays root:${SERVICE_USER} 0640 so check_trusted_path
  # never blocks subsequent upgrades or uninstall.
  local wa_dir="${env3}/wa_test"
  mkdir -p "$wa_dir/bin" "$wa_dir/out"
  cat >"$wa_dir/bin/chown" <<'CHOWN_STUB'
#!/usr/bin/env bash
printf 'chown %s\n' "$*" >>"${WA_CHOWN_LOG}"
CHOWN_STUB
  chmod +x "$wa_dir/bin/chown"
  WA_CHOWN_LOG="${wa_dir}/chown.log" \
  PATH="${wa_dir}/bin:$PATH" \
  bash -c '
    set -euo pipefail
    eval "$(sed -n "/^write_atomic_file()/,/^}/p" "$1")"
    eval "$(sed -n "/^write_config_file()/,/^}/p" "$1")"
    eval "$(sed -n "/^write_secrets_file()/,/^}/p" "$1")"
    DRY_RUN=0
    MESHD_ROOT=""
    SERVICE_USER="meshd"
    write_secrets_file "$2/secret.json" "{\"secret\":1}"
    write_config_file "$2/config.json" "{\"authority\":{\"secrets\":{\"cred_secret_hex\":\"aa\"}}}"
  ' _ "$INSTALL_SH" "$wa_dir/out"
  assert_eq "600" "$(stat -c '%a' "$wa_dir/out/secret.json")" "write_secrets_file preserves strict 0600"
  assert_eq "640" "$(stat -c '%a' "$wa_dir/out/config.json")" "write_config_file keeps 0640 even with legacy inline secrets"
  local chown_log
  chown_log="$(cat "$wa_dir/chown.log")"
  assert_contains "$chown_log" "chown meshd:meshd $wa_dir/out/secret.json." "secrets_file owned by service user"
  assert_contains "$chown_log" "chown root:meshd $wa_dir/out/config.json." "config.json with inline secrets stays root:service_group"
  assert_not_contains "$chown_log" "chown meshd:meshd $wa_dir/out/config.json." "config.json must never be chowned to service user"

  # 6. Custom /var/lib/<name> data-dir updates StateDirectory=.
  local env4
  env4="$(make_env varlib_custom)"
  write_stubs "$env4"
  PATH="${env4}/bin:$PATH" MESHD_ROOT="${env4}/root" "$INSTALL_SH" \
    --binary "${env4}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --data-dir /var/lib/meshd-2 \
    --firewall none \
    --no-start >/dev/null
  unit_txt="$(cat "${env4}/root/etc/systemd/system/meshd.service")"
  assert_contains "$unit_txt" "StateDirectory=meshd-2" "custom /var/lib data-dir updates StateDirectory"
  assert_contains "$unit_txt" "StateDirectoryMode=0700" "custom /var/lib data-dir keeps StateDirectoryMode"
  assert_contains "$unit_txt" "LimitNOFILE=65536" "meshd.service sets LimitNOFILE for 1000+ users"
  assert_contains "$unit_txt" "TasksMax=" "meshd.service sets explicit TasksMax budget"
  assert_contains "$unit_txt" "UMask=0077" "meshd.service sets UMask=0077"
}

test_authority_random_port_persistence() {
  local env_dir
  env_dir="$(make_env random_port)"
  write_stubs "$env_dir"

  # 1. Fresh entry install without --authority-listen picks a random high port and persists it.
  local out1 cfg1 port1 manifest1
  out1="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --firewall nft)"
  cfg1="$(cat "${env_dir}/root/etc/meshd/config.json")"
  port1="$(sed -n -E 's/.*"listen_addr": "127\.0\.0\.1:([0-9]+)".*/\1/p' <<<"$cfg1" | head -n1)"
  if [[ ! "$port1" =~ ^[0-9]+$ ]] || (( 10#$port1 < 10000 || 10#$port1 > 32767 )); then
    printf 'FAIL: expected random high authority port in [10000,32767], got %q\n' "$port1" >&2
    return 1
  fi
  assert_contains "$out1" "authority_listen=127.0.0.1:${port1}" "prints chosen authority_listen"
  manifest1="$(cat "${env_dir}/root/etc/meshd/.install-manifest")"
  assert_contains "$manifest1" "authority_port=${port1}" "persists authority_port in manifest"

  # 2. Reinstall without --authority-listen keeps the persisted port and does not restart.
  cat >"${env_dir}/state/ss.out" <<SS
tcp LISTEN 0 4096 127.0.0.1:${port1} 0.0.0.0:* users:(("meshd",pid=100,fd=3))
SS
  printf 'MARKER\n' >>"${env_dir}/logs/systemctl.log"
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --firewall nft >/dev/null
  assert_contains "$(cat "${env_dir}/root/etc/meshd/config.json")" "\"listen_addr\": \"127.0.0.1:${port1}\"" "reinstall keeps persisted port"
  assert_not_contains "$(sed -n '/^MARKER$/,$p' "${env_dir}/logs/systemctl.log")" "systemctl restart" "reinstall with unchanged port does not restart"

  # 3. Existing install without authority_port in manifest keeps its config.json port
  #    (even with a nested object containing listen_addr before it).
  local env2
  env2="$(make_env legacy_port)"
  write_stubs "$env2"
  mkdir -p "${env2}/root/etc/meshd" "${env2}/root/var/lib/meshd"
  printf 'config_file=/etc/meshd/config.json\n' >"${env2}/root/etc/meshd/.install-manifest"
  cat >"${env2}/root/etc/meshd/config.json" <<'JSON'
{
  "authority": {
    "probe_sink": {"listen_addr": "127.0.0.1:9999"},
    "listen_addr": "127.0.0.1:8443"
  }
}
JSON
  PATH="${env2}/bin:$PATH" MESHD_ROOT="${env2}/root" "$INSTALL_SH" \
    --binary "${env2}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --firewall none \
    --no-start >/dev/null
  assert_contains "$(cat "${env2}/root/etc/meshd/config.json")" '"listen_addr": "127.0.0.1:8443"' "legacy install keeps 8443"
  assert_contains "$(cat "${env2}/root/etc/meshd/.install-manifest")" "authority_port=8443" "legacy install persists 8443"

  # 4. Non-entry authority without --authority-listen opens its chosen port and keeps it on reinstall.
  local env3 port3
  env3="$(make_env auth_only_port)"
  write_stubs "$env3"
  PATH="${env3}/bin:$PATH" MESHD_ROOT="${env3}/root" "$INSTALL_SH" \
    --binary "${env3}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --firewall nft \
    --no-start >/dev/null
  port3="$(sed -n 's/^authority_port=//p' "${env3}/root/etc/meshd/.install-manifest" | head -n1)"
  if [[ ! "$port3" =~ ^[0-9]+$ ]] || (( 10#$port3 < 10000 || 10#$port3 > 32767 )); then
    printf 'FAIL: expected random high port for authority-only, got %q\n' "$port3" >&2
    return 1
  fi
  assert_contains "$(cat "${env3}/root/etc/meshd/config.json")" "\"listen_addr\": \"0.0.0.0:${port3}\"" "authority-only binds 0.0.0.0:<random>"
  assert_contains "$(cat "${env3}/logs/nft.log")" "nft add rule inet meshd input tcp dport ${port3} accept" "nft opens random authority port"

  # 5. Explicit --authority-listen overrides and updates the persisted port.
  PATH="${env3}/bin:$PATH" MESHD_ROOT="${env3}/root" "$INSTALL_SH" \
    --binary "${env3}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 192.0.2.10:19443 \
    --firewall nft \
    --no-start >/dev/null
  assert_eq "19443" "$(sed -n 's/^authority_port=//p' "${env3}/root/etc/meshd/.install-manifest")" "explicit flag updates authority_port"
  assert_eq "1" "$(grep -c '^authority_port=' "${env3}/root/etc/meshd/.install-manifest")" "single authority_port entry"

  # 6. Absurdly long / overflowing authority_port in manifest is ignored and falls back normally.
  local env4 port4 bad_port
  for bad_port in "99999999999999999999999999999999999999999" "18446744073709551617"; do
    env4="$(make_env "overflow_port_${#bad_port}")"
    write_stubs "$env4"
    mkdir -p "${env4}/root/etc/meshd"
    printf 'authority_port=%s\n' "$bad_port" >"${env4}/root/etc/meshd/.install-manifest"
    PATH="${env4}/bin:$PATH" MESHD_ROOT="${env4}/root" "$INSTALL_SH" \
      --binary "${env4}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      --firewall none \
      --no-start >/dev/null
    port4="$(sed -n 's/^authority_port=//p' "${env4}/root/etc/meshd/.install-manifest" | head -n1)"
    if [[ ! "$port4" =~ ^[0-9]+$ ]] || (( 10#$port4 < 10000 || 10#$port4 > 32767 )); then
      printf 'FAIL: expected random high fallback port for bad authority_port=%q, got %q\n' "$bad_port" "$port4" >&2
      return 1
    fi
    assert_contains "$(cat "${env4}/root/etc/meshd/config.json")" "\"listen_addr\": \"0.0.0.0:${port4}\"" "fallback listen_addr for bad port"
  done

  # 7. Overflowing manifest authority_port falls back to existing config.json port when present.
  local env5
  env5="$(make_env overflow_port_cfg)"
  write_stubs "$env5"
  mkdir -p "${env5}/root/etc/meshd" "${env5}/root/var/lib/meshd"
  printf 'config_file=/etc/meshd/config.json\nauthority_port=99999999999999999999999999999999999999999\n' >"${env5}/root/etc/meshd/.install-manifest"
  cat >"${env5}/root/etc/meshd/config.json" <<'JSON'
{
  "authority": {
    "listen_addr": "127.0.0.1:18443"
  }
}
JSON
  PATH="${env5}/bin:$PATH" MESHD_ROOT="${env5}/root" "$INSTALL_SH" \
    --binary "${env5}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --firewall none \
    --no-start >/dev/null
  assert_contains "$(cat "${env5}/root/etc/meshd/config.json")" '"listen_addr": "127.0.0.1:18443"' "overflow falls back to config.json port"
  assert_eq "18443" "$(sed -n 's/^authority_port=//p' "${env5}/root/etc/meshd/.install-manifest")" "manifest repaired with config.json port"
}

test_public_sub_tls_flags() {
  local env_dir
  env_dir="$(make_env pubsub_tls)"
  write_stubs "$env_dir"

  # 1. Non-loopback --public-sub-listen without cert/key fails early with no side effects.
  local rc=0 err_out=""
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --public-sub-listen 192.0.2.20:8444 \
    --firewall none \
    --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected error for non-loopback --public-sub-listen without cert/key\n' >&2
    return 1
  fi
  assert_contains "$err_out" "--tls-cert-path" "error mentions --tls-cert-path"
  assert_contains "$err_out" "--tls-key-path" "error mentions --tls-key-path"
  assert_file_missing "${env_dir}/root/usr/local/bin/meshd" "no binary installed on missing TLS flags"
  assert_file_missing "${env_dir}/root/etc/meshd/config.json" "no config written on missing TLS flags"

  # 2. Only one of --tls-cert-path / --tls-key-path fails early.
  rc=0
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --public-sub-listen 192.0.2.20:8444 \
    --tls-cert-path /etc/ssl/fullchain.pem \
    --firewall none \
    --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected error when only --tls-cert-path is supplied\n' >&2
    return 1
  fi
  assert_contains "$err_out" "both be specified" "explains paired TLS flags"

  # 3. Non-authority role rejects --tls-cert-path / --tls-key-path.
  rc=0
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role node \
    --node-authority "https://192.0.2.10:8443|signkey=2222222222222222222222222222222222222222222222222222222222222222" \
    --tls-cert-path /etc/ssl/fullchain.pem \
    --tls-key-path /etc/ssl/privkey.pem \
    --firewall none \
    --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected error for TLS flags without authority role\n' >&2
    return 1
  fi
  assert_contains "$err_out" "authority role" "explains authority role requirement"

  # 4. Loopback --public-sub-listen succeeds without cert/key.
  local env_lb
  env_lb="$(make_env pubsub_lb)"
  write_stubs "$env_lb"
  PATH="${env_lb}/bin:$PATH" MESHD_ROOT="${env_lb}/root" "$INSTALL_SH" \
    --binary "${env_lb}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 127.0.0.1:18443 \
    --public-sub-listen 127.0.0.1:18444 \
    --firewall none \
    --no-start >/dev/null
  assert_contains "$(cat "${env_lb}/root/etc/meshd/config.json")" '"public_sub_listen_addr": "127.0.0.1:18444"' "loopback public sub written"
  assert_not_contains "$(cat "${env_lb}/root/etc/meshd/config.json")" '"tls_cert_path"' "loopback omits tls_cert_path"

  # 5. Non-loopback with cert/key writes both to config.json and preserves them on reinstall.
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 192.0.2.20:18443 \
    --public-sub-listen 192.0.2.20:8444 \
    --tls-cert-path /etc/ssl/fullchain.pem \
    --tls-key-path /etc/ssl/privkey.pem \
    --firewall none \
    --no-start >/dev/null
  local cfg_txt manifest_txt
  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" '"public_sub_listen_addr": "192.0.2.20:8444"' "config has public_sub_listen_addr"
  assert_contains "$cfg_txt" '"tls_cert_path": "/etc/ssl/fullchain.pem"' "config has tls_cert_path"
  assert_contains "$cfg_txt" '"tls_key_path": "/etc/ssl/privkey.pem"' "config has tls_key_path"
  manifest_txt="$(cat "${env_dir}/root/etc/meshd/.install-manifest")"
  assert_contains "$manifest_txt" "tls_cert_path=/etc/ssl/fullchain.pem" "manifest persists tls_cert_path"
  assert_contains "$manifest_txt" "tls_key_path=/etc/ssl/privkey.pem" "manifest persists tls_key_path"

  # Reinstall without --tls-cert-path/--tls-key-path keeps existing paths.
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 192.0.2.20:18443 \
    --public-sub-listen 192.0.2.20:8444 \
    --firewall none \
    --no-start >/dev/null
  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" '"tls_cert_path": "/etc/ssl/fullchain.pem"' "reinstall keeps tls_cert_path"
  assert_contains "$cfg_txt" '"tls_key_path": "/etc/ssl/privkey.pem"' "reinstall keeps tls_key_path"

  # Reinstall with only one new TLS flag fails rather than mixing old and new.
  rc=0
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 192.0.2.20:18443 \
    --public-sub-listen 192.0.2.20:8444 \
    --tls-cert-path /etc/ssl/new-fullchain.pem \
    --firewall none \
    --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected error when overriding only --tls-cert-path\n' >&2
    return 1
  fi
  assert_contains "$err_out" "both be specified" "partial override rejected"

  # Explicit override updates both config.json and manifest.
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 192.0.2.20:18443 \
    --public-sub-listen 192.0.2.20:8444 \
    --tls-cert-path /etc/ssl/new-fullchain.pem \
    --tls-key-path /etc/ssl/new-privkey.pem \
    --firewall none \
    --no-start >/dev/null
  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" '"tls_cert_path": "/etc/ssl/new-fullchain.pem"' "override updates tls_cert_path"
  assert_contains "$cfg_txt" '"tls_key_path": "/etc/ssl/new-privkey.pem"' "override updates tls_key_path"
  assert_eq "1" "$(grep -c '^tls_cert_path=' "${env_dir}/root/etc/meshd/.install-manifest")" "single tls_cert_path manifest entry"

  # 6. Reject double quotes, backslashes, and control characters in TLS paths at flag parsing.
  local env_bad bad_path bad_flag
  for bad_flag in "--tls-cert-path" "--tls-key-path"; do
    for bad_path in '/etc/ssl/a"b.pem' '/etc/ssl/a\b.pem' $'/etc/ssl/a\nb.pem' $'/etc/ssl/a\tb.pem' $'/etc/ssl/a\x1bb.pem' $'/etc/ssl/a\x7fb.pem'; do
      env_bad="$(make_env pubsub_badpath)"
      write_stubs "$env_bad"
      rc=0
      err_out="$(PATH="${env_bad}/bin:$PATH" MESHD_ROOT="${env_bad}/root" "$INSTALL_SH" \
        --binary "${env_bad}/bin/meshd" \
        --network-id "$NET_ID" \
        --role authority \
        --public-sub-listen 192.0.2.20:8444 \
        "$bad_flag" "$bad_path" \
        --firewall none \
        --no-start 2>&1)" || rc=$?
      if [[ "$rc" -eq 0 ]]; then
        printf 'FAIL: expected rejection for %s=%q\n' "$bad_flag" "$bad_path" >&2
        return 1
      fi
      assert_contains "$err_out" "invalid ${bad_flag}" "error names ${bad_flag}"
      assert_contains "$err_out" "double quotes, backslashes, or control characters" "error explains forbidden characters"
      assert_file_missing "${env_bad}/root/usr/local/bin/meshd" "no binary installed on invalid ${bad_flag}"
      assert_file_missing "${env_bad}/root/etc/meshd/config.json" "no config written on invalid ${bad_flag}"
    done
  done
}

test_secret_base_paths() {
  local env_dir
  env_dir="$(make_env secret_paths)"
  write_stubs "$env_dir"

  # 1. Fresh combined authority,node install generates api_paths/sub_paths,
  #    includes api_path in node.authorities[0].url, and prints full URLs.
  local out cfg_txt
  out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --authority-listen 127.0.0.1:18443 \
    --site-dir /var/www/site \
    --firewall none \
    --no-start)"
  assert_contains "$out" "authority_api_path=/EgijRRW-by_G5ho4L5LHkQ" "prints generated api path"
  assert_contains "$out" "authority_url=https://127.0.0.1:18443/EgijRRW-by_G5ho4L5LHkQ" "prints full authority_url"
  assert_contains "$out" "authority_sub_path=/d20tt69Cm5yw19K_nqWkBQ" "prints generated sub path"
  assert_contains "$out" "sub_url=https://127.0.0.1:18443/d20tt69Cm5yw19K_nqWkBQ/v1/sub" "prints full sub_url"

  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" '"api_paths": ["/EgijRRW-by_G5ho4L5LHkQ"]' "config has api_paths"
  assert_contains "$cfg_txt" '"sub_paths": ["/d20tt69Cm5yw19K_nqWkBQ"]' "config has sub_paths"
  assert_contains "$cfg_txt" '"site_dir": "/var/www/site"' "config has site_dir"
  assert_contains "$cfg_txt" '"url": "https://127.0.0.1:18443/EgijRRW-by_G5ho4L5LHkQ"' "node authority URL includes api path"
  assert_not_contains "$(cat "${env_dir}/root/etc/meshd/.install-manifest")" "EgijRRW" "manifest does not store api path"

  # 2. Rotation via explicit --api-path (two paths) and reinstall preserves them.
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --authority-listen 127.0.0.1:18443 \
    --api-path /sD_7Cq8zq6yUeMcrhtoCqQ \
    --api-path /EgijRRW-by_G5ho4L5LHkQ \
    --firewall none \
    --no-start >/dev/null
  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" '"api_paths": ["/sD_7Cq8zq6yUeMcrhtoCqQ", "/EgijRRW-by_G5ho4L5LHkQ"]' "rotation list written"
  assert_contains "$cfg_txt" '"sub_paths": ["/d20tt69Cm5yw19K_nqWkBQ"]' "reinstall keeps sub_paths"
  assert_contains "$cfg_txt" '"site_dir": "/var/www/site"' "reinstall keeps site_dir"
  assert_contains "$cfg_txt" '"url": "https://127.0.0.1:18443/sD_7Cq8zq6yUeMcrhtoCqQ"' "node uses current api path"

  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority,node \
    --entry \
    --authority-listen 127.0.0.1:18443 \
    --firewall none \
    --no-start >/dev/null
  cfg_txt="$(cat "${env_dir}/root/etc/meshd/config.json")"
  assert_contains "$cfg_txt" '"api_paths": ["/sD_7Cq8zq6yUeMcrhtoCqQ", "/EgijRRW-by_G5ho4L5LHkQ"]' "reinstall preserves rotation list"

  # 3. Invalid or conflicting paths fail without echoing the secret value.
  local rc=0 err_out=""
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --api-path /short-secret-value \
    --firewall none \
    --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected rejection for short --api-path\n' >&2
    return 1
  fi
  assert_not_contains "$err_out" "short-secret-value" "error does not echo invalid path"

  rc=0
  err_out="$(PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --api-path /EgijRRW-by_G5ho4L5LHkQ \
    --sub-path /EgijRRW-by_G5ho4L5LHkQ \
    --firewall none \
    --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected rejection when api_path == sub_path\n' >&2
    return 1
  fi
  assert_not_contains "$err_out" "EgijRRW" "conflict error does not echo path"

  # 4. Existing managed config without api_paths/sub_paths keeps omission and warns.
  local env_legacy
  env_legacy="$(make_env secret_paths_legacy)"
  write_stubs "$env_legacy"
  mkdir -p "${env_legacy}/root/etc/meshd" "${env_legacy}/root/var/lib/meshd/keys"
  printf 'stub-sign\n' >"${env_legacy}/root/var/lib/meshd/keys/sign.key"
  printf 'stub-issuer\n' >"${env_legacy}/root/var/lib/meshd/keys/issuer.key"
  printf 'config_file=/etc/meshd/config.json\n' >"${env_legacy}/root/etc/meshd/.install-manifest"
  cat >"${env_legacy}/root/etc/meshd/config.json" <<JSON
{
  "roles": ["authority"],
  "network_id": "${NET_ID}",
  "key_dir": "${env_legacy}/root/var/lib/meshd/keys",
  "data_dir": "${env_legacy}/root/var/lib/meshd",
  "authority": {
    "listen_addr": "127.0.0.1:18443"
  }
}
JSON
  local leg_err=""
  leg_err="$(PATH="${env_legacy}/bin:$PATH" MESHD_ROOT="${env_legacy}/root" "$INSTALL_SH" \
    --binary "${env_legacy}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 127.0.0.1:18443 \
    --firewall none \
    --no-start 2>&1 >/dev/null)"
  assert_contains "$leg_err" "ADR-0043" "legacy reinstall warns about ADR-0043"
  assert_not_contains "$(cat "${env_legacy}/root/etc/meshd/config.json")" '"api_paths"' "legacy reinstall keeps api_paths omitted"
}

test_systemctl_guarded_without_systemd() {
  # 1. Failing systemctl (e.g. container/WSL where PID 1 is not systemd) warns
  #    and still prints the public identity block.
  local env_fail
  env_fail="$(make_env systemctl_fail)"
  write_stubs "$env_fail"
  cat >"${env_fail}/bin/systemctl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'systemctl %s\n' "\$*" >>"${env_fail}/logs/systemctl.log"
echo "System has not been booted with systemd as init system (PID 1). Can't operate." >&2
exit 1
EOF
  chmod +x "${env_fail}/bin/systemctl"

  local out_file="${env_fail}/stdout.txt" err_file="${env_fail}/stderr.txt"
  PATH="${env_fail}/bin:$PATH" MESHD_ROOT="${env_fail}/root" "$INSTALL_SH" \
    --binary "${env_fail}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 127.0.0.1:18501 \
    --firewall none \
    --no-start >"$out_file" 2>"$err_file"
  local out err sys_log
  out="$(cat "$out_file")"
  err="$(cat "$err_file")"
  sys_log="$(cat "${env_fail}/logs/systemctl.log")"
  assert_contains "$out" "=== meshd public identity ===" "failing systemctl still prints identity header (--no-start)"
  assert_contains "$out" "node_id=1111111111111111111111111111111111111111111111111111111111111111" "failing systemctl still prints node_id (--no-start)"
  assert_contains "$out" "issuer_key=5555555555555555555555555555555555555555555555555555555555555555" "failing systemctl still prints issuer_key (--no-start)"
  assert_contains "$err" "WARNING: systemctl daemon-reload failed" "warns on daemon-reload failure"
  assert_contains "$err" "WARNING: systemctl enable meshd.service failed" "warns on enable failure"
  assert_contains "$sys_log" "systemctl daemon-reload" "attempted daemon-reload"
  assert_contains "$sys_log" "systemctl enable meshd.service" "attempted enable"
  assert_not_contains "$sys_log" "systemctl start meshd.service" "--no-start skips start"
  assert_file_exists "${env_fail}/root/etc/meshd/config.json" "config written despite failing systemctl"
  assert_file_exists "${env_fail}/root/etc/systemd/system/meshd.service" "unit written despite failing systemctl"
  assert_file_exists "${env_fail}/root/etc/meshd/.install-manifest" "manifest written despite failing systemctl"

  # Same environment without --no-start: start failure is also guarded.
  : >"${env_fail}/logs/systemctl.log"
  PATH="${env_fail}/bin:$PATH" MESHD_ROOT="${env_fail}/root" "$INSTALL_SH" \
    --binary "${env_fail}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 127.0.0.1:18501 \
    --firewall none >"$out_file" 2>"$err_file"
  out="$(cat "$out_file")"
  err="$(cat "$err_file")"
  sys_log="$(cat "${env_fail}/logs/systemctl.log")"
  assert_contains "$out" "=== meshd public identity ===" "failing systemctl still prints identity header (start)"
  assert_contains "$err" "WARNING: systemctl start meshd.service failed" "warns on start failure"
  assert_contains "$sys_log" "systemctl start meshd.service" "attempted start"

  # 2. Missing systemctl on PATH skips daemon-reload/enable/start cleanly.
  local env_miss nosys_bin tool tool_path
  env_miss="$(make_env systemctl_missing)"
  write_stubs "$env_miss"
  rm -f "${env_miss}/bin/systemctl"
  nosys_bin="${env_miss}/nosys-bin"
  mkdir -p "$nosys_bin"
  for tool in "${env_miss}/bin"/*; do
    ln -s "$tool" "${nosys_bin}/$(basename "$tool")"
  done
  for tool in sh bash env dirname basename cat cp mv rm mkdir rmdir chmod cmp touch grep sed awk head od tr base64 id stat mktemp; do
    if tool_path="$(command -v "$tool" 2>/dev/null)" && [[ -x "$tool_path" ]]; then
      [[ -e "${nosys_bin}/${tool}" ]] || ln -s "$tool_path" "${nosys_bin}/${tool}"
    fi
  done
  out_file="${env_miss}/stdout.txt"
  err_file="${env_miss}/stderr.txt"
  PATH="$nosys_bin" MESHD_ROOT="${env_miss}/root" "$INSTALL_SH" \
    --binary "${env_miss}/bin/meshd" \
    --network-id "$NET_ID" \
    --role authority \
    --authority-listen 127.0.0.1:18501 \
    --firewall none >"$out_file" 2>"$err_file"
  out="$(cat "$out_file")"
  err="$(cat "$err_file")"
  assert_contains "$out" "=== meshd public identity ===" "missing systemctl still prints identity header"
  assert_contains "$out" "node_id=1111111111111111111111111111111111111111111111111111111111111111" "missing systemctl still prints node_id"
  assert_contains "$err" "WARNING: systemctl not found; skipping: systemctl daemon-reload" "warns daemon-reload skipped"
  assert_contains "$err" "WARNING: systemctl not found; skipping: systemctl enable meshd.service" "warns enable skipped"
  assert_contains "$err" "WARNING: systemctl not found; skipping: systemctl start meshd.service" "warns start skipped"
  assert_file_exists "${env_miss}/root/etc/meshd/config.json" "config written without systemctl"
  assert_file_exists "${env_miss}/root/etc/systemd/system/meshd.service" "unit written without systemctl"
}

test_preserve_operator_config() {
  local env_dir cfg
  env_dir="$(make_env operator)"
  write_stubs "$env_dir"
  export PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root"
  "$INSTALL_SH" --binary "${env_dir}/bin/meshd" --network-id "$NET_ID" --firewall none >/dev/null
  cfg="$MESHD_ROOT/etc/meshd/config.json"
  sed -i -e 's/"info"/"debug"/' -e 's/"is_entry": true/"is_entry": false, "poll_interval": "42s"/' \
    -e 's/127[.]0[.]0[.]1:[0-9]*/127.0.0.1:41234/g' \
    -e '/"node": {/a\    "hy2_masquerade": {"enabled": true, "dir": "/srv/site}one"},' \
    -e '/"authority": {/a\    "peers": [{"url": "https://example.test"}],' "$cfg"
  cp "$cfg" "$env_dir/edited"
  "$INSTALL_SH" --firewall none >/dev/null
  cmp "$cfg" "$env_dir/edited" || { echo "reinstall overwrote operator settings" >&2; return 1; }
  "$INSTALL_SH" --log-level warn --firewall none >/dev/null
  assert_contains "$(cat "$cfg")" '"log_level": "warn"' "explicit override"
  assert_contains "$(cat "$cfg")" '"poll_interval": "42s"' "preserve node settings"
  assert_contains "$(cat "$cfg")" 'https://example.test' "preserve authority peers"
  assert_contains "$(cat "$cfg")" '/srv/site}one' "preserve nested JSON containing a brace"
  assert_contains "$(cat "$MESHD_ROOT/etc/meshd/.install-manifest")" "authority_port=41234" "edited port supersedes manifest"
}

test_untrusted_manifest() {
  local env_dir legacy
  env_dir="$(make_env untrusted_manifest)"
  write_stubs "$env_dir"
  export PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root"
  legacy="$MESHD_ROOT/var/lib/meshd/.install-manifest"
  mkdir -p "$(dirname "$legacy")"
  printf 'keep\n' >"$MESHD_ROOT/victim"
  ln -s "$MESHD_ROOT/victim" "$legacy"
  "$INSTALL_SH" --binary "${env_dir}/bin/meshd" --firewall none >/dev/null
  assert_eq keep "$(cat "$MESHD_ROOT/victim")" "install must ignore legacy manifest symlink"
}

test_untrusted_uninstall() {
  local env_dir legacy
  env_dir="$(make_env untrusted_uninstall)"
  write_stubs "$env_dir"
  export PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root"
  legacy="$MESHD_ROOT/var/lib/meshd/.install-manifest"
  mkdir -p "$(dirname "$legacy")"
  touch "$MESHD_ROOT/victim"
  printf 'bin_path=/victim\n' >"$legacy"
  "$INSTALL_SH" uninstall >/dev/null
  assert_file_exists "$MESHD_ROOT/victim" "uninstall must ignore legacy manifest contents"
}

test_protected_manifest() {
  local env_dir manifest
  env_dir="$(make_env protected_manifest)"
  write_stubs "$env_dir"
  export PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root"
  manifest="$MESHD_ROOT/etc/meshd/.install-manifest"
  "$INSTALL_SH" --binary "${env_dir}/bin/meshd" --firewall none >/dev/null
  assert_eq 600 "$(stat -c %a "$manifest")" "private install manifest"
  cp "$manifest" "$env_dir/saved"
  rm "$manifest"
  printf 'bin_path=/victim\n' >"$MESHD_ROOT/forged"
  touch "$MESHD_ROOT/victim"
  ln -s "$MESHD_ROOT/forged" "$manifest"
  if "$INSTALL_SH" uninstall >/dev/null 2>&1 || "$INSTALL_SH" --firewall none >/dev/null 2>&1; then
    echo "accepted manifest symlink" >&2
    return 1
  fi
  assert_file_exists "$MESHD_ROOT/victim" "ignored forged target"
  rm "$manifest"
  cp "$env_dir/saved" "$manifest"
  chmod g+w "$MESHD_ROOT/etc/meshd"
  if "$INSTALL_SH" uninstall >/dev/null 2>&1; then
    echo "accepted writable manifest parent" >&2
    return 1
  fi
  chmod g-w "$MESHD_ROOT/etc/meshd"
  touch "$MESHD_ROOT/var/lib/meshd/keys/unrelated"
  "$INSTALL_SH" uninstall >/dev/null
  assert_file_exists "$MESHD_ROOT/var/lib/meshd/keys/unrelated" "preserve unrelated key files"
}

test_reinstall_roles() {
  local env_dir cfg
  env_dir="$(make_env reinstall_roles)"
  write_stubs "$env_dir"
  export PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root"
  cfg="$MESHD_ROOT/etc/meshd/config.json"
  "$INSTALL_SH" --binary "${env_dir}/bin/meshd" --role node --no-entry \
    --node-authority "https://example.test|signkey=$NET_ID" --network-id "$NET_ID" --firewall none >/dev/null
  cp "$cfg" "$env_dir/saved"
  "$INSTALL_SH" --firewall none >/dev/null
  cmp "$cfg" "$env_dir/saved"
  printf '{"roles": [' >"$cfg"
  if "$INSTALL_SH" --log-level debug --firewall none >/dev/null 2>&1; then
    echo "reinstall accepted truncated config" >&2
    return 1
  fi
  assert_eq '{"roles": [' "$(cat "$cfg")" "broken configuration left untouched"
}

test_legacy_inline_secrets_upgrade_and_uninstall() {
  local env_dir cfg
  env_dir="$(make_env legacy_inline_secrets)"
  write_stubs "$env_dir"
  mkdir -p "${env_dir}/root/etc/meshd" "${env_dir}/root/var/lib/meshd/keys"
  printf 'stub-sign\n' >"${env_dir}/root/var/lib/meshd/keys/sign.key"
  printf 'stub-issuer\n' >"${env_dir}/root/var/lib/meshd/keys/issuer.key"
  printf 'config_file=/etc/meshd/config.json\n' >"${env_dir}/root/etc/meshd/.install-manifest"
  chmod 0600 "${env_dir}/root/etc/meshd/.install-manifest"
  cfg="${env_dir}/root/etc/meshd/config.json"
  cat >"$cfg" <<JSON
{
  "roles": ["authority"],
  "network_id": "${NET_ID}",
  "key_dir": "${env_dir}/root/var/lib/meshd/keys",
  "data_dir": "${env_dir}/root/var/lib/meshd",
  "log_level": "info",
  "authority": {
    "listen_addr": "127.0.0.1:18443",
    "secrets": {
      "cred_secret_hex": "${NET_ID}",
      "pseudo_secret_hex": "${NET_ID}",
      "sub_secret_hex": "${NET_ID}"
    }
  }
}
JSON
  chmod 0640 "$cfg"

  # 1. Upgrading a host with legacy inline authority.secrets preserves secrets
  #    and writes config.json with 0640 (root:meshd policy on real hosts), not
  #    0600/meshd:meshd which would trip check_trusted_path on the next run.
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
    --binary "${env_dir}/bin/meshd" \
    --log-level debug \
    --firewall none \
    --no-start >/dev/null
  assert_eq "640" "$(stat -c '%a' "$cfg")" "legacy inline-secrets config.json stays 0640"
  assert_contains "$(cat "$cfg")" '"log_level": "debug"' "upgrade updated log_level"
  assert_contains "$(cat "$cfg")" '"cred_secret_hex":' "upgrade preserved legacy inline secrets"

  local bad
  for bad in '{broken}' '{}' '{"sub_secret_hex":"invalid"}'; do
    if PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" --secrets-stdin --no-start --firewall none <<<"$bad" >/dev/null 2>&1; then
      printf 'FAIL: accepted invalid secrets input\n' >&2
      return 1
    fi
  done
  assert_contains "$(cat "$cfg")" '"cred_secret_hex":' "invalid stdin keeps old secrets"

  # 2. Subsequent migration to --secrets-stdin and uninstall both succeed.
  printf '{"cred_secret_hex":"%s","pseudo_secret_hex":"%s","sub_secret_hex":"%s"}\n' \
    "$NET_ID" "$NET_ID" "$NET_ID" | \
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
      --binary "${env_dir}/bin/meshd" \
      --secrets-stdin \
      --firewall none \
      --no-start >/dev/null
  chmod 0644 "${env_dir}/root/etc/meshd/authority-secrets.json"
  printf '{"cred_secret_hex":"%s","pseudo_secret_hex":"%s","sub_secret_hex":"%s"}\n' "$NET_ID" "$NET_ID" "$NET_ID" |
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" --secrets-stdin --firewall none --no-start >/dev/null
  assert_eq "600" "$(stat -c '%a' "${env_dir}/root/etc/meshd/authority-secrets.json")" "migrated secrets_file is 0600"
  assert_eq "640" "$(stat -c '%a' "$cfg")" "migrated config.json stays 0640"
  assert_contains "$(cat "$cfg")" '"secrets_file":' "migrated config references secrets_file"
  assert_not_contains "$(cat "$cfg")" '"cred_secret_hex"' "migrated config drops inline secrets"

  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall >/dev/null
  assert_file_missing "$cfg" "uninstall removes config.json"
  assert_file_missing "${env_dir}/root/etc/meshd/authority-secrets.json" "uninstall removes migrated secrets_file"
}

test_secrets_file_path_validation() {
  local env_dir cwd_dir rc err_out
  env_dir="$(make_env secrets_path_validation)"
  write_stubs "$env_dir"
  cwd_dir="${env_dir}/cwd"
  mkdir -p "$cwd_dir"

  # 1. Relative --secrets-file with --secrets-stdin must be rejected before
  #    creating any files in cwd or MESHD_ROOT.
  rc=0
  err_out="$(cd "$cwd_dir" && printf '{"cred_secret_hex":"%s"}\n' "$NET_ID" | \
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
      --binary "${env_dir}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      --secrets-file authority-secrets.json \
      --secrets-stdin \
      --firewall none \
      --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected rejection for relative --secrets-file\n' >&2
    return 1
  fi
  assert_contains "$err_out" "clean absolute file path" "explains absolute path requirement"
  assert_file_missing "${cwd_dir}/authority-secrets.json" "must not create relative secrets file in cwd"
  assert_file_missing "${env_dir}/root/etc/meshd/config.json" "no config created on relative --secrets-file"
  assert_file_missing "${env_dir}/root/usr/local/bin/meshd" "no binary installed on relative --secrets-file"

  # 2. Path traversal (..) must be rejected.
  rc=0
  err_out="$(printf '{"cred_secret_hex":"%s"}\n' "$NET_ID" | \
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
      --binary "${env_dir}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      --secrets-file /etc/meshd/../escape.json \
      --secrets-stdin \
      --firewall none \
      --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected rejection for traversal --secrets-file\n' >&2
    return 1
  fi
  assert_contains "$err_out" "unsafe path component" "explains traversal rejection"
  assert_file_missing "${env_dir}/root/etc/escape.json" "traversal target not created"

  # 3. Symlink target at --secrets-file must be rejected without touching victim.
  mkdir -p "${env_dir}/root/etc/meshd"
  printf 'victim-content\n' >"${env_dir}/victim.json"
  ln -s "${env_dir}/victim.json" "${env_dir}/root/etc/meshd/sec-link.json"
  rc=0
  err_out="$(printf '{"cred_secret_hex":"%s"}\n' "$NET_ID" | \
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
      --binary "${env_dir}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      --secrets-file /etc/meshd/sec-link.json \
      --secrets-stdin \
      --firewall none \
      --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected rejection for symlink --secrets-file target\n' >&2
    return 1
  fi
  assert_contains "$err_out" "refusing symlink" "explains symlink refusal"
  assert_eq "victim-content" "$(cat "${env_dir}/victim.json")" "symlink victim untouched"
  rm -f "${env_dir}/root/etc/meshd/sec-link.json"

  # 4. Symlinked parent directory must be rejected.
  mkdir -p "${env_dir}/outside"
  ln -s "${env_dir}/outside" "${env_dir}/root/etc/meshd/linkdir"
  rc=0
  err_out="$(printf '{"cred_secret_hex":"%s"}\n' "$NET_ID" | \
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
      --binary "${env_dir}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      --secrets-file /etc/meshd/linkdir/sec.json \
      --secrets-stdin \
      --firewall none \
      --no-start 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf 'FAIL: expected rejection for symlinked parent dir in --secrets-file\n' >&2
    return 1
  fi
  assert_contains "$err_out" "refusing symlink" "explains parent symlink refusal"
  assert_file_missing "${env_dir}/outside/sec.json" "outside dir untouched"
  rm -f "${env_dir}/root/etc/meshd/linkdir"

  # 5. Clean absolute --secrets-file with --secrets-stdin installs and uninstalls cleanly.
  printf '{"cred_secret_hex":"%s","pseudo_secret_hex":"%s","sub_secret_hex":"%s"}\n' \
    "$NET_ID" "$NET_ID" "$NET_ID" | \
    PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" \
      --binary "${env_dir}/bin/meshd" \
      --network-id "$NET_ID" \
      --role authority \
      --secrets-file /etc/meshd/custom-secrets.json \
      --secrets-stdin \
      --firewall none \
      --no-start >/dev/null
  assert_file_exists "${env_dir}/root/etc/meshd/custom-secrets.json" "custom secrets file created"
  assert_eq "600" "$(stat -c '%a' "${env_dir}/root/etc/meshd/custom-secrets.json")" "custom secrets file mode 0600"
  PATH="${env_dir}/bin:$PATH" MESHD_ROOT="${env_dir}/root" "$INSTALL_SH" uninstall >/dev/null
  assert_file_missing "${env_dir}/root/etc/meshd/custom-secrets.json" "uninstall removes custom secrets file"
}

run_test "legacy_inline_secrets_upgrade_and_uninstall" test_legacy_inline_secrets_upgrade_and_uninstall
run_test "secrets_file_path_validation" test_secrets_file_path_validation

run_test "protected_manifest" test_protected_manifest
run_test "reinstall_roles" test_reinstall_roles
run_test "preserve_operator_config" test_preserve_operator_config
run_test "untrusted_manifest" test_untrusted_manifest
run_test "untrusted_uninstall" test_untrusted_uninstall
run_test "dry_run" test_dry_run
run_test "install_idempotent_and_uninstall_nft" test_install_idempotent_and_uninstall_nft
run_test "one_pass_pending_install" test_one_pass_pending_install
run_test "probe_sink_loopback_addr" test_probe_sink_loopback_addr
run_test "port_in_use_refusal" test_port_in_use_refusal
run_test "unmanaged_service_refusal_and_adr0031" test_unmanaged_service_refusal_and_adr0031
run_test "ufw_install_and_uninstall" test_ufw_install_and_uninstall
run_test "pending_files_uninstall" test_pending_files_uninstall
run_test "bootstrap_admin" test_bootstrap_admin
run_test "defects_regression" test_defects_regression
run_test "authority_random_port_persistence" test_authority_random_port_persistence
run_test "public_sub_tls_flags" test_public_sub_tls_flags
run_test "secret_base_paths" test_secret_base_paths
run_test "systemctl_guarded_without_systemd" test_systemctl_guarded_without_systemd

printf '\nSummary: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
