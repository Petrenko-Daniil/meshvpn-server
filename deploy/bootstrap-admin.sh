#!/usr/bin/env bash
# Admin-laptop bootstrap script for MeshVPN (ADR-0027, ADR-0031).
# Runs: meshctl init -> authority add -> (key add issuer) -> node add -> user add -> device add
#       -> device invite + bundle export (device with a box_key).
# Keeps owner.key strictly on the admin laptop; never copies root or master secrets to the server.
set -euo pipefail
umask 077

MESHCTL_BIN="meshctl"
STATE_DIR=""
PASSPHRASE_FILE=""
NO_PASSPHRASE=0
OFFLINE=0
DRY_RUN=0

NETWORK_NAME="meshvpn"
OVERLAY_PREFIX="100.64.0.0/10"
AUTHORITY_URL=""
SIGN_KEY=""
BOX_KEY=""
NODE_ID=""
ISSUER_KEY=""
NODE_LABEL="node-1"
ROLES="authority,entry,exit"
NODE_OVERLAY=""
REGION=""
REALITY_KEY=""
declare -a REALITY_SHORT_IDS=()
HY2_CERT_SHA256=""
HY2_PUBKEY=""
AWG_KEY=""
AWG_IPV4_POOL=""
AWG_IPV6_POOL=""
declare -a AWG_OBFS=()
declare -a ENDPOINTS=()
declare -a TAGS=()

USER_NAME="admin"
DEVICE_LABEL="laptop"
DEVICE_KIND="linux"
DEVICE_BOX_KEY=""
BUNDLE_OUT="./first-device.bundle"
INVITE_OUT="./first-device.invite.json"
CLIENT_AUTHORITY_URL=""
SECRETS_OUT="./authority-secrets.json"
NETWORK_ID_OUT="./network_id"

usage() {
  cat <<'EOF'
Usage:
  bootstrap-admin.sh --authority-url URL --sign-key HEX --box-key HEX [options]

Required:
  --authority-url URL      Authority HTTPS URL (e.g. https://127.0.0.1:8443 or https://192.0.2.10:8443)
  --sign-key HEX           Node Ed25519 sign_key (64 hex chars, printed by install.sh)
  --box-key HEX            Node X25519 box_key (64 hex chars, printed by install.sh)

Options:
  --meshctl PATH           Path to meshctl binary (default: meshctl)
  --state-dir DIR          meshctl state directory (default: $MESHCTL_STATE_DIR or ~/.config/meshctl)
  --passphrase-file PATH   Passphrase file for owner.key / admin keyring
  --no-passphrase          Initialize owner/admin keys without passphrase (testing/quick start only)
  --offline                Pass --offline when submitting ops (useful before VPS meshd starts)
  --network-name NAME      Network name (default: meshvpn)
  --overlay-prefix CIDR    Overlay network CIDR (default: 100.64.0.0/10)
  --node-id HEX            Node ID (64 hex chars, optional; derived from sign_key if omitted)
  --issuer-key HEX         Authority issuer Ed25519 public key (64 hex chars, printed by install.sh)
  --node-label NAME        Label prefix for issuer key (default: node-1)
  --roles ROLES            Comma-separated node roles (default: authority,entry,exit)
  --node-overlay IP        Node overlay IP address
  --endpoint SPEC          Node endpoint ref=...,addr=...,port=...,profile=... (repeatable)
  --region REGION          Coarse region hint (e.g. EU)
  --tag TAG                Node tag (repeatable)
  --reality-key HEX        Optional Reality X25519 public key (64 hex chars)
  --reality-short-id HEX   Optional Reality short id (2..16 hex chars, repeatable)
  --hy2-cert-sha256 HEX    Optional Hysteria2 certificate SHA-256 (64 hex chars)
  --hy2-pubkey HEX         Optional Hysteria2 SPKI DER public key (hex)
  --awg-key HEX            Optional AmneziaWG X25519 public key (64 hex chars)
  --awg-ipv4-pool CIDR     Optional AmneziaWG IPv4 /16 pool CIDR
  --awg-ipv6-pool CIDR     Optional AmneziaWG IPv6 /64 pool CIDR
  --awg-obfs KV            Optional AmneziaWG obfs key=value (repeatable)
  --user-name NAME         Initial user display name (default: admin)
  --device-label LABEL     Initial device label (default: laptop)
  --device-kind KIND       Initial device kind: android|windows|linux|openwrt (default: linux)
  --device-box-key HEX     Initial device X25519 box_key (64 hex chars; uses --manual if omitted)
  --bundle-out PATH        Output path for exported device bundle (default: ./first-device.bundle)
  --invite-out PATH        Output path for the first device's enrollment invite JSON, mode 0600
                           (default: ./first-device.invite.json; needs --device-box-key)
  --client-authority-url URL
                           Authority URL as the client device reaches it, for the invite
                           (default: --authority-url; set it when --authority-url is an SSH tunnel)
  --secrets-out PATH       Output path for 0600 authority secrets JSON (default: ./authority-secrets.json)
  --network-id-out PATH    Output path for 64-hex network_id file (default: ./network_id)
  --dry-run                Print every meshctl command without executing
  -h, --help               Show this help
EOF
}

log() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

is_hex64() {
  [[ "$1" =~ ^[0-9a-f]{64}$ ]]
}

json_get_str() {
  local json="$1" key="$2"
  printf '%s\n' "$json" | sed -n -E "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"([^\"]*)\".*/\1/p" | head -n1
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --meshctl) MESHCTL_BIN="$2"; shift 2 ;;
      --state-dir) STATE_DIR="$2"; shift 2 ;;
      --passphrase-file) PASSPHRASE_FILE="$2"; shift 2 ;;
      --no-passphrase) NO_PASSPHRASE=1; shift ;;
      --offline) OFFLINE=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --network-name) NETWORK_NAME="$2"; shift 2 ;;
      --overlay-prefix) OVERLAY_PREFIX="$2"; shift 2 ;;
      --authority-url) AUTHORITY_URL="$2"; shift 2 ;;
      --sign-key) SIGN_KEY="${2,,}"; shift 2 ;;
      --box-key) BOX_KEY="${2,,}"; shift 2 ;;
      --node-id) NODE_ID="${2,,}"; shift 2 ;;
      --issuer-key) ISSUER_KEY="${2,,}"; shift 2 ;;
      --node-label) NODE_LABEL="$2"; shift 2 ;;
      --roles) ROLES="$2"; shift 2 ;;
      --node-overlay) NODE_OVERLAY="$2"; shift 2 ;;
      --endpoint) ENDPOINTS+=("$2"); shift 2 ;;
      --region) REGION="$2"; shift 2 ;;
      --tag) TAGS+=("$2"); shift 2 ;;
      --reality-key) REALITY_KEY="${2,,}"; shift 2 ;;
      --reality-short-id) REALITY_SHORT_IDS+=("${2,,}"); shift 2 ;;
      --hy2-cert-sha256) HY2_CERT_SHA256="${2,,}"; shift 2 ;;
      --hy2-pubkey) HY2_PUBKEY="${2,,}"; shift 2 ;;
      --awg-key) AWG_KEY="${2,,}"; shift 2 ;;
      --awg-ipv4-pool) AWG_IPV4_POOL="$2"; shift 2 ;;
      --awg-ipv6-pool) AWG_IPV6_POOL="$2"; shift 2 ;;
      --awg-obfs) AWG_OBFS+=("$2"); shift 2 ;;
      --user-name) USER_NAME="$2"; shift 2 ;;
      --device-label) DEVICE_LABEL="$2"; shift 2 ;;
      --device-kind) DEVICE_KIND="$2"; shift 2 ;;
      --device-box-key) DEVICE_BOX_KEY="${2,,}"; shift 2 ;;
      --bundle-out) BUNDLE_OUT="$2"; shift 2 ;;
      --invite-out) INVITE_OUT="$2"; shift 2 ;;
      --client-authority-url) CLIENT_AUTHORITY_URL="$2"; shift 2 ;;
      --secrets-out) SECRETS_OUT="$2"; shift 2 ;;
      --network-id-out) NETWORK_ID_OUT="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: $1" ;;
    esac
  done
}

effective_state_dir() {
  if [[ -n "$STATE_DIR" ]]; then
    printf '%s\n' "$STATE_DIR"
  elif [[ -n "${MESHCTL_STATE_DIR:-}" ]]; then
    printf '%s\n' "$MESHCTL_STATE_DIR"
  else
    local base="${XDG_CONFIG_HOME:-$HOME/.config}"
    printf '%s/meshctl\n' "$base"
  fi
}

run_meshctl() {
  local -a cmd=("$MESHCTL_BIN")
  if [[ -n "$STATE_DIR" ]]; then
    cmd+=("--state-dir" "$STATE_DIR")
  fi
  if [[ -n "$PASSPHRASE_FILE" ]]; then
    cmd+=("--passphrase-file" "$PASSPHRASE_FILE")
  fi
  cmd+=("$@")
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "${cmd[@]}"
    printf '\n'
    return 0
  fi
  "${cmd[@]}"
}

run_meshctl_quiet() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_meshctl "$@"
  else
    run_meshctl "$@" >/dev/null
  fi
}

main() {
  parse_args "$@"

  [[ -n "$AUTHORITY_URL" ]] || die "--authority-url is required"
  [[ "$AUTHORITY_URL" == https://* ]] || die "--authority-url must start with https://"
  if [[ -n "$CLIENT_AUTHORITY_URL" ]]; then
    [[ "$CLIENT_AUTHORITY_URL" == https://* ]] || die "--client-authority-url must start with https://"
  fi
  is_hex64 "$SIGN_KEY" || die "--sign-key must be 64 lowercase hex characters"
  is_hex64 "$BOX_KEY" || die "--box-key must be 64 lowercase hex characters"
  if [[ -n "$NODE_ID" ]]; then
    is_hex64 "$NODE_ID" || die "--node-id must be 64 lowercase hex characters"
  fi
  if [[ -n "$ISSUER_KEY" ]]; then
    is_hex64 "$ISSUER_KEY" || die "--issuer-key must be 64 lowercase hex characters"
  fi
  if [[ -n "$REALITY_KEY" ]]; then
    is_hex64 "$REALITY_KEY" || die "--reality-key must be 64 lowercase hex characters"
  fi
  if [[ -n "$HY2_CERT_SHA256" ]]; then
    is_hex64 "$HY2_CERT_SHA256" || die "--hy2-cert-sha256 must be 64 lowercase hex characters"
  fi
  if [[ -n "$HY2_PUBKEY" && -z "$HY2_CERT_SHA256" ]]; then
    die "--hy2-pubkey requires --hy2-cert-sha256"
  fi
  if [[ -n "$AWG_KEY" ]]; then
    is_hex64 "$AWG_KEY" || die "--awg-key must be 64 lowercase hex characters"
  fi
  if [[ -n "$DEVICE_BOX_KEY" ]]; then
    is_hex64 "$DEVICE_BOX_KEY" || die "--device-box-key must be 64 lowercase hex characters"
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    command -v "$MESHCTL_BIN" >/dev/null 2>&1 || die "meshctl binary '$MESHCTL_BIN' not found"
  fi

  local resolved_dir
  resolved_dir="$(effective_state_dir)"

  # 1. meshctl init
  local network_id="" owner_key_file="${resolved_dir}/owner.key"
  if [[ -f "${resolved_dir}/config.json" && "$DRY_RUN" -eq 0 ]]; then
    local cfg_json
    cfg_json="$(cat "${resolved_dir}/config.json")"
    network_id="$(json_get_str "$cfg_json" "network_id")"
    log "Using existing meshctl workspace at ${resolved_dir} (network_id=${network_id})."
  else
    local -a init_args=("init" "--name" "$NETWORK_NAME" "--overlay-prefix" "$OVERLAY_PREFIX" "--json")
    if [[ "$NO_PASSPHRASE" -eq 1 ]]; then
      init_args+=("--no-passphrase")
    fi
    local init_out=""
    if [[ "$DRY_RUN" -eq 1 ]]; then
      run_meshctl "${init_args[@]}"
      network_id="<NETWORK_ID>"
    else
      init_out="$(run_meshctl "${init_args[@]}")"
      network_id="$(json_get_str "$init_out" "network_id")"
      local okf
      okf="$(json_get_str "$init_out" "owner_key_file")"
      [[ -n "$okf" ]] && owner_key_file="$okf"
    fi
  fi

  # 2. meshctl authority add (+ optional authority issuer key admission)
  local -a auth_args=("authority" "add" "--url" "$AUTHORITY_URL" "--sign-key" "$SIGN_KEY")
  if [[ -n "$NODE_ID" ]]; then
    auth_args+=("--node-id" "$NODE_ID")
  fi
  run_meshctl_quiet "${auth_args[@]}"

  if [[ -n "$ISSUER_KEY" ]]; then
    run_meshctl_quiet key add --authority-issuer --public-key "$ISSUER_KEY" --label "${NODE_LABEL}-issuer"
  fi

  # 3. meshctl node add
  local -a global_op_flags=()
  if [[ "$OFFLINE" -eq 1 ]]; then
    global_op_flags+=("--offline")
  fi
  local -a node_args=("${global_op_flags[@]}" "node" "add" "--sign-key" "$SIGN_KEY" "--box-key" "$BOX_KEY" "--role" "$ROLES" "--json")
  if [[ -n "$NODE_ID" ]]; then
    node_args+=("--id" "$NODE_ID")
  fi
  if [[ -n "$NODE_OVERLAY" ]]; then
    node_args+=("--overlay" "$NODE_OVERLAY")
  fi
  if [[ -n "$REGION" ]]; then
    node_args+=("--region" "$REGION")
  fi
  if [[ -n "$REALITY_KEY" ]]; then
    node_args+=("--reality-key" "$REALITY_KEY")
    local sid
    for sid in "${REALITY_SHORT_IDS[@]}"; do
      node_args+=("--reality-short-id" "$sid")
    done
  fi
  if [[ -n "$HY2_CERT_SHA256" ]]; then
    node_args+=("--hy2-cert-sha256" "$HY2_CERT_SHA256")
    if [[ -n "$HY2_PUBKEY" ]]; then
      node_args+=("--hy2-pubkey" "$HY2_PUBKEY")
    fi
  fi
  if [[ -n "$AWG_KEY" ]]; then
    node_args+=("--awg-key" "$AWG_KEY")
    if [[ -n "$AWG_IPV4_POOL" ]]; then
      node_args+=("--awg-ipv4-pool" "$AWG_IPV4_POOL")
    fi
    if [[ -n "$AWG_IPV6_POOL" ]]; then
      node_args+=("--awg-ipv6-pool" "$AWG_IPV6_POOL")
    fi
    local ob
    for ob in "${AWG_OBFS[@]}"; do
      node_args+=("--awg-obfs" "$ob")
    done
  fi
  local ep t
  for ep in "${ENDPOINTS[@]}"; do
    node_args+=("--endpoint" "$ep")
  done
  for t in "${TAGS[@]}"; do
    node_args+=("--tag" "$t")
  done

  local node_out="" registered_node_id="$NODE_ID"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_meshctl "${node_args[@]}"
    [[ -n "$registered_node_id" ]] || registered_node_id="<NODE_ID>"
  else
    node_out="$(run_meshctl "${node_args[@]}")"
    registered_node_id="$(json_get_str "$node_out" "node_id")"
  fi

  # 4. meshctl user add
  local user_out="" user_id=""
  local -a user_args=("${global_op_flags[@]}" "user" "add" "--name" "$USER_NAME" "--status" "active" "--json")
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_meshctl "${user_args[@]}"
    user_id="<USER_ID>"
  else
    user_out="$(run_meshctl "${user_args[@]}")"
    user_id="$(json_get_str "$user_out" "user_id")"
  fi

  # 5. meshctl device add
  local -a dev_args=("${global_op_flags[@]}" "device" "add" "--user" "$user_id" "--kind" "$DEVICE_KIND" "--label" "$DEVICE_LABEL" "--json")
  if [[ -n "$DEVICE_BOX_KEY" ]]; then
    dev_args+=("--box-key" "$DEVICE_BOX_KEY")
  else
    dev_args+=("--manual")
  fi
  local dev_out="" device_id=""
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_meshctl "${dev_args[@]}"
    device_id="<DEVICE_ID>"
  else
    dev_out="$(run_meshctl "${dev_args[@]}")"
    device_id="$(json_get_str "$dev_out" "device_id")"
  fi

  # 6. Export 0600 authority secrets and network_id file for transfer to the VPS.
  if [[ -n "$SECRETS_OUT" ]]; then
    run_meshctl_quiet authority secrets export --out "$SECRETS_OUT"
  fi
  if [[ -n "$NETWORK_ID_OUT" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      log "[dry-run] write network_id to ${NETWORK_ID_OUT}"
    else
      mkdir -p "$(dirname "$NETWORK_ID_OUT")"
      printf '%s\n' "$network_id" >"$NETWORK_ID_OUT"
      chmod 0600 "$NETWORK_ID_OUT"
    fi
  fi

  # 7. Device invite (enrollment over the authority) and offline bundle when the
  # device has a box_key (non-manual), and push if online.
  local invite_uri=""
  if [[ -n "$DEVICE_BOX_KEY" ]]; then
    local -a invite_args=()
    if [[ -n "$CLIENT_AUTHORITY_URL" ]]; then
      local client_auth="${CLIENT_AUTHORITY_URL}|signkey=${SIGN_KEY}"
      if [[ -n "$NODE_ID" ]]; then
        client_auth+="|nodeid=${NODE_ID}"
      fi
      invite_args+=("--authority" "$client_auth")
    fi
    invite_args+=("device" "invite" "--device" "$device_id")
    if [[ -n "$INVITE_OUT" ]]; then
      invite_args+=("--out" "$INVITE_OUT")
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
      run_meshctl "${invite_args[@]}"
      invite_uri="<INVITE_URI>"
    else
      invite_uri="$(run_meshctl "${invite_args[@]}")" || die "meshctl device invite failed"
    fi
  fi

  local bundle_exported=0
  if [[ -n "$DEVICE_BOX_KEY" ]]; then
    local -a bundle_args=("bundle" "export" "--audience" "device" "--id" "$device_id" "--out" "$BUNDLE_OUT")
    if [[ "$DRY_RUN" -eq 1 ]]; then
      run_meshctl "${bundle_args[@]}"
      bundle_exported=1
    else
      local bundle_err=""
      if bundle_err="$(run_meshctl "${bundle_args[@]}" 2>&1)"; then
        bundle_exported=1
      elif [[ "$bundle_err" == *"not implemented yet"* || "$bundle_err" == *"core/compile is not available"* ]]; then
        warn "meshctl bundle export skipped: ${bundle_err}"
        bundle_exported=0
      else
        die "meshctl bundle export failed: ${bundle_err}"
      fi
    fi
  fi

  if [[ "$OFFLINE" -eq 0 ]]; then
    run_meshctl_quiet sync push
  fi

  # 8. Print summary and next steps.
  log ""
  log "=== Bootstrap complete (owner.key stays on this laptop) ==="
  log "state_dir:      ${resolved_dir}"
  log "owner_key_file: ${owner_key_file} (NEVER copy to the server)"
  log "network_id:     ${network_id}"
  if [[ -n "$NETWORK_ID_OUT" ]]; then
    log "network_id_out: ${NETWORK_ID_OUT}"
  fi
  if [[ -n "$SECRETS_OUT" ]]; then
    log "secrets_file:   ${SECRETS_OUT} (mode 0600; copy to /etc/meshd/authority-secrets.json on authority host)"
  fi
  log "node_id:        ${registered_node_id}"
  log "user_id:        ${user_id}"
  log "device_id:      ${device_id}"
  if [[ -n "$invite_uri" ]]; then
    if [[ -n "$INVITE_OUT" ]]; then
      log "invite_file:    ${INVITE_OUT} (mode 0600)"
    fi
    log "invite:         ${invite_uri}"
    log "                (carries the device's bundle_token: hand it only to the device owner)"
  fi
  if [[ "$bundle_exported" -eq 1 ]]; then
    log "bundle_file:    ${BUNDLE_OUT}"
  elif [[ -z "$DEVICE_BOX_KEY" ]]; then
    log "bundle_file:    (manual device: use 'meshctl --state-dir ${resolved_dir} sub export --user ${user_id} --device ${device_id}')"
  else
    log "bundle_file:    (not exported)"
  fi
  log ""
  log "Next steps:"
  if [[ "$OFFLINE" -eq 1 ]]; then
    log "  1. Copy secrets and network_id to the VPS (owner meshd, mode 0600):"
    log "     scp ${SECRETS_OUT:-./authority-secrets.json} ${NETWORK_ID_OUT:-./network_id} root@<VPS_IP>:/etc/meshd/"
    log "     ssh root@<VPS_IP> 'chown meshd:meshd /etc/meshd/authority-secrets.json /etc/meshd/network_id && chmod 0600 /etc/meshd/authority-secrets.json && systemctl start meshd'"
    local tunnel_port="8443"
    if [[ "$AUTHORITY_URL" =~ ^https://(\[[^]]+\]|[^:/]+):([0-9]+)(/|$) ]]; then
      tunnel_port="${BASH_REMATCH[2]}"
    fi
    log "  2. If the authority listens on 127.0.0.1, open an SSH tunnel from this laptop:"
    log "     ssh -N -L ${tunnel_port}:127.0.0.1:${tunnel_port} root@<VPS_IP>"
    log "  3. Push initial trust chain and ops, then verify health:"
    log "     ${MESHCTL_BIN} --state-dir ${resolved_dir} sync push"
    log "     ${MESHCTL_BIN} --state-dir ${resolved_dir} status"
  else
    log "  1. Verify authority health: ${MESHCTL_BIN} --state-dir ${resolved_dir} status"
  fi
  if [[ -n "$invite_uri" ]]; then
    log "  - On the client device (after 'meshvpn keygen' produced the --device-box-key used here):"
    log "    meshvpn enroll '<invite above>'   (or: meshvpn enroll ${INVITE_OUT:-<invite file>})"
  fi
  if [[ "$bundle_exported" -eq 1 ]]; then
    log "  - Or import ${BUNDLE_OUT} on your client device offline: meshvpn up --bundle ${BUNDLE_OUT} --network-id ${network_id} --device-id ${device_id}"
  fi
}

main "$@"
