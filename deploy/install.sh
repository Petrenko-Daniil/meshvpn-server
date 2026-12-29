#!/usr/bin/env bash
# Idempotent, hardened installer/uninstaller for MeshVPN meshd on Linux VPS.
# Supports --dry-run and MESHD_ROOT for isolated testing without touching the host.
set -euo pipefail
umask 027

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MESHD_ROOT="${MESHD_ROOT:-}"
if [[ "${MESHD_ROOT}" == "/" ]]; then
  MESHD_ROOT=""
else
  MESHD_ROOT="${MESHD_ROOT%/}"
fi

ACTION="install"
BINARY_SRC=""
BIN_DEST_REL="/usr/local/bin/meshd"
SERVICE_USER="meshd"
CONFIG_DIR_REL="/etc/meshd"
DATA_DIR_REL="/var/lib/meshd"
UNIT_PATH_REL="/etc/systemd/system/meshd.service"

ROLES_CSV="authority,node"
NETWORK_ID=""
NETWORK_ID_FILE_REL=""
SECRETS_FILE_REL=""
SECRETS_STDIN=0
SECRETS_STDIN_CONTENT=""
AUTHORITY_LISTEN=""
PUBLIC_SUB_LISTEN=""
TLS_CERT_PATH=""
TLS_KEY_PATH=""
PROBE_SINK_LISTEN=""
IS_ENTRY=1
OVERLAY_ADDR=""
LOG_LEVEL="info"
FIREWALL_MODE="auto"
DRY_RUN=0
NO_START=0

OPT_CRED_HEX=""
OPT_PSEUDO_HEX=""
OPT_SUB_HEX=""
SITE_DIR=""
HAS_API_PATHS=0
HAS_SUB_PATHS=0
LEGACY_NO_PATHS=0

declare -a AUTHORITY_PEERS=()
declare -a NODE_AUTHORITIES=()
declare -a OPEN_PORTS=()
declare -a OPT_API_PATHS=()
declare -a OPT_SUB_PATHS=()
declare -a API_PATHS=()
declare -a SUB_PATHS=()

usage() {
  cat <<'EOF'
Usage:
  install.sh [install] [options]
  install.sh uninstall [--dry-run] [--data-dir DIR] [--config-dir DIR] [--bin-dest PATH]

Options:
  --binary PATH                Path to compiled meshd binary (required on fresh install)
  --bin-dest PATH              Install path inside MESHD_ROOT (default: /usr/local/bin/meshd)
  --user NAME                  System user/group name (default: meshd)
  --config-dir DIR             Config directory inside MESHD_ROOT (default: /etc/meshd)
  --data-dir DIR               State/data directory inside MESHD_ROOT (default: /var/lib/meshd)
  --role ROLES                 Comma-separated roles: authority, node, or authority,node (default: authority,node)
  --network-id HEX             64 lowercase hex network_id (optional; uses --network-id-file for one-pass install if omitted)
  --network-id-file PATH       Path inside MESHD_ROOT for network_id file (default: <config-dir>/network_id when --network-id is omitted)
  --secrets-file PATH          Path inside MESHD_ROOT for 0600 authority secrets JSON (default: <config-dir>/authority-secrets.json in pending mode)
  --secrets-stdin              Read authority secrets JSON from stdin and write it as a 0600 secrets file (never pass secrets in CLI args)
  --authority-listen HOST:PORT Authority HTTPS listen address (default: 127.0.0.1:<random high port> on entry node, else 0.0.0.0:<random high port>; persisted across reinstalls)
  --public-sub-listen ADDR     Optional public subscription listener (forbidden on entry nodes; non-loopback requires --tls-cert-path and --tls-key-path)
  --tls-cert-path PATH         TLS certificate path for public subscription listener (must be paired with --tls-key-path)
  --tls-key-path PATH          TLS private key path for public subscription listener (must be paired with --tls-cert-path)
  --api-path PATH              Secret authority API base path (repeatable, current first; generated on new installs)
  --sub-path PATH              Secret subscription base path (repeatable, current first; generated on new installs)
  --site-dir DIR               Absolute path to static site served outside API and subscription paths
  --authority-peer SPEC        Peer authority URL[|signkey=HEX|nodeid=HEX] (repeatable)
  --node-authority SPEC        Upstream authority URL[|signkey=HEX|nodeid=HEX] (repeatable)
  --entry / --no-entry         Whether node is a public entry node (default: --entry)
  --overlay-addr IP            Optional node overlay IP address
  --probe-sink-listen ADDR     Optional loopback/overlay probe-sink listen address
  --port PORT/PROTO            Public port to open in firewall, e.g. 443/tcp or 8443/udp (repeatable)
  --firewall MODE              Firewall backend: auto, nft, ufw, none (default: auto)
  --log-level LEVEL            Log level: debug, info, warn, error (default: info)
  --no-start                   Install and configure without starting meshd.service
  --dry-run                    Print every action without executing
  --uninstall                  Alias for 'uninstall' subcommand
  -h, --help                   Show this help
EOF
}

log() {
  printf '%s\n' "$*"
}

warn() {
  printf 'WARNING: %s\n' "$*" >&2
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

json_get_str() {
  # Use the same structural parser as config merging. The public fields
  # are hex or base paths, so escaped quotes cannot be part of a field.
  config_json "public:$2" <<<"$1"
}

validate_tls_path() {
  local flag="$1" val="$2"
  local cntrl_re='[[:cntrl:]]'
  if [[ "$val" == *\"* || "$val" == *\\* || "$val" =~ $cntrl_re ]]; then
    die "invalid ${flag}: must not contain double quotes, backslashes, or control characters"
  fi
}

validate_secret_base_path() {
  local label="$1" p="$2"
  if [[ -z "$p" ]]; then
    return 0
  fi
  if (( ${#p} < 23 )); then
    die "invalid ${label}: must be at least 23 bytes"
  fi
  if [[ ! "$p" =~ ^(/[A-Za-z0-9._~-]+)+$ ]]; then
    die "invalid ${label}: must match (/[A-Za-z0-9._~-]+)+"
  fi
  local IFS='/' seg
  read -r -a segs <<<"${p#/}"
  for seg in "${segs[@]}"; do
    if [[ "$seg" == "." || "$seg" == ".." ]]; then
      die "invalid ${label}: must not contain dot segments"
    fi
  done
}

validate_base_path_lists() {
  local i j p q
  for (( i = 0; i < ${#API_PATHS[@]}; i++ )); do
    p="${API_PATHS[$i]}"
    validate_secret_base_path "--api-path[$i]" "$p"
    for (( j = 0; j < i; j++ )); do
      if [[ "${API_PATHS[$j]}" == "$p" ]]; then
        die "invalid --api-path[$i]: duplicate path"
      fi
    done
  done
  for (( i = 0; i < ${#SUB_PATHS[@]}; i++ )); do
    q="${SUB_PATHS[$i]}"
    validate_secret_base_path "--sub-path[$i]" "$q"
    for (( j = 0; j < i; j++ )); do
      if [[ "${SUB_PATHS[$j]}" == "$q" ]]; then
        die "invalid --sub-path[$i]: duplicate path"
      fi
    done
    if [[ -n "$q" ]]; then
      for p in "${API_PATHS[@]}"; do
        if [[ -n "$p" && "$p" == "$q" ]]; then
          die "invalid --sub-path[$i]: must not equal an --api-path entry"
        fi
      done
    fi
  done
}

gen_secret_base_path() {
  local raw
  raw="$(head -c 16 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
  printf '/%s\n' "$raw"
}

render_json_str_array() {
  local -a items=("$@")
  local out="" first=1 item
  for item in "${items[@]}"; do
    if [[ "$first" -eq 1 ]]; then
      out="\"$(json_escape "$item")\""
      first=0
    else
      out+=", \"$(json_escape "$item")\""
    fi
  done
  printf '[%s]' "$out"
}

is_hex64() {
  [[ "$1" =~ ^[0-9a-f]{64}$ ]]
}

split_host_port() {
  local hp="$1"
  local host port
  if [[ "$hp" =~ ^\[([^\]]+)\]:([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  elif [[ "$hp" =~ ^([^:]+):([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  else
    return 1
  fi
  if [[ -z "$port" ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
    return 1
  fi
  printf '%s\t%s\n' "$host" "$((10#$port))"
}

is_loopback_host() {
  local h="${1,,}"
  [[ "$h" == "127.0.0.1" || "$h" == "::1" || "$h" == "localhost" || "$h" == 127.* || "$h" == ::ffff:127.* ]]
}

is_wildcard_host() {
  local h="$1"
  [[ "$h" == "0.0.0.0" || "$h" == "::" || "$h" == "*" || "$h" == "" ]]
}

parse_peer_spec() {
  local raw="$1"
  local url="" sign_key="" node_id=""
  local IFS='|'
  read -r -a parts <<<"$raw"
  url="${parts[0]}"
  [[ "$url" == https://* ]] || die "invalid authority URL: must start with https://"
  local i kv k v
  for (( i = 1; i < ${#parts[@]}; i++ )); do
    kv="${parts[$i]}"
    [[ "$kv" == *=* ]] || die "invalid authority attribute"
    k="${kv%%=*}"
    v="${kv#*=}"
    k="${k,,}"
    v="${v,,}"
    case "$k" in
      signkey|sign-key|sign_key)
        is_hex64 "$v" || die "invalid sign_key (expected 64 lowercase hex)"
        sign_key="$v"
        ;;
      nodeid|node-id|node_id)
        is_hex64 "$v" || die "invalid node_id (expected 64 lowercase hex)"
        node_id="$v"
        ;;
      *)
        die "unknown authority attribute"
        ;;
    esac
  done
  printf '%s|%s|%s\n' "$url" "$sign_key" "$node_id"
}

parse_args() {
  if [[ $# -gt 0 ]]; then
    case "$1" in
      install|uninstall)
        ACTION="$1"
        shift
        ;;
    esac
  fi

  CONFIG_FLAGS=" "
  while [[ $# -gt 0 ]]; do
    CONFIG_FLAGS+="$1 "
    case "$1" in
      --uninstall)
        ACTION="uninstall"
        shift
        ;;
      --binary)
        [[ $# -ge 2 ]] || die "--binary requires a value"
        BINARY_SRC="$2"
        shift 2
        ;;
      --bin-dest)
        [[ $# -ge 2 ]] || die "--bin-dest requires a value"
        BIN_DEST_REL="$2"
        shift 2
        ;;
      --user)
        [[ $# -ge 2 ]] || die "--user requires a value"
        SERVICE_USER="$2"
        shift 2
        ;;
      --config-dir)
        [[ $# -ge 2 ]] || die "--config-dir requires a value"
        CONFIG_DIR_REL="$2"
        shift 2
        ;;
      --data-dir)
        [[ $# -ge 2 ]] || die "--data-dir requires a value"
        DATA_DIR_REL="$2"
        shift 2
        ;;
      --role|--roles)
        [[ $# -ge 2 ]] || die "$1 requires a value"
        ROLES_CSV="$2"
        shift 2
        ;;
      --network-id)
        [[ $# -ge 2 ]] || die "--network-id requires a value"
        NETWORK_ID="$2"
        shift 2
        ;;
      --network-id-file)
        [[ $# -ge 2 ]] || die "--network-id-file requires a value"
        NETWORK_ID_FILE_REL="$2"
        shift 2
        ;;
      --secrets-file)
        [[ $# -ge 2 ]] || die "--secrets-file requires a value"
        SECRETS_FILE_REL="$2"
        shift 2
        ;;
      --authority-listen)
        [[ $# -ge 2 ]] || die "--authority-listen requires a value"
        AUTHORITY_LISTEN="$2"
        shift 2
        ;;
      --public-sub-listen)
        [[ $# -ge 2 ]] || die "--public-sub-listen requires a value"
        PUBLIC_SUB_LISTEN="$2"
        shift 2
        ;;
      --tls-cert-path)
        [[ $# -ge 2 ]] || die "--tls-cert-path requires a value"
        validate_tls_path "--tls-cert-path" "$2"
        TLS_CERT_PATH="$2"
        shift 2
        ;;
      --tls-key-path)
        [[ $# -ge 2 ]] || die "--tls-key-path requires a value"
        validate_tls_path "--tls-key-path" "$2"
        TLS_KEY_PATH="$2"
        shift 2
        ;;
      --api-path)
        [[ $# -ge 2 ]] || die "--api-path requires a value"
        OPT_API_PATHS+=("$2")
        shift 2
        ;;
      --sub-path)
        [[ $# -ge 2 ]] || die "--sub-path requires a value"
        OPT_SUB_PATHS+=("$2")
        shift 2
        ;;
      --site-dir)
        [[ $# -ge 2 ]] || die "--site-dir requires a value"
        validate_tls_path "--site-dir" "$2"
        SITE_DIR="$2"
        shift 2
        ;;
      --authority-peer)
        [[ $# -ge 2 ]] || die "--authority-peer requires a value"
        AUTHORITY_PEERS+=("$2")
        shift 2
        ;;
      --node-authority)
        [[ $# -ge 2 ]] || die "--node-authority requires a value"
        NODE_AUTHORITIES+=("$2")
        shift 2
        ;;
      --entry)
        IS_ENTRY=1
        shift
        ;;
      --no-entry)
        IS_ENTRY=0
        shift
        ;;
      --overlay-addr)
        [[ $# -ge 2 ]] || die "--overlay-addr requires a value"
        OVERLAY_ADDR="$2"
        shift 2
        ;;
      --probe-sink-listen)
        [[ $# -ge 2 ]] || die "--probe-sink-listen requires a value"
        PROBE_SINK_LISTEN="$2"
        shift 2
        ;;
      --port)
        [[ $# -ge 2 ]] || die "--port requires a value"
        OPEN_PORTS+=("$2")
        shift 2
        ;;
      --firewall)
        [[ $# -ge 2 ]] || die "--firewall requires a value"
        FIREWALL_MODE="$2"
        shift 2
        ;;
      --secrets-stdin)
        SECRETS_STDIN=1
        shift
        ;;
      --cred-secret-hex|--pseudo-secret-hex|--sub-secret-hex|--*-secret-hex=*)
        die "${1%%=*} is not accepted on the command line (secrets in argv are visible in process lists and shell history); use --secrets-file PATH or --secrets-stdin"
        ;;
      --log-level)
        [[ $# -ge 2 ]] || die "--log-level requires a value"
        LOG_LEVEL="$2"
        shift 2
        ;;
      --no-start)
        NO_START=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown option: $1"
        ;;
    esac
  done
}

resolve_paths() {
  BIN_DEST="${MESHD_ROOT}${BIN_DEST_REL}"
  CONFIG_DIR="${MESHD_ROOT}${CONFIG_DIR_REL}"
  DATA_DIR="${MESHD_ROOT}${DATA_DIR_REL}"
  KEY_DIR="${DATA_DIR}/keys"
  UNIT_PATH="${MESHD_ROOT}${UNIT_PATH_REL}"
  # Never read or migrate the legacy manifest in the service-writable data directory.
  MANIFEST_PATH="${CONFIG_DIR}/.install-manifest"
}

# Check from the trusted root down, before opening any installer metadata.
# MESHD_ROOT uses the test runner as the owner in place of root.
check_trusted_path() {
  local rel="$1" path="$MESHD_ROOT" part mode owner=0
  local -a parts
  [[ -z "$MESHD_ROOT" ]] || owner="$EUID"
  [[ "$rel" == /* && "$rel" != *[[:cntrl:]]* ]] || die "expected a clean absolute path"
  IFS=/ read -ra parts <<<"$rel"
  for part in "${parts[@]}"; do
    [[ -n "$part" ]] || continue
    [[ "$part" != .. && "$part" != . ]] || die "unsafe path component"
    path+="/$part"
    [[ ! -L "$path" ]] || die "refusing symlink at $path"
    [[ -e "$path" ]] || continue
    mode="$(stat -c '%a' "$path")"
    [[ "$(stat -c '%u' "$path")" == "$owner" ]] && (( (8#$mode & 022) == 0 )) ||
      die "unsafe ownership or permissions at $path; restore reviewed, root-owned files before upgrading"
  done
}

# Validate a managed file path (e.g. --secrets-file): require a clean absolute
# file path (no '.', '..', trailing slash, or control characters), verify its
# parent directory chain with check_trusted_path, and refuse symlink/directory targets.
validate_managed_file_path() {
  local rel="$1" flag="$2" part
  local -a parts
  [[ "$rel" == /* && "$rel" != *//* && "$rel" != */ && "$rel" != *[[:cntrl:]]* ]] ||
    die "${flag} must be a clean absolute file path"
  IFS=/ read -ra parts <<<"$rel"
  for part in "${parts[@]}"; do
    [[ "$part" != .. && "$part" != . ]] ||
      die "${flag} contains unsafe path component"
  done
  check_trusted_path "$(dirname "$rel")"
  local full="${MESHD_ROOT}${rel}"
  [[ ! -L "$full" ]] || die "refusing symlink at $full"
  [[ ! -e "$full" || -f "$full" ]] || die "${flag} path must be a regular file"
  [[ "$rel" != "$CONFIG_DIR_REL/config.json" && "$rel" != "$CONFIG_DIR_REL/.install-manifest" &&
     "$rel" != "$UNIT_PATH_REL" && "$rel" != "$BIN_DEST_REL" && "$rel" != "$NETWORK_ID_FILE_REL" ]] ||
    die "${flag} conflicts with another installation file"
}

check_install_paths() {
  check_trusted_path "$CONFIG_DIR_REL/.install-manifest"
  if [[ -e "$MANIFEST_PATH" ]]; then
    [[ -f "$MANIFEST_PATH" && "$(stat -c %h "$MANIFEST_PATH")" == 1 ]] || die "invalid install manifest"
  fi
  check_trusted_path "$CONFIG_DIR_REL/config.json"
  [[ ! -e "$CONFIG_DIR/config.json" || -f "$CONFIG_DIR/config.json" ]] || die "invalid config file"
  # A config directory identifies one installation, even for custom data paths.
  local saved_data
  saved_data="$(manifest_get data_path | head -n1)"
  if [[ -n "$saved_data" && "$CONFIG_FLAGS" != *" --data-dir "* ]]; then
    DATA_DIR_REL="$saved_data"
    resolve_paths
  fi
  check_trusted_path "$UNIT_PATH_REL"
  check_trusted_path "$BIN_DEST_REL"
  check_trusted_path "$(dirname "$DATA_DIR_REL")"
  [[ "$DATA_DIR_REL" == /* && "$DATA_DIR_REL" != */ && "$DATA_DIR_REL" != */. && "$DATA_DIR_REL" != */.. &&
     "$DATA_DIR_REL" != *[[:cntrl:]]* && ! -L "$DATA_DIR" ]] || die "unsafe data directory"
  [[ "$CONFIG_DIR_REL/" != "$DATA_DIR_REL/"* && "$BIN_DEST_REL" != "$DATA_DIR_REL/"* ]] ||
    die "config and binary must be outside the data directory"
  if [[ "$ACTION" == uninstall && -n "$saved_data" && "$DATA_DIR_REL" != "$saved_data" ]]; then
    die "data directory does not match the install manifest"
  fi
}

manifest_has() {
  local key="$1" val="$2"
  [[ -f "$MANIFEST_PATH" ]] || return 1
  grep -Fxq "${key}=${val}" "$MANIFEST_PATH"
}

manifest_has_key() {
  local key="$1"
  [[ -f "$MANIFEST_PATH" ]] || return 1
  grep -q "^${key}=" "$MANIFEST_PATH"
}

manifest_get() {
  local key="$1"
  [[ -f "$MANIFEST_PATH" ]] || return 0
  sed -n "s/^${key}=//p" "$MANIFEST_PATH"
}

manifest_add() {
  local key="$1" val="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] record in manifest: ${key}=${val}"
    return 0
  fi
  [[ "$val" != *[[:cntrl:]]* ]] || die "invalid manifest value"
  if [[ ! -e "$MANIFEST_PATH" ]]; then
    (umask 077; set -C; : >"$MANIFEST_PATH")
  fi
  if ! grep -Fxq "${key}=${val}" "$MANIFEST_PATH"; then
    printf '%s=%s\n' "$key" "$val" >>"$MANIFEST_PATH"
  fi
}

manifest_set() {
  local key="$1" val="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] record in manifest: ${key}=${val}"
    return 0
  fi
  [[ "$val" != *[[:cntrl:]]* ]] || die "invalid manifest value"
  local tmp
  tmp="$(mktemp "${MANIFEST_PATH}.XXXXXX")"
  if [[ -f "$MANIFEST_PATH" ]]; then
    sed "/^${key}=/d" "$MANIFEST_PATH" >"$tmp"
  fi
  printf '%s=%s\n' "$key" "$val" >>"$tmp"
  mv -fT "$tmp" "$MANIFEST_PATH"
}

# Use the same JSON reader for validation, defaults and explicit overrides.
# Keep raw values (including nested objects and arrays) for all other settings.
config_json() {
  local field="$1" cfg="$CONFIG_DIR/config.json"
  local -a inputs=()
  case "$field" in
    public:*|validate-secrets) inputs=(-) ;;
    *)
      [[ -f "$cfg" ]] || return 0
      inputs=("$cfg")
      [[ "$field" != merge ]] || inputs+=(-)
      ;;
  esac
  awk -v netid="$NETWORK_ID" -v field="$field" -v flags="$CONFIG_FLAGS" '
    function bad() { print "invalid existing or generated config.json or input JSON" > "/dev/stderr"; exit 2 }
    function ws() { while (substr(src,pos,1) ~ /[[:space:]]/) pos++ }
    function take(c) {
      ws()
      if (substr(src,pos,1) != c) return 0
      pos++
      return 1
    }
    function quoted(    start,c) {
      if (!take("\"")) bad()
      start=pos
      while (pos <= length(src)) {
        c=substr(src,pos++,1)
        if (c=="\"") return substr(src,start,pos-start-1)
        if (c=="\\") pos++
      }
      bad()
    }
    function value(path,depth,    start,key,child,kind,endchar) {
      if (depth>64) bad()
      ws()
      start=pos
      kind=substr(src,pos,1)
      if (kind=="{" || kind=="[") {
        pos++
        endchar=(kind=="{" ? "}" : "]")
        if (!take(endchar)) {
          do {
            if (kind=="{") {
              key=quoted()
              if (!take(":")) bad()
            } else key=count[path]+0
            child=path "." key
            if (child in raw) bad()
            names[path,++count[path]]=key
            value(child,depth+1)
          } while (take(","))
          if (!take(endchar)) bad()
        }
      } else if (kind=="\"") {
        quoted()
      } else {
        if (!match(substr(src,pos),/^(true|false|null|-?(0|[1-9][0-9]*)([.][0-9]+)?([Ee][+-]?[0-9]+)?)/)) bad()
        pos+=RLENGTH
      }
      raw[path]=substr(src,start,pos-start)
    }
    function parse(text,prefix) {
      src=text; pos=1
      value(prefix,0)
      ws()
      if (pos<=length(src) || substr(raw[prefix],1,1)!="{") bad()
    }
    function get(path,    v) {
      v=raw["old." path]
      return substr(v,1,1)=="\"" ? substr(v,2,length(v)-2) : v
    }
    function flag(name) { return index(flags," --" name " ")>0 }
    function override(name,path) { if (flag(name)) change["." path]=1 }
    function merge(path,indent,    old,new,i,key,p,v,out,changed) {
      old="old" path; new="new" path
      for (i=1;i<=count[old]+count[new];i++) {
        if (i<=count[old]) key=names[old,i]
        else {
          key=names[new,i-count[old]]
          if ((old "." key) in raw) continue
        }
        p=path "." key
        v=raw["old" p]
        if (change[p]) v=raw["new" p]
        else if (p==".node" || p==".authority" || p==".authority.secrets" || p==".node.probe_sink") {
          if (!v && (p==".node" || p==".authority")) v=raw["new" p]
          else v=merge(p,indent "  ")
        }
        if (v!=raw["old" p]) changed=1
        if (v!="") out=out (out!="" ? "," : "") "\n" indent "  \"" key "\": " v
      }
      return changed ? "{" out "\n" indent "}" : raw[old]
    }
    FILENAME!="-" { existing=existing $0 "\n"; next }
    { generated=generated $0 "\n" }
    END {
      if (field ~ /^public:/) {
        parse(generated,"old")
        v=get(substr(field,8))
        gsub(/\\\//,"/",v)
        if (v ~ /[^a-zA-Z0-9._~\/-]/) bad()
        print v
        exit
      }
      if (field=="validate-secrets") {
        parse(generated,"old")
        for (i=1;i<=count["old"];i++) {
          k=names["old",i]
          v=get(k)
          if (k=="network_id" || k ~ /^(cred|pseudo|sub|extsub|prev_cred|prev_sub|prev_extsub)_secret_hex$/) {
            if (v=="" && raw["old." k]=="\"\"") continue
            if (length(v)!=64 || v ~ /[^0-9a-f]/ || substr(raw["old." k],1,1)!="\"") bad()
            if (k=="network_id" && netid!="" && ("x" v)!=("x" netid)) bad()
            if (k ~ /^(cred|pseudo|sub|extsub)_secret_hex$/) hasSecret=1
          } else if (k=="version") {
            if (raw["old." k] !~ /^[01]$/) bad()
          } else if (k ~ /^(secret_gen|g_rotated_at_unix|g_grace_sec)$/) {
            if (raw["old." k] !~ /^(0|[1-9][0-9]*)$/) bad()
            lim=(k=="secret_gen" ? "9223372036854775807" : "18446744073709551615")
            if (length(v)>length(lim) || (length(v)==length(lim) && ("x" v)>("x" lim))) bad()
          } else bad()
        }
        if (!hasSecret) bad()
        exit
      }
      parse(existing,"old")
      if (field!="merge") {
        if (substr(get(field),1,1)=="[") {
          for (i=0;i<count["old." field];i++) print get(field "." i)
        } else print get(field)
        exit
      }
      parse(generated,"new")
      if (flag("role") || flag("roles")) {
        change[".roles"]=1
        if (!raw["new.node"]) change[".node"]=1
        if (!raw["new.authority"]) change[".authority"]=1
      }
      if (flag("network-id") || flag("network-id-file")) change[".network_id"]=change[".network_id_file"]=1
      if (flag("data-dir")) change[".key_dir"]=change[".data_dir"]=1
      override("log-level","log_level")
      override("authority-listen","authority.listen_addr")
      override("public-sub-listen","authority.public_sub_listen_addr")
      override("tls-cert-path","authority.tls_cert_path")
      override("tls-key-path","authority.tls_key_path")
      override("api-path","authority.api_paths")
      override("sub-path","authority.sub_paths")
      override("site-dir","authority.site_dir")
      override("authority-peer","authority.peers")
      override("secrets-file","authority.secrets_file")
      override("secrets-file","authority.secrets")
      override("secrets-stdin","authority.secrets_file")
      override("secrets-stdin","authority.secrets")
      if (raw["new.authority.secrets"]) change[".authority.secrets_file"]=1
      override("entry","node.is_entry")
      override("no-entry","node.is_entry")
      override("overlay-addr","node.overlay_addr")
      override("probe-sink-listen","node.probe_sink.enabled")
      override("probe-sink-listen","node.probe_sink.listen_addr")
      override("probe-sink-listen","node.probe_sink.addrs")
      override("node-authority","node.authorities")
      # Follow an explicitly rotated local endpoint, retaining custom peers and pins.
      if ((flag("api-path") || flag("authority-listen")) && !flag("node-authority") && raw["new.authority"]) {
        hp=get("authority.listen_addr")
        sub(/^0[.]0[.]0[.]0:|^[*]:/,"127.0.0.1:",hp)
        sub(/^\[::\]:/,"[::1]:",hp)
        if (hp && get("node.authorities.0.url")=="https://" hp get("authority.api_paths.0")) {
          arr=raw["old.node.authorities"]
          url=raw["old.node.authorities.0.url"]
          at=index(arr,url)
          raw["new.node.authorities"]=substr(arr,1,at-1) raw["new.node.authorities.0.url"] substr(arr,at+length(url))
          change[".node.authorities"]=1
        }
      }
      print merge("","")
    }
  ' "${inputs[@]}"
}

load_config_defaults() {
  [[ -f "$CONFIG_DIR/config.json" ]] || return 0
  local roles
  roles="$(config_json roles)"
  if [[ -n "$roles" && "$CONFIG_FLAGS" != *" --role "* && "$CONFIG_FLAGS" != *" --roles "* ]]; then
    ROLES_CSV="${roles//$'\n'/,}"
  fi
  if [[ -z "$NETWORK_ID$NETWORK_ID_FILE_REL" ]]; then
    NETWORK_ID="$(config_json network_id)"
    NETWORK_ID_FILE_REL="$(config_json network_id_file)"
    NETWORK_ID_FILE_REL="${NETWORK_ID_FILE_REL#"$MESHD_ROOT"}"
  fi
  if [[ ",$ROLES_CSV," == *,authority,* ]]; then
    if [[ -z "$SECRETS_FILE_REL$OPT_CRED_HEX$OPT_PSEUDO_HEX$OPT_SUB_HEX" ]]; then
      SECRETS_FILE_REL="$(config_json authority.secrets_file)"
      SECRETS_FILE_REL="${SECRETS_FILE_REL#"$MESHD_ROOT"}"
    fi
    [[ -n "$PUBLIC_SUB_LISTEN" ]] || PUBLIC_SUB_LISTEN="$(config_json authority.public_sub_listen_addr)"
  fi
  if [[ ",$ROLES_CSV," == *,node,* ]]; then
    if [[ "$CONFIG_FLAGS" != *" --entry "* && "$CONFIG_FLAGS" != *" --no-entry "* && "$(config_json node.is_entry)" == false ]]; then
      IS_ENTRY=0
    fi
    [[ -n "$OVERLAY_ADDR" ]] || OVERLAY_ADDR="$(config_json node.overlay_addr)"
    if [[ -z "$PROBE_SINK_LISTEN" && "$(config_json node.probe_sink.enabled)" == true ]]; then
      PROBE_SINK_LISTEN="$(config_json node.probe_sink.listen_addr)"
    fi
    if [[ ${#NODE_AUTHORITIES[@]} -eq 0 && ",$ROLES_CSV," != *,authority,* ]]; then
      local first
      first="$(config_json node.authorities.0.url)"
      [[ -z "$first" ]] || NODE_AUTHORITIES=("$first")
    fi
  fi
}

rand_high_port() {
  local raw
  raw="$(od -An -N2 -tu2 /dev/urandom | tr -d '[:space:]')"
  printf '%d\n' "$((10000 + (raw % 22768)))"
}

pick_authority_port() {
  local host="$1"
  if [[ "$DRY_RUN" -eq 1 ]] || ! command -v ss >/dev/null 2>&1; then
    rand_high_port
    return 0
  fi
  local ss_out our_active=0 attempt cand
  ss_out="$(ss -H -lntup 2>/dev/null || ss -H -lntu 2>/dev/null || true)"
  if is_our_service_active; then
    our_active=1
  fi
  for (( attempt = 0; attempt < 20; attempt++ )); do
    cand="$(rand_high_port)"
    if ! find_port_conflict "$ss_out" "$our_active" "tcp" "$host" "$cand" >/dev/null; then
      printf '%d\n' "$cand"
      return 0
    fi
  done
  die "failed to find an unused high TCP port for authority listener"
}

detect_firewall() {
  case "$FIREWALL_MODE" in
    none)
      printf 'none\n'
      return 0
      ;;
    ufw)
      command -v ufw >/dev/null 2>&1 || die "--firewall ufw requested, but ufw is not installed"
      printf 'ufw\n'
      return 0
      ;;
    nft)
      command -v nft >/dev/null 2>&1 || die "--firewall nft requested, but nft is not installed"
      printf 'nft\n'
      return 0
      ;;
    auto)
      if command -v ufw >/dev/null 2>&1; then
        local ufw_st
        ufw_st="$(ufw status 2>/dev/null || true)"
        if grep -qi 'Status: active' <<<"$ufw_st"; then
          printf 'ufw\n'
          return 0
        fi
      fi
      if command -v nft >/dev/null 2>&1; then
        printf 'nft\n'
      else
        printf 'none\n'
      fi
      return 0
      ;;
    *)
      die "invalid --firewall mode '$FIREWALL_MODE' (expected auto, nft, ufw, none)"
      ;;
  esac
}

check_unit_ownership() {
  if [[ -e "$UNIT_PATH" ]]; then
    if manifest_has "unit_path" "$UNIT_PATH_REL"; then
      return 0
    fi
    if grep -Fq '# Managed by MeshVPN server/deploy/install.sh' "$UNIT_PATH"; then
      return 0
    fi
    die "refusing to modify or restart pre-existing unmanaged unit $UNIT_PATH"
  fi
}

is_our_service_active() {
  if [[ ! -e "$UNIT_PATH" ]]; then
    return 1
  fi
  if ! manifest_has "unit_path" "$UNIT_PATH_REL" && ! grep -Fq '# Managed by MeshVPN server/deploy/install.sh' "$UNIT_PATH"; then
    return 1
  fi
  if [[ -z "$MESHD_ROOT" && ! -d /run/systemd/system ]]; then
    return 1
  fi
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl is-active --quiet "$(basename "$UNIT_PATH_REL")" 2>/dev/null
}

systemctl_install() {
  local IFS=' '
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_cmd systemctl "$@"
    return 0
  fi
  if [[ -z "$MESHD_ROOT" && -d /run/systemd/system ]]; then
    systemctl "$@"
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    warn "systemctl not found; skipping: systemctl $*"
    return 0
  fi
  if [[ -z "$MESHD_ROOT" ]]; then
    warn "systemd is not running; skipping: systemctl $*"
    return 0
  fi
  systemctl "$@" >/dev/null 2>&1 || warn "systemctl $* failed (MESHD_ROOT=${MESHD_ROOT}); skipping"
}

extract_ss_host_port() {
  local raw="$1"
  local host="" port=""
  if [[ "$raw" =~ ^\[([^\]]+)\]:([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  elif [[ "$raw" =~ ^(.+):([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  else
    return 1
  fi
  host="${host%%%*}"
  printf '%s\t%s\n' "$host" "$port"
}

find_port_conflict() {
  local ss_out="$1" our_active="$2" proto="$3" want_host="$4" want_port="$5"
  local line lproto laddr_raw lhost lport conflict
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    lproto="$(awk '{print $1}' <<<"$line")"
    lproto="${lproto,,}"
    [[ "$lproto" == "$proto" || "$lproto" == "${proto}6" ]] || continue
    laddr_raw="$(awk '{print $5}' <<<"$line")"
    if ! IFS=$'\t' read -r lhost lport <<<"$(extract_ss_host_port "$laddr_raw")"; then
      continue
    fi
    [[ "$lport" == "$want_port" ]] || continue

    conflict=0
    if is_wildcard_host "$want_host" || is_wildcard_host "$lhost" || [[ "$want_host" == "$lhost" ]]; then
      conflict=1
    fi
    if [[ "$conflict" -eq 1 ]]; then
      if [[ "$our_active" -eq 1 && "$line" == *'("meshd",'* ]]; then
        continue
      fi
      printf '%s\n' "$line"
      return 0
    fi
  done <<<"$ss_out"
  return 1
}

check_ports_available() {
  local -a specs=("$@")
  if [[ ${#specs[@]} -eq 0 ]]; then
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    local sp
    for sp in "${specs[@]}"; do
      log "[dry-run] check port not in use: $sp"
    done
    return 0
  fi

  command -v ss >/dev/null 2>&1 || die "'ss' command is required to verify listening ports are free"
  local ss_out
  ss_out="$(ss -H -lntup 2>/dev/null || ss -H -lntu 2>/dev/null || true)"
  local our_active=0
  if is_our_service_active; then
    our_active=1
  fi

  local sp proto want_host want_port conflict_line
  for sp in "${specs[@]}"; do
    IFS='/' read -r proto want_host want_port <<<"$sp"
    if conflict_line="$(find_port_conflict "$ss_out" "$our_active" "$proto" "$want_host" "$want_port")"; then
      die "port ${proto}/${want_port} (bind ${want_host}) is already in use: ${conflict_line}"
    fi
  done
}

configure_firewall() {
  local fw_backend="$1"
  shift
  local -a public_ports=("$@")
  if [[ ${#public_ports[@]} -eq 0 ]]; then
    log "No public ports requested for firewall."
    return 0
  fi
  case "$fw_backend" in
    none)
      warn "No supported firewall (ufw/nft) active or found; skipping firewall rules for: ${public_ports[*]}"
      return 0
      ;;
    nft)
      if [[ "$DRY_RUN" -eq 1 ]]; then
        log "[dry-run] ensure nftables table inet meshd and chain input exist"
        local p proto port
        for p in "${public_ports[@]}"; do
          IFS='/' read -r port proto <<<"$p"
          log "[dry-run] nft add rule inet meshd input $proto dport $port accept"
        done
        return 0
      fi
      local existing="" created_table=0
      if ! existing="$(nft list table inet meshd 2>/dev/null)"; then
        nft add table inet meshd
        nft add chain inet meshd input '{ type filter hook input priority filter; policy accept; }'
        existing=""
        created_table=1
      elif ! grep -qE '^[[:space:]]*chain input[[:space:]]*\{' <<<"$existing"; then
        nft add chain inet meshd input '{ type filter hook input priority filter; policy accept; }'
      fi
      if [[ "$created_table" -eq 1 ]]; then
        manifest_add "fw_nft_table" "inet meshd"
      fi
      local p proto port
      for p in "${public_ports[@]}"; do
        IFS='/' read -r port proto <<<"$p"
        if ! grep -qE "(^|[[:space:]])${proto} dport ${port}([[:space:]]|$)" <<<"$existing"; then
          nft add rule inet meshd input "$proto" dport "$port" accept
          existing="$(nft list table inet meshd 2>/dev/null || true)"
        fi
      done
      ;;
    ufw)
      if [[ "$DRY_RUN" -eq 1 ]]; then
        local p
        for p in "${public_ports[@]}"; do
          log "[dry-run] ufw allow $p"
        done
        return 0
      fi
      local status_out p port proto
      status_out="$(ufw status 2>/dev/null || true)"
      for p in "${public_ports[@]}"; do
        IFS='/' read -r port proto <<<"$p"
        if ! grep -qE "^${port}/${proto}[[:space:]]+ALLOW" <<<"$status_out"; then
          ufw allow "${port}/${proto}"
          manifest_add "fw_ufw_rule" "${port}/${proto}"
          status_out="$(ufw status 2>/dev/null || true)"
        fi
      done
      ;;
  esac
}

ensure_system_user() {
  if [[ -n "$MESHD_ROOT" ]]; then
    log "Using MESHD_ROOT=${MESHD_ROOT}; skipping host user/group creation for '${SERVICE_USER}'."
    return 0
  fi
  if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] useradd --system --no-create-home --home-dir ${DATA_DIR_REL} --shell /usr/sbin/nologin --user-group ${SERVICE_USER}"
    return 0
  fi
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir "$DATA_DIR_REL" --shell /usr/sbin/nologin --user-group "$SERVICE_USER"
  elif command -v adduser >/dev/null 2>&1; then
    adduser --system --no-create-home --home "$DATA_DIR_REL" --shell /usr/sbin/nologin --group "$SERVICE_USER"
  else
    die "neither useradd nor adduser found to create system user '$SERVICE_USER'"
  fi
  user_created=1
}

own_path() {
  local mode="$1" target="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] chmod $mode $target"
    return 0
  fi
  chmod "$mode" "$target"
  if [[ -z "$MESHD_ROOT" ]]; then
    chown "${SERVICE_USER}:${SERVICE_USER}" "$target"
  fi
}

install_binary() {
  if [[ -z "$BINARY_SRC" ]]; then
    if [[ -x "$BIN_DEST" ]]; then
      return 1
    fi
    die "--binary PATH is required when ${BIN_DEST} is not yet installed"
  fi
  [[ -f "$BINARY_SRC" ]] || die "meshd binary not found at '$BINARY_SRC'"

  if [[ -e "$BIN_DEST" ]] && cmp -s "$BINARY_SRC" "$BIN_DEST"; then
    manifest_add "bin_path" "$BIN_DEST_REL"
    return 1
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] install -m 0755 $BINARY_SRC $BIN_DEST"
    return 0
  fi
  mkdir -p "$(dirname "$BIN_DEST")"
  local tmp
  tmp="$(mktemp "${BIN_DEST}.XXXXXX")"
  cp "$BINARY_SRC" "$tmp"
  chmod 0755 "$tmp"
  mv -f "$tmp" "$BIN_DEST"
  manifest_add "bin_path" "$BIN_DEST_REL"
  return 0
}

# write_atomic_file PATH MODE CONTENT [OWNER_POLICY]
# OWNER_POLICY controls ownership/group permissions on real hosts (MESHD_ROOT == ""):
#   root (or 0, default): root-owned with exact MODE (e.g. systemd unit).
#   service-group (or 1): root:${SERVICE_USER} with exact MODE (e.g. config.json,
#     which install.sh validates as root-owned on every upgrade and uninstall).
#   service-user (or 2):  ${SERVICE_USER}:${SERVICE_USER} with exact MODE and
#     never chmod g+r (e.g. strict 0600 authority secrets_file).
write_atomic_file() {
  local path="$1" mode="$2" content="$3" owner_policy="${4:-root}"
  local expected="" tmp
  if [[ -z "$MESHD_ROOT" ]]; then
    case "$owner_policy" in
      service-user|2) expected="${SERVICE_USER}:${SERVICE_USER}" ;;
      service-group|1) expected="root:${SERVICE_USER}" ;;
      root|0) expected="root:root" ;;
      *) die "unknown ownership policy" ;;
    esac
  fi
  if [[ -f "$path" && "$(stat -c '%a' "$path")" == "${mode#0}" &&
        ( -z "$expected" || "$(stat -c '%U:%G' "$path")" == "$expected" ) ]] &&
      printf '%s\n' "$content" | cmp -s - "$path"; then
    return 1
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] write $path (mode $mode)"
    return 0
  fi
  # Callers use this function in an if, where bash disables errexit.
  # Never publish a partial file or claim success after a failed chown.
  mkdir -p "$(dirname "$path")" || die "cannot create directory for $path"
  tmp="$(mktemp "${path}.XXXXXX")" || die "cannot stage $path"
  if ! printf '%s\n' "$content" >"$tmp" || ! chmod "$mode" "$tmp" ||
      { [[ -n "$expected" ]] && ! chown "$expected" "$tmp"; } ||
      ! mv -fT "$tmp" "$path"; then
    rm -f "$tmp"
    die "cannot publish $path"
  fi
  return 0
}

# Write config.json as root:${SERVICE_USER} 0640 even when preserving legacy
# inline authority.secrets, so check_trusted_path never blocks future upgrades
# or uninstall while meshd can still read the file.
write_config_file() {
  local path="$1" content="$2"
  write_atomic_file "$path" "0640" "$content" "service-group"
}

# Write the separate authority secrets_file as strictly owner-only 0600 owned
# by ${SERVICE_USER}:${SERVICE_USER} (never chmod g+r).
write_secrets_file() {
  local path="$1" content="$2"
  write_atomic_file "$path" "0600" "$content" "service-user"
}

render_peers_json() {
  local -a specs=("$@")
  local out="" first=1 spec url sk nid item
  for spec in "${specs[@]}"; do
    IFS='|' read -r url sk nid <<<"$(parse_peer_spec "$spec")"
    item="{\"url\": \"$(json_escape "$url")\""
    if [[ -n "$nid" ]]; then
      item+=", \"node_id\": \"${nid}\""
    fi
    if [[ -n "$sk" ]]; then
      item+=", \"sign_key\": \"${sk}\""
    fi
    item+="}"
    if [[ "$first" -eq 1 ]]; then
      out="$item"
      first=0
    else
      out+=", $item"
    fi
  done
  printf '[%s]' "$out"
}

build_config_json() {
  local has_auth="$1" has_node="$2" sign_key="$3" node_id="$4"
  local nl=$'\n'
  local roles_json=""
  if [[ "$has_auth" -eq 1 && "$has_node" -eq 1 ]]; then
    roles_json='["authority", "node"]'
  elif [[ "$has_auth" -eq 1 ]]; then
    roles_json='["authority"]'
  else
    roles_json='["node"]'
  fi

  local buf="{${nl}"
  buf+="  \"roles\": ${roles_json},${nl}"
  if [[ -n "$NETWORK_ID" ]]; then
    buf+="  \"network_id\": \"${NETWORK_ID}\",${nl}"
  else
    buf+="  \"network_id_file\": \"$(json_escape "${MESHD_ROOT}${NETWORK_ID_FILE_REL}")\",${nl}"
  fi
  buf+="  \"key_dir\": \"$(json_escape "$KEY_DIR")\",${nl}"
  buf+="  \"data_dir\": \"$(json_escape "$DATA_DIR")\",${nl}"
  buf+="  \"log_level\": \"$(json_escape "$LOG_LEVEL")\""

  if [[ "$has_auth" -eq 1 ]]; then
    local peers_json="[]"
    if [[ ${#AUTHORITY_PEERS[@]} -gt 0 ]]; then
      peers_json="$(render_peers_json "${AUTHORITY_PEERS[@]}")"
    fi
    buf+=",${nl}  \"authority\": {${nl}"
    buf+="    \"listen_addr\": \"$(json_escape "$AUTHORITY_LISTEN")\""
    if [[ -n "$PUBLIC_SUB_LISTEN" ]]; then
      buf+=",${nl}    \"public_sub_listen_addr\": \"$(json_escape "$PUBLIC_SUB_LISTEN")\""
    fi
    if [[ -n "$TLS_CERT_PATH" ]]; then
      buf+=",${nl}    \"tls_cert_path\": \"$(json_escape "$TLS_CERT_PATH")\""
    fi
    if [[ -n "$TLS_KEY_PATH" ]]; then
      buf+=",${nl}    \"tls_key_path\": \"$(json_escape "$TLS_KEY_PATH")\""
    fi
    if [[ "$HAS_API_PATHS" -eq 1 ]]; then
      buf+=",${nl}    \"api_paths\": $(render_json_str_array "${API_PATHS[@]}")"
    fi
    if [[ "$HAS_SUB_PATHS" -eq 1 ]]; then
      buf+=",${nl}    \"sub_paths\": $(render_json_str_array "${SUB_PATHS[@]}")"
    fi
    if [[ -n "$SITE_DIR" ]]; then
      buf+=",${nl}    \"site_dir\": \"$(json_escape "$SITE_DIR")\""
    fi
    if [[ ${#AUTHORITY_PEERS[@]} -gt 0 ]]; then
      buf+=",${nl}    \"peers\": ${peers_json}"
    fi
    if [[ -n "$OPT_CRED_HEX" || -n "$OPT_PSEUDO_HEX" || -n "$OPT_SUB_HEX" ]]; then
      buf+=",${nl}    \"secrets\": {${nl}"
      local sec_first=1
      if [[ -n "$OPT_CRED_HEX" ]]; then
        buf+="      \"cred_secret_hex\": \"${OPT_CRED_HEX}\""
        sec_first=0
      fi
      if [[ -n "$OPT_PSEUDO_HEX" ]]; then
        [[ "$sec_first" -eq 1 ]] || buf+=",${nl}"
        buf+="      \"pseudo_secret_hex\": \"${OPT_PSEUDO_HEX}\""
        sec_first=0
      fi
      if [[ -n "$OPT_SUB_HEX" ]]; then
        [[ "$sec_first" -eq 1 ]] || buf+=",${nl}"
        buf+="      \"sub_secret_hex\": \"${OPT_SUB_HEX}\""
      fi
      buf+="${nl}    }"
    elif [[ -n "$SECRETS_FILE_REL" ]]; then
      buf+=",${nl}    \"secrets_file\": \"$(json_escape "${MESHD_ROOT}${SECRETS_FILE_REL}")\""
    fi
    buf+="${nl}  }"
  fi

  if [[ "$has_node" -eq 1 ]]; then
    local -a effective_auths=("${NODE_AUTHORITIES[@]}")
    if [[ ${#effective_auths[@]} -eq 0 && "$has_auth" -eq 1 ]]; then
      local a_host a_port connect_hp
      IFS=$'\t' read -r a_host a_port <<<"$(split_host_port "$AUTHORITY_LISTEN")"
      if [[ "$a_host" == "0.0.0.0" || "$a_host" == "*" ]]; then
        connect_hp="127.0.0.1:${a_port}"
      elif [[ "$a_host" == "::" ]]; then
        connect_hp="[::1]:${a_port}"
      else
        connect_hp="$AUTHORITY_LISTEN"
      fi
      local local_api_base=""
      if [[ "$HAS_API_PATHS" -eq 1 && ${#API_PATHS[@]} -gt 0 && -n "${API_PATHS[0]}" ]]; then
        local_api_base="${API_PATHS[0]}"
      fi
      local local_url="https://${connect_hp}${local_api_base}"
      local local_spec="$local_url"
      if [[ -n "$sign_key" ]]; then
        local_spec+="|signkey=${sign_key}"
      fi
      if [[ -n "$node_id" ]]; then
        local_spec+="|nodeid=${node_id}"
      fi
      effective_auths=("$local_spec")
    fi
    [[ ${#effective_auths[@]} -gt 0 ]] || die "node role requires at least one --node-authority when authority role is disabled"
    local auths_json
    auths_json="$(render_peers_json "${effective_auths[@]}")"
    local entry_bool="false"
    [[ "$IS_ENTRY" -eq 1 ]] && entry_bool="true"
    buf+=",${nl}  \"node\": {${nl}"
    buf+="    \"is_entry\": ${entry_bool},${nl}"
    if [[ -n "$OVERLAY_ADDR" ]]; then
      buf+="    \"overlay_addr\": \"$(json_escape "$OVERLAY_ADDR")\",${nl}"
    fi
    buf+="    \"authorities\": ${auths_json}"
    if [[ -n "$PROBE_SINK_LISTEN" ]]; then
      # A loopback sink must also be listed in addrs: without it a node outside
      # a chain overlay serves no sink and clients get no sink address.
      local sink_host sink_addrs=""
      IFS=$'\t' read -r sink_host _ <<<"$(split_host_port "$PROBE_SINK_LISTEN")"
      if [[ "$sink_host" == 127.* || "$sink_host" == "::1" ]]; then
        sink_addrs=",${nl}      \"addrs\": [\"$(json_escape "$sink_host")\"]"
      fi
      buf+=",${nl}    \"probe_sink\": {${nl}      \"enabled\": true,${nl}      \"listen_addr\": \"$(json_escape "$PROBE_SINK_LISTEN")\"${sink_addrs}${nl}    }"
    fi
    buf+="${nl}  }"
  fi

  buf+="${nl}}"
  printf '%s' "$buf"
}

build_unit_content() {
  local tmpl_path="${SCRIPT_DIR}/meshd.service"
  [[ -f "$tmpl_path" ]] || die "missing systemd unit template at $tmpl_path"
  local content
  content="$(cat "$tmpl_path")"
  if [[ "$BIN_DEST_REL" != "/usr/local/bin/meshd" ]]; then
    content="${content//\/usr\/local\/bin\/meshd/$BIN_DEST_REL}"
  fi
  if [[ "$CONFIG_DIR_REL" != "/etc/meshd" ]]; then
    content="${content//\/etc\/meshd/$CONFIG_DIR_REL}"
  fi
  if [[ "$DATA_DIR_REL" != "/var/lib/meshd" ]]; then
    if [[ "$DATA_DIR_REL" =~ ^/var/lib/([^/[:space:]]+)$ ]]; then
      content="${content//StateDirectory=meshd/StateDirectory=${BASH_REMATCH[1]}}"
    else
      content="${content//StateDirectory=meshd/ReadWritePaths=${DATA_DIR_REL}}"
      content="${content//$'\n'StateDirectoryMode=0700/}"
    fi
  fi
  if [[ "$SERVICE_USER" != "meshd" ]]; then
    content="${content//User=meshd/User=$SERVICE_USER}"
    content="${content//Group=meshd/Group=$SERVICE_USER}"
  fi
  printf '%s' "$content"
}

do_install() {
  if [[ -z "$MESHD_ROOT" && "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
    die "must run as root on target host (or use --dry-run / MESHD_ROOT for testing)"
  fi

  if [[ -e "$CONFIG_DIR/config.json" ]] && ! manifest_has "config_file" "${CONFIG_DIR_REL}/config.json" &&
     ! grep -Fq '# Managed by MeshVPN server/deploy/install.sh' "$UNIT_PATH" 2>/dev/null; then
    die "refusing to overwrite unmanaged config file $CONFIG_DIR/config.json"
  fi
  load_config_defaults
  local has_auth=0 has_node=0
  local IFS=',' r
  read -r -a role_arr <<<"$ROLES_CSV"
  [[ ${#role_arr[@]} -gt 0 ]] || die "--role cannot be empty"
  for r in "${role_arr[@]}"; do
    r="${r// /}"
    case "$r" in
      authority)
        [[ "$has_auth" -eq 0 ]] || die "duplicate role 'authority'"
        has_auth=1
        ;;
      node)
        [[ "$has_node" -eq 0 ]] || die "duplicate role 'node'"
        has_node=1
        ;;
      *)
        die "unknown role '$r' (expected authority or node)"
        ;;
    esac
  done

  if [[ -n "$NETWORK_ID" && -n "$NETWORK_ID_FILE_REL" ]]; then
    die "--network-id and --network-id-file cannot both be specified"
  fi
  if [[ -n "$NETWORK_ID" ]]; then
    is_hex64 "$NETWORK_ID" || die "--network-id must be 64 lowercase hex characters"
  elif [[ -z "$NETWORK_ID_FILE_REL" ]]; then
    NETWORK_ID_FILE_REL="${CONFIG_DIR_REL}/network_id"
  fi
  if [[ "$SECRETS_STDIN" -eq 1 ]]; then
    [[ "$has_auth" -eq 1 ]] || die "--secrets-stdin requires authority role"
    if [[ -z "$SECRETS_FILE_REL" ]]; then
      SECRETS_FILE_REL="${CONFIG_DIR_REL}/authority-secrets.json"
    fi
  fi
  if [[ -n "$SECRETS_FILE_REL" ]]; then
    [[ "$has_auth" -eq 1 ]] || die "--secrets-file requires authority role"
    validate_managed_file_path "$SECRETS_FILE_REL" "--secrets-file"
  elif [[ "$has_auth" -eq 1 && -z "$NETWORK_ID" ]]; then
    SECRETS_FILE_REL="${CONFIG_DIR_REL}/authority-secrets.json"
    validate_managed_file_path "$SECRETS_FILE_REL" "--secrets-file"
  fi
  if [[ "$SECRETS_STDIN" -eq 1 ]]; then
    if [[ -e "${MESHD_ROOT}${SECRETS_FILE_REL}" ]] && ! manifest_has secrets_file "$SECRETS_FILE_REL"; then
      die "refusing to overwrite unmanaged secrets file"
    fi
    SECRETS_STDIN_CONTENT="$(head -c 1048577)"
    (( ${#SECRETS_STDIN_CONTENT} <= 1048576 )) || die "secrets JSON too large"
    config_json validate-secrets <<<"$SECRETS_STDIN_CONTENT" || die "invalid --secrets-stdin document"
  fi

  case "${LOG_LEVEL,,}" in
    debug|info|warn|error) ;;
    *) die "invalid --log-level '$LOG_LEVEL'" ;;
  esac

  if [[ "$has_auth" -eq 1 && -z "$AUTHORITY_LISTEN" ]]; then
    local default_auth_host="0.0.0.0"
    if [[ "$has_node" -eq 1 && "$IS_ENTRY" -eq 1 ]]; then
      default_auth_host="127.0.0.1"
    fi
    local saved_port=""
    saved_port="$(manifest_get "authority_port" | head -n1)"
    if [[ "$saved_port" =~ ^0*([1-9][0-9]{0,4})$ ]] && (( 10#${BASH_REMATCH[1]} <= 65535 )); then
      saved_port="${BASH_REMATCH[1]}"
    else
      saved_port=""
    fi
    AUTHORITY_LISTEN="$(config_json authority.listen_addr)"
    if [[ -z "$AUTHORITY_LISTEN" ]]; then
      if [[ -n "$saved_port" ]]; then
        AUTHORITY_LISTEN="${default_auth_host}:${saved_port}"
      else
        AUTHORITY_LISTEN="${default_auth_host}:$(pick_authority_port "$default_auth_host")"
      fi
    fi
  fi

  local auth_host="" auth_port=""
  if [[ "$has_auth" -eq 1 ]]; then
    IFS=$'\t' read -r auth_host auth_port <<<"$(split_host_port "$AUTHORITY_LISTEN")" || die "invalid --authority-listen '$AUTHORITY_LISTEN'"
  fi

  if [[ -n "$TLS_CERT_PATH" || -n "$TLS_KEY_PATH" ]]; then
    [[ "$has_auth" -eq 1 ]] || die "--tls-cert-path and --tls-key-path require authority role"
    if [[ -z "$TLS_CERT_PATH" || -z "$TLS_KEY_PATH" ]]; then
      die "--tls-cert-path and --tls-key-path must both be specified or both omitted"
    fi
  elif [[ "$has_auth" -eq 1 ]]; then
    # Keep existing certificate/key paths across reinstall/upgrade.
    local saved_cert="" saved_key=""
    saved_cert="$(config_json authority.tls_cert_path)"
    saved_key="$(config_json authority.tls_key_path)"
    if [[ -z "$saved_cert" ]]; then
      saved_cert="$(manifest_get "tls_cert_path" | head -n1)"
    fi
    if [[ -z "$saved_key" ]]; then
      saved_key="$(manifest_get "tls_key_path" | head -n1)"
    fi
    if [[ -n "$saved_cert" && -n "$saved_key" ]]; then
      TLS_CERT_PATH="$saved_cert"
      TLS_KEY_PATH="$saved_key"
    fi
  fi

  local sub_host="" sub_port=""
  if [[ -n "$PUBLIC_SUB_LISTEN" ]]; then
    [[ "$has_auth" -eq 1 ]] || die "--public-sub-listen requires authority role"
    IFS=$'\t' read -r sub_host sub_port <<<"$(split_host_port "$PUBLIC_SUB_LISTEN")" || die "invalid --public-sub-listen '$PUBLIC_SUB_LISTEN'"
    [[ "$PUBLIC_SUB_LISTEN" != "$AUTHORITY_LISTEN" ]] || die "--public-sub-listen must differ from --authority-listen"
    if ! is_loopback_host "$sub_host" && [[ -z "$TLS_CERT_PATH" || -z "$TLS_KEY_PATH" ]]; then
      die "--public-sub-listen '$PUBLIC_SUB_LISTEN' is non-loopback and requires --tls-cert-path and --tls-key-path"
    fi
  fi

  if [[ ${#OPT_API_PATHS[@]} -gt 0 || ${#OPT_SUB_PATHS[@]} -gt 0 || -n "$SITE_DIR" ]]; then
    [[ "$has_auth" -eq 1 ]] || die "--api-path, --sub-path, and --site-dir require authority role"
  fi
  if [[ -n "$SITE_DIR" && "$SITE_DIR" != /* ]]; then
    die "invalid --site-dir: must be an absolute path"
  fi
  if [[ "$has_auth" -eq 1 && -z "$SITE_DIR" ]]; then
    local saved_site_dir=""
    saved_site_dir="$(config_json authority.site_dir)"
    if [[ -n "$saved_site_dir" ]]; then
      SITE_DIR="$saved_site_dir"
    fi
  fi
  if [[ ${#OPT_API_PATHS[@]} -gt 0 ]]; then
    API_PATHS=("${OPT_API_PATHS[@]}")
    HAS_API_PATHS=1
  fi
  if [[ ${#OPT_SUB_PATHS[@]} -gt 0 ]]; then
    SUB_PATHS=("${OPT_SUB_PATHS[@]}")
    HAS_SUB_PATHS=1
  fi
  if [[ "$has_auth" -eq 1 ]]; then
    validate_base_path_lists
  fi

  local ps_host="" ps_port=""
  if [[ -n "$PROBE_SINK_LISTEN" ]]; then
    [[ "$has_node" -eq 1 ]] || die "--probe-sink-listen requires node role"
    IFS=$'\t' read -r ps_host ps_port <<<"$(split_host_port "$PROBE_SINK_LISTEN")" || die "invalid --probe-sink-listen '$PROBE_SINK_LISTEN'"
    if ! is_loopback_host "$ps_host" && [[ "$ps_host" != "$OVERLAY_ADDR" ]]; then
      die "probe_sink listen address '$ps_host' must be loopback or overlay_addr"
    fi
  fi

  if [[ "$has_auth" -eq 1 && "$has_node" -eq 1 && "$IS_ENTRY" -eq 1 ]]; then
    if ! is_loopback_host "$auth_host" && [[ "$auth_host" != "$OVERLAY_ADDR" ]]; then
      die "ADR-0031 §2.5: authority co-located on an entry node must bind listen_addr to loopback or overlay_addr (got '$auth_host')"
    fi
    if [[ -n "$PUBLIC_SUB_LISTEN" ]]; then
      die "ADR-0031 §2.5: authority on an entry node must not configure --public-sub-listen"
    fi
  fi

  # Validate node-authority specs up front.
  if [[ "$has_node" -eq 1 && "$has_auth" -eq 0 && ${#NODE_AUTHORITIES[@]} -eq 0 ]]; then
    die "node role requires at least one --node-authority when authority role is disabled"
  fi
  local spec
  for spec in "${AUTHORITY_PEERS[@]}"; do
    parse_peer_spec "$spec" >/dev/null
  done
  for spec in "${NODE_AUTHORITIES[@]}"; do
    parse_peer_spec "$spec" >/dev/null
  done

  # Validate and collect ports for conflict check and firewall rules.
  local -a bind_checks=()
  local -a fw_ports=()
  if [[ "$has_auth" -eq 1 ]]; then
    bind_checks+=("tcp/${auth_host}/${auth_port}")
    if ! is_loopback_host "$auth_host"; then
      fw_ports+=("${auth_port}/tcp")
    fi
  fi
  if [[ -n "$PUBLIC_SUB_LISTEN" ]]; then
    bind_checks+=("tcp/${sub_host}/${sub_port}")
    if ! is_loopback_host "$sub_host"; then
      fw_ports+=("${sub_port}/tcp")
    fi
  fi
  if [[ -n "$PROBE_SINK_LISTEN" ]]; then
    bind_checks+=("tcp/${ps_host}/${ps_port}")
  fi

  local pspec p_port p_proto
  for pspec in "${OPEN_PORTS[@]}"; do
    [[ "$pspec" =~ ^([0-9]+)/(tcp|udp)$ ]] || die "invalid --port '$pspec' (expected PORT/tcp or PORT/udp)"
    p_port="${BASH_REMATCH[1]}"
    p_proto="${BASH_REMATCH[2]}"
    (( 10#$p_port >= 1 && 10#$p_port <= 65535 )) || die "invalid port number in '$pspec'"
    p_port="$((10#$p_port))"
    bind_checks+=("${p_proto}/0.0.0.0/${p_port}")
    fw_ports+=("${p_port}/${p_proto}")
  done

  # Deduplicate fw_ports while preserving order.
  local -a unique_fw_ports=()
  local seen_fw=" "
  for pspec in "${fw_ports[@]}"; do
    if [[ "$seen_fw" != *" ${pspec} "* ]]; then
      unique_fw_ports+=("$pspec")
      seen_fw+="${pspec} "
    fi
  done

  check_unit_ownership
  check_ports_available "${bind_checks[@]}"
  local fw_backend
  fw_backend="$(detect_firewall)"

  # 1. Create system user & directories.
  local user_created=0
  ensure_system_user
  if [[ ! -d "$CONFIG_DIR" ]]; then
    run_cmd mkdir -p -m 0750 "$CONFIG_DIR"
    if [[ -z "$MESHD_ROOT" ]]; then
      run_cmd chown "root:${SERVICE_USER}" "$CONFIG_DIR"
    fi
    manifest_add "config_dir" "$CONFIG_DIR_REL"
  fi
  if [[ "$user_created" -eq 1 ]]; then
    manifest_add "user_created" "1"
    manifest_add "service_user" "$SERVICE_USER"
  fi

  if [[ ! -d "$DATA_DIR" ]]; then
    run_cmd mkdir -p "$DATA_DIR"
    own_path 0700 "$DATA_DIR"
    manifest_add "data_dir" "$DATA_DIR_REL"
  fi
  manifest_set "data_path" "$DATA_DIR_REL"
  # Pending-mode files (network_id, authority-secrets.json) are copied in by the
  # admin after bootstrap-admin.sh. install.sh chose their location, so they are
  # recorded for uninstall unless they already existed before the first install.
  track_pending_file "network_id_file" "$NETWORK_ID_FILE_REL"
  track_pending_file "secrets_file" "$SECRETS_FILE_REL"

  # 2. Install meshd binary.
  local bin_changed=0
  if install_binary; then
    bin_changed=1
  fi

  # 3. Initialize node/authority keys if absent (idempotent).
  local pub_json_path="${KEY_DIR}/public.json"
  local sign_key_file="${KEY_DIR}/sign.key"
  local issuer_key_file="${KEY_DIR}/issuer.key"
  local pub_json="" staging=""

  [[ ! -L "$KEY_DIR" && ! -L "$pub_json_path" ]] || die "refusing symlink in key directory"
  if [[ -f "$sign_key_file" ]]; then
    if [[ "$has_auth" -eq 1 && ! -f "$issuer_key_file" ]]; then
      die "existing keys in $KEY_DIR lack issuer.key required for authority role"
    fi
    log "Existing keys found in ${KEY_DIR}; keeping identity unchanged."
    if [[ -f "$pub_json_path" ]]; then
      # Never open a daemon-controlled file as root. The public identity is
      # informational on upgrades; existing pins are kept in config.json.
      if [[ -n "$MESHD_ROOT" ]]; then
        pub_json="$(cat "$pub_json_path")"
      elif [[ "$DRY_RUN" -eq 0 ]] && command -v su >/dev/null 2>&1; then
        pub_json="$(su -s /bin/sh -c 'cat "$1"' "$SERVICE_USER" sh "$pub_json_path")"
      fi
    fi
  else
    local -a init_args=("init-keys" "--dir" "$KEY_DIR" "--json")
    if [[ "$has_auth" -eq 1 ]]; then
      init_args=("init-keys" "--dir" "$KEY_DIR" "--authority" "--json")
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
      run_cmd "$BIN_DEST" "${init_args[@]}"
    else
      # Generate outside the daemon-writable tree, then publish by rename.
      staging="$(mktemp -d "$(dirname "$DATA_DIR")/.meshd-keys.XXXXXX")"
      init_args[2]="$staging/keys"
      if ! pub_json="$("$BIN_DEST" "${init_args[@]}")"; then
        rm -rf "$staging"
        die "key initialization failed"
      fi
      if [[ -z "$MESHD_ROOT" ]]; then
        chown -R "${SERVICE_USER}:${SERVICE_USER}" "$staging/keys"
      fi
      if ! mv -T "$staging/keys" "$KEY_DIR"; then
        rm -rf "$staging"
        die "could not install keys in $KEY_DIR"
      fi
      rmdir "$staging"
      manifest_add "keys_initialized" "1"
    fi
  fi

  local node_id="" sign_key="" box_key="" issuer_key="" issuer_key_id=""
  local gen_api_path="" gen_sub_path=""
  local reality_pub="" awg_pub="" overlay_pub="" hy2_sha="" hy2_pub="" hy2_spki_sha=""
  if [[ -n "$pub_json" ]]; then
    node_id="$(json_get_str "$pub_json" "node_id")"
    sign_key="$(json_get_str "$pub_json" "sign_key")"
    box_key="$(json_get_str "$pub_json" "box_key")"
    issuer_key="$(json_get_str "$pub_json" "issuer_key")"
    issuer_key_id="$(json_get_str "$pub_json" "issuer_key_id")"
    if [[ -n "${staging:-}" ]]; then
      gen_api_path="$(json_get_str "$pub_json" "api_path")"
      gen_sub_path="$(json_get_str "$pub_json" "sub_path")"
    fi
    reality_pub="$(json_get_str "$pub_json" "reality_public")"
    awg_pub="$(json_get_str "$pub_json" "awg_public")"
    overlay_pub="$(json_get_str "$pub_json" "overlay_public")"
    hy2_sha="$(json_get_str "$pub_json" "hy2_cert_sha256")"
    hy2_pub="$(json_get_str "$pub_json" "hy2_public_key")"
    hy2_spki_sha="$(json_get_str "$pub_json" "hy2_spki_sha256")"
  fi

  # 4. Write /etc/meshd/config.json in one pass (using network_id_file if --network-id is omitted).
  local cfg_path="${CONFIG_DIR}/config.json"
  local cfg_changed=0
  if [[ "$has_auth" -eq 1 ]]; then
    local existing_cfg=0
    [[ -f "$cfg_path" ]] && existing_cfg=1
    if [[ "$HAS_API_PATHS" -eq 0 ]]; then
      local existing_api_out=""
      if existing_api_out="$(config_json authority.api_paths)" && [[ -n "$existing_api_out" ]]; then
        API_PATHS=()
        while IFS= read -r line; do
          API_PATHS+=("$line")
        done <<<"$existing_api_out"
        HAS_API_PATHS=1
      elif [[ "$existing_cfg" -eq 1 ]]; then
        LEGACY_NO_PATHS=1
      elif [[ "$DRY_RUN" -eq 1 ]]; then
        API_PATHS=("/<generated-api-path>")
        HAS_API_PATHS=1
      else
        if [[ -z "$gen_api_path" ]]; then
          gen_api_path="$(gen_secret_base_path)"
        fi
        API_PATHS=("$gen_api_path")
        HAS_API_PATHS=1
      fi
    fi
    if [[ "$HAS_SUB_PATHS" -eq 0 ]]; then
      local existing_sub_out=""
      if existing_sub_out="$(config_json authority.sub_paths)" && [[ -n "$existing_sub_out" ]]; then
        SUB_PATHS=()
        while IFS= read -r line; do
          SUB_PATHS+=("$line")
        done <<<"$existing_sub_out"
        HAS_SUB_PATHS=1
      elif [[ "$existing_cfg" -eq 1 ]]; then
        LEGACY_NO_PATHS=1
      elif [[ "$DRY_RUN" -eq 1 ]]; then
        SUB_PATHS=("/<generated-sub-path>")
        HAS_SUB_PATHS=1
      else
        if [[ -z "$gen_sub_path" ]]; then
          gen_sub_path="$(gen_secret_base_path)"
          while [[ "$gen_sub_path" == "${API_PATHS[0]:-}" ]]; do
            gen_sub_path="$(gen_secret_base_path)"
          done
        fi
        SUB_PATHS=("$gen_sub_path")
        HAS_SUB_PATHS=1
      fi
    fi
    if [[ "$DRY_RUN" -eq 0 ]]; then
      validate_base_path_lists
    fi
  fi
  local cfg_json
  cfg_json="$(build_config_json "$has_auth" "$has_node" "$sign_key" "$node_id")"
  if [[ -f "$cfg_path" ]]; then
    cfg_json="$(config_json merge <<<"$cfg_json")"
  fi
  if [[ "$SECRETS_STDIN" -eq 1 ]]; then
    validate_managed_file_path "$SECRETS_FILE_REL" "--secrets-file"
    local sec_dest="${MESHD_ROOT}${SECRETS_FILE_REL}"
    if write_secrets_file "$sec_dest" "$SECRETS_STDIN_CONTENT"; then
      cfg_changed=1
    fi
    manifest_add "secrets_file" "$SECRETS_FILE_REL"
  fi
  if write_config_file "$cfg_path" "$cfg_json"; then
    cfg_changed=1
  fi
  manifest_add "config_file" "${CONFIG_DIR_REL}/config.json"
  if [[ "$has_auth" -eq 1 ]]; then
    manifest_set "authority_port" "$auth_port"
    if [[ -n "$TLS_CERT_PATH" && -n "$TLS_KEY_PATH" ]]; then
      manifest_set "tls_cert_path" "$TLS_CERT_PATH"
      manifest_set "tls_key_path" "$TLS_KEY_PATH"
    fi
  fi

  # 5. Install hardened systemd unit.
  local unit_content unit_changed=0
  unit_content="$(build_unit_content)"
  if write_atomic_file "$UNIT_PATH" "0644" "$unit_content" "root"; then
    unit_changed=1
  fi
  manifest_add "unit_path" "$UNIT_PATH_REL"

  # 6. Configure firewall (narrowly scoped).
  if [[ ${#unique_fw_ports[@]} -gt 0 ]]; then
    configure_firewall "$fw_backend" "${unique_fw_ports[@]}"
  else
    configure_firewall "$fw_backend"
  fi

  # 7. Enable / start systemd unit when network_id and secrets (if configured) are present.
  local unit_name
  unit_name="$(basename "$UNIT_PATH_REL")"
  if [[ "$unit_changed" -eq 1 ]]; then
    systemctl_install daemon-reload
  fi
  systemctl_install enable "$unit_name"

  local net_ready=0 secrets_ready=1
  local nid_file_host="${MESHD_ROOT}${NETWORK_ID_FILE_REL}"
  local sec_file_host=""
  if [[ -n "$NETWORK_ID" ]] || [[ -n "$NETWORK_ID_FILE_REL" && -s "$nid_file_host" ]]; then
    net_ready=1
  fi
  if [[ -n "$SECRETS_FILE_REL" ]]; then
    sec_file_host="${MESHD_ROOT}${SECRETS_FILE_REL}"
    if [[ ! -s "$sec_file_host" ]]; then
      secrets_ready=0
    fi
  fi

  if [[ "$net_ready" -eq 1 && "$secrets_ready" -eq 1 && "$NO_START" -eq 0 ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      systemctl_install start "$unit_name"
    elif is_our_service_active; then
      if [[ "$bin_changed" -eq 1 || "$cfg_changed" -eq 1 || "$unit_changed" -eq 1 ]]; then
        systemctl_install restart "$unit_name"
      fi
    else
      systemctl_install start "$unit_name"
    fi
  fi

  # 8. Print public identity for the admin.
  log ""
  log "=== meshd public identity ==="
  if [[ "$has_auth" -eq 1 ]]; then
    log "authority_listen=${AUTHORITY_LISTEN}"
    if [[ "$HAS_API_PATHS" -eq 1 && ${#API_PATHS[@]} -gt 0 && -n "${API_PATHS[0]}" ]]; then
      log "authority_api_path=${API_PATHS[0]}"
      log "authority_url=https://${AUTHORITY_LISTEN}${API_PATHS[0]}"
    fi
    if [[ "$HAS_SUB_PATHS" -eq 1 && ${#SUB_PATHS[@]} -gt 0 && -n "${SUB_PATHS[0]}" ]]; then
      local sub_base_hp="$AUTHORITY_LISTEN"
      if [[ -n "$PUBLIC_SUB_LISTEN" ]]; then
        sub_base_hp="$PUBLIC_SUB_LISTEN"
      fi
      log "authority_sub_path=${SUB_PATHS[0]}"
      log "sub_url=https://${sub_base_hp}${SUB_PATHS[0]}/v1/sub"
    fi
    if [[ "$HAS_API_PATHS" -eq 1 || "$HAS_SUB_PATHS" -eq 1 ]]; then
      warn "the authority and subscription paths above are secrets; do not keep this output in shared logs"
    fi
    if [[ "$LEGACY_NO_PATHS" -eq 1 ]]; then
      warn "existing config.json has no api_paths/sub_paths; keeping root serving for compatibility (does not meet ADR-0043)"
    fi
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] would print public keys from ${pub_json_path}"
  elif [[ -n "$pub_json" ]]; then
    log "node_id=${node_id}"
    log "sign_key=${sign_key}"
    log "box_key=${box_key}"
    if [[ -n "$issuer_key" ]]; then
      log "issuer_key_id=${issuer_key_id}"
      log "issuer_key=${issuer_key}"
    fi
    log "reality_public=${reality_pub}"
    log "awg_public=${awg_pub}"
    log "overlay_public=${overlay_pub}"
    log "hy2_cert_sha256=${hy2_sha}"
    if [[ -n "$hy2_pub" ]]; then
      log "hy2_public_key=${hy2_pub}"
    fi
    if [[ -n "$hy2_spki_sha" ]]; then
      log "hy2_spki_sha256=${hy2_spki_sha}"
    fi
  fi
  if [[ "$net_ready" -eq 0 || "$secrets_ready" -eq 0 ]]; then
    log ""
    log "VPS installation complete (pending network bootstrap; ${cfg_path} is ready)."
    log "Next steps:"
    log "  1. Run bootstrap-admin.sh on your laptop to create the network and export secrets."
    if [[ -n "$SECRETS_FILE_REL" ]]; then
      log "  2. Copy authority-secrets.json (mode 0600, owner ${SERVICE_USER}) to ${SECRETS_FILE_REL} on this VPS."
    fi
    if [[ -z "$NETWORK_ID" ]]; then
      log "  3. Write network_id (64 lowercase hex chars) to ${NETWORK_ID_FILE_REL} on this VPS."
    fi
    log "  4. Start meshd: sudo systemctl start ${unit_name}"
    log "  5. Push initial state from your laptop: meshctl sync push"
  fi
}

track_pending_file() {
  local key="$1" rel="$2"
  [[ -n "$rel" ]] || return 0
  check_trusted_path "$(dirname "$rel")"
  if manifest_has "$key" "$rel"; then
    return 0
  fi
  if [[ -e "${MESHD_ROOT}${rel}" || -L "${MESHD_ROOT}${rel}" ]]; then
    log "Keeping pre-existing ${rel} out of the install manifest (uninstall leaves it)."
    return 0
  fi
  manifest_add "$key" "$rel"
}

do_uninstall() {
  if [[ -z "$MESHD_ROOT" && "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
    die "must run as root on target host (or use --dry-run / MESHD_ROOT for testing)"
  fi

  if [[ ! -f "$MANIFEST_PATH" ]]; then
    log "No install manifest at ${MANIFEST_PATH}; nothing installed by install.sh to remove."
    return 0
  fi

  local unit_rel cfg_rel bin_rel
  unit_rel="$(manifest_get "unit_path" | head -n1)"
  cfg_rel="$(manifest_get "config_file" | head -n1)"
  bin_rel="$(manifest_get "bin_path" | head -n1)"

  # 1. Stop, disable, and remove systemd unit only if we created it.
  if [[ -n "$unit_rel" ]]; then
    [[ "$unit_rel" == "$UNIT_PATH_REL" ]] || die "unexpected unit path"
    local unit_full="${MESHD_ROOT}${unit_rel}"
    local unit_name
    unit_name="$(basename "$unit_rel")"
    if [[ -f "$unit_full" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        run_cmd systemctl stop "$unit_name"
        run_cmd systemctl disable "$unit_name"
        run_cmd rm -f "$unit_full"
        run_cmd systemctl daemon-reload
      else
        if command -v systemctl >/dev/null 2>&1; then
          systemctl stop "$unit_name" >/dev/null 2>&1 || true
          systemctl disable "$unit_name" >/dev/null 2>&1 || true
        fi
        rm -f "$unit_full"
        if command -v systemctl >/dev/null 2>&1; then
          systemctl daemon-reload >/dev/null 2>&1 || true
        fi
      fi
    fi
  fi

  # 2. Remove only the firewall rules/table created by install.sh.
  if manifest_has "fw_nft_table" "inet meshd"; then
    if command -v nft >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        run_cmd nft delete table inet meshd
      elif nft list table inet meshd >/dev/null 2>&1; then
        nft delete table inet meshd
      fi
    fi
  fi

  local ufw_rule
  while IFS= read -r ufw_rule; do
    [[ -z "$ufw_rule" ]] && continue
    if command -v ufw >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        run_cmd ufw delete allow "$ufw_rule"
      else
        ufw delete allow "$ufw_rule" >/dev/null 2>&1 || true
      fi
    fi
  done < <(manifest_get "fw_ufw_rule")

  # 3. Remove config file we created (leaving any unrelated files intact).
  if [[ -n "$cfg_rel" ]]; then
    [[ "$cfg_rel" == "$CONFIG_DIR_REL/config.json" ]] || die "unexpected config path"
    local cfg_full="${MESHD_ROOT}${cfg_rel}"
    if [[ -e "$cfg_full" ]]; then
      run_cmd rm -f "$cfg_full"
    fi
  fi
  local pending_key pending_rel
  for pending_key in network_id_file secrets_file; do
    while IFS= read -r pending_rel; do
      [[ -z "$pending_rel" ]] && continue
      check_trusted_path "$(dirname "$pending_rel")"
      if [[ -e "${MESHD_ROOT}${pending_rel}" || -L "${MESHD_ROOT}${pending_rel}" ]]; then
        run_cmd rm -f "${MESHD_ROOT}${pending_rel}"
      fi
    done < <(manifest_get "$pending_key")
  done
  local remove_config_dir=0
  if manifest_has_key "config_dir"; then
    remove_config_dir=1
  fi

  # 4. Remove keys and data created by install.sh / meshd.
  if manifest_has_key "keys_initialized" || manifest_has_key "keys_dir"; then
    if [[ -d "$KEY_DIR" && ! -L "$KEY_DIR" ]]; then
      # Pin the directory as cwd and compare it to lstat before removing
      # individual names. A concurrent symlink swap cannot redirect rm.
      (
        cd -P -- "$KEY_DIR"
        [[ "$(stat -c %d:%i .)" == "$(stat -c %d:%i "$KEY_DIR")" ]] || die "key directory changed"
        local kf
        for kf in sign.key box.key issuer.key reality.key awg.key overlay.key hy2.key hy2.crt public.json; do
          if [[ "$DRY_RUN" -eq 1 ]]; then
            run_cmd rm -f "$KEY_DIR/$kf"
          else
            rm -f -- "$kf"
          fi
        done
      )
      run_cmd rmdir "$KEY_DIR" 2>/dev/null || true
    fi
  fi

  local data_sub
  for data_sub in authority node extsub; do
    if [[ -d "${DATA_DIR}/${data_sub}" ]]; then
      run_cmd rm -rf "${DATA_DIR}/${data_sub}"
    fi
  done

  if [[ -f "$MANIFEST_PATH" ]]; then
    local user_was_created="" svc_user="" had_data_dir=0
    user_was_created="$(manifest_get "user_created" | head -n1)"
    svc_user="$(manifest_get "service_user" | head -n1)"
    if manifest_has_key "data_dir"; then
      had_data_dir=1
    fi
    run_cmd rm -f "$MANIFEST_PATH"
    if [[ "$remove_config_dir" -eq 1 ]]; then
      run_cmd rmdir "$CONFIG_DIR" 2>/dev/null || true
    fi

    if [[ "$had_data_dir" -eq 1 && -d "$DATA_DIR" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        log "[dry-run] rmdir (if empty) $DATA_DIR"
      else
        rmdir "$DATA_DIR" 2>/dev/null || true
      fi
    fi

    # 5. Remove binary we installed.
    if [[ -n "$bin_rel" ]]; then
      check_trusted_path "$bin_rel"
      local bin_full="${MESHD_ROOT}${bin_rel}"
      if [[ -e "$bin_full" ]]; then
        run_cmd rm -f "$bin_full"
      fi
    fi

    # 6. Remove system user only if we created it on a real host.
    if [[ "$user_was_created" == "1" && -n "$svc_user" && -z "$MESHD_ROOT" ]]; then
      if id -u "$svc_user" >/dev/null 2>&1; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
          run_cmd userdel "$svc_user"
        elif command -v userdel >/dev/null 2>&1; then
          userdel "$svc_user" >/dev/null 2>&1 || true
        elif command -v deluser >/dev/null 2>&1; then
          deluser "$svc_user" >/dev/null 2>&1 || true
        fi
      fi
    fi
  fi

  log "Uninstall complete."
}

main() {
  parse_args "$@"
  resolve_paths
  check_install_paths
  case "$ACTION" in
    install)
      do_install
      ;;
    uninstall)
      do_uninstall
      ;;
    *)
      die "unknown action '$ACTION'"
      ;;
  esac
}

main "$@"
