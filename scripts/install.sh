#!/usr/bin/env bash
set -euo pipefail

# One-click installer & launcher for kuku-relay.
# Downloads the prebuilt binary compiled by GitHub Actions from GitHub Releases
# and verifies its SHA-256 checksum before installing (pass --build-from-source to compile locally).

REPO_SLUG="${KUKU_RELAY_REPO:-kukuvm/kuku-relay}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || pwd)"

DAEMON_MODE=0
SYSTEMD_MODE=0
LOCAL_ONLY=0
BUILD_FROM_SOURCE=0
SAVE_ENV_PATH=""
CLI_PORT=""
CLI_PUBLIC_PORT=""
CLI_PUBLIC_IP=""
CLI_KEY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port|-p) CLI_PORT="${2:-}"; shift 2 ;;
    --public-port) CLI_PUBLIC_PORT="${2:-}"; shift 2 ;;
    --public-ip) CLI_PUBLIC_IP="${2:-}"; shift 2 ;;
    --key|--access-key|-k) CLI_KEY="${2:-}"; shift 2 ;;
    --daemon|-d) DAEMON_MODE=1; shift ;;
    --systemd) SYSTEMD_MODE=1; shift ;;
    --local) LOCAL_ONLY=1; shift ;;
    --build-from-source) BUILD_FROM_SOURCE=1; shift ;;
    --save-env) SAVE_ENV_PATH="${2:-}"; shift 2 ;;
    --help|-h)
      cat <<'EOF'
Usage: install.sh [OPTIONS]

Downloads the GitHub Actions-built release binary from GitHub Releases, verifies
its SHA-256 checksum, and starts kuku-relay.

Options:
  --port, -p <PORT>          TCP/UDP listen port (default: random free port 10000-50000)
  --public-port <EXT_PORT>   External NAT mapped port shown in Server URL (defaults to --port)
  --public-ip <HOST>         Explicit public IP or domain name shown in Server URL
  --key, -k <ACCESS_KEY>     Shared Access Key >= 8 chars (default: auto-generated kuku_<32hex>)
  --systemd                  Install and start hardened systemd service (/etc/kuku-relay/kuku-relay.env)
  --daemon, -d               Start in background via nohup and print configuration
  --local                    Prefer local LAN IP instead of querying public IP
  --build-from-source        Compile locally with cargo instead of downloading GitHub Release binary
  --save-env <PATH>          Save configuration to an env file (mode 0600)
  --help, -h                 Show help
EOF
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

validate_port() {
  local val="$1" label="$2"
  if [[ ! "$val" =~ ^[0-9]+$ ]] || (( val < 1 || val > 65535 )); then
    echo "ERROR: Invalid ${label} '${val}' (expected 1..65535)." >&2
    exit 1
  fi
}

detect_platform() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    linux:x86_64|linux:amd64) echo "linux-x86_64" ;;
    linux:aarch64|linux:arm64) echo "linux-aarch64" ;;
    darwin:arm64|darwin:aarch64) echo "darwin-arm64" ;;
    *) echo "unsupported:${os}-${arch}" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

detect_default_ip() {
  if [[ "$LOCAL_ONLY" -eq 0 ]]; then
    local pub=""
    pub="$(curl -fsS --max-time 2 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 2 https://ifconfig.me 2>/dev/null || true)"
    if [[ "$pub" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "$pub"
      return
    fi
  fi
  if command -v ip >/dev/null 2>&1; then
    local lan
    lan="$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
    if [[ -n "$lan" ]]; then echo "$lan"; return; fi
  fi
  if command -v ipconfig >/dev/null 2>&1; then
    local mac_ip
    mac_ip="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"
    if [[ -n "$mac_ip" ]]; then echo "$mac_ip"; return; fi
  fi
  echo "127.0.0.1"
}

pick_random_high_port() {
  local i port
  for ((i=0; i<40; i++)); do
    port=$((10000 + RANDOM % 40001))
    if command -v python3 >/dev/null 2>&1; then
      if python3 -c "import socket,sys; s=socket.socket(); s.bind(('0.0.0.0', int(sys.argv[1]))); s.close()" "$port" 2>/dev/null; then
        echo "$port"
        return
      fi
    elif command -v lsof >/dev/null 2>&1; then
      if ! lsof -iTCP:"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
        echo "$port"
        return
      fi
    else
      echo "$port"
      return
    fi
  done
  echo "17690"
}

generate_key() {
  if command -v openssl >/dev/null 2>&1; then
    echo "kuku_$(openssl rand -hex 16)"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print('kuku_' + secrets.token_hex(16))"
  else
    echo "kuku_$(dd if=/dev/urandom bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
  fi
}

BIN_PATH=""
if [[ "$BUILD_FROM_SOURCE" -eq 1 ]]; then
  if [[ ! -f "${REPO_ROOT}/Cargo.toml" ]] || ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: --build-from-source requires a cloned repository and Rust cargo." >&2
    exit 1
  fi
  echo "Building kuku-relay from source (--build-from-source)..."
  (cd "$REPO_ROOT" && cargo build --release --locked)
  BIN_PATH="${REPO_ROOT}/target/release/kuku-relay"
else
  for candidate in \
    "/usr/local/bin/kuku-relay" \
    "$(command -v kuku-relay 2>/dev/null || true)" \
    "${HOME}/.local/bin/kuku-relay"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      BIN_PATH="$candidate"
      break
    fi
  done

  if [[ -z "$BIN_PATH" ]]; then
    PLAT="$(detect_platform)"
    if [[ "$PLAT" == unsupported:* ]]; then
      echo "ERROR: Unsupported OS/arch ($PLAT). Clone the repo and pass --build-from-source." >&2
      exit 1
    fi
    if [[ "$SYSTEMD_MODE" -eq 1 || "$(id -u)" -eq 0 ]]; then
      INSTALL_DIR="/usr/local/bin"
    else
      INSTALL_DIR="${HOME}/.local/bin"
    fi
    mkdir -p "$INSTALL_DIR"
    TMP_BIN="$(mktemp "${INSTALL_DIR}/.kuku-relay.XXXXXX")"
    TMP_SHA="$(mktemp)"
    URL="https://github.com/${REPO_SLUG}/releases/latest/download/kuku-relay-${PLAT}"
    echo "Downloading GitHub Actions Release binary: ${URL} ..."
    curl -fL "$URL" -o "$TMP_BIN"
    curl -fsSL "${URL}.sha256" -o "$TMP_SHA"
    EXP_SHA="$(awk '{print $1}' "$TMP_SHA")"
    ACT_SHA="$(sha256_file "$TMP_BIN")"
    rm -f "$TMP_SHA"
    if [[ -z "$EXP_SHA" || "$EXP_SHA" != "$ACT_SHA" ]]; then
      rm -f "$TMP_BIN"
      echo "ERROR: SHA-256 checksum mismatch (expected ${EXP_SHA:-empty}, got ${ACT_SHA})!" >&2
      exit 1
    fi
    echo "SHA-256 verified (${ACT_SHA})."
    chmod 0755 "$TMP_BIN"
    BIN_PATH="${INSTALL_DIR}/kuku-relay"
    mv -f "$TMP_BIN" "$BIN_PATH"
  fi
fi

if [[ "$SYSTEMD_MODE" -eq 1 && -f "/etc/kuku-relay/kuku-relay.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "/etc/kuku-relay/kuku-relay.env"
  set +a
fi

PORT="${CLI_PORT:-${RELAY_PORT:-$(pick_random_high_port)}}"
validate_port "$PORT" "listen port"

PUBLIC_PORT="${CLI_PUBLIC_PORT:-${RELAY_PUBLIC_PORT:-$PORT}}"
validate_port "$PUBLIC_PORT" "public port"

ACCESS_KEY="${CLI_KEY:-${KUKU_RELAY_KEY:-${SELF_HOSTED_ACCESS_KEY:-$(generate_key)}}}"
if (( ${#ACCESS_KEY} < 8 )); then
  echo "ERROR: Access Key must be at least 8 characters." >&2
  exit 1
fi

PUBLIC_IP="${CLI_PUBLIC_IP:-${RELAY_PUBLIC_IP:-$(detect_default_ip)}}"

write_env_file() {
  local target="$1"
  mkdir -p "$(dirname "$target")"
  cat > "$target" <<EOF
RELAY_HOST=0.0.0.0
RELAY_PORT=${PORT}
RELAY_PUBLIC_PORT=${PUBLIC_PORT}
RELAY_PUBLIC_IP=${PUBLIC_IP}
KUKU_RELAY_KEY=${ACCESS_KEY}
EOF
  chmod 600 "$target" 2>/dev/null || true
}

if [[ -n "$SAVE_ENV_PATH" ]]; then
  write_env_file "$SAVE_ENV_PATH"
fi

if [[ "$SYSTEMD_MODE" -eq 1 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: --systemd requires root privileges (sudo)." >&2
    exit 1
  fi
  if [[ "$BIN_PATH" != "/usr/local/bin/kuku-relay" ]]; then
    install -m 0755 "$BIN_PATH" /usr/local/bin/kuku-relay
    BIN_PATH="/usr/local/bin/kuku-relay"
  fi
  write_env_file "/etc/kuku-relay/kuku-relay.env"
  cat > /etc/systemd/system/kuku-relay.service <<'EOF'
[Unit]
Description=KuKu Relay High-Performance Dual-Channel Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/kuku-relay/kuku-relay.env
ExecStart=/usr/local/bin/kuku-relay
Restart=on-failure
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now kuku-relay.service
  for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
  journalctl -u kuku-relay.service -n 28 --no-pager || true
  exit 0
fi

export RELAY_HOST="${RELAY_HOST:-0.0.0.0}"
export RELAY_PORT="$PORT"
export RELAY_PUBLIC_PORT="$PUBLIC_PORT"
export RELAY_PUBLIC_IP="$PUBLIC_IP"
export KUKU_RELAY_KEY="$ACCESS_KEY"

if [[ "$DAEMON_MODE" -eq 1 ]]; then
  LOG_FILE="${KUKU_RELAY_LOG:-${HOME}/.kuku-relay.log}"
  PID_FILE="${KUKU_RELAY_PID:-${HOME}/.kuku-relay.pid}"
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "Stopping previous instance (PID $(cat "$PID_FILE"))..."
    kill "$(cat "$PID_FILE")" || true
    sleep 1
  fi
  nohup "$BIN_PATH" --port "$PORT" --public-port "$PUBLIC_PORT" --public-ip "$PUBLIC_IP" --key "$ACCESS_KEY" > "$LOG_FILE" 2>&1 &
  NEW_PID=$!
  echo "$NEW_PID" > "$PID_FILE"
  for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
  cat "$LOG_FILE"
  echo "  PID             : ${NEW_PID}"
  echo "  Log File        : ${LOG_FILE}"
  echo "  Stop Command    : kill ${NEW_PID}"
  echo
else
  exec "$BIN_PATH" --port "$PORT" --public-port "$PUBLIC_PORT" --public-ip "$PUBLIC_IP" --key "$ACCESS_KEY"
fi
