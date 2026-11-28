#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="${KUKU_RELAY_IMAGE:-kuku-relay:latest}"
GHCR_IMAGE="ghcr.io/kukuvm/kuku-relay:latest"
CONTAINER_NAME="${KUKU_RELAY_CONTAINER:-kuku-relay}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || pwd)"

USE_PULL=0
LOCAL_ONLY=0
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
    --pull|--upgrade) USE_PULL=1; shift ;;
    --local) LOCAL_ONLY=1; shift ;;
    --help|-h)
      cat <<'EOF'
Usage: docker-start.sh [OPTIONS]

Options:
  --port, -p <PORT>          Host/container TCP+UDP listen port
  --public-port <EXT_PORT>   External NAT mapped port shown in Server URL (defaults to --port)
  --public-ip <HOST>         Explicit public IP or domain name shown in Server URL
  --key, -k <ACCESS_KEY>     Shared Access Key >= 8 chars (default: auto-generated)
  --pull, --upgrade          Manually pull latest image from ghcr.io/kukuvm/kuku-relay:latest
  --local                    Prefer local LAN IP instead of querying public IP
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
  echo "127.0.0.1"
}

pick_random_high_port() {
  echo $((10000 + RANDOM % 40001))
}

generate_key() {
  if command -v openssl >/dev/null 2>&1; then
    echo "kuku_$(openssl rand -hex 16)"
  else
    echo "kuku_$(dd if=/dev/urandom bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
  fi
}

if [[ "$USE_PULL" -eq 1 ]] || [[ ! -f "${REPO_ROOT}/Dockerfile" ]]; then
  IMAGE_NAME="$GHCR_IMAGE"
  echo "Pulling ${IMAGE_NAME}..."
  docker pull "$IMAGE_NAME"
else
  echo "Building Docker image ${IMAGE_NAME}..."
  docker build -t "$IMAGE_NAME" "$REPO_ROOT"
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

if docker ps -a --format '{{.Names}}' | grep -Fxq "$CONTAINER_NAME"; then
  echo "Replacing existing container ${CONTAINER_NAME}..."
  docker rm -f "$CONTAINER_NAME" >/dev/null
fi

docker run -d \
  --name "$CONTAINER_NAME" \
  --restart unless-stopped \
  --security-opt no-new-privileges:true \
  --cap-drop ALL \
  -p "${PORT}:${PORT}/tcp" \
  -p "${PORT}:${PORT}/udp" \
  -e RELAY_HOST=0.0.0.0 \
  -e RELAY_PORT="$PORT" \
  -e RELAY_PUBLIC_PORT="$PUBLIC_PORT" \
  -e RELAY_PUBLIC_IP="$PUBLIC_IP" \
  -e KUKU_RELAY_KEY="$ACCESS_KEY" \
  "$IMAGE_NAME" >/dev/null

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

docker logs "$CONTAINER_NAME"
echo "  Container       : ${CONTAINER_NAME}"
echo "  Manage          : docker logs -f ${CONTAINER_NAME} | docker rm -f ${CONTAINER_NAME}"
echo
