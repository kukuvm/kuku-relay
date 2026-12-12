#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="${KUKU_RELAY_IMAGE:-kuku-relay:latest}"
GHCR_IMAGE="ghcr.io/kukuvm/kuku-relay:latest"
CONTAINER_NAME="${KUKU_RELAY_CONTAINER:-kuku-relay}"
STATE_VOLUME="${KUKU_RELAY_VOLUME:-kuku-relay-state}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || pwd)"

USE_PULL=0
LOCAL_ONLY=0
CLI_SELF_HOSTED=0
CLI_NO_AUTO_UPDATE=0
CLI_PORT=""
CLI_PUBLIC_PORT=""
CLI_PUBLIC_IP=""
CLI_KEY=""
CLI_ENROLL_TOKEN=""
CLI_CLOUD_URL=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port|-p) CLI_PORT="${2:-}"; shift 2 ;;
    --public-port) CLI_PUBLIC_PORT="${2:-}"; shift 2 ;;
    --public-ip) CLI_PUBLIC_IP="${2:-}"; shift 2 ;;
    --key|--access-key|-k) CLI_KEY="${2:-}"; shift 2 ;;
    --enroll-token) CLI_ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --cloud-url) CLI_CLOUD_URL="${2:-}"; shift 2 ;;
    --self-hosted) CLI_SELF_HOSTED=1; shift ;;
    --no-auto-update) CLI_NO_AUTO_UPDATE=1; shift ;;
    --pull|--upgrade) USE_PULL=1; shift ;;
    --local) LOCAL_ONLY=1; shift ;;
    --help|-h)
      cat <<'EOF'
Usage: docker-start.sh [OPTIONS]

Options:
  --port, -p <PORT>          Host/container TCP+UDP listen port
  --public-port <EXT_PORT>   External NAT mapped port shown in Server URL (defaults to --port)
  --public-ip <HOST>         Explicit public IP or domain name shown in Server URL
  --self-hosted              Run/switch strictly into Private Self-Hosted Mode (clears contributed state)
  --key, -k <ACCESS_KEY>     Shared Access Key >= 8 chars for Self-Hosted Mode (default: auto-generated)
  --enroll-token <TOKEN>     Single-use enrollment token for Community Contributed Mode (-v kuku-relay-state:/data)
  --cloud-url <URL>          Control plane URL for --enroll-token (default: https://control-remote.kukuvm.com)
  --no-auto-update           Lock auto-update OFF inside container (-e RELAY_AUTO_UPDATE=false)
  --pull, --upgrade          Manually pull latest image from ghcr.io/kukuvm/kuku-relay:latest
  --local                    Prefer local LAN IP instead of querying public IP
  --help, -h                 Show help
EOF
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ "$CLI_SELF_HOSTED" -eq 1 && -n "$CLI_ENROLL_TOKEN" ]]; then
  echo "ERROR: --self-hosted and --enroll-token cannot be used together." >&2
  exit 1
fi

reject_newlines() {
  local val="$1" label="$2"
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* ]]; then
    echo "ERROR: Invalid ${label} (control/newline characters are forbidden)." >&2
    exit 1
  fi
}

validate_port() {
  local val="$1" label="$2"
  local re='^[0-9]+$'
  reject_newlines "$val" "$label"
  if [[ ! "$val" =~ $re ]] || (( 10#$val < 1 || 10#$val > 65535 )); then
    echo "ERROR: Invalid ${label} '${val}' (expected 1..65535)." >&2
    exit 1
  fi
}

validate_enroll_token() {
  local val="$1"
  local re='^[A-Za-z0-9._:-]+$'
  reject_newlines "$val" "enroll token"
  if (( ${#val} < 8 || ${#val} > 256 )) || [[ ! "$val" =~ $re ]]; then
    echo "ERROR: Invalid enroll token (expected 8..256 ASCII chars matching [A-Za-z0-9._:-])." >&2
    exit 1
  fi
}

validate_cloud_url() {
  local val="$1"
  local re_std='^https?://[A-Za-z0-9.:/_-]+$'
  local re_v6_loop='^http://\[::1\](:[0-9]{1,5})?(/[A-Za-z0-9.:/_-]*)?$'
  local re_http_loop='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/|$)'
  reject_newlines "$val" "cloud URL"
  if [[ ! "$val" =~ $re_std && ! "$val" =~ $re_v6_loop ]]; then
    echo "ERROR: Invalid cloud URL '${val}'." >&2
    exit 1
  fi
  if [[ "$val" == http://* && ! "$val" =~ $re_http_loop ]]; then
    echo "ERROR: Insecure cloud URL '${val}': https:// is required unless host is loopback." >&2
    exit 1
  fi
}

validate_public_ip() {
  local val="$1"
  local re='^[][A-Za-z0-9.:-]*$'
  reject_newlines "$val" "public IP/host"
  if (( ${#val} > 255 )) || [[ ! "$val" =~ $re ]]; then
    echo "ERROR: Invalid public IP/host '${val}'." >&2
    exit 1
  fi
}

validate_access_key() {
  local val="$1"
  local re='^[A-Za-z0-9._:@+=/-]+$'
  reject_newlines "$val" "Access Key"
  if (( ${#val} < 8 || ${#val} > 256 )) || [[ ! "$val" =~ $re ]]; then
    echo "ERROR: Invalid Access Key (expected 8..256 chars matching [A-Za-z0-9._:@+=/-])." >&2
    exit 1
  fi
}

detect_default_ip() {
  if [[ "$LOCAL_ONLY" -eq 0 ]]; then
    local pub=""
    local v4_re='^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
    pub="$(curl -fsS --max-time 2 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 2 https://ifconfig.me 2>/dev/null || true)"
    if [[ "$pub" =~ $v4_re ]]; then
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

ENV_RELAY_MODE="$(printf '%s' "${RELAY_MODE:-}" | tr '[:upper:]' '[:lower:]')"
FORCE_SELF_HOSTED="$CLI_SELF_HOSTED"
if [[ -z "$CLI_ENROLL_TOKEN" && ( "$ENV_RELAY_MODE" == "self-hosted" || "$ENV_RELAY_MODE" == "self_hosted" ) ]]; then
  FORCE_SELF_HOSTED=1
fi

REQ_ENROLL_TOKEN=""
if [[ "$FORCE_SELF_HOSTED" -eq 0 ]]; then
  REQ_ENROLL_TOKEN="${CLI_ENROLL_TOKEN:-${KUKU_ENROLL_TOKEN:-${KUKU_ENROLLMENT_TOKEN:-}}}"
fi

# Detect whether an existing container was running in Contributed Mode when doing --upgrade without explicit flags
EXISTING_CONTRIB=0
if [[ "$FORCE_SELF_HOSTED" -eq 0 && -z "$REQ_ENROLL_TOKEN" && -z "$CLI_KEY" && -z "${KUKU_RELAY_KEY:-}" && -z "${SELF_HOSTED_ACCESS_KEY:-}" ]]; then
  if docker volume inspect "$STATE_VOLUME" >/dev/null 2>&1; then
    if docker run --rm -v "${STATE_VOLUME}:/data:ro" --entrypoint test "$IMAGE_NAME" -f /data/contributed-state.json >/dev/null 2>&1; then
      EXISTING_CONTRIB=1
    fi
  fi
fi

TARGET_MODE="self-hosted"
if [[ "$FORCE_SELF_HOSTED" -eq 1 ]]; then
  TARGET_MODE="self-hosted"
elif [[ -n "$REQ_ENROLL_TOKEN" || "$EXISTING_CONTRIB" -eq 1 ]]; then
  TARGET_MODE="contributed"
fi

PORT="${CLI_PORT:-${RELAY_PORT:-$(pick_random_high_port)}}"
validate_port "$PORT" "listen port"

PUBLIC_PORT="${CLI_PUBLIC_PORT:-${RELAY_PUBLIC_PORT:-$PORT}}"
validate_port "$PUBLIC_PORT" "public port"

PUBLIC_IP="${CLI_PUBLIC_IP:-${RELAY_PUBLIC_IP:-$(detect_default_ip)}}"
validate_public_ip "$PUBLIC_IP"

CLOUD_URL="${CLI_CLOUD_URL:-${KUKU_CLOUD_URL:-${KUKU_CLOUD_BASE_URL:-https://control-remote.kukuvm.com}}}"
CLOUD_URL="${CLOUD_URL%/}"

if docker ps -a --format '{{.Names}}' | grep -Fxq "$CONTAINER_NAME"; then
  echo "Replacing existing container ${CONTAINER_NAME}..."
  docker rm -f "$CONTAINER_NAME" >/dev/null
fi

DOCKER_ARGS=(
  -d
  --name "$CONTAINER_NAME"
  --restart unless-stopped
  --security-opt no-new-privileges:true
  --cap-drop ALL
  -p "${PORT}:${PORT}/tcp"
  -p "${PORT}:${PORT}/udp"
  -e RELAY_HOST=0.0.0.0
  -e RELAY_PORT="$PORT"
  -e RELAY_PUBLIC_PORT="$PUBLIC_PORT"
  -e RELAY_PUBLIC_IP="$PUBLIC_IP"
)

if [[ "$TARGET_MODE" == "contributed" ]]; then
  validate_cloud_url "$CLOUD_URL"
  if [[ -n "$REQ_ENROLL_TOKEN" ]]; then
    validate_enroll_token "$REQ_ENROLL_TOKEN"
    # Clear stale credentials in volume when explicitly enrolling with a new single-use token
    if docker volume inspect "$STATE_VOLUME" >/dev/null 2>&1; then
      docker run --rm -v "${STATE_VOLUME}:/data" --entrypoint rm "$IMAGE_NAME" -f /data/contributed-state.json >/dev/null 2>&1 || true
    fi
    DOCKER_ARGS+=(-e KUKU_ENROLL_TOKEN="$REQ_ENROLL_TOKEN")
  fi
  DOCKER_ARGS+=(
    -v "${STATE_VOLUME}:/data"
    -e RELAY_MODE=contributed
    -e KUKU_CLOUD_URL="$CLOUD_URL"
    -e RELAY_STATE_FILE=/data/contributed-state.json
  )
  if [[ "$CLI_NO_AUTO_UPDATE" -eq 1 || "${RELAY_AUTO_UPDATE:-}" == "false" || "${RELAY_AUTO_UPDATE:-}" == "0" ]]; then
    DOCKER_ARGS+=(-e RELAY_AUTO_UPDATE=false)
  fi
else
  ACCESS_KEY="${CLI_KEY:-${KUKU_RELAY_KEY:-${SELF_HOSTED_ACCESS_KEY:-$(generate_key)}}}"
  validate_access_key "$ACCESS_KEY"
  if docker volume inspect "$STATE_VOLUME" >/dev/null 2>&1; then
    docker run --rm -v "${STATE_VOLUME}:/data" --entrypoint rm "$IMAGE_NAME" -f /data/contributed-state.json >/dev/null 2>&1 || true
  fi
  DOCKER_ARGS+=(
    -e RELAY_MODE=self-hosted
    -e KUKU_RELAY_KEY="$ACCESS_KEY"
  )
fi

docker run "${DOCKER_ARGS[@]}" "$IMAGE_NAME" >/dev/null

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

docker logs "$CONTAINER_NAME"
echo "  Container       : ${CONTAINER_NAME}"
echo "  Mode            : ${TARGET_MODE}"
echo "  Manage          : docker logs -f ${CONTAINER_NAME} | docker rm -f ${CONTAINER_NAME}"
echo
