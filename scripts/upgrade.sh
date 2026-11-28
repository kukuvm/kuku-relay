#!/usr/bin/env bash
set -euo pipefail

# Manual upgrade utility for kuku-relay.
# Upgrades are strictly user-initiated; kuku-relay never updates itself in the background.

REPO_SLUG="${KUKU_RELAY_REPO:-kukuvm/kuku-relay}"
TARGET_VERSION="latest"
CHECK_ONLY=0
NO_RESTART=0
CLI_BIN_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version|-v) TARGET_VERSION="${2:-latest}"; shift 2 ;;
    --bin) CLI_BIN_PATH="${2:-}"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    --no-restart) NO_RESTART=1; shift ;;
    --help|-h)
      cat <<'EOF'
Usage: upgrade.sh [OPTIONS]

Manually checks and upgrades kuku-relay from GitHub Releases while preserving
your existing port and Access Key configuration.

Options:
  --version, -v <TAG>   Specific release tag (e.g. v0.1.8; default: latest)
  --bin <PATH>          Explicit binary path to upgrade (auto-detected by default)
  --check               Only check installed vs latest version without modifying files
  --no-restart          Replace binary without restarting running service
  --help, -h            Show help
EOF
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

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

PLAT="$(detect_platform)"
if [[ "$PLAT" == unsupported:* ]]; then
  echo "ERROR: Unsupported platform (${PLAT}). Please upgrade by running 'cargo build --release'." >&2
  exit 1
fi

BIN_PATH="$CLI_BIN_PATH"
if [[ -z "$BIN_PATH" ]]; then
  for candidate in \
    "/usr/local/bin/kuku-relay" \
    "$(command -v kuku-relay 2>/dev/null || true)" \
    "${HOME}/.local/bin/kuku-relay"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      BIN_PATH="$candidate"
      break
    fi
  done
fi
if [[ -z "$BIN_PATH" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    BIN_PATH="/usr/local/bin/kuku-relay"
  else
    BIN_PATH="${HOME}/.local/bin/kuku-relay"
  fi
fi

CURRENT_VER="not-installed"
if [[ -x "$BIN_PATH" ]]; then
  CURRENT_VER="$("$BIN_PATH" --version 2>/dev/null | awk '{print $2}' || echo "unknown")"
fi

if [[ "$TARGET_VERSION" == "latest" ]]; then
  API_JSON="$(curl -fsSL "https://api.github.com/repos/${REPO_SLUG}/releases/latest")"
  RELEASE_TAG="$(printf '%s' "$API_JSON" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [[ -z "$RELEASE_TAG" ]]; then
    echo "ERROR: Failed to resolve latest release tag from GitHub." >&2
    exit 1
  fi
  DOWNLOAD_BASE="https://github.com/${REPO_SLUG}/releases/download/${RELEASE_TAG}"
else
  RELEASE_TAG="${TARGET_VERSION}"
  [[ "$RELEASE_TAG" != v* ]] && RELEASE_TAG="v${RELEASE_TAG}"
  DOWNLOAD_BASE="https://github.com/${REPO_SLUG}/releases/download/${RELEASE_TAG}"
fi

CLEAN_REMOTE_VER="${RELEASE_TAG#v}"
echo "Installed version : ${CURRENT_VER} (${BIN_PATH})"
echo "Available version : ${CLEAN_REMOTE_VER} (${RELEASE_TAG})"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  exit 0
fi

if [[ "$CURRENT_VER" == "$CLEAN_REMOTE_VER" ]]; then
  echo "kuku-relay is already at version ${CLEAN_REMOTE_VER}. Nothing to do."
  exit 0
fi

BIN_DIR="$(dirname "$BIN_PATH")"
mkdir -p "$BIN_DIR"
if [[ ! -w "$BIN_DIR" ]]; then
  echo "ERROR: No write permission to ${BIN_DIR}. Please re-run with sudo." >&2
  exit 1
fi

TMP_BIN="$(mktemp "${BIN_DIR}/.kuku-relay-upgrade.XXXXXX")"
TMP_SHA="$(mktemp)"
trap 'rm -f "$TMP_BIN" "$TMP_SHA"' EXIT

ASSET_URL="${DOWNLOAD_BASE}/kuku-relay-${PLAT}"
echo "Downloading ${ASSET_URL} ..."
curl -fL "$ASSET_URL" -o "$TMP_BIN"
curl -fsSL "${ASSET_URL}.sha256" -o "$TMP_SHA"

EXP_SHA="$(awk '{print $1}' "$TMP_SHA")"
ACT_SHA="$(sha256_file "$TMP_BIN")"
if [[ -z "$EXP_SHA" || "$EXP_SHA" != "$ACT_SHA" ]]; then
  echo "ERROR: SHA-256 verification failed! Expected ${EXP_SHA:-empty}, got ${ACT_SHA}." >&2
  exit 1
fi

chmod 0755 "$TMP_BIN"
NEW_VER_CHECK="$("$TMP_BIN" --version | awk '{print $2}')"
if [[ -x "$BIN_PATH" ]]; then
  cp -f "$BIN_PATH" "${BIN_PATH}.bak"
fi
mv -f "$TMP_BIN" "$BIN_PATH"
echo "Verified SHA-256 (${ACT_SHA}) and installed kuku-relay ${NEW_VER_CHECK} -> ${BIN_PATH}"

if [[ "$NO_RESTART" -eq 1 ]]; then
  echo "Skipping restart (--no-restart). Existing configuration preserved."
  exit 0
fi

if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet kuku-relay.service 2>/dev/null; then
  echo "Restarting systemd service kuku-relay.service (preserving /etc/kuku-relay/kuku-relay.env)..."
  systemctl restart kuku-relay.service
  systemctl status kuku-relay.service --no-pager -n 10 || true
else
  echo "Upgrade complete. Restart your running kuku-relay process when convenient."
fi
