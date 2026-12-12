#!/usr/bin/env bash
set -euo pipefail

# Manual upgrade & layout migration utility for kuku-relay.
# Automatically falls back to official mirror (https://downloads.kukuvm.com/kuku-relay)
# when GitHub API / Releases returns 404 or is unreachable, enforces 64-hex SHA-256
# verification, migrates legacy /usr/local/bin/kuku-relay installs to /opt/kuku-relay/bin/kuku-relay
# (+ /usr/local/bin/kuku-relay symlink & systemd ReadWritePaths), and preserves configurations.

REPO_SLUG="${KUKU_RELAY_REPO:-kukuvm/kuku-relay}"
MIRROR_BASE="${KUKU_RELAY_MIRROR:-https://downloads.kukuvm.com/kuku-relay}"
MIRROR_BASE="${MIRROR_BASE%/}"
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

Manually checks and upgrades kuku-relay from GitHub Releases (falling back to
https://downloads.kukuvm.com/kuku-relay if GitHub is unreachable) while preserving
your existing Self-Hosted (/etc/kuku-relay/*.env) and Contributed (/var/lib/kuku-relay/*)
configuration and credentials.

Options:
  --version, -v <TAG>   Specific release tag (e.g. v0.1.8; default: latest)
  --bin <PATH>          Explicit binary path to upgrade (auto-detected by default)
  --check               Only check installed vs latest version/SHA-256 without modifying files
  --no-restart          Replace binary without restarting running service
  --help, -h            Show help
EOF
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

local_tag_re='^[vV]?[0-9A-Za-z._-]+$'
if [[ "$TARGET_VERSION" != "latest" && ! "$TARGET_VERSION" =~ $local_tag_re ]]; then
  echo "ERROR: Invalid --version '${TARGET_VERSION}'." >&2
  exit 1
fi

detect_platform() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    linux:x86_64|linux:amd64) echo "linux-x86_64" ;;
    linux:aarch64|linux:arm64) echo "linux-aarch64" ;;
    darwin:arm64|darwin:aarch64) echo "darwin-arm64" ;;
    darwin:x86_64|darwin:amd64) echo "darwin-x86_64" ;;
    *) echo "unsupported:${os}-${arch}" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 "$1" | awk '{print $NF}'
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
    "/opt/kuku-relay/bin/kuku-relay" \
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
    BIN_PATH="/opt/kuku-relay/bin/kuku-relay"
  else
    BIN_PATH="${HOME}/.local/bin/kuku-relay"
  fi
fi

TARGET_INSTALL_BIN="$BIN_PATH"
NEEDS_LAYOUT_MIGRATION=0
if [[ -z "$CLI_BIN_PATH" && "$(id -u)" -eq 0 ]]; then
  TARGET_INSTALL_BIN="/opt/kuku-relay/bin/kuku-relay"
  if [[ ! -x "/opt/kuku-relay/bin/kuku-relay" || ! -L "/usr/local/bin/kuku-relay" ]]; then
    NEEDS_LAYOUT_MIGRATION=1
  elif [[ -f /etc/systemd/system/kuku-relay.service ]] && grep -Eq 'ExecStart=/usr/local/bin/kuku-relay|Restart=on-failure' /etc/systemd/system/kuku-relay.service 2>/dev/null; then
    NEEDS_LAYOUT_MIGRATION=1
  fi
fi

sync_root_layout_and_systemd() {
  [[ -z "$CLI_BIN_PATH" && "$(id -u)" -eq 0 ]] || return 0
  local saved_mode="" saved_auto="" env_file="" line key val
  for cand_env in /etc/kuku-relay/kuku-relay.env /etc/kuku-relay/relay.env; do
    if [[ -f "$cand_env" ]]; then
      env_file="$cand_env"
      break
    fi
  done
  if [[ -n "$env_file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      [[ -z "$line" || "$line" =~ ^[[:space:]]*# || "$line" != *=* ]] && continue
      key="${line%%=*}"
      val="${line#*=}"
      key="${key#"${key%%[![:space:]]*}"}"
      key="${key%"${key##*[![:space:]]}"}"
      case "$key" in
        RELAY_MODE) saved_mode="$(printf '%s' "$val" | tr '[:upper:]' '[:lower:]')" ;;
        RELAY_AUTO_UPDATE) saved_auto="$(printf '%s' "$val" | tr '[:upper:]' '[:lower:]')" ;;
      esac
    done < "$env_file"
  fi

  local is_contributed=0 auto_locked_off=0 rw_paths="/var/lib/kuku-relay"
  if [[ "$saved_mode" == "contributed" ]] || { [[ "$saved_mode" != "self-hosted" && "$saved_mode" != "self_hosted" ]] && [[ -f /var/lib/kuku-relay/contributed-state.json ]]; }; then
    is_contributed=1
  fi
  if [[ "$saved_auto" == "false" || "$saved_auto" == "0" || "$saved_auto" == "no" || "$saved_auto" == "off" ]]; then
    auto_locked_off=1
  fi

  install -d -m 0755 -o root -g root /opt/kuku-relay
  install -d -m 0755 /opt/kuku-relay/bin
  mkdir -p /usr/local/bin
  ln -sfn /opt/kuku-relay/bin/kuku-relay /usr/local/bin/kuku-relay

  if [[ "$is_contributed" -eq 1 && "$auto_locked_off" -eq 0 ]] && id -u kuku-relay >/dev/null 2>&1; then
    chown -R kuku-relay:kuku-relay /opt/kuku-relay/bin
    chmod 0750 /opt/kuku-relay/bin
    chmod 0755 /opt/kuku-relay/bin/kuku-relay
    rw_paths="/var/lib/kuku-relay /opt/kuku-relay/bin"
  else
    chown root:root /opt/kuku-relay/bin /opt/kuku-relay/bin/kuku-relay
    if [[ -f /opt/kuku-relay/bin/kuku-relay.prev ]]; then
      chown root:root /opt/kuku-relay/bin/kuku-relay.prev
    fi
    chmod 0755 /opt/kuku-relay/bin /opt/kuku-relay/bin/kuku-relay
    rw_paths="/var/lib/kuku-relay"
  fi

  if [[ -f /etc/systemd/system/kuku-relay.service ]]; then
    local tmp_svc
    tmp_svc="$(mktemp /etc/systemd/system/.kuku-relay.service.XXXXXX)"
    sed \
      -e 's|^ExecStart=.*|ExecStart=/opt/kuku-relay/bin/kuku-relay|' \
      -e 's|^Restart=on-failure$|Restart=always|' \
      -e "s|^ReadWritePaths=.*|ReadWritePaths=${rw_paths}|" \
      /etc/systemd/system/kuku-relay.service > "$tmp_svc"
    chmod 0644 "$tmp_svc"
    mv -f "$tmp_svc" /etc/systemd/system/kuku-relay.service
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload 2>/dev/null || true
    fi
  fi
}

CURRENT_VER="not-installed"
CURRENT_SHA=""
if [[ -x "$BIN_PATH" ]]; then
  if RAW_CUR_VER="$("$BIN_PATH" --version 2>/dev/null)"; then
    CURRENT_VER="$(printf '%s' "$RAW_CUR_VER" | awk '{print $2}')"
    CURRENT_SHA="$(sha256_file "$BIN_PATH" | tr '[:upper:]' '[:lower:]')"
  else
    CURRENT_VER="broken-binary"
    CURRENT_SHA=""
  fi
fi

TMP_SHA="$(mktemp)"
TMP_BIN=""
cleanup_tmp() {
  rm -f "$TMP_SHA"
  [[ -n "$TMP_BIN" ]] && rm -f "$TMP_BIN"
}
trap cleanup_tmp EXIT

SHA_RE='^[0-9a-f]{64}$'
RELEASE_TAG=""
CLEAN_REMOTE_VER=""
ASSET_URL=""
EXP_SHA=""
SOURCE_LABEL=""

resolve_from_github() {
  local gh_tag="" gh_url=""
  if [[ "$TARGET_VERSION" == "latest" ]]; then
    local api_json
    api_json="$(curl -fsSL --connect-timeout 8 --max-time 20 "https://api.github.com/repos/${REPO_SLUG}/releases/latest" 2>/dev/null || true)"
    gh_tag="$(printf '%s' "$api_json" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    [[ -n "$gh_tag" ]] || return 1
  else
    gh_tag="$TARGET_VERSION"
    [[ "$gh_tag" != v* ]] && gh_tag="v${gh_tag}"
  fi
  gh_url="https://github.com/${REPO_SLUG}/releases/download/${gh_tag}/kuku-relay-${PLAT}"
  if curl -fsSL --connect-timeout 8 --max-time 20 "${gh_url}.sha256" -o "$TMP_SHA" 2>/dev/null; then
    local cand_sha
    cand_sha="$(awk '{print $1}' "$TMP_SHA" | tr '[:upper:]' '[:lower:]' | head -n 1)"
    if [[ "$cand_sha" =~ $SHA_RE ]]; then
      RELEASE_TAG="$gh_tag"
      CLEAN_REMOTE_VER="${gh_tag#v}"
      ASSET_URL="$gh_url"
      EXP_SHA="$cand_sha"
      SOURCE_LABEL="GitHub Releases (${gh_tag})"
      return 0
    fi
  fi
  return 1
}

resolve_from_mirror() {
  local mirror_json="" m_ver="" cand_url="" cand_sha=""
  if [[ "$TARGET_VERSION" == "latest" ]]; then
    mirror_json="$(curl -fsSL --connect-timeout 8 --max-time 15 "${MIRROR_BASE}/version.json" 2>/dev/null || true)"
    if [[ -n "$mirror_json" ]]; then
      m_ver="$(printf '%s' "$mirror_json" | sed -n 's/.*"version":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
      if [[ -z "$m_ver" ]]; then
        m_ver="$(printf '%s' "$mirror_json" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
      fi
    fi
    cand_url="${MIRROR_BASE}/kuku-relay-${PLAT}"
  else
    local tag="$TARGET_VERSION"
    [[ "$tag" != v* ]] && tag="v${tag}"
    m_ver="${tag#v}"
    if curl -fsSL --connect-timeout 8 --max-time 15 "${MIRROR_BASE}/${tag}/kuku-relay-${PLAT}.sha256" -o "$TMP_SHA" 2>/dev/null; then
      cand_url="${MIRROR_BASE}/${tag}/kuku-relay-${PLAT}"
    else
      cand_url="${MIRROR_BASE}/kuku-relay-${PLAT}"
    fi
  fi

  if curl -fsSL --connect-timeout 8 --max-time 20 "${cand_url}.sha256" -o "$TMP_SHA" 2>/dev/null; then
    cand_sha="$(awk '{print $1}' "$TMP_SHA" | tr '[:upper:]' '[:lower:]' | head -n 1)"
    if [[ "$cand_sha" =~ $SHA_RE ]]; then
      CLEAN_REMOTE_VER="${m_ver#v}"
      [[ -n "$CLEAN_REMOTE_VER" ]] && RELEASE_TAG="v${CLEAN_REMOTE_VER}" || RELEASE_TAG="mirror-latest"
      ASSET_URL="$cand_url"
      EXP_SHA="$cand_sha"
      SOURCE_LABEL="Official Mirror (${MIRROR_BASE})"
      return 0
    fi
  fi
  return 1
}

version_gt() {
  # Returns 0 (true) if dotted numeric version $1 is strictly newer than $2
  local a="${1#v}" b="${2#v}"
  [[ -n "$a" && -n "$b" && "$a" != "$b" ]] || return 1
  local IFS=.
  local -a va=($a) vb=($b)
  local i len="${#va[@]}"
  (( ${#vb[@]} > len )) && len="${#vb[@]}"
  for ((i = 0; i < len; i++)); do
    local na="${va[i]:-0}" nb="${vb[i]:-0}"
    na="${na%%[^0-9]*}"
    nb="${nb%%[^0-9]*}"
    na="${na:-0}"
    nb="${nb:-0}"
    if (( 10#$na > 10#$nb )); then return 0; fi
    if (( 10#$na < 10#$nb )); then return 1; fi
  done
  return 1
}

GH_OK=0
GH_TAG=""
GH_VER=""
GH_URL=""
GH_SHA=""
GH_LABEL=""
if resolve_from_github; then
  GH_OK=1
  GH_TAG="$RELEASE_TAG"
  GH_VER="$CLEAN_REMOTE_VER"
  GH_URL="$ASSET_URL"
  GH_SHA="$EXP_SHA"
  GH_LABEL="$SOURCE_LABEL"
fi

if [[ "$TARGET_VERSION" == "latest" ]]; then
  # Compare GitHub Releases and official mirror so nodes always pick the fresher verified build
  # (e.g. while GitHub Actions CI is still compiling or if GitHub API is stale/blocked).
  MIR_OK=0
  if resolve_from_mirror; then
    MIR_OK=1
  fi
  if [[ "$GH_OK" -eq 1 && "$MIR_OK" -eq 1 ]]; then
    if ! version_gt "$CLEAN_REMOTE_VER" "$GH_VER"; then
      RELEASE_TAG="$GH_TAG"
      CLEAN_REMOTE_VER="$GH_VER"
      ASSET_URL="$GH_URL"
      EXP_SHA="$GH_SHA"
      SOURCE_LABEL="$GH_LABEL"
    fi
  elif [[ "$GH_OK" -eq 1 ]]; then
    RELEASE_TAG="$GH_TAG"
    CLEAN_REMOTE_VER="$GH_VER"
    ASSET_URL="$GH_URL"
    EXP_SHA="$GH_SHA"
    SOURCE_LABEL="$GH_LABEL"
  elif [[ "$MIR_OK" -eq 0 ]]; then
    echo "ERROR: Failed to resolve verified release metadata (.sha256) from both GitHub Releases and ${MIRROR_BASE}." >&2
    exit 1
  fi
elif [[ "$GH_OK" -eq 0 ]]; then
  echo "GitHub Releases unavailable; checking official mirror (${MIRROR_BASE})..." >&2
  if ! resolve_from_mirror; then
    echo "ERROR: Failed to resolve verified release metadata (.sha256) from both GitHub Releases and ${MIRROR_BASE}." >&2
    exit 1
  fi
fi

echo "Source            : ${SOURCE_LABEL}"
echo "Installed version : ${CURRENT_VER} (${BIN_PATH})"
if [[ -n "$CLEAN_REMOTE_VER" ]]; then
  echo "Available version : ${CLEAN_REMOTE_VER} (SHA-256: ${EXP_SHA})"
else
  echo "Available SHA-256 : ${EXP_SHA}"
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  if [[ -n "$CURRENT_SHA" && "$CURRENT_SHA" == "$EXP_SHA" ]]; then
    echo "Status            : Up to date (binary SHA-256 matches)."
  else
    echo "Status            : Update available."
  fi
  exit 0
fi

if [[ -n "$CURRENT_SHA" && "$CURRENT_SHA" == "$EXP_SHA" ]]; then
  if [[ "$NEEDS_LAYOUT_MIGRATION" -eq 1 ]]; then
    echo "Migrating existing kuku-relay (${CURRENT_VER}) to /opt/kuku-relay/bin/kuku-relay + /usr/local/bin/kuku-relay symlink..."
    install -d -m 0755 /opt/kuku-relay /opt/kuku-relay/bin
    REAL_EXISTING="$(readlink -f "$BIN_PATH" 2>/dev/null || printf '%s' "$BIN_PATH")"
    if [[ "$REAL_EXISTING" != "/opt/kuku-relay/bin/kuku-relay" ]]; then
      cp -f "$REAL_EXISTING" /opt/kuku-relay/bin/.kuku-relay.mig.tmp
      chmod 0755 /opt/kuku-relay/bin/.kuku-relay.mig.tmp
      mv -f /opt/kuku-relay/bin/.kuku-relay.mig.tmp /opt/kuku-relay/bin/kuku-relay
    fi
    sync_root_layout_and_systemd
    if [[ "$NO_RESTART" -eq 0 ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet kuku-relay.service 2>/dev/null; then
      systemctl restart kuku-relay.service
    fi
    echo "Migration complete (/opt/kuku-relay/bin/kuku-relay)."
    exit 0
  fi
  echo "kuku-relay binary SHA-256 (${CURRENT_SHA}) is already up to date. Nothing to do."
  exit 0
fi
if [[ "$TARGET_VERSION" == "latest" && -n "$CLEAN_REMOTE_VER" && "$CURRENT_VER" =~ ^[0-9]+(\.[0-9]+)+$ ]] && version_gt "$CURRENT_VER" "$CLEAN_REMOTE_VER"; then
  echo "Installed kuku-relay (${CURRENT_VER}) is already newer than remote '${CLEAN_REMOTE_VER}'. Skipping downgrade (pass --version ${CLEAN_REMOTE_VER} to force)."
  exit 0
fi
if [[ -n "$CLEAN_REMOTE_VER" && "$CURRENT_VER" == "$CLEAN_REMOTE_VER" && -z "$CURRENT_SHA" ]]; then
  echo "kuku-relay is already at version ${CLEAN_REMOTE_VER}. Nothing to do."
  exit 0
fi

BIN_DIR="$(dirname "$TARGET_INSTALL_BIN")"
mkdir -p "$BIN_DIR"
if [[ ! -w "$BIN_DIR" ]]; then
  echo "ERROR: No write permission to ${BIN_DIR}. Please re-run with sudo." >&2
  exit 1
fi

TMP_BIN="$(mktemp "${BIN_DIR}/.kuku-relay-upgrade.XXXXXX")"
echo "Downloading ${ASSET_URL} ..."
curl -fsSL --connect-timeout 8 --max-time 180 "$ASSET_URL" -o "$TMP_BIN"

ACT_SHA="$(sha256_file "$TMP_BIN" | tr '[:upper:]' '[:lower:]')"
if [[ ! "$EXP_SHA" =~ $SHA_RE || "$EXP_SHA" != "$ACT_SHA" ]]; then
  echo "ERROR: SHA-256 verification failed! Expected ${EXP_SHA:-invalid}, got ${ACT_SHA}. Failing closed." >&2
  exit 1
fi

chmod 0755 "$TMP_BIN"
NEW_VER_CHECK="$("$TMP_BIN" --version | awk '{print $2}')"
if [[ -x "$TARGET_INSTALL_BIN" ]]; then
  cp -f "$TARGET_INSTALL_BIN" "${TARGET_INSTALL_BIN}.prev"
elif [[ -x "$BIN_PATH" && ! -L "$BIN_PATH" ]]; then
  cp -f "$BIN_PATH" "${TARGET_INSTALL_BIN}.prev"
fi
mv -f "$TMP_BIN" "$TARGET_INSTALL_BIN"
TMP_BIN=""
sync_root_layout_and_systemd
echo "Verified SHA-256 (${ACT_SHA}) and installed kuku-relay ${NEW_VER_CHECK} -> ${TARGET_INSTALL_BIN}"

if [[ "$NO_RESTART" -eq 1 ]]; then
  echo "Skipping restart (--no-restart). Existing configuration and state preserved."
  exit 0
fi

if command -v systemctl >/dev/null 2>&1 && { systemctl is-active --quiet kuku-relay.service 2>/dev/null || systemctl is-failed --quiet kuku-relay.service 2>/dev/null || [[ -f /etc/systemd/system/kuku-relay.service ]]; }; then
  echo "Restarting kuku-relay.service (preserving /etc/kuku-relay/kuku-relay.env, /etc/kuku-relay/relay.env, and /var/lib/kuku-relay/*)..."
  systemctl restart kuku-relay.service
  systemctl status kuku-relay.service --no-pager -n 10 || true
else
  echo "Upgrade complete. Existing /etc/kuku-relay/*.env and /var/lib/kuku-relay/* files were untouched; restart your running process when convenient."
fi
