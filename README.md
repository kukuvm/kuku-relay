# KuKu Relay (`kuku-relay`)

[![CI & Release](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml/badge.svg)](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/kukuvm/kuku-relay)](https://github.com/kukuvm/kuku-relay/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

Open-source, high-concurrency dual-channel relay and peer discovery server for **KuKu Remote** and **KuKuVM**.

All release binaries and container images in [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) are built directly from this public repository via [GitHub Actions](./.github/workflows/ci-release.yml) with published `.sha256` checksums.

<p align="center">
  <img src="./assets/demo-relay-quickstart.gif" alt="KuKu Relay Quick Start & Health Check Demo" width="820" />
</p>

<p align="center">
  <img src="./assets/relay-topology.svg" alt="KuKu Relay Zero-Knowledge Dual-Channel Architecture" width="860" />
</p>

---

## Key Capabilities

- **Memory-Safe & Auditable (`#![forbid(unsafe_code)]`)**: 100% safe Rust with zero subprocess execution, bounded HTTP/WebSocket payloads, and hardened non-root `systemd` / Docker sandboxing.
- **Mandatory Access Key + End-to-End Encryption**: Every endpoint requires a shared Access Key (`>= 8` characters) verified via constant-time SHA-256 comparison with per-IP brute-force rate limiting (`429`). Payloads are end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) between endpoints so the relay never inspects screen frames or input events.
- **Zero-Login Direct P2P Hole-Punching + Built-in STUN**: Includes a built-in RFC 5389 STUN responder on the same UDP port and real-time rendezvous signaling (`/v1/self-hosted/signal` + `/v1/self-hosted/punch`) so clients connected to a private self-hosted node **without any cloud account login** punch direct LAN / IPv6 / WAN UDP P2P links first ( Make sure both **`<port>/tcp` and `<port>/udp`** are open in your firewall) and fall back seamlessly to relay forwarding on strict Symmetric CGNAT.
- **Dual-Channel Zero-Copy Transport**: Supports simultaneous separated control (`/v1/relay/{id}`) and media (`/v1/relay/{id}__media`) WebSocket lanes with `8 MiB` socket buffers, `TCP_NODELAY`, Linux BBR tuning, and the `KRP-UDP` datagram fast-path.
- **Dual Operating Modes (Private Self-Hosted & Community Contributed Pool)**: Run completely air-gapped with a shared `--key` (unlimited bandwidth/sessions, zero cloud telemetry, **`auto_update_enabled = false` strictly OFF by default**), or pass `--enroll-token` from `control-remote.kukuvm.com` to join the community-contributed relay pool with HMAC-SHA256 per-session tickets, JTI anti-replay, and **zero-server-trust dual-Ed25519 signed auto-update** (enabled by default in Contributed Mode using both the Cloud Authority signature and an air-gapped offline cold release key, with session-aware graceful drain, 2-strike automatic rollback, and full owner sovereignty to lock OFF via `--no-auto-update` / `RELAY_AUTO_UPDATE=false` or toggle in Control Center).
- **NAT & Reverse-Proxy Ready**: Native `--port` and `--public-port` support for NAT VPS environments, plus opt-in `--trust-proxy` for local reverse proxies.

---

## Quick Start (GitHub Releases One-Click Script)

The installer downloads the prebuilt binary from [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) (automatically falling back to `https://downloads.kukuvm.com/kuku-relay` when GitHub is unreachable) and strictly verifies its 64-hex `.sha256` checksum before starting:

```bash
# Mode A (Default): Private Self-Hosted Mode on port 17690
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --systemd

# NAT VPS mapping (internal port 21080 mapped from external port 52180)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 21080 --public-port 52180 --systemd

# Mode B: Join (or switch into) Community Contributed Pool Mode via single-use token (dual-signed auto-update ON by default; add --no-auto-update to lock OFF)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --systemd

# Switch back in-place from Contributed Mode -> Private Self-Hosted Mode (archives contributed state cleanly)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --self-hosted --systemd
```

Or download and verify the GitHub Release binary directly:

```bash
# Linux x86_64 (also available: linux-aarch64, darwin-arm64, darwin-x86_64, windows-x86_64.exe)
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64.sha256
sha256sum -c kuku-relay-linux-x86_64.sha256

install -m 0755 kuku-relay-linux-x86_64 /usr/local/bin/kuku-relay
kuku-relay --port 17690
```

Copy the printed **`Server URL`** (`ws://<host>:<port>`) and **`Access Key`** into **KuKu Remote** or **KuKuVM**.

---

## Quick Start (Docker / GHCR)

```bash
# Mode A: Private Self-Hosted Mode (multi-arch linux/amd64 & linux/arm64)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --pull

# NAT port mapping
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 21080 --public-port 52180 --pull

# Mode B: Join (or switch into) Community Contributed Pool Mode (persists credentials in volume kuku-relay-state)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --pull

# Switch container back to Private Self-Hosted Mode (wipes contributed state in volume)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --self-hosted --pull
```

---

## Upgrading (Self-Hosted Manual & Contributed Dual-Signed Auto-Update)

- **Private Self-Hosted Mode (`auto_update_enabled = false`)**: Never performs background update checks or outbound cloud requests. Upgrades happen strictly when initiated by the server administrator via `upgrade.sh`.
- **Community Contributed Mode (`auto_update_enabled = true` by default)**: Verifies BOTH the Cloud Authority Ed25519 signature and the hardcoded Air-Gapped Offline Cold Release Ed25519 signature (`OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX`), pins DNS per hop against SSRF, drains active sessions gracefully, and automatically rolls back to `.prev` on 2 consecutive startup failures. Pass `--no-auto-update` (or `RELAY_AUTO_UPDATE=false`) to lock auto-update OFF locally at any time.

```bash
# Check installed version vs latest GitHub Release (no changes made)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | bash -s -- --check

# Verify SHA-256 checksum, upgrade from GitHub Releases, and restart systemd service if active
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | sudo bash
```

For Docker deployments:

```bash
RELAY_PORT=17690 KUKU_RELAY_KEY=your-saved-key bash scripts/docker-start.sh --upgrade
```

---

## CLI Options & Environment Variables

| Option / Variable | Description | Default |
|---|---|---|
| `--port`, `-p` / `RELAY_PORT` | TCP & UDP listen port | Random free port (`10000–50000`) |
| `--public-port` / `RELAY_PUBLIC_PORT` | External NAT port shown in `Server URL` | Same as `--port` |
| `--bind <HOST:PORT>` | Explicit bind address | `0.0.0.0:<port>` |
| `--key`, `-k` / `KUKU_RELAY_KEY` | Shared Access Key (`8..=256` chars) in Private Self-Hosted Mode | Auto-generated `kuku_<32hex>` |
| `--self-hosted` / `RELAY_MODE=self-hosted` | Force Private Self-Hosted Mode (ignores any saved contributed state or `OFFICIAL_NODE_*` env) | Enabled when no contributed config is active |
| `--enroll-token` / `KUKU_ENROLL_TOKEN` | Single-use enrollment token to join Community Contributed Pool (alias: `KUKU_ENROLLMENT_TOKEN`) | Unset (Private Self-Hosted Mode) |
| `--cloud-url` / `KUKU_CLOUD_URL` | HTTPS control plane URL used with `--enroll-token` (alias: `KUKU_CLOUD_BASE_URL`) | `https://control-remote.kukuvm.com` |
| `--state-file` / `RELAY_STATE_FILE` | Atomic `0600` credentials persistence file path in Contributed Mode | `./kuku-relay-contributed.json` |
| `--auto-update[=BOOL]` / `RELAY_AUTO_UPDATE` | Enable or disable dual-signed auto-update in Contributed Mode (`false` in Self-Hosted Mode) | `true` (Contributed) / `false` (Self-Hosted) |
| `--no-auto-update` | Permanently lock auto-update OFF locally (`local_auto_update_locked_off = true`) | `false` |
| `--public-ip` / `RELAY_PUBLIC_IP` | Public IP or domain shown in startup summary | Auto-detected outbound IP |
| `--pubkey` / `KUKU_RELAY_PUBKEY` | Optional 64-hex Ed25519 public key fingerprint | Unset |
| `--max-sessions` / `RELAY_MAX_SESSIONS` | Optional concurrent session ceiling (`0` = unlimited) | `0` (Unlimited) |
| `--trust-proxy` / `RELAY_TRUST_PROXY` | Honor `X-Forwarded-For` / `X-Real-IP` from local proxy | `false` |
| `--keygen` | Generate an Ed25519 keypair JSON and exit | — |
| `--version`, `-V` | Print version and exit | — |

---

## Build from Source

```bash
git clone https://github.com/kukuvm/kuku-relay.git
cd kuku-relay
cargo build --release --locked
cargo test --locked
```

## Acknowledgements

Thanks to **[LINUX DO](https://linux.do/)** .

## License

[MIT](./LICENSE)
