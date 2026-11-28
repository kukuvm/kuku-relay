# KuKu Relay (`kuku-relay`)

[![CI & Release](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml/badge.svg)](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/kukuvm/kuku-relay)](https://github.com/kukuvm/kuku-relay/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

Open-source, high-concurrency dual-channel relay and peer discovery server for **KuKu Remote** and **KuKuVM**.

All release binaries and container images in [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) are built directly from this public repository via [GitHub Actions](./.github/workflows/ci-release.yml) with published `.sha256` checksums.

---

## Key Capabilities

- **Memory-Safe & Auditable (`#![forbid(unsafe_code)]`)**: 100% safe Rust with zero subprocess execution, bounded HTTP/WebSocket payloads, and hardened non-root `systemd` / Docker sandboxing.
- **Mandatory Access Key + End-to-End Encryption**: Every endpoint requires a shared Access Key (`>= 8` characters) verified via constant-time SHA-256 comparison with per-IP brute-force rate limiting (`429`). Payloads are end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) between endpoints so the relay never inspects screen frames or input events.
- **Dual-Channel Zero-Copy Transport**: Supports simultaneous separated control (`/v1/relay/{id}`) and media (`/v1/relay/{id}__media`) WebSocket lanes with `8 MiB` socket buffers, `TCP_NODELAY`, Linux BBR tuning, and the `KRP-UDP` datagram fast-path.
- **Unlimited Capacity**: No bandwidth throttling, session count caps, or session duration limits by default.
- **NAT & Reverse-Proxy Ready**: Native `--port` and `--public-port` support for NAT VPS environments, plus opt-in `--trust-proxy` for local reverse proxies.

---

## Quick Start (GitHub Releases One-Click Script)

The installer downloads the prebuilt binary compiled by GitHub Actions from [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) and verifies its `.sha256` checksum before starting:

```bash
# Install from GitHub Releases, verify SHA-256, and start as a systemd service on port 17690
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --systemd

# NAT VPS mapping (internal port 21080 mapped from external port 52180)
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 21080 --public-port 52180 --systemd
```

Or download and verify the GitHub Release binary directly:

```bash
# Linux x86_64 (also available: linux-aarch64, darwin-arm64, windows-x86_64.exe)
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
# Pull GitHub Actions-built multi-arch image (linux/amd64, linux/arm64) and launch
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --pull

# NAT port mapping
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 21080 --public-port 52180 --pull
```

---

## Upgrading (Manual Only)

`kuku-relay` never updates itself automatically in the background. Upgrades happen strictly when initiated by the server administrator, verifying the GitHub Release `.sha256` checksum and preserving existing ports and Access Keys:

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
| `--key`, `-k` / `KUKU_RELAY_KEY` | Mandatory shared Access Key (`8..=256` chars) | Auto-generated `kuku_<32hex>` |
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
