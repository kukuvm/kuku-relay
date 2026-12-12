# KuKu Relay 自部署节点 (`kuku-relay`)

[![CI & Release](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml/badge.svg)](https://github.com/kukuvm/kuku-relay/actions/workflows/ci-release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/kukuvm/kuku-relay)](https://github.com/kukuvm/kuku-relay/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

[English](./README.md) | **简体中文**

面向 **KuKu 远程（KuKu Remote）** 与 **KuKu 模拟器（KuKuVM）** 的开源高并发双通道自建中继与节点发现服务端。

所有预编译安装包与容器镜像均由本公开仓库通过 [GitHub Actions](./.github/workflows/ci-release.yml) 从源码透明构建并发布至 [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest)，随包附带 `.sha256` 校验文件，全流程公开可审计。

<p align="center">
  <img src="./assets/demo-relay-quickstart.gif" alt="KuKu Relay 启动与健康检查实机动态演示" width="820" />
</p>

<p align="center">
  <img src="./assets/relay-topology.svg" alt="KuKu Relay 零知识双通道架构图" width="860" />
</p>

---

## 核心特性

- **内存安全与透明可审计（`#![forbid(unsafe_code)]`）**：100% 安全 Rust 编写，零外部命令执行，内置请求体与帧大小边界保护，支持非 root `systemd` 与无特权 Docker 容器运行。
- **强制密钥鉴权 + 端到端加密（E2EE）**：所有接口强制要求共享访问密钥（`>= 8` 位，基于定长恒定时间 SHA-256 比对并内置单 IP 防爆破限流）；业务流量由两端客户端通过 `X25519 + ChaCha20-Poly1305` 端到端加密传输，中继节点不解密画面与输入数据。
- **免登录原生 P2P 直连打洞 + 同端口内置 STUN**：在既有 UDP 端口内置标准 RFC 5389 STUN 地址反射服务，并提供免账号实时打洞协调信令（`/v1/self-hosted/signal` 与 `/v1/self-hosted/punch`），使不登录任何云端账号的自建节点连接也能与官方节点一样优先打通局域网 / IPv6 / 跨网 UDP P2P 直连（防火墙/安全组请同时放行 **`<端口>/tcp` 与 `<端口>/udp`**），仅在严格对称型 CGNAT 无法直连时无感回退至自建中继保底转发。
- **控制与媒体物理双通道转发**：原生支持控制信令通道（`/v1/relay/{id}`）与视频流独立通道（`/v1/relay/{id}__media`）并发配对，配备 `8 MiB` 套接字缓冲、`TCP_NODELAY`、Linux BBR 调优与 `KRP-UDP` 数据报快速通道。
- **无任何使用限制（自建模式）& 支持社区贡献节点池接入（`--enroll-token`）**：纯私有自建模式默认不限带宽、不限并发会话数、零云端通信且**默认严格关闭自动更新（`auto_update_enabled = false`）**；社区贡献模式通过 `--enroll-token` 一键接入 `control-remote.kukuvm.com` 共享加速池（单次 HMAC 会话票据 + JTI 防重放），默认开启**零服务端信任的双重 Ed25519 签名自动更新**（同时强制校验云端控制面签名与离线冷密钥 `OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX` 签名、逐跳 DNS 防 SSRF 绑定、零断流会话排空与 2 次启动失败自动回滚 `.prev`），节点主随时可通过 `--no-auto-update` / `RELAY_AUTO_UPDATE=false` 本地硬锁定关闭或在控制台一键切换。
- **原生适配 NAT 与反向代理**：支持通过 `--port` 与 `--public-port` 分别指定内网监听端口与公网映射端口，并提供显式 `--trust-proxy` 反代头信任开关。

---

## 快速安装与双模式无损切换（GitHub Releases + 官方镜像双源校验）

一键安装脚本优先从 [GitHub Releases](https://github.com/kukuvm/kuku-relay/releases/latest) 拉取预编译二进制（若 GitHub 网络受阻则自动回退至 `https://downloads.kukuvm.com/kuku-relay`），并强制校验 64 位十六进制 `.sha256` 签名通过后安装启动：

```bash
# 模式 A（默认）：纯私有自建模式（监听 17690 端口，自动生成高强度密钥并注册非特权 systemd 服务）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --systemd

# NAT 服务器场景（例如内网监听 21080，公网映射端口 52180）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 21080 --public-port 52180 --systemd

# 模式 B：一键接入（或原地切换至）社区贡献节点池模式（默认开启双重签名平滑自动更新；如需本地硬锁定关闭可追加 --no-auto-update）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --systemd

# 从社区贡献模式原地切回纯私有自建模式（自动归档隔离贡献状态文件，零跨模式状态残留）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/install.sh | sudo bash -s -- --port 17690 --self-hosted --systemd
```

也可以直接手工下载并校验 GitHub Releases 二进制运行：

```bash
# Linux x86_64（同时提供 linux-aarch64、darwin-arm64、darwin-x86_64、windows-x86_64.exe）
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64
curl -fLO https://github.com/kukuvm/kuku-relay/releases/latest/download/kuku-relay-linux-x86_64.sha256
sha256sum -c kuku-relay-linux-x86_64.sha256

install -m 0755 kuku-relay-linux-x86_64 /usr/local/bin/kuku-relay
kuku-relay --port 17690
```

启动完成后，将输出的 **`Server URL`**（`ws://<IP或域名>:<端口>`）与 **`Access Key`** 填入 **KuKu 远程** 或 **KuKu 模拟器** 即可连接。

---

## 快速启动（Docker / GHCR 公开构建镜像）

```bash
# 模式 A：纯私有自建模式（多架构镜像 linux/amd64, linux/arm64）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --pull

# NAT 端口映射场景
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 21080 --public-port 52180 --pull

# 模式 B：一键接入（或切换至）社区贡献节点池模式（凭证持久化于命名卷 kuku-relay-state）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --enroll-token <ENROLL_TOKEN> --pull

# 从社区贡献模式切回纯私有自建模式（自动清理卷内贡献凭证并切换为独立密钥鉴权）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/docker-start.sh | bash -s -- --port 17690 --self-hosted --pull
```

---

## 版本升级指南（私有自建手动升级 & 社区贡献双签自动更新）

- **纯私有自建模式（`auto_update_enabled = false`）**：默认完全离线自治，绝不在后台联网检查或自动更新，版本升级完全由管理员按需执行 `upgrade.sh`。
- **社区贡献节点模式（默认 `auto_update_enabled = true`）**：内置云端控制面 + 离线冷密钥双重 Ed25519 签名校验、公开源域名白名单与逐跳 DNS 防 SSRF 锁定、会话无感排空与 2 次异常自动回滚 `.prev`；传入 `--no-auto-update` 或 `RELAY_AUTO_UPDATE=false` 即可在本地硬锁定关闭自动更新。

```bash
# 仅检查当前已装版本与 GitHub Releases 最新版本（不修改任何文件）
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | bash -s -- --check

# 从 GitHub Releases 下载校验 SHA-256 后升级二进制，并平滑重启 systemd 服务
curl -fsSL https://raw.githubusercontent.com/kukuvm/kuku-relay/main/scripts/upgrade.sh | sudo bash
```

Docker 部署手动升级：

```bash
RELAY_PORT=17690 KUKU_RELAY_KEY=你的密钥 bash scripts/docker-start.sh --upgrade
```

---

## 命令行参数与环境变量

| 参数 / 环境变量 | 说明 | 默认值 |
|---|---|---|
| `--port`, `-p` / `RELAY_PORT` | TCP 与 UDP 监听端口 | 随机空闲端口（`10000–50000`） |
| `--public-port` / `RELAY_PUBLIC_PORT` | 启动信息中显示的公网 NAT 映射端口 | 与 `--port` 相同 |
| `--bind <HOST:PORT>` | 显式指定监听地址 | `0.0.0.0:<port>` |
| `--key`, `-k` / `KUKU_RELAY_KEY` | 私有自建模式共享访问密钥（`8..=256` 字符） | 自动生成 `kuku_<32位十六进制>` |
| `--self-hosted` / `RELAY_MODE=self-hosted` | 强制以纯私有自建模式运行（严格忽略已保存的贡献状态文件及 `OFFICIAL_NODE_*` 环境变量） | 未配置贡献凭证时默认启用 |
| `--enroll-token` / `KUKU_ENROLL_TOKEN` | 社区贡献节点一次性注册令牌（兼容别名 `KUKU_ENROLLMENT_TOKEN`） | 未设置（纯私有自建模式） |
| `--cloud-url` / `KUKU_CLOUD_URL` | `--enroll-token` 注册目标 HTTPS 控制中心地址（兼容别名 `KUKU_CLOUD_BASE_URL`） | `https://control-remote.kukuvm.com` |
| `--state-file` / `RELAY_STATE_FILE` | 社区贡献模式节点凭证 `0600` 原子持久化文件路径 | `./kuku-relay-contributed.json` |
| `--auto-update[=BOOL]` / `RELAY_AUTO_UPDATE` | 社区贡献模式双重签名自动更新开关（私有自建模式恒为 `false`） | `true`（贡献模式）/ `false`（自建模式） |
| `--no-auto-update` | 本地硬锁定关闭自动更新（`local_auto_update_locked_off = true`，忽略云端开关） | `false` |
| `--public-ip` / `RELAY_PUBLIC_IP` | 启动信息中显示的公网 IP 或域名 | 自动探测本机出口 IP |
| `--pubkey` / `KUKU_RELAY_PUBKEY` | 可选 64 位十六进制 Ed25519 公钥指纹 | 未设置 |
| `--max-sessions` / `RELAY_MAX_SESSIONS` | 可选最大并发会话上限（`0` 表示无限制） | `0`（无限制） |
| `--trust-proxy` / `RELAY_TRUST_PROXY` | 是否信任本机/内网反代传入的 `X-Forwarded-For` | `false` |
| `--keygen` | 生成一对 Ed25519 密钥 JSON 并退出 | — |
| `--version`, `-V` | 打印版本号并退出 | — |

---

## 从源码编译与测试

```bash
git clone https://github.com/kukuvm/kuku-relay.git
cd kuku-relay
cargo build --release --locked
cargo test --locked
```

## 社区致谢

感谢 **[LINUX DO](https://linux.do/)** 。

## 开源许可

[MIT](./LICENSE)
