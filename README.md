# kuku-relay

Single-binary Rust relay & P2P rendezvous node for **KuKu Remote** (`docs/08`).

## Quick Start

### 1. Isolated Self-Hosted Node (`IP:Port`)
```bash
./kuku-relay --mode self_hosted --bind 0.0.0.0:17690
```

### 2. Official Ed25519 Managed Edge Node (`IP:Port`)
Copy the `.env` or run command generated in `KuKu Cloud Admin -> Policy -> Official Managed Relay Nodes` and launch:
```bash
./kuku-relay --mode official --bind 0.0.0.0:17690
```

### Endpoints
- `GET /healthz` — runtime status & active session telemetry
- `GET /v1/rendezvous/whoami` — public WAN IP reflection (`PunchHole`)
- `GET /v1/node/cert` — active Ed25519 node certificate
- `GET /v1/relay/{session_id}` — WebSocket relay bridge

## Acknowledgements

Thanks to **[LINUX DO](https://linux.do/)** .
