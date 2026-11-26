//! Zero-configuration LAN UDP beacon & active probe discovery (`docs/08` §5.1 Tier 0).
//!
//! Allows `apps/kuku-remote` (on Windows, Linux, macOS, iOS, Android) and `KuKuVM` to discover
//! online hosts and physical Android phone agents on the same Wi-Fi/Ethernet subnet in < 300ms.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kuku_proto::{DEFAULT_DISCOVERY_UDP_PORT, LanDiscoveryBeacon};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::watch;

const DISCOVERY_PROBE_MAGIC: &[u8] = b"KUKU_REMOTE_DISCOVER_V1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub addr: String,
    pub beacon: LanDiscoveryBeacon,
}

/// Spawns a responder on `0.0.0.0:discovery_port` that replies to `KUKU_REMOTE_DISCOVER_V1` UDP
/// probes and periodically announces presence on LAN broadcast.
pub fn spawn_lan_discovery_responder(
    discovery_port: u16,
    beacon_provider: Arc<dyn Fn() -> LanDiscoveryBeacon + Send + Sync>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    crate::spawn_detached("kuku-krp-discovery", async move {
        let bind_addr = format!("0.0.0.0:{discovery_port}");
        let Ok(sock) = UdpSocket::bind(&bind_addr).await else {
            tracing::debug!("LAN discovery responder could not bind {bind_addr}");
            return;
        };
        let _ = sock.set_broadcast(true);
        let mut buf = [0u8; 1024];

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = sock.recv_from(&mut buf) => {
                    if let Ok((len, peer)) = recv {
                        if buf[..len].starts_with(DISCOVERY_PROBE_MAGIC) {
                            let beacon = beacon_provider();
                            if let Ok(json) = serde_json::to_vec(&beacon) {
                                let _ = sock.send_to(&json, peer).await;
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    let beacon = beacon_provider();
                    if let Ok(json) = serde_json::to_vec(&beacon) {
                        let _ = sock.send_to(&json, ("255.255.255.255", discovery_port)).await;
                    }
                }
            }
        }
    });
}

/// Actively probes `127.0.0.1` and LAN broadcast `255.255.255.255` on `DEFAULT_DISCOVERY_UDP_PORT`
/// and returns all unique responding `KuKuVM` hosts and `kuku-remote` agents within `timeout_ms`.
pub async fn scan_lan_peers(discovery_port: u16, timeout_ms: u64) -> Vec<DiscoveredPeer> {
    let port = if discovery_port == 0 {
        DEFAULT_DISCOVERY_UDP_PORT
    } else {
        discovery_port
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return Vec::new();
    };
    let _ = sock.set_broadcast(true);

    let _ = sock
        .send_to(DISCOVERY_PROBE_MAGIC, ("127.0.0.1", port))
        .await;
    let _ = sock
        .send_to(DISCOVERY_PROBE_MAGIC, ("255.255.255.255", port))
        .await;

    let mut by_host_id: HashMap<String, DiscoveredPeer> = HashMap::new();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(80, 3_000));
    let mut buf = [0u8; 2048];

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src_addr))) => {
                if let Ok(beacon) = serde_json::from_slice::<LanDiscoveryBeacon>(&buf[..n]) {
                    let connect_addr = SocketAddr::new(src_addr.ip(), beacon.krp_port).to_string();
                    // Prefer non-loopback LAN address when both loopback and LAN reply for the same host_id.
                    let replace = by_host_id
                        .get(&beacon.host_id)
                        .map(|prev| prev.addr.starts_with("127."))
                        .unwrap_or(true);
                    if replace {
                        by_host_id.insert(
                            beacon.host_id.clone(),
                            DiscoveredPeer {
                                addr: connect_addr,
                                beacon,
                            },
                        );
                    }
                }
            }
            _ => break,
        }
    }

    let mut out: Vec<DiscoveredPeer> = by_host_id.into_values().collect();
    out.sort_by(|a, b| a.beacon.host_name.cmp(&b.beacon.host_name));
    out
}

/// Detects the machine's primary non-loopback LAN IPv4 address formatted as `"{ip}:{krp_port}"`
/// without transmitting any packet (`std::net::UdpSocket::connect` only selects route).
pub fn detect_local_lan_ips(krp_port: u16) -> Vec<String> {
    let mut addrs = Vec::new();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                let ip = local.ip();
                if !ip.is_unspecified() && !ip.is_loopback() {
                    addrs.push(format!("{ip}:{krp_port}"));
                }
            }
        }
    }
    addrs
}
