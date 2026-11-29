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
    for lan_addr in detect_local_lan_ips(port) {
        if let Some((ip_part, _)) = lan_addr.rsplit_once(':') {
            if let Ok(std::net::IpAddr::V4(v4)) = ip_part.parse::<std::net::IpAddr>() {
                let o = v4.octets();
                let bcast = format!("{}.{}.{}.255:{port}", o[0], o[1], o[2]);
                let _ = sock.send_to(DISCOVERY_PROBE_MAGIC, &bcast).await;
            }
        }
    }

    let mut by_host_id: HashMap<String, DiscoveredPeer> = HashMap::new();
    let mut deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(80, 3_000));
    let mut buf = [0u8; 2048];
    let mut tightened_after_hit = false;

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
                    // Once local/LAN peers respond, collect stragglers for at most 120ms instead of blocking full timeout.
                    if !tightened_after_hit {
                        tightened_after_hit = true;
                        deadline = deadline.min(Instant::now() + Duration::from_millis(120));
                    }
                }
            }
            // Windows WSAECONNRESET / ICMP Port Unreachable from probing loopback or closed hosts
            // triggers transient recv_from errors; keep listening until deadline expires.
            Ok(Err(_)) => continue,
            Err(_) => break,
        }
    }

    let mut out: Vec<DiscoveredPeer> = by_host_id.into_values().collect();
    out.sort_by(|a, b| a.beacon.host_name.cmp(&b.beacon.host_name));
    out
}

fn is_usable_lan_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() {
        return false;
    }
    // Exclude RFC 2544 benchmarking / Clash & Mihomo Fake-IP TUN pool (198.18.0.0/15).
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    true
}

#[cfg(unix)]
fn collect_unix_lan_ipv4(krp_port: u16) -> Vec<String> {
    use std::ffi::CStr;
    let mut candidates: Vec<(u8, String)> = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return Vec::new();
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            let flags = ifa.ifa_flags as i32;
            let is_up = (flags & libc::IFF_UP) != 0;
            let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;
            let is_p2p = (flags & libc::IFF_POINTOPOINT) != 0;
            if is_up && !is_loopback && !is_p2p && !ifa.ifa_addr.is_null() {
                let sa_family = (*ifa.ifa_addr).sa_family as i32;
                if sa_family == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if is_usable_lan_ipv4(ip) {
                        let name = if ifa.ifa_name.is_null() {
                            String::new()
                        } else {
                            CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned()
                        };
                        let is_physical_iface = name.starts_with("en")
                            || name.starts_with("eth")
                            || name.starts_with("wlan")
                            || name.starts_with("wl");
                        let prio = match (ip.is_private(), is_physical_iface, name.starts_with("bridge")) {
                            (true, true, false) => 0,
                            (true, false, false) => 1,
                            (true, _, true) => 3,
                            (false, true, false) => 2,
                            (false, _, _) => 4,
                        };
                        candidates.push((prio, format!("{ip}:{krp_port}")));
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    candidates.sort_by_key(|(prio, _)| *prio);
    let mut out = Vec::new();
    for (_, addr) in candidates {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Detects the machine's active non-loopback, non-TUN LAN IPv4 addresses formatted as `"{ip}:{krp_port}"`,
/// prioritizing physical Wi-Fi/Ethernet RFC 1918 interfaces (`en*`, `wlan*`, `eth*`).
pub fn detect_local_lan_ips(krp_port: u16) -> Vec<String> {
    #[cfg(unix)]
    let mut addrs = collect_unix_lan_ipv4(krp_port);
    #[cfg(not(unix))]
    let mut addrs = {
        use std::net::ToSocketAddrs;
        let mut win_candidates: Vec<(u8, String)> = Vec::new();
        if let Ok(host) = std::env::var("COMPUTERNAME") {
            let clean = host.trim();
            if !clean.is_empty() {
                if let Ok(resolved) = (clean, krp_port).to_socket_addrs() {
                    for sa in resolved {
                        if let std::net::IpAddr::V4(v4) = sa.ip() {
                            if is_usable_lan_ipv4(v4) {
                                let o = v4.octets();
                                // Deprioritize WSL2 / Hyper-V Default Switch / Docker 172.16-31.x.1 virtual bridges
                                let is_virtual_bridge =
                                    o[0] == 172 && (16..=31).contains(&o[1]) && o[3] == 1;
                                let prio = match (o[0], is_virtual_bridge) {
                                    (192, false) => 0,
                                    (10, false) => 1,
                                    (172, false) => 2,
                                    (_, true) => 4,
                                    _ => 3,
                                };
                                win_candidates.push((prio, format!("{v4}:{krp_port}")));
                            }
                        }
                    }
                }
            }
        }
        win_candidates.sort_by_key(|(p, _)| *p);
        let mut list = Vec::new();
        for (_, a) in win_candidates {
            if !list.contains(&a) {
                list.push(a);
            }
        }
        list
    };

    for probe in ["192.168.255.254:1", "10.255.255.254:1", "223.5.5.5:80", "8.8.8.8:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if let std::net::IpAddr::V4(v4) = local.ip() {
                        if is_usable_lan_ipv4(v4) {
                            let s = format!("{v4}:{krp_port}");
                            if !addrs.contains(&s) {
                                addrs.push(s);
                            }
                        }
                    }
                }
            }
        }
    }
    addrs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn filters_fake_ip_and_link_local_addresses() {
        assert!(!is_usable_lan_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(!is_usable_lan_ipv4(Ipv4Addr::new(198, 19, 12, 34)));
        assert!(!is_usable_lan_ipv4(Ipv4Addr::new(169, 254, 10, 5)));
        assert!(!is_usable_lan_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_usable_lan_ipv4(Ipv4Addr::new(192, 168, 1, 7)));
        assert!(is_usable_lan_ipv4(Ipv4Addr::new(10, 0, 0, 12)));
    }
}
