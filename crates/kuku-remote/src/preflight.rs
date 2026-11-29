//! Fast local UDP reachability preflight & NAT mapping classifier for `KuKu Remote`.
//!
//! Executes a sub-25ms local socket + kernel route preflight before starting UDP hole-punching or
//! `KRP-UDP` datagram probing so enterprise/campus firewalls that drop or forbid UDP sockets skip
//! futile multi-second UDP timeouts and converge immediately onto WebSocket/TCP relay paths.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Local UDP stack & egress route availability discovered by [`execute_udp_preflight`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpPreflightState {
    /// Local UDP sockets bind cleanly, pass loopback datagrams, and have a valid external route.
    Available,
    /// Local UDP sockets work on `127.0.0.1` / LAN only (no external IPv4/IPv6 default UDP route).
    LoopbackOnly,
    /// OS sandbox or firewall policy blocks `AF_INET` UDP socket creation or `send_to`/`recv_from`.
    Blocked,
}

/// Observed NAT port-mapping behavior across multiple rendezvous / relay endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalNatKind {
    #[default]
    Unknown,
    /// Public `ip:port` stays stable across distinct external destinations — direct P2P hole-punch friendly.
    EndpointIndependentCone,
    /// Public port (or IP) varies per destination — direct P2P hole-punch unlikely against another Symmetric NAT.
    Symmetric,
    /// UDP egress unavailable.
    Blocked,
}

/// Cached result of [`execute_udp_preflight`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpPreflightReport {
    pub state: UdpPreflightState,
    pub ipv4_route_ok: bool,
    pub ipv6_route_ok: bool,
    pub elapsed_us: u32,
}

impl UdpPreflightReport {
    /// Whether `KRP-UDP` datagrams are viable towards `peer_addr`.
    pub fn allows_peer(&self, peer_addr: SocketAddr) -> bool {
        match self.state {
            UdpPreflightState::Blocked => false,
            UdpPreflightState::Available => true,
            UdpPreflightState::LoopbackOnly => match peer_addr.ip() {
                IpAddr::V4(v4) => v4.is_loopback() || crate::ws::is_private_lan_ip(&IpAddr::V4(v4)),
                IpAddr::V6(v6) => v6.is_loopback(),
            },
        }
    }

    /// Whether WAN UDP hole-punch bursts should be attempted at all.
    pub fn allows_wan_punch(&self) -> bool {
        self.state == UdpPreflightState::Available
    }
}

static PREFLIGHT_CACHE: OnceLock<RwLock<Option<(UdpPreflightReport, Instant)>>> = OnceLock::new();
const PREFLIGHT_CACHE_TTL: Duration = Duration::from_secs(90);

/// Invalidates the cached UDP preflight report (called on Wi-Fi <-> cellular network transitions).
pub fn invalidate_udp_preflight_cache() {
    if let Some(lock) = PREFLIGHT_CACHE.get() {
        if let Ok(mut guard) = lock.write() {
            *guard = None;
        }
    }
}

/// Runs (or returns cached) sub-25ms local UDP capability & route preflight.
///
/// Zero external packets are transmitted onto the Internet:
/// 1. Verifies real kernel UDP `send_to` + `recv_from` over `127.0.0.1:0`,
/// 2. Queries kernel routing table for IPv4 (`1.1.1.1:443`) and IPv6 (`[2606:4700:4700::1111]:443`)
///    via UDP `connect()` + `local_addr()` (a pure local routing-table lookup with 0 wire packets).
pub fn execute_udp_preflight() -> UdpPreflightReport {
    let cache = PREFLIGHT_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((report, ts)) = *guard {
            if ts.elapsed() < PREFLIGHT_CACHE_TTL {
                return report;
            }
        }
    }

    let report = run_udp_preflight_uncached();
    if let Ok(mut guard) = cache.write() {
        *guard = Some((report, Instant::now()));
    }
    report
}

pub fn run_udp_preflight_uncached() -> UdpPreflightReport {
    let t0 = Instant::now();

    // Step 1: Verify local UDP bind + send/recv datagram round-trip on loopback.
    let loopback_ok = (|| -> Option<bool> {
        let rx_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        let rx_addr = rx_sock.local_addr().ok()?;
        let _ = rx_sock.set_read_timeout(Some(Duration::from_millis(20)));
        let tx_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        let _ = tx_sock.set_write_timeout(Some(Duration::from_millis(20)));
        let probe = *b"KUPF";
        if tx_sock.send_to(&probe, rx_addr).ok()? != probe.len() {
            return Some(false);
        }
        let mut buf = [0u8; 8];
        let (n, _) = rx_sock.recv_from(&mut buf).ok()?;
        Some(n == probe.len() && buf[..4] == probe)
    })()
    .unwrap_or(false);

    if !loopback_ok {
        return UdpPreflightReport {
            state: UdpPreflightState::Blocked,
            ipv4_route_ok: false,
            ipv6_route_ok: false,
            elapsed_us: t0.elapsed().as_micros().min(u32::MAX as u128) as u32,
        };
    }

    // Step 2: Pure kernel route lookup (0 wire packets) to detect external UDP route availability.
    let ipv4_route_ok = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|s| {
            s.connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443))?;
            let local = s.local_addr()?;
            Ok(!local.ip().is_unspecified() && !local.ip().is_loopback())
        })
        .unwrap_or(false);

    let ipv6_route_ok = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|s| {
            let target = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
            s.connect(SocketAddr::new(IpAddr::V6(target), 443))?;
            let local = s.local_addr()?;
            Ok(!local.ip().is_unspecified() && !local.ip().is_loopback())
        })
        .unwrap_or(false);

    let state = if ipv4_route_ok || ipv6_route_ok {
        UdpPreflightState::Available
    } else {
        UdpPreflightState::LoopbackOnly
    };

    UdpPreflightReport {
        state,
        ipv4_route_ok,
        ipv6_route_ok,
        elapsed_us: t0.elapsed().as_micros().min(u32::MAX as u128) as u32,
    }
}

/// Classifies NAT mapping behavior given >= 2 externally observed `ip:port` reflex addresses
/// obtained from distinct rendezvous / relay endpoints using the same local UDP socket.
pub fn classify_nat_from_observed_endpoints(observed: &[SocketAddr]) -> LocalNatKind {
    if observed.len() < 2 {
        return LocalNatKind::Unknown;
    }
    let first = observed[0];
    if first.port() == 0 {
        return LocalNatKind::Unknown;
    }
    let all_identical = observed.iter().skip(1).all(|&addr| addr == first);
    if all_identical {
        LocalNatKind::EndpointIndependentCone
    } else {
        LocalNatKind::Symmetric
    }
}

/// Probes real end-to-end UDP datagram reachability, RTT (`ms`), and NAT port-mapping behavior
/// across up to 5 `kuku-relay` candidate URLs concurrently on a single shared UDP socket.
///
/// Uses stateless non-amplifying `UDP_PKT_EDGE_ECHO_REQ` (`36B -> 28B`) so UDP-blocked enterprise
/// networks fail fast within `timeout` (~65–140ms) and multi-node reflex ports classify Cone vs Symmetric NAT.
pub async fn probe_multi_edge_udp_and_nat(
    ws_urls: &[String],
    timeout: Duration,
) -> (Vec<(String, u32)>, LocalNatKind) {
    if ws_urls.is_empty() || !execute_udp_preflight().allows_wan_punch() {
        return (Vec::new(), LocalNatKind::Blocked);
    }
    let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return (Vec::new(), LocalNatKind::Blocked);
    };
    let t0 = Instant::now();
    let mut pending: Vec<(u64, String, SocketAddr, Instant)> = Vec::new();
    for (idx, url) in ws_urls.iter().take(5).enumerate() {
        let port = crate::udp_fast::parse_relay_ws_info(&format!(
            "{}/v1/relay/probe?token=x",
            url.trim().trim_end_matches('/')
        ))
        .map(|(_, p, _)| p)
        .unwrap_or(kuku_proto::RELAY_DEFAULT_NODE_PORT);
        let Some(addr) = crate::udp_fast::resolve_udp_endpoint_addr(url, port) else {
            continue;
        };
        if !addr.is_ipv4() {
            continue;
        }
        let nonce = 0x4B55_4543_484F_0000u64 ^ ((idx as u64) + 1) ^ (t0.elapsed().as_nanos() as u64);
        let req = crate::udp_fast::build_edge_echo_request(nonce, 0);
        let sent_at = Instant::now();
        if sock.send_to(&req, addr).await.is_ok() {
            pending.push((nonce, url.clone(), addr, sent_at));
        }
    }
    if pending.is_empty() {
        return (Vec::new(), LocalNatKind::Unknown);
    }

    let mut rtts: Vec<(String, u32)> = Vec::with_capacity(pending.len());
    let mut reflex_addrs: Vec<(std::net::IpAddr, SocketAddr)> = Vec::with_capacity(pending.len());
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 64];

    while rtts.len() < pending.len() {
        let step = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => None,
            r = sock.recv_from(&mut buf) => r.ok(),
        };
        let Some((n, peer)) = step else {
            break;
        };
        for &(nonce, ref url, target_addr, sent_at) in &pending {
            if rtts.iter().any(|(u, _)| u == url) {
                continue;
            }
            if let Some((_ts, reflex_opt)) =
                crate::udp_fast::parse_edge_echo_response(&buf[..n], nonce)
            {
                let rtt_ms = sent_at.elapsed().as_millis().clamp(1, 5000) as u32;
                rtts.push((url.clone(), rtt_ms));
                if let Some(reflex) = reflex_opt {
                    if !reflex_addrs.iter().any(|(rip, _)| *rip == target_addr.ip() || *rip == peer.ip()) {
                        reflex_addrs.push((target_addr.ip(), reflex));
                    }
                }
                break;
            }
        }
    }

    rtts.sort_by_key(|(_, r)| *r);
    let unique_observed: Vec<SocketAddr> = reflex_addrs.into_iter().map(|(_, obs)| obs).collect();
    let nat = classify_nat_from_observed_endpoints(&unique_observed);
    (rtts, nat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_preflight_executes_quickly_and_allows_loopback() {
        let rep = run_udp_preflight_uncached();
        assert_ne!(rep.state, UdpPreflightState::Blocked);
        assert!(
            rep.allows_peer("127.0.0.1:17582".parse().unwrap()),
            "loopback peer must always be permitted when local UDP sockets work"
        );
        let loop_only = UdpPreflightReport {
            state: UdpPreflightState::LoopbackOnly,
            ipv4_route_ok: false,
            ipv6_route_ok: false,
            elapsed_us: 50,
        };
        assert!(loop_only.allows_peer("192.168.1.20:17582".parse().unwrap()));
        assert!(!loop_only.allows_peer("8.8.8.8:17582".parse().unwrap()));
        assert!(!loop_only.allows_wan_punch());

        let blocked = UdpPreflightReport {
            state: UdpPreflightState::Blocked,
            ipv4_route_ok: false,
            ipv6_route_ok: false,
            elapsed_us: 10,
        };
        assert!(!blocked.allows_peer("127.0.0.1:17582".parse().unwrap()));
        assert!(!blocked.allows_wan_punch());
    }

    #[test]
    fn nat_classifier_distinguishes_cone_and_symmetric_mappings() {
        let a: SocketAddr = "203.0.113.8:54321".parse().unwrap();
        let b: SocketAddr = "203.0.113.8:54321".parse().unwrap();
        let c: SocketAddr = "203.0.113.8:54999".parse().unwrap();

        assert_eq!(classify_nat_from_observed_endpoints(&[a]), LocalNatKind::Unknown);
        assert_eq!(
            classify_nat_from_observed_endpoints(&[a, b]),
            LocalNatKind::EndpointIndependentCone
        );
        assert_eq!(
            classify_nat_from_observed_endpoints(&[a, c]),
            LocalNatKind::Symmetric
        );
    }
}
