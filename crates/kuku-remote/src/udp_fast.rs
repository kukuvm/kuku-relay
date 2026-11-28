//! RustDesk-inspired `KRP-UDP` ChaCha20-Poly1305 Encrypted Datagram Fast-Path (`docs/08` §5.2).
//!
//! Eliminates TCP head-of-line (HOL) retransmit stalls for real-time video (`OP_VIDEO_FRAME`),
//! sub-millisecond input (`OP_INPUT_*`), and congestion ACKs (`OP_VIDEO_ACK`) whenever direct or
//! NAT-mapped UDP reachability exists between controller and host, seamlessly falling back to
//! KRP WebSocket/TCP when carrier firewalls block UDP.
//!
//! Security invariants:
//! - Every datagram is AEAD-authenticated with per-session 256-bit `ChaCha20-Poly1305` keys
//!   exchanged inside the authenticated `Welcome` handshake (`Aad` binds header + `session_id` +
//!   direction bit + monotonic 64-bit `nonce_seq`).
//! - Unauthenticated or replayed UDP packets are silently dropped in O(1) without allocating or
//!   amplifying traffic (zero reflection/RCE surface).

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use rand::RngCore;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

pub const KRP_UDP_MAGIC: [u8; 2] = *b"KU";
pub const UDP_PKT_PROBE: u8 = 0x01;
pub const UDP_PKT_PROBE_ACK: u8 = 0x02;
pub const UDP_PKT_CTRL_INPUT: u8 = 0x03;
pub const UDP_PKT_VIDEO_FRAG: u8 = 0x04;
pub const UDP_PKT_RELAY_BIND: u8 = 0x05;
pub const UDP_PKT_RELAY_BIND_ACK: u8 = 0x06;

/// Conservative MTU-safe fragment payload size (`1120` bytes plaintext + `34` bytes header/tag = `1154` bytes UDP payload),
/// avoiding IP fragmentation across PPPoE, 4G/5G GTP tunnels, and WireGuard/Tailscale links.
pub const MAX_UDP_VIDEO_CHUNK: usize = 1120;
const WIRE_HDR_LEN: usize = 20; // [b'K', b'U', kind, dir, session_id(8B LE), pkt_seq(8B LE)]
const TAG_LEN: usize = 16;
const MAX_VIDEO_FRAGS_PER_FRAME: u16 = 512; // caps reassembly at ~560 KiB

const DIR_CLIENT_TO_HOST: u8 = 0;
const DIR_HOST_TO_CLIENT: u8 = 1;

pub fn generate_udp_session_key() -> ([u8; 32], u64, String) {
    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    let sid = session_id_from_key(&key);
    let hex = kuku_proto::hex_encode(&key);
    (key, sid, hex)
}

/// Derives the deterministic 64-bit `KRP-UDP` routing tag for an authenticated `kuku-relay` session.
pub fn derive_relay_udp_session_id(relay_session_id: &str) -> u64 {
    let d = digest(
        &SHA256,
        format!("kuku-relay-udp-sid-v1:{}", relay_session_id.trim()).as_bytes(),
    );
    u64::from_le_bytes(d.as_ref()[0..8].try_into().unwrap())
}

/// Derives a 128-bit role-bound proof from the peer's secret WebSocket ticket/access token so
/// only the genuine authenticated WebSocket endpoints can bind UDP addresses on `kuku-relay`.
pub fn derive_relay_udp_bind_mac(is_host: bool, relay_session_id: &str, ws_token: &str) -> [u8; 16] {
    let role = if is_host { "host" } else { "controller" };
    let d = digest(
        &SHA256,
        format!(
            "kuku-relay-udp-bind-v1:{role}:{}:{}",
            relay_session_id.trim(),
            ws_token.trim()
        )
        .as_bytes(),
    );
    d.as_ref()[0..16].try_into().unwrap()
}

/// Builds a 36-byte `UDP_PKT_RELAY_BIND` datagram (`[b'K', b'U', 0x05, dir, sid(8B), seq(8B), mac(16B)]`).
pub fn build_relay_bind_datagram(
    is_host: bool,
    udp_sid: u64,
    seq: u64,
    bind_mac: &[u8; 16],
) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..2].copy_from_slice(&KRP_UDP_MAGIC);
    out[2] = UDP_PKT_RELAY_BIND;
    out[3] = if is_host {
        DIR_HOST_TO_CLIENT
    } else {
        DIR_CLIENT_TO_HOST
    };
    out[4..12].copy_from_slice(&udp_sid.to_le_bytes());
    out[12..20].copy_from_slice(&seq.to_le_bytes());
    out[20..36].copy_from_slice(bind_mac);
    out
}

/// Generates an end-to-end 256-bit `ChaCha20-Poly1305` key whose first 8 bytes match the relay's
/// deterministic `udp_sid` while keeping 192 bits of CSPRNG key material completely unknown to the relay.
pub fn generate_relay_udp_session_key(relay_session_id: &str) -> ([u8; 32], u64, String) {
    let sid = derive_relay_udp_session_id(relay_session_id);
    let mut key = [0u8; 32];
    key[0..8].copy_from_slice(&sid.to_le_bytes());
    rand::rng().fill_bytes(&mut key[8..32]);
    let hex = kuku_proto::hex_encode(&key);
    (key, sid, hex)
}

/// Parses `(relay_session_id, relay_port, decoded_ws_token)` from a relay WebSocket URL
/// (`ws://host:17690/v1/relay/{sid}?role=host&token=...`).
pub fn parse_relay_ws_info(relay_ws_url: &str) -> Option<(String, u16, String)> {
    let trimmed = relay_ws_url.trim();
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (80u16, r)
    } else {
        (17690u16, trimmed)
    };
    let (host_port, path_query) = rest.split_once('/')?;
    let port = if let Ok(sock) = host_port.parse::<SocketAddr>() {
        sock.port()
    } else if let Some((_, p_str)) = host_port.rsplit_once(':') {
        p_str.parse::<u16>().ok().unwrap_or(default_port)
    } else {
        default_port
    };
    let (path_only, query) = match path_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_query, ""),
    };
    let sid = path_only
        .strip_prefix("v1/relay/")
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let mut token = String::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim() == "token" {
                token = kuku_proto::percent_decode(v.trim());
                break;
            }
        }
    }
    Some((sid, port, token))
}

/// Resolves an IP or DNS WebSocket endpoint + explicit UDP port into a `SocketAddr`.
pub fn resolve_udp_endpoint_addr(endpoint: &str, udp_port: u16) -> Option<SocketAddr> {
    if udp_port == 0 {
        return None;
    }
    let trimmed = endpoint
        .trim()
        .strip_prefix("ws://")
        .or_else(|| endpoint.trim().strip_prefix("wss://"))
        .unwrap_or(endpoint.trim());
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    if let Ok(mut sock) = host_port.parse::<SocketAddr>() {
        sock.set_port(udp_port);
        return Some(sock);
    }
    let host_only = if host_port.starts_with('[') {
        host_port
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or(host_port)
    } else {
        host_port
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(host_port)
    };
    if let Ok(ip) = host_only.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, udp_port));
    }
    (host_only, udp_port).to_socket_addrs().ok()?.next()
}

pub fn parse_udp_session_key(hex: &str) -> Option<([u8; 32], u64)> {
    let raw = kuku_proto::hex_decode_vec(hex.trim()).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    let sid = session_id_from_key(&key);
    Some((key, sid))
}

fn session_id_from_key(key: &[u8; 32]) -> u64 {
    u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ])
}

fn build_nonce(dir: u8, session_id: u64, pkt_seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[1..4].copy_from_slice(&session_id.to_le_bytes()[..3]);
    n[4..12].copy_from_slice(&pkt_seq.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

pub struct KrpUdpCipher {
    aead: LessSafeKey,
    pub session_id: u64,
    tx_seq: AtomicU64,
    replay_guard: Mutex<ReplayWindow>,
}

#[derive(Default)]
struct ReplayWindow {
    highest_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    fn check_and_accept(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
            true
        } else {
            let diff = self.highest_seq - seq;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

impl KrpUdpCipher {
    pub fn new(key: &[u8; 32]) -> Result<Self, String> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
            .map_err(|_| "failed to init ChaCha20-Poly1305 UDP key".to_owned())?;
        Ok(Self {
            aead: LessSafeKey::new(unbound),
            session_id: session_id_from_key(key),
            tx_seq: AtomicU64::new(1),
            replay_guard: Mutex::new(ReplayWindow::default()),
        })
    }

    pub fn seal_datagram(&self, kind: u8, dir: u8, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::with_capacity(WIRE_HDR_LEN + plaintext.len() + TAG_LEN);
        out.extend_from_slice(&KRP_UDP_MAGIC);
        out.push(kind);
        out.push(dir);
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        let hdr_copy: [u8; WIRE_HDR_LEN] = out[..WIRE_HDR_LEN].try_into().unwrap();
        out.extend_from_slice(plaintext);
        let nonce = build_nonce(dir, self.session_id, seq);
        let tag = self
            .aead
            .seal_in_place_separate_tag(nonce, Aad::from(&hdr_copy), &mut out[WIRE_HDR_LEN..])
            .map_err(|_| "UDP AEAD seal error".to_owned())?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    pub fn open_datagram(&self, expected_dir: u8, packet: &[u8]) -> Option<(u8, Vec<u8>)> {
        if packet.len() < WIRE_HDR_LEN + TAG_LEN {
            return None;
        }
        if packet[0..2] != KRP_UDP_MAGIC || packet[3] != expected_dir {
            return None;
        }
        let kind = packet[2];
        let sid = u64::from_le_bytes(packet[4..12].try_into().ok()?);
        if sid != self.session_id {
            return None;
        }
        let seq = u64::from_le_bytes(packet[12..20].try_into().ok()?);
        let hdr: [u8; WIRE_HDR_LEN] = packet[..WIRE_HDR_LEN].try_into().ok()?;
        let mut body = packet[WIRE_HDR_LEN..].to_vec();
        let nonce = build_nonce(expected_dir, sid, seq);
        let plain_len = self
            .aead
            .open_in_place(nonce, Aad::from(&hdr), &mut body)
            .ok()?
            .len();
        if let Ok(mut rw) = self.replay_guard.lock() {
            if !rw.check_and_accept(seq) {
                return None;
            }
        }
        body.truncate(plain_len);
        Some((kind, body))
    }
}

pub fn peek_datagram_session_id(packet: &[u8]) -> Option<u64> {
    if packet.len() < WIRE_HDR_LEN + TAG_LEN || packet[0..2] != KRP_UDP_MAGIC {
        return None;
    }
    u64::from_le_bytes(packet[4..12].try_into().ok()?).into()
}

/// Fragments a full `OP_VIDEO_FRAME` byte buffer into MTU-safe encrypted `UDP_PKT_VIDEO_FRAG` datagrams.
pub fn fragment_and_seal_video_frame(
    cipher: &KrpUdpCipher,
    frame_seq: u32,
    encoded_frame: &[u8],
) -> Option<Vec<Vec<u8>>> {
    if encoded_frame.is_empty() {
        return None;
    }
    let total_chunks = encoded_frame.len().div_ceil(MAX_UDP_VIDEO_CHUNK);
    if total_chunks == 0 || total_chunks > MAX_VIDEO_FRAGS_PER_FRAME as usize {
        return None;
    }
    let frag_total = total_chunks as u16;
    let mut out = Vec::with_capacity(total_chunks);
    let mut plain = Vec::with_capacity(8 + MAX_UDP_VIDEO_CHUNK);
    for (idx, chunk) in encoded_frame.chunks(MAX_UDP_VIDEO_CHUNK).enumerate() {
        plain.clear();
        plain.extend_from_slice(&frame_seq.to_le_bytes());
        plain.extend_from_slice(&(idx as u16).to_le_bytes());
        plain.extend_from_slice(&frag_total.to_le_bytes());
        plain.extend_from_slice(chunk);
        let dgram = cipher
            .seal_datagram(UDP_PKT_VIDEO_FRAG, DIR_HOST_TO_CLIENT, &plain)
            .ok()?;
        out.push(dgram);
    }
    Some(out)
}

struct PartialUdpFrame {
    started_at: Instant,
    frag_total: u16,
    received_count: u16,
    chunks: Vec<Option<Vec<u8>>>,
}

/// Client-side zero-HOL-blocking UDP video frame reassembler.
/// Immediately discards stale incomplete frames and signals `loss_detected = true` so the client
/// can fire an instant 8-byte keyframe PLI without stalling newer frames.
#[derive(Default)]
pub struct UdpVideoReassembler {
    last_completed_seq: u32,
    in_flight: HashMap<u32, PartialUdpFrame>,
}

impl UdpVideoReassembler {
    pub fn push_fragment(&mut self, plain: &[u8], now: Instant) -> (Option<Vec<u8>>, bool) {
        if plain.len() <= 8 {
            return (None, false);
        }
        let frame_seq = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
        let frag_idx = u16::from_le_bytes([plain[4], plain[5]]);
        let frag_total = u16::from_le_bytes([plain[6], plain[7]]);
        let payload = &plain[8..];

        if frag_total == 0
            || frag_idx >= frag_total
            || frag_total > MAX_VIDEO_FRAGS_PER_FRAME
            || (self.last_completed_seq > 0 && frame_seq <= self.last_completed_seq)
        {
            return (None, false);
        }

        // Single-datagram fast path (typical 360p–720p P-frames are only 400–1100 bytes -> 1 UDP packet!)
        if frag_total == 1 {
            let had_older_incomplete = self.in_flight.iter().any(|(&s, _)| s < frame_seq);
            self.in_flight.retain(|&s, f| {
                s > frame_seq && now.saturating_duration_since(f.started_at) < Duration::from_millis(90)
            });
            self.last_completed_seq = frame_seq;
            return (Some(payload.to_vec()), had_older_incomplete);
        }

        let mut loss_detected = false;
        self.in_flight.retain(|&s, f| {
            let expired = now.saturating_duration_since(f.started_at) >= Duration::from_millis(95)
                || frame_seq.saturating_sub(s) >= 3;
            if expired {
                loss_detected = true;
            }
            !expired
        });
        if self.in_flight.len() >= 4 && !self.in_flight.contains_key(&frame_seq) {
            if let Some(&oldest_seq) = self.in_flight.keys().min() {
                self.in_flight.remove(&oldest_seq);
                loss_detected = true;
            }
        }

        let entry = self
            .in_flight
            .entry(frame_seq)
            .or_insert_with(|| PartialUdpFrame {
                started_at: now,
                frag_total,
                received_count: 0,
                chunks: vec![None; frag_total as usize],
            });
        if entry.frag_total != frag_total {
            self.in_flight.remove(&frame_seq);
            return (None, true);
        }
        let slot = &mut entry.chunks[frag_idx as usize];
        if slot.is_none() {
            *slot = Some(payload.to_vec());
            entry.received_count += 1;
        }
        if entry.received_count == entry.frag_total {
            let finished = self.in_flight.remove(&frame_seq).unwrap();
            let total_bytes: usize = finished
                .chunks
                .iter()
                .map(|c| c.as_ref().map_or(0, Vec::len))
                .sum();
            let mut full = Vec::with_capacity(total_bytes);
            for part in finished.chunks.into_iter().flatten() {
                full.extend_from_slice(&part);
            }
            if self.in_flight.iter().any(|(&s, _)| s < frame_seq) {
                loss_detected = true;
                self.in_flight.retain(|&s, _| s > frame_seq);
            }
            self.last_completed_seq = frame_seq;
            return (Some(full), loss_detected);
        }
        (None, loss_detected)
    }
}

struct HostUdpSessionSlot {
    cipher: Arc<KrpUdpCipher>,
    peer_addr: Mutex<Option<(SocketAddr, Instant)>>,
    inbound_tx: mpsc::UnboundedSender<Vec<u8>>,
}

/// Shared UDP listener multiplexor bound alongside `KrpHostServer` on LAN or outbound to `kuku-relay`.
pub struct HostUdpMux {
    socket: Arc<UdpSocket>,
    pub local_port: u16,
    pub relay_info: Option<(String, u16)>,
    relay_bind_target: Option<(SocketAddr, [u8; 16])>,
    sessions: Mutex<HashMap<u64, Arc<HostUdpSessionSlot>>>,
}

pub struct HostUdpSessionHandle {
    mux: Arc<HostUdpMux>,
    slot: Arc<HostUdpSessionSlot>,
}

impl Drop for HostUdpSessionHandle {
    fn drop(&mut self) {
        if let Ok(mut map) = self.mux.sessions.lock() {
            map.remove(&self.slot.cipher.session_id);
        }
    }
}

impl HostUdpSessionHandle {
    pub fn is_active(&self) -> bool {
        self.slot
            .peer_addr
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|(_, seen)| seen.elapsed() < Duration::from_secs(5))
    }

    pub async fn try_send_video_frame(&self, frame_seq: u32, encoded: &[u8]) -> bool {
        let addr = match self.slot.peer_addr.lock().ok().and_then(|g| *g) {
            Some((a, seen)) if seen.elapsed() < Duration::from_secs(5) => a,
            _ => return false,
        };
        let Some(dgrams) = fragment_and_seal_video_frame(&self.slot.cipher, frame_seq, encoded) else {
            return false;
        };
        for dgram in dgrams {
            if self.mux.socket.send_to(&dgram, addr).await.is_err() {
                return false;
            }
        }
        true
    }
}

impl HostUdpMux {
    pub fn bind_matching(tcp_bind_ip: std::net::IpAddr, preferred_port: u16) -> Option<Arc<Self>> {
        let std_sock = std::net::UdpSocket::bind((tcp_bind_ip, preferred_port))
            .or_else(|_| std::net::UdpSocket::bind((tcp_bind_ip, 0)))
            .ok()?;
        let local_port = std_sock.local_addr().ok()?.port();
        std_sock.set_nonblocking(true).ok()?;
        let sock = UdpSocket::from_std(std_sock).ok()?;
        let mux = Arc::new(Self {
            socket: Arc::new(sock),
            local_port,
            relay_info: None,
            relay_bind_target: None,
            sessions: Mutex::new(HashMap::new()),
        });
        Self::spawn_rx_loop(&mux);
        Some(mux)
    }

    /// Creates an outbound UDP fast-path socket towards a `kuku-relay` server (`17690/udp`),
    /// allowing NAT-ed hosts and controllers to exchange ChaCha20-Poly1305 datagrams through the
    /// relay with zero TCP head-of-line blocking!
    pub fn connect_relay_outbound(relay_ws_url: &str) -> Option<Arc<Self>> {
        let (relay_sid, relay_port, host_token) = parse_relay_ws_info(relay_ws_url)?;
        let relay_addr = resolve_udp_endpoint_addr(relay_ws_url, relay_port)?;
        let bind_any: SocketAddr = if relay_addr.is_ipv6() {
            ([0u16; 8], 0).into()
        } else {
            ([0, 0, 0, 0], 0).into()
        };
        let std_sock = std::net::UdpSocket::bind(bind_any).ok()?;
        let local_port = std_sock.local_addr().ok()?.port();
        std_sock.set_nonblocking(true).ok()?;
        let sock = UdpSocket::from_std(std_sock).ok()?;
        let host_mac = derive_relay_udp_bind_mac(true, &relay_sid, &host_token);
        let mux = Arc::new(Self {
            socket: Arc::new(sock),
            local_port,
            relay_info: Some((relay_sid, relay_port)),
            relay_bind_target: Some((relay_addr, host_mac)),
            sessions: Mutex::new(HashMap::new()),
        });
        Self::spawn_rx_loop(&mux);
        Some(mux)
    }

    fn spawn_rx_loop(mux: &Arc<Self>) {
        let mux_rx = Arc::clone(mux);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, peer)) = mux_rx.socket.recv_from(&mut buf).await else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                };
                let pkt = &buf[..n];
                if pkt.len() >= 20 && pkt[0..2] == KRP_UDP_MAGIC && pkt[2] == UDP_PKT_RELAY_BIND_ACK {
                    continue;
                }
                let Some(sid) = peek_datagram_session_id(pkt) else {
                    continue;
                };
                let slot = mux_rx
                    .sessions
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&sid).cloned());
                let Some(slot) = slot else {
                    continue;
                };
                let Some((kind, plain)) = slot.cipher.open_datagram(DIR_CLIENT_TO_HOST, pkt) else {
                    continue;
                };
                if let Ok(mut g) = slot.peer_addr.lock() {
                    *g = Some((peer, Instant::now()));
                }
                match kind {
                    UDP_PKT_PROBE => {
                        if let Ok(ack) = slot
                            .cipher
                            .seal_datagram(UDP_PKT_PROBE_ACK, DIR_HOST_TO_CLIENT, &plain)
                        {
                            let _ = mux_rx.socket.send_to(&ack, peer).await;
                        }
                    }
                    UDP_PKT_CTRL_INPUT => {
                        let _ = slot.inbound_tx.send(plain);
                    }
                    _ => {}
                }
            }
        });
    }

    pub fn register_session(
        self: &Arc<Self>,
        key: &[u8; 32],
    ) -> Result<(HostUdpSessionHandle, mpsc::UnboundedReceiver<Vec<u8>>), String> {
        let cipher = Arc::new(KrpUdpCipher::new(key)?);
        let sid = cipher.session_id;
        let (tx, rx) = mpsc::unbounded_channel();
        let slot = Arc::new(HostUdpSessionSlot {
            cipher,
            peer_addr: Mutex::new(None),
            inbound_tx: tx,
        });
        if let Ok(mut map) = self.sessions.lock() {
            map.insert(sid, Arc::clone(&slot));
        }
        if let Some((relay_addr, host_mac)) = self.relay_bind_target {
            let sock = Arc::clone(&self.socket);
            let weak_slot: Weak<HostUdpSessionSlot> = Arc::downgrade(&slot);
            tokio::spawn(async move {
                let mut seq = 1u64;
                for fast_delay_ms in [0u64, 120, 360] {
                    if fast_delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(fast_delay_ms)).await;
                    }
                    if weak_slot.upgrade().is_none() {
                        return;
                    }
                    let pkt = build_relay_bind_datagram(true, sid, seq, &host_mac);
                    seq = seq.wrapping_add(1);
                    let _ = sock.send_to(&pkt, relay_addr).await;
                }
                loop {
                    let Some(live) = weak_slot.upgrade() else {
                        break;
                    };
                    let active = live
                        .peer_addr
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .is_some_and(|(_, seen)| seen.elapsed() < Duration::from_secs(5));
                    drop(live);
                    tokio::time::sleep(if active {
                        Duration::from_secs(10)
                    } else {
                        Duration::from_millis(1800)
                    })
                    .await;
                    if weak_slot.upgrade().is_none() {
                        break;
                    }
                    let pkt = build_relay_bind_datagram(true, sid, seq, &host_mac);
                    seq = seq.wrapping_add(1);
                    let _ = sock.send_to(&pkt, relay_addr).await;
                }
            });
        }
        Ok((
            HostUdpSessionHandle {
                mux: Arc::clone(self),
                slot,
            },
            rx,
        ))
    }
}

pub fn seal_client_probe(cipher: &KrpUdpCipher, ts_ms: u64) -> Result<Vec<u8>, String> {
    cipher.seal_datagram(UDP_PKT_PROBE, DIR_CLIENT_TO_HOST, &ts_ms.to_le_bytes())
}

pub fn seal_client_input_or_ack(cipher: &KrpUdpCipher, payload: &[u8]) -> Result<Vec<u8>, String> {
    cipher.seal_datagram(UDP_PKT_CTRL_INPUT, DIR_CLIENT_TO_HOST, payload)
}

pub fn open_host_datagram(cipher: &KrpUdpCipher, packet: &[u8]) -> Option<(u8, Vec<u8>)> {
    cipher.open_datagram(DIR_HOST_TO_CLIENT, packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn krp_udp_cipher_fragments_reassembles_and_blocks_replay_or_tamper() {
        let (key, _sid, hex) = generate_udp_session_key();
        let (parsed_key, _) = parse_udp_session_key(&hex).unwrap();
        let host_cipher = KrpUdpCipher::new(&key).unwrap();
        let client_cipher = KrpUdpCipher::new(&parsed_key).unwrap();

        // Multi-fragment video frame (~3.6 KB -> 4 MTU-safe datagrams)
        let orig_frame: Vec<u8> = (0..3600).map(|i| ((i * 7 + 13) & 0xff) as u8).collect();
        let mut dgrams = fragment_and_seal_video_frame(&host_cipher, 42, &orig_frame).unwrap();
        assert_eq!(dgrams.len(), 4);

        // Tampered datagram is rejected cleanly
        let mut tampered = dgrams[0].clone();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x55;
        assert!(open_host_datagram(&client_cipher, &tampered).is_none());

        // Out-of-order delivery reassembles accurately without HOL stall
        dgrams.swap(1, 2);
        let mut reasm = UdpVideoReassembler::default();
        let now = Instant::now();
        let replay_copy = dgrams[0].clone();

        for (idx, dg) in dgrams.iter().enumerate() {
            let (kind, plain) = open_host_datagram(&client_cipher, dg).expect("decrypt valid dgram");
            assert_eq!(kind, UDP_PKT_VIDEO_FRAG);
            let (done, loss) = reasm.push_fragment(&plain, now);
            assert!(!loss);
            if idx < 3 {
                assert!(done.is_none());
            } else {
                assert_eq!(done.unwrap(), orig_frame);
            }
        }

        // Exact replay is rejected by sliding anti-replay bitmap
        assert!(open_host_datagram(&client_cipher, &replay_copy).is_none());
    }
}
