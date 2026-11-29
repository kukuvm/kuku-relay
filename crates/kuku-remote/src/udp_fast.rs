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
pub const UDP_PKT_VIDEO_FEC_PARITY: u8 = 0x07;
pub const UDP_PKT_VIDEO_NACK: u8 = 0x08;
pub const UDP_PKT_VIDEO_RTX: u8 = 0x09;
pub const UDP_PKT_EDGE_ECHO_REQ: u8 = 0x0A;
pub const UDP_PKT_EDGE_ECHO_RESP: u8 = 0x0B;

/// Reason recorded whenever [`FecSuppressionController`] toggles parity redundancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecSuppressionReason {
    SafeHeadroom,
    PacketLossDetected,
    SustainedOveruse,
    Reset,
}

/// Adaptive FEC suppressor: keeps parity redundancy at `0%` (`group_size = 0`) when the link has
/// clean headroom so 100% of bitrate goes to sharp video, and activates block parity (`1/6` or `1/4`)
/// immediately upon packet loss or sustained queueing overuse.
#[derive(Debug, Clone)]
pub struct FecSuppressionController {
    group_size: u8,
    clean_acks: u16,
    last_reason: FecSuppressionReason,
}

impl Default for FecSuppressionController {
    fn default() -> Self {
        Self {
            group_size: 0,
            clean_acks: 0,
            last_reason: FecSuppressionReason::SafeHeadroom,
        }
    }
}

impl FecSuppressionController {
    pub fn reset(&mut self) {
        self.group_size = 0;
        self.clean_acks = 0;
        self.last_reason = FecSuppressionReason::Reset;
    }

    /// Active parity block size (`0` = FEC suppressed; `4` = 25% parity; `6` = 16.7% parity).
    pub fn active_group_size(&self) -> u8 {
        self.group_size
    }

    pub fn is_active(&self) -> bool {
        self.group_size >= 2
    }

    pub fn last_reason(&self) -> FecSuppressionReason {
        self.last_reason
    }

    pub fn on_packet_loss(&mut self, severe: bool) {
        self.clean_acks = 0;
        self.group_size = if severe || self.group_size == 6 { 4 } else { 6 };
        self.last_reason = FecSuppressionReason::PacketLossDetected;
    }

    pub fn on_sustained_overuse(&mut self) {
        self.clean_acks = 0;
        if self.group_size == 0 {
            self.group_size = 6;
        }
        self.last_reason = FecSuppressionReason::SustainedOveruse;
    }

    pub fn on_clean_delivery(&mut self) {
        if self.group_size == 0 {
            return;
        }
        self.clean_acks = self.clean_acks.saturating_add(1);
        if self.clean_acks >= 28 {
            self.clean_acks = 0;
            self.group_size = match self.group_size {
                4 => 6,
                _ => {
                    self.last_reason = FecSuppressionReason::SafeHeadroom;
                    0
                }
            };
        }
    }
}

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

/// Builds a 36-byte stateless `UDP_PKT_EDGE_ECHO_REQ` datagram (`[b'K', b'U', 0x0A, 0, nonce(8B), ts_ms(8B), pad(16B)]`)
/// for sub-50ms relay UDP reachability, RTT, and STUN-like NAT mapping discovery.
pub fn build_edge_echo_request(nonce: u64, ts_ms: u64) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..2].copy_from_slice(&KRP_UDP_MAGIC);
    out[2] = UDP_PKT_EDGE_ECHO_REQ;
    out[3] = 0;
    out[4..12].copy_from_slice(&nonce.to_le_bytes());
    out[12..20].copy_from_slice(&ts_ms.to_le_bytes());
    out
}

/// Encodes a 28-byte non-amplifying `UDP_PKT_EDGE_ECHO_RESP` (`28 <= 36` request bytes) carrying
/// the caller's echoed `nonce`, `ts_ms`, and externally observed `SocketAddr` (for NAT classification).
pub fn build_edge_echo_response(req_pkt: &[u8], observed: SocketAddr) -> Option<[u8; 28]> {
    if req_pkt.len() < 36 || req_pkt[0..2] != KRP_UDP_MAGIC || req_pkt[2] != UDP_PKT_EDGE_ECHO_REQ {
        return None;
    }
    let mut out = [0u8; 28];
    out[0..2].copy_from_slice(&KRP_UDP_MAGIC);
    out[2] = UDP_PKT_EDGE_ECHO_RESP;
    out[4..20].copy_from_slice(&req_pkt[4..20]); // nonce(8B) + ts_ms(8B)
    out[20..22].copy_from_slice(&observed.port().to_le_bytes());
    match observed.ip() {
        std::net::IpAddr::V4(v4) => {
            out[3] = 1;
            let oct = v4.octets();
            // XOR with magic constant so middleboxes/NAT ALGs never rewrite the payload IP!
            out[22] = oct[0] ^ 0x4B;
            out[23] = oct[1] ^ 0x55;
            out[24] = oct[2] ^ 0xA5;
            out[25] = oct[3] ^ 0x5A;
        }
        std::net::IpAddr::V6(v6) => {
            out[3] = 2;
            let seg = v6.octets();
            for i in 0..6 {
                out[22 + i] = seg[i] ^ seg[10 + i] ^ 0x5A;
            }
        }
    }
    Some(out)
}

/// Parses a 28-byte `UDP_PKT_EDGE_ECHO_RESP` matching `expected_nonce`, returning `(echoed_ts_ms, reflex_v4_addr)`.
pub fn parse_edge_echo_response(
    pkt: &[u8],
    expected_nonce: u64,
) -> Option<(u64, Option<SocketAddr>)> {
    if pkt.len() < 28 || pkt[0..2] != KRP_UDP_MAGIC || pkt[2] != UDP_PKT_EDGE_ECHO_RESP {
        return None;
    }
    let got_nonce = u64::from_le_bytes(pkt[4..12].try_into().ok()?);
    if got_nonce != expected_nonce {
        return None;
    }
    let ts_ms = u64::from_le_bytes(pkt[12..20].try_into().ok()?);
    let port = u16::from_le_bytes([pkt[20], pkt[21]]);
    let reflex = match pkt[3] {
        1 if port > 0 => {
            let ip = std::net::Ipv4Addr::new(
                pkt[22] ^ 0x4B,
                pkt[23] ^ 0x55,
                pkt[24] ^ 0xA5,
                pkt[25] ^ 0x5A,
            );
            Some(SocketAddr::new(std::net::IpAddr::V4(ip), port))
        }
        _ => None,
    };
    Some((ts_ms, reflex))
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
    fragment_and_seal_video_frame_with_fec(cipher, frame_seq, encoded_frame, 0)
}

/// Fragments `encoded_frame` into `UDP_PKT_VIDEO_FRAG` datagrams and optionally appends per-block
/// `UDP_PKT_VIDEO_FEC_PARITY` XOR parity datagrams (`fec_group_size` in `2..=8`) so any single
/// lost UDP packet per block is reconstructed in 0ms on the receiver without waiting for an IDR.
pub fn fragment_and_seal_video_frame_with_fec(
    cipher: &KrpUdpCipher,
    frame_seq: u32,
    encoded_frame: &[u8],
    fec_group_size: u8,
) -> Option<Vec<Vec<u8>>> {
    if encoded_frame.is_empty() {
        return None;
    }
    let total_chunks = encoded_frame.len().div_ceil(MAX_UDP_VIDEO_CHUNK);
    if total_chunks == 0 || total_chunks > MAX_VIDEO_FRAGS_PER_FRAME as usize {
        return None;
    }
    let frag_total = total_chunks as u16;
    let group_sz = if fec_group_size >= 2 && total_chunks >= 2 {
        (fec_group_size as usize).clamp(2, 8)
    } else {
        0
    };
    let parity_count = if group_sz > 0 {
        total_chunks.div_ceil(group_sz)
    } else {
        0
    };
    let mut out = Vec::with_capacity(total_chunks + parity_count);
    let mut plain = Vec::with_capacity(12 + MAX_UDP_VIDEO_CHUNK);
    let raw_chunks: Vec<&[u8]> = encoded_frame.chunks(MAX_UDP_VIDEO_CHUNK).collect();

    for (idx, &chunk) in raw_chunks.iter().enumerate() {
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

    if group_sz > 0 {
        let mut xor_buf = [0u8; MAX_UDP_VIDEO_CHUNK];
        let mut g_start = 0usize;
        while g_start < total_chunks {
            let g_end = (g_start + group_sz).min(total_chunks);
            let g_count = g_end - g_start;
            if g_count >= 2 {
                let mut max_len = 0usize;
                let mut len_xor = 0u16;
                xor_buf.fill(0);
                for &ch in &raw_chunks[g_start..g_end] {
                    max_len = max_len.max(ch.len());
                    len_xor ^= ch.len() as u16;
                    for (dst, &src) in xor_buf[..ch.len()].iter_mut().zip(ch.iter()) {
                        *dst ^= src;
                    }
                }
                plain.clear();
                plain.extend_from_slice(&frame_seq.to_le_bytes());
                plain.extend_from_slice(&(g_start as u16).to_le_bytes());
                plain.extend_from_slice(&frag_total.to_le_bytes());
                plain.push(g_count as u8);
                plain.push(0); // reserved
                plain.extend_from_slice(&len_xor.to_le_bytes());
                plain.extend_from_slice(&xor_buf[..max_len]);
                if let Ok(parity_dgram) =
                    cipher.seal_datagram(UDP_PKT_VIDEO_FEC_PARITY, DIR_HOST_TO_CLIENT, &plain)
                {
                    out.push(parity_dgram);
                }
            }
            g_start = g_end;
        }
    }
    Some(out)
}

#[derive(Clone)]
struct FecParityRecord {
    group_start: u16,
    group_count: u8,
    len_xor: u16,
    xor_payload: Vec<u8>,
}

struct PartialUdpFrame {
    started_at: Instant,
    frag_total: u16,
    received_count: u16,
    fec_recovered: bool,
    rtx_recovered: bool,
    highest_seen_idx: u16,
    nacked_mask: Vec<bool>,
    chunks: Vec<Option<Vec<u8>>>,
    parities: Vec<FecParityRecord>,
}

impl PartialUdpFrame {
    fn collect_unrecoverable_gap_nacks(&mut self, upto_idx: u16) -> Vec<u16> {
        let limit = (upto_idx as usize).min(self.chunks.len());
        let mut out = Vec::new();
        for idx in 0..limit {
            if self.chunks[idx].is_none() && !self.nacked_mask[idx] {
                self.nacked_mask[idx] = true;
                out.push(idx as u16);
                if out.len() >= 6 {
                    break;
                }
            }
        }
        out
    }

    fn try_apply_parity(&mut self, p: &FecParityRecord) -> bool {
        let g_start = p.group_start as usize;
        let g_end = g_start.saturating_add(p.group_count as usize);
        if p.group_count < 2 || g_end > self.chunks.len() {
            return false;
        }
        let mut missing_idx: Option<usize> = None;
        let mut known_len_xor = 0u16;
        for idx in g_start..g_end {
            match self.chunks[idx] {
                Some(ref data) => {
                    known_len_xor ^= data.len() as u16;
                }
                None => {
                    if missing_idx.is_some() {
                        // >= 2 chunks still missing in this block; wait for more data chunks
                        return false;
                    }
                    missing_idx = Some(idx);
                }
            }
        }
        let Some(target_idx) = missing_idx else {
            return false; // All chunks in this block already arrived
        };
        let recovered_len = (p.len_xor ^ known_len_xor) as usize;
        if recovered_len == 0
            || recovered_len > MAX_UDP_VIDEO_CHUNK
            || recovered_len > p.xor_payload.len()
        {
            return false;
        }
        let mut recovered = p.xor_payload.clone();
        for idx in g_start..g_end {
            if idx != target_idx {
                if let Some(ref data) = self.chunks[idx] {
                    let n = data.len().min(recovered.len());
                    for (dst, &src) in recovered[..n].iter_mut().zip(data[..n].iter()) {
                        *dst ^= src;
                    }
                }
            }
        }
        recovered.truncate(recovered_len);
        self.chunks[target_idx] = Some(recovered);
        self.received_count += 1;
        self.fec_recovered = true;
        true
    }
}

/// Outcome of feeding a video data, RTX, or parity datagram into [`UdpVideoReassembler`].
#[derive(Debug, Default)]
pub struct UdpReassemblyOutcome {
    pub completed_frame: Option<Vec<u8>>,
    pub loss_detected: bool,
    pub fec_recovered: bool,
    pub rtx_recovered: bool,
    /// Selective `(frame_seq, missing_frag_indices)` NACKs to request immediate 1-KB fragment RTX.
    pub nack_requests: Vec<(u32, Vec<u16>)>,
}

/// Client-side zero-HOL-blocking UDP video frame reassembler with 0ms block XOR parity recovery
/// and selective 1-RTT fragment NACK/RTX retransmission.
#[derive(Default)]
pub struct UdpVideoReassembler {
    last_completed_seq: u32,
    in_flight: HashMap<u32, PartialUdpFrame>,
}

impl UdpVideoReassembler {
    pub fn push_fragment(&mut self, plain: &[u8], now: Instant) -> (Option<Vec<u8>>, bool) {
        let out = self.push_datagram(UDP_PKT_VIDEO_FRAG, plain, now);
        (out.completed_frame, out.loss_detected)
    }

    pub fn push_datagram(
        &mut self,
        kind: u8,
        plain: &[u8],
        now: Instant,
    ) -> UdpReassemblyOutcome {
        match kind {
            UDP_PKT_VIDEO_FRAG => self.push_data_fragment(plain, false, now),
            UDP_PKT_VIDEO_RTX => self.push_data_fragment(plain, true, now),
            UDP_PKT_VIDEO_FEC_PARITY => self.push_fec_parity(plain, now),
            _ => UdpReassemblyOutcome::default(),
        }
    }

    fn evict_stale(&mut self, frame_seq: u32, now: Instant) -> bool {
        let mut loss_detected = false;
        self.in_flight.retain(|&s, f| {
            let max_seq_gap = if f.frag_total >= 16 { 32 } else { 18 };
            let expired = now.saturating_duration_since(f.started_at) >= Duration::from_millis(650)
                || frame_seq.saturating_sub(s) >= max_seq_gap;
            if expired {
                loss_detected = true;
            }
            !expired
        });
        if self.in_flight.len() >= 16 && !self.in_flight.contains_key(&frame_seq) {
            if let Some(&oldest_seq) = self.in_flight.keys().min() {
                self.in_flight.remove(&oldest_seq);
                loss_detected = true;
            }
        }
        loss_detected
    }

    fn finalize_if_complete(
        &mut self,
        frame_seq: u32,
        mut loss_detected: bool,
        nack_requests: Vec<(u32, Vec<u16>)>,
    ) -> UdpReassemblyOutcome {
        let is_done = self
            .in_flight
            .get(&frame_seq)
            .is_some_and(|e| e.received_count == e.frag_total);
        if !is_done {
            return UdpReassemblyOutcome {
                completed_frame: None,
                loss_detected,
                fec_recovered: false,
                rtx_recovered: false,
                nack_requests,
            };
        }
        let finished = self.in_flight.remove(&frame_seq).unwrap();
        let fec_recovered = finished.fec_recovered;
        let rtx_recovered = finished.rtx_recovered;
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
        UdpReassemblyOutcome {
            completed_frame: Some(full),
            loss_detected,
            fec_recovered,
            rtx_recovered,
            nack_requests,
        }
    }

    fn push_data_fragment(
        &mut self,
        plain: &[u8],
        is_rtx: bool,
        now: Instant,
    ) -> UdpReassemblyOutcome {
        if plain.len() <= 8 {
            return UdpReassemblyOutcome::default();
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
            return UdpReassemblyOutcome::default();
        }

        // Single-datagram fast path (typical P-frames are 400–1100 bytes -> 1 UDP packet!)
        if frag_total == 1 {
            let mut nack_requests = Vec::new();
            let prev_seq = frame_seq.wrapping_sub(1);
            if let Some(prev_entry) = self.in_flight.get_mut(&prev_seq) {
                if now.saturating_duration_since(prev_entry.started_at) < Duration::from_millis(380)
                    && prev_entry.frag_total.saturating_sub(prev_entry.received_count) <= 24
                {
                    let missing = prev_entry.collect_unrecoverable_gap_nacks(prev_entry.frag_total);
                    if !missing.is_empty() {
                        nack_requests.push((prev_seq, missing));
                    }
                }
            }
            let has_inflight_keyframe = self.in_flight.iter().any(|(&s, f)| {
                s < frame_seq
                    && f.frag_total >= 4
                    && now.saturating_duration_since(f.started_at) < Duration::from_millis(450)
            });
            if nack_requests.is_empty() && !has_inflight_keyframe {
                let had_older_incomplete = self.in_flight.iter().any(|(&s, _)| s < frame_seq);
                self.in_flight.retain(|&s, f| {
                    s > frame_seq
                        && now.saturating_duration_since(f.started_at) < Duration::from_millis(650)
                });
                self.last_completed_seq = frame_seq;
                return UdpReassemblyOutcome {
                    completed_frame: Some(payload.to_vec()),
                    loss_detected: had_older_incomplete,
                    fec_recovered: false,
                    rtx_recovered: is_rtx,
                    nack_requests,
                };
            }
        }

        let loss_detected = self.evict_stale(frame_seq, now);
        let mut nack_requests: Vec<(u32, Vec<u16>)> = Vec::new();
        let prev_seq = frame_seq.wrapping_sub(1);
        if !is_rtx {
            if let Some(prev_entry) = self.in_flight.get_mut(&prev_seq) {
                if now.saturating_duration_since(prev_entry.started_at) < Duration::from_millis(380)
                    && prev_entry.frag_total.saturating_sub(prev_entry.received_count) <= 24
                {
                    let missing = prev_entry.collect_unrecoverable_gap_nacks(prev_entry.frag_total);
                    if !missing.is_empty() {
                        nack_requests.push((prev_seq, missing));
                    }
                }
            }
        }

        let entry = self
            .in_flight
            .entry(frame_seq)
            .or_insert_with(|| PartialUdpFrame {
                started_at: now,
                frag_total,
                received_count: 0,
                fec_recovered: false,
                rtx_recovered: false,
                highest_seen_idx: 0,
                nacked_mask: vec![false; frag_total as usize],
                chunks: vec![None; frag_total as usize],
                parities: Vec::new(),
            });
        if entry.frag_total != frag_total {
            self.in_flight.remove(&frame_seq);
            return UdpReassemblyOutcome {
                completed_frame: None,
                loss_detected: true,
                fec_recovered: false,
                rtx_recovered: false,
                nack_requests,
            };
        }
        let slot = &mut entry.chunks[frag_idx as usize];
        if slot.is_none() {
            *slot = Some(payload.to_vec());
            entry.received_count += 1;
            if is_rtx {
                entry.rtx_recovered = true;
            }
            if frag_idx > entry.highest_seen_idx {
                entry.highest_seen_idx = frag_idx;
            }
            if !entry.parities.is_empty() && entry.received_count < entry.frag_total {
                let stashed = entry.parities.clone();
                for p in &stashed {
                    let _ = entry.try_apply_parity(p);
                }
            }
            // Selective gap NACK: when at least 2 slots precede `frag_idx` (tolerating 1-packet
            // network reorder) and any earlier slot is still missing after parity application,
            // emit a one-shot NACK immediately so 1-KB RTX arrives within 1 RTT!
            if !is_rtx && frag_idx >= 2 && entry.received_count < entry.frag_total {
                let gap_upto = frag_idx.saturating_sub(1);
                let missing = entry.collect_unrecoverable_gap_nacks(gap_upto);
                if !missing.is_empty() {
                    nack_requests.push((frame_seq, missing));
                }
            }
        }
        self.finalize_if_complete(frame_seq, loss_detected, nack_requests)
    }

    fn push_fec_parity(&mut self, plain: &[u8], now: Instant) -> UdpReassemblyOutcome {
        if plain.len() <= 12 {
            return UdpReassemblyOutcome::default();
        }
        let frame_seq = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
        let group_start = u16::from_le_bytes([plain[4], plain[5]]);
        let frag_total = u16::from_le_bytes([plain[6], plain[7]]);
        let group_count = plain[8];
        let len_xor = u16::from_le_bytes([plain[10], plain[11]]);
        let xor_payload = &plain[12..];

        if frag_total < 2
            || frag_total > MAX_VIDEO_FRAGS_PER_FRAME
            || group_count < 2
            || group_count > 8
            || group_start.saturating_add(u16::from(group_count)) > frag_total
            || xor_payload.len() > MAX_UDP_VIDEO_CHUNK
            || (self.last_completed_seq > 0 && frame_seq <= self.last_completed_seq)
        {
            return UdpReassemblyOutcome::default();
        }

        let loss_detected = self.evict_stale(frame_seq, now);
        let entry = self
            .in_flight
            .entry(frame_seq)
            .or_insert_with(|| PartialUdpFrame {
                started_at: now,
                frag_total,
                received_count: 0,
                fec_recovered: false,
                rtx_recovered: false,
                highest_seen_idx: 0,
                nacked_mask: vec![false; frag_total as usize],
                chunks: vec![None; frag_total as usize],
                parities: Vec::new(),
            });
        if entry.frag_total != frag_total {
            self.in_flight.remove(&frame_seq);
            return UdpReassemblyOutcome {
                completed_frame: None,
                loss_detected: true,
                fec_recovered: false,
                rtx_recovered: false,
                nack_requests: Vec::new(),
            };
        }
        let rec = FecParityRecord {
            group_start,
            group_count,
            len_xor,
            xor_payload: xor_payload.to_vec(),
        };
        let mut nack_requests = Vec::new();
        if !entry.try_apply_parity(&rec) {
            if entry.parities.len() < 128 {
                entry.parities.push(rec);
            }
            // Parity arrived at end of block `[group_start .. group_end]` and >= 2 chunks are still
            // missing in that block: immediately NACK the missing slots in that block!
            let g_end = group_start.saturating_add(u16::from(group_count));
            let missing = entry.collect_unrecoverable_gap_nacks(g_end);
            if !missing.is_empty() {
                nack_requests.push((frame_seq, missing));
            }
        }
        self.finalize_if_complete(frame_seq, loss_detected, nack_requests)
    }
}

const RTX_RING_CAP: usize = 512;
const RTX_MAX_AGE: Duration = Duration::from_millis(650);

struct CachedVideoFragment {
    frame_seq: u32,
    frag_idx: u16,
    sent_at: Instant,
    plaintext: Vec<u8>,
}

/// Bounded 512-slot sent-fragment cache + token-bucket RTX bandwidth cap (`rtx_cap_bps`) and
/// 650ms late-packet rejection guard so NACK bursts recover 1080p keyframes cleanly over WAN.
struct UdpRtxSentCache {
    ring: std::collections::VecDeque<CachedVideoFragment>,
    cap_bytes_per_sec: f64,
    tokens_bytes: f64,
    last_refill: Instant,
    pub late_rejected_count: u64,
    pub budget_rejected_count: u64,
}

impl UdpRtxSentCache {
    fn new(now: Instant) -> Self {
        Self {
            ring: std::collections::VecDeque::with_capacity(RTX_RING_CAP),
            cap_bytes_per_sec: 512.0 * 1024.0,
            tokens_bytes: 256.0 * 1024.0,
            last_refill: now,
            late_rejected_count: 0,
            budget_rejected_count: 0,
        }
    }

    fn set_target_bitrate_bps(&mut self, target_bps: u32) {
        let cap = ((target_bps as f64) / 8.0 * 0.35).clamp(128.0 * 1024.0, 3.0 * 1024.0 * 1024.0);
        self.cap_bytes_per_sec = cap;
    }

    fn record_sent_frame(&mut self, frame_seq: u32, encoded_frame: &[u8], now: Instant) {
        let chunks: Vec<&[u8]> = encoded_frame.chunks(MAX_UDP_VIDEO_CHUNK).collect();
        let frag_total = chunks.len() as u16;
        if frag_total == 0 || frag_total > MAX_VIDEO_FRAGS_PER_FRAME {
            return;
        }
        for (idx, &ch) in chunks.iter().enumerate() {
            if self.ring.len() >= RTX_RING_CAP {
                self.ring.pop_front();
            }
            let mut plain = Vec::with_capacity(8 + ch.len());
            plain.extend_from_slice(&frame_seq.to_le_bytes());
            plain.extend_from_slice(&(idx as u16).to_le_bytes());
            plain.extend_from_slice(&frag_total.to_le_bytes());
            plain.extend_from_slice(ch);
            self.ring.push_back(CachedVideoFragment {
                frame_seq,
                frag_idx: idx as u16,
                sent_at: now,
                plaintext: plain,
            });
        }
    }

    fn fetch_for_rtx(&mut self, frame_seq: u32, frag_idx: u16, now: Instant) -> Option<Vec<u8>> {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        let max_burst = (self.cap_bytes_per_sec * 0.75).max(128.0 * 1024.0);
        self.tokens_bytes = (self.tokens_bytes + elapsed * self.cap_bytes_per_sec).min(max_burst);

        let found = self
            .ring
            .iter()
            .rev()
            .find(|c| c.frame_seq == frame_seq && c.frag_idx == frag_idx)?;
        if now.saturating_duration_since(found.sent_at) > RTX_MAX_AGE {
            self.late_rejected_count = self.late_rejected_count.saturating_add(1);
            return None;
        }
        let cost = found.plaintext.len() as f64;
        if self.tokens_bytes < cost {
            self.budget_rejected_count = self.budget_rejected_count.saturating_add(1);
            return None;
        }
        self.tokens_bytes -= cost;
        Some(found.plaintext.clone())
    }
}

struct HostUdpSessionSlot {
    cipher: Arc<KrpUdpCipher>,
    peer_addr: Mutex<Option<(SocketAddr, Instant)>>,
    inbound_tx: mpsc::UnboundedSender<Vec<u8>>,
    rtx_cache: Mutex<UdpRtxSentCache>,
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

    pub fn update_rtx_bitrate_bps(&self, target_bps: u32) {
        if let Ok(mut c) = self.slot.rtx_cache.lock() {
            c.set_target_bitrate_bps(target_bps);
        }
    }

    pub async fn try_send_video_frame(&self, frame_seq: u32, encoded: &[u8]) -> bool {
        self.try_send_video_frame_with_fec(frame_seq, encoded, 0).await
    }

    /// Fragments, caches recent slices for 1-RTT selective RTX, optionally computes off-thread block
    /// parity FEC, seals, and transmits a video frame.
    pub async fn try_send_video_frame_with_fec(
        &self,
        frame_seq: u32,
        encoded: &[u8],
        fec_group_size: u8,
    ) -> bool {
        let addr = match self.slot.peer_addr.lock().ok().and_then(|g| *g) {
            Some((a, seen)) if seen.elapsed() < Duration::from_secs(5) => a,
            _ => return false,
        };
        if let Ok(mut rtx) = self.slot.rtx_cache.lock() {
            rtx.record_sent_frame(frame_seq, encoded, Instant::now());
        }
        // Offload multi-block parity XOR + AEAD sealing onto the dedicated blocking worker pool
        // so large keyframes never stall the async network I/O thread.
        let dgrams_opt = if fec_group_size >= 2 && encoded.len() > MAX_UDP_VIDEO_CHUNK * 6 {
            let cipher_clone = Arc::clone(&self.slot.cipher);
            let payload_owned = encoded.to_vec();
            tokio::task::spawn_blocking(move || {
                fragment_and_seal_video_frame_with_fec(
                    &cipher_clone,
                    frame_seq,
                    &payload_owned,
                    fec_group_size,
                )
            })
            .await
            .ok()
            .flatten()
        } else {
            fragment_and_seal_video_frame_with_fec(
                &self.slot.cipher,
                frame_seq,
                encoded,
                fec_group_size,
            )
        };
        let Some(dgrams) = dgrams_opt else {
            return false;
        };
        let total_dgrams = dgrams.len();
        for (idx, dgram) in dgrams.into_iter().enumerate() {
            // Smooth micro-burst pacing on multi-fragment keyframes (>10 packets, ~210 Mbps ceiling)
            // prevents router/NAT/OS UDP socket queue tail drops while adding <4ms to a 100 KB IDR!
            if total_dgrams > 10 && idx > 0 && idx % 8 == 0 {
                tokio::time::sleep(Duration::from_micros(350)).await;
            }
            if self.mux.socket.send_to(&dgram, addr).await.is_err() {
                return false;
            }
        }
        true
    }
}

pub(crate) fn tune_udp_socket_buffers(sock: &std::net::UdpSocket) {
    let sock_ref = socket2::SockRef::from(sock);
    let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
    let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
}

impl HostUdpMux {
    pub fn bind_matching(tcp_bind_ip: std::net::IpAddr, preferred_port: u16) -> Option<Arc<Self>> {
        let std_sock = std::net::UdpSocket::bind((tcp_bind_ip, preferred_port))
            .or_else(|_| std::net::UdpSocket::bind((tcp_bind_ip, 0)))
            .ok()?;
        tune_udp_socket_buffers(&std_sock);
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
        tune_udp_socket_buffers(&std_sock);
        let local_port = std_sock.local_addr().ok()?.port();
        std_sock.set_nonblocking(true).ok()?;
        let sock = UdpSocket::from_std(std_sock).ok()?;
        let host_mac = derive_relay_udp_bind_mac(true, &relay_sid, &host_token);
        let prebind_sid = derive_relay_udp_session_id(&relay_sid);
        let mux = Arc::new(Self {
            socket: Arc::new(sock),
            local_port,
            relay_info: Some((relay_sid, relay_port)),
            relay_bind_target: Some((relay_addr, host_mac)),
            sessions: Mutex::new(HashMap::new()),
        });
        // Pre-bind `host_addr` on `kuku-relay` immediately (before `Hello` even arrives!) so the
        // controller's very first t=0ms `UDP_PKT_PROBE` is routed with zero race drop!
        let prebind_sock = Arc::clone(&mux.socket);
        let weak_mux = Arc::downgrade(&mux);
        tokio::spawn(async move {
            let mut seq = 1_000_000u64;
            for delay_ms in [0u64, 75, 200, 450] {
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                if weak_mux.upgrade().is_none() {
                    return;
                }
                let pkt = build_relay_bind_datagram(true, prebind_sid, seq, &host_mac);
                seq = seq.wrapping_add(1);
                let _ = prebind_sock.send_to(&pkt, relay_addr).await;
            }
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
                    UDP_PKT_VIDEO_NACK => {
                        if let Some((fseq, indices)) = decode_video_nack_payload(&plain) {
                            let now = Instant::now();
                            let mut rtx_pkts: Vec<Vec<u8>> = Vec::new();
                            if let Ok(mut cache) = slot.rtx_cache.lock() {
                                for idx in indices {
                                    if let Some(frag_plain) = cache.fetch_for_rtx(fseq, idx, now) {
                                        if let Ok(dgram) = slot.cipher.seal_datagram(
                                            UDP_PKT_VIDEO_RTX,
                                            DIR_HOST_TO_CLIENT,
                                            &frag_plain,
                                        ) {
                                            rtx_pkts.push(dgram);
                                        }
                                    }
                                }
                            }
                            for dgram in rtx_pkts {
                                let _ = mux_rx.socket.send_to(&dgram, peer).await;
                            }
                        }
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
            rtx_cache: Mutex::new(UdpRtxSentCache::new(Instant::now())),
        });
        if let Ok(mut map) = self.sessions.lock() {
            map.insert(sid, Arc::clone(&slot));
        }
        if let Some((relay_addr, host_mac)) = self.relay_bind_target {
            let sock = Arc::clone(&self.socket);
            let weak_slot: Weak<HostUdpSessionSlot> = Arc::downgrade(&slot);
            tokio::spawn(async move {
                let mut seq = 1u64;
                for fast_delay_ms in [0u64, 60, 180, 400] {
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
                        Duration::from_secs(8)
                    } else {
                        Duration::from_millis(650)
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

/// Seals a compact selective fragment NACK (`[frame_seq(4B), count(1B), idx_0(2B), ...]`, max 8 indices).
pub fn seal_client_video_nack(
    cipher: &KrpUdpCipher,
    frame_seq: u32,
    missing_indices: &[u16],
) -> Result<Vec<u8>, String> {
    let count = missing_indices.len().min(8);
    if count == 0 {
        return Err("empty NACK index list".into());
    }
    let mut plain = Vec::with_capacity(5 + count * 2);
    plain.extend_from_slice(&frame_seq.to_le_bytes());
    plain.push(count as u8);
    for &idx in &missing_indices[..count] {
        plain.extend_from_slice(&idx.to_le_bytes());
    }
    cipher.seal_datagram(UDP_PKT_VIDEO_NACK, DIR_CLIENT_TO_HOST, &plain)
}

pub fn decode_video_nack_payload(plain: &[u8]) -> Option<(u32, Vec<u16>)> {
    if plain.len() < 7 {
        return None;
    }
    let frame_seq = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
    let count = (plain[4] as usize).clamp(1, 8);
    if plain.len() < 5 + count * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 5 + i * 2;
        out.push(u16::from_le_bytes([plain[off], plain[off + 1]]));
    }
    Some((frame_seq, out))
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

    #[test]
    fn adaptive_fec_recovers_dropped_middle_or_trailing_fragment_in_zero_rtt_and_suppresses_when_clean() {
        let mut fec_ctrl = FecSuppressionController::default();
        assert_eq!(fec_ctrl.active_group_size(), 0);
        assert_eq!(fec_ctrl.last_reason(), FecSuppressionReason::SafeHeadroom);

        // Loss activates 1/6 parity, repeated/severe loss steps to 1/4 parity, clean streak suppresses back to 0!
        fec_ctrl.on_packet_loss(false);
        assert_eq!(fec_ctrl.active_group_size(), 6);
        fec_ctrl.on_packet_loss(true);
        assert_eq!(fec_ctrl.active_group_size(), 4);
        for _ in 0..56 {
            fec_ctrl.on_clean_delivery();
        }
        assert_eq!(fec_ctrl.active_group_size(), 0);
        assert_eq!(fec_ctrl.last_reason(), FecSuppressionReason::SafeHeadroom);

        // Build a 5-chunk frame with an uneven 317-byte trailing chunk (`4 * 1120 + 317 = 4797` bytes)
        // and group_size = 4 -> Group 0 covers [0,1,2,3] (+1 parity), chunk 4 is standalone.
        // Also test a 6-chunk frame (`5 * 1120 + 317 = 5917` bytes) with group_size = 4 where the
        // uneven trailing chunk 5 is LOST and recovered from Group 1 [4, 5] parity!
        let (key, _, _) = generate_udp_session_key();
        let host_cipher = KrpUdpCipher::new(&key).unwrap();
        let client_cipher = KrpUdpCipher::new(&key).unwrap();

        let orig_frame: Vec<u8> = (0..5917).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
        let dgrams =
            fragment_and_seal_video_frame_with_fec(&host_cipher, 77, &orig_frame, 4).unwrap();
        // 6 data chunks + 2 parity chunks (for [0..4] and [4..6]) = 8 datagrams
        assert_eq!(dgrams.len(), 8);

        // Drop data chunk #1 (middle of Group 0) AND data chunk #5 (uneven 317B tail of Group 1)!
        let mut reasm = UdpVideoReassembler::default();
        let now = Instant::now();
        let mut recovered_frame = None;
        let mut recovered_flag = false;
        for (idx, dg) in dgrams.iter().enumerate() {
            if idx == 1 || idx == 5 {
                continue; // Simulate 25% random UDP packet loss (1 lost per parity block)
            }
            let (kind, plain) = open_host_datagram(&client_cipher, dg).unwrap();
            let out = reasm.push_datagram(kind, &plain, now);
            assert!(!out.loss_detected, "single-chunk-per-block loss must be masked by FEC");
            if out.fec_recovered {
                recovered_flag = true;
            }
            if let Some(done) = out.completed_frame {
                recovered_frame = Some(done);
            }
        }
        assert!(recovered_flag, "reassembler must report fec_recovered = true");
        assert_eq!(
            recovered_frame.expect("frame must complete with 2 lost chunks across 2 blocks"),
            orig_frame
        );
    }

    #[test]
    fn selective_nack_and_rtx_recover_missing_fragments_and_reject_stale_retransmits() {
        let (key, _, _) = generate_udp_session_key();
        let host_cipher = KrpUdpCipher::new(&key).unwrap();
        let client_cipher = KrpUdpCipher::new(&key).unwrap();

        // 5-chunk video frame (~5.2 KB) sent with FEC=0 (clean-link suppressed mode)
        let orig_frame: Vec<u8> = (0..5200).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
        let now = Instant::now();
        let mut rtx_cache = UdpRtxSentCache::new(now);
        rtx_cache.record_sent_frame(12, &orig_frame, now);
        let dgrams = fragment_and_seal_video_frame_with_fec(&host_cipher, 12, &orig_frame, 0).unwrap();
        assert_eq!(dgrams.len(), 5);

        // Drop chunk #1; deliver chunks 0, 2, 3, 4 -> chunk #3 triggers selective NACK for #1!
        let mut reasm = UdpVideoReassembler::default();
        let mut requested_nacks: Vec<(u32, Vec<u16>)> = Vec::new();
        for (idx, dg) in dgrams.iter().enumerate() {
            if idx == 1 {
                continue;
            }
            let (kind, plain) = open_host_datagram(&client_cipher, dg).unwrap();
            let out = reasm.push_datagram(kind, &plain, now);
            assert!(out.completed_frame.is_none());
            requested_nacks.extend(out.nack_requests);
        }
        assert_eq!(requested_nacks, vec![(12, vec![1])]);

        // Seal NACK on client -> decode on host -> fetch from RTX cache -> seal RTX -> complete frame!
        let nack_dgram = seal_client_video_nack(&client_cipher, 12, &[1]).unwrap();
        let (nack_kind, nack_plain) = host_cipher.open_datagram(DIR_CLIENT_TO_HOST, &nack_dgram).unwrap();
        assert_eq!(nack_kind, UDP_PKT_VIDEO_NACK);
        let (nack_seq, nack_idxs) = decode_video_nack_payload(&nack_plain).unwrap();
        assert_eq!((nack_seq, nack_idxs.as_slice()), (12, &[1u16][..]));

        let rtx_plain = rtx_cache
            .fetch_for_rtx(12, 1, now + Duration::from_millis(25))
            .expect("fresh fragment within 120ms and budget must be served");
        let rtx_dgram = host_cipher
            .seal_datagram(UDP_PKT_VIDEO_RTX, DIR_HOST_TO_CLIENT, &rtx_plain)
            .unwrap();
        let (rtx_kind, rtx_opened) = open_host_datagram(&client_cipher, &rtx_dgram).unwrap();
        assert_eq!(rtx_kind, UDP_PKT_VIDEO_RTX);
        let final_out = reasm.push_datagram(rtx_kind, &rtx_opened, now + Duration::from_millis(26));
        assert!(final_out.rtx_recovered);
        assert_eq!(final_out.completed_frame.unwrap(), orig_frame);

        // WAN RTT NACK (150ms <= 650ms) succeeds, whereas stale NACK (> 650ms) is rejected!
        assert!(
            rtx_cache
                .fetch_for_rtx(12, 0, now + Duration::from_millis(150))
                .is_some()
        );
        assert!(
            rtx_cache
                .fetch_for_rtx(12, 2, now + Duration::from_millis(700))
                .is_none()
        );
        assert_eq!(rtx_cache.late_rejected_count, 1);

        // Stateless Edge Echo response is strictly non-amplifying (28B <= 36B) and round-trips reflex IP:port
        let echo_req = build_edge_echo_request(0xDEAD_BEEF_CAFE_1234, 9876);
        assert_eq!(echo_req.len(), 36);
        let obs: SocketAddr = "198.51.100.44:61234".parse().unwrap();
        let echo_resp = build_edge_echo_response(&echo_req, obs).unwrap();
        assert_eq!(echo_resp.len(), 28);
        assert!(echo_resp.len() <= echo_req.len());
        let (ts, parsed_obs) = parse_edge_echo_response(&echo_resp, 0xDEAD_BEEF_CAFE_1234).unwrap();
        assert_eq!(ts, 9876);
        assert_eq!(parsed_obs, Some(obs));
    }
}
