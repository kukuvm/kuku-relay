//! Pure-HTTPS Relay Tunnel (`KRP-HTTP v1`) for Standalone Open-Source `kuku-relay`
//! (both Private Self-Hosted Access-Key Mode and Community Contributed HMAC-Ticket Mode).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::ws::Message;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_core::Stream;
use serde::Deserialize;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};

use crate::{
    JtiConsumeError, RelayEndpoint, RelayState, SESSION_SHARDS, capabilities_json_with_tls,
    constant_time_eq, extract_peer_ip, extract_request_token, handle_relay_pair, hash_shard,
    is_valid_session_id, now_epoch_ms, sha256_bytes, split_substream_sid,
    verify_access_key_guarded, verify_contributed_hmac_ticket,
};

pub(crate) const FRAME_HEADER_LEN: usize = 13;
pub(crate) const KIND_KEEPALIVE: u8 = 0x00;
pub(crate) const KIND_BINARY: u8 = 0x01;
pub(crate) const KIND_TEXT: u8 = 0x02;
pub(crate) const KIND_EOF: u8 = 0xFF;

const MAX_SINGLE_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_UNACKED_DOWNLINK_BYTES: usize = 20 * 1024 * 1024;
const MAX_STREAM_REPLAY_TAIL_BYTES: usize = 2 * 1024 * 1024;
const MAX_COALESCE_CHUNK_BYTES: usize = 256 * 1024;
const MAX_POLL_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_REORDER_BATCH_WINDOW: u64 = 64;
const STREAM_ROTATE_AFTER: Duration = Duration::from_secs(75);
const STREAM_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(12);
const IDLE_TUNNEL_TIMEOUT_MS: u64 = 40_000;

struct DownlinkQueueState {
    next_seq: u64,
    buffered_bytes: usize,
    frames: VecDeque<(u64, u8, Bytes)>,
    peer_closed: bool,
    active_stream_epoch: u64,
    max_stream_flushed_seq: u64,
    poll_cursor_seq: u64,
}

struct UplinkReorderState {
    expected_batch_seq: u64,
    pending_batches: BTreeMap<u64, Vec<Message>>,
}

pub(crate) struct HttpRelayTunnelHub {
    token_sha256: [u8; 32],
    last_client_activity_ms: AtomicU64,
    closed: AtomicBool,
    down_state: std::sync::Mutex<DownlinkQueueState>,
    down_notify: Notify,
    up_state: std::sync::Mutex<UplinkReorderState>,
    inbound_tx: mpsc::UnboundedSender<Message>,
    inbound_rx: AsyncMutex<mpsc::UnboundedReceiver<Message>>,
}

impl HttpRelayTunnelHub {
    pub(crate) fn new(token: &str) -> Self {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        Self {
            token_sha256: sha256_bytes(token.trim().as_bytes()),
            last_client_activity_ms: AtomicU64::new(now_epoch_ms()),
            closed: AtomicBool::new(false),
            down_state: std::sync::Mutex::new(DownlinkQueueState {
                next_seq: 1,
                buffered_bytes: 0,
                frames: VecDeque::with_capacity(64),
                peer_closed: false,
                active_stream_epoch: 0,
                max_stream_flushed_seq: 0,
                poll_cursor_seq: 0,
            }),
            down_notify: Notify::new(),
            up_state: std::sync::Mutex::new(UplinkReorderState {
                expected_batch_seq: 1,
                pending_batches: BTreeMap::new(),
            }),
            inbound_tx,
            inbound_rx: AsyncMutex::new(inbound_rx),
        }
    }

    pub(crate) fn verify_token(&self, candidate: &str) -> bool {
        let clean = candidate.trim();
        if clean.is_empty() || clean.len() > 2048 {
            return false;
        }
        let cand_sha = sha256_bytes(clean.as_bytes());
        constant_time_eq(&self.token_sha256, &cand_sha)
    }

    pub(crate) fn touch_client_activity(&self) {
        self.last_client_activity_ms
            .store(now_epoch_ms(), Ordering::Relaxed);
    }

    pub(crate) fn is_idle_expired(&self, now_ms: u64) -> bool {
        let last = self.last_client_activity_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(last) > IDLE_TUNNEL_TIMEOUT_MS
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) async fn recv_from_client(&self) -> Option<Message> {
        let mut rx = self.inbound_rx.lock().await;
        rx.recv().await
    }

    pub(crate) fn try_recv_from_client(&self) -> Option<Message> {
        let Ok(mut rx) = self.inbound_rx.try_lock() else {
            return None;
        };
        rx.try_recv().ok()
    }

    pub(crate) fn enqueue_downlink(&self, kind: u8, payload: Bytes) -> Result<(), ()> {
        if self.is_closed() {
            return Err(());
        }
        {
            let Ok(mut g) = self.down_state.lock() else {
                return Err(());
            };
            if g.peer_closed {
                return Err(());
            }
            Self::trim_streamed_replay_tail_locked(&mut g);
            if g.buffered_bytes.saturating_add(payload.len()) > MAX_UNACKED_DOWNLINK_BYTES {
                g.peer_closed = true;
                self.closed.store(true, Ordering::Release);
                self.down_notify.notify_waiters();
                return Err(());
            }
            let seq = g.next_seq;
            g.next_seq = g.next_seq.saturating_add(1);
            g.buffered_bytes = g.buffered_bytes.saturating_add(payload.len());
            g.frames.push_back((seq, kind, payload));
        }
        self.down_notify.notify_waiters();
        Ok(())
    }

    fn trim_streamed_replay_tail_locked(g: &mut DownlinkQueueState) {
        while g.buffered_bytes > MAX_STREAM_REPLAY_TAIL_BYTES {
            let Some(&(seq, _, _)) = g.frames.front() else {
                break;
            };
            if seq <= g.max_stream_flushed_seq {
                if let Some((_, _, payload)) = g.frames.pop_front() {
                    g.buffered_bytes = g.buffered_bytes.saturating_sub(payload.len());
                }
            } else {
                break;
            }
        }
    }

    pub(crate) fn mark_stream_flushed(&self, flushed_seq: u64) {
        if flushed_seq == 0 {
            return;
        }
        if let Ok(mut g) = self.down_state.lock() {
            if flushed_seq > g.max_stream_flushed_seq {
                g.max_stream_flushed_seq = flushed_seq;
            }
            Self::trim_streamed_replay_tail_locked(&mut g);
        }
    }

    pub(crate) fn ack_downlink(&self, ack_seq: u64) {
        if ack_seq == 0 {
            return;
        }
        if let Ok(mut g) = self.down_state.lock() {
            if ack_seq > g.max_stream_flushed_seq {
                g.max_stream_flushed_seq = ack_seq;
            }
            if ack_seq > g.poll_cursor_seq {
                g.poll_cursor_seq = ack_seq;
            }
            while let Some((seq, _, _)) = g.frames.front() {
                if *seq <= ack_seq {
                    if let Some((_, _, payload)) = g.frames.pop_front() {
                        g.buffered_bytes = g.buffered_bytes.saturating_sub(payload.len());
                    }
                } else {
                    break;
                }
            }
        }
    }

    pub(crate) fn rewind_poll_cursor(&self, ack_seq: u64) {
        if let Ok(mut g) = self.down_state.lock() {
            g.poll_cursor_seq = ack_seq;
        }
        self.down_notify.notify_waiters();
    }

    fn claim_poll_downlink_chunk(&self, ack_seq: u64, max_bytes: usize) -> (Option<Bytes>, bool) {
        let Ok(mut g) = self.down_state.lock() else {
            return (Some(encode_control_frame(KIND_EOF)), true);
        };
        let mut cursor = g.poll_cursor_seq.max(ack_seq);
        let mut buf = Vec::new();
        for (seq, kind, payload) in &g.frames {
            if *seq <= cursor {
                continue;
            }
            let frame_wire_len = FRAME_HEADER_LEN + payload.len();
            if !buf.is_empty() && buf.len() + frame_wire_len > max_bytes {
                break;
            }
            if buf.is_empty() {
                buf.reserve(frame_wire_len.min(max_bytes));
            }
            append_wire_frame(&mut buf, *kind, *seq, payload);
            cursor = *seq;
            if buf.len() >= max_bytes {
                break;
            }
        }
        g.poll_cursor_seq = cursor;

        let latest_seq = g.next_seq.saturating_sub(1);
        if g.peer_closed && cursor >= latest_seq {
            append_wire_frame(&mut buf, KIND_EOF, 0, &[]);
            return (Some(Bytes::from(buf)), true);
        }
        if buf.is_empty() {
            (None, false)
        } else {
            (Some(Bytes::from(buf)), false)
        }
    }

    pub(crate) fn mark_peer_closed(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut g) = self.down_state.lock() {
            g.peer_closed = true;
        }
        let _ = self.inbound_tx.send(Message::Close(None));
        self.down_notify.notify_waiters();
    }

    pub(crate) fn close_from_client(&self) {
        self.mark_peer_closed();
    }

    fn claim_stream_epoch(&self) -> u64 {
        let ep = if let Ok(mut g) = self.down_state.lock() {
            g.active_stream_epoch = g.active_stream_epoch.wrapping_add(1).max(1);
            g.active_stream_epoch
        } else {
            1
        };
        self.down_notify.notify_waiters();
        ep
    }

    fn drain_downlink_chunk(
        &self,
        cursor_seq: &mut u64,
        epoch_opt: Option<u64>,
        max_bytes: usize,
    ) -> (Option<Bytes>, bool, bool) {
        let Ok(g) = self.down_state.lock() else {
            return (Some(encode_control_frame(KIND_EOF)), true, false);
        };
        if let Some(my_ep) = epoch_opt
            && g.active_stream_epoch != my_ep
        {
            return (None, true, true);
        }

        let mut buf = Vec::new();
        for (seq, kind, payload) in &g.frames {
            if *seq <= *cursor_seq {
                continue;
            }
            let frame_wire_len = FRAME_HEADER_LEN + payload.len();
            if !buf.is_empty() && buf.len() + frame_wire_len > max_bytes {
                break;
            }
            if buf.is_empty() {
                buf.reserve(frame_wire_len.min(max_bytes));
            }
            append_wire_frame(&mut buf, *kind, *seq, payload);
            *cursor_seq = *seq;
            if buf.len() >= max_bytes {
                break;
            }
        }

        let latest_seq = g.next_seq.saturating_sub(1);
        if g.peer_closed && *cursor_seq >= latest_seq {
            append_wire_frame(&mut buf, KIND_EOF, 0, &[]);
            return (Some(Bytes::from(buf)), true, false);
        }

        if buf.is_empty() {
            (None, false, false)
        } else {
            (Some(Bytes::from(buf)), false, false)
        }
    }

    fn ingest_uplink_batch(
        &self,
        batch_seq: u64,
        messages: Vec<Message>,
    ) -> Result<(), &'static str> {
        if self.is_closed() {
            return Err("relay session closed");
        }
        if batch_seq == 0 {
            for m in messages {
                if self.inbound_tx.send(m).is_err() {
                    return Err("relay host disconnected");
                }
            }
            return Ok(());
        }

        let ready_to_forward = {
            let Ok(mut g) = self.up_state.lock() else {
                return Err("uplink lock poisoned");
            };
            if batch_seq < g.expected_batch_seq {
                return Ok(());
            }
            if batch_seq > g.expected_batch_seq.saturating_add(MAX_REORDER_BATCH_WINDOW) {
                return Err("uplink sequence window exceeded");
            }
            let mut out = Vec::new();
            if batch_seq == g.expected_batch_seq {
                out.extend(messages);
                g.expected_batch_seq = g.expected_batch_seq.saturating_add(1);
                loop {
                    let next_expected = g.expected_batch_seq;
                    let Some(next_msgs) = g.pending_batches.remove(&next_expected) else {
                        break;
                    };
                    out.extend(next_msgs);
                    g.expected_batch_seq = next_expected.saturating_add(1);
                }
            } else {
                g.pending_batches.entry(batch_seq).or_insert(messages);
            }
            out
        };

        for m in ready_to_forward {
            if self.inbound_tx.send(m).is_err() {
                return Err("relay host disconnected");
            }
        }
        Ok(())
    }
}

fn append_wire_frame(out: &mut Vec<u8>, kind: u8, seq: u64, payload: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}

fn encode_control_frame(kind: u8) -> Bytes {
    let mut v = Vec::with_capacity(FRAME_HEADER_LEN);
    append_wire_frame(&mut v, kind, 0, &[]);
    Bytes::from(v)
}

pub(crate) fn decode_uplink_frames(raw: &[u8]) -> Result<Vec<Message>, &'static str> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < raw.len() {
        if raw.len() - pos < FRAME_HEADER_LEN {
            return Err("truncated KRP-HTTP frame header");
        }
        let kind = raw[pos];
        let len = u32::from_le_bytes([
            raw[pos + 9],
            raw[pos + 10],
            raw[pos + 11],
            raw[pos + 12],
        ]) as usize;
        if len > MAX_SINGLE_FRAME_BYTES {
            return Err("KRP-HTTP frame exceeds maximum allowed size");
        }
        pos += FRAME_HEADER_LEN;
        if raw.len() - pos < len {
            return Err("truncated KRP-HTTP frame payload");
        }
        let slice = &raw[pos..pos + len];
        pos += len;
        match kind {
            KIND_KEEPALIVE => {}
            KIND_BINARY | 0x10..=0x7F => out.push(Message::Binary(Bytes::copy_from_slice(slice))),
            KIND_TEXT => {
                let s = std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 in text frame")?;
                out.push(Message::Text(s.to_owned().into()));
            }
            0x03..=0x0F | 0x80..=0xFE => {}
            KIND_EOF => out.push(Message::Close(None)),
        }
    }
    Ok(out)
}

struct MpscBodyStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Stream for MpscBodyStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

#[derive(Deserialize)]
pub(crate) struct HttpRelayQuery {
    #[serde(default)]
    role: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    ack: u64,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    claim: u8,
    #[serde(default)]
    rewind: u8,
}

fn tunnel_map_key(session_id: &str, role: &str) -> String {
    format!("{session_id}:{role}")
}

fn json_err(code: StatusCode, msg: &str) -> Response {
    (code, Json(serde_json::json!({ "error": msg }))).into_response()
}

fn boxed_json_err(code: StatusCode, msg: &str) -> Box<Response> {
    Box::new(json_err(code, msg))
}

async fn get_or_attach_http_tunnel(
    state: &Arc<RelayState>,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    raw_session_id: &str,
    raw_role: &str,
    query_token: &str,
) -> Result<Arc<HttpRelayTunnelHub>, Box<Response>> {
    let clean_sid = raw_session_id.trim();
    if !is_valid_session_id(clean_sid) {
        return Err(boxed_json_err(StatusCode::BAD_REQUEST, "invalid session_id"));
    }
    let role = raw_role.trim();
    if role != "controller" && role != "host" {
        return Err(boxed_json_err(
            StatusCode::BAD_REQUEST,
            "role must be 'host' or 'controller'",
        ));
    }
    let provided = extract_request_token(headers, query_token);
    let map_key = tunnel_map_key(clean_sid, role);
    let h_sidx = hash_shard(&map_key, SESSION_SHARDS);

    // Fast path: active HTTP tunnel hub already authenticated for `(clean_sid, role)`.
    {
        let tunnels = state.http_tunnel_shards[h_sidx].lock().await;
        if let Some(existing) = tunnels.get(&map_key) {
            if !existing.verify_token(provided) {
                let (observed_ip, _) = extract_peer_ip(state.trust_proxy, headers, peer_addr);
                state.record_ip_auth_failure(&observed_ip).await;
                return Err(boxed_json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid relay session or role token",
                ));
            }
            if existing.is_closed() {
                return Err(boxed_json_err(StatusCode::GONE, "relay session closed"));
            }
            existing.touch_client_activity();
            return Ok(Arc::clone(existing));
        }
    }

    let (observed_ip, _) = extract_peer_ip(state.trust_proxy, headers, peer_addr);
    if state.is_ip_rate_limited(&observed_ip).await {
        return Err(boxed_json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed key attempts; temporarily rate limited",
        ));
    }
    let (base_sid, substream_tag) = split_substream_sid(clean_sid);
    let is_substream = substream_tag.is_some();

    let (verified_peer_tok, max_bytes_grant) = if let Some(ref contrib) = state.config.contributed {
        if state.draining.load(Ordering::Relaxed) && !is_substream {
            return Err(boxed_json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "relay node is draining",
            ));
        }
        let now = now_epoch_ms();
        match verify_contributed_hmac_ticket(provided, base_sid, role, &contrib.ticket_secret, now)
        {
            Ok((_kbps, grant_bytes, jti_opt)) => {
                if let Some((jti, exp)) = jti_opt {
                    let jti_key = format!("http:{}:{jti}", substream_tag.unwrap_or("main"));
                    match state.try_consume_jti(jti_key, exp, now).await {
                        Ok(()) => {}
                        Err(JtiConsumeError::ReplayBlocked) => {
                            let tunnels = state.http_tunnel_shards[h_sidx].lock().await;
                            if let Some(existing) = tunnels.get(&map_key)
                                && existing.verify_token(provided)
                                && !existing.is_closed()
                            {
                                existing.touch_client_activity();
                                return Ok(Arc::clone(existing));
                            }
                            drop(tunnels);
                            state.record_ip_auth_failure(&observed_ip).await;
                            return Err(boxed_json_err(
                                StatusCode::UNAUTHORIZED,
                                "relay ticket already consumed (replay blocked)",
                            ));
                        }
                        Err(JtiConsumeError::CacheSaturated) => {
                            return Err(boxed_json_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "relay anti-replay cache saturated",
                            ));
                        }
                    }
                }
                (provided.to_owned(), grant_bytes)
            }
            Err(reason) => {
                state.record_ip_auth_failure(&observed_ip).await;
                return Err(boxed_json_err(StatusCode::UNAUTHORIZED, &reason));
            }
        }
    } else {
        if let Some(resp) = verify_access_key_guarded(state, headers, query_token, &observed_ip).await {
            return Err(Box::new(resp));
        }
        (state.expected_key.clone(), 0)
    };

    if is_substream && !state.try_register_substream(base_sid, clean_sid) {
        return Err(boxed_json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "maximum substream limit (32) exceeded for primary session",
        ));
    }

    if !is_substream
        && state.max_sessions > 0
        && state.active_sessions.load(Ordering::Relaxed) >= state.max_sessions
    {
        return Err(boxed_json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "max_sessions ceiling reached",
        ));
    }

    let mut tunnels = state.http_tunnel_shards[h_sidx].lock().await;
    if let Some(existing) = tunnels.get(&map_key) {
        if !existing.verify_token(provided) {
            return Err(boxed_json_err(
                StatusCode::UNAUTHORIZED,
                "invalid relay session or role token",
            ));
        }
        existing.touch_client_activity();
        return Ok(Arc::clone(existing));
    }

    let hub = Arc::new(HttpRelayTunnelHub::new(provided));
    tunnels.insert(map_key.clone(), Arc::clone(&hub));
    drop(tunnels);

    let state_pump = Arc::clone(state);
    let sid_pump = clean_sid.to_owned();
    let role_pump = role.to_owned();
    let hub_pump = Arc::clone(&hub);
    tokio::spawn(async move {
        handle_relay_pair(
            RelayEndpoint::Http(hub_pump),
            state_pump,
            sid_pump,
            role_pump,
            verified_peer_tok,
            max_bytes_grant,
        )
        .await;
    });

    let state_idle = Arc::clone(state);
    let hub_idle = Arc::clone(&hub);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            if hub_idle.is_closed() {
                break;
            }
            if hub_idle.is_idle_expired(now_epoch_ms()) {
                hub_idle.close_from_client();
                break;
            }
        }
        state_idle.http_tunnel_shards[h_sidx]
            .lock()
            .await
            .remove(&map_key);
    });

    Ok(hub)
}

fn apply_unbuffered_binary_headers(state: &RelayState, resp: &mut Response) {
    let caps_str = capabilities_json_with_tls(
        state.is_tls_enabled(),
        state.active_udp_port.load(Ordering::Relaxed),
    )
    .to_string();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, no-transform, must-revalidate"),
    );
    h.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(hv) = HeaderValue::from_str(&caps_str) {
        h.insert("x-kuku-relay-caps", hv);
    }
}

async fn api_http_relay_down_stream(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
) -> Response {
    let peer_addr = connect.map(|Extension(ConnectInfo(a))| a);
    let hub = match get_or_attach_http_tunnel(
        &state,
        &headers,
        peer_addr,
        &session_id,
        &q.role,
        &q.token,
    )
    .await
    {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    hub.ack_downlink(q.ack);
    let my_epoch = hub.claim_stream_epoch();
    let mut cursor_seq = q.ack;

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    tokio::spawn(async move {
        let opened_at = Instant::now();
        if tx.send(Ok(encode_control_frame(KIND_KEEPALIVE))).await.is_err() {
            return;
        }
        loop {
            let notified = hub.down_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let (chunk_opt, end_now, _replaced) =
                hub.drain_downlink_chunk(&mut cursor_seq, Some(my_epoch), MAX_COALESCE_CHUNK_BYTES);

            if let Some(chunk) = chunk_opt {
                hub.touch_client_activity();
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
                hub.mark_stream_flushed(cursor_seq);
                if end_now {
                    break;
                }
                continue;
            }
            if end_now || opened_at.elapsed() >= STREAM_ROTATE_AFTER {
                break;
            }

            let remaining = STREAM_ROTATE_AFTER.saturating_sub(opened_at.elapsed());
            let sleep_dur = STREAM_KEEPALIVE_INTERVAL.min(remaining);
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(sleep_dur) => {
                    if opened_at.elapsed() >= STREAM_ROTATE_AFTER {
                        break;
                    }
                    hub.touch_client_activity();
                    if tx.send(Ok(encode_control_frame(KIND_KEEPALIVE))).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut resp = Response::new(Body::from_stream(MpscBodyStream { rx }));
    *resp.status_mut() = StatusCode::OK;
    apply_unbuffered_binary_headers(&state, &mut resp);
    resp
}

async fn api_http_relay_poll(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
) -> Response {
    let peer_addr = connect.map(|Extension(ConnectInfo(a))| a);
    let hub = match get_or_attach_http_tunnel(
        &state,
        &headers,
        peer_addr,
        &session_id,
        &q.role,
        &q.token,
    )
    .await
    {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    hub.ack_downlink(q.ack);
    if q.rewind != 0 {
        hub.rewind_poll_cursor(q.ack);
    }
    let mut cursor_seq = q.ack;
    let max_wait = Duration::from_millis(q.wait_ms.unwrap_or(15_000).min(20_000));
    let deadline = Instant::now() + max_wait;

    let payload_bytes = loop {
        let notified = hub.down_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let chunk_opt = if q.claim != 0 {
            hub.claim_poll_downlink_chunk(q.ack, MAX_POLL_RESPONSE_BYTES).0
        } else {
            hub.drain_downlink_chunk(&mut cursor_seq, None, MAX_POLL_RESPONSE_BYTES)
                .0
        };
        if let Some(chunk) = chunk_opt {
            hub.touch_client_activity();
            break chunk;
        }
        let now_inst = Instant::now();
        if now_inst >= deadline {
            hub.touch_client_activity();
            break encode_control_frame(KIND_KEEPALIVE);
        }
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(deadline - now_inst) => {
                hub.touch_client_activity();
                break encode_control_frame(KIND_KEEPALIVE);
            }
        }
    };

    let mut resp = (StatusCode::OK, payload_bytes).into_response();
    apply_unbuffered_binary_headers(&state, &mut resp);
    resp
}

async fn api_http_relay_uplink(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
    body: Bytes,
) -> Response {
    let peer_addr = connect.map(|Extension(ConnectInfo(a))| a);
    let hub = match get_or_attach_http_tunnel(
        &state,
        &headers,
        peer_addr,
        &session_id,
        &q.role,
        &q.token,
    )
    .await
    {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    hub.touch_client_activity();
    hub.ack_downlink(q.ack);

    if body.is_empty() {
        return StatusCode::NO_CONTENT.into_response();
    }
    let messages = match decode_uplink_frames(&body) {
        Ok(m) => m,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e),
    };
    if let Err(e) = hub.ingest_uplink_batch(q.seq, messages) {
        return json_err(StatusCode::GONE, e);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn api_http_relay_close(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
) -> Response {
    let clean_sid = session_id.trim();
    let provided = extract_request_token(&headers, &q.token);
    let map_key = tunnel_map_key(clean_sid, q.role.trim());
    let h_sidx = hash_shard(&map_key, SESSION_SHARDS);
    let removed = {
        let mut tunnels = state.http_tunnel_shards[h_sidx].lock().await;
        if let Some(existing) = tunnels.get(&map_key) {
            if !existing.verify_token(provided) {
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid relay session or role token",
                );
            }
            let h = Arc::clone(existing);
            tunnels.remove(&map_key);
            Some(h)
        } else {
            None
        }
    };
    if let Some(hub) = removed {
        hub.close_from_client();
    }
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn reap_http_tunnels_for_keys(state: &RelayState, keys: &[String]) {
    let mut to_close = Vec::new();
    for sid in keys {
        for role in ["controller", "host"] {
            let mk = tunnel_map_key(sid, role);
            let sidx = hash_shard(&mk, SESSION_SHARDS);
            let mut g = state.http_tunnel_shards[sidx].lock().await;
            if let Some(hub) = g.remove(&mk) {
                to_close.push(hub);
            }
        }
    }
    for hub in to_close {
        hub.mark_peer_closed();
    }
}

pub(crate) fn http_relay_routes() -> Router<Arc<RelayState>> {
    Router::new()
        .route(
            "/v1/relay-http/{session_id}/down",
            get(api_http_relay_down_stream),
        )
        .route("/v1/relay-http/{session_id}/poll", get(api_http_relay_poll))
        .route(
            "/v1/relay-http/{session_id}/up",
            post(api_http_relay_uplink).layer(DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .route(
            "/v1/relay-http/{session_id}/close",
            post(api_http_relay_close).layer(DefaultBodyLimit::max(16 * 1024)),
        )
}
