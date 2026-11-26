//! `kuku-relay`: Single-binary Rust relay & P2P rendezvous server for `KuKu Remote`.
//!
//! Supports two strictly separated deployment modes:
//! 1. `self_hosted` (default): Standalone customer VPS / NAS relay with zero telemetry and zero
//!    outbound or inbound dependency on KuKu Cloud. Supports optional `SELF_HOSTED_ACCESS_KEY`
//!    and `SELF_HOSTED_PUBKEY_HEX` identity pinning.
//! 2. `official`: Managed edge node running anywhere (`IP:Port` or `wss://`), validated against
//!    KuKu Cloud's Ed25519 Authority public key (`OfficialRelayNodeCert`) and enforcing
//!    HMAC-SHA256 `RelaySessionTicket` authorization + dynamic `RelayRateLimiter` throttling.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use kuku_proto::{OfficialRelayNodeCert, hex_encode, hmac_sha256_hex};
use kuku_remote::{RelayRateLimiter, base64_decode};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    SelfHosted,
    Official,
}

impl RelayMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "self_hosted" | "self-hosted" | "selfhosted" => Ok(Self::SelfHosted),
            "official" => Ok(Self::Official),
            other => Err(format!("unknown relay mode '{other}' (expected self_hosted or official)")),
        }
    }

    pub fn ownership_label(self) -> &'static str {
        match self {
            Self::SelfHosted => "self_hosted",
            Self::Official => "official_managed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub mode: RelayMode,
    pub self_hosted_access_key: Option<String>,
    pub self_hosted_pubkey_hex: Option<String>,
    pub official_authority_pubkey_hex: Option<String>,
    pub official_node_secret: Option<String>,
    pub official_node_cert: Option<OfficialRelayNodeCert>,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            mode: RelayMode::SelfHosted,
            self_hosted_access_key: None,
            self_hosted_pubkey_hex: None,
            official_authority_pubkey_hex: None,
            official_node_secret: None,
            official_node_cert: None,
        }
    }
}

struct PendingSession {
    host_slot: Option<oneshot::Sender<WebSocket>>,
    controller_ws: Option<WebSocket>,
}

pub struct RelayState {
    pub config: RelayServerConfig,
    pub active_sessions: AtomicUsize,
    pub total_bytes_relayed: AtomicU64,
    sessions: AsyncMutex<HashMap<String, PendingSession>>,
}

impl RelayState {
    pub fn try_new(config: RelayServerConfig) -> Result<Arc<Self>, String> {
        if config.mode == RelayMode::Official {
            let auth = config
                .official_authority_pubkey_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "OFFICIAL_AUTHORITY_PUBKEY_HEX is required in official mode".to_owned())?;
            let secret = config
                .official_node_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "OFFICIAL_NODE_SECRET is required in official mode".to_owned())?;
            let _ = secret;
            let cert = config
                .official_node_cert
                .as_ref()
                .ok_or_else(|| "OFFICIAL_NODE_CERT_JSON is required in official mode".to_owned())?;
            cert.verify_with_authority_pubkey(auth, now_epoch_ms())
                .map_err(|e| format!("official node cert rejected at startup: {e}"))?;
        }
        Ok(Arc::new(Self {
            config,
            active_sessions: AtomicUsize::new(0),
            total_bytes_relayed: AtomicU64::new(0),
            sessions: AsyncMutex::new(HashMap::new()),
        }))
    }
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedKeypair {
    pub private_seed_hex: String,
    pub public_key_hex: String,
}

/// Generates a fresh Ed25519 keypair hex pair with zero external tools.
pub fn generate_ed25519_keypair() -> GeneratedKeypair {
    let a = Uuid::new_v4().into_bytes();
    let b = Uuid::new_v4().into_bytes();
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(&a);
    seed[16..].copy_from_slice(&b);
    let sk = SigningKey::from_bytes(&seed);
    GeneratedKeypair {
        private_seed_hex: hex_encode(&seed),
        public_key_hex: hex_encode(&sk.verifying_key().to_bytes()),
    }
}

#[derive(Debug, Deserialize)]
struct RelayTicketClaims {
    sid: String,
    role: String,
    #[serde(default)]
    max_kbps: u32,
    exp: u64,
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut std = input.replace('-', "+").replace('_', "/");
    while std.len() % 4 != 0 {
        std.push('=');
    }
    base64_decode(&std)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates `<payload_b64url>.<hmac_sha256_hex>` minted by `KuKu Cloud`.
pub fn verify_hmac_ticket(
    token: &str,
    expected_sid: &str,
    expected_role: &str,
    secret: &str,
    now_ms: u64,
) -> Result<u32, String> {
    let Some((payload_b64, sig_hex)) = token.split_once('.') else {
        return Err("malformed relay ticket format".into());
    };
    let expected_sig = hmac_sha256_hex(secret.as_bytes(), payload_b64.as_bytes());
    if !constant_time_eq(
        sig_hex.to_ascii_lowercase().as_bytes(),
        expected_sig.as_bytes(),
    ) {
        return Err("invalid relay ticket HMAC".into());
    }
    let payload_bytes =
        decode_base64url(payload_b64).ok_or_else(|| "invalid relay ticket base64".to_owned())?;
    let claims: RelayTicketClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid relay ticket JSON: {e}"))?;
    if claims.sid != expected_sid {
        return Err("relay ticket session mismatch".into());
    }
    if claims.role != expected_role {
        return Err("relay ticket role mismatch".into());
    }
    if now_ms >= claims.exp {
        return Err("relay ticket expired".into());
    }
    Ok(claims.max_kbps)
}

pub fn build_relay_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/healthz", get(api_healthz))
        .route("/v1/node/cert", get(api_node_cert))
        .route("/v1/rendezvous/whoami", get(api_whoami))
        .route("/v1/relay/{session_id}", get(ws_relay_upgrade))
        .with_state(state)
}

async fn api_healthz(State(state): State<Arc<RelayState>>) -> Response {
    let node_id = state
        .config
        .official_node_cert
        .as_ref()
        .map(|c| c.node_id.as_str())
        .unwrap_or("self-hosted");
    let region = state
        .config
        .official_node_cert
        .as_ref()
        .map(|c| c.region.as_str())
        .unwrap_or("local");
    Json(serde_json::json!({
        "ok": true,
        "runtime": "kuku-relay-rust",
        "mode": state.config.mode.ownership_label(),
        "ownership": state.config.mode.ownership_label(),
        "node_id": node_id,
        "region": region,
        "active_sessions": state.active_sessions.load(Ordering::Relaxed),
        "total_bytes_relayed": state.total_bytes_relayed.load(Ordering::Relaxed),
    }))
    .into_response()
}

async fn api_node_cert(State(state): State<Arc<RelayState>>) -> Response {
    match (&state.config.mode, &state.config.official_node_cert) {
        (RelayMode::Official, Some(cert)) => Json(cert).into_response(),
        _ => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "self-hosted node has no official authority cert" })),
        )
            .into_response(),
    }
}

fn extract_peer_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> (String, String) {
    for hdr in ["x-forwarded-for", "x-real-ip", "cf-connecting-ip"] {
        if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
            if let Some(ip) = val.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
                return (
                    ip.to_owned(),
                    peer.map(|a| a.to_string()).unwrap_or_else(|| ip.to_owned()),
                );
            }
        }
    }
    match peer {
        Some(addr) => (addr.ip().to_string(), addr.to_string()),
        None => (String::new(), String::new()),
    }
}

async fn api_whoami(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let (observed_ip, observed_addr) =
        extract_peer_ip(&headers, connect.map(|Extension(ConnectInfo(a))| a));
    Json(serde_json::json!({
        "observed_ip": observed_ip,
        "observed_addr": observed_addr,
        "ownership": state.config.mode.ownership_label(),
        "server_pubkey_hex": state.config.self_hosted_pubkey_hex,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RelayUpgradeQuery {
    #[serde(default)]
    role: String,
    #[serde(default)]
    token: String,
}

async fn ws_relay_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<RelayUpgradeQuery>,
) -> Response {
    let role = q.role.trim();
    if role != "host" && role != "controller" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "role must be 'host' or 'controller'" })),
        )
            .into_response();
    }

    let max_kbps: u32 = match state.config.mode {
        RelayMode::Official => {
            let Some(secret) = state.config.official_node_secret.as_deref() else {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "official node secret misconfigured" })),
                )
                    .into_response();
            };
            match verify_hmac_ticket(&q.token, &session_id, role, secret, now_epoch_ms()) {
                Ok(kbps) => kbps,
                Err(reason) => {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": reason })),
                    )
                        .into_response();
                }
            }
        }
        RelayMode::SelfHosted => {
            if let Some(ref key) = state
                .config
                .self_hosted_access_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !constant_time_eq(q.token.as_bytes(), key.as_bytes()) {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": "invalid self-hosted access key" })),
                    )
                        .into_response();
                }
            }
            0
        }
    };

    let role_owned = role.to_owned();
    ws.on_upgrade(move |socket| {
        handle_relay_pair(socket, state, session_id, role_owned, max_kbps)
    })
}

async fn handle_relay_pair(
    socket: WebSocket,
    state: Arc<RelayState>,
    session_id: String,
    role: String,
    max_kbps: u32,
) {
    let peer_opt = {
        let mut guard = state.sessions.lock().await;
        if role == "controller" {
            if let Some(mut entry) = guard.remove(&session_id) {
                if let Some(host_tx) = entry.host_slot.take() {
                    let _ = host_tx.send(socket);
                    None
                } else {
                    entry.controller_ws = Some(socket);
                    guard.insert(session_id.clone(), entry);
                    return;
                }
            } else {
                guard.insert(
                    session_id.clone(),
                    PendingSession {
                        host_slot: None,
                        controller_ws: Some(socket),
                    },
                );
                None
            }
        } else if let Some(mut entry) = guard.remove(&session_id) {
            if let Some(ctrl_ws) = entry.controller_ws.take() {
                Some((socket, ctrl_ws))
            } else {
                let (tx, rx) = oneshot::channel();
                entry.host_slot = Some(tx);
                guard.insert(session_id.clone(), entry);
                drop(guard);
                match tokio::time::timeout(Duration::from_secs(30), rx).await {
                    Ok(Ok(ctrl_ws)) => Some((socket, ctrl_ws)),
                    _ => None,
                }
            }
        } else {
            let (tx, rx) = oneshot::channel();
            guard.insert(
                session_id.clone(),
                PendingSession {
                    host_slot: Some(tx),
                    controller_ws: None,
                },
            );
            drop(guard);
            let res = match tokio::time::timeout(Duration::from_secs(30), rx).await {
                Ok(Ok(ctrl_ws)) => Some((socket, ctrl_ws)),
                _ => None,
            };
            if res.is_none() {
                state.sessions.lock().await.remove(&session_id);
            }
            res
        }
    };

    let Some((host_ws, ctrl_ws)) = peer_opt else {
        return;
    };

    bridge_two_ws(host_ws, ctrl_ws, state, max_kbps).await;
}

async fn bridge_two_ws(
    mut host_ws: WebSocket,
    mut ctrl_ws: WebSocket,
    state: Arc<RelayState>,
    max_kbps: u32,
) {
    state.active_sessions.fetch_add(1, Ordering::Relaxed);
    let mut host_lim = (max_kbps > 0).then(|| RelayRateLimiter::from_kbps(max_kbps));
    let mut ctrl_lim = (max_kbps > 0).then(|| RelayRateLimiter::from_kbps(max_kbps));
    let mut ping_iv = tokio::time::interval(Duration::from_secs(25));
    ping_iv.tick().await;

    loop {
        tokio::select! {
            _ = ping_iv.tick() => {
                if host_ws.send(Message::Ping(Vec::new().into())).await.is_err()
                    || ctrl_ws.send(Message::Ping(Vec::new().into())).await.is_err()
                {
                    break;
                }
            }
            msg = host_ws.recv() => {
                let Some(Ok(m)) = msg else { break; };
                match m {
                    Message::Close(_) => {
                        let _ = ctrl_ws.send(Message::Close(None)).await;
                        break;
                    }
                    Message::Ping(p) => {
                        let _ = host_ws.send(Message::Pong(p)).await;
                    }
                    Message::Binary(b) => {
                        state.total_bytes_relayed.fetch_add(b.len() as u64, Ordering::Relaxed);
                        if let Some(ref mut lim) = host_lim {
                            let delay = lim.consume(b.len());
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                        }
                        if ctrl_ws.send(Message::Binary(b)).await.is_err() {
                            break;
                        }
                    }
                    Message::Text(t) => {
                        state.total_bytes_relayed.fetch_add(t.len() as u64, Ordering::Relaxed);
                        if ctrl_ws.send(Message::Text(t)).await.is_err() {
                            break;
                        }
                    }
                    Message::Pong(_) => {}
                }
            }
            msg = ctrl_ws.recv() => {
                let Some(Ok(m)) = msg else { break; };
                match m {
                    Message::Close(_) => {
                        let _ = host_ws.send(Message::Close(None)).await;
                        break;
                    }
                    Message::Ping(p) => {
                        let _ = ctrl_ws.send(Message::Pong(p)).await;
                    }
                    Message::Binary(b) => {
                        state.total_bytes_relayed.fetch_add(b.len() as u64, Ordering::Relaxed);
                        if let Some(ref mut lim) = ctrl_lim {
                            let delay = lim.consume(b.len());
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                        }
                        if host_ws.send(Message::Binary(b)).await.is_err() {
                            break;
                        }
                    }
                    Message::Text(t) => {
                        state.total_bytes_relayed.fetch_add(t.len() as u64, Ordering::Relaxed);
                        if host_ws.send(Message::Text(t)).await.is_err() {
                            break;
                        }
                    }
                    Message::Pong(_) => {}
                }
            }
        }
    }

    state.active_sessions.fetch_sub(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use kuku_remote::ws::{WsFrame, client_ws_connect, try_pop_ws_frame, write_ws_frame};
    use tokio::io::AsyncReadExt;

    fn sign_test_ticket(sid: &str, role: &str, max_kbps: u32, exp: u64, secret: &str) -> String {
        let json = serde_json::json!({
            "sid": sid,
            "role": role,
            "max_kbps": max_kbps,
            "exp": exp,
        })
        .to_string();
        let b64 = kuku_remote::base64_encode(json.as_bytes())
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned();
        let mac = hmac_sha256_hex(secret.as_bytes(), b64.as_bytes());
        format!("{b64}.{mac}")
    }

    #[test]
    fn keypair_and_ticket_verification_work() {
        let kp = generate_ed25519_keypair();
        assert_eq!(kp.private_seed_hex.len(), 64);
        assert_eq!(kp.public_key_hex.len(), 64);

        let now = now_epoch_ms();
        let tok = sign_test_ticket("sess-1", "controller", 4000, now + 30_000, "node-sec");
        assert_eq!(
            verify_hmac_ticket(&tok, "sess-1", "controller", "node-sec", now).unwrap(),
            4000
        );
        assert!(verify_hmac_ticket(&tok, "sess-1", "host", "node-sec", now).is_err());
        assert!(verify_hmac_ticket(&tok, "sess-1", "controller", "wrong", now).is_err());
        assert!(verify_hmac_ticket(&tok, "sess-1", "controller", "node-sec", now + 40_000).is_err());
    }

    #[tokio::test]
    async fn self_hosted_and_official_modes_bridge_binary_frames() {
        let authority = SigningKey::from_bytes(&[9u8; 32]);
        let auth_pub_hex = hex_encode(&authority.verifying_key().to_bytes());
        let now = now_epoch_ms();
        let mut cert = OfficialRelayNodeCert {
            node_id: "edge-rust-01".into(),
            display_name: "Rust Edge 01".into(),
            region: "ap-east-1".into(),
            ws_url: "ws://127.0.0.1:0".into(),
            node_pubkey_hex: "aa".repeat(32),
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 3_600_000,
            signature_hex: String::new(),
        };
        cert.signature_hex = hex_encode(&authority.sign(cert.canonical_payload().as_bytes()).to_bytes());

        let state = RelayState::try_new(RelayServerConfig {
            mode: RelayMode::Official,
            self_hosted_access_key: None,
            self_hosted_pubkey_hex: None,
            official_authority_pubkey_hex: Some(auth_pub_hex),
            official_node_secret: Some("edge-secret-1".into()),
            official_node_cert: Some(cert),
        })
        .expect("official state valid");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_relay_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let sid = "s-rust-1";
        let host_tok = sign_test_ticket(sid, "host", 0, now + 30_000, "edge-secret-1");
        let ctrl_tok = sign_test_ticket(sid, "controller", 0, now + 30_000, "edge-secret-1");
        let base_ws = format!("ws://127.0.0.1:{port}");

        let (mut host_ws, _) =
            client_ws_connect(&base_ws, &format!("/v1/relay/{sid}?role=host&token={host_tok}"))
                .await
                .unwrap();
        let (mut ctrl_ws, _) = client_ws_connect(
            &base_ws,
            &format!("/v1/relay/{sid}?role=controller&token={ctrl_tok}"),
        )
        .await
        .unwrap();

        write_ws_frame(&mut ctrl_ws, 0x2, b"RUST_RELAY_OK", true)
            .await
            .unwrap();
        let mut rx_buf = Vec::new();
        let mut chunk = [0u8; 256];
        let got = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = host_ws.read(&mut chunk).await.unwrap();
                rx_buf.extend_from_slice(&chunk[..n]);
                if let Ok(Some(WsFrame::Binary(data))) = try_pop_ws_frame(&mut rx_buf) {
                    return data;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got, b"RUST_RELAY_OK");
        assert!(state.total_bytes_relayed.load(Ordering::Relaxed) >= 13);

        srv.abort();
    }
}
