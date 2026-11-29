//! Self-contained async RFC 6455 WebSocket framing & pure-Rust TLS (`wss://`) transport for `kuku-remote`.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;

const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_HTTP_HEADER_LINES: usize = 64;
const MAX_HTTP_HEADER_LINE_BYTES: usize = 8192;

static RUSTLS_CLIENT_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

pub(crate) fn rustls_client_config() -> io::Result<Arc<rustls::ClientConfig>> {
    if let Some(cfg) = RUSTLS_CLIENT_CONFIG.get() {
        return Ok(cfg.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TLS protocol config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let arc = Arc::new(config);
    let _ = RUSTLS_CLIENT_CONFIG.set(arc.clone());
    Ok(arc)
}

/// Pure-Rust `rustls::ClientConfig` (bundled `webpki-roots` + `ring`, HTTP/1.1 ALPN) for `reqwest`
/// on Android where `rustls-platform-verifier-android` is not JVM-initialized by Tauri.
pub(crate) fn rustls_http_client_config() -> io::Result<rustls::ClientConfig> {
    let mut cfg = (*rustls_client_config()?).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Unified WebSocket byte stream supporting plain `ws://` TCP and `wss://` TLS connections.
pub enum WsStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            WsStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            WsStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            WsStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            WsStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut String,
) -> io::Result<usize> {
    out.clear();
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let slice = &buf[..=pos];
            if total + slice.len() > MAX_HTTP_HEADER_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP upgrade header line exceeds limit",
                ));
            }
            let chunk = std::str::from_utf8(slice).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP header")
            })?;
            out.push_str(chunk);
            total += slice.len();
            reader.consume(pos + 1);
            return Ok(total);
        }
        let len = buf.len();
        if total + len > MAX_HTTP_HEADER_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP upgrade header line exceeds limit",
            ));
        }
        let chunk = std::str::from_utf8(buf).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP header")
        })?;
        out.push_str(chunk);
        total += len;
        reader.consume(len);
    }
}

/// Performs an HTTP/1.1 WebSocket server upgrade handshake and returns `(request_path, raw_stream)`.
pub async fn accept_ws_upgrade(stream: TcpStream) -> io::Result<(String, TcpStream)> {
    configure_low_latency_tcp(&stream);
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let first_n = tokio::time::timeout(
        Duration::from_secs(10),
        read_bounded_line(&mut reader, &mut req_line),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket handshake timed out"))??;
    if first_n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty HTTP request"));
    }
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();

    let mut ws_key: Option<String> = None;
    for _ in 0..MAX_HTTP_HEADER_LINES {
        let mut line = String::new();
        let n = tokio::time::timeout(
            Duration::from_secs(10),
            read_bounded_line(&mut reader, &mut line),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket handshake timed out"))??;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v.trim().to_owned());
            }
        }
    }

    let mut raw = reader.into_inner();
    let Some(key) = ws_key else {
        let _ = raw
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing Sec-WebSocket-Key"));
    };

    let accept = compute_ws_accept_key(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    raw.write_all(resp.as_bytes()).await?;
    raw.flush().await?;
    Ok((path, raw))
}

fn strip_port_for_sni(authority: &str) -> &str {
    if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(authority)
    } else if authority.matches(':').count() == 1 {
        authority.split(':').next().unwrap_or(authority)
    } else {
        authority
    }
}

/// Parses either `host:port`, `ws://host[:port]/path?query`, or `wss://host[:port]/path?query`.
pub fn parse_ws_endpoint(target: &str, default_path: &str) -> io::Result<(String, String, String)> {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, default_path),
        };
        let has_port = if authority.starts_with('[') {
            authority.contains("]:")
        } else {
            authority.contains(':')
        };
        let tcp_addr = if has_port {
            authority.to_owned()
        } else {
            format!("{authority}:443")
        };
        return Ok((tcp_addr, authority.to_owned(), path_and_query.to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, default_path),
        };
        let has_port = if authority.starts_with('[') {
            authority.contains("]:")
        } else {
            authority.contains(':')
        };
        let tcp_addr = if has_port {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        return Ok((tcp_addr, authority.to_owned(), path_and_query.to_owned()));
    }
    Ok((trimmed.to_owned(), trimmed.to_owned(), default_path.to_owned()))
}

/// Returns true when the IP belongs to a private/loopback LAN network (eligible for LAN FPS tiers).
pub fn is_private_lan_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

static DNS_CACHE: OnceLock<RwLock<HashMap<String, (Vec<SocketAddr>, Instant)>>> = OnceLock::new();

fn promote_winning_addr(tcp_addr: &str, winner: SocketAddr) {
    let cache = DNS_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(mut g) = cache.write() {
        if let Some((addrs, _)) = g.get_mut(tcp_addr) {
            if let Some(pos) = addrs.iter().position(|&a| a == winner) {
                if pos > 0 {
                    addrs.remove(pos);
                    addrs.insert(0, winner);
                }
            } else {
                addrs.insert(0, winner);
            }
        }
    }
}

pub(crate) fn configure_low_latency_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    let _ = sock_ref.set_send_buffer_size(2 * 1024 * 1024);
    let _ = sock_ref.set_recv_buffer_size(2 * 1024 * 1024);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

/// Fast 8-byte word XOR for RFC 6455 WebSocket payload masking/unmasking (~8x faster on video frames).
#[inline]
pub(crate) fn xor_mask_in_place(data: &mut [u8], mask: [u8; 4]) {
    let mask64 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut chunks = data.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let w = u64::from_ne_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        chunk.copy_from_slice(&(w ^ mask64).to_ne_bytes());
    }
    for (i, b) in chunks.into_remainder().iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

/// Resolves `tcp_addr` (120s cached with winning-IP promotion) and races IPv4/IPv6 candidates
/// concurrently (Happy Eyeballs) so dead addresses never stall connection setup sequentially.
async fn fast_tcp_connect(tcp_addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    if let Ok(sock_addr) = tcp_addr.parse::<SocketAddr>() {
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(sock_addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket TCP connect timed out"))??;
        configure_low_latency_tcp(&tcp);
        return Ok(tcp);
    }

    let cached_addrs = DNS_CACHE
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read()
        .ok()
        .and_then(|g| {
            g.get(tcp_addr)
                .filter(|(_, ts)| ts.elapsed() < Duration::from_secs(120))
                .map(|(addrs, _)| addrs.clone())
        });

    let addrs = if let Some(list) = cached_addrs {
        list
    } else {
        let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host(tcp_addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??;
        let mut resolved: Vec<SocketAddr> = lookup.collect();
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no resolved addresses for {tcp_addr}"),
            ));
        }
        // Prefer IPv4 first when dual-stack latency is similar to avoid broken IPv6 blackholes.
        resolved.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
        let cache = DNS_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
        if let Ok(mut g) = cache.write() {
            if g.len() > 256 {
                g.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(120));
            }
            g.insert(tcp_addr.to_owned(), (resolved.clone(), Instant::now()));
        }
        resolved
    };

    let addr_key = tcp_addr.to_owned();
    tokio::time::timeout(timeout, async move {
        let mut set: tokio::task::JoinSet<(SocketAddr, io::Result<TcpStream>)> =
            tokio::task::JoinSet::new();
        let mut iter = addrs.into_iter().take(6);
        if let Some(first) = iter.next() {
            set.spawn(async move { (first, TcpStream::connect(first).await) });
        }
        let rest: Vec<SocketAddr> = iter.collect();
        if !rest.is_empty() {
            // Brief 25ms head-start for primary/winning address, then race all remaining candidates concurrently.
            let stagger = tokio::time::sleep(Duration::from_millis(25));
            tokio::pin!(stagger);
            let mut rest_launched = false;
            loop {
                tokio::select! {
                    biased;
                    joined = set.join_next(), if !set.is_empty() => {
                        if let Some(Ok((winner, Ok(stream)))) = joined {
                            set.abort_all();
                            promote_winning_addr(&addr_key, winner);
                            configure_low_latency_tcp(&stream);
                            return Ok(stream);
                        }
                        if !rest_launched {
                            rest_launched = true;
                            for addr in &rest {
                                let a = *addr;
                                set.spawn(async move { (a, TcpStream::connect(a).await) });
                            }
                        } else if set.is_empty() {
                            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "all resolved endpoints unreachable"));
                        }
                    }
                    _ = &mut stagger, if !rest_launched => {
                        rest_launched = true;
                        for addr in &rest {
                            let a = *addr;
                            set.spawn(async move { (a, TcpStream::connect(a).await) });
                        }
                    }
                }
            }
        }
        while let Some(res) = set.join_next().await {
            if let Ok((winner, Ok(stream))) = res {
                set.abort_all();
                promote_winning_addr(&addr_key, winner);
                configure_low_latency_tcp(&stream);
                return Ok(stream);
            }
        }
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "TCP connect failed"))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket TCP connect timed out"))?
}

/// Performs an HTTP/1.1 WebSocket client upgrade handshake (with native TLS for `wss://`).
pub async fn client_ws_connect(addr_or_ws_url: &str, default_path: &str) -> io::Result<(WsStream, Vec<u8>)> {
    let use_tls = addr_or_ws_url.trim().starts_with("wss://");
    let (tcp_addr, host_hdr, path) = parse_ws_endpoint(addr_or_ws_url, default_path)?;
    let tcp = fast_tcp_connect(&tcp_addr, Duration::from_secs(6)).await?;

    let stream = if use_tls {
        let tls_cfg = rustls_client_config()?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let sni_host = strip_port_for_sni(&host_hdr).to_owned();
        let server_name = ServerName::try_from(sni_host).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TLS host: {e}"))
        })?;
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(6),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WSS TLS handshake timed out"))?
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, format!("TLS handshake failed: {e}")))?;
        WsStream::Tls(Box::new(tls_stream))
    } else {
        WsStream::Plain(tcp)
    };

    let nonce_bytes = uuid::Uuid::new_v4().into_bytes();
    let key = base64_encode(&nonce_bytes);
    let expected_accept = compute_ws_accept_key(&key);

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         User-Agent: KuKuRemote/0.1.0\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {key}\r\n\r\n"
    );

    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(req.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let mut status_line = String::new();
    let status_n = tokio::time::timeout(
        Duration::from_secs(10),
        read_bounded_line(&mut reader, &mut status_line),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket upgrade response timeout"))??;
    if status_n == 0 || !status_line.contains("101") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("WebSocket upgrade rejected: {}", status_line.trim()),
        ));
    }

    let mut got_accept = None;
    for _ in 0..MAX_HTTP_HEADER_LINES {
        let mut line = String::new();
        let n = tokio::time::timeout(
            Duration::from_secs(10),
            read_bounded_line(&mut reader, &mut line),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket header timeout"))??;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                got_accept = Some(v.trim().to_owned());
            }
        }
    }

    if got_accept.as_deref() != Some(expected_accept.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Sec-WebSocket-Accept mismatch",
        ));
    }

    let leftover = reader.buffer().to_vec();
    let raw = reader.into_inner();
    Ok((raw, leftover))
}

/// Writes an unmasked server-to-client WebSocket frame or CSPRNG-masked client-to-server frame.
pub async fn write_ws_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    mask_client: bool,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask_client { 0x80u8 } else { 0x00u8 };

    if payload.len() < 126 {
        header.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }

    if mask_client {
        let mask: [u8; 4] = rand::random();
        header.extend_from_slice(&mask);
        let mut frame = Vec::with_capacity(header.len() + payload.len());
        frame.extend_from_slice(&header);
        let payload_start = frame.len();
        frame.extend_from_slice(payload);
        xor_mask_in_place(&mut frame[payload_start..], mask);
        writer.write_all(&frame).await?;
    } else if payload.len() <= 256 * 1024 {
        let mut frame = Vec::with_capacity(header.len() + payload.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(payload);
        writer.write_all(&frame).await?;
    } else {
        writer.write_all(&header).await?;
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

/// Attempts to decode one complete WebSocket frame from `buf`, draining consumed bytes.
/// Supports fragmented continuation frames (`!fin` + `opcode == 0x0`) when all fragments are in `buf`.
pub fn try_pop_ws_frame(buf: &mut Vec<u8>) -> io::Result<Option<WsFrame>> {
    let mut frag = None;
    try_pop_ws_frame_stateful(buf, &mut frag)
}

/// Stateful RFC 6455 frame decoder that accumulates fragmented continuation frames across multiple reads.
pub fn try_pop_ws_frame_stateful(
    buf: &mut Vec<u8>,
    frag: &mut Option<(u8, Vec<u8>)>,
) -> io::Result<Option<WsFrame>> {
    loop {
        if buf.len() < 2 {
            return Ok(None);
        }
        let fin = (buf[0] & 0x80) != 0;
        let opcode = buf[0] & 0x0f;
        let masked = (buf[1] & 0x80) != 0;
        let mut payload_len = (buf[1] & 0x7f) as usize;
        let mut offset = 2usize;

        if payload_len == 126 {
            if buf.len() < 4 {
                return Ok(None);
            }
            payload_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            offset = 4;
        } else if payload_len == 127 {
            if buf.len() < 10 {
                return Ok(None);
            }
            let len64 = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if len64 > MAX_WS_FRAME_BYTES as u64 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame too large"));
            }
            payload_len = len64 as usize;
            offset = 10;
        }

        if payload_len > MAX_WS_FRAME_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame too large"));
        }

        let mask_len = if masked { 4 } else { 0 };
        let total = offset + mask_len + payload_len;
        if buf.len() < total {
            return Ok(None);
        }

        let mut payload = vec![0u8; payload_len];
        if masked {
            let mask = [buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]];
            let start = offset + 4;
            payload.copy_from_slice(&buf[start..start + payload_len]);
            xor_mask_in_place(&mut payload, mask);
        } else {
            payload.copy_from_slice(&buf[offset..offset + payload_len]);
        }
        buf.drain(..total);

        // Control frames (0x8..=0xA) can arrive interleaved between fragments per RFC 6455.
        match opcode {
            0x8 => return Ok(Some(WsFrame::Close)),
            0x9 => return Ok(Some(WsFrame::Ping(payload))),
            0xA => return Ok(Some(WsFrame::Pong(payload))),
            0x0 => {
                let Some((orig_op, mut acc)) = frag.take() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected continuation frame without initial fragment",
                    ));
                };
                if acc.len().saturating_add(payload.len()) > MAX_WS_FRAME_BYTES {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "fragmented WebSocket frame too large"));
                }
                acc.extend_from_slice(&payload);
                if fin {
                    return decode_completed_data_frame(orig_op, acc).map(Some);
                }
                *frag = Some((orig_op, acc));
            }
            0x1 | 0x2 => {
                if !fin {
                    if frag.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "interleaved non-control fragmented frame",
                        ));
                    }
                    *frag = Some((opcode, payload));
                    continue;
                }
                return decode_completed_data_frame(opcode, payload).map(Some);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported WebSocket opcode 0x{opcode:x}"),
                ));
            }
        }
    }
}

fn decode_completed_data_frame(opcode: u8, payload: Vec<u8>) -> io::Result<WsFrame> {
    match opcode {
        0x1 => {
            let txt = String::from_utf8(payload).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in WebSocket text frame")
            })?;
            Ok(WsFrame::Text(txt))
        }
        0x2 => Ok(WsFrame::Binary(payload)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported WebSocket opcode 0x{opcode:x}"),
        )),
    }
}

pub fn compute_ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_MAGIC_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_MAGIC_GUID.as_bytes());
    base64_encode(&sha1_digest(&input))
}

pub fn compute_ws_accept_key_compat(client_key: &str) -> String {
    compute_ws_accept_key(client_key)
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_word_xor_mask_matches_rfc6455_across_lengths() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in [0usize, 1, 3, 4, 7, 8, 15, 16, 33, 1027] {
            let orig: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let expected: Vec<u8> = orig
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ mask[i & 3])
                .collect();
            let mut got = orig.clone();
            xor_mask_in_place(&mut got, mask);
            assert_eq!(got, expected, "mismatch at len {len}");
            // Self-inverse check
            xor_mask_in_place(&mut got, mask);
            assert_eq!(got, orig, "inverse mismatch at len {len}");
        }
    }
}
