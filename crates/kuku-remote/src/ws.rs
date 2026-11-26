//! Self-contained async RFC 6455 WebSocket framing & base64 codec for `kuku-remote`.
//!
//! Keeps `crates/kuku-remote` 100% portable across Windows, Linux, macOS, iOS, and Android
//! with zero external C/TLS/tungstenite dependencies.

use std::io;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

/// Performs an HTTP/1.1 WebSocket server upgrade handshake and returns `(request_path, raw_stream)`.
pub async fn accept_ws_upgrade(stream: TcpStream) -> io::Result<(String, TcpStream)> {
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty HTTP request"));
    }
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();

    let mut ws_key: Option<String> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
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

/// Parses either `host:port` or `ws://host:port/path?query` into `(tcp_addr, http_host, ws_path)`.
pub fn parse_ws_endpoint(target: &str, default_path: &str) -> io::Result<(String, String, String)> {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, default_path),
        };
        let tcp_addr = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        return Ok((tcp_addr, authority.to_owned(), path_and_query.to_owned()));
    }
    if trimmed.starts_with("wss://") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "wss:// requires external TLS terminator or https reverse proxy; use ws:// or LAN address in local mesh",
        ));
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

/// Performs an HTTP/1.1 WebSocket client upgrade handshake against `addr_or_ws_url` and `default_path`.
pub async fn client_ws_connect(addr_or_ws_url: &str, default_path: &str) -> io::Result<(TcpStream, Vec<u8>)> {
    let (tcp_addr, host_hdr, path) = parse_ws_endpoint(addr_or_ws_url, default_path)?;
    let stream = TcpStream::connect(&tcp_addr).await?;
    let _ = stream.set_nodelay(true);
    let nonce_bytes = uuid::Uuid::new_v4().into_bytes();
    let key = base64_encode(&nonce_bytes);
    let expected_accept = compute_ws_accept_key(&key);

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {key}\r\n\r\n"
    );

    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(req.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await? == 0 || !status_line.contains("101") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("WebSocket upgrade rejected: {}", status_line.trim()),
        ));
    }

    let mut got_accept = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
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

/// Writes an unmasked server-to-client WebSocket frame or masked client-to-server WebSocket frame.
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
        let mask: [u8; 4] = [0x53, 0x9a, 0x3c, 0xe7];
        header.extend_from_slice(&mask);
        writer.write_all(&header).await?;
        let mut masked = vec![0u8; payload.len()];
        for (i, &b) in payload.iter().enumerate() {
            masked[i] = b ^ mask[i & 3];
        }
        writer.write_all(&masked).await?;
    } else {
        writer.write_all(&header).await?;
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

/// Attempts to decode one complete WebSocket frame from `buf`, draining consumed bytes.
pub fn try_pop_ws_frame(buf: &mut Vec<u8>) -> io::Result<Option<WsFrame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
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
        for (i, &b) in buf[start..start + payload_len].iter().enumerate() {
            payload[i] = b ^ mask[i & 3];
        }
    } else {
        payload.copy_from_slice(&buf[offset..offset + payload_len]);
    }
    buf.drain(..total);

    let frame = match opcode {
        0x1 => WsFrame::Text(String::from_utf8_lossy(&payload).into_owned()),
        0x2 => WsFrame::Binary(payload),
        0x8 => WsFrame::Close,
        0x9 => WsFrame::Ping(payload),
        0xA => WsFrame::Pong(payload),
        _ => WsFrame::Binary(payload),
    };
    Ok(Some(frame))
}

pub fn compute_ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_MAGIC_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_MAGIC_GUID.as_bytes());
    base64_encode(&sha1_digest(&input))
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
