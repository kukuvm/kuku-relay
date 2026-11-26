//! `kukuremote://launch?...` and `https://remote.kukuvm.com/launch?...` URI builder & parser
//! (`docs/08-KUKU-REMOTE-ARCHITECTURE.md` §7.1).

use serde::{Deserialize, Serialize};

/// Parsed cross-platform remote seamless app launch descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAppLaunchUri {
    /// Host endpoint identifier or `ip:port` address (e.g. `"192.168.1.20:17582"` or mesh `host_id`).
    pub host: String,
    /// Target `vm_id` on a `KuKuVM` host or `device_id` of an Android phone agent.
    pub target: String,
    /// Android package name (e.g. `"com.miHoYo.hkrpg"`).
    pub package_name: String,
    /// `"portrait"` or `"landscape"`.
    pub orientation: Option<String>,
    /// Opens in chrome-free single-app window when `true`.
    pub standalone: bool,
    /// Display title for native OS window chrome.
    pub title: Option<String>,
    /// Optional host connection token / PIN hash hint when launched from a local desktop shortcut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
}

impl RemoteAppLaunchUri {
    /// Formats a canonical `kukuremote://launch?...` deep-link URL.
    pub fn to_scheme_url(&self) -> String {
        let mut parts = vec![
            format!("host={}", percent_encode(&self.host)),
            format!("target={}", percent_encode(&self.target)),
            format!("pkg={}", percent_encode(&self.package_name)),
            format!("standalone={}", if self.standalone { "1" } else { "0" }),
        ];
        if let Some(ref ori) = self.orientation {
            parts.push(format!("orientation={}", percent_encode(ori)));
        }
        if let Some(ref title) = self.title {
            if !title.trim().is_empty() {
                parts.push(format!("title={}", percent_encode(title)));
            }
        }
        if let Some(ref addr) = self.addr {
            if !addr.trim().is_empty() {
                parts.push(format!("addr={}", percent_encode(addr)));
            }
        }
        format!("kukuremote://launch?{}", parts.join("&"))
    }

    /// Formats an HTTPS Universal Link (`https://remote.kukuvm.com/launch?...`) for iOS WebClip / Safari.
    pub fn to_universal_link(&self) -> String {
        self.to_scheme_url()
            .replacen("kukuremote://launch?", "https://remote.kukuvm.com/launch?", 1)
    }

    /// Parses either `kukuremote://launch?...` or `https://remote.kukuvm.com/launch?...`.
    pub fn parse(raw: &str) -> Option<Self> {
        let query = if let Some(rest) = raw.strip_prefix("kukuremote://") {
            let (route, q) = rest.split_once('?')?;
            if route.trim_end_matches('/') != "launch" {
                return None;
            }
            q
        } else if let Some(rest) = raw
            .strip_prefix("https://remote.kukuvm.com/")
            .or_else(|| raw.strip_prefix("http://remote.kukuvm.com/"))
        {
            let (route, q) = rest.split_once('?')?;
            if route.trim_end_matches('/') != "launch" {
                return None;
            }
            q
        } else {
            return None;
        };

        let mut host = None;
        let mut target = None;
        let mut pkg = None;
        let mut orientation = None;
        let mut standalone = true;
        let mut title = None;
        let mut addr = None;

        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let decoded = percent_decode(v);
            match k {
                "host" if !decoded.trim().is_empty() => host = Some(decoded),
                "target" | "vm" if !decoded.trim().is_empty() => target = Some(decoded),
                "pkg" if is_safe_package_name(&decoded) => pkg = Some(decoded),
                "orientation" => orientation = normalize_orientation(&decoded),
                "standalone" => standalone = decoded != "0" && !decoded.eq_ignore_ascii_case("false"),
                "title" if !decoded.trim().is_empty() => title = Some(decoded),
                "addr" if !decoded.trim().is_empty() => addr = Some(decoded),
                _ => {}
            }
        }

        Some(Self {
            host: host?,
            target: target?,
            package_name: pkg?,
            orientation,
            standalone,
            title,
            addr,
        })
    }
}

pub fn is_safe_package_name(pkg: &str) -> bool {
    !pkg.is_empty()
        && pkg.len() <= 180
        && pkg.contains('.')
        && !pkg.starts_with('.')
        && !pkg.ends_with('.')
        && pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn normalize_orientation(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "portrait" | "p" | "vertical" => Some("portrait".to_owned()),
        "landscape" | "l" | "horizontal" => Some("landscape".to_owned()),
        _ => None,
    }
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            b => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
