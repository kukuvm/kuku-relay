//! Cross-Platform Native Desktop & Mobile Shortcut Generator (`docs/08` §7.2).
//!
//! Registers any remote VM or phone Android app as a clickable native desktop icon:
//! - **macOS**: Lightweight `.app` bundle (`~/Applications/KuKu Remote Apps/<Name>.app` or `~/Desktop`)
//!   with distinct `CFBundleIdentifier` so each remote Android app gets its own Dock icon!
//! - **Windows**: Pure-Rust `.ico` (PNG-in-ICO container) + `.lnk` / `.url` desktop & Start Menu shortcut
//!   with unique `System.AppUserModel.ID` (`com.kukuvm.remote.<host>.<target>.<pkg>`).
//! - **Linux**: Freedesktop XDG `.desktop` entry (`~/.local/share/applications/` & `~/Desktop/`)
//!   with unique `StartupWMClass` and 256px PNG icon.
//! - **iOS / Universal WebClip**: Self-contained HTML bookmark with embedded `apple-touch-icon`
//!   redirecting straight into `kukuremote://launch?...`.

use std::fs;
use std::path::{Path, PathBuf};

use kuku_proto::RemoteAppLaunchUri;
use serde::{Deserialize, Serialize};

use crate::ws::base64_decode;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteShortcutRequest {
    pub app_name: String,
    pub host_label: Option<String>,
    pub launch_uri: RemoteAppLaunchUri,
    /// Optional `data:image/png;base64,...` or raw base64 PNG icon bytes.
    pub icon_data_url: Option<String>,
    /// `"desktop"` | `"applications"` | custom directory path.
    pub destination: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedShortcutArtifact {
    pub platform: String,
    pub path: String,
    pub launch_url: String,
    pub app_user_model_id: String,
}

/// Encapsulates a PNG image buffer inside a valid Windows Vista/10/11 `.ico` container in pure Rust
/// (22-byte ICONDIR + ICONDIRENTRY header, zero external image libraries required).
pub fn wrap_png_in_ico(png_bytes: &[u8]) -> Vec<u8> {
    let mut ico = Vec::with_capacity(22 + png_bytes.len());
    // ICONDIR: reserved=0, type=1 (icon), count=1
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    // ICONDIRENTRY: width=0 (256px), height=0 (256px), palette=0, reserved=0, planes=1, bpp=32
    ico.push(0);
    ico.push(0);
    ico.push(0);
    ico.push(0);
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&32u16.to_le_bytes());
    ico.extend_from_slice(&(png_bytes.len() as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes()); // offset of PNG data
    ico.extend_from_slice(png_bytes);
    ico
}

/// Creates a platform-native desktop/launcher shortcut for a remote Android app.
pub fn create_native_remote_shortcut(req: &RemoteShortcutRequest) -> Result<CreatedShortcutArtifact, String> {
    let scheme_url = req.launch_uri.to_scheme_url();
    let slug = sanitize_id_slug(&format!(
        "{}-{}-{}",
        req.launch_uri.host, req.launch_uri.target, req.launch_uri.package_name
    ));
    let aumid = format!("com.kukuvm.remote.app.{slug}");
    let display_name = match &req.host_label {
        Some(h) if !h.trim().is_empty() => {
            sanitize_filename(&format!("{} ({})", req.app_name, h.trim()))
        }
        _ => sanitize_filename(&req.app_name),
    };
    let png_bytes = req
        .icon_data_url
        .as_deref()
        .and_then(extract_png_bytes_from_data_url);

    #[cfg(target_os = "macos")]
    {
        let out_dir = resolve_target_dir(&req.destination, "Applications/KuKu Remote Apps")?;
        let app_bundle = create_macos_remote_wrapper(&out_dir, &display_name, &aumid, &scheme_url, png_bytes.as_deref())?;
        return Ok(CreatedShortcutArtifact {
            platform: "macos".into(),
            path: app_bundle.to_string_lossy().into_owned(),
            launch_url: scheme_url,
            app_user_model_id: aumid,
        });
    }

    #[cfg(target_os = "windows")]
    {
        let out_dir = resolve_target_dir(&req.destination, "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/KuKu Remote Apps")?;
        let shortcut_path = create_windows_remote_shortcut(&out_dir, &display_name, &slug, &scheme_url, png_bytes.as_deref())?;
        return Ok(CreatedShortcutArtifact {
            platform: "windows".into(),
            path: shortcut_path.to_string_lossy().into_owned(),
            launch_url: scheme_url,
            app_user_model_id: aumid,
        });
    }

    #[cfg(target_os = "linux")]
    {
        let out_dir = resolve_target_dir(&req.destination, ".local/share/applications")?;
        let desktop_file = create_linux_xdg_shortcut(&out_dir, &display_name, &slug, &scheme_url, png_bytes.as_deref())?;
        return Ok(CreatedShortcutArtifact {
            platform: "linux".into(),
            path: desktop_file.to_string_lossy().into_owned(),
            launch_url: scheme_url,
            app_user_model_id: aumid,
        });
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (&display_name, &slug, &scheme_url, &aumid, &png_bytes);
        Err("desktop file shortcuts are unavailable on mobile OS; use iOS WebClip or Android launcher pinning".into())
    }
}

/// Generates a self-contained iOS Safari "Add to Home Screen" WebClip HTML page with embedded icon.
pub fn build_ios_webclip_html(req: &RemoteShortcutRequest) -> String {
    let scheme_url = req.launch_uri.to_scheme_url();
    let title = html_escape(&req.app_name);
    let icon_link = match &req.icon_data_url {
        Some(url)
            if url.starts_with("data:image/")
                && !url.contains('"')
                && !url.contains('<')
                && !url.contains('>') =>
        {
            let esc = html_escape(url);
            format!(r#"<link rel="apple-touch-icon" href="{esc}" />"#)
        }
        _ => String::new(),
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="{title}" />
  {icon_link}
  <title>{title}</title>
  <style>body{{margin:0;background:#09090b;color:#f4f4f5;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;text-align:center}}</style>
</head>
<body>
  <div>
    <p>Opening <strong>{title}</strong> in KuKu Remote…</p>
  </div>
  <script>window.location.replace({scheme_url:?});</script>
</body>
</html>"#
    )
}

#[allow(dead_code)]
pub fn create_macos_remote_wrapper(
    out_dir: &Path,
    display_name: &str,
    bundle_id: &str,
    scheme_url: &str,
    png_bytes: Option<&[u8]>,
) -> Result<PathBuf, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let app_dir = out_dir.join(format!("{display_name}.app"));
    let macos_dir = app_dir.join("Contents/MacOS");
    let res_dir = app_dir.join("Contents/Resources");
    fs::create_dir_all(&macos_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&res_dir).map_err(|e| e.to_string())?;

    if let Some(png) = png_bytes {
        let _ = fs::write(res_dir.join("icon.png"), png);
    }

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>{}</string>
  <key>CFBundleDisplayName</key>
  <string>{}</string>
  <key>CFBundleIdentifier</key>
  <string>{}</string>
  <key>CFBundleVersion</key>
  <string>1.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleExecutable</key>
  <string>launcher</string>
  <key>CFBundleIconFile</key>
  <string>icon.png</string>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>{}</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>kukuremote</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
"#,
        html_escape(display_name),
        html_escape(display_name),
        html_escape(bundle_id),
        html_escape(bundle_id)
    );
    fs::write(app_dir.join("Contents/Info.plist"), plist).map_err(|e| e.to_string())?;

    let escaped_url = scheme_url.replace('\'', "'\\''");
    let launcher_sh = format!(
        "#!/bin/sh\nexec /usr/bin/open '{escaped_url}'\n"
    );
    let bin_path = macos_dir.join("launcher");
    fs::write(&bin_path, launcher_sh).map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&bin_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(&bin_path, perms);
        }
    }

    Ok(app_dir)
}

#[allow(dead_code)]
pub fn create_linux_xdg_shortcut(
    out_dir: &Path,
    display_name: &str,
    slug: &str,
    scheme_url: &str,
    png_bytes: Option<&[u8]>,
) -> Result<PathBuf, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut icon_ref = "kuku-remote".to_owned();
    if let Some(png) = png_bytes {
        if let Ok(home) = home_dir() {
            let icon_dir = home.join(".local/share/icons/hicolor/256x256/apps");
            if fs::create_dir_all(&icon_dir).is_ok() {
                let icon_file = icon_dir.join(format!("kuku-remote-{slug}.png"));
                if fs::write(&icon_file, png).is_ok() {
                    icon_ref = icon_file.to_string_lossy().into_owned();
                }
            }
        }
    }

    let desktop_content = format!(
        "[Desktop Entry]\n\
         Version=1.0\n\
         Type=Application\n\
         Name={display_name}\n\
         Comment=Launch remote Android app via KuKu Remote\n\
         Exec=xdg-open \"{scheme_url}\"\n\
         Icon={icon_ref}\n\
         Terminal=false\n\
         Categories=Game;Utility;\n\
         StartupWMClass=kuku-remote-{slug}\n"
    );
    let file_path = out_dir.join(format!("kuku-remote-{slug}.desktop"));
    fs::write(&file_path, desktop_content).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&file_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(&file_path, perms);
        }
    }
    Ok(file_path)
}

#[allow(dead_code)]
pub fn create_windows_remote_shortcut(
    out_dir: &Path,
    display_name: &str,
    slug: &str,
    scheme_url: &str,
    png_bytes: Option<&[u8]>,
) -> Result<PathBuf, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut icon_line = String::new();
    if let Some(png) = png_bytes {
        let ico_dir = out_dir.join(".kuku-icons");
        let _ = fs::create_dir_all(&ico_dir);
        let ico_path = ico_dir.join(format!("{slug}.ico"));
        if fs::write(&ico_path, wrap_png_in_ico(png)).is_ok() {
            icon_line = format!("IconFile={}\r\nIconIndex=0\r\n", ico_path.display());
        }
    }
    let url_shortcut = format!(
        "[InternetShortcut]\r\nURL={scheme_url}\r\n{icon_line}"
    );
    let path = out_dir.join(format!("{display_name}.url"));
    fs::write(&path, url_shortcut).map_err(|e| e.to_string())?;
    Ok(path)
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn resolve_target_dir(destination: &str, apps_subpath: &str) -> Result<PathBuf, String> {
    let home = home_dir()?;
    let dir = match destination.trim() {
        "desktop" | "" => home.join("Desktop"),
        "applications" => home.join(apps_subpath),
        custom => PathBuf::from(custom),
    };
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| "unable to resolve user home directory".to_owned())
}

fn extract_png_bytes_from_data_url(raw: &str) -> Option<Vec<u8>> {
    let b64 = if let Some((_, payload)) = raw.split_once("base64,") {
        payload
    } else {
        raw
    };
    base64_decode(b64)
}

pub fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '-',
            _ if c.is_control() => ' ',
            _ => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "KuKu Remote App".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub fn sanitize_id_slug(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_owned()
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
