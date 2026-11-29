#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use kuku_proto::OfficialRelayNodeCert;
use kuku_relay::{
    RelayRuntimeOptions, RelayServerConfig, RelayState, generate_ed25519_keypair,
    load_persisted_runtime_state, now_epoch_ms, run_dynamic_relay_server,
};

fn cli_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

async fn shutdown_signal(state: Arc<RelayState>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    state.draining.store(true, Ordering::Relaxed);
    eprintln!("kuku-relay draining and shutting down gracefully...");
}

fn split_bind_host_port(bind: &str, default_host: &str, default_port: u16) -> (String, u16) {
    if let Ok(sock) = bind.parse::<std::net::SocketAddr>() {
        return (sock.ip().to_string(), sock.port());
    }
    if let Some((h, p)) = bind.rsplit_once(':') {
        if let Ok(port) = p.trim().parse::<u16>() {
            let clean_h = h.trim();
            return (
                if clean_h.is_empty() {
                    default_host.to_owned()
                } else {
                    clean_h.to_owned()
                },
                port,
            );
        }
    }
    (default_host.to_owned(), default_port)
}

#[cfg(target_os = "linux")]
fn tune_linux_relay_kernel_net() {
    let ensure_min_u64 = |path: &str, floor: u64| {
        let cur = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if cur < floor {
            let _ = std::fs::write(path, format!("{floor}\n"));
        }
    };
    // Unlock >= 16 MiB kernel socket buffer ceilings so `setsockopt(SO_RCVBUF/SO_SNDBUF, 8 MiB)`
    // is never silently clamped to Linux's 208 KB default during 1080p/144Hz keyframe bursts.
    ensure_min_u64("/proc/sys/net/core/rmem_max", 16 * 1024 * 1024);
    ensure_min_u64("/proc/sys/net/core/wmem_max", 16 * 1024 * 1024);
    ensure_min_u64("/proc/sys/net/core/netdev_max_backlog", 16_384);
    // Keep TCP cwnd warm across static-screen idle intervals and enable BBR + fq pacing if available.
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_mtu_probing", "1\n");
    let _ = std::fs::write("/proc/sys/net/core/default_qdisc", "fq\n");
    if std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .map(|s| s.split_whitespace().any(|c| c == "bbr"))
        .unwrap_or(true)
    {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_congestion_control", "bbr\n");
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: kuku-relay [--bind 0.0.0.0:17690] [--port 17690] [--keygen] [--version]\n\n\
             Official KuKu Cloud zero-copy high-concurrency managed edge relay. Environment:\n  \
             OFFICIAL_AUTHORITY_PUBKEY_HEX\n  \
             OFFICIAL_NODE_SECRET\n  \
             OFFICIAL_NODE_CERT_JSON\n  \
             CLOUD_HEARTBEAT_URL (optional, e.g. https://api.kukuvm.com/v1/relay/heartbeat)\n  \
             CLOUD_HEARTBEAT_TOKEN (optional, Bearer token from /v1/relay/enroll)\n  \
             RELAY_STATE_FILE (optional, default: /var/lib/kuku-relay/runtime-state.json if writable)\n  \
             RELAY_AUTO_UPDATE (default: true, verifies Ed25519 SignedRelayUpdateManifest)\n  \
             RELAY_MAX_SESSIONS (default: 2000)\n  \
             RELAY_MAX_BANDWIDTH_MBPS (default: 1000)"
        );
        return;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("kuku-relay {}", kuku_proto::KUKU_APP_DISPLAY_VERSION);
        return;
    }
    if args.iter().any(|a| a == "--keygen") {
        let kp = generate_ed25519_keypair();
        println!(
            "{}",
            serde_json::to_string_pretty(&kp).expect("serialize keypair")
        );
        return;
    }

    #[cfg(target_os = "linux")]
    tune_linux_relay_kernel_net();

    let env_host = std::env::var("RELAY_HOST").unwrap_or_else(|_| "0.0.0.0".to_owned());
    let env_port = cli_flag(&args, "--port")
        .or_else(|| cli_flag(&args, "-p"))
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_PORT").ok())
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(17690);

    let (bind_host, mut initial_port) = match cli_flag(&args, "--bind") {
        Some(b) => split_bind_host_port(b, &env_host, env_port),
        None => (env_host, env_port),
    };

    let state_file: Option<PathBuf> = std::env::var("RELAY_STATE_FILE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let default_dir = PathBuf::from("/var/lib/kuku-relay");
            default_dir.is_dir().then(|| default_dir.join("runtime-state.json"))
        });

    let persisted = state_file
        .as_deref()
        .and_then(load_persisted_runtime_state);
    if cli_flag(&args, "--bind").is_none() && cli_flag(&args, "--port").is_none() {
        if let Some(ref p) = persisted {
            if p.listen_port > 0 {
                initial_port = p.listen_port;
            }
        }
    }

    let official_authority_pubkey_hex = std::env::var("OFFICIAL_AUTHORITY_PUBKEY_HEX")
        .unwrap_or_else(|_| {
            eprintln!("FATAL: OFFICIAL_AUTHORITY_PUBKEY_HEX is required for official relay nodes");
            std::process::exit(1);
        });
    let official_node_secret = std::env::var("OFFICIAL_NODE_SECRET").unwrap_or_else(|_| {
        eprintln!("FATAL: OFFICIAL_NODE_SECRET is required for official relay nodes");
        std::process::exit(1);
    });
    let official_cert_raw = std::env::var("OFFICIAL_NODE_CERT_JSON").unwrap_or_else(|_| {
        eprintln!("FATAL: OFFICIAL_NODE_CERT_JSON is required for official relay nodes");
        std::process::exit(1);
    });
    let mut official_node_cert =
        serde_json::from_str::<OfficialRelayNodeCert>(official_cert_raw.trim()).unwrap_or_else(
            |e| {
                eprintln!("FATAL: invalid OFFICIAL_NODE_CERT_JSON: {e}");
                std::process::exit(1);
            },
        );
    if let Some(saved_cert) = persisted.as_ref().and_then(|p| p.cert.clone()) {
        if saved_cert.issued_at_ms >= official_node_cert.issued_at_ms
            && saved_cert
                .verify_with_authority_pubkey(&official_authority_pubkey_hex, now_epoch_ms())
                .is_ok()
        {
            official_node_cert = saved_cert;
        }
    }

    let max_sessions = std::env::var("RELAY_MAX_SESSIONS")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(2000);
    let max_bandwidth_mbps = std::env::var("RELAY_MAX_BANDWIDTH_MBPS")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(1000);
    let auto_update_enabled = std::env::var("RELAY_AUTO_UPDATE")
        .ok()
        .map(|s| !matches!(s.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
        .or_else(|| persisted.as_ref().and_then(|p| p.auto_update_enabled))
        .unwrap_or(true);
    let cloud_heartbeat_url = std::env::var("CLOUD_HEARTBEAT_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let cloud_heartbeat_token = std::env::var("CLOUD_HEARTBEAT_TOKEN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let cfg = RelayServerConfig {
        official_authority_pubkey_hex,
        official_node_secret,
        official_node_cert,
    };
    let opts = RelayRuntimeOptions {
        max_sessions,
        max_bandwidth_mbps,
        cloud_heartbeat_url: cloud_heartbeat_url.clone(),
        cloud_heartbeat_token,
        binary_version: env!("CARGO_PKG_VERSION").to_owned(),
        initial_listen_port: initial_port,
        state_file,
        auto_update_enabled,
        test_update_target_exe: None,
    };

    let state = RelayState::try_new_with_options(cfg, opts).unwrap_or_else(|e| {
        eprintln!("FATAL official relay configuration: {e}");
        std::process::exit(1);
    });
    let node_id = state.current_cert().node_id;
    println!(
        "kuku-relay v{} (official_managed, node_id={node_id}, max_sessions={max_sessions}, max_bw={max_bandwidth_mbps}Mbps, auto_update={auto_update_enabled}, heartbeat={}) listening on {bind_host}:{initial_port}",
        env!("CARGO_PKG_VERSION"),
        cloud_heartbeat_url.as_deref().unwrap_or("disabled")
    );
    let shutdown_state = Arc::clone(&state);
    run_dynamic_relay_server(
        &bind_host,
        initial_port,
        state,
        shutdown_signal(shutdown_state),
    )
    .await
    .expect("kuku-relay server error");
}
