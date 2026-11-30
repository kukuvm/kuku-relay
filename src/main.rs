#![forbid(unsafe_code)]

use std::net::SocketAddr;

use axum::serve::ListenerExt;
use kuku_relay::{
    PROTOCOL_VERSION, RelayConfig, RelayState, bind_random_high_port_sync,
    bind_tuned_addr_str_sync, bind_tuned_udp_socket, build_router, detect_primary_local_ip,
    generate_access_key, generate_ed25519_keypair, spawn_udp_relay, tune_accepted_tcp_stream,
    validate_access_key,
};

fn cli_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

#[cfg(target_os = "linux")]
fn tune_linux_kernel_net() {
    let ensure_min_u64 = |path: &str, floor: u64| {
        let cur = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if cur < floor {
            let _ = std::fs::write(path, format!("{floor}\n"));
        }
    };
    ensure_min_u64("/proc/sys/net/core/rmem_max", 16 * 1024 * 1024);
    ensure_min_u64("/proc/sys/net/core/wmem_max", 16 * 1024 * 1024);
    ensure_min_u64("/proc/sys/net/core/netdev_max_backlog", 16_384);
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

async fn shutdown_signal() {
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
    eprintln!("kuku-relay shutting down gracefully...");
}

fn print_startup_banner(
    bind_addr: SocketAddr,
    public_host: &str,
    public_port_override: Option<u16>,
    access_key: &str,
    pubkey_hex: Option<&str>,
    max_sessions: usize,
) {
    let listen_port = bind_addr.port();
    let external_port = public_port_override.filter(|&p| p > 0).unwrap_or(listen_port);
    let display_ip = match public_host.trim() {
        "" | "0.0.0.0" | "::" => detect_primary_local_ip(),
        other => other.to_owned(),
    };
    let endpoint = format!("ws://{display_ip}:{external_port}");
    let sessions_label = if max_sessions == 0 {
        "Unlimited".to_owned()
    } else {
        max_sessions.to_string()
    };

    println!();
    println!("========================================================================");
    println!("  KuKu Relay v{} - Ready", env!("CARGO_PKG_VERSION"));
    println!("========================================================================");
    println!();
    println!("  Status          : Running (Dual-Channel TCP/WS + KRP-UDP)");
    println!("  Protocol        : v{PROTOCOL_VERSION} (End-to-End Encrypted X25519 + ChaCha20-Poly1305)");
    println!("  Listen Address  : {bind_addr}");
    println!("  Session Limit   : {sessions_label}");
    if external_port != listen_port {
        println!("  NAT Port Map    : {display_ip}:{external_port} -> {bind_addr}");
    }
    println!();
    println!("------------------------------------------------------------------------");
    println!("  Client Configuration");
    println!("------------------------------------------------------------------------");
    println!();
    println!("  Server URL      : {endpoint}");
    println!("  Host:Port       : {display_ip}:{external_port}");
    println!("  Access Key      : {access_key}");
    if let Some(pk) = pubkey_hex {
        println!("  Public Key      : {pk}");
    }
    println!();
    println!("  Health Check    : http://{display_ip}:{external_port}/healthz");
    println!();
    println!("========================================================================");
    println!();
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if has_flag(&args, "--help") || has_flag(&args, "-h") {
        println!(
            "Usage: kuku-relay [OPTIONS]\n\n\
             Options:\n  \
               --port, -p <PORT>        TCP/UDP listen port (or RELAY_PORT; default: random 10000-50000)\n  \
               --public-port <PORT>     External NAT mapped port shown in Server URL (or RELAY_PUBLIC_PORT)\n  \
               --bind <HOST:PORT>       Explicit bind address (overrides --port)\n  \
               --key, --access-key, -k  Shared Access Key >= 8 chars (or KUKU_RELAY_KEY / SELF_HOSTED_ACCESS_KEY)\n  \
               --public-ip <HOST>       Public IP or domain displayed in connection summary (or RELAY_PUBLIC_IP)\n  \
               --pubkey <HEX>           Optional 64-hex Ed25519 public key fingerprint (or KUKU_RELAY_PUBKEY)\n  \
               --max-sessions <N>       Optional concurrent session ceiling (0 = unlimited, default: 0)\n  \
               --trust-proxy            Honor X-Forwarded-For / X-Real-IP from local reverse proxies\n  \
               --keygen                 Generate an Ed25519 keypair JSON and exit\n  \
               --version, -V            Print version and exit\n  \
               --help, -h               Show this help message"
        );
        return;
    }
    if has_flag(&args, "--version") || has_flag(&args, "-V") {
        println!("kuku-relay {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if has_flag(&args, "--keygen") {
        let kp = generate_ed25519_keypair();
        println!(
            "{}",
            serde_json::to_string_pretty(&kp).expect("serialize keypair")
        );
        return;
    }
    if has_flag(&args, "--no-auth") {
        eprintln!("FATAL: unauthenticated mode is disabled. Please configure an Access Key (>= 8 chars).");
        std::process::exit(1);
    }

    #[cfg(target_os = "linux")]
    tune_linux_kernel_net();

    let host = std::env::var("RELAY_HOST").unwrap_or_else(|_| "0.0.0.0".to_owned());
    let explicit_port = cli_flag(&args, "--port")
        .or_else(|| cli_flag(&args, "-p"))
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_PORT").ok())
        .or_else(|| std::env::var("PORT").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let public_port_override = cli_flag(&args, "--public-port")
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_PUBLIC_PORT").ok())
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0);

    let std_listener = if let Some(bind_arg) = cli_flag(&args, "--bind") {
        bind_tuned_addr_str_sync(bind_arg).unwrap_or_else(|e| {
            eprintln!("FATAL: failed to bind {bind_arg}: {e}");
            std::process::exit(1);
        })
    } else if let Some(port_str) = explicit_port {
        let bind_addr = format!("{host}:{port_str}");
        bind_tuned_addr_str_sync(&bind_addr).unwrap_or_else(|e| {
            eprintln!("FATAL: failed to bind {bind_addr}: {e}");
            std::process::exit(1);
        })
    } else {
        bind_random_high_port_sync(&host).unwrap_or_else(|e| {
            eprintln!("FATAL: failed to bind random port on {host}: {e}");
            std::process::exit(1);
        })
    };
    let local_addr = std_listener
        .local_addr()
        .expect("failed to query bound address");

    let raw_key = cli_flag(&args, "--key")
        .or_else(|| cli_flag(&args, "--access-key"))
        .or_else(|| cli_flag(&args, "-k"))
        .map(str::to_owned)
        .or_else(|| std::env::var("KUKU_RELAY_KEY").ok())
        .or_else(|| std::env::var("SELF_HOSTED_ACCESS_KEY").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(generate_access_key);

    let access_key = validate_access_key(Some(&raw_key)).unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let server_pubkey_hex = cli_flag(&args, "--pubkey")
        .map(str::to_owned)
        .or_else(|| std::env::var("KUKU_RELAY_PUBKEY").ok())
        .or_else(|| std::env::var("SELF_HOSTED_PUBKEY_HEX").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let max_sessions = cli_flag(&args, "--max-sessions")
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_MAX_SESSIONS").ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);

    let trust_proxy = has_flag(&args, "--trust-proxy")
        || std::env::var("RELAY_TRUST_PROXY")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

    let public_ip = cli_flag(&args, "--public-ip")
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_PUBLIC_IP").ok())
        .unwrap_or_default();

    let state = RelayState::try_new(RelayConfig {
        access_key: Some(access_key.clone()),
        server_pubkey_hex: server_pubkey_hex.clone(),
        max_sessions,
        trust_proxy,
    })
    .unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let (udp_stop_tx, udp_stop_rx) = tokio::sync::watch::channel(false);
    #[cfg(unix)]
    let udp_worker_count: usize = if local_addr.port() > 0 {
        std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4)
    } else {
        1
    };
    #[cfg(not(unix))]
    let udp_worker_count: usize = 1;
    let mut udp_handles = Vec::with_capacity(udp_worker_count);
    for worker_idx in 0..udp_worker_count {
        match bind_tuned_udp_socket(local_addr) {
            Ok(udp) => {
                udp_handles.push(spawn_udp_relay(
                    udp,
                    std::sync::Arc::clone(&state),
                    udp_stop_rx.clone(),
                ));
            }
            Err(_) if worker_idx > 0 => break,
            Err(_) => break,
        }
    }
    let app = build_router(state);
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .expect("failed to convert std listener to tokio listener");

    print_startup_banner(
        local_addr,
        &public_ip,
        public_port_override,
        &access_key,
        server_pubkey_hex.as_deref(),
        max_sessions,
    );

    axum::serve(
        listener.tap_io(tune_accepted_tcp_stream),
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = udp_stop_tx.send(true);
    })
    .await
    .expect("kuku-relay server error");
    for uh in udp_handles {
        uh.abort();
    }
}
