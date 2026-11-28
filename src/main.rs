#![forbid(unsafe_code)]

use std::net::SocketAddr;

use axum::serve::ListenerExt;
use kuku_relay::{
    PROTOCOL_VERSION, SelfHostedConfig, SelfHostedRelayState, bind_random_high_port_sync,
    bind_tuned_addr_str_sync, bind_tuned_udp_socket, build_router, detect_primary_local_ip,
    generate_access_key, generate_ed25519_keypair, spawn_self_hosted_udp_relay,
    tune_accepted_tcp_stream, validate_access_key,
};

fn cli_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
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
    eprintln!("kuku-self-hosted-relay shutting down gracefully...");
}

fn print_startup_banner(
    bind_addr: SocketAddr,
    public_host: &str,
    public_port_override: Option<u16>,
    access_key: &str,
    pubkey_hex: Option<&str>,
) {
    let listen_port = bind_addr.port();
    let external_port = public_port_override.filter(|&p| p > 0).unwrap_or(listen_port);
    let display_ip = match public_host.trim() {
        "" | "0.0.0.0" | "::" => detect_primary_local_ip(),
        other => other.to_owned(),
    };
    let endpoint = format!("ws://{display_ip}:{external_port}");

    println!();
    println!("========================================================================");
    println!("  KuKu Self-Hosted Relay - Ready");
    println!("========================================================================");
    println!();
    println!("  Status          : Running (Zero-Copy / Mandatory Key / Zero Telemetry)");
    println!("  Protocol        : v{PROTOCOL_VERSION} (E2EE X25519 + ChaCha20-Poly1305)");
    println!("  Listen Address  : {bind_addr}");
    if external_port != listen_port {
        println!("  NAT Port Map    : {display_ip}:{external_port} -> 0.0.0.0:{listen_port}");
    }
    println!();
    println!("------------------------------------------------------------------------");
    println!("  Client Configuration (Copy & Save)");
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
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: kuku-self-hosted-relay [OPTIONS]\n\n\
             Options:\n  \
               --port, -p <PORT>        Internal TCP listen port (or RELAY_PORT; default: random 10000-50000)\n  \
               --public-port <PORT>     External NAT mapped port shown in Server URL (or RELAY_PUBLIC_PORT)\n  \
               --bind <HOST:PORT>       Explicit bind address (overrides --port)\n  \
               --access-key, -k <KEY>   Mandatory shared key >= 8 chars (default: auto-generated)\n  \
               --public-ip <HOST>       Public IP or domain displayed in connection config\n  \
               --pubkey <HEX>           Optional Ed25519 public key fingerprint\n  \
               --max-sessions <N>       Concurrent active relay sessions cap (default: 4096)\n  \
               --keygen                 Generate an Ed25519 keypair JSON and exit\n  \
               --help, -h               Show this help message"
        );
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
    if args.iter().any(|a| a == "--no-auth") {
        eprintln!(
            "FATAL: --no-auth has been removed for security. Self-hosted relay nodes MUST require an Access Key (>= 8 chars)."
        );
        std::process::exit(1);
    }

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
        bind_tuned_addr_str_sync(bind_arg).expect("failed to bind --bind address")
    } else if let Some(port_str) = explicit_port {
        let bind_addr = format!("{host}:{port_str}");
        bind_tuned_addr_str_sync(&bind_addr).expect("failed to bind RELAY_HOST:RELAY_PORT")
    } else {
        bind_random_high_port_sync(&host).expect("failed to bind random high port 10000-50000")
    };
    let local_addr = std_listener
        .local_addr()
        .expect("failed to query bound address");

    let raw_key = cli_flag(&args, "--access-key")
        .or_else(|| cli_flag(&args, "--key"))
        .or_else(|| cli_flag(&args, "-k"))
        .map(str::to_owned)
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
        .or_else(|| std::env::var("SELF_HOSTED_PUBKEY_HEX").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let max_sessions = cli_flag(&args, "--max-sessions")
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_MAX_SESSIONS").ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(4096);

    let public_ip = cli_flag(&args, "--public-ip")
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_PUBLIC_IP").ok())
        .unwrap_or_default();

    let state = SelfHostedRelayState::try_new(SelfHostedConfig {
        access_key: Some(access_key.clone()),
        server_pubkey_hex: server_pubkey_hex.clone(),
        max_sessions,
    })
    .unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });
    let (udp_stop_tx, udp_stop_rx) = tokio::sync::watch::channel(false);
    let udp_handle = bind_tuned_udp_socket(local_addr)
        .ok()
        .map(|udp| spawn_self_hosted_udp_relay(udp, std::sync::Arc::clone(&state), udp_stop_rx));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .expect("failed to convert std listener to tokio listener");

    print_startup_banner(
        local_addr,
        &public_ip,
        public_port_override,
        &access_key,
        server_pubkey_hex.as_deref(),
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
    .expect("kuku-self-hosted-relay server error");
    if let Some(uh) = udp_handle {
        uh.abort();
    }
}
