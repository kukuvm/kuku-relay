use std::net::SocketAddr;

use kuku_proto::OfficialRelayNodeCert;
use kuku_relay::{
    RelayMode, RelayServerConfig, RelayState, build_relay_router, generate_ed25519_keypair,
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
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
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

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: kuku-relay [--mode self_hosted|official] [--bind 0.0.0.0:17690] [--keygen]"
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

    let mode_raw = cli_flag(&args, "--mode")
        .map(str::to_owned)
        .or_else(|| std::env::var("RELAY_MODE").ok())
        .unwrap_or_else(|| "self_hosted".to_owned());
    let mode = RelayMode::parse(&mode_raw).expect("invalid RELAY_MODE");

    let host = std::env::var("RELAY_HOST").unwrap_or_else(|_| "0.0.0.0".to_owned());
    let port = std::env::var("RELAY_PORT").unwrap_or_else(|_| "17690".to_owned());
    let bind = cli_flag(&args, "--bind")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{host}:{port}"));

    let official_cert = std::env::var("OFFICIAL_NODE_CERT_JSON")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|raw| {
            serde_json::from_str::<OfficialRelayNodeCert>(&raw)
                .expect("invalid OFFICIAL_NODE_CERT_JSON")
        });

    let cfg = RelayServerConfig {
        mode,
        self_hosted_access_key: std::env::var("SELF_HOSTED_ACCESS_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        self_hosted_pubkey_hex: std::env::var("SELF_HOSTED_PUBKEY_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        official_authority_pubkey_hex: std::env::var("OFFICIAL_AUTHORITY_PUBKEY_HEX").ok(),
        official_node_secret: std::env::var("OFFICIAL_NODE_SECRET").ok(),
        official_node_cert: official_cert,
    };

    let state = RelayState::try_new(cfg).expect("invalid relay configuration");
    let app = build_relay_router(state);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .expect("failed to bind kuku-relay listener");
    println!(
        "kuku-relay (rust single-binary, mode={}) listening on {bind}",
        mode.ownership_label()
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("kuku-relay server error");
}
