#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use kuku_relay::{
    ContributedRelayConfig, PROTOCOL_VERSION, RelayConfig, RelayState, StartupUpdateAction,
    bind_random_high_port_sync, bind_tuned_addr_str_sync, bind_tuned_udp_socket, build_router,
    detect_primary_local_ip, enroll_contributed_node, evaluate_startup_pending_update,
    generate_access_key, generate_ed25519_keypair, load_contributed_credentials,
    relay_build_version, save_contributed_credentials, serve_dual_mode_listener,
    spawn_contributed_cloud_workers, spawn_udp_relay, validate_access_key,
};

fn cli_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].trim())
        .filter(|s| !s.is_empty())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn parse_bool_token(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AutoUpdateCliPolicy {
    local_locked_off: bool,
    explicit_enable: bool,
}

fn resolve_auto_update_policy<F>(
    args: &[String],
    get_env: F,
) -> Result<AutoUpdateCliPolicy, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut cli_no = false;
    let mut cli_auto: Option<bool> = None;
    let mut idx = 1usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--no-auto-update" {
            cli_no = true;
            idx += 1;
            continue;
        }
        if let Some(val_str) = arg.strip_prefix("--auto-update=") {
            let parsed = parse_bool_token(val_str).ok_or_else(|| {
                format!("invalid --auto-update value '{val_str}' (expected true|false|1|0)")
            })?;
            cli_auto = Some(parsed);
            idx += 1;
            continue;
        }
        if arg == "--auto-update" {
            if let Some(next) = args.get(idx + 1).map(String::as_str)
                && !next.starts_with('-')
            {
                let parsed = parse_bool_token(next).ok_or_else(|| {
                    format!("invalid --auto-update value '{next}' (expected true|false|1|0)")
                })?;
                cli_auto = Some(parsed);
                idx += 2;
                continue;
            }
            cli_auto = Some(true);
            idx += 1;
            continue;
        }
        idx += 1;
    }

    if cli_no && cli_auto == Some(true) {
        return Err("--no-auto-update and --auto-update=true cannot be used together".into());
    }

    let resolved = if cli_no || cli_auto == Some(false) {
        Some(false)
    } else if cli_auto == Some(true) {
        Some(true)
    } else if let Some(env_raw) = get_env("RELAY_AUTO_UPDATE") {
        let parsed = parse_bool_token(&env_raw).ok_or_else(|| {
            format!("invalid RELAY_AUTO_UPDATE='{env_raw}' (expected true|false|1|0)")
        })?;
        Some(parsed)
    } else {
        None
    };

    Ok(match resolved {
        Some(false) => AutoUpdateCliPolicy {
            local_locked_off: true,
            explicit_enable: false,
        },
        Some(true) => AutoUpdateCliPolicy {
            local_locked_off: false,
            explicit_enable: true,
        },
        None => AutoUpdateCliPolicy {
            local_locked_off: false,
            explicit_enable: false,
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupModePlan {
    force_self_hosted: bool,
    force_fresh_enroll: bool,
    allow_env_contributed: bool,
    enroll_token_opt: Option<String>,
    cloud_url: String,
    state_file_opt: Option<PathBuf>,
}

fn resolve_startup_mode<F>(
    args: &[String],
    get_env: F,
    default_state_path: &Path,
) -> Result<StartupModePlan, String>
where
    F: Fn(&str) -> Option<String>,
{
    let cli_self_hosted = has_flag(args, "--self-hosted");
    let cli_enroll_token = cli_flag(args, "--enroll-token").map(str::to_owned);
    if cli_self_hosted && cli_enroll_token.is_some() {
        return Err("--self-hosted and --enroll-token cannot be used together".into());
    }

    let cli_has_key = cli_flag(args, "--key")
        .or_else(|| cli_flag(args, "--access-key"))
        .or_else(|| cli_flag(args, "-k"))
        .is_some();
    if cli_has_key && cli_enroll_token.is_some() {
        return Err("--key and --enroll-token cannot be used together".into());
    }

    let env_mode = get_env("RELAY_MODE")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let force_self_hosted = cli_self_hosted
        || cli_has_key
        || (cli_enroll_token.is_none()
            && matches!(env_mode.as_str(), "self-hosted" | "self_hosted"));

    if force_self_hosted {
        return Ok(StartupModePlan {
            force_self_hosted: true,
            force_fresh_enroll: false,
            allow_env_contributed: false,
            enroll_token_opt: None,
            cloud_url: "https://control-remote.kukuvm.com".to_owned(),
            state_file_opt: None,
        });
    }

    let force_fresh_enroll = cli_enroll_token.is_some();
    let enroll_token_opt = cli_enroll_token
        .or_else(|| get_env("KUKU_ENROLL_TOKEN"))
        .or_else(|| get_env("KUKU_ENROLLMENT_TOKEN"));

    let cloud_url = cli_flag(args, "--cloud-url")
        .map(str::to_owned)
        .or_else(|| get_env("KUKU_CLOUD_URL"))
        .or_else(|| get_env("KUKU_CLOUD_BASE_URL"))
        .unwrap_or_else(|| "https://control-remote.kukuvm.com".to_owned());

    let state_file_opt = cli_flag(args, "--state-file")
        .map(PathBuf::from)
        .or_else(|| get_env("RELAY_STATE_FILE").map(PathBuf::from))
        .or_else(|| {
            if enroll_token_opt.is_some() || default_state_path.is_file() {
                Some(default_state_path.to_path_buf())
            } else {
                None
            }
        });

    Ok(StartupModePlan {
        force_self_hosted: false,
        force_fresh_enroll,
        allow_env_contributed: true,
        enroll_token_opt,
        cloud_url,
        state_file_opt,
    })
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
    tls_enabled: bool,
) {
    let listen_port = bind_addr.port();
    let external_port = public_port_override.filter(|&p| p > 0).unwrap_or(listen_port);
    let display_ip = match public_host.trim() {
        "" | "0.0.0.0" | "::" => detect_primary_local_ip(),
        other => other.to_owned(),
    };
    let ws_scheme = if tls_enabled { "wss" } else { "ws" };
    let http_scheme = if tls_enabled { "https" } else { "http" };
    let endpoint = format!("{ws_scheme}://{display_ip}:{external_port}");
    let https_endpoint = format!("{http_scheme}://{display_ip}:{external_port}");
    let sessions_label = if max_sessions == 0 {
        "Unlimited".to_owned()
    } else {
        max_sessions.to_string()
    };

    println!();
    println!("========================================================================");
    println!("  KuKu Relay v{} - Ready", relay_build_version());
    println!("========================================================================");
    println!();
    println!(
        "  Status          : Running (Dual-Channel {}/{} + KRP-HTTP v1 + KRP-UDP)",
        ws_scheme.to_ascii_uppercase(),
        http_scheme.to_ascii_uppercase()
    );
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
    println!("  WS/WSS URL      : {endpoint}");
    println!("  HTTP/HTTPS URL  : {https_endpoint}  (Web Remote HTTPS Tunnel Mode)");
    println!("  Host:Port       : {display_ip}:{external_port}");
    println!("  Access Key      : {access_key}");
    if let Some(pk) = pubkey_hex {
        println!("  Public Key      : {pk}");
    }
    println!();
    println!("  Health Check    : {https_endpoint}/healthz");
    println!();
    println!("========================================================================");
    println!();
}

fn print_contributed_startup_banner(
    bind_addr: SocketAddr,
    public_host: &str,
    public_port_override: Option<u16>,
    contrib: &ContributedRelayConfig,
    max_sessions: usize,
    state: &RelayState,
) {
    let tls_enabled = state.is_tls_enabled();
    let auto_update_enabled = state.effective_auto_update_enabled();
    let local_locked_off = state.local_auto_update_locked_off;
    let listen_port = bind_addr.port();
    let external_port = public_port_override.filter(|&p| p > 0).unwrap_or(listen_port);
    let display_ip = match public_host.trim() {
        "" | "0.0.0.0" | "::" => detect_primary_local_ip(),
        other => other.to_owned(),
    };
    let http_scheme = if tls_enabled { "https" } else { "http" };
    let sessions_label = if max_sessions == 0 {
        "Unlimited".to_owned()
    } else {
        max_sessions.to_string()
    };
    let auto_update_label = if local_locked_off {
        "Disabled (Locked OFF locally via --no-auto-update / RELAY_AUTO_UPDATE=false)"
    } else if auto_update_enabled {
        "Enabled (Dual-Ed25519 Signed + Session-Aware Drain)"
    } else {
        "Disabled (Toggled OFF by Node Owner)"
    };

    println!();
    println!("========================================================================");
    println!(
        "  KuKu Relay v{} - Community Contributed Pool Ready",
        relay_build_version()
    );
    println!("========================================================================");
    println!();
    println!("  Mode            : Open-Source Community Contributed Node");
    println!("  Auto-Update     : {auto_update_label}");
    println!("  Node ID         : {}", contrib.node_id);
    println!("  Listen Address  : {bind_addr} (Public: {display_ip}:{external_port})");
    println!(
        "  HTTPS / Web     : {}",
        if tls_enabled {
            format!("Enabled (wss://{display_ip}:{external_port} & https://{display_ip}:{external_port})")
        } else {
            "Plain WS/HTTP (set --tls-cert/--tls-key or reverse proxy for Web Remote HTTPS)".to_owned()
        }
    );
    println!("  Max Bandwidth   : {} Mbps", contrib.max_bandwidth_mbps);
    println!("  Session Limit   : {sessions_label}");
    println!("  Heartbeat URL   : {}", contrib.heartbeat_url);
    println!("  Health Check    : {http_scheme}://{display_ip}:{external_port}/healthz");
    println!();
    println!("========================================================================");
    println!();
}

fn load_env_contributed_config_from<F>(default_port: u16, get_env: F) -> Option<ContributedRelayConfig>
where
    F: Fn(&str) -> Option<String>,
{
    let ticket_secret = get_env("OFFICIAL_NODE_SECRET").filter(|s| s.len() >= 8)?;
    let cert_raw = get_env("OFFICIAL_NODE_CERT_JSON")?;
    let cert_trimmed = cert_raw.trim().trim_matches('\'');
    let cert_json: serde_json::Value = serde_json::from_str(cert_trimmed).ok()?;
    let node_id = cert_json
        .get("node_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())?
        .to_owned();
    let authority_pubkey_hex = get_env("OFFICIAL_AUTHORITY_PUBKEY_HEX").unwrap_or_default();
    let heartbeat_url = get_env("CLOUD_HEARTBEAT_URL")?;
    let heartbeat_token = get_env("CLOUD_HEARTBEAT_TOKEN")?;
    let max_bandwidth_mbps = get_env("RELAY_MAX_BANDWIDTH_MBPS")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&b| b > 0)
        .unwrap_or(1_000);
    Some(ContributedRelayConfig {
        node_id,
        authority_pubkey_hex,
        ticket_secret,
        cert_json,
        heartbeat_url,
        heartbeat_token,
        listen_port: default_port,
        max_bandwidth_mbps,
        auto_update_enabled: true,
        blacklisted_update_sha256: Vec::new(),
        pending_update: None,
        last_update_status: None,
    })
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
               --key, --access-key, -k  Shared Access Key >= 8 chars (Private Self-Hosted Mode)\n  \
               --self-hosted            Force Private Self-Hosted Mode (or RELAY_MODE=self-hosted; ignores contributed state)\n  \
               --enroll-token <TOKEN>   Single-use KuKu Cloud enrollment token (or KUKU_ENROLL_TOKEN / KUKU_ENROLLMENT_TOKEN)\n  \
               --cloud-url <URL>        Control plane URL for --enroll-token (or KUKU_CLOUD_URL / KUKU_CLOUD_BASE_URL)\n  \
               --state-file <PATH>      Credentials persistence path for Contributed Mode (or RELAY_STATE_FILE)\n  \
               --auto-update[=BOOL]     Enable/disable Contributed Mode dual-signed auto-update (or RELAY_AUTO_UPDATE=true|false)\n  \
               --no-auto-update         Lock auto-update OFF locally (ignores Cloud heartbeat auto-update toggle)\n  \
               --public-ip <HOST>       Public IP or domain displayed in connection summary (or RELAY_PUBLIC_IP)\n  \
               --pubkey <HEX>           Optional 64-hex Ed25519 public key fingerprint (or KUKU_RELAY_PUBKEY)\n  \
               --max-sessions <N>       Optional concurrent session ceiling (0 = unlimited, default: 0)\n  \
               --tls-cert <PATH>        Optional TLS fullchain PEM for single-port WSS + HTTPS mode (or RELAY_TLS_CERT)\n  \
               --tls-key <PATH>         Optional TLS private key PEM for single-port WSS + HTTPS mode (or RELAY_TLS_KEY)\n  \
               --trust-proxy            Honor X-Forwarded-For / X-Real-IP from local reverse proxies\n  \
               --keygen                 Generate an Ed25519 keypair JSON and exit\n  \
               --version, -V            Print version and exit\n  \
               --help, -h               Show this help message"
        );
        return;
    }
    if has_flag(&args, "--version") || has_flag(&args, "-V") {
        println!("kuku-relay {}", relay_build_version());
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

    let host = non_empty_env("RELAY_HOST").unwrap_or_else(|| "0.0.0.0".to_owned());
    let explicit_port = cli_flag(&args, "--port")
        .or_else(|| cli_flag(&args, "-p"))
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_PORT"))
        .or_else(|| non_empty_env("PORT"));

    let public_port_override = cli_flag(&args, "--public-port")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_PUBLIC_PORT"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0);

    let auto_update_policy = resolve_auto_update_policy(&args, non_empty_env).unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let mode_plan =
        resolve_startup_mode(&args, non_empty_env, Path::new("./kuku-relay-contributed.json"))
            .unwrap_or_else(|e| {
                eprintln!("FATAL: {e}");
                std::process::exit(1);
            });

    let mut saved_contrib = if mode_plan.force_self_hosted || mode_plan.force_fresh_enroll {
        None
    } else {
        mode_plan
            .state_file_opt
            .as_deref()
            .and_then(load_contributed_credentials)
    };

    // 2-Strike Startup Self-Heal for Community Contributed Mode updates before binding listeners.
    if let Some(ref mut contrib) = saved_contrib
        && let Ok(raw_exe) = std::env::current_exe()
    {
        let target_exe = std::fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
        match evaluate_startup_pending_update(contrib, relay_build_version(), &target_exe) {
            Ok((action, mutated)) => {
                if mutated
                    && let Some(ref sf) = mode_plan.state_file_opt
                    && let Err(e) = save_contributed_credentials(sf, contrib)
                {
                    eprintln!(
                        "WARN: failed to persist update-guard state to {}: {e}",
                        sf.display()
                    );
                }
                if let StartupUpdateAction::RolledBackAndExit {
                    failed_version,
                    failed_sha256,
                } = action
                {
                    eprintln!(
                        "WARN: kuku-relay v{failed_version} (sha256={failed_sha256}) failed 2 startup attempts; rolled back to .prev binary and exiting 0 for supervisor respawn."
                    );
                    std::process::exit(0);
                }
            }
            Err(e) => {
                eprintln!("WARN: startup pending-update check warning: {e}");
                if let Some(ref sf) = mode_plan.state_file_opt {
                    let _ = save_contributed_credentials(sf, contrib);
                }
            }
        }
    }

    let effective_port = explicit_port.or_else(|| {
        saved_contrib
            .as_ref()
            .filter(|c| c.listen_port > 0)
            .map(|c| c.listen_port.to_string())
    });

    let std_listener = if let Some(bind_arg) = cli_flag(&args, "--bind") {
        bind_tuned_addr_str_sync(bind_arg).unwrap_or_else(|e| {
            eprintln!("FATAL: failed to bind {bind_arg}: {e}");
            std::process::exit(1);
        })
    } else if let Some(port_str) = effective_port {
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

    let server_pubkey_hex = cli_flag(&args, "--pubkey")
        .map(str::to_owned)
        .or_else(|| non_empty_env("KUKU_RELAY_PUBKEY"))
        .or_else(|| non_empty_env("SELF_HOSTED_PUBKEY_HEX"));

    let max_sessions = cli_flag(&args, "--max-sessions")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_MAX_SESSIONS"))
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);

    let trust_proxy = has_flag(&args, "--trust-proxy")
        || non_empty_env("RELAY_TRUST_PROXY")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

    let public_ip = cli_flag(&args, "--public-ip")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_PUBLIC_IP"))
        .unwrap_or_default();

    let mut contributed_cfg_opt = if mode_plan.force_self_hosted {
        None
    } else if let Some(saved) = saved_contrib {
        Some(saved)
    } else if mode_plan.allow_env_contributed
        && let Some(env_cfg) = load_env_contributed_config_from(local_addr.port(), non_empty_env)
    {
        Some(env_cfg)
    } else if let Some(ref enroll_token) = mode_plan.enroll_token_opt {
        let advertise_port = public_port_override.unwrap_or_else(|| local_addr.port());
        let detected_ip = if public_ip.trim().is_empty() {
            detect_primary_local_ip()
        } else {
            public_ip.trim().to_owned()
        };
        let mut enrolled = enroll_contributed_node(
            &mode_plan.cloud_url,
            enroll_token,
            &detected_ip,
            advertise_port,
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("FATAL: community relay enrollment failed: {e}");
            std::process::exit(1);
        });
        if auto_update_policy.local_locked_off {
            enrolled.auto_update_enabled = false;
        }
        if let Some(ref sf) = mode_plan.state_file_opt
            && let Err(e) = save_contributed_credentials(sf, &enrolled)
        {
            eprintln!(
                "WARN: failed to persist enrolled credentials to {}: {e}",
                sf.display()
            );
        }
        Some(enrolled)
    } else {
        None
    };

    if let Some(ref mut contrib) = contributed_cfg_opt
        && auto_update_policy.explicit_enable
        && !auto_update_policy.local_locked_off
        && !contrib.auto_update_enabled
    {
        contrib.auto_update_enabled = true;
        if let Some(ref sf) = mode_plan.state_file_opt {
            let _ = save_contributed_credentials(sf, contrib);
        }
    }

    let access_key_opt = if contributed_cfg_opt.is_some() {
        None
    } else {
        let raw_key = cli_flag(&args, "--key")
            .or_else(|| cli_flag(&args, "--access-key"))
            .or_else(|| cli_flag(&args, "-k"))
            .map(str::to_owned)
            .or_else(|| non_empty_env("KUKU_RELAY_KEY"))
            .or_else(|| non_empty_env("SELF_HOSTED_ACCESS_KEY"))
            .unwrap_or_else(generate_access_key);

        Some(validate_access_key(Some(&raw_key)).unwrap_or_else(|e| {
            eprintln!("FATAL: {e}");
            std::process::exit(1);
        }))
    };

    let state = RelayState::try_new(RelayConfig {
        access_key: access_key_opt.clone(),
        server_pubkey_hex: server_pubkey_hex.clone(),
        max_sessions,
        trust_proxy,
        contributed: contributed_cfg_opt.clone(),
        local_auto_update_locked_off: auto_update_policy.local_locked_off,
        state_file_path: if contributed_cfg_opt.is_some() {
            mode_plan.state_file_opt.clone()
        } else {
            None
        },
    })
    .unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let tls_cert_pem = cli_flag(&args, "--tls-cert")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_TLS_CERT"))
        .map(|p| {
            std::fs::read_to_string(&p).unwrap_or_else(|e| {
                eprintln!("FATAL: failed to read TLS certificate '{p}': {e}");
                std::process::exit(1);
            })
        })
        .or_else(|| non_empty_env("RELAY_TLS_CERT_PEM"));
    let tls_key_pem = cli_flag(&args, "--tls-key")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_TLS_KEY"))
        .map(|p| {
            std::fs::read_to_string(&p).unwrap_or_else(|e| {
                eprintln!("FATAL: failed to read TLS private key '{p}': {e}");
                std::process::exit(1);
            })
        })
        .or_else(|| non_empty_env("RELAY_TLS_KEY_PEM"));
    if tls_cert_pem.is_some() != tls_key_pem.is_some() {
        eprintln!("FATAL: --tls-cert and --tls-key must be provided together");
        std::process::exit(1);
    }
    if let (Some(cert_pem), Some(key_pem)) = (tls_cert_pem.as_deref(), tls_key_pem.as_deref()) {
        state.set_tls_pem(cert_pem, key_pem).unwrap_or_else(|e| {
            eprintln!("FATAL: {e}");
            std::process::exit(1);
        });
    }
    let tls_enabled = state.is_tls_enabled();

    if contributed_cfg_opt.is_some() {
        spawn_contributed_cloud_workers(std::sync::Arc::clone(&state), local_addr.port());
        let heal_state = std::sync::Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            heal_state.mark_pending_update_healthy();
        });
    }

    let (udp_stop_tx, udp_stop_rx) = tokio::sync::watch::channel(false);
    let udp_handle = bind_tuned_udp_socket(local_addr)
        .ok()
        .map(|udp| spawn_udp_relay(udp, std::sync::Arc::clone(&state), udp_stop_rx));
    let app = build_router(std::sync::Arc::clone(&state));
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .expect("failed to convert std listener to tokio listener");

    if let Some(ref contrib) = contributed_cfg_opt {
        print_contributed_startup_banner(
            local_addr,
            &public_ip,
            public_port_override,
            contrib,
            max_sessions,
            &state,
        );
    } else if let Some(ref access_key) = access_key_opt {
        print_startup_banner(
            local_addr,
            &public_ip,
            public_port_override,
            access_key,
            server_pubkey_hex.as_deref(),
            max_sessions,
            tls_enabled,
        );
    }

    let exit_state = std::sync::Arc::clone(&state);
    serve_dual_mode_listener(listener, state, app, async move {
        tokio::select! {
            _ = shutdown_signal() => {}
            _ = exit_state.wait_for_update_exit() => {
                eprintln!("kuku-relay exiting cleanly (code 0) to activate staged update...");
            }
        }
        let _ = udp_stop_tx.send(true);
    })
    .await
    .expect("kuku-relay server error");
    if let Some(uh) = udp_handle {
        uh.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn self_hosted_flag_and_relay_mode_ignore_contributed_state_and_env() {
        let mut env_map = HashMap::new();
        env_map.insert(
            "RELAY_STATE_FILE".to_owned(),
            "/var/lib/kuku-relay/contributed-state.json".to_owned(),
        );
        env_map.insert("KUKU_ENROLL_TOKEN".to_owned(), "enroll_tok_123456".to_owned());
        env_map.insert(
            "OFFICIAL_NODE_SECRET".to_owned(),
            "secret-from-env-12345".to_owned(),
        );

        let plan_cli = resolve_startup_mode(
            &vec_args(&["kuku-relay", "--self-hosted", "--key", "my-private-key-123"]),
            |k| env_map.get(k).cloned(),
            Path::new("/nonexistent/contributed.json"),
        )
        .unwrap();
        assert!(plan_cli.force_self_hosted);
        assert!(!plan_cli.allow_env_contributed);
        assert!(plan_cli.state_file_opt.is_none());
        assert!(plan_cli.enroll_token_opt.is_none());

        env_map.insert("RELAY_MODE".to_owned(), "self-hosted".to_owned());
        let plan_env = resolve_startup_mode(
            &vec_args(&["kuku-relay"]),
            |k| env_map.get(k).cloned(),
            Path::new("/nonexistent/contributed.json"),
        )
        .unwrap();
        assert!(plan_env.force_self_hosted);
        assert!(!plan_env.allow_env_contributed);
        assert!(plan_env.state_file_opt.is_none());
        assert!(plan_env.enroll_token_opt.is_none());

        // Passing both --self-hosted and --enroll-token (or --key and --enroll-token) on CLI must fail fast
        assert!(
            resolve_startup_mode(
                &vec_args(&["kuku-relay", "--self-hosted", "--enroll-token", "tok_12345678"]),
                |_| None,
                Path::new("/nonexistent/contributed.json"),
            )
            .is_err()
        );
        assert!(
            resolve_startup_mode(
                &vec_args(&["kuku-relay", "--key", "kuku_secret_1234", "--enroll-token", "tok_12345678"]),
                |_| None,
                Path::new("/nonexistent/contributed.json"),
            )
            .is_err()
        );

        // Passing --key alone forces Self-Hosted Mode even if RELAY_STATE_FILE / KUKU_ENROLL_TOKEN exist in env
        let mut stale_contrib_env = HashMap::new();
        stale_contrib_env.insert(
            "RELAY_STATE_FILE".to_owned(),
            "/var/lib/kuku-relay/contributed-state.json".to_owned(),
        );
        stale_contrib_env.insert("KUKU_ENROLL_TOKEN".to_owned(), "old_tok_123456".to_owned());
        let plan_key_only = resolve_startup_mode(
            &vec_args(&["kuku-relay", "--key", "my-private-key-123"]),
            |k| stale_contrib_env.get(k).cloned(),
            Path::new("/var/lib/kuku-relay/contributed-state.json"),
        )
        .unwrap();
        assert!(plan_key_only.force_self_hosted);
        assert!(plan_key_only.state_file_opt.is_none());

        // Passing --enroll-token explicitly on CLI sets `force_fresh_enroll = true` so re-enrolling overwrites stale state
        let plan_fresh_enroll = resolve_startup_mode(
            &vec_args(&["kuku-relay", "--enroll-token", "new_tok_987654"]),
            |_| None,
            Path::new("./kuku-relay-contributed.json"),
        )
        .unwrap();
        assert!(!plan_fresh_enroll.force_self_hosted);
        assert!(plan_fresh_enroll.force_fresh_enroll);
        assert_eq!(
            plan_fresh_enroll.enroll_token_opt.as_deref(),
            Some("new_tok_987654")
        );
    }

    #[test]
    fn legacy_env_aliases_kuku_enrollment_token_and_cloud_base_url_work() {
        let mut env_map = HashMap::new();
        env_map.insert(
            "KUKU_ENROLLMENT_TOKEN".to_owned(),
            "legacy_enroll_token_9999".to_owned(),
        );
        env_map.insert(
            "KUKU_CLOUD_BASE_URL".to_owned(),
            "https://staging-control.kukuvm.com".to_owned(),
        );

        let plan = resolve_startup_mode(
            &vec_args(&["kuku-relay"]),
            |k| env_map.get(k).cloned(),
            Path::new("./kuku-relay-contributed.json"),
        )
        .unwrap();
        assert!(!plan.force_self_hosted);
        assert_eq!(
            plan.enroll_token_opt.as_deref(),
            Some("legacy_enroll_token_9999")
        );
        assert_eq!(plan.cloud_url, "https://staging-control.kukuvm.com");
        assert_eq!(
            plan.state_file_opt.as_deref(),
            Some(Path::new("./kuku-relay-contributed.json"))
        );
    }

    #[test]
    fn auto_update_cli_and_env_sovereignty_flags_parse_cleanly() {
        // Default: neither locked off nor forced on (defers to mode default: false in self-hosted, true in contributed)
        let def_pol = resolve_auto_update_policy(&vec_args(&["kuku-relay"]), |_| None).unwrap();
        assert!(!def_pol.local_locked_off);
        assert!(!def_pol.explicit_enable);

        // --no-auto-update locks off even if RELAY_AUTO_UPDATE=true is in env
        let mut env_true = HashMap::new();
        env_true.insert("RELAY_AUTO_UPDATE".to_owned(), "true".to_owned());
        let cli_no = resolve_auto_update_policy(
            &vec_args(&["kuku-relay", "--no-auto-update"]),
            |k| env_true.get(k).cloned(),
        )
        .unwrap();
        assert!(cli_no.local_locked_off);
        assert!(!cli_no.explicit_enable);

        // --auto-update=false and --auto-update false also lock off
        let cli_eq_false = resolve_auto_update_policy(
            &vec_args(&["kuku-relay", "--auto-update=false"]),
            |_| None,
        )
        .unwrap();
        assert!(cli_eq_false.local_locked_off);
        let cli_sp_zero = resolve_auto_update_policy(
            &vec_args(&["kuku-relay", "--auto-update", "0"]),
            |_| None,
        )
        .unwrap();
        assert!(cli_sp_zero.local_locked_off);

        // RELAY_AUTO_UPDATE=false / 0 locks off when no CLI flag overrides it
        let mut env_false = HashMap::new();
        env_false.insert("RELAY_AUTO_UPDATE".to_owned(), "false".to_owned());
        let env_pol =
            resolve_auto_update_policy(&vec_args(&["kuku-relay"]), |k| env_false.get(k).cloned())
                .unwrap();
        assert!(env_pol.local_locked_off);

        // --auto-update / --auto-update=true explicitly enables
        let cli_on =
            resolve_auto_update_policy(&vec_args(&["kuku-relay", "--auto-update"]), |_| None)
                .unwrap();
        assert!(!cli_on.local_locked_off);
        assert!(cli_on.explicit_enable);

        // Conflicting --no-auto-update and --auto-update=true fails fast
        assert!(
            resolve_auto_update_policy(
                &vec_args(&["kuku-relay", "--no-auto-update", "--auto-update=true"]),
                |_| None,
            )
            .is_err()
        );
    }
}
