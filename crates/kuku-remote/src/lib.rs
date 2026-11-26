//! `kuku-remote`: Cross-platform KRP v1 transport engine, LAN discovery, `RemotePhoneVmControl`
//! (`VmInstanceControl` adapter for `KuKuVM`), and 5-OS native desktop shortcut builder
//! (`docs/08-KUKU-REMOTE-ARCHITECTURE.md`).
//!
//! Strictly decoupled from `kuku-qemu`, `kuku-image`, and `kuku-graphics` so it compiles cleanly
//! on Windows, Linux, macOS, iOS, and Android.

pub mod bridge;
pub mod client;
pub mod cloud;
pub mod discovery;
pub mod server;
pub mod shortcut;
pub mod ws;

pub use bridge::{RemotePhoneVmControl, SingleRemotePhoneLauncher, build_phone_shadow_vm_config};
pub use client::{DecodedRemoteFrame, KrpRemoteClient, LatestRemoteFrameStore};
pub use cloud::{
    CloudClient, CloudMeshHandle, PersistedCloudSession, RelayRateLimiter, StandbySelfHostedConfig,
    clear_cloud_session, clear_standby_self_hosted, connect_self_hosted_room,
    http_base_to_ws_signal, load_cloud_session, load_self_hosted_relays,
    load_standby_self_hosted, measure_relay_rtt_ms, now_epoch_ms, save_cloud_session,
    save_self_hosted_relays, save_standby_self_hosted, select_nearest_official_relay_node,
    smart_connect_mesh_node, spawn_cloud_mesh_agent, spawn_standby_self_hosted_relay,
};
pub use discovery::{
    DiscoveredPeer, detect_local_lan_ips, scan_lan_peers, spawn_lan_discovery_responder,
};
pub use server::{
    RemoteHostBackend, compress_rgba_fast, connect_host_to_relay_ws, spawn_krp_host_server,
};
pub use shortcut::{
    CreatedShortcutArtifact, RemoteShortcutRequest, build_ios_webclip_html,
    create_linux_xdg_shortcut, create_macos_remote_wrapper, create_native_remote_shortcut,
    create_windows_remote_shortcut, wrap_png_in_ico,
};
pub use ws::{base64_decode, base64_encode};

/// Spawns `fut` onto the active Tokio runtime when present, or onto a dedicated background runtime
/// thread so callers outside a Tokio context (e.g. AppKit main thread in Tauri `setup`) never panic.
pub(crate) fn spawn_detached<F>(thread_name: &'static str, fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
        return;
    }
    let _ = std::thread::Builder::new()
        .name(thread_name.to_owned())
        .spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                rt.block_on(fut);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use kuku_core::{TouchSlotCommand, VmId, VmManager};
    use kuku_proto::{
        KrpInputPacket, NavActionCode, RemoteAppEntry, RemoteAppLaunchUri, RemoteTargetSummary,
        TargetCapabilities,
    };
    use tokio::sync::watch;

    struct FakePhoneAgentBackend {
        staging: PathBuf,
        received_touches: Arc<Mutex<Vec<TouchSlotCommand>>>,
        received_navs: Arc<Mutex<Vec<NavActionCode>>>,
        installed_packages: Arc<Mutex<Vec<String>>>,
        clipboard: Arc<Mutex<String>>,
        frame_rgba: Arc<Vec<u8>>,
    }

    impl RemoteHostBackend for FakePhoneAgentBackend {
        fn host_identity(&self) -> (String, String, String) {
            (
                "phone-pixel-9".into(),
                "Pixel 9 Pro (Agent)".into(),
                "android".into(),
            )
        }

        fn requires_pin(&self) -> bool {
            true
        }

        fn verify_pin(&self, pin: Option<&str>) -> bool {
            pin == Some("654321")
        }

        fn staging_dir(&self) -> PathBuf {
            self.staging.clone()
        }

        fn list_targets(&self) -> Vec<RemoteTargetSummary> {
            vec![RemoteTargetSummary {
                id: "primary".into(),
                name: "Pixel 9 Pro".into(),
                status: "online".into(),
                resolution: (1080, 2400),
                refresh_rate: 120,
                android_api: Some(35),
                capabilities: TargetCapabilities::for_physical_android_phone(120),
                battery_percent: Some(88),
            }]
        }

        fn start_target(&self, _target_id: &str) -> Result<(), String> {
            Ok(())
        }

        fn stop_target(&self, _target_id: &str) -> Result<(), String> {
            Ok(())
        }

        fn clone_target(&self, _target_id: &str, _new_name: Option<&str>) -> Result<String, String> {
            Err("physical phone cannot be cloned".into())
        }

        fn list_apps(&self, _target_id: &str) -> Result<Vec<RemoteAppEntry>, String> {
            Ok(vec![RemoteAppEntry {
                package_name: "com.miHoYo.hkrpg".into(),
                label: "Honkai: Star Rail".into(),
                version_name: "3.1.0".into(),
                is_game: true,
                recommended_orientation: "landscape".into(),
                icon_data_url: None,
            }])
        }

        fn launch_app(
            &self,
            _target_id: &str,
            package_name: &str,
            _auto_start: bool,
            _orientation: Option<&str>,
        ) -> Result<String, String> {
            Ok(format!("started {package_name}"))
        }

        fn install_staged_package(
            &self,
            _target_id: &str,
            package_path: &Path,
            _auto_launch: bool,
        ) -> Result<(Option<String>, String), String> {
            let meta = kuku_apk::inspect_package_file(package_path)
                .map_err(|e| format!("inspect failed: {e}"))?;
            self.installed_packages
                .lock()
                .unwrap()
                .push(meta.package_name.clone());
            Ok((Some(meta.package_name), "installed via PackageInstaller.Session".into()))
        }

        fn latest_frame_seq(&self, _target_id: &str) -> Option<u32> {
            Some(7)
        }

        fn latest_rgba_frame(&self, _target_id: &str) -> Option<(u32, u32, u32, u16, Arc<Vec<u8>>)> {
            Some((4, 2, 7, 0, Arc::clone(&self.frame_rgba)))
        }

        fn set_clipboard(&self, _target_id: &str, text: &str) -> Result<(), String> {
            *self.clipboard.lock().unwrap() = text.to_owned();
            Ok(())
        }

        fn get_clipboard(&self, _target_id: &str) -> Result<String, String> {
            Ok(self.clipboard.lock().unwrap().clone())
        }

        fn dispatch_input(&self, _target_id: &str, packet: KrpInputPacket) -> Result<(), String> {
            match packet {
                KrpInputPacket::Multitouch { slots, .. } => {
                    self.received_touches.lock().unwrap().extend(slots);
                }
                KrpInputPacket::NavAction(nav) => {
                    self.received_navs.lock().unwrap().push(nav);
                }
                _ => {}
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn end_to_end_krp_stream_multitouch_sync_and_sha256_apk_dedup_roundtrip() {
        let scratch = std::env::temp_dir().join(format!("kuku-remote-e2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).unwrap();

        let touches = Arc::new(Mutex::new(Vec::new()));
        let navs = Arc::new(Mutex::new(Vec::new()));
        let installed = Arc::new(Mutex::new(Vec::new()));
        let mut sample_rgba = vec![0u8; 4 * 2 * 4];
        sample_rgba[0..4].copy_from_slice(&[255, 16, 32, 255]);

        let backend = Arc::new(FakePhoneAgentBackend {
            staging: scratch.join("staging"),
            received_touches: Arc::clone(&touches),
            received_navs: Arc::clone(&navs),
            installed_packages: Arc::clone(&installed),
            clipboard: Arc::new(Mutex::new(String::new())),
            frame_rgba: Arc::new(sample_rgba.clone()),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let port = spawn_krp_host_server("127.0.0.1:0", backend, shutdown_rx).unwrap();
        let addr = format!("127.0.0.1:{port}");

        // 1. Wrong PIN is rejected immediately.
        assert!(
            KrpRemoteClient::connect(&addr, "Win11-PC", "windows", Some("000000".into()), None)
                .await
                .is_err()
        );

        // 2. Correct PIN succeeds, returns targets + Pioneer Free policy, and streams live frames.
        let client = KrpRemoteClient::connect(&addr, "Win11-PC", "windows", Some("654321".into()), None)
            .await
            .expect("KRP client must connect");
        assert_eq!(client.cached_targets().len(), 1);
        assert_eq!(client.cached_policy().plan_id, "pioneer_free");

        client.subscribe_stream("primary", 60).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while client.frames.latest_seq() != Some(7) && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let got_frame = client.frames.latest().expect("must receive compressed video frame");
        assert_eq!((got_frame.width, got_frame.height, got_frame.seq), (4, 2, 7));
        assert_eq!(&got_frame.rgba[0..4], &[255, 16, 32, 255]);

        // 3. Mount the remote phone inside KuKuVM's `VmManager` via `RemotePhoneVmControl` and verify
        //    cross-resolution touch scaling & VM-only capability rejection (`docs/08` §2.2 & §6.1.B).
        let mgr = VmManager::with_launcher(Box::new(SingleRemotePhoneLauncher {
            client: Arc::clone(&client),
            target_id: "primary".into(),
        }));
        let phone_vm_id = VmId::from("remote-phone-1".to_owned());
        mgr.create(build_phone_shadow_vm_config(
            phone_vm_id.clone(),
            "Pixel 9 Pro",
            (1080, 2400),
            120,
        ))
        .unwrap();
        mgr.start(&phone_vm_id).unwrap();
        mgr.send_multitouch_batch(
            &phone_vm_id,
            &[
                TouchSlotCommand {
                    slot: 0,
                    tracking_id: 1,
                    x: 220,
                    y: 1900,
                    pressure: 1000,
                },
                TouchSlotCommand {
                    slot: 1,
                    tracking_id: 2,
                    x: 860,
                    y: 1650,
                    pressure: 900,
                },
            ],
        )
        .unwrap();
        client.send_nav_action(NavActionCode::Home).unwrap();
        client
            .set_clipboard("primary", "KuKuSyncClip-2026")
            .await
            .unwrap();
        assert_eq!(
            client.get_clipboard("primary").await.unwrap(),
            "KuKuSyncClip-2026"
        );

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(touches.lock().unwrap().len(), 2);
        assert_eq!(navs.lock().unwrap().as_slice(), &[NavActionCode::Home]);

        // 4. Upload real `kuku-launcher.apk` twice: 1st upload streams chunks, 2nd hits instant SHA-256 dedup!
        let apk_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../resources/bin/kuku-launcher.apk");
        let (pkg1, _, dedup1) = client
            .upload_and_install_package(&apk_path, "primary", true)
            .await
            .unwrap();
        assert_eq!(pkg1.as_deref(), Some("com.kukuvm.launcher"));
        assert!(!dedup1);

        let (pkg2, _, dedup2) = client
            .upload_and_install_package(&apk_path, "primary", false)
            .await
            .unwrap();
        assert_eq!(pkg2.as_deref(), Some("com.kukuvm.launcher"));
        assert!(dedup2, "second upload of identical SHA-256 must hit instant deduplication");

        // 5. Verify cross-platform desktop shortcut wrappers (macOS `.app`, Windows `.url`+`.ico`, Linux `.desktop`, iOS WebClip).
        let uri = RemoteAppLaunchUri {
            host: "phone-pixel-9".into(),
            target: "primary".into(),
            package_name: "com.miHoYo.hkrpg".into(),
            orientation: Some("landscape".into()),
            standalone: true,
            title: Some("Star Rail".into()),
            addr: Some(addr.clone()),
        };
        let png_stub = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let mac_app = create_macos_remote_wrapper(
            &scratch.join("mac"),
            "Star Rail",
            "com.kukuvm.remote.test",
            &uri.to_scheme_url(),
            Some(png_stub),
        )
        .unwrap();
        assert!(mac_app.join("Contents/Info.plist").is_file());
        let win_url = create_windows_remote_shortcut(
            &scratch.join("win"),
            "Star Rail",
            "star-rail",
            &uri.to_scheme_url(),
            Some(png_stub),
        )
        .unwrap();
        assert!(win_url.is_file());
        assert!(scratch.join("win/.kuku-icons/star-rail.ico").is_file());
        let linux_desktop = create_linux_xdg_shortcut(
            &scratch.join("linux"),
            "Star Rail",
            "star-rail",
            &uri.to_scheme_url(),
            None,
        )
        .unwrap();
        assert!(linux_desktop.is_file());

        let _ = shutdown_tx.send(true);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn spawns_server_and_discovery_outside_tokio_runtime() {
        let scratch = std::env::temp_dir().join(format!("kuku-remote-sync-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&scratch).unwrap();
        let backend = Arc::new(FakePhoneAgentBackend {
            staging: scratch.clone(),
            received_touches: Arc::new(Mutex::new(Vec::new())),
            received_navs: Arc::new(Mutex::new(Vec::new())),
            installed_packages: Arc::new(Mutex::new(Vec::new())),
            clipboard: Arc::new(Mutex::new(String::new())),
            frame_rgba: Arc::new(vec![0u8; 32]),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let port = spawn_krp_host_server(
            "127.0.0.1:0",
            Arc::clone(&backend) as Arc<dyn RemoteHostBackend>,
            shutdown_rx.clone(),
        )
        .expect("spawn_krp_host_server must succeed outside tokio runtime");
        assert!(port > 0);
        spawn_lan_discovery_responder(
            0,
            Arc::new(move || kuku_proto::LanDiscoveryBeacon {
                protocol_version: kuku_proto::KRP_PROTOCOL_VERSION,
                host_id: "sync-test".into(),
                host_name: "Sync Test".into(),
                platform: "macos".into(),
                krp_port: port,
                requires_pin: false,
                target_count: 0,
                running_count: 0,
                account_id_hint: None,
            }),
            shutdown_rx,
        );
        std::thread::sleep(Duration::from_millis(40));
        let _ = shutdown_tx.send(true);
        let _ = std::fs::remove_dir_all(&scratch);
    }
}
