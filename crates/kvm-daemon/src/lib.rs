//! Headless LAN KVM daemon library (`kvm_daemon`).
//! Owns the static identity in the OS keyring, spawns the dedicated non-async UDP hot-path
//! thread, and runs the isolated Tokio control plane (IPC, discovery, pairing, 200 ms dead-man).

pub mod config;
pub mod diagnostics;
pub mod engine;
pub mod firewall;
pub mod ipc_server;
pub mod keystore;
pub mod log_buffer;
pub mod permissions;

use engine::{DaemonEngine, HEARTBEAT_INTERVAL};
use keystore::Keystore;
use kvm_net::control::{read_pairing_message, write_control_message, ControlMessage};
use kvm_net::discovery::{
    run_paired_beacon_loop, BeaconSeenEvent, LocalDiscoveryInfo, PairedBeaconPeer,
};
use kvm_net::hot_path::{create_input_rings, spawn_udp_worker_with_mode, HotPathStats, RawControlPacket};
use kvm_os::{query_local_monitors, HeldKeysTracker, InputInjector, NormalizedInput};
use kvm_proto::hid::{MOD_LALT, MOD_LCTRL, MOD_RALT, MOD_RCTRL};
use kvm_proto::ipc::{ConnectionState, ScreenEdge};
use kvm_proto::{
    DEFAULT_CONTROL_TCP_PORT, DEFAULT_DISCOVERY_UDP_PORT, DEFAULT_INPUT_UDP_PORT,
    MAX_CLIPBOARD_BYTES,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, Notify, RwLock};
use tracing::{debug, info, warn};

fn register_os_keyring() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        let store = windows_native_keyring_store::Store::new()?;
        keyring_core::set_default_store(store);
    }
    #[cfg(target_os = "linux")]
    {
        let store = linux_keyutils_keyring_store::Store::new()?;
        keyring_core::set_default_store(store);
    }
    Ok(())
}

fn is_scroll_lock_key(ev: &NormalizedInput) -> bool {
    matches!(
        ev,
        NormalizedInput::Key { key, state }
            if *state == 1
                && key.usage_page == kvm_proto::hid::USAGE_PAGE_KEYBOARD
                && key.usage_id == 0x47
    )
}

fn is_panic_hotkey(ev: &NormalizedInput, modifiers: u8) -> bool {
    match ev {
        NormalizedInput::Key { key, state } if *state == 1 => {
            // Ctrl+Alt+Pause unconditionally unlocks & releases back to Local.
            let ctrl = (modifiers & (MOD_LCTRL | MOD_RCTRL)) != 0;
            let alt = (modifiers & (MOD_LALT | MOD_RALT)) != 0;
            ctrl && alt && key.usage_page == kvm_proto::hid::USAGE_PAGE_KEYBOARD && key.usage_id == 0x48
        }
        _ => false,
    }
}

fn create_platform_injector() -> Box<dyn InputInjector> {
    #[cfg(windows)]
    {
        Box::new(kvm_os::windows::WindowsSendInputInjector::new())
    }
    #[cfg(target_os = "linux")]
    {
        let mut inj = kvm_os::linux::LinuxWaylandInjector::new();
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            inj.start_portal_task();
        } else {
            warn!("WAYLAND_DISPLAY not set; Linux RemoteDesktop EIS injector disabled");
        }
        Box::new(inj)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(kvm_os::macos::MacOsInjector::new())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        struct NoopInjector;
        impl InputInjector for NoopInjector {
            fn inject_frame(&mut self, _: &kvm_proto::wire::InnerFrame) -> Result<(), kvm_os::OsError> {
                Ok(())
            }
            fn release_all(&mut self) -> Result<(), kvm_os::OsError> {
                Ok(())
            }
        }
        Box::new(NoopInjector)
    }
}

pub type InProcIpcRx =
    mpsc::UnboundedReceiver<(kvm_proto::ipc::DaemonRequest, std::sync::mpsc::Sender<Result<kvm_proto::ipc::DaemonResponse, String>>)>;

pub fn run_daemon(stop_flag: Arc<AtomicBool>) -> Result<(), Box<dyn std::error::Error>> {
    run_daemon_internal(stop_flag, None)
}

/// Runs the daemon with an optional direct in-process UI request channel (used by the
/// single-file Windows executable so UI↔daemon calls never fail over named pipes).
pub fn run_daemon_inproc(
    stop_flag: Arc<AtomicBool>,
    inproc_rx: InProcIpcRx,
) -> Result<(), Box<dyn std::error::Error>> {
    run_daemon_internal(stop_flag, Some(inproc_rx))
}

fn run_daemon_internal(
    stop_flag: Arc<AtomicBool>,
    inproc_rx: Option<InProcIpcRx>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Enforce single running daemon instance across standalone `kvm-daemon` and in-process UI.
    let _daemon_instance_guard = match kvm_os::single_instance::SingleInstanceGuard::try_acquire_wait(
        "daemon",
        Duration::from_secs(2),
    ) {
        Some(g) => g,
        None => {
            warn!("another shareinput daemon instance is already running; exiting duplicate");
            return Err("another shareinput daemon instance is already running".into());
        }
    };

    // 1. Register OS credential store (Windows Credential Manager / Linux keyutils)
    //    and ensure Linux XDG desktop entry exists so portals identify `shareinput`.
    #[cfg(target_os = "linux")]
    kvm_os::linux::ensure_linux_desktop_entry();
    register_os_keyring()?;

    let keystore = Keystore::new();
    let identity = keystore.load_or_create_identity()?;
    let peers = keystore.load_peers().unwrap_or_default();
    let local_monitors = query_local_monitors();
    let local_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "shareinput-host".to_owned());

    let startup_cfg = crate::config::load_config();
    let cfg_input_port = if startup_cfg.input_port > 0 {
        startup_cfg.input_port
    } else {
        DEFAULT_INPUT_UDP_PORT
    };
    let cfg_discovery_port = if startup_cfg.discovery_port > 0 {
        startup_cfg.discovery_port
    } else {
        DEFAULT_DISCOVERY_UDP_PORT
    };
    let cfg_control_port = if startup_cfg.control_port > 0 {
        startup_cfg.control_port
    } else {
        DEFAULT_CONTROL_TCP_PORT
    };

    // 2. Initialize lock-free SPSC rings and spawn the dedicated UDP hot-path OS thread
    //    (with automatic fallback if configured port is already occupied).
    let ((mut tx_prod, tx_cons), (inbound_prod, mut inbound_cons)) = create_input_rings();
    let (hs_std_tx, hs_std_rx) = std::sync::mpsc::channel::<RawControlPacket>();
    let hot_running = Arc::new(AtomicBool::new(true));
    let stats = Arc::new(HotPathStats::default());
    let inbound_notify = Arc::new(Notify::new());

    // Probe free ports before launching workers so occupied defaults never crash startup.
    let probe_udp = |preferred: u16, auto: bool| -> (u16, bool) {
        if !auto {
            return (preferred, false);
        }
        for step in 0..8u16 {
            let candidate = preferred.saturating_add(step * 10);
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), candidate);
            match std::net::UdpSocket::bind(addr) {
                Ok(_p) => return (candidate, step > 0),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(_) => break,
            }
        }
        (preferred, false)
    };
    let probe_tcp = |preferred: u16, auto: bool| -> (u16, bool) {
        if !auto {
            return (preferred, false);
        }
        for step in 0..8u16 {
            let candidate = preferred.saturating_add(step * 10);
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), candidate);
            match std::net::TcpListener::bind(addr) {
                Ok(_p) => return (candidate, step > 0),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(_) => break,
            }
        }
        (preferred, false)
    };

    let (chosen_input_port, fb_in) = probe_udp(cfg_input_port, startup_cfg.auto_fallback_ports);
    let (cfg_discovery_port, fb_disc) = probe_udp(cfg_discovery_port, startup_cfg.auto_fallback_ports);
    let (cfg_control_port, fb_ctrl) = probe_tcp(cfg_control_port, startup_cfg.auto_fallback_ports);
    let used_port_fallback = fb_in || fb_disc || fb_ctrl;
    if used_port_fallback {
        warn!(
            input_udp = chosen_input_port,
            discovery_udp = cfg_discovery_port,
            control_tcp = cfg_control_port,
            "one or more preferred ports were occupied; switched to fallback port(s)"
        );
    }

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), chosen_input_port);
    let ll_mode = startup_cfg.operating_mode;
    let ll_report_cell = Arc::new(std::sync::Mutex::new(None::<kvm_os::low_latency::LowLatencyReport>));
    let ll_report_gen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let ll_report_start = Arc::clone(&ll_report_cell);
    let ll_report_live = Arc::clone(&ll_report_cell);
    let ll_gen_start = Arc::clone(&ll_report_gen);
    let ll_gen_live = Arc::clone(&ll_report_gen);
    info!(
        version = kvm_proto::APP_VERSION,
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        pid = std::process::id(),
        requested_mode = ?ll_mode,
        log_level = %startup_cfg.log_level,
        logging_enabled = startup_cfg.logging_enabled,
        rust_log = ?std::env::var("RUST_LOG").ok(),
        exe = ?std::env::current_exe().ok(),
        config_dir = ?crate::config::config_dir(),
        wayland_display = ?std::env::var("WAYLAND_DISPLAY").ok(),
        xdg_session_type = ?std::env::var("XDG_SESSION_TYPE").ok(),
        xdg_current_desktop = ?std::env::var("XDG_CURRENT_DESKTOP").ok(),
        "shareinput daemon startup environment"
    );
    let hot_handle = spawn_udp_worker_with_mode(
        bind_addr,
        tx_cons,
        inbound_prod,
        hs_std_tx,
        Arc::clone(&inbound_notify),
        Arc::clone(&hot_running),
        Arc::clone(&stats),
        Some(Box::new(move |raw_sock| {
            #[cfg(windows)]
            kvm_os::low_latency::apply_windows_udp_fixes(raw_sock);
            #[cfg(not(windows))]
            let _ = raw_sock;
            let report = kvm_os::low_latency::apply_hot_thread_tuning(ll_mode);
            info!(mode = %report.detail, "applied OS low-latency hot-path tuning");
            if let Ok(mut g) = ll_report_start.lock() {
                *g = Some(report);
            }
            ll_gen_start.fetch_add(1, Ordering::Release);
        })),
        Some(Box::new(move |new_mode| {
            let report = kvm_os::low_latency::apply_hot_thread_tuning(new_mode);
            info!(requested = ?new_mode, mode = %report.detail, "switched OS low-latency mode live");
            if let Ok(mut g) = ll_report_live.lock() {
                *g = Some(report);
            }
            ll_gen_live.fetch_add(1, Ordering::Release);
        })),
    )
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::AddrInUse {
            format!(
                "UDP port {chosen_input_port} is already in use — enable Auto-fallback ports in Settings or close the other instance"
            )
        } else {
            format!("failed to bind UDP port {chosen_input_port}: {err}")
        }
    })?;
    let hot_waker = hot_handle.waker();
    info!(
        bound = %hot_handle.bound_addr,
        wireless = stats.wireless_link.load(Ordering::Relaxed),
        qos = "RFC 9956 DSCP 45 (NQB) + ECT(1) 0xB5",
        "dedicated hot-path UDP thread running"
    );

    // 3. Start Tokio runtime strictly for control plane, discovery, pairing, and IPC.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let beacon_peers = Arc::new(RwLock::new(Vec::<PairedBeaconPeer>::new()));
    let (mdns_tx, mut mdns_rx) = mpsc::channel(32);
    let (beacon_tx, mut beacon_rx) = mpsc::channel::<BeaconSeenEvent>(64);
    let (release_tx, mut release_rx) = mpsc::channel::<()>(16);
    let (perm_retry_tx, mut perm_retry_rx) = mpsc::channel::<()>(4);
    let state_notify = Arc::new(Notify::new());
    let shutdown_notify = Arc::new(Notify::new());
    let scanning_flag = Arc::new(AtomicBool::new(false));
    let accepting_flag = Arc::new(AtomicBool::new(true));
    let beacons_flag = Arc::new(AtomicBool::new(startup_cfg.paired_beacons_enabled));
    let local_discovery_info = LocalDiscoveryInfo {
        instance_id: format!("lankvm-{}", &identity.public_key_hex()[..12]),
        display_name: local_name.clone(),
        input_port: chosen_input_port,
        control_port: cfg_control_port,
    };

    let mut engine_val = DaemonEngine::new(
        local_name,
        chosen_input_port,
        cfg_control_port,
        identity,
        keystore,
        peers,
        local_monitors,
        stats,
        Arc::clone(&beacon_peers),
        hot_handle.cmd_tx.clone(),
        mdns_tx.clone(),
        Arc::clone(&scanning_flag),
        Arc::clone(&accepting_flag),
        Arc::clone(&beacons_flag),
    );
    engine_val.active_ports.discovery_udp = cfg_discovery_port;
    engine_val.active_ports.used_fallback = used_port_fallback;
    engine_val.ll_report = Arc::clone(&ll_report_cell);
    engine_val.ll_report_gen = Arc::clone(&ll_report_gen);
    engine_val.hot_waker = Some(hot_waker.clone());
    // Wait briefly for the hot-path worker's initial OS tuning report.
    let init_deadline = std::time::Instant::now() + Duration::from_millis(50);
    while ll_report_gen.load(Ordering::Acquire) == 0 && std::time::Instant::now() < init_deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    if let Ok(g) = ll_report_cell.lock()
        && let Some(ref rep) = *g
    {
        engine_val.effective_mode = rep.effective_mode;
        engine_val.effective_mode_detail = rep.detail.clone();
    }
    let engine = Arc::new(Mutex::new(engine_val));

    rt.block_on(async move {
        engine.lock().await.sync_beacon_peers().await;

        // Paired HMAC discovery beacon loop + opt-in pairing-mode LAN broadcast discovery.
        let bp = Arc::clone(&beacon_peers);
        let disc_scan = Arc::clone(&scanning_flag);
        let disc_accept = Arc::clone(&accepting_flag);
        let disc_beacons = Arc::clone(&beacons_flag);
        let disc_tx = mdns_tx.clone();
        tokio::spawn(async move {
            if let Err(err) = run_paired_beacon_loop(
                cfg_discovery_port,
                chosen_input_port,
                bp,
                beacon_tx,
                local_discovery_info,
                disc_scan,
                disc_accept,
                disc_beacons,
                disc_tx,
            )
            .await
            {
                warn!(?err, "paired discovery beacon loop stopped");
            }
        });

        // Persistent clipboard worker (keeps `arboard::Clipboard` alive so Wayland KDE
        // serves paste requests reliably, and retries Windows clipboard locks cleanly).
        let (clip_set_tx, clip_set_rx) = std::sync::mpsc::channel::<String>();
        let (clip_changed_tx, mut clip_changed_rx) = mpsc::unbounded_channel::<String>();
        let clipboard_active = Arc::new(AtomicBool::new(false));
        let clip_active_worker = Arc::clone(&clipboard_active);
        let clip_stop = Arc::clone(&stop_flag);
        let _ = std::thread::Builder::new()
            .name("kvm-clipboard".into())
            .spawn(move || {
                run_persistent_clipboard_thread(
                    clip_set_rx,
                    clip_changed_tx,
                    clip_active_worker,
                    clip_stop,
                );
            });

        // Low-priority TCP control server (CPace pairing + isolated bulk clipboard plane).
        let ctrl_engine = Arc::clone(&engine);
        let ctrl_clip_tx = clip_set_tx.clone();
        let rx_clip_dedup = Arc::new(Mutex::new(kvm_net::clipboard::ClipboardDedup::new()));
        let tx_clip_dedup = Arc::new(Mutex::new(kvm_net::clipboard::ClipboardDedup::new()));
        let latest_local_clip: Arc<Mutex<Option<(u64, [u8; 32], String)>>> =
            Arc::new(Mutex::new(None));
        let ctrl_tx_dedup = Arc::clone(&tx_clip_dedup);
        let ctrl_rx_dedup = Arc::clone(&rx_clip_dedup);
        let ctrl_latest_clip = Arc::clone(&latest_local_clip);
        let pull_rx_dedup = Arc::clone(&rx_clip_dedup);
        let pull_tx_dedup = Arc::clone(&tx_clip_dedup);
        let pull_clip_tx = clip_set_tx.clone();
        tokio::spawn(async move {
            if let Err(err) = run_tcp_control_server(
                cfg_control_port,
                ctrl_engine,
                ctrl_clip_tx,
                ctrl_rx_dedup,
                ctrl_tx_dedup,
                ctrl_latest_clip,
            )
            .await
            {
                warn!(?err, "TCP control server stopped");
            }
        });

        // Outbound bulk clipboard relay (RFC 8622 LE / AC_BK QoS, input-aware airtime
        // pacer, normalized 256-bit BLAKE2s echo suppression, and buffer zeroization).
        // Also caches the latest local clipboard and emits a 24 B `KIND_CLIPBOARD_NOTIFY`
        // over Noise UDP 24810 when TCP push fails (or as backup) so peers pull it over
        // reverse Noise TCP 24812 even through one-way firewalls!
        let clip_engine = Arc::clone(&engine);
        let out_latest_clip = Arc::clone(&latest_local_clip);
        tokio::spawn(async move {
            let pacer = kvm_net::clipboard::ClipboardPacer::default();
            let clip_mono = std::time::Instant::now();
            let mut offer_id_seq: u64 = 1;
            while let Some(mut text) = clip_changed_rx.recv().await {
                use zeroize::Zeroize;
                if text.is_empty() || text.len() > MAX_CLIPBOARD_BYTES {
                    text.zeroize();
                    continue;
                }
                let normalized = kvm_proto::clipboard::normalize_line_endings(&text, false);
                let hash = kvm_net::clipboard::content_hash_256(normalized.as_bytes());
                let (targets, hot_stats) = {
                    let eng = clip_engine.lock().await;
                    let list: Vec<_> = if eng.config.share_clipboard && !eng.paused {
                        let my_id = crate::keystore::to_hex(&eng.identity.public_key[..8]);
                        eng.peers
                            .iter()
                            .filter(|p| p.permissions.allow_clipboard && eng.connected_peers.contains_key(&p.peer_id))
                            .filter_map(|p| {
                                eng.tcp_auth_for_peer(&p.peer_id)
                                    .map(|(priv_k, rem_pub, psk, addr)| {
                                        (p.peer_id.clone(), addr, my_id.clone(), priv_k, rem_pub, psk)
                                    })
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                    (list, Arc::clone(&eng.stats))
                };
                if targets.is_empty() {
                    debug!(len = normalized.len(), "outbound clipboard step=skip (no connected peer allowing clipboard)");
                    text.zeroize();
                    continue;
                }
                debug!(
                    len = normalized.len(),
                    target_count = targets.len(),
                    "outbound clipboard step=prepare"
                );
                if tx_clip_dedup.lock().await.matches_last(&hash) {
                    hot_stats.clip_dedup_dropped.fetch_add(1, Ordering::Relaxed);
                    debug!(len = normalized.len(), "outbound clipboard step=dedup-skip (same hash as last sent/received)");
                    text.zeroize();
                    continue;
                }
                let oid = offer_id_seq;
                offer_id_seq = offer_id_seq.wrapping_add(1).max(1);
                {
                    let mut cache = out_latest_clip.lock().await;
                    if let Some((_, _, ref mut old)) = *cache {
                        old.zeroize();
                    }
                    *cache = Some((oid, hash, normalized.clone()));
                }
                let hash_prefix = u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]);
                let mut sent_any = false;
                let tier = kvm_proto::clipboard::ClipboardTier::classify(
                    normalized.len(),
                    kvm_proto::clipboard::ClipMime::TextUtf8,
                );
                for (peer_id, addr, my_id, local_priv, remote_pub, psk) in targets {
                    debug!(%addr, %peer_id, len = normalized.len(), offer_id = oid, ?tier, "outbound clipboard step=tcp-connect");
                    let mut tcp_ok = false;
                    match tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => {
                            debug!(%addr, %peer_id, offer_id = oid, "outbound clipboard step=tcp-connected");
                            kvm_net::qos::configure_tcp_bulk_clipboard(&stream);
                            let mut ch = match kvm_net::secure_tcp::client_handshake(
                                stream,
                                &local_priv,
                                &remote_pub,
                                peer_id.clone(),
                                &psk,
                            )
                            .await
                            {
                                Ok(c) => {
                                    debug!(%addr, %peer_id, offer_id = oid, "outbound clipboard step=noise-handshake-ok");
                                    c
                                }
                                Err(err) => {
                                    warn!(%addr, %peer_id, ?err, "encrypted clipboard TCP handshake failed; falling back to UDP clipboard notify");
                                    let eng = clip_engine.lock().await;
                                    if let Some(conn) = eng.connected_peers.get(&peer_id) {
                                        let notify = kvm_proto::wire::InnerFrame::clipboard_notify(
                                            eng.timestamp_us(),
                                            oid,
                                            normalized.len() as u32,
                                            hash_prefix,
                                        );
                                        let _ = eng.hot_cmd_tx.send(kvm_net::hot_path::HotPathCommand::SendTargetedFrame {
                                            peer_addr: conn.peer_addr,
                                            frame: notify,
                                        });
                                        if let Some(ref w) = eng.hot_waker {
                                            w.wake();
                                        }
                                        sent_any = true;
                                    }
                                    continue;
                                }
                            };
                            let send_res = match tier {
                                Some(kvm_proto::clipboard::ClipboardTier::MicroEager) => {
                                    let msg = ControlMessage::Clipboard {
                                        peer_id: my_id,
                                        msg: kvm_proto::clipboard::ClipboardMsg::Offer {
                                            offer_id: oid,
                                            content_hash: hash,
                                            formats: vec![kvm_proto::clipboard::FormatMeta {
                                                mime: kvm_proto::clipboard::ClipMime::TextUtf8,
                                                uncompressed_len: normalized.len() as u32,
                                            }],
                                            inline_payload: Some(normalized.as_bytes().to_vec()),
                                            compressed: false,
                                        },
                                    };
                                    ch.send_msg(&msg).await
                                }
                                _ => {
                                    let chunks = kvm_net::clipboard::chunk_payload(
                                        oid,
                                        kvm_proto::clipboard::ClipMime::TextUtf8,
                                        normalized.as_bytes(),
                                    );
                                    let mut res = Ok(());
                                    for chunk in chunks {
                                        let delay = pacer.delay_before_chunk(
                                            hot_stats.wireless_link.load(Ordering::Relaxed),
                                            hot_stats.last_jitter_us.load(Ordering::Relaxed),
                                            hot_stats.ecn_ce_recent.load(Ordering::Relaxed),
                                            clip_mono.elapsed().as_micros() as u64,
                                            hot_stats.last_input_tx_us.load(Ordering::Relaxed),
                                        );
                                        if !delay.is_zero() {
                                            hot_stats.clip_yield_events.fetch_add(1, Ordering::Relaxed);
                                            tokio::time::sleep(delay).await;
                                        }
                                        let msg = ControlMessage::Clipboard {
                                            peer_id: my_id.clone(),
                                            msg: chunk,
                                        };
                                        if let Err(e) = ch.send_msg(&msg).await {
                                            res = Err(e);
                                            break;
                                        }
                                    }
                                    res
                                }
                            };
                            match send_res {
                                Ok(()) => {
                                    tcp_ok = true;
                                    sent_any = true;
                                    info!(%addr, %peer_id, len = normalized.len(), offer_id = oid, "sent Noise-encrypted clipboard payload (DSCP LE / AC_BK)");
                                }
                                Err(err) => {
                                    warn!(%addr, %peer_id, ?err, "failed to write clipboard payload to peer");
                                }
                            }
                        }
                        Ok(Err(err)) => {
                            warn!(%addr, %peer_id, ?err, "failed to connect TCP for clipboard sync; falling back to UDP clipboard notify");
                        }
                        Err(_) => {
                            warn!(%addr, %peer_id, "clipboard TCP connect timed out; falling back to UDP clipboard notify");
                        }
                    }
                    if !tcp_ok {
                        let eng = clip_engine.lock().await;
                        if let Some(conn) = eng.connected_peers.get(&peer_id) {
                            let notify = kvm_proto::wire::InnerFrame::clipboard_notify(
                                eng.timestamp_us(),
                                oid,
                                normalized.len() as u32,
                                hash_prefix,
                            );
                            let _ = eng.hot_cmd_tx.send(kvm_net::hot_path::HotPathCommand::SendTargetedFrame {
                                peer_addr: conn.peer_addr,
                                frame: notify,
                            });
                            if let Some(ref w) = eng.hot_waker {
                                w.wake();
                            }
                            sent_any = true;
                            info!(%peer_id, offer_id = oid, len = normalized.len(), "sent KIND_CLIPBOARD_NOTIFY over UDP (peer will pull via reverse TCP)");
                        }
                    }
                }
                if sent_any {
                    let _ = tx_clip_dedup.lock().await.record_if_new(hash, oid);
                }
                text.zeroize();
            }
        });

        // Opt-in encrypted peer log file sync (OFF by default; zero feedback loop).
        // Sends only local entries (`!target.starts_with("peer:")`) over Noise TCP using DSCP LE / AC_BK.
        let log_sync_engine = Arc::clone(&engine);
        let log_sync_stop = Arc::clone(&stop_flag);
        tokio::spawn(async move {
            let mut cursor_seq: u64 = crate::log_buffer::latest_log_seq();
            let mut was_enabled = false;
            let mut last_err_log: Option<std::time::Instant> = None;
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if log_sync_stop.load(Ordering::Acquire) {
                    break;
                }
                let (enabled, my_id, my_name, targets) = {
                    let eng = log_sync_engine.lock().await;
                    let en = eng.config.sync_logs_enabled && !eng.paused;
                    if !en {
                        (false, String::new(), String::new(), Vec::new())
                    } else {
                        let id = crate::keystore::to_hex(&eng.identity.public_key[..8]);
                        let name = eng.local_name.clone();
                        let list: Vec<_> = eng
                            .connected_peers
                            .keys()
                            .filter_map(|pid| {
                                eng.tcp_auth_for_peer(pid)
                                    .map(|(priv_k, rem_pub, psk, addr)| (pid.clone(), addr, priv_k, rem_pub, psk))
                            })
                            .collect();
                        (true, id, name, list)
                    }
                };
                if !enabled {
                    was_enabled = false;
                    cursor_seq = crate::log_buffer::latest_log_seq();
                    continue;
                }
                if !was_enabled {
                    was_enabled = true;
                    // On initial enable, ship recent buffered history (up to 100 entries) immediately.
                    cursor_seq = crate::log_buffer::latest_log_seq().saturating_sub(100);
                }
                if targets.is_empty() {
                    continue;
                }
                let (entries, next_seq) = crate::log_buffer::get_local_logs_since(cursor_seq);
                if entries.is_empty() {
                    cursor_seq = next_seq;
                    continue;
                }
                let mut sent_any = false;
                let mut first_err: Option<String> = None;
                for (peer_id, addr, local_priv, remote_pub, psk) in targets {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => {
                            kvm_net::qos::configure_tcp_bulk_clipboard(&stream);
                            match kvm_net::secure_tcp::client_handshake(
                                stream,
                                &local_priv,
                                &remote_pub,
                                peer_id,
                                &psk,
                            )
                            .await
                            {
                                Ok(mut ch) => {
                                    let msg = ControlMessage::LogSync {
                                        peer_id: my_id.clone(),
                                        sender_name: my_name.clone(),
                                        entries: entries.clone(),
                                    };
                                    match ch.send_msg(&msg).await {
                                        Ok(()) => sent_any = true,
                                        Err(err) => {
                                            first_err.get_or_insert_with(|| format!("LogSync send to {addr} failed: {err:?}"));
                                        }
                                    }
                                }
                                Err(err) => {
                                    first_err.get_or_insert_with(|| format!("LogSync Noise handshake to {addr} failed: {err:?}"));
                                }
                            }
                        }
                        Ok(Err(err)) => {
                            first_err.get_or_insert_with(|| format!("LogSync TCP connect to {addr} failed: {err}"));
                        }
                        Err(_) => {
                            first_err.get_or_insert_with(|| format!("LogSync TCP connect to {addr} timed out"));
                        }
                    }
                }
                if sent_any {
                    cursor_seq = next_seq;
                } else if let Some(msg) = first_err
                    && last_err_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
                {
                    last_err_log = Some(std::time::Instant::now());
                    warn!("{msg}");
                }
            }
        });

        // Local IPC server for on-demand `kvm-ui`.
        let ipc_engine = Arc::clone(&engine);
        let ipc_release = release_tx.clone();
        let ipc_perm = perm_retry_tx.clone();
        let ipc_state = Arc::clone(&state_notify);
        let ipc_stop = Arc::clone(&stop_flag);
        let ipc_shutdown = Arc::clone(&shutdown_notify);
        tokio::spawn(async move {
            if let Err(err) = ipc_server::run_ipc_server(
                ipc_engine,
                ipc_release,
                ipc_perm,
                ipc_state,
                ipc_stop,
                ipc_shutdown,
            )
            .await
            {
                warn!(?err, "local IPC server stopped");
            }
        });

        // Direct in-process UI request loop (zero named-pipe dependency on single-exe Windows).
        // Dispatches each request in its own task so a 5 s TCP connect never stalls status polls.
        if let Some(mut rx) = inproc_rx {
            let inproc_engine = Arc::clone(&engine);
            let inproc_release = release_tx.clone();
            let inproc_perm = perm_retry_tx.clone();
            let inproc_state = Arc::clone(&state_notify);
            let inproc_stop = Arc::clone(&stop_flag);
            let inproc_shutdown = Arc::clone(&shutdown_notify);
            tokio::spawn(async move {
                while let Some((req, resp_tx)) = rx.recv().await {
                    let eng = Arc::clone(&inproc_engine);
                    let rel = inproc_release.clone();
                    let perm = inproc_perm.clone();
                    let stn = Arc::clone(&inproc_state);
                    let sf = Arc::clone(&inproc_stop);
                    let sn = Arc::clone(&inproc_shutdown);
                    tokio::spawn(async move {
                        let resp =
                            ipc_server::dispatch_request(req, &eng, &rel, &perm, &stn, &sf, &sn).await;
                        let _ = resp_tx.send(Ok(resp));
                    });
                }
            });
        }

        // Main supervisor tick: drains inbound input frames, checks 200 ms dead-man switch,
        // forwards Noise handshakes, sends heartbeats, manages capture & edge crossing.
        let mut injector = create_platform_injector();
        let mut local_held = HeldKeysTracker::new();
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_hb_sent = std::time::Instant::now();
        let mut hb_tick = tokio::time::interval(HEARTBEAT_INTERVAL);
        hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut retry_tick = tokio::time::interval(Duration::from_secs(1));
        retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut scroll_lock_tick = tokio::time::interval(Duration::from_millis(250));
        scroll_lock_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        #[cfg(target_os = "linux")]
        let mut last_scroll_leds = kvm_os::linux::read_scroll_lock_led_states();
        #[cfg(windows)]
        let mut last_win_scroll_lock = kvm_os::windows::get_scroll_lock_toggle_state();
        let mut last_scroll_toggle_at: Option<std::time::Instant> = None;
        let mut last_edges: Vec<ScreenEdge> = Vec::new();
        let mut last_paused = false;
        let mut last_state = ConnectionState::Local;
        let mut last_capture_enabled = true;
        let mut local_capture_active = false;
        let mut last_synced_peer_addrs: Vec<(String, String)> = Vec::new();

        // Tracks virtual cursor on the remote PC so pushing back across the entry edge
        // automatically returns input control to the local PC.
        struct RemoteCursor {
            entry_edge: ScreenEdge,
            entered_at: std::time::Instant,
            x: f64,
            y: f64,
            w: f64,
            h: f64,
        }
        impl RemoteCursor {
            fn enter(edge: ScreenEdge, w: u32, h: u32, seam_ratio: f32) -> Self {
                let (wf, hf) = (f64::from(w.max(320)), f64::from(h.max(240)));
                let r = f64::from(seam_ratio.clamp(0.001, 0.999));
                // Place slightly inside the entry edge so micro-jitter on crossing never
                // bounces straight back to LOCAL.
                let inset = 8.0;
                let (x, y) = match edge {
                    ScreenEdge::Right => (inset, r * hf),
                    ScreenEdge::Left => (wf - inset, r * hf),
                    ScreenEdge::Bottom => (r * wf, inset),
                    ScreenEdge::Top => (r * wf, hf - inset),
                };
                Self {
                    entry_edge: edge,
                    entered_at: std::time::Instant::now(),
                    x,
                    y,
                    w: wf,
                    h: hf,
                }
            }
            fn return_seam_ratio(&self) -> f32 {
                let r = match self.entry_edge {
                    ScreenEdge::Left | ScreenEdge::Right => self.y / self.h.max(1.0),
                    ScreenEdge::Top | ScreenEdge::Bottom => self.x / self.w.max(1.0),
                };
                r.clamp(0.001, 0.999) as f32
            }
            fn apply_delta(&mut self, dx: i32, dy: i32, locked: bool) -> bool {
                self.x += f64::from(dx);
                self.y += f64::from(dy);
                if locked || self.entered_at.elapsed() < Duration::from_millis(120) {
                    self.x = self.x.clamp(0.0, self.w);
                    self.y = self.y.clamp(0.0, self.h);
                    return false;
                }
                match self.entry_edge {
                    ScreenEdge::Right => {
                        self.x = self.x.min(self.w);
                        self.y = self.y.clamp(0.0, self.h);
                        self.x < -8.0
                    }
                    ScreenEdge::Left => {
                        self.x = self.x.max(0.0);
                        self.y = self.y.clamp(0.0, self.h);
                        self.x > self.w + 8.0
                    }
                    ScreenEdge::Bottom => {
                        self.x = self.x.clamp(0.0, self.w);
                        self.y = self.y.min(self.h);
                        self.y < -8.0
                    }
                    ScreenEdge::Top => {
                        self.x = self.x.clamp(0.0, self.w);
                        self.y = self.y.max(0.0);
                        self.y > self.h + 8.0
                    }
                }
            }
        }
        let mut remote_cursor: Option<RemoteCursor> = None;
        let mut logged_first_remote_input = false;

        // Unified platform capture event channel (Activated, Deactivated, ActivateFailed, Input, MonitorsUpdated).
        #[cfg(not(any(target_os = "linux", windows)))]
        enum UnifiedCapEvent {
            #[allow(dead_code)]
            Activated(u64, ScreenEdge, f32),
            #[allow(dead_code)]
            Deactivated(Option<u64>),
            #[allow(dead_code)]
            ActivateFailed(String),
            #[allow(dead_code)]
            Input(NormalizedInput),
            #[allow(dead_code)]
            Monitors(Vec<kvm_proto::ipc::MonitorRect>),
        }
        #[cfg(any(target_os = "linux", windows))]
        enum UnifiedCapEvent {
            Activated(u64, ScreenEdge, f32),
            Deactivated(Option<u64>),
            #[allow(dead_code)]
            ActivateFailed(String),
            Input(NormalizedInput),
            Monitors(Vec<kvm_proto::ipc::MonitorRect>),
        }
        let (cap_tx, mut cap_rx) = mpsc::unbounded_channel::<UnifiedCapEvent>();
        let mut active_win_gen: Option<u64> = None;

        #[cfg(target_os = "linux")]
        let spawn_linux_capture = |out_tx: &mpsc::UnboundedSender<UnifiedCapEvent>| {
            std::env::var_os("WAYLAND_DISPLAY")?;
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            kvm_os::linux::spawn_wayland_capture_thread(cmd_rx, ev_tx);
            let fwd = out_tx.clone();
            tokio::spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    let mapped = match ev {
                        kvm_os::linux::CaptureEvent::Activated { edge, seam_ratio, .. } => {
                            UnifiedCapEvent::Activated(0, edge, seam_ratio)
                        }
                        kvm_os::linux::CaptureEvent::Deactivated => UnifiedCapEvent::Deactivated(None),
                        kvm_os::linux::CaptureEvent::Input(inp) => UnifiedCapEvent::Input(inp),
                        kvm_os::linux::CaptureEvent::MonitorsUpdated(m) => {
                            UnifiedCapEvent::Monitors(m)
                        }
                    };
                    if fwd.send(mapped).is_err() {
                        break;
                    }
                }
            });
            Some(cmd_tx)
        };

        #[cfg(target_os = "linux")]
        let mut cap_ctrl = spawn_linux_capture(&cap_tx);

        #[cfg(windows)]
        let cap_ctrl = {
            let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            kvm_os::windows::spawn_windows_capture_thread(cmd_rx, ev_tx);
            let cap_tx_fwd = cap_tx.clone();
            tokio::spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    let mapped = match ev {
                        kvm_os::windows::WinCaptureEvent::Activated {
                            activation_gen,
                            edge,
                            seam_ratio,
                        } => UnifiedCapEvent::Activated(activation_gen, edge, seam_ratio),
                        kvm_os::windows::WinCaptureEvent::Deactivated { activation_gen } => {
                            UnifiedCapEvent::Deactivated(Some(activation_gen))
                        }
                        kvm_os::windows::WinCaptureEvent::ActivateFailed { reason, .. } => {
                            UnifiedCapEvent::ActivateFailed(reason)
                        }
                        kvm_os::windows::WinCaptureEvent::Input(inp) => UnifiedCapEvent::Input(inp),
                        kvm_os::windows::WinCaptureEvent::MonitorsUpdated(m) => {
                            UnifiedCapEvent::Monitors(m)
                        }
                    };
                    if cap_tx_fwd.send(mapped).is_err() {
                        break;
                    }
                }
            });
            Some(cmd_tx)
        };

        #[cfg(not(any(target_os = "linux", windows)))]
        let cap_ctrl: Option<()> = None;

        #[cfg(target_os = "linux")]
        type CapCtrl = Option<mpsc::UnboundedSender<kvm_os::linux::CaptureCommand>>;
        #[cfg(windows)]
        type CapCtrl = Option<std::sync::mpsc::Sender<kvm_os::windows::WinCaptureCommand>>;
        #[cfg(not(any(target_os = "linux", windows)))]
        type CapCtrl = Option<()>;

        let release_capture = |ctrl: &CapCtrl, seam_ratio: Option<f32>| {
            #[cfg(target_os = "linux")]
            if let Some(tx) = ctrl {
                let _ = tx.send(kvm_os::linux::CaptureCommand::Release { seam_ratio });
            }
            #[cfg(windows)]
            if let Some(tx) = ctrl {
                let _ = tx.send(kvm_os::windows::WinCaptureCommand::Release { seam_ratio });
            }
            #[cfg(not(any(target_os = "linux", windows)))]
            let _ = (ctrl, seam_ratio);
        };

        let send_capture_edges = |ctrl: &CapCtrl, edges: Vec<ScreenEdge>| {
            #[cfg(target_os = "linux")]
            if let Some(tx) = ctrl {
                let _ = tx.send(kvm_os::linux::CaptureCommand::SetEdges(edges));
            }
            #[cfg(windows)]
            if let Some(tx) = ctrl {
                let _ = tx.send(kvm_os::windows::WinCaptureCommand::SetEdges(edges));
            }
            #[cfg(not(any(target_os = "linux", windows)))]
            let _ = (ctrl, edges);
        };

        let send_capture_enabled = |ctrl: &CapCtrl, en: bool| {
            #[cfg(target_os = "linux")]
            if let Some(tx) = ctrl {
                let _ = tx.send(kvm_os::linux::CaptureCommand::SetEnabled(en));
            }
            #[cfg(windows)]
            if let Some(tx) = ctrl {
                let _ = tx.send(kvm_os::windows::WinCaptureCommand::SetEnabled(en));
            }
            #[cfg(not(any(target_os = "linux", windows)))]
            let _ = (ctrl, en);
        };

        let send_targeted_heartbeats = |eng: &mut DaemonEngine, held_digest: u32| {
            for (peer_addr, hb) in eng.build_outgoing_heartbeats(held_digest) {
                let _ = eng.hot_cmd_tx.send(kvm_net::hot_path::HotPathCommand::SendTargetedFrame {
                    peer_addr,
                    frame: hb,
                });
            }
        };

        let flush_targeted_frames = |eng: &mut DaemonEngine| {
            if eng.pending_targeted_frames.is_empty() {
                return false;
            }
            for (peer_addr, frame) in eng.pending_targeted_frames.drain(..) {
                let _ = eng.hot_cmd_tx.send(kvm_net::hot_path::HotPathCommand::SendTargetedFrame {
                    peer_addr,
                    frame,
                });
            }
            true
        };

        let _ = cap_tx;

        info!("kvm-daemon ready");

        loop {
            if stop_flag.load(Ordering::Acquire) {
                break;
            }

            tokio::select! {
                _ = shutdown_notify.notified() => {
                    info!("shutdown requested; stopping shareinput daemon");
                    break;
                }
                _ = tokio::signal::ctrl_c() => {
                    info!("shutdown signal received");
                    break;
                }
                Some(_) = release_rx.recv() => {
                    let mut eng = engine.lock().await;
                    let _ = injector.release_all();
                    eng.pending_release_all_inject = false;
                    eng.pending_release_capture = false;
                    let _ = local_held.drain_all();
                    local_capture_active = false;
                    active_win_gen = None;
                    let _ = flush_targeted_frames(&mut eng);
                    if eng.send_immediate_hb {
                        eng.send_immediate_hb = false;
                        send_targeted_heartbeats(&mut eng, local_held.digest());
                    }
                    hot_waker.wake();
                    last_state = eng.state;
                    release_capture(&cap_ctrl, remote_cursor.take().map(|rc| rc.return_seam_ratio()));
                }
                _ = state_notify.notified() => {
                    let mut eng = engine.lock().await;
                    if eng.pending_release_all_inject {
                        eng.pending_release_all_inject = false;
                        let _ = injector.release_all();
                    }
                    let flushed = flush_targeted_frames(&mut eng);
                    if eng.pending_release_capture
                        || (local_capture_active && eng.state != ConnectionState::Remote)
                    {
                        eng.pending_release_capture = false;
                        local_capture_active = false;
                        active_win_gen = None;
                        let ret = remote_cursor.take().map(|rc| rc.return_seam_ratio());
                        let _ = local_held.drain_all();
                        release_capture(&cap_ctrl, ret);
                    }
                    // Unrestricted low-latency mode: never disable local edge capture while receiving foreign input.
                    let want_capture_enabled = !eng.paused;
                    if want_capture_enabled != last_capture_enabled {
                        last_capture_enabled = want_capture_enabled;
                        send_capture_enabled(&cap_ctrl, want_capture_enabled);
                    }
                    if eng.state == ConnectionState::Remote && !local_capture_active {
                        #[cfg(target_os = "linux")]
                        {
                            warn!("manual SwitchToPeer on Linux Wayland requires crossing a screen edge barrier; reverting phantom REMOTE → LOCAL");
                            if let Some(rel) = eng.exit_remote() {
                                let _ = tx_prod.push(rel);
                                if eng.send_immediate_hb {
                                    eng.send_immediate_hb = false;
                                    send_targeted_heartbeats(&mut eng, local_held.digest());
                                }
                                hot_waker.wake();
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let target_edge = eng
                                .controlling_peer_id
                                .as_deref()
                                .and_then(|id| {
                                    eng.peer_edges()
                                        .into_iter()
                                        .find(|(pid, _)| pid == id)
                                        .map(|(_, e)| e)
                                });
                            #[cfg(windows)]
                            if let Some(tx) = &cap_ctrl {
                                let edges = eng.active_peer_edges();
                                if !edges.is_empty() && edges != last_edges {
                                    let _ = tx.send(kvm_os::windows::WinCaptureCommand::SetEdges(edges.clone()));
                                    last_edges = edges;
                                }
                                let _ = tx.send(kvm_os::windows::WinCaptureCommand::Activate { edge: target_edge });
                                local_capture_active = true;
                            }
                            if eng.send_immediate_hb {
                                eng.send_immediate_hb = false;
                                if let Some(pid) = eng.controlling_peer_id.as_deref()
                                    && let Some(conn) = eng.connected_peers.get(pid)
                                {
                                    let hb = eng.make_heartbeat_for_state(
                                        kvm_proto::wire::STATE_REMOTE,
                                        local_held.digest(),
                                        conn.last_peer_ts_us,
                                    );
                                    if tx_prod.push(hb).is_err() {
                                        let _ = eng.hot_cmd_tx.send(kvm_net::hot_path::HotPathCommand::SendTargetedFrame {
                                            peer_addr: conn.peer_addr,
                                            frame: hb,
                                        });
                                    }
                                }
                            }
                            if let Some(edge) = target_edge && remote_cursor.is_none() {
                                let (pw, ph) = eng.active_peer_screen_size();
                                remote_cursor = Some(RemoteCursor::enter(edge, pw, ph, 0.5));
                                logged_first_remote_input = false;
                                let _ = tx_prod.push(eng.initial_remote_entry_frame(edge, 0.5));
                            }
                            hot_waker.wake();
                        }
                    } else if eng.send_immediate_hb {
                        eng.send_immediate_hb = false;
                        send_targeted_heartbeats(&mut eng, local_held.digest());
                        hot_waker.wake();
                    } else if flushed {
                        hot_waker.wake();
                    }
                    last_state = eng.state;
                }
                Some(_) = perm_retry_rx.recv() => {
                    info!("user requested OS input & remote control permissions again");
                    #[cfg(target_os = "linux")]
                    {
                        if let Some(fresh_ctrl) = spawn_linux_capture(&cap_tx) {
                            // Drop old sender to cleanly close prior InputCapture session.
                            drop(cap_ctrl.take());
                            cap_ctrl = Some(fresh_ctrl);
                            last_edges.clear();
                            let mut fresh_inj = kvm_os::linux::LinuxWaylandInjector::new();
                            fresh_inj.restart_portal_task();
                            injector = Box::new(fresh_inj);
                        }
                    }
                    #[cfg(windows)]
                    {
                        let monitors = query_local_monitors();
                        engine.lock().await.local_monitors = monitors;
                    }
                }
                Some(host) = mdns_rx.recv() => {
                    let mut eng = engine.lock().await;
                    if eng.discovered_hosts.contains_key(&host.instance_name)
                        || eng.discovered_hosts.len() < 64
                    {
                        eng.discovered_hosts.insert(host.instance_name.clone(), host);
                    }
                }
                Some(beacon) = beacon_rx.recv() => {
                    let mut eng = engine.lock().await;
                    eng.on_beacon_seen(beacon);
                }
                Some(cap_ev) = cap_rx.recv() => {
                    let mut eng = engine.lock().await;
                    match cap_ev {
                        UnifiedCapEvent::Monitors(m) => {
                            eng.local_monitors = m;
                        }
                        UnifiedCapEvent::Activated(win_gen, edge, seam_ratio) => {
                            // Unrestricted low-latency mode: allow instant bidirectional switching across PCs.
                            if let Some(peer_id) = eng.peer_for_edge(edge) {
                                if eng.enter_remote(&peer_id).is_ok() {
                                    #[cfg(windows)]
                                    if let Some(tx) = &cap_ctrl {
                                        let _ = tx.send(kvm_os::windows::WinCaptureCommand::ConfirmActive {
                                            activation_gen: win_gen,
                                        });
                                        active_win_gen = Some(win_gen);
                                    }
                                    #[cfg(not(windows))]
                                    let _ = win_gen;
                                    local_capture_active = true;
                                    last_state = ConnectionState::Remote;
                                    let (pw, ph) = eng.active_peer_screen_size();
                                    remote_cursor = Some(RemoteCursor::enter(edge, pw, ph, seam_ratio));
                                    logged_first_remote_input = false;
                                    let _ = flush_targeted_frames(&mut eng);
                                    // Send STATE_REMOTE *before* initial_remote_entry_frame on the
                                    // SAME FIFO ring (`tx_prod`) so the peer never sees input before
                                    // the mode switch or out-of-order relative to RELEASE_ALL!
                                    if eng.send_immediate_hb {
                                        eng.send_immediate_hb = false;
                                        let ts_echo = eng
                                            .controlling_peer_id
                                            .as_deref()
                                            .and_then(|id| eng.connected_peers.get(id))
                                            .map(|c| c.last_peer_ts_us)
                                            .unwrap_or(0);
                                        let hb = eng.make_heartbeat_for_state(
                                            kvm_proto::wire::STATE_REMOTE,
                                            local_held.digest(),
                                            ts_echo,
                                        );
                                        if tx_prod.push(hb).is_err()
                                            && let Some(pid) = eng.controlling_peer_id.as_deref()
                                            && let Some(conn) = eng.connected_peers.get(pid)
                                        {
                                            let _ = eng.hot_cmd_tx.send(kvm_net::hot_path::HotPathCommand::SendTargetedFrame {
                                                peer_addr: conn.peer_addr,
                                                frame: hb,
                                            });
                                        }
                                    }
                                    let _ = tx_prod.push(eng.initial_remote_entry_frame(edge, seam_ratio));
                                    hot_waker.wake();
                                } else {
                                    local_capture_active = false;
                                    active_win_gen = None;
                                    release_capture(&cap_ctrl, Some(seam_ratio));
                                }
                            } else {
                                debug!(?edge, state = ?eng.state, "edge activation rejected (no eligible peer)");
                                local_capture_active = false;
                                active_win_gen = None;
                                release_capture(&cap_ctrl, Some(seam_ratio));
                            }
                        }
                        UnifiedCapEvent::ActivateFailed(reason) => {
                            warn!(%reason, "OS capture activation failed; reverting REMOTE → LOCAL");
                            local_capture_active = false;
                            active_win_gen = None;
                            remote_cursor = None;
                            let _ = local_held.drain_all();
                            if let Some(rel) = eng.exit_remote() {
                                last_state = ConnectionState::Local;
                                let _ = tx_prod.push(rel);
                                if eng.send_immediate_hb {
                                    eng.send_immediate_hb = false;
                                    send_targeted_heartbeats(&mut eng, local_held.digest());
                                }
                                hot_waker.wake();
                            }
                        }
                        UnifiedCapEvent::Deactivated(maybe_gen) => {
                            if let (Some(ev_gen), Some(cur_gen)) = (maybe_gen, active_win_gen)
                                && ev_gen != cur_gen
                            {
                                debug!(ev_gen, cur_gen, "ignored stale Deactivated token");
                                continue;
                            }
                            active_win_gen = None;
                            local_capture_active = false;
                            remote_cursor = None;
                            let _ = local_held.drain_all();
                            if let Some(rel) = eng.exit_remote() {
                                last_state = ConnectionState::Local;
                                // Push RELEASE_ALL *before* STATE_LOCAL on the same FIFO ring so
                                // trailing queued MouseRel frames cannot arrive after STATE_LOCAL!
                                let _ = tx_prod.push(rel);
                                if eng.send_immediate_hb {
                                    eng.send_immediate_hb = false;
                                    let hb = eng.make_heartbeat(local_held.digest());
                                    if tx_prod.push(hb).is_err() {
                                        send_targeted_heartbeats(&mut eng, local_held.digest());
                                    }
                                }
                                hot_waker.wake();
                            }
                        }
                        UnifiedCapEvent::Input(inp) => {
                            match inp {
                                NormalizedInput::Key { key, state } => local_held.record_key(key, state),
                                NormalizedInput::MouseButton { button, down } => local_held.record_button(button, down),
                                _ => {}
                            }
                            if is_scroll_lock_key(&inp) {
                                last_scroll_toggle_at = Some(std::time::Instant::now());
                                if eng.config.scroll_lock_toggles_screen_lock {
                                    eng.toggle_screen_lock();
                                } else {
                                    info!("ScrollLock panic release; returning to LOCAL");
                                    eng.set_screen_lock(false);
                                    let ret = remote_cursor.take().map(|rc| rc.return_seam_ratio());
                                    let _ = local_held.drain_all();
                                    local_capture_active = false;
                                    if let Some(rel) = eng.exit_remote() {
                                        last_state = ConnectionState::Local;
                                        let _ = tx_prod.push(rel);
                                        if eng.send_immediate_hb {
                                            eng.send_immediate_hb = false;
                                            let hb = eng.make_heartbeat(local_held.digest());
                                            if tx_prod.push(hb).is_err() {
                                                send_targeted_heartbeats(&mut eng, local_held.digest());
                                            }
                                        }
                                        hot_waker.wake();
                                    }
                                    active_win_gen = None;
                                    release_capture(&cap_ctrl, ret);
                                }
                                continue;
                            }
                            if is_panic_hotkey(&inp, local_held.modifiers()) {
                                info!("panic release hotkey (Ctrl+Alt+Pause) pressed; unlocking & returning to LOCAL");
                                eng.set_screen_lock(false);
                                let ret = remote_cursor.take().map(|rc| rc.return_seam_ratio());
                                let _ = local_held.drain_all();
                                local_capture_active = false;
                                active_win_gen = None;
                                if let Some(rel) = eng.exit_remote() {
                                    last_state = ConnectionState::Local;
                                    let _ = tx_prod.push(rel);
                                    if eng.send_immediate_hb {
                                        eng.send_immediate_hb = false;
                                        let hb = eng.make_heartbeat(local_held.digest());
                                        if tx_prod.push(hb).is_err() {
                                            send_targeted_heartbeats(&mut eng, local_held.digest());
                                        }
                                    }
                                    hot_waker.wake();
                                }
                                release_capture(&cap_ctrl, ret);
                                continue;
                            }
                            if eng.state == ConnectionState::Remote {
                                if !logged_first_remote_input {
                                    logged_first_remote_input = true;
                                    info!(?inp, "forwarding first captured input event to peer");
                                }
                                if let NormalizedInput::MouseRel { dx, dy, .. } = inp
                                    && let Some(rc) = remote_cursor.as_mut()
                                    && rc.apply_delta(dx, dy, eng.screen_locked)
                                {
                                    let ret = rc.return_seam_ratio();
                                    info!(edge = ?rc.entry_edge, seam_ratio = ret, "cursor crossed back over return edge; returning to LOCAL");
                                    remote_cursor = None;
                                    let _ = local_held.drain_all();
                                    local_capture_active = false;
                                    active_win_gen = None;
                                    if let Some(rel) = eng.exit_remote() {
                                        last_state = ConnectionState::Local;
                                        let _ = tx_prod.push(rel);
                                        if eng.send_immediate_hb {
                                            eng.send_immediate_hb = false;
                                            let hb = eng.make_heartbeat(local_held.digest());
                                            if tx_prod.push(hb).is_err() {
                                                send_targeted_heartbeats(&mut eng, local_held.digest());
                                            }
                                        }
                                        hot_waker.wake();
                                    }
                                    release_capture(&cap_ctrl, Some(ret));
                                    continue;
                                }
                                let filtered_inp = match inp {
                                    NormalizedInput::MouseRel {
                                        dx,
                                        dy,
                                        wheel_x,
                                        wheel_y,
                                    } => {
                                        let (ndx, ndy) = if eng.config.share_mouse_move {
                                            (dx, dy)
                                        } else {
                                            (0, 0)
                                        };
                                        let (nwx, nwy) = if eng.config.share_mouse_scroll {
                                            (wheel_x, wheel_y)
                                        } else {
                                            (0, 0)
                                        };
                                        if ndx == 0 && ndy == 0 && nwx == 0 && nwy == 0 {
                                            continue;
                                        }
                                        NormalizedInput::MouseRel {
                                            dx: ndx,
                                            dy: ndy,
                                            wheel_x: nwx,
                                            wheel_y: nwy,
                                        }
                                    }
                                    NormalizedInput::MouseAbs { .. }
                                        if !eng.config.share_mouse_move =>
                                    {
                                        continue;
                                    }
                                    NormalizedInput::MouseButton { .. }
                                        if !eng.config.share_mouse_buttons =>
                                    {
                                        continue;
                                    }
                                    NormalizedInput::Key { .. } if !eng.config.share_keyboard => {
                                        continue;
                                    }
                                    other => other,
                                };
                                let frame = filtered_inp.to_inner_frame(
                                    0,
                                    eng.timestamp_us(),
                                    local_held.button_mask(),
                                    local_held.modifiers(),
                                );
                                let _ = tx_prod.push(frame);
                                hot_waker.wake();
                            }
                        }
                    }
                }
                _ = scroll_lock_tick.tick() => {
                    // Detect physical Scroll Lock toggle in LOCAL mode (zero root required)
                    // so users can lock inputs to this screen even when minimized to tray.
                    let debounce = last_scroll_toggle_at
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(400));
                    #[cfg(any(target_os = "linux", windows))]
                    let mut toggled = false;
                    #[cfg(not(any(target_os = "linux", windows)))]
                    let toggled = false;
                    #[cfg(target_os = "linux")]
                    {
                        let cur = kvm_os::linux::read_scroll_lock_led_states();
                        if !cur.is_empty()
                            && cur.len() == last_scroll_leds.len()
                            && cur
                                .iter()
                                .zip(last_scroll_leds.iter())
                                .any(|(a, b)| a.0 == b.0 && a.1 != b.1)
                        {
                            toggled = true;
                        }
                        last_scroll_leds = cur;
                    }
                    #[cfg(windows)]
                    {
                        let cur = kvm_os::windows::get_scroll_lock_toggle_state();
                        if cur != last_win_scroll_lock {
                            last_win_scroll_lock = cur;
                            toggled = true;
                        }
                    }
                    if toggled && !debounce {
                        let mut eng = engine.lock().await;
                        if eng.state == ConnectionState::Local && eng.config.scroll_lock_toggles_screen_lock {
                            last_scroll_toggle_at = Some(std::time::Instant::now());
                            eng.toggle_screen_lock();
                            let edges = if eng.paused {
                                Vec::new()
                            } else {
                                eng.active_peer_edges()
                            };
                            if edges != last_edges {
                                send_capture_edges(&cap_ctrl, edges.clone());
                                last_edges = edges;
                            }
                        }
                    }
                }
                _ = retry_tick.tick() => {
                    let mut eng = engine.lock().await;
                    let cur_addrs: Vec<(String, String)> = eng
                        .peers
                        .iter()
                        .map(|p| (p.peer_id.clone(), p.last_address.clone()))
                        .collect();
                    if cur_addrs != last_synced_peer_addrs {
                        eng.sync_beacon_peers().await;
                        last_synced_peer_addrs = cur_addrs;
                    }
                    clipboard_active.store(
                        !eng.paused
                            && eng.config.share_clipboard
                            && eng.config.clipboard_polling_enabled
                            && (!eng.connected_peers.is_empty() || eng.active_peer_id.is_some()),
                        Ordering::Relaxed,
                    );
                    eng.maybe_retry_noise_handshake();
                    eng.check_session_timeout(injector.as_mut());

                    if eng.paused != last_paused {
                        last_paused = eng.paused;
                        if eng.paused {
                            release_capture(&cap_ctrl, remote_cursor.take().map(|rc| rc.return_seam_ratio()));
                        }
                    }
                    // Immediately disable local edge capture whenever paused OR Controlled so
                    // incoming remote cursor movement hitting our screen edge never flips us into REMOTE!
                    // Unrestricted low-latency mode: never disable local edge capture while receiving foreign input.
                    let want_capture_enabled = !eng.paused;
                    if want_capture_enabled != last_capture_enabled {
                        last_capture_enabled = want_capture_enabled;
                        send_capture_enabled(&cap_ctrl, want_capture_enabled);
                        debug!(enabled = want_capture_enabled, state = ?eng.state, "updated capture enabled guard (retry tick)");
                    }

                    // Arm screen-edge barriers ONLY for actively connected peers.
                    let edges = if eng.paused {
                        Vec::new()
                    } else {
                        eng.active_peer_edges()
                    };
                    if edges != last_edges {
                        send_capture_edges(&cap_ctrl, edges.clone());
                        if edges.is_empty() && eng.state == ConnectionState::Remote {
                            let ret = remote_cursor.take().map(|rc| rc.return_seam_ratio());
                            let _ = eng.exit_remote();
                            release_capture(&cap_ctrl, ret);
                        }
                        last_edges = edges;
                    }
                }
                _ = hb_tick.tick() => {
                    let mut eng = engine.lock().await;
                    let interval_ms = u64::from(eng.config.heartbeat_interval_ms.clamp(50, 250));
                    if !eng.connected_peers.is_empty()
                        && last_hb_sent.elapsed() >= Duration::from_millis(interval_ms)
                    {
                        last_hb_sent = std::time::Instant::now();
                        send_targeted_heartbeats(&mut eng, local_held.digest());
                        hot_waker.wake();
                    }
                }
                _ = inbound_notify.notified() => {
                    // Event-driven wakeup: injects incoming frames in < 100 µs (no 5 ms polling delay!).
                    let mut eng = engine.lock().await;
                    while let Ok(pkt) = hs_std_rx.try_recv() {
                        eng.handle_raw_control_packet(pkt);
                    }
                    for _ in 0..512 {
                        match inbound_cons.pop() {
                            Ok(tagged) => eng.handle_inbound_frame(
                                tagged.from_local_idx,
                                &tagged.frame,
                                injector.as_mut(),
                            ),
                            Err(_) => break,
                        }
                    }
                    if eng.pending_release_all_inject {
                        eng.pending_release_all_inject = false;
                        let _ = injector.release_all();
                    }
                    let flushed_targeted = flush_targeted_frames(&mut eng);
                    if eng.pending_release_capture {
                        eng.pending_release_capture = false;
                        local_capture_active = false;
                        active_win_gen = None;
                        let ret = remote_cursor.take().map(|rc| rc.return_seam_ratio());
                        let _ = local_held.drain_all();
                        release_capture(&cap_ctrl, ret);
                    }
                    // Synchronize capture-enabled state immediately on inbound mode changes
                    // (no 1-second delay waiting for retry_tick!).
                    // Unrestricted low-latency mode: never disable local edge capture while receiving foreign input.
                    let want_capture_enabled = !eng.paused;
                    if want_capture_enabled != last_capture_enabled {
                        last_capture_enabled = want_capture_enabled;
                        send_capture_enabled(&cap_ctrl, want_capture_enabled);
                        debug!(enabled = want_capture_enabled, state = ?eng.state, "updated capture enabled guard (inbound notify)");
                    }
                    if eng.state != last_state {
                        debug!(prev = ?last_state, next = ?eng.state, "observed state change on inbound notify");
                        last_state = eng.state;
                    }
                    if eng.send_immediate_hb {
                        eng.send_immediate_hb = false;
                        send_targeted_heartbeats(&mut eng, local_held.digest());
                        hot_waker.wake();
                    } else if flushed_targeted {
                        hot_waker.wake();
                    }
                    if eng.config.share_layout_sync
                        && let Some(sync_peer_id) = eng.pending_layout_sync.take()
                        && let Some((addr, msg)) = eng.build_layout_sync_for(&sync_peer_id)
                        && let Some((local_priv, remote_pub, psk, _)) =
                            eng.tcp_auth_for_peer(&sync_peer_id)
                    {
                        spawn_layout_sync(sync_peer_id, addr, msg, local_priv, remote_pub, psk);
                    }
                    if !eng.pending_clipboard_pulls.is_empty() {
                        let my_id = crate::keystore::to_hex(&eng.identity.public_key[..8]);
                        let pull_ids: Vec<String> = eng.pending_clipboard_pulls.drain(..).collect();
                        for pid in pull_ids {
                            if let Some((local_priv, remote_pub, psk, addr)) = eng.tcp_auth_for_peer(&pid) {
                                spawn_clipboard_pull(
                                    pid,
                                    addr,
                                    my_id.clone(),
                                    local_priv,
                                    remote_pub,
                                    psk,
                                    pull_clip_tx.clone(),
                                    Arc::clone(&pull_rx_dedup),
                                    Arc::clone(&pull_tx_dedup),
                                );
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    let mut eng = engine.lock().await;

                    // Drain any straggler handshake / inbound frames.
                    while let Ok(pkt) = hs_std_rx.try_recv() {
                        eng.handle_raw_control_packet(pkt);
                    }
                    for _ in 0..256 {
                        match inbound_cons.pop() {
                            Ok(tagged) => eng.handle_inbound_frame(
                                tagged.from_local_idx,
                                &tagged.frame,
                                injector.as_mut(),
                            ),
                            Err(_) => break,
                        }
                    }

                    // Flush any pending LayoutSync message so both PCs mirror edges & resolutions.
                    if eng.config.share_layout_sync
                        && let Some(sync_peer_id) = eng.pending_layout_sync.take()
                        && let Some((addr, msg)) = eng.build_layout_sync_for(&sync_peer_id)
                        && let Some((local_priv, remote_pub, psk, _)) =
                            eng.tcp_auth_for_peer(&sync_peer_id)
                    {
                        spawn_layout_sync(sync_peer_id, addr, msg, local_priv, remote_pub, psk);
                    }
                    if !eng.pending_clipboard_pulls.is_empty() {
                        let my_id = crate::keystore::to_hex(&eng.identity.public_key[..8]);
                        let pull_ids: Vec<String> = eng.pending_clipboard_pulls.drain(..).collect();
                        for pid in pull_ids {
                            if let Some((local_priv, remote_pub, psk, addr)) = eng.tcp_auth_for_peer(&pid) {
                                spawn_clipboard_pull(
                                    pid,
                                    addr,
                                    my_id.clone(),
                                    local_priv,
                                    remote_pub,
                                    psk,
                                    pull_clip_tx.clone(),
                                    Arc::clone(&pull_rx_dedup),
                                    Arc::clone(&pull_tx_dedup),
                                );
                            }
                        }
                    }

                    // Enforce dead-man's switch and flush any immediate mode-sync heartbeat.
                    eng.check_dead_man_switch(injector.as_mut());
                    if eng.pending_release_all_inject {
                        eng.pending_release_all_inject = false;
                        let _ = injector.release_all();
                    }
                    let flushed_targeted = flush_targeted_frames(&mut eng);
                    // Hard invariant: capture MUST be released whenever state is not REMOTE.
                    if eng.pending_release_capture
                        || (local_capture_active && eng.state != ConnectionState::Remote)
                    {
                        eng.pending_release_capture = false;
                        local_capture_active = false;
                        active_win_gen = None;
                        let ret = remote_cursor.take().map(|rc| rc.return_seam_ratio());
                        let _ = local_held.drain_all();
                        release_capture(&cap_ctrl, ret);
                    }
                    if eng.send_immediate_hb {
                        eng.send_immediate_hb = false;
                        send_targeted_heartbeats(&mut eng, local_held.digest());
                        hot_waker.wake();
                    } else if flushed_targeted {
                        hot_waker.wake();
                    }

                    // Keep platform capture strictly synchronized with state transitions:
                    // Unrestricted low-latency mode: never disable local edge capture while receiving foreign input.
                    let want_capture_enabled = !eng.paused;
                    if want_capture_enabled != last_capture_enabled {
                        last_capture_enabled = want_capture_enabled;
                        send_capture_enabled(&cap_ctrl, want_capture_enabled);
                        debug!(enabled = want_capture_enabled, state = ?eng.state, "updated capture enabled guard (tick)");
                    }
                    if eng.state != last_state {
                        let new_state = eng.state;
                        if new_state == ConnectionState::Remote && !local_capture_active {
                            let target_edge = eng
                                .controlling_peer_id
                                .as_deref()
                                .and_then(|id| {
                                    eng.peer_edges()
                                        .into_iter()
                                        .find(|(pid, _)| pid == id)
                                        .map(|(_, e)| e)
                                });
                            #[cfg(windows)]
                            if let Some(tx) = &cap_ctrl {
                                let edges = eng.active_peer_edges();
                                if !edges.is_empty() && edges != last_edges {
                                    let _ = tx.send(kvm_os::windows::WinCaptureCommand::SetEdges(edges.clone()));
                                    last_edges = edges;
                                }
                                let _ = tx.send(kvm_os::windows::WinCaptureCommand::Activate { edge: target_edge });
                                local_capture_active = true;
                            }
                            if let Some(edge) = target_edge
                                && remote_cursor.is_none()
                            {
                                let (pw, ph) = eng.active_peer_screen_size();
                                remote_cursor = Some(RemoteCursor::enter(edge, pw, ph, 0.5));
                                logged_first_remote_input = false;
                                let _ = tx_prod.push(eng.initial_remote_entry_frame(edge, 0.5));
                                hot_waker.wake();
                            }
                        } else if last_state == ConnectionState::Remote && new_state != ConnectionState::Remote {
                            local_capture_active = false;
                            active_win_gen = None;
                            let ret = remote_cursor.take().map(|rc| rc.return_seam_ratio());
                            release_capture(&cap_ctrl, ret);
                        }
                        last_state = new_state;
                    }
                }
            }
        }

        release_capture(&cap_ctrl, remote_cursor.take().map(|rc| rc.return_seam_ratio()));
        let _ = injector.release_all();
        {
            use zeroize::Zeroize;
            if let Some((_, _, ref mut cached)) = *latest_local_clip.lock().await {
                cached.zeroize();
            }
            *latest_local_clip.lock().await = None;
        }
    });

    hot_running.store(false, Ordering::Release);
    let _ = hot_handle.thread.join();
    info!("kvm-daemon stopped cleanly");
    Ok(())
}

/// Single persistent OS clipboard owner thread.
/// Keeping `arboard::Clipboard` alive on one thread guarantees Wayland KDE serves paste
/// requests reliably and avoids race conditions / `ClipboardOccupied` errors on Windows.
fn run_persistent_clipboard_thread(
    set_rx: std::sync::mpsc::Receiver<String>,
    changed_tx: mpsc::UnboundedSender<String>,
    clipboard_active: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut clipboard = match arboard::Clipboard::new() {
        Ok(c) => {
            info!(
                wayland_display = ?std::env::var("WAYLAND_DISPLAY").ok(),
                display = ?std::env::var("DISPLAY").ok(),
                "clipboard sync initialized"
            );
            c
        }
        Err(err) => {
            warn!(
                ?err,
                wayland_display = ?std::env::var("WAYLAND_DISPLAY").ok(),
                display = ?std::env::var("DISPLAY").ok(),
                "clipboard sync unavailable on this session"
            );
            return;
        }
    };

    let mut last_seen_norm = clipboard
        .get_text()
        .map(|s| kvm_proto::clipboard::normalize_line_endings(&s, false))
        .unwrap_or_default();
    #[cfg(windows)]
    let mut last_clip_seq: u32 = kvm_os::windows::clipboard_sequence_number();
    #[cfg(windows)]
    let mut pending_seq_retry = false;
    let mut last_poll = std::time::Instant::now();
    let mut was_active = false;
    let mut read_err_count: u32 = 0;

    while !stop_flag.load(Ordering::Acquire) {
        let active = clipboard_active.load(Ordering::Relaxed);
        if active != was_active {
            was_active = active;
            info!(active, "clipboard polling state changed");
        }
        let wait_ms = if active {
            if cfg!(windows) { 100 } else { 150 }
        } else {
            500
        };

        // 1. Apply any incoming remote clipboard writes with retry (handles Windows clipboard locks).
        match set_rx.recv_timeout(Duration::from_millis(wait_ms)) {
            Ok(mut text) => {
                while let Ok(newer) = set_rx.try_recv() {
                    text = newer;
                }
                let mut wrote = false;
                for attempt in 0..5 {
                    match clipboard.set_text(text.clone()) {
                        Ok(()) => {
                            wrote = true;
                            break;
                        }
                        Err(err) => {
                            if attempt == 4 {
                                warn!(?err, "failed to apply remote clipboard after retries");
                            } else {
                                std::thread::sleep(Duration::from_millis(35));
                            }
                        }
                    }
                }
                if wrote {
                    last_seen_norm = kvm_proto::clipboard::normalize_line_endings(&text, false);
                    #[cfg(windows)]
                    {
                        last_clip_seq = kvm_os::windows::clipboard_sequence_number();
                        pending_seq_retry = false;
                    }
                    read_err_count = 0;
                    info!(len = text.len(), "applied clipboard text from peer");
                }
                last_poll = std::time::Instant::now();
                continue;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }

        // 2. Skip polling OS clipboard completely while paused or no peer is connected.
        //    On Windows, use lock-free `GetClipboardSequenceNumber()` first so we NEVER fight
        //    other apps with `OpenClipboard` while idle, and retry on transient `ClipboardOccupied`.
        #[cfg(windows)]
        if active {
            let cur_seq = kvm_os::windows::clipboard_sequence_number();
            if cur_seq != last_clip_seq || pending_seq_retry {
                let mut read_res = Err(arboard::Error::ClipboardOccupied);
                for attempt in 0..5 {
                    read_res = clipboard.get_text();
                    if !matches!(read_res, Err(arboard::Error::ClipboardOccupied)) {
                        break;
                    }
                    if attempt < 4 {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
                match read_res {
                    Ok(text) => {
                        last_clip_seq = cur_seq;
                        pending_seq_retry = false;
                        read_err_count = 0;
                        if !text.is_empty() && text.len() <= MAX_CLIPBOARD_BYTES {
                            let norm = kvm_proto::clipboard::normalize_line_endings(&text, false);
                            if norm != last_seen_norm {
                                last_seen_norm = norm;
                                info!(
                                    len = text.len(),
                                    seq = cur_seq,
                                    "detected local Windows clipboard change; queuing sync to peer(s)"
                                );
                                let _ = changed_tx.send(text);
                            } else {
                                debug!(len = text.len(), seq = cur_seq, "Windows clipboard seq changed but text unchanged");
                            }
                        }
                    }
                    Err(arboard::Error::ContentNotAvailable) => {
                        last_clip_seq = cur_seq;
                        pending_seq_retry = false;
                        read_err_count = 0;
                        debug!(seq = cur_seq, "Windows clipboard changed (non-text content)");
                    }
                    Err(err) => {
                        pending_seq_retry = true;
                        read_err_count = read_err_count.saturating_add(1);
                        if read_err_count == 1 || read_err_count.is_multiple_of(20) {
                            warn!(?err, seq = cur_seq, count = read_err_count, "Windows clipboard read failed; will retry");
                        }
                    }
                }
            }
            let _ = &mut last_poll;
        }
        #[cfg(not(windows))]
        if active && last_poll.elapsed() >= Duration::from_millis(300) {
            last_poll = std::time::Instant::now();
            match clipboard.get_text() {
                Ok(text) => {
                    read_err_count = 0;
                    if !text.is_empty() && text.len() <= MAX_CLIPBOARD_BYTES {
                        let norm = kvm_proto::clipboard::normalize_line_endings(&text, false);
                        if norm != last_seen_norm {
                            last_seen_norm = norm;
                            info!(len = text.len(), "detected local clipboard change; queuing sync to peer(s)");
                            let _ = changed_tx.send(text);
                        }
                    }
                }
                Err(arboard::Error::ContentNotAvailable) => {
                    read_err_count = 0;
                }
                Err(err) => {
                    read_err_count = read_err_count.saturating_add(1);
                    if read_err_count == 1 || read_err_count.is_multiple_of(50) {
                        debug!(?err, count = read_err_count, "clipboard read returned error during poll");
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_clipboard_pull(
    peer_id: String,
    addr: String,
    my_id: String,
    local_priv: [u8; 32],
    remote_pub: [u8; 32],
    psk: [u8; 32],
    clip_tx: std::sync::mpsc::Sender<String>,
    rx_dedup: Arc<Mutex<kvm_net::clipboard::ClipboardDedup>>,
    tx_dedup: Arc<Mutex<kvm_net::clipboard::ClipboardDedup>>,
) {
    tokio::spawn(async move {
        let Ok(Ok(stream)) = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(&addr),
        )
        .await
        else {
            warn!(%addr, %peer_id, "reverse clipboard pull TCP connect failed");
            return;
        };
        kvm_net::qos::configure_tcp_bulk_clipboard(&stream);
        let Ok(mut ch) = kvm_net::secure_tcp::client_handshake(
            stream,
            &local_priv,
            &remote_pub,
            peer_id.clone(),
            &psk,
        )
        .await
        else {
            warn!(%addr, %peer_id, "reverse clipboard pull Noise handshake failed");
            return;
        };
        let req = ControlMessage::Clipboard {
            peer_id: my_id,
            msg: kvm_proto::clipboard::ClipboardMsg::Request {
                offer_id: 0,
                mime: kvm_proto::clipboard::ClipMime::TextUtf8,
            },
        };
        if ch.send_msg(&req).await.is_err() {
            warn!(%addr, %peer_id, "reverse clipboard pull request write failed");
            return;
        }
        let mut reasm = kvm_net::clipboard::ClipboardReassembler::default();
        while let Ok(Ok(msg)) = tokio::time::timeout(Duration::from_secs(3), ch.recv_msg()).await {
            let ControlMessage::Clipboard { msg, .. } = msg else {
                break;
            };
            let maybe_bytes = match msg {
                kvm_proto::clipboard::ClipboardMsg::Offer {
                    offer_id,
                    inline_payload: Some(bytes),
                    ..
                } => Some((offer_id, bytes)),
                chunk @ kvm_proto::clipboard::ClipboardMsg::Chunk { .. } => reasm
                    .push_chunk(chunk)
                    .and_then(|(m, b)| (m == kvm_proto::clipboard::ClipMime::TextUtf8).then_some((0, b))),
                _ => None,
            };
            if let Some((oid, mut bytes)) = maybe_bytes
                && bytes.len() <= MAX_CLIPBOARD_BYTES
            {
                use zeroize::Zeroize;
                if let Ok(mut raw) = String::from_utf8(std::mem::take(&mut bytes)) {
                    let norm_lf = kvm_proto::clipboard::normalize_line_endings(&raw, false);
                    let norm_hash = kvm_net::clipboard::content_hash_256(norm_lf.as_bytes());
                    if rx_dedup.lock().await.record_if_new(norm_hash, oid) {
                        let _ = tx_dedup.lock().await.record_if_new(norm_hash, oid);
                        let text =
                            kvm_proto::clipboard::normalize_line_endings(&norm_lf, cfg!(windows));
                        info!(%addr, %peer_id, len = text.len(), offer_id = oid, "pulled clipboard text from peer via reverse Noise TCP");
                        let _ = clip_tx.send(text);
                    }
                    raw.zeroize();
                }
                bytes.zeroize();
                break;
            }
        }
    });
}

fn spawn_layout_sync(
    peer_id: String,
    addr: String,
    msg: ControlMessage,
    local_priv: [u8; 32],
    remote_pub: [u8; 32],
    psk: [u8; 32],
) {
    tokio::spawn(async move {
        for attempt in 0..2u8 {
            match tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::TcpStream::connect(&addr),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    kvm_net::qos::configure_tcp_low_latency(&stream);
                    match kvm_net::secure_tcp::client_handshake(
                        stream,
                        &local_priv,
                        &remote_pub,
                        peer_id.clone(),
                        &psk,
                    )
                    .await
                    {
                        Ok(mut ch) => {
                            if let Err(err) = ch.send_msg(&msg).await {
                                warn!(%addr, attempt, ?err, "failed to write encrypted LayoutSync");
                            } else {
                                info!(%addr, "sent Noise-encrypted LayoutSync to peer");
                                return;
                            }
                        }
                        Err(err) => {
                            warn!(%addr, attempt, ?err, "LayoutSync Noise TCP handshake failed");
                        }
                    }
                }
                Ok(Err(err)) => {
                    warn!(%addr, attempt, ?err, "LayoutSync TCP connect failed");
                }
                Err(_) => {
                    warn!(%addr, attempt, "LayoutSync TCP connect timed out");
                }
            }
            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    });
}

async fn run_tcp_control_server(
    port: u16,
    engine: Arc<Mutex<DaemonEngine>>,
    clip_set_tx: std::sync::mpsc::Sender<String>,
    clip_dedup: Arc<Mutex<kvm_net::clipboard::ClipboardDedup>>,
    tx_clip_dedup: Arc<Mutex<kvm_net::clipboard::ClipboardDedup>>,
    latest_local_clip: Arc<Mutex<Option<(u64, [u8; 32], String)>>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use tokio::io::AsyncReadExt;

    const MAX_TCP_CONNECTIONS: usize = 128;
    const MAX_PAIRING_CONNECTIONS: usize = 4;
    const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(15);

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let listener = TcpListener::bind(addr).await?;
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CONNECTIONS));
    let pair_sem = Arc::new(tokio::sync::Semaphore::new(MAX_PAIRING_CONNECTIONS));
    info!(%addr, "TCP control channel listening (Noise_IKpsk2 required for paired messages)");

    loop {
        let (mut stream, peer_addr) = listener.accept().await?;
        debug!(%peer_addr, "TCP control step=accept");
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            warn!(%peer_addr, "dropped TCP control connection (max concurrency reached)");
            continue;
        };
        kvm_net::qos::configure_tcp_low_latency(&stream);
        let eng = Arc::clone(&engine);
        let clip_tx = clip_set_tx.clone();
        let dedup = Arc::clone(&clip_dedup);
        let tx_dedup = Arc::clone(&tx_clip_dedup);
        let srv_latest_clip = Arc::clone(&latest_local_clip);
        let p_sem = Arc::clone(&pair_sem);

        tokio::spawn(async move {
            let _permit = permit;
            // Read 1-byte channel marker separating pairing from mutually-authenticated Noise sessions.
            let mut tag = [0u8; 1];
            if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut tag))
                .await
                .is_err()
            {
                return;
            }

            match tag[0] {
                // 1. Mutually-authenticated Noise_IKpsk2 channel (paired peers ONLY).
                kvm_net::secure_tcp::TAG_SECURE_NOISE => {
                    let (local_priv, peer_auths) = {
                        let guard = eng.lock().await;
                        (guard.identity.private_key, guard.pinned_peer_auths())
                    };
                    let mut ch = match kvm_net::secure_tcp::server_handshake(
                        stream,
                        &local_priv,
                        &peer_auths,
                    )
                    .await
                    {
                        Ok(c) => c,
                        Err(err) => {
                            warn!(%peer_addr, ?err, "rejected unauthenticated Noise TCP connection");
                            return;
                        }
                    };
                    let auth_peer_id = ch.remote_peer_id().to_owned();
                    debug!(%peer_addr, peer_id = %auth_peer_id, "TCP control step=noise-handshake-ok");
                    let mut reasm = kvm_net::clipboard::ClipboardReassembler::default();
                    loop {
                        let msg = match tokio::time::timeout(IDLE_READ_TIMEOUT, ch.recv_msg()).await {
                            Ok(Ok(m)) => m,
                            Ok(Err(kvm_net::NetError::Closed)) => break,
                            Ok(Err(err)) => {
                                debug!(%peer_addr, peer_id = %auth_peer_id, ?err, "Noise TCP stream closed with error");
                                break;
                            }
                            Err(_) => {
                                debug!(%peer_addr, peer_id = %auth_peer_id, "Noise TCP stream idle timeout");
                                break;
                            }
                        };
                        match msg {
                            ControlMessage::ClipboardText { text, .. } => {
                                let allowed = {
                                    let guard = eng.lock().await;
                                    guard.config.share_clipboard
                                        && !guard.paused
                                        && guard
                                            .peers
                                            .iter()
                                            .find(|p| p.peer_id == auth_peer_id)
                                            .is_some_and(|p| p.permissions.allow_clipboard)
                                };
                                if allowed && text.len() <= MAX_CLIPBOARD_BYTES {
                                    let normalized_lf =
                                        kvm_proto::clipboard::normalize_line_endings(&text, false);
                                    let hash = kvm_net::clipboard::content_hash_256(
                                        normalized_lf.as_bytes(),
                                    );
                                    if dedup.lock().await.record_if_new(hash, 0) {
                                        // Advance tx_dedup too so we don't echo back AND so
                                        // re-copying an earlier value (A→B→A) is never suppressed.
                                        let _ = tx_dedup.lock().await.record_if_new(hash, 0);
                                        let out = kvm_proto::clipboard::normalize_line_endings(
                                            &normalized_lf,
                                            cfg!(windows),
                                        );
                                        info!(%peer_addr, peer_id = %auth_peer_id, len = out.len(), "received ClipboardText payload from peer");
                                        if clip_tx.send(out).is_err() {
                                            warn!("failed to deliver incoming ClipboardText to clipboard thread");
                                        }
                                    } else {
                                        eng.lock()
                                            .await
                                            .stats
                                            .clip_dedup_dropped
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            ControlMessage::Clipboard { msg, .. } => {
                                let allowed = {
                                    let guard = eng.lock().await;
                                    guard.config.share_clipboard
                                        && !guard.paused
                                        && guard
                                            .peers
                                            .iter()
                                            .find(|p| p.peer_id == auth_peer_id)
                                            .is_some_and(|p| p.permissions.allow_clipboard)
                                };
                                if !allowed {
                                    debug!(%peer_addr, peer_id = %auth_peer_id, "ignored clipboard payload (disabled or paused)");
                                    continue;
                                }
                                match msg {
                                    kvm_proto::clipboard::ClipboardMsg::Offer {
                                        offer_id,
                                        content_hash,
                                        inline_payload: Some(bytes),
                                        ..
                                    } => {
                                        if bytes.len() <= MAX_CLIPBOARD_BYTES
                                            && let Ok(raw) = String::from_utf8(bytes)
                                        {
                                            let normalized_lf =
                                                kvm_proto::clipboard::normalize_line_endings(
                                                    &raw, false,
                                                );
                                            let norm_hash = kvm_net::clipboard::content_hash_256(
                                                normalized_lf.as_bytes(),
                                            );
                                            let _ = content_hash;
                                            if dedup.lock().await.record_if_new(norm_hash, offer_id)
                                            {
                                                let _ = tx_dedup
                                                    .lock()
                                                    .await
                                                    .record_if_new(norm_hash, offer_id);
                                                let text =
                                                    kvm_proto::clipboard::normalize_line_endings(
                                                        &normalized_lf,
                                                        cfg!(windows),
                                                    );
                                                info!(%peer_addr, peer_id = %auth_peer_id, offer_id, len = text.len(), "received clipboard Offer payload from peer");
                                                if clip_tx.send(text).is_err() {
                                                    warn!("failed to deliver incoming clipboard Offer to clipboard thread");
                                                }
                                            }
                                        }
                                    }
                                    kvm_proto::clipboard::ClipboardMsg::Cancel { offer_id } => {
                                        reasm.cancel(offer_id);
                                    }
                                    kvm_proto::clipboard::ClipboardMsg::Request { .. } => {
                                        let cached = srv_latest_clip.lock().await.clone();
                                        if let Some((oid, hash, normalized)) = cached {
                                            let my_id = {
                                                let g = eng.lock().await;
                                                crate::keystore::to_hex(&g.identity.public_key[..8])
                                            };
                                            let tier = kvm_proto::clipboard::ClipboardTier::classify(
                                                normalized.len(),
                                                kvm_proto::clipboard::ClipMime::TextUtf8,
                                            );
                                            let send_ok = match tier {
                                                Some(kvm_proto::clipboard::ClipboardTier::MicroEager) => {
                                                    let reply = ControlMessage::Clipboard {
                                                        peer_id: my_id,
                                                        msg: kvm_proto::clipboard::ClipboardMsg::Offer {
                                                            offer_id: oid,
                                                            content_hash: hash,
                                                            formats: vec![kvm_proto::clipboard::FormatMeta {
                                                                mime: kvm_proto::clipboard::ClipMime::TextUtf8,
                                                                uncompressed_len: normalized.len() as u32,
                                                            }],
                                                            inline_payload: Some(normalized.as_bytes().to_vec()),
                                                            compressed: false,
                                                        },
                                                    };
                                                    ch.send_msg(&reply).await.is_ok()
                                                }
                                                _ => {
                                                    let chunks = kvm_net::clipboard::chunk_payload(
                                                        oid,
                                                        kvm_proto::clipboard::ClipMime::TextUtf8,
                                                        normalized.as_bytes(),
                                                    );
                                                    let mut ok = true;
                                                    for chunk in chunks {
                                                        let reply = ControlMessage::Clipboard {
                                                            peer_id: my_id.clone(),
                                                            msg: chunk,
                                                        };
                                                        if ch.send_msg(&reply).await.is_err() {
                                                            ok = false;
                                                            break;
                                                        }
                                                    }
                                                    ok
                                                }
                                            };
                                            info!(%peer_addr, peer_id = %auth_peer_id, offer_id = oid, len = normalized.len(), send_ok, "served reverse clipboard pull request over Noise TCP");
                                        } else {
                                            debug!(%peer_addr, peer_id = %auth_peer_id, "clipboard pull request had no cached local text");
                                        }
                                    }
                                    chunk @ kvm_proto::clipboard::ClipboardMsg::Chunk { .. } => {
                                        if let Some((
                                            kvm_proto::clipboard::ClipMime::TextUtf8,
                                            bytes,
                                        )) = reasm.push_chunk(chunk)
                                            && bytes.len() <= MAX_CLIPBOARD_BYTES
                                            && let Ok(raw) = String::from_utf8(bytes)
                                        {
                                            let normalized_lf =
                                                kvm_proto::clipboard::normalize_line_endings(
                                                    &raw, false,
                                                );
                                            let hash = kvm_net::clipboard::content_hash_256(
                                                normalized_lf.as_bytes(),
                                            );
                                            if dedup.lock().await.record_if_new(hash, 0) {
                                                let _ =
                                                    tx_dedup.lock().await.record_if_new(hash, 0);
                                                let text =
                                                    kvm_proto::clipboard::normalize_line_endings(
                                                        &normalized_lf,
                                                        cfg!(windows),
                                                    );
                                                info!(%peer_addr, peer_id = %auth_peer_id, len = text.len(), "received chunked clipboard payload from peer");
                                                if clip_tx.send(text).is_err() {
                                                    warn!("failed to deliver incoming clipboard Chunk to clipboard thread");
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            ControlMessage::LayoutSync {
                                layout_x,
                                layout_y,
                                screen_width,
                                screen_height,
                                revision,
                                ..
                            } => {
                                let peer_ip = peer_addr.ip().to_string();
                                let mut guard = eng.lock().await;
                                if guard.config.share_layout_sync {
                                    guard.apply_remote_layout_sync(
                                        &auth_peer_id,
                                        &peer_ip,
                                        layout_x,
                                        layout_y,
                                        screen_width,
                                        screen_height,
                                        revision,
                                    );
                                }
                            }
                            ControlMessage::LogSync {
                                sender_name,
                                entries,
                                ..
                            } => {
                                let allowed = eng.lock().await.config.sync_logs_enabled;
                                let count = entries.len();
                                if allowed {
                                    let saved = crate::log_buffer::push_remote_logs(
                                        &auth_peer_id,
                                        &sender_name,
                                        entries,
                                    );
                                    debug!(%peer_addr, peer_id = %auth_peer_id, sender = %sender_name, count, saved, "TCP control step=LogSync-received");
                                } else {
                                    debug!(%peer_addr, peer_id = %auth_peer_id, count, "TCP control step=LogSync-ignored (sync_logs_enabled=false)");
                                }
                            }
                            ControlMessage::Ping { seq } => {
                                if ch.send_msg(&ControlMessage::Pong { seq }).await.is_err() {
                                    break;
                                }
                            }
                            _ => {
                                debug!(%peer_addr, "ignored unexpected message on Noise TCP channel");
                            }
                        }
                    }
                }
                // 2. Pairing-only channel (strict allowlist + 4-slot cap + 16 KiB frame cap).
                kvm_net::secure_tcp::TAG_PAIRING => {
                    let Ok(_pair_permit) = Arc::clone(&p_sem).try_acquire_owned() else {
                        warn!(%peer_addr, "dropped pairing connection (max concurrent pairing slots reached)");
                        return;
                    };
                    let msg = match tokio::time::timeout(
                        Duration::from_secs(5),
                        read_pairing_message(&mut stream),
                    )
                    .await
                    {
                        Ok(Ok(m)) => m,
                        _ => return,
                    };
                    match msg {
                        ControlMessage::PairInit {
                            session_id,
                            sender_name,
                            input_port,
                            static_pub_hex,
                            cpace_share_hex,
                        } => {
                            let resp = eng.lock().await.handle_incoming_pair_init(
                                peer_addr.ip().to_string(),
                                session_id,
                                sender_name,
                                input_port,
                                static_pub_hex,
                                cpace_share_hex,
                            );
                            let _ = write_control_message(&mut stream, &resp).await;
                        }
                        ControlMessage::PairRequest {
                            session_id,
                            sender_name,
                            input_port,
                            static_pub_hex,
                            ephemeral_share_hex,
                        } => {
                            info!(%peer_addr, peer = %sender_name, %session_id, "received TCP PairRequest");
                            let (resp, decision_rx) = eng.lock().await.handle_incoming_pair_request(
                                peer_addr.ip().to_string(),
                                session_id.clone(),
                                sender_name,
                                input_port,
                                static_pub_hex,
                                ephemeral_share_hex,
                            );
                            if write_control_message(&mut stream, &resp).await.is_err() {
                                return;
                            }
                            if let Some(rx) = decision_rx {
                                // Watch BOTH the local Accept/Reject decision AND the peer socket so
                                // if the requester cancels or disconnects, the host modal clears instantly.
                                tokio::select! {
                                    decision = tokio::time::timeout(Duration::from_secs(90), rx) => {
                                        let approved = decision
                                            .ok()
                                            .and_then(Result::ok)
                                            .unwrap_or(false);
                                        let confirm = ControlMessage::PairSasConfirm {
                                            session_id: session_id.clone(),
                                            approved,
                                        };
                                        if !approved {
                                            eng.lock().await.cancel_pending_if_matches(&session_id);
                                        }
                                        let _ = write_control_message(&mut stream, &confirm).await;
                                    }
                                    peer_msg = read_pairing_message(&mut stream) => {
                                        match peer_msg {
                                            Ok(ControlMessage::PairReject { reason, .. }) => {
                                                info!(%peer_addr, %session_id, %reason, "requester cancelled direct connection request");
                                            }
                                            _ => {
                                                info!(%peer_addr, %session_id, "requester disconnected before host accepted");
                                            }
                                        }
                                        eng.lock().await.cancel_pending_if_matches(&session_id);
                                    }
                                }
                            }
                        }
                        _ => {
                            warn!(%peer_addr, "rejected disallowed plaintext control message on pairing channel");
                        }
                    }
                }
                other => {
                    warn!(%peer_addr, tag = other, "dropped TCP connection with invalid channel marker");
                }
            }
        });
    }
}
