//! Local OS IPC server using `interprocess::local_socket` (named pipes on Windows,
//! Unix domain sockets on Linux) with length-prefixed JSON `DaemonRequest`/`DaemonResponse`.

use crate::engine::DaemonEngine;
use interprocess::local_socket::{
    tokio::prelude::*, GenericNamespaced, ListenerOptions, ToNsName,
};
use kvm_net::control::{read_json_frame, write_json_frame};
use kvm_net::NetError;
use kvm_proto::ipc::{DaemonRequest, DaemonResponse, IPC_SOCKET_NAME};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};
use tracing::{debug, info, warn};

/// Runs the local IPC listener loop, forwarding authenticated local UI requests to `engine`.
pub async fn run_ipc_server(
    engine: Arc<Mutex<DaemonEngine>>,
    release_notify: tokio::sync::mpsc::Sender<()>,
    perm_retry_notify: tokio::sync::mpsc::Sender<()>,
    state_notify: Arc<Notify>,
    stop_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let name = IPC_SOCKET_NAME.to_ns_name::<GenericNamespaced>()?;
    let listener = ListenerOptions::new().name(name).create_tokio()?;
    const MAX_IPC_CONNECTIONS: usize = 8;
    let ipc_sem = Arc::new(tokio::sync::Semaphore::new(MAX_IPC_CONNECTIONS));
    info!(socket = IPC_SOCKET_NAME, "local IPC server listening");

    loop {
        let stream = match listener.accept().await {
            Ok(s) => s,
            Err(err) => {
                warn!(?err, "IPC accept error");
                continue;
            }
        };

        // On Linux, enforce same-UID authentication on every local IPC connection via SO_PEERCRED
        // so other local users cannot send privileged commands even over abstract sockets.
        #[cfg(target_os = "linux")]
        if !verify_linux_peer_uid(&stream) {
            warn!("rejected local IPC connection from unauthorized UID");
            continue;
        }

        let Ok(permit) = Arc::clone(&ipc_sem).try_acquire_owned() else {
            warn!("dropped local IPC connection (max concurrency reached)");
            continue;
        };

        let eng = Arc::clone(&engine);
        let rel = release_notify.clone();
        let perm = perm_retry_notify.clone();
        let stn = Arc::clone(&state_notify);
        let sf = Arc::clone(&stop_flag);
        let sn = Arc::clone(&shutdown_notify);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = handle_client(stream, eng, rel, perm, stn, sf, sn).await {
                match err {
                    NetError::Closed => debug!("IPC client disconnected"),
                    other => warn!(?other, "IPC client session ended with error"),
                }
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn verify_linux_peer_uid(stream: &interprocess::local_socket::tokio::Stream) -> bool {
    use std::os::unix::io::{AsFd, AsRawFd};
    #[repr(C)]
    struct UCred {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    unsafe extern "C" {
        fn geteuid() -> u32;
        fn getsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *mut core::ffi::c_void,
            optlen: *mut u32,
        ) -> i32;
    }
    let interprocess::local_socket::tokio::Stream::UdSocket(uds) = stream;
    let fd = uds.as_fd().as_raw_fd();
    let mut cred = UCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = core::mem::size_of::<UCred>() as u32;
    // Safety: valid socket fd and properly sized `UCred` output buffer.
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return false;
    }
    let my_uid = unsafe { geteuid() };
    cred.uid == my_uid || cred.uid == 0
}

async fn handle_client(
    mut stream: interprocess::local_socket::tokio::Stream,
    engine: Arc<Mutex<DaemonEngine>>,
    release_notify: tokio::sync::mpsc::Sender<()>,
    perm_retry_notify: tokio::sync::mpsc::Sender<()>,
    state_notify: Arc<Notify>,
    stop_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) -> Result<(), NetError> {
    loop {
        let req: DaemonRequest = read_json_frame(&mut stream).await?;
        let resp = dispatch_request(
            req,
            &engine,
            &release_notify,
            &perm_retry_notify,
            &state_notify,
            &stop_flag,
            &shutdown_notify,
        )
        .await;
        write_json_frame(&mut stream, &resp).await?;
    }
}

pub async fn dispatch_request(
    req: DaemonRequest,
    engine: &Arc<Mutex<DaemonEngine>>,
    release_notify: &tokio::sync::mpsc::Sender<()>,
    perm_retry_notify: &tokio::sync::mpsc::Sender<()>,
    state_notify: &Arc<Notify>,
    stop_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> DaemonResponse {
    match req {
        DaemonRequest::GetStatus => {
            let eng = engine.lock().await;
            DaemonResponse::Status(eng.status())
        }
        DaemonRequest::GetDiagnostics => {
            let (uptime, peers_count, active, paused, config, ll_report) = {
                let eng = engine.lock().await;
                let rep = eng.ll_report.lock().ok().and_then(|g| g.clone());
                (
                    eng.uptime_secs(),
                    eng.peers.len(),
                    eng.active_peer_id.is_some(),
                    eng.paused,
                    eng.config.clone(),
                    rep,
                )
            };
            let cfg_fallback = config.clone();
            let ll_fallback = ll_report.clone();
            let diag = tokio::task::spawn_blocking(move || {
                crate::diagnostics::collect_diagnostics_with_report(
                    uptime,
                    peers_count,
                    active,
                    paused,
                    &config,
                    ll_report.as_ref(),
                )
            })
            .await
            .unwrap_or_else(|_| {
                crate::diagnostics::collect_diagnostics_with_report(
                    uptime,
                    peers_count,
                    active,
                    paused,
                    &cfg_fallback,
                    ll_fallback.as_ref(),
                )
            });
            DaemonResponse::Diagnostics(diag)
        }
        DaemonRequest::RequestPermissions => {
            let _ = perm_retry_notify.try_send(());
            DaemonResponse::Ok {
                message: "re-requested OS input & remote control permissions".to_owned(),
            }
        }
        DaemonRequest::GetLogs { since_seq } => {
            let (entries, latest_seq) = crate::log_buffer::get_logs_since(since_seq);
            DaemonResponse::Logs {
                entries,
                latest_seq,
            }
        }
        DaemonRequest::ClearLogs => {
            crate::log_buffer::clear_logs();
            DaemonResponse::Ok {
                message: "logs cleared".to_owned(),
            }
        }
        DaemonRequest::SetAcceptConnections { enabled } => {
            let mut eng = engine.lock().await;
            match eng.set_accept_connections(enabled) {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::RequestDirectPair {
            address,
            control_port,
        } => {
            let addr_trimmed = address.trim().to_owned();
            if addr_trimmed.is_empty() || control_port == 0 {
                return DaemonResponse::Error {
                    message: "enter a valid host IP address and port (1-65535)".to_owned(),
                };
            }
            let prep = { engine.lock().await.prepare_direct_pair() };
            let (session_id, share, initiator, sender_name, input_port, static_pub_hex) = match prep {
                Ok(p) => p,
                Err(message) => return DaemonResponse::Error { message },
            };

            let target = format!("{addr_trimmed}:{control_port}");
            let mut stream = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::net::TcpStream::connect(&target),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    return DaemonResponse::Error {
                        message: format!("failed to connect to {target}: {e}"),
                    };
                }
                Err(_) => {
                    return DaemonResponse::Error {
                        message: format!(
                            "connection to {target} timed out (check IP and firewall TCP {control_port})"
                        ),
                    };
                }
            };
            kvm_net::qos::configure_tcp_low_latency(&stream);
            if let Err(e) =
                tokio::io::AsyncWriteExt::write_all(&mut stream, &[kvm_net::secure_tcp::TAG_PAIRING])
                    .await
            {
                return DaemonResponse::Error {
                    message: e.to_string(),
                };
            }

            let req_msg = kvm_net::control::ControlMessage::PairRequest {
                session_id: session_id.clone(),
                sender_name,
                input_port,
                static_pub_hex,
                ephemeral_share_hex: crate::keystore::to_hex(&share),
            };
            if let Err(e) = kvm_net::control::write_control_message(&mut stream, &req_msg).await {
                return DaemonResponse::Error {
                    message: e.to_string(),
                };
            }

            let resp_msg = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                kvm_net::control::read_pairing_message(&mut stream),
            )
            .await
            {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => {
                    return DaemonResponse::Error {
                        message: e.to_string(),
                    };
                }
                Err(_) => {
                    return DaemonResponse::Error {
                        message: format!("timed out waiting for {target} response"),
                    };
                }
            };

            match resp_msg {
                kvm_net::control::ControlMessage::PairResp {
                    session_id: resp_sid,
                    responder_name,
                    input_port: peer_input_port,
                    static_pub_hex: peer_pub_hex,
                    cpace_share_hex,
                } if resp_sid == session_id => {
                    let remote_pub: [u8; kvm_proto::noise::X25519_KEY_LEN] =
                        match crate::keystore::from_hex_fixed(&peer_pub_hex) {
                            Ok(k) => k,
                            Err(e) => {
                                return DaemonResponse::Error {
                                    message: e.to_string(),
                                };
                            }
                        };
                    let remote_share: [u8; kvm_proto::pairing::CPACE_SHARE_LEN] =
                        match crate::keystore::from_hex_fixed(&cpace_share_hex) {
                            Ok(k) => k,
                            Err(e) => {
                                return DaemonResponse::Error {
                                    message: e.to_string(),
                                };
                            }
                        };
                    let secrets = match initiator.finish(&remote_share, remote_pub) {
                        Ok(s) => s,
                        Err(e) => {
                            return DaemonResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };

                    let (info, mut cancel_rx) = engine.lock().await.install_pending_direct_initiator(
                        session_id.clone(),
                        responder_name,
                        addr_trimmed,
                        peer_input_port,
                        control_port,
                        remote_pub,
                        secrets,
                    );

                    // Wait in background for Host to click Accept/Reject OR for Client to cancel
                    // locally (immediately notifies Host and closes the socket so neither side hangs).
                    let eng_wait = Arc::clone(engine);
                    tokio::spawn(async move {
                        tokio::select! {
                            confirm = tokio::time::timeout(
                                std::time::Duration::from_secs(90),
                                kvm_net::control::read_pairing_message(&mut stream),
                            ) => {
                                match confirm {
                                    Ok(Ok(kvm_net::control::ControlMessage::PairSasConfirm {
                                        session_id: sid,
                                        approved,
                                    })) if sid == session_id => {
                                        let _ = eng_wait.lock().await.approve_sas(&sid, approved).await;
                                    }
                                    Ok(Ok(kvm_net::control::ControlMessage::PairReject {
                                        session_id: sid,
                                        reason,
                                    })) if sid == session_id => {
                                        info!(%sid, %reason, "host cancelled direct connection request");
                                        eng_wait.lock().await.cancel_pending_if_matches(&sid);
                                    }
                                    _ => {
                                        warn!(%session_id, "direct connection request timed out or closed before host accepted");
                                        eng_wait.lock().await.cancel_pending_if_matches(&session_id);
                                    }
                                }
                            }
                            _ = &mut cancel_rx => {
                                info!(%session_id, "client cancelled direct connection request; notifying host");
                                let cancel_msg = kvm_net::control::ControlMessage::PairReject {
                                    session_id: session_id.clone(),
                                    reason: "cancelled by requester".to_owned(),
                                };
                                let _ = kvm_net::control::write_control_message(&mut stream, &cancel_msg).await;
                            }
                        }
                    });

                    DaemonResponse::PairingStarted(info)
                }
                kvm_net::control::ControlMessage::PairReject { reason, .. } => {
                    DaemonResponse::Error {
                        message: format!("connection rejected: {reason}"),
                    }
                }
                _ => DaemonResponse::Error {
                    message: "unexpected response during connection request".to_owned(),
                },
            }
        }
        DaemonRequest::SetPaused { paused } => {
            let mut eng = engine.lock().await;
            eng.set_paused(paused);
            if paused {
                let _ = release_notify.try_send(());
            }
            state_notify.notify_one();
            DaemonResponse::Status(eng.status())
        }
        DaemonRequest::SetPairingMode { enabled } => {
            let mut eng = engine.lock().await;
            match eng.set_pairing_mode(enabled) {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::StartHostPairing => {
            let mut eng = engine.lock().await;
            match eng.start_host_pairing() {
                Ok(info) => DaemonResponse::PairingStarted(info),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::PairWithHost {
            address,
            control_port,
            pin,
        } => {
            let mut eng = engine.lock().await;
            match eng.pair_with_host(address, control_port, pin).await {
                Ok(info) => DaemonResponse::PairingStarted(info),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::ApproveSas {
            session_id,
            approved,
        } => {
            let mut eng = engine.lock().await;
            match eng.approve_sas(&session_id, approved).await {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::UpdatePeerPermissions {
            peer_id,
            permissions,
        } => {
            let mut eng = engine.lock().await;
            match eng.update_peer_permissions(&peer_id, permissions) {
                Ok(()) => {
                    state_notify.notify_one();
                    DaemonResponse::Status(eng.status())
                }
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::UpdatePeerLayout {
            peer_id,
            layout_x,
            layout_y,
        } => {
            let mut eng = engine.lock().await;
            match eng.update_peer_layout(&peer_id, layout_x, layout_y) {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::RemovePeer { peer_id } => {
            let mut eng = engine.lock().await;
            match eng.remove_peer(&peer_id).await {
                Ok(()) => {
                    state_notify.notify_one();
                    DaemonResponse::Status(eng.status())
                }
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::SwitchToPeer { peer_id } => {
            #[cfg(target_os = "linux")]
            {
                let _ = peer_id;
                return DaemonResponse::Error {
                    message: "On Linux Wayland, move your cursor across the green edge barrier to switch into a peer (XDG InputCapture portal does not allow programmatic activation)".to_owned(),
                };
            }
            #[cfg(not(target_os = "linux"))]
            {
                let mut eng = engine.lock().await;
                match eng.enter_remote(&peer_id) {
                    Ok(()) => {
                        state_notify.notify_one();
                        DaemonResponse::Status(eng.status())
                    }
                    Err(message) => DaemonResponse::Error { message },
                }
            }
        }
        DaemonRequest::SetScreenLock { locked } => {
            let mut eng = engine.lock().await;
            eng.set_screen_lock(locked);
            DaemonResponse::Status(eng.status())
        }
        DaemonRequest::ToggleScreenLock => {
            let mut eng = engine.lock().await;
            eng.toggle_screen_lock();
            DaemonResponse::Status(eng.status())
        }
        DaemonRequest::UpdateConfig { config } => {
            let mut eng = engine.lock().await;
            match eng.update_config(config) {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::SetPeerAutoconnect {
            peer_id,
            autoconnect,
        } => {
            let mut eng = engine.lock().await;
            match eng.set_peer_autoconnect(&peer_id, autoconnect) {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::SetDefaultPeer { peer_id } => {
            let mut eng = engine.lock().await;
            match eng.set_default_peer(peer_id) {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::ConnectPeer { peer_id } => {
            let mut eng = engine.lock().await;
            match eng.connect_peer_now(&peer_id) {
                Ok(()) => DaemonResponse::Status(eng.status()),
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::DisconnectPeer { peer_id } => {
            let mut eng = engine.lock().await;
            match eng.disconnect_peer(&peer_id) {
                Ok(()) => {
                    state_notify.notify_one();
                    DaemonResponse::Status(eng.status())
                }
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::ConfigureFirewall => {
            let (exceptions, include_app) = {
                let eng = engine.lock().await;
                let subnet = crate::firewall::detect_lan_subnet();
                (
                    crate::firewall::effective_exceptions(&eng.config, &subnet),
                    eng.config.include_app_firewall_exception,
                )
            };
            let res = tokio::task::spawn_blocking(move || {
                crate::firewall::apply_firewall_exceptions_with_app(&exceptions, include_app)
            })
            .await
            .unwrap_or_else(|e| Err(format!("firewall task failed: {e}")));
            match res {
                Ok(message) => {
                    info!(%message, "firewall rules applied");
                    DaemonResponse::Ok { message }
                }
                Err(message) => {
                    warn!(%message, "firewall rules apply failed");
                    DaemonResponse::Error { message }
                }
            }
        }
        DaemonRequest::ApplyFirewallExceptions { exceptions } => {
            let validated = match crate::firewall::validate_exceptions(&exceptions) {
                Ok(v) => v,
                Err(message) => return DaemonResponse::Error { message },
            };
            let include_app = {
                let mut eng = engine.lock().await;
                let mut cfg = eng.config.clone();
                cfg.firewall_exceptions = validated.clone();
                if let Err(message) = eng.update_config(cfg) {
                    return DaemonResponse::Error { message };
                }
                eng.config.include_app_firewall_exception
            };
            let res = tokio::task::spawn_blocking(move || {
                crate::firewall::apply_firewall_exceptions_with_app(&validated, include_app)
            })
            .await
            .unwrap_or_else(|e| Err(format!("firewall task failed: {e}")));
            match res {
                Ok(message) => {
                    info!(%message, "custom firewall exceptions applied");
                    DaemonResponse::Ok { message }
                }
                Err(message) => {
                    warn!(%message, "custom firewall exceptions apply failed");
                    DaemonResponse::Error { message }
                }
            }
        }
        DaemonRequest::RevertFirewallExceptions => {
            let exceptions = {
                let eng = engine.lock().await;
                let subnet = crate::firewall::detect_lan_subnet();
                crate::firewall::effective_exceptions(&eng.config, &subnet)
            };
            let res = tokio::task::spawn_blocking(move || {
                crate::firewall::revert_firewall_exceptions(&exceptions)
            })
            .await
            .unwrap_or_else(|e| Err(format!("firewall revert task failed: {e}")));
            match res {
                Ok(message) => {
                    info!(%message, "firewall rules reverted");
                    DaemonResponse::Ok { message }
                }
                Err(message) => {
                    warn!(%message, "firewall rules revert failed");
                    DaemonResponse::Error { message }
                }
            }
        }
        DaemonRequest::EnablePermanentPermissions {
            include_uinput_or_task,
            trust_local_cert,
        } => {
            let (exceptions, include_app) = {
                let eng = engine.lock().await;
                let subnet = crate::firewall::detect_lan_subnet();
                (
                    crate::firewall::effective_exceptions(&eng.config, &subnet),
                    eng.config.include_app_firewall_exception,
                )
            };
            let res = tokio::task::spawn_blocking(move || {
                crate::permissions::enable_permanent_permissions(
                    &exceptions,
                    include_app,
                    include_uinput_or_task,
                    trust_local_cert,
                )
            })
            .await
            .unwrap_or_else(|e| Err(format!("permission setup task failed: {e}")));
            match res {
                Ok(message) => {
                    info!(%message, "permanent permissions enabled");
                    DaemonResponse::Ok { message }
                }
                Err(message) => {
                    warn!(%message, "permanent permissions setup failed");
                    DaemonResponse::Error { message }
                }
            }
        }
        DaemonRequest::RevertAllSystemChanges => {
            let exceptions = {
                let eng = engine.lock().await;
                let subnet = crate::firewall::detect_lan_subnet();
                crate::firewall::effective_exceptions(&eng.config, &subnet)
            };
            let res = tokio::task::spawn_blocking(move || {
                crate::permissions::revert_all_system_changes(&exceptions)
            })
            .await
            .unwrap_or_else(|e| Err(format!("revert task failed: {e}")));
            match res {
                Ok(message) => {
                    info!(%message, "reverted all persistent system changes");
                    DaemonResponse::Ok { message }
                }
                Err(message) => {
                    warn!(%message, "revert all system changes failed");
                    DaemonResponse::Error { message }
                }
            }
        }
        DaemonRequest::SaveLogFile { path } => {
            match crate::log_buffer::save_logs_to_file(path.as_deref()) {
                Ok(saved_path) => {
                    info!(path = %saved_path, "saved diagnostic log file");
                    DaemonResponse::Ok {
                        message: format!("Saved logs to {saved_path}"),
                    }
                }
                Err(message) => DaemonResponse::Error { message },
            }
        }
        DaemonRequest::ReleaseAllNow => {
            let mut eng = engine.lock().await;
            // Keep encrypted peer sessions alive while cleanly releasing capture, held keys,
            // and sending targeted RELEASE_ALL + STATE_LOCAL to the peer.
            eng.force_local_keep_sessions(kvm_proto::wire::RELEASE_REASON_PANIC_HOTKEY);
            let _ = release_notify.try_send(());
            state_notify.notify_one();
            DaemonResponse::Ok {
                message: "returned to LOCAL and released all held inputs (sessions kept connected)".to_owned(),
            }
        }
        DaemonRequest::Shutdown => {
            info!("graceful daemon shutdown requested via IPC");
            let _ = release_notify.try_send(());
            {
                let mut eng = engine.lock().await;
                eng.return_to_local(kvm_proto::wire::RELEASE_REASON_PANIC_HOTKEY);
            }
            stop_flag.store(true, Ordering::Release);
            shutdown_notify.notify_waiters();
            DaemonResponse::Ok {
                message: "daemon stopping".to_owned(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ConnectedPeer;
    use crate::keystore::{to_hex, Keystore, LocalIdentity, PinnedPeerRecord};
    use kvm_net::hot_path::HotPathStats;
    use kvm_proto::ipc::{ConnectionState, PeerPermissions};
    use kvm_proto::noise::X25519_KEY_LEN;
    use kvm_proto::{DEFAULT_CONTROL_TCP_PORT, DEFAULT_INPUT_UDP_PORT};
    use std::net::SocketAddr;
    use tokio::sync::{mpsc, RwLock};

    struct TestHarness {
        engine: Arc<Mutex<DaemonEngine>>,
        rel_tx: mpsc::Sender<()>,
        rel_rx: mpsc::Receiver<()>,
        perm_tx: mpsc::Sender<()>,
        perm_rx: mpsc::Receiver<()>,
        state_notify: Arc<Notify>,
        stop_flag: Arc<AtomicBool>,
        shutdown_notify: Arc<Notify>,
    }

    impl TestHarness {
        fn new() -> Self {
            let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
            let (tx_mdns, _rx_mdns) = mpsc::channel(4);
            let identity = LocalIdentity {
                private_key: [11u8; X25519_KEY_LEN],
                public_key: [22u8; X25519_KEY_LEN],
            };
            let peer = |id: &str, ip: &str, lx: f32| PinnedPeerRecord {
                peer_id: id.to_owned(),
                display_name: id.to_owned(),
                last_address: ip.to_owned(),
                input_port: DEFAULT_INPUT_UDP_PORT,
                control_port: DEFAULT_CONTROL_TCP_PORT,
                public_key_hex: to_hex(&[33u8; X25519_KEY_LEN]),
                psk_hex: to_hex(&[44u8; 32]),
                layout_x: lx,
                layout_y: 0.0,
                permissions: PeerPermissions::default(),
                is_default: false,
                autoconnect: true,
            };
            let mut eng = DaemonEngine::new(
                "test-host".to_owned(),
                DEFAULT_INPUT_UDP_PORT,
                DEFAULT_CONTROL_TCP_PORT,
                identity,
                Keystore::new(),
                vec![
                    peer("peer-a", "10.0.0.1", 1.0),
                    peer("peer-b", "10.0.0.2", -1.0),
                ],
                Vec::new(),
                Arc::new(HotPathStats::default()),
                Arc::new(RwLock::new(Vec::new())),
                tx_cmd,
                tx_mdns,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(true)),
                Arc::new(AtomicBool::new(true)),
            );
            let addr_a: SocketAddr = "10.0.0.1:24810".parse().expect("addr_a");
            let addr_b: SocketAddr = "10.0.0.2:24810".parse().expect("addr_b");
            eng.connected_peers
                .insert("peer-a".to_owned(), ConnectedPeer::new(addr_a, 10, 100));
            eng.connected_peers
                .insert("peer-b".to_owned(), ConnectedPeer::new(addr_b, 20, 200));
            let (rel_tx, rel_rx) = mpsc::channel(8);
            let (perm_tx, perm_rx) = mpsc::channel(8);
            Self {
                engine: Arc::new(Mutex::new(eng)),
                rel_tx,
                rel_rx,
                perm_tx,
                perm_rx,
                state_notify: Arc::new(Notify::new()),
                stop_flag: Arc::new(AtomicBool::new(false)),
                shutdown_notify: Arc::new(Notify::new()),
            }
        }

        async fn dispatch(&self, req: DaemonRequest) -> DaemonResponse {
            dispatch_request(
                req,
                &self.engine,
                &self.rel_tx,
                &self.perm_tx,
                &self.state_notify,
                &self.stop_flag,
                &self.shutdown_notify,
            )
            .await
        }
    }

    #[tokio::test]
    async fn trace_pause_resume_lock_unlock_and_release_buttons() {
        let mut h = TestHarness::new();

        // Enter REMOTE controlling peer-a first so we can verify full teardown on Pause & Release.
        assert!(h.engine.lock().await.enter_remote("peer-a").is_ok());
        assert_eq!(h.engine.lock().await.state, ConnectionState::Remote);

        // 1. Click "Lock" (ToggleScreenLock) while REMOTE -> screen_locked = true.
        let r = h.dispatch(DaemonRequest::ToggleScreenLock).await;
        match r {
            DaemonResponse::Status(s) => {
                assert!(s.screen_locked);
                assert_eq!(s.state, ConnectionState::Remote);
            }
            other => panic!("expected Status, got {other:?}"),
        }
        // Toggle back off.
        let r2 = h.dispatch(DaemonRequest::ToggleScreenLock).await;
        assert!(matches!(r2, DaemonResponse::Status(s) if !s.screen_locked));

        // 2. Click "Pause" (SetPaused { paused: true }) -> forces LOCAL, keeps sessions alive,
        //    fires release_notify, queues targeted RELEASE_ALL + STATE_LOCAL.
        let rp = h.dispatch(DaemonRequest::SetPaused { paused: true }).await;
        match rp {
            DaemonResponse::Status(s) => {
                assert!(s.paused);
                assert_eq!(s.state, ConnectionState::Local);
                assert_eq!(s.connected_peer_ids.len(), 2, "pause keeps Noise sessions alive");
            }
            other => panic!("expected Status, got {other:?}"),
        }
        assert!(h.rel_rx.try_recv().is_ok(), "pause must notify capture release");
        assert!(h.engine.lock().await.pending_release_capture);
        assert!(h.engine.lock().await.pending_release_all_inject);

        // 3. Click "Resume" (SetPaused { paused: false }) -> unpauses safely in LOCAL.
        let rr = h.dispatch(DaemonRequest::SetPaused { paused: false }).await;
        assert!(matches!(rr, DaemonResponse::Status(s) if !s.paused && s.state == ConnectionState::Local));

        // 4. Enter REMOTE again, then click "Release" / "Return Local" (ReleaseAllNow).
        {
            let mut eng = h.engine.lock().await;
            eng.pending_targeted_frames.clear();
            eng.pending_release_capture = false;
            assert!(eng.enter_remote("peer-a").is_ok());
        }
        let rrel = h.dispatch(DaemonRequest::ReleaseAllNow).await;
        assert!(matches!(rrel, DaemonResponse::Ok { .. }));
        assert!(h.rel_rx.try_recv().is_ok(), "ReleaseAllNow must trigger release_notify");
        {
            let eng = h.engine.lock().await;
            assert_eq!(eng.state, ConnectionState::Local);
            assert_eq!(eng.connected_peers.len(), 2, "ReleaseAllNow must keep sessions alive");
            assert!(eng.pending_release_capture);
            assert!(
                eng.pending_targeted_frames
                    .iter()
                    .any(|(_, f)| f.kind == kvm_proto::wire::KIND_RELEASE_ALL),
                "ReleaseAllNow must queue targeted RELEASE_ALL frame"
            );
        }
    }

    #[tokio::test]
    async fn trace_permissions_pairing_logs_config_and_shutdown_buttons() {
        let mut h = TestHarness::new();

        // 1. GetStatus button/poll.
        let st = h.dispatch(DaemonRequest::GetStatus).await;
        assert!(matches!(st, DaemonResponse::Status(s) if !s.config.sync_logs_enabled));

        // 2. RequestPermissions button fires perm_retry_notify.
        let perm = h.dispatch(DaemonRequest::RequestPermissions).await;
        assert!(matches!(perm, DaemonResponse::Ok { .. }));
        assert!(h.perm_rx.try_recv().is_ok());

        // 3. SetAcceptConnections toggle.
        let ac = h.dispatch(DaemonRequest::SetAcceptConnections { enabled: false }).await;
        assert!(matches!(ac, DaemonResponse::Status(s) if !s.accepting_connections));
        let ac2 = h.dispatch(DaemonRequest::SetAcceptConnections { enabled: true }).await;
        assert!(matches!(ac2, DaemonResponse::Status(s) if s.accepting_connections));

        // 4. StartHostPairing button returns active PIN session, ApproveSas(false) cancels it.
        let p = h.dispatch(DaemonRequest::StartHostPairing).await;
        let sid = match p {
            DaemonResponse::PairingStarted(info) => {
                assert!(info.active);
                assert!(info.pin.is_some());
                info.session_id
            }
            other => panic!("expected PairingStarted, got {other:?}"),
        };
        let cancel = h.dispatch(DaemonRequest::ApproveSas { session_id: sid, approved: false }).await;
        assert!(matches!(cancel, DaemonResponse::Status(s) if s.pairing_session.is_none()));

        // 5. UpdateConfig button toggles sync_logs_enabled + log_level + high_priority_mode.
        let mut cfg = h.engine.lock().await.config.clone();
        cfg.sync_logs_enabled = true;
        cfg.log_level = "trace".to_owned();
        cfg.logging_enabled = true;
        let uc = h.dispatch(DaemonRequest::UpdateConfig { config: cfg }).await;
        // Disk config save may fail inside read-only sandboxed test environments,
        // while live in-memory config & log level are applied immediately.
        assert!(matches!(uc, DaemonResponse::Status(_) | DaemonResponse::Error { .. }));
        {
            let eng = h.engine.lock().await;
            assert!(eng.config.sync_logs_enabled);
            assert_eq!(eng.config.log_level, "trace");
        }
        assert_eq!(crate::log_buffer::current_log_level(), "trace");

        // 6. SaveLogFile rejects traversal attacks over IPC.
        let bad_save = h.dispatch(DaemonRequest::SaveLogFile { path: Some("../hack.log".to_owned()) }).await;
        assert!(matches!(bad_save, DaemonResponse::Error { .. }));

        // 7. GetLogs & ClearLogs buttons work cleanly.
        crate::log_buffer::push_log("INFO", "test_ipc", "trace entry".to_owned(), None);
        let logs = h.dispatch(DaemonRequest::GetLogs { since_seq: 0 }).await;
        assert!(matches!(logs, DaemonResponse::Logs { entries, .. } if !entries.is_empty()));
        let clr = h.dispatch(DaemonRequest::ClearLogs).await;
        assert!(matches!(clr, DaemonResponse::Ok { .. }));

        // 8. DisconnectPeer drops live session and returns peer to disconnected list.
        let disc = h.dispatch(DaemonRequest::DisconnectPeer { peer_id: "peer-b".to_owned() }).await;
        assert!(matches!(disc, DaemonResponse::Status(s) if !s.connected_peer_ids.contains(&"peer-b".to_owned())));
        // SwitchToPeer on disconnected peer fails cleanly.
        let sw_bad = h.dispatch(DaemonRequest::SwitchToPeer { peer_id: "peer-b".to_owned() }).await;
        assert!(matches!(sw_bad, DaemonResponse::Error { .. }));

        // 9. SwitchToPeer on Linux Wayland returns informative error; on other OS enters REMOTE.
        let sw = h.dispatch(DaemonRequest::SwitchToPeer { peer_id: "peer-a".to_owned() }).await;
        #[cfg(target_os = "linux")]
        assert!(matches!(sw, DaemonResponse::Error { message } if message.contains("Wayland")));
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(sw, DaemonResponse::Status(s) if s.state == ConnectionState::Remote));

        // 10. Shutdown button sets stop_flag, signals release_notify, and returns Ok.
        let sd = h.dispatch(DaemonRequest::Shutdown).await;
        assert!(matches!(sd, DaemonResponse::Ok { .. }));
        assert!(h.stop_flag.load(Ordering::Acquire));
        assert!(h.rel_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn trace_update_peer_permissions_while_controlled_exits_cleanly() {
        let h = TestHarness::new();
        {
            let mut eng = h.engine.lock().await;
            eng.controlled_by_peer_id = Some("peer-a".to_owned());
            eng.state = ConnectionState::Controlled;
            eng.active_peer_id = Some("peer-a".to_owned());
        }
        let perms = PeerPermissions {
            allow_input: false,
            allow_clipboard: true,
            allow_lock_screen_control: false,
        };
        let r = h
            .dispatch(DaemonRequest::UpdatePeerPermissions {
                peer_id: "peer-a".to_owned(),
                permissions: perms,
            })
            .await;
        assert!(matches!(r, DaemonResponse::Status(_) | DaemonResponse::Error { .. }));
        let eng = h.engine.lock().await;
        assert_eq!(eng.state, ConnectionState::Local, "revoking allow_input must exit CONTROLLED");
        assert!(eng.controlled_by_peer_id.is_none());
        assert!(eng.pending_release_all_inject);
        assert!(
            eng.pending_targeted_frames
                .iter()
                .any(|(_, f)| f.kind == kvm_proto::wire::KIND_HEARTBEAT)
        );
    }

    #[tokio::test]
    async fn trace_request_direct_pair_rejects_empty_ip_or_zero_port() {
        let h = TestHarness::new();
        let r1 = h
            .dispatch(DaemonRequest::RequestDirectPair {
                address: "   ".to_owned(),
                control_port: 24812,
            })
            .await;
        assert!(matches!(r1, DaemonResponse::Error { .. }));
        let r2 = h
            .dispatch(DaemonRequest::RequestDirectPair {
                address: "192.168.1.50".to_owned(),
                control_port: 0,
            })
            .await;
        assert!(matches!(r2, DaemonResponse::Error { .. }));
    }
}
