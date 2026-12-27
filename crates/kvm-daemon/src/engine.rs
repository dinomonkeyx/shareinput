//! Core daemon engine:
//! * State machine (`Local` / `Remote` / `Controlled`)
//! * **200 ms dead-man's switch** that calls `release_all()` and returns to `Local`
//! * CPace 6-digit PIN + SAS pairing coordinator
//! * `Noise_IKpsk2` handshake orchestration and hot-path session installation
//! * Monitor layout, discovered hosts, and peer permission management

use crate::keystore::{from_hex_fixed, to_hex, Keystore, LocalIdentity, PinnedPeerRecord};
use kvm_net::control::{read_pairing_message, write_control_message, ControlMessage};
use kvm_net::discovery::{BeaconSeenEvent, PairedBeaconPeer, PairingMdns};
use kvm_net::hot_path::{ActiveHotSession, HotPathCommand, HotPathStats, RawControlPacket};
use kvm_os::InputInjector;
use kvm_proto::ipc::{
    ActivePorts, ConnectionConfig, ConnectionState, DaemonStatus, DiscoveredHost, MonitorRect,
    OperatingMode, PairingSessionInfo, PeerPermissions, ScreenEdge,
};
use kvm_proto::noise::{
    build_initiator, build_responder, read_handshake_init, read_handshake_resp,
    write_handshake_init, write_handshake_resp, X25519_KEY_LEN,
};
use kvm_proto::pairing::{
    pin_from_random, respond_direct_pairing, respond_pairing, start_direct_pairing, validate_pin,
    PairingInitiator, PairingSecrets, CPACE_SHARE_LEN, PIN_DIGITS,
};
use kvm_proto::wire::{
    CAP_CLIPBOARD, CAP_RELATIVE_MOUSE, HandshakeFreshness, HeartbeatPayload, InnerFrame,
    KIND_HEARTBEAT, KIND_RELEASE_ALL, MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESP, MouseAbsPayload,
    RELEASE_REASON_LEAVE, RELEASE_REASON_PANIC_HOTKEY, SessionCaps, STATE_CONTROLLED,
    STATE_LOCAL, STATE_REMOTE,
};
use kvm_proto::{DEFAULT_CONTROL_TCP_PORT, DEFAULT_INPUT_UDP_PORT};
use rand_core::UnwrapErr;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender as StdSender;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};
use zerocopy::IntoBytes;

/// Dead-man's-switch timeout: release all held keys/buttons if no heartbeat arrives within 200 ms.
pub const DEAD_MAN_TIMEOUT: Duration = Duration::from_millis(200);
/// Interval between outbound heartbeats when controlling or being controlled.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(50);

/// Strips control characters and caps untrusted peer display names to 64 chars.
fn sanitize_peer_name(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).take(64).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Unknown PC".to_owned()
    } else {
        trimmed.to_owned()
    }
}

struct PendingPairing {
    session_id: String,
    pin: Option<[u8; PIN_DIGITS]>,
    peer_name: String,
    peer_address: String,
    peer_input_port: u16,
    peer_control_port: u16,
    peer_static_pub: Option<[u8; X25519_KEY_LEN]>,
    secrets: Option<PairingSecrets>,
    direct_accept: bool,
    is_incoming: bool,
    awaiting_sas_approval: bool,
    decision_tx: Option<tokio::sync::oneshot::Sender<bool>>,
    created_at: Instant,
    failed_attempts: u8,
}

impl PendingPairing {
    fn to_info(&self) -> PairingSessionInfo {
        PairingSessionInfo {
            session_id: self.session_id.clone(),
            pin: self
                .pin
                .as_ref()
                .and_then(|p| std::str::from_utf8(p).ok().map(ToOwned::to_owned)),
            sas_code: self
                .secrets
                .as_ref()
                .and_then(|s| std::str::from_utf8(&s.sas_code).ok().map(ToOwned::to_owned)),
            peer_name: self.peer_name.clone(),
            peer_address: self.peer_address.clone(),
            is_incoming: self.is_incoming,
            direct_accept: self.direct_accept,
            awaiting_sas_approval: self.awaiting_sas_approval,
            active: true,
        }
    }
}

struct PendingNoiseInit {
    local_idx: u32,
    peer_addr: SocketAddr,
    peer_id: String,
    handshake: snow::HandshakeState,
    sent_at: Instant,
}

/// Live encrypted session metadata for each simultaneously connected PC.
#[derive(Clone, Debug)]
pub struct ConnectedPeer {
    pub peer_addr: SocketAddr,
    pub local_idx: u32,
    pub remote_idx: u32,
    pub last_heartbeat_rx: Instant,
    pub last_any_rx: Instant,
    /// Per-peer monotonic Lamport epoch (reset cleanly on every new Noise session).
    pub last_peer_epoch: u32,
    /// Latest packet timestamp echoed back strictly to this peer for accurate RTT.
    pub last_peer_ts_us: u32,
    /// Latest `STATE_*` reported by this peer.
    pub last_reported_state: u8,
}

impl ConnectedPeer {
    pub fn new(peer_addr: SocketAddr, local_idx: u32, remote_idx: u32) -> Self {
        let now = Instant::now();
        Self {
            peer_addr,
            local_idx,
            remote_idx,
            last_heartbeat_rx: now,
            last_any_rx: now,
            last_peer_epoch: 0,
            last_peer_ts_us: 0,
            last_reported_state: STATE_LOCAL,
        }
    }
}

/// Shared daemon state managed under Tokio's control plane.
pub struct DaemonEngine {
    pub local_name: String,
    pub local_input_port: u16,
    pub local_control_port: u16,
    pub identity: LocalIdentity,
    pub keystore: Keystore,
    pub state: ConnectionState,
    pub paused: bool,
    pub screen_locked: bool,
    pub accepting_connections: bool,
    pub config: ConnectionConfig,
    pub active_ports: ActivePorts,
    pub effective_mode: OperatingMode,
    pub effective_mode_detail: String,
    pub ll_report: Arc<std::sync::Mutex<Option<kvm_os::low_latency::LowLatencyReport>>>,
    pub ll_report_gen: Arc<std::sync::atomic::AtomicU64>,
    pub hot_waker: Option<kvm_net::hot_path::HotPathWaker>,
    pub user_mode: String,
    pub is_elevated: bool,
    pub active_peer_id: Option<String>,
    /// Peer we are actively controlling (Some iff `state == Remote`).
    pub controlling_peer_id: Option<String>,
    /// Peer currently controlling us (Some iff `state == Controlled`).
    pub controlled_by_peer_id: Option<String>,
    /// All simultaneously connected peers (supports unlimited PCs).
    pub connected_peers: HashMap<String, ConnectedPeer>,
    pub peers: Vec<PinnedPeerRecord>,
    pub disconnected_peers: std::collections::HashSet<String>,
    pub peer_last_seen: HashMap<String, (Instant, SocketAddr)>,
    pub peer_screen_sizes: HashMap<String, (u32, u32)>,
    pub layout_revs: HashMap<String, u64>,
    pub discovered_hosts: HashMap<String, DiscoveredHost>,
    pub local_monitors: Vec<MonitorRect>,
    pub last_heartbeat_rx: Option<Instant>,
    pub last_foreign_input_rx: Option<Instant>,
    /// Timestamp of the most recent exit from `CONTROLLED` via `STATE_LOCAL`/`RELEASE_ALL`,
    /// used to ignore trailing reordered UDP input frames for a short grace window without
    /// ever delaying a fresh `STATE_REMOTE` heartbeat.
    pub last_controlled_exit_at: Option<Instant>,
    /// Monotonic Lamport epoch attached to every `HeartbeatPayload.epoch` so stale/reordered
    /// UDP heartbeats after rapid switching can never corrupt or lock mode state.
    pub local_epoch: u32,
    /// Snapshot of `local_epoch` when entering `REMOTE`, used to distinguish an explicit
    /// higher-epoch `STATE_LOCAL` preemption from our controlled peer vs stale in-flight
    /// packets (immune to unrelated peers bumping `local_epoch` in multi-PC setups).
    pub control_session_epoch: u32,
    /// Latest accepted epoch received from the active peer (mirror for diagnostics/tests).
    pub last_peer_epoch: u32,
    /// Set by `handle_inbound_frame` when an incoming packet triggers an immediate state change
    /// so the supervisor loop broadcasts a fresh mode heartbeat in <1 ms (instead of waiting).
    pub send_immediate_hb: bool,
    /// Set when mode-conflict resolution yields `REMOTE` -> `CONTROLLED` or on timeout so
    /// the supervisor loop unconditionally releases local OS input capture.
    pub pending_release_capture: bool,
    /// Set when state transitions outside `handle_inbound_frame` must call `injector.release_all()`.
    pub pending_release_all_inject: bool,
    /// Targeted control frames (`RELEASE_ALL`, `STATE_LOCAL`, `STATE_CONTROLLED`) queued for
    /// specific peers so unrelated idle PCs never receive another peer's mode transition.
    pub pending_targeted_frames: Vec<(SocketAddr, InnerFrame)>,
    /// Peers that notified us via UDP `KIND_CLIPBOARD_NOTIFY` to pull their clipboard over
    /// reverse Noise TCP (works even if their outbound TCP 24812 to us is blocked).
    pub pending_clipboard_pulls: Vec<String>,
    pub last_peer_ts_us: u32,
    pub dead_man_triggers: u64,
    pub pending_layout_sync: Option<String>,
    pub boot_id: u64,
    pub next_idx: u32,
    pub stats: Arc<HotPathStats>,
    pub beacon_peers: Arc<RwLock<Vec<PairedBeaconPeer>>>,
    pub hot_cmd_tx: StdSender<HotPathCommand>,
    pub mdns: PairingMdns,
    pub mdns_tx: mpsc::Sender<DiscoveredHost>,
    pub scanning_flag: Arc<AtomicBool>,
    pub accepting_flag: Arc<AtomicBool>,
    pub beacons_flag: Arc<AtomicBool>,
    pending_pairing: Option<PendingPairing>,
    pending_noise_inits: HashMap<String, PendingNoiseInit>,
    peer_last_freshness: HashMap<String, (u64, u64)>,
    last_pair_request_at: Option<Instant>,
    start_instant: Instant,
}

impl DaemonEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_name: String,
        local_input_port: u16,
        local_control_port: u16,
        identity: LocalIdentity,
        keystore: Keystore,
        peers: Vec<PinnedPeerRecord>,
        local_monitors: Vec<MonitorRect>,
        stats: Arc<HotPathStats>,
        beacon_peers: Arc<RwLock<Vec<PairedBeaconPeer>>>,
        hot_cmd_tx: StdSender<HotPathCommand>,
        mdns_tx: mpsc::Sender<DiscoveredHost>,
        scanning_flag: Arc<AtomicBool>,
        accepting_flag: Arc<AtomicBool>,
        beacons_flag: Arc<AtomicBool>,
    ) -> Self {
        let mut boot_bytes = [0u8; 8];
        let _ = getrandom::fill(&mut boot_bytes);
        let boot_id = u64::from_le_bytes(boot_bytes);

        let (user_mode, is_elevated) = crate::diagnostics::detect_user_mode();
        let mut config = crate::config::load_config();
        // Apply persisted logging, process priority, & hot-path tuning immediately on startup.
        // Skip global log-level mutation in unit tests so parallel tests never race each other.
        #[cfg(not(test))]
        {
            crate::log_buffer::set_logging_enabled(config.logging_enabled);
            crate::log_buffer::set_log_level(&config.log_level);
        }
        if config.high_priority_mode {
            let prio_detail = kvm_os::low_latency::apply_process_priority(true);
            info!(priority = %prio_detail, "enabled high CPU & GPU priority mode");
        }
        beacons_flag.store(config.paired_beacons_enabled, Ordering::Release);
        stats.histograms_enabled.store(config.telemetry_histograms_enabled, Ordering::Relaxed);
        stats.coalescing_enabled.store(config.adaptive_coalescing_enabled, Ordering::Relaxed);
        stats.ecn_enabled.store(config.ecn_enabled, Ordering::Relaxed);
        let _ = hot_cmd_tx.send(HotPathCommand::SetRuntimeTuning {
            histograms_enabled: config.telemetry_histograms_enabled,
            coalescing_enabled: config.adaptive_coalescing_enabled,
            ecn_enabled: config.ecn_enabled,
        });
        // Synchronize `default_peer_id` with any peer marked `is_default`.
        let mut peers = peers;
        if config.default_peer_id.is_none()
            && let Some(p) = peers.iter().find(|p| p.is_default)
        {
            config.default_peer_id = Some(p.peer_id.clone());
        } else if let Some(ref def_id) = config.default_peer_id {
            for p in &mut peers {
                p.is_default = p.peer_id == *def_id;
            }
        }
        let active_ports = ActivePorts {
            input_udp: local_input_port,
            discovery_udp: config.discovery_port,
            control_tcp: local_control_port,
            mdns_udp: config.mdns_port,
            used_fallback: local_input_port != DEFAULT_INPUT_UDP_PORT
                || local_control_port != DEFAULT_CONTROL_TCP_PORT,
        };
        #[cfg_attr(test, allow(unused_mut))]
        let mut engine = Self {
            local_name,
            local_input_port,
            local_control_port,
            identity,
            keystore,
            state: ConnectionState::Local,
            paused: false,
            screen_locked: false,
            accepting_connections: true,
            config,
            active_ports,
            effective_mode: OperatingMode::Standard,
            effective_mode_detail: "Standard (NQB+rtrb)".to_owned(),
            ll_report: Arc::new(std::sync::Mutex::new(None)),
            ll_report_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            hot_waker: None,
            user_mode,
            is_elevated,
            active_peer_id: None,
            controlling_peer_id: None,
            controlled_by_peer_id: None,
            connected_peers: HashMap::new(),
            peers,
            disconnected_peers: std::collections::HashSet::new(),
            peer_last_seen: HashMap::new(),
            peer_screen_sizes: HashMap::new(),
            layout_revs: HashMap::new(),
            discovered_hosts: HashMap::new(),
            local_monitors,
            last_heartbeat_rx: None,
            last_foreign_input_rx: None,
            last_controlled_exit_at: None,
            local_epoch: 1,
            control_session_epoch: 0,
            last_peer_epoch: 0,
            send_immediate_hb: false,
            pending_release_capture: false,
            pending_release_all_inject: false,
            pending_targeted_frames: Vec::new(),
            pending_clipboard_pulls: Vec::new(),
            last_peer_ts_us: 0,
            dead_man_triggers: 0,
            pending_layout_sync: None,
            boot_id,
            next_idx: 1,
            stats,
            beacon_peers,
            hot_cmd_tx,
            mdns: PairingMdns::new(),
            mdns_tx,
            scanning_flag,
            accepting_flag,
            beacons_flag,
            pending_pairing: None,
            pending_noise_inits: HashMap::new(),
            peer_last_freshness: HashMap::new(),
            last_pair_request_at: None,
            start_instant: Instant::now(),
        };
        // Default LAN broadcast ON when no peers are paired yet so discovery works out-of-the-box.
        #[cfg(not(test))]
        if engine.peers.is_empty() && engine.config.network_scanning_enabled {
            let _ = engine.set_pairing_mode(true);
            info!("no paired peers found; started LAN broadcast discovery by default");
        }
        engine
    }

    pub fn timestamp_us(&self) -> u32 {
        self.start_instant.elapsed().as_micros() as u32
    }

    pub async fn sync_beacon_peers(&self) {
        let list = self
            .peers
            .iter()
            .filter_map(|p| {
                p.beacon_key().ok().map(|beacon_key| PairedBeaconPeer {
                    peer_id: p.peer_id.clone(),
                    beacon_key,
                    last_address: p.last_address.parse::<std::net::IpAddr>().ok(),
                })
            })
            .collect();
        *self.beacon_peers.write().await = list;
    }

    pub fn status(&self) -> DaemonStatus {
        let now = Instant::now();
        let connected_peer_ids: Vec<String> = self.connected_peers.keys().cloned().collect();
        let peers = self
            .peers
            .iter()
            .map(|p| {
                let is_connected = self.connected_peers.contains_key(&p.peer_id)
                    || self.active_peer_id.as_deref() == Some(p.peer_id.as_str());
                let seen_recent = self
                    .peer_last_seen
                    .get(&p.peer_id)
                    .is_some_and(|(seen, _)| now.duration_since(*seen) < Duration::from_secs(12));
                p.to_peer_info(is_connected || seen_recent)
            })
            .collect();

        let locked_screen_name = if self.screen_locked {
            match self.state {
                ConnectionState::Remote => self
                    .active_peer_id
                    .as_deref()
                    .and_then(|id| self.peers.iter().find(|p| p.peer_id == id))
                    .map(|p| p.display_name.clone())
                    .or_else(|| Some("Remote".to_owned())),
                _ => Some(self.local_name.clone()),
            }
        } else {
            None
        };

        let active_peer_ip = self
            .active_peer_id
            .as_deref()
            .and_then(|id| {
                self.connected_peers
                    .get(id)
                    .map(|c| c.peer_addr.ip())
                    .or_else(|| {
                        self.peers
                            .iter()
                            .find(|p| p.peer_id == id)
                            .and_then(|p| p.last_address.parse::<std::net::IpAddr>().ok())
                    })
            });
        let is_wireless = kvm_net::qos::is_wireless_route_to(active_peer_ip);
        self.stats.wireless_link.store(is_wireless, Ordering::Relaxed);

        let (live_mode, live_mode_detail) = if let Ok(g) = self.ll_report.lock()
            && let Some(ref rep) = *g
        {
            (rep.effective_mode, rep.detail.clone())
        } else {
            (self.effective_mode, self.effective_mode_detail.clone())
        };

        let effective_active_peer = match self.state {
            ConnectionState::Remote => self.controlling_peer_id.clone().or_else(|| self.active_peer_id.clone()),
            ConnectionState::Controlled => self.controlled_by_peer_id.clone().or_else(|| self.active_peer_id.clone()),
            ConnectionState::Local => self.active_peer_id.clone(),
        };
        DaemonStatus {
            state: self.state,
            paused: self.paused,
            active_peer: effective_active_peer,
            connected_peer_ids,
            pairing_mode: self.mdns.is_active() || self.scanning_flag.load(Ordering::Acquire),
            accepting_connections: self.accepting_connections,
            pairing_session: self.pending_pairing.as_ref().map(PendingPairing::to_info),
            local_name: self.local_name.clone(),
            local_public_key_hex: self.identity.public_key_hex(),
            rtt_us: self.stats.last_rtt_us.load(Ordering::Relaxed),
            jitter_us: self.stats.last_jitter_us.load(Ordering::Relaxed),
            packets_tx: self.stats.tx_packets.load(Ordering::Relaxed),
            packets_rx: self.stats.rx_packets.load(Ordering::Relaxed),
            packets_dropped: self.stats.dropped_packets.load(Ordering::Relaxed),
            packets_coalesced: self.stats.coalesced_events.load(Ordering::Relaxed),
            dead_man_triggers: self.dead_man_triggers,
            uptime_secs: self.start_instant.elapsed().as_secs(),
            user_mode: self.user_mode.clone(),
            is_elevated: self.is_elevated,
            screen_locked: self.screen_locked,
            locked_screen_name,
            config: self.config.clone(),
            detected_subnet: crate::firewall::detect_lan_subnet(),
            active_ports: self.active_ports.clone(),
            effective_mode: live_mode,
            effective_mode_detail: live_mode_detail,
            is_wireless_link: is_wireless,
            ecn_fallback: self.stats.ecn_fallback.load(Ordering::Relaxed),
            coalescer_us: self.stats.coalescer_us.load(Ordering::Relaxed),
            rtt_percentiles: self.stats.rtt_hist.percentiles(),
            ring_to_send_percentiles: self.stats.ring_to_send_hist.percentiles(),
            log_count: crate::log_buffer::log_count(),
            clip_yield_events: self.stats.clip_yield_events.load(Ordering::Relaxed),
            clip_dedup_dropped: self.stats.clip_dedup_dropped.load(Ordering::Relaxed),
            local_monitors: self.local_monitors.clone(),
            peers,
            discovered_hosts: self.discovered_hosts.values().cloned().collect(),
        }
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        if paused {
            if self.state != ConnectionState::Local {
                self.force_local_keep_sessions(RELEASE_REASON_PANIC_HOTKEY);
            } else {
                self.pending_release_capture = true;
                self.pending_release_all_inject = true;
            }
        }
        info!(paused, "daemon pause state updated");
    }

    pub fn set_screen_lock(&mut self, locked: bool) {
        if locked && self.state == ConnectionState::Controlled {
            debug!("ignored screen lock request while CONTROLLED by a peer");
            self.screen_locked = false;
            return;
        }
        self.screen_locked = locked;
        if locked {
            let screen = if self.state == ConnectionState::Remote {
                "REMOTE"
            } else {
                "LOCAL"
            };
            info!(screen, "screen lock ENABLED — inputs locked to current screen (press ScrollLock to unlock)");
        } else {
            info!("screen lock DISABLED — edge switching resumed");
        }
    }

    pub fn toggle_screen_lock(&mut self) -> bool {
        let next = !self.screen_locked;
        self.set_screen_lock(next);
        next
    }

    pub fn save_peers(&self) -> Result<(), String> {
        self.keystore
            .save_peers_with_remember(&self.peers, self.config.remember_connections)
            .map_err(|e| e.to_string())
    }

    pub fn update_config(&mut self, cfg: ConnectionConfig) -> Result<(), String> {
        let mode_changed = self.config.operating_mode != cfg.operating_mode;
        let remember_changed = self.config.remember_connections != cfg.remember_connections;
        self.config = cfg;
        self.accepting_flag.store(
            self.accepting_connections && self.config.share_discovery_broadcast,
            Ordering::Release,
        );
        // Apply runtime latency-affecting toggles immediately (no restart required).
        crate::log_buffer::set_logging_enabled(self.config.logging_enabled);
        crate::log_buffer::set_log_level(&self.config.log_level);
        let prio_detail = kvm_os::low_latency::apply_process_priority(self.config.high_priority_mode);
        self.beacons_flag.store(self.config.paired_beacons_enabled, Ordering::Release);
        if !self.config.network_scanning_enabled {
            self.scanning_flag.store(false, Ordering::Release);
            self.mdns.stop();
            self.discovered_hosts.clear();
        }
        let _ = self.hot_cmd_tx.send(HotPathCommand::SetRuntimeTuning {
            histograms_enabled: self.config.telemetry_histograms_enabled,
            coalescing_enabled: self.config.adaptive_coalescing_enabled,
            ecn_enabled: self.config.ecn_enabled,
        });
        if let Some(ref waker) = self.hot_waker {
            waker.wake();
        }
        if mode_changed {
            let new_mode = self.config.operating_mode;
            let prev_gen = self.ll_report_gen.load(Ordering::Acquire);
            let _ = self.hot_cmd_tx.send(HotPathCommand::SetOperatingMode(new_mode));
            if let Some(ref waker) = self.hot_waker {
                waker.wake();
            }
            // Wait deterministically for the hot-path worker thread to apply scheduling/affinity
            // and bump `ll_report_gen` (bounded to 80 ms so IPC never stalls).
            let deadline = Instant::now() + Duration::from_millis(80);
            while self.ll_report_gen.load(Ordering::Acquire) == prev_gen && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            if let Ok(g) = self.ll_report.lock()
                && let Some(ref rep) = *g
            {
                self.effective_mode = rep.effective_mode;
                self.effective_mode_detail = rep.detail.clone();
                debug!(summary = %rep.debug_summary(), "updated operating mode report");
            }
            if self.ll_report_gen.load(Ordering::Acquire) == prev_gen {
                warn!(requested = ?new_mode, "timed out waiting for hot-path thread to report new operating mode");
            }
        }
        // Sync default peer flag on peer records.
        let def_id = self.config.default_peer_id.clone();
        for p in &mut self.peers {
            p.is_default = def_id.as_deref() == Some(p.peer_id.as_str());
        }
        crate::config::save_config(&self.config)?;
        if remember_changed {
            if self.config.remember_connections {
                let _ = self.save_peers();
            } else {
                self.keystore.clear_disk_peers();
            }
        }
        info!(
            autoconnect = self.config.autoconnect_enabled,
            on_startup = self.config.autoconnect_on_startup,
            remember = self.config.remember_connections,
            logging = self.config.logging_enabled,
            sync_logs = self.config.sync_logs_enabled,
            scanning = self.config.network_scanning_enabled,
            beacons = self.config.paired_beacons_enabled,
            coalescing = self.config.adaptive_coalescing_enabled,
            high_priority = self.config.high_priority_mode,
            priority = %prio_detail,
            "updated shareinput configuration"
        );
        Ok(())
    }

    pub fn set_peer_autoconnect(&mut self, peer_id: &str, autoconnect: bool) -> Result<(), String> {
        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.peer_id == peer_id)
            .ok_or_else(|| "peer not found".to_owned())?;
        peer.autoconnect = autoconnect;
        if autoconnect {
            self.disconnected_peers.remove(peer_id);
        }
        self.save_peers()
    }

    pub fn set_default_peer(&mut self, peer_id: Option<String>) -> Result<(), String> {
        if let Some(ref pid) = peer_id
            && !self.peers.iter().any(|p| p.peer_id == *pid)
        {
            return Err("peer not found".to_owned());
        }
        self.config.default_peer_id = peer_id.clone();
        for p in &mut self.peers {
            p.is_default = peer_id.as_deref() == Some(p.peer_id.as_str());
        }
        crate::config::save_config(&self.config)?;
        self.save_peers()
    }

    pub fn connect_peer_now(&mut self, peer_id: &str) -> Result<(), String> {
        let peer = self
            .peers
            .iter()
            .find(|p| p.peer_id == peer_id)
            .ok_or_else(|| "peer not found".to_owned())?;
        let ip = peer
            .last_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| format!("invalid saved IP address for {}", peer.display_name))?;
        let addr = self
            .peer_last_seen
            .get(peer_id)
            .map(|(_, a)| *a)
            .unwrap_or_else(|| SocketAddr::new(ip, peer.input_port));
        let pid = peer_id.to_owned();
        self.disconnected_peers.remove(&pid);
        self.try_initiate_noise(&pid, addr);
        info!(peer_id = %pid, %addr, "manual Noise connection initiated");
        Ok(())
    }

    pub fn disconnect_peer(&mut self, peer_id: &str) -> Result<(), String> {
        if !self.peers.iter().any(|p| p.peer_id == peer_id) {
            return Err("peer not found".to_owned());
        }
        self.disconnected_peers.insert(peer_id.to_owned());
        self.pending_noise_inits.remove(peer_id);
        let removed_conn = self.connected_peers.remove(peer_id);
        if let Some(ref conn) = removed_conn {
            if self.controlling_peer_id.as_deref() == Some(peer_id) {
                self.bump_epoch();
                let rel = InnerFrame::release_all(self.timestamp_us(), RELEASE_REASON_LEAVE);
                let hb = self.make_heartbeat_for_state(STATE_LOCAL, 0, conn.last_peer_ts_us);
                let _ = self.hot_cmd_tx.send(HotPathCommand::SendTargetedFrame {
                    peer_addr: conn.peer_addr,
                    frame: rel,
                });
                let _ = self.hot_cmd_tx.send(HotPathCommand::SendTargetedFrame {
                    peer_addr: conn.peer_addr,
                    frame: hb,
                });
            } else if self.controlled_by_peer_id.as_deref() == Some(peer_id) {
                self.bump_epoch();
                let hb = self.make_heartbeat_for_state(STATE_LOCAL, 0, conn.last_peer_ts_us);
                let _ = self.hot_cmd_tx.send(HotPathCommand::SendTargetedFrame {
                    peer_addr: conn.peer_addr,
                    frame: hb,
                });
            }
            let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSession {
                peer_addr: conn.peer_addr,
            });
            let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSessionByIdx {
                local_idx: conn.local_idx,
            });
        }
        if self.controlling_peer_id.as_deref() == Some(peer_id) {
            self.controlling_peer_id = None;
            self.set_state(ConnectionState::Local);
            self.screen_locked = false;
            self.pending_release_capture = true;
            self.send_immediate_hb = true;
            info!(%peer_id, epoch = self.local_epoch, "disconnected peer while REMOTE → LOCAL");
        } else if self.controlled_by_peer_id.as_deref() == Some(peer_id) {
            self.controlled_by_peer_id = None;
            self.set_state(ConnectionState::Local);
            self.last_foreign_input_rx = None;
            self.last_controlled_exit_at = Some(Instant::now());
            self.pending_release_all_inject = true;
            self.send_immediate_hb = true;
            info!(%peer_id, epoch = self.local_epoch, "disconnected peer while CONTROLLED → LOCAL");
        }
        if self.active_peer_id.as_deref() == Some(peer_id) {
            self.active_peer_id = self.connected_peers.keys().next().cloned();
        }
        info!(%peer_id, "manually disconnected peer (autoconnect paused for this session)");
        Ok(())
    }

    pub fn set_pairing_mode(&mut self, enabled: bool) -> Result<(), String> {
        if enabled && !self.config.network_scanning_enabled {
            self.config.network_scanning_enabled = true;
            let _ = crate::config::save_config(&self.config);
        }
        self.scanning_flag.store(enabled, Ordering::Release);
        if enabled {
            let instance_id = format!("lankvm-{}", &self.identity.public_key_hex()[..12]);
            if let Err(err) = self.mdns.start(
                &self.local_name,
                &instance_id,
                self.local_input_port,
                self.local_control_port,
                self.mdns_tx.clone(),
            ) {
                warn!(?err, "mDNS unavailable; continuing with LAN UDP broadcast discovery");
            }
        } else {
            self.mdns.stop();
            self.discovered_hosts.clear();
            if let Some(mut p) = self.pending_pairing.take()
                && let Some(tx) = p.decision_tx.take()
            {
                let _ = tx.send(false);
            }
        }
        Ok(())
    }

    pub fn set_accept_connections(&mut self, enabled: bool) -> Result<(), String> {
        self.accepting_connections = enabled;
        self.accepting_flag.store(enabled, Ordering::Release);
        if enabled {
            let _ = self.set_pairing_mode(true);
        } else {
            self.scanning_flag.store(false, Ordering::Release);
            self.mdns.stop();
            self.discovered_hosts.clear();
        }
        info!(enabled, "accept incoming connections toggled");
        Ok(())
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start_instant.elapsed().as_secs()
    }

    /// Clears a pending pairing session if its `session_id` matches.
    pub fn cancel_pending_if_matches(&mut self, session_id: &str) {
        if self
            .pending_pairing
            .as_ref()
            .is_some_and(|p| p.session_id == session_id)
            && let Some(mut p) = self.pending_pairing.take()
            && let Some(tx) = p.decision_tx.take()
        {
            let _ = tx.send(false);
        }
    }

    /// Generates a fresh 6-digit PIN and opens host-side pairing mode for a joining PC.
    pub fn start_host_pairing(&mut self) -> Result<PairingSessionInfo, String> {
        let mut raw = [0u8; 4];
        getrandom::fill(&mut raw).map_err(|e| e.to_string())?;
        let pin = pin_from_random(u32::from_le_bytes(raw));
        let mut sid_bytes = [0u8; 8];
        getrandom::fill(&mut sid_bytes).map_err(|e| e.to_string())?;
        let session_id = to_hex(&sid_bytes);

        let _ = self.set_pairing_mode(true);
        let session = PendingPairing {
            session_id,
            pin: Some(pin),
            peer_name: "Waiting for peer…".to_owned(),
            peer_address: String::new(),
            peer_input_port: DEFAULT_INPUT_UDP_PORT,
            peer_control_port: DEFAULT_CONTROL_TCP_PORT,
            peer_static_pub: None,
            secrets: None,
            direct_accept: false,
            is_incoming: true,
            awaiting_sas_approval: false,
            decision_tx: None,
            created_at: Instant::now(),
            failed_attempts: 0,
        };
        let info = session.to_info();
        self.pending_pairing = Some(session);
        info!("host pairing session started; waiting for remote CPace PairInit");
        Ok(info)
    }

    /// Prepares the initiator state for a PIN-less direct-accept connection request.
    #[allow(clippy::type_complexity)]
    pub fn prepare_direct_pair(&self) -> Result<(String, [u8; CPACE_SHARE_LEN], PairingInitiator, String, u16, String), String> {
        let mut sid_bytes = [0u8; 8];
        getrandom::fill(&mut sid_bytes).map_err(|e| e.to_string())?;
        let session_id = to_hex(&sid_bytes);
        let mut rng = UnwrapErr(getrandom::SysRng);
        let (share, initiator) =
            start_direct_pairing(session_id.as_bytes(), self.identity.public_key, &mut rng)
                .map_err(|e| e.to_string())?;
        Ok((
            session_id,
            share,
            initiator,
            self.local_name.clone(),
            self.local_input_port,
            self.identity.public_key_hex(),
        ))
    }

    /// Installs a pending initiator direct-accept pairing awaiting the host's Accept click.
    /// Returns a `cancel_rx` that fires immediately if the local user cancels or closes the modal.
    #[allow(clippy::too_many_arguments)]
    pub fn install_pending_direct_initiator(
        &mut self,
        session_id: String,
        peer_name: String,
        peer_address: String,
        peer_input_port: u16,
        peer_control_port: u16,
        peer_static_pub: [u8; X25519_KEY_LEN],
        secrets: PairingSecrets,
    ) -> (PairingSessionInfo, tokio::sync::oneshot::Receiver<bool>) {
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let pending = PendingPairing {
            session_id,
            pin: None,
            peer_name,
            peer_address,
            peer_input_port,
            peer_control_port,
            peer_static_pub: Some(peer_static_pub),
            secrets: Some(secrets),
            direct_accept: true,
            is_incoming: false,
            awaiting_sas_approval: false,
            decision_tx: Some(cancel_tx),
            created_at: Instant::now(),
            failed_attempts: 0,
        };
        let info = pending.to_info();
        self.pending_pairing = Some(pending);
        (info, cancel_rx)
    }

    /// Handles an incoming PIN-less `ControlMessage::PairRequest`.
    /// Returns the immediate TCP response plus an optional oneshot receiver carrying
    /// the local user's Accept/Reject decision back to the initiator.
    pub fn handle_incoming_pair_request(
        &mut self,
        peer_ip: String,
        session_id: String,
        sender_name: String,
        input_port: u16,
        static_pub_hex: String,
        ephemeral_share_hex: String,
    ) -> (ControlMessage, Option<tokio::sync::oneshot::Receiver<bool>>) {
        let reject = |reason: &str| {
            warn!(peer = %sender_name, ip = %peer_ip, reason, "rejected incoming PairRequest");
            (
                ControlMessage::PairReject {
                    session_id: session_id.clone(),
                    reason: reason.to_owned(),
                },
                None,
            )
        };
        if !self.accepting_connections && !self.mdns.is_active() {
            return reject("host has 'Accept Incoming Connections' turned off");
        }
        // Expire stale pending pairing sessions (90 s), rate-limit incoming requests,
        // and refuse to overwrite an already-active pairing prompt.
        if self
            .pending_pairing
            .as_ref()
            .is_some_and(|p| p.created_at.elapsed() >= Duration::from_secs(90))
        {
            self.pending_pairing = None;
        }
        if self.pending_pairing.is_some() {
            return reject("another pairing request is already pending");
        }
        if self
            .last_pair_request_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
        {
            return reject("too many pairing requests; wait a few seconds");
        }
        if session_id.len() < 16
            || session_id.len() > 32
            || !session_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return reject("invalid pairing session ID");
        }
        self.last_pair_request_at = Some(Instant::now());
        let Ok(initiator_pub) = from_hex_fixed::<X25519_KEY_LEN>(&static_pub_hex) else {
            return reject("invalid static public key");
        };
        let Ok(initiator_share) = from_hex_fixed::<CPACE_SHARE_LEN>(&ephemeral_share_hex) else {
            return reject("invalid ephemeral share");
        };

        let mut rng = UnwrapErr(getrandom::SysRng);
        let Ok((yb, secrets)) = respond_direct_pairing(
            &initiator_share,
            &initiator_pub,
            self.identity.public_key,
            session_id.as_bytes(),
            &mut rng,
        ) else {
            return reject("key agreement failed");
        };

        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        let safe_name = sanitize_peer_name(&sender_name);
        let sas_preview = std::str::from_utf8(&secrets.sas_code).unwrap_or("??????").to_owned();
        info!(peer = %safe_name, ip = %peer_ip, sas = %sas_preview, "incoming connection request awaiting user Accept/Reject");

        self.pending_pairing = Some(PendingPairing {
            session_id: session_id.clone(),
            pin: None,
            peer_name: safe_name,
            peer_address: peer_ip,
            peer_input_port: input_port,
            peer_control_port: DEFAULT_CONTROL_TCP_PORT,
            peer_static_pub: Some(initiator_pub),
            secrets: Some(secrets),
            direct_accept: true,
            is_incoming: true,
            awaiting_sas_approval: true,
            decision_tx: Some(decision_tx),
            created_at: Instant::now(),
            failed_attempts: 0,
        });

        let resp = ControlMessage::PairResp {
            session_id,
            responder_name: self.local_name.clone(),
            input_port: self.local_input_port,
            static_pub_hex: self.identity.public_key_hex(),
            cpace_share_hex: to_hex(&yb),
        };
        (resp, Some(decision_rx))
    }

    /// Initiates a CPace pairing exchange over the low-priority TCP control channel.
    pub async fn pair_with_host(
        &mut self,
        address: String,
        control_port: u16,
        pin_str: String,
    ) -> Result<PairingSessionInfo, String> {
        let pin = validate_pin(pin_str.trim().as_bytes())
            .map_err(|_| "PIN must be exactly 6 digits".to_owned())?;
        let mut sid_bytes = [0u8; 8];
        getrandom::fill(&mut sid_bytes).map_err(|e| e.to_string())?;
        let session_id = to_hex(&sid_bytes);

        let mut rng = UnwrapErr(getrandom::SysRng);
        let (share, initiator) = PairingInitiator::start(
            &pin,
            session_id.as_bytes(),
            self.identity.public_key,
            &mut rng,
        )
        .map_err(|e| e.to_string())?;

        let target = format!("{address}:{control_port}");
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(&target),
        )
        .await
        .map_err(|_| format!("connection to {target} timed out (check IP and firewall TCP {control_port})"))?
        .map_err(|e| format!("failed to connect to {target}: {e}"))?;
        kvm_net::qos::configure_tcp_low_latency(&stream);
        tokio::io::AsyncWriteExt::write_all(&mut stream, &[kvm_net::secure_tcp::TAG_PAIRING])
            .await
            .map_err(|e| e.to_string())?;

        let init_msg = ControlMessage::PairInit {
            session_id: session_id.clone(),
            sender_name: self.local_name.clone(),
            input_port: self.local_input_port,
            static_pub_hex: self.identity.public_key_hex(),
            cpace_share_hex: to_hex(&share),
        };
        write_control_message(&mut stream, &init_msg)
            .await
            .map_err(|e| e.to_string())?;

        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            read_pairing_message(&mut stream),
        )
        .await
        .map_err(|_| format!("timed out waiting for pairing response from {target}"))?
        .map_err(|e| e.to_string())?;
        match resp {
            ControlMessage::PairResp {
                session_id: resp_sid,
                responder_name,
                input_port,
                static_pub_hex,
                cpace_share_hex,
            } if resp_sid == session_id => {
                let remote_pub: [u8; X25519_KEY_LEN] =
                    from_hex_fixed(&static_pub_hex).map_err(|e| e.to_string())?;
                let remote_share: [u8; CPACE_SHARE_LEN] =
                    from_hex_fixed(&cpace_share_hex).map_err(|e| e.to_string())?;
                let secrets = initiator
                    .finish(&remote_share, remote_pub)
                    .map_err(|e| e.to_string())?;

                let pending = PendingPairing {
                    session_id,
                    pin: Some(pin),
                    peer_name: responder_name,
                    peer_address: address,
                    peer_input_port: input_port,
                    peer_control_port: control_port,
                    peer_static_pub: Some(remote_pub),
                    secrets: Some(secrets),
                    direct_accept: false,
                    is_incoming: false,
                    awaiting_sas_approval: true,
                    decision_tx: None,
                    created_at: Instant::now(),
                    failed_attempts: 0,
                };
                let info = pending.to_info();
                self.pending_pairing = Some(pending);
                Ok(info)
            }
            ControlMessage::PairReject { reason, .. } => Err(format!("pairing rejected: {reason}")),
            _ => Err("unexpected response during pairing handshake".to_owned()),
        }
    }

    /// Handles an incoming `ControlMessage::PairInit` on the responder side.
    pub fn handle_incoming_pair_init(
        &mut self,
        peer_ip: String,
        session_id: String,
        sender_name: String,
        input_port: u16,
        static_pub_hex: String,
        cpace_share_hex: String,
    ) -> ControlMessage {
        if session_id.len() < 16
            || session_id.len() > 32
            || !session_id.bytes().all(|b| b.is_ascii_hexdigit())
            || input_port == 0
        {
            return ControlMessage::PairReject {
                session_id,
                reason: "invalid pairing request".to_owned(),
            };
        }
        // Expire stale PIN sessions after 90 s and rate-limit incoming attempts.
        if self
            .pending_pairing
            .as_ref()
            .is_some_and(|p| p.created_at.elapsed() >= Duration::from_secs(90))
        {
            self.pending_pairing = None;
        }
        if self
            .last_pair_request_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return ControlMessage::PairReject {
                session_id,
                reason: "too many pairing attempts; wait a moment".to_owned(),
            };
        }
        self.last_pair_request_at = Some(Instant::now());

        let Some(pending) = self.pending_pairing.as_mut() else {
            return ControlMessage::PairReject {
                session_id,
                reason: "host is not currently in pairing mode".to_owned(),
            };
        };
        if pending.awaiting_sas_approval {
            return ControlMessage::PairReject {
                session_id,
                reason: "another pairing attempt is already awaiting confirmation".to_owned(),
            };
        }
        let Ok(initiator_pub) = from_hex_fixed::<X25519_KEY_LEN>(&static_pub_hex) else {
            pending.failed_attempts = pending.failed_attempts.saturating_add(1);
            if pending.failed_attempts >= 5 {
                self.pending_pairing = None;
            }
            return ControlMessage::PairReject {
                session_id,
                reason: "invalid static public key".to_owned(),
            };
        };
        let Ok(initiator_share) = from_hex_fixed::<CPACE_SHARE_LEN>(&cpace_share_hex) else {
            pending.failed_attempts = pending.failed_attempts.saturating_add(1);
            if pending.failed_attempts >= 5 {
                self.pending_pairing = None;
            }
            return ControlMessage::PairReject {
                session_id,
                reason: "invalid CPace share".to_owned(),
            };
        };

        let Some(pin) = pending.pin else {
            return ControlMessage::PairReject {
                session_id,
                reason: "host is using Accept-mode pairing (no PIN session active)".to_owned(),
            };
        };

        let mut rng = UnwrapErr(getrandom::SysRng);
        let Ok((yb, secrets)) = respond_pairing(
            &initiator_share,
            &initiator_pub,
            self.identity.public_key,
            &pin,
            session_id.as_bytes(),
            &mut rng,
        ) else {
            pending.failed_attempts = pending.failed_attempts.saturating_add(1);
            if pending.failed_attempts >= 5 {
                self.pending_pairing = None;
            }
            return ControlMessage::PairReject {
                session_id,
                reason: "CPace pairing computation failed".to_owned(),
            };
        };

        pending.session_id = session_id.clone();
        pending.peer_name = sanitize_peer_name(&sender_name);
        pending.peer_address = peer_ip;
        pending.peer_input_port = input_port;
        pending.peer_static_pub = Some(initiator_pub);
        pending.secrets = Some(secrets);
        pending.awaiting_sas_approval = true;

        ControlMessage::PairResp {
            session_id,
            responder_name: self.local_name.clone(),
            input_port: self.local_input_port,
            static_pub_hex: self.identity.public_key_hex(),
            cpace_share_hex: to_hex(&yb),
        }
    }

    /// Commits or aborts a pending pairing session after the user verifies the 6-digit SAS code.
    pub async fn approve_sas(&mut self, session_id: &str, approved: bool) -> Result<(), String> {
        let Some(mut pending) = self.pending_pairing.take() else {
            return Err("no active pairing session".to_owned());
        };
        if pending.session_id != session_id {
            self.pending_pairing = Some(pending);
            return Err("pairing session ID mismatch".to_owned());
        }
        if let Some(tx) = pending.decision_tx.take() {
            let _ = tx.send(approved);
        }
        if !approved {
            info!("pairing rejected by user");
            let _ = self.set_pairing_mode(false);
            return Ok(());
        }

        let (Some(remote_pub), Some(secrets)) = (pending.peer_static_pub, pending.secrets) else {
            return Err("pairing session incomplete".to_owned());
        };

        let peer_id = to_hex(&remote_pub[..8]);
        let my_id = to_hex(&self.identity.public_key[..8]);
        // Pick an open grid cell for each new PC so any number of PCs fit cleanly
        // without overlapping on the expandable layout canvas.
        let (init_x, init_y) = {
            let candidates: &[(f32, f32)] = if my_id >= peer_id {
                &[(1.0, 0.0), (-1.0, 0.0), (0.0, -1.0), (0.0, 1.0)]
            } else {
                &[(-1.0, 0.0), (1.0, 0.0), (0.0, -1.0), (0.0, 1.0)]
            };
            let is_taken = |cx: f32, cy: f32| {
                self.peers.iter().any(|p| {
                    p.peer_id != peer_id
                        && p.layout_x.round() as i32 == cx as i32
                        && p.layout_y.round() as i32 == cy as i32
                })
            };
            candidates
                .iter()
                .copied()
                .find(|&(cx, cy)| !is_taken(cx, cy))
                .unwrap_or_else(|| {
                    let mut col = 2i32;
                    loop {
                        if !is_taken(col as f32, 0.0) {
                            break (col as f32, 0.0);
                        }
                        if !is_taken(-(col as f32), 0.0) {
                            break (-(col as f32), 0.0);
                        }
                        col += 1;
                    }
                })
        };
        let make_default = self.peers.is_empty();
        let record = PinnedPeerRecord {
            peer_id: peer_id.clone(),
            display_name: pending.peer_name,
            last_address: pending.peer_address,
            input_port: pending.peer_input_port,
            control_port: pending.peer_control_port,
            public_key_hex: to_hex(&remote_pub),
            psk_hex: to_hex(&secrets.noise_psk),
            layout_x: init_x,
            layout_y: init_y,
            permissions: PeerPermissions::default(),
            autoconnect: true,
            is_default: make_default,
        };

        let last_ip = record.last_address.parse::<std::net::IpAddr>().ok();
        let input_port = record.input_port;
        self.peers.retain(|p| p.peer_id != peer_id);
        self.peers.push(record);
        if make_default {
            self.config.default_peer_id = Some(peer_id.clone());
            let _ = crate::config::save_config(&self.config);
        }
        self.save_peers()?;
        self.disconnected_peers.remove(&peer_id);
        self.sync_beacon_peers().await;
        let _ = self.set_pairing_mode(false);
        if let Some(ip) = last_ip {
            let addr = SocketAddr::new(ip, input_port);
            self.peer_last_seen
                .insert(peer_id.clone(), (Instant::now(), addr));
            self.try_initiate_noise(&peer_id, addr);
        }
        // Only advertise via mDNS/SIPD scan on demand; keep `accepting_connections` intact.
        self.scanning_flag.store(false, Ordering::Release);
        self.mdns.stop();
        self.discovered_hosts.clear();
        info!(%peer_id, "peer pinned and pairing mode disabled");
        Ok(())
    }

    pub fn update_peer_permissions(
        &mut self,
        peer_id: &str,
        permissions: PeerPermissions,
    ) -> Result<(), String> {
        let allow_input = permissions.allow_input;
        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.peer_id == peer_id)
            .ok_or_else(|| "peer not found".to_owned())?;
        peer.permissions = permissions;
        if !allow_input
            && self.state == ConnectionState::Controlled
            && self.controlled_by_peer_id.as_deref() == Some(peer_id)
        {
            self.controlled_by_peer_id = None;
            self.set_state(ConnectionState::Local);
            self.last_foreign_input_rx = None;
            self.last_controlled_exit_at = Some(Instant::now());
            self.pending_release_all_inject = true;
            self.bump_epoch();
            self.send_immediate_hb = true;
            if let Some(conn) = self.connected_peers.get(peer_id) {
                let hb = self.make_heartbeat_for_state(STATE_LOCAL, 0, conn.last_peer_ts_us);
                self.pending_targeted_frames.push((conn.peer_addr, hb));
            }
            info!(%peer_id, epoch = self.local_epoch, "allow_input disabled while CONTROLLED → LOCAL");
        }
        self.save_peers()
    }

    pub fn update_peer_layout(
        &mut self,
        peer_id: &str,
        layout_x: f32,
        layout_y: f32,
    ) -> Result<(), String> {
        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.peer_id == peer_id)
            .ok_or_else(|| "peer not found".to_owned())?;
        // Preserve full expandable integer grid coordinates (unlimited PCs) bounded to
        // [-16, 16] (up to 33x33 = 1,089 PCs) and rejecting NaN/Inf.
        if !layout_x.is_finite() || !layout_y.is_finite() {
            return Err("invalid layout coordinate".to_owned());
        }
        let mut gx = layout_x.round().clamp(-16.0, 16.0);
        let gy = layout_y.round().clamp(-16.0, 16.0);
        if gx == 0.0 && gy == 0.0 {
            gx = 1.0;
        }
        peer.layout_x = gx;
        peer.layout_y = gy;
        let now_rev = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1);
        let prev = self.layout_revs.get(peer_id).copied().unwrap_or(0);
        self.layout_revs
            .insert(peer_id.to_owned(), now_rev.max(prev.saturating_add(1)));
        self.pending_layout_sync = Some(peer_id.to_owned());
        self.save_peers()
    }

    /// Applies an incoming `LayoutSync` from a peer, automatically mirroring their edge
    /// placement (Right on peer -> Left here, Top on peer -> Bottom here) and storing screen size.
    /// Uses `(revision, peer_id)` tie-breaking so simultaneous reconnect syncs never flip-flop.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_remote_layout_sync(
        &mut self,
        peer_id: &str,
        peer_ip: &str,
        remote_layout_x: f32,
        remote_layout_y: f32,
        screen_width: u32,
        screen_height: u32,
        remote_rev: u64,
    ) -> bool {
        let my_id = to_hex(&self.identity.public_key[..8]);
        let Some(idx) = self
            .peers
            .iter()
            .position(|p| p.peer_id == peer_id || p.last_address == peer_ip)
        else {
            return false;
        };
        let pid = self.peers[idx].peer_id.clone();

        // Always update known peer monitor resolution even if layout rev ties/loses.
        if screen_width >= 320 && screen_height >= 240 {
            self.peer_screen_sizes
                .insert(pid.clone(), (screen_width, screen_height));
        }

        let local_rev = self.layout_revs.get(&pid).copied().unwrap_or(0);
        let accept = remote_rev > local_rev || (remote_rev == local_rev && peer_id > my_id.as_str());
        if !accept {
            debug!(%pid, local_rev, remote_rev, "ignored older/lower-priority LayoutSync");
            return false;
        }

        // Reject NaN/Inf and clamp to [-16, 16] so malformed LayoutSync frames cannot DoS UI grid.
        if !remote_layout_x.is_finite() || !remote_layout_y.is_finite() {
            return false;
        }
        // Mirror full expandable grid coordinates (not clamped to [-1, 1]) so unlimited PCs
        // keep exact relative positions across layouts.
        let (mirrored_x, mirrored_y) = {
            let rx = remote_layout_x.round().clamp(-16.0, 16.0);
            let ry = remote_layout_y.round().clamp(-16.0, 16.0);
            if rx == 0.0 && ry == 0.0 {
                ScreenEdge::from_layout(remote_layout_x, remote_layout_y)
                    .opposite()
                    .to_unit_layout()
            } else {
                (-rx, -ry)
            }
        };
        self.peers[idx].layout_x = mirrored_x;
        self.peers[idx].layout_y = mirrored_y;
        self.layout_revs.insert(pid.clone(), remote_rev);
        let _ = self.save_peers();
        info!(%pid, mirrored_x, mirrored_y, remote_rev, screen_width, screen_height, "synced mirrored grid layout from peer");
        true
    }

    /// Returns the primary local monitor dimensions (defaults to 1920x1080).
    pub fn primary_monitor_size(&self) -> (u32, u32) {
        self.local_monitors
            .iter()
            .find(|m| m.is_primary)
            .or_else(|| self.local_monitors.first())
            .map(|m| (m.width.max(320), m.height.max(240)))
            .unwrap_or((1920, 1080))
    }

    /// Returns the active peer's screen dimensions (defaults to 1920x1080).
    pub fn active_peer_screen_size(&self) -> (u32, u32) {
        self.active_peer_id
            .as_deref()
            .and_then(|id| self.peer_screen_sizes.get(id).copied())
            .unwrap_or((1920, 1080))
    }

    /// Builds a `LayoutSync` TCP target and payload for `peer_id`.
    pub fn build_layout_sync_for(&self, peer_id: &str) -> Option<(String, ControlMessage)> {
        let peer = self.peers.iter().find(|p| p.peer_id == peer_id)?;
        let (screen_width, screen_height) = self.primary_monitor_size();
        let my_id = to_hex(&self.identity.public_key[..8]);
        let revision = self.layout_revs.get(peer_id).copied().unwrap_or(0);
        let msg = ControlMessage::LayoutSync {
            peer_id: my_id,
            layout_x: peer.layout_x,
            layout_y: peer.layout_y,
            screen_width,
            screen_height,
            revision,
        };
        Some((format!("{}:{}", peer.last_address, peer.control_port), msg))
    }

    /// Builds an initial absolute pointer frame placing the peer's cursor right at the
    /// perpendicular `seam_ratio` (`0.001..=0.999`) along the entry edge with no artificial gap.
    pub fn initial_remote_entry_frame(&self, edge: ScreenEdge, seam_ratio: f32) -> InnerFrame {
        let r = seam_ratio.clamp(0.002, 0.998) as f64;
        let max = u32::MAX as f64;
        let (pw, ph) = self.active_peer_screen_size();
        // Enter ~10 px inside the peer's screen edge (matching `RemoteCursor::ENTRY_INSET_PX`)
        // so the remote cursor never immediately triggers the peer's own return barrier.
        let inset_x = (kvm_os::edge::RemoteCursor::ENTRY_INSET_PX / pw.max(320) as f64)
            .clamp(0.002, 0.02);
        let inset_y = (kvm_os::edge::RemoteCursor::ENTRY_INSET_PX / ph.max(240) as f64)
            .clamp(0.002, 0.02);
        let (x_norm, y_norm) = match edge {
            ScreenEdge::Right => ((max * inset_x) as u32, (max * r) as u32),
            ScreenEdge::Left => ((max * (1.0 - inset_x)) as u32, (max * r) as u32),
            ScreenEdge::Bottom => ((max * r) as u32, (max * inset_y) as u32),
            ScreenEdge::Top => ((max * r) as u32, (max * (1.0 - inset_y)) as u32),
        };
        InnerFrame::mouse_abs(
            0,
            self.timestamp_us(),
            kvm_proto::wire::FLAG_ORIGIN_FOREIGN,
            MouseAbsPayload {
                x_norm: x_norm.into(),
                y_norm: y_norm.into(),
                monitor_idx: 0.into(),
                _pad: [0; 6],
            },
        )
    }

    pub async fn remove_peer(&mut self, peer_id: &str) -> Result<(), String> {
        let before = self.peers.len();
        self.peers.retain(|p| p.peer_id != peer_id);
        if self.peers.len() == before {
            return Err("peer not found".to_owned());
        }
        self.peer_last_seen.remove(peer_id);
        self.peer_last_freshness.remove(peer_id);
        self.disconnected_peers.remove(peer_id);
        self.pending_noise_inits.remove(peer_id);
        self.pending_clipboard_pulls.retain(|id| id != peer_id);
        if let Some(conn) = self.connected_peers.remove(peer_id) {
            if self.controlling_peer_id.as_deref() == Some(peer_id) {
                let rel = InnerFrame::release_all(self.timestamp_us(), RELEASE_REASON_LEAVE);
                let _ = self.hot_cmd_tx.send(HotPathCommand::SendTargetedFrame {
                    peer_addr: conn.peer_addr,
                    frame: rel,
                });
            }
            let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSession {
                peer_addr: conn.peer_addr,
            });
            let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSessionByIdx {
                local_idx: conn.local_idx,
            });
        }
        if self.config.default_peer_id.as_deref() == Some(peer_id) {
            self.config.default_peer_id = None;
            let _ = crate::config::save_config(&self.config);
        }
        if self.controlling_peer_id.as_deref() == Some(peer_id) {
            self.controlling_peer_id = None;
            self.pending_release_capture = true;
            self.bump_epoch();
            self.set_state(ConnectionState::Local);
            self.screen_locked = false;
            self.send_immediate_hb = true;
        } else if self.controlled_by_peer_id.as_deref() == Some(peer_id) {
            self.controlled_by_peer_id = None;
            self.last_foreign_input_rx = None;
            self.last_controlled_exit_at = Some(Instant::now());
            self.pending_release_all_inject = true;
            self.bump_epoch();
            self.set_state(ConnectionState::Local);
            self.screen_locked = false;
            self.send_immediate_hb = true;
        }
        if self.active_peer_id.as_deref() == Some(peer_id) {
            self.active_peer_id = self.connected_peers.keys().next().cloned();
        }
        self.save_peers()?;
        self.sync_beacon_peers().await;
        Ok(())
    }

    /// Updates online peer presence when an authenticated HMAC beacon arrives.
    pub fn on_beacon_seen(&mut self, event: BeaconSeenEvent) {
        let addr = SocketAddr::new(event.address, event.input_port);
        self.peer_last_seen
            .insert(event.peer_id.clone(), (Instant::now(), addr));

        let mut peer_allows_autoconnect = false;
        let mut addr_changed = false;
        if let Some(peer) = self.peers.iter_mut().find(|p| p.peer_id == event.peer_id) {
            let new_ip = event.address.to_string();
            if peer.last_address != new_ip || peer.input_port != event.input_port {
                peer.last_address = new_ip;
                peer.input_port = event.input_port;
                addr_changed = true;
            }
            peer_allows_autoconnect = peer.autoconnect;
        }
        if addr_changed {
            let _ = self.save_peers();
        }

        // Respect autoconnect setting, per-peer flag, and manual disconnect state.
        if !self.config.autoconnect_enabled
            || !peer_allows_autoconnect
            || self.disconnected_peers.contains(&event.peer_id)
        {
            return;
        }

        // Connect simultaneously to ANY number of paired PCs!
        let already_connected = self.connected_peers.contains_key(&event.peer_id);
        let pending_stale = self
            .pending_noise_inits
            .get(&event.peer_id)
            .is_none_or(|p| p.sent_at.elapsed() >= Duration::from_secs(2));
        if !self.paused && !already_connected && pending_stale {
            let should_init = self
                .peers
                .iter()
                .find(|p| p.peer_id == event.peer_id)
                .and_then(|p| p.public_key().ok())
                .is_none_or(|remote_pub| self.identity.public_key >= remote_pub);
            if should_init {
                self.try_initiate_noise(&event.peer_id, addr);
            }
        }
    }

    pub fn try_initiate_noise(&mut self, peer_id: &str, peer_addr: SocketAddr) {
        let Some(peer) = self.peers.iter().find(|p| p.peer_id == peer_id) else {
            return;
        };
        let (Ok(remote_pub), Ok(psk)) = (peer.public_key(), peer.psk()) else {
            return;
        };
        let Ok(mut hs) = build_initiator(&self.identity.private_key, &remote_pub, &psk) else {
            return;
        };
        let local_idx = self.alloc_idx();
        let Ok(init_pkt) = write_handshake_init(
            &mut hs,
            local_idx,
            &remote_pub,
            HandshakeFreshness::new(self.boot_id, u64::from(local_idx)),
            None,
        ) else {
            return;
        };

        let _ = self.hot_cmd_tx.send(HotPathCommand::SendRawHandshake {
            to: peer_addr,
            bytes: init_pkt.as_bytes().to_vec(),
        });
        self.pending_noise_inits.insert(
            peer_id.to_owned(),
            PendingNoiseInit {
                local_idx,
                peer_addr,
                peer_id: peer_id.to_owned(),
                handshake: hs,
                sent_at: Instant::now(),
            },
        );
        debug!(%peer_id, %peer_addr, "sent Noise_IKpsk2 HandshakeInit");
    }

    /// Pure helper mapping relative `(layout_x, layout_y)` coordinates to a screen edge.
    #[inline]
    pub fn edge_from_layout(layout_x: f32, layout_y: f32) -> ScreenEdge {
        ScreenEdge::from_layout(layout_x, layout_y)
    }

    /// Computes the active screen edge for each paired peer from its expandable layout coords.
    pub fn peer_edges(&self) -> Vec<(String, ScreenEdge)> {
        self.peers
            .iter()
            .map(|p| (p.peer_id.clone(), Self::edge_from_layout(p.layout_x, p.layout_y)))
            .collect()
    }

    /// Returns all unique screen edges that have at least one connected peer in that direction.
    pub fn active_peer_edges(&self) -> Vec<ScreenEdge> {
        if self.screen_locked && self.state == ConnectionState::Local {
            return Vec::new();
        }
        let mut edges = Vec::with_capacity(4);
        for edge in [
            ScreenEdge::Left,
            ScreenEdge::Right,
            ScreenEdge::Top,
            ScreenEdge::Bottom,
        ] {
            if self.peer_for_edge(edge).is_some() {
                edges.push(edge);
            }
        }
        edges
    }

    /// Finds the CLOSEST connected peer along cardinal direction `edge`
    /// (supports arbitrary expandable grid coordinates with unlimited PCs).
    /// Unrestricted bidirectional mode: allows edge control even while receiving foreign input!
    pub fn peer_for_edge(&self, edge: ScreenEdge) -> Option<String> {
        if self.screen_locked {
            return None;
        }
        self.peers
            .iter()
            .filter(|p| {
                self.connected_peers.contains_key(&p.peer_id)
                    && Self::edge_from_layout(p.layout_x, p.layout_y) == edge
            })
            .min_by(|a, b| {
                let da = a.layout_x * a.layout_x + a.layout_y * a.layout_y;
                let db = b.layout_x * b.layout_x + b.layout_y * b.layout_y;
                da.total_cmp(&db)
            })
            .map(|p| p.peer_id.clone())
    }

    /// Enters `Remote` mode for ANY simultaneously connected peer in `connected_peers`.
    /// Unrestricted bidirectional mode: never blocked by `Controlled` state!
    pub fn enter_remote(&mut self, peer_id: &str) -> Result<(), String> {
        if self.paused {
            return Err("daemon is paused".to_owned());
        }
        if self.disconnected_peers.contains(peer_id) {
            return Err("peer is manually disconnected".to_owned());
        }
        if !self.peers.iter().any(|p| p.peer_id == peer_id) {
            return Err("peer not found".to_owned());
        }
        let Some(peer_addr) = self.connected_peers.get(peer_id).map(|c| c.peer_addr) else {
            return Err("peer is not connected yet (waiting for Noise session — check firewall UDP 24810/24811)".to_owned());
        };
        let prev_state = self.state;
        // If switching directly from Peer A -> Peer B while REMOTE, cleanly release Peer A first
        // so Peer A never stays stuck in CONTROLLED with held keys.
        if let Some(old_id) = self.controlling_peer_id.clone()
            && old_id != peer_id
            && let Some(old_conn) = self.connected_peers.get(&old_id)
        {
            let old_addr = old_conn.peer_addr;
            let old_ts = old_conn.last_peer_ts_us;
            let rel = InnerFrame::release_all(self.timestamp_us(), RELEASE_REASON_LEAVE);
            let local_hb = self.make_heartbeat_for_state(STATE_LOCAL, 0, old_ts);
            self.pending_targeted_frames.push((old_addr, rel));
            self.pending_targeted_frames.push((old_addr, local_hb));
            info!(from = %old_id, to = %peer_id, "switching REMOTE target; queued release for previous peer");
        }
        let _ = self.hot_cmd_tx.send(HotPathCommand::SetActiveTarget { peer_addr });
        self.active_peer_id = Some(peer_id.to_owned());
        self.controlling_peer_id = Some(peer_id.to_owned());
        self.controlled_by_peer_id = None;
        self.set_state(ConnectionState::Remote);
        self.last_controlled_exit_at = None;
        self.bump_epoch();
        self.control_session_epoch = self.local_epoch;
        self.send_immediate_hb = true;
        info!(%peer_id, %peer_addr, prev = ?prev_state, epoch = self.local_epoch, "mode transition: → REMOTE (controlling peer)");
        Ok(())
    }

    /// Returns from `Remote` mode back to `Local` while keeping the Noise session alive.
    pub fn exit_remote(&mut self) -> Option<InnerFrame> {
        if self.state != ConnectionState::Remote {
            return None;
        }
        let prev_peer = self.controlling_peer_id.take();
        self.set_state(ConnectionState::Local);
        self.bump_epoch();
        self.control_session_epoch = 0;
        self.send_immediate_hb = true;
        info!(peer = ?prev_peer, epoch = self.local_epoch, "mode transition: REMOTE → LOCAL");
        Some(InnerFrame::release_all(
            self.timestamp_us(),
            RELEASE_REASON_PANIC_HOTKEY,
        ))
    }

    /// Periodically attempts Noise reconnect to ALL disconnected paired PCs (unlimited PCs),
    /// respecting `autoconnect_enabled`, `autoconnect_on_startup`, and per-peer `autoconnect`.
    pub fn maybe_retry_noise_handshake(&mut self) {
        if self.paused || !self.config.autoconnect_enabled || self.peers.is_empty() {
            return;
        }
        let peers_snapshot: Vec<(String, String, u16, bool, Option<[u8; X25519_KEY_LEN]>)> = self
            .peers
            .iter()
            .filter(|p| p.autoconnect && !self.disconnected_peers.contains(&p.peer_id))
            .map(|p| {
                (
                    p.peer_id.clone(),
                    p.last_address.clone(),
                    p.input_port,
                    p.is_default || self.config.default_peer_id.as_deref() == Some(p.peer_id.as_str()),
                    p.public_key().ok(),
                )
            })
            .collect();

        for (peer_id, last_addr, input_port, _is_def, remote_pub_opt) in peers_snapshot {
            if self.connected_peers.contains_key(&peer_id) {
                continue;
            }
            let pending_stale = self
                .pending_noise_inits
                .get(&peer_id)
                .is_none_or(|p| p.sent_at.elapsed() >= Duration::from_secs(3));
            if !pending_stale {
                continue;
            }
            let should_init = remote_pub_opt
                .is_none_or(|remote_pub| self.identity.public_key >= remote_pub);
            if !should_init {
                continue;
            }
            let online_addr = self
                .peer_last_seen
                .get(&peer_id)
                .filter(|(t, _)| t.elapsed() < Duration::from_secs(12))
                .map(|(_, a)| *a);
            if let Some(addr) = online_addr {
                self.try_initiate_noise(&peer_id, addr);
            } else if self.config.autoconnect_on_startup
                && let Ok(ip) = last_addr.parse::<std::net::IpAddr>()
            {
                let addr = SocketAddr::new(ip, input_port);
                self.try_initiate_noise(&peer_id, addr);
            }
        }
    }

    /// Drops stale Noise sessions for peers silent for 10 seconds without affecting others.
    pub fn check_session_timeout(&mut self, injector: &mut dyn InputInjector) {
        let stale: Vec<(String, SocketAddr, u32)> = self
            .connected_peers
            .iter()
            .filter(|(_, c)| c.last_heartbeat_rx.elapsed() >= Duration::from_secs(10))
            .map(|(id, c)| (id.clone(), c.peer_addr, c.local_idx))
            .collect();
        for (pid, addr, local_idx) in stale {
            warn!(peer_id = %pid, "peer session timed out (10 s silence); dropping session");
            self.connected_peers.remove(&pid);
            let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSession { peer_addr: addr });
            let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSessionByIdx { local_idx });
            if self.controlling_peer_id.as_deref() == Some(pid.as_str()) {
                self.controlling_peer_id = None;
                self.set_state(ConnectionState::Local);
                self.screen_locked = false;
                self.pending_release_capture = true;
                self.bump_epoch();
                self.send_immediate_hb = true;
                info!(peer_id = %pid, epoch = self.local_epoch, "mode transition: controlling peer session timeout → LOCAL");
            } else if self.controlled_by_peer_id.as_deref() == Some(pid.as_str()) {
                let _ = injector.release_all();
                self.controlled_by_peer_id = None;
                self.set_state(ConnectionState::Local);
                self.screen_locked = false;
                self.last_foreign_input_rx = None;
                self.last_controlled_exit_at = Some(Instant::now());
                self.bump_epoch();
                self.send_immediate_hb = true;
                info!(peer_id = %pid, epoch = self.local_epoch, "mode transition: controlled-by peer session timeout → LOCAL");
            }
            if self.active_peer_id.as_deref() == Some(pid.as_str()) {
                self.active_peer_id = self.connected_peers.keys().next().cloned();
            }
        }
        // Prevent unbounded buildup of stale handshake state or offline beacon entries.
        self.pending_noise_inits
            .retain(|_, p| p.sent_at.elapsed() < Duration::from_secs(30));
        self.peer_last_seen.retain(|id, (seen, _)| {
            self.peers.iter().any(|p| p.peer_id == *id)
                && seen.elapsed() < Duration::from_secs(120)
        });
    }

    /// Returns authenticated peer credentials for the encrypted Noise TCP control server.
    pub fn pinned_peer_auths(&self) -> Vec<kvm_net::secure_tcp::PinnedPeerAuth> {
        self.peers
            .iter()
            .filter_map(|p| {
                Some(kvm_net::secure_tcp::PinnedPeerAuth {
                    peer_id: p.peer_id.clone(),
                    public_key: p.public_key().ok()?,
                    psk: p.psk().ok()?,
                })
            })
            .collect()
    }

    /// Returns `(local_priv, remote_pub, psk, addr)` for outbound encrypted TCP to a paired peer.
    /// Prefers the live connected session IP so clipboard/layout sync never hits a stale IP.
    pub fn tcp_auth_for_peer(
        &self,
        peer_id: &str,
    ) -> Option<([u8; X25519_KEY_LEN], [u8; X25519_KEY_LEN], [u8; 32], String)> {
        let p = self.peers.iter().find(|p| p.peer_id == peer_id)?;
        let live_ip = self
            .connected_peers
            .get(peer_id)
            .map(|c| c.peer_addr.ip().to_string())
            .unwrap_or_else(|| p.last_address.clone());
        Some((
            self.identity.private_key,
            p.public_key().ok()?,
            p.psk().ok()?,
            format!("{live_ip}:{}", p.control_port),
        ))
    }

    /// Processes a raw `HandshakeInit` / `HandshakeResp` forwarded off the hot-path UDP thread.
    pub fn handle_raw_control_packet(&mut self, pkt: RawControlPacket) {
        let slice = &pkt.bytes[..pkt.len];
        match pkt.msg_type {
            MSG_HANDSHAKE_INIT => {
                // Attempt handshake against each pinned peer until one authenticates cleanly.
                let peers = self.peers.clone();
                for peer in peers {
                    let (Ok(remote_pub), Ok(psk)) = (peer.public_key(), peer.psk()) else {
                        continue;
                    };
                    let Ok(mut hs) = build_responder(&self.identity.private_key, &psk) else {
                        continue;
                    };
                    if let Ok((peer_idx, freshness, seen_pub)) =
                        read_handshake_init(&mut hs, &self.identity.public_key, slice)
                    {
                        if seen_pub != remote_pub {
                            continue;
                        }
                        // Reject replayed HandshakeInit packets for the same boot_id so an
                        // attacker cannot reset an active Noise session or replay old handshakes.
                        let (boot_id, init_ctr) = (freshness.boot_id.get(), freshness.init_counter.get());
                        if let Some(&(prev_boot, prev_ctr)) = self.peer_last_freshness.get(&peer.peer_id)
                            && boot_id == prev_boot
                            && init_ctr <= prev_ctr
                        {
                            warn!(peer_id = %peer.peer_id, boot_id, init_ctr, prev_ctr, "dropped replayed Noise HandshakeInit");
                            return;
                        }
                        self.peer_last_freshness
                            .insert(peer.peer_id.clone(), (boot_id, init_ctr));
                        if self.disconnected_peers.contains(&peer.peer_id) {
                            debug!(peer_id = %peer.peer_id, "ignored HandshakeInit from manually disconnected peer");
                            return;
                        }
                        let local_idx = self.alloc_idx();
                        let caps = SessionCaps::new(CAP_CLIPBOARD | CAP_RELATIVE_MOUSE, 1000);
                        if let Ok((resp_pkt, transport)) =
                            write_handshake_resp(hs, local_idx, peer_idx, &remote_pub, caps)
                        {
                            self.install_connected_peer(
                                peer.peer_id.clone(),
                                pkt.from,
                                local_idx,
                                peer_idx,
                                transport,
                            );
                            let _ = self.hot_cmd_tx.send(HotPathCommand::SendRawHandshake {
                                to: pkt.from,
                                bytes: resp_pkt.as_bytes().to_vec(),
                            });
                            let peer_ip_str = pkt.from.ip().to_string();
                            if let Some(rec) =
                                self.peers.iter_mut().find(|p| p.peer_id == peer.peer_id)
                                && rec.last_address != peer_ip_str
                            {
                                rec.last_address = peer_ip_str;
                                let _ = self.save_peers();
                            }
                            self.peer_last_seen
                                .insert(peer.peer_id.clone(), (Instant::now(), pkt.from));
                            self.pending_layout_sync = Some(peer.peer_id);
                            self.last_heartbeat_rx = Some(Instant::now());
                            if self.config.stop_scan_when_connected
                                && self.connected_peers.len() >= self.peers.len()
                            {
                                self.scanning_flag.store(false, Ordering::Release);
                                self.mdns.stop();
                                self.discovered_hosts.clear();
                                info!("stopped LAN/mDNS scanning after paired peers connected (saves CPU/network cycles)");
                            }
                            info!(peer = %pkt.from, local_idx, total_connected = self.connected_peers.len(), "established Noise_IKpsk2 session as responder");
                        }
                        return;
                    }
                }
            }
            MSG_HANDSHAKE_RESP => {
                // Verify packet length, mac1 tag, and echoed_idx BEFORE removing the pending
                // handshake so spoofed packets cannot abort a legitimate in-flight handshake.
                if slice.len() != core::mem::size_of::<kvm_proto::wire::HandshakeResp>() {
                    return;
                }
                let expected_mac1 = kvm_proto::noise::compute_mac1(&self.identity.public_key, &slice[..64]);
                let mut pkt_mac1 = [0u8; 16];
                pkt_mac1.copy_from_slice(&slice[64..80]);
                if !kvm_proto::noise::verify_tag_ct(&expected_mac1, &pkt_mac1) {
                    debug!("dropped HandshakeResp with invalid mac1");
                    return;
                }
                let echoed_idx = u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
                let matched_id = self
                    .pending_noise_inits
                    .iter()
                    .find(|(_, p)| p.peer_addr == pkt.from && p.local_idx == echoed_idx)
                    .map(|(k, _)| k.clone());
                let Some(match_key) = matched_id else {
                    debug!(echoed_idx, "dropped HandshakeResp with no matching pending init");
                    return;
                };
                let Some(pending) = self.pending_noise_inits.remove(&match_key) else {
                    return;
                };
                match read_handshake_resp(pending.handshake, &self.identity.public_key, slice) {
                    Ok((remote_idx, echoed_idx, _caps, transport))
                        if echoed_idx == pending.local_idx =>
                    {
                        self.install_connected_peer(
                            pending.peer_id.clone(),
                            pending.peer_addr,
                            pending.local_idx,
                            remote_idx,
                            transport,
                        );
                        self.pending_layout_sync = Some(pending.peer_id);
                        self.last_heartbeat_rx = Some(Instant::now());
                        if self.config.stop_scan_when_connected
                            && self.connected_peers.len() >= self.peers.len()
                        {
                            self.scanning_flag.store(false, Ordering::Release);
                            self.mdns.stop();
                            self.discovered_hosts.clear();
                            info!("stopped LAN/mDNS scanning after paired peers connected (saves CPU/network cycles)");
                        }
                        info!(peer = %pending.peer_addr, local_idx = pending.local_idx, total_connected = self.connected_peers.len(), "established Noise_IKpsk2 session as initiator");
                    }
                    _ => {
                        debug!("dropped invalid HandshakeResp");
                    }
                }
            }
            _ => {}
        }
    }

    /// Filters an inbound frame against global "What to Share" flags.
    #[inline]
    pub fn allows_inbound_frame(&self, frame: &InnerFrame) -> bool {
        match frame.kind {
            kvm_proto::wire::KIND_MOUSE_ABS => self.config.share_mouse_move,
            kvm_proto::wire::KIND_MOUSE_REL => {
                if let Some(p) = frame.as_mouse_rel() {
                    let has_move = p.dx.get() != 0 || p.dy.get() != 0;
                    let has_scroll = p.wheel_x.get() != 0 || p.wheel_y.get() != 0;
                    (has_move && self.config.share_mouse_move)
                        || (has_scroll && self.config.share_mouse_scroll)
                } else {
                    false
                }
            }
            kvm_proto::wire::KIND_MOUSE_BUTTON => self.config.share_mouse_buttons,
            kvm_proto::wire::KIND_KEY_HID => self.config.share_keyboard,
            _ => true,
        }
    }

    /// Installs or cleanly replaces a peer's Noise session, purging stale `local_idx` /
    /// `peer_addr` slots, resetting per-peer epoch state (so restarted peers are never
    /// blackholed), and safely returning to `LOCAL` if the replaced session was active.
    fn install_connected_peer(
        &mut self,
        peer_id: String,
        peer_addr: SocketAddr,
        local_idx: u32,
        remote_idx: u32,
        transport: snow::StatelessTransportState,
    ) {
        if let Some(prev) = self.connected_peers.remove(&peer_id) {
            let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSessionByIdx {
                local_idx: prev.local_idx,
            });
            if prev.peer_addr != peer_addr {
                let _ = self.hot_cmd_tx.send(HotPathCommand::RemoveSession {
                    peer_addr: prev.peer_addr,
                });
            }
            // If this peer had an active control session on the OLD Noise tunnel, exit cleanly
            // to LOCAL so outbound frames never point at a dead `local_idx`.
            if self.controlling_peer_id.as_deref() == Some(peer_id.as_str()) {
                self.controlling_peer_id = None;
                self.set_state(ConnectionState::Local);
                self.screen_locked = false;
                self.pending_release_capture = true;
                self.bump_epoch();
                self.send_immediate_hb = true;
                warn!(%peer_id, prev_idx = prev.local_idx, new_idx = local_idx, "peer reconnected while REMOTE → reset to LOCAL");
            } else if self.controlled_by_peer_id.as_deref() == Some(peer_id.as_str()) {
                self.controlled_by_peer_id = None;
                self.set_state(ConnectionState::Local);
                self.screen_locked = false;
                self.last_foreign_input_rx = None;
                self.last_controlled_exit_at = Some(Instant::now());
                self.pending_release_all_inject = true;
                self.bump_epoch();
                self.send_immediate_hb = true;
                warn!(%peer_id, prev_idx = prev.local_idx, new_idx = local_idx, "peer reconnected while CONTROLLED → reset to LOCAL");
            }
        }
        let _ = self.hot_cmd_tx.send(HotPathCommand::InstallSession(
            ActiveHotSession {
                peer_addr,
                remote_idx,
                local_idx,
                transport,
            },
        ));
        self.connected_peers
            .insert(peer_id.clone(), ConnectedPeer::new(peer_addr, local_idx, remote_idx));
        if self.active_peer_id.is_none() {
            self.active_peer_id = Some(peer_id);
        }
        self.last_peer_epoch = 0;
    }

    /// Processes a decrypted inner frame tagged with the exact source session `from_local_idx`.
    pub fn handle_inbound_frame(
        &mut self,
        from_local_idx: u32,
        frame: &InnerFrame,
        injector: &mut dyn InputInjector,
    ) {
        let Some(sender_id) = self
            .connected_peers
            .iter()
            .find(|(_, c)| c.local_idx == from_local_idx)
            .map(|(id, _)| id.clone())
        else {
            debug!(from_local_idx, kind = frame.kind, "dropped inbound frame from unknown/stale session");
            return;
        };
        let now = Instant::now();
        let Some((sender_addr, prev_sender_epoch)) = self.connected_peers.get_mut(&sender_id).map(|c| {
            c.last_any_rx = now;
            (c.peer_addr, c.last_peer_epoch)
        }) else {
            return;
        };
        if self.paused {
            return;
        }
        match frame.kind {
            KIND_HEARTBEAT => {
                // Refresh liveness strictly for the SENDING peer (zero cross-peer bleed!).
                self.last_heartbeat_rx = Some(now);
                let mut sender_ts_us = 0u32;
                if let Some(conn) = self.connected_peers.get_mut(&sender_id) {
                    conn.last_heartbeat_rx = now;
                    conn.last_peer_ts_us = frame.timestamp_us.get();
                    sender_ts_us = conn.last_peer_ts_us;
                }
                if let Some(hb) = frame.as_heartbeat() {
                    self.last_peer_ts_us = sender_ts_us;
                    let echo = hb.echo_ts_us.get();
                    if echo != 0 {
                        let rtt = self.timestamp_us().wrapping_sub(echo);
                        if rtt < 500_000 {
                            self.stats.record_rtt(rtt);
                        }
                    }
                    let peer_epoch = hb.epoch.get();
                    // Snapshot our local epoch BEFORE advancing the Lamport clock so dual-REMOTE
                    // tie-breaking compares the real pre-merge epochs (not peer_epoch == peer_epoch!).
                    let prev_local_epoch = self.local_epoch;
                    if peer_epoch != 0 {
                        // Drop strictly stale out-of-order heartbeats from THIS peer.
                        if prev_sender_epoch != 0
                            && (peer_epoch.wrapping_sub(prev_sender_epoch) as i32) < 0
                        {
                            debug!(
                                peer_id = %sender_id,
                                peer_epoch,
                                prev_sender_epoch,
                                active_state = hb.active_state,
                                local_state = ?self.state,
                                "dropped stale out-of-order heartbeat"
                            );
                            return;
                        }
                        if let Some(conn) = self.connected_peers.get_mut(&sender_id) {
                            conn.last_peer_epoch = peer_epoch;
                        }
                        self.last_peer_epoch = peer_epoch;
                        if (peer_epoch.wrapping_sub(self.local_epoch) as i32) > 0 {
                            self.local_epoch = peer_epoch;
                        }
                    }
                    if let Some(conn) = self.connected_peers.get_mut(&sender_id) {
                        conn.last_reported_state = hb.active_state;
                    }
                    match hb.active_state {
                        STATE_REMOTE => {
                            match self.state {
                                ConnectionState::Local => {
                                    let allow_input = self
                                        .peers
                                        .iter()
                                        .find(|p| p.peer_id == sender_id)
                                        .is_some_and(|p| p.permissions.allow_input);
                                    if !allow_input {
                                        debug!(peer_id = %sender_id, "refused STATE_REMOTE (allow_input disabled); replying higher-epoch STATE_LOCAL");
                                        self.bump_epoch();
                                        let reply = self.make_heartbeat_for_state(STATE_LOCAL, 0, sender_ts_us);
                                        self.pending_targeted_frames.push((sender_addr, reply));
                                    } else {
                                        // Sync immediately: peer is actively controlling us.
                                        self.controlled_by_peer_id = Some(sender_id.clone());
                                        self.controlling_peer_id = None;
                                        self.active_peer_id = Some(sender_id.clone());
                                        self.screen_locked = false;
                                        self.set_state(ConnectionState::Controlled);
                                        self.last_controlled_exit_at = None;
                                        self.send_immediate_hb = true;
                                        info!(peer_id = %sender_id, peer_epoch, prev_local_epoch, epoch = self.local_epoch, "mode synced: peer is REMOTE → entering CONTROLLED");
                                    }
                                }
                                ConnectionState::Remote => {
                                    // Unrestricted bidirectional mode: NEVER kick ourselves out of
                                    // REMOTE or release local capture when a peer also controls us!
                                    self.controlled_by_peer_id = Some(sender_id.clone());
                                    tracing::trace!(
                                        peer_id = %sender_id,
                                        peer_epoch,
                                        prev_local_epoch,
                                        "mutual REMOTE active — keeping both local & foreign control unlocked"
                                    );
                                }
                                ConnectionState::Controlled => {
                                    // Unrestricted multi-PC mode: accept concurrent STATE_REMOTE
                                    // from any connected peer without rejecting or locking either one!
                                    self.controlled_by_peer_id = Some(sender_id.clone());
                                    self.active_peer_id = Some(sender_id.clone());
                                    tracing::trace!(
                                        peer_id = %sender_id,
                                        peer_epoch,
                                        "accepted concurrent STATE_REMOTE from peer (unrestricted mode)"
                                    );
                                }
                            }
                        }
                        STATE_CONTROLLED => {
                            match self.state {
                                ConnectionState::Local => {
                                    // Peer still thinks we are controlling it while we are LOCAL:
                                    // immediately reply with STATE_LOCAL so both sides snap back in sync.
                                    debug!(peer_id = %sender_id, peer_epoch, local_epoch = self.local_epoch, "mode drift: peer is CONTROLLED while we are LOCAL → replying STATE_LOCAL");
                                    let reply = self.make_heartbeat_for_state(STATE_LOCAL, 0, sender_ts_us);
                                    self.pending_targeted_frames.push((sender_addr, reply));
                                }
                                ConnectionState::Controlled => {
                                    // Unrestricted mode: never force-snap both PCs back to LOCAL on
                                    // concurrent control — keep both sides usable without blocking.
                                    debug!(peer_id = %sender_id, peer_epoch, "concurrent CONTROLLED state observed (keeping unrestricted)");
                                }
                                ConnectionState::Remote => {
                                    if self.controlling_peer_id.as_deref() != Some(sender_id.as_str()) {
                                        let reply = self.make_heartbeat_for_state(STATE_LOCAL, 0, sender_ts_us);
                                        self.pending_targeted_frames.push((sender_addr, reply));
                                    }
                                }
                            }
                        }
                        STATE_LOCAL => {
                            // Strictly ignore STATE_LOCAL from unrelated idle peers!
                            if self.state == ConnectionState::Controlled
                                && self.controlled_by_peer_id.as_deref() == Some(sender_id.as_str())
                            {
                                let _ = injector.release_all();
                                self.controlled_by_peer_id = None;
                                self.set_state(ConnectionState::Local);
                                self.last_foreign_input_rx = None;
                                self.last_controlled_exit_at = Some(Instant::now());
                                self.send_immediate_hb = true;
                                info!(peer_id = %sender_id, peer_epoch, epoch = self.local_epoch, "mode synced: controlling peer is LOCAL → exited CONTROLLED");
                            } else if self.state == ConnectionState::Remote
                                && self.controlling_peer_id.as_deref() == Some(sender_id.as_str())
                                && peer_epoch != 0
                                && (peer_epoch.wrapping_sub(self.control_session_epoch) as i32) > 0
                            {
                                // Controlled peer explicitly bumped its epoch and returned to LOCAL
                                // (e.g. user clicked Release/Pause on peer, revoked allow_input, or
                                // dead-man switch fired). Yield immediately so we never trap the peer
                                // in a REMOTE/CONTROLLED ping-pong loop!
                                let ctrl_ep = self.control_session_epoch;
                                self.controlling_peer_id = None;
                                self.control_session_epoch = 0;
                                self.set_state(ConnectionState::Local);
                                self.screen_locked = false;
                                self.last_controlled_exit_at = Some(Instant::now());
                                self.pending_release_capture = true;
                                self.send_immediate_hb = true;
                                info!(
                                    peer_id = %sender_id,
                                    peer_epoch,
                                    control_session_epoch = ctrl_ep,
                                    epoch = self.local_epoch,
                                    "mode synced: controlled peer forced LOCAL with higher epoch → exited REMOTE"
                                );
                            }
                        }
                        other => {
                            debug!(peer_id = %sender_id, active_state = other, peer_epoch, "ignored heartbeat with unknown active_state");
                        }
                    }
                }
            }
            KIND_RELEASE_ALL => {
                // Strictly ignore RELEASE_ALL from unrelated idle peers!
                if self.state == ConnectionState::Controlled
                    && self.controlled_by_peer_id.as_deref() == Some(sender_id.as_str())
                {
                    let _ = injector.release_all();
                    self.controlled_by_peer_id = None;
                    self.set_state(ConnectionState::Local);
                    self.last_foreign_input_rx = None;
                    self.last_controlled_exit_at = Some(Instant::now());
                    self.send_immediate_hb = true;
                    info!(peer_id = %sender_id, epoch = self.local_epoch, "received RELEASE_ALL from controller; exited CONTROLLED → LOCAL");
                } else {
                    debug!(peer_id = %sender_id, state = ?self.state, controller = ?self.controlled_by_peer_id, "ignored RELEASE_ALL from non-controlling peer");
                }
            }
            kvm_proto::wire::KIND_CLIPBOARD_NOTIFY => {
                let allowed = self.config.share_clipboard
                    && self
                        .peers
                        .iter()
                        .find(|p| p.peer_id == sender_id)
                        .is_some_and(|p| p.permissions.allow_clipboard);
                if allowed && let Some(n) = frame.as_clipboard_notify() {
                    debug!(
                        peer_id = %sender_id,
                        offer_id = n.offer_id.get(),
                        byte_len = n.byte_len.get(),
                        "received KIND_CLIPBOARD_NOTIFY over UDP; queuing reverse Noise TCP pull"
                    );
                    if !self.pending_clipboard_pulls.contains(&sender_id)
                        && self.pending_clipboard_pulls.len() < 32
                    {
                        self.pending_clipboard_pulls.push(sender_id);
                    }
                }
            }
            _ => {
                // Unrestricted low-latency mode: inject inbound foreign input from ANY connected
                // peer immediately — even while we are simultaneously controlling another PC
                // (never block, drop, or delay inputs during mode transitions or multi-PC control!).
                let input_allowed = self
                    .peers
                    .iter()
                    .find(|p| p.peer_id == sender_id)
                    .is_some_and(|p| p.permissions.allow_input);
                if !input_allowed {
                    warn!(peer_id = %sender_id, "dropped inbound input (allow_input disabled for peer)");
                    return;
                }
                if !self.allows_inbound_frame(frame) {
                    debug!(peer_id = %sender_id, kind = frame.kind, "dropped inbound input (disabled in What to Share)");
                    return;
                }
                // Route keyboards strictly according to the active controlling or local mode:
                // - REMOTE: local keyboard controls the remote PC; do NOT inject foreign keys locally
                //   or overwrite `controlled_by_peer_id`.
                // - CONTROLLED: accept foreign keyboard exclusively from `controlled_by_peer_id`
                //   so multiple PCs never interleave typing on the same screen.
                // Mouse sharing remains responsive without locking.
                let is_key_frame = frame.kind == kvm_proto::wire::KIND_KEY_HID;
                if is_key_frame && self.state == ConnectionState::Remote {
                    debug!(peer_id = %sender_id, "ignored foreign keyboard event while controlling another PC (REMOTE)");
                    return;
                }
                if is_key_frame
                    && self.state == ConnectionState::Controlled
                    && self
                        .controlled_by_peer_id
                        .as_deref()
                        .is_some_and(|ctrl_id| ctrl_id != sender_id.as_str())
                {
                    debug!(
                        peer_id = %sender_id,
                        controller = ?self.controlled_by_peer_id,
                        "ignored foreign keyboard event from non-controlling peer"
                    );
                    return;
                }
                self.last_foreign_input_rx = Some(now);
                if self.state != ConnectionState::Remote {
                    self.controlled_by_peer_id = Some(sender_id.clone());
                }
                if self.state == ConnectionState::Local {
                    self.active_peer_id = Some(sender_id.clone());
                    self.set_state(ConnectionState::Controlled);
                    self.send_immediate_hb = true;
                    info!(
                        foreign_flag = frame.is_foreign_origin(),
                        kind = frame.kind,
                        peer_id = %sender_id,
                        "mode synced: receiving foreign input → CONTROLLED (local input stays unlocked)"
                    );
                } else if frame.kind == kvm_proto::wire::KIND_MOUSE_REL {
                    tracing::trace!(
                        foreign_flag = frame.is_foreign_origin(),
                        kind = frame.kind,
                        state = ?self.state,
                        peer_id = %sender_id,
                        "injecting inbound foreign MouseRel frame"
                    );
                } else {
                    debug!(
                        foreign_flag = frame.is_foreign_origin(),
                        kind = frame.kind,
                        state = ?self.state,
                        peer_id = %sender_id,
                        "injecting inbound foreign input frame"
                    );
                }
                // Strip disabled sub-component (move vs scroll) on mixed MouseRel frames.
                let filtered_frame = if frame.kind == kvm_proto::wire::KIND_MOUSE_REL
                    && (!self.config.share_mouse_move || !self.config.share_mouse_scroll)
                    && let Some(p) = frame.as_mouse_rel()
                {
                    let (dx, dy) = if self.config.share_mouse_move {
                        (p.dx.get(), p.dy.get())
                    } else {
                        (0, 0)
                    };
                    let (wx, wy) = if self.config.share_mouse_scroll {
                        (p.wheel_x.get(), p.wheel_y.get())
                    } else {
                        (0, 0)
                    };
                    if dx == 0 && dy == 0 && wx == 0 && wy == 0 {
                        return;
                    }
                    InnerFrame::mouse_rel(
                        frame.screen_id,
                        frame.timestamp_us.get(),
                        frame.flags,
                        kvm_proto::wire::MouseRelPayload {
                            dx: dx.into(),
                            dy: dy.into(),
                            wheel_x: wx.into(),
                            wheel_y: wy.into(),
                            sample_count: p.sample_count,
                            _pad: [0; 2],
                        },
                    )
                } else {
                    *frame
                };
                if let Err(err) = injector.inject_frame(&filtered_frame) {
                    warn!(?err, kind = frame.kind, peer_id = %sender_id, "failed to inject remote input frame");
                }
            }
        }
    }

    /// Enforces the **200 ms dead-man's switch** for held remote keys/buttons when heartbeats stop.
    pub fn check_dead_man_switch(&mut self, injector: &mut dyn InputInjector) {
        match self.state {
            ConnectionState::Controlled => {
                let base_timeout_ms = (u64::from(self.config.heartbeat_interval_ms.clamp(50, 250)) * 3)
                    .saturating_add(50);
                // Allow a small extra cushion on wireless links to avoid jitter-induced flicker.
                let timeout_ms = if self.stats.wireless_link.load(Ordering::Relaxed) {
                    base_timeout_ms.saturating_add(150)
                } else {
                    base_timeout_ms
                };
                let last_hb = self
                    .controlled_by_peer_id
                    .as_deref()
                    .and_then(|id| self.connected_peers.get(id))
                    .map(|c| c.last_heartbeat_rx);
                let hb_timed_out = last_hb
                    .is_none_or(|t| t.elapsed() >= Duration::from_millis(timeout_ms));
                if hb_timed_out {
                    let prev_controller = self.controlled_by_peer_id.take();
                    if let Err(err) = injector.release_all() {
                        warn!(?err, "release_all failed during dead-man trigger");
                    }
                    self.dead_man_triggers = self.dead_man_triggers.saturating_add(1);
                    self.last_foreign_input_rx = None;
                    self.last_controlled_exit_at = Some(Instant::now());
                    self.set_state(ConnectionState::Local);
                    self.bump_epoch();
                    self.send_immediate_hb = true;
                    warn!(controller = ?prev_controller, timeout_ms, epoch = self.local_epoch, "dead-man's switch triggered while CONTROLLED → LOCAL");
                }
            }
            ConnectionState::Remote => {
                let target_last_hb = self
                    .controlling_peer_id
                    .as_deref()
                    .and_then(|id| self.connected_peers.get(id))
                    .map(|c| c.last_heartbeat_rx);
                let lost_peer = self.controlling_peer_id.is_none()
                    || target_last_hb
                        .is_none_or(|t| t.elapsed() >= Duration::from_millis(1500));
                if lost_peer {
                    let prev_target = self.controlling_peer_id.take();
                    warn!(target = ?prev_target, "peer heartbeat lost while in REMOTE mode; returning cursor to LOCAL");
                    self.set_state(ConnectionState::Local);
                    self.screen_locked = false;
                    self.bump_epoch();
                    self.pending_release_capture = true;
                    self.send_immediate_hb = true;
                }
            }
            ConnectionState::Local => {}
        }
    }

    #[inline]
    pub fn make_heartbeat_for_state(
        &self,
        active_state: u8,
        held_digest: u32,
        echo_ts_us: u32,
    ) -> InnerFrame {
        let ts = self.timestamp_us();
        InnerFrame::heartbeat(
            ts,
            HeartbeatPayload {
                echo_ts_us: echo_ts_us.into(),
                active_state,
                _pad: [0; 3],
                held_digest: held_digest.into(),
                epoch: self.local_epoch.into(),
            },
        )
    }

    /// Builds the next outbound heartbeat frame reflecting current state, held digest, and Lamport epoch.
    pub fn make_heartbeat(&self, held_digest: u32) -> InnerFrame {
        let active_state = match self.state {
            ConnectionState::Local => STATE_LOCAL,
            ConnectionState::Remote => STATE_REMOTE,
            ConnectionState::Controlled => STATE_CONTROLLED,
        };
        self.make_heartbeat_for_state(active_state, held_digest, self.last_peer_ts_us)
    }

    /// Builds strictly targeted per-peer heartbeats so ONLY the active controlling/controlled
    /// peer sees `STATE_REMOTE` / `STATE_CONTROLLED`, while every other idle peer always sees
    /// `STATE_LOCAL` (eliminates multi-PC cross-talk and phantom `CONTROLLED` states!).
    pub fn build_outgoing_heartbeats(&self, held_digest: u32) -> Vec<(SocketAddr, InnerFrame)> {
        let mut out = Vec::with_capacity(self.connected_peers.len());
        for (peer_id, conn) in &self.connected_peers {
            let st = match self.state {
                ConnectionState::Remote
                    if self.controlling_peer_id.as_deref() == Some(peer_id.as_str()) =>
                {
                    STATE_REMOTE
                }
                ConnectionState::Controlled
                    if self.controlled_by_peer_id.as_deref() == Some(peer_id.as_str()) =>
                {
                    STATE_CONTROLLED
                }
                _ => STATE_LOCAL,
            };
            out.push((
                conn.peer_addr,
                self.make_heartbeat_for_state(st, held_digest, conn.last_peer_ts_us),
            ));
        }
        out
    }

    #[inline]
    fn set_state(&mut self, next: ConnectionState) {
        self.state = next;
        kvm_os::set_receiving_foreign(next == ConnectionState::Controlled);
    }

    #[inline]
    fn bump_epoch(&mut self) {
        self.local_epoch = self.local_epoch.wrapping_add(1).max(1);
    }

    /// Returns cleanly to `LOCAL`, releasing capture & held keys and notifying peers
    /// with targeted `RELEASE_ALL` + `STATE_LOCAL` **while keeping Noise sessions connected**
    /// (used by UI "Return Local" and Pause so users can seamlessly re-enter later).
    pub fn force_local_keep_sessions(&mut self, reason: u8) {
        let prev_remote = self.controlling_peer_id.take();
        let prev_ctrl = self.controlled_by_peer_id.take();
        self.set_state(ConnectionState::Local);
        self.screen_locked = false;
        self.last_foreign_input_rx = None;
        self.last_controlled_exit_at = Some(Instant::now());
        self.bump_epoch();
        self.pending_release_capture = true;
        self.pending_release_all_inject = true;
        self.send_immediate_hb = true;
        if let Some(pid) = prev_remote
            && let Some(conn) = self.connected_peers.get(&pid)
        {
            let rel = InnerFrame::release_all(self.timestamp_us(), reason);
            let hb = self.make_heartbeat_for_state(STATE_LOCAL, 0, conn.last_peer_ts_us);
            self.pending_targeted_frames.push((conn.peer_addr, rel));
            self.pending_targeted_frames.push((conn.peer_addr, hb));
        }
        if let Some(pid) = prev_ctrl
            && let Some(conn) = self.connected_peers.get(&pid)
        {
            let hb = self.make_heartbeat_for_state(STATE_LOCAL, 0, conn.last_peer_ts_us);
            self.pending_targeted_frames.push((conn.peer_addr, hb));
        }
        info!(reason, epoch = self.local_epoch, "forced return to LOCAL (sessions kept alive)");
    }

    pub fn return_to_local(&mut self, reason: u8) {
        // Notify connected peer(s) cleanly before tearing down hot-path sessions.
        let prev_peers: Vec<(String, SocketAddr, u32)> = self
            .connected_peers
            .iter()
            .map(|(id, c)| (id.clone(), c.peer_addr, c.last_peer_ts_us))
            .collect();
        self.bump_epoch();
        for (pid, addr, ts) in prev_peers {
            if self.controlling_peer_id.as_deref() == Some(pid.as_str()) {
                let rel = InnerFrame::release_all(self.timestamp_us(), reason);
                let _ = self.hot_cmd_tx.send(HotPathCommand::SendTargetedFrame {
                    peer_addr: addr,
                    frame: rel,
                });
            }
            let hb = self.make_heartbeat_for_state(STATE_LOCAL, 0, ts);
            let _ = self.hot_cmd_tx.send(HotPathCommand::SendTargetedFrame {
                peer_addr: addr,
                frame: hb,
            });
        }
        self.set_state(ConnectionState::Local);
        self.screen_locked = false;
        self.active_peer_id = None;
        self.controlling_peer_id = None;
        self.controlled_by_peer_id = None;
        self.connected_peers.clear();
        self.pending_noise_inits.clear();
        self.pending_targeted_frames.clear();
        self.pending_clipboard_pulls.clear();
        self.last_heartbeat_rx = None;
        self.last_foreign_input_rx = None;
        self.last_controlled_exit_at = Some(Instant::now());
        self.last_peer_epoch = 0;
        self.send_immediate_hb = false;
        self.pending_release_capture = true;
        self.pending_release_all_inject = true;
        self.last_peer_ts_us = 0;
        let _ = self.hot_cmd_tx.send(HotPathCommand::ClearSession);
    }

    fn alloc_idx(&mut self) -> u32 {
        let id = self.next_idx;
        self.next_idx = self.next_idx.wrapping_add(1).max(1);
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_from_layout_maps_all_cardinal_directions() {
        assert_eq!(DaemonEngine::edge_from_layout(1.0, 0.0), ScreenEdge::Right);
        assert_eq!(DaemonEngine::edge_from_layout(-1.0, 0.0), ScreenEdge::Left);
        assert_eq!(DaemonEngine::edge_from_layout(0.0, 1.0), ScreenEdge::Bottom);
        assert_eq!(DaemonEngine::edge_from_layout(0.0, -1.0), ScreenEdge::Top);
        assert_eq!(DaemonEngine::edge_from_layout(0.8, 0.2), ScreenEdge::Right);
    }

    #[test]
    fn remote_entry_frame_preserves_seam_ratio() {
        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let eng = DaemonEngine::new(
            "test".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(HotPathStats::default()),
            Arc::new(RwLock::new(Vec::new())),
            tx_cmd,
            tx_mdns,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
        );
        let frame = eng.initial_remote_entry_frame(ScreenEdge::Right, 0.25);
        let abs = frame.as_mouse_abs();
        assert!(abs.is_some());
        if let Some(p) = abs {
            let y_ratio = p.y_norm.get() as f64 / u32::MAX as f64;
            assert!((y_ratio - 0.25).abs() < 0.001);
            let x_ratio = p.x_norm.get() as f64 / u32::MAX as f64;
            assert!(x_ratio < 0.02);
        }
    }

    #[test]
    fn screen_lock_disarms_local_edges_and_resets_on_return_to_local() {
        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let peer = PinnedPeerRecord {
            peer_id: "peer1234".to_owned(),
            display_name: "WinPC".to_owned(),
            last_address: "192.168.1.245".to_owned(),
            input_port: DEFAULT_INPUT_UDP_PORT,
            control_port: DEFAULT_CONTROL_TCP_PORT,
            public_key_hex: to_hex(&[3u8; X25519_KEY_LEN]),
            psk_hex: to_hex(&[4u8; 32]),
            layout_x: 1.0,
            layout_y: 0.0,
            permissions: PeerPermissions::default(),
            autoconnect: true,
            is_default: true,
        };
        let mut eng = DaemonEngine::new(
            "test".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            vec![peer],
            Vec::new(),
            Arc::new(HotPathStats::default()),
            Arc::new(RwLock::new(Vec::new())),
            tx_cmd,
            tx_mdns,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
        );
        eng.active_peer_id = Some("peer1234".to_owned());
        // Without a live Noise session in `connected_peers`, edges MUST stay disarmed
        // and `enter_remote` MUST be refused (prevents trapping local input with no target!).
        assert!(eng.active_peer_edges().is_empty());
        assert!(eng.enter_remote("peer1234").is_err());

        eng.connected_peers.insert(
            "peer1234".to_owned(),
            ConnectedPeer::new("192.168.1.245:24810".parse().unwrap(), 1, 2),
        );
        assert_eq!(eng.active_peer_edges(), vec![ScreenEdge::Right]);
        assert!(eng.toggle_screen_lock());
        assert!(eng.active_peer_edges().is_empty());
        assert!(eng.peer_for_edge(ScreenEdge::Right).is_none());
        eng.return_to_local(RELEASE_REASON_PANIC_HOTKEY);
        assert!(!eng.screen_locked);
    }

    #[test]
    fn sharing_filter_blocks_disabled_categories() {
        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let mut eng = DaemonEngine::new(
            "test".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(HotPathStats::default()),
            Arc::new(RwLock::new(Vec::new())),
            tx_cmd,
            tx_mdns,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
        );
        let btn = InnerFrame::mouse_button(
            0,
            1,
            0,
            kvm_proto::wire::MouseButtonPayload {
                button: 1.into(),
                state: 1,
                _pad0: 0,
                button_mask: 1.into(),
                _pad1: [0; 8],
            },
        );
        let key = InnerFrame::key_hid(
            0,
            1,
            0,
            kvm_proto::wire::KeyHidPayload {
                usage_page: 7.into(),
                usage_id: 4.into(),
                state: 1,
                modifiers: 0,
                _pad: [0; 10],
            },
        );
        assert!(eng.allows_inbound_frame(&btn));
        assert!(eng.allows_inbound_frame(&key));
        eng.config.share_mouse_buttons = false;
        eng.config.share_keyboard = false;
        assert!(!eng.allows_inbound_frame(&btn));
        assert!(!eng.allows_inbound_frame(&key));
    }

    #[test]
    fn expandable_layout_supports_unlimited_pcs_and_closest_edge_routing() {
        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let make_peer = |id: &str, name: &str, x: f32, y: f32| PinnedPeerRecord {
            peer_id: id.to_owned(),
            display_name: name.to_owned(),
            last_address: "192.168.1.50".to_owned(),
            input_port: DEFAULT_INPUT_UDP_PORT,
            control_port: DEFAULT_CONTROL_TCP_PORT,
            public_key_hex: to_hex(&[3u8; X25519_KEY_LEN]),
            psk_hex: to_hex(&[4u8; 32]),
            layout_x: x,
            layout_y: y,
            permissions: PeerPermissions::default(),
            autoconnect: true,
            is_default: false,
        };
        let mut eng = DaemonEngine::new(
            "host".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            vec![
                make_peer("p1", "RightNear", 1.0, 0.0),
                make_peer("p2", "RightFar", 2.0, 0.0),
                make_peer("p3", "Left", -1.0, 0.0),
                make_peer("p4", "Top", 0.0, -1.0),
                make_peer("p5", "Bottom", 0.0, 1.0),
                make_peer("p6", "BottomFar", 0.0, 3.0),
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
        for (idx, id) in ["p1", "p2", "p3", "p4", "p5", "p6"].into_iter().enumerate() {
            eng.connected_peers.insert(
                id.to_owned(),
                ConnectedPeer::new(
                    format!("192.168.1.{}:24810", 10 + idx).parse().unwrap(),
                    (idx + 1) as u32,
                    (idx + 10) as u32,
                ),
            );
        }
        assert_eq!(eng.active_peer_edges().len(), 4);
        assert_eq!(eng.peer_for_edge(ScreenEdge::Right).as_deref(), Some("p1"));
        assert_eq!(eng.peer_for_edge(ScreenEdge::Bottom).as_deref(), Some("p5"));
        assert_eq!(eng.peer_for_edge(ScreenEdge::Left).as_deref(), Some("p3"));
        assert_eq!(eng.peer_for_edge(ScreenEdge::Top).as_deref(), Some("p4"));
        // Even (0, 0) update is safely bumped off This PC without panic.
        let _ = eng.update_peer_layout("p6", 0.0, 0.0);
        let p6 = eng.peers.iter().find(|p| p.peer_id == "p6").unwrap();
        assert_ne!((p6.layout_x as i32, p6.layout_y as i32), (0, 0));
        // NaN / Infinity coordinates are rejected; huge values are clamped safely.
        assert!(eng.update_peer_layout("p6", f32::NAN, 1.0).is_err());
        assert!(eng.update_peer_layout("p6", 1.0, f32::INFINITY).is_err());
        let _ = eng.update_peer_layout("p6", 9999.0, -9999.0);
        let p6 = eng.peers.iter().find(|p| p.peer_id == "p6").unwrap();
        assert_eq!((p6.layout_x, p6.layout_y), (16.0, -16.0));
        assert_eq!(sanitize_peer_name("Bad\n\x1b[31mName"), "Bad[31mName");
    }

    #[test]
    fn modes_sync_cleanly_between_local_remote_and_controlled() {
        struct NoopInj;
        impl InputInjector for NoopInj {
            fn inject_frame(&mut self, _: &InnerFrame) -> Result<(), kvm_os::OsError> {
                Ok(())
            }
            fn release_all(&mut self) -> Result<(), kvm_os::OsError> {
                Ok(())
            }
        }
        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let peer = PinnedPeerRecord {
            peer_id: "peer_sync".to_owned(),
            display_name: "Peer".to_owned(),
            last_address: "192.168.1.245".to_owned(),
            input_port: DEFAULT_INPUT_UDP_PORT,
            control_port: DEFAULT_CONTROL_TCP_PORT,
            public_key_hex: to_hex(&[9u8; X25519_KEY_LEN]),
            psk_hex: to_hex(&[4u8; 32]),
            layout_x: 1.0,
            layout_y: 0.0,
            permissions: PeerPermissions::default(),
            autoconnect: true,
            is_default: true,
        };
        let mut eng = DaemonEngine::new(
            "local".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            vec![peer],
            Vec::new(),
            Arc::new(HotPathStats::default()),
            Arc::new(RwLock::new(Vec::new())),
            tx_cmd,
            tx_mdns,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
        );
        eng.active_peer_id = Some("peer_sync".to_owned());
        eng.connected_peers.insert(
            "peer_sync".to_owned(),
            ConnectedPeer::new("192.168.1.245:24810".parse().unwrap(), 101, 201),
        );
        let mk_hb_epoch = |st: u8, ep: u32| {
            InnerFrame::heartbeat(
                1,
                HeartbeatPayload {
                    echo_ts_us: 0.into(),
                    active_state: st,
                    _pad: [0; 3],
                    held_digest: 0.into(),
                    epoch: ep.into(),
                },
            )
        };
        // 1. LOCAL + STATE_REMOTE (epoch 5) -> CONTROLLED immediately + immediate heartbeat reply
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_REMOTE, 5), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Controlled);
        assert_eq!(eng.controlled_by_peer_id.as_deref(), Some("peer_sync"));
        assert_eq!(eng.last_peer_epoch, 5);
        assert!(eng.send_immediate_hb);
        eng.send_immediate_hb = false;

        // 2. Stale out-of-order STATE_LOCAL (epoch 4 < 5) MUST be ignored
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_LOCAL, 4), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Controlled);

        // 3. CONTROLLED + fresh STATE_LOCAL (epoch 6) -> LOCAL immediately
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_LOCAL, 6), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Local);
        assert!(eng.controlled_by_peer_id.is_none());
        assert!(eng.send_immediate_hb);
        eng.send_immediate_hb = false;

        // 4. LOCAL + stale STATE_CONTROLLED (epoch 6) -> reply STATE_LOCAL immediately (targeted)
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_CONTROLLED, 6), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Local);
        assert!(!eng.pending_targeted_frames.is_empty());
        eng.pending_targeted_frames.clear();

        // 5. Dual REMOTE (equal epoch) -> unrestricted mode keeps BOTH local & foreign unlocked!
        eng.state = ConnectionState::Remote;
        eng.controlling_peer_id = Some("peer_sync".to_owned());
        eng.local_epoch = 7;
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_REMOTE, 7), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Remote);
        assert_eq!(eng.controlled_by_peer_id.as_deref(), Some("peer_sync"));
        assert!(!eng.pending_release_capture);

        // 6. Dual REMOTE (our epoch 10 > peer epoch 8) -> keeps REMOTE without blocking peer
        eng.state = ConnectionState::Remote;
        eng.controlling_peer_id = Some("peer_sync".to_owned());
        eng.controlled_by_peer_id = None;
        eng.local_epoch = 10;
        eng.connected_peers.get_mut("peer_sync").unwrap().last_peer_epoch = 0;
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_REMOTE, 8), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Remote);
        assert!(!eng.pending_release_capture);

        // 7. Dual REMOTE (peer epoch 12 > our epoch 9) -> keeps REMOTE unlocked (no forced release!)
        eng.identity.public_key = [0xFF; X25519_KEY_LEN];
        eng.state = ConnectionState::Remote;
        eng.controlling_peer_id = Some("peer_sync".to_owned());
        eng.local_epoch = 9;
        eng.connected_peers.get_mut("peer_sync").unwrap().last_peer_epoch = 0;
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_REMOTE, 12), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Remote);
        assert_eq!(eng.controlled_by_peer_id.as_deref(), Some("peer_sync"));
        assert!(!eng.pending_release_capture);

        // 8. Concurrent CONTROLLED state stays unlocked (no forced snap-back)
        eng.state = ConnectionState::Controlled;
        eng.controlled_by_peer_id = Some("peer_sync".to_owned());
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_CONTROLLED, 12), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Controlled);

        // 9. Inbound UDP input injects immediately with zero grace-window delay
        eng.state = ConnectionState::Local;
        eng.last_controlled_exit_at = Some(Instant::now());
        let mouse_rel = InnerFrame::mouse_rel(
            0,
            2,
            0,
            kvm_proto::wire::MouseRelPayload {
                dx: 5.into(),
                dy: 0.into(),
                wheel_x: 0.into(),
                wheel_y: 0.into(),
                sample_count: 1.into(),
                _pad: [0; 2],
            },
        );
        eng.handle_inbound_frame(101, &mouse_rel, &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Controlled);

        // 10. Fresh STATE_REMOTE heartbeat keeps CONTROLLED active
        eng.handle_inbound_frame(101, &mk_hb_epoch(STATE_REMOTE, 13), &mut NoopInj);
        assert_eq!(eng.state, ConnectionState::Controlled);

        // 11. enter_remote is ALLOWED while CONTROLLED (bidirectional unlocked control),
        //     while screen lock stays refused while purely CONTROLLED.
        eng.set_screen_lock(true);
        assert!(!eng.screen_locked);
        assert!(eng.enter_remote("peer_sync").is_ok());
        assert_eq!(eng.state, ConnectionState::Remote);
        eng.set_state(ConnectionState::Controlled);
        eng.controlled_by_peer_id = Some("peer_sync".to_owned());

        // 12. update_peer_permissions(allow_input = false) immediately exits CONTROLLED
        //     (save_peers() may fail in unit tests without OS keyring init, so check state directly).
        let _ = eng.update_peer_permissions("peer_sync", PeerPermissions {
            allow_input: false,
            allow_clipboard: true,
            allow_lock_screen_control: false,
        });
        assert_eq!(eng.state, ConnectionState::Local);
        assert!(eng.controlled_by_peer_id.is_none());
        assert!(eng.pending_release_all_inject);
        assert!(!eng.pending_targeted_frames.is_empty());
        eng.pending_release_all_inject = false;
        eng.pending_targeted_frames.clear();
        eng.peers[0].permissions.allow_input = true;

        // 13. force_local_keep_sessions keeps Noise session alive while releasing peer
        assert!(eng.enter_remote("peer_sync").is_ok());
        eng.force_local_keep_sessions(RELEASE_REASON_PANIC_HOTKEY);
        assert_eq!(eng.state, ConnectionState::Local);
        assert!(eng.connected_peers.contains_key("peer_sync"));
        assert_eq!(eng.pending_targeted_frames.len(), 2); // RELEASE_ALL + STATE_LOCAL
        eng.pending_targeted_frames.clear();

        // 14. disconnect_peer while REMOTE releases capture & bumps epoch
        assert!(eng.enter_remote("peer_sync").is_ok());
        eng.pending_release_capture = false;
        let ep_before = eng.local_epoch;
        assert!(eng.disconnect_peer("peer_sync").is_ok());
        assert_eq!(eng.state, ConnectionState::Local);
        assert!(eng.controlling_peer_id.is_none());
        assert!(eng.pending_release_capture);
        assert!(eng.local_epoch > ep_before);
    }

    #[test]
    fn multi_pc_isolation_and_targeted_heartbeats() {
        struct CountingInj(u32);
        impl InputInjector for CountingInj {
            fn inject_frame(&mut self, _: &InnerFrame) -> Result<(), kvm_os::OsError> {
                self.0 += 1;
                Ok(())
            }
            fn release_all(&mut self) -> Result<(), kvm_os::OsError> {
                Ok(())
            }
        }
        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let mk_peer = |id: &str, ip: &str, x: f32| PinnedPeerRecord {
            peer_id: id.to_owned(),
            display_name: id.to_owned(),
            last_address: ip.to_owned(),
            input_port: DEFAULT_INPUT_UDP_PORT,
            control_port: DEFAULT_CONTROL_TCP_PORT,
            public_key_hex: to_hex(&[9u8; X25519_KEY_LEN]),
            psk_hex: to_hex(&[4u8; 32]),
            layout_x: x,
            layout_y: 0.0,
            permissions: PeerPermissions::default(),
            autoconnect: true,
            is_default: false,
        };
        let mut eng = DaemonEngine::new(
            "host".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            vec![mk_peer("peerA", "192.168.1.10", -1.0), mk_peer("peerB", "192.168.1.20", 1.0)],
            Vec::new(),
            Arc::new(HotPathStats::default()),
            Arc::new(RwLock::new(Vec::new())),
            tx_cmd,
            tx_mdns,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
        );
        let addr_a: SocketAddr = "192.168.1.10:24810".parse().unwrap();
        let addr_b: SocketAddr = "192.168.1.20:24810".parse().unwrap();
        eng.connected_peers.insert("peerA".to_owned(), ConnectedPeer::new(addr_a, 10, 100));
        eng.connected_peers.insert("peerB".to_owned(), ConnectedPeer::new(addr_b, 20, 200));

        let mut inj = CountingInj(0);
        let mk_hb = |st: u8, ep: u32| {
            InnerFrame::heartbeat(1, HeartbeatPayload {
                echo_ts_us: 0.into(),
                active_state: st,
                _pad: [0; 3],
                held_digest: 0.into(),
                epoch: ep.into(),
            })
        };
        let mouse_rel = InnerFrame::mouse_rel(0, 2, 0, kvm_proto::wire::MouseRelPayload {
            dx: 5.into(), dy: 0.into(), wheel_x: 0.into(), wheel_y: 0.into(), sample_count: 1.into(), _pad: [0; 2],
        });

        // 1. Unknown/stale local_idx is dropped unconditionally.
        eng.handle_inbound_frame(999, &mouse_rel, &mut inj);
        assert_eq!(inj.0, 0);
        assert_eq!(eng.state, ConnectionState::Local);

        // 2. Peer A enters controlling mode on us -> targeted heartbeat sends STATE_CONTROLLED ONLY to Peer A.
        eng.handle_inbound_frame(10, &mk_hb(STATE_REMOTE, 5), &mut inj);
        assert_eq!(eng.state, ConnectionState::Controlled);
        assert_eq!(eng.controlled_by_peer_id.as_deref(), Some("peerA"));
        let hbs = eng.build_outgoing_heartbeats(0);
        assert_eq!(hbs.len(), 2);
        let hb_a = hbs.iter().find(|(a, _)| *a == addr_a).unwrap().1.as_heartbeat().unwrap();
        let hb_b = hbs.iter().find(|(a, _)| *a == addr_b).unwrap().1.as_heartbeat().unwrap();
        assert_eq!(hb_a.active_state, STATE_CONTROLLED);
        assert_eq!(hb_b.active_state, STATE_LOCAL);

        // 3. Peer B's STATE_LOCAL/RELEASE_ALL cannot disrupt Peer A's session,
        //    AND Peer B's input IS injected immediately (unrestricted multi-PC control!).
        eng.handle_inbound_frame(20, &mk_hb(STATE_LOCAL, 50), &mut inj);
        assert_eq!(eng.state, ConnectionState::Controlled);
        eng.handle_inbound_frame(20, &InnerFrame::release_all(5, RELEASE_REASON_LEAVE), &mut inj);
        assert_eq!(eng.state, ConnectionState::Controlled);
        eng.handle_inbound_frame(20, &mouse_rel, &mut inj);
        assert_eq!(inj.0, 1);

        // 4. Peer A input IS injected concurrently as well.
        eng.handle_inbound_frame(10, &mouse_rel, &mut inj);
        assert_eq!(inj.0, 2);

        // 6. Peer B sending STATE_REMOTE is also accepted without blocking.
        eng.handle_inbound_frame(20, &mk_hb(STATE_REMOTE, 51), &mut inj);
        assert_eq!(eng.state, ConnectionState::Controlled);
        assert_eq!(eng.controlled_by_peer_id.as_deref(), Some("peerB"));

        // 7. Per-peer epoch isolation: Peer B's high epoch (51) did NOT block Peer A's epoch (6).
        eng.controlled_by_peer_id = Some("peerA".to_owned());
        eng.handle_inbound_frame(10, &mk_hb(STATE_LOCAL, 6), &mut inj);
        assert_eq!(eng.state, ConnectionState::Local);

        // 7. Switching REMOTE directly Peer A -> Peer B releases Peer A cleanly.
        eng.pending_targeted_frames.clear();
        assert!(eng.enter_remote("peerA").is_ok());
        assert!(eng.enter_remote("peerB").is_ok());
        assert_eq!(eng.controlling_peer_id.as_deref(), Some("peerB"));
        assert!(eng.pending_targeted_frames.iter().any(|(a, f)| *a == addr_a && f.kind == KIND_RELEASE_ALL));
        assert!(eng.pending_targeted_frames.iter().any(|(a, f)| *a == addr_a && f.kind == KIND_HEARTBEAT));

        // 8. While REMOTE controlling Peer B, Peer B gets STATE_REMOTE and Peer A gets STATE_LOCAL.
        let hbs2 = eng.build_outgoing_heartbeats(0);
        let hb2_a = hbs2.iter().find(|(a, _)| *a == addr_a).unwrap().1.as_heartbeat().unwrap();
        let hb2_b = hbs2.iter().find(|(a, _)| *a == addr_b).unwrap().1.as_heartbeat().unwrap();
        assert_eq!(hb2_a.active_state, STATE_LOCAL);
        assert_eq!(hb2_b.active_state, STATE_REMOTE);

        // 9. Stale/equal STATE_LOCAL from Peer B MUST NOT cancel our fresh REMOTE session,
        //    and higher-epoch STATE_LOCAL from unrelated Peer A MUST NOT cancel Peer B either.
        let cur_ep = eng.local_epoch;
        eng.handle_inbound_frame(20, &mk_hb(STATE_LOCAL, cur_ep), &mut inj);
        assert_eq!(eng.state, ConnectionState::Remote);
        eng.handle_inbound_frame(10, &mk_hb(STATE_LOCAL, cur_ep + 100), &mut inj);
        assert_eq!(eng.state, ConnectionState::Remote);

        // 10. Higher-epoch STATE_LOCAL from Peer B (e.g. peer clicked Release / dead-man fired)
        //     MUST force us out of REMOTE cleanly so we never ping-pong Peer B back into CONTROLLED!
        eng.pending_release_capture = false;
        eng.handle_inbound_frame(20, &mk_hb(STATE_LOCAL, cur_ep + 1), &mut inj);
        assert_eq!(eng.state, ConnectionState::Local);
        assert!(eng.controlling_peer_id.is_none());
        assert!(eng.pending_release_capture);
    }

    #[test]
    fn pair_request_rejects_invalid_session_id_and_overwrite() {
        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let mut eng = DaemonEngine::new(
            "test".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(HotPathStats::default()),
            Arc::new(RwLock::new(Vec::new())),
            tx_cmd,
            tx_mdns,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
        );
        // Invalid session ID rejected.
        let (r1, rx1) = eng.handle_incoming_pair_request(
            "192.168.1.10".to_owned(),
            "short".to_owned(),
            "evil".to_owned(),
            24810,
            to_hex(&[3u8; X25519_KEY_LEN]),
            to_hex(&[4u8; CPACE_SHARE_LEN]),
        );
        assert!(matches!(r1, ControlMessage::PairReject { .. }));
        assert!(rx1.is_none());

        // Start one pending session; second must be rejected (no overwrite).
        let _ = eng.start_host_pairing();
        let (r2, rx2) = eng.handle_incoming_pair_request(
            "192.168.1.10".to_owned(),
            "0123456789abcdef".to_owned(),
            "flooder".to_owned(),
            24810,
            to_hex(&[3u8; X25519_KEY_LEN]),
            to_hex(&[4u8; CPACE_SHARE_LEN]),
        );
        assert!(matches!(r2, ControlMessage::PairReject { .. }));
        assert!(rx2.is_none());
    }

    #[test]
    fn keyboard_routes_strictly_by_controlling_or_local_mode() {
        struct CountKeyInj {
            keys: usize,
            moves: usize,
        }
        impl InputInjector for CountKeyInj {
            fn inject_frame(&mut self, frame: &InnerFrame) -> Result<(), kvm_os::OsError> {
                match frame.kind {
                    kvm_proto::wire::KIND_KEY_HID => self.keys += 1,
                    kvm_proto::wire::KIND_MOUSE_REL => self.moves += 1,
                    _ => {}
                }
                Ok(())
            }
            fn release_all(&mut self) -> Result<(), kvm_os::OsError> {
                Ok(())
            }
        }

        let (tx_cmd, _rx_cmd) = std::sync::mpsc::channel();
        let (tx_mdns, _rx_mdns) = mpsc::channel(1);
        let identity = LocalIdentity {
            private_key: [1u8; X25519_KEY_LEN],
            public_key: [2u8; X25519_KEY_LEN],
        };
        let make_peer = |id: &str, ip: &str, lx: f32| PinnedPeerRecord {
            peer_id: id.to_owned(),
            display_name: id.to_owned(),
            last_address: ip.to_owned(),
            input_port: DEFAULT_INPUT_UDP_PORT,
            control_port: DEFAULT_CONTROL_TCP_PORT,
            public_key_hex: to_hex(&[3u8; X25519_KEY_LEN]),
            psk_hex: to_hex(&[4u8; 32]),
            layout_x: lx,
            layout_y: 0.0,
            permissions: PeerPermissions::default(),
            is_default: false,
            autoconnect: true,
        };
        let mut eng = DaemonEngine::new(
            "host".to_owned(),
            DEFAULT_INPUT_UDP_PORT,
            DEFAULT_CONTROL_TCP_PORT,
            identity,
            Keystore::new(),
            vec![
                make_peer("peer-a", "10.0.0.1", 1.0),
                make_peer("peer-b", "10.0.0.2", -1.0),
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
        let addr_a: SocketAddr = "10.0.0.1:24810".parse().unwrap();
        let addr_b: SocketAddr = "10.0.0.2:24810".parse().unwrap();
        eng.connected_peers
            .insert("peer-a".to_owned(), ConnectedPeer::new(addr_a, 10, 100));
        eng.connected_peers
            .insert("peer-b".to_owned(), ConnectedPeer::new(addr_b, 20, 200));

        let key_frame = InnerFrame::key_hid(
            0,
            1,
            0,
            kvm_proto::wire::KeyHidPayload {
                usage_page: kvm_proto::hid::USAGE_PAGE_KEYBOARD.into(),
                usage_id: 0x04u16.into(),
                state: 1,
                modifiers: 0,
                _pad: [0; 10],
            },
        );
        let move_frame = InnerFrame::mouse_rel(
            0,
            2,
            0,
            kvm_proto::wire::MouseRelPayload {
                dx: 5.into(),
                dy: 0.into(),
                wheel_x: 0.into(),
                wheel_y: 0.into(),
                sample_count: 1.into(),
                _pad: [0; 2],
            },
        );
        let mut inj = CountKeyInj { keys: 0, moves: 0 };

        // 1. LOCAL -> Peer A sends key: enters CONTROLLED and injects Peer A's key.
        eng.handle_inbound_frame(10, &key_frame, &mut inj);
        assert_eq!(eng.state, ConnectionState::Controlled);
        assert_eq!(eng.controlled_by_peer_id.as_deref(), Some("peer-a"));
        assert_eq!(inj.keys, 1);

        // 2. While CONTROLLED by Peer A, Peer B's keyboard is ignored (no interleaving).
        eng.handle_inbound_frame(20, &key_frame, &mut inj);
        assert_eq!(inj.keys, 1);
        assert_eq!(eng.controlled_by_peer_id.as_deref(), Some("peer-a"));

        // 3. Peer A's additional key continues to inject cleanly.
        eng.handle_inbound_frame(10, &key_frame, &mut inj);
        assert_eq!(inj.keys, 2);

        // 4. Enter REMOTE controlling Peer B: foreign keys are NOT injected locally
        //    and `controlled_by_peer_id` is not overwritten; mouse sharing stays responsive.
        assert!(eng.enter_remote("peer-b").is_ok());
        assert_eq!(eng.state, ConnectionState::Remote);
        eng.handle_inbound_frame(10, &key_frame, &mut inj);
        assert_eq!(inj.keys, 2);
        assert!(eng.controlled_by_peer_id.is_none());
        eng.handle_inbound_frame(10, &move_frame, &mut inj);
        assert_eq!(inj.moves, 1);
        assert!(eng.controlled_by_peer_id.is_none());

        // 5. KIND_CLIPBOARD_NOTIFY queues reverse Noise TCP pull only when clipboard allowed.
        let notify = InnerFrame::clipboard_notify(99, 7, 128, 0xDEAD_BEEF);
        eng.handle_inbound_frame(10, &notify, &mut inj);
        assert_eq!(eng.pending_clipboard_pulls, vec!["peer-a".to_owned()]);
        // Deduplicates duplicate notifications while already queued.
        eng.handle_inbound_frame(10, &notify, &mut inj);
        assert_eq!(eng.pending_clipboard_pulls.len(), 1);
        // Ignored when allow_clipboard is false.
        eng.pending_clipboard_pulls.clear();
        eng.peers[0].permissions.allow_clipboard = false;
        eng.handle_inbound_frame(10, &notify, &mut inj);
        assert!(eng.pending_clipboard_pulls.is_empty());
    }
}
