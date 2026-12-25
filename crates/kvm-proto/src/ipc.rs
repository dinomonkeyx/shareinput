//! Shared `serde` DTOs and length-prefixed framing helpers for local OS IPC
//! between `kvm-daemon` and `kvm-ui`.

use crate::MAX_CONTROL_FRAME_BYTES;
use serde::{Deserialize, Serialize};
use std::borrow::ToOwned;
use std::format;
use std::string::String;
use std::vec::Vec;

/// Platform-neutral logical socket name used with `interprocess::local_socket`.
pub const IPC_SOCKET_NAME: &str = "lan-kvm-daemon.sock";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Local,
    Remote,
    Controlled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScreenEdge {
    Left,
    Right,
    Top,
    Bottom,
}

impl ScreenEdge {
    /// Maps arbitrary layout coordinates to the dominant cardinal edge around the local PC.
    #[inline]
    pub fn from_layout(x: f32, y: f32) -> Self {
        if x.abs() >= y.abs() {
            if x >= 0.0 {
                Self::Right
            } else {
                Self::Left
            }
        } else if y >= 0.0 {
            Self::Bottom
        } else {
            Self::Top
        }
    }

    /// Returns canonical unit coordinates for the 3x3 layout matrix.
    #[inline]
    pub const fn to_unit_layout(self) -> (f32, f32) {
        match self {
            Self::Left => (-1.0, 0.0),
            Self::Right => (1.0, 0.0),
            Self::Top => (0.0, -1.0),
            Self::Bottom => (0.0, 1.0),
        }
    }

    /// Returns the mirrored edge on the opposite PC.
    #[inline]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
            Self::Top => Self::Bottom,
            Self::Bottom => Self::Top,
        }
    }

    /// Returns a crisp uppercase label for UI display.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Left => "LEFT",
            Self::Right => "RIGHT",
            Self::Top => "TOP",
            Self::Bottom => "BOTTOM",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPermissions {
    pub allow_input: bool,
    pub allow_clipboard: bool,
    pub allow_lock_screen_control: bool,
}

impl Default for PeerPermissions {
    fn default() -> Self {
        Self {
            allow_input: true,
            allow_clipboard: true,
            allow_lock_screen_control: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MonitorRect {
    pub id: u8,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub is_primary: bool,
}

const fn default_true() -> bool {
    true
}

/// Network protocol for a firewall exception rule (platform-independent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallProtocol {
    Udp,
    Tcp,
}

impl FirewallProtocol {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    #[inline]
    pub const fn as_upper(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }
}

/// Operating mode (`Standard` merges all automatic low-latency/bypass optimizations by default;
/// `Kernel` is an opt-in tier that additionally detects optional `/dev/uinput` support on Linux).
/// Legacy `"Bypass"` configs deserialize seamlessly into `Standard`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperatingMode {
    /// Default zero-install mode with all automatic low-latency tuning merged in
    /// (timer slack/1ms, MMCSS/SCHED_RR/nice, core pinning off CPU 0, NQB+rtrb, no-EcoQoS).
    #[default]
    #[serde(alias = "Bypass")]
    Standard,
    /// Opt-in privileged mode (adds `/dev/uinput` detection on Linux).
    Kernel,
}

impl OperatingMode {
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Kernel => "Kernel",
        }
    }
}

/// Lock-free latency percentile snapshot sampled from the 64-bucket microsecond histogram.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyPercentiles {
    pub p50_us: u32,
    pub p95_us: u32,
    pub p99_us: u32,
    pub p999_us: u32,
    pub samples: u64,
}

/// Live network port bindings reported by the daemon (shows fallback if defaults were busy).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePorts {
    pub input_udp: u16,
    pub discovery_udp: u16,
    pub control_tcp: u16,
    pub mdns_udp: u16,
    pub used_fallback: bool,
}

impl Default for ActivePorts {
    fn default() -> Self {
        Self {
            input_udp: crate::DEFAULT_INPUT_UDP_PORT,
            discovery_udp: crate::DEFAULT_DISCOVERY_UDP_PORT,
            control_tcp: crate::DEFAULT_CONTROL_TCP_PORT,
            mdns_udp: 5353,
            used_fallback: false,
        }
    }
}

const fn default_input_port() -> u16 {
    crate::DEFAULT_INPUT_UDP_PORT
}
const fn default_discovery_port() -> u16 {
    crate::DEFAULT_DISCOVERY_UDP_PORT
}
const fn default_control_port() -> u16 {
    crate::DEFAULT_CONTROL_TCP_PORT
}
const fn default_mdns_port() -> u16 {
    5353
}
fn default_log_level() -> String {
    "info".to_owned()
}
const fn default_stats_polling_ms() -> u32 {
    500
}
const fn default_heartbeat_interval_ms() -> u32 {
    50
}

/// Platform-independent firewall exception rule managed in the GUI and persisted in config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallException {
    pub label: String,
    /// IPv4/IPv6 address or CIDR range (e.g. `192.168.1.0/24` or `192.168.1.50`), or `"any"`.
    pub source_cidr: String,
    pub port: u16,
    pub protocol: FirewallProtocol,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl FirewallException {
    /// Returns the 4 standard shareinput firewall exception rules for `subnet` and custom ports.
    pub fn default_rules_with_ports(
        subnet: &str,
        input_udp: u16,
        discovery_udp: u16,
        mdns_udp: u16,
        control_tcp: u16,
    ) -> Vec<Self> {
        let src = if subnet.trim().is_empty() {
            "192.168.1.0/24"
        } else {
            subnet.trim()
        };
        std::vec![
            Self {
                label: "shareinput Hot-Path Input".to_owned(),
                source_cidr: src.to_owned(),
                port: input_udp,
                protocol: FirewallProtocol::Udp,
                enabled: true,
            },
            Self {
                label: "shareinput Discovery Beacons".to_owned(),
                source_cidr: src.to_owned(),
                port: discovery_udp,
                protocol: FirewallProtocol::Udp,
                enabled: true,
            },
            Self {
                label: "shareinput Pairing mDNS".to_owned(),
                source_cidr: src.to_owned(),
                port: mdns_udp,
                protocol: FirewallProtocol::Udp,
                enabled: true,
            },
            Self {
                label: "shareinput Control & Clipboard".to_owned(),
                source_cidr: src.to_owned(),
                port: control_tcp,
                protocol: FirewallProtocol::Tcp,
                enabled: true,
            },
        ]
    }

    /// Returns the 4 standard shareinput firewall exception rules for `subnet`.
    pub fn default_rules(subnet: &str) -> Vec<Self> {
        Self::default_rules_with_ports(
            subnet,
            crate::DEFAULT_INPUT_UDP_PORT,
            crate::DEFAULT_DISCOVERY_UDP_PORT,
            5353,
            crate::DEFAULT_CONTROL_TCP_PORT,
        )
    }

    /// Validates that `source_cidr` is safe to pass to OS firewall tools (prevents injection)
    /// and that `port` is non-zero.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.port == 0 {
            return Err("port must be between 1 and 65535");
        }
        let s = self.source_cidr.trim();
        if s.is_empty() {
            return Err("source IP/CIDR cannot be empty");
        }
        if s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("localsubnet") {
            return Ok(());
        }
        // Only allow IP/CIDR characters: digits, hex, dots, colons, single slash.
        let mut slash_count = 0usize;
        for ch in s.chars() {
            match ch {
                '0'..='9' | 'a'..='f' | 'A'..='F' | '.' | ':' => {}
                '/' => {
                    slash_count += 1;
                    if slash_count > 1 {
                        return Err("invalid CIDR notation");
                    }
                }
                _ => return Err("source IP/CIDR contains invalid characters"),
            }
        }
        if let Some((ip_part, prefix_part)) = s.split_once('/') {
            let ip: std::net::IpAddr = ip_part.parse().map_err(|_| "invalid IP address in CIDR")?;
            let prefix: u8 = prefix_part.parse().map_err(|_| "invalid CIDR prefix length")?;
            let max_prefix = match ip {
                std::net::IpAddr::V4(_) => 32,
                std::net::IpAddr::V6(_) => 128,
            };
            if prefix > max_prefix {
                return Err("CIDR prefix length out of range");
            }
        } else {
            let _: std::net::IpAddr = s.parse().map_err(|_| "invalid IP address")?;
        }
        Ok(())
    }

    /// Strips any characters that could confuse shell/PowerShell/netsh rule names.
    pub fn safe_label(&self) -> String {
        let cleaned: String = self
            .label
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '(' | ')' | '&'))
            .take(64)
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            format!("shareinput {} {}", self.protocol.as_upper(), self.port)
        } else {
            trimmed.to_owned()
        }
    }
}

/// Persistent user configuration for connections, autoconnect, firewall exceptions,
/// and Scroll Lock behavior (platform- and architecture-independent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionConfig {
    /// Automatically connect to remembered paired peers when detected on the LAN.
    #[serde(default = "default_true")]
    pub autoconnect_enabled: bool,
    /// Automatically initiate a Noise session to default/remembered peers on startup.
    #[serde(default = "default_true")]
    pub autoconnect_on_startup: bool,
    /// Preferred default peer ID to connect to first when multiple peers are paired.
    #[serde(default)]
    pub default_peer_id: Option<String>,
    /// Remember paired connections across restarts and reboots.
    #[serde(default = "default_true")]
    pub remember_connections: bool,
    /// When true, Scroll Lock toggles locking input to the current screen.
    /// When false, Scroll Lock acts as an immediate panic release back to Local.
    #[serde(default = "default_true")]
    pub scroll_lock_toggles_screen_lock: bool,
    /// User-editable firewall exceptions (empty means use the 4 default LAN rules).
    #[serde(default)]
    pub firewall_exceptions: Vec<FirewallException>,
    /// Requested operating mode (`Standard` includes all automatic low-latency tuning).
    #[serde(default)]
    pub operating_mode: OperatingMode,
    /// Stop LAN/mDNS scanning automatically once a peer connection is established.
    #[serde(default = "default_true")]
    pub stop_scan_when_connected: bool,
    /// Automatically pick a free port if a configured port is already occupied.
    #[serde(default = "default_true")]
    pub auto_fallback_ports: bool,
    /// Preferred UDP port for encrypted hot-path input.
    #[serde(default = "default_input_port")]
    pub input_port: u16,
    /// Preferred UDP port for paired beacons & SIPD discovery.
    #[serde(default = "default_discovery_port")]
    pub discovery_port: u16,
    /// Preferred TCP port for pairing, LayoutSync, and clipboard sync.
    #[serde(default = "default_control_port")]
    pub control_port: u16,
    /// Preferred UDP port for pairing-mode mDNS.
    #[serde(default = "default_mdns_port")]
    pub mdns_port: u16,
    /// Include an application-level firewall exception in addition to port rules.
    #[serde(default = "default_true")]
    pub include_app_firewall_exception: bool,
    /// Runtime log verbosity (`info`, `debug`, `warn`, `error`, `off`).
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Enable/disable in-app & runtime logging completely (lowest latency when false).
    #[serde(default = "default_true")]
    pub logging_enabled: bool,
    /// Opt-in: sync local log entries/files with connected paired PCs over Noise TCP (OFF by default).
    #[serde(default)]
    pub sync_logs_enabled: bool,
    /// Enable/disable active LAN/mDNS network scanning (`SIPD` broadcasts & mDNS browse).
    #[serde(default = "default_true")]
    pub network_scanning_enabled: bool,
    /// Enable/disable background paired HMAC UDP beacons (`discovery_udp`).
    #[serde(default = "default_true")]
    pub paired_beacons_enabled: bool,
    /// Enable/disable 64-bucket latency histograms and jitter math on the hot path.
    #[serde(default = "default_true")]
    pub telemetry_histograms_enabled: bool,
    /// Enable/disable adaptive mouse coalescing (`false` = immediate send, 0 µs delay).
    #[serde(default = "default_true")]
    pub adaptive_coalescing_enabled: bool,
    /// Enable/disable periodic background clipboard polling (independent of clipboard sharing).
    #[serde(default = "default_true")]
    pub clipboard_polling_enabled: bool,
    /// Enable/disable L4S ECN (`ECT(1)` `0xB5` vs `Not-ECT` `0xB4`).
    #[serde(default = "default_true")]
    pub ecn_enabled: bool,
    /// UI background stats polling interval in milliseconds (`0` = manual refresh only).
    #[serde(default = "default_stats_polling_ms")]
    pub stats_polling_ms: u32,
    /// Heartbeat interval in milliseconds (50..=250 ms).
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u32,
    /// Elevate process CPU & GPU scheduling priority so OS/GPU schedulers do not throttle shareinput.
    #[serde(default)]
    pub high_priority_mode: bool,
    /// Share mouse pointer movement.
    #[serde(default = "default_true")]
    pub share_mouse_move: bool,
    /// Share mouse button clicks (left/right/middle/X1/X2).
    #[serde(default = "default_true")]
    pub share_mouse_buttons: bool,
    /// Share mouse scroll wheel (vertical & horizontal).
    #[serde(default = "default_true")]
    pub share_mouse_scroll: bool,
    /// Share keyboard keystrokes & modifiers.
    #[serde(default = "default_true")]
    pub share_keyboard: bool,
    /// Share clipboard contents.
    #[serde(default = "default_true")]
    pub share_clipboard: bool,
    /// Automatically synchronize monitor layout & resolution with peers.
    #[serde(default = "default_true")]
    pub share_layout_sync: bool,
    /// Respond to LAN discovery broadcasts while accepting connections.
    #[serde(default = "default_true")]
    pub share_discovery_broadcast: bool,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            autoconnect_enabled: true,
            autoconnect_on_startup: true,
            default_peer_id: None,
            remember_connections: true,
            scroll_lock_toggles_screen_lock: true,
            firewall_exceptions: Vec::new(),
            operating_mode: OperatingMode::Standard,
            stop_scan_when_connected: true,
            auto_fallback_ports: true,
            input_port: crate::DEFAULT_INPUT_UDP_PORT,
            discovery_port: crate::DEFAULT_DISCOVERY_UDP_PORT,
            control_port: crate::DEFAULT_CONTROL_TCP_PORT,
            mdns_port: 5353,
            include_app_firewall_exception: true,
            log_level: default_log_level(),
            logging_enabled: true,
            sync_logs_enabled: false,
            network_scanning_enabled: true,
            paired_beacons_enabled: true,
            telemetry_histograms_enabled: true,
            adaptive_coalescing_enabled: true,
            clipboard_polling_enabled: true,
            ecn_enabled: true,
            stats_polling_ms: default_stats_polling_ms(),
            heartbeat_interval_ms: default_heartbeat_interval_ms(),
            high_priority_mode: true,
            share_mouse_move: true,
            share_mouse_buttons: true,
            share_mouse_scroll: true,
            share_keyboard: true,
            share_clipboard: true,
            share_layout_sync: true,
            share_discovery_broadcast: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id: String,
    pub display_name: String,
    pub address: String,
    pub input_port: u16,
    pub control_port: u16,
    pub public_key_hex: String,
    pub online: bool,
    pub layout_x: f32,
    pub layout_y: f32,
    pub permissions: PeerPermissions,
    #[serde(default = "default_true")]
    pub autoconnect: bool,
    #[serde(default)]
    pub is_default: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredHost {
    pub instance_name: String,
    pub display_name: String,
    pub address: String,
    pub control_port: u16,
    pub input_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSessionInfo {
    pub session_id: String,
    pub pin: Option<String>,
    pub sas_code: Option<String>,
    pub peer_name: String,
    #[serde(default)]
    pub peer_address: String,
    #[serde(default)]
    pub is_incoming: bool,
    #[serde(default)]
    pub direct_accept: bool,
    pub awaiting_sas_approval: bool,
    pub active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementCheck {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
    pub action_hint: Option<String>,
    pub action_command: Option<String>,
    pub can_request_permission: bool,
    #[serde(default)]
    pub can_configure_firewall: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDiagnostics {
    pub user_mode: String,
    pub is_elevated: bool,
    pub os_name: String,
    pub session_type: String,
    pub uptime_secs: u64,
    pub checks: Vec<RequirementCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub level: String,
    pub target: String,
    pub message: String,
    #[serde(default)]
    pub location: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub state: ConnectionState,
    pub paused: bool,
    pub active_peer: Option<String>,
    /// All peer IDs with an active encrypted Noise session simultaneously.
    #[serde(default)]
    pub connected_peer_ids: Vec<String>,
    pub pairing_mode: bool,
    #[serde(default)]
    pub accepting_connections: bool,
    pub pairing_session: Option<PairingSessionInfo>,
    pub local_name: String,
    pub local_public_key_hex: String,
    pub rtt_us: u32,
    pub jitter_us: u32,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub packets_dropped: u64,
    #[serde(default)]
    pub packets_coalesced: u64,
    pub dead_man_triggers: u64,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub user_mode: String,
    #[serde(default)]
    pub is_elevated: bool,
    #[serde(default)]
    pub screen_locked: bool,
    #[serde(default)]
    pub locked_screen_name: Option<String>,
    #[serde(default)]
    pub config: ConnectionConfig,
    #[serde(default)]
    pub detected_subnet: String,
    #[serde(default)]
    pub active_ports: ActivePorts,
    #[serde(default)]
    pub effective_mode: OperatingMode,
    #[serde(default)]
    pub effective_mode_detail: String,
    #[serde(default)]
    pub is_wireless_link: bool,
    #[serde(default)]
    pub ecn_fallback: bool,
    #[serde(default)]
    pub coalescer_us: u32,
    #[serde(default)]
    pub rtt_percentiles: LatencyPercentiles,
    #[serde(default)]
    pub ring_to_send_percentiles: LatencyPercentiles,
    #[serde(default)]
    pub log_count: usize,
    #[serde(default)]
    pub clip_yield_events: u64,
    #[serde(default)]
    pub clip_dedup_dropped: u64,
    pub local_monitors: Vec<MonitorRect>,
    pub peers: Vec<PeerInfo>,
    pub discovered_hosts: Vec<DiscoveredHost>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonRequest {
    GetStatus,
    GetDiagnostics,
    RequestPermissions,
    GetLogs {
        since_seq: u64,
    },
    ClearLogs,
    SetPaused {
        paused: bool,
    },
    SetPairingMode {
        enabled: bool,
    },
    SetAcceptConnections {
        enabled: bool,
    },
    StartHostPairing,
    RequestDirectPair {
        address: String,
        control_port: u16,
    },
    PairWithHost {
        address: String,
        control_port: u16,
        pin: String,
    },
    ApproveSas {
        session_id: String,
        approved: bool,
    },
    UpdatePeerPermissions {
        peer_id: String,
        permissions: PeerPermissions,
    },
    UpdatePeerLayout {
        peer_id: String,
        layout_x: f32,
        layout_y: f32,
    },
    RemovePeer {
        peer_id: String,
    },
    SwitchToPeer {
        peer_id: String,
    },
    SetScreenLock {
        locked: bool,
    },
    ToggleScreenLock,
    UpdateConfig {
        config: ConnectionConfig,
    },
    SetPeerAutoconnect {
        peer_id: String,
        autoconnect: bool,
    },
    SetDefaultPeer {
        peer_id: Option<String>,
    },
    ConnectPeer {
        peer_id: String,
    },
    DisconnectPeer {
        peer_id: String,
    },
    ConfigureFirewall,
    ApplyFirewallExceptions {
        exceptions: Vec<FirewallException>,
    },
    RevertFirewallExceptions,
    EnablePermanentPermissions {
        include_uinput_or_task: bool,
        trust_local_cert: bool,
    },
    RevertAllSystemChanges,
    SaveLogFile {
        path: Option<String>,
    },
    ReleaseAllNow,
    Shutdown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum DaemonResponse {
    Status(DaemonStatus),
    Diagnostics(SystemDiagnostics),
    Logs {
        entries: Vec<LogEntry>,
        latest_seq: u64,
    },
    Ok { message: String },
    PairingStarted(PairingSessionInfo),
    Error { message: String },
}

/// Encodes a message with a 4-byte little-endian length prefix.
pub fn encode_length_prefixed(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return None;
    }
    let len = u32::try_from(payload.len()).ok()?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_edge_helpers_round_trip_and_mirror() {
        for edge in [
            ScreenEdge::Left,
            ScreenEdge::Right,
            ScreenEdge::Top,
            ScreenEdge::Bottom,
        ] {
            let (x, y) = edge.to_unit_layout();
            assert_eq!(ScreenEdge::from_layout(x, y), edge);
            assert_eq!(edge.opposite().opposite(), edge);
        }
        assert_eq!(ScreenEdge::Right.opposite(), ScreenEdge::Left);
        assert_eq!(ScreenEdge::Top.opposite(), ScreenEdge::Bottom);
    }

    #[test]
    fn config_defaults_match_spec() {
        let cfg = ConnectionConfig::default();
        assert!(!cfg.sync_logs_enabled, "log sync must be OFF by default");
        assert!(cfg.high_priority_mode, "high priority mode defaults ON");
        assert!(cfg.share_clipboard);
        assert!(cfg.share_keyboard);
        assert!(cfg.logging_enabled);
    }
}
