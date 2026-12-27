//! Clean user-space OS capture, injection, QoS, and credential-path abstractions.
//! Zero kernel drivers are used on either Windows or Linux.

use kvm_proto::hid::HidKey;
use kvm_proto::ipc::MonitorRect;
use kvm_proto::wire::{
    FLAG_ORIGIN_FOREIGN, InnerFrame, KeyHidPayload, MouseAbsPayload, MouseButtonPayload,
    MouseRelPayload,
};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use thiserror::Error;
use zerocopy::byteorder::little_endian::{I16, I32, U16, U32};

/// Origin tag classifying every input event/device as local physical hardware or foreign/injected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputOrigin {
    /// Physical keyboard/mouse attached directly to this PC.
    Local,
    /// Synthetic/injected event originating from another paired PC (or echo of our injector).
    Foreign,
}

impl InputOrigin {
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "LOCAL",
            Self::Foreign => "FOREIGN",
        }
    }
}

/// Unique `dwExtraInfo` marker stamped on every Windows `SendInput` event emitted by shareinput
/// (`"SHINPUT1"` on 64-bit, truncated cleanly on 32-bit `usize`).
pub const SHAREINPUT_EXTRA_INFO_TAG: usize = 0x5348_494E_5055_5431usize;

/// Metadata about a discovered/registered input device tagged with its origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedDeviceInfo {
    pub name: String,
    pub origin: InputOrigin,
    pub detail: String,
}

/// Snapshot of input origin counters & devices for Diagnostics and Debug Bundles.
#[derive(Clone, Debug)]
pub struct InputOriginStats {
    pub receiving_foreign: bool,
    pub local_captured: u64,
    pub foreign_injected: u64,
    pub foreign_echoes_blocked: u64,
    pub ms_since_last_foreign_inject: Option<u64>,
    pub devices: Vec<TaggedDeviceInfo>,
}

static RECEIVING_FOREIGN: AtomicBool = AtomicBool::new(false);
static LOCAL_CAPTURED_COUNT: AtomicU64 = AtomicU64::new(0);
static FOREIGN_INJECTED_COUNT: AtomicU64 = AtomicU64::new(0);
static FOREIGN_ECHOES_BLOCKED: AtomicU64 = AtomicU64::new(0);
static LAST_FOREIGN_INJECT_US: AtomicU64 = AtomicU64::new(0);

fn mono_origin() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

fn device_registry() -> &'static Mutex<Vec<TaggedDeviceInfo>> {
    static REG: OnceLock<Mutex<Vec<TaggedDeviceInfo>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Vec::new()))
}

/// Synchronously marks whether this PC is currently `CONTROLLED` (receiving foreign input).
/// Checked lock-free by OS capture threads so foreign cursor/key events never bounce back.
#[inline]
pub fn set_receiving_foreign(active: bool) {
    RECEIVING_FOREIGN.store(active, Ordering::Release);
}

#[inline]
pub fn is_receiving_foreign() -> bool {
    RECEIVING_FOREIGN.load(Ordering::Acquire)
}

/// Stamps the monotonic timestamp of the latest foreign input injection on this PC.
#[inline]
pub fn mark_foreign_input_injected() {
    let us = mono_origin().elapsed().as_micros() as u64;
    LAST_FOREIGN_INJECT_US.store(us.max(1), Ordering::Release);
}

/// Returns milliseconds elapsed since the last foreign input was injected on this PC.
pub fn ms_since_last_foreign_inject() -> Option<u64> {
    let last = LAST_FOREIGN_INJECT_US.load(Ordering::Acquire);
    if last == 0 {
        return None;
    }
    let now = mono_origin().elapsed().as_micros() as u64;
    Some(now.saturating_sub(last) / 1000)
}

#[inline]
pub fn record_local_input() {
    LOCAL_CAPTURED_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_foreign_input() {
    FOREIGN_INJECTED_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_ignored_foreign_echo() {
    FOREIGN_ECHOES_BLOCKED.fetch_add(1, Ordering::Relaxed);
}

/// Records or updates a tagged input device (`LOCAL` vs `FOREIGN`) in the diagnostics registry.
pub fn register_input_device(name: String, origin: InputOrigin, detail: String) {
    if let Ok(mut list) = device_registry().lock() {
        if let Some(existing) = list.iter_mut().find(|d| d.name == name && d.origin == origin) {
            existing.detail = detail;
            return;
        }
        if list.len() < 64 {
            list.push(TaggedDeviceInfo {
                name,
                origin,
                detail,
            });
        }
    }
}

/// Returns all registered local/foreign input devices.
pub fn registered_input_devices() -> Vec<TaggedDeviceInfo> {
    device_registry()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Returns a point-in-time snapshot of local vs foreign input classification stats.
pub fn input_origin_stats() -> InputOriginStats {
    InputOriginStats {
        receiving_foreign: is_receiving_foreign(),
        local_captured: LOCAL_CAPTURED_COUNT.load(Ordering::Relaxed),
        foreign_injected: FOREIGN_INJECTED_COUNT.load(Ordering::Relaxed),
        foreign_echoes_blocked: FOREIGN_ECHOES_BLOCKED.load(Ordering::Relaxed),
        ms_since_last_foreign_inject: ms_since_last_foreign_inject(),
        devices: registered_input_devices(),
    }
}

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

pub mod edge;
pub mod low_latency;
pub mod single_instance;

#[derive(Debug, Error)]
pub enum OsError {
    #[error("platform API error: {0}")]
    Platform(String),
    #[error("feature unavailable on this session: {0}")]
    Unavailable(String),
    #[error("user denied desktop portal permission")]
    PermissionDenied,
}

/// Normalized user-space input events independent of OS scancodes or coordinate systems.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NormalizedInput {
    MouseRel {
        dx: i32,
        dy: i32,
        wheel_x: i16,
        wheel_y: i16,
    },
    MouseAbs {
        x_norm: u32,
        y_norm: u32,
        monitor_idx: u16,
    },
    MouseButton {
        button: u16,
        down: bool,
    },
    Key {
        key: HidKey,
        state: u8, // 0=Up, 1=Down, 2=Repeat
    },
}

impl NormalizedInput {
    pub fn to_inner_frame(self, screen_id: u8, timestamp_us: u32, button_mask: u32, modifiers: u8) -> InnerFrame {
        match self {
            Self::MouseRel { dx, dy, wheel_x, wheel_y } => InnerFrame::mouse_rel(
                screen_id,
                timestamp_us,
                FLAG_ORIGIN_FOREIGN,
                MouseRelPayload {
                    dx: I32::new(dx),
                    dy: I32::new(dy),
                    wheel_x: I16::new(wheel_x),
                    wheel_y: I16::new(wheel_y),
                    sample_count: U16::new(1),
                    _pad: [0; 2],
                },
            ),
            Self::MouseAbs { x_norm, y_norm, monitor_idx } => InnerFrame::mouse_abs(
                screen_id,
                timestamp_us,
                FLAG_ORIGIN_FOREIGN,
                MouseAbsPayload {
                    x_norm: U32::new(x_norm),
                    y_norm: U32::new(y_norm),
                    monitor_idx: U16::new(monitor_idx),
                    _pad: [0; 6],
                },
            ),
            Self::MouseButton { button, down } => InnerFrame::mouse_button(
                screen_id,
                timestamp_us,
                FLAG_ORIGIN_FOREIGN,
                MouseButtonPayload {
                    button: U16::new(button),
                    state: u8::from(down),
                    _pad0: 0,
                    button_mask: U32::new(button_mask),
                    _pad1: [0; 8],
                },
            ),
            Self::Key { key, state } => InnerFrame::key_hid(
                screen_id,
                timestamp_us,
                FLAG_ORIGIN_FOREIGN,
                KeyHidPayload {
                    usage_page: U16::new(key.usage_page),
                    usage_id: U16::new(key.usage_id),
                    state,
                    modifiers,
                    _pad: [0; 10],
                },
            ),
        }
    }
}

/// Tracks currently pressed HID keys and mouse buttons so a dead-man's-switch timeout
/// (200 ms without heartbeat) or panic hotkey can cleanly release every held input.
#[derive(Default, Debug)]
pub struct HeldKeysTracker {
    keys: BTreeSet<(u16, u16)>,
    button_mask: u32,
    modifiers: u8,
}

impl HeldKeysTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_key(&mut self, key: HidKey, state: u8) {
        let mod_bit = key.modifier_bit();
        if state == 0 {
            self.keys.remove(&(key.usage_page, key.usage_id));
            self.modifiers &= !mod_bit;
        } else {
            self.keys.insert((key.usage_page, key.usage_id));
            self.modifiers |= mod_bit;
        }
    }

    pub fn record_button(&mut self, button: u16, down: bool) {
        if (1..=32).contains(&button) {
            let bit = 1u32 << (button - 1);
            if down {
                self.button_mask |= bit;
            } else {
                self.button_mask &= !bit;
            }
        }
    }

    pub fn modifiers(&self) -> u8 {
        self.modifiers
    }

    pub fn button_mask(&self) -> u32 {
        self.button_mask
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.button_mask == 0
    }

    pub fn contains_key(&self, key: HidKey) -> bool {
        self.keys.contains(&(key.usage_page, key.usage_id))
    }

    /// Computes a compact 32-bit FNV-1a digest of currently held inputs for heartbeat checks.
    pub fn digest(&self) -> u32 {
        let mut h: u32 = 0x811C_9DC5;
        for &(page, id) in &self.keys {
            for b in page.to_le_bytes().into_iter().chain(id.to_le_bytes()) {
                h ^= u32::from(b);
                h = h.wrapping_mul(0x0100_0193);
            }
        }
        for b in self.button_mask.to_le_bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }

    /// Drains all held keys and buttons so callers can synthesize UP events.
    pub fn drain_all(&mut self) -> (Vec<HidKey>, Vec<u16>) {
        let keys = self
            .keys
            .iter()
            .map(|&(usage_page, usage_id)| HidKey { usage_page, usage_id })
            .collect();
        self.keys.clear();
        self.modifiers = 0;

        let mut buttons = Vec::new();
        let mask = self.button_mask;
        for b in 1..=32u16 {
            if mask & (1u32 << (b - 1)) != 0 {
                buttons.push(b);
            }
        }
        self.button_mask = 0;
        (keys, buttons)
    }
}

/// Platform input capture adapter (Raw Input on Windows, XDG InputCapture+EIS on Linux).
pub trait InputCapture: Send {
    fn set_capture_active(&mut self, active: bool) -> Result<(), OsError>;
    fn set_relative_lock(&mut self, locked: bool) -> Result<(), OsError>;
    fn drain_events(&mut self, out: &mut Vec<NormalizedInput>) -> Result<(), OsError>;
    fn local_monitors(&self) -> Result<Vec<MonitorRect>, OsError>;
}

/// Platform input injection adapter (`SendInput` on Windows, XDG RemoteDesktop+EIS on Linux).
pub trait InputInjector: Send {
    fn inject_frame(&mut self, frame: &InnerFrame) -> Result<(), OsError>;
    fn release_all(&mut self) -> Result<(), OsError>;
    fn has_held_inputs(&self) -> bool {
        false
    }
}

/// Platform credential vault namespace metadata for `keyring-core`.
pub trait CredentialPath {
    fn service_name(&self) -> &'static str;
    fn identity_entry(&self) -> &'static str;
    fn peers_entry(&self) -> &'static str;
}

/// Optional OS-level QoS flow registration hook (used by Windows qWave).
pub trait QosSocketHook {
    fn attach_voice_flow(&mut self, socket_handle: isize, peer: SocketAddr) -> Result<(), OsError>;
}

/// Default credential-vault entry names shared across Windows and Linux daemons.
pub struct DefaultCredentialPath;

impl CredentialPath for DefaultCredentialPath {
    fn service_name(&self) -> &'static str {
        "dev.lankvm.daemon"
    }

    fn identity_entry(&self) -> &'static str {
        "static-x25519-identity"
    }

    fn peers_entry(&self) -> &'static str {
        "pinned-peers-v1"
    }
}

/// Queries the host's connected monitor layout using the active OS backend.
pub fn query_local_monitors() -> Vec<MonitorRect> {
    #[cfg(windows)]
    {
        windows::enumerate_monitors()
    }
    #[cfg(target_os = "linux")]
    {
        linux::default_monitors_fallback()
    }
    #[cfg(target_os = "macos")]
    {
        macos::default_monitors_fallback()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        vec![MonitorRect {
            id: 0,
            name: "Primary".to_owned(),
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
            is_primary: true,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvm_proto::hid::{MOD_LCTRL, MOUSE_BUTTON_LEFT};

    #[test]
    fn held_keys_tracker_records_and_drains() {
        let mut tracker = HeldKeysTracker::new();
        assert!(tracker.is_empty());
        let d0 = tracker.digest();

        tracker.record_key(HidKey::keyboard(0xE0), 1); // LCtrl down
        tracker.record_key(HidKey::keyboard(0x04), 1); // A down
        tracker.record_button(MOUSE_BUTTON_LEFT, true);

        assert_eq!(tracker.modifiers(), MOD_LCTRL);
        assert_eq!(tracker.button_mask(), 1);
        assert_ne!(tracker.digest(), d0);

        let (keys, buttons) = tracker.drain_all();
        assert_eq!(keys.len(), 2);
        assert_eq!(buttons, vec![MOUSE_BUTTON_LEFT]);
        assert!(tracker.is_empty());
        assert_eq!(tracker.modifiers(), 0);
    }
}
