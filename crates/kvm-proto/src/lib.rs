#![no_std]

pub mod hid;
pub mod noise;
pub mod pairing;
pub mod replay;
pub mod wire;
pub mod wire_v2;

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "std")]
pub mod clipboard;
#[cfg(feature = "std")]
pub mod ipc;

use thiserror::Error;

/// Canonical application name across all platforms.
pub const APP_NAME: &str = "shareinput";
/// Canonical author attribution across all platforms.
pub const APP_AUTHOR: &str = "dinomonkeyx (Chiranjeeb Das)";
/// Reverse-DNS application ID (XDG portals, Wayland, desktop entries).
pub const APP_ID: &str = "com.dinomonkeyx.shareinput";
/// Crate/application version.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Project repository URL.
pub const GITHUB_URL: &str = "https://github.com/dinomonkeyx/shareinput";
/// GitHub Sponsors donation/support URL.
pub const GITHUB_SPONSORS_URL: &str = "https://github.com/sponsors/dinomonkeyx";

/// Default UDP port for the hot-path encrypted input channel.
pub const DEFAULT_INPUT_UDP_PORT: u16 = 24810;
/// Default UDP port for opaque paired-peer HMAC discovery beacons.
pub const DEFAULT_DISCOVERY_UDP_PORT: u16 = 24811;
/// Default TCP port for the low-priority control/clipboard/pairing stream.
pub const DEFAULT_CONTROL_TCP_PORT: u16 = 24812;
/// mDNS service type advertised strictly while pairing mode is enabled.
pub const MDNS_SERVICE_TYPE: &str = "_lankvm._udp.local.";

/// Maximum permitted clipboard text transfer size (1 MiB).
pub const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;
/// Maximum permitted IPC or control-channel frame size (2 MiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("invalid packet length or header")]
    MalformedFrame,
    #[error("replayed or expired packet counter")]
    ReplayRejected,
    #[error("noise protocol failure")]
    Crypto,
    #[error("pairing protocol failure")]
    Pairing,
    #[error("invalid 6-digit PIN")]
    InvalidPin,
    #[error("invalid message authentication tag")]
    InvalidMac,
}
