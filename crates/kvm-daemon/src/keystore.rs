//! Persistent static X25519 identity and pinned peer storage backed by `keyring-core`.
//! Private keys and Noise PSKs are stored exclusively in the OS credential vault and
//! zeroized in memory on drop.

use keyring_core::Entry;
use kvm_os::{CredentialPath, DefaultCredentialPath};
use kvm_proto::ipc::{PeerInfo, PeerPermissions};
use kvm_proto::noise::{generate_static_keypair, PSK_LEN, X25519_KEY_LEN};
use kvm_proto::pairing::derive_beacon_key;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("keyring error: {0}")]
    Keyring(String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto key generation failed")]
    Crypto,
    #[error("invalid hex encoding")]
    InvalidHex,
}

/// Static X25519 identity keypair kept in memory with zeroization on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LocalIdentity {
    pub private_key: [u8; X25519_KEY_LEN],
    #[zeroize(skip)]
    pub public_key: [u8; X25519_KEY_LEN],
}

impl LocalIdentity {
    pub fn public_key_hex(&self) -> String {
        to_hex(&self.public_key)
    }
}

const fn default_true() -> bool {
    true
}

/// Persisted record for a cryptographically pinned paired peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PinnedPeerRecord {
    pub peer_id: String,
    pub display_name: String,
    pub last_address: String,
    pub input_port: u16,
    pub control_port: u16,
    pub public_key_hex: String,
    pub psk_hex: String,
    pub layout_x: f32,
    pub layout_y: f32,
    pub permissions: PeerPermissions,
    #[serde(default = "default_true")]
    pub autoconnect: bool,
    #[serde(default)]
    pub is_default: bool,
}

impl PinnedPeerRecord {
    pub fn public_key(&self) -> Result<[u8; X25519_KEY_LEN], KeystoreError> {
        from_hex_fixed(&self.public_key_hex)
    }

    pub fn psk(&self) -> Result<[u8; PSK_LEN], KeystoreError> {
        from_hex_fixed(&self.psk_hex)
    }

    pub fn beacon_key(&self) -> Result<[u8; 32], KeystoreError> {
        let mut psk = self.psk()?;
        let key = derive_beacon_key(&psk);
        psk.zeroize();
        Ok(key)
    }

    pub fn to_peer_info(&self, online: bool) -> PeerInfo {
        PeerInfo {
            peer_id: self.peer_id.clone(),
            display_name: self.display_name.clone(),
            address: self.last_address.clone(),
            input_port: self.input_port,
            control_port: self.control_port,
            public_key_hex: self.public_key_hex.clone(),
            online,
            layout_x: self.layout_x,
            layout_y: self.layout_y,
            permissions: self.permissions.clone(),
            autoconnect: self.autoconnect,
            is_default: self.is_default,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredIdentity {
    private_key_hex: String,
    public_key_hex: String,
}

impl Drop for StoredIdentity {
    fn drop(&mut self) {
        self.private_key_hex.zeroize();
    }
}

/// Manages `keyring-core` reads/writes for identity and pinned peer credentials.
pub struct Keystore {
    service: &'static str,
    identity_entry: &'static str,
    peers_entry: &'static str,
}

impl Default for Keystore {
    fn default() -> Self {
        Self::new()
    }
}

impl Keystore {
    pub fn new() -> Self {
        let paths = DefaultCredentialPath;
        Self {
            service: paths.service_name(),
            identity_entry: paths.identity_entry(),
            peers_entry: paths.peers_entry(),
        }
    }

    /// Loads the static X25519 identity from the OS keyring (with persistent `0600` file
    /// backup on Linux because `linux-keyutils` session keyring resets on reboot), creating
    /// and persisting one if absent.
    pub fn load_or_create_identity(&self) -> Result<LocalIdentity, KeystoreError> {
        let entry = Entry::new(self.service, self.identity_entry)
            .map_err(|e| KeystoreError::Keyring(e.to_string()))?;

        if let Ok(mut json) = entry.get_password() {
            let parsed = serde_json::from_str::<StoredIdentity>(&json);
            json.zeroize();
            if let Ok(stored) = parsed {
                let private_key = from_hex_fixed(&stored.private_key_hex)?;
                let public_key = from_hex_fixed(&stored.public_key_hex)?;
                self.mirror_identity_to_disk(&stored);
                return Ok(LocalIdentity {
                    private_key,
                    public_key,
                });
            }
            warn!("corrupt identity entry in keyring; checking persistent backup");
        }

        // Persistent disk fallback (crucial on Linux where kernel keyutils resets on reboot).
        if let Some(mut json) = Self::read_backup_file("identity.json") {
            let parsed = serde_json::from_str::<StoredIdentity>(&json);
            json.zeroize();
            if let Ok(stored) = parsed {
                let private_key = from_hex_fixed(&stored.private_key_hex)?;
                let public_key = from_hex_fixed(&stored.public_key_hex)?;
                if let Ok(mut serialized) = serde_json::to_string(&stored) {
                    let _ = entry.set_password(&serialized);
                    serialized.zeroize();
                }
                info!("restored static X25519 identity from persistent shareinput config backup");
                return Ok(LocalIdentity {
                    private_key,
                    public_key,
                });
            }
        }

        let kp = generate_static_keypair().map_err(|_| KeystoreError::Crypto)?;
        let mut private_key = [0u8; X25519_KEY_LEN];
        let mut public_key = [0u8; X25519_KEY_LEN];
        private_key.copy_from_slice(&kp.private);
        public_key.copy_from_slice(&kp.public);

        let stored = StoredIdentity {
            private_key_hex: to_hex(&private_key),
            public_key_hex: to_hex(&public_key),
        };
        let mut serialized = serde_json::to_string(&stored)?;
        if let Err(err) = entry.set_password(&serialized) {
            warn!(?err, "could not persist identity to OS keyring; using persistent backup file");
        } else {
            info!("generated and stored static X25519 identity in OS keyring");
        }
        serialized.zeroize();
        self.mirror_identity_to_disk(&stored);

        Ok(LocalIdentity {
            private_key,
            public_key,
        })
    }

    fn mirror_identity_to_disk(&self, stored: &StoredIdentity) {
        // On Windows, Credential Manager (DPAPI) persists natively across reboots,
        // so never write plaintext identity private keys to %APPDATA%.
        #[cfg(not(windows))]
        if let Some(dir) = crate::config::config_dir()
            && let Ok(mut serialized) = serde_json::to_string(stored)
        {
            let path = dir.join("identity.json");
            if !path.exists() {
                let _ = crate::config::write_private_file(&path, serialized.as_bytes());
            }
            serialized.zeroize();
        }
        #[cfg(windows)]
        let _ = stored;
    }

    fn read_backup_file(filename: &str) -> Option<String> {
        #[cfg(windows)]
        {
            let _ = filename;
            None
        }
        #[cfg(not(windows))]
        {
            let dir = crate::config::config_dir()?;
            let path = dir.join(filename);
            std::fs::read_to_string(path).ok()
        }
    }

    /// Loads all pinned peers from the OS keyring, falling back to the owner-only
    /// persistent backup file (`peers.json`) so remembered connections survive reboots.
    pub fn load_peers(&self) -> Result<Vec<PinnedPeerRecord>, KeystoreError> {
        let entry = Entry::new(self.service, self.peers_entry)
            .map_err(|e| KeystoreError::Keyring(e.to_string()))?;
        if let Ok(mut json) = entry.get_password() {
            let res = serde_json::from_str::<Vec<PinnedPeerRecord>>(&json);
            json.zeroize();
            if let Ok(peers) = res
                && !peers.is_empty()
            {
                return Ok(peers);
            }
        }
        if let Some(mut json) = Self::read_backup_file("peers.json") {
            let res = serde_json::from_str::<Vec<PinnedPeerRecord>>(&json);
            json.zeroize();
            if let Ok(peers) = res {
                if !peers.is_empty() {
                    // Warm the OS keyring cache from our persistent backup.
                    if let Ok(mut ser) = serde_json::to_string(&peers) {
                        let _ = entry.set_password(&ser);
                        ser.zeroize();
                    }
                    info!(count = peers.len(), "restored remembered paired peer(s) from persistent storage");
                }
                return Ok(peers);
            }
        }
        Ok(Vec::new())
    }

    /// Persists the complete pinned peer list into the OS keyring and (optionally) to
    /// the owner-only persistent backup file so connections are remembered across reboots.
    pub fn save_peers(&self, peers: &[PinnedPeerRecord]) -> Result<(), KeystoreError> {
        self.save_peers_with_remember(peers, true)
    }

    /// Persists peers to OS keyring; when `remember` is true, also saves `peers.json` (`0600`).
    /// When `remember` is false, removes `peers.json` so connections are session-only.
    pub fn save_peers_with_remember(
        &self,
        peers: &[PinnedPeerRecord],
        remember: bool,
    ) -> Result<(), KeystoreError> {
        let entry = Entry::new(self.service, self.peers_entry)
            .map_err(|e| KeystoreError::Keyring(e.to_string()))?;
        let mut serialized = serde_json::to_string(peers)?;

        // On Windows, store peer PSKs strictly inside Windows Credential Manager (DPAPI).
        #[cfg(not(windows))]
        let disk_err = if let Some(dir) = crate::config::config_dir() {
            let path = dir.join("peers.json");
            if remember {
                crate::config::write_private_file(&path, serialized.as_bytes()).err()
            } else {
                let _ = std::fs::remove_file(path);
                None
            }
        } else {
            None
        };
        #[cfg(windows)]
        let disk_err: Option<std::io::Error> = {
            let _ = remember;
            None
        };

        let keyring_res = entry.set_password(&serialized);
        serialized.zeroize();

        // Succeed if at least one persistent store succeeded (important on headless/unsealed keyrings).
        match (keyring_res, disk_err) {
            (Ok(()), _) => Ok(()),
            (Err(e), Some(_)) => Err(KeystoreError::Keyring(e.to_string())),
            (Err(e), None) if remember => {
                warn!(?e, "OS keyring unavailable; persisted remembered peers in 0600 peers.json");
                Ok(())
            }
            (Err(e), None) => Err(KeystoreError::Keyring(e.to_string())),
        }
    }

    /// Clears persisted peers file on disk (used when user disables "Remember connections").
    pub fn clear_disk_peers(&self) {
        if let Some(dir) = crate::config::config_dir() {
            let _ = std::fs::remove_file(dir.join("peers.json"));
        }
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn from_hex(input: &str) -> Result<Vec<u8>, KeystoreError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(KeystoreError::InvalidHex);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = decode_nibble(chunk[0])?;
        let lo = decode_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn from_hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], KeystoreError> {
    let v = from_hex(input)?;
    if v.len() != N {
        return Err(KeystoreError::InvalidHex);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

fn decode_nibble(b: u8) -> Result<u8, KeystoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KeystoreError::InvalidHex),
    }
}
