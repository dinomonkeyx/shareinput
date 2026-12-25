//! Persistent user configuration for **shareinput** by dinomonkeyx (Chiranjeeb Das).
//! * Linux: `$XDG_CONFIG_HOME/shareinput/config.json` (fallback `~/.config/shareinput/config.json`)
//! * Windows: `%APPDATA%\shareinput\config.json`

use kvm_proto::ipc::ConnectionConfig;
use std::path::PathBuf;
use tracing::warn;

/// Returns the user-private configuration directory (`0700` on Unix).
pub fn config_dir() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join("Library/Application Support"))?;
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join("AppData\\Roaming")))?;
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;

    let dir = base.join("shareinput");
    if let Err(err) = std::fs::create_dir_all(&dir) {
        warn!(?err, path = %dir.display(), "failed to create shareinput config directory");
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Some(dir)
}

/// Writes `contents` to `path` with owner-only (`0600`) permissions on Unix.
pub fn write_private_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Loads persisted `ConnectionConfig` (falling back to defaults if absent or invalid).
pub fn load_config() -> ConnectionConfig {
    let Some(dir) = config_dir() else {
        return ConnectionConfig::default();
    };
    let path = dir.join("config.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return ConnectionConfig::default();
    };
    serde_json::from_str::<ConnectionConfig>(&raw).unwrap_or_default()
}

/// Persists `ConnectionConfig` cleanly to disk.
pub fn save_config(cfg: &ConnectionConfig) -> Result<(), String> {
    let dir = config_dir().ok_or_else(|| "cannot resolve config directory".to_owned())?;
    let path = dir.join("config.json");
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    write_private_file(&path, json.as_bytes()).map_err(|e| e.to_string())
}
