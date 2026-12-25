//! Bounded in-memory ring buffer capturing `tracing` events for the in-app Logs viewer,
//! plus dynamic `EnvFilter` reloading so switching log levels (`off`/`error`/`warn`/`info`/
//! `debug`/`trace`) in Settings or Logs takes effect immediately without restarting.

use kvm_proto::ipc::LogEntry;
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::{reload, EnvFilter, Layer, Registry};

pub const MAX_LOG_ENTRIES: usize = 2000;
/// Maximum log entries sent/accepted per `LogSync` batch over Noise TCP.
pub const MAX_LOG_SYNC_BATCH: usize = 128;
/// Maximum on-disk size for each synced remote peer log file before truncation/rotation.
const MAX_PEER_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Global zero-cost toggle controlling in-app log capture (Relaxed load ~1 ns when off).
static LOGGING_ENABLED: AtomicBool = AtomicBool::new(true);
/// Global level filter: 0=OFF, 1=ERROR, 2=WARN, 3=INFO, 4=DEBUG, 5=TRACE.
static LOG_LEVEL: AtomicU8 = AtomicU8::new(3);

static RELOAD_HANDLE: OnceLock<Mutex<reload::Handle<EnvFilter, Registry>>> = OnceLock::new();

fn level_to_u8(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "off" | "none" => 0,
        "error" => 1,
        "warn" | "warning" => 2,
        "info" => 3,
        "debug" => 4,
        "trace" => 5,
        _ => 3,
    }
}

fn canonical_filter_str(level: &str) -> &'static str {
    match level_to_u8(level) {
        0 => "off",
        1 => "error",
        2 => "warn",
        3 => "info",
        4 => "debug",
        _ => "trace",
    }
}

fn u8_to_filter_str(level: u8) -> &'static str {
    match level {
        0 => "off",
        1 => "error",
        2 => "warn",
        3 => "info",
        4 => "debug",
        _ => "trace",
    }
}

fn tracing_level_to_u8(level: &Level) -> u8 {
    match *level {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        Level::TRACE => 5,
    }
}

/// Registers the `tracing_subscriber::reload::Handle` so runtime log-level changes
/// immediately update the global `EnvFilter` (enabling `debug!`/`trace!` live).
pub fn register_filter_reload_handle(handle: reload::Handle<EnvFilter, Registry>) {
    let _ = RELOAD_HANDLE.set(Mutex::new(handle));
}

/// Builds a scoped `EnvFilter` so enabling `debug`/`trace` captures full ShareInput
/// diagnostics without letting `wgpu_core`/`eframe`/`naga`/`winit` flood the ring buffer.
pub fn build_env_filter(level: &str) -> EnvFilter {
    match canonical_filter_str(level) {
        "off" => EnvFilter::new("off"),
        "error" => EnvFilter::new("error"),
        "warn" => EnvFilter::new("warn"),
        "debug" => EnvFilter::new(
            "warn,kvm_daemon=debug,kvm_os=debug,kvm_net=debug,kvm_proto=debug,kvm_ui=debug,shareinput=debug",
        ),
        "trace" => EnvFilter::new(
            "warn,kvm_daemon=trace,kvm_os=trace,kvm_net=trace,kvm_proto=trace,kvm_ui=trace,shareinput=trace",
        ),
        _ => EnvFilter::new("warn,kvm_daemon=info,kvm_os=info,kvm_net=info,kvm_proto=info,kvm_ui=info,shareinput=info"),
    }
}

fn apply_reload_filter() {
    let effective = if !LOGGING_ENABLED.load(Ordering::Relaxed) {
        "off"
    } else {
        u8_to_filter_str(LOG_LEVEL.load(Ordering::Relaxed))
    };
    if let Some(cell) = RELOAD_HANDLE.get()
        && let Ok(guard) = cell.lock()
    {
        let _ = guard.reload(build_env_filter(effective));
    }
}

pub fn set_logging_enabled(enabled: bool) {
    LOGGING_ENABLED.store(enabled, Ordering::Relaxed);
    apply_reload_filter();
}

pub fn is_logging_enabled() -> bool {
    LOGGING_ENABLED.load(Ordering::Relaxed)
}

pub fn set_log_level(level: &str) {
    let canonical = canonical_filter_str(level);
    LOG_LEVEL.store(level_to_u8(canonical), Ordering::Relaxed);
    apply_reload_filter();
}

pub fn current_log_level() -> &'static str {
    if !LOGGING_ENABLED.load(Ordering::Relaxed) {
        "off"
    } else {
        u8_to_filter_str(LOG_LEVEL.load(Ordering::Relaxed))
    }
}

struct RingState {
    next_seq: u64,
    entries: VecDeque<LogEntry>,
}

fn global_ring() -> &'static Mutex<RingState> {
    static RING: OnceLock<Mutex<RingState>> = OnceLock::new();
    RING.get_or_init(|| {
        Mutex::new(RingState {
            next_seq: 1,
            entries: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        })
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn push_log(level: &str, target: &str, message: String, location: Option<String>) {
    if let Ok(mut state) = global_ring().lock() {
        let seq = state.next_seq;
        state.next_seq = state.next_seq.saturating_add(1);
        if state.entries.len() >= MAX_LOG_ENTRIES {
            state.entries.pop_front();
        }
        state.entries.push_back(LogEntry {
            seq,
            timestamp_ms: now_ms(),
            level: level.to_owned(),
            target: target.to_owned(),
            message,
            location,
        });
    }
}

/// Returns all entries with `seq > since_seq` along with the latest sequence number.
pub fn get_logs_since(since_seq: u64) -> (Vec<LogEntry>, u64) {
    let Ok(state) = global_ring().lock() else {
        return (Vec::new(), since_seq);
    };
    let latest_seq = state.next_seq.saturating_sub(1);
    let entries = state
        .entries
        .iter()
        .filter(|e| e.seq > since_seq)
        .cloned()
        .collect();
    (entries, latest_seq)
}

/// Returns up to `MAX_LOG_SYNC_BATCH` *local-only* entries with `seq > since_seq`
/// (skips `peer:*` entries to guarantee zero sync echo loops between PCs).
pub fn get_local_logs_since(since_seq: u64) -> (Vec<LogEntry>, u64) {
    let Ok(state) = global_ring().lock() else {
        return (Vec::new(), since_seq);
    };
    let latest_seq = state.next_seq.saturating_sub(1);
    let mut out = Vec::new();
    for e in state.entries.iter().filter(|e| e.seq > since_seq) {
        if e.target.starts_with("peer:") {
            continue;
        }
        out.push(e.clone());
        if out.len() >= MAX_LOG_SYNC_BATCH {
            return (out, e.seq);
        }
    }
    (out, latest_seq)
}

/// Returns the latest local sequence number in the ring buffer.
pub fn latest_log_seq() -> u64 {
    global_ring()
        .lock()
        .map(|s| s.next_seq.saturating_sub(1))
        .unwrap_or(0)
}

fn sanitize_peer_slug(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if s.is_empty() {
        "peer".to_owned()
    } else {
        s
    }
}

/// Stores synced log entries received from an authenticated remote peer into the ring buffer
/// (tagged with `peer:<name>::`) and appends them to `<config_dir>/logs/peer-<name>.log`.
pub fn push_remote_logs(peer_id: &str, sender_name: &str, entries: Vec<LogEntry>) -> usize {
    if entries.is_empty() {
        return 0;
    }
    let slug = sanitize_peer_slug(if sender_name.trim().is_empty() {
        peer_id
    } else {
        sender_name
    });
    let mut accepted: Vec<LogEntry> = Vec::with_capacity(entries.len().min(MAX_LOG_SYNC_BATCH));
    if let Ok(mut state) = global_ring().lock() {
        for e in entries.into_iter().take(MAX_LOG_SYNC_BATCH) {
            // Never re-ingest already-synced peer entries (loop prevention).
            if e.target.starts_with("peer:") {
                continue;
            }
            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            let entry = LogEntry {
                seq,
                timestamp_ms: e.timestamp_ms,
                level: e.level.chars().filter(|c| c.is_ascii_alphabetic()).take(8).collect(),
                target: format!("peer:{slug}::{}", e.target.chars().filter(|c| !c.is_control()).take(80).collect::<String>()),
                message: e.message.chars().filter(|c| !c.is_control() || *c == ' ').take(2048).collect(),
                location: e.location.map(|loc| loc.chars().filter(|c| !c.is_control()).take(96).collect()),
            };
            if state.entries.len() >= MAX_LOG_ENTRIES {
                state.entries.pop_front();
            }
            state.entries.push_back(entry.clone());
            accepted.push(entry);
        }
    }
    if accepted.is_empty() {
        return 0;
    }
    // Persist synced peer entries cleanly to disk under shareinput/logs/peer-<slug>.log.
    if let Some(cfg_dir) = crate::config::config_dir() {
        let dir = cfg_dir.join("logs");
        if std::fs::create_dir_all(&dir).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            let path = dir.join(format!("peer-{slug}.log"));
            let is_symlink = path
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink());
            if !is_symlink {
                let mut block = String::new();
                for e in &accepted {
                    use std::fmt::Write;
                    let loc = e.location.as_deref().unwrap_or("");
                    if loc.is_empty() {
                        let _ = writeln!(block, "[{}ms] [{:5}] {} — {}", e.timestamp_ms, e.level, e.target, e.message);
                    } else {
                        let _ = writeln!(block, "[{}ms] [{:5}] {} ({loc}) — {}", e.timestamp_ms, e.level, e.target, e.message);
                    }
                }
                let rotate = std::fs::metadata(&path)
                    .is_ok_and(|m| m.len().saturating_add(block.len() as u64) > MAX_PEER_LOG_FILE_BYTES);
                if rotate {
                    let _ = crate::config::write_private_file(&path, block.as_bytes());
                } else {
                    use std::io::Write as _;
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                    {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                        }
                        let _ = f.write_all(block.as_bytes());
                    }
                }
            }
        }
    }
    accepted.len()
}

pub fn clear_logs() {
    if let Ok(mut state) = global_ring().lock() {
        state.entries.clear();
    }
}

pub fn log_count() -> usize {
    global_ring().lock().map(|s| s.entries.len()).unwrap_or(0)
}

/// Saves all buffered log entries plus a full system & diagnostics header to a timestamped
/// log file strictly inside the user-private `shareinput/logs` directory (prevents arbitrary
/// file overwrite and path-traversal attacks over local IPC).
pub fn save_logs_to_file(custom_path: Option<&str>) -> Result<String, String> {
    let dir = crate::config::config_dir()
        .ok_or_else(|| "cannot resolve config directory for logs".to_owned())?
        .join("logs");
    std::fs::create_dir_all(&dir).map_err(|e| format!("failed to create logs dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }

    let file_name = if let Some(raw) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        // Accept ONLY a plain filename (no separators, no `..`, no absolute paths, no control chars).
        if raw.contains('/')
            || raw.contains('\\')
            || raw.contains("..")
            || raw.chars().any(|c| c.is_control())
        {
            return Err("custom log filename must not contain path separators or '..'".to_owned());
        }
        let cleaned: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(64)
            .collect();
        if cleaned.is_empty() || cleaned.starts_with('.') {
            return Err("invalid custom log filename".to_owned());
        }
        if cleaned.ends_with(".log") {
            cleaned
        } else {
            format!("{cleaned}.log")
        }
    } else {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("{}-{ts}.log", kvm_proto::APP_NAME)
    };
    let target_path = dir.join(file_name);
    if target_path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err("refusing to overwrite symlink log target".to_owned());
    }

    let (entries, latest_seq) = get_logs_since(0);
    let (os_name, session) = crate::diagnostics::detect_os_and_session();
    let (user_mode, _) = crate::diagnostics::detect_user_mode();
    let cfg = crate::config::load_config();
    let diag = crate::diagnostics::collect_diagnostics(0, 0, false, false, &cfg);
    let mut out = format!(
        "# {} v{} by {}\n# OS: {os_name} | Session: {session} | Mode: {user_mode} | LogLevel: {} | Entries: {} | Latest seq: {latest_seq}\n# Requested OperatingMode: {:?}\n# Note: Use 'Copy Debug Bundle' in Diagnostics for live peer/session counts.\n",
        kvm_proto::APP_NAME,
        kvm_proto::APP_VERSION,
        kvm_proto::APP_AUTHOR,
        current_log_level(),
        entries.len(),
        cfg.operating_mode,
    );
    out.push_str("# Diagnostics:\n");
    for c in &diag.checks {
        use std::fmt::Write;
        let _ = writeln!(out, "#   [{:?}] {} ({}): {}", c.status, c.title, c.category, c.detail);
    }
    out.push('\n');
    for e in entries {
        use std::fmt::Write;
        let loc = e.location.as_deref().unwrap_or("");
        if loc.is_empty() {
            let _ = writeln!(out, "[{}ms] [{:5}] {} — {}", e.timestamp_ms, e.level, e.target, e.message);
        } else {
            let _ = writeln!(
                out,
                "[{}ms] [{:5}] {} ({loc}) — {}",
                e.timestamp_ms, e.level, e.target, e.message
            );
        }
    }
    crate::config::write_private_file(&target_path, out.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", target_path.display()))?;
    Ok(target_path.display().to_string())
}

#[derive(Default)]
struct MessageVisitor {
    message: String,
    fields: String,
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_owned();
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            self.fields.push_str(field.name());
            self.fields.push('=');
            self.fields.push_str(value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        use std::fmt::Write;
        if field.name() == "message" {
            self.message.clear();
            let _ = write!(self.message, "{value:?}");
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{}={value:?}", field.name());
        }
    }
}

/// Lightweight `tracing_subscriber::Layer` feeding the shared shareinput log buffer.
pub struct InAppLogLayer;

impl<S: Subscriber> Layer<S> for InAppLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        // Fast path: skip all formatting and locking when logging is turned off.
        if !LOGGING_ENABLED.load(Ordering::Relaxed) {
            return;
        }
        let max_level = LOG_LEVEL.load(Ordering::Relaxed);
        if max_level == 0 || tracing_level_to_u8(event.metadata().level()) > max_level {
            return;
        }
        let meta = event.metadata();
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let msg = if visitor.fields.is_empty() {
            visitor.message
        } else if visitor.message.is_empty() {
            visitor.fields
        } else {
            format!("{} ({})", visitor.message, visitor.fields)
        };
        let thread = std::thread::current();
        let tname = thread.name().unwrap_or("");
        let target = if !tname.is_empty() && tname != "main" {
            format!("{}@{tname}", meta.target())
        } else {
            meta.target().to_owned()
        };
        let location = match (meta.file(), meta.line()) {
            (Some(file), Some(line)) => {
                let short = file.rsplit(['/', '\\']).next().unwrap_or(file);
                Some(format!("{short}:{line}"))
            }
            _ => None,
        };
        push_log(meta.level().as_str(), &target, msg, location);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_logs_rejects_traversal_and_absolute_paths() {
        assert!(save_logs_to_file(Some("../evil.log")).is_err());
        assert!(save_logs_to_file(Some("/etc/passwd")).is_err());
        assert!(save_logs_to_file(Some("sub/evil.log")).is_err());
        assert!(save_logs_to_file(Some(r"sub\evil.log")).is_err());
        assert!(save_logs_to_file(Some(".hidden")).is_err());
    }

    #[test]
    fn log_level_mapping_supports_trace() {
        assert_eq!(level_to_u8("off"), 0);
        assert_eq!(level_to_u8("debug"), 4);
        assert_eq!(level_to_u8("trace"), 5);
        assert_eq!(canonical_filter_str("trace"), "trace");
    }

    #[test]
    fn local_logs_since_skips_peer_entries_and_prevents_echo_loops() {
        assert_eq!(sanitize_peer_slug("../Win PC!"), "WinPC");
        let pushed = push_remote_logs(
            "id-1",
            "WinPC",
            vec![
                LogEntry {
                    seq: 1,
                    timestamp_ms: 10,
                    level: "DEBUG".to_owned(),
                    target: "kvm_os::windows".to_owned(),
                    message: "remote hello".to_owned(),
                    location: Some("windows.rs:1".to_owned()),
                },
                LogEntry {
                    seq: 2,
                    timestamp_ms: 11,
                    level: "INFO".to_owned(),
                    target: "peer:OtherPC::kvm_os".to_owned(),
                    message: "should be skipped".to_owned(),
                    location: None,
                },
            ],
        );
        assert_eq!(pushed, 1);
        let (local_only, _) = get_local_logs_since(0);
        assert!(local_only.iter().all(|e| !e.target.starts_with("peer:")));
    }

    #[test]
    fn log_sync_batch_cap_and_sanitization() {
        let mut batch = Vec::new();
        for i in 0..(MAX_LOG_SYNC_BATCH + 25) {
            batch.push(LogEntry {
                seq: i as u64 + 1,
                timestamp_ms: 100 + i as u64,
                level: "DEBUG\nEVIL".to_owned(),
                target: "kvm_os\r\n::test".to_owned(),
                message: "hello\x07world".to_owned(),
                location: Some("test.rs:1\n".to_owned()),
            });
        }
        let pushed = push_remote_logs("id-cap", "Bad\nName/..", batch);
        assert_eq!(pushed, MAX_LOG_SYNC_BATCH, "must enforce MAX_LOG_SYNC_BATCH");
        let (all, _) = get_logs_since(0);
        let sample = all
            .iter()
            .rev()
            .find(|e| e.target.starts_with("peer:BadName::"))
            .expect("sanitized peer entry");
        assert!(!sample.level.contains('\n'));
        assert!(!sample.target.contains('\r'));
        assert!(!sample.message.contains('\x07'));
        assert!(!sample.location.as_deref().unwrap_or("").contains('\n'));
    }
}
