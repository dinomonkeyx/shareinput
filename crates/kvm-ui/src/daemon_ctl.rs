//! Cross-platform daemon lifecycle controller for **shareinput** by dinomonkeyx (Chiranjeeb Das).
//! * **Windows (single standalone `.exe`):** Starts/stops/restarts the embedded `kvm-daemon`
//!   thread cleanly in-process and frees all UDP/TCP ports immediately.
//! * **Linux (AppImage / tarball / standalone):** Starts/stops/restarts `kvm-daemon`
//!   (locating the sibling binary inside the AppImage or release folder, falling back to
//!   `PATH` or `systemctl --user`).

use kvm_proto::ipc::DaemonRequest;
#[cfg(windows)]
use kvm_proto::ipc::DaemonResponse;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::thread::JoinHandle;
use tokio::sync::mpsc::UnboundedSender;

#[cfg(windows)]
type InProcTx = UnboundedSender<(
    DaemonRequest,
    std::sync::mpsc::Sender<Result<DaemonResponse, String>>,
)>;

#[cfg(windows)]
struct EmbeddedSlot {
    stop_flag: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
    tx: Option<InProcTx>,
    startup_err: Option<String>,
}

#[cfg(windows)]
pub struct DaemonController {
    slot: Arc<Mutex<EmbeddedSlot>>,
    resp_tx: std::sync::mpsc::Sender<Result<DaemonResponse, String>>,
    intentionally_stopped: bool,
}

#[cfg(windows)]
impl DaemonController {
    /// Creates the controller, starts the embedded daemon immediately, and spawns
    /// the request relay bridging UI requests into whichever daemon instance is live.
    pub fn new_and_start() -> (
        Self,
        UnboundedSender<DaemonRequest>,
        std::sync::mpsc::Receiver<Result<DaemonResponse, String>>,
    ) {
        let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel::<DaemonRequest>();
        let (resp_tx, resp_rx) = std::sync::mpsc::channel::<Result<DaemonResponse, String>>();
        let slot = Arc::new(Mutex::new(EmbeddedSlot {
            stop_flag: None,
            handle: None,
            tx: None,
            startup_err: None,
        }));

        let slot_relay = Arc::clone(&slot);
        let resp_relay = resp_tx.clone();
        let _ = std::thread::Builder::new()
            .name("shareinput-inproc-relay".into())
            .spawn(move || {
                while let Some(req) = req_rx.blocking_recv() {
                    let target = slot_relay.lock().ok().and_then(|g| g.tx.clone());
                    let Some(tx) = target else {
                        // Daemon is stopped; don't spam error on background status polls.
                        if !matches!(
                            req,
                            DaemonRequest::GetStatus
                                | DaemonRequest::GetDiagnostics
                                | DaemonRequest::GetLogs { .. }
                        ) {
                            let msg = slot_relay
                                .lock()
                                .ok()
                                .and_then(|g| g.startup_err.clone())
                                .unwrap_or_else(|| {
                                    "shareinput daemon is stopped — click Start Daemon".to_owned()
                                });
                            let _ = resp_relay.send(Err(msg));
                        }
                        continue;
                    };
                    if tx.send((req, resp_relay.clone())).is_err() {
                        let msg = slot_relay
                            .lock()
                            .ok()
                            .and_then(|g| g.startup_err.clone())
                            .unwrap_or_else(|| "shareinput daemon stopped".to_owned());
                        let _ = resp_relay.send(Err(msg));
                    }
                }
            });

        let mut ctl = Self {
            slot,
            resp_tx,
            intentionally_stopped: false,
        };
        let _ = ctl.start();
        (ctl, req_tx, resp_rx)
    }

    pub fn is_running(&self) -> bool {
        self.slot
            .lock()
            .ok()
            .is_some_and(|g| g.tx.is_some() && g.handle.as_ref().is_some_and(|h| !h.is_finished()))
    }

    pub fn intentionally_stopped(&self) -> bool {
        self.intentionally_stopped
    }

    pub fn last_startup_error(&self) -> Option<String> {
        self.slot.lock().ok().and_then(|g| g.startup_err.clone())
    }

    pub fn start(&mut self) -> Result<String, String> {
        if self.is_running() {
            self.intentionally_stopped = false;
            return Ok("Daemon is already running.".to_owned());
        }
        // Reap any finished prior thread cleanly before re-binding UDP/TCP ports.
        self.stop_inner();

        let (inproc_tx, inproc_rx) = tokio::sync::mpsc::unbounded_channel();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let flag_for_thread = Arc::clone(&stop_flag);
        let slot_for_thread = Arc::clone(&self.slot);
        let handle = std::thread::Builder::new()
            .name("shareinput-daemon".into())
            .spawn(move || {
                if let Err(err) = kvm_daemon::run_daemon_inproc(flag_for_thread, inproc_rx) {
                    let msg = err.to_string();
                    tracing::error!(error = %msg, "embedded shareinput daemon exited with error");
                    if let Ok(mut g) = slot_for_thread.lock() {
                        g.startup_err = Some(msg);
                        g.tx = None;
                    }
                } else if let Ok(mut g) = slot_for_thread.lock() {
                    g.tx = None;
                }
            })
            .map_err(|e| format!("failed to spawn daemon thread: {e}"))?;

        if let Ok(mut g) = self.slot.lock() {
            g.stop_flag = Some(stop_flag);
            g.handle = Some(handle);
            g.tx = Some(inproc_tx);
            g.startup_err = None;
        }
        self.intentionally_stopped = false;
        let _ = self.resp_tx;
        Ok("Daemon started.".to_owned())
    }

    pub fn stop(&mut self) -> Result<String, String> {
        self.intentionally_stopped = true;
        self.stop_inner();
        Ok("Daemon stopped.".to_owned())
    }

    pub fn restart(&mut self) -> Result<String, String> {
        self.stop_inner();
        std::thread::sleep(std::time::Duration::from_millis(120));
        self.start().map(|_| "Daemon restarted.".to_owned())
    }

    fn stop_inner(&mut self) {
        let (flag, handle) = match self.slot.lock() {
            Ok(mut g) => {
                g.tx = None;
                (g.stop_flag.take(), g.handle.take())
            }
            Err(_) => return,
        };
        if let Some(f) = flag {
            f.store(true, Ordering::Release);
        }
        if let Some(h) = handle {
            let _ = h.join();
        }
    }

    pub fn shutdown_on_exit(&mut self) {
        self.stop_inner();
    }
}

#[cfg(not(windows))]
pub struct DaemonController {
    child: Option<std::process::Child>,
    spawned_by_us: bool,
    intentionally_stopped: bool,
}

#[cfg(not(windows))]
impl DaemonController {
    pub fn new() -> Self {
        Self {
            child: None,
            spawned_by_us: false,
            intentionally_stopped: false,
        }
    }

    fn find_daemon_binary() -> Option<std::path::PathBuf> {
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let sibling = dir.join("kvm-daemon");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
        // Fall back to PATH lookup via `which`.
        let out = std::process::Command::new("which")
            .arg("kvm-daemon")
            .output()
            .ok()?;
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !p.is_empty() {
                return Some(std::path::PathBuf::from(p));
            }
        }
        None
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(ch) = self.child.as_mut() {
            match ch.try_wait() {
                Ok(None) => return true,
                _ => {
                    self.child = None;
                }
            }
        }
        std::process::Command::new("pgrep")
            .args(["-x", "kvm-daemon"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    pub fn intentionally_stopped(&self) -> bool {
        self.intentionally_stopped
    }

    pub fn start(&mut self) -> Result<String, String> {
        if self.is_running() {
            self.intentionally_stopped = false;
            return Ok("Daemon is already running.".to_owned());
        }
        // Write daemon logs to a user-private 0700 directory with O_NOFOLLOW (never world-writable /tmp).
        let log_file = {
            let log_dir = std::env::var_os("XDG_STATE_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from)
                })
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/state"))
                })
                .map(|b| b.join("shareinput").join("logs"));
            log_dir.and_then(|dir| {
                std::fs::create_dir_all(&dir).ok()?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                    let path = dir.join("daemon.log");
                    if path
                        .symlink_metadata()
                        .is_ok_and(|m| m.file_type().is_symlink())
                    {
                        return None;
                    }
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .mode(0o600)
                        .open(path)
                        .ok()
                }
                #[cfg(not(unix))]
                {
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(dir.join("daemon.log"))
                        .ok()
                }
            })
        };

        if let Some(bin) = Self::find_daemon_binary() {
            let mut cmd = std::process::Command::new(&bin);
            if let Some(f) = log_file {
                let err_f = f.try_clone().ok();
                cmd.stdout(std::process::Stdio::from(f));
                if let Some(ef) = err_f {
                    cmd.stderr(std::process::Stdio::from(ef));
                }
            } else {
                cmd.stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
            }
            let child = cmd
                .spawn()
                .map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
            self.child = Some(child);
            self.spawned_by_us = true;
            self.intentionally_stopped = false;
            // Give the daemon a brief moment to bind IPC socket & UDP/TCP ports.
            std::thread::sleep(std::time::Duration::from_millis(200));
            return Ok(format!("Daemon started ({}).", bin.display()));
        }

        // Optional fallback to OS user service manager if installed without sibling binary.
        #[cfg(target_os = "linux")]
        let status = std::process::Command::new("systemctl")
            .args(["--user", "start", "lan-kvm.service"])
            .status();
        #[cfg(target_os = "macos")]
        let status = std::process::Command::new("launchctl")
            .args(["start", kvm_proto::APP_ID])
            .status();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let status: std::io::Result<std::process::ExitStatus> =
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no service manager"));
        if status.is_ok_and(|s| s.success()) {
            self.intentionally_stopped = false;
            return Ok("Daemon started via user service manager.".to_owned());
        }
        Err("could not locate kvm-daemon binary (place kvm-daemon beside kvm-ui or use AppImage)".to_owned())
    }

    pub fn stop(&mut self, ipc_tx: &UnboundedSender<DaemonRequest>) -> Result<String, String> {
        self.intentionally_stopped = true;
        // 1. Ask daemon to gracefully release inputs and unbind sockets over IPC.
        let _ = ipc_tx.send(DaemonRequest::Shutdown);

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1200);
        while std::time::Instant::now() < deadline {
            if !self.is_running() {
                return Ok("Daemon stopped.".to_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(60));
        }

        // 2. Fallback: terminate our spawned child or any external `kvm-daemon` process.
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        } else {
            let _ = std::process::Command::new("pkill")
                .args(["-TERM", "-x", "kvm-daemon"])
                .status();
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Ok("Daemon stopped.".to_owned())
    }

    pub fn restart(&mut self, ipc_tx: &UnboundedSender<DaemonRequest>) -> Result<String, String> {
        let _ = self.stop(ipc_tx);
        std::thread::sleep(std::time::Duration::from_millis(150));
        self.start().map(|_| "Daemon restarted.".to_owned())
    }

    pub fn shutdown_on_exit(&mut self) {
        if self.spawned_by_us
            && let Some(mut ch) = self.child.take()
        {
            // Send graceful SIGTERM first so daemon calls `release_all()` before exiting.
            let pid = ch.id().to_string();
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid])
                .status();
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(800);
            while std::time::Instant::now() < deadline {
                if let Ok(Some(_)) = ch.try_wait() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(40));
            }
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }
}
