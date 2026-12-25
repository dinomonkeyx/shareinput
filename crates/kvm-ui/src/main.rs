#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! shareinput — thin native system-tray + on-demand `eframe` UI by dinomonkeyx (Chiranjeeb Das).
//! On Windows, automatically embeds `kvm-daemon` in-process so `kvm-ui.exe` works
//! as a single standalone executable with full Start/Stop/Restart daemon control.

mod autostart;
mod daemon_ctl;
mod icon;
#[cfg(not(windows))]
mod ipc_client;
mod priority;
mod privilege;
mod views;

use daemon_ctl::DaemonController;
use eframe::egui;
use kvm_proto::ipc::{DaemonRequest, DaemonResponse};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedSender;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use views::{render_main_view, ActiveTab, DaemonAction, UiState};

enum TrayAction {
    Menu(tray_icon::menu::MenuId),
    ToggleWindow,
}

struct KvmUiApp {
    state: UiState,
    daemon: DaemonController,
    instance_guard: Option<kvm_os::single_instance::SingleInstanceGuard>,
    ipc_tx: UnboundedSender<DaemonRequest>,
    ipc_rx: std::sync::mpsc::Receiver<Result<DaemonResponse, String>>,
    tray_rx: std::sync::mpsc::Receiver<TrayAction>,
    last_poll: Instant,
    last_diag_poll: Instant,
    last_log_poll: Instant,
    last_daemon_check: Instant,
    last_prompted_session_id: Option<String>,
    elevate_rx: Option<std::sync::mpsc::Receiver<Result<String, String>>>,
    applied_high_priority: bool,
    window_visible: bool,
    allow_exit: bool,
    tray_available: bool,
    tray_show_id: tray_icon::menu::MenuId,
    tray_hide_id: tray_icon::menu::MenuId,
    tray_daemon_start_id: tray_icon::menu::MenuId,
    tray_daemon_stop_id: tray_icon::menu::MenuId,
    tray_lock_id: tray_icon::menu::MenuId,
    tray_release_id: tray_icon::menu::MenuId,
    tray_pause_id: tray_icon::menu::MenuId,
    tray_quit_id: tray_icon::menu::MenuId,
}

impl KvmUiApp {
    fn send_req(&self, req: DaemonRequest) {
        let _ = self.ipc_tx.send(req);
    }

    fn execute_daemon_action(&mut self, action: DaemonAction) {
        let res = match action {
            DaemonAction::Start => self.daemon.start(),
            DaemonAction::Stop => {
                #[cfg(windows)]
                {
                    self.daemon.stop()
                }
                #[cfg(not(windows))]
                {
                    self.daemon.stop(&self.ipc_tx)
                }
            }
            DaemonAction::Restart => {
                #[cfg(windows)]
                {
                    self.daemon.restart()
                }
                #[cfg(not(windows))]
                {
                    self.daemon.restart(&self.ipc_tx)
                }
            }
        };

        match res {
            Ok(msg) => {
                self.state.status_toast = Some((msg, Instant::now()));
                self.state.last_error = None;
                match action {
                    DaemonAction::Stop => {
                        self.state.daemon_running = false;
                        self.state.status = None;
                        self.state.diagnostics = None;
                    }
                    DaemonAction::Start | DaemonAction::Restart => {
                        self.state.daemon_running = self.daemon.is_running();
                        self.send_req(DaemonRequest::GetStatus);
                        self.send_req(DaemonRequest::GetDiagnostics);
                    }
                }
            }
            Err(err) => {
                self.state.last_error = Some(err);
                self.state.daemon_running = self.daemon.is_running();
            }
        }
        self.last_daemon_check = Instant::now();
    }

    fn drain_ipc(&mut self) {
        while let Ok(res) = self.ipc_rx.try_recv() {
            match res {
                Ok(DaemonResponse::Status(mut status)) => {
                    if status.config.high_priority_mode != self.applied_high_priority {
                        self.applied_high_priority = status.config.high_priority_mode;
                        priority::apply_ui_priority(self.applied_high_priority);
                    }
                    let preserve_layout = self
                        .state
                        .last_layout_drop
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(800));
                    if preserve_layout && let Some(prev) = &self.state.status {
                        for peer in &mut status.peers {
                            if let Some(old) =
                                prev.peers.iter().find(|p| p.peer_id == peer.peer_id)
                            {
                                peer.layout_x = old.layout_x;
                                peer.layout_y = old.layout_y;
                            }
                        }
                    }
                    self.state.status = Some(status);
                    self.state.daemon_running = true;
                    self.state.last_error = None;
                }
                Ok(DaemonResponse::Diagnostics(diag)) => {
                    self.state.diagnostics = Some(diag);
                }
                Ok(DaemonResponse::Logs {
                    entries,
                    latest_seq,
                }) => {
                    self.state.latest_log_seq = self.state.latest_log_seq.max(latest_seq);
                    for entry in entries {
                        self.state.logs.push(entry);
                    }
                    if self.state.logs.len() > 2000 {
                        let overflow = self.state.logs.len() - 2000;
                        self.state.logs.drain(0..overflow);
                    }
                }
                Ok(DaemonResponse::PairingStarted(info)) => {
                    if let Some(st) = self.state.status.as_mut() {
                        st.pairing_session = Some(info);
                    }
                    self.state.last_error = None;
                }
                Ok(DaemonResponse::Ok { message }) => {
                    self.state.last_error = None;
                    if message == "logs cleared" {
                        self.state.logs.clear();
                        self.state.latest_log_seq = 0;
                    } else if message == "daemon stopping" {
                        self.state.daemon_running = false;
                        self.state.status = None;
                        self.state.diagnostics = None;
                    } else {
                        self.state.status_toast = Some((message, Instant::now()));
                        self.send_req(DaemonRequest::GetStatus);
                    }
                }
                Ok(DaemonResponse::Error { message }) => {
                    self.state.last_error = Some(message);
                }
                Err(err) => {
                    // Suppress noisy connection errors when the user intentionally stopped the daemon.
                    if self.daemon.intentionally_stopped() {
                        self.state.daemon_running = false;
                        self.state.status = None;
                        continue;
                    }
                    #[cfg(windows)]
                    if let Some(startup) = self.daemon.last_startup_error() {
                        self.state.daemon_running = false;
                        self.state.last_error = Some(format!("{err} ({startup})"));
                        continue;
                    }
                    self.state.last_error = Some(err);
                }
            }
        }
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.window_visible = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        if self.state.daemon_running {
            self.send_req(DaemonRequest::GetStatus);
            self.send_req(DaemonRequest::GetDiagnostics);
        }
    }

    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        self.window_visible = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }

    fn handle_tray_events(&mut self, ctx: &egui::Context) {
        while let Ok(action) = self.tray_rx.try_recv() {
            match action {
                TrayAction::ToggleWindow => {
                    if self.window_visible {
                        self.hide_to_tray(ctx);
                    } else {
                        self.show_window(ctx);
                    }
                }
                TrayAction::Menu(id) => {
                    if id == self.tray_show_id {
                        self.show_window(ctx);
                    } else if id == self.tray_hide_id {
                        self.hide_to_tray(ctx);
                    } else if id == self.tray_daemon_start_id {
                        self.execute_daemon_action(DaemonAction::Start);
                    } else if id == self.tray_daemon_stop_id {
                        self.execute_daemon_action(DaemonAction::Stop);
                    } else if id == self.tray_lock_id {
                        self.send_req(DaemonRequest::ToggleScreenLock);
                    } else if id == self.tray_release_id {
                        self.send_req(DaemonRequest::ReleaseAllNow);
                    } else if id == self.tray_pause_id {
                        let currently_paused =
                            self.state.status.as_ref().is_some_and(|s| s.paused);
                        self.send_req(DaemonRequest::SetPaused {
                            paused: !currently_paused,
                        });
                    } else if id == self.tray_quit_id {
                        self.allow_exit = true;
                        let _ = self.ipc_tx.send(DaemonRequest::Shutdown);
                        self.daemon.shutdown_on_exit();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        std::process::exit(0);
                    }
                }
            }
        }
    }
}

impl Drop for KvmUiApp {
    fn drop(&mut self) {
        self.daemon.shutdown_on_exit();
    }
}

impl eframe::App for KvmUiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_ipc();
        self.handle_tray_events(&ctx);

        if let Some(action) = self.state.pending_daemon_action.take() {
            self.execute_daemon_action(action);
        }

        if self.state.pending_elevate_request {
            self.state.pending_elevate_request = false;
            if self.elevate_rx.is_none() {
                // Release single-instance lock before spawning the elevated relaunch so the
                // child acquires it immediately without deadlocking; re-acquire on failure.
                drop(self.instance_guard.take());
                #[cfg(windows)]
                {
                    match privilege::relaunch_elevated() {
                        Ok(msg) => {
                            self.state.status_toast = Some((msg, Instant::now()));
                            self.allow_exit = true;
                            self.daemon.shutdown_on_exit();
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            return;
                        }
                        Err(err) => {
                            self.instance_guard =
                                kvm_os::single_instance::SingleInstanceGuard::try_acquire_wait(
                                    "ui",
                                    Duration::from_millis(500),
                                );
                            self.state.last_error = Some(err);
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    // Run pkexec / osascript on a worker thread so the window stays open
                    // and responsive until the user enters their password and auth succeeds.
                    let (tx, rx) = std::sync::mpsc::channel();
                    let wake_ctx = ctx.clone();
                    self.elevate_rx = Some(rx);
                    self.state.status_toast = Some((
                        "Waiting for administrator/root password prompt…".to_owned(),
                        Instant::now(),
                    ));
                    std::thread::spawn(move || {
                        let res = privilege::relaunch_elevated();
                        let _ = tx.send(res);
                        wake_ctx.request_repaint();
                    });
                }
            }
        }

        if let Some(rx) = &self.elevate_rx {
            match rx.try_recv() {
                Ok(Ok(msg)) => {
                    self.elevate_rx = None;
                    self.state.status_toast = Some((msg, Instant::now()));
                    self.allow_exit = true;
                    self.daemon.shutdown_on_exit();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
                Ok(Err(err)) => {
                    self.elevate_rx = None;
                    self.instance_guard =
                        kvm_os::single_instance::SingleInstanceGuard::try_acquire_wait(
                            "ui",
                            Duration::from_millis(500),
                        );
                    self.state.last_error = Some(err);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.elevate_rx = None;
                    self.instance_guard =
                        kvm_os::single_instance::SingleInstanceGuard::try_acquire_wait(
                            "ui",
                            Duration::from_millis(500),
                        );
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }

        // Close button (×) hides shareinput to the system tray when available;
        // if no tray icon exists (e.g. root mode where user D-Bus rejects UID 0), exit cleanly.
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_exit {
            if self.tray_available {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.hide_to_tray(&ctx);
            } else {
                self.allow_exit = true;
                self.daemon.shutdown_on_exit();
            }
        }

        if self.state.request_hide_to_tray {
            self.state.request_hide_to_tray = false;
            if self.tray_available {
                self.hide_to_tray(&ctx);
            } else {
                self.state.status_toast = Some((
                    "System tray unavailable in this session (e.g. running as root).".to_owned(),
                    Instant::now(),
                ));
            }
        }

        // Periodically refresh daemon running state (lightweight, every 2s).
        if self.last_daemon_check.elapsed() >= Duration::from_secs(2) {
            self.last_daemon_check = Instant::now();
            self.state.daemon_running = self.daemon.is_running();
            if !self.state.daemon_running && self.daemon.intentionally_stopped() {
                self.state.status = None;
                self.state.diagnostics = None;
            }
        }

        // Bring window forward & request attention whenever a NEW incoming request arrives
        // (even if the window was hidden in the tray, minimized, or behind another window).
        let incoming_session_id = self
            .state
            .status
            .as_ref()
            .and_then(|s| s.pairing_session.as_ref())
            .filter(|p| p.active && p.is_incoming && p.direct_accept)
            .map(|p| p.session_id.clone());
        if let Some(sid) = incoming_session_id {
            if self.last_prompted_session_id.as_deref() != Some(sid.as_str()) {
                self.last_prompted_session_id = Some(sid);
                self.show_window(&ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Critical,
                ));
            }
        } else {
            self.last_prompted_session_id = None;
        }

        // Adaptive low-overhead polling honoring user's `stats_polling_ms` setting (`0` = manual).
        let cfg_poll_ms = self
            .state
            .status
            .as_ref()
            .map(|s| s.config.stats_polling_ms)
            .unwrap_or(500);
        let focused = self.window_visible && ctx.input(|i| i.focused);
        let poll_interval = if cfg_poll_ms == 0 {
            None
        } else if focused {
            Some(Duration::from_millis(u64::from(cfg_poll_ms.max(100))))
        } else if self.window_visible {
            Some(Duration::from_millis(u64::from(cfg_poll_ms.max(1000))))
        } else {
            Some(Duration::from_millis(4000))
        };
        let repaint_interval = if focused {
            Duration::from_millis(u64::from(if cfg_poll_ms == 0 { 1000 } else { cfg_poll_ms.max(200) }))
        } else if self.window_visible {
            Duration::from_millis(1500)
        } else {
            Duration::from_millis(2000)
        };

        if let Some(interval) = poll_interval
            && self.state.daemon_running
            && self.last_poll.elapsed() >= interval
        {
            self.last_poll = Instant::now();
            self.send_req(DaemonRequest::GetStatus);
        }

        if self.window_visible {
            if self.state.daemon_running
                && self.state.active_tab == ActiveTab::Dashboard
                && self.last_diag_poll.elapsed() >= Duration::from_secs(3)
            {
                self.last_diag_poll = Instant::now();
                self.send_req(DaemonRequest::GetDiagnostics);
            }
            if self.state.daemon_running
                && self.state.active_tab == ActiveTab::Logs
                && self.last_log_poll.elapsed() >= Duration::from_secs(1)
            {
                self.last_log_poll = Instant::now();
                self.send_req(DaemonRequest::GetLogs {
                    since_seq: self.state.latest_log_seq,
                });
            }

            let tx = self.ipc_tx.clone();
            let send = move |req: DaemonRequest| {
                let _ = tx.send(req);
            };
            egui::CentralPanel::default().show(ui, |ui| {
                render_main_view(ui, &mut self.state, &send);
            });
        }

        ctx.request_repaint_after(repaint_interval);
    }
}

/// Window & tray icons are rendered procedurally via `crate::icon`.

/// Installs `~/.local/share/icons/hicolor/...` and `~/.local/share/applications/com.dinomonkeyx.shareinput.desktop`
/// so Wayland taskbars/docks (KDE Plasma, GNOME, Hyprland) display our real brand icon immediately.
#[cfg(target_os = "linux")]
fn install_linux_desktop_and_icons() {
    const ICON_SVG: &[u8] = include_bytes!("../../../assets/shareinput.svg");
    const ICON_PNG_64: &[u8] = include_bytes!("../../../assets/shareinput-64.png");
    const ICON_PNG_256: &[u8] = include_bytes!("../../../assets/shareinput.png");

    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share")));
    let Some(base) = data_home else {
        return;
    };

    let svg_dir = base.join("icons/hicolor/scalable/apps");
    let png64_dir = base.join("icons/hicolor/64x64/apps");
    let png256_dir = base.join("icons/hicolor/256x256/apps");
    let apps_dir = base.join("applications");

    let _ = std::fs::create_dir_all(&svg_dir);
    let _ = std::fs::create_dir_all(&png64_dir);
    let _ = std::fs::create_dir_all(&png256_dir);
    let _ = std::fs::create_dir_all(&apps_dir);

    let svg_path = svg_dir.join(format!("{}.svg", kvm_proto::APP_ID));
    let png64_path = png64_dir.join(format!("{}.png", kvm_proto::APP_ID));
    let png256_path = png256_dir.join(format!("{}.png", kvm_proto::APP_ID));
    let mut updated_icon = false;
    if std::fs::read(&svg_path).ok().as_deref() != Some(ICON_SVG) {
        let _ = std::fs::write(&svg_path, ICON_SVG);
        updated_icon = true;
    }
    if std::fs::read(&png64_path).ok().as_deref() != Some(ICON_PNG_64) {
        let _ = std::fs::write(&png64_path, ICON_PNG_64);
        updated_icon = true;
    }
    if std::fs::read(&png256_path).ok().as_deref() != Some(ICON_PNG_256) {
        let _ = std::fs::write(&png256_path, ICON_PNG_256);
        updated_icon = true;
    }

    // Remove stale typo desktop entry from earlier builds.
    let stale_typo = apps_dir.join("com.dinomonekeyx.shareinput.desktop");
    if stale_typo.exists() {
        let _ = std::fs::remove_file(&stale_typo);
    }

    let exec_path = std::env::var_os("APPIMAGE")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::current_exe().ok())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "kvm-ui".to_owned());

    let desktop_content = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=shareinput\n\
         GenericName=LAN KVM Input Sharing\n\
         Comment=Low-latency LAN keyboard, mouse, and clipboard sharing by dinomonkeyx (Chiranjeeb Das)\n\
         Exec=\"{exec_path}\"\n\
         Icon={}\n\
         Terminal=false\n\
         Categories=Network;\n\
         StartupWMClass={}\n\
         X-GNOME-UsesNotifications=true\n",
        kvm_proto::APP_ID,
        kvm_proto::APP_ID,
    );

    let desktop_file = apps_dir.join(format!("{}.desktop", kvm_proto::APP_ID));
    let existing = std::fs::read_to_string(&desktop_file).unwrap_or_default();
    if existing != desktop_content {
        let _ = std::fs::write(&desktop_file, &desktop_content);
        updated_icon = true;
    }

    if updated_icon {
        let _ = std::process::Command::new("gtk-update-icon-cache")
            .args(["-f", "-t"])
            .arg(base.join("icons/hicolor"))
            .output();
        let _ = std::process::Command::new("update-desktop-database")
            .arg(&apps_dir)
            .output();
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        let startup_cfg = kvm_daemon::config::load_config();
        let initial_filter =
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                let lvl = if startup_cfg.logging_enabled {
                    startup_cfg.log_level.as_str()
                } else {
                    "off"
                };
                kvm_daemon::log_buffer::build_env_filter(lvl)
            });
        let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(initial_filter);
        kvm_daemon::log_buffer::register_filter_reload_handle(reload_handle);
        tracing_subscriber::registry()
            .with(filter_layer)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_file(true)
                    .with_line_number(true)
                    .with_thread_names(true),
            )
            .with(kvm_daemon::log_buffer::InAppLogLayer)
            .init();
    }
    #[cfg(not(windows))]
    {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

    let start_minimized = std::env::args().any(|a| a == "--minimized" || a == "--autostart");
    let relaunch_replace = std::env::args().any(|a| a == "--relaunch-replace");

    // Prevent duplicate ShareInput UI instances (crash-safe kernel mutex on Windows, flock on Unix).
    let instance_guard = if relaunch_replace {
        kvm_os::single_instance::SingleInstanceGuard::try_acquire_wait(
            "ui",
            Duration::from_secs(5),
        )
    } else {
        kvm_os::single_instance::SingleInstanceGuard::try_acquire("ui")
    };
    let Some(instance_guard) = instance_guard else {
        tracing::warn!("shareinput UI is already running; exiting duplicate instance");
        #[cfg(windows)]
        kvm_os::single_instance::show_already_running_notice();
        #[cfg(not(windows))]
        eprintln!("shareinput is already running. Check the system tray or existing window.");
        return Ok(());
    };
    let mut instance_guard = Some(instance_guard);

    #[cfg(target_os = "linux")]
    if !privilege::is_elevated() {
        install_linux_desktop_and_icons();
    }

    let menu = Menu::new();
    let item_show = MenuItem::new("Open shareinput", true, None);
    let item_hide = MenuItem::new("Hide to Tray", true, None);
    let sep1 = PredefinedMenuItem::separator();
    let item_daemon_start = MenuItem::new("Start Daemon", true, None);
    let item_daemon_stop = MenuItem::new("Stop Daemon", true, None);
    let sep2 = PredefinedMenuItem::separator();
    let item_lock = MenuItem::new("Lock / Unlock Screen (ScrollLock)", true, None);
    let item_pause = MenuItem::new("Pause / Resume Input", true, None);
    let item_release = MenuItem::new("Return to Local (Panic Release)", true, None);
    let sep3 = PredefinedMenuItem::separator();
    let item_quit = MenuItem::new("Quit shareinput", true, None);
    let tray_show_id = item_show.id().clone();
    let tray_hide_id = item_hide.id().clone();
    let tray_daemon_start_id = item_daemon_start.id().clone();
    let tray_daemon_stop_id = item_daemon_stop.id().clone();
    let tray_lock_id = item_lock.id().clone();
    let tray_pause_id = item_pause.id().clone();
    let tray_release_id = item_release.id().clone();
    let tray_quit_id = item_quit.id().clone();
    menu.append_items(&[
        &item_show,
        &item_hide,
        &sep1,
        &item_daemon_start,
        &item_daemon_stop,
        &sep2,
        &item_lock,
        &item_pause,
        &item_release,
        &sep3,
        &item_quit,
    ])?;

    let _tray = match icon::tray_icon() {
        Ok(icon) => match TrayIconBuilder::new()
            .with_tooltip("shareinput — LAN KVM by dinomonkeyx (Chiranjeeb Das)")
            .with_icon(icon)
            .with_menu(Box::new(menu))
            .build()
        {
            Ok(t) => Some(t),
            Err(err) => {
                tracing::warn!(
                    ?err,
                    "system tray icon unavailable (expected when running as root over user D-Bus); continuing without tray"
                );
                None
            }
        },
        Err(err) => {
            tracing::warn!(?err, "failed to render tray icon; continuing without tray");
            None
        }
    };
    let tray_available = _tray.is_some();
    let initial_visible = !start_minimized || !tray_available;

    #[cfg(windows)]
    let (daemon, ipc_tx, ipc_rx) = DaemonController::new_and_start();

    #[cfg(not(windows))]
    let (mut daemon, ipc_tx, ipc_rx) = {
        let mut ctl = DaemonController::new();
        // Auto-start daemon if none is already running (convenient for direct binary launch).
        if !ctl.is_running() {
            let _ = ctl.start();
        }
        let (tx, rx) = ipc_client::spawn_ipc_bridge();
        (ctl, tx, rx)
    };

    let initially_running = daemon.is_running();
    if initially_running {
        let _ = ipc_tx.send(DaemonRequest::GetStatus);
        let _ = ipc_tx.send(DaemonRequest::GetDiagnostics);
    }

    #[cfg(windows)]
    let wgpu_options = {
        use eframe::{egui_wgpu, wgpu};
        let mut cfg = eframe::WgpuConfiguration::default();
        if let egui_wgpu::WgpuSetup::CreateNew(ref mut create_new) = cfg.wgpu_setup {
            create_new.instance_descriptor.backends = if std::env::var_os("WGPU_BACKEND").is_some()
            {
                wgpu::Backends::from_env().unwrap_or(wgpu::Backends::DX12)
            } else {
                wgpu::Backends::DX12
            };
            create_new.power_preference = wgpu::PowerPreference::HighPerformance;
        }
        cfg
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(kvm_proto::APP_NAME)
            .with_app_id(kvm_proto::APP_ID)
            .with_icon(icon::window_icon())
            .with_inner_size([920.0, 660.0])
            .with_min_inner_size([680.0, 480.0])
            .with_visible(initial_visible),
        #[cfg(windows)]
        wgpu_options,
        ..Default::default()
    };

    eframe::run_native(
        kvm_proto::APP_NAME,
        options,
        Box::new(move |cc| {
            // Crisp, compact, minimal-overhead layout spacing so nothing clips or overflows.
            cc.egui_ctx.all_styles_mut(|style| {
                style.spacing.item_spacing = egui::vec2(6.0, 4.0);
                style.spacing.button_padding = egui::vec2(7.0, 3.5);
                style.spacing.window_margin = egui::Margin::same(10);
                style.wrap_mode = Some(egui::TextWrapMode::Wrap);
            });
            let (tray_tx, tray_rx) = std::sync::mpsc::channel::<TrayAction>();
            // Push-based event handlers wake egui IMMEDIATELY even while hidden to tray!
            let ctx_menu = cc.egui_ctx.clone();
            let tx_menu = tray_tx.clone();
            MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |ev: MenuEvent| {
                let _ = tx_menu.send(TrayAction::Menu(ev.id));
                ctx_menu.request_repaint();
            })));
            let ctx_icon = cc.egui_ctx.clone();
            TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = ev
                {
                    let _ = tray_tx.send(TrayAction::ToggleWindow);
                    ctx_icon.request_repaint();
                }
            }));

            let now = Instant::now();
            let state = UiState {
                daemon_running: initially_running,
                ..Default::default()
            };
            Ok(Box::new(KvmUiApp {
                state,
                daemon,
                instance_guard: instance_guard.take(),
                ipc_tx,
                ipc_rx,
                tray_rx,
                last_poll: now,
                last_diag_poll: now,
                last_log_poll: now - Duration::from_secs(2),
                last_daemon_check: now,
                last_prompted_session_id: None,
                elevate_rx: None,
                applied_high_priority: false,
                window_visible: initial_visible,
                allow_exit: false,
                tray_available,
                tray_show_id,
                tray_hide_id,
                tray_daemon_start_id,
                tray_daemon_stop_id,
                tray_lock_id,
                tray_release_id,
                tray_pause_id,
                tray_quit_id,
            }))
        }),
    )?;

    Ok(())
}
