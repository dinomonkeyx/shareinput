//! Native `egui` views for **shareinput** by dinomonkeyx (Chiranjeeb Das):
//! * Dashboard with live stats, usermode badge, firewall/permission checks & one-click setup
//! * Interactive 3x3 extend-input monitor layout canvas with Scroll Lock screen lock
//! * Paired peers table with Default, Autoconnect, Connect/Disconnect & permissions
//! * One-click Verify & Accept connection flow (plus optional 6-digit PIN fallback)
//! * Live bounded in-app Logs viewer with level filters
//! * Settings (remember connections, autoconnect, Scroll Lock, firewall, autostart, About)

use eframe::egui::{self, Color32, Sense, Stroke, Vec2};
use kvm_proto::ipc::{
    CheckStatus, ConnectionState, DaemonRequest, DaemonStatus, FirewallException, FirewallProtocol,
    LogEntry, OperatingMode, PeerInfo, ScreenEdge, SystemDiagnostics,
};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonAction {
    Start,
    Stop,
    Restart,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    #[default]
    Dashboard,
    Layout,
    Peers,
    Pairing,
    Logs,
    Settings,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum LogFilter {
    #[default]
    All,
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

pub struct UiState {
    pub active_tab: ActiveTab,
    pub status: Option<DaemonStatus>,
    pub diagnostics: Option<SystemDiagnostics>,
    pub logs: Vec<LogEntry>,
    pub latest_log_seq: u64,
    pub log_filter: LogFilter,
    pub last_error: Option<String>,
    pub status_toast: Option<(String, Instant)>,
    pub join_address: String,
    pub join_port: String,
    pub join_pin: String,
    pub selected_layout_peer_id: Option<String>,
    pub last_layout_drop: Option<Instant>,
    pub autostart_enabled: bool,
    pub autostart_minimized: bool,
    pub autostart_msg: Option<String>,
    pub request_hide_to_tray: bool,
    pub daemon_running: bool,
    pub pending_daemon_action: Option<DaemonAction>,
    pub new_exc_label: String,
    pub new_exc_cidr: String,
    pub new_exc_port: String,
    pub new_exc_proto: FirewallProtocol,
    pub exc_error: Option<String>,
    pub pending_fw_confirm: Option<Vec<FirewallException>>,
    pub port_in_buf: String,
    pub port_disc_buf: String,
    pub port_ctrl_buf: String,
    pub port_mdns_buf: String,
    pub ports_initialized: bool,
    /// User clicked "Run as Admin" / "Elevate".
    pub pending_elevate_request: bool,
    /// Extra empty border cells expanded around the dynamic layout grid.
    pub layout_extra_padding: i32,
    /// Zoom scale for the expandable multi-PC layout canvas.
    pub layout_zoom: f32,
    /// Permanent permissions setup confirmation modal state.
    pub pending_perm_modal: bool,
    pub perm_include_uinput_or_task: bool,
    pub perm_trust_local_cert: bool,
    /// Revert all system changes confirmation modal state.
    pub pending_revert_all_modal: bool,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            active_tab: ActiveTab::Dashboard,
            status: None,
            diagnostics: None,
            logs: Vec::new(),
            latest_log_seq: 0,
            log_filter: LogFilter::All,
            last_error: None,
            status_toast: None,
            join_address: String::new(),
            join_port: kvm_proto::DEFAULT_CONTROL_TCP_PORT.to_string(),
            join_pin: String::new(),
            selected_layout_peer_id: None,
            last_layout_drop: None,
            autostart_enabled: crate::autostart::is_enabled(),
            autostart_minimized: crate::autostart::is_start_minimized(),
            autostart_msg: None,
            request_hide_to_tray: false,
            daemon_running: true,
            pending_daemon_action: None,
            new_exc_label: String::new(),
            new_exc_cidr: "192.168.1.0/24".to_owned(),
            new_exc_port: String::new(),
            new_exc_proto: FirewallProtocol::Udp,
            exc_error: None,
            pending_fw_confirm: None,
            port_in_buf: kvm_proto::DEFAULT_INPUT_UDP_PORT.to_string(),
            port_disc_buf: kvm_proto::DEFAULT_DISCOVERY_UDP_PORT.to_string(),
            port_ctrl_buf: kvm_proto::DEFAULT_CONTROL_TCP_PORT.to_string(),
            port_mdns_buf: "5353".to_string(),
            ports_initialized: false,
            pending_elevate_request: false,
            layout_extra_padding: 1,
            layout_zoom: 1.0,
            pending_perm_modal: false,
            perm_include_uinput_or_task: true,
            perm_trust_local_cert: false,
            pending_revert_all_modal: false,
        }
    }
}

/// Uniform full-width section card helper — guarantees flush borders and zero horizontal overflow.
#[inline]
fn section_card(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    let w = ui.available_width();
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(10, 8))
        .corner_radius(6.0)
        .show(ui, |ui| {
            ui.set_width((w - 22.0).max(100.0));
            ui.label(egui::RichText::new(title).strong().size(13.5));
            ui.add_space(3.0);
            body(ui);
        });
    ui.add_space(6.0);
}

/// Uniform full-width card without heading (used for compact status/check rows).
#[inline]
fn flat_card(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui)) {
    let w = ui.available_width();
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(10, 6))
        .corner_radius(5.0)
        .show(ui, |ui| {
            ui.set_width((w - 22.0).max(100.0));
            body(ui);
        });
    ui.add_space(3.0);
}

/// Computes a safe maximum modal width inside the current viewport.
#[inline]
fn modal_max_width(ctx: &egui::Context) -> f32 {
    (ctx.content_rect().width() - 48.0).clamp(280.0, 480.0)
}

/// Resolves the shareinput user data directory (matching `kvm-daemon::config::config_dir`).
pub fn app_data_dir() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))?;
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(|h| std::path::PathBuf::from(h).join("Library/Application Support"))?;
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .map(|h| std::path::PathBuf::from(h).join("AppData\\Roaming"))
        })?;
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))?;
    Some(base.join("shareinput"))
}

/// Resolves the shareinput logs directory (`<data_dir>/logs`).
pub fn app_logs_dir() -> Option<std::path::PathBuf> {
    app_data_dir().map(|d| d.join("logs"))
}

fn open_dir_in_os(dir: Option<std::path::PathBuf>, label: &str, state: &mut UiState) {
    let Some(path) = dir else {
        state.last_error = Some(format!("Cannot resolve {label} folder on this system"));
        return;
    };
    #[cfg(test)]
    {
        state.status_toast = Some((format!("Opened {label}: {}", path.display()), Instant::now()));
    }
    #[cfg(not(test))]
    {
        let _ = std::fs::create_dir_all(&path);
        #[cfg(windows)]
        let res = std::process::Command::new("explorer").arg(&path).spawn();
        #[cfg(target_os = "macos")]
        let res = std::process::Command::new("open").arg(&path).spawn();
        #[cfg(all(unix, not(target_os = "macos")))]
        let res = std::process::Command::new("xdg-open").arg(&path).spawn();
        #[cfg(not(any(windows, unix)))]
        let res: std::io::Result<std::process::Child> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported platform",
        ));
        match res {
            Ok(_) => {
                state.last_error = None;
                state.status_toast =
                    Some((format!("Opened {label}: {}", path.display()), Instant::now()));
            }
            Err(err) => {
                state.last_error = Some(format!(
                    "Could not open {label} ({}) — {err}",
                    path.display()
                ));
            }
        }
    }
}

pub fn render_main_view(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    // Row 1: App identity + live state + compact global actions (never collides with tabs).
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("shareinput").strong().size(18.0));
        if state.daemon_running {
            if let Some(st) = &state.status {
                let (dot_lbl, color) = match (st.paused, st.state) {
                    (true, _) => ("[PAUSED]", Color32::from_rgb(200, 155, 65)),
                    (false, ConnectionState::Local) => ("[LOCAL]", Color32::from_rgb(80, 190, 125)),
                    (false, ConnectionState::Remote) => ("[REMOTE]", Color32::from_rgb(75, 160, 240)),
                    (false, ConnectionState::Controlled) => ("[CONTROLLED]", Color32::from_rgb(230, 130, 75)),
                };
                ui.colored_label(color, egui::RichText::new(dot_lbl).strong().size(11.5));
                if st.screen_locked {
                    ui.colored_label(
                        Color32::from_rgb(245, 200, 75),
                        egui::RichText::new("[LOCKED]").strong().size(11.5),
                    );
                }
            }
        } else {
            ui.colored_label(
                Color32::from_rgb(175, 180, 190),
                egui::RichText::new("[STOPPED]").strong().size(11.5),
            );
        }

        ui.separator();

        if state.daemon_running {
            let paused = state.status.as_ref().is_some_and(|s| s.paused);
            if ui.small_button(if paused { "Resume" } else { "Pause" }).clicked() {
                send_req(DaemonRequest::SetPaused { paused: !paused });
            }
            let locked = state.status.as_ref().is_some_and(|s| s.screen_locked);
            if ui
                .small_button(if locked { "Unlock" } else { "Lock" })
                .on_hover_text("Toggle screen lock (ScrollLock)")
                .clicked()
            {
                send_req(DaemonRequest::ToggleScreenLock);
            }
            if ui
                .small_button("Release")
                .on_hover_text("Release all held inputs & return to Local")
                .clicked()
            {
                send_req(DaemonRequest::ReleaseAllNow);
            }
            if ui.small_button("Stop").clicked() {
                state.pending_daemon_action = Some(DaemonAction::Stop);
            }
        } else if ui.small_button("Start Daemon").clicked() {
            state.pending_daemon_action = Some(DaemonAction::Start);
        }

        if !crate::privilege::is_elevated()
            && ui
                .small_button(crate::privilege::elevate_button_label())
                .on_hover_text("Relaunch shareinput with elevated privileges (Administrator / root)")
                .clicked()
        {
            state.pending_elevate_request = true;
        }
        if ui.small_button("Hide to Tray").clicked() {
            state.request_hide_to_tray = true;
        }
    });

    ui.add_space(2.0);

    // Row 2: Dedicated full-width tab strip (fits effortlessly even at 640 px).
    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(&mut state.active_tab, ActiveTab::Dashboard, "Dashboard");
        ui.selectable_value(&mut state.active_tab, ActiveTab::Layout, "Layout");
        ui.selectable_value(&mut state.active_tab, ActiveTab::Peers, "Peers");
        ui.selectable_value(&mut state.active_tab, ActiveTab::Pairing, "Connect");
        if ui
            .selectable_value(&mut state.active_tab, ActiveTab::Logs, "Logs")
            .clicked()
        {
            send_req(DaemonRequest::GetLogs {
                since_seq: state.latest_log_seq,
            });
        }
        ui.selectable_value(&mut state.active_tab, ActiveTab::Settings, "Settings");
    });

    ui.separator();

    if let Some(err) = &state.last_error {
        ui.add(
            egui::Label::new(
                egui::RichText::new(format!("Error: {err}")).color(Color32::from_rgb(230, 95, 95)),
            )
            .wrap(),
        );
    }
    if let Some((msg, at)) = &state.status_toast {
        if at.elapsed() < Duration::from_secs(4) {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(msg.to_owned()).color(Color32::from_rgb(110, 210, 145)),
                )
                .wrap(),
            );
        } else {
            state.status_toast = None;
        }
    }

    render_status_strip(ui, state);
    ui.add_space(4.0);

    egui::ScrollArea::vertical()
        .id_salt("main_content_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Keep child frames strictly within scroll viewport width (account for scrollbar gutter).
            let content_w = (ui.available_width() - 6.0).max(200.0);
            ui.set_max_width(content_w);
            match state.active_tab {
                ActiveTab::Dashboard => render_dashboard_view(ui, state, send_req),
                ActiveTab::Layout => render_layout_canvas(ui, state, send_req),
                ActiveTab::Peers => render_peers_table(ui, state, send_req),
                ActiveTab::Pairing => render_pairing_view(ui, state, send_req),
                ActiveTab::Logs => render_logs_view(ui, state, send_req),
                ActiveTab::Settings => render_settings_view(ui, state, send_req),
            }
        });

    render_sas_modal(ui, state, send_req);
    render_firewall_warning_modal(ui, state, send_req);
    render_permanent_permissions_modal(ui, state, send_req);
    render_revert_all_modal(ui, state, send_req);
}

fn render_status_strip(ui: &mut egui::Ui, state: &UiState) {
    if !state.daemon_running {
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(Color32::from_rgb(170, 175, 185), "DAEMON STOPPED");
            ui.separator();
            ui.label("Input sharing is off — click Start Daemon to resume.");
        });
        return;
    }

    let Some(status) = &state.status else {
        ui.label("Waiting for shareinput daemon…");
        return;
    };

    let (state_text, badge_color) = match (status.paused, status.state) {
        (true, _) => ("PAUSED", Color32::from_rgb(200, 155, 65)),
        (false, ConnectionState::Local) => ("LOCAL", Color32::from_rgb(80, 190, 125)),
        (false, ConnectionState::Remote) => ("CONTROLLING REMOTE", Color32::from_rgb(75, 160, 240)),
        (false, ConnectionState::Controlled) => ("RECEIVING INPUT", Color32::from_rgb(230, 130, 75)),
    };

    let user_mode = if !status.user_mode.is_empty() {
        status.user_mode.as_str()
    } else if let Some(d) = &state.diagnostics {
        d.user_mode.as_str()
    } else {
        "User Space"
    };

    ui.horizontal_wrapped(|ui| {
        ui.colored_label(badge_color, format!("[{state_text}]"));
        if status.screen_locked {
            let target = status
                .locked_screen_name
                .as_deref()
                .unwrap_or("current screen");
            ui.separator();
            ui.colored_label(
                Color32::from_rgb(245, 200, 75),
                egui::RichText::new(format!("[LOCKED TO {target}]")).strong(),
            );
        }
        ui.separator();
        ui.label(format!("Host: {}", status.local_name));
        ui.separator();
        ui.colored_label(Color32::from_rgb(150, 195, 240), format!("Mode: {user_mode}"));
        ui.separator();
        ui.label(format!(
            "RTT: {:.2} ms  Jitter: {:.2} ms",
            status.rtt_us as f64 / 1000.0,
            status.jitter_us as f64 / 1000.0
        ));
    });
}

fn fmt_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

fn stat_card(ui: &mut egui::Ui, width: f32, label: &str, value: &str, color: Color32) {
    let inner_w = (width - 18.0).max(50.0);
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(8, 5))
        .corner_radius(5.0)
        .show(ui, |ui| {
            ui.set_width(inner_w);
            ui.set_max_width(inner_w);
            ui.add(egui::Label::new(egui::RichText::new(label).small()).wrap());
            ui.add(
                egui::Label::new(
                    egui::RichText::new(value).strong().size(12.5).color(color),
                )
                .wrap(),
            )
            .on_hover_text(value);
        });
}

fn render_daemon_controls(ui: &mut egui::Ui, state: &mut UiState) {
    ui.horizontal_wrapped(|ui| {
        let (badge, color) = if state.daemon_running {
            ("Daemon: RUNNING", Color32::from_rgb(85, 205, 130))
        } else {
            ("Daemon: STOPPED", Color32::from_rgb(200, 120, 110))
        };
        ui.colored_label(color, egui::RichText::new(badge).strong());
        ui.separator();
        ui.add_enabled_ui(!state.daemon_running, |ui| {
            if ui.button("Start Daemon").clicked() {
                state.pending_daemon_action = Some(DaemonAction::Start);
            }
        });
        ui.add_enabled_ui(state.daemon_running, |ui| {
            if ui.button("Stop Daemon").clicked() {
                state.pending_daemon_action = Some(DaemonAction::Stop);
            }
            if ui.button("Restart Daemon").clicked() {
                state.pending_daemon_action = Some(DaemonAction::Restart);
            }
        });
    });
}

fn render_dashboard_view(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    // 0. Daemon Service Control Bar (works on both Windows & Linux)
    flat_card(ui, |ui| render_daemon_controls(ui, state));

    if !state.daemon_running {
        ui.label("The shareinput background daemon is stopped. Click 'Start Daemon' above (or in the system tray menu) to enable cursor/keyboard/clipboard sharing and live diagnostics.");
        ui.add_space(6.0);
        ui.small("shareinput v1.0.0 · Author: dinomonkeyx (Chiranjeeb Das)");
        return;
    }

    // 1. Uniform responsive telemetry grid (zero border overflow at any window width).
    if let Some(st) = &state.status {
        let online_peers = st.peers.iter().filter(|p| p.online).count();
        let mode_str = if st.effective_mode_detail.is_empty() {
            st.effective_mode.label()
        } else {
            st.effective_mode_detail.as_str()
        };
        let cards: [(&str, String, Color32); 12] = [
            (
                "RTT Latency",
                format!("{:.2} ms", st.rtt_us as f64 / 1000.0),
                Color32::from_rgb(110, 210, 155),
            ),
            (
                "Jitter",
                format!("{:.2} ms", st.jitter_us as f64 / 1000.0),
                Color32::from_rgb(120, 185, 245),
            ),
            (
                "TX / RX Packets",
                format!("{} / {}", st.packets_tx, st.packets_rx),
                Color32::WHITE,
            ),
            (
                "Dropped / Coalesced",
                format!("{} / {}", st.packets_dropped, st.packets_coalesced),
                if st.packets_dropped > 0 {
                    Color32::from_rgb(235, 170, 75)
                } else {
                    Color32::from_rgb(175, 185, 200)
                },
            ),
            (
                "Peers Connected",
                format!(
                    "{}/{} (online {})",
                    st.connected_peer_ids.len(),
                    st.peers.len(),
                    online_peers
                ),
                if !st.connected_peer_ids.is_empty() || online_peers > 0 {
                    Color32::from_rgb(110, 215, 145)
                } else {
                    Color32::from_rgb(175, 185, 200)
                },
            ),
            (
                "Dead-man / Uptime",
                format!("{} / {}", st.dead_man_triggers, fmt_uptime(st.uptime_secs)),
                Color32::from_rgb(190, 195, 210),
            ),
            (
                "RTT p50 / p95 / p99",
                if st.rtt_percentiles.samples > 0 {
                    format!(
                        "{}/{}/{} µs",
                        st.rtt_percentiles.p50_us,
                        st.rtt_percentiles.p95_us,
                        st.rtt_percentiles.p99_us
                    )
                } else {
                    "—".to_owned()
                },
                Color32::from_rgb(120, 215, 195),
            ),
            (
                "Ring→Send p50 / p99",
                if st.ring_to_send_percentiles.samples > 0 {
                    format!(
                        "{} / {} µs",
                        st.ring_to_send_percentiles.p50_us, st.ring_to_send_percentiles.p99_us
                    )
                } else {
                    "—".to_owned()
                },
                Color32::from_rgb(155, 200, 250),
            ),
            (
                "Mode / Link",
                format!(
                    "{mode_str} · {}",
                    if st.is_wireless_link { "Wi-Fi" } else { "Wired" }
                ),
                if st.is_wireless_link {
                    Color32::from_rgb(235, 185, 90)
                } else {
                    Color32::from_rgb(110, 215, 145)
                },
            ),
            (
                "Bound Ports",
                format!(
                    "U:{}/{} T:{}",
                    st.active_ports.input_udp,
                    st.active_ports.discovery_udp,
                    st.active_ports.control_tcp
                ),
                if st.active_ports.used_fallback {
                    Color32::from_rgb(240, 175, 75)
                } else {
                    Color32::from_rgb(185, 205, 225)
                },
            ),
            (
                "Coalesce / Scan",
                format!(
                    "{} µs · {}",
                    st.coalescer_us,
                    if st.pairing_mode { "Scan" } else { "Idle" }
                ),
                if st.pairing_mode {
                    Color32::from_rgb(235, 195, 85)
                } else {
                    Color32::from_rgb(155, 215, 175)
                },
            ),
            (
                "Logs / Clip Dedup",
                format!(
                    "{} · {}/{}",
                    st.log_count, st.clip_yield_events, st.clip_dedup_dropped
                ),
                Color32::from_rgb(175, 195, 225),
            ),
        ];

        let avail_w = ui.available_width();
        let gap = 6.0;
        let cols = (avail_w / 185.0).floor().clamp(2.0, 4.0) as usize;

        section_card(ui, "Live Telemetry", |ui| {
            let inner_avail = ui.available_width();
            let inner_card_w =
                ((inner_avail - gap * (cols.saturating_sub(1)) as f32) / cols as f32).max(100.0);
            egui::Grid::new("dashboard_stats_grid")
                .spacing(Vec2::new(gap, gap))
                .show(ui, |ui| {
                    for (idx, (lbl, val, col)) in cards.iter().enumerate() {
                        stat_card(ui, inner_card_w, lbl, val, *col);
                        if (idx + 1) % cols == 0 {
                            ui.end_row();
                        }
                    }
                });
        });

        // Quick Sharing Toggles + Actions in structured card
        let mut open_folder_req: Option<(Option<std::path::PathBuf>, &'static str)> = None;
        section_card(ui, "Quick Controls", |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut cfg = st.config.clone();
                let mut sc = false;
                ui.strong("Share:");
                sc |= ui.checkbox(&mut cfg.share_mouse_move, "Pointer").changed();
                sc |= ui.checkbox(&mut cfg.share_mouse_buttons, "Clicks").changed();
                sc |= ui.checkbox(&mut cfg.share_mouse_scroll, "Scroll").changed();
                sc |= ui.checkbox(&mut cfg.share_keyboard, "Keyboard").changed();
                sc |= ui.checkbox(&mut cfg.share_clipboard, "Clipboard").changed();
                sc |= ui.checkbox(&mut cfg.share_layout_sync, "Layout").changed();
                if sc {
                    send_req(DaemonRequest::UpdateConfig { config: cfg });
                }
            });
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                let accepting = st.accepting_connections;
                if ui
                    .small_button(if accepting {
                        "Accepting (No PIN)"
                    } else {
                        "Accept Connections"
                    })
                    .clicked()
                {
                    send_req(DaemonRequest::SetAcceptConnections {
                        enabled: !accepting,
                    });
                }
                let bcasting = st.pairing_mode;
                if ui
                    .small_button(if bcasting {
                        "Stop LAN Broadcast"
                    } else {
                        "Start LAN Broadcast"
                    })
                    .clicked()
                {
                    send_req(DaemonRequest::SetPairingMode { enabled: !bcasting });
                }
                let high_prio = st.config.high_priority_mode;
                if ui
                    .small_button(if high_prio {
                        "High CPU/GPU: ON"
                    } else {
                        "High CPU/GPU: OFF"
                    })
                    .clicked()
                {
                    let mut cfg = st.config.clone();
                    cfg.high_priority_mode = !high_prio;
                    send_req(DaemonRequest::UpdateConfig { config: cfg });
                }
                if ui.small_button("Refresh").clicked() {
                    send_req(DaemonRequest::GetDiagnostics);
                    send_req(DaemonRequest::GetStatus);
                }
                if ui.small_button("Request Perms").clicked() {
                    send_req(DaemonRequest::RequestPermissions);
                    send_req(DaemonRequest::GetDiagnostics);
                }
                if ui.small_button("Apply Firewall").clicked() {
                    let subnet = if st.detected_subnet.is_empty() {
                        "192.168.1.0/24"
                    } else {
                        st.detected_subnet.as_str()
                    };
                    let rules = if st.config.firewall_exceptions.is_empty() {
                        FirewallException::default_rules_with_ports(
                            subnet,
                            st.config.input_port,
                            st.config.discovery_port,
                            st.config.mdns_port,
                            st.config.control_port,
                        )
                    } else {
                        st.config.firewall_exceptions.clone()
                    };
                    state.pending_fw_confirm = Some(rules);
                }
                if ui.small_button("Permanent Perms").clicked() {
                    state.pending_perm_modal = true;
                }
                if ui.small_button("Revert All").clicked() {
                    state.pending_revert_all_modal = true;
                }
                if ui.small_button("Save Logs").clicked() {
                    send_req(DaemonRequest::SaveLogFile { path: None });
                }
                if ui
                    .small_button("Open Data Folder")
                    .on_hover_text(
                        app_data_dir()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "shareinput data directory".to_owned()),
                    )
                    .clicked()
                {
                    open_folder_req = Some((app_data_dir(), "data folder"));
                }
                if ui
                    .small_button("Open Logs Folder")
                    .on_hover_text(
                        app_logs_dir()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "shareinput logs directory".to_owned()),
                    )
                    .clicked()
                {
                    open_folder_req = Some((app_logs_dir(), "logs folder"));
                }
            });
        });
        if let Some((dir, lbl)) = open_folder_req {
            open_dir_in_os(dir, lbl, state);
        }
    } else {
        ui.label("Connecting to shareinput daemon…");
    }

    // 2. Requirements, Usermode, Firewall & Permissions Checks
    ui.horizontal_wrapped(|ui| {
        ui.strong("System & Requirements Checks");
        if let Some(d) = &state.diagnostics {
            ui.separator();
            ui.small(format!("{} · {} · {}", d.os_name, d.session_type, d.user_mode));
        }
    });
    ui.add_space(3.0);

    let Some(diag) = state.diagnostics.clone() else {
        ui.label("Collecting firewall, usermode, and permission checks…");
        if ui.button("Run Checks Now").clicked() {
            send_req(DaemonRequest::GetDiagnostics);
        }
        return;
    };

    for check in &diag.checks {
        let (badge, color) = match check.status {
            CheckStatus::Ok => ("OK", Color32::from_rgb(85, 200, 125)),
            CheckStatus::Warn => ("WARN", Color32::from_rgb(235, 175, 70)),
            CheckStatus::Fail => ("FAIL", Color32::from_rgb(235, 95, 95)),
            CheckStatus::Info => ("INFO", Color32::from_rgb(120, 180, 240)),
        };

        flat_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(color, egui::RichText::new(format!("[{badge}]")).strong());
                ui.strong(&check.title);
                ui.small(format!("({})", check.category));
            });
            ui.add(egui::Label::new(&check.detail).wrap());
            if let Some(hint) = &check.action_hint {
                ui.add(egui::Label::new(egui::RichText::new(hint).small()).wrap());
            }
            if let Some(cmd) = &check.action_command {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(cmd)
                            .monospace()
                            .size(10.5)
                            .color(Color32::from_rgb(175, 200, 225)),
                    )
                    .wrap(),
                );
            }
            let has_actions = check.can_configure_firewall
                || check.can_request_permission
                || check.action_command.is_some();
            if has_actions {
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    if check.can_configure_firewall
                        && ui.small_button("Apply Firewall Rules").clicked()
                    {
                        if let Some(st) = &state.status {
                            let subnet = if st.detected_subnet.is_empty() {
                                "192.168.1.0/24"
                            } else {
                                st.detected_subnet.as_str()
                            };
                            let rules = if st.config.firewall_exceptions.is_empty() {
                                FirewallException::default_rules_with_ports(
                                    subnet,
                                    st.config.input_port,
                                    st.config.discovery_port,
                                    st.config.mdns_port,
                                    st.config.control_port,
                                )
                            } else {
                                st.config.firewall_exceptions.clone()
                            };
                            state.pending_fw_confirm = Some(rules);
                        } else {
                            send_req(DaemonRequest::ConfigureFirewall);
                            send_req(DaemonRequest::GetDiagnostics);
                        }
                    }
                    if check.can_request_permission && ui.small_button("Request Again").clicked() {
                        send_req(DaemonRequest::RequestPermissions);
                        send_req(DaemonRequest::GetDiagnostics);
                    }
                    if let Some(cmd) = &check.action_command
                        && ui.small_button("Copy Fix Command").clicked()
                    {
                        ui.ctx().copy_text(cmd.clone());
                        state.status_toast = Some((
                            "Copied command to clipboard".to_owned(),
                            Instant::now(),
                        ));
                    }
                });
            }
        });
    }

    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.small("shareinput v1.0.0 · dinomonkeyx (Chiranjeeb Das)");
        ui.separator();
        ui.hyperlink_to(
            egui::RichText::new("GitHub").small(),
            kvm_proto::GITHUB_URL,
        );
        ui.separator();
        ui.hyperlink_to(
            egui::RichText::new("GitHub Sponsors")
                .small()
                .color(Color32::from_rgb(234, 74, 170)),
            kvm_proto::GITHUB_SPONSORS_URL,
        );
    });
}

fn render_layout_canvas(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    // 1. Live Role Banner
    if let Some(st) = &state.status {
        let active_name = st
            .active_peer
            .as_deref()
            .and_then(|id| st.peers.iter().find(|p| p.peer_id == id))
            .map(|p| p.display_name.as_str())
            .unwrap_or("peer");
        let (banner, color) = match (st.paused, st.screen_locked, st.state) {
            (true, _, _) => (
                "PAUSED — local mouse & keyboard only (edge switching disabled)".to_owned(),
                Color32::from_rgb(200, 160, 70),
            ),
            (false, true, ConnectionState::Remote) => (
                format!("LOCKED TO {active_name} — inputs stay on this screen (press ScrollLock to unlock, Ctrl+Alt+Pause to escape)"),
                Color32::from_rgb(245, 200, 75),
            ),
            (false, true, _) => (
                format!("LOCKED TO {} — edge switching blocked (press ScrollLock to unlock)", st.local_name),
                Color32::from_rgb(245, 200, 75),
            ),
            (false, false, ConnectionState::Remote) => (
                format!("CONTROLLING {active_name} — move cursor back across the edge to return, or press ScrollLock to lock here"),
                Color32::from_rgb(90, 180, 255),
            ),
            (false, false, ConnectionState::Controlled) => (
                format!("RECEIVING INPUT FROM {active_name} — local mouse & keyboard remain usable"),
                Color32::from_rgb(240, 150, 80),
            ),
            (false, false, ConnectionState::Local) => {
                if st.active_peer.is_some() {
                    (
                        format!("READY (connected to {active_name}) — move cursor past the green edge cell to switch"),
                        Color32::from_rgb(100, 215, 145),
                    )
                } else {
                    (
                        "LOCAL — waiting for a paired PC to connect".to_owned(),
                        Color32::from_rgb(175, 182, 195),
                    )
                }
            }
        };
        ui.colored_label(color, banner);
        ui.add_space(6.0);
    }

    let peers: Vec<PeerInfo> = state
        .status
        .as_ref()
        .map(|s| s.peers.clone())
        .unwrap_or_default();

    if peers.is_empty() {
        flat_card(ui, |ui| {
            ui.label("No paired PCs yet. Connect a PC in the 'Connect' tab to configure its grid position.");
        });
        return;
    }

    // Ensure selected peer stays valid.
    let selected_id = match state.selected_layout_peer_id.as_deref() {
        Some(id) if peers.iter().any(|p| p.peer_id == id) => id.to_owned(),
        _ => {
            let first = peers[0].peer_id.clone();
            state.selected_layout_peer_id = Some(first.clone());
            first
        }
    };

    // Peer selector (useful when 2+ peers are paired).
    ui.horizontal_wrapped(|ui| {
        ui.strong("Select PC to place:");
        for peer in &peers {
            let label = if peer.online {
                format!("[ON] {}", peer.display_name)
            } else {
                format!("[OFF] {}", peer.display_name)
            };
            ui.selectable_value(
                &mut state.selected_layout_peer_id,
                Some(peer.peer_id.clone()),
                label,
            );
        }
    });
    ui.add_space(4.0);

    let Some(sel_peer) = peers.iter().find(|p| p.peer_id == selected_id).cloned() else {
        return;
    };
    let sel_edge = ScreenEdge::from_layout(sel_peer.layout_x, sel_peer.layout_y);
    let sel_gx = sel_peer.layout_x.round() as i32;
    let sel_gy = sel_peer.layout_y.round() as i32;
    let here_side = sel_edge.label();
    let peer_side = sel_edge.opposite().label();

    let connected_ids: std::collections::HashSet<&str> = state
        .status
        .as_ref()
        .map(|s| s.connected_peer_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();

    // Compute expandable bounding box enclosing (0,0) ("This PC") and ALL paired PCs.
    let pad = state.layout_extra_padding.clamp(1, 5);
    let mut min_col = -1i32;
    let mut max_col = 1i32;
    let mut min_row = -1i32;
    let mut max_row = 1i32;
    for p in &peers {
        let px = (p.layout_x.round() as i32).clamp(-16, 16);
        let py = (p.layout_y.round() as i32).clamp(-16, 16);
        min_col = min_col.min(px - 1);
        max_col = max_col.max(px + 1);
        min_row = min_row.min(py - 1);
        max_row = max_row.max(py + 1);
    }
    min_col = (min_col - (pad - 1)).clamp(-16, -1);
    max_col = (max_col + (pad - 1)).clamp(1, 16);
    min_row = (min_row - (pad - 1)).clamp(-16, -1);
    max_row = (max_row + (pad - 1)).clamp(1, 16);

    ui.horizontal_wrapped(|ui| {
        ui.label(format!(
            "Click any cell in the expandable {}×{} grid ({} PCs total) to move",
            max_col - min_col + 1,
            max_row - min_row + 1,
            peers.len() + 1
        ));
        ui.strong(&sel_peer.display_name);
        ui.separator();
        ui.colored_label(
            Color32::from_rgb(110, 220, 155),
            format!("Cell: [{sel_gx},{sel_gy}] · Edge: {here_side} ↔ {peer_side}"),
        );
    });

    ui.horizontal_wrapped(|ui| {
        if ui.small_button("+ Expand Grid").clicked() {
            state.layout_extra_padding = (state.layout_extra_padding + 1).min(5);
        }
        if ui.small_button("− Fit Grid").clicked() {
            state.layout_extra_padding = (state.layout_extra_padding - 1).max(1);
        }
        ui.separator();
        ui.small(format!("Zoom: {:.0}%", state.layout_zoom * 100.0));
        if ui.small_button("−").clicked() {
            state.layout_zoom = (state.layout_zoom - 0.15).max(0.5);
        }
        if ui.small_button("100%").clicked() {
            state.layout_zoom = 1.0;
        }
        if ui.small_button("+").clicked() {
            state.layout_zoom = (state.layout_zoom + 0.15).min(1.6);
        }
        ui.separator();
        if ui.small_button("Auto-Arrange All").clicked() {
            let dirs = [(1, 0), (-1, 0), (0, -1), (0, 1)];
            for (idx, p) in peers.iter().enumerate() {
                let ring = (idx / 4) as i32 + 1;
                let (dx, dy) = dirs[idx % 4];
                let (nx, ny) = ((dx * ring) as f32, (dy * ring) as f32);
                send_req(DaemonRequest::UpdatePeerLayout {
                    peer_id: p.peer_id.clone(),
                    layout_x: nx,
                    layout_y: ny,
                });
            }
            state.last_layout_drop = Some(Instant::now());
            state.status_toast = Some((
                format!("Auto-arranged {} PCs around this host", peers.len()),
                Instant::now(),
            ));
        }
        if ui.small_button("Force Sync Selected").clicked() {
            state.last_layout_drop = Some(Instant::now());
            send_req(DaemonRequest::UpdatePeerLayout {
                peer_id: sel_peer.peer_id.clone(),
                layout_x: sel_gx as f32,
                layout_y: sel_gy as f32,
            });
            state.status_toast = Some((
                format!("Pushed layout [{sel_gx},{sel_gy}] to {}", sel_peer.display_name),
                Instant::now(),
            ));
        }
    });
    ui.add_space(6.0);

    let local_name = state
        .status
        .as_ref()
        .map(|s| s.local_name.as_str())
        .unwrap_or("This PC")
        .to_owned();
    let local_res = state
        .status
        .as_ref()
        .and_then(|s| s.local_monitors.first())
        .map(|m| format!("{}×{}", m.width, m.height))
        .unwrap_or_default();

    let cell_w = 152.0 * state.layout_zoom;
    let cell_h = 74.0 * state.layout_zoom;
    let mut clicked_pos: Option<(f32, f32)> = None;
    let mut newly_selected: Option<String> = None;

    let max_canvas_h = (ui.available_height() - 56.0).clamp(220.0, 460.0);
    egui::ScrollArea::both()
        .id_salt("expandable_layout_scroll")
        .auto_shrink([false, true])
        .max_width(ui.available_width())
        .max_height(max_canvas_h)
        .show(ui, |ui| {
            egui::Grid::new("shareinput_expandable_layout_matrix")
                .spacing(Vec2::new(8.0 * state.layout_zoom, 8.0 * state.layout_zoom))
                .show(ui, |ui| {
                    for row in min_row..=max_row {
                        for col in min_col..=max_col {
                            let (rect, resp) =
                                ui.allocate_exact_size(Vec2::new(cell_w, cell_h), Sense::click());
                            let painter = ui.painter_at(rect);

                            if row == 0 && col == 0 {
                                // Fixed center anchor: This PC
                                painter.rect_filled(rect, 8.0, Color32::from_rgb(38, 86, 134));
                                painter.rect_stroke(
                                    rect,
                                    8.0,
                                    Stroke::new(2.0, Color32::from_rgb(100, 185, 255)),
                                    egui::StrokeKind::Inside,
                                );
                                let subtitle = if local_res.is_empty() {
                                    "This PC [0,0]".to_owned()
                                } else {
                                    format!("This PC · {local_res}")
                                };
                                painter.text(
                                    rect.center() - Vec2::new(0.0, 9.0 * state.layout_zoom),
                                    egui::Align2::CENTER_CENTER,
                                    &local_name,
                                    egui::FontId::proportional(13.0 * state.layout_zoom),
                                    Color32::WHITE,
                                );
                                painter.text(
                                    rect.center() + Vec2::new(0.0, 11.0 * state.layout_zoom),
                                    egui::Align2::CENTER_CENTER,
                                    subtitle,
                                    egui::FontId::proportional(10.0 * state.layout_zoom),
                                    Color32::from_rgb(185, 220, 250),
                                );
                                continue;
                            }

                            let occupant = peers.iter().find(|p| {
                                p.layout_x.round() as i32 == col
                                    && p.layout_y.round() as i32 == row
                            });
                            let is_selected_here =
                                occupant.is_some_and(|p| p.peer_id == selected_id);
                            let edge_label = ScreenEdge::from_layout(col as f32, row as f32).label();

                            let (fill, border, border_w) = if is_selected_here {
                                let conn = occupant.is_some_and(|p| {
                                    connected_ids.contains(p.peer_id.as_str()) || p.online
                                });
                                (
                                    if conn {
                                        Color32::from_rgb(44, 114, 78)
                                    } else {
                                        Color32::from_rgb(64, 72, 82)
                                    },
                                    if conn {
                                        Color32::from_rgb(105, 230, 155)
                                    } else {
                                        Color32::from_rgb(190, 200, 210)
                                    },
                                    2.5,
                                )
                            } else if let Some(p) = occupant {
                                let conn = connected_ids.contains(p.peer_id.as_str()) || p.online;
                                (
                                    if conn {
                                        Color32::from_rgb(38, 78, 66)
                                    } else {
                                        Color32::from_rgb(44, 48, 56)
                                    },
                                    if conn {
                                        Color32::from_rgb(90, 180, 130)
                                    } else {
                                        Color32::from_rgb(95, 102, 118)
                                    },
                                    1.6,
                                )
                            } else if resp.hovered() {
                                (
                                    Color32::from_rgb(42, 50, 66),
                                    Color32::from_rgb(120, 175, 240),
                                    1.6,
                                )
                            } else {
                                (
                                    Color32::from_rgb(24, 27, 34),
                                    Color32::from_rgb(48, 54, 66),
                                    1.0,
                                )
                            };

                            painter.rect_filled(rect, 7.0, fill);
                            painter.rect_stroke(
                                rect,
                                7.0,
                                Stroke::new(border_w, border),
                                egui::StrokeKind::Inside,
                            );

                            if let Some(p) = occupant {
                                let conn = connected_ids.contains(p.peer_id.as_str());
                                let dot = if conn { "[ON]" } else if p.online { "[SEEN]" } else { "[OFF]" };
                                painter.text(
                                    rect.center() - Vec2::new(0.0, 11.0 * state.layout_zoom),
                                    egui::Align2::CENTER_CENTER,
                                    format!("{dot} {}", p.display_name),
                                    egui::FontId::proportional(12.0 * state.layout_zoom),
                                    Color32::WHITE,
                                );
                                painter.text(
                                    rect.center() + Vec2::new(0.0, 10.0 * state.layout_zoom),
                                    egui::Align2::CENTER_CENTER,
                                    format!("{edge_label} [{col},{row}]"),
                                    egui::FontId::proportional(9.5 * state.layout_zoom),
                                    Color32::from_rgb(185, 230, 205),
                                );
                                if resp.clicked() {
                                    newly_selected = Some(p.peer_id.clone());
                                }
                            } else {
                                painter.text(
                                    rect.center() - Vec2::new(0.0, 6.0 * state.layout_zoom),
                                    egui::Align2::CENTER_CENTER,
                                    format!("[{col},{row}]"),
                                    egui::FontId::monospace(10.0 * state.layout_zoom),
                                    Color32::from_rgb(120, 130, 150),
                                );
                                painter.text(
                                    rect.center() + Vec2::new(0.0, 10.0 * state.layout_zoom),
                                    egui::Align2::CENTER_CENTER,
                                    edge_label,
                                    egui::FontId::proportional(9.0 * state.layout_zoom),
                                    Color32::from_rgb(76, 86, 104),
                                );
                                if resp.clicked() {
                                    clicked_pos = Some((col as f32, row as f32));
                                }
                            }
                        }
                        ui.end_row();
                    }
                });
        });

    if let Some(pid) = newly_selected {
        state.selected_layout_peer_id = Some(pid);
    }

    if let Some((x, y)) = clicked_pos {
        if let Some(st) = state.status.as_mut()
            && let Some(p) = st.peers.iter_mut().find(|p| p.peer_id == selected_id)
        {
            p.layout_x = x;
            p.layout_y = y;
        }
        state.last_layout_drop = Some(Instant::now());
        send_req(DaemonRequest::UpdatePeerLayout {
            peer_id: selected_id.clone(),
            layout_x: x,
            layout_y: y,
        });
        let new_edge = ScreenEdge::from_layout(x, y);
        state.status_toast = Some((
            format!(
                "Moved {} to [{},{}] ({})",
                sel_peer.display_name, x as i32, y as i32, new_edge.label()
            ),
            Instant::now(),
        ));
    }

    ui.add_space(6.0);
    ui.small("Tip: Grid expands automatically as you pair more PCs — all connected PCs stay live simultaneously, and crossing an edge switches to the closest connected PC in that direction.");
}

fn render_peers_table(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    let peers: Vec<PeerInfo> = state
        .status
        .as_ref()
        .map(|s| s.peers.clone())
        .unwrap_or_default();

    if peers.is_empty() {
        ui.label("No paired PCs yet. Open 'Connect' to verify & accept a PC with one click.");
        return;
    }

    let active_peer_id = state
        .status
        .as_ref()
        .and_then(|s| s.active_peer.clone());

    for peer in peers {
        let is_active = active_peer_id.as_deref() == Some(peer.peer_id.as_str());
        flat_card(ui, |ui| {
            // Row 1: Identity & address (cleanly wrapped, zero collision).
            ui.horizontal_wrapped(|ui| {
                let dot = if peer.online { "[ON]" } else { "[OFF]" };
                let color = if peer.online {
                    Color32::from_rgb(90, 200, 120)
                } else {
                    Color32::GRAY
                };
                ui.colored_label(color, dot);
                ui.strong(&peer.display_name);
                if peer.is_default {
                    ui.colored_label(Color32::from_rgb(245, 200, 75), "Default");
                }
                ui.small(format!("({}:{})", peer.address, peer.input_port));
            });

            // Row 2: Action buttons in dedicated wrapped row.
            ui.horizontal_wrapped(|ui| {
                let controlling_this = is_active
                    && state
                        .status
                        .as_ref()
                        .is_some_and(|s| s.state == ConnectionState::Remote);
                if controlling_this {
                    if ui.small_button("Return Local").clicked() {
                        send_req(DaemonRequest::ReleaseAllNow);
                    }
                } else if is_active && ui.small_button("Control This PC").clicked() {
                    send_req(DaemonRequest::SwitchToPeer {
                        peer_id: peer.peer_id.clone(),
                    });
                }
                if is_active {
                    if ui.small_button("Disconnect").clicked() {
                        send_req(DaemonRequest::DisconnectPeer {
                            peer_id: peer.peer_id.clone(),
                        });
                    }
                } else if ui.small_button("Connect Now").clicked() {
                    send_req(DaemonRequest::ConnectPeer {
                        peer_id: peer.peer_id.clone(),
                    });
                }
                let def_label = if peer.is_default {
                    "Clear Default"
                } else {
                    "Set Default"
                };
                if ui.small_button(def_label).clicked() {
                    send_req(DaemonRequest::SetDefaultPeer {
                        peer_id: if peer.is_default {
                            None
                        } else {
                            Some(peer.peer_id.clone())
                        },
                    });
                }
                if ui.small_button("Unpair").clicked() {
                    send_req(DaemonRequest::RemovePeer {
                        peer_id: peer.peer_id.clone(),
                    });
                }
            });

            let mut perms = peer.permissions.clone();
            let mut perms_changed = false;
            let mut autoconnect = peer.autoconnect;
            let mut auto_changed = false;
            ui.horizontal_wrapped(|ui| {
                perms_changed |= ui.checkbox(&mut perms.allow_input, "Input").changed();
                perms_changed |= ui.checkbox(&mut perms.allow_clipboard, "Clipboard").changed();
                perms_changed |= ui
                    .checkbox(&mut perms.allow_lock_screen_control, "Lock Screen")
                    .changed();
                ui.separator();
                auto_changed |= ui.checkbox(&mut autoconnect, "Autoconnect").changed();
            });

            if perms_changed {
                send_req(DaemonRequest::UpdatePeerPermissions {
                    peer_id: peer.peer_id.clone(),
                    permissions: perms,
                });
            }
            if auto_changed {
                send_req(DaemonRequest::SetPeerAutoconnect {
                    peer_id: peer.peer_id.clone(),
                    autoconnect,
                });
            }

            let short_key = if peer.public_key_hex.len() >= 16 {
                &peer.public_key_hex[..16]
            } else {
                &peer.public_key_hex
            };
            ui.small(format!("Pinned X25519 key: {short_key}…"));
        });
    }
}

fn local_lan_ip() -> Option<&'static str> {
    static IP: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    IP.get_or_init(|| {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.connect("192.168.1.1:80").ok()?;
        let addr = sock.local_addr().ok()?;
        match addr.ip() {
            std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => {
                Some(v4.to_string())
            }
            _ => None,
        }
    })
    .as_deref()
}

fn parse_control_port(raw: &str) -> u16 {
    raw.trim()
        .parse::<u16>()
        .unwrap_or(kvm_proto::DEFAULT_CONTROL_TCP_PORT)
}

fn render_pairing_view(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    let accepting = state
        .status
        .as_ref()
        .is_some_and(|s| s.accepting_connections);
    let pairing_mode = state.status.as_ref().is_some_and(|s| s.pairing_mode);

    // Primary one-click Verify & Accept flow (NO PIN required!)
    section_card(ui, "Accept Incoming Connections (No PIN)", |ui| {
        ui.add(egui::Label::new("When another PC requests to connect, verify the matching code on both screens and click Accept.").wrap());
        if let Some(ip) = local_lan_ip() {
            ui.small(format!("This PC's LAN address: {ip}:{}", kvm_proto::DEFAULT_CONTROL_TCP_PORT));
        }
        ui.horizontal_wrapped(|ui| {
            let mut acc = accepting;
            if ui
                .checkbox(&mut acc, "Allow other PCs to send connection requests")
                .changed()
            {
                send_req(DaemonRequest::SetAcceptConnections { enabled: acc });
            }
            if pairing_mode && ui.small_button("Stop LAN Broadcast").clicked() {
                send_req(DaemonRequest::SetPairingMode { enabled: false });
            }
        });
    });

    section_card(ui, "Connect to Another PC (No PIN)", |ui| {
        if !pairing_mode {
            if ui.button("Start LAN Broadcast / Scan").clicked() {
                send_req(DaemonRequest::SetPairingMode { enabled: true });
            }
        } else if let Some(status) = &state.status {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    Color32::from_rgb(100, 215, 145),
                    "LAN Broadcast active (UDP + mDNS)",
                );
                if ui.small_button("Stop LAN Broadcast").clicked() {
                    send_req(DaemonRequest::SetPairingMode { enabled: false });
                }
            });
            if status.discovered_hosts.is_empty() {
                ui.label("Scanning local network for shareinput PCs (UDP broadcast + mDNS)…");
            } else {
                for host in &status.discovered_hosts {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "{} ({}:{})",
                            host.display_name, host.address, host.control_port
                        ));
                        if ui.small_button("Connect").clicked() {
                            send_req(DaemonRequest::RequestDirectPair {
                                address: host.address.clone(),
                                control_port: host.control_port,
                            });
                        }
                        if ui.small_button("Fill IP").clicked() {
                            state.join_address = host.address.clone();
                            state.join_port = host.control_port.to_string();
                        }
                    });
                }
            }
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Host IP:");
            ui.add(egui::TextEdit::singleline(&mut state.join_address).desired_width(170.0));
            ui.label("Port:");
            ui.add(egui::TextEdit::singleline(&mut state.join_port).desired_width(64.0));
            if ui.button("Request Connection").clicked() {
                send_req(DaemonRequest::RequestDirectPair {
                    address: state.join_address.trim().to_owned(),
                    control_port: parse_control_port(&state.join_port),
                });
            }
        });
    });

    // Optional classic 6-digit PIN pairing fallback
    ui.collapsing("Advanced: Classic 6-Digit PIN Pairing", |ui| {
        ui.horizontal_wrapped(|ui| {
            if ui.button("Generate 6-Digit PIN").clicked() {
                send_req(DaemonRequest::StartHostPairing);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("6-Digit PIN:");
            ui.add(egui::TextEdit::singleline(&mut state.join_pin).desired_width(96.0));
            if ui.button("Pair with PIN").clicked() {
                send_req(DaemonRequest::PairWithHost {
                    address: state.join_address.trim().to_owned(),
                    control_port: parse_control_port(&state.join_port),
                    pin: state.join_pin.trim().to_owned(),
                });
            }
        });
    });
}

fn render_logs_view(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    ui.horizontal_wrapped(|ui| {
        ui.strong("Live Logs");
        ui.separator();
        ui.selectable_value(&mut state.log_filter, LogFilter::All, "All");
        ui.selectable_value(&mut state.log_filter, LogFilter::Trace, "Trace");
        ui.selectable_value(&mut state.log_filter, LogFilter::Debug, "Debug");
        ui.selectable_value(&mut state.log_filter, LogFilter::Info, "Info");
        ui.selectable_value(&mut state.log_filter, LogFilter::Warn, "Warn");
        ui.selectable_value(&mut state.log_filter, LogFilter::Error, "Error");
    });
    if let Some(st) = &state.status {
        let mut cfg = st.config.clone();
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.label("Capture Level:");
            egui::ComboBox::from_id_salt("logs_tab_level_combo")
                .width(74.0)
                .selected_text(if cfg.logging_enabled {
                    cfg.log_level.as_str()
                } else {
                    "off"
                })
                .show_ui(ui, |ui| {
                    for lvl in ["off", "error", "warn", "info", "debug", "trace"] {
                        let is_sel = if lvl == "off" {
                            !cfg.logging_enabled || cfg.log_level == "off"
                        } else {
                            cfg.logging_enabled && cfg.log_level == lvl
                        };
                        if ui.selectable_label(is_sel, lvl).clicked() {
                            cfg.logging_enabled = lvl != "off";
                            cfg.log_level = lvl.to_owned();
                            changed = true;
                        }
                    }
                });
            if ui.small_button("Enable Full Trace").clicked() {
                cfg.logging_enabled = true;
                cfg.log_level = "trace".to_owned();
                changed = true;
                state.log_filter = LogFilter::All;
                send_req(DaemonRequest::GetDiagnostics);
            }
            changed |= ui
                .checkbox(&mut cfg.sync_logs_enabled, "Sync log files")
                .on_hover_text("Opt-in (OFF by default): sync local logs with connected paired PCs over encrypted Noise TCP. Remote logs appear tagged as peer:<name> and are saved under shareinput/logs/.")
                .changed();
            ui.small(format!("({} buffered)", state.logs.len()));
        });
        if cfg.sync_logs_enabled {
            ui.small("Peer log sync is ON — syncing local entries over Noise TCP and saving peer-*.log under shareinput/logs/.");
        }
        if changed {
            send_req(DaemonRequest::UpdateConfig { config: cfg });
        }
    }
    ui.horizontal_wrapped(|ui| {
        if ui.small_button("Refresh").clicked() {
            send_req(DaemonRequest::GetLogs {
                since_seq: state.latest_log_seq,
            });
            send_req(DaemonRequest::GetDiagnostics);
        }
        if ui.small_button("Copy All").clicked() {
            let dump: String = state
                .logs
                .iter()
                .map(|l| match &l.location {
                    Some(loc) => format!("[{}ms] [{}] {} ({loc}): {}", l.timestamp_ms, l.level, l.target, l.message),
                    None => format!("[{}ms] [{}] {}: {}", l.timestamp_ms, l.level, l.target, l.message),
                })
                .collect::<Vec<_>>()
                .join("\n");
            ui.ctx().copy_text(dump);
            state.status_toast = Some(("Copied logs to clipboard".to_owned(), Instant::now()));
        }
        if ui.small_button("Copy Debug Bundle").clicked() {
            let mut dump = String::new();
            if let Some(st) = &state.status {
                dump.push_str(&format!(
                    "# shareinput debug bundle v{}\nHost: {} | State: {:?} | Paused: {} | Locked: {} | Elevated: {} ({})\nReq Mode: {} | Active Mode: {} | Detail: {}\nLink: {} | ECN fallback: {} | Coalesce: {} us\nPorts: UDP {}/{}/{}, TCP {} (fallback={})\nPackets tx/rx/drop/coalesced: {}/{}/{}/{} | Dead-man: {} | Uptime: {}s\nRTT p50/p95/p99/p99.9: {}/{}/{}/{} us ({} samples)\nRing->Send p50/p95/p99/p99.9: {}/{}/{}/{} us ({} samples)\nLog Level: {} (enabled={}, sync_logs={})\n\n",
                    kvm_proto::APP_VERSION,
                    st.local_name,
                    st.state,
                    st.paused,
                    st.screen_locked,
                    st.is_elevated,
                    st.user_mode,
                    st.config.operating_mode.label(),
                    st.effective_mode.label(),
                    st.effective_mode_detail,
                    if st.is_wireless_link { "Wi-Fi" } else { "Wired" },
                    st.ecn_fallback,
                    st.coalescer_us,
                    st.active_ports.input_udp,
                    st.active_ports.discovery_udp,
                    st.active_ports.mdns_udp,
                    st.active_ports.control_tcp,
                    st.active_ports.used_fallback,
                    st.packets_tx,
                    st.packets_rx,
                    st.packets_dropped,
                    st.packets_coalesced,
                    st.dead_man_triggers,
                    st.uptime_secs,
                    st.rtt_percentiles.p50_us,
                    st.rtt_percentiles.p95_us,
                    st.rtt_percentiles.p99_us,
                    st.rtt_percentiles.p999_us,
                    st.rtt_percentiles.samples,
                    st.ring_to_send_percentiles.p50_us,
                    st.ring_to_send_percentiles.p95_us,
                    st.ring_to_send_percentiles.p99_us,
                    st.ring_to_send_percentiles.p999_us,
                    st.ring_to_send_percentiles.samples,
                    st.config.log_level,
                    st.config.logging_enabled,
                    st.config.sync_logs_enabled,
                ));
                if !st.peers.is_empty() {
                    dump.push_str("# Peers:\n");
                    for p in &st.peers {
                        dump.push_str(&format!(
                            "  - {} ({}) addr={} ports={}/{} online={} layout=({},{}) perms={:?}\n",
                            p.display_name, p.peer_id, p.address, p.input_port, p.control_port, p.online, p.layout_x, p.layout_y, p.permissions
                        ));
                    }
                    dump.push('\n');
                }
            }
            if let Some(diag) = &state.diagnostics {
                dump.push_str(&format!(
                    "# Diagnostics ({} · {} · {}):\n",
                    diag.os_name, diag.session_type, diag.user_mode
                ));
                for c in &diag.checks {
                    dump.push_str(&format!("  [{:?}] {} ({}): {}\n", c.status, c.title, c.category, c.detail));
                }
                dump.push('\n');
            }
            dump.push_str(&format!("# Logs ({} entries):\n", state.logs.len()));
            for l in &state.logs {
                match &l.location {
                    Some(loc) => dump.push_str(&format!("[{}ms] [{}] {} ({loc}): {}\n", l.timestamp_ms, l.level, l.target, l.message)),
                    None => dump.push_str(&format!("[{}ms] [{}] {}: {}\n", l.timestamp_ms, l.level, l.target, l.message)),
                }
            }
            ui.ctx().copy_text(dump);
            state.status_toast = Some(("Copied debug bundle to clipboard".to_owned(), Instant::now()));
        }
        if ui.small_button("Save Log File").clicked() {
            send_req(DaemonRequest::SaveLogFile { path: None });
        }
        if ui
            .small_button("Open Logs Folder")
            .on_hover_text(
                app_logs_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "shareinput logs directory".to_owned()),
            )
            .clicked()
        {
            open_dir_in_os(app_logs_dir(), "logs folder", state);
        }
        if ui
            .small_button("Open Data Folder")
            .on_hover_text(
                app_data_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "shareinput data directory".to_owned()),
            )
            .clicked()
        {
            open_dir_in_os(app_data_dir(), "data folder", state);
        }
        if ui.small_button("Clear").clicked() {
            send_req(DaemonRequest::ClearLogs);
        }
    });
    if let Some(logs_dir) = app_logs_dir() {
        ui.add(
            egui::Label::new(
                egui::RichText::new(format!("Folder: {}", logs_dir.display()))
                    .small()
                    .weak(),
            )
            .wrap(),
        );
    }
    ui.separator();

    let mut shown = 0usize;
    for entry in state.logs.iter().rev() {
        let keep = match state.log_filter {
            LogFilter::All => true,
            LogFilter::Trace => true,
            LogFilter::Debug => matches!(entry.level.as_str(), "DEBUG" | "INFO" | "WARN" | "ERROR"),
            LogFilter::Info => matches!(entry.level.as_str(), "INFO" | "WARN" | "ERROR"),
            LogFilter::Warn => matches!(entry.level.as_str(), "WARN" | "ERROR"),
            LogFilter::Error => entry.level == "ERROR",
        };
        if !keep {
            continue;
        }
        shown += 1;
        let lvl_color = match entry.level.as_str() {
            "ERROR" => Color32::from_rgb(240, 95, 95),
            "WARN" => Color32::from_rgb(235, 180, 75),
            "INFO" => Color32::from_rgb(110, 200, 145),
            "DEBUG" => Color32::from_rgb(125, 185, 240),
            "TRACE" => Color32::from_rgb(180, 150, 230),
            _ => Color32::from_rgb(155, 165, 180),
        };
        let header = match &entry.location {
            Some(loc) => format!("{} ({loc}) — {}", entry.target, entry.message),
            None => format!("{} — {}", entry.target, entry.message),
        };
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(
                lvl_color,
                egui::RichText::new(format!("[{:5}]", entry.level))
                    .monospace()
                    .size(11.0),
            );
            ui.label(egui::RichText::new(header).monospace().size(11.0));
        });
    }

    if shown == 0 {
        ui.label("No matching log entries yet.");
    }
}

fn render_settings_view(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    section_card(ui, "Daemon Control", |ui| {
        render_daemon_controls(ui, state);
    });

    section_card(ui, "Privileges, Permanent Permissions & Revert", |ui| {
        ui.horizontal_wrapped(|ui| {
            let elev = crate::privilege::is_elevated();
            ui.label(format!("Current privilege: {}", crate::privilege::privilege_label()));
            if !elev {
                if ui.small_button(crate::privilege::elevate_button_label()).clicked() {
                    state.pending_elevate_request = true;
                }
            } else {
                ui.colored_label(Color32::from_rgb(100, 220, 145), "Elevated");
            }
        });
        ui.small("Grant firewall rules & persistent OS permissions once so you aren't prompted repeatedly, or revert everything shareinput changed on this PC.");
        ui.horizontal_wrapped(|ui| {
            if ui.small_button("Enable Permanent Permissions").clicked() {
                state.pending_perm_modal = true;
            }
            if ui.small_button("↩ Revert All Changes Made to This PC").clicked() {
                state.pending_revert_all_modal = true;
            }
        });
    });

    section_card(ui, "Performance & Latency Controls (Turn Off Overhead)", |ui| {
        ui.small("Disable logging, network scanning, beacons, histograms, or polling to eliminate every avoidable microsecond of jitter.");
        if let Some(status) = &state.status {
            let mut cfg = status.config.clone();
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                changed |= ui
                    .checkbox(&mut cfg.logging_enabled, "Logging enabled")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.sync_logs_enabled, "Sync log files")
                    .on_hover_text("OFF by default. When enabled on both PCs, syncs logs over Noise TCP and writes peer-<name>.log in shareinput/logs/.")
                    .changed();
                ui.label("Level:");
                egui::ComboBox::from_id_salt("log_level_combo")
                    .width(74.0)
                    .selected_text(cfg.log_level.as_str())
                    .show_ui(ui, |ui| {
                        for lvl in ["off", "error", "warn", "info", "debug", "trace"] {
                            if ui
                                .selectable_value(&mut cfg.log_level, lvl.to_owned(), lvl)
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
                changed |= ui
                    .checkbox(&mut cfg.network_scanning_enabled, "LAN/mDNS scanning")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.paired_beacons_enabled, "Paired UDP beacons")
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                changed |= ui
                    .checkbox(&mut cfg.telemetry_histograms_enabled, "RTT/send histograms")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.adaptive_coalescing_enabled, "Adaptive coalescing")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.clipboard_polling_enabled, "Clipboard polling")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.ecn_enabled, "L4S ECN (ECT(1))")
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                changed |= ui
                    .checkbox(
                        &mut cfg.high_priority_mode,
                        "High CPU & GPU priority (prevent OS / E-core / GPU throttling)",
                    )
                    .changed();
            });
            ui.small("Windows: HIGH_PRIORITY_CLASS + no EcoQoS + WDDM GPU High Priority + 1 ms timer + HighPerformance GPU. Linux/macOS: nice -10 / SCHED_RR / QOS_USER_INTERACTIVE (when permitted).");
            ui.horizontal_wrapped(|ui| {
                ui.label("UI stats refresh:");
                let poll_label = if cfg.stats_polling_ms == 0 {
                    "Manual (Off)".to_owned()
                } else {
                    format!("{} ms", cfg.stats_polling_ms)
                };
                egui::ComboBox::from_id_salt("stats_poll_combo")
                    .width(108.0)
                    .selected_text(poll_label)
                    .show_ui(ui, |ui| {
                        for ms in [0u32, 250, 500, 1000, 2000, 5000] {
                            let lbl = if ms == 0 {
                                "Manual (Off)".to_owned()
                            } else {
                                format!("{ms} ms")
                            };
                            if ui.selectable_value(&mut cfg.stats_polling_ms, ms, lbl).changed() {
                                changed = true;
                            }
                        }
                    });
                ui.label("Heartbeat:");
                egui::ComboBox::from_id_salt("hb_interval_combo")
                    .width(86.0)
                    .selected_text(format!("{} ms", cfg.heartbeat_interval_ms))
                    .show_ui(ui, |ui| {
                        for ms in [50u32, 100, 150, 250] {
                            if ui
                                .selectable_value(&mut cfg.heartbeat_interval_ms, ms, format!("{ms} ms"))
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
            });
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("Ultra-Low-Latency Preset (Min Overhead)").clicked() {
                    cfg.logging_enabled = false;
                    cfg.sync_logs_enabled = false;
                    cfg.log_level = "off".to_owned();
                    cfg.network_scanning_enabled = false;
                    cfg.paired_beacons_enabled = false;
                    cfg.telemetry_histograms_enabled = false;
                    cfg.adaptive_coalescing_enabled = false;
                    cfg.clipboard_polling_enabled = false;
                    cfg.high_priority_mode = true;
                    cfg.stats_polling_ms = 2000;
                    cfg.heartbeat_interval_ms = 100;
                    changed = true;
                }
                if ui.small_button("Balanced Defaults").clicked() {
                    cfg.logging_enabled = true;
                    cfg.sync_logs_enabled = false;
                    cfg.log_level = "info".to_owned();
                    cfg.network_scanning_enabled = true;
                    cfg.paired_beacons_enabled = true;
                    cfg.telemetry_histograms_enabled = true;
                    cfg.adaptive_coalescing_enabled = true;
                    cfg.clipboard_polling_enabled = true;
                    cfg.ecn_enabled = true;
                    cfg.high_priority_mode = false;
                    cfg.stats_polling_ms = 500;
                    cfg.heartbeat_interval_ms = 50;
                    changed = true;
                }
            });
            if changed {
                send_req(DaemonRequest::UpdateConfig { config: cfg });
            }
        } else {
            ui.label("Start the daemon to tune latency & overhead features.");
        }
    });

    section_card(ui, "App Data & Log Files", |ui| {
        let data_dir = app_data_dir();
        let logs_dir = app_logs_dir();
        if let Some(ref d) = data_dir {
            ui.add(
                egui::Label::new(egui::RichText::new(format!("Data folder: {}", d.display())).small())
                    .wrap(),
            );
        }
        if let Some(ref l) = logs_dir {
            ui.add(
                egui::Label::new(egui::RichText::new(format!("Logs folder: {}", l.display())).small())
                    .wrap(),
            );
        }
        ui.add_space(3.0);
        ui.horizontal_wrapped(|ui| {
            if ui.small_button("Open Data Folder").clicked() {
                open_dir_in_os(data_dir.clone(), "data folder", state);
            }
            if ui.small_button("Open Logs Folder").clicked() {
                open_dir_in_os(logs_dir.clone(), "logs folder", state);
            }
            if ui.small_button("Copy Data Path").clicked()
                && let Some(ref d) = data_dir
            {
                ui.ctx().copy_text(d.display().to_string());
                state.status_toast = Some(("Copied data folder path".to_owned(), Instant::now()));
            }
            if ui.small_button("Copy Logs Path").clicked()
                && let Some(ref l) = logs_dir
            {
                ui.ctx().copy_text(l.display().to_string());
                state.status_toast = Some(("Copied logs folder path".to_owned(), Instant::now()));
            }
        });
    });

    section_card(ui, "What to Share (Global)", |ui| {
        ui.label("Choose exactly which inputs and data shareinput shares or blocks in both directions. (Scroll Lock & Ctrl+Alt+Pause always stay active for safety.)");
        if let Some(status) = &state.status {
            let mut cfg = status.config.clone();
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                changed |= ui
                    .checkbox(&mut cfg.share_mouse_move, "Mouse movement")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.share_mouse_buttons, "Mouse clicks")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.share_mouse_scroll, "Mouse scroll")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.share_keyboard, "Keyboard")
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                changed |= ui
                    .checkbox(&mut cfg.share_clipboard, "Clipboard")
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.share_layout_sync, "Auto layout sync")
                    .changed();
                changed |= ui
                    .checkbox(
                        &mut cfg.share_discovery_broadcast,
                        "LAN discovery visibility",
                    )
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("Share All").clicked() {
                    cfg.share_mouse_move = true;
                    cfg.share_mouse_buttons = true;
                    cfg.share_mouse_scroll = true;
                    cfg.share_keyboard = true;
                    cfg.share_clipboard = true;
                    cfg.share_layout_sync = true;
                    cfg.share_discovery_broadcast = true;
                    changed = true;
                }
                if ui.small_button("Inputs Only (No Clipboard)").clicked() {
                    cfg.share_mouse_move = true;
                    cfg.share_mouse_buttons = true;
                    cfg.share_mouse_scroll = true;
                    cfg.share_keyboard = true;
                    cfg.share_clipboard = false;
                    changed = true;
                }
                if ui.small_button("Clipboard Only (No Input)").clicked() {
                    cfg.share_mouse_move = false;
                    cfg.share_mouse_buttons = false;
                    cfg.share_mouse_scroll = false;
                    cfg.share_keyboard = false;
                    cfg.share_clipboard = true;
                    changed = true;
                }
                if ui.small_button("Block All").clicked() {
                    cfg.share_mouse_move = false;
                    cfg.share_mouse_buttons = false;
                    cfg.share_mouse_scroll = false;
                    cfg.share_keyboard = false;
                    cfg.share_clipboard = false;
                    cfg.share_layout_sync = false;
                    cfg.share_discovery_broadcast = false;
                    changed = true;
                }
            });
            if changed {
                send_req(DaemonRequest::UpdateConfig { config: cfg });
            }
        } else {
            ui.label("Start the daemon to customize what is shared.");
        }
    });

    section_card(ui, "Connections, Remember & Autoconnect", |ui| {
        if let Some(status) = &state.status {
            let mut cfg = status.config.clone();
            let mut changed = false;
            changed |= ui
                .checkbox(
                    &mut cfg.remember_connections,
                    "Remember paired connections across restarts & reboots",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut cfg.autoconnect_enabled,
                    "Automatically connect to paired PCs when detected on LAN",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut cfg.stop_scan_when_connected,
                    "Stop scanning automatically once connected (saves CPU & network cycles)",
                )
                .changed();
            ui.add_enabled_ui(cfg.autoconnect_enabled, |ui| {
                changed |= ui
                    .checkbox(
                        &mut cfg.autoconnect_on_startup,
                        "Connect to default / remembered PC immediately on startup",
                    )
                    .changed();
            });

            // Default connection selector
            let current_default_label = cfg
                .default_peer_id
                .as_deref()
                .and_then(|id| status.peers.iter().find(|p| p.peer_id == id))
                .map(|p| p.display_name.clone())
                .unwrap_or_else(|| "None (first available)".to_owned());
            ui.horizontal_wrapped(|ui| {
                ui.label("Default connection:");
                egui::ComboBox::from_id_salt("default_peer_combo")
                    .width(220.0)
                    .selected_text(current_default_label)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_value(&mut cfg.default_peer_id, None, "None (first available)")
                            .changed()
                        {
                            changed = true;
                        }
                        for peer in &status.peers {
                            if ui
                                .selectable_value(
                                    &mut cfg.default_peer_id,
                                    Some(peer.peer_id.clone()),
                                    format!("{} ({})", peer.display_name, peer.address),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
            });

            if changed {
                send_req(DaemonRequest::UpdateConfig { config: cfg });
            }
        } else {
            ui.label("Start the daemon to configure autoconnect & remembered connections.");
        }
    });

    section_card(ui, "Operating Mode & Network Ports", |ui| {
        if let Some(status) = &state.status {
            if !state.ports_initialized {
                state.port_in_buf = status.config.input_port.to_string();
                state.port_disc_buf = status.config.discovery_port.to_string();
                state.port_ctrl_buf = status.config.control_port.to_string();
                state.port_mdns_buf = status.config.mdns_port.to_string();
                state.ports_initialized = true;
            }
            let mut cfg = status.config.clone();
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                ui.label("Operating Mode:");
                for m in [OperatingMode::Standard, OperatingMode::Kernel] {
                    if ui
                        .selectable_value(&mut cfg.operating_mode, m, m.label())
                        .changed()
                    {
                        changed = true;
                    }
                }
                ui.small(format!(
                    "(active: {})",
                    if status.effective_mode_detail.is_empty() {
                        status.effective_mode.label()
                    } else {
                        status.effective_mode_detail.as_str()
                    }
                ));
            });
            ui.small("Standard enables all minimal-latency tuning (1 ns slack / 1 ms timer, core pinning off CPU 0, MMCSS / SCHED_RR / QOS_UI, no-EcoQoS, NQB+rtrb).");
            ui.small("Kernel mode note: no kernel driver (KMDF/Interception or /dev/uinput injector) is implemented yet — it only runs SCHED_RR + /dev/uinput readiness probe on Linux and TimeCrit + MMCSS on Windows. Open Dashboard/Logs (level: trace) for exact OS errors.");

            changed |= ui
                .checkbox(
                    &mut cfg.auto_fallback_ports,
                    "Automatically pick free fallback ports if default ports are occupied",
                )
                .changed();
            ui.horizontal_wrapped(|ui| {
                ui.label("Input UDP:");
                ui.add(egui::TextEdit::singleline(&mut state.port_in_buf).desired_width(58.0));
                ui.label("Beacon UDP:");
                ui.add(egui::TextEdit::singleline(&mut state.port_disc_buf).desired_width(58.0));
                ui.label("mDNS UDP:");
                ui.add(egui::TextEdit::singleline(&mut state.port_mdns_buf).desired_width(58.0));
                ui.label("Control TCP:");
                ui.add(egui::TextEdit::singleline(&mut state.port_ctrl_buf).desired_width(58.0));
                if ui.button("Save Ports").clicked() {
                    if let (Ok(p_in), Ok(p_disc), Ok(p_mdns), Ok(p_ctrl)) = (
                        state.port_in_buf.trim().parse::<u16>(),
                        state.port_disc_buf.trim().parse::<u16>(),
                        state.port_mdns_buf.trim().parse::<u16>(),
                        state.port_ctrl_buf.trim().parse::<u16>(),
                    ) && p_in > 0 && p_disc > 0 && p_mdns > 0 && p_ctrl > 0
                    {
                        cfg.input_port = p_in;
                        cfg.discovery_port = p_disc;
                        cfg.mdns_port = p_mdns;
                        cfg.control_port = p_ctrl;
                        changed = true;
                        state.status_toast = Some((
                            "Saved ports — restart daemon to bind new ports.".to_owned(),
                            Instant::now(),
                        ));
                    } else {
                        state.exc_error = Some("All ports must be between 1 and 65535.".to_owned());
                    }
                }
            });
            if status.active_ports.used_fallback {
                ui.colored_label(
                    Color32::from_rgb(240, 175, 75),
                    format!(
                        "Warning: Default port(s) occupied — active: UDP {}/{}, TCP {}",
                        status.active_ports.input_udp,
                        status.active_ports.discovery_udp,
                        status.active_ports.control_tcp
                    ),
                );
            }
            if changed {
                send_req(DaemonRequest::UpdateConfig { config: cfg });
            }
        } else {
            ui.label("Start the daemon to configure operating mode & ports.");
        }
    });

    section_card(ui, "Firewall Exceptions", |ui| {
        ui.label("Manage allowed LAN subnets, IPs, ports, and app exception across Linux (UFW/firewalld), Windows Firewall, and macOS/BSD (pf).");
        if let Some(status) = &state.status {
            let subnet = if status.detected_subnet.is_empty() {
                "192.168.1.0/24"
            } else {
                status.detected_subnet.as_str()
            };
            let mut rules = if status.config.firewall_exceptions.is_empty() {
                FirewallException::default_rules_with_ports(
                    subnet,
                    status.config.input_port,
                    status.config.discovery_port,
                    status.config.mdns_port,
                    status.config.control_port,
                )
            } else {
                status.config.firewall_exceptions.clone()
            };
            let mut rules_changed = false;
            let mut include_app = status.config.include_app_firewall_exception;
            if ui
                .checkbox(
                    &mut include_app,
                    "Include application-level firewall exception for shareinput",
                )
                .changed()
            {
                let mut cfg = status.config.clone();
                cfg.include_app_firewall_exception = include_app;
                send_req(DaemonRequest::UpdateConfig { config: cfg });
            }
            let mut remove_idx: Option<usize> = None;

            for (idx, rule) in rules.iter_mut().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    rules_changed |= ui.checkbox(&mut rule.enabled, "").changed();
                    ui.strong(&rule.label);
                    ui.label(format!(
                        "— {} : {} / {}",
                        rule.source_cidr,
                        rule.port,
                        rule.protocol.as_upper()
                    ));
                    if ui.small_button("Remove").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }

            if let Some(idx) = remove_idx {
                rules.remove(idx);
                rules_changed = true;
            }

            ui.separator();
            ui.small("Add custom exception (e.g. another LAN subnet, specific peer IP, or 'any'):");
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_exc_label)
                        .hint_text("Label")
                        .desired_width(120.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_exc_cidr)
                        .hint_text(subnet)
                        .desired_width(130.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_exc_port)
                        .hint_text("Port")
                        .desired_width(60.0),
                );
                egui::ComboBox::from_id_salt("new_exc_proto")
                    .width(64.0)
                    .selected_text(state.new_exc_proto.as_upper())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut state.new_exc_proto, FirewallProtocol::Udp, "UDP");
                        ui.selectable_value(&mut state.new_exc_proto, FirewallProtocol::Tcp, "TCP");
                    });
                if ui.button("+ Add").clicked() {
                    match state.new_exc_port.trim().parse::<u16>() {
                        Ok(port) if port > 0 => {
                            let cand = FirewallException {
                                label: if state.new_exc_label.trim().is_empty() {
                                    format!("Custom {} {}", state.new_exc_proto.as_upper(), port)
                                } else {
                                    state.new_exc_label.trim().to_owned()
                                },
                                source_cidr: if state.new_exc_cidr.trim().is_empty() {
                                    subnet.to_owned()
                                } else {
                                    state.new_exc_cidr.trim().to_owned()
                                },
                                port,
                                protocol: state.new_exc_proto,
                                enabled: true,
                            };
                            match cand.validate() {
                                Ok(()) => {
                                    rules.push(cand);
                                    state.new_exc_label.clear();
                                    state.new_exc_port.clear();
                                    state.exc_error = None;
                                    rules_changed = true;
                                }
                                Err(err) => {
                                    state.exc_error = Some(err.to_owned());
                                }
                            }
                        }
                        _ => {
                            state.exc_error = Some("port must be between 1 and 65535".to_owned());
                        }
                    }
                }
            });

            if let Some(err) = &state.exc_error {
                ui.colored_label(Color32::from_rgb(235, 100, 100), format!("Error: {err}"));
            }

            if rules_changed {
                let mut cfg = status.config.clone();
                cfg.firewall_exceptions = rules.clone();
                send_req(DaemonRequest::UpdateConfig { config: cfg });
            }

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Apply All Exceptions").clicked() {
                    state.pending_fw_confirm = Some(rules.clone());
                }
                if ui.button("↩ Revert Rules").clicked() {
                    send_req(DaemonRequest::RevertFirewallExceptions);
                    send_req(DaemonRequest::GetDiagnostics);
                }
                if ui.button("Reset to Defaults").clicked() {
                    let mut cfg = status.config.clone();
                    cfg.firewall_exceptions = FirewallException::default_rules_with_ports(
                        subnet,
                        status.config.input_port,
                        status.config.discovery_port,
                        status.config.mdns_port,
                        status.config.control_port,
                    );
                    state.new_exc_cidr = subnet.to_owned();
                    state.exc_error = None;
                    send_req(DaemonRequest::UpdateConfig { config: cfg });
                }
            });

            ui.collapsing("Manual Firewall Commands (Apply & Revert)", |ui| {
                let manual_apply = rules
                    .iter()
                    .filter(|r| r.enabled)
                    .map(|r| {
                        format!(
                            "sudo ufw allow from {} to any port {} proto {}",
                            r.source_cidr,
                            r.port,
                            r.protocol.as_str()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" && ")
                    + " && sudo ufw status";
                let manual_revert = rules
                    .iter()
                    .map(|r| {
                        format!(
                            "sudo ufw delete allow from {} to any port {} proto {}",
                            r.source_cidr,
                            r.port,
                            r.protocol.as_str()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
                    + "; sudo ufw status";
                ui.horizontal(|ui| {
                    ui.small("Apply:");
                    if ui.small_button("Copy Apply").clicked() {
                        ui.ctx().copy_text(manual_apply.clone());
                    }
                });
                ui.add(egui::Label::new(egui::RichText::new(&manual_apply).monospace().size(10.5)).wrap());
                ui.horizontal(|ui| {
                    ui.small("Revert:");
                    if ui.small_button("Copy Revert").clicked() {
                        ui.ctx().copy_text(manual_revert.clone());
                    }
                });
                ui.add(egui::Label::new(egui::RichText::new(&manual_revert).monospace().size(10.5)).wrap());
            });
        } else {
            ui.label("Start the daemon to view, customize, and apply firewall exceptions.");
        }
    });

    section_card(ui, "Startup & System Tray", |ui| {
        let mut enabled = state.autostart_enabled;
        let mut changed = false;
        changed |= ui
            .checkbox(&mut enabled, "Start shareinput automatically when I sign in")
            .changed();
        ui.add_enabled_ui(enabled, |ui| {
            changed |= ui
                .checkbox(
                    &mut state.autostart_minimized,
                    "Start minimized in system tray (lowest overhead)",
                )
                .changed();
        });
        if changed {
            match crate::autostart::set_enabled(enabled, state.autostart_minimized) {
                Ok(()) => {
                    state.autostart_enabled = enabled;
                    state.autostart_msg = Some(if enabled {
                        "Autostart enabled.".to_owned()
                    } else {
                        "Autostart disabled.".to_owned()
                    });
                }
                Err(err) => {
                    state.autostart_msg = Some(format!("Failed to update autostart: {err}"));
                }
            }
        }
        if let Some(msg) = &state.autostart_msg {
            ui.small(msg);
        }
        ui.add_space(6.0);
        ui.label("• Closing the window (×) minimizes shareinput to the system tray.");
        ui.label("• Use the tray menu → 'Quit shareinput' to exit completely.");
        if ui.button("Hide Window to Tray Now").clicked() {
            state.request_hide_to_tray = true;
        }
    });

    section_card(ui, "Screen Lock (Scroll Lock) & Hotkeys", |ui| {
        if let Some(status) = &state.status {
            let mut cfg = status.config.clone();
            if ui
                .checkbox(
                    &mut cfg.scroll_lock_toggles_screen_lock,
                    "Scroll Lock locks inputs to the current screen (press again to unlock)",
                )
                .changed()
            {
                send_req(DaemonRequest::UpdateConfig { config: cfg });
            }
            let locked = status.screen_locked;
            if ui
                .button(if locked {
                    "Unlock Screen Now"
                } else {
                    "Lock to Current Screen Now"
                })
                .clicked()
            {
                send_req(DaemonRequest::ToggleScreenLock);
            }
        }
        ui.add_space(4.0);
        ui.label("• Move cursor past the highlighted screen edge to switch seamlessly.");
        ui.label("• Push back across the entry edge to return at the exact same seam point.");
        ui.label("• Emergency panic release hotkey: Ctrl+Alt+Pause (unlocks & returns to Local immediately).");
        ui.label("• Unfocused / hidden UI throttles repainting & IPC automatically for minimal CPU/GPU.");
    });

    section_card(ui, "About shareinput", |ui| {
        ui.label("shareinput v1.0.0");
        ui.label("Author: dinomonkeyx");
        ui.label("Author Name: Chiranjeeb Das");
        ui.label("Pure user-space Rust LAN KVM — Noise_IKpsk2 + ChaCha20-Poly1305 encryption, zero kernel drivers.");
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.hyperlink_to("GitHub Repository", kvm_proto::GITHUB_URL);
            ui.separator();
            ui.hyperlink_to(
                egui::RichText::new("Support on GitHub Sponsors")
                    .strong()
                    .color(Color32::from_rgb(234, 74, 170)),
                kvm_proto::GITHUB_SPONSORS_URL,
            );
        });
        if let Some(st) = &state.status {
            let short = &st.local_public_key_hex[..st.local_public_key_hex.len().min(24)];
            ui.small(format!("Local identity key: {short}…"));
        }
    });
}

fn render_sas_modal(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    let Some(session) = state
        .status
        .as_ref()
        .and_then(|s| s.pairing_session.clone())
    else {
        return;
    };
    if !session.active {
        return;
    }

    let mut open = true;
    let mut cancelled = false;

    let title = if session.direct_accept && session.is_incoming {
        "Incoming Connection Request"
    } else if session.direct_accept {
        "Verifying Connection"
    } else {
        "Pairing Verification"
    };

    egui::Window::new(title)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .max_width(modal_max_width(ui.ctx()))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ui.ctx(), |ui| {
            ui.label(format!("Device: {}", session.peer_name));
            if !session.peer_address.is_empty() {
                ui.small(format!("IP Address: {}", session.peer_address));
            }

            if !session.direct_accept
                && let Some(pin) = &session.pin
            {
                ui.add_space(4.0);
                ui.label("Enter this 6-digit PIN on the other PC:");
                ui.heading(pin);
            }

            if session.awaiting_sas_approval {
                if let Some(sas) = &session.sas_code {
                    ui.separator();
                    ui.label("Verify BOTH screens show this exact code:");
                    ui.heading(format!("{}-{}", &sas[..3], &sas[3..]));
                    ui.add_space(6.0);
                    let accept_label = if session.direct_accept {
                        "Accept & Connect"
                    } else {
                        "Approve & Pin Peer"
                    };
                    ui.horizontal(|ui| {
                        if ui.button(accept_label).clicked() {
                            send_req(DaemonRequest::ApproveSas {
                                session_id: session.session_id.clone(),
                                approved: true,
                            });
                            if let Some(st) = state.status.as_mut() {
                                st.pairing_session = None;
                            }
                        }
                        if ui.button("Reject").clicked() {
                            cancelled = true;
                        }
                    });
                }
            } else if session.direct_accept && !session.is_incoming {
                if let Some(sas) = &session.sas_code {
                    ui.separator();
                    ui.label("Confirm this code matches on the other PC:");
                    ui.heading(format!("{}-{}", &sas[..3], &sas[3..]));
                }
                ui.add_space(6.0);
                ui.label("Waiting for the other PC to click Accept…");
                ui.add_space(6.0);
                if ui.button("Cancel Request").clicked() {
                    cancelled = true;
                }
            } else {
                ui.add_space(6.0);
                ui.label("Waiting for peer to connect…");
                ui.add_space(6.0);
                if ui.button("Cancel Pairing").clicked() {
                    cancelled = true;
                }
            }
        });

    if !open || cancelled {
        send_req(DaemonRequest::ApproveSas {
            session_id: session.session_id,
            approved: false,
        });
        if let Some(st) = state.status.as_mut() {
            st.pairing_session = None;
        }
    }
}

fn render_firewall_warning_modal(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    let Some(rules) = state.pending_fw_confirm.clone() else {
        return;
    };
    let mut open = true;
    let mut confirm = false;
    let mut cancel = false;

    egui::Window::new("Firewall Permission Warning")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .max_width(modal_max_width(ui.ctx()))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ui.ctx(), |ui| {
            ui.colored_label(
                Color32::from_rgb(240, 185, 75),
                egui::RichText::new("You are about to open inbound firewall rules on this computer.")
                    .strong(),
            );
            ui.add_space(4.0);
            ui.label("Only proceed on a trusted private/home LAN. You can revert these rules anytime from Settings or the Dashboard.");
            ui.separator();
            for r in rules.iter().filter(|e| e.enabled) {
                ui.label(
                    egui::RichText::new(format!(
                        "• Allow {} : {} / {}  ({})",
                        r.source_cidr,
                        r.port,
                        r.protocol.as_upper(),
                        r.label
                    ))
                    .monospace()
                    .size(11.0),
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("I Understand — Apply Rules").clicked() {
                    confirm = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

    if confirm {
        state.pending_fw_confirm = None;
        send_req(DaemonRequest::ApplyFirewallExceptions { exceptions: rules });
        send_req(DaemonRequest::GetDiagnostics);
    } else if !open || cancel {
        state.pending_fw_confirm = None;
    }
}

fn render_permanent_permissions_modal(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    if !state.pending_perm_modal {
        return;
    }
    let mut open = true;
    let mut apply = false;
    let mut cancel = false;

    egui::Window::new("Enable Permanent Permissions")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .max_width(modal_max_width(ui.ctx()))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ui.ctx(), |ui| {
            ui.label("Apply persistent firewall & OS permissions in ONE privilege prompt so shareinput stops asking repeatedly:");
            ui.separator();
            ui.label("• Persistent firewall exceptions (configured ports & app rule)");
            if cfg!(target_os = "linux") {
                ui.checkbox(
                    &mut state.perm_include_uinput_or_task,
                    "Add persistent /dev/uinput udev rule & 'input' group (for optional kernel fast-path)",
                );
                ui.label("• Ensure XDG desktop entry exists (so Wayland portals remember shareinput)");
            } else if cfg!(windows) {
                ui.checkbox(
                    &mut state.perm_include_uinput_or_task,
                    "Create elevated Task Scheduler logon task (avoids repeated UAC prompts)",
                );
            }
            ui.checkbox(
                &mut state.perm_trust_local_cert,
                "Trust bundled local Root CA certificate (if present next to app)",
            );
            ui.add_space(6.0);
            ui.small("Everything applied here can be cleanly undone via 'Revert All Changes'.");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Apply Once Permanently").clicked() {
                    apply = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

    if apply {
        state.pending_perm_modal = false;
        send_req(DaemonRequest::EnablePermanentPermissions {
            include_uinput_or_task: state.perm_include_uinput_or_task,
            trust_local_cert: state.perm_trust_local_cert,
        });
        send_req(DaemonRequest::GetDiagnostics);
    } else if !open || cancel {
        state.pending_perm_modal = false;
    }
}

fn render_revert_all_modal(
    ui: &mut egui::Ui,
    state: &mut UiState,
    send_req: &dyn Fn(DaemonRequest),
) {
    if !state.pending_revert_all_modal {
        return;
    }
    let mut open = true;
    let mut confirm = false;
    let mut cancel = false;

    egui::Window::new("↩ Revert All Changes Made to This PC")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .max_width(modal_max_width(ui.ctx()))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ui.ctx(), |ui| {
            ui.colored_label(
                Color32::from_rgb(240, 185, 75),
                egui::RichText::new("This will cleanly undo every persistent system change made by shareinput:").strong(),
            );
            ui.separator();
            ui.label("• Remove all shareinput firewall port & app rules");
            if cfg!(target_os = "linux") {
                ui.label("• Remove /etc/udev/rules.d/70-shareinput.rules & reload udev");
                ui.label("• Remove local Root CA trust (if installed)");
                ui.label("• Remove shareinput XDG desktop & autostart entries");
            } else if cfg!(windows) {
                ui.label("• Delete \\shareinput\\ShareInputElevated scheduled task");
                ui.label("• Remove HKCU Run autostart entry");
                ui.label("• Remove local shareinput Root CA cert (if installed)");
            } else if cfg!(target_os = "macos") {
                ui.label("• Remove pf anchor & LaunchAgent plist");
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Yes — Revert All Changes").clicked() {
                    confirm = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

    if confirm {
        state.pending_revert_all_modal = false;
        send_req(DaemonRequest::RevertAllSystemChanges);
        send_req(DaemonRequest::GetDiagnostics);
    } else if !open || cancel {
        state.pending_revert_all_modal = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{self, Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape};
    use kvm_proto::ipc::{ActivePorts, ConnectionConfig, LatencyPercentiles};
    use std::cell::RefCell;

    fn sample_status(state: ConnectionState) -> DaemonStatus {
        DaemonStatus {
            state,
            paused: false,
            active_peer: Some("peer-a".to_owned()),
            connected_peer_ids: vec!["peer-a".to_owned()],
            pairing_mode: false,
            accepting_connections: true,
            pairing_session: None,
            local_name: "TEST-PC".to_owned(),
            local_public_key_hex: "00".repeat(32),
            rtt_us: 120,
            jitter_us: 15,
            packets_tx: 100,
            packets_rx: 95,
            packets_dropped: 0,
            packets_coalesced: 12,
            dead_man_triggers: 0,
            uptime_secs: 42,
            user_mode: "Standard".to_owned(),
            is_elevated: false,
            screen_locked: false,
            locked_screen_name: None,
            config: ConnectionConfig::default(),
            detected_subnet: "192.168.1.0/24".to_owned(),
            active_ports: ActivePorts::default(),
            effective_mode: OperatingMode::Standard,
            effective_mode_detail: "Standard".to_owned(),
            is_wireless_link: false,
            ecn_fallback: false,
            coalescer_us: 0,
            rtt_percentiles: LatencyPercentiles::default(),
            ring_to_send_percentiles: LatencyPercentiles::default(),
            log_count: 1,
            clip_yield_events: 0,
            clip_dedup_dropped: 0,
            local_monitors: Vec::new(),
            peers: vec![PeerInfo {
                peer_id: "peer-a".to_owned(),
                display_name: "LinuxPC".to_owned(),
                address: "192.168.1.20".to_owned(),
                input_port: 24810,
                control_port: 24812,
                public_key_hex: "11".repeat(32),
                online: true,
                layout_x: 1.0,
                layout_y: 0.0,
                permissions: kvm_proto::ipc::PeerPermissions::default(),
                autoconnect: true,
                is_default: true,
            }],
            discovered_hosts: Vec::new(),
        }
    }

    fn base_input(events: Vec<Event>) -> RawInput {
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1100.0, 900.0))),
            events,
            ..Default::default()
        }
    }

    fn find_text_center(shapes: &[egui::epaint::ClippedShape], label: &str) -> Option<Pos2> {
        for cs in shapes {
            if let Shape::Text(t) = &cs.shape
                && t.galley.text().trim() == label
            {
                return Some(t.visual_bounding_rect().center());
            }
        }
        None
    }

    /// Renders `render_main_view` headlessly, locates a button/checkbox by exact visible label,
    /// performs a real pointer move + click down + click up, and returns all emitted `DaemonRequest`s.
    fn click_label(ctx: &egui::Context, state: &mut UiState, label: &str) -> Vec<DaemonRequest> {
        let emitted = RefCell::new(Vec::new());
        let mut target = None;
        for _ in 0..3 {
            let mut out = ctx.run_ui(base_input(Vec::new()), |ui| {
                render_main_view(ui, state, &|r| emitted.borrow_mut().push(r));
            });
            out.textures_delta.clear();
            target = find_text_center(&out.shapes, label);
            if target.is_some() {
                break;
            }
        }
        let pos = target.unwrap_or_else(|| panic!("label '{label}' not rendered in UI"));
        emitted.borrow_mut().clear();
        let mut out1 = ctx.run_ui(
            base_input(vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
            ]),
            |ui| {
                render_main_view(ui, state, &|r| emitted.borrow_mut().push(r));
            },
        );
        out1.textures_delta.clear();
        let mut out2 = ctx.run_ui(
            base_input(vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed: false,
                    modifiers: Modifiers::NONE,
                },
            ]),
            |ui| {
                render_main_view(ui, state, &|r| emitted.borrow_mut().push(r));
            },
        );
        out2.textures_delta.clear();
        emitted.into_inner()
    }

    #[test]
    fn header_buttons_emit_exact_requests_and_ui_actions() {
        let ctx = egui::Context::default();
        let mut state = UiState {
            status: Some(sample_status(ConnectionState::Local)),
            daemon_running: true,
            ..Default::default()
        };

        // Pause -> SetPaused { paused: true }
        let reqs = click_label(&ctx, &mut state, "Pause");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::SetPaused { paused: true })));

        // Lock -> ToggleScreenLock
        let reqs = click_label(&ctx, &mut state, "Lock");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::ToggleScreenLock)));

        // Release -> ReleaseAllNow
        let reqs = click_label(&ctx, &mut state, "Release");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::ReleaseAllNow)));

        // Stop -> pending_daemon_action = Some(Stop)
        let _ = click_label(&ctx, &mut state, "Stop");
        assert_eq!(state.pending_daemon_action, Some(DaemonAction::Stop));

        // Hide to Tray -> request_hide_to_tray = true
        let _ = click_label(&ctx, &mut state, "Hide to Tray");
        assert!(state.request_hide_to_tray);

        // When stopped, "Start Daemon" sets pending_daemon_action = Some(Start)
        state.daemon_running = false;
        state.pending_daemon_action = None;
        let _ = click_label(&ctx, &mut state, "Start Daemon");
        assert_eq!(state.pending_daemon_action, Some(DaemonAction::Start));
    }

    #[test]
    fn dashboard_quick_controls_and_return_local_buttons() {
        let ctx = egui::Context::default();
        let mut state = UiState {
            active_tab: ActiveTab::Dashboard,
            status: Some(sample_status(ConnectionState::Local)),
            daemon_running: true,
            ..Default::default()
        };

        // Start LAN Broadcast button
        let reqs = click_label(&ctx, &mut state, "Start LAN Broadcast");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::SetPairingMode { enabled: true })));

        // Stop LAN Broadcast when active
        if let Some(s) = state.status.as_mut() {
            s.pairing_mode = true;
        }
        let reqs = click_label(&ctx, &mut state, "Stop LAN Broadcast");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::SetPairingMode { enabled: false })));

        // High CPU/GPU priority toggle (default ON -> click turns OFF)
        let reqs = click_label(&ctx, &mut state, "High CPU/GPU: ON");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::UpdateConfig { config } if !config.high_priority_mode)));

        // Return Local appears in Peers tab while REMOTE and emits ReleaseAllNow
        state.active_tab = ActiveTab::Peers;
        if let Some(s) = state.status.as_mut() {
            s.state = ConnectionState::Remote;
        }
        let reqs = click_label(&ctx, &mut state, "Return Local");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::ReleaseAllNow)));
    }

    #[test]
    fn tab_navigation_and_pairing_broadcast_buttons() {
        let ctx = egui::Context::default();
        let mut state = UiState {
            active_tab: ActiveTab::Dashboard,
            status: Some(sample_status(ConnectionState::Local)),
            daemon_running: true,
            ..Default::default()
        };

        // Clicking "Logs" tab switches tab AND emits GetLogs
        let reqs = click_label(&ctx, &mut state, "Logs");
        assert!(state.active_tab == ActiveTab::Logs);
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::GetLogs { .. })));

        // Clicking "Connect" tab switches to Pairing and exposes LAN Broadcast toggle
        let _ = click_label(&ctx, &mut state, "Connect");
        assert!(state.active_tab == ActiveTab::Pairing);
        let reqs = click_label(&ctx, &mut state, "Start LAN Broadcast / Scan");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::SetPairingMode { enabled: true })));
        if let Some(s) = state.status.as_mut() {
            s.pairing_mode = true;
        }
        let reqs = click_label(&ctx, &mut state, "Stop LAN Broadcast");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::SetPairingMode { enabled: false })));

        // Clicking "Layout" tab renders layout canvas cleanly
        let _ = click_label(&ctx, &mut state, "Layout");
        assert!(state.active_tab == ActiveTab::Layout);

        // Clicking "Peers" tab switches cleanly and renders Disconnect button
        let _ = click_label(&ctx, &mut state, "Peers");
        assert!(state.active_tab == ActiveTab::Peers);
        let reqs = click_label(&ctx, &mut state, "Disconnect");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::DisconnectPeer { peer_id } if peer_id == "peer-a")));
    }

    #[test]
    fn logs_tab_buttons_sync_logs_trace_save_and_clear() {
        let ctx = egui::Context::default();
        let mut state = UiState {
            active_tab: ActiveTab::Logs,
            status: Some(sample_status(ConnectionState::Local)),
            daemon_running: true,
            ..Default::default()
        };

        // "Sync log files" checkbox toggles sync_logs_enabled: false -> true
        let reqs = click_label(&ctx, &mut state, "Sync log files");
        assert!(
            reqs.iter().any(|r| matches!(r, DaemonRequest::UpdateConfig { config } if config.sync_logs_enabled)),
            "expected UpdateConfig with sync_logs_enabled=true, got {reqs:?}"
        );

        // "Enable Full Trace" turns logging on at trace level and refreshes diagnostics
        let reqs = click_label(&ctx, &mut state, "Enable Full Trace");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::UpdateConfig { config } if config.logging_enabled && config.log_level == "trace")));
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::GetDiagnostics)));

        // "Save Log File", "Open Logs Folder", "Open Data Folder" & "Clear"
        let reqs = click_label(&ctx, &mut state, "Save Log File");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::SaveLogFile { path: None })));
        let _ = click_label(&ctx, &mut state, "Open Logs Folder");
        assert!(
            state
                .status_toast
                .as_ref()
                .is_some_and(|(m, _)| m.contains("logs folder") && m.contains("shareinput"))
        );
        let _ = click_label(&ctx, &mut state, "Open Data Folder");
        assert!(
            state
                .status_toast
                .as_ref()
                .is_some_and(|(m, _)| m.contains("data folder") && m.contains("shareinput"))
        );
        let reqs = click_label(&ctx, &mut state, "Clear");
        assert!(reqs.iter().any(|r| matches!(r, DaemonRequest::ClearLogs)));
    }

    #[test]
    fn settings_tab_presets_and_log_sync_default_off() {
        let ctx = egui::Context::default();
        let mut st = sample_status(ConnectionState::Local);
        st.config.sync_logs_enabled = true;
        let mut state = UiState {
            active_tab: ActiveTab::Settings,
            status: Some(st),
            daemon_running: true,
            ..Default::default()
        };

        // Ultra-Low-Latency preset disables logging, sync_logs, scanning, coalescing, polling
        let reqs = click_label(&ctx, &mut state, "Ultra-Low-Latency Preset (Min Overhead)");
        assert!(reqs.iter().any(|r| matches!(
            r,
            DaemonRequest::UpdateConfig { config }
                if !config.logging_enabled && !config.sync_logs_enabled && config.high_priority_mode
        )));

        // Balanced Defaults restores logging=true, info, sync_logs_enabled=false
        let reqs = click_label(&ctx, &mut state, "Balanced Defaults");
        assert!(reqs.iter().any(|r| matches!(
            r,
            DaemonRequest::UpdateConfig { config }
                if config.logging_enabled && config.log_level == "info" && !config.sync_logs_enabled
        )));
    }
}
