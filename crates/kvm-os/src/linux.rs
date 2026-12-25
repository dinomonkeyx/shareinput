//! Clean user-space Linux Wayland backend using `ashpd` (XDG Desktop Portals for
//! `InputCapture` and `RemoteDesktop`) and `reis` (pure-Rust `libei`/`libeis`).

use crate::{HeldKeysTracker, InputCapture, InputInjector, NormalizedInput, OsError};
use ashpd::desktop::input_capture::{
    ActivatedBarrier, Barrier, BarrierID, BarrierPosition, Capabilities,
    ConnectToEISOptions as CaptureConnectToEISOptions,
    CreateSessionOptions as CaptureCreateSessionOptions, DisableOptions, EnableOptions,
    GetZonesOptions, InputCapture as InputCapturePortal, ReleaseOptions,
    SetPointerBarriersOptions,
};
use ashpd::desktop::remote_desktop::{
    ConnectToEISOptions as RemoteConnectToEISOptions, DeviceType, RemoteDesktop,
    SelectDevicesOptions, StartOptions as RemoteStartOptions,
};
use ashpd::desktop::CreateSessionOptions;
use ashpd::zbus::export::futures_core::Stream;
use kvm_proto::hid::{
    evdev_to_hid, hid_to_evdev, HidKey, MOUSE_BUTTON_LEFT, MOUSE_BUTTON_MIDDLE, MOUSE_BUTTON_RIGHT,
    MOUSE_BUTTON_X1, MOUSE_BUTTON_X2,
};
use kvm_proto::ipc::{MonitorRect, ScreenEdge};
use kvm_proto::wire::{
    InnerFrame, KIND_KEY_HID, KIND_MOUSE_ABS, KIND_MOUSE_BUTTON, KIND_MOUSE_REL, KIND_RELEASE_ALL,
};
use reis::ei::{
    self, button::ButtonState, handshake::ContextType, keyboard::KeyState,
};
use reis::enumflags2::BitFlags;
use reis::event::{Device as EiDevice, DeviceCapability, EiEvent};
use reis::tokio::EiConvertEventStream;
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::os::unix::net::UnixStream;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// Reverse-DNS XDG application ID used for desktop entries, Wayland windows, and portals
/// so KDE/GNOME display **`shareinput`** instead of "An unidentifiable application".
pub const APP_ID: &str = kvm_proto::APP_ID;

/// Installs `~/.local/share/applications/com.dinomonkeyx.shareinput.desktop` (if missing)
/// so XDG Desktop Portals (`InputCapture` / `RemoteDesktop`) identify this process as `shareinput`.
pub fn ensure_linux_desktop_entry() {
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share")));
    let Some(base) = data_home else {
        return;
    };
    let apps_dir = base.join("applications");
    if let Err(err) = std::fs::create_dir_all(&apps_dir) {
        debug!(?err, "could not create ~/.local/share/applications");
        return;
    }

    let exec_path = std::env::current_exe()
        .ok()
        .map(|p| {
            // If running from inside an AppImage mount, prefer APPIMAGE env path if available.
            if let Some(appimage) = std::env::var_os("APPIMAGE") {
                return std::path::PathBuf::from(appimage);
            }
            p
        })
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "kvm-ui".to_owned());

    let desktop_content = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=shareinput\n\
         GenericName=LAN KVM Input Sharing\n\
         Comment=Low-latency LAN keyboard, mouse, and clipboard sharing by dinomonkeyx (Chiranjeeb Das)\n\
         Exec=\"{exec_path}\"\n\
         Icon=com.dinomonkeyx.shareinput\n\
         Terminal=false\n\
         Categories=Utility;Network;\n\
         StartupWMClass={APP_ID}\n\
         X-GNOME-UsesNotifications=true\n"
    );

    let desktop_file = apps_dir.join(format!("{APP_ID}.desktop"));
    let needs_write = match std::fs::read_to_string(&desktop_file) {
        Ok(existing) => existing.contains("Icon=input-mouse") || existing.contains("dinomonekeyx"),
        Err(_) => true,
    };
    if needs_write
        && let Err(err) = std::fs::write(&desktop_file, &desktop_content)
    {
        debug!(?err, path = %desktop_file.display(), "failed to write XDG desktop entry");
    }
    let stale_typo = apps_dir.join("com.dinomonekeyx.shareinput.desktop");
    if stale_typo.exists() {
        let _ = std::fs::remove_file(&stale_typo);
    }
    // Also provide kvm-daemon.desktop fallback for older portal versions that match binary name.
    let daemon_desktop = apps_dir.join("kvm-daemon.desktop");
    let daemon_needs_write = match std::fs::read_to_string(&daemon_desktop) {
        Ok(existing) => existing.contains("Icon=input-mouse") || existing.contains("dinomonekeyx"),
        Err(_) => true,
    };
    if daemon_needs_write {
        let daemon_content = "[Desktop Entry]\n\
             Type=Application\n\
             Name=shareinput\n\
             GenericName=LAN KVM Input Sharing\n\
             Comment=Low-latency LAN keyboard, mouse, and clipboard sharing by dinomonkeyx (Chiranjeeb Das)\n\
             Exec=kvm-daemon\n\
             Icon=com.dinomonkeyx.shareinput\n\
             Terminal=false\n\
             Categories=Network;\n\
             NoDisplay=true\n";
        let _ = std::fs::write(&daemon_desktop, daemon_content);
    }
}

/// Registers this process with `org.freedesktop.host.portal.Registry` under `APP_ID`
/// so KDE/GNOME portals resolve `com.dinomonkeyx.shareinput.desktop` and show `shareinput`.
async fn register_portal_app_id() {
    ensure_linux_desktop_entry();
    let Ok(app_id) = ashpd::AppID::try_from(APP_ID) else {
        return;
    };
    match ashpd::register_host_app(app_id).await {
        Ok(()) => info!(app_id = APP_ID, "registered host app identity with XDG portal"),
        Err(err) => debug!(?err, app_id = APP_ID, "portal host app registration skipped/already registered"),
    }
}

/// Reads current physical Scroll Lock LED states from `/sys/class/leds/*scrolllock*/brightness`.
/// Pure user-space, world-readable, zero root required.
pub fn read_scroll_lock_led_states() -> Vec<(String, bool)> {
    let Ok(entries) = std::fs::read_dir("/sys/class/leds") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.contains("scrolllock") {
            continue;
        }
        let path = entry.path().join("brightness");
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let on = raw.trim().parse::<u32>().is_ok_and(|v| v > 0);
            out.push((name, on));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Live permission/session state of a Linux XDG desktop portal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortalState {
    NotStarted,
    Requesting,
    Ready,
    Error(String),
}

fn capture_state_cell() -> &'static Mutex<PortalState> {
    static CELL: OnceLock<Mutex<PortalState>> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(PortalState::NotStarted))
}

fn injector_state_cell() -> &'static Mutex<PortalState> {
    static CELL: OnceLock<Mutex<PortalState>> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(PortalState::NotStarted))
}

fn set_capture_state(st: PortalState) {
    if let Ok(mut g) = capture_state_cell().lock() {
        *g = st;
    }
}

fn set_injector_state(st: PortalState) {
    if let Ok(mut g) = injector_state_cell().lock() {
        *g = st;
    }
}

/// Returns current status of the Linux XDG `InputCapture` portal session.
pub fn capture_portal_state() -> PortalState {
    capture_state_cell()
        .lock()
        .map(|g| g.clone())
        .unwrap_or(PortalState::NotStarted)
}

/// Returns current status of the Linux XDG `RemoteDesktop` injection portal session.
pub fn injector_portal_state() -> PortalState {
    injector_state_cell()
        .lock()
        .map(|g| g.clone())
        .unwrap_or(PortalState::NotStarted)
}

// Linux evdev mouse button codes (`linux/input-event-codes.h`).
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const BTN_MIDDLE: u32 = 0x112;
const BTN_SIDE: u32 = 0x113;
const BTN_EXTRA: u32 = 0x114;

fn hid_button_to_evdev(button: u16) -> Option<u32> {
    match button {
        MOUSE_BUTTON_LEFT => Some(BTN_LEFT),
        MOUSE_BUTTON_RIGHT => Some(BTN_RIGHT),
        MOUSE_BUTTON_MIDDLE => Some(BTN_MIDDLE),
        MOUSE_BUTTON_X1 => Some(BTN_SIDE),
        MOUSE_BUTTON_X2 => Some(BTN_EXTRA),
        _ => None,
    }
}

fn evdev_button_to_hid(button: u32) -> Option<u16> {
    match button {
        BTN_LEFT => Some(MOUSE_BUTTON_LEFT),
        BTN_RIGHT => Some(MOUSE_BUTTON_RIGHT),
        BTN_MIDDLE => Some(MOUSE_BUTTON_MIDDLE),
        BTN_SIDE => Some(MOUSE_BUTTON_X1),
        BTN_EXTRA => Some(MOUSE_BUTTON_X2),
        _ => None,
    }
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

async fn next_ei_event(stream: &mut EiConvertEventStream) -> Option<Result<EiEvent, reis::Error>> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
}

/// Events produced by the XDG `InputCapture` + `reis` capture worker.
#[derive(Clone, Debug)]
pub enum CaptureEvent {
    /// Compositor activated capture on one of our pointer barriers.
    /// `seam_ratio` is in `0.0..=1.0` along the perpendicular axis of `edge`.
    Activated {
        edge: ScreenEdge,
        seam_ratio: f32,
        activation_id: Option<u32>,
    },
    /// Compositor deactivated capture (user escaped or session released).
    Deactivated,
    /// Captured input event ready to forward over the encrypted UDP tunnel.
    Input(NormalizedInput),
    /// Updated monitor layout reported by the compositor's `InputCapture` zones.
    MonitorsUpdated(Vec<MonitorRect>),
}

/// Commands sent from `kvm-daemon` to the XDG `InputCapture` worker.
#[derive(Clone, Debug)]
pub enum CaptureCommand {
    /// Update active screen edges where pointer barriers should be placed.
    SetEdges(Vec<ScreenEdge>),
    /// Release active input capture, optionally placing cursor at `seam_ratio` (`0.0..=1.0`)
    /// along the edge where capture originally activated.
    Release { seam_ratio: Option<f32> },
    /// Enable or disable pointer barriers (e.g. when daemon is paused).
    SetEnabled(bool),
}

/// Linux XDG `InputCapture` portal + `reis` (`libei`) capture handle.
pub struct LinuxWaylandCapture {
    active: bool,
    relative_lock: bool,
    queue: VecDeque<NormalizedInput>,
    monitors: Vec<MonitorRect>,
}

impl Default for LinuxWaylandCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxWaylandCapture {
    pub fn new() -> Self {
        Self {
            active: false,
            relative_lock: false,
            queue: VecDeque::new(),
            monitors: default_monitors_fallback(),
        }
    }

    /// Pushes an evdev key transition converted to USB HID into the capture queue.
    pub fn push_evdev_key(&mut self, evdev_code: u16, state: u8) {
        if let Some(key) = evdev_to_hid(evdev_code) {
            self.queue.push_back(NormalizedInput::Key { key, state });
        }
    }
}

impl InputCapture for LinuxWaylandCapture {
    fn set_capture_active(&mut self, active: bool) -> Result<(), OsError> {
        self.active = active;
        debug!(active, "linux wayland capture toggled");
        Ok(())
    }

    fn set_relative_lock(&mut self, locked: bool) -> Result<(), OsError> {
        self.relative_lock = locked;
        Ok(())
    }

    fn drain_events(&mut self, out: &mut Vec<NormalizedInput>) -> Result<(), OsError> {
        if !self.active {
            return Ok(());
        }
        while let Some(ev) = self.queue.pop_front() {
            out.push(ev);
        }
        Ok(())
    }

    fn local_monitors(&self) -> Result<Vec<MonitorRect>, OsError> {
        Ok(self.monitors.clone())
    }
}

/// Spawns the XDG `InputCapture` + `reis` capture loop on a dedicated current-thread runtime
/// (required because `reis`'s `EiConvertEventStream` is `!Send`).
pub fn spawn_wayland_capture_thread(
    cmd_rx: mpsc::UnboundedReceiver<CaptureCommand>,
    event_tx: mpsc::UnboundedSender<CaptureEvent>,
) {
    set_capture_state(PortalState::Requesting);
    let _ = std::thread::Builder::new()
        .name("kvm-wayland-capture".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let msg = "failed to build Tokio runtime for Wayland capture".to_owned();
                warn!("{msg}");
                set_capture_state(PortalState::Error(msg));
                return;
            };
            rt.block_on(async move {
                if let Err(err) = run_wayland_capture_loop(cmd_rx, event_tx).await {
                    let msg = err.to_string();
                    warn!(?err, "Linux Wayland InputCapture loop stopped");
                    set_capture_state(PortalState::Error(msg));
                }
            });
        });
}

/// Runs the XDG `InputCapture` portal + `reis` (`libei`) receiver loop.
/// Emits `CaptureEvent::Activated`, `CaptureEvent::Deactivated`, and `CaptureEvent::Input`.
pub async fn run_wayland_capture_loop(
    mut cmd_rx: mpsc::UnboundedReceiver<CaptureCommand>,
    event_tx: mpsc::UnboundedSender<CaptureEvent>,
) -> Result<(), OsError> {
    info!(
        wayland_display = ?std::env::var("WAYLAND_DISPLAY").ok(),
        xdg_session_type = ?std::env::var("XDG_SESSION_TYPE").ok(),
        xdg_current_desktop = ?std::env::var("XDG_CURRENT_DESKTOP").ok(),
        xdg_runtime_dir = ?std::env::var("XDG_RUNTIME_DIR").ok(),
        dbus_addr_set = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
        "initializing Linux XDG InputCapture + EIS capture loop"
    );
    register_portal_app_id().await;

    let portal = InputCapturePortal::new()
        .await
        .map_err(|e| OsError::Unavailable(format!("InputCapture portal unavailable: {e}")))?;

    info!("requesting Linux XDG InputCapture permission (check desktop prompt if shown)");
    let (session, _caps) = portal
        .create_session(
            None,
            CaptureCreateSessionOptions::default()
                .set_capabilities(Capabilities::KEYBOARD | Capabilities::POINTER),
        )
        .await
        .map_err(|e| OsError::Platform(format!("InputCapture create_session failed: {e}")))?;

    let zones = portal
        .zones(&session, GetZonesOptions::default())
        .await
        .map_err(|e| OsError::Platform(format!("InputCapture zones failed: {e}")))?
        .response()
        .map_err(|e| OsError::Platform(format!("InputCapture zones response failed: {e}")))?;

    let monitors: Vec<MonitorRect> = zones
        .regions()
        .iter()
        .enumerate()
        .map(|(i, r)| MonitorRect {
            id: i as u8,
            name: format!("Wayland-{i}"),
            x: r.x_offset(),
            y: r.y_offset(),
            width: r.width().max(1),
            height: r.height().max(1),
            is_primary: i == 0,
        })
        .collect();
    let mut cached_bounds: (i32, i32, i32, i32) = monitors
        .first()
        .map(|m| (m.x, m.y, m.width as i32, m.height as i32))
        .unwrap_or((0, 0, 1920, 1080));
    if !monitors.is_empty() {
        let _ = event_tx.send(CaptureEvent::MonitorsUpdated(monitors));
    }

    let mut barrier_edges: HashMap<u32, ScreenEdge> = HashMap::new();
    // Start with NO barriers enabled so the local cursor and keyboard are never
    // trapped when no paired peer is actively connected.
    let initial_edges: Vec<ScreenEdge> = Vec::new();
    apply_barriers(&portal, &session, &zones, &initial_edges, &mut barrier_edges).await;

    let fd = portal
        .connect_to_eis(&session, CaptureConnectToEISOptions::default())
        .await
        .map_err(|e| OsError::Platform(format!("InputCapture connect_to_eis failed: {e}")))?;

    let stream = UnixStream::from(fd);
    stream
        .set_nonblocking(true)
        .map_err(|e| OsError::Platform(format!("failed to set EIS fd nonblocking: {e}")))?;
    let ctx = ei::Context::new(stream)
        .map_err(|e| OsError::Platform(format!("reis ei::Context init failed: {e}")))?;
    let (conn, mut ei_stream) = ctx
        .handshake_tokio("shareinput-capture-local", ContextType::Receiver)
        .await
        .map_err(|e| OsError::Platform(format!("reis capture handshake failed: {e}")))?;
    crate::register_input_device(
        "Wayland InputCapture EIS (shareinput-capture-local)".to_owned(),
        crate::InputOrigin::Local,
        "XDG InputCapture receiver — drops events while CONTROLLED or echoing injector".to_owned(),
    );
    debug!("reis capture EIS handshake complete (origin=LOCAL)");

    let mut activated_stream = portal
        .receive_activated()
        .await
        .map_err(|e| OsError::Platform(format!("receive_activated failed: {e}")))?;
    let mut deactivated_stream = portal
        .receive_deactivated()
        .await
        .map_err(|e| OsError::Platform(format!("receive_deactivated failed: {e}")))?;
    let mut disabled_stream = portal
        .receive_disabled()
        .await
        .map_err(|e| OsError::Platform(format!("receive_disabled failed: {e}")))?;

    info!("Linux XDG InputCapture + EIS receiver ready (barriers armed only while a peer is connected)");
    set_capture_state(PortalState::Ready);

    let mut enabled = false;
    let mut last_activation_id: Option<u32> = None;
    let mut last_edge: ScreenEdge = ScreenEdge::Right;
    let mut last_cursor_pos: Option<(f64, f64)> = None;
    let mut acc_dx: f32 = 0.0;
    let mut acc_dy: f32 = 0.0;

    let nudge_inside = |pos: Option<(f64, f64)>, edge: ScreenEdge, seam_ratio: Option<f32>, bounds: (i32, i32, i32, i32)| -> Option<(f64, f64)> {
        let (bx, by, bw, bh) = (
            bounds.0 as f64,
            bounds.1 as f64,
            bounds.2.max(320) as f64,
            bounds.3.max(240) as f64,
        );
        let inset = 2.0;
        if let Some(ratio) = seam_ratio {
            let r = f64::from(ratio.clamp(0.001, 0.999));
            return Some(match edge {
                ScreenEdge::Right => (bx + bw - inset, by + r * bh),
                ScreenEdge::Left => (bx + inset, by + r * bh),
                ScreenEdge::Top => (bx + r * bw, by + inset),
                ScreenEdge::Bottom => (bx + r * bw, by + bh - inset),
            });
        }
        let (x, y) = pos?;
        Some(match edge {
            ScreenEdge::Right => (x - inset, y),
            ScreenEdge::Left => (x + inset, y),
            ScreenEdge::Top => (x, y + inset),
            ScreenEdge::Bottom => (x, y - inset),
        })
    };

    let compute_seam_ratio = |pos: Option<(f64, f64)>, edge: ScreenEdge, bounds: (i32, i32, i32, i32)| -> f32 {
        let Some((x, y)) = pos else {
            return 0.5;
        };
        let (bx, by, bw, bh) = (
            bounds.0 as f64,
            bounds.1 as f64,
            bounds.2.max(1) as f64,
            bounds.3.max(1) as f64,
        );
        let raw = match edge {
            ScreenEdge::Left | ScreenEdge::Right => (y - by) / bh,
            ScreenEdge::Top | ScreenEdge::Bottom => (x - bx) / bw,
        };
        raw.clamp(0.0, 1.0) as f32
    };

    let mut logged_first_key = false;

    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    CaptureCommand::SetEdges(mut edges) => {
                        // Drain any stale queued SetEdges commands to avoid rapid barrier thrashing.
                        while let Ok(next_cmd) = cmd_rx.try_recv() {
                            match next_cmd {
                                CaptureCommand::SetEdges(newer) => edges = newer,
                                CaptureCommand::Release { seam_ratio } => {
                                    let opts = ReleaseOptions::default()
                                        .set_activation_id(last_activation_id)
                                        .set_cursor_position(nudge_inside(last_cursor_pos, last_edge, seam_ratio, cached_bounds));
                                    let _ = portal.release(&session, opts).await;
                                    last_activation_id = None;
                                    let _ = event_tx.send(CaptureEvent::Deactivated);
                                }
                                CaptureCommand::SetEnabled(en) => {
                                    if !en {
                                        edges.clear();
                                    }
                                }
                            }
                        }
                        if enabled {
                            if last_activation_id.is_some() {
                                let opts = ReleaseOptions::default()
                                    .set_activation_id(last_activation_id)
                                    .set_cursor_position(nudge_inside(last_cursor_pos, last_edge, None, cached_bounds));
                                let _ = portal.release(&session, opts).await;
                                last_activation_id = None;
                            }
                            let _ = portal.disable(&session, DisableOptions::default()).await;
                            enabled = false;
                        }
                        if let Ok(req) = portal.zones(&session, GetZonesOptions::default()).await
                            && let Ok(z) = req.response()
                        {
                            if let Some(r) = z.regions().first() {
                                cached_bounds = (r.x_offset(), r.y_offset(), r.width() as i32, r.height() as i32);
                            }
                            apply_barriers(&portal, &session, &z, &edges, &mut barrier_edges).await;
                        }
                        if !edges.is_empty() {
                            match portal.enable(&session, EnableOptions::default()).await {
                                Ok(()) => {
                                    enabled = true;
                                    info!(?edges, bounds = ?cached_bounds, barriers = barrier_edges.len(), "InputCapture barriers enabled for connected peer");
                                }
                                Err(err) => {
                                    warn!(?edges, ?err, "InputCapture enable failed");
                                }
                            }
                        } else {
                            info!("InputCapture barriers disabled (no connected peer)");
                        }
                    }
                    CaptureCommand::Release { seam_ratio } => {
                        let target = nudge_inside(last_cursor_pos, last_edge, seam_ratio, cached_bounds);
                        debug!(?last_edge, ?seam_ratio, ?target, ?last_activation_id, "InputCapture step=release");
                        let opts = ReleaseOptions::default()
                            .set_activation_id(last_activation_id)
                            .set_cursor_position(target);
                        if let Err(err) = portal.release(&session, opts).await {
                            debug!(?err, "InputCapture release with activation_id failed; retrying unconditionally");
                            let fallback_opts = ReleaseOptions::default().set_cursor_position(target);
                            if portal.release(&session, fallback_opts).await.is_err() && enabled {
                                // Last resort: disable & re-enable session so compositor NEVER stays grabbed.
                                let _ = portal.disable(&session, DisableOptions::default()).await;
                                enabled = false;
                                if !barrier_edges.is_empty()
                                    && portal.enable(&session, EnableOptions::default()).await.is_ok()
                                {
                                    enabled = true;
                                }
                            }
                        }
                        acc_dx = 0.0;
                        acc_dy = 0.0;
                        last_activation_id = None;
                        // Do NOT echo `Deactivated` back on daemon-driven Release; it can race
                        // and kill a brand-new REMOTE session if the user crosses back quickly!
                    }
                    CaptureCommand::SetEnabled(en) => {
                        if !en {
                            if last_activation_id.is_some() {
                                let opts = ReleaseOptions::default()
                                    .set_activation_id(last_activation_id)
                                    .set_cursor_position(nudge_inside(last_cursor_pos, last_edge, None, cached_bounds));
                                let _ = portal.release(&session, opts).await;
                                last_activation_id = None;
                            }
                            let _ = portal.disable(&session, DisableOptions::default()).await;
                            enabled = false;
                        } else if !barrier_edges.is_empty() {
                            match portal.enable(&session, EnableOptions::default()).await {
                                Ok(()) => {
                                    enabled = true;
                                    debug!("InputCapture barriers re-enabled");
                                }
                                Err(err) => {
                                    warn!(?err, "failed to re-enable InputCapture barriers");
                                }
                            }
                        }
                    }
                }
            }
            maybe_act = poll_fn(|cx| Pin::new(&mut activated_stream).poll_next(cx)) => {
                if let Some(act) = maybe_act {
                    let act_id = act.activation_id();
                    let cur_pos = act.cursor_position().map(|(x, y)| (x as f64, y as f64));
                    let edge = match act.barrier_id() {
                        Some(ActivatedBarrier::Barrier(bid)) => {
                            let Some(&mapped) = barrier_edges.get(&bid.get()) else {
                                warn!(barrier_id = bid.get(), "ignoring InputCapture activation for unknown barrier ID");
                                let opts = ReleaseOptions::default().set_activation_id(act_id);
                                let _ = portal.release(&session, opts).await;
                                continue;
                            };
                            mapped
                        }
                        _ => {
                            warn!("ignoring InputCapture activation with missing barrier ID");
                            let opts = ReleaseOptions::default().set_activation_id(act_id);
                            let _ = portal.release(&session, opts).await;
                            continue;
                        }
                    };
                    if !enabled || barrier_edges.is_empty() {
                        let opts = ReleaseOptions::default()
                            .set_activation_id(act_id)
                            .set_cursor_position(nudge_inside(cur_pos, edge, None, cached_bounds));
                        let _ = portal.release(&session, opts).await;
                        continue;
                    }
                    let seam_ratio = compute_seam_ratio(cur_pos, edge, cached_bounds);
                    last_activation_id = act_id;
                    last_edge = edge;
                    last_cursor_pos = cur_pos;
                    acc_dx = 0.0;
                    acc_dy = 0.0;
                    info!(?edge, seam_ratio, activation_id = ?last_activation_id, "InputCapture barrier activated");
                    let _ = event_tx.send(CaptureEvent::Activated {
                        edge,
                        seam_ratio,
                        activation_id: last_activation_id,
                    });
                }
            }
            maybe_deact = poll_fn(|cx| Pin::new(&mut deactivated_stream).poll_next(cx)) => {
                if let Some(ev) = maybe_deact {
                    debug!(?ev, "InputCapture portal deactivated signal received");
                    last_activation_id = None;
                    let _ = event_tx.send(CaptureEvent::Deactivated);
                }
            }
            maybe_dis = poll_fn(|cx| Pin::new(&mut disabled_stream).poll_next(cx)) => {
                if let Some(ev) = maybe_dis {
                    debug!(?ev, "InputCapture portal disabled signal received");
                    last_activation_id = None;
                    enabled = false;
                    let _ = event_tx.send(CaptureEvent::Deactivated);
                }
            }
            maybe_ev = next_ei_event(&mut ei_stream) => {
                match maybe_ev {
                    Some(Ok(EiEvent::SeatAdded(ev))) => {
                        let caps: BitFlags<DeviceCapability> = DeviceCapability::Pointer
                            | DeviceCapability::Keyboard
                            | DeviceCapability::Scroll
                            | DeviceCapability::Button;
                        ev.seat.bind_capabilities(caps);
                        let _ = conn.flush();
                        info!(seat = ?ev.seat.name(), "InputCapture EIS seat bound and flushed");
                    }
                    Some(Ok(EiEvent::DeviceAdded(ev))) => {
                        let dname = ev.device.name().unwrap_or("unnamed").to_owned();
                        let is_foreign_echo = dname.contains("shareinput-injector")
                            || dname.contains("foreign");
                        let origin = if is_foreign_echo {
                            crate::InputOrigin::Foreign
                        } else {
                            crate::InputOrigin::Local
                        };
                        crate::register_input_device(
                            dname.clone(),
                            origin,
                            format!("InputCapture EIS device (origin={})", origin.label()),
                        );
                        info!(device = %dname, origin = origin.label(), "InputCapture EIS device added");
                    }
                    Some(Ok(EiEvent::DeviceResumed(ev))) => {
                        info!(device = ?ev.device.name(), "InputCapture EIS device resumed");
                    }
                    Some(Ok(EiEvent::PointerMotion(ev))) => {
                        acc_dx += ev.dx;
                        acc_dy += ev.dy;
                        let dx = acc_dx.trunc() as i32;
                        let dy = acc_dy.trunc() as i32;
                        if dx != 0 || dy != 0 {
                            acc_dx -= dx as f32;
                            acc_dy -= dy as f32;
                            crate::record_local_input();
                            let _ = event_tx.send(CaptureEvent::Input(NormalizedInput::MouseRel {
                                dx,
                                dy,
                                wheel_x: 0,
                                wheel_y: 0,
                            }));
                        }
                    }
                    Some(Ok(EiEvent::Button(ev))) => {
                        if let Some(button) = evdev_button_to_hid(ev.button) {
                            let down = matches!(ev.state, ButtonState::Press);
                            crate::record_local_input();
                            let _ = event_tx.send(CaptureEvent::Input(NormalizedInput::MouseButton {
                                button,
                                down,
                            }));
                        }
                    }
                    Some(Ok(EiEvent::ScrollDiscrete(ev))) => {
                        crate::record_local_input();
                        // Match Windows WHEEL_DELTA sign (positive = scroll up).
                        let _ = event_tx.send(CaptureEvent::Input(NormalizedInput::MouseRel {
                            dx: 0,
                            dy: 0,
                            wheel_x: ev.discrete_dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                            wheel_y: (-ev.discrete_dy).clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                        }));
                    }
                    Some(Ok(EiEvent::KeyboardKey(ev))) => {
                        if let Some(key) = evdev_to_hid(ev.key as u16) {
                            let state = match ev.state {
                                KeyState::Press => 1,
                                KeyState::Released => 0,
                            };
                            if !logged_first_key {
                                logged_first_key = true;
                                info!(evdev = ev.key, ?key, state, "captured first local Key via Wayland InputCapture EIS");
                            }
                            crate::record_local_input();
                            let _ = event_tx.send(CaptureEvent::Input(NormalizedInput::Key {
                                key,
                                state,
                            }));
                        } else if !logged_first_key {
                            logged_first_key = true;
                            warn!(evdev = ev.key, "captured unmapped Linux evdev key via InputCapture EIS");
                        }
                    }
                    Some(Ok(EiEvent::Disconnected(d))) => {
                        warn!(?d, "InputCapture EIS disconnected");
                        break;
                    }
                    Some(Err(err)) => {
                        warn!(?err, "InputCapture EIS stream error");
                        break;
                    }
                    None => break,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn apply_barriers(
    portal: &InputCapturePortal,
    session: &ashpd::desktop::Session<InputCapturePortal>,
    zones: &ashpd::desktop::input_capture::Zones,
    edges: &[ScreenEdge],
    map: &mut HashMap<u32, ScreenEdge>,
) {
    map.clear();
    let mut barriers = Vec::new();
    let mut next_id = 1u32;

    for region in zones.regions() {
        let x = region.x_offset();
        let y = region.y_offset();
        let w = region.width() as i32;
        let h = region.height() as i32;
        for &edge in edges {
            let Some(bid) = BarrierID::new(next_id) else {
                continue;
            };
            let pos = match edge {
                ScreenEdge::Left => BarrierPosition::new(x, y, x, y + h - 1),
                ScreenEdge::Right => BarrierPosition::new(x + w, y, x + w, y + h - 1),
                ScreenEdge::Top => BarrierPosition::new(x, y, x + w - 1, y),
                ScreenEdge::Bottom => BarrierPosition::new(x, y + h, x + w - 1, y + h),
            };
            barriers.push(Barrier::new(bid, pos));
            map.insert(next_id, edge);
            next_id = next_id.saturating_add(1);
        }
    }

    if let Err(err) = portal
        .set_pointer_barriers(
            session,
            &barriers,
            zones.zone_set(),
            SetPointerBarriersOptions::default(),
        )
        .await
    {
        warn!(?err, "failed to set InputCapture pointer barriers");
    } else {
        debug!(count = barriers.len(), ?edges, "updated Wayland pointer barriers");
    }
}

enum InjectorCmd {
    Frame(InnerFrame),
    ReleaseAll,
}

#[derive(Default)]
struct SenderDevices {
    pointer_dev: Option<(EiDevice, ei::Pointer)>,
    pointer_abs_dev: Option<(EiDevice, ei::PointerAbsolute)>,
    button_dev: Option<(EiDevice, ei::Button)>,
    scroll_dev: Option<(EiDevice, ei::Scroll)>,
    keyboard_dev: Option<(EiDevice, ei::Keyboard)>,
    abs_region: Option<(f32, f32, f32, f32)>,
    emulating: bool,
    sequence: u32,
    logged_first_rel: bool,
    logged_first_abs: bool,
    logged_first_btn: bool,
    logged_first_key: bool,
}

impl SenderDevices {
    fn register(&mut self, dev: EiDevice) {
        let name = dev.name().unwrap_or("unnamed").to_owned();
        let mut caps = Vec::new();
        if let Some(p) = dev.interface::<ei::Pointer>() {
            self.pointer_dev = Some((dev.clone(), p));
            caps.push("Pointer");
        }
        if let Some(pa) = dev.interface::<ei::PointerAbsolute>() {
            if let Some(r) = dev.regions().first() {
                self.abs_region = Some((r.x as f32, r.y as f32, r.width as f32, r.height as f32));
            }
            self.pointer_abs_dev = Some((dev.clone(), pa));
            caps.push("PointerAbsolute");
        }
        if let Some(b) = dev.interface::<ei::Button>() {
            self.button_dev = Some((dev.clone(), b));
            caps.push("Button");
        }
        if let Some(s) = dev.interface::<ei::Scroll>() {
            self.scroll_dev = Some((dev.clone(), s));
            caps.push("Scroll");
        }
        if let Some(k) = dev.interface::<ei::Keyboard>() {
            self.keyboard_dev = Some((dev, k));
            caps.push("Keyboard");
        }
        info!(device = %name, ?caps, abs_region = ?self.abs_region, "registered RemoteDesktop EIS device interfaces");
    }

    fn start_emulating(&mut self, dev: &EiDevice, serial: u32) {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        dev.device().start_emulating(serial, self.sequence);
        self.emulating = true;
        debug!(device = ?dev.name(), serial, sequence = self.sequence, "sent start_emulating to EIS device");
    }

    fn flush_checked(conn: &reis::event::Connection, kind: &str) {
        if let Err(err) = conn.flush() {
            warn!(?err, kind, "RemoteDesktop EIS conn.flush() failed");
        }
    }

    fn inject_frame(&mut self, frame: &InnerFrame, held: &mut HeldKeysTracker, conn: &reis::event::Connection) {
        let ts = now_us();
        let serial = conn.serial();
        match frame.kind {
            KIND_MOUSE_REL => {
                let Some(p) = frame.as_mouse_rel() else {
                    return;
                };
                let mut sent = false;
                if p.dx.get() != 0 || p.dy.get() != 0 {
                    if let Some((dev, ptr)) = &self.pointer_dev {
                        if !self.logged_first_rel {
                            self.logged_first_rel = true;
                            info!(dx = p.dx.get(), dy = p.dy.get(), device = ?dev.name(), "injected first foreign MouseRel via EIS");
                        }
                        ptr.motion_relative(p.dx.get() as f32, p.dy.get() as f32);
                        dev.device().frame(serial, ts);
                        sent = true;
                    } else if !self.logged_first_rel {
                        self.logged_first_rel = true;
                        warn!("cannot inject MouseRel: no EIS Pointer device registered");
                    }
                }
                if (p.wheel_x.get() != 0 || p.wheel_y.get() != 0)
                    && let Some((dev, scroll)) = &self.scroll_dev
                {
                    // Windows WHEEL_DELTA (+up) -> libei discrete (-up).
                    scroll.scroll_discrete(p.wheel_x.get() as i32, -(p.wheel_y.get() as i32));
                    dev.device().frame(serial, ts);
                    sent = true;
                }
                if sent {
                    crate::mark_foreign_input_injected();
                    crate::record_foreign_input();
                }
                Self::flush_checked(conn, "MouseRel");
            }
            KIND_MOUSE_ABS => {
                let Some(p) = frame.as_mouse_abs() else {
                    return;
                };
                if let Some((dev, ptr_abs)) = &self.pointer_abs_dev {
                    let (ox, oy, w, h) = self.abs_region.unwrap_or((0.0, 0.0, 1920.0, 1080.0));
                    let x = ox + (p.x_norm.get() as f64 / u32::MAX as f64) as f32 * w;
                    let y = oy + (p.y_norm.get() as f64 / u32::MAX as f64) as f32 * h;
                    if !self.logged_first_abs {
                        self.logged_first_abs = true;
                        info!(x, y, region = ?(ox, oy, w, h), device = ?dev.name(), "injected first foreign MouseAbs via EIS");
                    }
                    ptr_abs.motion_absolute(x, y);
                    dev.device().frame(serial, ts);
                    crate::mark_foreign_input_injected();
                    crate::record_foreign_input();
                    Self::flush_checked(conn, "MouseAbs");
                } else if !self.logged_first_abs {
                    self.logged_first_abs = true;
                    warn!("cannot inject MouseAbs: no EIS PointerAbsolute device registered");
                }
            }
            KIND_MOUSE_BUTTON => {
                let Some(p) = frame.as_mouse_button() else {
                    return;
                };
                let down = p.state != 0;
                held.record_button(p.button.get(), down);
                if let (Some(code), Some((dev, btn))) =
                    (hid_button_to_evdev(p.button.get()), &self.button_dev)
                {
                    if !self.logged_first_btn {
                        self.logged_first_btn = true;
                        info!(button = p.button.get(), down, device = ?dev.name(), "injected first foreign MouseButton via EIS");
                    }
                    let state = if down {
                        ButtonState::Press
                    } else {
                        ButtonState::Released
                    };
                    btn.button(code, state);
                    dev.device().frame(serial, ts);
                    crate::mark_foreign_input_injected();
                    crate::record_foreign_input();
                    Self::flush_checked(conn, "MouseButton");
                } else if !self.logged_first_btn {
                    self.logged_first_btn = true;
                    warn!(button = p.button.get(), "cannot inject MouseButton: unmapped button or no EIS Button device");
                }
            }
            KIND_KEY_HID => {
                let Some(p) = frame.as_key_hid() else {
                    return;
                };
                let key = HidKey {
                    usage_page: p.usage_page.get(),
                    usage_id: p.usage_id.get(),
                };
                let is_press = p.state != 0;
                // Deduplicate Press/Release transitions directly via `HeldKeysTracker` so libei
                // never receives duplicate KeyState::Press events during sender auto-repeat
                // (zero hash-collision risk compared to comparing 32-bit digests).
                let was_held = held.contains_key(key);
                held.record_key(key, if is_press { 1 } else { 0 });
                if is_press != was_held {
                    if let (Some(evdev), Some((dev, kb))) = (hid_to_evdev(key), &self.keyboard_dev) {
                        if !self.logged_first_key {
                            self.logged_first_key = true;
                            info!(evdev, is_press, device = ?dev.name(), "injected first foreign Key via EIS");
                        }
                        let state = if is_press {
                            KeyState::Press
                        } else {
                            KeyState::Released
                        };
                        kb.key(evdev as u32, state);
                        dev.device().frame(serial, ts);
                        crate::mark_foreign_input_injected();
                        crate::record_foreign_input();
                        Self::flush_checked(conn, "Key");
                    } else if !self.logged_first_key {
                        self.logged_first_key = true;
                        warn!(?key, "cannot inject Key: unmapped HID key or no EIS Keyboard device");
                    }
                }
            }
            KIND_RELEASE_ALL => self.release_all(held, conn),
            _ => {}
        }
    }

    fn release_all(&mut self, held: &mut HeldKeysTracker, conn: &reis::event::Connection) {
        let (keys, buttons) = held.drain_all();
        let ts = now_us();
        let serial = conn.serial();
        let mut flushed_kb = false;
        if let Some((dev, kb)) = &self.keyboard_dev {
            for key in keys {
                if let Some(evdev) = hid_to_evdev(key) {
                    kb.key(evdev as u32, KeyState::Released);
                    flushed_kb = true;
                }
            }
            if flushed_kb {
                dev.device().frame(serial, ts);
            }
        }
        let mut flushed_btn = false;
        if let Some((dev, btn)) = &self.button_dev {
            for button in buttons {
                if let Some(code) = hid_button_to_evdev(button) {
                    btn.button(code, ButtonState::Released);
                    flushed_btn = true;
                }
            }
            if flushed_btn {
                dev.device().frame(serial, ts);
            }
        }
        if flushed_kb || flushed_btn {
            Self::flush_checked(conn, "ReleaseAll");
        }
    }
}

/// Linux XDG `RemoteDesktop` portal + `reis` (`libei`) injector handle.
pub struct LinuxWaylandInjector {
    held: HeldKeysTracker,
    cmd_tx: Option<mpsc::UnboundedSender<InjectorCmd>>,
}

impl Default for LinuxWaylandInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxWaylandInjector {
    pub fn new() -> Self {
        Self {
            held: HeldKeysTracker::new(),
            cmd_tx: None,
        }
    }

    /// Spawns the background XDG `RemoteDesktop` + `reis` sender task on a dedicated
    /// current-thread runtime (required because `reis`'s `EiConvertEventStream` is `!Send`).
    pub fn start_portal_task(&mut self) {
        if self.cmd_tx.is_some() {
            return;
        }
        self.spawn_portal_task_inner();
    }

    /// Drops any prior portal session and re-requests XDG `RemoteDesktop` permissions.
    pub fn restart_portal_task(&mut self) {
        self.cmd_tx = None;
        self.spawn_portal_task_inner();
    }

    fn spawn_portal_task_inner(&mut self) {
        set_injector_state(PortalState::Requesting);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        self.cmd_tx = Some(cmd_tx);
        let _ = std::thread::Builder::new()
            .name("kvm-wayland-injector".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let msg = "failed to build Tokio runtime for Wayland injector".to_owned();
                    warn!("{msg}");
                    set_injector_state(PortalState::Error(msg));
                    return;
                };
                rt.block_on(async move {
                    if let Err(err) = run_wayland_injector_loop(cmd_rx).await {
                        let msg = err.to_string();
                        warn!(?err, "Linux Wayland RemoteDesktop injector stopped");
                        set_injector_state(PortalState::Error(msg));
                    }
                });
            });
    }

    pub fn held_digest(&self) -> u32 {
        self.held.digest()
    }
}

async fn run_wayland_injector_loop(
    mut cmd_rx: mpsc::UnboundedReceiver<InjectorCmd>,
) -> Result<(), OsError> {
    info!(
        wayland_display = ?std::env::var("WAYLAND_DISPLAY").ok(),
        xdg_session_type = ?std::env::var("XDG_SESSION_TYPE").ok(),
        xdg_current_desktop = ?std::env::var("XDG_CURRENT_DESKTOP").ok(),
        dbus_addr_set = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
        "initializing Linux XDG RemoteDesktop + EIS injector loop"
    );
    register_portal_app_id().await;

    let proxy = RemoteDesktop::new()
        .await
        .map_err(|e| OsError::Unavailable(format!("RemoteDesktop portal unavailable: {e}")))?;

    let session = proxy
        .create_session(CreateSessionOptions::default())
        .await
        .map_err(|e| OsError::Platform(format!("RemoteDesktop create_session failed: {e}")))?;

    let options = SelectDevicesOptions::default()
        .set_devices(DeviceType::KEYBOARD | DeviceType::POINTER);
    proxy
        .select_devices(&session, options)
        .await
        .map_err(|e| OsError::Platform(format!("RemoteDesktop select_devices failed: {e}")))?;

    proxy
        .start(&session, None, RemoteStartOptions::default())
        .await
        .map_err(|e| OsError::PermissionDenied.to_owned_or(e))?;

    let fd = proxy
        .connect_to_eis(&session, RemoteConnectToEISOptions::default())
        .await
        .map_err(|e| OsError::Platform(format!("RemoteDesktop connect_to_eis failed: {e}")))?;

    let stream = UnixStream::from(fd);
    stream
        .set_nonblocking(true)
        .map_err(|e| OsError::Platform(format!("failed to set EIS fd nonblocking: {e}")))?;
    let ctx = ei::Context::new(stream)
        .map_err(|e| OsError::Platform(format!("reis ei::Context init failed: {e}")))?;

    let (conn, mut ei_stream) = ctx
        .handshake_tokio("shareinput-injector-foreign", ContextType::Sender)
        .await
        .map_err(|e| OsError::Platform(format!("reis sender handshake failed: {e}")))?;
    crate::register_input_device(
        "Wayland RemoteDesktop EIS (shareinput-injector-foreign)".to_owned(),
        crate::InputOrigin::Foreign,
        "XDG RemoteDesktop sender — injects foreign peer events".to_owned(),
    );

    info!("Linux XDG RemoteDesktop + EIS injector ready");
    set_injector_state(PortalState::Ready);

    let mut devices = SenderDevices::default();
    let mut held = HeldKeysTracker::new();

    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    InjectorCmd::Frame(frame) => {
                        devices.inject_frame(&frame, &mut held, &conn);
                    }
                    InjectorCmd::ReleaseAll => {
                        devices.release_all(&mut held, &conn);
                    }
                }
            }
            maybe_ev = next_ei_event(&mut ei_stream) => {
                match maybe_ev {
                    Some(Ok(EiEvent::SeatAdded(ev))) => {
                        let caps: BitFlags<DeviceCapability> = DeviceCapability::Pointer
                            | DeviceCapability::PointerAbsolute
                            | DeviceCapability::Keyboard
                            | DeviceCapability::Scroll
                            | DeviceCapability::Button;
                        ev.seat.bind_capabilities(caps);
                        let _ = conn.flush();
                    }
                    Some(Ok(EiEvent::DeviceAdded(ev))) => {
                        let dname = ev.device.name().unwrap_or("unnamed").to_owned();
                        crate::register_input_device(
                            dname.clone(),
                            crate::InputOrigin::Foreign,
                            "RemoteDesktop EIS virtual injector device".to_owned(),
                        );
                        info!(device = %dname, origin = "FOREIGN", "RemoteDesktop EIS device added");
                        devices.register(ev.device);
                    }
                    Some(Ok(EiEvent::DeviceResumed(ev))) => {
                        devices.start_emulating(&ev.device, conn.serial());
                        let _ = conn.flush();
                        info!(device = ?ev.device.name(), "RemoteDesktop EIS device resumed (emulating)");
                    }
                    Some(Ok(EiEvent::Disconnected(d))) => {
                        warn!(?d, "RemoteDesktop EIS disconnected");
                        break;
                    }
                    Some(Err(err)) => {
                        warn!(?err, "RemoteDesktop EIS stream error");
                        break;
                    }
                    None => break,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

trait MapPortalErr {
    fn to_owned_or<E: std::fmt::Display>(self, err: E) -> OsError;
}

impl MapPortalErr for OsError {
    fn to_owned_or<E: std::fmt::Display>(self, err: E) -> OsError {
        debug!(error = %err, "portal start returned error");
        self
    }
}

impl InputInjector for LinuxWaylandInjector {
    fn inject_frame(&mut self, frame: &InnerFrame) -> Result<(), OsError> {
        // Mirror held keys/buttons locally so `held_digest` stays accurate.
        match frame.kind {
            KIND_MOUSE_BUTTON => {
                if let Some(p) = frame.as_mouse_button() {
                    self.held.record_button(p.button.get(), p.state != 0);
                }
            }
            KIND_KEY_HID => {
                if let Some(p) = frame.as_key_hid() {
                    self.held.record_key(
                        HidKey {
                            usage_page: p.usage_page.get(),
                            usage_id: p.usage_id.get(),
                        },
                        p.state,
                    );
                }
            }
            KIND_RELEASE_ALL => {
                let _ = self.held.drain_all();
            }
            _ => {}
        }
        let Some(tx) = &self.cmd_tx else {
            return Err(OsError::Unavailable("Wayland RemoteDesktop injector not started".to_owned()));
        };
        tx.send(InjectorCmd::Frame(*frame))
            .map_err(|_| OsError::Unavailable("Wayland RemoteDesktop injector channel closed".to_owned()))
    }

    fn release_all(&mut self) -> Result<(), OsError> {
        let _ = self.held.drain_all();
        let Some(tx) = &self.cmd_tx else {
            return Ok(());
        };
        tx.send(InjectorCmd::ReleaseAll)
            .map_err(|_| OsError::Unavailable("Wayland RemoteDesktop injector channel closed".to_owned()))
    }

    fn has_held_inputs(&self) -> bool {
        !self.held.is_empty()
    }
}

/// Fallback monitor list when no compositor portal query has run yet.
pub fn default_monitors_fallback() -> Vec<MonitorRect> {
    vec![MonitorRect {
        id: 0,
        name: "Wayland-0".to_owned(),
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        is_primary: true,
    }]
}
