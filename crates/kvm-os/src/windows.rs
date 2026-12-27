//! Clean user-space Windows backend using Raw Input (`GetRawInputBuffer`, `RIDEV_NOLEGACY`),
//! `SendInput` for keyboard/mouse injection, `EnumDisplayMonitors`, and qWave QoS hooks.
//! Zero kernel drivers are installed or loaded.

use crate::{HeldKeysTracker, InputCapture, InputInjector, NormalizedInput, OsError, QosSocketHook};
use kvm_proto::hid::{
    HidKey, MOUSE_BUTTON_LEFT, MOUSE_BUTTON_MIDDLE, MOUSE_BUTTON_RIGHT, MOUSE_BUTTON_X1,
    MOUSE_BUTTON_X2, hid_to_win_set1, win_set1_to_hid,
};
use kvm_proto::ipc::{MonitorRect, ScreenEdge};
use kvm_proto::wire::{
    InnerFrame, KIND_KEY_HID, KIND_MOUSE_ABS, KIND_MOUSE_BUTTON, KIND_MOUSE_REL, KIND_RELEASE_ALL,
};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::net::SocketAddr;
use tracing::{debug, info, warn};
use windows::core::BOOL;
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, POINT, RECT, WPARAM, LRESULT};
use windows::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW,
};
use windows::Win32::NetworkManagement::QoS::{
    QOSAddSocketToFlow, QOSCloseHandle, QOSCreateHandle, QOSTrafficTypeVoice,
    QOS_NON_ADAPTIVE_FLOW, QOS_VERSION,
};
use windows::Win32::Networking::WinSock::SOCKET;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VIRTUAL_KEY,
};
use windows::Win32::UI::Input::{
    GetRawInputBuffer, GetRawInputData, HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTHEADER,
    RID_INPUT, RIDEV_INPUTSINK, RIDEV_NOLEGACY, RIDEV_REMOVE, RegisterRawInputDevices,
    RIM_TYPEKEYBOARD, RIM_TYPEMOUSE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateCursor, CreateWindowExW, DefWindowProcW, DestroyCursor, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetSystemMetrics, HCURSOR, HHOOK, HWND_MESSAGE, HWND_TOPMOST,
    KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_INJECTED, LLMHF_INJECTED, MSG, MSLLHOOKSTRUCT,
    PM_REMOVE, PeekMessageW, RegisterClassW, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
    SW_HIDE, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SetCursor, SetCursorPos, SetWindowPos,
    SetWindowsHookExW, ShowWindow, TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL,
    WH_MOUSE_LL, WINDOW_EX_STYLE, WINDOW_STYLE, WM_INPUT, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETCURSOR, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_XBUTTONDOWN,
    WM_XBUTTONUP, WNDCLASSW, WNDCLASS_STYLES, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    WS_POPUP,
};

#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(uPeriod: u32) -> u32;
    fn timeEndPeriod(uPeriod: u32) -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetClipboardSequenceNumber() -> u32;
    fn MsgWaitForMultipleObjects(
        n_count: u32,
        p_handles: *const *const c_void,
        b_wait_all: i32,
        dw_milliseconds: u32,
        dw_wake_mask: u32,
    ) -> u32;
    fn GetForegroundWindow() -> *mut c_void;
    fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    fn BringWindowToTop(hwnd: *mut c_void) -> i32;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    fn AttachThreadInput(id_attach: u32, id_attach_to: u32, f_attach: i32) -> i32;
    fn GetWindowLongW(hwnd: *mut c_void, n_index: i32) -> i32;
    fn SetWindowLongW(hwnd: *mut c_void, n_index: i32, dw_new_long: i32) -> i32;
    fn IsWindow(hwnd: *mut c_void) -> i32;
    fn SetThreadDpiAwarenessContext(dpi_context: isize) -> isize;
    fn GetRegisteredRawInputDevices(
        p_raw_input_devices: *mut RAWINPUTDEVICE,
        pui_num_devices: *mut u32,
        cb_size: u32,
    ) -> u32;
    fn SetLayeredWindowAttributes(hwnd: *mut c_void, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: *mut c_void,
        desired_access: u32,
        token_handle: *mut *mut c_void,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: *mut c_void,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

const WS_EX_LAYERED_BITS: u32 = 0x0008_0000;
const LWA_ALPHA_BITS: u32 = 0x0000_0002;
const WM_ERASEBKGND_MSG: u32 = 0x0014;
/// How long after our own `SendInput` cursor injection we ignore `GetCursorPos` edge triggers
/// so a foreign cursor hitting Windows' border never self-triggers `do_activate` / warp-to-center.
const FOREIGN_EDGE_SUPPRESS_MS: u64 = 80;

fn is_process_elevated() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            (&mut elevated as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE: isize = -3;
const DPI_AWARENESS_CONTEXT_SYSTEM_AWARE: isize = -2;
const WM_DISPLAYCHANGE: u32 = 0x007E;
const SWP_FRAMECHANGED_BITS: u32 = 0x0020;
const SWP_NOMOVE_BITS: u32 = 0x0002;
const SWP_NOSIZE_BITS: u32 = 0x0001;
const SWP_NOZORDER_BITS: u32 = 0x0004;
const SWP_NOACTIVATE_BITS: u32 = 0x0010;
const MOUSE_MOVE_ABSOLUTE_FLAG: u16 = 0x0001;

/// Ensures the calling thread sees true physical screen pixels across all Win32 APIs
/// (`EnumDisplayMonitors`, `GetCursorPos`, `SetCursorPos`, and `MSLLHOOKSTRUCT.pt`).
/// Without this on DPI-scaled Windows 11 displays (125%/150%/200%), mixing logical
/// `GetCursorPos` with physical `WH_MOUSE_LL` coordinates injects a massive constant
/// offset on every mouse move and pins the cursor to a screen edge.
fn enable_per_monitor_dpi_awareness() -> &'static str {
    unsafe {
        if SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != 0 {
            return "PER_MONITOR_AWARE_V2";
        }
        if SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE) != 0 {
            return "PER_MONITOR_AWARE";
        }
        if SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE) != 0 {
            return "SYSTEM_AWARE";
        }
    }
    "UNCHANGED"
}

fn save_mouse_raw_input_registration() -> Option<RAWINPUTDEVICE> {
    let sz = size_of::<RAWINPUTDEVICE>() as u32;
    let mut count = 0u32;
    let res = unsafe { GetRegisteredRawInputDevices(std::ptr::null_mut(), &mut count, sz) };
    if res == u32::MAX || count == 0 || count > 64 {
        return None;
    }
    let mut list: Vec<RAWINPUTDEVICE> = vec![unsafe { zeroed() }; count as usize];
    let got = unsafe { GetRegisteredRawInputDevices(list.as_mut_ptr(), &mut count, sz) };
    if got == u32::MAX {
        return None;
    }
    list.truncate(got as usize);
    list.into_iter().find(|d| {
        d.usUsagePage == HID_USAGE_PAGE_GENERIC && d.usUsage == HID_USAGE_GENERIC_MOUSE
    })
}

fn register_raw_mouse_for_hwnd(hwnd: HWND) -> bool {
    let dev = [RAWINPUTDEVICE {
        usUsagePage: HID_USAGE_PAGE_GENERIC,
        usUsage: HID_USAGE_GENERIC_MOUSE,
        // Use RIDEV_INPUTSINK (without RIDEV_NOLEGACY) so we receive true hardware
        // relative deltas (lLastX/lLastY) while WH_MOUSE_LL cleanly handles suppression,
        // clicks, wheels, and panic escapes with zero conflict with winit/eframe.
        dwFlags: RIDEV_INPUTSINK,
        hwndTarget: hwnd,
    }];
    match unsafe { RegisterRawInputDevices(&dev, size_of::<RAWINPUTDEVICE>() as u32) } {
        Ok(()) => {
            debug!(hwnd = ?hwnd.0, "registered WM_INPUT relative mouse capture (RIDEV_INPUTSINK)");
            true
        }
        Err(err) => {
            warn!(?err, "RegisterRawInputDevices(mouse) failed; using DPI-aware WH_MOUSE_LL fallback");
            false
        }
    }
}

fn restore_mouse_raw_input_registration(prev: Option<RAWINPUTDEVICE>) {
    let sz = size_of::<RAWINPUTDEVICE>() as u32;
    if let Some(d) = prev {
        let valid_target = d.hwndTarget.0.is_null() || unsafe { IsWindow(d.hwndTarget.0) } != 0;
        if valid_target && unsafe { RegisterRawInputDevices(&[d], sz) }.is_ok() {
            debug!(hwnd = ?d.hwndTarget.0, flags = ?d.dwFlags, "restored prior Raw Input mouse registration");
            return;
        }
    }
    let remove = [RAWINPUTDEVICE {
        usUsagePage: HID_USAGE_PAGE_GENERIC,
        usUsage: HID_USAGE_GENERIC_MOUSE,
        dwFlags: RIDEV_REMOVE,
        hwndTarget: HWND(std::ptr::null_mut()),
    }];
    let _ = unsafe { RegisterRawInputDevices(&remove, sz) };
    debug!("unregistered WM_INPUT relative mouse capture");
}

#[inline]
fn flush_window_exstyle(hwnd: HWND) {
    let _ = unsafe {
        SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            windows::Win32::UI::WindowsAndMessaging::SET_WINDOW_POS_FLAGS(
                SWP_NOMOVE_BITS
                    | SWP_NOSIZE_BITS
                    | SWP_NOZORDER_BITS
                    | SWP_NOACTIVATE_BITS
                    | SWP_FRAMECHANGED_BITS,
            ),
        )
    };
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    fn GetCurrentThreadId() -> u32;
}

const GWL_EXSTYLE: i32 = -20;
const WS_EX_NOACTIVATE_BITS: i32 = 0x0800_0000;

/// Moves keyboard focus onto our invisible same-IL capture window while `REMOTE` so
/// Windows UIPI never blocks `WH_KEYBOARD_LL` keys when crossing out of an elevated or
/// exclusive window (eliminates having to press the Windows key twice!).
fn grab_capture_focus(hwnd: HWND) -> *mut c_void {
    let prev = unsafe { GetForegroundWindow() };
    let target = hwnd.0;
    if target.is_null() {
        return prev;
    }
    unsafe {
        let ex = GetWindowLongW(target, GWL_EXSTYLE);
        SetWindowLongW(target, GWL_EXSTYLE, ex & !WS_EX_NOACTIVATE_BITS);
        flush_window_exstyle(hwnd);
        let my_tid = GetCurrentThreadId();
        let prev_tid = if !prev.is_null() && prev != target && IsWindow(prev) != 0 {
            GetWindowThreadProcessId(prev, std::ptr::null_mut())
        } else {
            0
        };
        let attached = prev_tid != 0 && prev_tid != my_tid && AttachThreadInput(my_tid, prev_tid, 1) != 0;
        let _ = BringWindowToTop(target);
        let focused = SetForegroundWindow(target) != 0;
        if attached {
            AttachThreadInput(my_tid, prev_tid, 0);
        }
        let now_fg = GetForegroundWindow();
        debug!(
            prev_fg = ?prev,
            target = ?target,
            now_fg = ?now_fg,
            focused,
            "do_activate step=grab-capture-focus (prevents UIPI blocking WH_KEYBOARD_LL)"
        );
    }
    prev
}

fn restore_capture_focus(hide_hwnd: HWND, prev: *mut c_void) {
    unsafe {
        let target = hide_hwnd.0;
        if !target.is_null() {
            let ex = GetWindowLongW(target, GWL_EXSTYLE);
            SetWindowLongW(target, GWL_EXSTYLE, ex | WS_EX_NOACTIVATE_BITS);
            flush_window_exstyle(hide_hwnd);
        }
        if !prev.is_null() && prev != target && IsWindow(prev) != 0 {
            let my_tid = GetCurrentThreadId();
            let prev_tid = GetWindowThreadProcessId(prev, std::ptr::null_mut());
            let attached =
                prev_tid != 0 && prev_tid != my_tid && AttachThreadInput(my_tid, prev_tid, 1) != 0;
            let _ = SetForegroundWindow(prev);
            if attached {
                AttachThreadInput(my_tid, prev_tid, 0);
            }
            debug!(prev_fg = ?prev, "do_release step=restore-capture-focus");
        }
    }
}

const QS_ALLINPUT: u32 = 0x04FF;

/// Returns Windows's lock-free global clipboard sequence number (`GetClipboardSequenceNumber`).
/// Increments every time any app updates the clipboard without calling `OpenClipboard`.
#[inline]
pub fn clipboard_sequence_number() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

// HID usage pages/IDs for Win32 Raw Input registration.
const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
const HID_USAGE_GENERIC_MOUSE: u16 = 0x02;
const HID_USAGE_GENERIC_KEYBOARD: u16 = 0x06;

// Win32 Raw Input mouse button flags.
const RI_MOUSE_LEFT_BUTTON_DOWN: u16 = 0x0001;
const RI_MOUSE_LEFT_BUTTON_UP: u16 = 0x0002;
const RI_MOUSE_RIGHT_BUTTON_DOWN: u16 = 0x0004;
const RI_MOUSE_RIGHT_BUTTON_UP: u16 = 0x0008;
const RI_MOUSE_MIDDLE_BUTTON_DOWN: u16 = 0x0010;
const RI_MOUSE_MIDDLE_BUTTON_UP: u16 = 0x0020;
const RI_MOUSE_BUTTON_4_DOWN: u16 = 0x0040;
const RI_MOUSE_BUTTON_4_UP: u16 = 0x0080;
const RI_MOUSE_BUTTON_5_DOWN: u16 = 0x0100;
const RI_MOUSE_BUTTON_5_UP: u16 = 0x0200;
const RI_MOUSE_WHEEL: u16 = 0x0400;
const RI_MOUSE_HWHEEL: u16 = 0x0800;

// Win32 Raw Input keyboard flags.
const RI_KEY_BREAK: u16 = 0x0001;
const RI_KEY_E0: u16 = 0x0002;

const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;
const MONITORINFOF_PRIMARY: u32 = 0x0001;

/// Windows Raw Input capture adapter (`GetRawInputBuffer` + `RIDEV_NOLEGACY`).
pub struct WindowsRawInputCapture {
    hwnd: HWND,
    active: bool,
    relative_lock: bool,
    buffer: Vec<u8>,
}

// Safety: HWND is only touched on the owning capture thread when active.
unsafe impl Send for WindowsRawInputCapture {}

impl WindowsRawInputCapture {
    /// Creates a Raw Input capture adapter bound to a message-only `HWND`.
    pub fn new(hwnd: isize) -> Self {
        Self {
            hwnd: HWND(hwnd as *mut c_void),
            active: false,
            relative_lock: false,
            buffer: vec![0u8; 16 * 1024],
        }
    }

    fn apply_registration(&self, capture_active: bool) -> Result<(), OsError> {
        let make_devices = |flags, target| {
            [
                RAWINPUTDEVICE {
                    usUsagePage: HID_USAGE_PAGE_GENERIC,
                    usUsage: HID_USAGE_GENERIC_MOUSE,
                    dwFlags: flags,
                    hwndTarget: target,
                },
                RAWINPUTDEVICE {
                    usUsagePage: HID_USAGE_PAGE_GENERIC,
                    usUsage: HID_USAGE_GENERIC_KEYBOARD,
                    dwFlags: flags,
                    hwndTarget: target,
                },
            ]
        };

        if !capture_active {
            let devices = make_devices(RIDEV_REMOVE, HWND(std::ptr::null_mut()));
            unsafe {
                RegisterRawInputDevices(&devices, size_of::<RAWINPUTDEVICE>() as u32)
                    .map_err(|e| OsError::Platform(format!("RegisterRawInputDevices remove failed: {e}")))?;
            }
            return Ok(());
        }

        // Prefer RIDEV_NOLEGACY | RIDEV_INPUTSINK to suppress local clicks/keys; fall back to
        // RIDEV_INPUTSINK alone on Windows builds that reject the combination on message-only HWNDs.
        let strict = make_devices(RIDEV_NOLEGACY | RIDEV_INPUTSINK, self.hwnd);
        let strict_res = unsafe { RegisterRawInputDevices(&strict, size_of::<RAWINPUTDEVICE>() as u32) };
        if let Err(err) = strict_res {
            warn!(?err, "RIDEV_NOLEGACY | RIDEV_INPUTSINK rejected; falling back to RIDEV_INPUTSINK");
            let fallback = make_devices(RIDEV_INPUTSINK, self.hwnd);
            unsafe {
                RegisterRawInputDevices(&fallback, size_of::<RAWINPUTDEVICE>() as u32)
                    .map_err(|e| OsError::Platform(format!("RegisterRawInputDevices fallback failed: {e}")))?;
            }
        }
        Ok(())
    }
}

impl InputCapture for WindowsRawInputCapture {
    fn set_capture_active(&mut self, active: bool) -> Result<(), OsError> {
        if self.active == active {
            return Ok(());
        }
        self.apply_registration(active)?;
        self.active = active;
        debug!(active, "windows raw input capture toggled");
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

        let header_size = size_of::<RAWINPUTHEADER>() as u32;
        loop {
            let mut byte_count = self.buffer.len() as u32;
            // Safety: `self.buffer` is writable and sized to `byte_count`.
            let count = unsafe {
                GetRawInputBuffer(
                    Some(self.buffer.as_mut_ptr().cast::<RAWINPUT>()),
                    &mut byte_count,
                    header_size,
                )
            };
            if count == u32::MAX {
                return Err(OsError::Platform("GetRawInputBuffer returned error".to_owned()));
            }
            if count == 0 {
                break;
            }

            let mut offset = 0usize;
            for _ in 0..count {
                if offset + size_of::<RAWINPUT>() > self.buffer.len() {
                    break;
                }
                // Safety: pointer lies within initialized `GetRawInputBuffer` output region.
                let raw = unsafe {
                    std::ptr::read_unaligned(self.buffer.as_ptr().add(offset).cast::<RAWINPUT>())
                };
                let raw_step = raw.header.dwSize as usize;
                if raw_step == 0 {
                    break;
                }
                decode_raw_input(&raw, out);
                // Align step to pointer size per Win32 NEXTRAWINPUTBLOCK contract.
                let align = size_of::<usize>();
                let step = (raw_step + align - 1) & !(align - 1);
                offset = offset.saturating_add(step);
            }
        }
        Ok(())
    }

    fn local_monitors(&self) -> Result<Vec<MonitorRect>, OsError> {
        Ok(enumerate_monitors())
    }
}

fn decode_raw_input(raw: &RAWINPUT, out: &mut Vec<NormalizedInput>) {
    // Only filter synthetic null-device echoes emitted right after our own SendInput injection.
    if raw.header.hDevice.is_invalid()
        && crate::ms_since_last_foreign_inject().is_some_and(|ms| ms < 20)
    {
        crate::record_ignored_foreign_echo();
        return;
    }
    match raw.header.dwType {
        t if t == RIM_TYPEMOUSE.0 => {
            // Safety: checked `dwType == RIM_TYPEMOUSE`.
            let mouse = unsafe { raw.data.mouse };
            // Safety: Win32 anonymous union holds `usButtonFlags`/`usButtonData`.
            let button_flags = unsafe { mouse.Anonymous.Anonymous.usButtonFlags };
            let button_data = unsafe { mouse.Anonymous.Anonymous.usButtonData } as i16;

            let wheel_y = if button_flags & RI_MOUSE_WHEEL != 0 {
                button_data
            } else {
                0
            };
            let wheel_x = if button_flags & RI_MOUSE_HWHEEL != 0 {
                button_data
            } else {
                0
            };

            if mouse.lLastX != 0 || mouse.lLastY != 0 || wheel_x != 0 || wheel_y != 0 {
                out.push(NormalizedInput::MouseRel {
                    dx: mouse.lLastX,
                    dy: mouse.lLastY,
                    wheel_x,
                    wheel_y,
                });
            }

            let mappings = [
                (RI_MOUSE_LEFT_BUTTON_DOWN, MOUSE_BUTTON_LEFT, true),
                (RI_MOUSE_LEFT_BUTTON_UP, MOUSE_BUTTON_LEFT, false),
                (RI_MOUSE_RIGHT_BUTTON_DOWN, MOUSE_BUTTON_RIGHT, true),
                (RI_MOUSE_RIGHT_BUTTON_UP, MOUSE_BUTTON_RIGHT, false),
                (RI_MOUSE_MIDDLE_BUTTON_DOWN, MOUSE_BUTTON_MIDDLE, true),
                (RI_MOUSE_MIDDLE_BUTTON_UP, MOUSE_BUTTON_MIDDLE, false),
                (RI_MOUSE_BUTTON_4_DOWN, MOUSE_BUTTON_X1, true),
                (RI_MOUSE_BUTTON_4_UP, MOUSE_BUTTON_X1, false),
                (RI_MOUSE_BUTTON_5_DOWN, MOUSE_BUTTON_X2, true),
                (RI_MOUSE_BUTTON_5_UP, MOUSE_BUTTON_X2, false),
            ];
            for (flag, btn, down) in mappings {
                if button_flags & flag != 0 {
                    out.push(NormalizedInput::MouseButton { button: btn, down });
                }
            }
        }
        t if t == RIM_TYPEKEYBOARD.0 => {
            // Safety: checked `dwType == RIM_TYPEKEYBOARD`.
            let kb = unsafe { raw.data.keyboard };
            let extended = (kb.Flags & RI_KEY_E0) != 0;
            let state = if (kb.Flags & RI_KEY_BREAK) != 0 { 0 } else { 1 };
            if let Some(key) = win_set1_to_hid(kb.MakeCode, extended) {
                out.push(NormalizedInput::Key { key, state });
            }
        }
        _ => {}
    }
}

/// Windows `SendInput` injector with held-key tracking for dead-man's-switch release.
pub struct WindowsSendInputInjector {
    held: HeldKeysTracker,
    logged_first_key: bool,
}

impl Default for WindowsSendInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsSendInputInjector {
    pub fn new() -> Self {
        crate::register_input_device(
            "Windows SendInput Injector".to_owned(),
            crate::InputOrigin::Foreign,
            format!("dwExtraInfo=0x{:X}", crate::SHAREINPUT_EXTRA_INFO_TAG),
        );
        Self {
            held: HeldKeysTracker::new(),
            logged_first_key: false,
        }
    }

    pub fn held_digest(&self) -> u32 {
        self.held.digest()
    }

    fn send_inputs(inputs: &[INPUT]) -> Result<(), OsError> {
        if inputs.is_empty() {
            return Ok(());
        }
        // Safety: `inputs` slice contains initialized Win32 `INPUT` structs.
        let sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
        if sent > 0 {
            crate::mark_foreign_input_injected();
            crate::record_foreign_input();
        }
        if sent != inputs.len() as u32 {
            let err = std::io::Error::last_os_error();
            warn!(
                sent,
                expected = inputs.len(),
                %err,
                raw_os_error = ?err.raw_os_error(),
                "SendInput injected fewer events than requested (likely UIPI elevated target or UAC Secure Desktop)"
            );
        }
        Ok(())
    }

    fn key_input(key: HidKey, up: bool) -> Option<INPUT> {
        let (sc, extended) = hid_to_win_set1(key)?;
        let mut flags = KEYEVENTF_SCANCODE;
        if extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if up {
            flags |= KEYEVENTF_KEYUP;
        }
        Some(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: sc,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: crate::SHAREINPUT_EXTRA_INFO_TAG,
                },
            },
        })
    }

    fn button_input(button: u16, down: bool) -> Option<INPUT> {
        let (flags, mouse_data) = match (button, down) {
            (MOUSE_BUTTON_LEFT, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (MOUSE_BUTTON_LEFT, false) => (MOUSEEVENTF_LEFTUP, 0),
            (MOUSE_BUTTON_RIGHT, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (MOUSE_BUTTON_RIGHT, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (MOUSE_BUTTON_MIDDLE, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (MOUSE_BUTTON_MIDDLE, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (MOUSE_BUTTON_X1, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
            (MOUSE_BUTTON_X1, false) => (MOUSEEVENTF_XUP, XBUTTON1),
            (MOUSE_BUTTON_X2, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
            (MOUSE_BUTTON_X2, false) => (MOUSEEVENTF_XUP, XBUTTON2),
            _ => return None,
        };
        Some(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: mouse_data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: crate::SHAREINPUT_EXTRA_INFO_TAG,
                },
            },
        })
    }
}

impl InputInjector for WindowsSendInputInjector {
    fn inject_frame(&mut self, frame: &InnerFrame) -> Result<(), OsError> {
        match frame.kind {
            KIND_MOUSE_REL => {
                let Some(p) = frame.as_mouse_rel() else {
                    return Ok(());
                };
                let mut batch = Vec::with_capacity(3);
                if p.dx.get() != 0 || p.dy.get() != 0 {
                    batch.push(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: p.dx.get(),
                                dy: p.dy.get(),
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE,
                                time: 0,
                                dwExtraInfo: crate::SHAREINPUT_EXTRA_INFO_TAG,
                            },
                        },
                    });
                }
                if p.wheel_y.get() != 0 {
                    batch.push(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: p.wheel_y.get() as i32 as u32,
                                dwFlags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dwExtraInfo: crate::SHAREINPUT_EXTRA_INFO_TAG,
                            },
                        },
                    });
                }
                if p.wheel_x.get() != 0 {
                    batch.push(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: p.wheel_x.get() as i32 as u32,
                                dwFlags: MOUSEEVENTF_HWHEEL,
                                time: 0,
                                dwExtraInfo: crate::SHAREINPUT_EXTRA_INFO_TAG,
                            },
                        },
                    });
                }
                Self::send_inputs(&batch)
            }
            KIND_MOUSE_ABS => {
                let Some(p) = frame.as_mouse_abs() else {
                    return Ok(());
                };
                let x = ((p.x_norm.get() as u64 * 65535) / u32::MAX as u64) as i32;
                let y = ((p.y_norm.get() as u64 * 65535) / u32::MAX as u64) as i32;
                let input = [INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: x,
                            dy: y,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                            time: 0,
                            dwExtraInfo: crate::SHAREINPUT_EXTRA_INFO_TAG,
                        },
                    },
                }];
                Self::send_inputs(&input)
            }
            KIND_MOUSE_BUTTON => {
                let Some(p) = frame.as_mouse_button() else {
                    return Ok(());
                };
                let down = p.state != 0;
                self.held.record_button(p.button.get(), down);
                if let Some(inp) = Self::button_input(p.button.get(), down) {
                    Self::send_inputs(&[inp])?;
                }
                Ok(())
            }
            KIND_KEY_HID => {
                let Some(p) = frame.as_key_hid() else {
                    return Ok(());
                };
                let key = HidKey {
                    usage_page: p.usage_page.get(),
                    usage_id: p.usage_id.get(),
                };
                self.held.record_key(key, p.state);
                if let Some(inp) = Self::key_input(key, p.state == 0) {
                    if !self.logged_first_key {
                        self.logged_first_key = true;
                        info!(?key, state = p.state, "injected first foreign Key via SendInput");
                    }
                    Self::send_inputs(&[inp])?;
                } else if !self.logged_first_key {
                    self.logged_first_key = true;
                    warn!(?key, state = p.state, "cannot inject foreign Key: unmapped HID key for Windows Set 1");
                }
                Ok(())
            }
            KIND_RELEASE_ALL => self.release_all(),
            _ => Ok(()),
        }
    }

    fn release_all(&mut self) -> Result<(), OsError> {
        let (keys, buttons) = self.held.drain_all();
        let mut batch = Vec::with_capacity(keys.len() + buttons.len());
        for k in keys {
            if let Some(inp) = Self::key_input(k, true) {
                batch.push(inp);
            }
        }
        for b in buttons {
            if let Some(inp) = Self::button_input(b, false) {
                batch.push(inp);
            }
        }
        Self::send_inputs(&batch)
    }

    fn has_held_inputs(&self) -> bool {
        !self.held.is_empty()
    }
}

/// Windows qWave QoS flow manager wrapping `QOSCreateHandle` / `QOSAddSocketToFlow`.
pub struct WindowsQosHook {
    handle: Option<HANDLE>,
}

unsafe impl Send for WindowsQosHook {}

impl Default for WindowsQosHook {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsQosHook {
    pub fn new() -> Self {
        let version = QOS_VERSION {
            MajorVersion: 1,
            MinorVersion: 0,
        };
        let mut handle = HANDLE::default();
        // Safety: valid `QOS_VERSION` and writable output handle.
        let res = unsafe { QOSCreateHandle(&version, &mut handle) };
        if res.as_bool() {
            debug!("QOSCreateHandle initialized qWave handle");
            Self {
                handle: Some(handle),
            }
        } else {
            let err = std::io::Error::last_os_error();
            debug!(%err, "QOSCreateHandle unavailable; continuing without qWave priority");
            Self { handle: None }
        }
    }
}

impl Drop for WindowsQosHook {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            // Safety: handle returned by `QOSCreateHandle`.
            let _ = unsafe { QOSCloseHandle(h) };
        }
    }
}

impl QosSocketHook for WindowsQosHook {
    fn attach_voice_flow(&mut self, socket_handle: isize, _peer: SocketAddr) -> Result<(), OsError> {
        let Some(handle) = self.handle else {
            return Err(OsError::Unavailable("qWave handle not initialized".to_owned()));
        };
        let mut flow_id = 0u32;
        // Safety: valid qWave handle and socket descriptor.
        let ok = unsafe {
            QOSAddSocketToFlow(
                handle,
                SOCKET(socket_handle as usize),
                None,
                QOSTrafficTypeVoice,
                Some(QOS_NON_ADAPTIVE_FLOW),
                &mut flow_id,
            )
        };
        if !ok.as_bool() {
            let err = std::io::Error::last_os_error();
            return Err(OsError::Platform(format!("QOSAddSocketToFlow returned FALSE ({err})")));
        }
        debug!(flow_id, "attached qWave Voice QoS flow to UDP socket");
        Ok(())
    }
}

// Lower-IL injected flags from WinUser.h (not always exposed by all windows-rs versions).
const LLKHF_LOWER_IL_INJECTED_MASK: u32 = 0x0000_0002;
const LLMHF_LOWER_IL_INJECTED_MASK: u32 = 0x0000_0002;

/// Events produced by the Windows capture thread.
#[derive(Clone, Debug)]
pub enum WinCaptureEvent {
    Activated { activation_gen: u64, edge: ScreenEdge, seam_ratio: f32 },
    Deactivated { activation_gen: u64 },
    ActivateFailed { activation_gen: u64, reason: String },
    Input(NormalizedInput),
    MonitorsUpdated(Vec<MonitorRect>),
}

/// Commands delivered from `kvm-daemon` to the Windows capture thread.
#[derive(Clone, Debug)]
pub enum WinCaptureCommand {
    SetEdges(Vec<ScreenEdge>),
    Activate { edge: Option<ScreenEdge> },
    /// Confirms the daemon accepted `Activated` and is actively forwarding to a peer.
    /// If not received within 500 ms of activation, capture auto-releases so Windows
    /// can never stay stuck with a hidden cursor and blocked mouse/keyboard.
    ConfirmActive { activation_gen: u64 },
    Release { seam_ratio: Option<f32> },
    SetEnabled(bool),
}

struct HookState {
    event_tx: tokio::sync::mpsc::UnboundedSender<WinCaptureEvent>,
    anchor_x: i32,
    anchor_y: i32,
    bound_min_x: i32,
    bound_min_y: i32,
    bound_max_x: i32,
    bound_max_y: i32,
    center_x: i32,
    center_y: i32,
    warp_guard: Option<crate::edge::WarpGuard>,
    pending_recenter: bool,
    use_raw_mouse: bool,
    raw_registered: bool,
    active: bool,
    kb_hook: HHOOK,
    mouse_hook: HHOOK,
    raw_events_seen: u32,
    last_raw_event_at: Option<std::time::Instant>,
    ll_moves_without_raw: u32,
    kb_events_logged: u8,
    logged_first_mouse: bool,
    logged_first_move: bool,
    mouse_moves_sent: u64,
    ctrl_down: bool,
    alt_down: bool,
    forwarded_keys: std::collections::HashSet<u32>,
    forwarded_buttons: u32,
    last_scroll_lock_at: Option<std::time::Instant>,
}

static WIN_PANIC_ESCAPE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

std::thread_local! {
    static WIN_HOOK_STATE: std::cell::RefCell<Option<HookState>> = const { std::cell::RefCell::new(None) };
}

/// Virtual-key fallback for `WH_KEYBOARD_LL` so keys whose scanCode/extended flag
/// differs on laptops or synthetic inputs (RAlt/AltGr, RCtrl, RShift, Pause, nav keys, etc.)
/// are never dropped or silently swallowed.
fn win_vk_to_hid(vk: u32) -> Option<HidKey> {
    let usage = match vk {
        0x41..=0x5A => (vk - 0x41 + 0x04) as u16, // A..=Z
        0x31..=0x39 => (vk - 0x31 + 0x1E) as u16, // 1..=9
        0x30 => 0x27,                              // 0
        0x0D => 0x28,                              // VK_RETURN
        0x1B => 0x29,                              // VK_ESCAPE
        0x08 => 0x2A,                              // VK_BACK
        0x09 => 0x2B,                              // VK_TAB
        0x20 => 0x2C,                              // VK_SPACE
        0xBD => 0x2D,                              // VK_OEM_MINUS
        0xBB => 0x2E,                              // VK_OEM_PLUS
        0xDB => 0x2F,                              // VK_OEM_4 [
        0xDD => 0x30,                              // VK_OEM_6 ]
        0xDC => 0x31,                              // VK_OEM_5 \
        0xBA => 0x33,                              // VK_OEM_1 ;
        0xDE => 0x34,                              // VK_OEM_7 '
        0xC0 => 0x35,                              // VK_OEM_3 `
        0xBC => 0x36,                              // VK_OEM_COMMA
        0xBE => 0x37,                              // VK_OEM_PERIOD
        0xBF => 0x38,                              // VK_OEM_2 /
        0x14 => 0x39,                              // VK_CAPITAL
        0x70..=0x7B => (vk - 0x70 + 0x3A) as u16, // F1..=F12
        0x2C => 0x46,                              // VK_SNAPSHOT (PrintScreen)
        0x91 => 0x47,                              // VK_SCROLL
        0x13 => 0x48,                              // VK_PAUSE
        0x2D => 0x49,                              // VK_INSERT
        0x24 => 0x4A,                              // VK_HOME
        0x21 => 0x4B,                              // VK_PRIOR (PageUp)
        0x2E => 0x4C,                              // VK_DELETE
        0x23 => 0x4D,                              // VK_END
        0x22 => 0x4E,                              // VK_NEXT (PageDown)
        0x27 => 0x4F,                              // VK_RIGHT
        0x25 => 0x50,                              // VK_LEFT
        0x28 => 0x51,                              // VK_DOWN
        0x26 => 0x52,                              // VK_UP
        0x90 => 0x53,                              // VK_NUMLOCK
        0x6F => 0x54,                              // VK_DIVIDE
        0x6A => 0x55,                              // VK_MULTIPLY
        0x6D => 0x56,                              // VK_SUBTRACT
        0x6B => 0x57,                              // VK_ADD
        0x61..=0x69 => (vk - 0x61 + 0x59) as u16, // Numpad 1..=9
        0x60 => 0x62,                              // Numpad 0
        0x6E => 0x63,                              // VK_DECIMAL
        0xE2 => 0x64,                              // VK_OEM_102 (ISO non-US \)
        0x5D => 0x65,                              // VK_APPS
        0x11 => 0xE0,                              // VK_CONTROL fallback
        0x10 => 0xE1,                              // VK_SHIFT fallback
        0x12 => 0xE2,                              // VK_MENU fallback
        0xA2 => 0xE0,                              // VK_LCONTROL
        0xA0 => 0xE1,                              // VK_LSHIFT
        0xA4 => 0xE2,                              // VK_LMENU
        0x5B => 0xE3,                              // VK_LWIN
        0xA3 => 0xE4,                              // VK_RCONTROL
        0xA1 => 0xE5,                              // VK_RSHIFT
        0xA5 => 0xE6,                              // VK_RMENU (AltGr)
        0x5C => 0xE7,                              // VK_RWIN
        _ => return None,
    };
    Some(HidKey::keyboard(usage))
}

unsafe extern "system" fn ll_keyboard_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code >= 0 {
        let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        // Only suppress ShareInput's OWN synthetic `SendInput` echo (prevent feedback loop).
        // Never block local physical keyboard input, even while receiving foreign input!
        let tagged_foreign = kb.dwExtraInfo == crate::SHAREINPUT_EXTRA_INFO_TAG;
        let recent_own_inject = (kb.flags.0 & (LLKHF_INJECTED.0 | LLKHF_LOWER_IL_INJECTED_MASK)) != 0
            && crate::ms_since_last_foreign_inject().is_some_and(|ms| ms < 20);
        if tagged_foreign || recent_own_inject {
            crate::record_ignored_foreign_echo();
        } else {
            let msg = wparam.0 as u32;
            let state = match msg {
                WM_KEYDOWN | WM_SYSKEYDOWN => Some(1u8),
                WM_KEYUP | WM_SYSKEYUP => Some(0u8),
                _ => None,
            };
            if let Some(st) = state {
                let extended = (kb.flags.0 & LLKHF_EXTENDED.0) != 0;
                let hid_key = match kb.vkCode {
                    0x0D if extended => Some(HidKey::keyboard(0x58)), // Numpad Enter
                    0xA0..=0xA5 | 0x5B | 0x5C | 0x13 | 0x2C | 0x91 | 0x5D | 0xE2 => {
                        win_vk_to_hid(kb.vkCode)
                    }
                    _ => win_set1_to_hid(kb.scanCode as u16, extended)
                        .or_else(|| win_vk_to_hid(kb.vkCode)),
                };
                let suppress = WIN_HOOK_STATE.with(|cell| {
                    let mut guard = cell.borrow_mut();
                    if let Some(hs) = guard.as_mut()
                        && hs.active
                    {
                        if hs.kb_events_logged < 5 {
                            hs.kb_events_logged = hs.kb_events_logged.saturating_add(1);
                            info!(
                                idx = hs.kb_events_logged,
                                vk = kb.vkCode,
                                scan = kb.scanCode,
                                flags = kb.flags.0,
                                extra = kb.dwExtraInfo,
                                hid = ?hid_key,
                                st,
                                "local key redirected to remote PC by WH_KEYBOARD_LL"
                            );
                        }
                        match kb.vkCode {
                            0xA2 | 0xA3 | 0x11 => hs.ctrl_down = st == 1,
                            0xA4 | 0xA5 | 0x12 => hs.alt_down = st == 1,
                            0x13 if st == 1 => {
                                let async_ctrl = unsafe {
                                    windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState(0x11)
                                } < 0;
                                let async_alt = unsafe {
                                    windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState(0x12)
                                } < 0;
                                if (hs.ctrl_down || async_ctrl) && (hs.alt_down || async_alt) {
                                    WIN_PANIC_ESCAPE.store(true, std::sync::atomic::Ordering::Release);
                                }
                            }
                            0x91 if st == 1 => {
                                let now = std::time::Instant::now();
                                if hs
                                    .last_scroll_lock_at
                                    .is_some_and(|t| now.duration_since(t) < std::time::Duration::from_millis(600))
                                {
                                    WIN_PANIC_ESCAPE.store(true, std::sync::atomic::Ordering::Release);
                                    hs.last_scroll_lock_at = None;
                                } else {
                                    hs.last_scroll_lock_at = Some(now);
                                }
                            }
                            _ => {}
                        }
                        // Never swallow a KeyUp for a key pressed on local Windows BEFORE
                        // entering REMOTE (prevents stuck local modifiers/keys).
                        if st == 0 && !hs.forwarded_keys.remove(&kb.vkCode) {
                            debug!(vk = kb.vkCode, scan = kb.scanCode, "WH_KEYBOARD_LL step=skip-preexisting-keyup");
                            return false;
                        }
                        if st == 1 {
                            hs.forwarded_keys.insert(kb.vkCode);
                        }
                        if let Some(key) = hid_key {
                            crate::record_local_input();
                            let _ = hs.event_tx.send(WinCaptureEvent::Input(
                                NormalizedInput::Key { key, state: st },
                            ));
                            return true;
                        }
                        debug!(vk = kb.vkCode, scan = kb.scanCode, flags = kb.flags.0, st, "WH_KEYBOARD_LL step=unmapped-key-passthrough");
                    }
                    false
                });
                if suppress {
                    // Redirect exclusively to the remote PC while active (do not type locally!).
                    return LRESULT(1);
                }
            }
        }
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn ll_mouse_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code >= 0 {
        let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        // Only suppress ShareInput's OWN synthetic `SendInput` echo (prevent feedback loop).
        // Never block local physical mouse movement, clicks, or scrolling!
        let tagged_foreign = ms.dwExtraInfo == crate::SHAREINPUT_EXTRA_INFO_TAG;
        let recent_own_inject = (ms.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED_MASK)) != 0
            && crate::ms_since_last_foreign_inject().is_some_and(|ms| ms < 20);
        if tagged_foreign || recent_own_inject {
            crate::record_ignored_foreign_echo();
        } else {
            let msg = wparam.0 as u32;
            let suppress = WIN_HOOK_STATE.with(|cell| {
                let mut guard = cell.borrow_mut();
                let Some(hs) = guard.as_mut() else {
                    return false;
                };
                if !hs.active {
                    return false;
                }
                if !hs.logged_first_mouse {
                    hs.logged_first_mouse = true;
                    info!(
                        msg,
                        x = ms.pt.x,
                        y = ms.pt.y,
                        anchor_x = hs.anchor_x,
                        anchor_y = hs.anchor_y,
                        flags = ms.flags,
                        extra = ms.dwExtraInfo,
                        "first local mouse event redirected to remote PC by WH_MOUSE_LL"
                    );
                }
                match msg {
                    WM_MOUSEMOVE => {
                        let now = std::time::Instant::now();
                        // Swallow our own synthetic center warp and queued pre-warp edge moves
                        // without ever swallowing fast genuine movements or DPI-scaled deltas.
                        if let Some(guard) = hs.warp_guard {
                            let (action, keep) = guard.evaluate((ms.pt.x, ms.pt.y), now);
                            if !keep {
                                hs.warp_guard = None;
                            }
                            match action {
                                crate::edge::WarpCheck::ConsumeSyntheticWarp => {
                                    debug!(x = ms.pt.x, y = ms.pt.y, "WH_MOUSE_LL step=synthetic-warp-matched");
                                    hs.anchor_x = ms.pt.x;
                                    hs.anchor_y = ms.pt.y;
                                    return true;
                                }
                                crate::edge::WarpCheck::DropPreWarpEdgeMove => {
                                    debug!(x = ms.pt.x, y = ms.pt.y, "WH_MOUSE_LL step=prewarp-edge-move-dropped");
                                    return true;
                                }
                                crate::edge::WarpCheck::ForwardDelta => {}
                            }
                        }

                        // Primary path: WM_INPUT delivers true hardware relative deltas (lLastX,
                        // lLastY) immune to DPI scaling, SetCursorPos lag, and edge clamping.
                        // If WM_INPUT stops or never fires (RDP/VM/software pointer), fall back
                        // seamlessly to DPI-aware WH_MOUSE_LL deltas with re-anchoring (zero jump).
                        if hs.use_raw_mouse {
                            let raw_stale = hs.last_raw_event_at.is_some_and(|t| {
                                now.saturating_duration_since(t)
                                    > std::time::Duration::from_millis(200)
                            });
                            if hs.raw_events_seen == 0 || raw_stale {
                                hs.ll_moves_without_raw = hs.ll_moves_without_raw.saturating_add(1);
                                if hs.ll_moves_without_raw >= 3 {
                                    hs.use_raw_mouse = false;
                                    hs.anchor_x = ms.pt.x;
                                    hs.anchor_y = ms.pt.y;
                                    hs.pending_recenter = true;
                                    info!(
                                        raw_events_seen = hs.raw_events_seen,
                                        raw_stale,
                                        x = ms.pt.x,
                                        y = ms.pt.y,
                                        "no recent WM_INPUT mouse packets; switching smoothly to WH_MOUSE_LL deltas"
                                    );
                                    return true;
                                }
                            } else {
                                hs.ll_moves_without_raw = 0;
                            }
                            // WM_INPUT reads raw hardware relative counts straight from HID and
                            // never needs SetCursorPos recentering loops (which cause flicker/jitter).
                            return true;
                        }

                        // Fallback path (WH_MOUSE_LL): returning LRESULT(1) keeps the physical
                        // cursor pinned at `(anchor_x, anchor_y)`, yielding exact relative deltas.
                        let (dx, dy) = crate::edge::clamped_mouse_delta(
                            (ms.pt.x, ms.pt.y),
                            (hs.anchor_x, hs.anchor_y),
                        );
                        if dx != 0 || dy != 0 {
                            hs.mouse_moves_sent = hs.mouse_moves_sent.saturating_add(1);
                            if !hs.logged_first_move {
                                hs.logged_first_move = true;
                                info!(
                                    dx,
                                    dy,
                                    x = ms.pt.x,
                                    y = ms.pt.y,
                                    anchor_x = hs.anchor_x,
                                    anchor_y = hs.anchor_y,
                                    "first local MouseRel delta redirected by WH_MOUSE_LL fallback"
                                );
                            } else if hs.mouse_moves_sent.is_multiple_of(250) {
                                debug!(count = hs.mouse_moves_sent, dx, dy, "WH_MOUSE_LL MouseRel flow");
                            }
                            crate::record_local_input();
                            let _ = hs.event_tx.send(WinCaptureEvent::Input(
                                NormalizedInput::MouseRel {
                                    dx,
                                    dy,
                                    wheel_x: 0,
                                    wheel_y: 0,
                                },
                            ));
                        }
                        // Safety fallback: if a driver/app ever moved the pinned cursor onto a
                        // screen edge despite LRESULT(1), silently recenter on the next tick.
                        let on_wall = ms.pt.x <= hs.bound_min_x + 1
                            || ms.pt.x >= hs.bound_max_x - 1
                            || ms.pt.y <= hs.bound_min_y + 1
                            || ms.pt.y >= hs.bound_max_y - 1;
                        if on_wall && hs.center_x > hs.bound_min_x && hs.center_y > hs.bound_min_y {
                            hs.pending_recenter = true;
                        }
                    }
                    WM_LBUTTONDOWN => {
                        crate::record_local_input();
                        hs.forwarded_buttons |= 1 << (MOUSE_BUTTON_LEFT - 1);
                        let _ = hs.event_tx.send(WinCaptureEvent::Input(
                            NormalizedInput::MouseButton {
                                button: MOUSE_BUTTON_LEFT,
                                down: true,
                            },
                        ));
                    }
                    WM_LBUTTONUP => {
                        let bit = 1 << (MOUSE_BUTTON_LEFT - 1);
                        if (hs.forwarded_buttons & bit) == 0 {
                            return false;
                        }
                        hs.forwarded_buttons &= !bit;
                        crate::record_local_input();
                        let _ = hs.event_tx.send(WinCaptureEvent::Input(
                            NormalizedInput::MouseButton {
                                button: MOUSE_BUTTON_LEFT,
                                down: false,
                            },
                        ));
                    }
                    WM_RBUTTONDOWN => {
                        crate::record_local_input();
                        hs.forwarded_buttons |= 1 << (MOUSE_BUTTON_RIGHT - 1);
                        let _ = hs.event_tx.send(WinCaptureEvent::Input(
                            NormalizedInput::MouseButton {
                                button: MOUSE_BUTTON_RIGHT,
                                down: true,
                            },
                        ));
                    }
                    WM_RBUTTONUP => {
                        let bit = 1 << (MOUSE_BUTTON_RIGHT - 1);
                        if (hs.forwarded_buttons & bit) == 0 {
                            return false;
                        }
                        hs.forwarded_buttons &= !bit;
                        crate::record_local_input();
                        let _ = hs.event_tx.send(WinCaptureEvent::Input(
                            NormalizedInput::MouseButton {
                                button: MOUSE_BUTTON_RIGHT,
                                down: false,
                            },
                        ));
                    }
                    WM_MBUTTONDOWN => {
                        crate::record_local_input();
                        hs.forwarded_buttons |= 1 << (MOUSE_BUTTON_MIDDLE - 1);
                        let _ = hs.event_tx.send(WinCaptureEvent::Input(
                            NormalizedInput::MouseButton {
                                button: MOUSE_BUTTON_MIDDLE,
                                down: true,
                            },
                        ));
                    }
                    WM_MBUTTONUP => {
                        let bit = 1 << (MOUSE_BUTTON_MIDDLE - 1);
                        if (hs.forwarded_buttons & bit) == 0 {
                            return false;
                        }
                        hs.forwarded_buttons &= !bit;
                        crate::record_local_input();
                        let _ = hs.event_tx.send(WinCaptureEvent::Input(
                            NormalizedInput::MouseButton {
                                button: MOUSE_BUTTON_MIDDLE,
                                down: false,
                            },
                        ));
                    }
                    WM_XBUTTONDOWN | WM_XBUTTONUP => {
                        let xbtn = ((ms.mouseData >> 16) & 0xFFFF) as u32;
                        let button = if xbtn == XBUTTON2 {
                            MOUSE_BUTTON_X2
                        } else {
                            MOUSE_BUTTON_X1
                        };
                        let down = msg == WM_XBUTTONDOWN;
                        let bit = 1 << (button - 1);
                        if down {
                            hs.forwarded_buttons |= bit;
                        } else {
                            if (hs.forwarded_buttons & bit) == 0 {
                                return false;
                            }
                            hs.forwarded_buttons &= !bit;
                        }
                        crate::record_local_input();
                        let _ = hs.event_tx.send(WinCaptureEvent::Input(
                            NormalizedInput::MouseButton { button, down },
                        ));
                    }
                    WM_MOUSEWHEEL => {
                        let delta = ((ms.mouseData >> 16) & 0xFFFF) as i16;
                        if delta != 0 {
                            crate::record_local_input();
                            let _ = hs.event_tx.send(WinCaptureEvent::Input(
                                NormalizedInput::MouseRel {
                                    dx: 0,
                                    dy: 0,
                                    wheel_x: 0,
                                    wheel_y: delta,
                                },
                            ));
                        }
                    }
                    WM_MOUSEHWHEEL => {
                        let delta = ((ms.mouseData >> 16) & 0xFFFF) as i16;
                        if delta != 0 {
                            crate::record_local_input();
                            let _ = hs.event_tx.send(WinCaptureEvent::Input(
                                NormalizedInput::MouseRel {
                                    dx: 0,
                                    dy: 0,
                                    wheel_x: delta,
                                    wheel_y: 0,
                                },
                            ));
                        }
                    }
                    _ => return false,
                }
                true
            });
            if suppress {
                // Redirect exclusively to the remote PC while active (do not move/click locally!).
                return LRESULT(1);
            }
        }
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

fn create_blank_cursor() -> Option<HCURSOR> {
    // 32x32 completely transparent cursor (AND = 0xFF, XOR = 0x00) — crash-safe per-window cursor.
    let and_mask = [0xFFu8; 128];
    let xor_mask = [0x00u8; 128];
    unsafe { CreateCursor(None, 0, 0, 32, 32, and_mask.as_ptr().cast(), xor_mask.as_ptr().cast()) }.ok()
}

fn install_ll_hooks(
    event_tx: tokio::sync::mpsc::UnboundedSender<WinCaptureEvent>,
    anchor_x: i32,
    anchor_y: i32,
    bounds: (i32, i32, i32, i32, i32, i32),
    use_raw_mouse: bool,
) -> Result<(), OsError> {
    let hmod_raw = unsafe { GetModuleHandleW(std::ptr::null()) };
    let hmod = if hmod_raw.is_null() {
        None
    } else {
        Some(windows::Win32::Foundation::HINSTANCE(hmod_raw))
    };
    let kb_hook = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), hmod, 0) }
        .map_err(|e| OsError::Platform(format!("SetWindowsHookExW(WH_KEYBOARD_LL) failed: {e}")))?;
    let mouse_hook = match unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), hmod, 0) } {
        Ok(h) => h,
        Err(err) => {
            let _ = unsafe { UnhookWindowsHookEx(kb_hook) };
            return Err(OsError::Platform(format!("SetWindowsHookExW(WH_MOUSE_LL) failed: {err}")));
        }
    };
    let fg = unsafe { GetForegroundWindow() };
    let mut fg_pid = 0u32;
    if !fg.is_null() {
        unsafe { GetWindowThreadProcessId(fg, &mut fg_pid) };
    }
    debug!(
        kb_hook = ?kb_hook.0,
        mouse_hook = ?mouse_hook.0,
        hmod = ?hmod_raw,
        fg_hwnd = ?fg,
        fg_pid,
        "installed WH_KEYBOARD_LL + WH_MOUSE_LL hooks"
    );
    let (bound_min_x, bound_min_y, bound_max_x, bound_max_y, center_x, center_y) = bounds;
    WIN_HOOK_STATE.with(|cell| {
        *cell.borrow_mut() = Some(HookState {
            event_tx,
            anchor_x,
            anchor_y,
            bound_min_x,
            bound_min_y,
            bound_max_x,
            bound_max_y,
            center_x,
            center_y,
            warp_guard: None,
            pending_recenter: false,
            use_raw_mouse,
            raw_registered: use_raw_mouse,
            active: true,
            kb_hook,
            mouse_hook,
            raw_events_seen: 0,
            last_raw_event_at: None,
            ll_moves_without_raw: 0,
            kb_events_logged: 0,
            logged_first_mouse: false,
            logged_first_move: false,
            mouse_moves_sent: 0,
            ctrl_down: false,
            alt_down: false,
            forwarded_keys: std::collections::HashSet::new(),
            forwarded_buttons: 0,
            last_scroll_lock_at: None,
        });
    });
    Ok(())
}

fn uninstall_ll_hooks() {
    WIN_HOOK_STATE.with(|cell| {
        if let Some(hs) = cell.borrow_mut().take() {
            let _ = unsafe { UnhookWindowsHookEx(hs.kb_hook) };
            let _ = unsafe { UnhookWindowsHookEx(hs.mouse_hook) };
        }
    });
}

static WIN_CAPTURE_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WIN_MONITORS_DIRTY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Spawns a dedicated Windows capture thread with Per-Monitor DPI Awareness V2,
/// hardware-relative `WM_INPUT` (Raw Input) mouse deltas, automatic `WH_MOUSE_LL`
/// fallback, multi-monitor outer-edge detection, and `WH_KEYBOARD_LL` redirection
/// strictly while `REMOTE`.
pub fn spawn_windows_capture_thread(
    cmd_rx: std::sync::mpsc::Receiver<WinCaptureCommand>,
    event_tx: tokio::sync::mpsc::UnboundedSender<WinCaptureEvent>,
) {
    let _ = std::thread::Builder::new()
        .name("kvm-win-capture".into())
        .spawn(move || {
            // Request Per-Monitor DPI Awareness V2 FIRST so EnumDisplayMonitors, GetCursorPos,
            // SetCursorPos, and WH_MOUSE_LL MSLLHOOKSTRUCT.pt share identical physical pixels!
            let dpi_mode = enable_per_monitor_dpi_awareness();
            // Request 1 ms timer resolution so edge polling sleeps accurately (not 15.6 ms).
            let _ = unsafe { timeBeginPeriod(1) };

            std::thread_local! {
                static RAW_TX: std::cell::RefCell<Option<tokio::sync::mpsc::UnboundedSender<WinCaptureEvent>>> =
                    const { std::cell::RefCell::new(None) };
                static BLANK_CURSOR: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
            }

            let blank_cursor = create_blank_cursor();
            if let Some(c) = blank_cursor {
                BLANK_CURSOR.with(|cell| cell.set(c.0 as isize));
            } else {
                warn!(err = %std::io::Error::last_os_error(), "CreateCursor(blank) failed");
            }
            crate::register_input_device(
                "Windows RawInput+LLHooks".to_owned(),
                crate::InputOrigin::Local,
                format!("filters dwExtraInfo!=0x{:X}, !INJECTED, hDevice!=NULL", crate::SHAREINPUT_EXTRA_INFO_TAG),
            );
            info!(
                session_id = ?crate::low_latency::windows_session_id(),
                dpi_mode,
                tag = %format!("0x{:X}", crate::SHAREINPUT_EXTRA_INFO_TAG),
                "starting Windows capture thread (PerMonitorV2 + Raw Input + WH_KEYBOARD_LL + WH_MOUSE_LL)"
            );
            RAW_TX.with(|cell| *cell.borrow_mut() = Some(event_tx.clone()));

            unsafe extern "system" fn wnd_proc(
                hwnd: HWND,
                msg: u32,
                wparam: WPARAM,
                lparam: LPARAM,
            ) -> LRESULT {
                if msg == WM_DISPLAYCHANGE {
                    WIN_MONITORS_DIRTY.store(true, std::sync::atomic::Ordering::Release);
                    return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
                }
                if msg == WM_ERASEBKGND_MSG {
                    return LRESULT(1);
                }
                if msg == WM_SETCURSOR {
                    if WIN_CAPTURE_ACTIVE.load(std::sync::atomic::Ordering::Acquire) {
                        let raw = BLANK_CURSOR.with(|cell| cell.get());
                        let cur = if raw != 0 {
                            Some(HCURSOR(raw as *mut c_void))
                        } else {
                            None
                        };
                        let _ = unsafe { SetCursor(cur) };
                        return LRESULT(1);
                    }
                    return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
                }
                if msg == WM_INPUT {
                    let mut size = 0u32;
                    let hraw = HRAWINPUT(lparam.0 as *mut c_void);
                    let hdr_sz = size_of::<RAWINPUTHEADER>() as u32;
                    let qrc = unsafe { GetRawInputData(hraw, RID_INPUT, None, &mut size, hdr_sz) };
                    if qrc == u32::MAX || size < hdr_sz || size > 1024 {
                        let err = std::io::Error::last_os_error();
                        debug!(qrc, size, %err, "GetRawInputData size query failed/out-of-range");
                    } else {
                        let mut buf = [0u8; 1024];
                        let got = unsafe {
                            GetRawInputData(
                                hraw,
                                RID_INPUT,
                                Some(buf.as_mut_ptr().cast()),
                                &mut size,
                                hdr_sz,
                            )
                        };
                        if got == u32::MAX || got < hdr_sz {
                            let err = std::io::Error::last_os_error();
                            debug!(got, size, %err, "GetRawInputData payload read failed");
                        } else {
                            let raw = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<RAWINPUT>()) };
                            if raw.header.dwType == RIM_TYPEMOUSE.0 {
                                let foreign_recent = crate::is_receiving_foreign()
                                    || crate::ms_since_last_foreign_inject().is_some_and(|ms| ms < 50);
                                let hdev_invalid = raw.header.hDevice.is_invalid();
                                if foreign_recent && hdev_invalid {
                                    crate::record_ignored_foreign_echo();
                                } else {
                                    let m = unsafe { raw.data.mouse };
                                    // Track first Raw Input packet for diagnostics & skip absolute tablet coords.
                                    let is_abs = (m.usFlags.0 & MOUSE_MOVE_ABSOLUTE_FLAG) != 0;
                                    RAW_TX.with(|cell| {
                                        if let Some(tx) = cell.borrow().as_ref() {
                                            let send_delta = WIN_HOOK_STATE.with(|hs| {
                                                let mut guard = hs.borrow_mut();
                                                let s = guard.as_mut()?;
                                                if s.raw_events_seen == 0 {
                                                    info!(
                                                        dw_size = raw.header.dwSize,
                                                        hdev_invalid,
                                                        us_flags = m.usFlags.0,
                                                        is_abs,
                                                        dx = m.lLastX,
                                                        dy = m.lLastY,
                                                        active = s.active,
                                                        use_raw_mouse = s.use_raw_mouse,
                                                        "first WM_INPUT mouse packet received"
                                                    );
                                                }
                                                if !s.active || !s.raw_registered {
                                                    return None;
                                                }
                                                if is_abs {
                                                    // Fall back cleanly to WH_MOUSE_LL deltas for absolute pointing devices.
                                                    if s.use_raw_mouse {
                                                        s.use_raw_mouse = false;
                                                        s.pending_recenter = true;
                                                        warn!(us_flags = m.usFlags.0, "WM_INPUT reported MOUSE_MOVE_ABSOLUTE; switching to WH_MOUSE_LL deltas");
                                                    }
                                                    return None;
                                                }
                                                if m.lLastX != 0 || m.lLastY != 0 {
                                                    s.use_raw_mouse = true;
                                                    s.raw_events_seen = s.raw_events_seen.saturating_add(1);
                                                    s.last_raw_event_at = Some(std::time::Instant::now());
                                                    s.ll_moves_without_raw = 0;
                                                    let dx = m.lLastX.clamp(
                                                        -crate::edge::MAX_MOUSE_DELTA_STEP,
                                                        crate::edge::MAX_MOUSE_DELTA_STEP,
                                                    );
                                                    let dy = m.lLastY.clamp(
                                                        -crate::edge::MAX_MOUSE_DELTA_STEP,
                                                        crate::edge::MAX_MOUSE_DELTA_STEP,
                                                    );
                                                    return Some((dx, dy));
                                                }
                                                None
                                            });
                                            if let Some((dx, dy)) = send_delta {
                                                crate::record_local_input();
                                                let _ = tx.send(WinCaptureEvent::Input(
                                                    NormalizedInput::MouseRel {
                                                        dx,
                                                        dy,
                                                        wheel_x: 0,
                                                        wheel_y: 0,
                                                    },
                                                ));
                                            }
                                        }
                                    });
                                }
                            }
                        }
                    }
                    return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
                }
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }

            let class_name: Vec<u16> = "shareinputHookClass\0".encode_utf16().collect();
            let wc = WNDCLASSW {
                style: WNDCLASS_STYLES(0),
                lpfnWndProc: Some(wnd_proc),
                hCursor: blank_cursor.unwrap_or_default(),
                lpszClassName: windows::core::PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            let _ = unsafe { RegisterClassW(&wc) };

            let hwnd = match unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    windows::core::PCWSTR(class_name.as_ptr()),
                    windows::core::PCWSTR(class_name.as_ptr()),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    None,
                    None,
                )
            } {
                Ok(h) => h,
                Err(err) => {
                    warn!(?err, "failed to create message-only HWND for Windows capture");
                    if let Some(c) = blank_cursor {
                        let _ = unsafe { DestroyCursor(c) };
                    }
                    let _ = unsafe { timeEndPeriod(1) };
                    return;
                }
            };

            let mut monitors = enumerate_monitors();
            info!(count = monitors.len(), ?monitors, dpi_mode, "Windows monitors enumerated for capture");
            let _ = event_tx.send(WinCaptureEvent::MonitorsUpdated(monitors.clone()));
            let fallback_primary = MonitorRect {
                id: 0,
                name: "Primary".to_owned(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                is_primary: true,
            };
            let pick_primary = |mons: &[MonitorRect]| -> MonitorRect {
                mons.iter()
                    .find(|m| m.is_primary)
                    .or_else(|| mons.first())
                    .cloned()
                    .unwrap_or_else(|| fallback_primary.clone())
            };
            let mut active_mon = pick_primary(&monitors);

            // Crash-safe full-monitor invisible layered blank-cursor overlay (alpha = 1/255):
            // receives WM_SETCURSOR hit-tests across every pixel of the active monitor so the
            // Windows cursor vanishes immediately at its exit pixel and NEVER flashes/flickers
            // back into view during fast moves or recentering (automatically restored on crash).
            let hide_hwnd = unsafe {
                CreateWindowExW(
                    WS_EX_TOPMOST
                        | WS_EX_TOOLWINDOW
                        | WS_EX_NOACTIVATE
                        | WINDOW_EX_STYLE(WS_EX_LAYERED_BITS),
                    windows::core::PCWSTR(class_name.as_ptr()),
                    windows::core::PCWSTR(class_name.as_ptr()),
                    WS_POPUP,
                    -32000,
                    -32000,
                    1,
                    1,
                    None,
                    None,
                    None,
                    None,
                )
            }
            .ok();
            if let Some(h) = hide_hwnd {
                let _ = unsafe { SetLayeredWindowAttributes(h.0, 0, 1, LWA_ALPHA_BITS) };
            }
            let process_elevated = is_process_elevated();
            info!(
                process_elevated,
                overlay_ready = hide_hwnd.is_some(),
                "Windows cursor overlay initialized (full-monitor invisible layered surface)"
            );

            let mut edges: Vec<ScreenEdge> = Vec::new();
            let mut enabled = true;
            let mut active = false;
            let mut use_raw_mouse = false;
            let mut saved_raw_mouse: Option<RAWINPUTDEVICE> = None;
            let mut raw_hook_installed = false;
            let mut awaiting_confirm_since: Option<std::time::Instant> = None;
            let mut last_release: Option<(ScreenEdge, std::time::Instant)> = None;
            let mut last_edge = ScreenEdge::Right;
            let mut saved_pos = crate::edge::monitor_center(&active_mon);
            let prev_fg_hwnd = std::cell::Cell::new(0isize);
            let mut activation_gen: u64 = 0;
            let mut msg = MSG::default();

            let do_release = |active: &mut bool,
                              use_raw: &mut bool,
                              saved_raw_mouse: &mut Option<RAWINPUTDEVICE>,
                              raw_hook_installed: &mut bool,
                              awaiting_confirm_since: &mut Option<std::time::Instant>,
                              last_release: &mut Option<(ScreenEdge, std::time::Instant)>,
                              last_edge: ScreenEdge,
                              cur_gen: u64,
                              target: (i32, i32),
                              notify_daemon: bool| {
                // Always clear hooks, Raw Input, focus, and overlay window unconditionally so
                // Windows input/cursor can never stay locked or hidden after a race or rapid switch!
                let was_active = *active;
                *active = false;
                *use_raw = false;
                *awaiting_confirm_since = None;
                WIN_CAPTURE_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
                WIN_PANIC_ESCAPE.store(false, std::sync::atomic::Ordering::Release);
                if *raw_hook_installed {
                    restore_mouse_raw_input_registration(saved_raw_mouse.take());
                    *raw_hook_installed = false;
                } else {
                    *saved_raw_mouse = None;
                }
                uninstall_ll_hooks();
                if let Some(h) = hide_hwnd {
                    let prev_fg = prev_fg_hwnd.replace(0) as *mut c_void;
                    restore_capture_focus(h, prev_fg);
                    let _ = unsafe { ShowWindow(h, SW_HIDE) };
                    let _ = unsafe {
                        SetWindowPos(
                            h,
                            None,
                            -32000,
                            -32000,
                            1,
                            1,
                            windows::Win32::UI::WindowsAndMessaging::SWP_NOACTIVATE
                                | windows::Win32::UI::WindowsAndMessaging::SWP_NOZORDER
                                | windows::Win32::UI::WindowsAndMessaging::SWP_HIDEWINDOW,
                        )
                    };
                }
                if was_active {
                    *last_release = Some((last_edge, std::time::Instant::now()));
                    if let Err(err) = unsafe { SetCursorPos(target.0, target.1) } {
                        warn!(?target, ?err, "SetCursorPos failed on capture release");
                    }
                    info!(?target, ?last_edge, activation_gen = cur_gen, "Windows capture released (cursor restored, returned to LOCAL)");
                    if notify_daemon {
                        let _ = event_tx.send(WinCaptureEvent::Deactivated { activation_gen: cur_gen });
                    }
                }
            };

            let do_activate = |active: &mut bool,
                               use_raw: &mut bool,
                               saved_raw_mouse: &mut Option<RAWINPUTDEVICE>,
                               raw_hook_installed: &mut bool,
                               awaiting_confirm_since: &mut Option<std::time::Instant>,
                               saved_pos: &mut (i32, i32),
                               active_mon: &mut MonitorRect,
                               monitors: &[MonitorRect],
                               hit_mon: Option<MonitorRect>,
                               reason: &str|
             -> Option<POINT> {
                WIN_PANIC_ESCAPE.store(false, std::sync::atomic::Ordering::Release);
                let mut pt = POINT::default();
                let ok = unsafe { GetCursorPos(&mut pt) }.is_ok();
                let mon = hit_mon
                    .or_else(|| crate::edge::monitor_for_point(monitors, pt.x, pt.y))
                    .unwrap_or_else(|| pick_primary(monitors));
                let (center_x, center_y) = crate::edge::monitor_center(&mon);
                let max_x = mon.x.saturating_add(mon.width.max(1) as i32 - 1);
                let max_y = mon.y.saturating_add(mon.height.max(1) as i32 - 1);
                *active_mon = mon.clone();

                if ok {
                    *saved_pos = crate::edge::clamp_inside_monitor(
                        &mon,
                        pt.x,
                        pt.y,
                        crate::edge::DEFAULT_RETURN_INSET_PX,
                    );
                } else {
                    let err = std::io::Error::last_os_error();
                    warn!(%err, reason, "GetCursorPos failed during capture activate; using monitor center");
                    pt = POINT { x: center_x, y: center_y };
                    *saved_pos = (center_x, center_y);
                }
                let exit_pt = (pt.x, pt.y);

                // Cover the entire active monitor with the invisible blank-cursor overlay FIRST
                // so the cursor disappears instantaneously at the exact exit pixel with zero flash.
                debug!(
                    reason,
                    exit_x = pt.x,
                    exit_y = pt.y,
                    center_x,
                    center_y,
                    process_elevated,
                    mon = ?(mon.x, mon.y, mon.width, mon.height),
                    "do_activate step=show-fullscreen-blank-overlay"
                );
                if let Some(h) = hide_hwnd {
                    let _ = unsafe {
                        SetWindowPos(
                            h,
                            Some(HWND_TOPMOST),
                            mon.x,
                            mon.y,
                            mon.width.max(1) as i32,
                            mon.height.max(1) as i32,
                            SWP_NOACTIVATE,
                        )
                    };
                    let _ = unsafe { ShowWindow(h, SW_SHOWNOACTIVATE) };
                }

                // Install hooks BEFORE SetCursorPos(center) so no click/key leaks during the warp.
                // Start with Raw Input mouse registration (`RIDEV_INPUTSINK`, no `RIDEV_NOLEGACY`)
                // for true hardware relative deltas immune to DPI scaling and edge clamping.
                let bounds = (mon.x, mon.y, max_x, max_y, center_x, center_y);
                if let Err(err) = install_ll_hooks(event_tx.clone(), center_x, center_y, bounds, false) {
                    WIN_CAPTURE_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
                    if let Some(h) = hide_hwnd {
                        let _ = unsafe { ShowWindow(h, SW_HIDE) };
                    }
                    warn!(?err, reason, "failed to install Windows LL capture hooks");
                    return None;
                }

                // Park physical cursor at monitor center once (hidden underneath the overlay) and
                // verify it actually left the exit edge before trusting GetCursorPos as fallback anchor.
                let (mut anchor_x, mut anchor_y) = (center_x, center_y);
                let mut need_recenter_after = false;
                if unsafe { SetCursorPos(center_x, center_y) }.is_ok() {
                    let mut actual = POINT { x: center_x, y: center_y };
                    if unsafe { GetCursorPos(&mut actual) }.is_ok() {
                        let dist_x = (actual.x - center_x).abs();
                        let dist_y = (actual.y - center_y).abs();
                        let tol_x = (mon.width as i32 / 4).max(32);
                        let tol_y = (mon.height as i32 / 4).max(32);
                        if dist_x <= tol_x && dist_y <= tol_y {
                            anchor_x = actual.x;
                            anchor_y = actual.y;
                        } else {
                            need_recenter_after = true;
                            debug!(
                                actual_x = actual.x,
                                actual_y = actual.y,
                                center_x,
                                center_y,
                                "do_activate step=cursor-not-settled-keeping-center-anchor"
                            );
                        }
                    }
                } else {
                    need_recenter_after = true;
                }

                // When running as Administrator, UIPI already permits WH_KEYBOARD_LL globally —
                // skip stealing foreground focus to eliminate DWM/focus flicker on edge crossing.
                if !process_elevated && let Some(h) = hide_hwnd {
                    prev_fg_hwnd.set(grab_capture_focus(h) as isize);
                }

                *saved_raw_mouse = save_mouse_raw_input_registration();
                let raw_ok = register_raw_mouse_for_hwnd(hwnd);
                *raw_hook_installed = raw_ok;

                WIN_HOOK_STATE.with(|hs| {
                    if let Some(s) = hs.borrow_mut().as_mut() {
                        s.anchor_x = anchor_x;
                        s.anchor_y = anchor_y;
                        s.use_raw_mouse = raw_ok;
                        s.raw_registered = raw_ok;
                        s.pending_recenter = need_recenter_after;
                        s.warp_guard = Some(crate::edge::WarpGuard::arm(
                            (anchor_x, anchor_y),
                            Some(exit_pt),
                            std::time::Instant::now(),
                        ));
                    }
                });

                *active = true;
                *use_raw = raw_ok;
                *awaiting_confirm_since = Some(std::time::Instant::now());
                WIN_CAPTURE_ACTIVE.store(true, std::sync::atomic::Ordering::Release);
                info!(
                    reason,
                    dpi_mode,
                    raw_mouse = raw_ok,
                    anchor_x,
                    anchor_y,
                    exit_pt = ?exit_pt,
                    mon = ?(mon.x, mon.y, mon.width, mon.height),
                    "Windows capture active (Raw Input primary + DPI-aware WH_MOUSE_LL fallback + WH_KEYBOARD_LL)"
                );
                Some(pt)
            };

            loop {
                if WIN_MONITORS_DIRTY.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    monitors = enumerate_monitors();
                    info!(count = monitors.len(), ?monitors, "refreshed Windows monitors after WM_DISPLAYCHANGE");
                    let _ = event_tx.send(WinCaptureEvent::MonitorsUpdated(monitors.clone()));
                }

                let mut disconnected = false;
                loop {
                    match cmd_rx.try_recv() {
                        Ok(WinCaptureCommand::SetEdges(e)) => {
                            edges = e;
                            if edges.is_empty() {
                                do_release(
                                    &mut active,
                                    &mut use_raw_mouse,
                                    &mut saved_raw_mouse,
                                    &mut raw_hook_installed,
                                    &mut awaiting_confirm_since,
                                    &mut last_release,
                                    last_edge,
                                    activation_gen,
                                    saved_pos,
                                    false,
                                );
                            }
                        }
                        Ok(WinCaptureCommand::SetEnabled(en)) => {
                            enabled = en;
                            if !en {
                                do_release(
                                    &mut active,
                                    &mut use_raw_mouse,
                                    &mut saved_raw_mouse,
                                    &mut raw_hook_installed,
                                    &mut awaiting_confirm_since,
                                    &mut last_release,
                                    last_edge,
                                    activation_gen,
                                    saved_pos,
                                    false,
                                );
                            }
                        }
                        Ok(WinCaptureCommand::ConfirmActive { activation_gen: confirmed_gen }) => {
                            if confirmed_gen == activation_gen {
                                awaiting_confirm_since = None;
                                debug!(activation_gen = confirmed_gen, "Windows capture confirmed active by daemon");
                            } else {
                                debug!(confirmed_gen, current = activation_gen, "ignored stale ConfirmActive token");
                            }
                        }
                        Ok(WinCaptureCommand::Activate { edge }) => {
                            if let Some(e) = edge {
                                last_edge = e;
                            } else if let Some(&e) = edges.first() {
                                last_edge = e;
                            }
                            // Daemon already verified the peer session; never drop manual Activate
                            // just because `SetEdges` hasn't arrived yet.
                            if enabled && !active {
                                activation_gen = activation_gen.wrapping_add(1).max(1);
                                if do_activate(
                                    &mut active,
                                    &mut use_raw_mouse,
                                    &mut saved_raw_mouse,
                                    &mut raw_hook_installed,
                                    &mut awaiting_confirm_since,
                                    &mut saved_pos,
                                    &mut active_mon,
                                    &monitors,
                                    None,
                                    "manual",
                                )
                                .is_some()
                                {
                                    awaiting_confirm_since = None;
                                } else {
                                    let _ = event_tx.send(WinCaptureEvent::ActivateFailed {
                                        activation_gen,
                                        reason: "failed to install Windows low-level capture hooks".to_owned(),
                                    });
                                }
                            } else if !enabled {
                                let _ = event_tx.send(WinCaptureEvent::ActivateFailed {
                                    activation_gen,
                                    reason: "capture is currently disabled".to_owned(),
                                });
                            }
                        }
                        Ok(WinCaptureCommand::Release { seam_ratio }) => {
                            let target = crate::edge::return_pos_for_monitor(
                                &active_mon,
                                last_edge,
                                seam_ratio,
                                saved_pos,
                                crate::edge::DEFAULT_RETURN_INSET_PX,
                            );
                            do_release(
                                &mut active,
                                &mut use_raw_mouse,
                                &mut saved_raw_mouse,
                                &mut raw_hook_installed,
                                &mut awaiting_confirm_since,
                                &mut last_release,
                                last_edge,
                                activation_gen,
                                target,
                                false,
                            );
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => break,
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                    }
                }
                if disconnected {
                    do_release(
                        &mut active,
                        &mut use_raw_mouse,
                        &mut saved_raw_mouse,
                        &mut raw_hook_installed,
                        &mut awaiting_confirm_since,
                        &mut last_release,
                        last_edge,
                        activation_gen,
                        saved_pos,
                        false,
                    );
                    if let Some(h) = hide_hwnd {
                        let _ = unsafe { DestroyWindow(h) };
                    }
                    let _ = unsafe { DestroyWindow(hwnd) };
                    if let Some(c) = blank_cursor {
                        let _ = unsafe { DestroyCursor(c) };
                    }
                    let _ = unsafe { timeEndPeriod(1) };
                    return;
                }

                // Pump ALL thread messages so WM_INPUT, WH_KEYBOARD_LL, and WH_MOUSE_LL fire immediately.
                while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
                    let _ = unsafe { TranslateMessage(&msg) };
                    unsafe { DispatchMessageW(&msg) };
                }

                if active {
                    // Safety net 1: local panic escape releases capture cleanly on demand.
                    if WIN_PANIC_ESCAPE.load(std::sync::atomic::Ordering::Acquire) {
                        warn!(activation_gen, "Windows local panic escape triggered; releasing capture");
                        do_release(
                            &mut active,
                            &mut use_raw_mouse,
                            &mut saved_raw_mouse,
                            &mut raw_hook_installed,
                            &mut awaiting_confirm_since,
                            &mut last_release,
                            last_edge,
                            activation_gen,
                            saved_pos,
                            true,
                        );
                        continue;
                    }
                    // Only recenter in WH_MOUSE_LL fallback mode (never while Raw Input is active).
                    let need_recenter = WIN_HOOK_STATE.with(|hs| {
                        let mut g = hs.borrow_mut();
                        if let Some(s) = g.as_mut()
                            && s.active
                            && !s.use_raw_mouse
                            && s.pending_recenter
                        {
                            s.pending_recenter = false;
                            return true;
                        }
                        false
                    });
                    if need_recenter {
                        let (cx, cy) = crate::edge::monitor_center(&active_mon);
                        if unsafe { SetCursorPos(cx, cy) }.is_ok() {
                            let mut actual = POINT { x: cx, y: cy };
                            let _ = unsafe { GetCursorPos(&mut actual) };
                            let tol_x = (active_mon.width as i32 / 4).max(32);
                            let tol_y = (active_mon.height as i32 / 4).max(32);
                            let (ax, ay) = if (actual.x - cx).abs() <= tol_x && (actual.y - cy).abs() <= tol_y {
                                (actual.x, actual.y)
                            } else {
                                (cx, cy)
                            };
                            debug!(cx, cy, ax, ay, "Windows capture step=recenter-anchor");
                            WIN_HOOK_STATE.with(|hs| {
                                if let Some(s) = hs.borrow_mut().as_mut() {
                                    s.anchor_x = ax;
                                    s.anchor_y = ay;
                                    s.warp_guard = Some(crate::edge::WarpGuard::arm(
                                        (ax, ay),
                                        None,
                                        std::time::Instant::now(),
                                    ));
                                }
                            });
                        }
                    }
                    // Safety net 3: if daemon never confirmed Activated within 500 ms, auto-release
                    // so Windows can NEVER get stuck with an invisible cursor and blocked mouse/keyboard.
                    if awaiting_confirm_since
                        .is_some_and(|t| t.elapsed() >= std::time::Duration::from_millis(500))
                    {
                        warn!(activation_gen, "Windows capture activation not confirmed by daemon within 500 ms; auto-releasing to restore cursor & input");
                        do_release(
                            &mut active,
                            &mut use_raw_mouse,
                            &mut saved_raw_mouse,
                            &mut raw_hook_installed,
                            &mut awaiting_confirm_since,
                            &mut last_release,
                            last_edge,
                            activation_gen,
                            saved_pos,
                            true,
                        );
                        continue;
                    }
                    // Wake immediately on ANY keyboard/mouse/raw-input message (< 20 us) instead of
                    // sleeping blindly, preventing Windows LowLevelHooksTimeout drops.
                    unsafe {
                        MsgWaitForMultipleObjects(0, std::ptr::null(), 0, 1, QS_ALLINPUT);
                    }
                } else {
                    // Do not let our OWN incoming foreign SendInput cursor movement hitting a
                    // Windows screen border self-trigger `do_activate` (warp-to-center + double-REMOTE
                    // flicker loop). Physical Windows mouse takeover stays unlocked the instant
                    // foreign injection goes quiet for >= 80 ms.
                    let foreign_cursor_moving = crate::ms_since_last_foreign_inject()
                        .is_some_and(|ms| ms < FOREIGN_EDGE_SUPPRESS_MS);
                    if enabled && !edges.is_empty() && !foreign_cursor_moving {
                        let mut pt = POINT::default();
                        if unsafe { GetCursorPos(&mut pt) }.is_ok()
                            && let Some((edge, hit_mon)) =
                                crate::edge::outer_edge_hit(&monitors, pt.x, pt.y, &edges)
                            && !crate::edge::in_same_edge_cooldown(
                                last_release,
                                edge,
                                std::time::Instant::now(),
                            )
                        {
                            activation_gen = activation_gen.wrapping_add(1).max(1);
                            if let Some(entry_pt) = do_activate(
                                &mut active,
                                &mut use_raw_mouse,
                                &mut saved_raw_mouse,
                                &mut raw_hook_installed,
                                &mut awaiting_confirm_since,
                                &mut saved_pos,
                                &mut active_mon,
                                &monitors,
                                Some(hit_mon.clone()),
                                "edge crossing",
                            ) {
                                last_edge = edge;
                                let seam_ratio = crate::edge::seam_ratio_for_monitor(
                                    &hit_mon,
                                    edge,
                                    entry_pt.x,
                                    entry_pt.y,
                                );
                                let _ = event_tx.send(WinCaptureEvent::Activated {
                                    activation_gen,
                                    edge,
                                    seam_ratio,
                                });
                            }
                        }
                    }
                    std::thread::sleep(if edges.is_empty() || !enabled {
                        std::time::Duration::from_millis(40)
                    } else {
                        std::time::Duration::from_millis(1)
                    });
                }
            }
        });
}

/// Returns the current physical Windows Scroll Lock toggle state (`VK_SCROLL = 0x91`).
pub fn get_scroll_lock_toggle_state() -> bool {
    // Safety: `GetKeyState` takes a virtual key code and has no preconditions.
    unsafe { (windows::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x91) & 1) != 0 }
}

/// Enumerates active displays via `EnumDisplayMonitors`, falling back to virtual screen metrics.
pub fn enumerate_monitors() -> Vec<MonitorRect> {
    let mut monitors: Vec<MonitorRect> = Vec::new();
    let ptr = (&mut monitors as *mut Vec<MonitorRect>).cast::<c_void>();

    unsafe extern "system" fn callback(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        // Safety: `data` points to `Vec<MonitorRect>` on caller's stack for duration of call.
        let list = unsafe { &mut *(data.0 as *mut Vec<MonitorRect>) };
        let mut info: MONITORINFOEXW = unsafe { zeroed() };
        info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut info.monitorInfo) }.as_bool() {
            let r = info.monitorInfo.rcMonitor;
            let len = info
                .szDevice
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.szDevice.len());
            let name = String::from_utf16_lossy(&info.szDevice[..len]);
            let id = list.len() as u8;
            list.push(MonitorRect {
                id,
                name: if name.is_empty() {
                    format!("Display {}", id + 1)
                } else {
                    name
                },
                x: r.left,
                y: r.top,
                width: (r.right - r.left).max(1) as u32,
                height: (r.bottom - r.top).max(1) as u32,
                is_primary: (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
            });
        }
        BOOL(1)
    }

    // Safety: synchronous callback invocation; `ptr` remains valid for entire call.
    let _ = unsafe { EnumDisplayMonitors(None, None, Some(callback), LPARAM(ptr as isize)) };

    if monitors.is_empty() {
        let w = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1920) as u32;
        let h = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1080) as u32;
        monitors.push(MonitorRect {
            id: 0,
            name: "Primary".to_owned(),
            x: 0,
            y: 0,
            width: w,
            height: h,
            is_primary: true,
        });
    }
    monitors
}
