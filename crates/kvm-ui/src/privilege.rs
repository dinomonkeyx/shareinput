//! Cross-platform privilege status detection and relaunch-elevated ("Run as Administrator")
//! helper for **shareinput** by dinomonkeyx (Chiranjeeb Das).
//! * **Windows:** Uses `OpenProcessToken` + `GetTokenInformation(TokenElevation)` and
//!   `ShellExecuteW(..., "runas", ...)` to trigger a clean UAC elevation prompt.
//! * **Linux:** Uses `geteuid()` and `pkexec` (preserving Wayland/X11/DBus session env vars).
//! * **macOS:** Uses `geteuid()` and `osascript` administrator privileges prompt.

/// Returns `true` if this UI process is currently running elevated (Admin / root).
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // Safety: POSIX `geteuid()` is always safe to call.
        unsafe { geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn OpenProcessToken(
                process_handle: *mut c_void,
                desired_access: u32,
                token_handle: *mut *mut c_void,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: *mut c_void,
                token_info_class: u32,
                token_information: *mut c_void,
                token_information_length: u32,
                return_length: *mut u32,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION: u32 = 20;

        let mut elevated = false;
        unsafe {
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 && !token.is_null()
            {
                let mut info: u32 = 0;
                let mut ret_len: u32 = 0;
                if GetTokenInformation(
                    token,
                    TOKEN_ELEVATION,
                    (&mut info as *mut u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                    &mut ret_len,
                ) != 0
                {
                    elevated = info != 0;
                }
                let _ = CloseHandle(token);
            }
        }
        elevated
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Human-readable label for the current privilege level.
pub fn privilege_label() -> &'static str {
    if is_elevated() {
        #[cfg(windows)]
        {
            "Administrator"
        }
        #[cfg(not(windows))]
        {
            "Root"
        }
    } else {
        "Standard"
    }
}

/// Button label appropriate for the host OS.
pub fn elevate_button_label() -> &'static str {
    #[cfg(windows)]
    {
        "Run as Admin"
    }
    #[cfg(target_os = "macos")]
    {
        "Run as Admin"
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        "Elevate (root)"
    }
}

/// Relaunches the current `shareinput` executable with elevated privileges.
/// On `Ok`, the caller should gracefully shut down this standard-user instance.
pub fn relaunch_elevated() -> Result<String, String> {
    if is_elevated() {
        return Ok("Already running with elevated privileges.".to_owned());
    }
    let exe = std::env::current_exe()
        .map_err(|e| format!("cannot resolve executable path: {e}"))?;

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: *mut c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }

        const SW_SHOWNORMAL: i32 = 1;
        let op: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let params: Vec<u16> = "--relaunch-replace\0".encode_utf16().collect();

        // Safety: all strings are valid NUL-terminated UTF-16 buffers outliving the call.
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if rc > 32 {
            Ok("Launching elevated shareinput (Administrator)…".to_owned())
        } else {
            Err("Administrator elevation was cancelled or denied by Windows UAC.".to_owned())
        }
    }

    #[cfg(target_os = "linux")]
    {
        // IMPORTANT: When running as an AppImage, `current_exe()` points inside the temporary
        // FUSE mount (`/tmp/.mount_ShareI.../usr/bin/kvm-ui`), which is unmounted the moment
        // this process exits AND is unreadable by root due to FUSE `allow_other` defaults!
        // Always prefer `$APPIMAGE` and pass `APPIMAGE_EXTRACT_AND_RUN=1` so root launches cleanly.
        let appimage_path = std::env::var_os("APPIMAGE").map(std::path::PathBuf::from);
        let is_appimage = appimage_path
            .as_ref()
            .is_some_and(|p| p.is_file());
        let launch_target = if is_appimage {
            appimage_path.unwrap_or_else(|| exe.clone())
        } else {
            exe.clone()
        };

        // Pass through active desktop session variables so X11/Wayland/D-Bus can open.
        let mut cmd = std::process::Command::new("pkexec");
        cmd.arg("env");
        for var in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "XAUTHORITY",
            "XDG_SESSION_TYPE",
            "XDG_CURRENT_DESKTOP",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "HOME",
            "RUST_LOG",
            "WGPU_BACKEND",
            "LIBGL_ALWAYS_SOFTWARE",
        ] {
            if let Ok(val) = std::env::var(var) {
                cmd.arg(format!("{var}={val}"));
            }
        }
        if is_appimage {
            cmd.arg("APPIMAGE_EXTRACT_AND_RUN=1");
        }
        // Detach the elevated child with `setsid` (fallback `nohup`), capture stdout/stderr
        // into a log file, wait briefly, and verify the PID is still alive BEFORE echoing
        // `SHAREINPUT_ELEVATED_OK` — so if root fails to open Wayland/X11/GPU/AppImage,
        // the standard-user window stays open and shows the real error!
        let script = r#"
TARGET="$1"
LOG_DIR="${XDG_STATE_HOME:-${HOME:-/tmp}/.local/state}/shareinput/logs"
mkdir -p "$LOG_DIR" 2>/dev/null || LOG_DIR="/tmp"
LOG="$LOG_DIR/elevated.log"
: > "$LOG"
if command -v setsid >/dev/null 2>&1; then
    setsid -f "$TARGET" >>"$LOG" 2>&1 </dev/null
    SEEN=0
    for _ in 1 2 3 4 5 6 7 8; do
        sleep 0.5
        if pgrep -u 0 -f "$TARGET" >/dev/null 2>&1 || pgrep -u 0 -x kvm-ui >/dev/null 2>&1; then
            SEEN=1
            break
        fi
    done
    # Verify the root UI stays alive after initial startup (doesn't crash right after launching).
    if [ "$SEEN" = "1" ]; then
        sleep 1.0
        if pgrep -u 0 -f "$TARGET" >/dev/null 2>&1 || pgrep -u 0 -x kvm-ui >/dev/null 2>&1; then
            echo SHAREINPUT_ELEVATED_OK
            exit 0
        fi
    fi
else
    nohup "$TARGET" >>"$LOG" 2>&1 </dev/null &
    PID=$!
    SEEN=0
    for _ in 1 2 3 4 5 6 7 8; do
        sleep 0.5
        if ! kill -0 "$PID" 2>/dev/null; then
            break
        fi
        if pgrep -u 0 -x kvm-ui >/dev/null 2>&1; then
            SEEN=1
            break
        fi
    done
    if [ "$SEEN" = "1" ] || kill -0 "$PID" 2>/dev/null; then
        sleep 1.0
        if kill -0 "$PID" 2>/dev/null || pgrep -u 0 -x kvm-ui >/dev/null 2>&1; then
            echo SHAREINPUT_ELEVATED_OK
            exit 0
        fi
    fi
fi
echo "Elevated process exited immediately. Log ($LOG):" >&2
tail -n 20 "$LOG" >&2 2>/dev/null || true
exit 1
"#;
        cmd.args(["sh", "-c", script, "_"]);
        cmd.arg(&launch_target);
        let out = cmd
            .output()
            .map_err(|e| format!("failed to run pkexec: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.success() && stdout.contains("SHAREINPUT_ELEVATED_OK") {
            Ok(format!("Elevated shareinput launched as root ({}).", launch_target.display()))
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if stderr.is_empty() {
                Err("Root elevation was cancelled or denied.".to_owned())
            } else {
                Err(format!("Root elevation failed: {stderr}"))
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let escaped = exe.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("do shell script \"\\\"{escaped}\\\" >/dev/null 2>&1 &\" with administrator privileges");
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| format!("failed to invoke osascript: {e}"))?;
        if out.status.success() {
            Ok("Launching elevated shareinput…".to_owned())
        } else {
            Err("Administrator elevation was cancelled or denied.".to_owned())
        }
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = exe;
        Err("privilege elevation is not supported on this OS".to_owned())
    }
}
