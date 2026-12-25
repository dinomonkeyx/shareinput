//! Lightweight, zero-dependency OS login autostart manager.
//! * Windows: per-user `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`CREATE_NO_WINDOW`).
//! * Linux: XDG autostart desktop entry `~/.config/autostart/shareinput.desktop`.

use std::path::PathBuf;

#[cfg(windows)]
const WIN_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const WIN_VALUE_NAME: &str = "ShareInput";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(target_os = "linux")]
fn linux_desktop_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart").join("shareinput.desktop"))
}

#[cfg(target_os = "macos")]
fn macos_plist_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", kvm_proto::APP_ID)),
    )
}

fn current_exe_path() -> Option<PathBuf> {
    // On Linux AppImage, `current_exe()` returns an ephemeral `/tmp/.mount_...` path
    // that vanishes after exit/reboot — always prefer `$APPIMAGE` when present!
    #[cfg(target_os = "linux")]
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        let p = PathBuf::from(appimage);
        if p.is_file() {
            return Some(p);
        }
    }
    std::env::current_exe().ok()
}

/// Returns whether the existing autostart entry launches with `--minimized`.
pub fn is_start_minimized() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("reg")
            .args(["query", WIN_RUN_KEY, "/v", WIN_VALUE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .is_some_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).contains("--minimized")
            })
    }
    #[cfg(target_os = "linux")]
    {
        linux_desktop_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .is_none_or(|c| c.contains("--minimized"))
    }
    #[cfg(target_os = "macos")]
    {
        macos_plist_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .is_none_or(|c| c.contains("--minimized"))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        true
    }
}

/// Checks whether ShareInput is currently configured to launch at user login.
pub fn is_enabled() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("reg")
            .args(["query", WIN_RUN_KEY, "/v", WIN_VALUE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "linux")]
    {
        linux_desktop_path().is_some_and(|p| p.exists())
    }
    #[cfg(target_os = "macos")]
    {
        macos_plist_path().is_some_and(|p| p.exists())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

/// Enables or disables starting ShareInput automatically (minimized to tray) at login.
pub fn set_enabled(enable: bool, start_minimized: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = if enable {
            let exe = current_exe_path().ok_or_else(|| "cannot resolve executable path".to_owned())?;
            let cmd = if start_minimized {
                format!("\"{}\" --minimized", exe.display())
            } else {
                format!("\"{}\"", exe.display())
            };
            std::process::Command::new("reg")
                .args([
                    "add",
                    WIN_RUN_KEY,
                    "/v",
                    WIN_VALUE_NAME,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &cmd,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("failed to invoke reg.exe: {e}"))?
        } else {
            std::process::Command::new("reg")
                .args(["delete", WIN_RUN_KEY, "/v", WIN_VALUE_NAME, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("failed to invoke reg.exe: {e}"))?
        };
        if out.status.success() || !enable {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    }
    #[cfg(target_os = "linux")]
    {
        let path = linux_desktop_path().ok_or_else(|| "cannot resolve ~/.config/autostart".to_owned())?;
        if !enable {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
            }
            return Ok(());
        }
        let exe = current_exe_path().ok_or_else(|| "cannot resolve executable path".to_owned())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let args = if start_minimized { " --minimized" } else { "" };
        let content = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=shareinput\n\
             Comment=Ultra-low-latency LAN keyboard, mouse, and clipboard sharing by dinomonkeyx (Chiranjeeb Das)\n\
             Exec=\"{}\"{args}\n\
             Icon=com.dinomonkeyx.shareinput\n\
             Terminal=false\n\
             StartupWMClass=com.dinomonkeyx.shareinput\n\
             X-GNOME-Autostart-enabled=true\n",
            exe.display()
        );
        std::fs::write(&path, content)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let path = macos_plist_path()
            .ok_or_else(|| "cannot resolve ~/Library/LaunchAgents".to_owned())?;
        if !enable {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
            }
            return Ok(());
        }
        let exe = current_exe_path().ok_or_else(|| "cannot resolve executable path".to_owned())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let min_arg = if start_minimized {
            "\n        <string>--minimized</string>"
        } else {
            ""
        };
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
                 <key>Label</key><string>{}</string>\n\
                 <key>ProgramArguments</key>\n\
                 <array>\n\
                     <string>{}</string>{min_arg}\n\
                 </array>\n\
                 <key>RunAtLoad</key><true/>\n\
             </dict>\n\
             </plist>\n",
            kvm_proto::APP_ID,
            exe.display()
        );
        std::fs::write(&path, plist)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (enable, start_minimized);
        Err("autostart is unsupported on this OS".to_owned())
    }
}
