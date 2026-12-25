//! One-time permanent permissions & system setup manager plus full clean revert.
//! * **Linux:** Applies persistent firewall rules (`ufw`/`firewalld`), optional
//!   `/etc/udev/rules.d/70-shareinput.rules` (for `/dev/uinput` access by group `input`),
//!   and refreshes XDG desktop entries (`com.dinomonkeyx.shareinput.desktop`).
//! * **Windows:** Applies persistent Windows Defender Firewall rules (ports + app exception),
//!   optional elevated Task Scheduler task (`\shareinput\ShareInputElevated`, `/rl HIGHEST`)
//!   so ShareInput can run elevated without repeated UAC prompts, and optional local Root CA trust.
//! * **macOS:** Configures persistent `pf` anchor and removes it + LaunchAgent on revert.

use kvm_proto::ipc::FirewallException;

/// Applies persistent firewall rules and optional permanent OS permissions in a single prompt.
pub fn enable_permanent_permissions(
    exceptions: &[FirewallException],
    include_app_exception: bool,
    include_uinput_or_task: bool,
    trust_local_cert: bool,
) -> Result<String, String> {
    let validated = crate::firewall::validate_exceptions(exceptions)?;
    enable_platform_permanent(&validated, include_app_exception, include_uinput_or_task, trust_local_cert)
}

/// Reverts EVERY persistent system change made by shareinput (firewall, udev, scheduled task,
/// autostart entries, and desktop files created by shareinput).
pub fn revert_all_system_changes(exceptions: &[FirewallException]) -> Result<String, String> {
    let validated = crate::firewall::validate_exceptions(exceptions).unwrap_or_default();
    revert_platform_all(&validated)
}

#[cfg(target_os = "linux")]
const LINUX_UDEV_RULE_PATH: &str = "/etc/udev/rules.d/70-shareinput.rules";
#[cfg(target_os = "linux")]
const LINUX_UDEV_RULE_BODY: &str =
    "KERNEL==\"uinput\", SUBSYSTEM==\"misc\", MODE=\"0660\", GROUP=\"input\", OPTIONS+=\"static_node=uinput\"\n";

#[cfg(target_os = "linux")]
fn enable_platform_permanent(
    validated: &[FirewallException],
    _include_app_exception: bool,
    include_uinput: bool,
    trust_local_cert: bool,
) -> Result<String, String> {
    // 1. Ensure user-local desktop entry exists so XDG portals identify `shareinput`.
    kvm_os::linux::ensure_linux_desktop_entry();

    // 2. Build one combined root script so the user only sees ONE Polkit prompt.
    let firewalld_running = std::process::Command::new("firewall-cmd")
        .arg("--state")
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "running");
    let mut parts = Vec::new();
    let mut summary = Vec::new();

    if validated.iter().any(|e| e.enabled) {
        if firewalld_running {
            parts.push(crate::firewall::build_firewalld_script(validated));
            summary.push("firewalld permanent rules");
        } else {
            parts.push(crate::firewall::build_ufw_script(validated));
            summary.push("UFW app profile & rules");
        }
    }

    if include_uinput {
        let escaped = LINUX_UDEV_RULE_BODY.replace('\'', "'\\''");
        parts.push(format!(
            "mkdir -p /etc/udev/rules.d && printf '%s' '{escaped}' > {LINUX_UDEV_RULE_PATH} && (modprobe uinput >/dev/null 2>&1 || true) && (udevadm control --reload-rules >/dev/null 2>&1 || true) && (udevadm trigger --name-match=uinput >/dev/null 2>&1 || true)"
        ));
        // Resolve the real invoking user under pkexec via PKEXEC_UID so we don't accidentally add `root`.
        parts.push(
            "TARGET_USER=\"\"; \
             if [ -n \"$PKEXEC_UID\" ] && [ \"$PKEXEC_UID\" != \"0\" ]; then TARGET_USER=$(id -nu \"$PKEXEC_UID\" 2>/dev/null || true); fi; \
             if [ -z \"$TARGET_USER\" ] && [ -n \"$SUDO_USER\" ] && [ \"$SUDO_USER\" != \"root\" ]; then TARGET_USER=\"$SUDO_USER\"; fi; \
             if [ -z \"$TARGET_USER\" ] && [ -n \"$USER\" ] && [ \"$USER\" != \"root\" ]; then TARGET_USER=\"$USER\"; fi; \
             if [ -n \"$TARGET_USER\" ]; then usermod -aG input \"$TARGET_USER\" >/dev/null 2>&1 || true; fi"
                .to_owned(),
        );
        summary.push("persistent /dev/uinput udev rule + modprobe + input group");
    }

    if trust_local_cert
        && let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let cert = dir.join("shareinput-root-ca.crt");
        if cert.is_file() {
            let cp = cert.display().to_string().replace('\'', "'\\''");
            parts.push(format!(
                "if [ -d /etc/ca-certificates/trust-source/anchors ]; then cp '{cp}' /etc/ca-certificates/trust-source/anchors/shareinput-root-ca.crt && update-ca-trust >/dev/null 2>&1 || true; \
                 elif [ -d /usr/local/share/ca-certificates ]; then cp '{cp}' /usr/local/share/ca-certificates/shareinput-root-ca.crt && update-ca-certificates >/dev/null 2>&1 || true; fi"
            ));
            summary.push("local Root CA cert trust");
        }
    }

    if parts.is_empty() {
        return Ok("No persistent changes were selected.".to_owned());
    }

    let script = parts.join(" && ");
    let is_root = crate::diagnostics::detect_user_mode().1;
    let output = if is_root {
        std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
    } else {
        std::process::Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .output()
    }
    .map_err(|e| format!("failed to launch privilege prompt (pkexec): {e}"))?;

    if output.status.success() {
        Ok(format!(
            "Permanently enabled: {}. (Log out/in once if added to 'input' group.)",
            summary.join(", ")
        ))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.is_empty() {
            Err("permanent permission setup cancelled or failed".to_owned())
        } else {
            Err(format!("permanent permission setup failed: {stderr}"))
        }
    }
}

#[cfg(target_os = "linux")]
fn revert_platform_all(validated: &[FirewallException]) -> Result<String, String> {
    let firewalld_running = std::process::Command::new("firewall-cmd")
        .arg("--state")
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "running");
    let mut parts = Vec::new();
    if firewalld_running {
        parts.push(crate::firewall::build_firewalld_revert_script(validated));
    } else {
        parts.push(crate::firewall::build_ufw_revert_script(validated));
    }
    parts.push(format!(
        "rm -f {LINUX_UDEV_RULE_PATH} /etc/ca-certificates/trust-source/anchors/shareinput-root-ca.crt /usr/local/share/ca-certificates/shareinput-root-ca.crt && \
         (udevadm control --reload-rules >/dev/null 2>&1 || true) && \
         (command -v update-ca-trust >/dev/null 2>&1 && update-ca-trust >/dev/null 2>&1 || true) && \
         (command -v update-ca-certificates >/dev/null 2>&1 && update-ca-certificates >/dev/null 2>&1 || true)"
    ));

    let script = parts.join("; ");
    let is_root = crate::diagnostics::detect_user_mode().1;
    let output = if is_root {
        std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
    } else {
        std::process::Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .output()
    }
    .map_err(|e| format!("failed to launch privilege prompt (pkexec): {e}"))?;

    // Also remove user-local desktop & autostart files created by shareinput.
    if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));
        let config_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let _ = std::fs::remove_file(
            data_home
                .join("applications")
                .join(format!("{}.desktop", kvm_proto::APP_ID)),
        );
        let _ = std::fs::remove_file(data_home.join("applications").join("kvm-daemon.desktop"));
        let _ = std::fs::remove_file(config_home.join("autostart").join("shareinput.desktop"));
    }

    if output.status.success() {
        Ok("Reverted shareinput firewall rules, udev rules, local CA trust, and desktop/autostart files.".to_owned())
    } else {
        Err("revert cancelled or partially failed (user-local files were removed)".to_owned())
    }
}

#[cfg(windows)]
const WIN_TASK_NAME: &str = r"\shareinput\ShareInputElevated";

#[cfg(windows)]
fn enable_platform_permanent(
    validated: &[FirewallException],
    include_app_exception: bool,
    include_elevated_task: bool,
    trust_local_cert: bool,
) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let exe_path = std::env::current_exe().ok().map(|p| p.display().to_string());
    let mut ps_parts = Vec::new();
    let mut summary = Vec::new();

    if validated.iter().any(|e| e.enabled) {
        ps_parts.push(crate::firewall::build_windows_powershell_script_with_app(
            validated,
            if include_app_exception {
                exe_path.as_deref()
            } else {
                None
            },
        ));
        summary.push("Windows Firewall rules");
    }

    if include_elevated_task
        && let Some(ref exe) = exe_path
    {
        let clean_exe: String = exe.chars().filter(|c| !c.is_control()).collect();
        let safe_exe = clean_exe.replace('\'', "''").replace('"', "");
        ps_parts.push(format!(
            "schtasks /Create /TN '{WIN_TASK_NAME}' /TR '\"{safe_exe}\" --minimized' /SC ONLOGON /RL HIGHEST /F | Out-Null"
        ));
        summary.push("elevated logon task (no repeated UAC prompts)");
    }

    if trust_local_cert
        && let Some(exe) = std::env::current_exe().ok()
        && let Some(dir) = exe.parent()
    {
        let cert = dir.join("shareinput-root-ca.cer");
        if cert.is_file() {
            let cp = cert.display().to_string().replace('\'', "''");
            ps_parts.push(format!(
                "Import-Certificate -FilePath '{cp}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' -ErrorAction SilentlyContinue | Out-Null"
            ));
            summary.push("local Root CA cert trust");
        }
    }

    if ps_parts.is_empty() {
        return Ok("No persistent changes were selected.".to_owned());
    }

    let ps = ps_parts.join("; ");
    let encoded = crate::firewall::encode_powershell_encoded_command(&ps);
    let is_elevated = crate::diagnostics::detect_user_mode().1;
    let out = if is_elevated {
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &encoded])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    } else {
        let cmd = format!(
            "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-WindowStyle','Hidden','-EncodedCommand','{encoded}'"
        );
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    }
    .map_err(|e| format!("failed to launch elevated PowerShell: {e}"))?;

    if out.status.success() {
        Ok(format!("Permanently enabled: {}.", summary.join(", ")))
    } else {
        Err("permanent permission setup cancelled or failed".to_owned())
    }
}

#[cfg(windows)]
fn revert_platform_all(validated: &[FirewallException]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut ps_parts = vec![
        crate::firewall::build_windows_revert_ps_script(validated),
        format!("schtasks /Delete /TN '{WIN_TASK_NAME}' /F 2>$null | Out-Null"),
        "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'ShareInput' -ErrorAction SilentlyContinue".to_owned(),
        "Get-ChildItem 'Cert:\\LocalMachine\\Root' -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*shareinput*' -or $_.Subject -like '*ShareInput*' } | Remove-Item -ErrorAction SilentlyContinue".to_owned(),
    ];
    let ps = ps_parts.join("; ");
    let encoded = crate::firewall::encode_powershell_encoded_command(&ps);
    let is_elevated = crate::diagnostics::detect_user_mode().1;
    let out = if is_elevated {
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &encoded])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    } else {
        let cmd = format!(
            "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-WindowStyle','Hidden','-EncodedCommand','{encoded}'"
        );
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    }
    .map_err(|e| format!("failed to launch elevated PowerShell: {e}"))?;

    let _ = &mut ps_parts;
    if out.status.success() {
        Ok("Reverted shareinput firewall rules, elevated scheduled task, autostart entry, and Root CA cert.".to_owned())
    } else {
        Err("revert cancelled or failed".to_owned())
    }
}

#[cfg(target_os = "macos")]
fn enable_platform_permanent(
    validated: &[FirewallException],
    _include_app_exception: bool,
    _include_uinput_or_task: bool,
    _trust_local_cert: bool,
) -> Result<String, String> {
    let msg = crate::firewall::apply_firewall_exceptions_with_app(validated, true)?;
    Ok(format!(
        "{msg}. Grant Accessibility once in System Settings → Privacy & Security → Accessibility."
    ))
}

#[cfg(target_os = "macos")]
fn revert_platform_all(validated: &[FirewallException]) -> Result<String, String> {
    let msg = crate::firewall::revert_firewall_exceptions(validated)?;
    if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
        let _ = std::fs::remove_file(
            home.join("Library/LaunchAgents")
                .join(format!("{}.plist", kvm_proto::APP_ID)),
        );
    }
    Ok(format!("{msg}; removed LaunchAgent plist."))
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn enable_platform_permanent(
    _validated: &[FirewallException],
    _include_app_exception: bool,
    _include_uinput_or_task: bool,
    _trust_local_cert: bool,
) -> Result<String, String> {
    Err("permanent permission setup is not supported on this OS".to_owned())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn revert_platform_all(_validated: &[FirewallException]) -> Result<String, String> {
    Err("revert is not supported on this OS".to_owned())
}
