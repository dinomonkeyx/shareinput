//! Platform- and architecture-independent firewall exception model, validation,
//! command generation, and rule-matching helpers, paired with minimal OS executors.
//!
//! Only the final `execute_*` / `inspect_*` shims touch OS-specific APIs.

use kvm_proto::ipc::{CheckStatus, ConnectionConfig, FirewallException, RequirementCheck};
use std::net::Ipv4Addr;

/// Detected firewall backend on the current host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallBackend {
    Ufw,
    Firewalld,
    WindowsFirewall,
    Pf,
    None,
}

/// Derives a `/24` IPv4 CIDR string from `ip` (platform-independent).
pub fn subnet_from_ipv4(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
}

/// Auto-detects the local `/24` LAN subnet (e.g. `192.168.1.0/24`), sending zero packets.
pub fn detect_lan_subnet() -> String {
    kvm_net::discovery::detect_local_lan_ipv4()
        .map(subnet_from_ipv4)
        .unwrap_or_else(|| "192.168.1.0/24".to_owned())
}

/// Returns the active list of firewall exceptions (defaults using configured ports if not customized).
pub fn effective_exceptions(cfg: &ConnectionConfig, detected_subnet: &str) -> Vec<FirewallException> {
    if cfg.firewall_exceptions.is_empty() {
        FirewallException::default_rules_with_ports(
            detected_subnet,
            cfg.input_port,
            cfg.discovery_port,
            cfg.mdns_port,
            cfg.control_port,
        )
    } else {
        cfg.firewall_exceptions.clone()
    }
}

/// Validates every exception rule before passing it to any OS tool (prevents injection).
pub fn validate_exceptions(exceptions: &[FirewallException]) -> Result<Vec<FirewallException>, String> {
    let mut cleaned = Vec::with_capacity(exceptions.len());
    for ex in exceptions {
        ex.validate().map_err(|e| format!("{}: {e}", ex.safe_label()))?;
        cleaned.push(FirewallException {
            label: ex.safe_label(),
            source_cidr: ex.source_cidr.trim().to_owned(),
            port: ex.port,
            protocol: ex.protocol,
            enabled: ex.enabled,
        });
    }
    Ok(cleaned)
}

/// Builds a UFW profile file content listing all enabled ports (platform-independent).
pub fn build_ufw_app_profile(exceptions: &[FirewallException]) -> String {
    let mut udp_ports = Vec::new();
    let mut tcp_ports = Vec::new();
    for ex in exceptions.iter().filter(|e| e.enabled) {
        let p = ex.port.to_string();
        match ex.protocol {
            kvm_proto::ipc::FirewallProtocol::Udp => {
                if !udp_ports.contains(&p) {
                    udp_ports.push(p);
                }
            }
            kvm_proto::ipc::FirewallProtocol::Tcp => {
                if !tcp_ports.contains(&p) {
                    tcp_ports.push(p);
                }
            }
        }
    }
    let mut groups = Vec::new();
    if !udp_ports.is_empty() {
        groups.push(format!("{}/udp", udp_ports.join(",")));
    }
    if !tcp_ports.is_empty() {
        groups.push(format!("{}/tcp", tcp_ports.join(",")));
    }
    format!(
        "[{}]\ntitle={}\ndescription=Low-latency LAN KVM by {}\nports={}\n",
        kvm_proto::APP_NAME,
        kvm_proto::APP_NAME,
        kvm_proto::APP_AUTHOR,
        groups.join("|")
    )
}

/// Builds shell commands to apply `exceptions` via UFW (platform-independent formatter).
pub fn build_ufw_script(exceptions: &[FirewallException]) -> String {
    let profile = build_ufw_app_profile(exceptions).replace('\'', "'\\''");
    let mut cmds = vec![
        "mkdir -p /etc/ufw/applications.d".to_owned(),
        format!("printf '%s' '{profile}' > /etc/ufw/applications.d/{}", kvm_proto::APP_NAME),
        format!("ufw app update {} >/dev/null 2>&1 || true", kvm_proto::APP_NAME),
    ];
    for ex in exceptions.iter().filter(|e| e.enabled) {
        let from = if ex.source_cidr.eq_ignore_ascii_case("localsubnet") {
            "any"
        } else {
            ex.source_cidr.as_str()
        };
        if from.eq_ignore_ascii_case("any") {
            cmds.push(format!(
                "ufw allow {}/{}",
                ex.port,
                ex.protocol.as_str()
            ));
        } else {
            cmds.push(format!(
                "ufw allow from {} to any port {} proto {}",
                from,
                ex.port,
                ex.protocol.as_str()
            ));
        }
    }
    cmds.push("ufw status".to_owned());
    cmds.join(" && ")
}

/// Builds shell commands to apply `exceptions` via `firewalld` (platform-independent formatter).
pub fn build_firewalld_script(exceptions: &[FirewallException]) -> String {
    let mut flags = Vec::new();
    for ex in exceptions.iter().filter(|e| e.enabled) {
        let src = ex.source_cidr.as_str();
        if src.eq_ignore_ascii_case("any") || src.eq_ignore_ascii_case("localsubnet") {
            flags.push(format!("--add-port={}/{}", ex.port, ex.protocol.as_str()));
        } else {
            flags.push(format!(
                "--add-rich-rule='rule family=\"ipv4\" source address=\"{}\" port port=\"{}\" protocol=\"{}\" accept'",
                src,
                ex.port,
                ex.protocol.as_str()
            ));
        }
    }
    if flags.is_empty() {
        return "firewall-cmd --list-all".to_owned();
    }
    format!("firewall-cmd --permanent {} && firewall-cmd --reload", flags.join(" "))
}

/// Builds a PowerShell command string to apply `exceptions` (plus optional app-level rule) on Windows.
pub fn build_windows_powershell_script(exceptions: &[FirewallException]) -> String {
    build_windows_powershell_script_with_app(exceptions, None)
}

/// Builds a PowerShell script applying port exceptions and optional `-Program` app exception.
pub fn build_windows_powershell_script_with_app(
    exceptions: &[FirewallException],
    app_exe_path: Option<&str>,
) -> String {
    let mut cmds = Vec::new();
    for ex in exceptions.iter().filter(|e| e.enabled) {
        let remote = if ex.source_cidr.eq_ignore_ascii_case("any") {
            "Any"
        } else if ex.source_cidr.eq_ignore_ascii_case("localsubnet") {
            "LocalSubnet"
        } else {
            ex.source_cidr.as_str()
        };
        cmds.push(format!(
            "New-NetFirewallRule -DisplayName '{} ({} {})' -Direction Inbound -Protocol {} -LocalPort {} -Profile Private -RemoteAddress {} -Action Allow -ErrorAction SilentlyContinue",
            ex.safe_label(),
            ex.protocol.as_upper(),
            ex.port,
            ex.protocol.as_upper(),
            ex.port,
            remote
        ));
    }
    if let Some(exe) = app_exe_path {
        let safe_exe = exe.replace('\'', "''");
        cmds.push(format!(
            "New-NetFirewallRule -DisplayName '{} App Exception' -Direction Inbound -Program '{}' -Profile Private -RemoteAddress LocalSubnet -Action Allow -ErrorAction SilentlyContinue",
            kvm_proto::APP_NAME,
            safe_exe
        ));
    }
    cmds.join("; ")
}

/// Builds shell commands to REVERT `exceptions` and remove the `shareinput` UFW app profile.
pub fn build_ufw_revert_script(exceptions: &[FirewallException]) -> String {
    let mut cmds = Vec::new();
    for ex in exceptions {
        let from = if ex.source_cidr.eq_ignore_ascii_case("localsubnet") {
            "any"
        } else {
            ex.source_cidr.as_str()
        };
        if from.eq_ignore_ascii_case("any") {
            cmds.push(format!("ufw delete allow {}/{} >/dev/null 2>&1 || true", ex.port, ex.protocol.as_str()));
        } else {
            cmds.push(format!(
                "ufw delete allow from {} to any port {} proto {} >/dev/null 2>&1 || true",
                from,
                ex.port,
                ex.protocol.as_str()
            ));
        }
    }
    cmds.push(format!("rm -f /etc/ufw/applications.d/{}", kvm_proto::APP_NAME));
    cmds.push("ufw status".to_owned());
    cmds.join("; ")
}

/// Builds shell commands to REVERT `exceptions` from `firewalld`.
pub fn build_firewalld_revert_script(exceptions: &[FirewallException]) -> String {
    let mut flags = Vec::new();
    for ex in exceptions {
        let src = ex.source_cidr.as_str();
        if src.eq_ignore_ascii_case("any") || src.eq_ignore_ascii_case("localsubnet") {
            flags.push(format!("--remove-port={}/{}", ex.port, ex.protocol.as_str()));
        } else {
            flags.push(format!(
                "--remove-rich-rule='rule family=\"ipv4\" source address=\"{}\" port port=\"{}\" protocol=\"{}\" accept'",
                src,
                ex.port,
                ex.protocol.as_str()
            ));
        }
    }
    if flags.is_empty() {
        return "firewall-cmd --list-all".to_owned();
    }
    format!("firewall-cmd --permanent {} && firewall-cmd --reload", flags.join(" "))
}

/// Builds a PowerShell script to REVERT all shareinput rules on Windows.
pub fn build_windows_revert_ps_script(exceptions: &[FirewallException]) -> String {
    let mut cmds = Vec::new();
    for ex in exceptions {
        cmds.push(format!(
            "Remove-NetFirewallRule -DisplayName '{} ({} {})' -ErrorAction SilentlyContinue",
            ex.safe_label(),
            ex.protocol.as_upper(),
            ex.port
        ));
    }
    cmds.push(format!(
        "Remove-NetFirewallRule -DisplayName '{} App Exception' -ErrorAction SilentlyContinue",
        kvm_proto::APP_NAME
    ));
    cmds.join("; ")
}

/// Builds a shell command to REVERT the macOS/BSD `pf` anchor.
pub fn build_pf_revert_script() -> String {
    let anchor = kvm_proto::APP_NAME;
    format!("pfctl -a {anchor} -F all >/dev/null 2>&1 || true; rm -f /etc/pf.anchors/{anchor}")
}

/// Builds a copy-pasteable manual REVERT command for the active firewall backend.
pub fn build_human_revert_command(backend: FirewallBackend, exceptions: &[FirewallException]) -> String {
    match backend {
        FirewallBackend::Firewalld => format!("sudo sh -c \"{}\"", build_firewalld_revert_script(exceptions)),
        FirewallBackend::WindowsFirewall => build_windows_revert_ps_script(exceptions),
        FirewallBackend::Pf => format!("sudo sh -c \"{}\"", build_pf_revert_script()),
        FirewallBackend::Ufw | FirewallBackend::None => {
            format!("sudo sh -c \"{}\"", build_ufw_revert_script(exceptions))
        }
    }
}

/// Builds macOS / BSD `pf` filter rules (platform-independent formatter).
pub fn build_pf_rules(exceptions: &[FirewallException]) -> String {
    let mut lines = Vec::new();
    for ex in exceptions.iter().filter(|e| e.enabled) {
        let from = if ex.source_cidr.eq_ignore_ascii_case("localsubnet") {
            "any"
        } else {
            ex.source_cidr.as_str()
        };
        lines.push(format!(
            "pass in proto {} from {} to any port {}",
            ex.protocol.as_str(),
            from,
            ex.port
        ));
    }
    lines.join("\n")
}

/// Builds a copy-pasteable command suitable for the user's current firewall backend.
pub fn build_human_fix_command(backend: FirewallBackend, exceptions: &[FirewallException]) -> String {
    match backend {
        FirewallBackend::Firewalld => format!("sudo sh -c \"{}\"", build_firewalld_script(exceptions)),
        FirewallBackend::WindowsFirewall => build_windows_powershell_script(exceptions),
        FirewallBackend::Pf => format!(
            "printf '%s\\n' '{}' | sudo tee /etc/pf.anchors/{} && sudo pfctl -a {} -f /etc/pf.anchors/{}",
            build_pf_rules(exceptions).replace('\'', "'\\''"),
            kvm_proto::APP_NAME,
            kvm_proto::APP_NAME,
            kvm_proto::APP_NAME
        ),
        FirewallBackend::Ufw | FirewallBackend::None => {
            let mut parts = Vec::new();
            for ex in exceptions.iter().filter(|e| e.enabled) {
                if ex.source_cidr.eq_ignore_ascii_case("any")
                    || ex.source_cidr.eq_ignore_ascii_case("localsubnet")
                {
                    parts.push(format!("sudo ufw allow {}/{}", ex.port, ex.protocol.as_str()));
                } else {
                    parts.push(format!(
                        "sudo ufw allow from {} to any port {} proto {}",
                        ex.source_cidr,
                        ex.port,
                        ex.protocol.as_str()
                    ));
                }
            }
            parts.push("sudo ufw status".to_owned());
            parts.join(" && ")
        }
    }
}

/// Checks whether a UFW rules text covers every enabled exception (platform-independent).
pub fn ufw_rules_cover(rules_text: &str, exceptions: &[FirewallException]) -> bool {
    if rules_text.contains(kvm_proto::APP_NAME) {
        return true;
    }
    exceptions
        .iter()
        .filter(|e| e.enabled)
        .all(|ex| rules_text.contains(&ex.port.to_string()))
}

/// Checks whether a `firewalld --list-ports` output covers every enabled exception.
pub fn firewalld_ports_cover(ports_text: &str, exceptions: &[FirewallException]) -> bool {
    exceptions
        .iter()
        .filter(|e| e.enabled)
        .all(|ex| ports_text.contains(&format!("{}/{}", ex.port, ex.protocol.as_str())))
}

/// Checks whether a Windows `netsh advfirewall show rule name=all` output covers every enabled exception.
pub fn windows_rules_cover(rules_text: &str, exceptions: &[FirewallException]) -> bool {
    exceptions
        .iter()
        .filter(|e| e.enabled)
        .all(|ex| rules_text.contains(&ex.port.to_string()))
}

/// Validates and applies `exceptions` (plus optional app-level exception) using the host OS firewall.
pub fn apply_firewall_exceptions(exceptions: &[FirewallException]) -> Result<String, String> {
    apply_firewall_exceptions_with_app(exceptions, true)
}

/// Validates and applies `exceptions`, optionally adding an app executable exception.
pub fn apply_firewall_exceptions_with_app(
    exceptions: &[FirewallException],
    include_app_exception: bool,
) -> Result<String, String> {
    let validated = validate_exceptions(exceptions)?;
    let active_count = validated.iter().filter(|e| e.enabled).count();
    if active_count == 0 {
        return Err("no enabled firewall exceptions to apply".to_owned());
    }
    execute_platform_firewall(&validated, active_count, include_app_exception)
}

/// Removes/reverts previously added shareinput firewall rules from the host OS firewall.
pub fn revert_firewall_exceptions(exceptions: &[FirewallException]) -> Result<String, String> {
    let validated = validate_exceptions(exceptions)?;
    revert_platform_firewall(&validated)
}

/// Inspects the host OS firewall and returns a UI-ready `RequirementCheck`.
pub fn inspect_firewall(exceptions: &[FirewallException]) -> RequirementCheck {
    inspect_platform_firewall(exceptions)
}

// ---------------------------------------------------------------------------
// Minimal platform-dependent execution & inspection shims
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn execute_platform_firewall(
    validated: &[FirewallException],
    active_count: usize,
    _include_app_exception: bool,
) -> Result<String, String> {
    let firewalld_running = std::process::Command::new("firewall-cmd")
        .arg("--state")
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "running");

    let (kind, script) = if firewalld_running {
        ("firewalld", build_firewalld_script(validated))
    } else {
        ("UFW", build_ufw_script(validated))
    };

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
        Ok(format!("{kind}: applied {active_count} firewall exception rule(s)"))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if stderr.is_empty() {
            Err("firewall configuration cancelled or failed".to_owned())
        } else {
            Err(format!("firewall configuration failed: {stderr}"))
        }
    }
}

#[cfg(target_os = "linux")]
fn revert_platform_firewall(validated: &[FirewallException]) -> Result<String, String> {
    let firewalld_running = std::process::Command::new("firewall-cmd")
        .arg("--state")
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "running");
    let (kind, script) = if firewalld_running {
        ("firewalld", build_firewalld_revert_script(validated))
    } else {
        ("UFW", build_ufw_revert_script(validated))
    };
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
        Ok(format!("{kind}: reverted shareinput firewall rules"))
    } else {
        Err("firewall revert cancelled or failed".to_owned())
    }
}

/// Encodes a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`, completely
/// eliminating nested quoting, `$()`, backtick, and newline injection risks.
#[cfg(any(windows, test))]
pub fn encode_powershell_encoded_command(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(windows)]
fn execute_platform_firewall(
    validated: &[FirewallException],
    active_count: usize,
    include_app_exception: bool,
) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe_str = if include_app_exception {
        std::env::current_exe().ok().map(|p| p.display().to_string())
    } else {
        None
    };
    let ps = build_windows_powershell_script_with_app(validated, exe_str.as_deref());
    let encoded = encode_powershell_encoded_command(&ps);
    let launcher = format!(
        "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-WindowStyle','Hidden','-EncodedCommand','{encoded}'"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &launcher])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to launch elevated PowerShell: {e}"))?;
    if out.status.success() {
        Ok(format!(
            "Windows Firewall: applied {active_count} Private exception rule(s)"
        ))
    } else {
        Err("Windows Firewall configuration cancelled or failed".to_owned())
    }
}

#[cfg(windows)]
fn revert_platform_firewall(validated: &[FirewallException]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let ps = build_windows_revert_ps_script(validated);
    let encoded = encode_powershell_encoded_command(&ps);
    let launcher = format!(
        "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-WindowStyle','Hidden','-EncodedCommand','{encoded}'"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &launcher])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to launch elevated PowerShell: {e}"))?;
    if out.status.success() {
        Ok("Windows Firewall: reverted shareinput rules".to_owned())
    } else {
        Err("Windows Firewall revert cancelled or failed".to_owned())
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn execute_platform_firewall(
    validated: &[FirewallException],
    active_count: usize,
    _include_app_exception: bool,
) -> Result<String, String> {
    let rules = build_pf_rules(validated);
    let anchor = kvm_proto::APP_NAME;
    let script = format!(
        "printf '%s\\n' '{}' > /etc/pf.anchors/{anchor} && pfctl -a {anchor} -f /etc/pf.anchors/{anchor}",
        rules.replace('\'', "'\\''")
    );
    let is_root = crate::diagnostics::detect_user_mode().1;
    let output = if is_root {
        std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
    } else if cfg!(target_os = "macos") {
        let apple_script = format!(
            "do shell script \"{}\" with administrator privileges",
            script.replace('\\', "\\\\").replace('"', "\\\"")
        );
        std::process::Command::new("osascript")
            .args(["-e", &apple_script])
            .output()
    } else {
        std::process::Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .output()
    }
    .map_err(|e| format!("failed to launch privilege prompt: {e}"))?;

    if output.status.success() {
        Ok(format!("pf: applied {active_count} firewall exception rule(s)"))
    } else {
        Err("pf firewall configuration cancelled or failed".to_owned())
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn revert_platform_firewall(_validated: &[FirewallException]) -> Result<String, String> {
    let script = build_pf_revert_script();
    let is_root = crate::diagnostics::detect_user_mode().1;
    let output = if is_root {
        std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
    } else if cfg!(target_os = "macos") {
        let apple_script = format!(
            "do shell script \"{}\" with administrator privileges",
            script.replace('\\', "\\\\").replace('"', "\\\"")
        );
        std::process::Command::new("osascript")
            .args(["-e", &apple_script])
            .output()
    } else {
        std::process::Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .output()
    }
    .map_err(|e| format!("failed to launch privilege prompt: {e}"))?;
    if output.status.success() {
        Ok("pf: reverted shareinput anchor".to_owned())
    } else {
        Err("pf revert cancelled or failed".to_owned())
    }
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos", target_os = "freebsd")))]
fn execute_platform_firewall(
    _validated: &[FirewallException],
    _active_count: usize,
    _include_app_exception: bool,
) -> Result<String, String> {
    Err("automatic firewall setup is not supported on this OS".to_owned())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos", target_os = "freebsd")))]
fn revert_platform_firewall(_validated: &[FirewallException]) -> Result<String, String> {
    Err("automatic firewall revert is not supported on this OS".to_owned())
}

#[cfg(target_os = "linux")]
fn inspect_platform_firewall(exceptions: &[FirewallException]) -> RequirementCheck {
    let subnet = detect_lan_subnet();
    if let Ok(out) = std::process::Command::new("firewall-cmd")
        .arg("--state")
        .output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() == "running"
    {
        let ports_ok = std::process::Command::new("firewall-cmd")
            .arg("--list-ports")
            .output()
            .ok()
            .is_some_and(|o| firewalld_ports_cover(&String::from_utf8_lossy(&o.stdout), exceptions));
        return RequirementCheck {
            id: "firewall".to_owned(),
            category: "Firewall".to_owned(),
            title: "firewalld Exceptions".to_owned(),
            status: if ports_ok {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            detail: if ports_ok {
                "firewalld allows all configured shareinput exceptions.".to_owned()
            } else {
                "firewalld is running; apply exceptions in the Dashboard or Settings.".to_owned()
            },
            action_hint: if ports_ok {
                None
            } else {
                Some("Click 'Apply Firewall Rules' (one-time Polkit prompt) or copy below.".to_owned())
            },
            action_command: if ports_ok {
                None
            } else {
                Some(build_human_fix_command(FirewallBackend::Firewalld, exceptions))
            },
            can_request_permission: false,
            can_configure_firewall: !ports_ok,
        };
    }

    let ufw_enabled = std::fs::read_to_string("/etc/ufw/ufw.conf")
        .ok()
        .is_some_and(|c| c.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes")));
    if ufw_enabled {
        let user_rules = std::fs::read_to_string("/etc/ufw/user.rules").ok();
        let has_all = user_rules
            .as_deref()
            .is_some_and(|r| ufw_rules_cover(r, exceptions));
        if has_all {
            return RequirementCheck {
                id: "firewall".to_owned(),
                category: "Firewall".to_owned(),
                title: "UFW Firewall Exceptions".to_owned(),
                status: CheckStatus::Ok,
                detail: "UFW allows all configured shareinput exceptions.".to_owned(),
                action_hint: None,
                action_command: None,
                can_request_permission: false,
                can_configure_firewall: false,
            };
        }
        return RequirementCheck {
            id: "firewall".to_owned(),
            category: "Firewall".to_owned(),
            title: "UFW Firewall Exceptions".to_owned(),
            status: CheckStatus::Warn,
            detail: format!("UFW is enabled. Click 'Apply Firewall Rules' to allow {subnet} exceptions."),
            action_hint: Some("One-click setup uses Polkit (or customize exceptions in Settings).".to_owned()),
            action_command: Some(build_human_fix_command(FirewallBackend::Ufw, exceptions)),
            can_request_permission: false,
            can_configure_firewall: true,
        };
    }

    RequirementCheck {
        id: "firewall".to_owned(),
        category: "Firewall".to_owned(),
        title: "Firewall Exceptions".to_owned(),
        status: CheckStatus::Info,
        detail: format!("No active UFW/firewalld detected. Customize or apply exceptions for {subnet} anytime."),
        action_hint: Some("Supports one-click UFW setup via Polkit.".to_owned()),
        action_command: Some(build_human_fix_command(FirewallBackend::Ufw, exceptions)),
        can_request_permission: false,
        can_configure_firewall: true,
    }
}

#[cfg(windows)]
fn inspect_platform_firewall(exceptions: &[FirewallException]) -> RequirementCheck {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let fix_cmd = build_human_fix_command(FirewallBackend::WindowsFirewall, exceptions);
    let out = std::process::Command::new("netsh")
        .args(["advfirewall", "firewall", "show", "rule", "name=all"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(o) = out
        && o.status.success()
    {
        let text = String::from_utf8_lossy(&o.stdout);
        if windows_rules_cover(&text, exceptions) {
            return RequirementCheck {
                id: "firewall".to_owned(),
                category: "Firewall".to_owned(),
                title: "Windows Defender Firewall".to_owned(),
                status: CheckStatus::Ok,
                detail: "All configured shareinput firewall exceptions are present.".to_owned(),
                action_hint: None,
                action_command: None,
                can_request_permission: false,
                can_configure_firewall: false,
            };
        }
        return RequirementCheck {
            id: "firewall".to_owned(),
            category: "Firewall".to_owned(),
            title: "Windows Defender Firewall".to_owned(),
            status: CheckStatus::Warn,
            detail: "One or more configured firewall exceptions are missing.".to_owned(),
            action_hint: Some("Click 'Apply Firewall Rules' (one UAC prompt) or run in Admin PowerShell:".to_owned()),
            action_command: Some(fix_cmd),
            can_request_permission: false,
            can_configure_firewall: true,
        };
    }
    RequirementCheck {
        id: "firewall".to_owned(),
        category: "Firewall".to_owned(),
        title: "Windows Defender Firewall".to_owned(),
        status: CheckStatus::Info,
        detail: "Could not inspect Windows Firewall rules.".to_owned(),
        action_hint: Some("Click 'Apply Firewall Rules' to allow configured exceptions on Private networks.".to_owned()),
        action_command: Some(fix_cmd),
        can_request_permission: false,
        can_configure_firewall: true,
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn inspect_platform_firewall(exceptions: &[FirewallException]) -> RequirementCheck {
    let fix_cmd = build_human_fix_command(FirewallBackend::Pf, exceptions);
    let anchor_path = format!("/etc/pf.anchors/{}", kvm_proto::APP_NAME);
    let has_anchor = std::fs::read_to_string(&anchor_path)
        .ok()
        .is_some_and(|text| exceptions.iter().filter(|e| e.enabled).all(|ex| text.contains(&ex.port.to_string())));
    RequirementCheck {
        id: "firewall".to_owned(),
        category: "Firewall".to_owned(),
        title: if cfg!(target_os = "macos") {
            "macOS Firewall / pf Exceptions".to_owned()
        } else {
            "pf Firewall Exceptions".to_owned()
        },
        status: if has_anchor {
            CheckStatus::Ok
        } else {
            CheckStatus::Info
        },
        detail: if has_anchor {
            "pf anchor contains all configured shareinput exceptions.".to_owned()
        } else {
            "Click 'Apply Firewall Rules' to configure the pf anchor (or allow shareinput in System Settings → Network → Firewall).".to_owned()
        },
        action_hint: if has_anchor {
            None
        } else {
            Some("One-click setup writes /etc/pf.anchors/shareinput.".to_owned())
        },
        action_command: if has_anchor { None } else { Some(fix_cmd) },
        can_request_permission: false,
        can_configure_firewall: !has_anchor,
    }
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos", target_os = "freebsd")))]
fn inspect_platform_firewall(_exceptions: &[FirewallException]) -> RequirementCheck {
    RequirementCheck {
        id: "firewall".to_owned(),
        category: "Firewall".to_owned(),
        title: "Firewall Exceptions".to_owned(),
        status: CheckStatus::Info,
        detail: "Firewall inspection not supported on this OS.".to_owned(),
        action_hint: None,
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvm_proto::ipc::FirewallProtocol;

    #[test]
    fn default_exceptions_and_validation_are_platform_independent() {
        let rules = FirewallException::default_rules("192.168.1.0/24");
        assert_eq!(rules.len(), 4);
        assert!(validate_exceptions(&rules).is_ok());

        let ufw = build_ufw_script(&rules);
        assert!(ufw.contains("24810 proto udp"));
        assert!(ufw.contains("24811 proto udp"));
        assert!(ufw.contains("5353 proto udp"));
        // Verify UTF-16LE Base64 encoder for Windows -EncodedCommand ("hi" -> "aABpAA==")
        assert_eq!(encode_powershell_encoded_command("hi"), "aABpAA==");
        assert!(ufw.contains("24812 proto tcp"));
        assert!(ufw.contains("ufw status"));

        let ps = build_windows_powershell_script(&rules);
        assert!(ps.contains("New-NetFirewallRule"));
        assert!(ps.contains("-LocalPort 24810"));
        assert!(ps.contains("-LocalPort 24812"));

        let bad = FirewallException {
            label: "evil; rm -rf /".to_owned(),
            source_cidr: "192.168.1.0/24; whoami".to_owned(),
            port: 24810,
            protocol: FirewallProtocol::Udp,
            enabled: true,
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn ufw_and_windows_matchers_work() {
        let rules = FirewallException::default_rules("10.0.0.0/24");
        assert!(ufw_rules_cover("ALLOW IN shareinput", &rules));
        assert!(ufw_rules_cover("24810 24811 5353 24812", &rules));
        assert!(!ufw_rules_cover("24810 24812", &rules));
        assert!(windows_rules_cover("LocalPort: 24810 24811 5353 24812", &rules));
    }
}
