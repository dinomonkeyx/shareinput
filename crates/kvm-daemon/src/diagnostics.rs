//! Non-intrusive system diagnostics, usermode detection, firewall status checks,
//! and permission verification for the shareinput Dashboard.

use kvm_proto::ipc::{CheckStatus, ConnectionConfig, RequirementCheck, SystemDiagnostics};

#[cfg(windows)]
#[allow(dead_code)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Returns `(label, is_elevated)` describing whether this process runs as standard user
/// or elevated (`Administrator` on Windows, `root` on Linux).
pub fn detect_user_mode() -> (String, bool) {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // Safety: POSIX `geteuid()` is always safe to call and cannot fail.
        let euid = unsafe { geteuid() };
        if euid == 0 {
            ("Root (elevated)".to_owned(), true)
        } else {
            ("Standard User".to_owned(), false)
        }
    }
    #[cfg(windows)]
    {
        // Query Win32 token elevation directly (instant, zero subprocesses, 100% accurate).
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
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 && !token.is_null() {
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
        if elevated {
            ("Administrator (elevated)".to_owned(), true)
        } else {
            ("Standard User".to_owned(), false)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        ("Standard User".to_owned(), false)
    }
}

pub fn detect_os_and_session() -> (String, String) {
    let arch = std::env::consts::ARCH;
    #[cfg(target_os = "linux")]
    {
        let session = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            "Wayland"
        } else if std::env::var_os("DISPLAY").is_some() {
            "X11"
        } else {
            "Headless / TTY"
        };
        (format!("Linux ({arch})"), session.to_owned())
    }
    #[cfg(target_os = "macos")]
    {
        (format!("macOS ({arch})"), "Aqua / Quartz".to_owned())
    }
    #[cfg(windows)]
    {
        (format!("Windows ({arch})"), "Interactive Desktop".to_owned())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        (format!("{} ({arch})", std::env::consts::OS), "Unknown".to_owned())
    }
}

/// Runs all requirement checks without modifying system state or elevating privileges.
pub fn collect_diagnostics(
    uptime_secs: u64,
    peers_count: usize,
    active_peer_connected: bool,
    paused: bool,
    config: &ConnectionConfig,
) -> SystemDiagnostics {
    collect_diagnostics_with_report(uptime_secs, peers_count, active_peer_connected, paused, config, None)
}

/// Runs all requirement checks including the live `LowLatencyReport` from the hot-path thread.
pub fn collect_diagnostics_with_report(
    uptime_secs: u64,
    peers_count: usize,
    active_peer_connected: bool,
    paused: bool,
    config: &ConnectionConfig,
    ll_report: Option<&kvm_os::low_latency::LowLatencyReport>,
) -> SystemDiagnostics {
    let (user_mode, is_elevated) = detect_user_mode();
    let (os_name, session_type) = detect_os_and_session();
    let mut checks = Vec::with_capacity(8);

    // 1. Usermode / privilege check
    checks.push(RequirementCheck {
        id: "usermode".to_owned(),
        category: "Runtime".to_owned(),
        title: "Execution Usermode".to_owned(),
        status: if is_elevated {
            CheckStatus::Info
        } else {
            CheckStatus::Ok
        },
        detail: if cfg!(windows) {
            format!(
                "{user_mode} — pure user-space hooks (no kernel drivers). Note: Windows UAC Secure Desktop prompts block all user-space input injection by OS design."
            )
        } else {
            format!(
                "{user_mode} — pure user-space XDG portals & libei (no kernel drivers or uinput required)."
            )
        },
        action_hint: None,
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    // 2. Network ports check (reflects actual bound ports & fallback status)
    checks.push(RequirementCheck {
        id: "ports".to_owned(),
        category: "Network".to_owned(),
        title: "Transport Ports".to_owned(),
        status: CheckStatus::Ok,
        detail: format!(
            "UDP {} (input), UDP {} (beacons/SIPD), UDP {} (mDNS), TCP {} (control/pairing/clipboard). Auto-fallback: {}.",
            config.input_port,
            config.discovery_port,
            config.mdns_port,
            config.control_port,
            if config.auto_fallback_ports { "enabled" } else { "off" }
        ),
        action_hint: None,
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    // 2b. Host Latency Advisor (RFC 9956 NQB + wireless / display checks)
    let is_wifi = kvm_net::qos::is_wireless_route();
    checks.push(RequirementCheck {
        id: "latency_advisor".to_owned(),
        category: "Latency".to_owned(),
        title: "Link & QoS Advisor (RFC 9956 NQB)".to_owned(),
        status: if is_wifi { CheckStatus::Warn } else { CheckStatus::Ok },
        detail: if is_wifi {
            "Wireless route detected — DSCP 45 (NQB) + ECN ECT(1) (0xB5), AC_VI priority & adaptive L4S coalescer enabled. For lowest jitter (<150 µs), prefer Ethernet or USB4 P2P.".to_owned()
        } else {
            "Wired/non-Wi-Fi route detected — DSCP 45 (NQB) + ECN ECT(1) (0xB5), 0 µs base coalescing active.".to_owned()
        },
        action_hint: if is_wifi {
            Some("Check router/AP QoS, disable Wi-Fi power_save, and avoid bulk traffic on the same band.".to_owned())
        } else {
            None
        },
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    // 2c. Operating mode status (live low-latency & kernel-mode probe details)
    let (mode_status, mode_title, mode_detail, mode_hint) = if let Some(rep) = ll_report {
        let status = if config.operating_mode == kvm_proto::ipc::OperatingMode::Kernel
            && rep.effective_mode != kvm_proto::ipc::OperatingMode::Kernel
        {
            CheckStatus::Warn
        } else if rep.steps.iter().any(|s| !s.ok) {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        };
        let hint = if config.operating_mode == kvm_proto::ipc::OperatingMode::Kernel {
            Some("Check every [FAIL] line above for exact OS errno/GetLastError. Switch Logs to 'trace' for full syscall details.".to_owned())
        } else {
            None
        };
        (
            status,
            format!(
                "Operating Mode (req: {}, active: {})",
                config.operating_mode.label(),
                rep.effective_mode.label()
            ),
            rep.debug_summary(),
            hint,
        )
    } else {
        let detail = match config.operating_mode {
            kvm_proto::ipc::OperatingMode::Standard => {
                "Standard mode requested (live hot-path report not yet populated).".to_owned()
            }
            kvm_proto::ipc::OperatingMode::Kernel => {
                "Kernel mode requested (live hot-path report not yet populated). Note: no kernel driver is implemented in this build on Windows or Linux.".to_owned()
            }
        };
        (
            CheckStatus::Info,
            format!("Operating Mode ({})", config.operating_mode.label()),
            detail,
            None,
        )
    };
    checks.push(RequirementCheck {
        id: "operating_mode".to_owned(),
        category: "Runtime".to_owned(),
        title: mode_title,
        status: mode_status,
        detail: mode_detail,
        action_hint: mode_hint,
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    // 2d. Debug environment, kernel readiness probe & log paths
    #[cfg(target_os = "linux")]
    {
        let (uinput_ok, uinput_detail) = kvm_os::low_latency::probe_linux_uinput();
        let rt_env = kvm_os::low_latency::probe_linux_rt_env();
        checks.push(RequirementCheck {
            id: "linux_uinput_probe".to_owned(),
            category: "Kernel Mode".to_owned(),
            title: "Linux /dev/uinput & RT Capabilities".to_owned(),
            status: if uinput_ok { CheckStatus::Info } else { CheckStatus::Warn },
            detail: format!("{uinput_detail}\n{rt_env}"),
            action_hint: if !uinput_ok {
                Some("Run 'Enable Permanent Permissions' (udev rule + modprobe uinput + input group) and log out/in once, or inspect errno above.".to_owned())
            } else {
                Some("/dev/uinput is writable, but shareinput still injects via XDG RemoteDesktop + libei (no uinput injector implemented).".to_owned())
            },
            action_command: None,
            can_request_permission: false,
            can_configure_firewall: false,
        });
    }
    #[cfg(windows)]
    {
        let sid = kvm_os::low_latency::windows_session_id();
        let is_session_0 = sid == Some(0);
        checks.push(RequirementCheck {
            id: "win_kernel_status".to_owned(),
            category: "Kernel Mode".to_owned(),
            title: "Windows Session & Kernel Driver Status".to_owned(),
            status: if is_session_0 { CheckStatus::Fail } else { CheckStatus::Info },
            detail: format!(
                "SessionId={sid:?}. No Windows kernel driver (KMDF/Interception) is implemented in this build; capture/injection uses user-space Raw Input + WH_KEYBOARD_LL/WH_MOUSE_LL + SendInput.{}",
                if is_session_0 {
                    " WARNING: Session 0 cannot capture or inject interactive desktop input!"
                } else {
                    ""
                }
            ),
            action_hint: if is_session_0 {
                Some("Run ShareInput in the interactive user desktop session instead of --service Session 0.".to_owned())
            } else {
                Some("Enable 'trace' log level in the Logs tab to inspect every Win32 API error code (SendInput, RawInput, MMCSS, EcoQoS, affinity).".to_owned())
            },
            action_command: None,
            can_request_permission: false,
            can_configure_firewall: false,
        });
    }

    let cfg_dir = crate::config::config_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "unavailable".to_owned());
    let rust_log = std::env::var("RUST_LOG").unwrap_or_else(|_| "(unset)".to_owned());
    #[cfg(target_os = "linux")]
    let env_extra = format!(
        "WAYLAND_DISPLAY={} | XDG_SESSION_TYPE={} | XDG_CURRENT_DESKTOP={} | XDG_RUNTIME_DIR={} | DBUS={}",
        std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "(unset)".to_owned()),
        std::env::var("XDG_SESSION_TYPE").unwrap_or_else(|_| "(unset)".to_owned()),
        std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_else(|_| "(unset)".to_owned()),
        std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "(unset)".to_owned()),
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() { "set" } else { "unset" },
    );
    #[cfg(not(target_os = "linux"))]
    let env_extra = format!(
        "COMPUTERNAME={} | SESSIONNAME={}",
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "(unset)".to_owned()),
        std::env::var("SESSIONNAME").unwrap_or_else(|_| "(unset)".to_owned()),
    );
    let origin = kvm_os::input_origin_stats();
    let dev_summary = if origin.devices.is_empty() {
        "(no devices registered yet)".to_owned()
    } else {
        origin
            .devices
            .iter()
            .map(|d| format!("[{}] {} — {}", d.origin.label(), d.name, d.detail))
            .collect::<Vec<_>>()
            .join("\n")
    };
    checks.push(RequirementCheck {
        id: "input_origin".to_owned(),
        category: "Debug".to_owned(),
        title: "Input Origin & Device Marking (LOCAL vs FOREIGN)".to_owned(),
        status: if origin.receiving_foreign {
            CheckStatus::Info
        } else {
            CheckStatus::Ok
        },
        detail: format!(
            "receiving_foreign={} | local_captured={} | foreign_injected={} | foreign_echoes_blocked={} | ms_since_last_foreign_inject={:?}\n{dev_summary}",
            origin.receiving_foreign,
            origin.local_captured,
            origin.foreign_injected,
            origin.foreign_echoes_blocked,
            origin.ms_since_last_foreign_inject,
        ),
        action_hint: None,
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    checks.push(RequirementCheck {
        id: "debug_env".to_owned(),
        category: "Debug".to_owned(),
        title: "Debug Environment & Log Config".to_owned(),
        status: CheckStatus::Info,
        detail: format!(
            "log_level={} (enabled={}) | RUST_LOG={rust_log} | config_dir={cfg_dir}\n{env_extra}",
            crate::log_buffer::current_log_level(),
            crate::log_buffer::is_logging_enabled(),
        ),
        action_hint: Some("Switch Log Level to 'trace' in the Logs tab for full live diagnostics, or click 'Copy Debug Bundle'.".to_owned()),
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    // 3. Firewall check (delegates to platform-independent `crate::firewall`; zero disk I/O)
    let subnet = crate::firewall::detect_lan_subnet();
    let exceptions = crate::firewall::effective_exceptions(config, &subnet);
    checks.push(crate::firewall::inspect_firewall(&exceptions));

    // 4. Platform capture & injection permission checks
    #[cfg(target_os = "linux")]
    {
        use kvm_os::linux::{capture_portal_state, injector_portal_state, PortalState};

        let portal_check = |id: &str,
                            category: &str,
                            title: &str,
                            ready_detail: &str,
                            waiting_detail: &str,
                            state: PortalState|
         -> RequirementCheck {
            let (status, detail, action_hint) = match state {
                PortalState::Ready => (CheckStatus::Ok, ready_detail.to_owned(), None),
                PortalState::Requesting => (
                    CheckStatus::Warn,
                    waiting_detail.to_owned(),
                    Some("Approve the desktop permission dialog or click Request Again.".to_owned()),
                ),
                PortalState::Error(msg) => (
                    CheckStatus::Fail,
                    format!("Unavailable or denied: {msg}"),
                    Some("Click Request Permissions to trigger the desktop prompt again.".to_owned()),
                ),
                PortalState::NotStarted => (
                    CheckStatus::Warn,
                    "Not started (requires Wayland session).".to_owned(),
                    Some("Ensure WAYLAND_DISPLAY is active, then click Request Permissions.".to_owned()),
                ),
            };
            RequirementCheck {
                id: id.to_owned(),
                category: category.to_owned(),
                title: title.to_owned(),
                status,
                detail,
                action_hint,
                action_command: None,
                can_request_permission: true,
                can_configure_firewall: false,
            }
        };

        checks.push(portal_check(
            "linux_input_capture",
            "Controls",
            "Outgoing Control (InputCapture Portal)",
            "Granted — edge barriers activate only while a paired PC is connected.",
            "Waiting for desktop permission prompt approval…",
            capture_portal_state(),
        ));
        checks.push(portal_check(
            "linux_remote_desktop",
            "Remote Control",
            "Incoming Control (RemoteDesktop / EIS)",
            "Granted — other paired PCs can inject mouse & keyboard input.",
            "Waiting for RemoteDesktop permission prompt approval…",
            injector_portal_state(),
        ));
    }

    #[cfg(windows)]
    {
        checks.push(RequirementCheck {
            id: "win_capture_hooks".to_owned(),
            category: "Controls".to_owned(),
            title: "Outgoing Control (LL Hooks)".to_owned(),
            status: CheckStatus::Ok,
            detail: "Low-level keyboard/mouse hooks are ready (installed strictly while controlling a peer).".to_owned(),
            action_hint: None,
            action_command: None,
            can_request_permission: false,
            can_configure_firewall: false,
        });
        checks.push(RequirementCheck {
            id: "win_sendinput".to_owned(),
            category: "Remote Control".to_owned(),
            title: "Incoming Control (SendInput)".to_owned(),
            status: CheckStatus::Ok,
            detail: "SendInput API ready on interactive desktop. UAC/Secure Desktop blocks synthetic input by Windows policy.".to_owned(),
            action_hint: None,
            action_command: None,
            can_request_permission: false,
            can_configure_firewall: false,
        });
    }

    #[cfg(target_os = "macos")]
    {
        checks.push(RequirementCheck {
            id: "macos_accessibility".to_owned(),
            category: "Controls".to_owned(),
            title: "macOS Accessibility Permission".to_owned(),
            status: CheckStatus::Info,
            detail: "macOS backend is compile-ready (native CGEventTap/CGEventPost requires Accessibility permission in System Settings → Privacy & Security).".to_owned(),
            action_hint: None,
            action_command: None,
            can_request_permission: false,
            can_configure_firewall: false,
        });
    }

    // 5. Sharing state check
    checks.push(RequirementCheck {
        id: "sharing_policy".to_owned(),
        category: "Policy".to_owned(),
        title: "Input Sharing Policy".to_owned(),
        status: if paused {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        detail: if paused {
            "Sharing is PAUSED — local mouse & keyboard only.".to_owned()
        } else {
            "Active — local inputs stay usable; foreign inputs apply on demand.".to_owned()
        },
        action_hint: if paused {
            Some("Click Resume Sharing to enable edge switching.".to_owned())
        } else {
            None
        },
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    // 6. Paired peers status
    checks.push(RequirementCheck {
        id: "peers".to_owned(),
        category: "Connection".to_owned(),
        title: "Paired Devices".to_owned(),
        status: if active_peer_connected {
            CheckStatus::Ok
        } else if peers_count > 0 {
            CheckStatus::Warn
        } else {
            CheckStatus::Info
        },
        detail: if active_peer_connected {
            format!("{peers_count} paired device(s); encrypted Noise IKpsk2 session active.")
        } else if peers_count > 0 {
            format!("{peers_count} paired device(s); waiting for peer handshake.")
        } else {
            "No paired PCs yet. Enable 'Accept Connections' or pair in the Pair tab.".to_owned()
        },
        action_hint: if !active_peer_connected && peers_count > 0 {
            Some("Verify the other PC is running shareinput and firewall allows TCP 24812 & UDP 24810/24811/5353.".to_owned())
        } else {
            None
        },
        action_command: None,
        can_request_permission: false,
        can_configure_firewall: false,
    });

    SystemDiagnostics {
        user_mode,
        is_elevated,
        os_name,
        session_type,
        uptime_secs,
        checks,
    }
}

/// Delegates to `crate::firewall` (kept for compatibility).
pub fn detect_lan_subnet() -> String {
    crate::firewall::detect_lan_subnet()
}

/// Applies saved/default firewall exceptions via `crate::firewall`.
pub fn configure_firewall_auto() -> Result<String, String> {
    let cfg = crate::config::load_config();
    let subnet = crate::firewall::detect_lan_subnet();
    let exceptions = crate::firewall::effective_exceptions(&cfg, &subnet);
    crate::firewall::apply_firewall_exceptions(&exceptions)
}
