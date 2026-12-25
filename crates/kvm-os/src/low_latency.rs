//! Real lowest-level OS low-latency tuning for the dedicated hot-path UDP thread
//! across Linux (`x86_64`/`aarch64`), Windows (`x86_64`/`aarch64`), and macOS (`aarch64`/`x86_64`).
//! Every privileged step degrades gracefully without failing startup when run unprivileged,
//! and records an explicit pass/fail entry with OS error codes for diagnostics and debugging.

use kvm_proto::ipc::OperatingMode;
use std::net::SocketAddr;
use tracing::{debug, info, warn};

/// Individual low-latency or kernel-mode check result for diagnostics/debugging.
#[derive(Clone, Debug)]
pub struct LowLatencyStep {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Result describing which OS low-latency primitives were actually activated.
#[derive(Clone, Debug)]
pub struct LowLatencyReport {
    pub requested_mode: OperatingMode,
    pub effective_mode: OperatingMode,
    pub detail: String,
    pub features: Vec<&'static str>,
    pub steps: Vec<LowLatencyStep>,
    pub os_notes: String,
}

impl LowLatencyReport {
    /// Returns a multi-line human-readable summary suitable for logs and debug bundles.
    pub fn debug_summary(&self) -> String {
        let mut out = format!(
            "requested={} effective={} detail=\"{}\"",
            self.requested_mode.label(),
            self.effective_mode.label(),
            self.detail
        );
        if !self.os_notes.is_empty() {
            out.push_str(" | notes=");
            out.push_str(&self.os_notes);
        }
        for step in &self.steps {
            let tag = if step.ok { "OK" } else { "FAIL" };
            out.push_str(&format!("\n  - [{tag}] {}: {}", step.name, step.detail));
        }
        out
    }
}

/// Probes the current Windows session ID (`0` = non-interactive Windows Service session).
#[cfg(windows)]
pub fn windows_session_id() -> Option<u32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
    }
    let mut sid = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    if ok != 0 {
        Some(sid)
    } else {
        let err = std::io::Error::last_os_error();
        debug!(%err, "ProcessIdToSessionId failed");
        None
    }
}

/// Probes Linux `/dev/uinput` availability, kernel module state, permissions, and open error.
#[cfg(target_os = "linux")]
pub fn probe_linux_uinput() -> (bool, String) {
    use std::os::unix::fs::MetadataExt;
    let path = std::path::Path::new("/dev/uinput");
    let module_loaded = std::path::Path::new("/sys/module/uinput").exists();
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(err) => {
            return (
                false,
                format!(
                    "/dev/uinput unavailable ({err}, raw_os_error={:?}, sys_module_uinput={module_loaded})",
                    err.raw_os_error()
                ),
            );
        }
    };
    let mode = meta.mode() & 0o7777;
    let uid = meta.uid();
    let gid = meta.gid();
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(_f) => (
            true,
            format!(
                "/dev/uinput writable (mode={mode:04o}, uid={uid}, gid={gid}, module_loaded={module_loaded}); NOTE: readiness probe only — input still uses XDG portal + libei"
            ),
        ),
        Err(err) => (
            false,
            format!(
                "/dev/uinput exists but cannot open write-only ({err}, raw_os_error={:?}, mode={mode:04o}, uid={uid}, gid={gid}, module_loaded={module_loaded})",
                err.raw_os_error()
            ),
        ),
    }
}

/// Reads Linux `CapEff`, `Groups`, and `RLIMIT_RTPRIO` for debugging `SCHED_RR` / `nice` failures.
#[cfg(target_os = "linux")]
pub fn probe_linux_rt_env() -> String {
    let mut cap_eff = "unknown".to_owned();
    let mut groups = "unknown".to_owned();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("CapEff:") {
                cap_eff = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("Groups:") {
                groups = v.trim().to_owned();
            }
        }
    }
    #[repr(C)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }
    unsafe extern "C" {
        fn getrlimit(resource: i32, rlim: *mut RLimit) -> i32;
        fn geteuid() -> u32;
    }
    const RLIMIT_RTPRIO: i32 = 14;
    let mut rl = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rtprio = if unsafe { getrlimit(RLIMIT_RTPRIO, &mut rl) == 0 } {
        format!("{}/{}", rl.rlim_cur, rl.rlim_max)
    } else {
        let err = std::io::Error::last_os_error();
        format!("err({err})")
    };
    let euid = unsafe { geteuid() };
    format!("euid={euid} CapEff={cap_eff} RLIMIT_RTPRIO={rtprio} Groups=[{groups}]")
}

/// Elevates or restores the **entire process** CPU & GPU scheduling priority so the OS
/// scheduler, E-core power throttler, and GPU driver do not deprioritize or skip shareinput.
/// Degrades gracefully if run without elevated privileges.
pub fn apply_process_priority(high_priority: bool) -> String {
    let mut applied = Vec::new();
    let mut failures = Vec::new();

    #[cfg(windows)]
    {
        use std::ffi::{c_char, c_void};
        #[repr(C)]
        struct ProcessPowerThrottlingState {
            version: u32,
            control_mask: u32,
            state_mask: u32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn SetPriorityClass(h_process: *mut c_void, dw_priority_class: u32) -> i32;
            fn SetProcessPriorityBoost(h_process: *mut c_void, disable_boost: i32) -> i32;
            fn GetModuleHandleA(module_name: *const c_char) -> *mut c_void;
            fn GetProcAddress(h_module: *mut c_void, proc_name: *const c_char) -> *mut c_void;
        }
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn timeBeginPeriod(u_period: u32) -> u32;
            fn timeEndPeriod(u_period: u32) -> u32;
        }

        const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
        const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
        const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
        const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
        const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;
        const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4;
        const D3DKMT_SCHEDULINGPRIORITYCLASS_NORMAL: u32 = 2;
        const D3DKMT_SCHEDULINGPRIORITYCLASS_HIGH: u32 = 4;

        let proc_h = unsafe { GetCurrentProcess() };
        let target_class = if high_priority {
            HIGH_PRIORITY_CLASS
        } else {
            NORMAL_PRIORITY_CLASS
        };
        if unsafe { SetPriorityClass(proc_h, target_class) != 0 } {
            applied.push(if high_priority { "CPU-HIGH" } else { "CPU-NORMAL" });
        } else {
            let err = std::io::Error::last_os_error();
            failures.push(format!("SetPriorityClass failed: {err}"));
        }
        if unsafe { SetProcessPriorityBoost(proc_h, 0) == 0 } {
            let err = std::io::Error::last_os_error();
            debug!(%err, "SetProcessPriorityBoost failed");
        }

        if high_priority {
            let rc = unsafe { timeBeginPeriod(1) };
            if rc == 0 {
                applied.push("1ms-timer");
            } else {
                failures.push(format!("timeBeginPeriod(1) rc={rc}"));
            }
        } else {
            let _ = unsafe { timeEndPeriod(1) };
        }

        // Disable Windows 10/11 EcoQoS E-core throttling & timer-resolution throttling dynamically.
        let k32 = unsafe { GetModuleHandleA(c"kernel32.dll".as_ptr()) };
        if !k32.is_null() {
            let sym = unsafe { GetProcAddress(k32, c"SetProcessInformation".as_ptr()) };
            if !sym.is_null() {
                type SetProcessInfoFn = unsafe extern "system" fn(*mut c_void, u32, *const c_void, u32) -> i32;
                let set_info: SetProcessInfoFn = unsafe { core::mem::transmute(sym) };
                let mask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                    | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
                let state = ProcessPowerThrottlingState {
                    version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                    control_mask: mask,
                    // StateMask = 0 opts OUT of throttling (high priority); mask lets OS throttle normally.
                    state_mask: if high_priority { 0 } else { mask },
                };
                let ok = unsafe {
                    set_info(
                        proc_h,
                        PROCESS_POWER_THROTTLING_INFO_CLASS,
                        (&state as *const ProcessPowerThrottlingState).cast(),
                        core::mem::size_of::<ProcessPowerThrottlingState>() as u32,
                    ) != 0
                };
                if ok {
                    applied.push(if high_priority { "no-EcoQoS" } else { "EcoQoS-default" });
                } else {
                    let err = std::io::Error::last_os_error();
                    failures.push(format!("SetProcessInformation(EcoQoS) failed: {err}"));
                }
            } else {
                failures.push("SetProcessInformation symbol missing".to_owned());
            }
        }

        // Request WDDM GPU scheduling priority boost via gdi32!D3DKMTSetProcessSchedulingPriorityClass.
        let gdi = unsafe { GetModuleHandleA(c"gdi32.dll".as_ptr()) };
        if !gdi.is_null() {
            let sym = unsafe {
                GetProcAddress(gdi, c"D3DKMTSetProcessSchedulingPriorityClass".as_ptr())
            };
            if !sym.is_null() {
                type SetGpuPrioFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
                let set_gpu: SetGpuPrioFn = unsafe { core::mem::transmute(sym) };
                let gpu_class = if high_priority {
                    D3DKMT_SCHEDULINGPRIORITYCLASS_HIGH
                } else {
                    D3DKMT_SCHEDULINGPRIORITYCLASS_NORMAL
                };
                let ntstatus = unsafe { set_gpu(proc_h, gpu_class) };
                if ntstatus == 0 {
                    applied.push(if high_priority { "GPU-HIGH" } else { "GPU-NORMAL" });
                } else {
                    failures.push(format!("D3DKMTSetProcessSchedulingPriorityClass NTSTATUS=0x{ntstatus:08X}"));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        unsafe extern "C" {
            fn setpriority(which: i32, who: u32, prio: i32) -> i32;
        }
        const PRIO_PROCESS: i32 = 0;
        if high_priority {
            if unsafe { setpriority(PRIO_PROCESS, 0, -10) == 0 } {
                applied.push("nice-10");
            } else {
                let err10 = std::io::Error::last_os_error();
                if unsafe { setpriority(PRIO_PROCESS, 0, -5) == 0 } {
                    applied.push("nice-5");
                    failures.push(format!("nice -10 denied ({err10}); fell back to nice -5"));
                } else {
                    let err5 = std::io::Error::last_os_error();
                    applied.push("nice-unprivileged");
                    failures.push(format!("nice -10 ({err10}) and -5 ({err5}) denied"));
                }
            }
        } else if unsafe { setpriority(PRIO_PROCESS, 0, 0) == 0 } {
            applied.push("nice-0");
        } else {
            let err = std::io::Error::last_os_error();
            failures.push(format!("nice 0 failed ({err})"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
            fn setpriority(which: i32, who: u32, prio: i32) -> i32;
        }
        const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
        const QOS_CLASS_DEFAULT: u32 = 0x15;
        const PRIO_PROCESS: i32 = 0;
        let qos = if high_priority {
            QOS_CLASS_USER_INTERACTIVE
        } else {
            QOS_CLASS_DEFAULT
        };
        let rc = unsafe { pthread_set_qos_class_self_np(qos, 0) };
        if rc == 0 {
            applied.push(if high_priority { "QOS_UI" } else { "QOS_DEFAULT" });
        } else {
            failures.push(format!("pthread_set_qos_class_self_np rc={rc}"));
        }
        let nice_val = if high_priority { -10 } else { 0 };
        if unsafe { setpriority(PRIO_PROCESS, 0, nice_val) == 0 } {
            applied.push(if high_priority { "nice-10" } else { "nice-0" });
        } else {
            let err = std::io::Error::last_os_error();
            failures.push(format!("setpriority({nice_val}) failed: {err}"));
        }
    }

    let summary = if applied.is_empty() {
        if high_priority {
            "high-priority requested (OS default applied)".to_owned()
        } else {
            "normal".to_owned()
        }
    } else {
        applied.join("+")
    };
    if failures.is_empty() {
        debug!(high_priority, summary = %summary, "applied process priority");
    } else {
        warn!(high_priority, summary = %summary, failures = %failures.join("; "), "process priority partially applied");
    }
    summary
}

/// Checks whether `/dev/uinput` is accessible for optional kernel-mode readiness check on Linux.
pub fn kernel_fast_path_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        probe_linux_uinput().0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Applies the lowest-level supported scheduling, timer, affinity, and QoS tuning
/// to the **current calling thread** (intended for the dedicated UDP hot-path thread).
///
/// NOTE: ShareInput has **zero kernel drivers** in this build on both Windows and Linux.
/// `Kernel` mode only probes `/dev/uinput` readiness on Linux and elevates hot-path scheduling
/// (e.g. `SCHED_RR` on Linux, `MMCSS`+`TimeCrit` on Windows); actual input capture/injection
/// always stays on the user-space backends (`SendInput`/LL hooks on Windows, XDG portals+`libei` on Linux).
pub fn apply_hot_thread_tuning(requested: OperatingMode) -> LowLatencyReport {
    let mut features = Vec::new();
    let mut steps = Vec::new();
    let mut effective = OperatingMode::Standard;
    let os_notes;

    #[cfg(target_os = "linux")]
    {
        unsafe extern "C" {
            fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
            fn setpriority(which: i32, who: u32, prio: i32) -> i32;
            fn sched_setscheduler(pid: i32, policy: i32, param: *const SchedParam) -> i32;
            fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u64) -> i32;
        }
        #[repr(C)]
        struct SchedParam {
            sched_priority: i32,
        }
        const PR_SET_TIMERSLACK: i32 = 29;
        const PRIO_PROCESS: i32 = 0;
        const SCHED_RR: i32 = 2;

        let rt_env = probe_linux_rt_env();
        debug!(requested = ?requested, %rt_env, "applying Linux hot-path thread tuning");
        steps.push(LowLatencyStep {
            name: "linux_rt_env",
            ok: true,
            detail: rt_env,
        });

        // 1. 1 ns timer slack (100% unprivileged — cuts kernel sleep/park jitter dramatically).
        if unsafe { prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0) == 0 } {
            features.push("1ns-slack");
            steps.push(LowLatencyStep {
                name: "timer_slack",
                ok: true,
                detail: "PR_SET_TIMERSLACK=1ns".to_owned(),
            });
        } else {
            let err = std::io::Error::last_os_error();
            steps.push(LowLatencyStep {
                name: "timer_slack",
                ok: false,
                detail: format!("prctl(PR_SET_TIMERSLACK, 1) failed: {err} (errno={:?})", err.raw_os_error()),
            });
        }

        // 2. Highest permitted scheduler priority (graceful fallback without root/CAP_SYS_NICE).
        let param = SchedParam { sched_priority: 20 };
        if unsafe { sched_setscheduler(0, SCHED_RR, &param) == 0 } {
            features.push("SCHED_RR");
            steps.push(LowLatencyStep {
                name: "scheduler",
                ok: true,
                detail: "SCHED_RR priority 20 active".to_owned(),
            });
            if matches!(requested, OperatingMode::Kernel) {
                effective = OperatingMode::Kernel;
            }
        } else {
            let rr_err = std::io::Error::last_os_error();
            if unsafe { setpriority(PRIO_PROCESS, 0, -10) == 0 } {
                features.push("nice-10");
                steps.push(LowLatencyStep {
                    name: "scheduler",
                    ok: false,
                    detail: format!(
                        "SCHED_RR denied ({rr_err}, errno={:?}); fell back to nice -10 (grant CAP_SYS_NICE or run elevated for SCHED_RR)",
                        rr_err.raw_os_error()
                    ),
                });
            } else {
                let n10_err = std::io::Error::last_os_error();
                if unsafe { setpriority(PRIO_PROCESS, 0, -5) == 0 } {
                    features.push("nice-5");
                    steps.push(LowLatencyStep {
                        name: "scheduler",
                        ok: false,
                        detail: format!(
                            "SCHED_RR denied ({rr_err}); nice -10 denied ({n10_err}); fell back to nice -5"
                        ),
                    });
                } else {
                    let n5_err = std::io::Error::last_os_error();
                    steps.push(LowLatencyStep {
                        name: "scheduler",
                        ok: false,
                        detail: format!(
                            "SCHED_RR denied ({rr_err}); nice -10 denied ({n10_err}); nice -5 denied ({n5_err})"
                        ),
                    });
                }
            }
        }

        // 3. Pin hot-path UDP thread off CPU 0 (IRQ/timer housekeeping core) using full 128-byte cpu_set_t.
        let ncpu = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        if ncpu >= 2 {
            let mut cpuset = [0u64; 16]; // 128 bytes = glibc cpu_set_t (supports up to 1024 CPUs)
            cpuset[0] = 1u64 << 1;
            let rc = unsafe {
                sched_setaffinity(0, core::mem::size_of_val(&cpuset), cpuset.as_ptr())
            };
            if rc == 0 {
                features.push("pin-cpu1");
                steps.push(LowLatencyStep {
                    name: "cpu_affinity",
                    ok: true,
                    detail: format!("pinned hot thread to CPU 1 (of {ncpu} logical CPUs)"),
                });
            } else {
                let err = std::io::Error::last_os_error();
                steps.push(LowLatencyStep {
                    name: "cpu_affinity",
                    ok: false,
                    detail: format!("sched_setaffinity(cpu1) failed: {err} (errno={:?}, ncpu={ncpu})", err.raw_os_error()),
                });
            }
        } else {
            steps.push(LowLatencyStep {
                name: "cpu_affinity",
                ok: false,
                detail: format!("skipped pinning (only {ncpu} logical CPU detected)"),
            });
        }

        // 4. Optional Kernel fast-path check (/dev/uinput readiness probe).
        let (uinput_ok, uinput_detail) = probe_linux_uinput();
        steps.push(LowLatencyStep {
            name: "linux_uinput",
            ok: uinput_ok,
            detail: uinput_detail,
        });
        if uinput_ok {
            features.push("uinput-ready");
            if matches!(requested, OperatingMode::Kernel) {
                effective = OperatingMode::Kernel;
            }
        }
        os_notes = "No /dev/uinput injector or kernel driver is implemented in this build; Kernel mode only runs SCHED_RR + /dev/uinput readiness probe while input continues via XDG portals + libei.".to_owned();
        features.push("NQB+rtrb");
    }

    #[cfg(windows)]
    {
        use std::ffi::{c_char, c_void};
        #[repr(C)]
        struct ProcessPowerThrottlingState {
            version: u32,
            control_mask: u32,
            state_mask: u32,
        }
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn timeBeginPeriod(u_period: u32) -> u32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentThread() -> *mut c_void;
            fn GetCurrentProcess() -> *mut c_void;
            fn SetThreadPriority(h_thread: *mut c_void, n_priority: i32) -> i32;
            fn SetPriorityClass(h_process: *mut c_void, dw_priority_class: u32) -> i32;
            fn GetProcessAffinityMask(
                h_process: *mut c_void,
                lp_process_affinity_mask: *mut usize,
                lp_system_affinity_mask: *mut usize,
            ) -> i32;
            fn SetThreadAffinityMask(h_thread: *mut c_void, dw_thread_affinity_mask: usize) -> usize;
            fn GetModuleHandleA(module_name: *const c_char) -> *mut c_void;
            fn GetProcAddress(h_module: *mut c_void, proc_name: *const c_char) -> *mut c_void;
        }
        #[link(name = "avrt")]
        unsafe extern "system" {
            fn AvSetMmThreadCharacteristicsW(task_name: *const u16, task_index: *mut u32) -> *mut c_void;
            fn AvSetMmThreadPriority(avrt_handle: *mut c_void, priority: i32) -> i32;
            fn AvRevertMmThreadCharacteristics(avrt_handle: *mut c_void) -> i32;
        }
        const THREAD_PRIORITY_HIGHEST: i32 = 2;
        const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;
        const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
        const AVRT_PRIORITY_CRITICAL: i32 = 2;
        const EXEC_SPEED: u32 = 0x1;
        const IGNORE_TIMER: u32 = 0x4;

        std::thread_local! {
            static MMCSS_HANDLE: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
        }

        let thread_h = unsafe { GetCurrentThread() };
        let proc_h = unsafe { GetCurrentProcess() };

        // Check Windows session ID so Session 0 service execution is immediately visible.
        match windows_session_id() {
            Some(0) => {
                steps.push(LowLatencyStep {
                    name: "win_session",
                    ok: false,
                    detail: "running in Session 0 (Windows Service) — interactive hooks & SendInput are blocked by OS isolation".to_owned(),
                });
            }
            Some(sid) => {
                steps.push(LowLatencyStep {
                    name: "win_session",
                    ok: true,
                    detail: format!("interactive SessionId={sid}"),
                });
            }
            None => {
                steps.push(LowLatencyStep {
                    name: "win_session",
                    ok: false,
                    detail: "could not determine Windows SessionId".to_owned(),
                });
            }
        }

        // 1. Request 1 ms OS timer resolution (vs default 15.6 ms).
        let timer_rc = unsafe { timeBeginPeriod(1) };
        if timer_rc == 0 {
            features.push("1ms-timer");
            steps.push(LowLatencyStep {
                name: "timer_resolution",
                ok: true,
                detail: "timeBeginPeriod(1) active".to_owned(),
            });
        } else {
            steps.push(LowLatencyStep {
                name: "timer_resolution",
                ok: false,
                detail: format!("timeBeginPeriod(1) failed with TIMERR code {timer_rc}"),
            });
        }

        // 2. Register with Windows MMCSS ("Games") at critical priority, reverting any old handle first.
        let prev_mm = MMCSS_HANDLE.with(|c| c.replace(0));
        if prev_mm != 0 {
            let _ = unsafe { AvRevertMmThreadCharacteristics(prev_mm as *mut c_void) };
        }
        let task_name: Vec<u16> = "Games\0".encode_utf16().collect();
        let mut task_idx = 0u32;
        let mm_handle = unsafe { AvSetMmThreadCharacteristicsW(task_name.as_ptr(), &mut task_idx) };
        if !mm_handle.is_null() {
            MMCSS_HANDLE.with(|c| c.set(mm_handle as isize));
            let prio_ok = unsafe { AvSetMmThreadPriority(mm_handle, AVRT_PRIORITY_CRITICAL) != 0 };
            features.push("MMCSS");
            if prio_ok {
                steps.push(LowLatencyStep {
                    name: "mmcss",
                    ok: true,
                    detail: format!("MMCSS 'Games' task_idx={task_idx} AVRT_PRIORITY_CRITICAL active"),
                });
            } else {
                let err = std::io::Error::last_os_error();
                steps.push(LowLatencyStep {
                    name: "mmcss",
                    ok: false,
                    detail: format!("MMCSS registered (task_idx={task_idx}) but AvSetMmThreadPriority failed: {err}"),
                });
            }
        } else {
            let err = std::io::Error::last_os_error();
            steps.push(LowLatencyStep {
                name: "mmcss",
                ok: false,
                detail: format!("AvSetMmThreadCharacteristicsW('Games') failed: {err}"),
            });
        }

        // 3. Elevate process & hot-path thread priority.
        if unsafe { SetPriorityClass(proc_h, HIGH_PRIORITY_CLASS) != 0 } {
            steps.push(LowLatencyStep {
                name: "process_priority",
                ok: true,
                detail: "HIGH_PRIORITY_CLASS active".to_owned(),
            });
        } else {
            let err = std::io::Error::last_os_error();
            steps.push(LowLatencyStep {
                name: "process_priority",
                ok: false,
                detail: format!("SetPriorityClass(HIGH_PRIORITY_CLASS) failed: {err}"),
            });
        }

        if unsafe { SetThreadPriority(thread_h, THREAD_PRIORITY_TIME_CRITICAL) != 0 } {
            features.push("TimeCrit");
            steps.push(LowLatencyStep {
                name: "thread_priority",
                ok: true,
                detail: "THREAD_PRIORITY_TIME_CRITICAL active".to_owned(),
            });
            if matches!(requested, OperatingMode::Kernel) {
                effective = OperatingMode::Kernel;
            }
        } else {
            let tc_err = std::io::Error::last_os_error();
            if unsafe { SetThreadPriority(thread_h, THREAD_PRIORITY_HIGHEST) != 0 } {
                features.push("HighPrio");
                steps.push(LowLatencyStep {
                    name: "thread_priority",
                    ok: false,
                    detail: format!("THREAD_PRIORITY_TIME_CRITICAL failed ({tc_err}); fell back to THREAD_PRIORITY_HIGHEST"),
                });
            } else {
                let hi_err = std::io::Error::last_os_error();
                steps.push(LowLatencyStep {
                    name: "thread_priority",
                    ok: false,
                    detail: format!("TimeCrit failed ({tc_err}) and HighPrio failed ({hi_err})"),
                });
            }
        }

        // 4. Opt out of Windows 10/11 EcoQoS E-core & timer-resolution throttling.
        let k32 = unsafe { GetModuleHandleA(c"kernel32.dll".as_ptr()) };
        if !k32.is_null() {
            let sym = unsafe { GetProcAddress(k32, c"SetProcessInformation".as_ptr()) };
            if !sym.is_null() {
                type SetProcessInfoFn = unsafe extern "system" fn(*mut c_void, u32, *const c_void, u32) -> i32;
                let set_info: SetProcessInfoFn = unsafe { core::mem::transmute(sym) };
                let mask = EXEC_SPEED | IGNORE_TIMER;
                let state = ProcessPowerThrottlingState {
                    version: 1,
                    control_mask: mask,
                    state_mask: 0,
                };
                if unsafe {
                    set_info(
                        proc_h,
                        4,
                        (&state as *const ProcessPowerThrottlingState).cast(),
                        core::mem::size_of::<ProcessPowerThrottlingState>() as u32,
                    ) != 0
                } {
                    features.push("no-EcoQoS");
                    steps.push(LowLatencyStep {
                        name: "eco_qos",
                        ok: true,
                        detail: "disabled EcoQoS execution & timer throttling".to_owned(),
                    });
                } else {
                    let err = std::io::Error::last_os_error();
                    steps.push(LowLatencyStep {
                        name: "eco_qos",
                        ok: false,
                        detail: format!("SetProcessInformation(ProcessPowerThrottling) failed: {err}"),
                    });
                }
            } else {
                steps.push(LowLatencyStep {
                    name: "eco_qos",
                    ok: false,
                    detail: "SetProcessInformation not exported by kernel32.dll".to_owned(),
                });
            }
        }

        // 5. Pin hot-path UDP thread off core 0 (timer/ISR core) when ≥2 logical CPUs exist.
        let mut proc_mask = 0usize;
        let mut sys_mask = 0usize;
        if unsafe { GetProcessAffinityMask(proc_h, &mut proc_mask, &mut sys_mask) != 0 } {
            if proc_mask.count_ones() >= 2 {
                let non_zero = proc_mask & !1usize;
                if non_zero != 0 {
                    let pin_mask = non_zero & non_zero.wrapping_neg(); // lowest set bit above bit 0
                    if unsafe { SetThreadAffinityMask(thread_h, pin_mask) != 0 } {
                        features.push("pin-core");
                        steps.push(LowLatencyStep {
                            name: "cpu_affinity",
                            ok: true,
                            detail: format!("pinned hot thread with mask=0x{pin_mask:x} (proc_mask=0x{proc_mask:x}, sys_mask=0x{sys_mask:x})"),
                        });
                    } else {
                        let err = std::io::Error::last_os_error();
                        steps.push(LowLatencyStep {
                            name: "cpu_affinity",
                            ok: false,
                            detail: format!("SetThreadAffinityMask(0x{pin_mask:x}) failed: {err}"),
                        });
                    }
                } else {
                    steps.push(LowLatencyStep {
                        name: "cpu_affinity",
                        ok: false,
                        detail: format!("no non-zero core available in proc_mask=0x{proc_mask:x}"),
                    });
                }
            } else {
                steps.push(LowLatencyStep {
                    name: "cpu_affinity",
                    ok: false,
                    detail: format!("skipped pinning (proc_mask=0x{proc_mask:x}, <2 CPUs)"),
                });
            }
        } else {
            let err = std::io::Error::last_os_error();
            steps.push(LowLatencyStep {
                name: "cpu_affinity",
                ok: false,
                detail: format!("GetProcessAffinityMask failed: {err}"),
            });
        }

        // 6. Explicit Windows kernel-driver status (honest diagnostics).
        steps.push(LowLatencyStep {
            name: "win_kernel_driver",
            ok: false,
            detail: "no Windows kernel driver (KMDF/Interception) is implemented in this build; capture/injection uses user-space Raw Input + WH_*_LL + SendInput".to_owned(),
        });
        os_notes = "No Windows kernel driver is implemented in this build; Kernel mode only reflects user-space TimeCrit+MMCSS+no-EcoQoS+pin-core tuning. UAC Secure Desktop and elevated target windows still block SendInput by OS policy.".to_owned();
        features.push("NQB+rtrb");
    }

    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
            fn setpriority(which: i32, who: u32, prio: i32) -> i32;
        }
        const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
        const PRIO_PROCESS: i32 = 0;

        // 1. User-interactive QoS keeps hot-path thread on Performance cores (Apple Silicon M1–M4).
        let qos_rc = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) };
        if qos_rc == 0 {
            features.push("QOS_UI");
            steps.push(LowLatencyStep {
                name: "macos_qos",
                ok: true,
                detail: "QOS_CLASS_USER_INTERACTIVE active".to_owned(),
            });
            if matches!(requested, OperatingMode::Kernel) {
                effective = OperatingMode::Kernel;
            }
        } else {
            steps.push(LowLatencyStep {
                name: "macos_qos",
                ok: false,
                detail: format!("pthread_set_qos_class_self_np failed rc={qos_rc}"),
            });
        }
        // 2. Best-effort nice boost (graceful fallback when unprivileged).
        if unsafe { setpriority(PRIO_PROCESS, 0, -10) == 0 } {
            features.push("nice-10");
            steps.push(LowLatencyStep {
                name: "nice",
                ok: true,
                detail: "nice -10 active".to_owned(),
            });
        } else {
            let err10 = std::io::Error::last_os_error();
            if unsafe { setpriority(PRIO_PROCESS, 0, -5) == 0 } {
                features.push("nice-5");
                steps.push(LowLatencyStep {
                    name: "nice",
                    ok: false,
                    detail: format!("nice -10 denied ({err10}); fell back to nice -5"),
                });
            } else {
                let err5 = std::io::Error::last_os_error();
                steps.push(LowLatencyStep {
                    name: "nice",
                    ok: false,
                    detail: format!("nice -10 ({err10}) and -5 ({err5}) denied"),
                });
            }
        }
        os_notes = "No macOS kernel extension (kext) or DriverKit dext is used in this build.".to_owned();
        features.push("NQB+rtrb");
    }

    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        os_notes = String::new();
        features.push("NQB+rtrb");
    }

    let detail = if features.is_empty() {
        effective.label().to_owned()
    } else if effective != requested {
        format!(
            "{} ({}; req {})",
            effective.label(),
            features.join("+"),
            requested.label()
        )
    } else {
        format!("{} ({})", effective.label(), features.join("+"))
    };

    let report = LowLatencyReport {
        requested_mode: requested,
        effective_mode: effective,
        detail,
        features,
        steps,
        os_notes,
    };
    info!(summary = %report.debug_summary(), "OS low-latency & kernel-mode probe complete");
    report
}

/// Disables Windows `SIO_UDP_CONNRESET` on a UDP socket so stray ICMP Port Unreachable
/// replies never interrupt `recv_from` on the hot-path thread.
#[cfg(windows)]
pub fn apply_windows_udp_fixes(raw_socket: isize) {
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u8,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
            lp_completion_routine: *mut core::ffi::c_void,
        ) -> i32;
        fn WSAGetLastError() -> i32;
    }
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let enable: u32 = 0; // FALSE
    let mut returned = 0u32;
    let rc = unsafe {
        WSAIoctl(
            raw_socket as usize,
            SIO_UDP_CONNRESET,
            (&enable as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
            core::ptr::null_mut(),
            0,
            &mut returned,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if rc == 0 {
        debug!(raw_socket, "disabled SIO_UDP_CONNRESET on hot-path UDP socket");
    } else {
        let wsa_err = unsafe { WSAGetLastError() };
        warn!(raw_socket, wsa_err, "WSAIoctl(SIO_UDP_CONNRESET) failed");
    }
}

/// Best-effort qWave Voice flow attachment helper for Windows hot-path UDP socket.
/// Returns the live `WindowsQosHook` owner so callers don't accidentally close the handle immediately.
#[cfg(windows)]
pub fn try_attach_qwave_voice(raw_socket: isize, peer: SocketAddr) -> Option<crate::windows::WindowsQosHook> {
    use crate::QosSocketHook;
    let mut hook = crate::windows::WindowsQosHook::new();
    match hook.attach_voice_flow(raw_socket, peer) {
        Ok(()) => {
            info!(raw_socket, %peer, "attached persistent qWave Voice QoS flow");
            Some(hook)
        }
        Err(err) => {
            debug!(raw_socket, %peer, ?err, "qWave Voice QoS flow unavailable");
            None
        }
    }
}

#[cfg(not(windows))]
pub fn try_attach_qwave_voice(_raw_socket: isize, _peer: SocketAddr) -> bool {
    false
}
