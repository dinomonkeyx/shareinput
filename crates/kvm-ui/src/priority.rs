//! Lightweight zero-dependency process CPU & GPU priority helper for the **shareinput** UI.
//! Mirrors `kvm_os::low_latency::apply_process_priority` so both daemon and UI stay responsive
//! without pulling extra OS crates into `kvm-ui`.

/// Raises or restores CPU & GPU scheduling priority for the UI process.
/// All privileged steps degrade gracefully when run unprivileged.
pub fn apply_ui_priority(high_priority: bool) {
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
            fn GetModuleHandleA(module_name: *const c_char) -> *mut c_void;
            fn GetProcAddress(h_module: *mut c_void, proc_name: *const c_char) -> *mut c_void;
        }
        const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
        const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
        const EXEC_SPEED: u32 = 0x1;
        const IGNORE_TIMER: u32 = 0x4;
        const D3DKMT_NORMAL: u32 = 2;
        const D3DKMT_HIGH: u32 = 4;

        let proc_h = unsafe { GetCurrentProcess() };
        let _ = unsafe {
            SetPriorityClass(
                proc_h,
                if high_priority {
                    HIGH_PRIORITY_CLASS
                } else {
                    NORMAL_PRIORITY_CLASS
                },
            )
        };
        let k32 = unsafe { GetModuleHandleA(c"kernel32.dll".as_ptr()) };
        if !k32.is_null() {
            let sym = unsafe { GetProcAddress(k32, c"SetProcessInformation".as_ptr()) };
            if !sym.is_null() {
                type FnPtr = unsafe extern "system" fn(*mut c_void, u32, *const c_void, u32) -> i32;
                let f: FnPtr = unsafe { core::mem::transmute(sym) };
                let mask = EXEC_SPEED | IGNORE_TIMER;
                let st = ProcessPowerThrottlingState {
                    version: 1,
                    control_mask: mask,
                    state_mask: if high_priority { 0 } else { mask },
                };
                let _ = unsafe {
                    f(
                        proc_h,
                        4,
                        (&st as *const ProcessPowerThrottlingState).cast(),
                        core::mem::size_of::<ProcessPowerThrottlingState>() as u32,
                    )
                };
            }
        }
        let gdi = unsafe { GetModuleHandleA(c"gdi32.dll".as_ptr()) };
        if !gdi.is_null() {
            let sym = unsafe {
                GetProcAddress(gdi, c"D3DKMTSetProcessSchedulingPriorityClass".as_ptr())
            };
            if !sym.is_null() {
                type FnPtr = unsafe extern "system" fn(*mut c_void, u32) -> i32;
                let f: FnPtr = unsafe { core::mem::transmute(sym) };
                let _ = unsafe {
                    f(
                        proc_h,
                        if high_priority {
                            D3DKMT_HIGH
                        } else {
                            D3DKMT_NORMAL
                        },
                    )
                };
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
            if unsafe { setpriority(PRIO_PROCESS, 0, -10) != 0 } {
                let _ = unsafe { setpriority(PRIO_PROCESS, 0, -5) };
            }
        } else {
            let _ = unsafe { setpriority(PRIO_PROCESS, 0, 0) };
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
        let _ = unsafe {
            pthread_set_qos_class_self_np(
                if high_priority {
                    QOS_CLASS_USER_INTERACTIVE
                } else {
                    QOS_CLASS_DEFAULT
                },
                0,
            )
        };
        let _ = unsafe { setpriority(0, 0, if high_priority { -10 } else { 0 }) };
    }
}
