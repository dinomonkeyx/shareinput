//! Crash-safe OS-level single-instance lock helper.
//!
//! * **Windows:** Named kernel mutex (`Local\shareinput_<name>_single_instance`) auto-released
//!   by the kernel on process exit or crash.
//! * **Unix (Linux / macOS):** Advisory `flock(LOCK_EX | LOCK_NB)` on a per-component lock file
//!   under `$XDG_RUNTIME_DIR` (fallback `/tmp`), auto-released by the kernel on exit or `SIGKILL`.

use std::time::{Duration, Instant};

/// Guard holding the OS single-instance lock. Dropping it releases the lock immediately.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: *mut core::ffi::c_void,
    #[cfg(unix)]
    _file: std::fs::File,
    #[cfg(not(any(windows, unix)))]
    _unit: (),
}

// Safety: kernel mutex handle / File fd can safely move to the owning app struct.
unsafe impl Send for SingleInstanceGuard {}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const core::ffi::c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> *mut core::ffi::c_void;
    fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
}

#[cfg(windows)]
const ERROR_ALREADY_EXISTS: u32 = 183;

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[cfg(unix)]
const LOCK_EX: i32 = 2;
#[cfg(unix)]
const LOCK_NB: i32 = 4;

fn sanitize_name(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if s.is_empty() {
        "app".to_owned()
    } else {
        s
    }
}

#[cfg(unix)]
fn unix_lock_path(name: &str) -> std::path::PathBuf {
    let slug = sanitize_name(name);
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    dir.join(format!("shareinput-{slug}.lock"))
}

impl SingleInstanceGuard {
    /// Attempts to acquire the named single-instance lock immediately (non-blocking).
    /// Returns `Some(guard)` if this process is the sole owner, or `None` if already running.
    pub fn try_acquire(name: &str) -> Option<Self> {
        let slug = sanitize_name(name);
        #[cfg(windows)]
        {
            let mutex_name: Vec<u16> = format!("Local\\shareinput_{slug}_single_instance\0")
                .encode_utf16()
                .collect();
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
            if handle.is_null() {
                // Fail-open if mutex creation unexpectedly fails on a restricted session.
                return Some(Self { handle });
            }
            if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                unsafe {
                    CloseHandle(handle);
                }
                return None;
            }
            Some(Self { handle })
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            let path = unix_lock_path(&slug);
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).read(true).write(true).mode(0o600);
            // Refuse to follow symlinks in shared temp dirs.
            if path
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                return None;
            }
            let Ok(file) = opts.open(&path) else {
                return None;
            };
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                return None;
            }
            Some(Self { _file: file })
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = slug;
            Some(Self { _unit: () })
        }
    }

    /// Attempts to acquire the named lock, polling briefly up to `timeout` (useful during
    /// elevation relaunch or daemon restart handoffs).
    pub fn try_acquire_wait(name: &str, timeout: Duration) -> Option<Self> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(g) = Self::try_acquire(name) {
                return Some(g);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
        // On Unix, dropping `self._file` closes the fd and releases `flock` automatically.
    }
}

/// Shows a lightweight native notice when a duplicate UI instance is blocked on Windows.
#[cfg(windows)]
pub fn show_already_running_notice() {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }
    let text: Vec<u16> =
        "shareinput is already running.\nCheck the system tray or existing window.\0"
            .encode_utf16()
            .collect();
    let title: Vec<u16> = "shareinput\0".encode_utf16().collect();
    const MB_OK_ICONINFO: u32 = 0x0000_0040;
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK_ICONINFO);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_instance_blocks_duplicate_and_releases_on_drop() {
        let name = format!("unit-test-{}", std::process::id());
        let g1 = SingleInstanceGuard::try_acquire(&name).expect("first acquire must succeed");
        assert!(
            SingleInstanceGuard::try_acquire(&name).is_none(),
            "duplicate acquire must fail"
        );
        // Separate lock name must not conflict.
        let other_name = format!("{name}-other");
        let g_other =
            SingleInstanceGuard::try_acquire(&other_name).expect("distinct name must succeed");
        drop(g_other);
        drop(g1);
        let g2 = SingleInstanceGuard::try_acquire(&name)
            .expect("re-acquire after drop must succeed");
        drop(g2);
    }

    #[test]
    fn try_acquire_wait_succeeds_after_holder_drops() {
        let name = format!("unit-wait-{}", std::process::id());
        let g1 = SingleInstanceGuard::try_acquire(&name).expect("first acquire");
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            drop(g1);
        });
        let g2 = SingleInstanceGuard::try_acquire_wait(&name, Duration::from_secs(2))
            .expect("wait acquire must succeed once holder drops");
        handle.join().expect("thread join");
        drop(g2);
    }
}
