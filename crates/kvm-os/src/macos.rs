//! User-space macOS backend stub & monitor layout helpers for `aarch64-apple-darwin`
//! (Apple Silicon) and `x86_64-apple-darwin` (Intel Mac).
//!
//! Full pointer/keyboard capture and injection on macOS uses Accessibility-permitted
//! `CGEventTap` + `CGEventPost` APIs (zero kernel extensions). This module implements the
//! shared `InputCapture` / `InputInjector` traits cleanly so macOS builds and runs with
//! full UI, pairing, clipboard, diagnostics, and firewall exception management.

use crate::{HeldKeysTracker, InputCapture, InputInjector, NormalizedInput, OsError};
use kvm_proto::ipc::MonitorRect;
use kvm_proto::wire::InnerFrame;
use tracing::{debug, warn};

/// macOS `CGEventTap` capture adapter (user-space Accessibility permission required).
pub struct MacOsCapture {
    active: bool,
    relative_lock: bool,
}

impl Default for MacOsCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsCapture {
    pub fn new() -> Self {
        Self {
            active: false,
            relative_lock: false,
        }
    }
}

impl InputCapture for MacOsCapture {
    fn set_capture_active(&mut self, active: bool) -> Result<(), OsError> {
        self.active = active;
        debug!(active, "macOS capture state toggled (requires Accessibility permission for CGEventTap)");
        Ok(())
    }

    fn set_relative_lock(&mut self, locked: bool) -> Result<(), OsError> {
        self.relative_lock = locked;
        Ok(())
    }

    fn drain_events(&mut self, _out: &mut Vec<NormalizedInput>) -> Result<(), OsError> {
        Ok(())
    }

    fn local_monitors(&self) -> Result<Vec<MonitorRect>, OsError> {
        Ok(default_monitors_fallback())
    }
}

/// macOS `CGEventPost` injector adapter with held-key tracking for dead-man's-switch safety.
pub struct MacOsInjector {
    held: HeldKeysTracker,
    warned_stub: bool,
}

impl Default for MacOsInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsInjector {
    pub fn new() -> Self {
        Self {
            held: HeldKeysTracker::new(),
            warned_stub: false,
        }
    }
}

impl InputInjector for MacOsInjector {
    fn inject_frame(&mut self, _frame: &InnerFrame) -> Result<(), OsError> {
        if !self.warned_stub {
            self.warned_stub = true;
            warn!("macOS CGEvent injection backend is a compile-ready stub; enable native CoreGraphics integration on a macOS runner");
        }
        Ok(())
    }

    fn release_all(&mut self) -> Result<(), OsError> {
        let _ = self.held.drain_all();
        Ok(())
    }

    fn has_held_inputs(&self) -> bool {
        !self.held.is_empty()
    }
}

/// Fallback primary display descriptor for macOS.
pub fn default_monitors_fallback() -> Vec<MonitorRect> {
    vec![MonitorRect {
        id: 0,
        name: "Built-in Display".to_owned(),
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        is_primary: true,
    }]
}
