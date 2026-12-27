//! Pure, platform-independent screen-edge detection, monitor-aware return positioning,
//! synthetic-warp filtering, and remote-cursor tracking shared by OS capture backends
//! and `kvm-daemon`.

use kvm_proto::ipc::{MonitorRect, ScreenEdge};
use std::time::{Duration, Instant};

/// Default inset (in physical pixels) used when restoring the local cursor after
/// returning from a remote PC so it never hugs the border and bounces right back.
pub const DEFAULT_RETURN_INSET_PX: i32 = 24;

/// Default post-release cooldown on the exact same edge that was just exited.
/// Prevents high-DPI / accelerated cursor bounce-back without blocking local input
/// or switching across any other edge.
pub const SAME_EDGE_REENTRY_COOLDOWN: Duration = Duration::from_millis(150);

/// Default guard window for dropping queued pre-warp edge moves after `SetCursorPos`.
pub const DEFAULT_WARP_GUARD_WINDOW: Duration = Duration::from_millis(100);

/// Safety clamp on a single relative mouse delta sample (prevents extreme driver spikes).
pub const MAX_MOUSE_DELTA_STEP: i32 = 350;

/// Distance (px) around the warp target considered our synthetic `SetCursorPos`.
const WARP_TARGET_TOLERANCE_PX: i32 = 6;

/// Distance (px) around the saved exit edge considered a queued pre-warp edge move.
const WARP_EXIT_TOLERANCE_PX: i32 = 32;

/// Finds the monitor containing `(x, y)` (inclusive on all edges, falling back to the
/// primary or first monitor when slightly outside due to transient driver clamping).
pub fn monitor_for_point(monitors: &[MonitorRect], x: i32, y: i32) -> Option<MonitorRect> {
    if monitors.is_empty() {
        return None;
    }
    if let Some(m) = monitors.iter().find(|m| point_in_monitor(m, x, y)) {
        return Some(m.clone());
    }
    // Nearest monitor fallback if the OS reported a point 1 px outside a rounded edge.
    monitors
        .iter()
        .min_by_key(|m| {
            let cx = m.x.saturating_add(m.width as i32 / 2);
            let cy = m.y.saturating_add(m.height as i32 / 2);
            let dx = i64::from(x) - i64::from(cx);
            let dy = i64::from(y) - i64::from(cy);
            dx * dx + dy * dy
        })
        .cloned()
}

#[inline]
pub fn point_in_monitor(m: &MonitorRect, x: i32, y: i32) -> bool {
    let right = m.x.saturating_add(m.width.max(1) as i32);
    let bottom = m.y.saturating_add(m.height.max(1) as i32);
    x >= m.x && x < right && y >= m.y && y < bottom
}

/// Returns `true` if another local monitor occupies `(probe_x, probe_y)` (meaning crossing
/// that edge moves to an adjacent local display rather than a remote PC).
fn has_adjacent_monitor_at(monitors: &[MonitorRect], probe_x: i32, probe_y: i32) -> bool {
    monitors.iter().any(|m| point_in_monitor(m, probe_x, probe_y))
}

/// Detects whether `(x, y)` has hit an enabled **outer** desktop edge across all monitors.
/// Returns `Some((edge, monitor))` only when no other local monitor continues past `(x, y)`
/// in that direction, preventing multi-monitor false triggers.
pub fn outer_edge_hit(
    monitors: &[MonitorRect],
    x: i32,
    y: i32,
    enabled_edges: &[ScreenEdge],
) -> Option<(ScreenEdge, MonitorRect)> {
    if monitors.is_empty() || enabled_edges.is_empty() {
        return None;
    }
    let mon = monitor_for_point(monitors, x, y)?;
    let max_x = mon.x.saturating_add(mon.width.max(1) as i32 - 1);
    let max_y = mon.y.saturating_add(mon.height.max(1) as i32 - 1);

    if enabled_edges.contains(&ScreenEdge::Right)
        && x >= max_x
        && !has_adjacent_monitor_at(monitors, max_x.saturating_add(1), y)
    {
        return Some((ScreenEdge::Right, mon));
    }
    if enabled_edges.contains(&ScreenEdge::Left)
        && x <= mon.x
        && !has_adjacent_monitor_at(monitors, mon.x.saturating_sub(1), y)
    {
        return Some((ScreenEdge::Left, mon));
    }
    if enabled_edges.contains(&ScreenEdge::Top)
        && y <= mon.y
        && !has_adjacent_monitor_at(monitors, x, mon.y.saturating_sub(1))
    {
        return Some((ScreenEdge::Top, mon));
    }
    if enabled_edges.contains(&ScreenEdge::Bottom)
        && y >= max_y
        && !has_adjacent_monitor_at(monitors, x, max_y.saturating_add(1))
    {
        return Some((ScreenEdge::Bottom, mon));
    }
    None
}

/// Returns `true` when `hit_edge` should be ignored briefly after returning from that exact
/// same edge so the cursor does not ping-pong immediately back into `REMOTE`.
#[inline]
pub fn in_same_edge_cooldown(
    last_release: Option<(ScreenEdge, Instant)>,
    hit_edge: ScreenEdge,
    now: Instant,
) -> bool {
    matches!(
        last_release,
        Some((edge, released_at))
            if edge == hit_edge && now.saturating_duration_since(released_at) < SAME_EDGE_REENTRY_COOLDOWN
    )
}

/// Normalized perpendicular coordinate (`0.002..=0.998`) along `edge` of `mon`.
#[inline]
pub fn seam_ratio_for_monitor(mon: &MonitorRect, edge: ScreenEdge, x: i32, y: i32) -> f32 {
    let raw = match edge {
        ScreenEdge::Left | ScreenEdge::Right => {
            (y.saturating_sub(mon.y)) as f32 / mon.height.max(1) as f32
        }
        ScreenEdge::Top | ScreenEdge::Bottom => {
            (x.saturating_sub(mon.x)) as f32 / mon.width.max(1) as f32
        }
    };
    raw.clamp(0.002, 0.998)
}

/// Clamps `(x, y)` inside `mon` with a margin on all 4 sides.
#[inline]
pub fn clamp_inside_monitor(mon: &MonitorRect, x: i32, y: i32, margin: i32) -> (i32, i32) {
    let max_x = mon.x.saturating_add(mon.width.max(1) as i32 - 1);
    let max_y = mon.y.saturating_add(mon.height.max(1) as i32 - 1);
    let min_cx = mon.x.saturating_add(margin).min(max_x);
    let max_cx = max_x.saturating_sub(margin).max(min_cx);
    let min_cy = mon.y.saturating_add(margin).min(max_y);
    let max_cy = max_y.saturating_sub(margin).max(min_cy);
    (x.clamp(min_cx, max_cx), y.clamp(min_cy, max_cy))
}

/// Physical center point of `mon`.
#[inline]
pub fn monitor_center(mon: &MonitorRect) -> (i32, i32) {
    (
        mon.x.saturating_add(mon.width.max(1) as i32 / 2),
        mon.y.saturating_add(mon.height.max(1) as i32 / 2),
    )
}

/// Computes a safe return cursor position placed `inset` px inside `edge` of `mon`.
pub fn return_pos_for_monitor(
    mon: &MonitorRect,
    edge: ScreenEdge,
    seam_ratio: Option<f32>,
    fallback: (i32, i32),
    inset: i32,
) -> (i32, i32) {
    let Some(ratio) = seam_ratio else {
        return clamp_inside_monitor(mon, fallback.0, fallback.1, inset);
    };
    let r = ratio.clamp(0.002, 0.998);
    let max_x = mon.x.saturating_add(mon.width.max(1) as i32 - 1);
    let max_y = mon.y.saturating_add(mon.height.max(1) as i32 - 1);
    let raw = match edge {
        ScreenEdge::Right => (
            max_x.saturating_sub(inset),
            mon.y.saturating_add((r * mon.height.max(1) as f32) as i32),
        ),
        ScreenEdge::Left => (
            mon.x.saturating_add(inset),
            mon.y.saturating_add((r * mon.height.max(1) as f32) as i32),
        ),
        ScreenEdge::Top => (
            mon.x.saturating_add((r * mon.width.max(1) as f32) as i32),
            mon.y.saturating_add(inset),
        ),
        ScreenEdge::Bottom => (
            mon.x.saturating_add((r * mon.width.max(1) as f32) as i32),
            max_y.saturating_sub(inset),
        ),
    };
    clamp_inside_monitor(mon, raw.0, raw.1, inset.clamp(1, 6))
}

/// Clamped relative mouse delta between `pt` and `anchor`.
#[inline]
pub fn clamped_mouse_delta(pt: (i32, i32), anchor: (i32, i32)) -> (i32, i32) {
    (
        pt.0.saturating_sub(anchor.0)
            .clamp(-MAX_MOUSE_DELTA_STEP, MAX_MOUSE_DELTA_STEP),
        pt.1.saturating_sub(anchor.1)
            .clamp(-MAX_MOUSE_DELTA_STEP, MAX_MOUSE_DELTA_STEP),
    )
}

/// Outcome of inspecting an incoming `WM_MOUSEMOVE` while a synthetic `SetCursorPos`
/// warp guard is armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarpCheck {
    /// No guard active or real movement observed — compute and forward delta normally.
    ForwardDelta,
    /// Event matches our synthetic warp target — update anchor to `pt` and suppress.
    ConsumeSyntheticWarp,
    /// Event is a queued pre-warp edge move near the original exit point — suppress quietly
    /// while keeping the guard armed for the real warp event.
    DropPreWarpEdgeMove,
}

/// Filters queued pre-warp edge moves and our own synthetic center warp without ever
/// stalling fast real movements or getting permanently stuck.
#[derive(Clone, Copy, Debug)]
pub struct WarpGuard {
    target: (i32, i32),
    exit_pt: Option<(i32, i32)>,
    until: Instant,
}

impl WarpGuard {
    pub fn arm(target: (i32, i32), exit_pt: Option<(i32, i32)>, now: Instant) -> Self {
        Self {
            target,
            exit_pt,
            until: now + DEFAULT_WARP_GUARD_WINDOW,
        }
    }

    /// Evaluates `pt` against the active guard. Returns `(action, keep_guard_armed)`.
    pub fn evaluate(&self, pt: (i32, i32), now: Instant) -> (WarpCheck, bool) {
        if now >= self.until {
            return (WarpCheck::ForwardDelta, false);
        }
        if (pt.0.saturating_sub(self.target.0)).abs() <= WARP_TARGET_TOLERANCE_PX
            && (pt.1.saturating_sub(self.target.1)).abs() <= WARP_TARGET_TOLERANCE_PX
        {
            return (WarpCheck::ConsumeSyntheticWarp, false);
        }
        if let Some(exit) = self.exit_pt
            && (pt.0.saturating_sub(exit.0)).abs() <= WARP_EXIT_TOLERANCE_PX
            && (pt.1.saturating_sub(exit.1)).abs() <= WARP_EXIT_TOLERANCE_PX
        {
            return (WarpCheck::DropPreWarpEdgeMove, true);
        }
        (WarpCheck::ForwardDelta, false)
    }
}

/// Tracks the virtual cursor on a controlled remote PC so pushing back across the entry
/// edge cleanly returns input control to the local PC without edge-jitter bounce-back.
#[derive(Clone, Debug)]
pub struct RemoteCursor {
    pub entry_edge: ScreenEdge,
    pub entered_at: Instant,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

impl RemoteCursor {
    /// Entry grace period during which tiny hand micro-jitters cannot exit back to LOCAL.
    pub const ENTRY_GRACE: Duration = Duration::from_millis(150);
    /// Initial inward offset from the remote screen's entry edge.
    pub const ENTRY_INSET_PX: f64 = 10.0;
    /// Required overshoot past the entry edge to return to LOCAL.
    pub const EXIT_THRESHOLD_PX: f64 = 20.0;

    pub fn enter(edge: ScreenEdge, w: u32, h: u32, seam_ratio: f32) -> Self {
        Self::enter_at(edge, w, h, seam_ratio, Instant::now())
    }

    pub fn enter_at(edge: ScreenEdge, w: u32, h: u32, seam_ratio: f32, now: Instant) -> Self {
        let (wf, hf) = (f64::from(w.max(320)), f64::from(h.max(240)));
        let r = f64::from(seam_ratio.clamp(0.002, 0.998));
        let (x, y) = match edge {
            ScreenEdge::Right => (Self::ENTRY_INSET_PX, r * hf),
            ScreenEdge::Left => (wf - Self::ENTRY_INSET_PX, r * hf),
            ScreenEdge::Bottom => (r * wf, Self::ENTRY_INSET_PX),
            ScreenEdge::Top => (r * wf, hf - Self::ENTRY_INSET_PX),
        };
        Self {
            entry_edge: edge,
            entered_at: now,
            x,
            y,
            w: wf,
            h: hf,
        }
    }

    /// Updates remote screen dimensions when a newer `LayoutSync` arrives.
    pub fn update_bounds(&mut self, w: u32, h: u32) {
        let (nw, nh) = (f64::from(w.max(320)), f64::from(h.max(240)));
        if (nw - self.w).abs() < 1.0 && (nh - self.h).abs() < 1.0 {
            return;
        }
        self.x = (self.x * nw / self.w.max(1.0)).clamp(0.0, nw);
        self.y = (self.y * nh / self.h.max(1.0)).clamp(0.0, nh);
        self.w = nw;
        self.h = nh;
    }

    pub fn return_seam_ratio(&self) -> f32 {
        let r = match self.entry_edge {
            ScreenEdge::Left | ScreenEdge::Right => self.y / self.h.max(1.0),
            ScreenEdge::Top | ScreenEdge::Bottom => self.x / self.w.max(1.0),
        };
        r.clamp(0.002, 0.998) as f32
    }

    /// Applies relative movement `(dx, dy)` and returns `true` when the user deliberately
    /// crosses back over the entry edge to return to the local PC.
    pub fn apply_delta(&mut self, dx: i32, dy: i32, locked: bool) -> bool {
        self.apply_delta_at(dx, dy, locked, Instant::now())
    }

    pub fn apply_delta_at(&mut self, dx: i32, dy: i32, locked: bool, now: Instant) -> bool {
        self.x += f64::from(dx);
        self.y += f64::from(dy);

        if locked {
            self.x = self.x.clamp(0.0, self.w);
            self.y = self.y.clamp(0.0, self.h);
            return false;
        }

        // During the brief entry grace period, keep the cursor at least slightly inside the
        // entry edge (never pinned at 0.0) so a tiny hand twitch cannot immediately exit on
        // the very first frame after the grace timer expires.
        if now.saturating_duration_since(self.entered_at) < Self::ENTRY_GRACE {
            match self.entry_edge {
                ScreenEdge::Right => {
                    self.x = self.x.clamp(Self::ENTRY_INSET_PX, self.w);
                    self.y = self.y.clamp(0.0, self.h);
                }
                ScreenEdge::Left => {
                    self.x = self.x.clamp(0.0, self.w - Self::ENTRY_INSET_PX);
                    self.y = self.y.clamp(0.0, self.h);
                }
                ScreenEdge::Bottom => {
                    self.x = self.x.clamp(0.0, self.w);
                    self.y = self.y.clamp(Self::ENTRY_INSET_PX, self.h);
                }
                ScreenEdge::Top => {
                    self.x = self.x.clamp(0.0, self.w);
                    self.y = self.y.clamp(0.0, self.h - Self::ENTRY_INSET_PX);
                }
            }
            return false;
        }

        match self.entry_edge {
            ScreenEdge::Right => {
                self.x = self.x.min(self.w);
                self.y = self.y.clamp(0.0, self.h);
                self.x < -Self::EXIT_THRESHOLD_PX
            }
            ScreenEdge::Left => {
                self.x = self.x.max(0.0);
                self.y = self.y.clamp(0.0, self.h);
                self.x > self.w + Self::EXIT_THRESHOLD_PX
            }
            ScreenEdge::Bottom => {
                self.x = self.x.clamp(0.0, self.w);
                self.y = self.y.min(self.h);
                self.y < -Self::EXIT_THRESHOLD_PX
            }
            ScreenEdge::Top => {
                self.x = self.x.clamp(0.0, self.w);
                self.y = self.y.max(0.0);
                self.y > self.h + Self::EXIT_THRESHOLD_PX
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mon(id: u8, x: i32, y: i32, w: u32, h: u32, is_primary: bool) -> MonitorRect {
        MonitorRect {
            id,
            name: format!("M{id}"),
            x,
            y,
            width: w,
            height: h,
            is_primary,
        }
    }

    #[test]
    fn outer_edge_hit_ignores_internal_dual_monitor_seam() {
        let monitors = vec![
            mon(0, 0, 0, 1920, 1080, true),
            mon(1, 1920, 0, 1920, 1080, false),
        ];
        let edges = vec![ScreenEdge::Left, ScreenEdge::Right, ScreenEdge::Top, ScreenEdge::Bottom];

        // Right edge of primary touches Monitor 1 -> MUST NOT trigger remote switch!
        assert!(outer_edge_hit(&monitors, 1919, 540, &edges).is_none());
        // Left edge of Monitor 1 touches primary -> MUST NOT trigger remote switch!
        assert!(outer_edge_hit(&monitors, 1920, 540, &edges).is_none());

        // Far right edge of Monitor 1 IS an outer edge -> triggers Right on Monitor 1.
        let hit_r = outer_edge_hit(&monitors, 3839, 540, &edges).expect("outer right hit");
        assert_eq!(hit_r.0, ScreenEdge::Right);
        assert_eq!(hit_r.1.id, 1);

        // Far left edge of Monitor 0 IS an outer edge -> triggers Left on Monitor 0.
        let hit_l = outer_edge_hit(&monitors, 0, 300, &edges).expect("outer left hit");
        assert_eq!(hit_l.0, ScreenEdge::Left);
        assert_eq!(hit_l.1.id, 0);
    }

    #[test]
    fn same_edge_cooldown_blocks_bounce_but_allows_other_edges() {
        let t0 = Instant::now();
        let last = Some((ScreenEdge::Right, t0));
        assert!(in_same_edge_cooldown(last, ScreenEdge::Right, t0 + Duration::from_millis(40)));
        assert!(!in_same_edge_cooldown(last, ScreenEdge::Left, t0 + Duration::from_millis(40)));
        assert!(!in_same_edge_cooldown(last, ScreenEdge::Right, t0 + SAME_EDGE_REENTRY_COOLDOWN));
    }

    #[test]
    fn warp_guard_drops_only_exit_edge_and_consumes_synthetic_warp() {
        let t0 = Instant::now();
        let g = WarpGuard::arm((960, 540), Some((1919, 540)), t0);

        // Queued move still near exit edge -> drop and keep armed.
        assert_eq!(
            g.evaluate((1915, 542), t0 + Duration::from_millis(5)),
            (WarpCheck::DropPreWarpEdgeMove, true)
        );
        // Synthetic warp landing at center -> consume and disarm.
        assert_eq!(
            g.evaluate((960, 540), t0 + Duration::from_millis(10)),
            (WarpCheck::ConsumeSyntheticWarp, false)
        );
        // Fast real flick anywhere else (even > 160 px away!) -> forward immediately and disarm.
        assert_eq!(
            g.evaluate((1200, 540), t0 + Duration::from_millis(10)),
            (WarpCheck::ForwardDelta, false)
        );
        // Expired guard always forwards.
        assert_eq!(
            g.evaluate((1919, 540), t0 + DEFAULT_WARP_GUARD_WINDOW + Duration::from_millis(1)),
            (WarpCheck::ForwardDelta, false)
        );
    }

    #[test]
    fn return_pos_places_cursor_safely_inside_target_monitor() {
        let m = mon(1, 1920, 0, 2560, 1440, false);
        let p = return_pos_for_monitor(&m, ScreenEdge::Right, Some(0.5), (3000, 700), 24);
        assert_eq!(p, (1920 + 2560 - 1 - 24, 720));
        let p_left = return_pos_for_monitor(&m, ScreenEdge::Left, Some(0.25), (3000, 700), 24);
        assert_eq!(p_left, (1920 + 24, 360));
    }

    #[test]
    fn remote_cursor_prevents_micro_jitter_bounce_and_clamps_far_edge() {
        let t0 = Instant::now();
        let mut rc = RemoteCursor::enter_at(ScreenEdge::Right, 1920, 1080, 0.5, t0);

        // Micro-jitter left during grace window must NOT prime an instant exit.
        assert!(!rc.apply_delta_at(-50, 0, false, t0 + Duration::from_millis(50)));
        assert!(rc.x >= RemoteCursor::ENTRY_INSET_PX);

        // Small jitter left after grace window stays on remote PC.
        assert!(!rc.apply_delta_at(-15, 0, false, t0 + Duration::from_millis(200)));
        // Deliberate push past threshold exits back to LOCAL.
        assert!(rc.apply_delta_at(-25, 0, false, t0 + Duration::from_millis(210)));

        // Far-side overshoot is clamped cleanly to remote screen width.
        let mut rc2 = RemoteCursor::enter_at(ScreenEdge::Right, 1920, 1080, 0.5, t0);
        assert!(!rc2.apply_delta_at(5000, 0, false, t0 + Duration::from_millis(200)));
        assert_eq!(rc2.x, 1920.0);

        // Lock keeps cursor on remote PC unconditionally.
        assert!(!rc2.apply_delta_at(-9999, 0, true, t0 + Duration::from_millis(250)));
        assert_eq!(rc2.x, 0.0);
    }

    #[test]
    fn remote_cursor_updates_bounds_on_layout_sync() {
        let t0 = Instant::now();
        let mut rc = RemoteCursor::enter_at(ScreenEdge::Right, 1920, 1080, 0.5, t0);
        rc.x = 960.0;
        rc.y = 540.0;
        rc.update_bounds(2560, 1440);
        assert!((rc.x - 1280.0).abs() < 1.0);
        assert!((rc.y - 720.0).abs() < 1.0);
        assert_eq!(rc.w, 2560.0);
        assert_eq!(rc.h, 1440.0);
    }
}
