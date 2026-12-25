//! L4S congestion-responsive `MouseRel` coalescer.
//!
//! * Wired LAN: `base_us = 0 µs` (immediate flush).
//! * WLAN: `base_us = 1000 µs`, widens by `1.5×` (up to `6000 µs`) on any ECN `CE` mark,
//!   and decays by `250 µs` every `250 ms` of clean traffic.
//! * Discrete events (`KeyDown`, `KeyUp`, `MouseBtn`, `Wheel`) always flush immediately (`0 µs`).

/// Adaptive microsecond coalescing controller driven by receiver ECN-CE feedback.
#[derive(Clone, Debug)]
pub struct AdaptiveCoalescer {
    pub base_us: u32,
    pub max_us: u32,
    pub current_us: u32,
    last_peer_ce_count: u16,
    last_decay_us: u64,
}

impl Default for AdaptiveCoalescer {
    fn default() -> Self {
        Self::for_link(false)
    }
}

impl AdaptiveCoalescer {
    pub const fn for_link(is_wireless: bool) -> Self {
        let base_us = if is_wireless { 1000 } else { 0 };
        Self {
            base_us,
            max_us: 6000,
            current_us: base_us,
            last_peer_ce_count: 0,
            last_decay_us: 0,
        }
    }

    pub fn set_wireless(&mut self, is_wireless: bool) {
        self.base_us = if is_wireless { 1000 } else { 0 };
        if self.current_us < self.base_us {
            self.current_us = self.base_us;
        }
    }

    /// Updates the coalescing window from receiver's wrapping ECN-CE counter.
    pub fn on_peer_feedback(&mut self, peer_ce_count: u16, now_us: u64) {
        let delta_ce = peer_ce_count.wrapping_sub(self.last_peer_ce_count);
        self.last_peer_ce_count = peer_ce_count;

        if delta_ce > 0 {
            self.current_us = (self.current_us.max(500).saturating_mul(3) / 2).min(self.max_us);
            self.last_decay_us = now_us;
        } else if now_us.saturating_sub(self.last_decay_us) >= 250_000 {
            self.current_us = self.current_us.saturating_sub(250).max(self.base_us);
            self.last_decay_us = now_us;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalescer_widens_on_ce_and_decays_cleanly() {
        let mut c = AdaptiveCoalescer::for_link(true);
        assert_eq!(c.current_us, 1000);
        c.on_peer_feedback(1, 10_000);
        assert_eq!(c.current_us, 1500);
        c.on_peer_feedback(2, 20_000);
        assert_eq!(c.current_us, 2250);
        c.on_peer_feedback(2, 300_000);
        assert_eq!(c.current_us, 2000);
    }
}
