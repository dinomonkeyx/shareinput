/// Allocation-free sliding replay window covering the last 2048 sequence numbers
/// (RFC 6479 style).
pub struct ReplayWindow {
    highest: u64,
    initialized: bool,
    bitmap: [u64; 32], // 32 * 64 = 2048 bits
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub const WINDOW_BITS: u64 = 2048;

    pub const fn new() -> Self {
        Self {
            highest: 0,
            initialized: false,
            bitmap: [0; 32],
        }
    }

    /// Resets the window (for example after a fresh Noise handshake).
    pub fn reset(&mut self) {
        self.highest = 0;
        self.initialized = false;
        self.bitmap = [0; 32];
    }

    /// Returns the highest authenticated counter seen so far, if any.
    #[inline]
    pub const fn highest(&self) -> Option<u64> {
        if self.initialized {
            Some(self.highest)
        } else {
            None
        }
    }

    /// Check-and-commit ONLY after AEAD authentication succeeds.
    pub fn check_and_record(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap[0] = 1;
            return true;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= Self::WINDOW_BITS {
                self.bitmap = [0; 32];
            } else {
                self.shift_left(shift as usize);
            }
            self.highest = seq;
            self.bitmap[0] |= 1;
            true
        } else {
            let diff = self.highest - seq;
            if diff >= Self::WINDOW_BITS {
                return false;
            }
            let word = (diff / 64) as usize;
            let bit = diff % 64;
            let mask = 1u64 << bit;
            if self.bitmap[word] & mask != 0 {
                return false;
            }
            self.bitmap[word] |= mask;
            true
        }
    }

    fn shift_left(&mut self, bits: usize) {
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        for i in (0..32).rev() {
            let mut val = 0u64;
            if i >= word_shift {
                val = self.bitmap[i - word_shift] << bit_shift;
                if bit_shift > 0 && i > word_shift {
                    val |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
                }
            }
            self.bitmap[i] = val;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequential_and_duplicate_rejection() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(0));
        assert!(!w.check_and_record(0));
        assert!(w.check_and_record(1));
        assert!(w.check_and_record(2));
        assert!(!w.check_and_record(1));
    }

    #[test]
    fn out_of_order_within_window() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(100));
        assert!(w.check_and_record(50));
        assert!(w.check_and_record(99));
        assert!(!w.check_and_record(50));
        assert!(w.check_and_record(0));
        assert_eq!(w.highest(), Some(100));
    }

    #[test]
    fn rejects_older_than_window_and_handles_large_jump() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record(2048));
        assert!(w.check_and_record(1));
        assert!(!w.check_and_record(0));

        assert!(w.check_and_record(10_000));
        assert!(!w.check_and_record(7_952));
        assert!(w.check_and_record(7_953));
    }
}
