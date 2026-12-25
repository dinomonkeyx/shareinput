//! Lock-free 64-bucket microsecond latency histogram (`[AtomicU64; 64]`).
//! Zero allocations, wait-free recording on the hot path, exact log2-bucket percentiles.

use kvm_proto::ipc::LatencyPercentiles;
use std::sync::atomic::{AtomicU64, Ordering};

const BUCKETS: usize = 64;

/// Power-of-two bucketed microsecond histogram supporting 0 µs up to ~10^19 µs.
pub struct LatencyHistogram {
    buckets: [AtomicU64; BUCKETS],
    total: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; BUCKETS],
            total: AtomicU64::new(0),
        }
    }

    #[inline]
    fn bucket_index(us: u64) -> usize {
        if us == 0 {
            0
        } else {
            (64 - us.leading_zeros() as usize).min(BUCKETS - 1)
        }
    }

    #[inline]
    fn bucket_upper_us(idx: usize) -> u32 {
        if idx == 0 {
            0
        } else if idx >= 31 {
            u32::MAX
        } else {
            1u32.checked_shl(idx as u32).unwrap_or(u32::MAX).saturating_sub(1)
        }
    }

    /// Records a single latency sample in microseconds (wait-free, single atomic add).
    #[inline]
    pub fn record(&self, us: u64) {
        let idx = Self::bucket_index(us);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed);
    }

    /// Computes p50 / p95 / p99 / p99.9 percentiles in microseconds.
    pub fn percentiles(&self) -> LatencyPercentiles {
        let total = self.total.load(Ordering::Relaxed);
        if total == 0 {
            return LatencyPercentiles::default();
        }
        let target = |num: u64, den: u64| -> u64 { ((total * num).saturating_add(den - 1)) / den };
        let t50 = target(50, 100);
        let t95 = target(95, 100);
        let t99 = target(99, 100);
        let t999 = target(999, 1000);

        let mut acc = 0u64;
        let (mut p50, mut p95, mut p99, mut p999) = (0u32, 0u32, 0u32, 0u32);
        let (mut s50, mut s95, mut s99) = (false, false, false);

        for (idx, bucket) in self.buckets.iter().enumerate() {
            acc = acc.saturating_add(bucket.load(Ordering::Relaxed));
            let val = Self::bucket_upper_us(idx);
            if !s50 && acc >= t50 {
                p50 = val;
                s50 = true;
            }
            if !s95 && acc >= t95 {
                p95 = val;
                s95 = true;
            }
            if !s99 && acc >= t99 {
                p99 = val;
                s99 = true;
            }
            if acc >= t999 {
                p999 = val;
                break;
            }
        }

        LatencyPercentiles {
            p50_us: p50,
            p95_us: p95,
            p99_us: p99,
            p999_us: p999,
            samples: total,
        }
    }

    pub fn reset(&self) {
        for b in &self.buckets {
            b.store(0, Ordering::Relaxed);
        }
        self.total.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_computes_monotonic_percentiles() {
        let h = LatencyHistogram::new();
        for _ in 0..50 {
            h.record(40);
        }
        for _ in 0..45 {
            h.record(120);
        }
        for _ in 0..5 {
            h.record(900);
        }
        let p = h.percentiles();
        assert_eq!(p.samples, 100);
        assert!(p.p50_us <= p.p95_us);
        assert!(p.p95_us <= p.p99_us);
        assert!(p.p99_us <= p.p999_us);
        assert!(p.p50_us >= 31 && p.p50_us <= 64);
        assert!(p.p99_us >= 511);
    }
}
