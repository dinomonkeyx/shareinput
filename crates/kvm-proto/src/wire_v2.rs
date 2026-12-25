//! Zero-RTT loss-immune `InputFrameV2` wire format (`#![no_std]`, `zerocopy`).
//!
//! Uses wrapping cumulative pointer/scroll accumulators and a 3-slot sliding window
//! of recent discrete transitions so dropped Wi-Fi packets never lose displacement or
//! keystrokes, paired with ECN-CE congestion feedback counts.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub const FLAG_ECN_CE_ECHO: u8 = 1 << 0; // Receiver observed IP ECN CE on peer's stream
pub const FLAG_HEARTBEAT: u8 = 1 << 1; // Radio keepalive / RTT probe only
pub const FLAG_FLUSH_NOW: u8 = 1 << 2; // Discrete transition occurred

pub const DISCRETE_KIND_NONE: u8 = 0;
pub const DISCRETE_KIND_KEY_DOWN: u8 = 1;
pub const DISCRETE_KIND_KEY_UP: u8 = 2;
pub const DISCRETE_KIND_BTN_DOWN: u8 = 3;
pub const DISCRETE_KIND_BTN_UP: u8 = 4;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct DiscreteEvent {
    pub seq: u32, // Monotonic per-event ID (receiver deduplicates)
    pub hid_code: u16, // USB HID usage code
    pub kind: u8, // 1=KeyDown, 2=KeyUp, 3=BtnDown, 4=BtnUp
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct InputFrameV2 {
    pub event_seq: u32, // Monotonic frame ID
    pub acc_x: i32, // Wrapping cumulative pointer X
    pub acc_y: i32, // Wrapping cumulative pointer Y
    pub acc_wheel_x: i16, // Wrapping cumulative horizontal scroll
    pub acc_wheel_y: i16, // Wrapping cumulative vertical scroll
    pub send_ts_us: u32, // Sender monotonic clock (truncated µs)
    pub echo_ts_us: u32, // Last received peer send_ts_us for RTT
    pub ce_mark_count: u16, // Wrapping count of ECN-CE packets seen from peer
    pub discrete_count: u8, // 0..=3 valid entries in `recent`
    pub flags: u8,
    pub recent: [DiscreteEvent; 3], // Sliding window of last 3 key/button transitions
}

impl InputFrameV2 {
    pub const WIRE_SIZE: usize = 52;

    /// Computes relative displacement from a previous frame using wrapping arithmetic,
    /// recovering exact cursor position even if intermediate UDP packets were lost.
    #[inline]
    pub const fn delta_from(&self, prev_x: i32, prev_y: i32, prev_wx: i16, prev_wy: i16) -> (i32, i32, i16, i16) {
        (
            self.acc_x.wrapping_sub(prev_x),
            self.acc_y.wrapping_sub(prev_y),
            self.acc_wheel_x.wrapping_sub(prev_wx),
            self.acc_wheel_y.wrapping_sub(prev_wy),
        )
    }

    /// Pushes a discrete transition into the 3-slot sliding window (newest at index 0).
    #[inline]
    pub fn push_discrete(&mut self, ev: DiscreteEvent) {
        self.recent[2] = self.recent[1];
        self.recent[1] = self.recent[0];
        self.recent[0] = ev;
        if self.discrete_count < 3 {
            self.discrete_count += 1;
        }
        self.flags |= FLAG_FLUSH_NOW;
    }

    /// Returns the valid slice of recent discrete events (up to 3).
    #[inline]
    pub fn recent_events(&self) -> &[DiscreteEvent] {
        let n = (self.discrete_count as usize).min(3);
        &self.recent[..n]
    }
}

/// Compile-time assertion that `InputFrameV2` stays exactly 52 bytes on all architectures.
const _: () = assert!(core::mem::size_of::<InputFrameV2>() == InputFrameV2::WIRE_SIZE);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_v2_size_and_wrapping_recovery() {
        assert_eq!(core::mem::size_of::<InputFrameV2>(), 52);
        let mut f = InputFrameV2 {
            event_seq: 42,
            acc_x: i32::MIN.wrapping_add(10),
            acc_y: -5,
            acc_wheel_x: 0,
            acc_wheel_y: 120,
            ..Default::default()
        };
        let (dx, dy, _, dwy) = f.delta_from(i32::MAX.wrapping_sub(4), -12, 0, 0);
        assert_eq!(dx, 15);
        assert_eq!(dy, 7);
        assert_eq!(dwy, 120);

        for i in 1..=4u32 {
            f.push_discrete(DiscreteEvent {
                seq: i,
                hid_code: 0x04,
                kind: DISCRETE_KIND_KEY_DOWN,
                _pad: 0,
            });
        }
        assert_eq!(f.recent_events().len(), 3);
        assert_eq!(f.recent_events()[0].seq, 4);
        assert_eq!(f.recent_events()[2].seq, 2);
        assert_ne!(f.flags & FLAG_FLUSH_NOW, 0);

        let bytes = f.as_bytes();
        let parsed = InputFrameV2::read_from_bytes(bytes).ok();
        assert_eq!(parsed, Some(f));
    }
}
