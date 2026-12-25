use zerocopy::{
    byteorder::little_endian::{I16, I32, U16, U32, U64},
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
};

pub const PROTOCOL_VERSION: u8 = 0x01;
pub const NOISE_PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const AEAD_TAG_LEN: usize = 16;

// Outer message types
pub const MSG_HANDSHAKE_INIT: u8 = 0x01;
pub const MSG_HANDSHAKE_RESP: u8 = 0x02;
pub const MSG_COOKIE_REPLY: u8 = 0x03;
pub const MSG_TRANSPORT_DATA: u8 = 0x04;
pub const MSG_PAIRED_BEACON: u8 = 0x10;

// Inner event kinds (decrypted payload)
pub const KIND_MOUSE_REL: u8 = 0x01;
pub const KIND_MOUSE_ABS: u8 = 0x02;
pub const KIND_MOUSE_BUTTON: u8 = 0x03;
pub const KIND_KEY_HID: u8 = 0x04;
pub const KIND_SWITCH_SCREEN: u8 = 0x05;
pub const KIND_HEARTBEAT: u8 = 0x06;
pub const KIND_RELEASE_ALL: u8 = 0x07;
/// Lightweight notification over Noise UDP 24810 that this peer has updated clipboard text
/// ready to be pulled over reverse Noise TCP 24812 (guarantees sync across one-way firewalls).
pub const KIND_CLIPBOARD_NOTIFY: u8 = 0x08;

// Inner frame flags
pub const FLAG_RELATIVE_LOCK: u8 = 1 << 0;
pub const FLAG_COALESCED: u8 = 1 << 1;
pub const FLAG_KEY_REPEAT: u8 = 1 << 2;
pub const FLAG_HIGH_PRIORITY: u8 = 1 << 3;
/// Marks an input frame originating from a remote peer (foreign to the receiver).
pub const FLAG_ORIGIN_FOREIGN: u8 = 1 << 4;

// Session capability flags
pub const CAP_CLIPBOARD: u16 = 1 << 0;
pub const CAP_UAC_CONTROL: u16 = 1 << 1;
pub const CAP_RELATIVE_MOUSE: u16 = 1 << 2;

// PairedBeacon flags
pub const BEACON_ACCEPTING_SESSIONS: u16 = 1 << 0;
pub const BEACON_DIRECT_ETHERNET: u16 = 1 << 1;

// Active state values for HeartbeatPayload
pub const STATE_LOCAL: u8 = 0;
pub const STATE_REMOTE: u8 = 1;
pub const STATE_CONTROLLED: u8 = 2;

// ReleaseAll reasons
pub const RELEASE_REASON_TIMEOUT: u8 = 0;
pub const RELEASE_REASON_PANIC_HOTKEY: u8 = 1;
pub const RELEASE_REASON_LEAVE: u8 = 2;
pub const RELEASE_REASON_SHUTDOWN: u8 = 3;

// Screen edges
pub const EDGE_LEFT: u8 = 0;
pub const EDGE_RIGHT: u8 = 1;
pub const EDGE_TOP: u8 = 2;
pub const EDGE_BOTTOM: u8 = 3;

#[repr(C)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned,
)]
pub struct FrameHeader {
    pub msg_type: u8,
    pub version: u8,
    pub reserved: [u8; 2],
}

impl FrameHeader {
    #[inline]
    pub const fn new(msg_type: u8) -> Self {
        Self {
            msg_type,
            version: PROTOCOL_VERSION,
            reserved: [0, 0],
        }
    }

    #[inline]
    pub const fn is_valid(&self, expected_type: u8) -> bool {
        self.msg_type == expected_type
            && self.version == PROTOCOL_VERSION
            && self.reserved[0] == 0
            && self.reserved[1] == 0
    }
}

/// Encrypted freshness payload inside `HandshakeInit` (avoids wall-clock fragility).
#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct HandshakeFreshness {
    pub boot_id: U64,
    pub init_counter: U64,
}

impl HandshakeFreshness {
    #[inline]
    pub const fn new(boot_id: u64, init_counter: u64) -> Self {
        Self {
            boot_id: U64::new(boot_id),
            init_counter: U64::new(init_counter),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct HandshakeInit {
    pub header: FrameHeader,
    pub sender_idx: U32,
    pub ephemeral: [u8; 32],
    pub enc_static: [u8; 32 + AEAD_TAG_LEN],
    pub enc_freshness: [u8; 16 + AEAD_TAG_LEN],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

/// Encrypted capability negotiation payload inside `HandshakeResp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct SessionCaps {
    pub flags: U16,       // bit0=clipboard, bit1=uac_control, bit2=relative_mouse
    pub max_poll_hz: U16, // hint for receiver coalescing budget
}

impl SessionCaps {
    #[inline]
    pub const fn new(flags: u16, max_poll_hz: u16) -> Self {
        Self {
            flags: U16::new(flags),
            max_poll_hz: U16::new(max_poll_hz),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct HandshakeResp {
    pub header: FrameHeader,
    pub sender_idx: U32,
    pub receiver_idx: U32,
    pub ephemeral: [u8; 32],
    pub enc_caps: [u8; 4 + AEAD_TAG_LEN],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct CookieReply {
    pub header: FrameHeader,
    pub receiver_idx: U32,
    pub nonce: [u8; 24],
    pub cookie_enc: [u8; 16 + AEAD_TAG_LEN],
}

/// Outer header + encrypted fixed `InnerFrame` + Poly1305 tag = 56 bytes total.
#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct TransportData {
    pub header: FrameHeader,
    pub receiver_idx: U32,
    pub counter: U64,
    pub ciphertext: [u8; core::mem::size_of::<InnerFrame>() + AEAD_TAG_LEN],
}

/// Sent on a separate discovery UDP port; opaque to unpaired hosts.
#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct PairedBeacon {
    pub header: FrameHeader,
    pub epoch_bucket: U32, // unix_secs / 30; verify +/- 1 bucket for drift
    pub input_port: U16,
    pub flags: U16,        // bit0=accepting_sessions, bit1=direct_ethernet
    pub nonce: [u8; 8],
    pub hmac_tag: [u8; 16], // BLAKE2s-128 keyed with KDF(psk, "kvm-beacon-v1") over [0..20]
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct InnerFrame {
    pub kind: u8,
    pub flags: u8,
    pub screen_id: u8,
    pub reserved: u8,
    pub timestamp_us: U32,
    pub data: [u8; 16],
}

impl InnerFrame {
    #[inline]
    pub fn from_payload<P: IntoBytes + Immutable>(
        kind: u8,
        flags: u8,
        screen_id: u8,
        timestamp_us: u32,
        payload: &P,
    ) -> Self {
        let mut data = [0u8; 16];
        let src = payload.as_bytes();
        let len = core::cmp::min(src.len(), 16);
        data[..len].copy_from_slice(&src[..len]);
        Self {
            kind,
            flags,
            screen_id,
            reserved: 0,
            timestamp_us: U32::new(timestamp_us),
            data,
        }
    }

    #[inline]
    pub fn mouse_rel(
        screen_id: u8,
        timestamp_us: u32,
        flags: u8,
        payload: MouseRelPayload,
    ) -> Self {
        Self::from_payload(KIND_MOUSE_REL, flags, screen_id, timestamp_us, &payload)
    }

    #[inline]
    pub fn mouse_abs(
        screen_id: u8,
        timestamp_us: u32,
        flags: u8,
        payload: MouseAbsPayload,
    ) -> Self {
        Self::from_payload(KIND_MOUSE_ABS, flags, screen_id, timestamp_us, &payload)
    }

    #[inline]
    pub fn mouse_button(
        screen_id: u8,
        timestamp_us: u32,
        flags: u8,
        payload: MouseButtonPayload,
    ) -> Self {
        Self::from_payload(KIND_MOUSE_BUTTON, flags, screen_id, timestamp_us, &payload)
    }

    #[inline]
    pub fn key_hid(screen_id: u8, timestamp_us: u32, flags: u8, payload: KeyHidPayload) -> Self {
        Self::from_payload(KIND_KEY_HID, flags, screen_id, timestamp_us, &payload)
    }

    #[inline]
    pub fn switch_screen(
        screen_id: u8,
        timestamp_us: u32,
        flags: u8,
        payload: SwitchScreenPayload,
    ) -> Self {
        Self::from_payload(KIND_SWITCH_SCREEN, flags, screen_id, timestamp_us, &payload)
    }

    #[inline]
    pub fn heartbeat(timestamp_us: u32, payload: HeartbeatPayload) -> Self {
        Self::from_payload(KIND_HEARTBEAT, FLAG_HIGH_PRIORITY, 0, timestamp_us, &payload)
    }

    #[inline]
    pub fn release_all(timestamp_us: u32, reason: u8) -> Self {
        let payload = ReleaseAllPayload {
            reason,
            _pad: [0; 15],
        };
        Self::from_payload(KIND_RELEASE_ALL, FLAG_HIGH_PRIORITY, 0, timestamp_us, &payload)
    }

    #[inline]
    pub fn clipboard_notify(timestamp_us: u32, offer_id: u64, byte_len: u32, hash_prefix: u32) -> Self {
        let payload = ClipboardNotifyPayload {
            offer_id: U64::new(offer_id),
            byte_len: U32::new(byte_len),
            hash_prefix: U32::new(hash_prefix),
        };
        Self::from_payload(KIND_CLIPBOARD_NOTIFY, 0, 0, timestamp_us, &payload)
    }

    #[inline]
    pub const fn is_foreign_origin(&self) -> bool {
        (self.flags & FLAG_ORIGIN_FOREIGN) != 0
    }

    #[inline]
    pub fn as_mouse_rel(&self) -> Option<&MouseRelPayload> {
        (self.kind == KIND_MOUSE_REL && self.reserved == 0)
            .then(|| MouseRelPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }

    #[inline]
    pub fn as_mouse_abs(&self) -> Option<&MouseAbsPayload> {
        (self.kind == KIND_MOUSE_ABS && self.reserved == 0)
            .then(|| MouseAbsPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }

    #[inline]
    pub fn as_mouse_button(&self) -> Option<&MouseButtonPayload> {
        (self.kind == KIND_MOUSE_BUTTON && self.reserved == 0)
            .then(|| MouseButtonPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }

    #[inline]
    pub fn as_key_hid(&self) -> Option<&KeyHidPayload> {
        (self.kind == KIND_KEY_HID && self.reserved == 0)
            .then(|| KeyHidPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }

    #[inline]
    pub fn as_switch_screen(&self) -> Option<&SwitchScreenPayload> {
        (self.kind == KIND_SWITCH_SCREEN && self.reserved == 0)
            .then(|| SwitchScreenPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }

    #[inline]
    pub fn as_heartbeat(&self) -> Option<&HeartbeatPayload> {
        (self.kind == KIND_HEARTBEAT && self.reserved == 0)
            .then(|| HeartbeatPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }

    #[inline]
    pub fn as_clipboard_notify(&self) -> Option<&ClipboardNotifyPayload> {
        (self.kind == KIND_CLIPBOARD_NOTIFY && self.reserved == 0)
            .then(|| ClipboardNotifyPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }

    #[inline]
    pub fn as_release_all(&self) -> Option<&ReleaseAllPayload> {
        (self.kind == KIND_RELEASE_ALL && self.reserved == 0)
            .then(|| ReleaseAllPayload::ref_from_bytes(&self.data).ok())
            .flatten()
    }
}

// --- 16-byte Inner Event Payloads (all align == 1, zero padding) ---

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct MouseRelPayload {
    pub dx: I32,
    pub dy: I32,
    pub wheel_x: I16,
    pub wheel_y: I16,
    pub sample_count: U16, // >1 when coalesced from 1kHz-8kHz gaming mice
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct MouseAbsPayload {
    pub x_norm: U32, // 0..=u32::MAX proportional coordinate
    pub y_norm: U32,
    pub monitor_idx: U16,
    pub _pad: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct MouseButtonPayload {
    pub button: U16,      // 1=Left, 2=Right, 3=Middle, 4=X1, 5=X2
    pub state: u8,        // 0=Up, 1=Down
    pub _pad0: u8,
    pub button_mask: U32, // full pressed bitmask for drift reconciliation
    pub _pad1: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct KeyHidPayload {
    pub usage_page: U16, // e.g. 0x07 Keyboard/Keypad, 0x0C Consumer
    pub usage_id: U16,   // USB HID scancode
    pub state: u8,       // 0=Up, 1=Down, 2=Repeat
    pub modifiers: u8,   // LCtrl|LShift|LAlt|LGui|RCtrl|RShift|RAlt|RGui
    pub _pad: [u8; 10],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct SwitchScreenPayload {
    pub edge: u8,          // 0=Left, 1=Right, 2=Top, 3=Bottom
    pub relative_mode: u8, // 1 when entering cursor-locked 3D/FPS mode
    pub _pad: [u8; 2],
    pub edge_pos_norm: U32, // proportional crossing offset along edge
    pub session_epoch: U64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct HeartbeatPayload {
    pub echo_ts_us: U32,
    pub active_state: u8, // 0=Local, 1=Remote, 2=Controlled
    pub _pad: [u8; 3],
    pub held_digest: U32, // hash of currently pressed keys for stuck-key check
    pub epoch: U32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct ReleaseAllPayload {
    pub reason: u8, // 0=Timeout, 1=PanicHotkey, 2=Leave, 3=Shutdown
    pub _pad: [u8; 15],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct ClipboardNotifyPayload {
    pub offer_id: U64,
    pub byte_len: U32,
    pub hash_prefix: U32,
}

// Compile-time wire layout guarantees
const _: () = {
    assert!(core::mem::size_of::<FrameHeader>() == 4);
    assert!(core::mem::size_of::<HandshakeFreshness>() == 16);
    assert!(core::mem::size_of::<HandshakeInit>() == 152);
    assert!(core::mem::size_of::<SessionCaps>() == 4);
    assert!(core::mem::size_of::<HandshakeResp>() == 96);
    assert!(core::mem::size_of::<CookieReply>() == 64);
    assert!(core::mem::size_of::<InnerFrame>() == 24);
    assert!(core::mem::size_of::<TransportData>() == 56);
    assert!(core::mem::size_of::<PairedBeacon>() == 36);

    assert!(core::mem::size_of::<MouseRelPayload>() == 16);
    assert!(core::mem::size_of::<MouseAbsPayload>() == 16);
    assert!(core::mem::size_of::<MouseButtonPayload>() == 16);
    assert!(core::mem::size_of::<KeyHidPayload>() == 16);
    assert!(core::mem::size_of::<SwitchScreenPayload>() == 16);
    assert!(core::mem::size_of::<HeartbeatPayload>() == 16);
    assert!(core::mem::size_of::<ReleaseAllPayload>() == 16);
    assert!(core::mem::size_of::<ClipboardNotifyPayload>() == 16);

    assert!(core::mem::align_of::<TransportData>() == 1);
    assert!(core::mem::align_of::<InnerFrame>() == 1);
    assert!(core::mem::align_of::<PairedBeacon>() == 1);
    assert!(core::mem::align_of::<HandshakeInit>() == 1);
    assert!(core::mem::align_of::<HandshakeResp>() == 1);
    assert!(core::mem::align_of::<CookieReply>() == 1);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inner_frame_round_trip() {
        let rel = MouseRelPayload {
            dx: I32::new(-12),
            dy: I32::new(42),
            wheel_x: I16::new(0),
            wheel_y: I16::new(-120),
            sample_count: U16::new(3),
            _pad: [0; 2],
        };
        let frame = InnerFrame::mouse_rel(1, 999_001, FLAG_COALESCED, rel);
        let bytes = frame.as_bytes();
        assert_eq!(bytes.len(), 24);
        let parsed = InnerFrame::ref_from_bytes(bytes).expect("valid frame");
        let got = parsed.as_mouse_rel().expect("mouse rel");
        assert_eq!(got.dx.get(), -12);
        assert_eq!(got.dy.get(), 42);
        assert_eq!(got.wheel_y.get(), -120);
        assert_eq!(got.sample_count.get(), 3);
    }

    #[test]
    fn header_validation_rejects_bad_reserved_or_version() {
        let ok = FrameHeader::new(MSG_TRANSPORT_DATA);
        assert!(ok.is_valid(MSG_TRANSPORT_DATA));
        assert!(!ok.is_valid(MSG_HANDSHAKE_INIT));

        let bad_ver = FrameHeader {
            msg_type: MSG_TRANSPORT_DATA,
            version: 0x02,
            reserved: [0, 0],
        };
        assert!(!bad_ver.is_valid(MSG_TRANSPORT_DATA));

        let bad_res = FrameHeader {
            msg_type: MSG_TRANSPORT_DATA,
            version: PROTOCOL_VERSION,
            reserved: [0, 1],
        };
        assert!(!bad_res.is_valid(MSG_TRANSPORT_DATA));
    }
}
