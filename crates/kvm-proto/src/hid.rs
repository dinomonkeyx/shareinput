//! Bidirectional mappings between OS scancodes (Windows Set 1 / Linux evdev)
//! and USB HID Usage Page / Usage ID pairs, plus modifier and mouse button helpers.

pub const USAGE_PAGE_KEYBOARD: u16 = 0x07;
pub const USAGE_PAGE_CONSUMER: u16 = 0x0C;

// Modifier bitmask carried in `KeyHidPayload::modifiers`.
pub const MOD_LCTRL: u8 = 1 << 0;
pub const MOD_LSHIFT: u8 = 1 << 1;
pub const MOD_LALT: u8 = 1 << 2;
pub const MOD_LGUI: u8 = 1 << 3;
pub const MOD_RCTRL: u8 = 1 << 4;
pub const MOD_RSHIFT: u8 = 1 << 5;
pub const MOD_RALT: u8 = 1 << 6;
pub const MOD_RGUI: u8 = 1 << 7;

// Logical mouse button identifiers carried in `MouseButtonPayload::button`.
pub const MOUSE_BUTTON_LEFT: u16 = 1;
pub const MOUSE_BUTTON_RIGHT: u16 = 2;
pub const MOUSE_BUTTON_MIDDLE: u16 = 3;
pub const MOUSE_BUTTON_X1: u16 = 4;
pub const MOUSE_BUTTON_X2: u16 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidKey {
    pub usage_page: u16,
    pub usage_id: u16,
}

impl HidKey {
    #[inline]
    pub const fn keyboard(usage_id: u16) -> Self {
        Self {
            usage_page: USAGE_PAGE_KEYBOARD,
            usage_id,
        }
    }

    #[inline]
    pub const fn consumer(usage_id: u16) -> Self {
        Self {
            usage_page: USAGE_PAGE_CONSUMER,
            usage_id,
        }
    }

    /// Returns the modifier bitmask bit corresponding to this HID key, if it is a modifier.
    #[inline]
    pub const fn modifier_bit(self) -> u8 {
        if self.usage_page != USAGE_PAGE_KEYBOARD {
            return 0;
        }
        match self.usage_id {
            0xE0 => MOD_LCTRL,
            0xE1 => MOD_LSHIFT,
            0xE2 => MOD_LALT,
            0xE3 => MOD_LGUI,
            0xE4 => MOD_RCTRL,
            0xE5 => MOD_RSHIFT,
            0xE6 => MOD_RALT,
            0xE7 => MOD_RGUI,
            _ => 0,
        }
    }
}

/// Windows Set 1 scan code (with `extended` flag for 0xE0-prefixed keys) to USB HID Usage ID.
/// Covers ANSI/ISO main block, arrows, navigation cluster, F1-F12, modifiers, and numpad.
const WIN_SET1_TO_HID: &[(u16, bool, u16)] = &[
    // Letters (row by row)
    (0x1E, false, 0x04), // A
    (0x30, false, 0x05), // B
    (0x2E, false, 0x06), // C
    (0x20, false, 0x07), // D
    (0x12, false, 0x08), // E
    (0x21, false, 0x09), // F
    (0x22, false, 0x0A), // G
    (0x23, false, 0x0B), // H
    (0x17, false, 0x0C), // I
    (0x24, false, 0x0D), // J
    (0x25, false, 0x0E), // K
    (0x26, false, 0x0F), // L
    (0x32, false, 0x10), // M
    (0x31, false, 0x11), // N
    (0x18, false, 0x12), // O
    (0x19, false, 0x13), // P
    (0x10, false, 0x14), // Q
    (0x13, false, 0x15), // R
    (0x1F, false, 0x16), // S
    (0x14, false, 0x17), // T
    (0x16, false, 0x18), // U
    (0x2F, false, 0x19), // V
    (0x11, false, 0x1A), // W
    (0x2D, false, 0x1B), // X
    (0x15, false, 0x1C), // Y
    (0x2C, false, 0x1D), // Z
    // Digits
    (0x02, false, 0x1E), // 1
    (0x03, false, 0x1F), // 2
    (0x04, false, 0x20), // 3
    (0x05, false, 0x21), // 4
    (0x06, false, 0x22), // 5
    (0x07, false, 0x23), // 6
    (0x08, false, 0x24), // 7
    (0x09, false, 0x25), // 8
    (0x0A, false, 0x26), // 9
    (0x0B, false, 0x27), // 0
    // Control & punctuation
    (0x1C, false, 0x28), // Enter
    (0x01, false, 0x29), // Escape
    (0x0E, false, 0x2A), // Backspace
    (0x0F, false, 0x2B), // Tab
    (0x39, false, 0x2C), // Space
    (0x0C, false, 0x2D), // -
    (0x0D, false, 0x2E), // =
    (0x1A, false, 0x2F), // [
    (0x1B, false, 0x30), // ]
    (0x2B, false, 0x31), // \
    (0x27, false, 0x33), // ;
    (0x28, false, 0x34), // '
    (0x29, false, 0x35), // `
    (0x33, false, 0x36), // ,
    (0x34, false, 0x37), // .
    (0x35, false, 0x38), // /
    (0x3A, false, 0x39), // Caps Lock
    // Function keys
    (0x3B, false, 0x3A), // F1
    (0x3C, false, 0x3B), // F2
    (0x3D, false, 0x3C), // F3
    (0x3E, false, 0x3D), // F4
    (0x3F, false, 0x3E), // F5
    (0x40, false, 0x3F), // F6
    (0x41, false, 0x40), // F7
    (0x42, false, 0x41), // F8
    (0x43, false, 0x42), // F9
    (0x44, false, 0x43), // F10
    (0x57, false, 0x44), // F11
    (0x58, false, 0x45), // F12
    // PrintScreen / ScrollLock / Pause
    (0x37, true, 0x46),  // PrintScreen
    (0x46, false, 0x47), // ScrollLock
    (0x45, false, 0x53), // NumLock
    // Navigation cluster
    (0x52, true, 0x49), // Insert
    (0x47, true, 0x4A), // Home
    (0x49, true, 0x4B), // PageUp
    (0x53, true, 0x4C), // Delete
    (0x4F, true, 0x4D), // End
    (0x51, true, 0x4E), // PageDown
    (0x4D, true, 0x4F), // Right
    (0x4B, true, 0x50), // Left
    (0x50, true, 0x51), // Down
    (0x48, true, 0x52), // Up
    // Numpad
    (0x35, true, 0x54),  // KP /
    (0x37, false, 0x55), // KP *
    (0x4A, false, 0x56), // KP -
    (0x4E, false, 0x57), // KP +
    (0x1C, true, 0x58),  // KP Enter
    (0x4F, false, 0x59), // KP 1
    (0x50, false, 0x5A), // KP 2
    (0x51, false, 0x5B), // KP 3
    (0x4B, false, 0x5C), // KP 4
    (0x4C, false, 0x5D), // KP 5
    (0x4D, false, 0x5E), // KP 6
    (0x47, false, 0x5F), // KP 7
    (0x48, false, 0x60), // KP 8
    (0x49, false, 0x61), // KP 9
    (0x52, false, 0x62), // KP 0
    (0x53, false, 0x63), // KP .
    (0x56, false, 0x64), // ISO Non-US \
    (0x5D, true, 0x65),  // Application / Menu
    // Modifiers
    (0x1D, false, 0xE0), // Left Ctrl
    (0x2A, false, 0xE1), // Left Shift
    (0x38, false, 0xE2), // Left Alt
    (0x5B, true, 0xE3),  // Left Win / GUI
    (0x1D, true, 0xE4),  // Right Ctrl
    (0x36, false, 0xE5), // Right Shift
    (0x38, true, 0xE6),  // Right Alt
    (0x5C, true, 0xE7),  // Right Win / GUI
];

/// Linux `evdev` keycodes (`linux/input-event-codes.h`) to USB HID Usage ID.
const EVDEV_TO_HID: &[(u16, u16)] = &[
    (1, 0x29),   // KEY_ESC
    (2, 0x1E),   // KEY_1
    (3, 0x1F),   // KEY_2
    (4, 0x20),   // KEY_3
    (5, 0x21),   // KEY_4
    (6, 0x22),   // KEY_5
    (7, 0x23),   // KEY_6
    (8, 0x24),   // KEY_7
    (9, 0x25),   // KEY_8
    (10, 0x26),  // KEY_9
    (11, 0x27),  // KEY_0
    (12, 0x2D),  // KEY_MINUS
    (13, 0x2E),  // KEY_EQUAL
    (14, 0x2A),  // KEY_BACKSPACE
    (15, 0x2B),  // KEY_TAB
    (16, 0x14),  // KEY_Q
    (17, 0x1A),  // KEY_W
    (18, 0x08),  // KEY_E
    (19, 0x15),  // KEY_R
    (20, 0x17),  // KEY_T
    (21, 0x1C),  // KEY_Y
    (22, 0x18),  // KEY_U
    (23, 0x0C),  // KEY_I
    (24, 0x12),  // KEY_O
    (25, 0x13),  // KEY_P
    (26, 0x2F),  // KEY_LEFTBRACE
    (27, 0x30),  // KEY_RIGHTBRACE
    (28, 0x28),  // KEY_ENTER
    (29, 0xE0),  // KEY_LEFTCTRL
    (30, 0x04),  // KEY_A
    (31, 0x16),  // KEY_S
    (32, 0x07),  // KEY_D
    (33, 0x09),  // KEY_F
    (34, 0x0A),  // KEY_G
    (35, 0x0B),  // KEY_H
    (36, 0x0D),  // KEY_J
    (37, 0x0E),  // KEY_K
    (38, 0x0F),  // KEY_L
    (39, 0x33),  // KEY_SEMICOLON
    (40, 0x34),  // KEY_APOSTROPHE
    (41, 0x35),  // KEY_GRAVE
    (42, 0xE1),  // KEY_LEFTSHIFT
    (43, 0x31),  // KEY_BACKSLASH
    (44, 0x1D),  // KEY_Z
    (45, 0x1B),  // KEY_X
    (46, 0x06),  // KEY_C
    (47, 0x19),  // KEY_V
    (48, 0x05),  // KEY_B
    (49, 0x11),  // KEY_N
    (50, 0x10),  // KEY_M
    (51, 0x36),  // KEY_COMMA
    (52, 0x37),  // KEY_DOT
    (53, 0x38),  // KEY_SLASH
    (54, 0xE5),  // KEY_RIGHTSHIFT
    (55, 0x55),  // KEY_KPASTERISK
    (56, 0xE2),  // KEY_LEFTALT
    (57, 0x2C),  // KEY_SPACE
    (58, 0x39),  // KEY_CAPSLOCK
    (59, 0x3A),  // KEY_F1
    (60, 0x3B),  // KEY_F2
    (61, 0x3C),  // KEY_F3
    (62, 0x3D),  // KEY_F4
    (63, 0x3E),  // KEY_F5
    (64, 0x3F),  // KEY_F6
    (65, 0x40),  // KEY_F7
    (66, 0x41),  // KEY_F8
    (67, 0x42),  // KEY_F9
    (68, 0x43),  // KEY_F10
    (69, 0x53),  // KEY_NUMLOCK
    (70, 0x47),  // KEY_SCROLLLOCK
    (71, 0x5F),  // KEY_KP7
    (72, 0x60),  // KEY_KP8
    (73, 0x61),  // KEY_KP9
    (74, 0x56),  // KEY_KPMINUS
    (75, 0x5C),  // KEY_KP4
    (76, 0x5D),  // KEY_KP5
    (77, 0x5E),  // KEY_KP6
    (78, 0x57),  // KEY_KPPLUS
    (79, 0x59),  // KEY_KP1
    (80, 0x5A),  // KEY_KP2
    (81, 0x5B),  // KEY_KP3
    (82, 0x62),  // KEY_KP0
    (83, 0x63),  // KEY_KPDOT
    (86, 0x64),  // KEY_102ND
    (87, 0x44),  // KEY_F11
    (88, 0x45),  // KEY_F12
    (96, 0x58),  // KEY_KPENTER
    (97, 0xE4),  // KEY_RIGHTCTRL
    (98, 0x54),  // KEY_KPSLASH
    (99, 0x46),  // KEY_SYSRQ
    (100, 0xE6), // KEY_RIGHTALT
    (102, 0x4A), // KEY_HOME
    (103, 0x52), // KEY_UP
    (104, 0x4B), // KEY_PAGEUP
    (105, 0x50), // KEY_LEFT
    (106, 0x4F), // KEY_RIGHT
    (107, 0x4D), // KEY_END
    (108, 0x51), // KEY_DOWN
    (109, 0x4E), // KEY_PAGEDOWN
    (110, 0x49), // KEY_INSERT
    (111, 0x4C), // KEY_DELETE
    (119, 0x48), // KEY_PAUSE
    (125, 0xE3), // KEY_LEFTMETA
    (126, 0xE7), // KEY_RIGHTMETA
    (127, 0x65), // KEY_COMPOSE
];

/// Converts a Windows Set 1 scan code (with `extended` flag) to a USB HID key.
pub fn win_set1_to_hid(scancode: u16, extended: bool) -> Option<HidKey> {
    let mut i = 0;
    while i < WIN_SET1_TO_HID.len() {
        let (sc, ext, usage) = WIN_SET1_TO_HID[i];
        if sc == scancode && ext == extended {
            return Some(HidKey::keyboard(usage));
        }
        i += 1;
    }
    None
}

/// Converts a USB HID key back to a Windows Set 1 scan code and `extended` flag.
pub fn hid_to_win_set1(key: HidKey) -> Option<(u16, bool)> {
    if key.usage_page != USAGE_PAGE_KEYBOARD {
        return None;
    }
    let mut i = 0;
    while i < WIN_SET1_TO_HID.len() {
        let (sc, ext, usage) = WIN_SET1_TO_HID[i];
        if usage == key.usage_id {
            return Some((sc, ext));
        }
        i += 1;
    }
    None
}

/// Converts a Linux `evdev` keycode to a USB HID key.
pub fn evdev_to_hid(evdev_code: u16) -> Option<HidKey> {
    let mut i = 0;
    while i < EVDEV_TO_HID.len() {
        let (code, usage) = EVDEV_TO_HID[i];
        if code == evdev_code {
            return Some(HidKey::keyboard(usage));
        }
        i += 1;
    }
    None
}

/// Converts a USB HID key back to a Linux `evdev` keycode.
pub fn hid_to_evdev(key: HidKey) -> Option<u16> {
    if key.usage_page != USAGE_PAGE_KEYBOARD {
        return None;
    }
    let mut i = 0;
    while i < EVDEV_TO_HID.len() {
        let (code, usage) = EVDEV_TO_HID[i];
        if usage == key.usage_id {
            return Some(code);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_common_keys() {
        let a = win_set1_to_hid(0x1E, false).expect("A");
        assert_eq!(a, HidKey::keyboard(0x04));
        assert_eq!(hid_to_win_set1(a), Some((0x1E, false)));
        assert_eq!(hid_to_evdev(a), Some(30));
        assert_eq!(evdev_to_hid(30), Some(a));

        let rctrl = win_set1_to_hid(0x1D, true).expect("RCTRL");
        assert_eq!(rctrl.modifier_bit(), MOD_RCTRL);
        assert_eq!(hid_to_win_set1(rctrl), Some((0x1D, true)));
        assert_eq!(hid_to_evdev(rctrl), Some(97));
    }

    #[test]
    fn exhaustive_win_set1_and_evdev_round_trip() {
        for &(sc, ext, usage) in WIN_SET1_TO_HID {
            let key = win_set1_to_hid(sc, ext).expect("win_set1_to_hid");
            assert_eq!(key, HidKey::keyboard(usage));
            assert_eq!(hid_to_win_set1(key), Some((sc, ext)), "round-trip failed for sc={sc:#x} ext={ext}");
        }
        for &(code, usage) in EVDEV_TO_HID {
            let key = evdev_to_hid(code).expect("evdev_to_hid");
            assert_eq!(key, HidKey::keyboard(usage));
            assert_eq!(hid_to_evdev(key), Some(code), "round-trip failed for evdev={code}");
        }
        // Every Windows Set 1 key maps cleanly to a valid Linux evdev keycode (cross-OS typing!).
        for &(_, _, usage) in WIN_SET1_TO_HID {
            assert!(
                hid_to_evdev(HidKey::keyboard(usage)).is_some(),
                "HID usage {usage:#x} missing from EVDEV_TO_HID"
            );
        }
    }

    #[test]
    fn all_eight_modifiers_have_distinct_bits() {
        let mods = [
            (0xE0, MOD_LCTRL),
            (0xE1, MOD_LSHIFT),
            (0xE2, MOD_LALT),
            (0xE3, MOD_LGUI),
            (0xE4, MOD_RCTRL),
            (0xE5, MOD_RSHIFT),
            (0xE6, MOD_RALT),
            (0xE7, MOD_RGUI),
        ];
        let mut seen = 0u8;
        for (usage, bit) in mods {
            assert_eq!(HidKey::keyboard(usage).modifier_bit(), bit);
            assert_eq!(seen & bit, 0);
            seen |= bit;
        }
        assert_eq!(seen, 0xFF);
        assert_eq!(HidKey::consumer(0xE0).modifier_bit(), 0);
        assert_eq!(HidKey::keyboard(0x04).modifier_bit(), 0);
    }
}
