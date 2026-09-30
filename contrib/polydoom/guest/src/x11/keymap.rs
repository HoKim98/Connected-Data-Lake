//! X11 keysyms to DOOM key codes (the engine's `m_controls` values, the
//! same table `polydoom-viewer` uses in `viewer/src/keys.rs`).
//!
//! The server's own keymap (GetKeyboardMapping) turns a keycode into a
//! keysym, so every keyboard layout and every keycode set (evdev, xfree86,
//! XQuartz, VcXsrv) reaches DOOM by symbol.

use alloc::vec::Vec;

pub const RIGHT_ARROW: u8 = 0xae;
pub const LEFT_ARROW: u8 = 0xac;
pub const UP_ARROW: u8 = 0xad;
pub const DOWN_ARROW: u8 = 0xaf;
pub const STRAFE_LEFT: u8 = 0xa0;
pub const STRAFE_RIGHT: u8 = 0xa1;
pub const USE: u8 = 0xa2;
pub const FIRE: u8 = 0xa3;
pub const ESCAPE: u8 = 27;
pub const ENTER: u8 = 13;
pub const TAB: u8 = 9;
pub const BACKSPACE: u8 = 0x7f;
pub const PAUSE: u8 = 0xff;
pub const RSHIFT: u8 = 0x80 + 0x36;
pub const RALT: u8 = 0x80 + 0x38;

/// Function keys F1..F12.
pub fn function(number: u32) -> Option<u8> {
    match number {
        1..=10 => Some(0x80 + 0x3b + number as u8 - 1),
        11 => Some(0x80 + 0x57),
        12 => Some(0x80 + 0x58),
        _ => None,
    }
}

/// Printable character to engine key: letters fold to lowercase, Space is
/// "use", "," and "." strafe, "+" and "=" grow the view, "-" and "_" shrink it.
pub fn from_char(character: u8) -> Option<u8> {
    Some(match character {
        b' ' => USE,
        b',' | b'<' => STRAFE_LEFT,
        b'.' | b'>' => STRAFE_RIGHT,
        b'=' | b'+' => b'=',
        b'-' | b'_' => b'-',
        other if other.is_ascii_graphic() => other.to_ascii_lowercase(),
        _ => return None,
    })
}

/// X11 keysym (X11/keysymdef.h) to engine key.
pub fn from_keysym(keysym: u32) -> Option<u8> {
    Some(match keysym {
        0x20..=0x7e => return from_char(keysym as u8),
        0xff08 => BACKSPACE,
        0xff09 | 0xfe20 => TAB,        // Tab, ISO_Left_Tab
        0xff0d | 0xff8d => ENTER,      // Return, KP_Enter
        0xff13 => PAUSE,
        0xff1b => ESCAPE,
        0xff51 | 0xff96 => LEFT_ARROW, // Left, KP_Left
        0xff52 | 0xff97 => UP_ARROW,
        0xff53 | 0xff98 => RIGHT_ARROW,
        0xff54 | 0xff99 => DOWN_ARROW,
        0xff50 | 0xff95 => 0x80 + 0x47, // Home
        0xff57 | 0xff9c => 0x80 + 0x4f, // End
        0xff55 | 0xff9a => 0x80 + 0x49, // Page_Up
        0xff56 | 0xff9b => 0x80 + 0x51, // Page_Down
        0xff63 | 0xff9e => 0x80 + 0x52, // Insert
        0xffff | 0xff9f => 0x80 + 0x53, // Delete
        0xffab => b'=',                 // KP_Add
        0xffad => b'-',                 // KP_Subtract
        0xffb0..=0xffb9 => b'0' + (keysym - 0xffb0) as u8,
        0xffbe..=0xffc9 => return function(keysym - 0xffbe + 1),
        0xffe1 | 0xffe2 => RSHIFT,      // Shift_L, Shift_R
        0xffe3 | 0xffe4 => FIRE,        // Control_L, Control_R
        0xffe7..=0xffea => RALT,        // Meta_L, Meta_R, Alt_L, Alt_R
        0xfe03 | 0xff7e => RALT,        // ISO_Level3_Shift (AltGr), Mode_switch
        _ => return None,
    })
}

/// The server keymap: `per` keysyms for each keycode from `min`.
#[derive(Default)]
pub struct Keymap {
    pub min: u8,
    pub per: u8,
    pub syms: Vec<u32>,
}

impl Keymap {
    /// The keysym of `keycode` at `level` (0 plain, 1 shifted), 0 = NoSymbol.
    pub fn keysym(&self, keycode: u8, level: usize) -> u32 {
        if keycode < self.min || usize::from(self.per) <= level {
            return 0;
        }
        let index = usize::from(keycode - self.min) * usize::from(self.per) + level;
        self.syms.get(index).copied().unwrap_or(0)
    }

    /// The DOOM key of `keycode`: the plain level first, the shifted level
    /// when the plain one maps to nothing.
    pub fn doom_key(&self, keycode: u8) -> Option<u8> {
        from_keysym(self.keysym(keycode, 0)).or_else(|| from_keysym(self.keysym(keycode, 1)))
    }
}
