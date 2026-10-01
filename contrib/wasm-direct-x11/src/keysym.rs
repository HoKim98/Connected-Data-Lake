//! X11 keysyms (X11/keysymdef.h) and the server keymap.
//!
//! The server's own keymap (GetKeyboardMapping) turns a keycode into a
//! keysym, so every keyboard layout and every keycode set (evdev, xfree86,
//! XQuartz, VcXsrv) reaches the guest by symbol. Latin-1 keysyms equal
//! their character code (`0x20..=0x7e` for printable ASCII).

extern crate alloc;

use alloc::vec::Vec;

/// The empty keysym.
pub const NO_SYMBOL: u32 = 0;

// TTY function keys
pub const BACKSPACE: u32 = 0xff08;
pub const TAB: u32 = 0xff09;
pub const ISO_LEFT_TAB: u32 = 0xfe20;
pub const RETURN: u32 = 0xff0d;
pub const PAUSE: u32 = 0xff13;
pub const SCROLL_LOCK: u32 = 0xff14;
pub const ESCAPE: u32 = 0xff1b;
pub const DELETE: u32 = 0xffff;

// Cursor control and motion
pub const HOME: u32 = 0xff50;
pub const LEFT: u32 = 0xff51;
pub const UP: u32 = 0xff52;
pub const RIGHT: u32 = 0xff53;
pub const DOWN: u32 = 0xff54;
pub const PAGE_UP: u32 = 0xff55;
pub const PAGE_DOWN: u32 = 0xff56;
pub const END: u32 = 0xff57;
pub const INSERT: u32 = 0xff63;
pub const MODE_SWITCH: u32 = 0xff7e;
pub const NUM_LOCK: u32 = 0xff7f;

// Keypad
pub const KP_ENTER: u32 = 0xff8d;
pub const KP_HOME: u32 = 0xff95;
pub const KP_LEFT: u32 = 0xff96;
pub const KP_UP: u32 = 0xff97;
pub const KP_RIGHT: u32 = 0xff98;
pub const KP_DOWN: u32 = 0xff99;
pub const KP_PAGE_UP: u32 = 0xff9a;
pub const KP_PAGE_DOWN: u32 = 0xff9b;
pub const KP_END: u32 = 0xff9c;
pub const KP_INSERT: u32 = 0xff9e;
pub const KP_DELETE: u32 = 0xff9f;
pub const KP_MULTIPLY: u32 = 0xffaa;
pub const KP_ADD: u32 = 0xffab;
pub const KP_SUBTRACT: u32 = 0xffad;
pub const KP_DECIMAL: u32 = 0xffae;
pub const KP_DIVIDE: u32 = 0xffaf;
/// `KP_0..=KP_9` span `KP_0..=KP_0 + 9`.
pub const KP_0: u32 = 0xffb0;
pub const KP_9: u32 = 0xffb9;

// Function keys
/// `F1..=F12` span `F1..=F1 + 11`.
pub const F1: u32 = 0xffbe;
pub const F12: u32 = 0xffc9;

// Modifiers
pub const SHIFT_L: u32 = 0xffe1;
pub const SHIFT_R: u32 = 0xffe2;
pub const CONTROL_L: u32 = 0xffe3;
pub const CONTROL_R: u32 = 0xffe4;
pub const CAPS_LOCK: u32 = 0xffe5;
pub const META_L: u32 = 0xffe7;
pub const META_R: u32 = 0xffe8;
pub const ALT_L: u32 = 0xffe9;
pub const ALT_R: u32 = 0xffea;
pub const SUPER_L: u32 = 0xffeb;
pub const SUPER_R: u32 = 0xffec;
/// AltGr on most layouts.
pub const ISO_LEVEL3_SHIFT: u32 = 0xfe03;

/// Answers the function key number (`1..=12`) of `keysym`.
#[inline]
pub fn function_number(keysym: u32) -> Option<u32> {
    (F1..=F12).contains(&keysym).then(|| keysym - F1 + 1)
}

/// The server keymap: `per` keysyms for each keycode from `min`.
#[derive(Clone, Debug, Default)]
pub struct Keymap {
    pub min: u8,
    pub per: u8,
    pub syms: Vec<u32>,
}

impl Keymap {
    /// Answers the keysym of `keycode` at `level` (`0` plain, `1` shifted),
    /// and [`NO_SYMBOL`] outside the map.
    #[inline]
    pub fn keysym(&self, keycode: u8, level: usize) -> u32 {
        if keycode < self.min || usize::from(self.per) <= level {
            return NO_SYMBOL;
        }
        let index =
            usize::from(keycode - self.min) * usize::from(self.per) + level;
        self.syms.get(index).copied().unwrap_or(NO_SYMBOL)
    }
}
