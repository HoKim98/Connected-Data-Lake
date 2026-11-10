//! X11 keysyms (X11/keysymdef.h) and the server keymap.
//!
//! The server's own keymap (GetKeyboardMapping) turns a keycode into a
//! keysym, so every keyboard layout and every keycode set (evdev, xfree86,
//! XQuartz, VcXsrv) reaches the guest by symbol. Latin-1 keysyms equal
//! their character code (`0x20..=0x7e` for printable ASCII).

extern crate alloc;

use alloc::vec::Vec;

pub use crate::consts::keysym::{
    ALT_L, ALT_R, BACKSPACE, CAPS_LOCK, CONTROL_L, CONTROL_R, DELETE, DOWN,
    END, ESCAPE, F1, F12, HOME, INSERT, ISO_LEFT_TAB, ISO_LEVEL3_SHIFT, KP_0,
    KP_9, KP_ADD, KP_DECIMAL, KP_DELETE, KP_DIVIDE, KP_DOWN, KP_END, KP_ENTER,
    KP_HOME, KP_INSERT, KP_LEFT, KP_MULTIPLY, KP_PAGE_DOWN, KP_PAGE_UP,
    KP_RIGHT, KP_SUBTRACT, KP_UP, LEFT, MENU, META_L, META_R, MODE_SWITCH,
    NO_SYMBOL, NUM_LOCK, PAGE_DOWN, PAGE_UP, PAUSE, PRINT, RETURN, RIGHT,
    SCROLL_LOCK, SHIFT_L, SHIFT_R, SUPER_L, SUPER_R, TAB, UP,
};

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
