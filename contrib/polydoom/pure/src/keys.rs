//! DOOM key codes (the engine's `m_controls` values) and the mappings every
//! input source shares: the guest's X11 client maps keysyms onto them and
//! polydoom-viewer maps winit keys onto them.

pub use crate::consts::keys::{
    BACKSPACE, DELETE, DOWN_ARROW, END, ENTER, ESCAPE, F1, F11, F12, FIRE,
    HOME, INSERT, LEFT_ARROW, PAGE_DOWN, PAGE_UP, PAUSE, RALT, RIGHT_ARROW,
    RSHIFT, STRAFE_LEFT, STRAFE_RIGHT, TAB, UP_ARROW, USE,
};

/// Function keys F1..F12.
#[inline]
pub const fn function(number: u32) -> Option<u8> {
    match number {
        1..=10 => Some(F1 + number.to_le_bytes()[0] - 1),
        11 => Some(F11),
        12 => Some(F12),
        _ => None,
    }
}

/// ASCII character to engine key: letters fold to lowercase, Space is "use",
/// "," and "." strafe, "+" and "=" grow the view, "-" and "_" shrink it, and
/// the control characters of Tab, Enter, Escape and Backspace name their
/// keys.
#[inline]
pub const fn from_char(character: u8) -> Option<u8> {
    Some(match character {
        b' ' => USE,
        b',' | b'<' => STRAFE_LEFT,
        b'.' | b'>' => STRAFE_RIGHT,
        b'=' | b'+' => b'=',
        b'-' | b'_' => b'-',
        b'\t' => TAB,
        b'\r' | b'\n' => ENTER,
        0x1b => ESCAPE,
        0x08 | 0x7f => BACKSPACE,
        other if other.is_ascii_graphic() => other.to_ascii_lowercase(),
        _ => return None,
    })
}
