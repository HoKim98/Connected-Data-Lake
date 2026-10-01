//! X11 keysyms to DOOM key codes (the engine's `m_controls` values, the
//! same table `polydoom-viewer` uses in `viewer/src/keys.rs`). The keysyms
//! come from `wasm-direct-x11`, which reads them off the server keymap.

use wasm_direct_x11::keysym;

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
#[inline]
pub const fn function(number: u32) -> Option<u8> {
    match number {
        1..=10 => Some(0x80 + 0x3b + number.to_le_bytes()[0] - 1),
        11 => Some(0x80 + 0x57),
        12 => Some(0x80 + 0x58),
        _ => None,
    }
}

/// Printable character to engine key: letters fold to lowercase, Space is
/// "use", "," and "." strafe, "+" and "=" grow the view, "-" and "_" shrink
/// it.
#[inline]
pub const fn from_char(character: u8) -> Option<u8> {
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

/// X11 keysym to engine key.
#[inline]
pub const fn from_keysym(sym: u32) -> Option<u8> {
    Some(match sym {
        0x20..=0x7e => return from_char(sym.to_le_bytes()[0]),
        keysym::BACKSPACE => BACKSPACE,
        keysym::TAB | keysym::ISO_LEFT_TAB => TAB,
        keysym::RETURN | keysym::KP_ENTER => ENTER,
        keysym::PAUSE => PAUSE,
        keysym::ESCAPE => ESCAPE,
        keysym::LEFT | keysym::KP_LEFT => LEFT_ARROW,
        keysym::UP | keysym::KP_UP => UP_ARROW,
        keysym::RIGHT | keysym::KP_RIGHT => RIGHT_ARROW,
        keysym::DOWN | keysym::KP_DOWN => DOWN_ARROW,
        keysym::HOME | keysym::KP_HOME => 0x80 + 0x47,
        keysym::END | keysym::KP_END => 0x80 + 0x4f,
        keysym::PAGE_UP | keysym::KP_PAGE_UP => 0x80 + 0x49,
        keysym::PAGE_DOWN | keysym::KP_PAGE_DOWN => 0x80 + 0x51,
        keysym::INSERT | keysym::KP_INSERT => 0x80 + 0x52,
        keysym::DELETE | keysym::KP_DELETE => 0x80 + 0x53,
        keysym::KP_ADD => b'=',
        keysym::KP_SUBTRACT => b'-',
        keysym::KP_0..=keysym::KP_9 => {
            b'0' + (sym - keysym::KP_0).to_le_bytes()[0]
        }
        keysym::F1..=keysym::F12 => return function(sym - keysym::F1 + 1),
        keysym::SHIFT_L | keysym::SHIFT_R => RSHIFT,
        keysym::CONTROL_L | keysym::CONTROL_R => FIRE,
        keysym::META_L..=keysym::ALT_R => RALT,
        keysym::ISO_LEVEL3_SHIFT | keysym::MODE_SWITCH => RALT,
        _ => return None,
    })
}

/// The DOOM key of a key event: the plain level first, the shifted level
/// for keysyms the plain level leaves unmapped.
#[inline]
pub fn doom_key(sym: u32, shifted: u32) -> Option<u8> {
    from_keysym(sym).or_else(|| from_keysym(shifted))
}
