//! X11 keysyms to DOOM key codes ([`polydoom_pure::keys`], the values
//! polydoom-viewer maps winit keys onto). The keysyms come from
//! `wasm-direct-x11`, which reads them off the server keymap.

use polydoom_pure::keys::{
    BACKSPACE, DELETE, DOWN_ARROW, END, ENTER, ESCAPE, FIRE, HOME, INSERT,
    LEFT_ARROW, PAGE_DOWN, PAGE_UP, PAUSE, RALT, RIGHT_ARROW, RSHIFT, TAB,
    UP_ARROW, from_char, function,
};
use wasm_direct_x11::keysym;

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
        keysym::HOME | keysym::KP_HOME => HOME,
        keysym::END | keysym::KP_END => END,
        keysym::PAGE_UP | keysym::KP_PAGE_UP => PAGE_UP,
        keysym::PAGE_DOWN | keysym::KP_PAGE_DOWN => PAGE_DOWN,
        keysym::INSERT | keysym::KP_INSERT => INSERT,
        keysym::DELETE | keysym::KP_DELETE => DELETE,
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
