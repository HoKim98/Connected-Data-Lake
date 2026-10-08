//! Keyboard mapping to the DOOM key codes of [`polydoom_pure::keys`].
//!
//! winit logical keys (layout-aware) come first, winit physical key codes
//! (evdev scan codes) second. The guest's X11 client
//! (`guest/src/keys.rs`) maps X11 keysyms onto the same values.

use polydoom_pure::keys::{
    BACKSPACE, DELETE, DOWN_ARROW, END, ENTER, ESCAPE, FIRE, HOME, INSERT,
    LEFT_ARROW, PAGE_DOWN, PAGE_UP, PAUSE, RALT, RIGHT_ARROW, RSHIFT,
    STRAFE_LEFT, STRAFE_RIGHT, TAB, UP_ARROW, USE, from_char, function,
};
use winit::keyboard::{Key, KeyCode, NamedKey};

/// winit logical key (layout-aware, modifiers stripped) to engine key.
pub fn from_logical(key: &Key) -> Option<u8> {
    match key {
        Key::Character(text) => {
            let mut characters = text.chars();
            match (characters.next(), characters.next()) {
                (Some(character), None) => {
                    u8::try_from(character).ok().and_then(from_char)
                }
                _ => None,
            }
        }
        Key::Named(named) => from_named(*named),
        _ => None,
    }
}

/// winit named key to engine key.
fn from_named(named: NamedKey) -> Option<u8> {
    use NamedKey as N;
    Some(match named {
        N::ArrowRight => RIGHT_ARROW,
        N::ArrowLeft => LEFT_ARROW,
        N::ArrowUp => UP_ARROW,
        N::ArrowDown => DOWN_ARROW,
        N::Control => FIRE,
        N::Space => USE,
        N::Shift => RSHIFT,
        N::Alt | N::AltGraph | N::Meta => RALT,
        N::Enter => ENTER,
        N::Escape => ESCAPE,
        N::Tab => TAB,
        N::Backspace => BACKSPACE,
        N::Pause => PAUSE,
        N::Home => HOME,
        N::End => END,
        N::PageUp => PAGE_UP,
        N::PageDown => PAGE_DOWN,
        N::Insert => INSERT,
        N::Delete => DELETE,
        N::F1 => return function(1),
        N::F2 => return function(2),
        N::F3 => return function(3),
        N::F4 => return function(4),
        N::F5 => return function(5),
        N::F6 => return function(6),
        N::F7 => return function(7),
        N::F8 => return function(8),
        N::F9 => return function(9),
        N::F10 => return function(10),
        N::F11 => return function(11),
        N::F12 => return function(12),
        _ => return None,
    })
}

/// Physical key to engine key; letters and digits map to lowercase ASCII.
pub fn from_code(code: KeyCode) -> Option<u8> {
    use KeyCode as K;
    Some(match code {
        K::ArrowRight => RIGHT_ARROW,
        K::ArrowLeft => LEFT_ARROW,
        K::ArrowUp => UP_ARROW,
        K::ArrowDown => DOWN_ARROW,
        K::ControlLeft | K::ControlRight => FIRE,
        K::Space => USE,
        K::ShiftLeft | K::ShiftRight => RSHIFT,
        K::AltLeft | K::AltRight => RALT,
        K::Comma => STRAFE_LEFT,
        K::Period => STRAFE_RIGHT,
        K::Enter | K::NumpadEnter => ENTER,
        K::Escape => ESCAPE,
        K::Tab => TAB,
        K::Backspace => BACKSPACE,
        K::Pause => PAUSE,
        K::Equal => b'=',
        K::Minus => b'-',
        K::Home => HOME,
        K::End => END,
        K::PageUp => PAGE_UP,
        K::PageDown => PAGE_DOWN,
        K::Insert => INSERT,
        K::Delete => DELETE,
        K::F1 => return function(1),
        K::F2 => return function(2),
        K::F3 => return function(3),
        K::F4 => return function(4),
        K::F5 => return function(5),
        K::F6 => return function(6),
        K::F7 => return function(7),
        K::F8 => return function(8),
        K::F9 => return function(9),
        K::F10 => return function(10),
        K::F11 => return function(11),
        K::F12 => return function(12),
        K::KeyA => b'a',
        K::KeyB => b'b',
        K::KeyC => b'c',
        K::KeyD => b'd',
        K::KeyE => b'e',
        K::KeyF => b'f',
        K::KeyG => b'g',
        K::KeyH => b'h',
        K::KeyI => b'i',
        K::KeyJ => b'j',
        K::KeyK => b'k',
        K::KeyL => b'l',
        K::KeyM => b'm',
        K::KeyN => b'n',
        K::KeyO => b'o',
        K::KeyP => b'p',
        K::KeyQ => b'q',
        K::KeyR => b'r',
        K::KeyS => b's',
        K::KeyT => b't',
        K::KeyU => b'u',
        K::KeyV => b'v',
        K::KeyW => b'w',
        K::KeyX => b'x',
        K::KeyY => b'y',
        K::KeyZ => b'z',
        K::Digit0 => b'0',
        K::Digit1 => b'1',
        K::Digit2 => b'2',
        K::Digit3 => b'3',
        K::Digit4 => b'4',
        K::Digit5 => b'5',
        K::Digit6 => b'6',
        K::Digit7 => b'7',
        K::Digit8 => b'8',
        K::Digit9 => b'9',
        _ => return None,
    })
}

/// Key names accepted by `--inject`.
pub fn from_name(name: &str) -> Option<u8> {
    let lower = name.to_ascii_lowercase();
    Some(match lower.as_str() {
        "up" => UP_ARROW,
        "down" => DOWN_ARROW,
        "left" => LEFT_ARROW,
        "right" => RIGHT_ARROW,
        "enter" | "return" => ENTER,
        "escape" | "esc" => ESCAPE,
        "fire" | "ctrl" => FIRE,
        "use" | "space" => USE,
        "shift" | "run" => RSHIFT,
        "alt" | "strafe" => RALT,
        "strafeleft" => STRAFE_LEFT,
        "straferight" => STRAFE_RIGHT,
        "tab" | "map" => TAB,
        "backspace" => BACKSPACE,
        "pause" => PAUSE,
        _ => {
            if let Some(number) =
                lower.strip_prefix('f').and_then(|n| n.parse::<u32>().ok())
            {
                return function(number);
            }
            if let Some(code) = lower.strip_prefix("0x") {
                return u8::from_str_radix(code, 16).ok();
            }
            match lower.as_bytes() {
                [single] if single.is_ascii_graphic() => *single,
                _ => return None,
            }
        }
    })
}
