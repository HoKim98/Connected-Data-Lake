//! Every constant this crate defines.

pub(crate) mod display {
    /// The authorization protocol name this client speaks.
    pub const COOKIE_NAME: &[u8] = b"MIT-MAGIC-COOKIE-1";

    /// Family codes of Xauthority entries.
    pub(crate) const FAMILY_INTERNET: u16 = 0;
    pub(crate) const FAMILY_LOCAL: u16 = 256;
}

pub(crate) mod keysym {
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
}

pub(crate) mod session {
    /// GetInputFocus requests allowed in flight: each step waits for the reply
    /// of the step before it, so one frame travels while the next one renders.
    pub(crate) const IN_FLIGHT: usize = 2;

    // Event codes
    pub(crate) const KEY_PRESS: u8 = 2;
    pub(crate) const KEY_RELEASE: u8 = 3;

    pub(crate) const BUTTON_PRESS: u8 = 4;
    pub(crate) const BUTTON_RELEASE: u8 = 5;

    pub(crate) const MOTION_NOTIFY: u8 = 6;
    pub(crate) const FOCUS_IN: u8 = 9;

    pub(crate) const FOCUS_OUT: u8 = 10;
    pub(crate) const EXPOSE: u8 = 12;

    pub(crate) const DESTROY_NOTIFY: u8 = 17;
    pub(crate) const CONFIGURE_NOTIFY: u8 = 22;

    pub(crate) const CLIENT_MESSAGE: u8 = 33;
    pub(crate) const MAPPING_NOTIFY: u8 = 34;

    // Event masks
    pub(crate) const MASK_KEY_PRESS: u32 = 1 << 0;
    pub(crate) const MASK_KEY_RELEASE: u32 = 1 << 1;

    pub(crate) const MASK_BUTTON_PRESS: u32 = 1 << 2;
    pub(crate) const MASK_BUTTON_RELEASE: u32 = 1 << 3;

    pub(crate) const MASK_POINTER_MOTION: u32 = 1 << 6;
    pub(crate) const MASK_BUTTON_MOTION: u32 = 1 << 13;

    pub(crate) const MASK_EXPOSURE: u32 = 1 << 15;
    pub(crate) const MASK_STRUCTURE_NOTIFY: u32 = 1 << 17;

    pub(crate) const MASK_FOCUS_CHANGE: u32 = 1 << 21;

    // Predefined atoms
    pub(crate) const ATOM_ATOM: u32 = 4;
    pub(crate) const ATOM_STRING: u32 = 31;

    pub(crate) const ATOM_WM_NAME: u32 = 39;
    pub(crate) const ATOM_WM_NORMAL_HINTS: u32 = 40;

    pub(crate) const ATOM_WM_SIZE_HINTS: u32 = 41;
    pub(crate) const ATOM_WM_CLASS: u32 = 67;
}

pub(crate) mod wire {
    /// The packet code of an error.
    pub const ERROR: u8 = 0;

    /// The packet code of a reply.
    pub const REPLY: u8 = 1;

    /// The event code of a generic event, which carries a length.
    pub const GENERIC_EVENT: u8 = 35;
}
