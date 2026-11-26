//! Every constant this crate defines.

pub(crate) mod clipboard {
    pub const SELECTION: &str = "CLIPBOARD";
    pub const TARGETS: &str = "TARGETS";
    pub const INCR: &str = "INCR";
    pub const DATA: &str = "WASM_DIRECT_SELECTION";
    pub const MAX_BYTES: usize = 1 << 20;
    pub const CHUNK_BYTES: usize = 48 << 10;
    pub const PROPERTY_NOTIFY: u8 = 28;
    pub const SELECTION_CLEAR: u8 = 29;
    pub const SELECTION_REQUEST: u8 = 30;
    pub const SELECTION_NOTIFY: u8 = 31;
    pub const PROPERTY_CHANGE: u32 = 1 << 22;
}

// 교시: "wasm-direct-x11 는 장식이냐?"
pub(crate) mod desktop {
    pub const RANDR: &str = "RANDR";
    pub const RANDR_VERSION: (u32, u32) = (1, 5);
    pub const RANDR_MONITORS: u8 = 42;
    pub const MONITOR_BYTES: usize = 24;
}

pub(crate) mod display {
    /// The authorization protocol name this client speaks.
    pub const COOKIE_NAME: &[u8] = b"MIT-MAGIC-COOKIE-1";

    /// Family codes of Xauthority entries.
    pub(crate) const FAMILY_INTERNET: u16 = 0;
    pub(crate) const FAMILY_LOCAL: u16 = 256;

    /// The host name of a unix-domain socket display.
    pub(crate) const UNIX: &str = "unix";
}

pub(crate) mod drag {
    pub const SELECTION: &str = "XdndSelection";
    pub const AWARE: &str = "XdndAware";
    pub const PROXY: &str = "XdndProxy";
    pub const ENTER: &str = "XdndEnter";
    pub const POSITION: &str = "XdndPosition";
    pub const STATUS: &str = "XdndStatus";
    pub const DROP: &str = "XdndDrop";
    pub const FINISHED: &str = "XdndFinished";
    pub const COPY: &str = "XdndActionCopy";
    pub const URI_LIST: &str = "text/uri-list";
    pub const VERSION: u32 = 5;
    pub const WINDOW_DEPTH: usize = 64;
    /// The positions a drop sends at most while its target refuses it.
    pub const POSITIONS: usize = 8;
    /// The time a drop waits at most for its target to finish.
    pub const TRANSFER: core::time::Duration =
        core::time::Duration::from_secs(30);
}

pub(crate) mod input {
    pub const EXTENSION: &str = "XTEST";
    pub const VERSION: (u8, u16) = (2, 2);
    pub const KEY_PRESS: u8 = 2;
    pub const KEY_RELEASE: u8 = 3;
    pub const BUTTON_PRESS: u8 = 4;
    pub const BUTTON_RELEASE: u8 = 5;
    pub const MOTION: u8 = 6;
    pub const UNICODE: u32 = 0x0100_0000;
    pub const LATIN1_MAX: u32 = 255;
    pub const TEXT_LEVELS: usize = 2;
    pub const BUTTONS: [u8; 5] = [1, 2, 3, 8, 9];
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
    pub const PRINT: u32 = 0xff61;
    pub const MENU: u32 = 0xff67;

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

pub(crate) mod observe {
    pub const XFIXES: &str = "XFIXES";
    pub const XINPUT: &str = "XInputExtension";
    pub const CLIPBOARD: &str = "CLIPBOARD";
    pub const SELECT_SELECTION: u8 = 2;
    pub const SELECT_EVENTS: u8 = 46;
    pub const QUERY_VERSION: u8 = 47;
    pub const GESTURE_MASK: u32 = (1 << 13) | (1 << 15) | (1 << 16);
    pub const ALL_MASTER_DEVICES: u16 = 1;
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
    pub(crate) const REPARENT_NOTIFY: u8 = 21;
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

pub(crate) mod tray {
    pub const TRAY_SELECTION: &str = "_NET_SYSTEM_TRAY_S";
    pub const TRAY_OPCODE: &str = "_NET_SYSTEM_TRAY_OPCODE";
    pub const TRAY_VISUAL: &str = "_NET_SYSTEM_TRAY_VISUAL";
    pub const XEMBED_INFO: &str = "_XEMBED_INFO";
    pub const MANAGER: &str = "MANAGER";
    pub const WM_PROTOCOLS: &str = "WM_PROTOCOLS";
    pub const WM_DELETE: &str = "WM_DELETE_WINDOW";
    pub const FONT: &[u8] = b"fixed";
    pub const ICON_SIZE: u16 = 24;
    pub const SIZE_HINT_WORDS: usize = 18;
    pub const SIZE_HINT_FLAGS: u32 = (1 << 3) | (1 << 4);
    pub const MENU_WIDTH: u16 = 168;
    pub const MENU_ROW: u16 = 32;
    pub const TEXT_INSET: i16 = 16;
    pub const TEXT_BASELINE: i16 = 21;
    pub const TEXT_CELL: i16 = 6;
    pub const ABOUT_WIDTH: u16 = 420;
    pub const ABOUT_HEIGHT: u16 = 180;
    pub const ABOUT_LINE: i16 = 24;
    pub const ABOUT_TOP: i16 = 42;
    pub const CLOSE_TOP: i16 = 134;
    pub const CLOSE_WIDTH: u16 = 88;
    pub const BACKGROUND: u32 = 0xf8fafc;
    pub const FOREGROUND: u32 = 0x0f172a;
    pub const SELECTED: u32 = 0xe2e8f0;
    pub const POINTER_EVENTS: u16 = (1 << 2) | (1 << 3) | (1 << 6);
    pub const WINDOW_EVENTS: u32 =
        (1 << 2) | (1 << 3) | (1 << 6) | (1 << 15) | (1 << 17);
}

pub(crate) mod wire {
    /// The packet code of an error.
    pub const ERROR: u8 = 0;

    /// The packet code of a reply.
    pub const REPLY: u8 = 1;

    /// The event code of a generic event, which carries a length.
    pub const GENERIC_EVENT: u8 = 35;
}
