//! Every constant this crate defines.

/// W1 runs this many tics past the boot gametic unless `-polydoom-tics N`
/// names another count.
pub const W1_TICS: u32 = 2100;

pub(crate) mod args {
    /// Arguments the guest uses when `RUN/polydoom.args` is absent.
    pub const DEFAULT_ARGS: &str = "-iwad doom1.wad";

    /// The IWAD the guest names when the arguments carry no `-iwad`.
    pub const DEFAULT_IWAD: &str = "doom1.wad";
}

pub(crate) mod keys {
    /// Right arrow: turn right.
    pub const RIGHT_ARROW: u8 = 0xae;
    /// Left arrow: turn left.
    pub const LEFT_ARROW: u8 = 0xac;
    /// Up arrow: move forward.
    pub const UP_ARROW: u8 = 0xad;
    /// Down arrow: move backward.
    pub const DOWN_ARROW: u8 = 0xaf;
    /// Strafe left.
    pub const STRAFE_LEFT: u8 = 0xa0;
    /// Strafe right.
    pub const STRAFE_RIGHT: u8 = 0xa1;
    /// Use: open doors, press switches.
    pub const USE: u8 = 0xa2;
    /// Fire.
    pub const FIRE: u8 = 0xa3;
    /// Escape: the menu.
    pub const ESCAPE: u8 = 27;
    /// Enter: select.
    pub const ENTER: u8 = 13;
    /// Tab: the automap.
    pub const TAB: u8 = 9;
    /// Backspace: menu back.
    pub const BACKSPACE: u8 = 0x7f;
    /// Pause.
    pub const PAUSE: u8 = 0xff;
    /// Right Shift: run.
    pub const RSHIFT: u8 = 0x80 + 0x36;
    /// Right Alt: strafe while turning.
    pub const RALT: u8 = 0x80 + 0x38;
    /// Home.
    pub const HOME: u8 = 0x80 + 0x47;
    /// End.
    pub const END: u8 = 0x80 + 0x4f;
    /// Page Up.
    pub const PAGE_UP: u8 = 0x80 + 0x49;
    /// Page Down.
    pub const PAGE_DOWN: u8 = 0x80 + 0x51;
    /// Insert.
    pub const INSERT: u8 = 0x80 + 0x52;
    /// Delete.
    pub const DELETE: u8 = 0x80 + 0x53;

    /// F1; F2..F10 follow it.
    pub const F1: u8 = 0x80 + 0x3b;
    /// F11: gamma.
    pub const F11: u8 = 0x80 + 0x57;
    /// F12.
    pub const F12: u8 = 0x80 + 0x58;
}

pub(crate) mod mailbox {
    use core::mem::offset_of;

    use wasm_direct_core::primitive::ShortPrimitive;

    use crate::{consts::protocol::INPUT_RING, mailbox::Mailbox};

    /// `'P','O','D','M'` read as a little-endian u32.
    pub const MAGIC: u32 = 0x4d44_4f50;

    /// The layout this module describes.
    pub const LAYOUT: u32 = 1;

    /// The guest runs frames.
    pub const STATUS_RUNNING: u32 = 0;

    /// The player confirmed the quit prompt.
    pub const STATUS_QUIT: u32 = 1;

    /// `gametic` reached `tic_limit`, or a `-timedemo` ran its last tic.
    pub const STATUS_TIC_LIMIT: u32 = 2;

    /// The mailbox carries a wrong magic or layout, the IWAD bytes are
    /// absent, or a frame entry ran before a successful boot.
    pub const STATUS_BOOT_FAILURE: u32 = 3;

    /// Slots of the mailbox input ring.
    pub const INPUT_SLOTS: usize = INPUT_RING.to_usize();

    /// Input word flag of a mouse event: bits 10..13 buttons (bit 0 left,
    /// bit 1 right, bit 2 middle), bit 13 the axis (0 x, 1 y), bits 0..10 a
    /// signed motion step.
    pub const INPUT_MOUSE: u16 = 0x4000;

    /// Bytes of the mailbox console.
    pub const CONSOLE_BYTES: usize = 4096;

    /// Bytes of the mailbox block.
    pub const MAILBOX_BYTES: usize = size_of::<Mailbox>();

    /// Offset of `input_write`, where the `RUN/input` image starts.
    pub const OFF_INPUT_WRITE: usize = offset_of!(Mailbox, input_write);

    /// Offset of `frame_seq`, where the `RUN/frame` image starts.
    pub const OFF_FRAME_SEQ: usize = offset_of!(Mailbox, frame_seq);
}

pub(crate) mod png {
    use crate::png::crc_table;

    /// The PNG file signature.
    pub(crate) const SIGNATURE: [u8; 8] =
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];

    /// The longest stored deflate block.
    pub(crate) const STORED_MAX: usize = 0xffff;

    /// The Adler-32 modulus.
    pub(crate) const ADLER_MODULUS: u32 = 65521;

    /// The longest run of bytes whose Adler-32 sums stay inside `u32` before
    /// the modulus folds them.
    pub(crate) const ADLER_BLOCK: usize = 5552;

    /// The reflected CRC-32 polynomial of PNG chunks.
    pub(crate) const CRC_POLYNOMIAL: u32 = 0xedb8_8320;

    /// The CRC-32 table over [`CRC_POLYNOMIAL`].
    pub(crate) const CRC_TABLE: [u32; 256] = crc_table();
}

pub(crate) mod protocol {
    use wasm_direct_core::primitive::ShortPrimitive;

    /// The argument file in `RUN`.
    pub const ARGS_FILE: &str = "polydoom.args";
    /// The input ring file in `RUN`.
    pub const INPUT_FILE: &str = "input";
    /// The frame file in `RUN`.
    pub const FRAME_FILE: &str = "frame";

    /// Frame width in pixels.
    pub const SCREEN_WIDTH: usize = 320;
    /// Frame height in pixels.
    pub const SCREEN_HEIGHT: usize = 200;
    /// Pixels of one frame.
    pub const SCREEN_PIXELS: usize = SCREEN_WIDTH * SCREEN_HEIGHT;

    /// Words of the input ring.
    pub const INPUT_RING: u32 = 256;

    /// Input word flag of a key release.
    pub const INPUT_RELEASE: u16 = 0x8000;

    /// Bytes of `RUN/input`: the write count and the ring.
    pub const INPUT_BYTES: usize = 4 + INPUT_RING.to_usize() * 2;

    /// 256 RGBA8 palette entries.
    pub const PALETTE_BYTES: usize = 256 * 4;

    /// Offset of the frame sequence word.
    pub const FRAME_SEQ: usize = 0;
    /// Offset of the frame gametic word.
    pub const FRAME_GAMETIC: usize = 4;
    /// Offset of the palette.
    pub const FRAME_PALETTE: usize = 8;
    /// Offset of the palette indices.
    pub const FRAME_INDICES: usize = FRAME_PALETTE + PALETTE_BYTES;
    /// Bytes of one frame image.
    pub const FRAME_BYTES: usize = FRAME_INDICES + SCREEN_PIXELS;
    /// Offset of the end word of a watched run.
    pub const FRAME_END: usize = FRAME_BYTES;
    /// Bytes of `RUN/frame` with the end word.
    pub const FRAME_FILE_BYTES: usize = FRAME_END + 4;
}
