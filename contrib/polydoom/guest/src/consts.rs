//! Every constant this crate defines.

/// Bytes one read of the argument text on standard input asks for.
pub(crate) const ARGS_CHUNK: u64 = 4096;

/// The store file a headless run (zero windows, zero links) leaves its last
/// frame image in.
pub(crate) const FINAL_FRAME: &str = "final.frame";

/// The engine's savegame directory (`<configdir>/.savegame/`, configdir
/// `.`), a directory of the store.
pub(crate) const SAVE_DIR: &str = ".savegame/";

/// The savegame slots of the load and save menus.
pub(crate) const SAVE_SLOTS: u32 = 8;

/// The wasm-direct-fs root of the store unless `-polydoom-store DIR` names
/// another: the run directory.
pub(crate) const STORE_ROOT: &str = ".";

/// The longest pause between two frames, one tic.
pub(crate) const TIC_MS: i64 = 29;

pub(crate) mod link {
    /// Connections the listening socket of a watch queues.
    pub(crate) const BACKLOG: i32 = 1;

    /// Bytes of the length word of a message and of the count word of an
    /// answer.
    pub(crate) const COUNT_BYTES: usize = 4;

    /// Bytes of one input word of an answer.
    pub(crate) const WORD_BYTES: usize = 2;
}

pub(crate) mod screen {
    use polydoom_pure::protocol::{SCREEN_HEIGHT, SCREEN_WIDTH};
    use wasm_direct_core::primitive::{SplitPrimitive, U64Primitive};

    /// Frame width in pixels.
    pub(crate) const WIDTH: u16 = SCREEN_WIDTH.to_u64().low_half().low_half();

    /// Frame height in pixels.
    pub(crate) const HEIGHT: u16 = SCREEN_HEIGHT.to_u64().low_half().low_half();

    /// Pointer pixels to DOOM mouse units.
    pub const MOUSE_GAIN: i32 = 4;

    /// Milliseconds between statistics events.
    pub const REPORT_MS: i64 = 5000;

    /// The window title.
    pub const TITLE: &str = "polydoom (wasm-direct run)";
}
