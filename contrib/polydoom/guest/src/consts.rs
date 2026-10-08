//! Every constant this crate defines.

/// The engine's savegame directory in `RUN` (`<configdir>/.savegame/`,
/// configdir `.`).
pub(crate) const SAVE_DIR: &str = ".savegame/";

/// The savegame slots of the load and save menus.
pub(crate) const SAVE_SLOTS: u32 = 8;

/// The longest pause between two frames, one tic.
pub(crate) const TIC_MS: i64 = 29;

/// The pause between two reads of a watched `DIR/frame`.
pub(crate) const WATCH_POLL_MS: u64 = 8;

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
