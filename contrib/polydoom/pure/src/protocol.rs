//! The file protocol the guest shares with the viewer. Integers are
//! little-endian.
//!
//! `RUN/input` (516 bytes): `u32` write count, then a ring of 256 `u16`
//! events. An event keeps the DOOM key code in its low 8 bits; bit 15 marks a
//! release. The viewer writes event `n` at slot `n % 256` and then bumps the
//! count.
//!
//! `RUN/frame` (65032 bytes): `u32` sequence, `u32` gametic, 256 RGBA8
//! palette entries, then 320x200 palette indices row by row. The guest writes
//! bytes `4..` first and the sequence last.
//!
//! `RUN/frame` bytes `65032..65036`: the end word of a watched run. It reads
//! 0 (or stays absent) while the run goes on, and the launcher of the run
//! writes a nonzero word once the run ends. A `-polydoom-watch` window closes
//! on a nonzero end word.
//!
//! The mailbox (`crate::mailbox`) holds both images verbatim, so the CPU
//! work copies `RUN/input` into it and `RUN/frame` out of it.

pub use crate::consts::protocol::{
    ARGS_FILE, FRAME_BYTES, FRAME_END, FRAME_FILE, FRAME_FILE_BYTES,
    FRAME_GAMETIC, FRAME_INDICES, FRAME_PALETTE, FRAME_SEQ, INPUT_BYTES,
    INPUT_FILE, INPUT_RELEASE, INPUT_RING, PALETTE_BYTES, SCREEN_HEIGHT,
    SCREEN_PIXELS, SCREEN_WIDTH,
};
