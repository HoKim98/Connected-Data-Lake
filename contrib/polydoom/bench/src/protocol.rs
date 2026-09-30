// Copied from guest/src/protocol.rs for the native polydoom-bench executable; the engine calls stay identical.
//! The file protocol between the guest and the viewer. Integers are little-endian.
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
//! The mailbox (`crate::mailbox`) holds both images verbatim, so the CPU
//! work copies `RUN/input` into it and `RUN/frame` out of it.

pub const ARGS_FILE: &str = "polydoom.args";
pub const INPUT_FILE: &str = "input";
pub const FRAME_FILE: &str = "frame";

pub const SCREEN_WIDTH: usize = 320;
pub const SCREEN_HEIGHT: usize = 200;
pub const SCREEN_PIXELS: usize = SCREEN_WIDTH * SCREEN_HEIGHT;

pub const INPUT_RING: u32 = 256;
pub const INPUT_BYTES: usize = 4 + INPUT_RING as usize * 2;

pub const FRAME_SEQ: usize = 0;
pub const FRAME_GAMETIC: usize = 4;
pub const FRAME_PALETTE: usize = 8;
pub const FRAME_INDICES: usize = FRAME_PALETTE + 256 * 4;
pub const FRAME_BYTES: usize = FRAME_INDICES + SCREEN_PIXELS;
