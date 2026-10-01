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
//! `RUN/frame` bytes `65032..65036`: the end word of a watched backend. It
//! reads 0 (or stays absent) while the backend runs; the backend writes
//! `0x100 | status` when its run ends (`0x1ff` on a runner error), and the
//! script that started it writes `0x200 | exit code` when the word still
//! reads 0 after the process exits. A `-polydoom-watch` window closes on a
//! nonzero end word.
//!
//! The mailbox (`crate::mailbox`) holds both images verbatim, so the CPU
//! work copies `RUN/input` into it and `RUN/frame` out of it.

use wasm_direct_core::primitive::ShortPrimitive;

pub const ARGS_FILE: &str = "polydoom.args";
pub const INPUT_FILE: &str = "input";
pub const FRAME_FILE: &str = "frame";

pub const SCREEN_WIDTH: usize = 320;
pub const SCREEN_HEIGHT: usize = 200;
pub const SCREEN_PIXELS: usize = SCREEN_WIDTH * SCREEN_HEIGHT;

pub const INPUT_RING: u32 = 256;
/// Input word flag of a key release.
pub const INPUT_RELEASE: u16 = 0x8000;
pub const INPUT_BYTES: usize = 4 + INPUT_RING.to_usize() * 2;

pub const FRAME_SEQ: usize = 0;
pub const FRAME_GAMETIC: usize = 4;
pub const FRAME_PALETTE: usize = 8;
pub const FRAME_INDICES: usize = FRAME_PALETTE + 256 * 4;
pub const FRAME_BYTES: usize = FRAME_INDICES + SCREEN_PIXELS;
pub const FRAME_END: usize = FRAME_BYTES;
pub const FRAME_FILE_BYTES: usize = FRAME_END + 4;
/// End word of a backend whose run ended: `END_RUN | status`.
pub const END_RUN: u32 = 0x100;
/// End word of a backend that stopped on a runner error.
pub const END_ERROR: u32 = 0x1ff;
