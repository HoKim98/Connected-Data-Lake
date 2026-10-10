//! The link protocol the game shares with its presenter (polydoom-viewer,
//! a `-polydoom-watch` guest) over one unix-domain stream socket: the
//! presenter listens, the game connects with `-polydoom-link PATH`.
//! Integers are little-endian.
//!
//! - Game to presenter, once per loop step: a `u32` length, 0 or
//!   [`FRAME_BYTES`], then that many bytes of the frame image: `u32` sequence,
//!   `u32` gametic, 256 RGBA8 palette entries, then 320x200 palette indices row
//!   by row.
//! - Presenter to game, one answer per message: a `u32` word count, then that
//!   many `u16` input events. A key event keeps the DOOM key code in its low 8
//!   bits, and bit 15 ([`INPUT_RELEASE`]) marks a release; a mouse event sets
//!   `INPUT_MOUSE` (`crate::mailbox`).
//! - The game closes the socket when its run ends.
//!
//! The mailbox (`crate::mailbox`) holds the frame image verbatim, and the
//! game appends each answer's events to the mailbox input ring.

pub use crate::consts::protocol::{
    FRAME_BYTES, FRAME_GAMETIC, FRAME_INDICES, FRAME_PALETTE, FRAME_SEQ,
    INPUT_RELEASE, INPUT_RING, PALETTE_BYTES, SCREEN_HEIGHT, SCREEN_PIXELS,
    SCREEN_WIDTH,
};
