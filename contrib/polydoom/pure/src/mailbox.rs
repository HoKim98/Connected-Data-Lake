//! The mailbox: one `#[repr(C)]` block in guest linear memory that the CPU
//! work, the native bench and every offloaded call of the guest's pure entries
//! `polydoom_boot`, `polydoom_frame`, `polydoom_tic` and `polydoom_render`
//! share.
//!
//! All fields are little-endian and naturally aligned; the block starts on a
//! 64-byte boundary and spans [`MAILBOX_BYTES`] = 69696 bytes (1089 x 64).
//!
//! | offset | field | writer |
//! |---|---|---|
//! | 0 | `magic` u32 = [`MAGIC`] (`'P','O','D','M'`) | backend |
//! | 4 | `layout` u32 = [`LAYOUT`] | backend |
//! | 8 | `state` u32, guest pointer to `GameState` once booted | guest |
//! | 12 | `status` u32, see `STATUS_*` | guest |
//! | 16 | `clock_ms` u32, monotonic wall clock | backend |
//! | 20 | `tic_limit` u32, 0 = unlimited | backend, guest (`-polydoom-tics`) |
//! | 24 | `gametic` u32 | guest |
//! | 28 | `wad_ptr` u32, `wad_len` u32 (32): IWAD bytes | backend |
//! | 36 | `args_ptr` u32, `args_len` u32 (40): UTF-8 DOOM arguments | backend |
//! | 44 | `input_write` u32 | backend |
//! | 48 | `input_ring` [u16; 256]: key code, bit 15 = release | backend |
//! | 560 | `input_read` u32 | guest |
//! | 564 | `frame_seq` u32 | guest |
//! | 568 | `frame_tic` u32 | guest |
//! | 572 | `frame_palette` [u8; 1024], RGBA8 | guest |
//! | 1596 | `frame_pixels` [u8; 64000], 320x200 indices | guest |
//! | 65596 | `console_len` u32 | guest appends, backend resets to 0 |
//! | 65600 | `console` [u8; 4096] | guest |
//!
//! Bytes `[564, 65596)` hold exactly the `RUN/frame` image (sequence,
//! gametic, palette, indices), and bytes `[44, 560)` hold exactly the
//! `RUN/input` image (write count, ring), so the CPU work moves both files
//! with one copy each.

use alloc::{
    alloc::{alloc_zeroed, handle_alloc_error},
    boxed::Box,
};
use core::alloc::Layout;

use wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

pub use crate::consts::mailbox::{
    CONSOLE_BYTES, INPUT_MOUSE, INPUT_SLOTS, LAYOUT, MAGIC, MAILBOX_BYTES,
    OFF_FRAME_SEQ, OFF_INPUT_WRITE, STATUS_BOOT_FAILURE, STATUS_QUIT,
    STATUS_RUNNING, STATUS_TIC_LIMIT,
};
use crate::protocol::{
    FRAME_BYTES, INPUT_BYTES, INPUT_RING, PALETTE_BYTES, SCREEN_PIXELS,
};

/// The shared block. Field order and widths follow the table above.
#[repr(C, align(64))]
pub struct Mailbox {
    pub magic: u32,
    pub layout: u32,
    pub state: u32,
    pub status: u32,
    pub clock_ms: u32,
    pub tic_limit: u32,
    pub gametic: u32,
    pub wad_ptr: u32,
    pub wad_len: u32,
    pub args_ptr: u32,
    pub args_len: u32,
    pub input_write: u32,
    pub input_ring: [u16; INPUT_SLOTS],
    pub input_read: u32,
    pub frame_seq: u32,
    pub frame_tic: u32,
    pub frame_palette: [u8; PALETTE_BYTES],
    pub frame_pixels: [u8; SCREEN_PIXELS],
    pub console_len: u32,
    pub console: [u8; CONSOLE_BYTES],
}

impl Mailbox {
    /// A zeroed mailbox on the heap, 64-byte aligned, with `magic` and
    /// `layout` set. The heap keeps the 68 KiB block off the guest stack.
    #[inline]
    pub fn new_boxed() -> Box<Self> {
        let layout = Layout::new::<Mailbox>();
        // SAFETY: every field is an integer or an integer array, so zeroed
        // bytes form a valid `Mailbox`; `Layout::new` carries the alignment.
        let mut mailbox = unsafe {
            let raw = alloc_zeroed(layout).cast::<Self>();
            if raw.is_null() {
                handle_alloc_error(layout);
            }
            Box::from_raw(raw)
        };
        mailbox.magic = MAGIC;
        mailbox.layout = LAYOUT;
        mailbox
    }

    /// The whole block as bytes.
    #[inline]
    pub const fn bytes(&self) -> &[u8] {
        let data = ::core::ptr::from_ref(self).cast::<u8>();
        // SAFETY: `Mailbox` is plain old data, 69696 bytes packed field to
        // field.
        unsafe { ::core::slice::from_raw_parts(data, MAILBOX_BYTES) }
    }

    /// The whole block as mutable bytes.
    #[inline]
    pub const fn bytes_mut(&mut self) -> &mut [u8] {
        let data = ::core::ptr::from_mut(self).cast::<u8>();
        // SAFETY: `Mailbox` is plain old data, 69696 bytes packed field to
        // field.
        unsafe { ::core::slice::from_raw_parts_mut(data, MAILBOX_BYTES) }
    }

    /// The `RUN/frame` image: sequence, gametic, palette, indices.
    #[inline]
    pub fn frame_image(&self) -> &[u8] {
        &self.bytes()[OFF_FRAME_SEQ..OFF_FRAME_SEQ + FRAME_BYTES]
    }

    /// The `RUN/input` image: write count, then the ring.
    #[inline]
    pub fn input_image_mut(&mut self) -> &mut [u8] {
        &mut self.bytes_mut()[OFF_INPUT_WRITE..OFF_INPUT_WRITE + INPUT_BYTES]
    }

    /// The console text the guest appended since the backend last drained it.
    #[inline]
    pub fn console_text(&self) -> &[u8] {
        &self.console[..self.console_len.to_usize().min(CONSOLE_BYTES)]
    }

    /// Appends as much of `text` as the console holds; answers the byte count
    /// taken.
    #[inline]
    pub fn console_append(&mut self, text: &[u8]) -> usize {
        let len = self.console_len.to_usize().min(CONSOLE_BYTES);
        let take = text.len().min(CONSOLE_BYTES - len);
        self.console[len..len + take].copy_from_slice(&text[..take]);
        self.console_len = (len + take).to_u64().low_half();
        take
    }

    /// Moves `input_read` to the oldest event the ring still holds: a ring
    /// that ran more than 256 events ahead keeps its newest 256.
    #[inline]
    fn catch_up(&mut self) {
        if self.input_write.wrapping_sub(self.input_read) > INPUT_RING {
            self.input_read = self.input_write.wrapping_sub(INPUT_RING);
        }
    }

    /// Takes the oldest pending input word (key or mouse).
    #[inline]
    pub fn pop_word(&mut self) -> Option<u16> {
        self.catch_up();
        if self.input_read == self.input_write {
            return None;
        }
        let word = self.input_ring[self.input_read.to_usize() % INPUT_SLOTS];
        self.input_read = self.input_read.wrapping_add(1);
        Some(word)
    }
}
