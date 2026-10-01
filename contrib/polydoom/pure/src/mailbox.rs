//! The mailbox: one `#[repr(C)]` block in guest linear memory that every
//! polydoom backend (CPU async work, emulated PE, real PE) shares with the
//! guest's pure entries `polydoom_boot`, `polydoom_frame`, `polydoom_tic` and
//! `polydoom_render`.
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
//! | 20 | `tic_limit` u32, 0 = unlimited | backend, or guest from `-polydoom-tics` |
//! | 24 | `gametic` u32 | guest |
//! | 28 | `wad_ptr` u32, `wad_len` u32 (32): IWAD bytes in linear memory | backend |
//! | 36 | `args_ptr` u32, `args_len` u32 (40): UTF-8 DOOM arguments | backend |
//! | 44 | `input_write` u32 | backend |
//! | 48 | `input_ring` [u16; 256]: low 8 bits key code, bit 15 = release | backend |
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
use core::{alloc::Layout, mem::offset_of};

use wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

use crate::protocol::{FRAME_BYTES, INPUT_BYTES, INPUT_RING};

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
/// The mailbox carries a wrong magic or layout, the IWAD bytes are absent, or
/// a frame entry ran before a successful boot.
pub const STATUS_BOOT_FAILURE: u32 = 3;

pub const INPUT_SLOTS: usize = INPUT_RING.to_usize();
/// Input word flag of a mouse event: bits 10..13 buttons (bit 0 left,
/// bit 1 right, bit 2 middle), bit 13 the axis (0 x, 1 y), bits 0..10 a
/// signed motion step.
pub const INPUT_MOUSE: u16 = 0x4000;
pub const PALETTE_BYTES: usize = 256 * 4;
pub const PIXEL_BYTES: usize = 320 * 200;
pub const CONSOLE_BYTES: usize = 4096;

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
    pub frame_pixels: [u8; PIXEL_BYTES],
    pub console_len: u32,
    pub console: [u8; CONSOLE_BYTES],
}

pub const MAILBOX_BYTES: usize = size_of::<Mailbox>();
pub const MAILBOX_ALIGN: usize = align_of::<Mailbox>();

pub const OFF_MAGIC: usize = offset_of!(Mailbox, magic);
pub const OFF_LAYOUT: usize = offset_of!(Mailbox, layout);
pub const OFF_STATE: usize = offset_of!(Mailbox, state);
pub const OFF_STATUS: usize = offset_of!(Mailbox, status);
pub const OFF_CLOCK_MS: usize = offset_of!(Mailbox, clock_ms);
pub const OFF_TIC_LIMIT: usize = offset_of!(Mailbox, tic_limit);
pub const OFF_GAMETIC: usize = offset_of!(Mailbox, gametic);
pub const OFF_WAD_PTR: usize = offset_of!(Mailbox, wad_ptr);
pub const OFF_WAD_LEN: usize = offset_of!(Mailbox, wad_len);
pub const OFF_ARGS_PTR: usize = offset_of!(Mailbox, args_ptr);
pub const OFF_ARGS_LEN: usize = offset_of!(Mailbox, args_len);
pub const OFF_INPUT_WRITE: usize = offset_of!(Mailbox, input_write);
pub const OFF_INPUT_RING: usize = offset_of!(Mailbox, input_ring);
pub const OFF_INPUT_READ: usize = offset_of!(Mailbox, input_read);
pub const OFF_FRAME_SEQ: usize = offset_of!(Mailbox, frame_seq);
pub const OFF_FRAME_TIC: usize = offset_of!(Mailbox, frame_tic);
pub const OFF_FRAME_PALETTE: usize = offset_of!(Mailbox, frame_palette);
pub const OFF_FRAME_PIXELS: usize = offset_of!(Mailbox, frame_pixels);
pub const OFF_CONSOLE_LEN: usize = offset_of!(Mailbox, console_len);
pub const OFF_CONSOLE: usize = offset_of!(Mailbox, console);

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

    /// Takes the oldest pending key event: `(pressed, key code)`.
    #[inline]
    pub fn pop_key(&mut self) -> Option<(bool, u8)> {
        self.catch_up();
        if self.input_read == self.input_write {
            return None;
        }
        let event = self.input_ring[self.input_read.to_usize() % INPUT_SLOTS];
        self.input_read = self.input_read.wrapping_add(1);
        Some((event & 0x8000 == 0, event.low_half()))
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

    /// The key code of the oldest pending press, leaving the ring as it
    /// stands.
    #[inline]
    pub fn first_pending_press(&mut self) -> Option<u8> {
        self.catch_up();
        let mut read = self.input_read;
        while read != self.input_write {
            let event = self.input_ring[read.to_usize() % INPUT_SLOTS];
            if event & (0x8000 | INPUT_MOUSE) == 0 {
                return Some(event.low_half());
            }
            read = read.wrapping_add(1);
        }
        None
    }
}
