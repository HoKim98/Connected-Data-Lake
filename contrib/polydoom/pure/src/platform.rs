//! The engine's platform over the mailbox: pure memory operations only.
//!
//! DOOM calls these methods from inside the tic and render halves. The clock
//! is virtual: `sleep_ms` moves it forward, and each frame pulls it up to the
//! mailbox `clock_ms`. Keys come straight from the mailbox input ring, frames
//! land in the mailbox frame fields, and console text goes to the mailbox
//! console, with an overflow buffer that holds text until the console has room.

use alloc::vec::Vec;

use polydoom_engine::{DoomPlatform, GameState};
use wasm_direct_core::primitive::{
    SignedPrimitive, SplitPrimitive, UnsignedPrimitive,
};

use crate::{
    mailbox::{INPUT_MOUSE, Mailbox, OFF_FRAME_SEQ},
    protocol::{FRAME_INDICES, FRAME_PALETTE, INPUT_RELEASE, SCREEN_PIXELS},
};

/// Writes one 320x200 indexed frame and its palette into a `RUN/frame`
/// image: RGBA8 palette entries at `FRAME_PALETTE`, the indices at
/// `FRAME_INDICES`. `palette` holds `0x00RRGGBB` values with gamma applied.
///
/// # Safety
///
/// `indices` covers 64000 bytes, `palette` 256 entries and `frame` the
/// 65032-byte frame image.
unsafe fn blit(indices: *const u8, palette: *const u32, frame: *mut u8) {
    for entry in 0..256 {
        let rgb = unsafe { *palette.add(entry) };
        let [blue, green, red, _] = rgb.to_le_bytes();
        let out = unsafe { frame.add(FRAME_PALETTE + entry * 4) };
        unsafe {
            *out = red;
            *out.add(1) = green;
            *out.add(2) = blue;
            *out.add(3) = 0xff;
        }
    }
    unsafe {
        ::core::ptr::copy_nonoverlapping(
            indices,
            frame.add(FRAME_INDICES),
            SCREEN_PIXELS,
        );
    }
}

/// [`DoomPlatform`] over a mailbox.
pub struct GuestPlatform {
    mailbox: *mut Mailbox,
    /// The millisecond clock DOOM reads.
    pub now_ms: u32,
    /// The first reading DOOM took, which the engine keeps as its time base.
    pub base_ms: Option<u32>,
    /// `(clock_ms, now_ms)` at the first frame: maps the mailbox clock onto
    /// the virtual clock, so the engine clock continues from where start-up
    /// left it.
    pub anchor: Option<(u32, u32)>,
    /// A frame arrived since the last frame publication.
    pub dirty: bool,
    /// Console text waiting for room in the mailbox console.
    pub overflow: Vec<u8>,
    /// Mouse buttons and motion gathered from mouse input words since the
    /// engine last asked: `(buttons, dx, dy, pending)`.
    pub mouse: (i32, i32, i32, bool),
}

impl GuestPlatform {
    /// A platform over `mailbox`, its virtual clock at 1 ms.
    #[inline]
    pub const fn new(mailbox: *mut Mailbox) -> Self {
        Self {
            mailbox,
            now_ms: 1,
            base_ms: None,
            anchor: None,
            dirty: false,
            overflow: Vec::new(),
            mouse: (0, 0, 0, false),
        }
    }

    /// The guest platform inside a game state the guest built.
    #[inline]
    pub fn of(state: &mut GameState) -> &mut Self {
        let platform: *mut dyn DoomPlatform = &mut *state.io.platform;
        // SAFETY: `polydoom_boot` builds every game state with a
        // `GuestPlatform`.
        unsafe { &mut *platform.cast::<Self>() }
    }

    /// The mailbox the platform writes.
    #[inline]
    const fn mailbox(&mut self) -> &mut Mailbox {
        // SAFETY: the backend keeps the mailbox alive for the whole run.
        unsafe { &mut *self.mailbox }
    }

    /// Starts one frame: pulls the virtual clock up to the mailbox clock and
    /// moves waiting console text into the mailbox console.
    #[inline]
    pub fn begin_frame(&mut self) {
        let clock = self.mailbox().clock_ms;
        match self.anchor {
            None => self.anchor = Some((clock, self.now_ms)),
            Some((anchor_clock, anchor_now)) => {
                let wall = i64::from(clock) - i64::from(anchor_clock)
                    + i64::from(anchor_now);
                if wall > i64::from(self.now_ms) {
                    self.now_ms = wall.to_unsigned().low_half();
                }
            }
        }
        self.flush_overflow();
    }

    /// DOOM's own tic count for the current clock, as `I_GetTime` computes
    /// it.
    #[inline]
    pub fn engine_tics(&self) -> i32 {
        let base = self.base_ms.unwrap_or(self.now_ms);
        (self.now_ms.wrapping_sub(base).wrapping_mul(35) / 1000).to_signed()
    }

    /// The mailbox clock reading at which DOOM's next tic falls due, once the
    /// first frame anchored the clocks.
    #[inline]
    pub fn next_tic_clock_ms(&self) -> Option<i64> {
        let (anchor_clock, anchor_now) = self.anchor?;
        let base = self.base_ms.unwrap_or(self.now_ms);
        let next_tic = i64::from(self.engine_tics()) + 1;
        let target = i64::from(base) + (next_tic * 1000 + 34) / 35;
        Some(target - i64::from(anchor_now) + i64::from(anchor_clock))
    }

    /// Appends console text, keeping the order across the overflow buffer.
    #[inline]
    pub fn console(&mut self, text: &[u8]) {
        if self.overflow.is_empty() {
            let taken = self.mailbox().console_append(text);
            self.overflow.extend_from_slice(&text[taken..]);
        } else {
            self.overflow.extend_from_slice(text);
        }
    }

    /// Moves as much waiting text as fits into the mailbox console.
    #[inline]
    pub fn flush_overflow(&mut self) {
        if self.overflow.is_empty() {
            return;
        }
        let pending = ::core::mem::take(&mut self.overflow);
        let taken = self.mailbox().console_append(&pending);
        self.overflow = pending;
        let rest = self.overflow.len() - taken;
        self.overflow.copy_within(taken.., 0);
        self.overflow.truncate(rest);
    }
}

impl DoomPlatform for GuestPlatform {
    #[inline]
    fn init(&mut self, _resx: i32, _resy: i32) {}

    /// `draw_indexed_frame` takes every frame, so the scaled frame stays
    /// unused.
    #[inline]
    fn draw_frame(&mut self, _frame: &[u32]) {}

    #[inline]
    fn draw_indexed_frame(
        &mut self,
        indices: &[u8],
        palette: &[u32; 256],
    ) -> bool {
        if indices.len() < SCREEN_PIXELS {
            return false;
        }
        let frame = unsafe { self.mailbox.cast::<u8>().add(OFF_FRAME_SEQ) };
        unsafe { blit(indices.as_ptr(), palette.as_ptr(), frame) };
        self.dirty = true;
        true
    }

    #[inline]
    fn sleep_ms(&mut self, ms: u32) {
        self.now_ms = self.now_ms.wrapping_add(ms.max(1));
    }

    #[inline]
    fn get_ticks_ms(&mut self) -> u32 {
        let now = self.now_ms;
        self.base_ms.get_or_insert(now);
        now
    }

    /// Key words go to DOOM; mouse words gather into
    /// [`GuestPlatform::mouse`].
    #[inline]
    fn get_key(&mut self) -> Option<(bool, u8)> {
        loop {
            let word = self.mailbox().pop_word()?;
            if word & INPUT_MOUSE == 0 {
                return Some((word & INPUT_RELEASE == 0, word.low_half()));
            }
            let step = i32::from(((word & 0x3ff) << 6).to_signed() >> 6);
            self.mouse.0 = i32::from(word >> 10 & 7);
            if word & 0x2000 == 0 {
                self.mouse.1 += step;
            } else {
                self.mouse.2 += step;
            }
            self.mouse.3 = true;
        }
    }

    #[inline]
    fn get_mouse(&mut self) -> Option<(i32, i32, i32)> {
        let (buttons, dx, dy, pending) = self.mouse;
        if !pending {
            return None;
        }
        self.mouse = (buttons, 0, 0, false);
        Some((buttons, dx, dy))
    }

    #[inline]
    fn set_window_title(&mut self, title: &str) {
        self.console(b"polydoom: title ");
        self.console(title.as_bytes());
        self.console(b"\n");
    }

    #[inline]
    fn print(&mut self, message: &str) {
        self.console(message.as_bytes());
    }

    #[inline]
    fn eprint(&mut self, message: &str) {
        self.console(message.as_bytes());
    }

    /// The engine's process exit. The engine ends a run through
    /// `quit_requested`, which the tic entry turns into status 1, so this
    /// hook stays idle; a call ends the machine with a trap.
    #[inline]
    fn quit(&mut self) -> ! {
        panic!("DOOM quit")
    }
}
