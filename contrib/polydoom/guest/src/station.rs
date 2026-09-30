//! The works `polydoom/pure-*`: the two bench workloads with zero host calls,
//! for a Wasm module whose host seams are closed (the wasm32 lane of a
//! `.poly` container emits every host call as `unreachable`).
//!
//! The host (a Wasmtime embedding) finds [`Station`] in linear memory by its
//! magic, copies the IWAD into the buffer `wad` points at, stores `wad_len`,
//! and drives the works through the `wasm-direct` work ABI. It times each
//! work from outside and reads the mailbox (`mailbox`) afterwards, so the
//! final frame, the console text and the counters all come out of memory.
//!
//! - `pure-boot-w1` / `pure-boot-w2`: W0, `polydoom_boot` over the station's
//!   IWAD with the W1 or W2 arguments.
//! - `pure-loop`: W1 (2100 singletics tics) or W2 (`-timedemo demo1` to its
//!   end) on the booted state, the same loop as `polydoom/bench`. The W2
//!   clock holds still at 0 and takes 1000 ms right before the last frame,
//!   so DOOM's `timed` line carries a placeholder; the host's own timer is
//!   the measurement.
//! - `pure-w1` / `pure-w2`: boot and loop in one work.
//!
//! Station layout (little-endian, 32-bit guest pointers): 0 magic
//! `POLYDOOM-STATION`, 16 layout, 20 wad_capacity, 24 wad_len (host), 28
//! mode, 32 boot, 36 status, 40 steps, 44 first_gametic, 48 last_gametic, 52
//! wad pointer, 56 mailbox pointer.

use wasm_direct_core::{
    error::{Error, ErrorKind},
    export,
    result::Result,
};

use crate::{
    booted,
    mailbox::{Mailbox, LAYOUT, MAGIC, STATUS_RUNNING},
    platform::GuestPlatform,
    boot_marked, frame_marked, timedemo_ends,
};

/// The station layout number the host reads at offset 16.
pub const STATION_LAYOUT: u32 = 1;

/// Bytes the IWAD buffer holds (doom1.wad is 4196020 bytes).
pub const WAD_CAPACITY: usize = 4_456_448;

/// W1 runs this many tics past the boot gametic.
const W1_TICS: u32 = 2100;

const W1_ARGS: &[u8] = b"-iwad doom1.wad -warp 1 1 -skill 3";
const W2_ARGS: &[u8] = b"-iwad doom1.wad -timedemo demo1";

#[repr(C, align(64))]
pub struct WadBuffer(pub [u8; WAD_CAPACITY]);

#[repr(C)]
pub struct Station {
    pub magic: [u8; 16],
    pub layout: u32,
    pub wad_capacity: u32,
    pub wad_len: u32,
    pub mode: u32,
    pub boot: i32,
    pub status: u32,
    pub steps: u32,
    pub first_gametic: u32,
    pub last_gametic: u32,
    pub wad: *mut u8,
    pub mailbox: *mut Mailbox,
}

// SAFETY: one guest thread touches the station, and the host writes it only
// between works.
unsafe impl Sync for Station {}

static mut WAD: WadBuffer = WadBuffer([0; WAD_CAPACITY]);

// SAFETY: every `Mailbox` field is an integer or an integer array.
static mut MAILBOX: Mailbox = unsafe { core::mem::zeroed() };

#[used]
static mut STATION: Station = Station {
    magic: *b"POLYDOOM-STATION",
    layout: STATION_LAYOUT,
    wad_capacity: WAD_CAPACITY as u32,
    wad_len: 0,
    mode: 0,
    boot: -1,
    status: 0,
    steps: 0,
    first_gametic: 0,
    last_gametic: 0,
    wad: (&raw mut WAD).cast::<u8>(),
    mailbox: &raw mut MAILBOX,
};

/// Boots DOOM over the station's IWAD with the W1 (`mode` 1) or W2
/// (`mode` 2) arguments, and answers `polydoom_boot`'s code.
#[inline(never)]
fn pure_boot(mode: u32) -> i32 {
    let station = &raw mut STATION;
    let mailbox = &raw mut MAILBOX;
    let args = if mode == 2 { W2_ARGS } else { W1_ARGS };
    // SAFETY: one guest thread owns the station, the mailbox and the IWAD
    // buffer; the host wrote `wad_len` bytes into the buffer before this work.
    unsafe {
        core::ptr::write_bytes(mailbox, 0, 1);
        (*mailbox).magic = MAGIC;
        (*mailbox).layout = LAYOUT;
        (*mailbox).wad_ptr = (&raw const WAD).cast::<u8>() as usize as u32;
        (*mailbox).wad_len = (*station).wad_len.min(WAD_CAPACITY as u32);
        (*mailbox).args_ptr = args.as_ptr() as usize as u32;
        (*mailbox).args_len = args.len() as u32;
        (*mailbox).clock_ms = 0;
        let boot = boot_marked(mailbox);
        (*station).mode = mode;
        (*station).boot = boot;
        (*station).first_gametic = (*mailbox).gametic;
        boot
    }
}

/// Runs the W1 or W2 loop the last boot chose, the loop of `polydoom/bench`
/// with the wall clock taken out, and answers the final status.
#[inline(never)]
fn pure_loop() -> u32 {
    let station = &raw mut STATION;
    let mailbox = &raw mut MAILBOX;
    // SAFETY: as in `pure_boot`; the boot left a live game state behind.
    unsafe {
        let w2 = (*station).mode == 2;
        let first_gametic = (*mailbox).gametic;
        (*mailbox).tic_limit = 0;
        if !w2 {
            if let Some(state) = booted(mailbox) {
                state.game.d_loop.singletics = true;
            }
            (*mailbox).tic_limit = first_gametic + W1_TICS;
        }
        let mut steps: u32 = 0;
        let status = loop {
            if w2 {
                if booted(mailbox).is_some_and(|state| timedemo_ends(state)) {
                    (*mailbox).clock_ms = 1000;
                }
            } else {
                let next = booted(mailbox).and_then(|state| GuestPlatform::of(state).next_tic_clock_ms());
                if let Some(next) = next {
                    if next > i64::from((*mailbox).clock_ms) {
                        (*mailbox).clock_ms = next as u32;
                    }
                }
            }
            let status = frame_marked(mailbox) as u32;
            steps += 1;
            if status != STATUS_RUNNING {
                break status;
            }
        };
        (*station).steps = steps;
        (*station).first_gametic = first_gametic;
        (*station).last_gametic = (*mailbox).gametic;
        (*station).status = status;
        status
    }
}

fn booted_ok(boot: i32) -> Result<()> {
    if boot == 0 { Ok(()) } else { Err(Error::from_kind(ErrorKind::InvalidData)) }
}

#[export(namespace = "polydoom", name = "pure-boot-w1")]
pub async fn pure_boot_w1() -> Result<()> {
    booted_ok(pure_boot(1))
}

#[export(namespace = "polydoom", name = "pure-boot-w2")]
pub async fn pure_boot_w2() -> Result<()> {
    booted_ok(pure_boot(2))
}

#[export(namespace = "polydoom", name = "pure-loop")]
pub async fn pure_loop_work() -> Result<()> {
    pure_loop();
    Ok(())
}

#[export(namespace = "polydoom", name = "pure-w1")]
pub async fn pure_w1() -> Result<()> {
    booted_ok(pure_boot(1))?;
    pure_loop();
    Ok(())
}

#[export(namespace = "polydoom", name = "pure-w2")]
pub async fn pure_w2() -> Result<()> {
    booted_ok(pure_boot(2))?;
    pure_loop();
    Ok(())
}
