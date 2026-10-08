//! The host-free layer of polydoom: the mailbox every backend shares with the
//! guest, the run directory file protocol, the engine seams (arguments,
//! in-memory file system, platform), the bodies of the four entries, the DOOM
//! key codes every input source maps onto and the PNG encoder of the shot
//! writers.
//!
//! Everything here touches memory alone. The polyasm32 guest
//! (`polydoom-guest`) wraps [`boot`], [`tic`], [`render`] and [`frame`] in its
//! `extern "C"` entries, which carry the game state and the argument and IWAD
//! bytes through the mailbox's 32-bit guest pointers. The native tools
//! (`polydoom-bench`, `polydoom-viewer`) import the same modules, and the
//! bench calls the same bodies with native pointers.

#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;

// Constants
mod consts;

// Shared layouts
pub mod mailbox;
pub mod protocol;

// Input
pub mod keys;

// Engine seams
pub mod args;
pub mod memfs;
pub mod platform;

// Shots
pub mod png;

use alloc::{boxed::Box, string::String};

use polydoom_engine::{
    GameState, doomgeneric_create, doomgeneric_render, doomgeneric_tic,
    init_game_state,
};
use wasm_direct_core::primitive::{SignedPrimitive, UnsignedPrimitive};

pub use self::consts::W1_TICS;
use self::{
    args::{DEFAULT_ARGS, DEFAULT_IWAD, Launch},
    mailbox::{
        LAYOUT, MAGIC, Mailbox, STATUS_BOOT_FAILURE, STATUS_QUIT,
        STATUS_RUNNING, STATUS_TIC_LIMIT,
    },
    memfs::{MemFs, Store},
    platform::GuestPlatform,
};

/// Boots DOOM over `mailbox`: serves the IWAD bytes `wad` from memory (plus
/// the files staged with [`memfs::stage`]), parses the argument text `args`
/// (the default arguments when empty), runs `init_game_state` and
/// `doomgeneric_create`, and stores `gametic`. Answers the game state, which
/// lives for the whole run. A wrong magic or layout answers -1 and absent
/// IWAD bytes answer -2, both with `status` 3.
///
/// # Safety
///
/// `mailbox` points to a live, 64-byte aligned mailbox that outlives the
/// game state, and the platform writes it while DOOM runs.
#[inline]
#[expect(
    clippy::mut_from_ref,
    reason = "the game state comes from the leak in `init_game_state`, apart \
from the IWAD bytes, and lives for the whole run"
)]
pub unsafe fn boot(
    mailbox: *mut Mailbox,
    args: &[u8],
    wad: &'static [u8],
) -> Result<&'static mut GameState, i32> {
    // SAFETY: the caller hands a live mailbox; accesses go through the raw
    // pointer, because the platform writes the same block while DOOM starts.
    unsafe {
        if (*mailbox).magic != MAGIC || (*mailbox).layout != LAYOUT {
            (*mailbox).status = STATUS_BOOT_FAILURE;
            return Err(-1);
        }
        (*mailbox).state = 0;
        (*mailbox).status = STATUS_RUNNING;
    }

    let text = if args.is_empty() {
        String::from(DEFAULT_ARGS)
    } else {
        String::from_utf8_lossy(args).into_owned()
    };
    let launch = Launch::parse(&text);
    if let Some(limit) = launch.tic_limit.filter(|&limit| limit > 0) {
        unsafe { (*mailbox).tic_limit = limit.to_unsigned() };
    }

    let mut platform = GuestPlatform::new(mailbox);
    if wad.is_empty() {
        platform.console(b"polydoom: the mailbox carries no IWAD bytes\n");
        unsafe { (*mailbox).status = STATUS_BOOT_FAILURE };
        return Err(-2);
    }
    let mut store = Store::default();
    let iwad = launch.options.iwad.as_deref().unwrap_or(DEFAULT_IWAD);
    store.insert_linear(iwad, wad);
    for (name, data) in memfs::take_staged() {
        store.insert(&name, data);
    }

    let state =
        init_game_state(Box::new(platform), Box::new(MemFs::new(store)));
    doomgeneric_create(state, launch.options);
    let gametic = state.game.d_loop.gametic;
    unsafe { (*mailbox).gametic = gametic.to_unsigned() };
    Ok(state)
}

/// The tic half of a frame: pulls the virtual clock up to `clock_ms` and runs
/// the due game tics and the sound update. A tic in which the engine quit
/// ends the run: a finished timedemo (the engine printed its `timed ...`
/// line) with status 2, every other quit (the quit prompt answered, a
/// `-playdemo` end, a recorded demo written) with status 1. Answers the
/// mailbox `status`.
///
/// # Safety
///
/// `mailbox` is the live mailbox `state` booted over.
#[inline]
pub unsafe fn tic(mailbox: *mut Mailbox, state: &mut GameState) -> u32 {
    let status = unsafe { (*mailbox).status };
    if status != STATUS_RUNNING {
        return status;
    }
    GuestPlatform::of(state).begin_frame();

    doomgeneric_tic(state);
    let gametic = state.game.d_loop.gametic;
    unsafe { (*mailbox).gametic = gametic.to_unsigned() };
    if state.io.i_system.quit_requested {
        let status = if state.game.g_game.timedemo_finished {
            STATUS_TIC_LIMIT
        } else {
            STATUS_QUIT
        };
        unsafe { (*mailbox).status = status };
        return status;
    }
    STATUS_RUNNING
}

/// The render half of a frame: draws the screen, publishes a drawn frame
/// (`frame_tic`, then `frame_seq` + 1), stores `gametic`, and sets status 2
/// once `gametic` reaches a nonzero `tic_limit`. Answers the mailbox `status`.
///
/// # Safety
///
/// `mailbox` is the live mailbox `state` booted over.
#[inline]
pub unsafe fn render(mailbox: *mut Mailbox, state: &mut GameState) -> u32 {
    let status = unsafe { (*mailbox).status };
    if status != STATUS_RUNNING {
        return status;
    }

    doomgeneric_render(state);
    let gametic = state.game.d_loop.gametic;
    let platform = GuestPlatform::of(state);
    unsafe {
        if platform.dirty {
            platform.dirty = false;
            (*mailbox).frame_tic = gametic.to_unsigned();
            (*mailbox).frame_seq = (*mailbox).frame_seq.wrapping_add(1);
        }
        (*mailbox).gametic = gametic.to_unsigned();
        let limit = (*mailbox).tic_limit;
        if limit != 0 && gametic >= limit.to_signed() {
            (*mailbox).status = STATUS_TIC_LIMIT;
        }
        (*mailbox).status
    }
}

/// One DOOM frame: [`tic`], then [`render`] while the run goes on. Answers
/// the mailbox `status`.
///
/// # Safety
///
/// `mailbox` is the live mailbox `state` booted over.
#[inline]
pub unsafe fn frame(mailbox: *mut Mailbox, state: &mut GameState) -> u32 {
    let status = unsafe { tic(mailbox, state) };
    if status != STATUS_RUNNING {
        return status;
    }
    unsafe { render(mailbox, state) }
}
