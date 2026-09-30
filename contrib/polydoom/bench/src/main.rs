//! polydoom-bench: the polydoom workloads as a plain x86_64 executable.
//!
//! The executable links `polydoom-engine` directly and drives it through the
//! guest's own mailbox platform (`platform.rs`, `memfs.rs`, `args.rs`,
//! `mailbox.rs`, `protocol.rs`, copied from `guest/src`). The boot, tic and
//! render steps below follow `polydoom_boot`, `polydoom_tic` and
//! `polydoom_render` of `guest/src/lib.rs` call for call: `init_game_state`,
//! `doomgeneric_create` with the same `Options`, then `doomgeneric_tic` and
//! `doomgeneric_render` per step. Native pointers are 64 bits wide, so the
//! executable keeps the game state and the IWAD slice beside the mailbox
//! instead of in its u32 fields.
//!
//! Workloads (one per process run):
//!
//! - `w1`: `-iwad doom1.wad -warp 1 1 -skill 3`, no input, until `gametic`
//!   reaches the tic limit (2100). Every step sets the mailbox clock to the
//!   moment DOOM's next tic falls due, so every step runs exactly one tic
//!   and renders one frame.
//! - `w2`: `-iwad doom1.wad -timedemo demo1` to the demo's end, with the
//!   mailbox clock on the wall clock as the guest's unpaced run sets it; the
//!   console carries DOOM's `timed N gametics in M realtics` line.
//!
//! Both runs time the boot (W0: `init_game_state` + `doomgeneric_create`
//! over the IWAD bytes already in memory) and the step loop with the wall
//! clock. The loop body touches memory alone: console text moves into a
//! memory log, and the frame file and the console file follow the loop.

#![allow(dead_code)]

extern crate alloc;

mod args;
mod mailbox;
mod memfs;
mod platform;
mod protocol;

use std::{io::Write, path::PathBuf, time::Instant};

use polydoom_engine::{
    doomgeneric_create, doomgeneric_render, doomgeneric_tic, init_game_state, GameState,
};

use crate::{
    args::{Launch, DEFAULT_IWAD},
    mailbox::{Mailbox, OFF_FRAME_SEQ, STATUS_QUIT, STATUS_RUNNING, STATUS_TIC_LIMIT},
    memfs::{MemFs, Store},
    platform::GuestPlatform,
    protocol::FRAME_BYTES,
};

/// The demo stream's end marker.
const DEMOMARKER: u8 = 0x80;

const W1_ARGS: &str = "-iwad doom1.wad -warp 1 1 -skill 3";
const W2_ARGS: &str = "-iwad doom1.wad -timedemo demo1";

/// `polydoom_boot` over native memory: parses the arguments, serves the IWAD
/// bytes in place, stages the preloaded extra files, then `init_game_state`
/// and `doomgeneric_create`.
fn boot(mailbox: *mut Mailbox, wad: &'static [u8], launch: Launch) -> &'static mut GameState {
    unsafe {
        (*mailbox).state = 0;
        (*mailbox).status = STATUS_RUNNING;
    }
    if let Some(limit) = launch.tic_limit.filter(|&limit| limit > 0) {
        unsafe { (*mailbox).tic_limit = limit as u32 };
    }
    let platform = GuestPlatform::new(mailbox);
    let mut store = Store::default();
    let iwad = launch.options.iwad.as_deref().unwrap_or(DEFAULT_IWAD);
    store.insert_linear(iwad, wad);
    for (name, data) in memfs::take_staged() {
        store.insert(&name, data);
    }
    let state = init_game_state(Box::new(platform), Box::new(MemFs::new(store)));
    doomgeneric_create(state, launch.options);
    let gametic = state.game.d_loop.gametic;
    unsafe { (*mailbox).gametic = gametic as u32 };
    state
}

/// `polydoom_tic`: clock pull, quit prompt, timedemo end, then the due tics.
fn tic(mailbox: *mut Mailbox, state: &mut GameState) -> u32 {
    let status = unsafe { (*mailbox).status };
    if status != STATUS_RUNNING {
        return status;
    }
    GuestPlatform::of(state).begin_frame();
    if quit_confirmed(state, mailbox) {
        unsafe { (*mailbox).status = STATUS_QUIT };
        return STATUS_QUIT;
    }
    if timedemo_ends(state) {
        report_timedemo(state);
        unsafe { (*mailbox).status = STATUS_TIC_LIMIT };
        return STATUS_TIC_LIMIT;
    }
    doomgeneric_tic(state);
    let gametic = state.game.d_loop.gametic;
    unsafe { (*mailbox).gametic = gametic as u32 };
    STATUS_RUNNING
}

/// `polydoom_render`: draws the screen, publishes a drawn frame and applies
/// the tic limit.
fn render(mailbox: *mut Mailbox, state: &mut GameState) -> u32 {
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
            (*mailbox).frame_tic = gametic as u32;
            (*mailbox).frame_seq = (*mailbox).frame_seq.wrapping_add(1);
        }
        (*mailbox).gametic = gametic as u32;
        let limit = (*mailbox).tic_limit;
        if limit != 0 && gametic >= limit as i32 {
            (*mailbox).status = STATUS_TIC_LIMIT;
        }
        (*mailbox).status
    }
}

/// `polydoom_frame`: the tic half, then the render half while the run goes on.
fn frame(mailbox: *mut Mailbox, state: &mut GameState) -> u32 {
    let status = tic(mailbox, state);
    if status != STATUS_RUNNING {
        return status;
    }
    render(mailbox, state)
}

fn timedemo_ends(state: &GameState) -> bool {
    let g = &state.game.g_game;
    g.timingdemo && g.demoplayback && g.demobuffer.get(g.demo_p) == Some(&DEMOMARKER)
}

fn quit_confirmed(state: &GameState, mailbox: *mut Mailbox) -> bool {
    let menu = &state.ui.m_menu;
    if !(menu.menuactive && menu.message_to_print && menu.message_is_quit_prompt) {
        return false;
    }
    let confirm = state.game.m_controls.key_menu_confirm;
    unsafe { (*mailbox).first_pending_press() }.is_some_and(|key| i32::from(key) == confirm)
}

/// `timed N gametics in M realtics (F fps)`, worded as `G_CheckDemoStatus` words it.
fn report_timedemo(state: &mut GameState) {
    let starttime = state.game.g_game.starttime;
    let gametic = state.game.d_loop.gametic;
    let platform = GuestPlatform::of(state);
    let realtics = platform.engine_tics() - starttime;
    let fps = gametic as f32 * 35.0 / realtics as f32;
    let line = format!("timed {gametic} gametics in {realtics} realtics ({:.6} fps)\n", f64::from(fps));
    platform.console(line.as_bytes());
}

/// Moves the console text into the memory log.
fn drain(mailbox: *mut Mailbox, log: &mut Vec<u8>) {
    unsafe {
        if (*mailbox).console_len != 0 {
            log.extend_from_slice((*mailbox).console_text());
            (*mailbox).console_len = 0;
        }
    }
}

fn drain_all(mailbox: *mut Mailbox, state: &mut GameState, log: &mut Vec<u8>) {
    loop {
        drain(mailbox, log);
        let platform = GuestPlatform::of(state);
        if platform.overflow.is_empty() {
            return;
        }
        platform.flush_overflow();
    }
}

fn ms(duration: std::time::Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let workload = argv.next().unwrap_or_else(|| String::from("w1"));
    let mut wad_path = PathBuf::from("/mnt/build/polydoom/wad/doom1.wad");
    let mut out = PathBuf::from("/mnt/build/polydoom/scratch/bench/native");
    let mut tics: u32 = 2100;
    let mut rep: u32 = 0;
    while let Some(flag) = argv.next() {
        let value = argv.next().unwrap_or_default();
        match flag.as_str() {
            "--wad" => wad_path = PathBuf::from(value),
            "--out" => out = PathBuf::from(value),
            "--tics" => tics = value.parse().unwrap_or(2100),
            "--rep" => rep = value.parse().unwrap_or(0),
            other => {
                eprintln!("polydoom-bench: unknown option {other}");
                std::process::exit(2);
            }
        }
    }
    let (text, timedemo) = match workload.as_str() {
        "w1" => (W1_ARGS, false),
        "w2" => (W2_ARGS, true),
        other => {
            eprintln!("polydoom-bench: workload {other}: w1 or w2");
            std::process::exit(2);
        }
    };

    // The IWAD, read once before any timing; extra preload files (a demo
    // lump file) come from the working directory as the guest reads them from RUN.
    let read_start = Instant::now();
    let wad: &'static [u8] = Vec::leak(std::fs::read(&wad_path).expect("polydoom-bench: IWAD read"));
    let wad_read_ms = ms(read_start.elapsed());
    let launch = Launch::parse(text);
    for name in launch.preload.iter().skip(1) {
        if let Ok(data) = std::fs::read(name) {
            memfs::stage(name, data);
        }
    }

    let mailbox: *mut Mailbox = Box::into_raw(Mailbox::new_boxed());
    let mut log: Vec<u8> = Vec::with_capacity(1 << 16);
    if !timedemo {
        unsafe { (*mailbox).tic_limit = tics };
    }

    // W0: boot.
    let origin = Instant::now();
    unsafe { (*mailbox).clock_ms = 0 };
    let state = boot(mailbox, wad, launch);
    let boot_ms = ms(origin.elapsed());
    drain_all(mailbox, state, &mut log);
    let first_gametic = unsafe { (*mailbox).gametic };

    // W1 / W2: the step loop.
    let mut steps: u64 = 0;
    let loop_start = Instant::now();
    let status = loop {
        let clock = if timedemo {
            origin.elapsed().as_millis() as u32
        } else {
            match GuestPlatform::of(state).next_tic_clock_ms() {
                Some(target) => target as u32,
                None => unsafe { (*mailbox).clock_ms },
            }
        };
        unsafe { (*mailbox).clock_ms = clock };
        let status = frame(mailbox, state);
        steps += 1;
        drain(mailbox, &mut log);
        if status != STATUS_RUNNING {
            break status;
        }
    };
    let loop_ms = ms(loop_start.elapsed());
    drain_all(mailbox, state, &mut log);

    let (gametic, seq, frame_tic) =
        unsafe { ((*mailbox).gametic, (*mailbox).frame_seq, (*mailbox).frame_tic) };
    let tics_run = gametic.saturating_sub(first_gametic);
    let key = if timedemo { "w2" } else { "w1" };

    // Files after the timed region: the final frame and the console log.
    std::fs::create_dir_all(&out).expect("polydoom-bench: output directory");
    let image = unsafe {
        core::slice::from_raw_parts(mailbox.cast::<u8>().add(OFF_FRAME_SEQ), FRAME_BYTES)
    };
    std::fs::write(out.join(format!("{key}-final.frame")), image).expect("polydoom-bench: frame write");
    std::fs::write(out.join(format!("{key}-rep{rep}.console")), &log).expect("polydoom-bench: console write");

    let timed_line = String::from_utf8_lossy(&log)
        .lines()
        .find(|line| line.starts_with("timed "))
        .map(str::to_string)
        .unwrap_or_default();
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(
        stdout,
        "{key} rep={rep} wad_read_ms={wad_read_ms:.3} boot_ms={boot_ms:.3} loop_ms={loop_ms:.3} steps={steps} \
         first_gametic={first_gametic} gametic={gametic} tics={tics_run} ms_per_tic={:.4} tics_per_s={:.2} \
         frame_seq={seq} frame_tic={frame_tic} status={status} timedemo=[{timed_line}]",
        loop_ms / f64::from(tics_run.max(1)),
        f64::from(tics_run) * 1000.0 / loop_ms,
    );
}
