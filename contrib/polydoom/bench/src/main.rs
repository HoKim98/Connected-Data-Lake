//! polydoom-bench: the polydoom workloads as a plain x86_64 executable.
//!
//! The executable links `polydoom-engine` directly and drives it through the
//! guest's own host-free layer, `polydoom-pure`: the mailbox platform, the
//! in-memory file system, the argument parser and the entry bodies
//! [`polydoom_pure::boot`] and [`polydoom_pure::frame`] that the guest's
//! `polydoom_boot` and `polydoom_frame` wrap. Native pointers are 64 bits
//! wide, so the executable keeps the game state and the IWAD slice beside
//! the mailbox instead of in its u32 fields.
//!
//! Workloads (one per process run):
//!
//! - `w1`: `-iwad doom1.wad -warp 1 1 -skill 3`, no input, until `gametic`
//!   reaches the tic limit (2100). Every step sets the mailbox clock to the
//!   moment DOOM's next tic falls due, so every step runs exactly one tic and
//!   renders one frame.
//! - `w2`: `-iwad doom1.wad -timedemo demo1` to the demo's end, with the
//!   mailbox clock on the wall clock as the guest's unpaced run sets it; the
//!   console carries DOOM's `timed N gametics in M realtics` line.
//!
//! Both runs time the boot (W0: `init_game_state` + `doomgeneric_create`
//! over the IWAD bytes already in memory) and the step loop with the wall
//! clock. The loop body touches memory alone: console text moves into a
//! memory log, and the frame file and the console file follow the loop.

mod consts;

use std::{path::PathBuf, process::ExitCode, time::Instant};

use clap::{Parser, ValueEnum};
use polydoom_engine::GameState;
use polydoom_pure::{
    W1_TICS,
    args::Launch,
    mailbox::{Mailbox, OFF_FRAME_SEQ, STATUS_RUNNING},
    memfs,
    platform::GuestPlatform,
    protocol::FRAME_BYTES,
};
use wasm_direct_core::{
    RuntimeBuilder,
    tracing::{error, info},
};

use self::consts::{DEFAULT_OUT, DEFAULT_WAD, W1_ARGS, W2_ARGS};

/// One polydoom workload as a plain x86_64 executable
#[derive(Debug, Parser)]
#[command(args_override_self = true)]
struct Arguments {
    /// The workload this run times
    #[arg(value_enum, default_value_t = Workload::W1)]
    workload: Workload,

    /// The IWAD file
    #[arg(long, value_name = "PATH", default_value = DEFAULT_WAD)]
    wad: PathBuf,

    /// The directory of the final frame and the console log
    #[arg(long, value_name = "PATH", default_value = DEFAULT_OUT)]
    out: PathBuf,

    /// The tic limit of `w1`
    #[arg(long, value_name = "N", default_value_t = W1_TICS)]
    tics: u32,

    /// The repetition index in the console log name
    #[arg(long, value_name = "N", default_value_t = 0)]
    rep: u32,

    /// Log level and export of every event the run records, its result
    /// line among them
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// The workloads of one run.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Workload {
    /// `-warp 1 1 -skill 3` to the tic limit, one tic per step
    W1,
    /// `-timedemo demo1` to the demo's end on the wall clock
    W2,
}

/// Moves the console text into the memory log.
#[inline]
fn drain(mailbox: *mut Mailbox, log: &mut Vec<u8>) {
    unsafe {
        if (*mailbox).console_len != 0 {
            log.extend_from_slice((*mailbox).console_text());
            (*mailbox).console_len = 0;
        }
    }
}

/// Moves every console byte into the memory log, including text still
/// waiting in the platform.
#[inline]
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

/// A duration in milliseconds.
#[inline]
fn ms(duration: std::time::Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn main() -> ExitCode {
    let Arguments {
        workload,
        wad: wad_path,
        out,
        tics,
        rep,
        runtime,
    } = Arguments::parse();
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    let (text, timedemo) = match workload {
        Workload::W1 => (W1_ARGS, false),
        Workload::W2 => (W2_ARGS, true),
    };

    // The IWAD, read once before any timing; extra preload files (a demo
    // lump file) come from the working directory as the guest reads them from
    // RUN.
    let read_start = Instant::now();
    let wad: &'static [u8] =
        Vec::leak(std::fs::read(&wad_path).expect("polydoom-bench: IWAD read"));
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
    // SAFETY: the mailbox stays alive, and in place, for the whole process.
    let state =
        match unsafe { polydoom_pure::boot(mailbox, text.as_bytes(), wad) } {
            Ok(state) => state,
            Err(code) => {
                let mut console = Vec::new();
                drain(mailbox, &mut console);
                error!(
                    "polydoom-bench: boot failed ({code}): {}",
                    String::from_utf8_lossy(&console)
                );
                return ExitCode::FAILURE;
            }
        };
    let boot_ms = ms(origin.elapsed());
    drain_all(mailbox, state, &mut log);
    let first_gametic = unsafe { (*mailbox).gametic };

    // W1 / W2: the step loop.
    let mut steps: u64 = 0;
    let loop_start = Instant::now();
    let status = loop {
        let clock = if timedemo {
            u32::try_from(origin.elapsed().as_millis()).unwrap_or(u32::MAX)
        } else {
            match GuestPlatform::of(state).next_tic_clock_ms() {
                Some(target) => u32::try_from(target).unwrap_or(u32::MAX),
                None => unsafe { (*mailbox).clock_ms },
            }
        };
        unsafe { (*mailbox).clock_ms = clock };
        // SAFETY: `state` booted over this mailbox.
        let status = unsafe { polydoom_pure::frame(mailbox, state) };
        steps += 1;
        drain(mailbox, &mut log);
        if status != STATUS_RUNNING {
            break status;
        }
    };
    let loop_ms = ms(loop_start.elapsed());
    drain_all(mailbox, state, &mut log);

    let (gametic, seq, frame_tic) = unsafe {
        (
            (*mailbox).gametic,
            (*mailbox).frame_seq,
            (*mailbox).frame_tic,
        )
    };
    let tics_run = gametic.saturating_sub(first_gametic);
    let key = if timedemo { "w2" } else { "w1" };

    // Files after the timed region: the final frame and the console log.
    std::fs::create_dir_all(&out).expect("polydoom-bench: output directory");
    let image = unsafe {
        core::slice::from_raw_parts(
            mailbox.cast::<u8>().add(OFF_FRAME_SEQ),
            FRAME_BYTES,
        )
    };
    std::fs::write(out.join(format!("{key}-final.frame")), image)
        .expect("polydoom-bench: frame write");
    std::fs::write(out.join(format!("{key}-rep{rep}.console")), &log)
        .expect("polydoom-bench: console write");

    let timed_line = String::from_utf8_lossy(&log)
        .lines()
        .find(|line| line.starts_with("timed "))
        .map(str::to_string)
        .unwrap_or_default();
    info!(
        "{key} rep={rep} wad_read_ms={wad_read_ms:.3} boot_ms={boot_ms:.3} \
         loop_ms={loop_ms:.3} steps={steps} first_gametic={first_gametic} \
         gametic={gametic} tics={tics_run} ms_per_tic={:.4} \
         tics_per_s={:.2} frame_seq={seq} frame_tic={frame_tic} \
         status={status} timedemo=[{timed_line}]",
        loop_ms / f64::from(tics_run.max(1)),
        f64::from(tics_run) * 1000.0 / loop_ms,
    );
    ExitCode::SUCCESS
}
