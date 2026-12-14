//! The work `polydoom/bench`: the three polydoom workloads timed inside the
//! guest, so every runtime lane (polytime AOT, Wasmtime, polytime JIT) runs
//! the same bytecode through the same pure entries.
//!
//! - W0 boot: `polydoom_boot` once over the preloaded IWAD (`init_game_state` +
//!   `doomgeneric_create`), timed alone. The IWAD read from the store is timed
//!   on its own line.
//! - W1 fixed (`-polydoom-bench w1`): the argument text on standard input
//!   (`-iwad doom1.wad -warp 1 1 -skill 3`), no input, `polydoom_frame` per
//!   step with the mailbox clock moved to the next tic boundary, so every step
//!   runs one tic and renders it (DOOM's `-singletics` mode). The run ends 2100
//!   tics past the boot gametic (`-polydoom-tics N` sets another count).
//! - W2 timedemo (`-polydoom-bench w2`): `-timedemo demo1` to its end, with the
//!   mailbox clock on the wall clock since boot every step, as the native bench
//!   and the unpaced `polydoom/play` set it, so DOOM's own `timed N gametics in
//!   M realtics` line counts real time.
//!
//! The timed region holds the frame entries and the clock arithmetic (W2
//! adds one wall clock reading per step): console text, the store and every
//! other host call come after it. The result lines `polydoom-bench: w0
//! ...` and `polydoom-bench: w1|w2 ...` go to stdout, and the final frame
//! image (65032 bytes) lands in the store file `w1-final.frame` or
//! `w2-final.frame` (`-polydoom-store DIR`, default the run directory).

use alloc::{format, string::String, vec::Vec};

use polydoom_pure::W1_TICS;
use wasm_direct_core::{
    error::bail,
    export,
    primitive::{SignedPrimitive, SplitPrimitive, U64Primitive},
    print::STDOUT,
    result::Result,
    tracing::info,
};
use wasm_direct_fs::{filesystem::Filesystem, writer::Writer};

use crate::{
    args::Launch,
    booted, drain_all_console,
    mailbox::{Mailbox, STATUS_RUNNING},
    platform::GuestPlatform,
    polydoom_boot, polydoom_frame, preload, read_args,
    screen::Options,
    wall_ns,
};

/// Wall clock in microseconds.
async fn wall_us() -> Result<i64> {
    Ok(wall_ns().await? / 1_000)
}

/// The workload `-polydoom-bench` names, and the argument text DOOM reads
/// with the two bench tokens taken out.
#[inline]
fn split_mode(text: &str) -> (Option<String>, String) {
    let mut mode = None;
    let mut rest: Vec<&str> = Vec::new();
    let mut tokens = text.split_whitespace();
    while let Some(token) = tokens.next() {
        if token.eq_ignore_ascii_case("-polydoom-bench") {
            mode = tokens.next().map(String::from);
        } else {
            rest.push(token);
        }
    }
    (mode, rest.join(" "))
}

/// The work `polydoom/bench`: W0, then W1 or W2 as `-polydoom-bench`
/// names it, with the result lines on stdout and the final frame in the
/// store.
#[export(namespace = "polydoom", name = "bench")]
pub async fn bench() -> Result<()> {
    // Arguments.
    let text = read_args().await?;
    let options = Options::parse(&text);
    let store = Filesystem::new(&options.store);
    let (mode, doom_text) = split_mode(&text);
    let mode = mode.unwrap_or_else(|| String::from("w1"));
    let w2 = mode.eq_ignore_ascii_case("w2");
    let launch = Launch::parse(&doom_text);
    info!("polydoom-bench: mode {mode} args [{doom_text}]");

    // The IWAD, read once; PWADs and demo files staged for boot.
    let read_start = wall_us().await?;
    let wad = preload(&store, &launch.preload).await?;
    let read_us = wall_us().await? - read_start;

    // The mailbox.
    let args = doom_text.into_bytes();
    let mut mailbox = Mailbox::new_boxed();
    mailbox.wad_ptr = wad.as_ptr().expose_provenance().to_u64().low_half();
    mailbox.wad_len = wad.len().to_u64().low_half();
    mailbox.args_ptr = args.as_ptr().expose_provenance().to_u64().low_half();
    mailbox.args_len = args.len().to_u64().low_half();
    let w1_tics = launch
        .tic_limit
        .filter(|&limit| limit > 0)
        .map_or(W1_TICS, |limit| limit.to_unsigned());
    mailbox.clock_ms = 0;
    let mailbox_ptr: *mut Mailbox = &mut *mailbox;

    // W0: boot.
    let boot_start = wall_us().await?;
    let boot = polydoom_boot(mailbox_ptr);
    let boot_us = wall_us().await? - boot_start;
    drain_all_console(&mut mailbox).await;
    let line = format!(
        "polydoom-bench: w0 wad_bytes {} wad_read_us {read_us} boot_us \
         {boot_us} boot {boot}\n",
        wad.len()
    );
    STDOUT.write(line.as_bytes()).await?;
    if boot != 0 {
        bail!(InvalidData);
    }

    // W1 or W2: the timed frame loop. W1 runs DOOM's `-singletics` mode
    // (one tic per frame, the mode a timedemo sets on its own) for exactly
    // `w1_tics` tics past the boot gametic.
    let first_gametic = mailbox.gametic;
    mailbox.tic_limit = 0;
    if !w2 {
        if let Some(state) = booted(mailbox_ptr) {
            state.game.d_loop.singletics = true;
        }
        mailbox.tic_limit = first_gametic + w1_tics;
    }
    let mut steps: u32 = 0;
    let loop_start = wall_us().await?;
    let status = if w2 {
        loop {
            let since_boot_ms = (wall_us().await? - boot_start) / 1000;
            mailbox.clock_ms = since_boot_ms.to_unsigned().low_half();
            let status = polydoom_frame(mailbox_ptr).to_unsigned();
            steps += 1;
            if status != STATUS_RUNNING {
                break status;
            }
        }
    } else {
        loop {
            let next = booted(mailbox_ptr)
                .and_then(|state| GuestPlatform::of(state).next_tic_clock_ms());
            if let Some(next) = next
                && next > i64::from(mailbox.clock_ms)
            {
                mailbox.clock_ms = next.to_unsigned().low_half();
            }
            let status = polydoom_frame(mailbox_ptr).to_unsigned();
            steps += 1;
            if status != STATUS_RUNNING {
                break status;
            }
        }
    };
    let loop_us = wall_us().await? - loop_start;

    // Results, console text and the final frame, all after the timed region.
    drain_all_console(&mut mailbox).await;
    let last_gametic = mailbox.gametic;
    let tics = last_gametic.wrapping_sub(first_gametic);
    let label = if w2 { "w2" } else { "w1" };
    let line = format!(
        "polydoom-bench: {label} steps {steps} tics {tics} first_gametic \
         {first_gametic} last_gametic {last_gametic} loop_us {loop_us} status \
         {status}\n"
    );
    STDOUT.write(line.as_bytes()).await?;
    let name = if w2 {
        "w2-final.frame"
    } else {
        "w1-final.frame"
    };
    let saved = Writer::new(store.root())
        .write(name, mailbox.frame_image())
        .await
        .map(drop);
    info!(
        "polydoom-bench: frame {name} seq {} gametic {} saved {}",
        mailbox.frame_seq,
        mailbox.frame_tic,
        saved.is_ok()
    );
    drop(wad);
    drop(args);
    saved
}
