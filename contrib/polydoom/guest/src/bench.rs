//! The work `polydoom/bench`: the three polydoom workloads timed inside the
//! guest, so every runtime lane (polytime AOT, Wasmtime, polytime JIT) runs
//! the same bytecode through the same pure entries.
//!
//! - W0 boot: `polydoom_boot` once over the preloaded IWAD
//!   (`init_game_state` + `doomgeneric_create`), timed alone. The IWAD read
//!   from `RUN` is timed on its own line.
//! - W1 fixed (`-polydoom-bench w1`): the arguments of `RUN/polydoom.args`
//!   (`-iwad doom1.wad -warp 1 1 -skill 3`), no input, `polydoom_frame` per
//!   step with the mailbox clock moved to the next tic boundary, so every step
//!   runs one tic and renders it (DOOM's `-singletics` mode). The run ends
//!   2100 tics past the boot gametic (`-polydoom-tics N` sets another count).
//! - W2 timedemo (`-polydoom-bench w2`): `-timedemo demo1` to its end. The
//!   mailbox clock holds still while the demo runs (a timedemo runs one tic
//!   per frame), and right before the last frame it takes the wall time the
//!   loop spent, so DOOM's own `timed N gametics in M realtics` line counts
//!   real time.
//!
//! The timed region holds the frame entries and the clock arithmetic alone:
//! console text, the frame file and every other host call come after it.
//! The final frame lands in `RUN/w1-final.frame` or `RUN/w2-final.frame`
//! in the `RUN/frame` layout (65032 bytes).

use alloc::{string::String, vec::Vec};

use wasm_direct_core::{
    error::{Error, ErrorKind},
    export,
    fs::{self, File},
    path::PathBuf,
    print,
    result::Result,
};

use crate::{
    args::{Launch, DEFAULT_ARGS},
    booted, drain_all_console,
    mailbox::{Mailbox, STATUS_RUNNING},
    platform::GuestPlatform,
    boot_marked, frame_marked,
    protocol::ARGS_FILE,
    timedemo_ends, RawFile,
};

/// W1 runs this many tics unless `-polydoom-tics N` names another count.
const W1_TICS: u32 = 2100;

/// Wall clock in microseconds.
async fn wall_us() -> Result<i64> {
    Ok(crate::wall_ns().await? / 1_000)
}

/// The workload `-polydoom-bench` names, and the argument text DOOM reads
/// with the two bench tokens taken out.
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

/// Writes the 65032-byte frame image into `RUN/<name>` and closes it.
async fn save_frame(name: &str, image: &[u8]) -> Result<()> {
    let path = PathBuf::try_from(name)?;
    let file: RawFile = File::create(&path, false).await?.forget();
    let written = file.write_to(0, image).await;
    let closed = file.close().await;
    written?;
    closed?;
    Ok(())
}

#[export(namespace = "polydoom", name = "bench")]
pub async fn bench() -> Result<()> {
    // Arguments.
    let text = match fs::read(&PathBuf::try_from(ARGS_FILE)?).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::from(DEFAULT_ARGS),
    };
    let (mode, doom_text) = split_mode(&text);
    let mode = mode.unwrap_or_else(|| String::from("w1"));
    let w2 = mode.eq_ignore_ascii_case("w2");
    let launch = Launch::parse(&doom_text);
    print::println!("polydoom-bench: mode {} args [{}]", mode, doom_text);

    // The IWAD, read once; PWADs and demo files staged for boot.
    let mut wad: Vec<u8> = Vec::new();
    let read_start = wall_us().await?;
    for (index, name) in launch.preload.iter().enumerate() {
        match fs::read(&PathBuf::try_from(name.as_str())?).await {
            Ok(data) => {
                if index == 0 {
                    wad = data;
                } else {
                    crate::memfs::stage(name, data);
                }
            }
            Err(error) if index == 0 => {
                print::println!("polydoom-bench: IWAD {} failed to load ({})", name, error);
                return Err(error);
            }
            Err(_) => print::println!("polydoom-bench: {} stays unloaded, DOOM reads the lump", name),
        }
    }
    let read_us = wall_us().await? - read_start;

    // The mailbox.
    let args = doom_text.into_bytes();
    let mut mailbox = Mailbox::new_boxed();
    mailbox.wad_ptr = wad.as_ptr() as usize as u32;
    mailbox.wad_len = wad.len() as u32;
    mailbox.args_ptr = args.as_ptr() as usize as u32;
    mailbox.args_len = args.len() as u32;
    let w1_tics = launch.tic_limit.filter(|&limit| limit > 0).map_or(W1_TICS, |limit| limit as u32);
    mailbox.clock_ms = 0;
    let mailbox_ptr: *mut Mailbox = &mut *mailbox;

    // W0: boot.
    let boot_start = wall_us().await?;
    let boot = boot_marked(mailbox_ptr);
    let boot_us = wall_us().await? - boot_start;
    drain_all_console(&mut mailbox).await;
    print::println!(
        "polydoom-bench: w0 wad_bytes {} wad_read_us {} boot_us {} boot {}",
        wad.len(),
        read_us,
        boot_us,
        boot
    );
    if boot != 0 {
        return Err(Error::from_kind(ErrorKind::InvalidData));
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
            let ends = booted(mailbox_ptr).is_some_and(|state| timedemo_ends(state));
            if ends {
                let spent_ms = (wall_us().await? - loop_start) / 1000;
                mailbox.clock_ms = spent_ms as u32;
            }
            let status = frame_marked(mailbox_ptr) as u32;
            steps += 1;
            if status != STATUS_RUNNING {
                break status;
            }
        }
    } else {
        loop {
            let next = booted(mailbox_ptr).and_then(|state| GuestPlatform::of(state).next_tic_clock_ms());
            if let Some(next) = next {
                if next > i64::from(mailbox.clock_ms) {
                    mailbox.clock_ms = next as u32;
                }
            }
            let status = frame_marked(mailbox_ptr) as u32;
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
    print::println!(
        "polydoom-bench: {} steps {} tics {} first_gametic {} last_gametic {} loop_us {} status {}",
        label,
        steps,
        tics,
        first_gametic,
        last_gametic,
        loop_us,
        status
    );
    let name = if w2 { "w2-final.frame" } else { "w1-final.frame" };
    let saved = save_frame(name, mailbox.frame_image()).await;
    print::println!(
        "polydoom-bench: frame {} seq {} gametic {} saved {}",
        name,
        mailbox.frame_seq,
        mailbox.frame_tic,
        saved.is_ok()
    );
    drop(wad);
    drop(args);
    saved
}
