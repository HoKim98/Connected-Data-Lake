//! DOOM as the wasm-direct work `polydoom/play` on polyasm32.
//!
//! The guest splits into pure entries and one I/O loop.
//!
//! - [`polydoom_boot`], [`polydoom_frame`], [`polydoom_tic`] and
//!   [`polydoom_render`] take a [`Mailbox`] pointer and touch memory alone:
//!   the IWAD comes from the mailbox `wad_ptr`/`wad_len`, keys from its input
//!   ring, the clock from its `clock_ms`, and frames and console text go back
//!   into it. Every backend (this CPU work, an emulated PE, a real RNGD PE)
//!   calls the same bodies; the CPU work calls each one through
//!   `polyasm::property::marker::<Accelerator, arch::Npu, _>`, which marks it
//!   for NPU placement.
//! - The async work [`play`] owns the I/O. It runs in the run directory
//!   `RUN`: it reads `RUN/polydoom.args`, loads the WADs, places them and the
//!   arguments in a mailbox, boots, and then loops: wall clock and `RUN/input`
//!   into the mailbox, one frame, `RUN/frame` and console text out of the
//!   mailbox, files DOOM wrote into `RUN`, and a sleep to the next 1/35 s
//!   boundary (a `-timedemo` run skips the sleep). The loop ends at the quit
//!   prompt, at `-polydoom-tics N` and at the end of a timedemo. With
//!   `-polydoom-split` it calls the two halves in place of the whole frame.
//! - When `DISPLAY` (or `-display HOST:N`) names an X server, [`play`] draws
//!   into an X11 window through its own client ([`x11`]) and reads the keys
//!   and the mouse from it: `wasm-direct run` alone is the whole game, and an
//!   `ssh -Y` login shows it on the player's PC. `-polydoom-files` keeps the
//!   file protocol for polydoom-viewer and headless runs.
//! - `-polydoom-watch DIR` turns [`play`] into a terminal for another
//!   backend: it draws the frames polydoom-rngd (emulated or real RNGD PE)
//!   writes to `DIR/frame` and feeds the window's keys and mouse into the
//!   `DIR/input` ring that backend reads.
//!
//! The engine derives from Doom2Rust (GPL-2.0); see `../engine/README.md`.

#![no_std]
#![feature(type_alias_impl_trait)]
#![cfg_attr(feature = "wasm-arena", allow(internal_features))]
#![cfg_attr(feature = "wasm-arena", feature(core_intrinsics))]

extern crate alloc;

pub mod args;
#[cfg(feature = "wasm-arena")]
pub mod arena;
pub mod bench;
pub mod mailbox;
pub mod memfs;
pub mod platform;
pub mod protocol;
#[cfg(feature = "station")]
pub mod station;
pub mod x11;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::time::Duration;

use polyasm::property::{Accelerator, arch, marker};
use polydoom_engine::{
    doomgeneric_create, doomgeneric_render, doomgeneric_tic, init_game_state, GameState,
};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    export,
    fd::RawFd,
    fs::{self, File, FileOptions},
    path::PathBuf,
    print,
    result::Result,
};

/// An open run file held as a raw descriptor: every path closes it with
/// `close().await` through the host call.
type RawFile = File<RawFd>;

use crate::{
    args::{Launch, DEFAULT_ARGS, DEFAULT_IWAD},
    mailbox::{
        Mailbox, LAYOUT, MAGIC, STATUS_BOOT_FAILURE, STATUS_QUIT, STATUS_RUNNING,
        STATUS_TIC_LIMIT,
    },
    memfs::{MemFs, Store},
    platform::GuestPlatform,
    protocol::{
        ARGS_FILE, FRAME_BYTES, FRAME_END, FRAME_FILE, FRAME_FILE_BYTES, FRAME_GAMETIC, FRAME_SEQ, INPUT_BYTES,
        INPUT_FILE,
    },
};

/// The demo stream's end marker.
const DEMOMARKER: u8 = 0x80;

/// The longest pause between two frames, one tic.
const TIC_MS: i64 = 29;

/// Boots DOOM over the mailbox: serves the IWAD at `wad_ptr`/`wad_len` from
/// memory (plus the files staged with [`memfs::stage`]), parses the
/// arguments at `args_ptr`/`args_len`, runs `init_game_state` and
/// `doomgeneric_create`, and stores the game state pointer in `state`.
/// Answers 0 on success; a wrong magic or layout, or absent IWAD bytes, set
/// `status` to 3 and answer a negative code.
#[inline(never)]
pub extern "C" fn polydoom_boot(mailbox: *mut Mailbox) -> i32 {
    if mailbox.is_null() {
        return -1;
    }
    // SAFETY: the backend hands a live, 64-byte aligned mailbox. Accesses go
    // through the raw pointer, because the platform writes the same block
    // while DOOM starts.
    unsafe {
        if (*mailbox).magic != MAGIC || (*mailbox).layout != LAYOUT {
            (*mailbox).status = STATUS_BOOT_FAILURE;
            return -1;
        }
        (*mailbox).state = 0;
        (*mailbox).status = STATUS_RUNNING;
    }

    let (args_ptr, args_len, wad_ptr, wad_len) = unsafe {
        (
            (*mailbox).args_ptr as usize as *const u8,
            (*mailbox).args_len as usize,
            (*mailbox).wad_ptr as usize as *const u8,
            (*mailbox).wad_len as usize,
        )
    };
    let text = if args_len == 0 {
        String::from(DEFAULT_ARGS)
    } else {
        // SAFETY: the backend placed `args_len` argument bytes at `args_ptr`.
        let bytes = unsafe { core::slice::from_raw_parts(args_ptr, args_len) };
        String::from_utf8_lossy(bytes).into_owned()
    };
    let launch = Launch::parse(&text);
    if let Some(limit) = launch.tic_limit.filter(|&limit| limit > 0) {
        unsafe { (*mailbox).tic_limit = limit as u32 };
    }

    let mut platform = GuestPlatform::new(mailbox);
    if wad_len == 0 {
        platform.console(b"polydoom: the mailbox carries no IWAD bytes\n");
        unsafe { (*mailbox).status = STATUS_BOOT_FAILURE };
        return -2;
    }
    let mut store = Store::default();
    // SAFETY: the backend keeps the IWAD bytes in place for the whole run.
    let wad: &'static [u8] = unsafe { core::slice::from_raw_parts(wad_ptr, wad_len) };
    let iwad = launch.options.iwad.as_deref().unwrap_or(DEFAULT_IWAD);
    store.insert_linear(iwad, wad);
    for (name, data) in memfs::take_staged() {
        store.insert(&name, data);
    }

    let state = init_game_state(Box::new(platform), Box::new(MemFs::new(store)));
    doomgeneric_create(state, launch.options);
    let gametic = state.game.d_loop.gametic;
    unsafe {
        (*mailbox).state = (state as *mut GameState) as usize as u32;
        (*mailbox).gametic = gametic as u32;
    }
    0
}

/// One DOOM frame: [`polydoom_tic`], then [`polydoom_render`] while the run
/// goes on. Answers the mailbox `status`.
#[inline(never)]
pub extern "C" fn polydoom_frame(mailbox: *mut Mailbox) -> i32 {
    let status = polydoom_tic(mailbox);
    if status != 0 {
        return status;
    }
    polydoom_render(mailbox)
}

/// The tic half of a frame: pulls the virtual clock up to `clock_ms`, ends
/// the run at a confirmed quit prompt (status 1) or at a timedemo's end
/// (status 2, with the timing line on the console), and otherwise runs the
/// due game tics and the sound update. Answers the mailbox `status`.
#[inline(never)]
pub extern "C" fn polydoom_tic(mailbox: *mut Mailbox) -> i32 {
    let Some(state) = booted(mailbox) else {
        return STATUS_BOOT_FAILURE as i32;
    };
    let status = unsafe { (*mailbox).status };
    if status != STATUS_RUNNING {
        return status as i32;
    }
    GuestPlatform::of(state).begin_frame();

    if quit_confirmed(state, mailbox) {
        unsafe { (*mailbox).status = STATUS_QUIT };
        return STATUS_QUIT as i32;
    }
    if timedemo_ends(state) {
        report_timedemo(state);
        unsafe { (*mailbox).status = STATUS_TIC_LIMIT };
        return STATUS_TIC_LIMIT as i32;
    }

    doomgeneric_tic(state);
    let gametic = state.game.d_loop.gametic;
    unsafe { (*mailbox).gametic = gametic as u32 };
    STATUS_RUNNING as i32
}

/// The render half of a frame: draws the screen, publishes a drawn frame
/// (`frame_tic`, then `frame_seq` + 1), stores `gametic`, and sets status 2
/// once `gametic` reaches a nonzero `tic_limit`. Answers the mailbox `status`.
#[inline(never)]
pub extern "C" fn polydoom_render(mailbox: *mut Mailbox) -> i32 {
    let Some(state) = booted(mailbox) else {
        return STATUS_BOOT_FAILURE as i32;
    };
    let status = unsafe { (*mailbox).status };
    if status != STATUS_RUNNING {
        return status as i32;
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
        (*mailbox).status as i32
    }
}

/// Marked call sites for the four entries. Each helper is a plain function
/// whose body is one immediately invoked
/// `marker::<Accelerator, arch::Npu, _>(entry)(mailbox)`, the shape every
/// PolyASM driver reads the NPU placement request from; the async works call
/// these helpers.
#[inline(never)]
pub fn boot_marked(mailbox: *mut Mailbox) -> i32 {
    marker::<Accelerator, arch::Npu, _>(polydoom_boot)(mailbox)
}

/// Marked [`polydoom_frame`] call site, see [`boot_marked`].
#[inline(never)]
pub fn frame_marked(mailbox: *mut Mailbox) -> i32 {
    marker::<Accelerator, arch::Npu, _>(polydoom_frame)(mailbox)
}

/// Marked [`polydoom_tic`] call site, see [`boot_marked`].
#[inline(never)]
pub fn tic_marked(mailbox: *mut Mailbox) -> i32 {
    marker::<Accelerator, arch::Npu, _>(polydoom_tic)(mailbox)
}

/// Marked [`polydoom_render`] call site, see [`boot_marked`].
#[inline(never)]
pub fn render_marked(mailbox: *mut Mailbox) -> i32 {
    marker::<Accelerator, arch::Npu, _>(polydoom_render)(mailbox)
}

/// The game state of a booted mailbox; a frame entry before a successful
/// boot sets status 3.
fn booted(mailbox: *mut Mailbox) -> Option<&'static mut GameState> {
    if mailbox.is_null() {
        return None;
    }
    // SAFETY: a nonzero `state` came from `polydoom_boot`, which leaks the
    // game state for the whole run.
    unsafe {
        let state = (*mailbox).state as usize as *mut GameState;
        if state.is_null() {
            (*mailbox).status = STATUS_BOOT_FAILURE;
            return None;
        }
        Some(&mut *state)
    }
}

/// Answers whether the next tic ends a timedemo: the engine then reports the
/// timing and stops, so the guest reports it instead and ends the run cleanly.
fn timedemo_ends(state: &GameState) -> bool {
    let g = &state.game.g_game;
    g.timingdemo && g.demoplayback && g.demobuffer.get(g.demo_p) == Some(&DEMOMARKER)
}

/// Answers whether the pending keys confirm the quit prompt.
fn quit_confirmed(state: &GameState, mailbox: *mut Mailbox) -> bool {
    let menu = &state.ui.m_menu;
    if !(menu.menuactive && menu.message_to_print && menu.message_is_quit_prompt) {
        return false;
    }
    let confirm = state.game.m_controls.key_menu_confirm;
    unsafe { (*mailbox).first_pending_press() }.is_some_and(|key| i32::from(key) == confirm)
}

/// Writes `timed N gametics in M realtics (F fps)` to the console, as the
/// engine's `G_CheckDemoStatus` words it, with hand-rolled number formatting.
fn report_timedemo(state: &mut GameState) {
    let starttime = state.game.g_game.starttime;
    let gametic = state.game.d_loop.gametic;
    let platform = GuestPlatform::of(state);
    let realtics = platform.engine_tics() - starttime;
    let fps = gametic as f32 * 35.0 / realtics as f32;
    let mut line: Vec<u8> = Vec::with_capacity(80);
    line.extend_from_slice(b"timed ");
    push_i64(&mut line, i64::from(gametic));
    line.extend_from_slice(b" gametics in ");
    push_i64(&mut line, i64::from(realtics));
    line.extend_from_slice(b" realtics (");
    push_fixed6(&mut line, f64::from(fps));
    line.extend_from_slice(b" fps)\n");
    platform.console(&line);
}

fn push_u64(out: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut count = 0;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        count += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn push_i64(out: &mut Vec<u8>, value: i64) {
    if value < 0 {
        out.push(b'-');
    }
    push_u64(out, value.unsigned_abs());
}

/// `{:.6}` for the finite values a timedemo produces, `inf` and `NaN` otherwise.
fn push_fixed6(out: &mut Vec<u8>, value: f64) {
    if value.is_nan() {
        out.extend_from_slice(b"NaN");
        return;
    }
    if value < 0.0 {
        out.push(b'-');
    }
    if value.is_infinite() {
        out.extend_from_slice(b"inf");
        return;
    }
    let scaled = (value.abs() * 1_000_000.0 + 0.5) as u64;
    push_u64(out, scaled / 1_000_000);
    out.push(b'.');
    let fraction = scaled % 1_000_000;
    let mut unit = 100_000;
    while unit > 0 {
        out.push(b'0' + (fraction / unit % 10) as u8);
        unit /= 10;
    }
}

/// Wall clock in nanoseconds, read off the raw host clock as seconds plus
/// nanoseconds. The raw reading keeps `jiff` (whose error type drops an
/// `Arc`, an atomic fence and an atomic subtraction) out of the guest, so the
/// same bytecode also lowers to wasm32.
pub(crate) async fn wall_ns() -> Result<i64> {
    // SAFETY: the host writes one `Duration` it owns into the future's slot.
    let now = unsafe { builtins::clock::wall_clock_now_raw() }.await?;
    Ok(now.secs * 1_000_000_000 + i64::from(now.nsecs))
}

/// Wall clock in milliseconds.
async fn wall_ms() -> Result<i64> {
    Ok(wall_ns().await? / 1_000_000)
}

/// Prints the console text the guest appended and resets the console.
async fn drain_console(mailbox: &mut Mailbox) {
    if mailbox.console_len == 0 {
        return;
    }
    let text = String::from_utf8_lossy(mailbox.console_text()).into_owned();
    mailbox.console_len = 0;
    print::print(&text).await;
}

/// Prints every console byte, including text still waiting in the platform.
async fn drain_all_console(mailbox: &mut Mailbox) {
    loop {
        drain_console(mailbox).await;
        let Some(state) = booted(mailbox) else {
            return;
        };
        let platform = GuestPlatform::of(state);
        if platform.overflow.is_empty() {
            return;
        }
        platform.flush_overflow();
    }
}

/// Writes the files DOOM saved since the last call into `RUN`.
async fn flush_files(mailbox: &mut Mailbox) -> Result<()> {
    let Some(state) = booted(mailbox) else {
        return Ok(());
    };
    let store = &mut MemFs::of(state).store;
    if !store.has_pending() {
        return Ok(());
    }
    for (name, data) in store.take_pending() {
        let path = PathBuf::try_from(name.as_str())?;
        File::create(&path, true).await?.close().await?;
        let options = FileOptions::default().create().write_only().append();
        let file = File::open(&path, options).await?.forget();
        let written = file.write_all(data.as_slice()).await;
        let closed = file.close().await;
        written?;
        closed?;
    }
    Ok(())
}

/// `-polydoom-watch DIR`: the work runs no DOOM of its own. It presents the
/// frames another backend publishes in `DIR/frame` (polydoom-rngd on a real
/// or emulated RNGD PE, or a `-polydoom-files` CPU run) in its X11 window and
/// appends the window's keys and mouse to the `DIR/input` ring, which that
/// backend copies into its mailbox before every frame. A frame counts when
/// its `seq` word reads the same before and after the body. The watch ends
/// when the window closes or when the backend's end word (`DIR/frame` bytes
/// `65032..65036`) turns nonzero, after one more read presents the final
/// frame; the two files and the window close on every path.
async fn watch(mut session: x11::Session, dir: &str, origin: i64) -> Result<()> {
    let (frame, input) = match open_watch_files(dir).await {
        Ok(files) => files,
        Err(error) => {
            print::println!("polydoom: watch files in {} stay closed ({})", dir, error);
            session.close(wall_ms().await.unwrap_or(origin) - origin).await;
            return Err(error);
        }
    };
    print::println!("polydoom: watch {}/{} into the X11 window, keys to {}/{}", dir, FRAME_FILE, dir, INPUT_FILE);
    let mut shown = WatchShown::default();
    let result = watch_loop(&mut session, &frame, &input, origin, &mut shown).await;
    let _ = frame.close().await;
    let _ = input.close().await;
    session.close(wall_ms().await.unwrap_or(origin) - origin).await;
    print::println!(
        "polydoom: watch presented {} frames, last seq {} gametic {}",
        shown.frames,
        shown.last_seq,
        shown.gametic
    );
    result
}

/// `DIR/frame` (read) and `DIR/input` (read and write) of a watch. The
/// io-uring eDMA passes open flags to the kernel together with `O_CREAT`
/// alone (a plain open reads only), so the input ring opens with
/// `create()`, which keeps the ring words the backend wrote.
async fn open_watch_files(dir: &str) -> Result<(RawFile, RawFile)> {
    let frame_path = PathBuf::try_from(format!("{dir}/{FRAME_FILE}").as_str())?;
    let input_path = PathBuf::try_from(format!("{dir}/{INPUT_FILE}").as_str())?;
    let frame = File::open(&frame_path, FileOptions::default().read_only()).await?.forget();
    match File::open(&input_path, FileOptions::default().read_write().create()).await {
        Ok(input) => Ok((frame, input.forget())),
        Err(error) => {
            let _ = frame.close().await;
            Err(error)
        }
    }
}

/// What a watch presented so far.
#[derive(Default)]
struct WatchShown {
    frames: u64,
    last_seq: u32,
    gametic: u32,
}

async fn watch_loop(
    session: &mut x11::Session,
    frame: &RawFile,
    input: &RawFile,
    origin: i64,
    shown: &mut WatchShown,
) -> Result<()> {
    let mut mailbox = Mailbox::new_boxed();
    let mut image: Vec<u8> = Vec::with_capacity(FRAME_FILE_BYTES);
    input.read_buf(&mut image, 0, INPUT_BYTES as u64).await?;
    if image.len() >= INPUT_BYTES {
        mailbox.input_image_mut().copy_from_slice(&image[..INPUT_BYTES]);
    }
    let mut sent = mailbox.input_write;
    let mut seq_word: Vec<u8> = Vec::with_capacity(4);
    let mut ended: Option<u32> = None;
    loop {
        image.clear();
        frame.read_buf(&mut image, 0, FRAME_FILE_BYTES as u64).await?;
        let end = match image.get(FRAME_END..FRAME_END + 4) {
            Some(word) => u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
            None => 0,
        };
        seq_word.clear();
        frame.read_buf(&mut seq_word, 0, 4).await?;
        let mut fresh = false;
        if image.len() >= FRAME_BYTES && seq_word.len() == 4 && image[..4] == seq_word[..] {
            let seq = u32::from_le_bytes([image[0], image[1], image[2], image[3]]);
            if seq != 0 && seq != shown.last_seq {
                shown.last_seq = seq;
                fresh = true;
                shown.frames += 1;
                shown.gametic = u32::from_le_bytes([image[4], image[5], image[6], image[7]]);
                let at = mailbox::OFF_FRAME_SEQ;
                mailbox.bytes_mut()[at..at + FRAME_BYTES].copy_from_slice(&image[..FRAME_BYTES]);
            }
        }

        let now = wall_ms().await? - origin;
        match session.step(&mut mailbox, fresh, now).await {
            Ok(true) => {}
            Ok(false) => {
                print::println!("polydoom: watch window closed at seq {} gametic {}", shown.last_seq, shown.gametic);
                return Ok(());
            }
            Err(error) => {
                print::println!("polydoom: X11 connection ended at seq {} ({})", shown.last_seq, error);
                return Ok(());
            }
        }
        if let Some(word) = ended {
            print::println!(
                "polydoom: watch source ended (end word {:#x}) at seq {} gametic {}",
                word,
                shown.last_seq,
                shown.gametic
            );
            return Ok(());
        }
        if end != 0 {
            ended = Some(end);
        }

        // Ring words first, then the write count, as polydoom-viewer writes them.
        if mailbox.input_write != sent {
            sent = mailbox.input_write;
            let at = mailbox::OFF_INPUT_WRITE;
            let bytes = mailbox.bytes();
            input.write_to(4, &bytes[at + 4..at + INPUT_BYTES]).await?;
            input.write_to(0, &bytes[at..at + 4]).await?;
        }
        builtins::time::sleep(Duration::from_millis(8)).await?;
    }
}

/// `RUN/input` (read, when present) and a fresh `RUN/frame` of the file protocol.
async fn open_run_files() -> Result<(Option<RawFile>, Option<RawFile>)> {
    let input_path = PathBuf::try_from(INPUT_FILE)?;
    let frame_path = PathBuf::try_from(FRAME_FILE)?;
    let input = File::open(&input_path, FileOptions::default().read_only())
        .await
        .ok()
        .map(File::forget);
    match File::create(&frame_path, false).await {
        Ok(frame) => Ok((input, Some(frame.forget()))),
        Err(error) => {
            if let Some(input) = input {
                let _ = input.close().await;
            }
            Err(error)
        }
    }
}

#[export(namespace = "polydoom", name = "play")]
pub async fn play() -> Result<()> {
    let origin = wall_ms().await?;

    // Arguments.
    let text = match fs::read(&PathBuf::try_from(ARGS_FILE)?).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::from(DEFAULT_ARGS),
    };
    let launch = Launch::parse(&text);
    print::println!("polydoom: args [{}]", text.trim());

    // The IWAD for the mailbox; PWADs and demo files staged for boot. The
    // run ends here, before any window opens, when the IWAD stays unread.
    // A watch runs no DOOM of its own and loads no WAD.
    let x11_options = x11::Options::parse(&text);
    let preload: &[String] = if x11_options.watch.is_some() { &[] } else { &launch.preload };
    let mut wad: Vec<u8> = Vec::new();
    for (index, name) in preload.iter().enumerate() {
        match fs::read(&PathBuf::try_from(name.as_str())?).await {
            Ok(data) => {
                print::println!("polydoom: loaded {} ({} bytes)", name, data.len());
                if index == 0 {
                    wad = data;
                } else {
                    memfs::stage(name, data);
                }
            }
            Err(error) if index == 0 => {
                print::println!("polydoom: IWAD {} failed to load ({}), the run ends", name, error);
                return Err(error);
            }
            Err(_) => print::println!("polydoom: {} stays unloaded", name),
        }
    }

    // Display: an X11 window when a display connects, the file protocol otherwise.
    let mut screen = if x11_options.files {
        None
    } else {
        match x11::Session::open(&x11_options).await {
            Ok(session) => session,
            Err(error) => {
                print::println!("polydoom: {}", error);
                return Err(Error::from_kind(ErrorKind::InvalidData));
            }
        }
    };
    if let Some(dir) = x11_options.watch.clone() {
        let Some(session) = screen.take() else {
            print::println!("polydoom: -polydoom-watch draws into an X11 window: log in with ssh -Y -C or set DISPLAY");
            return Err(Error::from_kind(ErrorKind::InvalidData));
        };
        return watch(session, &dir, origin).await;
    }

    // Run directory files of the file protocol.
    let (input, frame_file) = if screen.is_none() {
        print::println!("polydoom: file protocol, frames in RUN/{} and keys from RUN/{}", FRAME_FILE, INPUT_FILE);
        match open_run_files().await {
            Ok(files) => files,
            Err(error) => {
                print::println!("polydoom: RUN/{} stays closed ({})", FRAME_FILE, error);
                return Err(error);
            }
        }
    } else {
        (None, None)
    };

    // The game, then every descriptor closes, whatever the game answered.
    let args = text.into_bytes();
    let result = run(&launch, &wad, &args, origin, &mut screen, input.as_ref(), frame_file.as_ref()).await;
    if let Some(input) = input {
        let _ = input.close().await;
    }
    if let Some(frame_file) = frame_file {
        let _ = frame_file.close().await;
    }
    let windowed = screen.is_some();
    if let Some(session) = screen.take() {
        session.close(wall_ms().await.unwrap_or(origin) - origin).await;
    }
    let frames = result?;
    if windowed {
        print::println!("polydoom: {} frames drawn, X11 window closed", frames);
    } else {
        print::println!("polydoom: {} frames written to {}", frames, format!("RUN/{FRAME_FILE}"));
    }
    drop(wad);
    drop(args);
    Ok(())
}

/// Boots DOOM over a fresh mailbox and runs the frame loop until the quit
/// prompt, the tic limit, a timedemo's end or the window's close. The
/// caller owns and closes the window and the run files. Answers the frame
/// count.
async fn run(
    launch: &Launch,
    wad: &[u8],
    args: &[u8],
    origin: i64,
    screen: &mut Option<x11::Session>,
    input: Option<&RawFile>,
    frame_file: Option<&RawFile>,
) -> Result<u32> {
    // The mailbox.
    let mut mailbox = Mailbox::new_boxed();
    mailbox.wad_ptr = wad.as_ptr() as usize as u32;
    mailbox.wad_len = wad.len() as u32;
    mailbox.args_ptr = args.as_ptr() as usize as u32;
    mailbox.args_len = args.len() as u32;
    mailbox.tic_limit = launch.tic_limit.filter(|&limit| limit > 0).unwrap_or(0) as u32;
    mailbox.clock_ms = (wall_ms().await? - origin) as u32;
    let mailbox_ptr: *mut Mailbox = &mut *mailbox;
    let mut input_image: Vec<u8> = Vec::with_capacity(INPUT_BYTES);

    // Engine start.
    let boot = boot_marked(mailbox_ptr);
    drain_all_console(&mut mailbox).await;
    if boot != 0 {
        print::println!("polydoom: boot failed ({}), status {}", boot, mailbox.status);
        return Err(Error::from_kind(ErrorKind::InvalidData));
    }

    let unpaced = launch.unpaced;
    let split = launch.split;
    let mut last_seq: u32 = mailbox.frame_seq;
    let mut first_gametic = mailbox.gametic as i32;
    let mut first_seq_ms = wall_ms().await?;

    loop {
        // Clock and input.
        mailbox.clock_ms = (wall_ms().await? - origin) as u32;
        if let Some(input) = input {
            input_image.clear();
            input.read_buf(&mut input_image, 0, INPUT_BYTES as u64).await?;
            if input_image.len() >= INPUT_BYTES {
                mailbox.input_image_mut().copy_from_slice(&input_image[..INPUT_BYTES]);
            }
        }

        // One engine frame, whole or as its two halves.
        let status = if split {
            let status = tic_marked(mailbox_ptr);
            if status == 0 {
                render_marked(mailbox_ptr)
            } else {
                status
            }
        } else {
            frame_marked(mailbox_ptr)
        } as u32;
        let gametic = mailbox.gametic as i32;

        // Frame.
        let seq = mailbox.frame_seq;
        let fresh = seq != last_seq;
        if fresh {
            last_seq = seq;
            if let Some(frame_file) = frame_file {
                let image = mailbox.frame_image();
                frame_file.write_to(FRAME_GAMETIC as i64, &image[FRAME_GAMETIC..FRAME_BYTES]).await?;
                frame_file.write_to(FRAME_SEQ as i64, &seq.to_le_bytes()[..]).await?;
            }
            if seq == 1 {
                first_gametic = gametic;
                first_seq_ms = wall_ms().await?;
            }
        }
        drain_console(&mut mailbox).await;
        flush_files(&mut mailbox).await?;

        // X11: present, then events up to the previous sync into the input ring.
        if let Some(session) = screen.as_mut() {
            let now = wall_ms().await? - origin;
            match session.step(&mut mailbox, fresh, now).await {
                Ok(true) => {}
                Ok(false) => {
                    print::println!("polydoom: window closed at gametic {}", gametic);
                    break;
                }
                Err(error) => {
                    print::println!("polydoom: X11 connection ended at gametic {} ({})", gametic, error);
                    break;
                }
            }
        }

        match status {
            STATUS_RUNNING => {}
            STATUS_QUIT => {
                print::println!("polydoom: quit at gametic {}", gametic);
                break;
            }
            STATUS_TIC_LIMIT => {
                let limit = mailbox.tic_limit;
                if limit != 0 && gametic >= limit as i32 {
                    let now = wall_ms().await?;
                    let seconds = (now - first_seq_ms).max(1) as f64 / 1000.0;
                    print::println!(
                        "polydoom: tic limit at gametic {}, {} frames, {:.2} frames/s, {:.2} gametics/s, {:.2} s total",
                        gametic,
                        seq,
                        f64::from(seq.saturating_sub(1)) / seconds,
                        f64::from(gametic - first_gametic) / seconds,
                        (now - origin) as f64 / 1000.0
                    );
                }
                break;
            }
            other => {
                print::println!("polydoom: frame status {}", other);
                break;
            }
        }

        // Pacing to the next tic boundary.
        if !unpaced {
            let target = booted(mailbox_ptr)
                .and_then(|state| GuestPlatform::of(state).next_tic_clock_ms());
            if let Some(target) = target {
                let now = wall_ms().await? - origin;
                let wait = (target - now).clamp(0, TIC_MS);
                if wait > 0 {
                    builtins::time::sleep(Duration::from_millis(wait as u64)).await?;
                }
            }
        }
    }

    drain_all_console(&mut mailbox).await;
    flush_files(&mut mailbox).await?;
    Ok(mailbox.frame_seq)
}
