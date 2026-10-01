//! DOOM as the wasm-direct work `polydoom/play` on polyasm32.
//!
//! The guest splits into pure entries and one I/O loop.
//!
//! - [`polydoom_boot`], [`polydoom_frame`], [`polydoom_tic`] and
//!   [`polydoom_render`] take a [`Mailbox`] pointer and touch memory alone: the
//!   IWAD comes from the mailbox `wad_ptr`/`wad_len`, keys from its input ring,
//!   the clock from its `clock_ms`, and frames and console text go back into
//!   it. Every backend (this CPU work, an emulated PE, a real RNGD PE) calls
//!   the same bodies; the CPU work calls each one through
//!   `polyasm::property::marker::<Accelerator, arch::Npu, _>`, which marks it
//!   for NPU placement. The bodies and the mailbox live in `polydoom-pure`,
//!   which the native tools share.
//! - The async work [`play`] owns the I/O. It runs in the run directory `RUN`:
//!   it reads `RUN/polydoom.args`, loads the WADs, places them and the
//!   arguments in a mailbox, boots, and then loops: wall clock and `RUN/input`
//!   into the mailbox, one frame, `RUN/frame` and console text out of the
//!   mailbox, files DOOM wrote into `RUN`, and a sleep to the next 1/35 s
//!   boundary (a `-timedemo` run skips the sleep). The loop ends at the quit
//!   prompt, at `-polydoom-tics N` and at the end of a timedemo. With
//!   `-polydoom-split` it calls the two halves in place of the whole frame.
//! - When `-display HOST:N` in `RUN/polydoom.args` names an X server, [`play`] draws
//!   into an X11 window through `wasm-direct-x11` ([`screen`]) and reads the
//!   keys and the mouse from it: `wasm-direct run` alone is the whole game, and
//!   an `ssh -Y` login shows it on the player's PC. `-polydoom-files` keeps the
//!   file protocol for polydoom-viewer and headless runs.
//! - `-polydoom-watch DIR` turns [`play`] into a terminal for another backend:
//!   it draws the frames polydoom-rngd (emulated or real RNGD PE) writes to
//!   `DIR/frame` and feeds the window's keys and mouse into the `DIR/input`
//!   ring that backend reads.
//!
//! The engine derives from Doom2Rust (GPL-2.0); see `../engine/README.md`.

#![feature(const_trait_impl)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

// The host-free layer: mailbox, file protocol, engine seams, entry bodies
pub use polydoom_pure::{args, mailbox, memfs, platform, protocol};

// X11 window
pub mod keys;
pub mod screen;

// Works
pub mod bench;

use alloc::{collections::VecDeque, format, string::String, vec::Vec};
use core::{ptr, slice, time::Duration};

use polyasm::property::{Accelerator, arch, marker};
use polydoom_engine::{GameState, i_quit};
use wasm_direct_core::{
    builtins,
    error::bail,
    export,
    fd::{AsRawFd, RawFd},
    fs::{self, File, FileOptions},
    path::PathBuf,
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, SplitPrimitive,
        U64Primitive, UnsignedPrimitive,
    },
    print,
    result::Result,
};

use self::{
    args::{DEFAULT_ARGS, Launch},
    mailbox::{
        INPUT_MOUSE, INPUT_SLOTS, Mailbox, STATUS_BOOT_FAILURE, STATUS_QUIT,
        STATUS_RUNNING, STATUS_TIC_LIMIT,
    },
    memfs::MemFs,
    platform::GuestPlatform,
    protocol::{
        ARGS_FILE, FRAME_BYTES, FRAME_END, FRAME_FILE, FRAME_FILE_BYTES,
        FRAME_GAMETIC, FRAME_SEQ, INPUT_BYTES, INPUT_FILE,
    },
};

/// An open run file held as a raw descriptor: every path closes it with
/// `close().await` through the host call.
type RawFile = File<RawFd>;

/// The engine's savegame directory in `RUN` (`<configdir>/.savegame/`,
/// configdir `.`).
const SAVE_DIR: &str = ".savegame/";

/// The savegame slots of the load and save menus.
const SAVE_SLOTS: u32 = 8;

/// The longest pause between two frames, one tic.
const TIC_MS: i64 = 29;

/// Boots DOOM over the mailbox ([`polydoom_pure::boot`]): the IWAD at
/// `wad_ptr`/`wad_len` and the arguments at `args_ptr`/`args_len`, then the
/// game state pointer into `state`. Answers 0 on success; a wrong magic or
/// layout, or absent IWAD bytes, set `status` to 3 and answer a negative
/// code.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "the four entries keep the safe `extern \"C\" fn(*mut \
Mailbox) -> i32` shape that `marker` wraps and every backend calls, and \
the backend hands a live mailbox for the whole run"
)]
#[inline(never)]
pub extern "C" fn polydoom_boot(mailbox: *mut Mailbox) -> i32 {
    if mailbox.is_null() {
        return -1;
    }
    // SAFETY: the backend hands a live, 64-byte aligned mailbox, places
    // `args_len` argument bytes at `args_ptr` and keeps the IWAD bytes at
    // `wad_ptr` in place for the whole run.
    let (args, wad): (&[u8], &'static [u8]) = unsafe {
        let args_ptr =
            ptr::with_exposed_provenance::<u8>((*mailbox).args_ptr.to_usize());
        let wad_ptr =
            ptr::with_exposed_provenance::<u8>((*mailbox).wad_ptr.to_usize());
        let args_len = (*mailbox).args_len.to_usize();
        let wad_len = (*mailbox).wad_len.to_usize();
        (
            if args_len == 0 {
                &[]
            } else {
                slice::from_raw_parts(args_ptr, args_len)
            },
            if wad_len == 0 {
                &[]
            } else {
                slice::from_raw_parts(wad_ptr, wad_len)
            },
        )
    };
    // SAFETY: as above.
    match unsafe { polydoom_pure::boot(mailbox, args, wad) } {
        Ok(state) => {
            let state = ptr::from_mut(state).expose_provenance();
            unsafe { (*mailbox).state = state.to_u64().low_half() };
            0
        }
        Err(code) => code,
    }
}

/// One DOOM frame ([`polydoom_pure::frame`]): [`polydoom_tic`], then
/// [`polydoom_render`] while the run goes on. Answers the mailbox `status`.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "the entry shape of `polydoom_boot`"
)]
#[inline(never)]
pub extern "C" fn polydoom_frame(mailbox: *mut Mailbox) -> i32 {
    let Some(state) = booted(mailbox) else {
        return STATUS_BOOT_FAILURE.to_signed();
    };
    // SAFETY: `booted` read the game state out of this live mailbox.
    unsafe { polydoom_pure::frame(mailbox, state) }.to_signed()
}

/// The tic half of a frame ([`polydoom_pure::tic`]): pulls the virtual clock
/// up to `clock_ms` and runs the due game tics and the sound update. A
/// finished timedemo ends the run with status 2, every other engine quit
/// with status 1. Answers the mailbox `status`.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "the entry shape of `polydoom_boot`"
)]
#[inline(never)]
pub extern "C" fn polydoom_tic(mailbox: *mut Mailbox) -> i32 {
    let Some(state) = booted(mailbox) else {
        return STATUS_BOOT_FAILURE.to_signed();
    };
    // SAFETY: `booted` read the game state out of this live mailbox.
    unsafe { polydoom_pure::tic(mailbox, state) }.to_signed()
}

/// The render half of a frame ([`polydoom_pure::render`]): draws the screen,
/// publishes a drawn frame (`frame_tic`, then `frame_seq` + 1), stores
/// `gametic`, and sets status 2 once `gametic` reaches a nonzero
/// `tic_limit`. Answers the mailbox `status`.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "the entry shape of `polydoom_boot`"
)]
#[inline(never)]
pub extern "C" fn polydoom_render(mailbox: *mut Mailbox) -> i32 {
    let Some(state) = booted(mailbox) else {
        return STATUS_BOOT_FAILURE.to_signed();
    };
    // SAFETY: `booted` read the game state out of this live mailbox.
    unsafe { polydoom_pure::render(mailbox, state) }.to_signed()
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
#[inline]
fn booted(mailbox: *mut Mailbox) -> Option<&'static mut GameState> {
    if mailbox.is_null() {
        return None;
    }
    // SAFETY: a nonzero `state` came from `polydoom_boot`, which leaks the
    // game state for the whole run.
    unsafe {
        let state = ptr::with_exposed_provenance_mut::<GameState>(
            (*mailbox).state.to_usize(),
        );
        if state.is_null() {
            (*mailbox).status = STATUS_BOOT_FAILURE;
            return None;
        }
        Some(&mut *state)
    }
}

/// Wall clock in nanoseconds.
pub(crate) async fn wall_ns() -> Result<i64> {
    let now = builtins::clock::wall_clock_now().await?;
    Ok(now.as_second() * 1_000_000_000 + i64::from(now.subsec_nanosecond()))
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
    print::print!("{text}");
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
async fn watch(
    mut session: screen::Screen,
    dir: &str,
    origin: i64,
) -> Result<()> {
    let (frame, input) = match open_watch_files(dir).await {
        Ok(files) => files,
        Err(error) => {
            print::println!(
                "polydoom: watch files in {} stay closed ({})",
                dir,
                error
            );
            session
                .close(wall_ms().await.unwrap_or(origin) - origin)
                .await;
            return Err(error);
        }
    };
    print::println!(
        "polydoom: watch {}/{} into the X11 window, keys to {}/{}",
        dir,
        FRAME_FILE,
        dir,
        INPUT_FILE
    );
    let mut shown = WatchShown::default();
    let result =
        watch_loop(&mut session, &frame, &input, origin, &mut shown).await;
    let _ = frame.close().await;
    let _ = input.close().await;
    session
        .close(wall_ms().await.unwrap_or(origin) - origin)
        .await;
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
/// `read_write().create()`, which keeps the ring words the backend wrote.
/// Every ring producer creates `DIR/input` under the calling account's uid
/// (play-npu.sh, and `reset_run_dir` of run-polydoom-rngd-vm.sh for `serve`).
async fn open_watch_files(dir: &str) -> Result<(RawFile, RawFile)> {
    let frame_path = PathBuf::try_from(format!("{dir}/{FRAME_FILE}").as_str())?;
    let input_path = PathBuf::try_from(format!("{dir}/{INPUT_FILE}").as_str())?;
    let frame = File::open(&frame_path, FileOptions::default().read_only())
        .await?
        .forget();
    let ring_options = FileOptions::default().read_write().create();
    match File::open(&input_path, ring_options).await {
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
    session: &mut screen::Screen,
    frame: &RawFile,
    input: &RawFile,
    origin: i64,
    shown: &mut WatchShown,
) -> Result<()> {
    // Raw reads: `File::read_buf` stops at the size the file had at open,
    // and the backend appends the end word later.
    let frame_fd = frame.as_raw_fd();
    let mut mailbox = Mailbox::new_boxed();
    let mut image: Vec<u8> = Vec::with_capacity(FRAME_FILE_BYTES);
    let input_fd = input.as_raw_fd();
    builtins::pipe::pread(input_fd, 0, &mut image, INPUT_BYTES.to_u64(), false)
        .await?;
    if image.len() >= INPUT_BYTES {
        mailbox
            .input_image_mut()
            .copy_from_slice(&image[..INPUT_BYTES]);
    }
    let mut sent = mailbox.input_write;
    let mut gate = WatchGate::default();
    let mut seq_word: Vec<u8> = Vec::with_capacity(4);
    let mut ended: Option<u32> = None;
    loop {
        image.clear();
        let count = FRAME_FILE_BYTES.to_u64();
        builtins::pipe::pread(frame_fd, 0, &mut image, count, false).await?;
        let end = match image.get(FRAME_END..FRAME_END + 4) {
            Some(word) => {
                u32::from_le_bytes([word[0], word[1], word[2], word[3]])
            }
            None => 0,
        };
        seq_word.clear();
        builtins::pipe::pread(frame_fd, 0, &mut seq_word, 4, false).await?;
        let mut fresh = false;
        if image.len() >= FRAME_BYTES
            && seq_word.len() == 4
            && image[..4] == seq_word[..]
        {
            let seq =
                u32::from_le_bytes([image[0], image[1], image[2], image[3]]);
            if seq != 0 && seq != shown.last_seq {
                shown.last_seq = seq;
                fresh = true;
                shown.frames += 1;
                shown.gametic = u32::from_le_bytes([
                    image[4], image[5], image[6], image[7],
                ]);
                let at = mailbox::OFF_FRAME_SEQ;
                mailbox.bytes_mut()[at..at + FRAME_BYTES]
                    .copy_from_slice(&image[..FRAME_BYTES]);
            }
        }

        let now = wall_ms().await? - origin;
        match session.step(&mut mailbox, fresh, now).await {
            Ok(true) => {}
            Ok(false) => {
                print::println!(
                    "polydoom: watch window closed at seq {} gametic {}",
                    shown.last_seq,
                    shown.gametic
                );
                return Ok(());
            }
            Err(error) => {
                print::println!(
                    "polydoom: X11 connection ended at seq {} ({})",
                    shown.last_seq,
                    error
                );
                return Ok(());
            }
        }
        if let Some(word) = ended {
            print::println!(
                "polydoom: watch source ended (end word {:#x}) at seq {} \
                 gametic {}",
                word,
                shown.last_seq,
                shown.gametic
            );
            return Ok(());
        }
        if end != 0 {
            ended = Some(end);
        }

        // The window's new words pass the release gate into the ring.
        gate.take(&mut mailbox, sent);
        gate.pass(&mut mailbox, shown.last_seq);

        // Ring words first, then the write count, as polydoom-viewer writes
        // them.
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

/// Watch input pacing. The backend applies every ring word of one of its
/// frames before that frame builds its tics, so a key or mouse button
/// release waits in this queue until the backend published two frames after
/// the press: a tap shorter than one backend frame then still holds the key
/// down for one whole frame. Words behind a waiting release wait with it,
/// which keeps the order.
struct WatchGate {
    queue: VecDeque<u16>,
    /// The frame `seq` at the press of each DOOM key code.
    pressed_at: [u32; 256],
    /// Mouse buttons of the last mouse word in the ring and the `seq` of
    /// their last press.
    buttons: u16,
    buttons_at: u32,
}

impl Default for WatchGate {
    #[inline]
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            pressed_at: [0; 256],
            buttons: 0,
            buttons_at: 0,
        }
    }
}

impl WatchGate {
    /// Moves the words the window appended after ring count `sent` into the
    /// queue and rewinds the ring to `sent`.
    #[inline]
    fn take(&mut self, mailbox: &mut Mailbox, sent: u32) {
        let mut at = sent;
        while at != mailbox.input_write {
            let word = mailbox.input_ring[at.to_usize() % INPUT_SLOTS];
            self.queue.push_back(word);
            at = at.wrapping_add(1);
        }
        mailbox.input_write = sent;
    }

    /// Appends the queued words to the ring up to the first release whose
    /// press the backend has shown for less than two frames at `seq`.
    #[inline]
    fn pass(&mut self, mailbox: &mut Mailbox, seq: u32) {
        let settled = |at: u32| seq.wrapping_sub(at) >= 2;
        while let Some(&word) = self.queue.front() {
            if word & INPUT_MOUSE != 0 {
                let buttons = word >> 10 & 7;
                if self.buttons & !buttons != 0 && !settled(self.buttons_at) {
                    return;
                }
                if buttons & !self.buttons != 0 {
                    self.buttons_at = seq;
                }
                self.buttons = buttons;
            } else if word & 0x8000 != 0 {
                if !settled(self.pressed_at[usize::from(word.low_half())]) {
                    return;
                }
            } else {
                self.pressed_at[usize::from(word.low_half())] = seq;
            }
            self.queue.pop_front();
            let at = mailbox.input_write.to_usize() % INPUT_SLOTS;
            mailbox.input_ring[at] = word;
            mailbox.input_write = mailbox.input_write.wrapping_add(1);
        }
    }
}

/// `RUN/input` (read, when present) and a fresh `RUN/frame` of the file
/// protocol.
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
    let x11_options = screen::Options::parse(&text);
    let preload: &[String] = if x11_options.watch.is_some() {
        &[]
    } else {
        &launch.preload
    };
    let mut wad: Vec<u8> = Vec::new();
    for (index, name) in preload.iter().enumerate() {
        match fs::read(&PathBuf::try_from(name.as_str())?).await {
            Ok(data) => {
                print::println!(
                    "polydoom: loaded {} ({} bytes)",
                    name,
                    data.len()
                );
                if index == 0 {
                    wad = data;
                } else {
                    memfs::stage(name, data);
                }
            }
            Err(error) if index == 0 => {
                print::println!(
                    "polydoom: IWAD {} failed to load ({}), the run ends",
                    name,
                    error
                );
                return Err(error);
            }
            Err(_) => print::println!("polydoom: {} stays unloaded", name),
        }
    }
    // Savegames of earlier runs in RUN, under the names the engine reads.
    if x11_options.watch.is_none() {
        for slot in 0..SAVE_SLOTS {
            let name = format!("{SAVE_DIR}doomsav{slot}.dsg");
            let path = PathBuf::try_from(name.as_str())?;
            if let Ok(data) = fs::read(&path).await {
                print::println!(
                    "polydoom: loaded {} ({} bytes)",
                    name,
                    data.len()
                );
                memfs::stage(&name, data);
            }
        }
    }

    // Display: an X11 window when a display connects, the file protocol
    // otherwise.
    let mut screen = if x11_options.files {
        None
    } else {
        match screen::Screen::open(&x11_options).await {
            Ok(session) => session,
            Err(error) => {
                print::println!("polydoom: {}", error);
                bail!(InvalidData);
            }
        }
    };
    if let Some(dir) = x11_options.watch.clone() {
        let Some(session) = screen.take() else {
            print::println!(
                "polydoom: -polydoom-watch draws into an X11 window: log in \
with ssh -Y -C and pass -display HOST:N"
            );
            bail!(InvalidData);
        };
        return watch(session, &dir, origin).await;
    }

    // Run directory files of the file protocol.
    let (input, frame_file) = if screen.is_none() {
        print::println!(
            "polydoom: file protocol, frames in RUN/{} and keys from RUN/{}",
            FRAME_FILE,
            INPUT_FILE
        );
        match open_run_files().await {
            Ok(files) => files,
            Err(error) => {
                print::println!(
                    "polydoom: RUN/{} stays closed ({})",
                    FRAME_FILE,
                    error
                );
                return Err(error);
            }
        }
    } else {
        (None, None)
    };

    // The game, then every descriptor closes, whatever the game answered.
    let args = text.into_bytes();
    let result = run(
        &launch,
        &wad,
        &args,
        origin,
        &mut screen,
        input.as_ref(),
        frame_file.as_ref(),
    )
    .await;
    if let Some(input) = input {
        let _ = input.close().await;
    }
    if let Some(frame_file) = frame_file {
        let _ = frame_file.close().await;
    }
    let windowed = screen.is_some();
    if let Some(session) = screen.take() {
        session
            .close(wall_ms().await.unwrap_or(origin) - origin)
            .await;
    }
    let frames = result?;
    if windowed {
        print::println!("polydoom: {} frames drawn, X11 window closed", frames);
    } else {
        print::println!(
            "polydoom: {} frames written to RUN/{}",
            frames,
            FRAME_FILE
        );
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
    screen: &mut Option<screen::Screen>,
    input: Option<&RawFile>,
    frame_file: Option<&RawFile>,
) -> Result<u32> {
    // The mailbox.
    let mut mailbox = Mailbox::new_boxed();
    mailbox.wad_ptr = wad.as_ptr().expose_provenance().to_u64().low_half();
    mailbox.wad_len = wad.len().to_u64().low_half();
    mailbox.args_ptr = args.as_ptr().expose_provenance().to_u64().low_half();
    mailbox.args_len = args.len().to_u64().low_half();
    mailbox.tic_limit = launch
        .tic_limit
        .filter(|&limit| limit > 0)
        .unwrap_or(0)
        .to_unsigned();
    mailbox.clock_ms = (wall_ms().await? - origin).to_unsigned().low_half();
    let mailbox_ptr: *mut Mailbox = &mut *mailbox;
    let mut input_image: Vec<u8> = Vec::with_capacity(INPUT_BYTES);

    // Engine start.
    let boot = boot_marked(mailbox_ptr);
    drain_all_console(&mut mailbox).await;
    if boot != 0 {
        print::println!(
            "polydoom: boot failed ({}), status {}",
            boot,
            mailbox.status
        );
        bail!(InvalidData);
    }

    let unpaced = launch.unpaced;
    let split = launch.split;
    let mut last_seq: u32 = mailbox.frame_seq;
    let mut first_gametic = mailbox.gametic.to_signed();
    let mut first_seq_ms = wall_ms().await?;

    loop {
        // Clock and input.
        mailbox.clock_ms = (wall_ms().await? - origin).to_unsigned().low_half();
        if let Some(input) = input {
            input_image.clear();
            input
                .read_buf(&mut input_image, 0, INPUT_BYTES.to_u64())
                .await?;
            if input_image.len() >= INPUT_BYTES {
                mailbox
                    .input_image_mut()
                    .copy_from_slice(&input_image[..INPUT_BYTES]);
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
        }
        .to_unsigned();
        let gametic = mailbox.gametic.to_signed();

        // Frame.
        let seq = mailbox.frame_seq;
        let fresh = seq != last_seq;
        if fresh {
            last_seq = seq;
            if let Some(frame_file) = frame_file {
                let image = mailbox.frame_image();
                frame_file
                    .write_to(
                        FRAME_GAMETIC.to_i64(),
                        &image[FRAME_GAMETIC..FRAME_BYTES],
                    )
                    .await?;
                frame_file
                    .write_to(FRAME_SEQ.to_i64(), &seq.to_le_bytes()[..])
                    .await?;
            }
            if seq == 1 {
                first_gametic = gametic;
                first_seq_ms = wall_ms().await?;
            }
        }
        drain_console(&mut mailbox).await;
        flush_files(&mut mailbox).await?;

        // X11: present, then events up to the previous sync into the input
        // ring.
        if let Some(session) = screen.as_mut() {
            let now = wall_ms().await? - origin;
            match session.step(&mut mailbox, fresh, now).await {
                Ok(true) => {}
                Ok(false) => {
                    print::println!(
                        "polydoom: window closed at gametic {}",
                        gametic
                    );
                    break;
                }
                Err(error) => {
                    print::println!(
                        "polydoom: X11 connection ended at gametic {} ({})",
                        gametic,
                        error
                    );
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
                if limit != 0 && gametic >= limit.to_signed() {
                    let now = wall_ms().await?;
                    let seconds =
                        (now - first_seq_ms).max(1).to_f64_rounded() / 1000.0;
                    print::println!(
                        "polydoom: tic limit at gametic {}, {} frames, {:.2} \
frames/s, {:.2} gametics/s, {:.2} s total",
                        gametic,
                        seq,
                        f64::from(seq.saturating_sub(1)) / seconds,
                        f64::from(gametic - first_gametic) / seconds,
                        (now - origin).to_f64_rounded() / 1000.0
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
                    let wait = Duration::from_millis(wait.to_unsigned());
                    builtins::time::sleep(wait).await?;
                }
            }
        }
    }

    // A demo still recording at the tic limit or the window's close ends
    // through the exit handlers, as at a vanilla quit, and reaches RUN below.
    let recording =
        booted(mailbox_ptr).filter(|state| state.game.g_game.demorecording);
    if let Some(state) = recording {
        i_quit(state);
    }
    drain_all_console(&mut mailbox).await;
    flush_files(&mut mailbox).await?;
    Ok(mailbox.frame_seq)
}
