//! DOOM as the wasm-direct work `polydoom/play` on polyasm32.
//!
//! The guest splits into pure entries and one I/O loop.
//!
//! - [`polydoom_boot`], [`polydoom_frame`], [`polydoom_tic`] and
//!   [`polydoom_render`] take a [`Mailbox`] pointer and touch memory alone: the
//!   IWAD comes from the mailbox `wad_ptr`/`wad_len`, keys from its input ring,
//!   the clock from its `clock_ms`, and frames and console text go back into
//!   it. Every backend (this CPU work, the native bench, an offloaded call on
//!   an accelerator) calls the same bodies, and the works call each one as a
//!   plain function: where a call runs is the runtime's placement. The bodies
//!   and the mailbox live in `polydoom-pure`, which the native tools share.
//! - The async work [`play`] owns the I/O. It reads its argument text from
//!   standard input and every file from its wasm-direct-fs store
//!   (`-polydoom-store DIR`, default the run directory; a name the store lacks
//!   comes in from the same name under the run directory first). It loads the
//!   WADs, places them and the arguments in a mailbox, boots, and then loops:
//!   wall clock into the mailbox, one frame, its console text to stdout, files
//!   DOOM wrote into the store, and a sleep to the next 1/35 s boundary (a
//!   `-timedemo` run skips the sleep). The loop ends at the quit prompt, at
//!   `-polydoom-tics N` and at the end of a timedemo. With `-polydoom-split` it
//!   calls the two halves in place of the whole frame.
//! - When `-display HOST:N` names an X server, [`play`] draws into an X11
//!   window through `wasm-direct-x11` ([`screen`]) and reads the keys and the
//!   mouse from it: `wasm-direct run` alone is the whole game, and an `ssh -Y`
//!   login shows it on the player's PC. `-polydoom-link PATH` sends every step
//!   to the presenter listening on the unix-domain socket `PATH`
//!   (polydoom-viewer, a watch) and takes the keys from its answers ([`link`]).
//!   A headless run leaves its last frame image in the store file
//!   `final.frame`.
//! - `-polydoom-watch PATH` turns [`play`] into the presenter of another run of
//!   the guest: it listens on `PATH`, draws the frames of the run that links to
//!   it and answers each step with the window's keys and mouse.
//!
//! The engine derives from Doom2Rust (GPL-2.0); see `../engine/README.md`.

#![feature(const_trait_impl)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

// Constants
mod consts;

// The host-free layer: mailbox, link protocol, engine seams, entry bodies
pub use polydoom_pure::{args, mailbox, memfs, platform, protocol};

// The link to a presenter
pub mod link;

// X11 window
pub mod keys;
pub mod screen;

// Works
pub mod bench;

use alloc::{collections::VecDeque, format, string::String, vec::Vec};
use core::{ptr, slice, time::Duration};

use polydoom_engine::{GameState, i_quit};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    export,
    fd::AsRawFd,
    path::PathBuf,
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, SplitPrimitive,
        U64Primitive, UnsignedPrimitive,
    },
    print::{STDIN, STDOUT},
    result::Result,
    tracing::{error, info, warn},
};
use wasm_direct_fs::{filesystem::Filesystem, writer::Writer};

use self::{
    args::{DEFAULT_ARGS, Launch},
    consts::{ARGS_CHUNK, FINAL_FRAME, SAVE_DIR, SAVE_SLOTS, TIC_MS},
    link::Link,
    mailbox::{
        INPUT_MOUSE, INPUT_SLOTS, Mailbox, STATUS_BOOT_FAILURE, STATUS_QUIT,
        STATUS_RUNNING, STATUS_TIC_LIMIT,
    },
    memfs::MemFs,
    platform::GuestPlatform,
    protocol::INPUT_RELEASE,
};

/// Boots DOOM over the mailbox ([`polydoom_pure::boot`]): the IWAD at
/// `wad_ptr`/`wad_len` and the arguments at `args_ptr`/`args_len`, then the
/// game state pointer into `state`. Answers 0 on success; a wrong magic or
/// layout, or absent IWAD bytes, set `status` to 3 and answer a negative
/// code.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "the four entries keep the safe `extern \"C\" fn(*mut \
Mailbox) -> i32` shape that every backend calls, and \
the backend hands a live mailbox for the whole run"
)]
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
pub extern "C" fn polydoom_render(mailbox: *mut Mailbox) -> i32 {
    let Some(state) = booted(mailbox) else {
        return STATUS_BOOT_FAILURE.to_signed();
    };
    // SAFETY: `booted` read the game state out of this live mailbox.
    unsafe { polydoom_pure::render(mailbox, state) }.to_signed()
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

/// Writes the console text the guest appended to stdout and resets the
/// console.
async fn drain_console(mailbox: &mut Mailbox) {
    if mailbox.console_len == 0 {
        return;
    }
    if let Err(error) = STDOUT.write(mailbox.console_text()).await {
        ::wasm_direct_core::tracing::warn!(
            "failed to write the console text: {error}"
        );
    }
    mailbox.console_len = 0;
}

/// Writes every console byte to stdout, including text still waiting in the
/// platform.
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

/// The argument text on standard input, read to its end; an empty input
/// answers [`DEFAULT_ARGS`].
pub(crate) async fn read_args() -> Result<String> {
    let mut bytes = Vec::new();
    while builtins::pipe::read(STDIN.as_raw_fd(), &mut bytes, ARGS_CHUNK, false)
        .await?
        > 0
    {}
    let text = String::from_utf8_lossy(&bytes);
    Ok(if text.trim().is_empty() {
        String::from(DEFAULT_ARGS)
    } else {
        text.into_owned()
    })
}

/// The bytes of the store file `name`; a name the store lacks comes in from
/// the same name under the run directory first.
pub(crate) async fn load(
    store: &Filesystem<'_>,
    name: &str,
) -> Result<Vec<u8>> {
    match store.read(name).await {
        Err(error) if *error.kind() == ErrorKind::NotFound => {
            let bytes =
                wasm_direct_core::fs::read(&PathBuf::try_from(name)?).await?;
            Writer::new(store.root()).write(name, &bytes).await?;
            Ok(bytes)
        }
        other => other,
    }
}

/// Loads the files a launch names before boot (`names`, the IWAD first):
/// answers the IWAD bytes and stages the PWADs and demo files. An IWAD
/// that stays unread ends the run.
pub(crate) async fn preload(
    store: &Filesystem<'_>,
    names: &[String],
) -> Result<Vec<u8>> {
    let mut wad = Vec::new();
    for (index, name) in names.iter().enumerate() {
        match load(store, name).await {
            Ok(data) => {
                info!("polydoom: loaded {name} ({} bytes)", data.len());
                if index == 0 {
                    wad = data;
                } else {
                    memfs::stage(name, data);
                }
            }
            Err(error) if index == 0 => {
                error!(
                    "polydoom: IWAD {name} failed to load ({error}), the run \
                     ends"
                );
                return Err(error);
            }
            Err(_) => {
                warn!("polydoom: {name} stays unloaded, DOOM reads the lump");
            }
        }
    }
    Ok(wad)
}

/// Writes the files DOOM saved since the last call into the store.
async fn flush_files(
    store: &Filesystem<'_>,
    mailbox: &mut Mailbox,
) -> Result<()> {
    let Some(state) = booted(mailbox) else {
        return Ok(());
    };
    let files = &mut MemFs::of(state).store;
    if !files.has_pending() {
        return Ok(());
    }
    let writer = Writer::new(store.root());
    for (name, data) in files.take_pending() {
        writer.write(&name, data.as_slice()).await?;
    }
    Ok(())
}

/// `-polydoom-watch PATH`: the work runs no DOOM of its own. It listens on
/// the unix-domain socket `PATH`, presents the frames of the run that links
/// to it (a `-polydoom-link PATH` run of the guest, on the CPU or with its
/// entries offloaded) in its X11 window, and answers each step of that run
/// with the window's keys and mouse, which the run appends to its mailbox
/// ring. The watch ends when the window closes or the run closes the link;
/// the socket and the window close on every path.
async fn watch(
    mut session: screen::Screen,
    path: &str,
    origin: i64,
) -> Result<()> {
    info!("polydoom: watch listens on {path}");
    let mut link = match Link::accept(path).await {
        Ok(link) => link,
        Err(error) => {
            error!("polydoom: watch socket {path} stays closed ({error})");
            session
                .close(wall_ms().await.unwrap_or(origin) - origin)
                .await;
            return Err(error);
        }
    };
    info!("polydoom: watch presents the run on {path} in the X11 window");
    let mut shown = WatchShown::default();
    let result = watch_loop(&mut session, &mut link, origin, &mut shown).await;
    link.close().await;
    session
        .close(wall_ms().await.unwrap_or(origin) - origin)
        .await;
    info!(
        "polydoom: watch presented {} frames, last seq {} gametic {}",
        shown.frames, shown.last_seq, shown.gametic
    );
    result
}

/// What a watch presented so far.
#[derive(Default)]
struct WatchShown {
    frames: u64,
    last_seq: u32,
    gametic: u32,
}

/// The watch loop: takes each step of the watched run, answers it at once
/// with the words the release gate passes, and presents each new frame,
/// until the window closes or the run closes the link.
async fn watch_loop(
    session: &mut screen::Screen,
    link: &mut Link,
    origin: i64,
    shown: &mut WatchShown,
) -> Result<()> {
    let mut mailbox = Mailbox::new_boxed();
    let mut gate = WatchGate::default();
    let mut sent = mailbox.input_write;
    let mut words: Vec<u16> = Vec::new();
    loop {
        // The run's next step.
        let Some(framed) = link.take(&mut mailbox).await? else {
            info!(
                "polydoom: watch source ended at seq {} gametic {}",
                shown.last_seq, shown.gametic
            );
            return Ok(());
        };

        // The window's words pass the release gate and answer the step.
        gate.pass(&mut mailbox, shown.last_seq);
        words.clear();
        while sent != mailbox.input_write {
            words.push(mailbox.input_ring[sent.to_usize() % INPUT_SLOTS]);
            sent = sent.wrapping_add(1);
        }
        link.answer(&words).await?;

        // A frame counts when its seq moves.
        let seq = mailbox.frame_seq;
        let fresh = framed && seq != 0 && seq != shown.last_seq;
        if fresh {
            shown.last_seq = seq;
            shown.frames += 1;
            shown.gametic = mailbox.frame_tic;
        }

        let now = wall_ms().await? - origin;
        match session.step(&mut mailbox, fresh, now).await {
            Ok(true) => {}
            Ok(false) => {
                info!(
                    "polydoom: watch window closed at seq {} gametic {}",
                    shown.last_seq, shown.gametic
                );
                return Ok(());
            }
            Err(error) => {
                warn!(
                    "polydoom: X11 connection ended at seq {} ({error})",
                    shown.last_seq
                );
                return Ok(());
            }
        }

        // The window's new words wait in the gate for the next answer.
        gate.take(&mut mailbox, sent);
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
            } else if word & INPUT_RELEASE != 0 {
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

/// The work `polydoom/play`: reads the argument text, loads the WADs and the
/// savegames from the store, opens the X11 window or the link, and runs
/// DOOM (or a `-polydoom-watch` presenter) until the run ends.
#[export(namespace = "polydoom", name = "play")]
pub async fn play() -> Result<()> {
    let origin = wall_ms().await?;

    // Arguments.
    let text = read_args().await?;
    let launch = Launch::parse(&text);
    let options = screen::Options::parse(&text);
    info!("polydoom: args [{}]", text.trim());

    // The IWAD for the mailbox; PWADs, demo files and the savegames of
    // earlier runs staged for boot. The run ends here, before any window
    // opens, when the IWAD stays unread. A watch runs no DOOM of its own and
    // loads nothing.
    let store = Filesystem::new(&options.store);
    let wad = if options.watch.is_some() {
        Vec::new()
    } else {
        let wad = preload(&store, &launch.preload).await?;
        for slot in 0..SAVE_SLOTS {
            let name = format!("{SAVE_DIR}doomsav{slot}.dsg");
            if let Ok(data) = load(&store, &name).await {
                info!("polydoom: loaded {name} ({} bytes)", data.len());
                memfs::stage(&name, data);
            }
        }
        wad
    };

    // Display: an X11 window when a display connects and the run names zero
    // links.
    let mut screen = if options.link.is_some() {
        None
    } else {
        match screen::Screen::open(&options).await {
            Ok(session) => session,
            Err(error) => {
                error!("polydoom: {error}");
                bail!(InvalidData);
            }
        }
    };
    if let Some(path) = options.watch.as_deref() {
        let Some(session) = screen.take() else {
            error!(
                "polydoom: -polydoom-watch draws into an X11 window: log in \
                 with ssh -Y -C and pass -display HOST:N"
            );
            bail!(InvalidData);
        };
        return watch(session, path, origin).await;
    }

    // The presenter of the link.
    let mut link = match options.link.as_deref() {
        Some(path) => match Link::connect(path).await {
            Ok(link) => {
                info!("polydoom: frames and keys over the link {path}");
                Some(link)
            }
            Err(error) => {
                error!("polydoom: link {path} stays closed ({error})");
                return Err(error);
            }
        },
        None => None,
    };

    // The game, then the link and the window close, whatever the game
    // answered.
    let args = text.into_bytes();
    let result = run(
        &launch,
        &wad,
        &args,
        origin,
        &store,
        &mut screen,
        link.as_mut(),
    )
    .await;
    let linked = link.is_some();
    if let Some(link) = link {
        link.close().await;
    }
    let windowed = screen.is_some();
    if let Some(session) = screen.take() {
        session
            .close(wall_ms().await.unwrap_or(origin) - origin)
            .await;
    }
    let frames = result?;
    if windowed {
        info!("polydoom: {frames} frames drawn, X11 window closed");
    } else if linked {
        info!("polydoom: {frames} frames sent over the link");
    } else {
        info!("polydoom: {frames} frames, the last one in {FINAL_FRAME}");
    }
    drop(wad);
    drop(args);
    Ok(())
}

/// Boots DOOM over a fresh mailbox and runs the frame loop until the quit
/// prompt, the tic limit, a timedemo's end or the window's close. The
/// caller owns and closes the window and the link. Answers the frame count.
async fn run(
    launch: &Launch,
    wad: &[u8],
    args: &[u8],
    origin: i64,
    store: &Filesystem<'_>,
    screen: &mut Option<screen::Screen>,
    mut link: Option<&mut Link>,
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

    // Engine start.
    let boot = polydoom_boot(mailbox_ptr);
    drain_all_console(&mut mailbox).await;
    if boot != 0 {
        error!("polydoom: boot failed ({boot}), status {}", mailbox.status);
        bail!(InvalidData);
    }

    let unpaced = launch.unpaced;
    let split = launch.split;
    let mut last_seq: u32 = mailbox.frame_seq;
    let mut first_gametic = mailbox.gametic.to_signed();
    let mut first_seq_ms = wall_ms().await?;

    loop {
        // Clock.
        mailbox.clock_ms = (wall_ms().await? - origin).to_unsigned().low_half();

        // One engine frame, whole or as its two halves.
        let status = if split {
            let status = polydoom_tic(mailbox_ptr);
            if status == 0 {
                polydoom_render(mailbox_ptr)
            } else {
                status
            }
        } else {
            polydoom_frame(mailbox_ptr)
        }
        .to_unsigned();
        let gametic = mailbox.gametic.to_signed();

        // Frame.
        let seq = mailbox.frame_seq;
        let fresh = seq != last_seq;
        if fresh {
            last_seq = seq;
            if seq == 1 {
                first_gametic = gametic;
                first_seq_ms = wall_ms().await?;
            }
        }
        drain_console(&mut mailbox).await;
        flush_files(store, &mut mailbox).await?;

        // Link: the step to the presenter, its keys into the input ring.
        if let Some(link) = link.as_deref_mut() {
            link.step(&mut mailbox, fresh).await?;
        }

        // X11: present, then events up to the previous sync into the input
        // ring.
        if let Some(session) = screen.as_mut() {
            let now = wall_ms().await? - origin;
            match session.step(&mut mailbox, fresh, now).await {
                Ok(true) => {}
                Ok(false) => {
                    info!("polydoom: window closed at gametic {gametic}");
                    break;
                }
                Err(error) => {
                    warn!(
                        "polydoom: X11 connection ended at gametic {gametic} \
                         ({error})"
                    );
                    break;
                }
            }
        }

        match status {
            STATUS_RUNNING => {}
            STATUS_QUIT => {
                info!("polydoom: quit at gametic {gametic}");
                break;
            }
            STATUS_TIC_LIMIT => {
                let limit = mailbox.tic_limit;
                if limit != 0 && gametic >= limit.to_signed() {
                    let now = wall_ms().await?;
                    let seconds =
                        (now - first_seq_ms).max(1).to_f64_rounded() / 1000.0;
                    info!(
                        "polydoom: tic limit at gametic {gametic}, {seq} \
                         frames, {:.2} frames/s, {:.2} gametics/s, {:.2} s \
                         total",
                        f64::from(seq.saturating_sub(1)) / seconds,
                        f64::from(gametic - first_gametic) / seconds,
                        (now - origin).to_f64_rounded() / 1000.0
                    );
                }
                break;
            }
            other => {
                warn!("polydoom: frame status {other}");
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
    // through the exit handlers, as at a vanilla quit, and reaches the store
    // below.
    let recording =
        booted(mailbox_ptr).filter(|state| state.game.g_game.demorecording);
    if let Some(state) = recording {
        i_quit(state);
    }
    drain_all_console(&mut mailbox).await;
    flush_files(store, &mut mailbox).await?;

    // A headless run leaves its last frame in the store.
    if link.is_none() && screen.is_none() {
        Writer::new(store.root())
            .write(FINAL_FRAME, mailbox.frame_image())
            .await?;
    }
    Ok(mailbox.frame_seq)
}
