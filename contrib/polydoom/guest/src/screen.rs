//! The guest's X11 window: DOOM frames through `wasm-direct-x11`, and the
//! window's keys and mouse as words in the mailbox input ring.
//!
//! [`Screen::step`] presents the 320x200 mailbox frame (within the
//! `-polydoom-fps` cap), runs one sync round trip of the session, and turns
//! its events into DOOM key words ([`crate::keys`]) and mouse words: buttons
//! 1/3/2 as bits 0/1/2, horizontal motion times [`MOUSE_GAIN`] in 10-bit
//! signed steps. It also records the session notes and a statistics event
//! every [`REPORT_MS`].

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    primitive::{Primitive, ShortPrimitive, SignedPrimitive, SplitPrimitive},
    result::Result,
    tracing::{enabled, info},
};
use wasm_direct_x11::{Display, Event, Session, WindowSpec, read_all};

pub use crate::consts::screen::{MOUSE_GAIN, REPORT_MS, TITLE};
use crate::{
    consts::{
        STORE_ROOT,
        screen::{HEIGHT, WIDTH},
    },
    keys,
    mailbox::{INPUT_MOUSE, INPUT_SLOTS, Mailbox},
    protocol::INPUT_RELEASE,
};

/// The guest options of a run, read from its argument text: the X11
/// window, the link and the store.
pub struct Options {
    /// `-polydoom-link PATH`: frames go to the presenter listening on the
    /// unix-domain socket `PATH` (polydoom-viewer, a `-polydoom-watch` run),
    /// and its answers carry the input.
    pub link: Option<String>,
    /// `-polydoom-store DIR`: the wasm-direct-fs root of every file the run
    /// reads and writes (default the run directory).
    pub store: String,
    /// `-display HOST:N`: the X server of the window (play.sh writes
    /// `$DISPLAY`).
    pub display: Option<String>,
    /// `-xauth PATH`: the Xauthority file of the cookie (play.sh writes
    /// `${XAUTHORITY:-$HOME/.Xauthority}`).
    pub xauth: Option<String>,
    /// `-polydoom-scale N`: window size 320x200 times N (default 2).
    pub scale: u32,
    /// `-polydoom-aspect`: 4:3 picture (320x240 per scale step).
    pub aspect: bool,
    /// `-polydoom-fps N`: presentation cap (default 35).
    pub fps: u32,
    /// `-polydoom-mouse`: pointer motion turns the player at all times
    /// (the pointer returns to the window centre); otherwise motion turns
    /// the player while a mouse button is held.
    pub mouse: bool,
    /// `-polydoom-watch PATH`: listen on the unix-domain socket `PATH`,
    /// present the frames of the run that links to it and answer it with
    /// this window's keys and mouse.
    pub watch: Option<String>,
}

impl Options {
    /// Reads the guest options out of the whitespace-separated argument
    /// text.
    #[inline]
    pub fn parse(text: &str) -> Self {
        let mut options = Self {
            link: None,
            store: String::from(STORE_ROOT),
            display: None,
            xauth: None,
            scale: 2,
            aspect: false,
            fps: 35,
            mouse: false,
            watch: None,
        };
        let mut tokens = text.split_whitespace();
        while let Some(token) = tokens.next() {
            let number = |value: Option<&str>, default: u32| {
                value
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(default)
            };
            let Some(flag) = Flag::of(&token.to_ascii_lowercase()) else {
                continue;
            };
            match flag {
                Flag::Link => options.link = tokens.next().map(String::from),
                Flag::Store => {
                    if let Some(root) = tokens.next() {
                        options.store = String::from(root);
                    }
                }
                Flag::Display => {
                    options.display = tokens.next().map(String::from);
                }
                Flag::Xauth => options.xauth = tokens.next().map(String::from),
                Flag::Scale => {
                    options.scale = number(tokens.next(), 2).clamp(1, 8);
                }
                Flag::Aspect => options.aspect = true,
                Flag::Fps => {
                    options.fps = number(tokens.next(), 35).clamp(1, 1000);
                }
                Flag::Mouse => options.mouse = true,
                Flag::Watch => options.watch = tokens.next().map(String::from),
            }
        }
        options
    }
}

/// An option of the guest argument text.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Flag {
    Link,
    Store,
    Display,
    Xauth,
    Scale,
    Aspect,
    Fps,
    Mouse,
    Watch,
}

impl Flag {
    /// The option a lowercase token names.
    fn of(token: &str) -> Option<Self> {
        match token {
            "-polydoom-link" => Some(Self::Link),
            "-polydoom-store" => Some(Self::Store),
            "-display" => Some(Self::Display),
            "-xauth" => Some(Self::Xauth),
            "-polydoom-scale" => Some(Self::Scale),
            "-polydoom-aspect" => Some(Self::Aspect),
            "-polydoom-fps" => Some(Self::Fps),
            "-polydoom-mouse" => Some(Self::Mouse),
            "-polydoom-watch" => Some(Self::Watch),
            _ => None,
        }
    }
}

/// Appends one event word to the mailbox input ring.
#[inline]
fn push(mailbox: &mut Mailbox, word: u16) {
    mailbox.input_ring[mailbox.input_write.to_usize() % INPUT_SLOTS] = word;
    mailbox.input_write = mailbox.input_write.wrapping_add(1);
}

/// Mouse words: buttons (bit 0 left, bit 1 right, bit 2 middle) and a
/// horizontal motion split into 10-bit signed steps.
#[inline]
fn push_mouse(mailbox: &mut Mailbox, buttons: u8, mut dx: i32) {
    loop {
        let step = dx.clamp(-512, 511);
        let motion = step.to_unsigned().low_half() & 0x3ff;
        push(mailbox, INPUT_MOUSE | u16::from(buttons & 7) << 10 | motion);
        dx -= step;
        if dx == 0 {
            break;
        }
    }
}

/// Answers whether a subscriber records the statistics events, which alone
/// read the process CPU time.
#[inline]
fn recording() -> bool {
    enabled!(::wasm_direct_core::tracing::Level::INFO)
}

/// Finds the process-stat file under a complete procfs mount.
async fn cpu_stat_path() -> String {
    const PROC_BOOTSTRAP: &str = "/proc";
    let table = read_all(&format!("{PROC_BOOTSTRAP}/self/mountinfo"))
        .await
        .unwrap_or_default();
    let mounts = table.split(|byte| *byte == b'\n').filter_map(|line| {
        let line = core::str::from_utf8(line).ok()?;
        let (mount, filesystem) = line.split_once(" - ")?;
        if filesystem.split_ascii_whitespace().next()? != "proc" {
            return None;
        }
        let mut fields = mount.split_ascii_whitespace().skip(3);
        if fields.next()? != "/" {
            return None;
        }
        fields.next().filter(|directory| directory.starts_with('/'))
    });
    let directory = mounts
        .min_by_key(|path| *path != PROC_BOOTSTRAP)
        .unwrap_or(PROC_BOOTSTRAP);
    let directory = directory
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\");
    format!("{}/self/stat", directory.trim_end_matches('/'))
}

/// User plus system CPU time of this process in clock ticks (1/100 s).
async fn cpu_ticks(path: Option<&str>) -> Option<u64> {
    let data = read_all(path?).await?;
    let text = String::from_utf8_lossy(&data);
    let (_, rest) = text.rsplit_once(')')?;
    let mut fields = rest.split_whitespace().skip(11);
    let user = fields.next()?.parse::<u64>().ok()?;
    let system = fields.next()?.parse::<u64>().ok()?;
    Some(user + system)
}

/// A live X11 window that shows DOOM and feeds its input.
pub struct Screen {
    session: Session,
    /// DOOM mouse buttons of the last mouse word.
    buttons: u8,
    /// Pointer motion in DOOM units gathered over one event batch.
    motion_dx: i32,
    fresh: bool,
    interval_ms: i64,
    next_ms: i64,
    started_ms: Option<i64>,
    cpu_stat: Option<String>,
    started_cpu: u64,
    /// Report mark: time, cpu, frames, bytes, rows.
    mark: (i64, u64, u64, u64, u64),
}

impl Screen {
    /// Connects to the display named by `-display`. Answers `Ok(None)` when
    /// `-display` is empty (the caller then runs headless) and an
    /// error with a hint when the display stays unreachable.
    pub async fn open(options: &Options) -> Result<Option<Self>> {
        let display = options.display.as_deref();
        let xauth = options.xauth.as_deref();
        let Some(display) = Display::discover(display, xauth).await? else {
            return Ok(None);
        };
        let mut spec = WindowSpec::new(TITLE, WIDTH, HEIGHT);
        spec.instance = "polydoom";
        spec.class = "Polydoom";
        spec.scale = options.scale.low_half();
        spec.aspect = options.aspect.then_some((4, 3));
        spec.relative_pointer = options.mouse;
        let session = Session::open(&display, &spec).await?;
        let mut screen = Self {
            session,
            buttons: 0,
            motion_dx: 0,
            fresh: false,
            interval_ms: 1000 / i64::from(options.fps),
            next_ms: 0,
            started_ms: None,
            cpu_stat: None,
            started_cpu: 0,
            mark: (0, 0, 0, 0, 0),
        };
        screen.record_notes();
        Ok(Some(screen))
    }

    /// One loop step after a DOOM frame: presents a fresh frame (within the
    /// fps cap), runs the session's sync round trip and writes its events
    /// into the mailbox input ring. Answers `false` once the window closed.
    pub async fn step(
        &mut self,
        mailbox: &mut Mailbox,
        fresh: bool,
        now_ms: i64,
    ) -> Result<bool> {
        if self.started_ms.is_none() {
            let cpu = if recording() {
                self.cpu_stat = Some(cpu_stat_path().await);
                cpu_ticks(self.cpu_stat.as_deref()).await.unwrap_or(0)
            } else {
                0
            };
            self.started_ms = Some(now_ms);
            self.started_cpu = cpu;
            self.mark = (now_ms, cpu, 0, 0, 0);
        }
        self.fresh |= fresh;
        if self.fresh && now_ms + 4 >= self.next_ms {
            self.fresh = false;
            self.next_ms += self.interval_ms;
            if self.next_ms < now_ms - self.interval_ms {
                self.next_ms = now_ms + self.interval_ms;
            }
            self.session.present_indexed(
                &mailbox.frame_pixels,
                &mailbox.frame_palette,
                WIDTH,
                HEIGHT,
            )?;
        }
        let events = self.session.step().await?;
        self.feed(mailbox, events);
        self.record_notes();
        self.report(now_ms).await;
        Ok(!self.session.is_closed())
    }

    /// Session events to mailbox words, in arrival order; motion gathers
    /// into one mouse word per batch, ahead of each button change.
    #[inline]
    fn feed(&mut self, mailbox: &mut Mailbox, events: Vec<Event>) {
        for event in events {
            match event {
                Event::Key {
                    keysym,
                    shifted,
                    pressed,
                } => {
                    if let Some(key) = keys::doom_key(keysym, shifted) {
                        let word = if pressed {
                            u16::from(key)
                        } else {
                            INPUT_RELEASE | u16::from(key)
                        };
                        push(mailbox, word);
                    }
                }
                Event::Button { index, pressed } => {
                    let bit = match index {
                        1 => 1,
                        3 => 2,
                        2 => 4,
                        _ => continue,
                    };
                    self.flush_motion(mailbox);
                    if pressed {
                        self.buttons |= bit;
                    } else {
                        self.buttons &= !bit;
                    }
                    push_mouse(mailbox, self.buttons, 0);
                }
                Event::Motion { dx, .. } => self.motion_dx += dx * MOUSE_GAIN,
                Event::Focus(false) => self.flush_motion(mailbox),
                Event::Focus(true) | Event::Resize { .. } | Event::Close => {}
            }
        }
        self.flush_motion(mailbox);
    }

    /// Sends the pointer motion gathered so far as mouse words.
    #[inline]
    fn flush_motion(&mut self, mailbox: &mut Mailbox) {
        if self.motion_dx != 0 {
            push_mouse(mailbox, self.buttons, self.motion_dx);
            self.motion_dx = 0;
        }
    }

    /// Records the closing statistics and closes the connection (the server
    /// then destroys the window).
    pub async fn close(mut self, now_ms: i64) {
        self.record_notes();
        let name = String::from(self.session.display_name());
        let stats = self.session.close().await;
        let started = self.started_ms.unwrap_or(now_ms);
        let seconds = (now_ms - started).max(1).to_f64_rounded() / 1000.0;
        let cpu = match self.started_ms {
            Some(_) if recording() => cpu_ticks(self.cpu_stat.as_deref())
                .await
                .unwrap_or(self.started_cpu),
            _ => self.started_cpu,
        };
        info!(
            "polydoom-x11: summary {} frames presented in {:.1} s ({:.2} \
             frames/s), {} uploads, {} rows, {} bytes to the X server ({:.0} \
             bytes/s), {} bytes back, {} key events, cpu {:.0}%, display {}",
            stats.presented,
            seconds,
            stats.presented.to_f64_rounded() / seconds,
            stats.uploads,
            stats.rows,
            stats.bytes_sent,
            stats.bytes_sent.to_f64_rounded() / seconds,
            stats.bytes_received,
            stats.key_events,
            (cpu - self.started_cpu).to_f64_rounded() / seconds,
            name
        );
    }

    /// Records the notes the session gathered.
    fn record_notes(&mut self) {
        for note in self.session.take_notes() {
            info!("polydoom-x11: {note}");
        }
    }

    /// Records a statistics event once [`REPORT_MS`] passed since the last
    /// one.
    async fn report(&mut self, now_ms: i64) {
        let (mark_ms, mark_cpu, mark_frames, mark_bytes, mark_rows) = self.mark;
        if now_ms - mark_ms < REPORT_MS || !recording() {
            return;
        }
        let cpu = cpu_ticks(self.cpu_stat.as_deref())
            .await
            .unwrap_or(mark_cpu);
        let stats = self.session.stats();
        let seconds = (now_ms - mark_ms).to_f64_rounded() / 1000.0;
        let frames = stats.presented - mark_frames;
        let bytes = stats.bytes_sent - mark_bytes;
        info!(
            "polydoom-x11: {:.1} frames/s presented, {:.0} KB/s to the X \
             server, {:.0} rows/frame, cpu {:.0}%, {} key events",
            frames.to_f64_rounded() / seconds,
            bytes.to_f64_rounded() / seconds / 1000.0,
            (stats.rows - mark_rows).to_f64_rounded()
                / frames.max(1).to_f64_rounded(),
            (cpu - mark_cpu).to_f64_rounded() / seconds,
            stats.key_events
        );
        self.mark =
            (now_ms, cpu, stats.presented, stats.bytes_sent, stats.rows);
    }
}
