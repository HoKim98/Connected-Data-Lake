//! The X11 client inside the guest: `wasm-direct run` executes DOOM and
//! draws it straight into a window on the player's X server.
//!
//! An `ssh -Y` login gives the process `DISPLAY=localhost:1N.0`, which sshd
//! serves on TCP 127.0.0.1:(6000+1N) and forwards to the player's PC. The
//! guest reaches it through the wasm-direct socket host calls
//! (`connect_tcp`, `send`, `recv`) and reads `DISPLAY`, `XAUTHORITY` and
//! `HOME` from `/proc/self/environ` through the fs host calls.
//!
//! - [`display`]: display name, TCP address, MIT-MAGIC-COOKIE-1.
//! - [`wire`]: connection setup, request encoding, replies and events.
//! - [`keymap`]: keysyms to DOOM key codes.
//!
//! Per frame the session expands the 320x200 palette indices to the
//! visual's pixel layout, sends the changed rows with PutImage into a
//! 320x200 pixmap, and lets RENDER scale it onto the window (nearest filter,
//! Composite), so at most 256000 bytes cross the link per frame. Without
//! RENDER it sends CPU-scaled stripes straight into the window. After each
//! frame a GetInputFocus request goes out; the loop reads up to the reply of
//! the one before it, turns every event on the way into DOOM key and mouse
//! words in the mailbox input ring, and so paces frames to the link.

pub mod display;
pub mod keymap;
pub mod wire;

use alloc::{format, string::String, vec, vec::Vec};
use core::net::{SocketAddr, SocketAddrV4};

use wasm_direct_core::print;

use crate::mailbox::{INPUT_MOUSE, INPUT_SLOTS, Mailbox};
use display::{Display, Environment};
use keymap::Keymap;
use wire::{Conn, Setup, Visual, XResult, i16_at, pad4, u16_at, u32_at};

const WIDTH: usize = 320;
const HEIGHT: usize = 200;

/// GetInputFocus requests allowed in flight: each frame waits for the reply
/// of the frame before it, so one frame travels while the next one renders.
const IN_FLIGHT: usize = 2;

/// Pointer pixels to DOOM mouse units.
const MOUSE_GAIN: i32 = 4;

/// Seconds between statistics lines.
const REPORT_MS: i64 = 5000;

const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const BUTTON_PRESS: u8 = 4;
const BUTTON_RELEASE: u8 = 5;
const MOTION_NOTIFY: u8 = 6;
const FOCUS_IN: u8 = 9;
const FOCUS_OUT: u8 = 10;
const EXPOSE: u8 = 12;
const DESTROY_NOTIFY: u8 = 17;
const CONFIGURE_NOTIFY: u8 = 22;
const CLIENT_MESSAGE: u8 = 33;
const MAPPING_NOTIFY: u8 = 34;

const MASK_KEY_PRESS: u32 = 1 << 0;
const MASK_KEY_RELEASE: u32 = 1 << 1;
const MASK_BUTTON_PRESS: u32 = 1 << 2;
const MASK_BUTTON_RELEASE: u32 = 1 << 3;
const MASK_POINTER_MOTION: u32 = 1 << 6;
const MASK_BUTTON_MOTION: u32 = 1 << 13;
const MASK_EXPOSURE: u32 = 1 << 15;
const MASK_STRUCTURE_NOTIFY: u32 = 1 << 17;
const MASK_FOCUS_CHANGE: u32 = 1 << 21;

const ATOM_ATOM: u32 = 4;
const ATOM_STRING: u32 = 31;
const ATOM_WM_NAME: u32 = 39;
const ATOM_WM_NORMAL_HINTS: u32 = 40;
const ATOM_WM_SIZE_HINTS: u32 = 41;
const ATOM_WM_CLASS: u32 = 67;

pub const TITLE: &str = "polydoom (wasm-direct run)";

/// The guest options of the X11 mode, read from `RUN/polydoom.args`.
pub struct Options {
    /// `-polydoom-files`: the file protocol (RUN/frame, RUN/input) for
    /// polydoom-viewer and headless runs.
    pub files: bool,
    /// `-display HOST:N`, ahead of `DISPLAY`.
    pub display: Option<String>,
    /// `-xauth PATH`, ahead of `XAUTHORITY` and `$HOME/.Xauthority`.
    pub xauth: Option<String>,
    /// `-polydoom-scale N`: window size 320x200 times N (default 2).
    pub scale: u32,
    /// `-polydoom-aspect`: 4:3 picture (320x240 per scale step).
    pub aspect: bool,
    /// `-polydoom-fps N`: presentation cap (default 35).
    pub fps: u32,
    /// `-polydoom-mouse`: pointer motion turns the player at all times
    /// (the pointer returns to the window centre); otherwise motion turns
    /// only while a mouse button is held.
    pub mouse: bool,
    /// `-polydoom-watch DIR`: present the frames another backend writes to
    /// `DIR/frame` (polydoom-rngd on a real or emulated RNGD PE) and send
    /// this window's keys and mouse to `DIR/input`.
    pub watch: Option<String>,
}

impl Options {
    pub fn parse(text: &str) -> Self {
        let mut options = Self {
            files: false,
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
                    .and_then(display::digits)
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or(default)
            };
            match token.to_ascii_lowercase().as_str() {
                "-polydoom-files" => options.files = true,
                "-display" => options.display = tokens.next().map(String::from),
                "-xauth" => options.xauth = tokens.next().map(String::from),
                "-polydoom-scale" => options.scale = number(tokens.next(), 2).clamp(1, 8),
                "-polydoom-aspect" => options.aspect = true,
                "-polydoom-fps" => options.fps = number(tokens.next(), 35).clamp(1, 1000),
                "-polydoom-mouse" => options.mouse = true,
                "-polydoom-watch" => options.watch = tokens.next().map(String::from),
                _ => {}
            }
        }
        options
    }
}

/// Appends one event word to the mailbox input ring.
fn push(mailbox: &mut Mailbox, word: u16) {
    mailbox.input_ring[mailbox.input_write as usize % INPUT_SLOTS] = word;
    mailbox.input_write = mailbox.input_write.wrapping_add(1);
}

/// Mouse words: buttons (bit 0 left, bit 1 right, bit 2 middle) and a
/// horizontal motion split into 10-bit signed steps.
fn push_mouse(mailbox: &mut Mailbox, buttons: u8, mut dx: i32) {
    loop {
        let step = dx.clamp(-512, 511);
        push(mailbox, INPUT_MOUSE | u16::from(buttons & 7) << 10 | (step as u16 & 0x3ff));
        dx -= step;
        if dx == 0 {
            break;
        }
    }
}

/// `value` (8 bits) placed under a visual channel mask.
fn channel(value: u8, mask: u32) -> u32 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let bits = (mask >> shift).count_ones();
    let value = u32::from(value);
    let scaled = if bits >= 8 { value << (bits - 8) } else { value >> (8 - bits) };
    (scaled << shift) & mask
}

/// Expands one row of palette indices into `out`: `cols` picks the source
/// column of every output pixel (CPU scaling), `None` copies 1:1.
fn expand_row(out: &mut Vec<u8>, row: &[u8], table: &[[u8; 4]; 256], bytes: usize, stride: usize, cols: Option<&[u16]>) {
    let start = out.len();
    out.resize(start + stride, 0);
    let dst = &mut out[start..start + stride];
    match (bytes, cols) {
        (4, None) => {
            for (pixel, &index) in dst.chunks_exact_mut(4).zip(row) {
                pixel.copy_from_slice(&table[usize::from(index)]);
            }
        }
        (4, Some(cols)) => {
            for (pixel, &col) in dst.chunks_exact_mut(4).zip(cols) {
                pixel.copy_from_slice(&table[usize::from(row[usize::from(col)])]);
            }
        }
        (bytes, None) => {
            for (pixel, &index) in dst.chunks_exact_mut(bytes).zip(row) {
                pixel.copy_from_slice(&table[usize::from(index)][..bytes]);
            }
        }
        (bytes, Some(cols)) => {
            for (pixel, &col) in dst.chunks_exact_mut(bytes).zip(cols) {
                pixel.copy_from_slice(&table[usize::from(row[usize::from(col)])][..bytes]);
            }
        }
    }
}

/// First and one-past-last row where two 320x200 frames differ.
fn changed_rows(old: &[u8], new: &[u8]) -> (usize, usize) {
    let differs = |y: usize| old[y * WIDTH..(y + 1) * WIDTH] != new[y * WIDTH..(y + 1) * WIDTH];
    let Some(first) = (0..HEIGHT).find(|&y| differs(y)) else {
        return (0, 0);
    };
    let last = (first..HEIGHT).rev().find(|&y| differs(y)).unwrap_or(first);
    (first, last + 1)
}

/// RENDER state: the pixmap picture (source, scaled by a transform) and the
/// window picture (target).
struct Render {
    major: u8,
    version: (u32, u32),
    source: u32,
    target: u32,
}

/// A live X11 window that shows DOOM and feeds its input.
pub struct Session {
    conn: Conn,
    name: String,
    window: u32,
    pixmap: u32,
    gc_window: u32,
    gc_pixmap: u32,
    depth: u8,
    render: Option<Render>,
    max_request: usize,
    bytes: usize,
    pad_bits: usize,
    msb_first: bool,
    visual: Visual,
    keymap: Keymap,
    min_keycode: u8,
    max_keycode: u8,
    wm_protocols: u32,
    wm_delete: u32,
    aspect: bool,
    mouse: bool,
    /// Window size and the picture rectangle inside it.
    window_size: (u16, u16),
    target: (i16, i16, u16, u16),
    col_map: Vec<u16>,
    row_map: Vec<u16>,
    table: [[u8; 4]; 256],
    palette: [u8; 1024],
    last: Vec<u8>,
    uploaded: bool,
    fresh: bool,
    exposed: bool,
    resized: bool,
    remap: bool,
    closed: bool,
    focused: bool,
    held: Vec<(u8, u8)>,
    buttons: u8,
    pointer: Option<(i16, i16)>,
    in_flight: Vec<u16>,
    interval_ms: i64,
    next_ms: i64,
    // statistics
    presented: u64,
    uploads: u64,
    rows_sent: u64,
    key_events: u64,
    started_ms: Option<i64>,
    started_cpu: u64,
    mark: (i64, u64, u64, u64, u64),
}

impl Session {
    /// Connects to the display named by `-display` or `DISPLAY`. Answers
    /// `Ok(None)` when neither names a display (the caller then keeps the
    /// file protocol) and an error with a hint when the display stays
    /// unreachable.
    pub async fn open(options: &Options) -> XResult<Option<Self>> {
        let env = Environment::read().await;
        let name = options
            .display
            .clone()
            .or_else(|| env.display.clone())
            .filter(|text| !text.trim().is_empty());
        let Some(name) = name else {
            return Ok(None);
        };
        let display = Display::parse(&name)
            .ok_or_else(|| format!("DISPLAY \"{name}\" reads as neither HOST:N nor :N"))?;
        let address = display.address().await.ok_or_else(|| {
            format!("host \"{}\" of DISPLAY {name} has no IPv4 address here; pass -display A.B.C.D:N", display.host)
        })?;
        let target = SocketAddr::V4(SocketAddrV4::new(address, display.port()));
        let conn = match Conn::connect(target).await {
            Ok(conn) => conn,
            Err(error) => {
                let hint = if display.unix() {
                    format!(
                        "DISPLAY {name} names a unix-socket X server and wasm-direct speaks X11 over TCP: \
                         log in with \"ssh -Y -C\" (DISPLAY becomes localhost:10.0) or start the X server with \"-listen tcp\""
                    )
                } else {
                    format!("keep the \"ssh -Y -C\" session with X11 forwarding open and run from inside it (DISPLAY {name})")
                };
                return Err(format!("X11 connect {target} failed ({error}): {hint}"));
            }
        };

        // Every failure after the connect closes the socket before it answers.
        let fd = conn.raw_fd();
        match Self::start(conn, options, &env, &display, name, target).await {
            Ok(session) => Ok(Some(session)),
            Err(error) => {
                wire::close_socket(fd).await;
                Err(error)
            }
        }
    }

    /// Authorization, the connection setup and the window on an open connection.
    async fn start(
        mut conn: Conn,
        options: &Options,
        env: &Environment,
        display: &Display,
        name: String,
        target: SocketAddr,
    ) -> XResult<Self> {
        let auth_path = display::xauthority_path(options.xauth.as_deref(), env);
        let host = display::hostname().await;
        let cookie = match &auth_path {
            Some(path) => display::read_all(path)
                .await
                .and_then(|data| display::cookie(&data, display.number, &host)),
            None => None,
        };
        let (auth_name, auth_data): (&[u8], &[u8]) = match &cookie {
            Some(cookie) => (display::COOKIE_NAME, cookie),
            None => (b"", b""),
        };
        let auth_text = match &cookie {
            Some(cookie) => format!(
                "MIT-MAGIC-COOKIE-1 ({} bytes) from {}",
                cookie.len(),
                auth_path.as_deref().unwrap_or("-")
            ),
            None => format!("no cookie for display {} in {}", display.number, auth_path.as_deref().unwrap_or("-")),
        };
        print::println!("polydoom-x11: DISPLAY {name} -> {target}, {auth_text}");
        let setup = conn
            .setup(auth_name, auth_data, display.screen)
            .await
            .map_err(|error| format!("{error} (DISPLAY {name}, {auth_text})"))?;
        Self::create(conn, setup, options, name).await
    }

    async fn create(mut conn: Conn, setup: Setup, options: &Options, name: String) -> XResult<Self> {
        // Atoms, extensions and the keymap, in one batch.
        let atom_names = ["WM_PROTOCOLS", "WM_DELETE_WINDOW", "_NET_WM_NAME", "UTF8_STRING"];
        let mut atom_seqs = Vec::new();
        for atom in atom_names {
            conn.begin(16, 0, 8 + atom.len() + pad4(atom.len()));
            conn.u16(atom.len() as u16);
            conn.u16(0);
            conn.bytes(atom.as_bytes());
            conn.pad();
            atom_seqs.push(conn.seq);
        }
        let mut extension_seqs = Vec::new();
        for extension in ["RENDER", "XKEYBOARD"] {
            conn.begin(98, 0, 8 + extension.len() + pad4(extension.len()));
            conn.u16(extension.len() as u16);
            conn.u16(0);
            conn.bytes(extension.as_bytes());
            conn.pad();
            extension_seqs.push(conn.seq);
        }
        let mut atoms = [0u32; 4];
        for (atom, seq) in atoms.iter_mut().zip(atom_seqs) {
            *atom = u32_at(&conn.reply(seq).await?, 8);
        }
        let mut extensions = [None; 2];
        for (extension, seq) in extensions.iter_mut().zip(extension_seqs) {
            let reply = conn.reply(seq).await?;
            if reply[8] != 0 {
                *extension = Some(reply[9]);
            }
        }
        let keymap = load_keymap(&mut conn, setup.min_keycode, setup.max_keycode).await?;

        // Visual: the root visual when it is TrueColor or DirectColor, a
        // TrueColor visual of depth 24, 32 or 16 otherwise.
        let root_visual = setup.visuals.iter().find(|visual| visual.id == setup.root_visual).copied();
        let visual = root_visual
            .filter(|visual| visual.class >= 4)
            .or_else(|| {
                [24u8, 32, 16].iter().find_map(|&depth| {
                    setup.visuals.iter().find(|visual| visual.class == 4 && visual.depth == depth).copied()
                })
            })
            .ok_or("the X server offers no TrueColor visual")?;
        let format = setup
            .formats
            .iter()
            .find(|format| format.depth == visual.depth)
            .copied()
            .ok_or("the X server lists no pixmap format for the visual depth")?;
        let bytes = usize::from(format.bpp / 8);
        if !(bytes == 2 || bytes == 3 || bytes == 4) {
            return Err(format!("pixel size {} bits stays outside 16/24/32", format.bpp));
        }

        let colormap = if visual.id == setup.root_visual {
            None
        } else {
            let id = conn.id();
            conn.begin(78, 0, 16);
            conn.u32(id);
            conn.u32(setup.root);
            conn.u32(visual.id);
            Some(id)
        };

        // Window.
        let logical_height = if options.aspect { 240 } else { HEIGHT as u32 };
        let width = (WIDTH as u32 * options.scale) as u16;
        let height = (logical_height * options.scale) as u16;
        let window = conn.id();
        let event_mask = MASK_KEY_PRESS
            | MASK_KEY_RELEASE
            | MASK_BUTTON_PRESS
            | MASK_BUTTON_RELEASE
            | if options.mouse { MASK_POINTER_MOTION } else { MASK_BUTTON_MOTION }
            | MASK_EXPOSURE
            | MASK_STRUCTURE_NOTIFY
            | MASK_FOCUS_CHANGE;
        let values = if colormap.is_some() { 4 } else { 3 };
        conn.begin(1, visual.depth, 32 + 4 * values);
        conn.u32(window);
        conn.u32(setup.root);
        conn.i16(0);
        conn.i16(0);
        conn.u16(width);
        conn.u16(height);
        conn.u16(0);
        conn.u16(1); // InputOutput
        conn.u32(visual.id);
        conn.u32(0x2 | 0x8 | 0x800 | if colormap.is_some() { 0x2000 } else { 0 });
        conn.u32(0); // background pixel: black
        conn.u32(0); // border pixel
        conn.u32(event_mask);
        if let Some(colormap) = colormap {
            conn.u32(colormap);
        }

        // Window manager properties.
        let [wm_protocols, wm_delete, net_wm_name, utf8_string] = atoms;
        change_property(&mut conn, window, ATOM_WM_NAME, ATOM_STRING, 8, TITLE.as_bytes());
        if net_wm_name != 0 && utf8_string != 0 {
            change_property(&mut conn, window, net_wm_name, utf8_string, 8, TITLE.as_bytes());
        }
        change_property(&mut conn, window, ATOM_WM_CLASS, ATOM_STRING, 8, b"polydoom\0Polydoom\0");
        change_property(&mut conn, window, wm_protocols, ATOM_ATOM, 32, &wm_delete.to_le_bytes());
        let mut hints = [0u32; 18];
        hints[0] = (1 << 3) | (1 << 4); // PSize, PMinSize
        hints[3] = u32::from(width);
        hints[4] = u32::from(height);
        hints[5] = WIDTH as u32;
        hints[6] = HEIGHT as u32;
        let hint_bytes: Vec<u8> = hints.iter().flat_map(|value| value.to_le_bytes()).collect();
        change_property(&mut conn, window, ATOM_WM_NORMAL_HINTS, ATOM_WM_SIZE_HINTS, 32, &hint_bytes);

        // Graphics contexts (graphics exposures off).
        let gc_window = conn.id();
        conn.begin(55, 0, 20);
        conn.u32(gc_window);
        conn.u32(window);
        conn.u32(0x10000);
        conn.u32(0);

        // RENDER: a 320x200 pixmap picture scaled onto the window picture.
        let mut render = None;
        let mut pixmap = 0;
        let mut gc_pixmap = 0;
        if let Some(major) = extensions[0] {
            conn.begin(major, 0, 12);
            conn.u32(0);
            conn.u32(11);
            let version_seq = conn.seq;
            conn.begin(major, 1, 4);
            let formats_seq = conn.seq;
            let version_reply = conn.reply(version_seq).await?;
            let version = (u32_at(&version_reply, 8), u32_at(&version_reply, 12));
            let formats_reply = conn.reply(formats_seq).await?;
            let picture_format = find_pict_format(&formats_reply, visual.id);
            if let (Some(picture_format), true) = (picture_format, version >= (0, 6)) {
                pixmap = conn.id();
                conn.begin(53, visual.depth, 16);
                conn.u32(pixmap);
                conn.u32(window);
                conn.u16(WIDTH as u16);
                conn.u16(HEIGHT as u16);
                gc_pixmap = conn.id();
                conn.begin(55, 0, 20);
                conn.u32(gc_pixmap);
                conn.u32(pixmap);
                conn.u32(0x10000);
                conn.u32(0);
                let source = conn.id();
                let target = conn.id();
                for (picture, drawable) in [(source, pixmap), (target, window)] {
                    conn.begin(major, 4, 20);
                    conn.u32(picture);
                    conn.u32(drawable);
                    conn.u32(picture_format);
                    conn.u32(0);
                }
                let filter = b"nearest";
                conn.begin(major, 30, 12 + filter.len() + pad4(filter.len()));
                conn.u32(source);
                conn.u16(filter.len() as u16);
                conn.u16(0);
                conn.bytes(filter);
                conn.pad();
                render = Some(Render { major, version, source, target });
            }
        }

        // XKB detectable autorepeat: held keys repeat as presses alone.
        let mut xkb = false;
        if let Some(major) = extensions[1] {
            conn.begin(major, 0, 8);
            conn.u16(1);
            conn.u16(0);
            let use_seq = conn.seq;
            let use_reply = conn.reply(use_seq).await?;
            if use_reply[1] != 0 {
                conn.begin(major, 21, 28);
                conn.u16(0x100); // XkbUseCoreKbd
                conn.u16(0);
                conn.u32(1); // change: DetectableAutoRepeat
                conn.u32(1); // value
                conn.u32(0);
                conn.u32(0);
                conn.u32(0);
                let flags_seq = conn.seq;
                let flags_reply = conn.reply(flags_seq).await?;
                xkb = u32_at(&flags_reply, 12) & 1 != 0;
            }
        }

        // Map and wait for the server to take everything.
        conn.begin(8, 0, 8);
        conn.u32(window);
        conn.begin(43, 0, 4);
        let sync = conn.seq;
        conn.reply(sync).await?;

        let class = match visual.class {
            4 => "TrueColor",
            5 => "DirectColor",
            _ => "visual",
        };
        print::println!(
            "polydoom-x11: X server \"{}\" release {}, screen {}x{} depth {}, {class} 0x{:x} masks {:06x}/{:06x}/{:06x}, {} bpp {}",
            setup.vendor,
            setup.release,
            setup.width,
            setup.height,
            setup.root_depth,
            visual.id,
            visual.red,
            visual.green,
            visual.blue,
            format.bpp,
            if setup.msb_first { "MSBFirst" } else { "LSBFirst" }
        );
        match &render {
            Some(render) => print::println!(
                "polydoom-x11: RENDER {}.{} (opcode {}): 320x200 pixmap scaled on the server, nearest filter",
                render.version.0,
                render.version.1,
                render.major
            ),
            None => print::println!("polydoom-x11: RENDER absent: CPU-scaled PutImage stripes"),
        }
        print::println!(
            "polydoom-x11: window 0x{window:x} {width}x{height} \"{TITLE}\", keymap {} keycodes x {} keysyms, XKB detectable autorepeat {}, max request {} bytes",
            usize::from(setup.max_keycode - setup.min_keycode) + 1,
            keymap.per,
            if xkb { "on" } else { "off (release/press pairs filtered)" },
            setup.max_request
        );

        let mut session = Self {
            conn,
            name,
            window,
            pixmap,
            gc_window,
            gc_pixmap,
            depth: visual.depth,
            render,
            max_request: setup.max_request.max(4096),
            bytes,
            pad_bits: usize::from(format.pad.max(8)),
            msb_first: setup.msb_first,
            visual,
            keymap,
            min_keycode: setup.min_keycode,
            max_keycode: setup.max_keycode,
            wm_protocols,
            wm_delete,
            aspect: options.aspect,
            mouse: options.mouse,
            window_size: (width, height),
            target: (0, 0, width, height),
            col_map: Vec::new(),
            row_map: Vec::new(),
            table: [[0; 4]; 256],
            palette: [0; 1024],
            last: vec![0; WIDTH * HEIGHT],
            uploaded: false,
            fresh: false,
            exposed: true,
            resized: true,
            remap: false,
            closed: false,
            focused: false,
            held: Vec::new(),
            buttons: 0,
            pointer: None,
            in_flight: Vec::new(),
            interval_ms: 1000 / i64::from(options.fps),
            next_ms: 0,
            presented: 0,
            uploads: 0,
            rows_sent: 0,
            key_events: 0,
            started_ms: None,
            started_cpu: 0,
            mark: (0, 0, 0, 0, 0),
        };
        session.build_table();
        session.print_notes().await;
        Ok(session)
    }

    /// One loop step after a DOOM frame: presents a fresh frame (within the
    /// fps cap), sends the sync request, reads events up to the reply of the
    /// previous sync and writes them into the mailbox input ring. Answers
    /// `false` once the window closed.
    pub async fn step(&mut self, mailbox: &mut Mailbox, fresh: bool, now_ms: i64) -> XResult<bool> {
        if self.started_ms.is_none() {
            let cpu = display::cpu_ticks().await.unwrap_or(0);
            self.started_ms = Some(now_ms);
            self.started_cpu = cpu;
            self.mark = (now_ms, cpu, 0, 0, 0);
        }
        self.fresh |= fresh;
        if self.resized {
            self.resized = false;
            self.fit();
        }
        let due = now_ms + 4 >= self.next_ms;
        if (self.fresh && due) || self.exposed {
            if self.fresh && due {
                self.fresh = false;
                self.presented += 1;
                self.next_ms += self.interval_ms;
                if self.next_ms < now_ms - self.interval_ms {
                    self.next_ms = now_ms + self.interval_ms;
                }
            }
            self.present(mailbox);
        }

        self.conn.begin(43, 0, 4);
        self.in_flight.push(self.conn.seq);
        self.conn.flush().await?;
        while self.in_flight.len() >= IN_FLIGHT {
            let seq = self.in_flight.remove(0);
            self.conn.reply(seq).await?;
        }
        self.dispatch(mailbox);
        if self.remap {
            self.remap = false;
            self.keymap = load_keymap(&mut self.conn, self.min_keycode, self.max_keycode).await?;
            self.dispatch(mailbox);
        }
        self.print_notes().await;
        self.report(now_ms).await;
        Ok(!self.closed)
    }

    /// Prints the closing statistics and closes the connection (the server
    /// then destroys the window).
    pub async fn close(mut self, now_ms: i64) {
        let _ = self.conn.flush().await;
        let started = self.started_ms.unwrap_or(now_ms);
        let seconds = ((now_ms - started).max(1)) as f64 / 1000.0;
        let cpu = match self.started_ms {
            Some(_) => display::cpu_ticks().await.unwrap_or(self.started_cpu),
            None => self.started_cpu,
        };
        print::println!(
            "polydoom-x11: summary {} frames presented in {:.1} s ({:.2} frames/s), {} uploads, {} rows, {} bytes to the X server ({:.0} bytes/s), {} bytes back, {} key events, cpu {:.0}%, display {}",
            self.presented,
            seconds,
            self.presented as f64 / seconds,
            self.uploads,
            self.rows_sent,
            self.conn.bytes_sent,
            self.conn.bytes_sent as f64 / seconds,
            self.conn.bytes_received,
            self.key_events,
            (cpu - self.started_cpu) as f64 / seconds,
            self.name
        );
        self.conn.close().await;
    }

    async fn print_notes(&mut self) {
        for note in core::mem::take(&mut self.conn.notes) {
            print::println!("polydoom-x11: {note}");
        }
    }

    async fn report(&mut self, now_ms: i64) {
        let (mark_ms, mark_cpu, mark_frames, mark_bytes, mark_rows) = self.mark;
        if now_ms - mark_ms < REPORT_MS {
            return;
        }
        let cpu = display::cpu_ticks().await.unwrap_or(mark_cpu);
        let seconds = (now_ms - mark_ms) as f64 / 1000.0;
        let frames = self.presented - mark_frames;
        let bytes = self.conn.bytes_sent - mark_bytes;
        print::println!(
            "polydoom-x11: {:.1} frames/s presented, {:.0} KB/s to the X server, {:.0} rows/frame, cpu {:.0}%, {} key events",
            frames as f64 / seconds,
            bytes as f64 / seconds / 1000.0,
            (self.rows_sent - mark_rows) as f64 / (frames.max(1)) as f64,
            (cpu - mark_cpu) as f64 / seconds,
            self.key_events
        );
        self.mark = (now_ms, cpu, self.presented, self.conn.bytes_sent, self.rows_sent);
    }

    /// Palette entries in the visual's pixel layout and the image byte order.
    fn build_table(&mut self) {
        let alpha = if self.depth == 32 {
            !(self.visual.red | self.visual.green | self.visual.blue)
        } else {
            0
        };
        for (entry, rgba) in self.table.iter_mut().zip(self.palette.chunks_exact(4)) {
            let pixel = channel(rgba[0], self.visual.red)
                | channel(rgba[1], self.visual.green)
                | channel(rgba[2], self.visual.blue)
                | alpha;
            *entry = if self.msb_first {
                let be = pixel.to_be_bytes();
                match self.bytes {
                    2 => [be[2], be[3], 0, 0],
                    3 => [be[1], be[2], be[3], 0],
                    _ => be,
                }
            } else {
                pixel.to_le_bytes()
            };
        }
    }

    /// Bytes per image row of `width` pixels, padded to the scanline pad.
    fn stride(&self, width: usize) -> usize {
        let bits = width * self.bytes * 8;
        bits.div_ceil(self.pad_bits) * self.pad_bits / 8
    }

    /// The picture rectangle for the current window size (aspect kept,
    /// centred) and the matching RENDER transform or CPU scaling maps.
    fn fit(&mut self) {
        let (width, height) = (u32::from(self.window_size.0.max(1)), u32::from(self.window_size.1.max(1)));
        let logical = if self.aspect { 240 } else { HEIGHT as u32 };
        let picture_width = width.min(WIDTH as u32 * height / logical).max(1);
        let picture_height = (picture_width * logical / WIDTH as u32).clamp(1, height);
        self.target = (
            ((width - picture_width) / 2) as i16,
            ((height - picture_height) / 2) as i16,
            picture_width as u16,
            picture_height as u16,
        );
        // Clear the whole window to the black background.
        self.conn.begin(61, 0, 16);
        self.conn.u32(self.window);
        self.conn.i16(0);
        self.conn.i16(0);
        self.conn.u16(0);
        self.conn.u16(0);
        match &self.render {
            Some(render) => {
                let sx = ((WIDTH as u64) << 16) / u64::from(picture_width);
                let sy = ((HEIGHT as u64) << 16) / u64::from(picture_height);
                let (major, source) = (render.major, render.source);
                self.conn.begin(major, 28, 44);
                self.conn.u32(source);
                for value in [sx as u32, 0, 0, 0, sy as u32, 0, 0, 0, 1 << 16] {
                    self.conn.u32(value);
                }
            }
            None => {
                self.col_map = (0..picture_width).map(|x| (x * WIDTH as u32 / picture_width) as u16).collect();
                self.row_map = (0..picture_height).map(|y| (y * HEIGHT as u32 / picture_height) as u16).collect();
            }
        }
        self.exposed = true;
    }

    /// Sends the rows that changed since the last upload (all rows after a
    /// palette change) and composites the picture onto the window.
    fn present(&mut self, mailbox: &Mailbox) {
        let palette_changed = self.palette[..] != mailbox.frame_palette[..];
        if palette_changed {
            self.palette.copy_from_slice(&mailbox.frame_palette);
            self.build_table();
        }
        let pixels = &mailbox.frame_pixels[..];
        let full = !self.uploaded || palette_changed || (self.render.is_none() && self.exposed);
        let (first, end) = if full { (0, HEIGHT) } else { changed_rows(&self.last, pixels) };
        if first < end {
            if self.render.is_some() {
                self.put_source_rows(pixels, first, end);
            } else {
                self.put_scaled_rows(pixels, first, end);
            }
            self.last[first * WIDTH..end * WIDTH].copy_from_slice(&pixels[first * WIDTH..end * WIDTH]);
            self.uploaded = true;
            self.uploads += 1;
            self.rows_sent += (end - first) as u64;
        }
        if let Some(render) = &self.render {
            if first < end || self.exposed {
                let (x, y, width, height) = self.target;
                let (major, source, target) = (render.major, render.source, render.target);
                self.conn.begin(major, 8, 36);
                self.conn.u8(1); // PictOpSrc
                self.conn.bytes(&[0; 3]);
                self.conn.u32(source);
                self.conn.u32(0);
                self.conn.u32(target);
                for value in [0i16, 0, 0, 0, x, y] {
                    self.conn.i16(value);
                }
                self.conn.u16(width);
                self.conn.u16(height);
            }
        }
        self.exposed = false;
    }

    fn put_image(&mut self, drawable: u32, gc: u32, width: usize, rows: usize, x: i16, y: i16, data: usize) {
        self.conn.begin(72, 2, 24 + data); // ZPixmap
        self.conn.u32(drawable);
        self.conn.u32(gc);
        self.conn.u16(width as u16);
        self.conn.u16(rows as u16);
        self.conn.i16(x);
        self.conn.i16(y);
        self.conn.u8(0);
        self.conn.u8(self.depth);
        self.conn.u16(0);
    }

    /// Rows `[first, end)` into the 320x200 pixmap, split under the maximum request length.
    fn put_source_rows(&mut self, pixels: &[u8], first: usize, end: usize) {
        let stride = self.stride(WIDTH);
        let per_request = ((self.max_request - 24) / stride).max(1);
        let mut y = first;
        while y < end {
            let rows = (end - y).min(per_request);
            self.put_image(self.pixmap, self.gc_pixmap, WIDTH, rows, 0, y as i16, stride * rows);
            for row in y..y + rows {
                expand_row(self.conn.out(), &pixels[row * WIDTH..(row + 1) * WIDTH], &self.table, self.bytes, stride, None);
            }
            y += rows;
        }
    }

    /// CPU-scaled stripes straight into the window for the window rows
    /// whose source rows lie in `[first, end)`.
    fn put_scaled_rows(&mut self, pixels: &[u8], first: usize, end: usize) {
        let (x, top, width, height) = self.target;
        let (width, height) = (usize::from(width), usize::from(height));
        let start = (0..height).find(|&y| usize::from(self.row_map[y]) >= first).unwrap_or(height);
        let stop = (start..height).find(|&y| usize::from(self.row_map[y]) >= end).unwrap_or(height);
        let stride = self.stride(width);
        let per_request = ((self.max_request - 24) / stride).max(1);
        let col_map = core::mem::take(&mut self.col_map);
        let mut y = start;
        while y < stop {
            let rows = (stop - y).min(per_request);
            self.put_image(self.window, self.gc_window, width, rows, x, top + y as i16, stride * rows);
            for row in y..y + rows {
                let source = usize::from(self.row_map[row]);
                expand_row(
                    self.conn.out(),
                    &pixels[source * WIDTH..(source + 1) * WIDTH],
                    &self.table,
                    self.bytes,
                    stride,
                    Some(&col_map),
                );
            }
            y += rows;
        }
        self.col_map = col_map;
    }

    /// Turns the queued X11 events into mailbox words and window state.
    fn dispatch(&mut self, mailbox: &mut Mailbox) {
        let events = core::mem::take(&mut self.conn.events);
        let mut index = 0;
        while index < events.len() {
            let event = &events[index];
            index += 1;
            match event[0] & 0x7f {
                KEY_PRESS => self.key(mailbox, event[1], true),
                KEY_RELEASE => {
                    // X autorepeat: a release and a press of the same key with the same time.
                    let repeat = events.get(index).is_some_and(|next| {
                        next[0] & 0x7f == KEY_PRESS && next[1] == event[1] && u32_at(next, 4) == u32_at(event, 4)
                    });
                    if repeat {
                        index += 1;
                    } else {
                        self.key(mailbox, event[1], false);
                    }
                }
                BUTTON_PRESS | BUTTON_RELEASE => {
                    let bit = match event[1] {
                        1 => 1,
                        3 => 2,
                        2 => 4,
                        _ => continue,
                    };
                    if event[0] & 0x7f == BUTTON_PRESS {
                        self.buttons |= bit;
                    } else {
                        self.buttons &= !bit;
                    }
                    self.pointer = Some((i16_at(event, 24), i16_at(event, 26)));
                    push_mouse(mailbox, self.buttons, 0);
                }
                MOTION_NOTIFY => self.motion(mailbox, i16_at(event, 24), i16_at(event, 26), u16_at(event, 28)),
                FOCUS_IN => self.focused = true,
                FOCUS_OUT => {
                    self.focused = false;
                    self.release_all(mailbox);
                }
                EXPOSE => {
                    if u16_at(event, 16) == 0 {
                        self.exposed = true;
                    }
                }
                CONFIGURE_NOTIFY => {
                    let size = (u16_at(event, 20), u16_at(event, 22));
                    if u32_at(event, 8) == self.window && size != self.window_size {
                        self.window_size = size;
                        self.resized = true;
                    }
                }
                DESTROY_NOTIFY => {
                    if u32_at(event, 8) == self.window {
                        self.closed = true;
                    }
                }
                CLIENT_MESSAGE => {
                    if u32_at(event, 8) == self.wm_protocols && u32_at(event, 12) == self.wm_delete {
                        self.closed = true;
                    }
                }
                MAPPING_NOTIFY => {
                    if event[4] == 1 {
                        self.remap = true;
                    }
                }
                _ => {}
            }
        }
    }

    /// A key press or release by keysym; a press of a held key (autorepeat)
    /// changes nothing, a release sends the DOOM key chosen at press time.
    fn key(&mut self, mailbox: &mut Mailbox, keycode: u8, pressed: bool) {
        let position = self.held.iter().position(|&(code, _)| code == keycode);
        if pressed {
            if position.is_some() {
                return;
            }
            if let Some(key) = self.keymap.doom_key(keycode) {
                self.held.push((keycode, key));
                push(mailbox, u16::from(key));
                self.key_events += 1;
            }
        } else if let Some(position) = position {
            let (_, key) = self.held.swap_remove(position);
            push(mailbox, 0x8000 | u16::from(key));
            self.key_events += 1;
        }
    }

    fn motion(&mut self, mailbox: &mut Mailbox, x: i16, y: i16, state: u16) {
        let tracking = self.mouse || state & 0x0700 != 0;
        if let (true, Some((last_x, _))) = (tracking, self.pointer) {
            let dx = i32::from(x) - i32::from(last_x);
            if dx != 0 {
                push_mouse(mailbox, self.buttons, dx * MOUSE_GAIN);
            }
        }
        self.pointer = Some((x, y));
        if self.mouse && self.focused {
            let (width, height) = (i32::from(self.window_size.0), i32::from(self.window_size.1));
            let (x, y) = (i32::from(x), i32::from(y));
            if x < width / 4 || x > width * 3 / 4 || y < height / 4 || y > height * 3 / 4 {
                let centre = ((width / 2) as i16, (height / 2) as i16);
                self.conn.begin(41, 0, 24);
                self.conn.u32(0);
                self.conn.u32(self.window);
                self.conn.i16(0);
                self.conn.i16(0);
                self.conn.u16(0);
                self.conn.u16(0);
                self.conn.i16(centre.0);
                self.conn.i16(centre.1);
                self.pointer = Some(centre);
            }
        }
    }

    /// Focus loss: every held key and mouse button goes up.
    fn release_all(&mut self, mailbox: &mut Mailbox) {
        for (_, key) in core::mem::take(&mut self.held) {
            push(mailbox, 0x8000 | u16::from(key));
        }
        if self.buttons != 0 {
            self.buttons = 0;
            push_mouse(mailbox, 0, 0);
        }
    }
}

fn change_property(conn: &mut Conn, window: u32, property: u32, kind: u32, format: u8, data: &[u8]) {
    let units = data.len() / usize::from(format / 8);
    conn.begin(18, 0, 24 + data.len() + pad4(data.len()));
    conn.u32(window);
    conn.u32(property);
    conn.u32(kind);
    conn.u8(format);
    conn.bytes(&[0; 3]);
    conn.u32(units as u32);
    conn.bytes(data);
    conn.pad();
}

/// GetKeyboardMapping over `min..=max`.
async fn load_keymap(conn: &mut Conn, min: u8, max: u8) -> XResult<Keymap> {
    let count = max - min + 1;
    conn.begin(101, 0, 8);
    conn.u8(min);
    conn.u8(count);
    conn.u16(0);
    let seq = conn.seq;
    let reply = conn.reply(seq).await?;
    let per = reply[1];
    let syms = reply[32..].chunks_exact(4).map(|chunk| u32_at(chunk, 0)).collect();
    Ok(Keymap { min, per, syms })
}

/// The RENDER picture format of `visual` from a QueryPictFormats reply.
fn find_pict_format(reply: &[u8], visual: u32) -> Option<u32> {
    let mut r = wire::Reader::new(reply);
    r.skip(8).ok()?;
    let formats = r.u32().ok()? as usize;
    let screens = r.u32().ok()?;
    r.skip(16).ok()?;
    r.skip(formats * 28).ok()?;
    for _ in 0..screens {
        let depths = r.u32().ok()?;
        r.skip(4).ok()?;
        for _ in 0..depths {
            r.skip(2).ok()?;
            let visuals = r.u16().ok()?;
            r.skip(4).ok()?;
            for _ in 0..visuals {
                let id = r.u32().ok()?;
                let format = r.u32().ok()?;
                if id == visual {
                    return Some(format);
                }
            }
        }
    }
    None
}
