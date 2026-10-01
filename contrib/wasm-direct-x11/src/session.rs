//! One X11 window of a wasm-direct guest: connection setup, the window,
//! frames and input events.
//!
//! A frame arrives as palette indices ([`Session::present_indexed`]) or as
//! RGBA bytes ([`Session::present_rgba`]). The session expands it to the
//! visual's pixel layout (depth 16, 24 or 32, the server's byte order),
//! sends the changed rows with PutImage into a pixmap of the frame size and
//! lets RENDER scale that pixmap onto the window (nearest filter,
//! Composite). Other servers receive CPU-scaled stripes straight into the
//! window. [`Session::step`] sends one GetInputFocus request, reads
//! up to the reply of the one before it and answers the events that came
//! on the way.

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use core::net::SocketAddr;

use wasm_direct_core::{
    error::{bail, error},
    primitive::{
        Primitive, ShortPrimitive, SplitPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
    result::Result,
};

use crate::{
    display::{COOKIE_NAME, Display},
    keysym::Keymap,
    wire::{self, Conn, Setup, i16_at, pad4, u16_at, u32_at},
};

/// GetInputFocus requests allowed in flight: each step waits for the reply
/// of the step before it, so one frame travels while the next one renders.
const IN_FLIGHT: usize = 2;

// Event codes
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

// Event masks
const MASK_KEY_PRESS: u32 = 1 << 0;
const MASK_KEY_RELEASE: u32 = 1 << 1;
const MASK_BUTTON_PRESS: u32 = 1 << 2;
const MASK_BUTTON_RELEASE: u32 = 1 << 3;
const MASK_POINTER_MOTION: u32 = 1 << 6;
const MASK_BUTTON_MOTION: u32 = 1 << 13;
const MASK_EXPOSURE: u32 = 1 << 15;
const MASK_STRUCTURE_NOTIFY: u32 = 1 << 17;
const MASK_FOCUS_CHANGE: u32 = 1 << 21;

// Predefined atoms
const ATOM_ATOM: u32 = 4;
const ATOM_STRING: u32 = 31;
const ATOM_WM_NAME: u32 = 39;
const ATOM_WM_NORMAL_HINTS: u32 = 40;
const ATOM_WM_SIZE_HINTS: u32 = 41;
const ATOM_WM_CLASS: u32 = 67;

/// The window a [`Session`] opens.
#[derive(Clone, Copy, Debug)]
pub struct WindowSpec<'a> {
    /// `WM_NAME` and `_NET_WM_NAME`.
    pub title: &'a str,
    /// `WM_CLASS` instance and class names.
    pub instance: &'a str,
    pub class: &'a str,
    /// Frame size in pixels; also the minimum window size.
    pub width: u16,
    pub height: u16,
    /// Picture aspect ratio (width, height), e.g. `(4, 3)` for a 320x200
    /// frame on a 4:3 screen; `None` keeps square pixels.
    pub aspect: Option<(u16, u16)>,
    /// Initial window size: the picture size times `scale`.
    pub scale: u16,
    /// Relative pointer: motion reports at all times and the pointer warps
    /// back to the window centre once it leaves the middle half. Otherwise
    /// motion reports while a button is held.
    pub relative_pointer: bool,
}

impl<'a> WindowSpec<'a> {
    /// Creates a new [`WindowSpec`] of `width`x`height` frames at scale 1,
    /// square pixels.
    #[inline]
    pub fn new(title: &'a str, width: u16, height: u16) -> Self {
        Self {
            title,
            instance: "wasm-direct",
            class: "WasmDirect",
            width,
            height,
            aspect: None,
            scale: 1,
            relative_pointer: false,
        }
    }
}

/// One input or window event, in arrival order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A key by keysym: `keysym` of the plain level, `shifted` of the
    /// shifted level. A held key reports one press (autorepeat stays
    /// inside the session), and the release carries the keysyms of its press.
    Key {
        keysym: u32,
        shifted: u32,
        pressed: bool,
    },
    /// Pointer button `index` (1 left, 2 middle, 3 right, 4 and 5 wheel).
    Button { index: u8, pressed: bool },
    /// Pointer motion in window pixels, summed over consecutive motion events.
    Motion { dx: i32, dy: i32 },
    /// Keyboard focus. A focus loss releases every held key and button
    /// right after this event.
    Focus(bool),
    /// The window's new size.
    Resize { width: u16, height: u16 },
    /// The window manager's close button or the window's destruction.
    Close,
}

/// Transfer counters of a session.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// `present_*` calls.
    pub presented: u64,
    /// Presents that sent at least one row.
    pub uploads: u64,
    /// Frame rows sent.
    pub rows: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// Key press and release events reported.
    pub key_events: u64,
    /// X11 error packets of one-way requests.
    pub errors: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Indexed,
    Rgba,
}

impl Kind {
    const fn bytes(self) -> usize {
        match self {
            Self::Indexed => 1,
            Self::Rgba => 4,
        }
    }
}

/// RENDER state: the picture format of the visual, the pixmap picture
/// (source, scaled by a transform) and the window picture (target).
struct Render {
    major: u8,
    version: (u32, u32),
    format: u32,
    source: u32,
    target: u32,
}

/// Pixels in the visual's layout and the image byte order.
struct Encoder {
    alpha: u32,
    bytes: usize,
    msb_first: bool,
    /// 8-bit red, green and blue values placed under the visual masks.
    lut: [[u32; 256]; 3],
    /// Palette entries, encoded.
    table: [[u8; 4]; 256],
}

impl Encoder {
    fn new(
        red: u32,
        green: u32,
        blue: u32,
        depth: u8,
        bytes: usize,
        msb_first: bool,
    ) -> Self {
        let mut lut = [[0u32; 256]; 3];
        for (channel_lut, mask) in lut.iter_mut().zip([red, green, blue]) {
            for (entry, value) in channel_lut.iter_mut().zip(0..=u8::MAX) {
                *entry = channel(value, mask);
            }
        }
        let alpha = if depth == 32 {
            !(red | green | blue)
        } else {
            0
        };
        Self {
            alpha,
            bytes,
            msb_first,
            lut,
            table: [[0; 4]; 256],
        }
    }

    fn encode(&self, pixel: u32) -> [u8; 4] {
        if self.msb_first {
            let be = pixel.to_be_bytes();
            match self.bytes {
                2 => [be[2], be[3], 0, 0],
                3 => [be[1], be[2], be[3], 0],
                _ => be,
            }
        } else {
            pixel.to_le_bytes()
        }
    }

    fn rgb(&self, red: u8, green: u8, blue: u8) -> [u8; 4] {
        self.encode(
            self.lut[0][usize::from(red)]
                | self.lut[1][usize::from(green)]
                | self.lut[2][usize::from(blue)]
                | self.alpha,
        )
    }

    /// `palette`: 4 bytes (R, G, B, unused) or 3 bytes (R, G, B) per entry.
    fn set_palette(&mut self, palette: &[u8]) {
        let stride = if palette.len() >= 1024 { 4 } else { 3 };
        for (index, rgb) in palette.chunks_exact(stride).take(256).enumerate() {
            self.table[index] = self.rgb(rgb[0], rgb[1], rgb[2]);
        }
    }
}

/// Answers `value` (8 bits) placed under a visual channel mask.
fn channel(value: u8, mask: u32) -> u32 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let bits = (mask >> shift).count_ones();
    let value = u32::from(value);
    let scaled = if bits >= 8 {
        value << (bits - 8)
    } else {
        value >> (8 - bits)
    };
    (scaled << shift) & mask
}

/// Expands one frame row into `out`: `cols` picks the source column of
/// every output pixel (CPU scaling), `None` copies 1:1.
fn expand_row(
    out: &mut Vec<u8>,
    row: &[u8],
    kind: Kind,
    encoder: &Encoder,
    stride: usize,
    cols: Option<&[u16]>,
) {
    let start = out.len();
    out.resize(start + stride, 0);
    let dst = &mut out[start..start + stride];
    let table = &encoder.table;
    match (kind, encoder.bytes, cols) {
        (Kind::Indexed, 4, None) => {
            let (pixels, _) = dst.as_chunks_mut::<4>();
            for (pixel, &index) in pixels.iter_mut().zip(row) {
                *pixel = table[usize::from(index)];
            }
        }
        (Kind::Indexed, 4, Some(cols)) => {
            let (pixels, _) = dst.as_chunks_mut::<4>();
            for (pixel, &col) in pixels.iter_mut().zip(cols) {
                *pixel = table[usize::from(row[usize::from(col)])];
            }
        }
        (Kind::Indexed, bytes, None) => {
            for (pixel, &index) in dst.chunks_exact_mut(bytes).zip(row) {
                pixel.copy_from_slice(&table[usize::from(index)][..bytes]);
            }
        }
        (Kind::Indexed, bytes, Some(cols)) => {
            for (pixel, &col) in dst.chunks_exact_mut(bytes).zip(cols) {
                pixel.copy_from_slice(
                    &table[usize::from(row[usize::from(col)])][..bytes],
                );
            }
        }
        (Kind::Rgba, bytes, None) => {
            let (rgbas, _) = row.as_chunks::<4>();
            for (pixel, rgba) in dst.chunks_exact_mut(bytes).zip(rgbas) {
                pixel.copy_from_slice(
                    &encoder.rgb(rgba[0], rgba[1], rgba[2])[..bytes],
                );
            }
        }
        (Kind::Rgba, bytes, Some(cols)) => {
            for (pixel, &col) in dst.chunks_exact_mut(bytes).zip(cols) {
                let at = usize::from(col) * 4;
                pixel.copy_from_slice(
                    &encoder.rgb(row[at], row[at + 1], row[at + 2])[..bytes],
                );
            }
        }
    }
}

/// Answers the first and one-past-last row where two frames of `row` bytes
/// per row differ.
fn changed_rows(
    old: &[u8],
    new: &[u8],
    row: usize,
    height: usize,
) -> (usize, usize) {
    let differs =
        |y: usize| old[y * row..(y + 1) * row] != new[y * row..(y + 1) * row];
    let Some(first) = (0..height).find(|&y| differs(y)) else {
        return (0, 0);
    };
    let last = (first..height).rev().find(|&y| differs(y)).unwrap_or(first);
    (first, last + 1)
}

/// A live X11 window: frames go out, events come back.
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
    pad_bits: usize,
    encoder: Encoder,
    keymap: Keymap,
    min_keycode: u8,
    max_keycode: u8,
    wm_protocols: u32,
    wm_delete: u32,
    aspect: Option<(u16, u16)>,
    relative: bool,
    /// Window size and the picture rectangle inside it.
    window_size: (u16, u16),
    target: (i16, i16, u16, u16),
    col_map: Vec<u16>,
    row_map: Vec<u16>,
    /// The frame format and size of the last present.
    kind: Kind,
    width: usize,
    height: usize,
    palette: Vec<u8>,
    last: Vec<u8>,
    uploaded: bool,
    exposed: bool,
    resized: bool,
    remap: bool,
    closed: bool,
    focused: bool,
    /// Held keys: keycode and the keysyms of the press.
    held: Vec<(u8, u32, u32)>,
    /// Held buttons 1..=8, bit `index - 1`.
    buttons: u8,
    pointer: Option<(i16, i16)>,
    /// A relative-pointer warp in flight: the centre it sends the pointer
    /// to, and the sync request that follows it once flushed.
    warp: Option<((i16, i16), Option<u16>)>,
    /// The XKB extension's first event code, when XKB map changes reach this
    /// client.
    xkb_event: Option<u8>,
    in_flight: Vec<u16>,
    events: Vec<Event>,
    notes: Vec<String>,
    stats: Stats,
}

impl Session {
    /// Connects to `display`, authorizes with its cookie and maps the
    /// window of `spec`. Every failure after the connect closes the socket
    /// before it answers.
    pub async fn open(
        display: &Display,
        spec: &WindowSpec<'_>,
    ) -> Result<Self> {
        let (target, connection) = if let Some(path) = display.name.unix_path()
        {
            let connection = Conn::connect_unix(&path).await;
            (path, connection)
        } else {
            let address = SocketAddr::V4(display.address);
            let connection = Conn::connect(address).await;
            (format!("{address}"), connection)
        };
        let name = &display.name.text;
        let conn = match connection {
            Ok(conn) => conn,
            Err(error) => {
                let hint = if display.name.unix() {
                    format!(
                        "DISPLAY {name} names a unix-socket X server at {target}"
                    )
                } else {
                    format!(
                        "keep the \"ssh -Y -C\" session with X11 forwarding open and run from inside it (DISPLAY {name})"
                    )
                };
                bail!(
                    ConnectionRefused,
                    "X11 connect {target} failed ({error}): {hint}",
                )
            }
        };
        let fd = conn.raw_fd();
        match Self::start(conn, display, spec).await {
            Ok(session) => Ok(session),
            Err(error) => {
                wire::close_socket(fd).await;
                Err(error)
            }
        }
    }

    /// Runs the connection setup with the display's cookie, then creates the
    /// window.
    async fn start(
        mut conn: Conn,
        display: &Display,
        spec: &WindowSpec<'_>,
    ) -> Result<Self> {
        let (auth_name, auth_data): (&[u8], &[u8]) = match &display.cookie {
            Some(cookie) => (COOKIE_NAME, cookie),
            None => (b"", b""),
        };
        let setup = conn
            .setup(auth_name, auth_data, display.name.screen)
            .await
            .map_err(|error| {
                error!(ConnectionRefused, "{error} ({})", display.describe())
            })?;
        Self::create(conn, setup, display, spec).await
    }

    /// Creates the window, its graphics contexts and its RENDER pictures.
    async fn create(
        mut conn: Conn,
        setup: Setup,
        display: &Display,
        spec: &WindowSpec<'_>,
    ) -> Result<Self> {
        let mut notes = vec![display.describe()];
        let frame = (spec.width.max(1), spec.height.max(1));

        // Atoms, extensions and the keymap, in one batch.
        let atom_names = [
            "WM_PROTOCOLS",
            "WM_DELETE_WINDOW",
            "_NET_WM_NAME",
            "UTF8_STRING",
        ];
        let mut atom_seqs = Vec::new();
        for atom in atom_names {
            conn.begin(16, 0, 8 + atom.len() + pad4(atom.len()));
            conn.u16(u16::from_usize_or_max(atom.len()));
            conn.u16(0);
            conn.bytes(atom.as_bytes());
            conn.pad();
            atom_seqs.push(conn.seq);
        }
        let mut extension_seqs = Vec::new();
        for extension in ["RENDER", "XKEYBOARD"] {
            conn.begin(98, 0, 8 + extension.len() + pad4(extension.len()));
            conn.u16(u16::from_usize_or_max(extension.len()));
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
        let mut first_events = [0u8; 2];
        for ((extension, first_event), seq) in extensions
            .iter_mut()
            .zip(first_events.iter_mut())
            .zip(extension_seqs)
        {
            let reply = conn.reply(seq).await?;
            if reply[8] != 0 {
                *extension = Some(reply[9]);
                *first_event = reply[10];
            }
        }
        let keymap =
            load_keymap(&mut conn, setup.min_keycode, setup.max_keycode)
                .await?;

        // Visual: the root visual when it is TrueColor or DirectColor, a
        // TrueColor visual of depth 24, 32 or 16 otherwise.
        let root_visual = setup
            .visuals
            .iter()
            .find(|visual| visual.id == setup.root_visual)
            .copied();
        let visual = root_visual
            .filter(|visual| visual.class >= 4)
            .or_else(|| {
                [24u8, 32, 16].iter().find_map(|&depth| {
                    setup.visuals.iter().find(|visual| visual.class == 4 && visual.depth == depth).copied()
                })
            })
            .ok_or_else(|| {
                error!(
                    Unsupported,
                    "the X server lists TrueColor visuals of depth 16, 24 or 32 \
                     nowhere",
                )
            })?;
        let format = setup
            .formats
            .iter()
            .find(|format| format.depth == visual.depth)
            .copied()
            .ok_or_else(|| {
                error!(
                    Unsupported,
                    "the X server lists pixmap formats for other depths alone",
                )
            })?;
        let bytes = usize::from(format.bpp / 8);
        if !(bytes == 2 || bytes == 3 || bytes == 4) {
            bail!(
                Unsupported,
                "pixel size {} bits stays outside 16/24/32",
                format.bpp,
            )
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

        // Window: the picture size (aspect applied) times the scale.
        let (aspect_width, aspect_height) =
            aspect_ratio(spec.aspect, frame.0, frame.1);
        let picture_height =
            (u32::from(frame.0) * aspect_height / aspect_width).max(1);
        let scale = u32::from(spec.scale.max(1));
        let width = (u32::from(frame.0) * scale).min(0x7fff).low_half();
        let height = (picture_height * scale).min(0x7fff).low_half();
        let window = conn.id();
        let event_mask = MASK_KEY_PRESS
            | MASK_KEY_RELEASE
            | MASK_BUTTON_PRESS
            | MASK_BUTTON_RELEASE
            | if spec.relative_pointer {
                MASK_POINTER_MOTION
            } else {
                MASK_BUTTON_MOTION
            }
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
        conn.u32(
            0x2 | 0x8 | 0x800 | if colormap.is_some() { 0x2000 } else { 0 },
        );
        conn.u32(0); // background pixel: black
        conn.u32(0); // border pixel
        conn.u32(event_mask);
        if let Some(colormap) = colormap {
            conn.u32(colormap);
        }

        // Window manager properties.
        let [wm_protocols, wm_delete, net_wm_name, utf8_string] = atoms;
        change_property(
            &mut conn,
            window,
            ATOM_WM_NAME,
            ATOM_STRING,
            8,
            spec.title.as_bytes(),
        );
        if net_wm_name != 0 && utf8_string != 0 {
            change_property(
                &mut conn,
                window,
                net_wm_name,
                utf8_string,
                8,
                spec.title.as_bytes(),
            );
        }
        let mut class =
            Vec::with_capacity(spec.instance.len() + spec.class.len() + 2);
        class.extend_from_slice(spec.instance.as_bytes());
        class.push(0);
        class.extend_from_slice(spec.class.as_bytes());
        class.push(0);
        change_property(
            &mut conn,
            window,
            ATOM_WM_CLASS,
            ATOM_STRING,
            8,
            &class,
        );
        change_property(
            &mut conn,
            window,
            wm_protocols,
            ATOM_ATOM,
            32,
            &wm_delete.to_le_bytes(),
        );
        let mut hints = [0u32; 18];
        hints[0] = (1 << 3) | (1 << 4); // PSize, PMinSize
        hints[3] = u32::from(width);
        hints[4] = u32::from(height);
        hints[5] = u32::from(frame.0);
        hints[6] = u32::from(frame.1);
        let hint_bytes: Vec<u8> =
            hints.iter().flat_map(|value| value.to_le_bytes()).collect();
        change_property(
            &mut conn,
            window,
            ATOM_WM_NORMAL_HINTS,
            ATOM_WM_SIZE_HINTS,
            32,
            &hint_bytes,
        );

        // Graphics contexts (graphics exposures off).
        let gc_window = conn.id();
        conn.begin(55, 0, 20);
        conn.u32(gc_window);
        conn.u32(window);
        conn.u32(0x10000);
        conn.u32(0);

        // RENDER: a frame-sized pixmap picture scaled onto the window picture.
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
            let version =
                (u32_at(&version_reply, 8), u32_at(&version_reply, 12));
            let formats_reply = conn.reply(formats_seq).await?;
            let picture_format = find_pict_format(&formats_reply, visual.id);
            if let (Some(picture_format), true) =
                (picture_format, version >= (0, 6))
            {
                let source;
                (pixmap, source) = create_source(
                    &mut conn,
                    major,
                    picture_format,
                    visual.depth,
                    window,
                    frame.0,
                    frame.1,
                );
                gc_pixmap = conn.id();
                conn.begin(55, 0, 20);
                conn.u32(gc_pixmap);
                conn.u32(pixmap);
                conn.u32(0x10000);
                conn.u32(0);
                let target = conn.id();
                conn.begin(major, 4, 20);
                conn.u32(target);
                conn.u32(window);
                conn.u32(picture_format);
                conn.u32(0);
                render = Some(Render {
                    major,
                    version,
                    format: picture_format,
                    source,
                    target,
                });
            }
        }

        // XKB detectable autorepeat: held keys repeat as presses alone.
        let mut xkb = false;
        let mut xkb_event = None;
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
                // XkbSelectEvents: XkbMapNotify for key types and symbols, so
                // a layout change reloads the keymap (XKB clients receive
                // XkbMapNotify in place of the core MappingNotify).
                conn.begin(major, 1, 16);
                conn.u16(0x100); // XkbUseCoreKbd
                conn.u16(1 << 1); // affectWhich: XkbMapNotify
                conn.u16(0); // clear
                conn.u16(0); // selectAll
                conn.u16(0x3); // affectMap: KeyTypes | KeySyms
                conn.u16(0x3); // map
                xkb_event = Some(first_events[1]);
            }
        }

        // Map and wait for the server to take everything.
        conn.begin(8, 0, 8);
        conn.u32(window);
        conn.begin(43, 0, 4);
        let sync = conn.seq;
        conn.reply(sync).await?;

        let class_name = match visual.class {
            4 => "TrueColor",
            5 => "DirectColor",
            _ => "visual",
        };
        notes.push(format!(
            "X server \"{}\" release {}, screen {}x{} depth {}, {class_name} 0x{:x} masks {:06x}/{:06x}/{:06x}, {} bpp {}",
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
        ));
        notes.push(match &render {
            Some(render) => format!(
                "RENDER {}.{} (opcode {}): {}x{} pixmap scaled on the server, nearest filter",
                render.version.0, render.version.1, render.major, frame.0, frame.1
            ),
            None => String::from("RENDER absent: CPU-scaled PutImage stripes"),
        });
        notes.push(format!(
            "window 0x{window:x} {width}x{height} \"{}\", keymap {} keycodes x {} keysyms, XKB detectable autorepeat {}, max request {} bytes",
            spec.title,
            usize::from(setup.max_keycode - setup.min_keycode) + 1,
            keymap.per,
            if xkb { "on" } else { "off (release/press pairs filtered)" },
            setup.max_request
        ));

        Ok(Self {
            conn,
            name: display.name.text.clone(),
            window,
            pixmap,
            gc_window,
            gc_pixmap,
            depth: visual.depth,
            render,
            max_request: setup.max_request.max(4096),
            pad_bits: usize::from(format.pad.max(8)),
            encoder: Encoder::new(
                visual.red,
                visual.green,
                visual.blue,
                visual.depth,
                bytes,
                setup.msb_first,
            ),
            keymap,
            min_keycode: setup.min_keycode,
            max_keycode: setup.max_keycode,
            wm_protocols,
            wm_delete,
            aspect: spec.aspect,
            relative: spec.relative_pointer,
            window_size: (width, height),
            target: (0, 0, width, height),
            col_map: Vec::new(),
            row_map: Vec::new(),
            kind: Kind::Indexed,
            width: usize::from(frame.0),
            height: usize::from(frame.1),
            palette: Vec::new(),
            last: vec![0; usize::from(frame.0) * usize::from(frame.1)],
            uploaded: false,
            exposed: true,
            resized: true,
            remap: false,
            closed: false,
            focused: false,
            held: Vec::new(),
            buttons: 0,
            pointer: None,
            warp: None,
            xkb_event,
            in_flight: Vec::new(),
            events: Vec::new(),
            notes,
            stats: Stats::default(),
        })
    }

    /// Answers the display name the session connected to.
    #[inline]
    pub fn display_name(&self) -> &str {
        &self.name
    }

    /// Answers the X11 window id.
    #[inline]
    pub fn window(&self) -> u32 {
        self.window
    }

    /// Answers the window size in pixels.
    #[inline]
    pub fn window_size(&self) -> (u16, u16) {
        self.window_size
    }

    /// Answers whether the window closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Answers whether the window holds the keyboard focus.
    #[inline]
    pub fn is_focused(&self) -> bool {
        self.focused
    }

    /// Answers the transfer counters so far.
    #[inline]
    pub fn stats(&self) -> Stats {
        Stats {
            bytes_sent: self.conn.bytes_sent,
            bytes_received: self.conn.bytes_received,
            errors: self.conn.errors,
            ..self.stats
        }
    }

    /// Takes the console lines of the session, oldest first: the setup
    /// summary and the X11 error packets of one-way requests.
    #[inline]
    pub fn take_notes(&mut self) -> Vec<String> {
        let mut notes = core::mem::take(&mut self.notes);
        notes.append(&mut self.conn.notes);
        notes
    }

    /// Presents a frame of palette indices, `width`x`height` bytes, with
    /// `palette` in 4 bytes (R, G, B, unused) or 3 bytes (R, G, B) per
    /// entry. The requests leave with the next [`Session::step`].
    pub fn present_indexed(
        &mut self,
        pixels: &[u8],
        palette: &[u8],
        width: u16,
        height: u16,
    ) -> Result<()> {
        let (width, height) = (usize::from(width), usize::from(height));
        if width == 0 || height == 0 || pixels.len() < width * height {
            bail!(
                InvalidInput,
                "indexed frame {width}x{height} takes {} bytes, {} arrived",
                width * height,
                pixels.len(),
            )
        }
        if self.kind != Kind::Indexed
            || (width, height) != (self.width, self.height)
        {
            self.set_source(Kind::Indexed, width, height);
        }
        let palette_changed = self.palette[..] != palette[..];
        if palette_changed {
            self.palette.clear();
            self.palette.extend_from_slice(palette);
            self.encoder.set_palette(palette);
        }
        self.present(&pixels[..width * height], palette_changed);
        Ok(())
    }

    /// Presents a frame of RGBA bytes (alpha unused), `width`x`height`x4
    /// bytes. The requests leave with the next [`Session::step`].
    pub fn present_rgba(
        &mut self,
        pixels: &[u8],
        width: u16,
        height: u16,
    ) -> Result<()> {
        let (width, height) = (usize::from(width), usize::from(height));
        if width == 0 || height == 0 || pixels.len() < width * height * 4 {
            bail!(
                InvalidInput,
                "RGBA frame {width}x{height} takes {} bytes, {} arrived",
                width * height * 4,
                pixels.len(),
            )
        }
        if self.kind != Kind::Rgba
            || (width, height) != (self.width, self.height)
        {
            self.set_source(Kind::Rgba, width, height);
        }
        self.present(&pixels[..width * height * 4], false);
        Ok(())
    }

    /// One round trip: pending frames and a GetInputFocus request go out,
    /// the reply of the previous step comes back, and the events on the way
    /// return in arrival order. A window exposure shows the stored frame
    /// again.
    pub async fn step(&mut self) -> Result<Vec<Event>> {
        if self.resized {
            self.resized = false;
            self.fit();
        }
        if self.exposed {
            self.refresh();
        }
        self.conn.begin(43, 0, 4);
        self.in_flight.push(self.conn.seq);
        if let Some((_, sync @ None)) = &mut self.warp {
            *sync = Some(self.conn.seq);
        }
        self.conn.flush().await?;
        while self.in_flight.len() >= IN_FLIGHT {
            let seq = self.in_flight.remove(0);
            self.conn.reply(seq).await?;
        }
        self.dispatch();
        // A warp whose following sync answered and whose motion event stayed
        // away (the pointer sat at the centre already) ends here.
        if let Some((_, Some(sync))) = self.warp
            && !self.in_flight.contains(&sync)
        {
            self.warp = None;
        }
        if self.remap {
            self.remap = false;
            // Every sync reply in flight first: `reply` passes over older
            // replies.
            for seq in core::mem::take(&mut self.in_flight) {
                self.conn.reply(seq).await?;
            }
            self.keymap =
                load_keymap(&mut self.conn, self.min_keycode, self.max_keycode)
                    .await?;
            self.dispatch();
        }
        Ok(core::mem::take(&mut self.events))
    }

    /// Sends what waits in the output buffer and closes the socket; the X
    /// server then destroys the window and every other resource of the
    /// client. Answers the final counters.
    pub async fn close(mut self) -> Stats {
        let _ = self.conn.flush().await; // ignore errors
        let stats = self.stats();
        self.conn.close().await;
        stats
    }

    /// Switches to a new frame format or size: a fresh copy of the last frame
    /// and, with RENDER, a pixmap and picture of the new size.
    fn set_source(&mut self, kind: Kind, width: usize, height: usize) {
        let sized = (width, height) != (self.width, self.height);
        self.kind = kind;
        self.width = width;
        self.height = height;
        self.last.clear();
        self.last.resize(width * height * kind.bytes(), 0);
        self.uploaded = false;
        if sized {
            if let Some(render) = self.render.as_mut() {
                self.conn.begin(render.major, 7, 8); // FreePicture
                self.conn.u32(render.source);
                self.conn.begin(54, 0, 8); // FreePixmap
                self.conn.u32(self.pixmap);
                let (pixmap, source) = create_source(
                    &mut self.conn,
                    render.major,
                    render.format,
                    self.depth,
                    self.window,
                    u16::from_usize_or_max(width),
                    u16::from_usize_or_max(height),
                );
                self.pixmap = pixmap;
                render.source = source;
            }
            self.resized = true;
        }
    }

    /// Answers the bytes per image row of `width` pixels, padded to the
    /// scanline pad.
    fn stride(&self, width: usize) -> usize {
        let bits = width * self.encoder.bytes * 8;
        bits.div_ceil(self.pad_bits) * self.pad_bits / 8
    }

    /// Places the picture rectangle for the current window size (aspect
    /// kept, centred) and sets the matching RENDER transform or CPU scaling
    /// maps.
    fn fit(&mut self) {
        let (width, height) = (
            u32::from(self.window_size.0.max(1)),
            u32::from(self.window_size.1.max(1)),
        );
        let (frame_width, frame_height) = (
            u32::from_usize_or_max(self.width),
            u32::from_usize_or_max(self.height),
        );
        let (aspect_width, aspect_height) = aspect_ratio(
            self.aspect,
            frame_width.low_half(),
            frame_height.low_half(),
        );
        let picture_width =
            width.min(height * aspect_width / aspect_height).max(1);
        let picture_height =
            (picture_width * aspect_height / aspect_width).clamp(1, height);
        self.target = (
            ((width - picture_width) / 2).low_half().to_signed(),
            ((height - picture_height) / 2).low_half().to_signed(),
            picture_width.low_half(),
            picture_height.low_half(),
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
                let sx =
                    (u64::from(frame_width) << 16) / u64::from(picture_width);
                let sy =
                    (u64::from(frame_height) << 16) / u64::from(picture_height);
                let (major, source) = (render.major, render.source);
                self.conn.begin(major, 28, 44);
                self.conn.u32(source);
                for value in
                    [sx.low_half(), 0, 0, 0, sy.low_half(), 0, 0, 0, 1 << 16]
                {
                    self.conn.u32(value);
                }
            }
            None => {
                self.col_map = (0..picture_width)
                    .map(|x| (x * frame_width / picture_width).low_half())
                    .collect();
                self.row_map = (0..picture_height)
                    .map(|y| (y * frame_height / picture_height).low_half())
                    .collect();
            }
        }
        self.exposed = true;
    }

    /// Sends the rows that changed since the last upload (every row when
    /// `full`) and composites the picture onto the window.
    fn present(&mut self, pixels: &[u8], full: bool) {
        if self.resized {
            self.resized = false;
            self.fit();
        }
        let row = self.width * self.kind.bytes();
        let full =
            full || !self.uploaded || (self.render.is_none() && self.exposed);
        let (first, end) = if full {
            (0, self.height)
        } else {
            changed_rows(&self.last, pixels, row, self.height)
        };
        if first < end {
            if self.render.is_some() {
                self.put_source_rows(pixels, first, end);
            } else {
                self.put_scaled_rows(pixels, first, end);
            }
            self.last[first * row..end * row]
                .copy_from_slice(&pixels[first * row..end * row]);
            self.uploaded = true;
            self.stats.uploads += 1;
            self.stats.rows += (end - first).to_u64();
        }
        self.composite(first < end);
        self.stats.presented += 1;
    }

    /// Shows the last frame again, after an exposure.
    fn refresh(&mut self) {
        if !self.uploaded {
            return;
        }
        if self.render.is_none() {
            let last = core::mem::take(&mut self.last);
            self.put_scaled_rows(&last, 0, self.height);
            self.last = last;
        }
        self.composite(false);
    }

    /// RENDER Composite of the pixmap picture onto the window picture.
    fn composite(&mut self, changed: bool) {
        if let Some(render) = &self.render
            && (changed || self.exposed)
        {
            let (x, y, width, height) = self.target;
            let (major, source, target) =
                (render.major, render.source, render.target);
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
        self.exposed = false;
    }

    /// Starts a PutImage request (ZPixmap) of `data` image bytes.
    #[expect(
        clippy::too_many_arguments,
        reason = "the arguments mirror the PutImage request fields one by one"
    )]
    fn put_image(
        &mut self,
        drawable: u32,
        gc: u32,
        width: usize,
        rows: usize,
        x: i16,
        y: i16,
        data: usize,
    ) {
        self.conn.begin(72, 2, 24 + data); // ZPixmap
        self.conn.u32(drawable);
        self.conn.u32(gc);
        self.conn.u16(u16::from_usize_or_max(width));
        self.conn.u16(u16::from_usize_or_max(rows));
        self.conn.i16(x);
        self.conn.i16(y);
        self.conn.u8(0);
        self.conn.u8(self.depth);
        self.conn.u16(0);
    }

    /// Sends rows `[first, end)` into the frame pixmap, split under the
    /// maximum request length.
    fn put_source_rows(&mut self, pixels: &[u8], first: usize, end: usize) {
        let (width, row) = (self.width, self.width * self.kind.bytes());
        let stride = self.stride(width);
        let per_request = ((self.max_request - 24) / stride).max(1);
        let mut y = first;
        while y < end {
            let rows = (end - y).min(per_request);
            self.put_image(
                self.pixmap,
                self.gc_pixmap,
                width,
                rows,
                0,
                u16::from_usize_or_max(y).to_signed(),
                stride * rows,
            );
            for line in y..y + rows {
                expand_row(
                    self.conn.out(),
                    &pixels[line * row..(line + 1) * row],
                    self.kind,
                    &self.encoder,
                    stride,
                    None,
                );
            }
            y += rows;
        }
    }

    /// Sends CPU-scaled stripes straight into the window for the window rows
    /// whose source rows lie in `[first, end)`.
    fn put_scaled_rows(&mut self, pixels: &[u8], first: usize, end: usize) {
        let row = self.width * self.kind.bytes();
        let (x, top, width, height) = self.target;
        let (width, height) = (usize::from(width), usize::from(height));
        let start = (0..height)
            .find(|&y| usize::from(self.row_map[y]) >= first)
            .unwrap_or(height);
        let stop = (start..height)
            .find(|&y| usize::from(self.row_map[y]) >= end)
            .unwrap_or(height);
        let stride = self.stride(width);
        let per_request = ((self.max_request - 24) / stride).max(1);
        let col_map = core::mem::take(&mut self.col_map);
        let mut y = start;
        while y < stop {
            let rows = (stop - y).min(per_request);
            self.put_image(
                self.window,
                self.gc_window,
                width,
                rows,
                x,
                top + u16::from_usize_or_max(y).to_signed(),
                stride * rows,
            );
            for line in y..y + rows {
                let source = usize::from(self.row_map[line]);
                expand_row(
                    self.conn.out(),
                    &pixels[source * row..(source + 1) * row],
                    self.kind,
                    &self.encoder,
                    stride,
                    Some(&col_map),
                );
            }
            y += rows;
        }
        self.col_map = col_map;
    }

    /// Turns the queued X11 events into [`Event`]s and window state.
    fn dispatch(&mut self) {
        let events = core::mem::take(&mut self.conn.events);
        let mut index = 0;
        while index < events.len() {
            let event = &events[index];
            index += 1;
            match event[0] & 0x7f {
                KEY_PRESS => self.key(event[1], true),
                KEY_RELEASE => {
                    // X autorepeat: a release and a press of the same key with
                    // the same time.
                    let repeat = events.get(index).is_some_and(|next| {
                        next[0] & 0x7f == KEY_PRESS
                            && next[1] == event[1]
                            && u32_at(next, 4) == u32_at(event, 4)
                    });
                    if repeat {
                        index += 1;
                    } else {
                        self.key(event[1], false);
                    }
                }
                BUTTON_PRESS | BUTTON_RELEASE => {
                    let button = event[1];
                    let pressed = event[0] & 0x7f == BUTTON_PRESS;
                    let bit = if (1..=8).contains(&button) {
                        1u8 << (button - 1)
                    } else {
                        0
                    };
                    if pressed {
                        self.buttons |= bit;
                    } else {
                        self.buttons &= !bit;
                    }
                    self.pointer = Some((i16_at(event, 24), i16_at(event, 26)));
                    self.events.push(Event::Button {
                        index: button,
                        pressed,
                    });
                }
                MOTION_NOTIFY => self.motion(
                    i16_at(event, 24),
                    i16_at(event, 26),
                    u16_at(event, 28),
                ),
                FOCUS_IN => {
                    self.focused = true;
                    self.warp = None;
                    self.events.push(Event::Focus(true));
                }
                FOCUS_OUT => {
                    self.focused = false;
                    self.warp = None;
                    self.events.push(Event::Focus(false));
                    self.release_all();
                }
                EXPOSE => {
                    if u16_at(event, 16) == 0 {
                        self.exposed = true;
                    }
                }
                CONFIGURE_NOTIFY => {
                    let size = (u16_at(event, 20), u16_at(event, 22));
                    if u32_at(event, 8) == self.window
                        && size != self.window_size
                    {
                        self.window_size = size;
                        self.resized = true;
                        self.events.push(Event::Resize {
                            width: size.0,
                            height: size.1,
                        });
                    }
                }
                DESTROY_NOTIFY => {
                    if u32_at(event, 8) == self.window {
                        self.close_event();
                    }
                }
                CLIENT_MESSAGE => {
                    if u32_at(event, 8) == self.wm_protocols
                        && u32_at(event, 12) == self.wm_delete
                    {
                        self.close_event();
                    }
                }
                MAPPING_NOTIFY => {
                    if event[4] == 1 {
                        self.remap = true;
                    }
                }
                // XkbMapNotify (xkbType 1).
                code if Some(code) == self.xkb_event && event[1] == 1 => {
                    self.remap = true
                }
                _ => {}
            }
        }
    }

    /// Reports the window's close once.
    fn close_event(&mut self) {
        if !self.closed {
            self.closed = true;
            self.events.push(Event::Close);
        }
    }

    /// Reports a key press or release by keysym; a press of a held key
    /// (autorepeat) stays inside the session, a release reports the keysyms
    /// of its press.
    fn key(&mut self, keycode: u8, pressed: bool) {
        let position = self.held.iter().position(|&(code, ..)| code == keycode);
        if pressed {
            if position.is_some() {
                return;
            }
            let keysym = self.keymap.keysym(keycode, 0);
            let shifted = self.keymap.keysym(keycode, 1);
            self.held.push((keycode, keysym, shifted));
            self.events.push(Event::Key {
                keysym,
                shifted,
                pressed: true,
            });
        } else if let Some(position) = position {
            let (_, keysym, shifted) = self.held.swap_remove(position);
            self.events.push(Event::Key {
                keysym,
                shifted,
                pressed: false,
            });
        } else {
            return;
        }
        self.stats.key_events += 1;
    }

    /// Reports pointer motion: the step from the last reported position. With a
    /// relative pointer a pointer outside the middle half of the window
    /// warps back to the centre; motion events the server sent before the
    /// warp still measure from the real position, and the warp's own event
    /// at the centre moves the reference alone.
    fn motion(&mut self, x: i16, y: i16, state: u16) {
        if let Some((centre, _)) = self.warp
            && (x, y) == centre
        {
            self.warp = None;
            self.pointer = Some(centre);
            return;
        }
        let tracking = self.relative || state & 0x0700 != 0;
        if let (true, Some((last_x, last_y))) = (tracking, self.pointer) {
            let (dx, dy) = (
                i32::from(x) - i32::from(last_x),
                i32::from(y) - i32::from(last_y),
            );
            if dx != 0 || dy != 0 {
                match self.events.last_mut() {
                    Some(Event::Motion {
                        dx: sum_x,
                        dy: sum_y,
                    }) => {
                        *sum_x += dx;
                        *sum_y += dy;
                    }
                    _ => self.events.push(Event::Motion { dx, dy }),
                }
            }
        }
        self.pointer = Some((x, y));
        if self.relative && self.focused && self.warp.is_none() {
            let (width, height) =
                (i32::from(self.window_size.0), i32::from(self.window_size.1));
            let (x, y) = (i32::from(x), i32::from(y));
            if x < width / 4
                || x > width * 3 / 4
                || y < height / 4
                || y > height * 3 / 4
            {
                let centre = (
                    (self.window_size.0 / 2).to_signed(),
                    (self.window_size.1 / 2).to_signed(),
                );
                self.conn.begin(41, 0, 24); // WarpPointer
                self.conn.u32(0);
                self.conn.u32(self.window);
                self.conn.i16(0);
                self.conn.i16(0);
                self.conn.u16(0);
                self.conn.u16(0);
                self.conn.i16(centre.0);
                self.conn.i16(centre.1);
                self.warp = Some((centre, None));
            }
        }
    }

    /// Releases every held key and button after a focus loss.
    fn release_all(&mut self) {
        for (_, keysym, shifted) in core::mem::take(&mut self.held) {
            self.events.push(Event::Key {
                keysym,
                shifted,
                pressed: false,
            });
        }
        let buttons = core::mem::take(&mut self.buttons);
        for index in 1..=8u8 {
            if buttons & (1 << (index - 1)) != 0 {
                self.events.push(Event::Button {
                    index,
                    pressed: false,
                });
            }
        }
    }
}

/// Answers the picture aspect ratio: `aspect`, or the frame's own ratio.
fn aspect_ratio(
    aspect: Option<(u16, u16)>,
    width: u16,
    height: u16,
) -> (u32, u32) {
    let (width, height) = aspect.unwrap_or((width, height));
    (u32::from(width.max(1)), u32::from(height.max(1)))
}

/// Creates a pixmap of `width`x`height` and its RENDER picture with the
/// nearest filter.
fn create_source(
    conn: &mut Conn,
    major: u8,
    format: u32,
    depth: u8,
    window: u32,
    width: u16,
    height: u16,
) -> (u32, u32) {
    let pixmap = conn.id();
    conn.begin(53, depth, 16);
    conn.u32(pixmap);
    conn.u32(window);
    conn.u16(width);
    conn.u16(height);
    let source = conn.id();
    conn.begin(major, 4, 20);
    conn.u32(source);
    conn.u32(pixmap);
    conn.u32(format);
    conn.u32(0);
    let filter = b"nearest";
    conn.begin(major, 30, 12 + filter.len() + pad4(filter.len()));
    conn.u32(source);
    conn.u16(u16::from_usize_or_max(filter.len()));
    conn.u16(0);
    conn.bytes(filter);
    conn.pad();
    (pixmap, source)
}

/// Replaces a window property with `data` in `format` bit units.
fn change_property(
    conn: &mut Conn,
    window: u32,
    property: u32,
    kind: u32,
    format: u8,
    data: &[u8],
) {
    let units = data.len() / usize::from(format / 8);
    conn.begin(18, 0, 24 + data.len() + pad4(data.len()));
    conn.u32(window);
    conn.u32(property);
    conn.u32(kind);
    conn.u8(format);
    conn.bytes(&[0; 3]);
    conn.u32(u32::from_usize_or_max(units));
    conn.bytes(data);
    conn.pad();
}

/// Loads the server keymap: GetKeyboardMapping over `min..=max`.
async fn load_keymap(conn: &mut Conn, min: u8, max: u8) -> Result<Keymap> {
    let count = max - min + 1;
    conn.begin(101, 0, 8);
    conn.u8(min);
    conn.u8(count);
    conn.u16(0);
    let seq = conn.seq;
    let reply = conn.reply(seq).await?;
    let per = reply[1];
    let (words, _) = reply[32..].as_chunks::<4>();
    let syms = words.iter().map(|&word| u32::from_le_bytes(word)).collect();
    Ok(Keymap { min, per, syms })
}

/// Answers the RENDER picture format of `visual` from a QueryPictFormats
/// reply.
fn find_pict_format(reply: &[u8], visual: u32) -> Option<u32> {
    let mut r = wire::Reader::new(reply);
    r.skip(8).ok()?;
    let formats = r.u32().ok()?.to_usize();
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
