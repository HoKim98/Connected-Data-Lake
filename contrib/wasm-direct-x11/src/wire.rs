//! The X11 connection over the wasm-direct socket host calls: request
//! encoding (byte order `'l'`, little-endian), the connection setup, and a
//! buffered reader that splits the stream into replies, errors and events.

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::net::SocketAddr;

use wasm_direct_core::{
    builtins,
    error::{bail, error},
    fd::{IntoRawFd, RawFd},
    path::PathBuf,
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};

/// The packet code of an error.
pub const ERROR: u8 = 0;
/// The packet code of a reply.
pub const REPLY: u8 = 1;
/// The event code of a generic event, which carries a length.
pub const GENERIC_EVENT: u8 = 35;

/// One X11 visual of the chosen screen.
#[derive(Clone, Copy, Debug)]
pub struct Visual {
    pub id: u32,
    pub depth: u8,
    pub class: u8,
    pub red: u32,
    pub green: u32,
    pub blue: u32,
}

/// One pixmap format: depth, bits per pixel, scanline pad in bits.
#[derive(Clone, Copy, Debug)]
pub struct Format {
    pub depth: u8,
    pub bpp: u8,
    pub pad: u8,
}

/// What the connection setup reply tells the client.
pub struct Setup {
    pub release: u32,
    pub vendor: String,
    pub id_base: u32,
    pub id_mask: u32,
    /// Largest request in bytes.
    pub max_request: usize,
    /// Image byte order: MSBFirst.
    pub msb_first: bool,
    pub min_keycode: u8,
    pub max_keycode: u8,
    pub formats: Vec<Format>,
    pub root: u32,
    pub colormap: u32,
    pub black: u32,
    pub width: u16,
    pub height: u16,
    pub root_visual: u32,
    pub root_depth: u8,
    pub visuals: Vec<Visual>,
}

/// Bounds-checked little-endian reader over a reply body.
pub struct Reader<'a> {
    data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    /// Creates a new [`Reader`] at the start of `data`.
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Reads one byte.
    #[inline]
    pub fn u8(&mut self) -> Result<u8> {
        let Some(&value) = self.data.get(self.pos) else {
            bail!(UnexpectedEof, "short X11 packet")
        };
        self.pos += 1;
        Ok(value)
    }

    /// Reads one little-endian `u16`.
    #[inline]
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from(self.u8()?) | u16::from(self.u8()?) << 8)
    }

    /// Reads one little-endian `u32`.
    #[inline]
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from(self.u16()?) | u32::from(self.u16()?) << 16)
    }

    /// Skips `count` bytes.
    #[inline]
    pub fn skip(&mut self, count: usize) -> Result<()> {
        if self.pos + count > self.data.len() {
            bail!(UnexpectedEof, "short X11 packet")
        }
        self.pos += count;
        Ok(())
    }

    /// Reads `count` bytes.
    #[inline]
    pub fn bytes(&mut self, count: usize) -> Result<&'a [u8]> {
        let start = self.pos;
        self.skip(count)?;
        Ok(&self.data[start..start + count])
    }
}

/// Answers the little-endian `u16` at `at`.
#[inline]
pub fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

/// Answers the little-endian `i16` at `at`.
#[inline]
pub fn i16_at(data: &[u8], at: usize) -> i16 {
    i16::from_le_bytes([data[at], data[at + 1]])
}

/// Answers the little-endian `u32` at `at`.
#[inline]
pub fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// Answers the bytes of padding that bring `len` to a multiple of 4.
#[inline]
pub const fn pad4(len: usize) -> usize {
    (4 - len % 4) % 4
}

/// An open X11 connection.
///
/// It keeps the socket as a raw descriptor, and [`Conn::close`] (or
/// [`close_socket`] with [`Conn::raw_fd`]) closes it through the host call
/// on every path.
pub struct Conn {
    fd: RawFd,
    out: Vec<u8>,
    input: Vec<u8>,
    read: usize,
    /// Sequence number of the last request written.
    pub seq: u16,
    /// Events that arrived while the client read replies, oldest first.
    pub events: Vec<[u8; 32]>,
    /// Error lines for the console, oldest first.
    pub notes: Vec<String>,
    pub errors: u32,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    next_id: u32,
    id_base: u32,
    id_mask: u32,
}

impl Conn {
    /// Opens a TCP connection and answers the error of a failed connect.
    pub async fn connect(addr: SocketAddr) -> Result<Self> {
        let fd = builtins::socket::connect_tcp(addr).await?;
        Ok(Self {
            fd: fd.into_raw_fd(),
            out: Vec::with_capacity(300_000),
            input: Vec::with_capacity(65_536),
            read: 0,
            seq: 0,
            events: Vec::new(),
            notes: Vec::new(),
            errors: 0,
            bytes_sent: 0,
            bytes_received: 0,
            next_id: 0,
            id_base: 0,
            id_mask: 0,
        })
    }

    /// Opens a unix-domain socket connection and answers the error of a failed
    /// connect.
    pub async fn connect_unix(path: &str) -> Result<Self> {
        let path = PathBuf::try_from(path)?;
        let fd = builtins::socket::connect_unix(&path).await?;
        Ok(Self {
            fd: fd.into_raw_fd(),
            out: Vec::with_capacity(300_000),
            input: Vec::with_capacity(65_536),
            read: 0,
            seq: 0,
            events: Vec::new(),
            notes: Vec::new(),
            errors: 0,
            bytes_sent: 0,
            bytes_received: 0,
            next_id: 0,
            id_base: 0,
            id_mask: 0,
        })
    }

    /// Closes the socket; the X server then destroys every resource of the
    /// client.
    #[inline]
    pub async fn close(self) {
        close_socket(self.fd).await;
    }

    /// Answers the socket descriptor, for [`close_socket`] after the
    /// connection moved on.
    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Answers a fresh resource id.
    #[inline]
    pub fn id(&mut self) -> u32 {
        self.next_id += 1;
        let shift = self.id_mask.trailing_zeros();
        self.id_base | ((self.next_id << shift) & self.id_mask)
    }

    /// Starts a request of `bytes` total bytes (header included, a multiple
    /// of 4).
    #[inline]
    pub fn begin(&mut self, opcode: u8, data: u8, bytes: usize) {
        self.seq = self.seq.wrapping_add(1);
        self.out.push(opcode);
        self.out.push(data);
        self.u16(u16::from_usize_or_max(bytes / 4));
    }

    /// Writes one byte.
    #[inline]
    pub fn u8(&mut self, value: u8) {
        self.out.push(value);
    }

    /// Writes one little-endian `u16`.
    #[inline]
    pub fn u16(&mut self, value: u16) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// Writes one little-endian `i16`.
    #[inline]
    pub fn i16(&mut self, value: i16) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// Writes one little-endian `u32`.
    #[inline]
    pub fn u32(&mut self, value: u32) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// Writes `value` as it stands.
    #[inline]
    pub fn bytes(&mut self, value: &[u8]) {
        self.out.extend_from_slice(value);
    }

    /// Writes zero bytes up to the next multiple of 4 of the output buffer,
    /// which always holds whole requests.
    #[inline]
    pub fn pad(&mut self) {
        let count = pad4(self.out.len());
        self.out.extend_from_slice(&[0; 3][..count]);
    }

    /// Answers the output buffer, for image data written in place.
    #[inline]
    pub fn out(&mut self) -> &mut Vec<u8> {
        &mut self.out
    }

    /// Answers the bytes waiting in the output buffer.
    #[inline]
    pub fn pending(&self) -> usize {
        self.out.len()
    }

    /// Sends the whole output buffer.
    pub async fn flush(&mut self) -> Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }

        // Send
        let count = self.out.len().to_u64();
        let sent = builtins::socket::send(&self.out[..], self.fd, count, false)
            .await?;
        self.bytes_sent += sent;
        self.out.clear();

        // Complete
        if sent != count {
            bail!(WriteZero, "send: {sent} of {count} bytes left the client")
        }
        Ok(())
    }

    /// Reads until `need` unread bytes wait in the input buffer.
    async fn fill(&mut self, need: usize) -> Result<()> {
        while self.input.len() - self.read < need {
            if self.read > 0 {
                self.input.drain(..self.read);
                self.read = 0;
            }
            let got =
                builtins::socket::recv(self.fd, &mut self.input, 65_536, true)
                    .await?;
            if got == 0 {
                bail!(ConnectionAborted, "the X server closed the connection")
            }
            self.bytes_received += got;
        }
        Ok(())
    }

    /// Reads the next packet: a reply, an error or an event, with its full
    /// length.
    pub async fn packet(&mut self) -> Result<Vec<u8>> {
        self.fill(32).await?;
        let head = &self.input[self.read..self.read + 32];
        let extra = if head[0] == REPLY || head[0] & 0x7f == GENERIC_EVENT {
            u32_at(head, 4).to_usize() * 4
        } else {
            0
        };
        self.fill(32 + extra).await?;
        let packet = self.input[self.read..self.read + 32 + extra].to_vec();
        self.read += 32 + extra;
        Ok(packet)
    }

    /// Flushes, then reads until the reply to request `seq`.
    ///
    /// Events on the way queue in [`Conn::events`]; errors of other requests
    /// land in [`Conn::notes`].
    pub async fn reply(&mut self, seq: u16) -> Result<Vec<u8>> {
        self.flush().await?;
        loop {
            let packet = self.packet().await?;
            let packet_seq = u16_at(&packet, 2);
            match packet[0] {
                REPLY if packet_seq == seq => return Ok(packet),
                REPLY => {}
                ERROR => {
                    let text = describe_error(&packet);
                    if packet_seq == seq {
                        bail!(InvalidInput, "{text}")
                    }
                    self.errors += 1;
                    if self.errors <= 8 {
                        self.notes.push(text);
                    }
                }
                _ => {
                    let mut event = [0u8; 32];
                    event.copy_from_slice(&packet[..32]);
                    self.events.push(event);
                }
            }
        }
    }

    /// Runs the connection setup: byte order `'l'`, protocol 11.0, the
    /// authorization pair, then the setup reply for screen `screen`.
    pub async fn setup(
        &mut self,
        auth_name: &[u8],
        auth_data: &[u8],
        screen: u32,
    ) -> Result<Setup> {
        // Send the connection request
        self.out.push(b'l');
        self.out.push(0);
        self.u16(11);
        self.u16(0);
        self.u16(u16::from_usize_or_max(auth_name.len()));
        self.u16(u16::from_usize_or_max(auth_data.len()));
        self.u16(0);
        self.bytes(auth_name);
        self.pad();
        self.bytes(auth_data);
        self.pad();
        self.flush().await?;

        // Receive the setup reply
        self.fill(8).await?;
        let status = self.input[self.read];
        let reason = usize::from(self.input[self.read + 1]);
        let words = usize::from(u16_at(&self.input, self.read + 6));
        self.fill(8 + words * 4).await?;
        let body =
            self.input[self.read + 8..self.read + 8 + words * 4].to_vec();
        self.read += 8 + words * 4;

        // Complete
        match status {
            1 => {
                let setup = parse_setup(&body, screen)?;
                self.id_base = setup.id_base;
                self.id_mask = setup.id_mask;
                Ok(setup)
            }
            0 => Err(error!(
                ConnectionRefused,
                "the X server refused the connection: {}",
                String::from_utf8_lossy(&body[..reason.min(body.len())]).trim(),
            )),
            _ => Err(error!(
                PermissionDenied,
                "the X server asks for further authentication: {}",
                String::from_utf8_lossy(&body).trim_end_matches('\0').trim(),
            )),
        }
    }
}

/// Parses the setup reply body for screen `screen`.
fn parse_setup(body: &[u8], screen: u32) -> Result<Setup> {
    // Parse the fixed part
    let mut r = Reader::new(body);
    let release = r.u32()?;
    let id_base = r.u32()?;
    let id_mask = r.u32()?;
    r.skip(4)?;
    let vendor_len = usize::from(r.u16()?);
    let max_request = usize::from(r.u16()?) * 4;
    let screens = u32::from(r.u8()?);
    let format_count = r.u8()?;
    let msb_first = r.u8()? == 1;
    r.skip(3)?;
    let min_keycode = r.u8()?;
    let max_keycode = r.u8()?;
    r.skip(4)?;
    let vendor = String::from_utf8_lossy(r.bytes(vendor_len)?).into_owned();
    r.skip(pad4(vendor_len))?;

    // Parse the pixmap formats
    let mut formats = Vec::new();
    for _ in 0..format_count {
        let depth = r.u8()?;
        let bpp = r.u8()?;
        let pad = r.u8()?;
        r.skip(5)?;
        formats.push(Format { depth, bpp, pad });
    }
    if screen >= screens {
        bail!(
            InvalidInput,
            "the X server has {screens} screen(s), the display names screen \
             {screen}",
        )
    }

    // Parse the screens up to the chosen one
    let mut index = 0;
    loop {
        let root = r.u32()?;
        let colormap = r.u32()?;
        let _white = r.u32()?;
        let black = r.u32()?;
        r.skip(4)?;
        let width = r.u16()?;
        let height = r.u16()?;
        r.skip(8)?;
        let root_visual = r.u32()?;
        r.skip(2)?;
        let root_depth = r.u8()?;
        let depth_count = r.u8()?;
        let mut visuals = Vec::new();
        for _ in 0..depth_count {
            let depth = r.u8()?;
            r.skip(1)?;
            let visual_count = r.u16()?;
            r.skip(4)?;
            for _ in 0..visual_count {
                let id = r.u32()?;
                let class = r.u8()?;
                r.skip(3)?;
                let red = r.u32()?;
                let green = r.u32()?;
                let blue = r.u32()?;
                r.skip(4)?;
                visuals.push(Visual {
                    id,
                    depth,
                    class,
                    red,
                    green,
                    blue,
                });
            }
        }
        if index == screen {
            return Ok(Setup {
                release,
                vendor,
                id_base,
                id_mask,
                max_request,
                msb_first,
                min_keycode,
                max_keycode,
                formats,
                root,
                colormap,
                black,
                width,
                height,
                root_visual,
                root_depth,
                visuals,
            });
        }
        index += 1;
    }
}

/// Closes an X11 socket descriptor through the host call.
#[inline]
pub async fn close_socket(fd: RawFd) {
    let _ = builtins::pipe::close(fd).await; // ignore errors
}

/// Answers one console line for an X11 error packet.
pub fn describe_error(packet: &[u8]) -> String {
    let name = match packet[1] {
        1 => "Request",
        2 => "Value",
        3 => "Window",
        4 => "Pixmap",
        5 => "Atom",
        6 => "Cursor",
        7 => "Font",
        8 => "Match",
        9 => "Drawable",
        10 => "Access",
        11 => "Alloc",
        12 => "Colormap",
        13 => "GContext",
        14 => "IDChoice",
        15 => "Name",
        16 => "Length",
        17 => "Implementation",
        _ => "extension",
    };
    format!(
        "X11 error {} ({name}) seq {} value 0x{:x} opcode {}.{}",
        packet[1],
        u16_at(packet, 2),
        u32_at(packet, 4),
        packet[10],
        u16_at(packet, 8),
    )
}
