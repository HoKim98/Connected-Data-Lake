//! The presenter's end of the polydoom link (`polydoom_pure::protocol`): the
//! game's frames in, the viewer's key events out. All integers are
//! little-endian.

use std::{
    io::{self, Read, Write},
    mem,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
};

pub use polydoom_pure::protocol::FRAME_BYTES;
use polydoom_pure::protocol::{
    FRAME_GAMETIC, FRAME_INDICES, FRAME_PALETTE, FRAME_SEQ, INPUT_RELEASE,
    SCREEN_PIXELS,
};
use wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

pub(crate) use crate::consts::frame::{
    ASPECT_HEIGHT, HEIGHT, PALETTE_ENTRIES, PALETTE_ROW_BYTES, WIDTH,
};

/// One complete frame image.
#[derive(Clone)]
pub struct Frame {
    bytes: Vec<u8>,
}

impl Frame {
    /// A frame over `bytes`, when they span one frame image.
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() == FRAME_BYTES).then_some(Self { bytes })
    }

    /// The frame sequence number.
    pub fn seq(&self) -> u32 {
        word(&self.bytes, FRAME_SEQ)
    }

    /// The gametic the frame shows.
    pub fn gametic(&self) -> u32 {
        word(&self.bytes, FRAME_GAMETIC)
    }

    /// 256 RGBA8 entries.
    pub fn palette(&self) -> &[u8] {
        &self.bytes[FRAME_PALETTE..FRAME_INDICES]
    }

    /// 320x200 palette indices, row-major.
    pub fn pixels(&self) -> &[u8] {
        &self.bytes[FRAME_INDICES..FRAME_BYTES]
    }

    /// CPU palette expansion to packed RGB8.
    pub fn rgb(&self) -> Vec<u8> {
        let palette = self.palette();
        let mut rgb = Vec::with_capacity(SCREEN_PIXELS * 3);
        for &index in self.pixels() {
            let entry = usize::from(index) * 4;
            rgb.extend_from_slice(&palette[entry..entry + 3]);
        }
        rgb
    }
}

/// The little-endian `u32` at `offset`.
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// What the link thread shares with the presenter.
#[derive(Default)]
struct Shared {
    /// The newest frame the game sent.
    frame: Option<Frame>,
    /// Key events waiting for the game's next step.
    words: Vec<u16>,
}

/// The shared state; a panicked holder leaves plain data behind.
fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Starts the presenter's end of the link over `stream`: a thread answers
/// every step of the game at once with the waiting key events and keeps
/// the newest frame for [`FrameReader::poll`].
pub fn link(stream: UnixStream) -> io::Result<(FrameReader, InputWriter)> {
    let shared = Arc::new(Mutex::new(Shared::default()));
    let serving = Arc::clone(&shared);
    thread::Builder::new()
        .name("polydoom-link".into())
        .spawn(move || serve(stream, &serving))?;
    Ok((
        FrameReader {
            shared: Arc::clone(&shared),
            seen: 0,
        },
        InputWriter { shared, count: 0 },
    ))
}

/// Answers the game's steps until it closes the link.
fn serve(mut stream: UnixStream, shared: &Mutex<Shared>) {
    let mut length = [0; 4];
    let mut answer = Vec::new();
    while stream.read_exact(&mut length).is_ok() {
        let frame = match u32::from_le_bytes(length).to_usize() {
            0 => None,
            FRAME_BYTES => {
                let mut bytes = vec![0; FRAME_BYTES];
                if stream.read_exact(&mut bytes).is_err() {
                    return;
                }
                Some(Frame { bytes })
            }
            _ => return,
        };
        let words = {
            let mut shared = lock(shared);
            if frame.is_some() {
                shared.frame = frame;
            }
            mem::take(&mut shared.words)
        };
        answer.clear();
        answer
            .extend_from_slice(&words.len().to_u64().low_half().to_le_bytes());
        for word in words {
            answer.extend_from_slice(&word.to_le_bytes());
        }
        if stream.write_all(&answer).is_err() {
            return;
        }
    }
}

/// The newest frame of the game whenever its sequence number moves.
pub struct FrameReader {
    shared: Arc<Mutex<Shared>>,
    seen: u32,
}

impl FrameReader {
    /// Returns the newest frame when its seq differs from the last one
    /// returned.
    pub fn poll(&mut self) -> Option<Frame> {
        let frame = lock(&self.shared).frame.take()?;
        if frame.seq() == self.seen {
            return None;
        }
        self.seen = frame.seq();
        Some(frame)
    }
}

/// Queues key events for the game's next step.
pub struct InputWriter {
    shared: Arc<Mutex<Shared>>,
    count: u32,
}

impl InputWriter {
    /// Queues one key event.
    pub fn push(&mut self, key: u8, pressed: bool) {
        let event = u16::from(key) | if pressed { 0 } else { INPUT_RELEASE };
        lock(&self.shared).words.push(event);
        self.count = self.count.wrapping_add(1);
    }

    /// The events queued so far.
    pub fn count(&self) -> u32 {
        self.count
    }
}
