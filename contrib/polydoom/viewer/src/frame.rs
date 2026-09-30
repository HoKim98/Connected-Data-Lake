//! The polydoom run-directory protocol: the `frame` file the guest writes and
//! the `input` ring the viewer writes. All integers are little-endian.

use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::FileExt,
    path::Path,
};

pub const WIDTH: u32 = 320;
pub const HEIGHT: u32 = 200;
pub const PIXELS: usize = (WIDTH * HEIGHT) as usize;
pub const PALETTE_OFFSET: usize = 8;
pub const PALETTE_BYTES: usize = 256 * 4;
pub const PIXELS_OFFSET: usize = PALETTE_OFFSET + PALETTE_BYTES;
pub const FRAME_BYTES: usize = PIXELS_OFFSET + PIXELS;
pub const RING: u32 = 256;
pub const INPUT_BYTES: usize = 4 + RING as usize * 2;
pub const RELEASE: u16 = 0x8000;

/// One complete frame file image.
#[derive(Clone)]
pub struct Frame {
    bytes: Vec<u8>,
}

impl Frame {
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() == FRAME_BYTES).then_some(Self { bytes })
    }

    /// Reads a frame file. A runner's file carries the watch end word after
    /// the frame (65036 bytes); the image keeps the first 65032 bytes.
    pub fn read(path: &Path) -> io::Result<Self> {
        let mut bytes = std::fs::read(path)?;
        let length = bytes.len();
        if length < FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame file holds {length} bytes; the protocol uses {FRAME_BYTES}"),
            ));
        }
        bytes.truncate(FRAME_BYTES);
        Ok(Self { bytes })
    }

    pub fn seq(&self) -> u32 {
        word(&self.bytes, 0)
    }

    pub fn gametic(&self) -> u32 {
        word(&self.bytes, 4)
    }

    /// 256 RGBA8 entries.
    pub fn palette(&self) -> &[u8] {
        &self.bytes[PALETTE_OFFSET..PIXELS_OFFSET]
    }

    /// 320x200 palette indices, row-major.
    pub fn pixels(&self) -> &[u8] {
        &self.bytes[PIXELS_OFFSET..FRAME_BYTES]
    }

    /// CPU palette expansion to packed RGB8.
    pub fn rgb(&self) -> Vec<u8> {
        let palette = self.palette();
        let mut rgb = Vec::with_capacity(PIXELS * 3);
        for &index in self.pixels() {
            let entry = usize::from(index) * 4;
            rgb.extend_from_slice(&palette[entry..entry + 3]);
        }
        rgb
    }
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Reads the guest's frame file whenever its sequence number moves.
pub struct FrameReader {
    file: File,
    seen: u32,
    buffer: Vec<u8>,
}

impl FrameReader {
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: File::open(path)?,
            seen: 0,
            buffer: vec![0; FRAME_BYTES],
        })
    }

    fn seq(&self) -> Option<u32> {
        let mut seq = [0; 4];
        self.file.read_exact_at(&mut seq, 0).ok()?;
        Some(u32::from_le_bytes(seq))
    }

    /// Returns the newest frame when its seq differs from the last one
    /// returned. The body read sits between two equal seq reads.
    pub fn poll(&mut self) -> Option<Frame> {
        for _ in 0..8 {
            let before = self.seq()?;
            if before == self.seen {
                return None;
            }
            self.file.read_exact_at(&mut self.buffer, 0).ok()?;
            let after = self.seq()?;
            if before == after {
                self.buffer[..4].copy_from_slice(&before.to_le_bytes());
                self.seen = before;
                return Frame::from_bytes(self.buffer.clone());
            }
        }
        None
    }
}

/// Appends key events to the guest's input ring.
pub struct InputWriter {
    file: File,
    count: u32,
}

impl InputWriter {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut count = [0; 4];
        file.read_exact_at(&mut count, 0)?;
        Ok(Self {
            file,
            count: u32::from_le_bytes(count),
        })
    }

    pub fn push(&mut self, key: u8, pressed: bool) -> io::Result<()> {
        let event = u16::from(key) | if pressed { 0 } else { RELEASE };
        let slot = 4 + u64::from(self.count % RING) * 2;
        self.file.write_all_at(&event.to_le_bytes(), slot)?;
        self.count = self.count.wrapping_add(1);
        self.file.write_all_at(&self.count.to_le_bytes(), 0)
    }

    pub fn count(&self) -> u32 {
        self.count
    }
}
