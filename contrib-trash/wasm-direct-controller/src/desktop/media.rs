//! GStreamer Data Protocol 1.0 buffers received through core eDMA sockets.
//! Preserve access-unit boundaries, presentation times and delta-frame flags.
use super::consts::{MEDIA_DELTA_UNIT, MEDIA_HEADER, VIDEO_RECEIVE_BYTES};
use alloc::vec::Vec;
use wasm_direct_console::desktop::{self, MAX_FRAME};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

pub struct Stream {
    kind: u8,
    bytes: Vec<u8>,
    origin: Option<u64>,
}

fn crc(bytes: &[u8]) -> u16 {
    if bytes.is_empty() {
        return 0;
    }
    let mut value = 0xffffu16;
    for &byte in bytes {
        value ^= u16::from(byte) << 8;
        for _ in 0..8 {
            value = (value << 1) ^ if value & 0x8000 != 0 { 0x1021 } else { 0 };
        }
    }
    !value
}

impl Stream {
    pub fn new(kind: u8) -> Self {
        Self {
            kind,
            bytes: Vec::new(),
            origin: None,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        if self.bytes.len().saturating_add(bytes.len())
            > MAX_FRAME + VIDEO_RECEIVE_BYTES + MEDIA_HEADER
        {
            bail!(InvalidData, "encoded stream exceeds its buffer limit");
        }
        self.bytes.extend_from_slice(bytes);
        let mut output = Vec::new();
        let mut offset = 0;
        while self.bytes.len() - offset >= MEDIA_HEADER {
            let header = &self.bytes[offset..offset + MEDIA_HEADER];
            if header[..2] != [1, 0] || header[2] & !3 != 0 || header[3] != 0 {
                bail!(InvalidData, "invalid GStreamer stream header");
            }
            let kind = u16::from_be_bytes([header[4], header[5]]);
            let size = u32::from_be_bytes(
                header[6..10]
                    .try_into()
                    .map_err(|_| ErrorKind::InvalidData)?,
            ) as usize;
            if size > MAX_FRAME - desktop::HEADER {
                bail!(InvalidData, "encoded access unit exceeds 8 MiB");
            }
            if header[2] & 1 != 0
                && crc(&header[..58])
                    != u16::from_be_bytes([header[58], header[59]])
            {
                bail!(InvalidData, "GStreamer header checksum differs");
            }
            if self.bytes.len() - offset < MEDIA_HEADER + size {
                break;
            }
            let payload = &self.bytes
                [offset + MEDIA_HEADER..offset + MEDIA_HEADER + size];
            if header[2] & 2 != 0
                && crc(payload) != u16::from_be_bytes([header[60], header[61]])
            {
                bail!(InvalidData, "GStreamer payload checksum differs");
            }
            if kind == 1 && size > 0 {
                let timestamp = u64::from_be_bytes(
                    header[10..18]
                        .try_into()
                        .map_err(|_| ErrorKind::InvalidData)?,
                );
                let flags = u16::from_be_bytes([header[42], header[43]]);
                // Codec headers also travel as GDP buffers, without a PTS.
                // The browser receives codec configuration with its first AU.
                if timestamp != u64::MAX
                    && !(self.kind == desktop::AUDIO
                        && (payload.starts_with(b"OpusHead")
                            || payload.starts_with(b"OpusTags")))
                {
                    let origin = *self.origin.get_or_insert(timestamp);
                    output.push(desktop::packet(
                        self.kind,
                        flags & MEDIA_DELTA_UNIT == 0,
                        timestamp.saturating_sub(origin) / 1000,
                        payload,
                    )?);
                }
            } else if kind != 1 && kind != 2 && kind < 64 {
                bail!(InvalidData, "invalid GStreamer payload type");
            }
            offset += MEDIA_HEADER + size;
        }
        self.bytes.drain(..offset);
        Ok(output)
    }

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    // One shared capture hands whole GDP buffers to each joined session.
    // Each session parser starts at a key access unit with its own origin.
    #[cfg(target_os = "macos")]
    pub fn split(&mut self, bytes: &[u8]) -> Result<Vec<(bool, Vec<u8>)>> {
        if self.bytes.len().saturating_add(bytes.len())
            > MAX_FRAME + VIDEO_RECEIVE_BYTES + MEDIA_HEADER
        {
            bail!(InvalidData, "encoded stream exceeds its buffer limit");
        }
        self.bytes.extend_from_slice(bytes);
        let mut output = Vec::new();
        let mut offset = 0;
        while self.bytes.len() - offset >= MEDIA_HEADER {
            let header = &self.bytes[offset..offset + MEDIA_HEADER];
            let kind = u16::from_be_bytes([header[4], header[5]]);
            let size = u32::from_be_bytes(
                header[6..10]
                    .try_into()
                    .map_err(|_| ErrorKind::InvalidData)?,
            ) as usize;
            if size > MAX_FRAME - desktop::HEADER {
                bail!(InvalidData, "encoded access unit exceeds 8 MiB");
            }
            if self.bytes.len() - offset < MEDIA_HEADER + size {
                break;
            }
            let timestamp = u64::from_be_bytes(
                header[10..18]
                    .try_into()
                    .map_err(|_| ErrorKind::InvalidData)?,
            );
            let flags = u16::from_be_bytes([header[42], header[43]]);
            let key = kind == 1
                && size > 0
                && timestamp != u64::MAX
                && flags & MEDIA_DELTA_UNIT == 0;
            output.push((
                key,
                self.bytes[offset..offset + MEDIA_HEADER + size].to_vec(),
            ));
            offset += MEDIA_HEADER + size;
        }
        self.bytes.drain(..offset);
        Ok(output)
    }
}
