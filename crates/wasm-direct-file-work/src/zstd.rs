//! Zstandard frames owned by one archive entry.
use ruzstd::{
    decoding::{BlockDecodingStrategy, FrameDecoder},
    io::Read,
};

use crate::consts::*;

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
// Buffer one compressed block while the decoder owns its history window.
pub(super) struct Decoder {
    decoder: FrameDecoder,
    buffer: [u8; ZSTD_BUFFER_BYTES],
    filled: usize,
    started: bool,
    checksum: bool,
    frames: usize,
    skip: usize,
}

impl Decoder {
    pub(super) fn new() -> Self {
        Self {
            decoder: FrameDecoder::new(),
            buffer: [0; ZSTD_BUFFER_BYTES],
            filled: 0,
            started: false,
            checksum: false,
            frames: 0,
            skip: 0,
        }
    }

    fn fill(&mut self, needed: usize, input: &[u8], read: &mut usize) -> bool {
        if self.filled >= needed {
            return true;
        }
        let count = (needed - self.filled).min(input.len() - *read);
        self.buffer[self.filled..self.filled + count]
            .copy_from_slice(&input[*read..*read + count]);
        self.filled += count;
        *read += count;
        self.filled == needed
    }

    fn number(&self, offset: usize) -> u32 {
        let mut bytes = [0; ZSTD_MAGIC_BYTES];
        bytes.copy_from_slice(&self.buffer[offset..offset + ZSTD_MAGIC_BYTES]);
        u32::from_le_bytes(bytes)
    }

    pub(super) fn run(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Option<(usize, usize, bool)> {
        let mut read = 0;
        let mut written = 0;
        loop {
            if self.started {
                written += self.decoder.read(&mut output[written..]).ok()?;
                if self.decoder.is_finished() && self.decoder.can_collect() == 0
                {
                    if self.checksum
                        && self.decoder.get_checksum_from_data()
                            != self.decoder.get_calculated_checksum()
                    {
                        return None;
                    }
                    self.started = false;
                    self.frames += 1;
                }
            }
            if written == output.len() {
                break;
            }
            if self.skip != 0 {
                let count = self.skip.min(input.len() - read);
                self.skip -= count;
                read += count;
                if self.skip != 0 {
                    break;
                }
            }
            if !self.started {
                if !self.fill(ZSTD_PREFIX_BYTES, input, &mut read) {
                    break;
                }
                let magic = self.number(0);
                if magic & ZSTD_SKIP_MASK == ZSTD_SKIP_MAGIC {
                    if !self.fill(ZSTD_SKIP_HEADER, input, &mut read) {
                        break;
                    }
                    self.skip = self.number(ZSTD_MAGIC_BYTES) as usize;
                    self.filled = 0;
                    self.frames += 1;
                    continue;
                }
                if magic != ZSTD_MAGIC {
                    return None;
                }
                let descriptor = self.buffer[ZSTD_MAGIC_BYTES];
                let single = descriptor & ZSTD_SINGLE_SEGMENT != 0;
                let size = usize::from(descriptor) >> ZSTD_SIZE_SHIFT;
                let content = if size == 0 {
                    usize::from(single)
                } else {
                    ZSTD_CONTENT_BYTES[size]
                };
                let length = ZSTD_PREFIX_BYTES
                    + usize::from(!single)
                    + ZSTD_DICTIONARY_BYTES
                        [usize::from(descriptor & ZSTD_FIELD_MASK)]
                    + content;
                if !self.fill(length, input, &mut read) {
                    break;
                }
                self.decoder.init(&self.buffer[..length]).ok()?;
                self.checksum = descriptor & ZSTD_CHECKSUM != 0;
                self.filled = 0;
                self.started = true;
            } else {
                if !self.fill(ZSTD_BLOCK_HEADER, input, &mut read) {
                    break;
                }
                let header = usize::from(self.buffer[0])
                    | (usize::from(self.buffer[1]) << BYTE_BITS)
                    | (usize::from(self.buffer[2]) << (BYTE_BITS * 2));
                let kind = (header >> 1) & usize::from(ZSTD_FIELD_MASK);
                let size = header >> ZSTD_BLOCK_SHIFT;
                if size > ZSTD_BLOCK_MAX || kind == ZSTD_BLOCK_RESERVED {
                    return None;
                }
                let length = ZSTD_BLOCK_HEADER
                    + if kind == ZSTD_BLOCK_RLE { 1 } else { size }
                    + if header & 1 != 0 && self.checksum {
                        ZSTD_CHECKSUM_BYTES
                    } else {
                        0
                    };
                if !self.fill(length, input, &mut read) {
                    break;
                }
                self.decoder
                    .decode_blocks(
                        &self.buffer[..length],
                        BlockDecodingStrategy::UptoBlocks(1),
                    )
                    .ok()?;
                self.filled = 0;
            }
        }
        Some((
            read,
            written,
            self.frames != 0
                && !self.started
                && self.skip == 0
                && self.filled == 0,
        ))
    }
}
