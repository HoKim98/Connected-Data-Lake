// SPDX-License-Identifier: GPL-2.0-or-later
//! Complete device programs retain their input layout and declared meaning.

use alloc::vec::Vec;
use std::io;

pub const STREAM: u32 = 1 << 31;
pub(crate) const STREAM_HEADER_WORDS: usize = 16;
pub(crate) const STREAM_REQUEST: usize = 2;
pub(crate) const STREAM_DONE: usize = 8;
pub(crate) const STREAM_STATUS: usize = 9;
pub(crate) const STREAM_CHANGED: usize = 10;
pub(crate) const STREAM_OUTPUT: usize = 12;

#[derive(Clone, Copy)]
pub struct Layout {
    pub words: usize,
    pub carried: usize,
}

impl Layout {
    pub fn stream_stride(self) -> Option<usize> {
        if !(1..=128).contains(&self.words) || self.carried > self.words {
            return None;
        }
        Some(STREAM_HEADER_WORDS * 8 + self.words.next_multiple_of(8) * 16 * 8)
    }

    pub fn stream_span(self, count: u32, stride: u32) -> Option<usize> {
        let stride = (stride & !STREAM) as usize;
        if !(1..=64).contains(&count)
            || stride < self.stream_stride()?
            || stride & 63 != 0
        {
            return None;
        }
        (count as usize)
            .checked_mul(stride)?
            .checked_add(64)
            .filter(|length| *length <= 1 << 20)
    }

    pub fn span(self, count: u32, stride: u32) -> Option<usize> {
        if !(1..=128).contains(&self.words)
            || self.carried > self.words
            || !(1..=4096).contains(&count)
            || (stride as usize) < self.words * 16
            || stride & 7 != 0
        {
            return None;
        }
        (count as usize - 1)
            .checked_mul(stride as usize)?
            .checked_add(self.words * 16)
            .filter(|length| *length <= 1 << 20)
    }
}

pub struct Program<'a> {
    pub layout: Layout,
    pub image: &'a [u8],
    pub meaning: &'a [u8],
    pub ordering: Vec<u16>,
}

impl<'a> Program<'a> {
    pub fn decode(bytes: &'a [u8]) -> io::Result<Self> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        if bytes.len() < 16 || &bytes[..4] != b"SIGF" {
            return Err(invalid());
        }
        let words =
            u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
        let carried =
            u16::from_le_bytes(bytes[6..8].try_into().unwrap()) as usize;
        let image_bytes =
            u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let meaning_bytes =
            u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        if !(1..=128).contains(&words)
            || carried > words
            || [image_bytes, meaning_bytes]
                .iter()
                .any(|size| *size == 0 || *size > 65536 * 8 || size % 8 != 0)
        {
            return Err(invalid());
        }
        let start = 16 + (words * 2).next_multiple_of(8);
        let middle = start + image_bytes;
        if bytes.len() != middle + meaning_bytes {
            return Err(invalid());
        }
        let ordering = bytes[16..16 + words * 2]
            .chunks_exact(2)
            .map(|word| u16::from_le_bytes(word.try_into().unwrap()))
            .collect();
        if bytes[16 + words * 2..start].iter().any(|byte| *byte != 0) {
            return Err(invalid());
        }
        Ok(Self {
            layout: Layout { words, carried },
            image: &bytes[start..middle],
            meaning: &bytes[middle..],
            ordering,
        })
    }

    pub fn encode(
        image: &[u8],
        meaning: &[u8],
        ordering: &[u16],
        carried: usize,
    ) -> io::Result<Vec<u8>> {
        if !(1..=128).contains(&ordering.len())
            || carried > ordering.len()
            || [image, meaning].iter().any(|body| {
                body.is_empty() || body.len() > 65536 * 8 || body.len() % 8 != 0
            })
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut bytes = b"SIGF".to_vec();
        bytes.extend_from_slice(&(ordering.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(carried as u16).to_le_bytes());
        bytes.extend_from_slice(&(image.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(meaning.len() as u32).to_le_bytes());
        for position in ordering {
            bytes.extend_from_slice(&position.to_le_bytes());
        }
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes.extend_from_slice(image);
        bytes.extend_from_slice(meaning);
        Ok(bytes)
    }
}
