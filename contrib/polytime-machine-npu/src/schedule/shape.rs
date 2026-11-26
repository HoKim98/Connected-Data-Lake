//! The shape of each transfer of a stage text in one call: the fragments,
//! the loop axes and the part of each engine of the fused PEs, written into
//! the descriptors and the relocation fields of the text the session sends.

use ::alloc::{vec, vec::Vec};

use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::consts::{
    AXES, DESCRIPTOR_DESTINATION, DESCRIPTOR_DESTINATION_LIMITS,
    DESCRIPTOR_DESTINATION_STRIDES, DESCRIPTOR_ENTRIES, DESCRIPTOR_SOURCE,
    DESCRIPTOR_SOURCE_LIMITS, DESCRIPTOR_SOURCE_STRIDES, DMA_IDLE,
    ENGINE_BYTES, ENGINE_RATE, ENGINE_SECONDS, FRAGMENT_BYTES, FRAGMENT_FLOOR,
    FRAGMENT_FULL, FRAGMENT_LINE, FRAGMENT_NARROW, PATTERN_BYTES,
};

use super::{Bulk, Transfer};

/// The way a region of linear memory crosses a call: the card reads it, so
/// it moves to card memory ahead of the run, or the card writes it, so it
/// moves back to node memory past the run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    Read,
    Write,
}

/// One part of a transfer an engine moves: its start in bytes on each side,
/// its fragment, and the limit and the byte strides of each loop axis on
/// each side.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Part {
    pub(super) source: u64,
    pub(super) destination: u64,
    pub(super) fragment: u64,
    pub(super) axes: Vec<(u64, u64, u64)>,
}

impl Transfer {
    /// Answers the length of the transfer in the call of `words`.
    pub(crate) fn length(&self, words: &[u64]) -> Option<u64> {
        words.get(self.length?).copied()
    }

    /// Answers the regions of linear memory the transfer names in the call
    /// of `words`, each by its access, its guest address and its bytes: the
    /// source of a copy, which the card reads, and the destination, which
    /// the card writes.
    pub(crate) fn regions(&self, words: &[u64]) -> Vec<(Access, u64, u64)> {
        let word = |k: Option<usize>| k.and_then(|k| words.get(k).copied());
        let length = self.length(words).unwrap_or(0);
        let read = match self.bulk {
            Bulk::Copy | Bulk::Move => word(self.from),
            Bulk::Fill => None,
        };
        let read = read.map(|at| (Access::Read, at, length));
        let write = word(self.to).map(|at| (Access::Write, at, length));
        let named = read.into_iter().chain(write);
        named.filter(|&(_, _, bytes)| bytes > 0).collect()
    }

    /// Writes into `text` the shape of the transfer in the call of `words`
    /// over linear memory of `linear` bytes and the stage region at `stage`,
    /// and answers whether it moves bytes. The length takes fragments of the
    /// widest power of two up to 8,192 bytes (4,096 for a fill) that divides
    /// it, their count spread over the loop axes; a transfer of 16 KiB and
    /// more, or of 2 us and more of engine time, splits along its longest
    /// axis into one part an engine, and a slot past the parts takes the
    /// idle word. A region past the end of linear memory traps.
    pub(crate) fn shape(
        &self,
        text: &mut [u8],
        words: &[u64],
        linear: u64,
        stage: u64,
    ) -> Result<bool> {
        let word = |k: Option<usize>| k.and_then(|k| words.get(k).copied());
        let Some(length) = self.length(words) else {
            bail!(InvalidInput, "a transfer takes zero length words")
        };
        let ends = [(self.to, true), (self.from, self.bulk != Bulk::Fill)];
        for (k, _) in ends.into_iter().filter(|&(_, used)| used) {
            let Some(at) = word(k) else {
                bail!(InvalidInput, "a transfer takes zero address words")
            };
            if at.checked_add(length).is_none_or(|end| end > linear) {
                bail!(
                    Interrupted,
                    "the region at {at} passes the end of memory"
                )
            }
        }
        if length == 0 {
            return Ok(false);
        }
        let widest = match self.bulk {
            Bulk::Fill => PATTERN_BYTES,
            Bulk::Copy | Bulk::Move => FRAGMENT_BYTES,
        };
        let mut fragment = widest;
        while !length.is_multiple_of(fragment) {
            fragment /= 2;
        }
        let mut axes = Vec::new();
        let (mut count, mut stride) = (length / fragment, fragment);
        while count > 1 {
            let limit = (2..=count.min(u64::from(u16::MAX)))
                .rev()
                .find(|limit| count.is_multiple_of(*limit));
            let Some(limit) = limit.filter(|_| axes.len() + 1 < AXES) else {
                bail!(Unsupported, "{length} bytes pass the axes of a transfer")
            };
            let source = if self.bulk == Bulk::Fill { 0 } else { stride };
            axes.push((limit, source, stride));
            (count, stride) = (count / limit, stride * limit);
        }
        let whole = Part {
            source: 0,
            destination: 0,
            fragment,
            axes,
        };
        let slots = self.phases.first().map_or(0, Vec::len);
        let parts = whole.split(slots as u64);
        for (phase, slots) in self.phases.iter().enumerate() {
            for (k, slot) in slots.iter().enumerate() {
                let Some(part) = parts.get(k) else {
                    // an idle slot: its cell takes the idle word, and the
                    // relocation of the cell lands in its unused descriptor
                    put(text, slot.cell, &DMA_IDLE.to_le_bytes());
                    let unused = (slot.descriptor + DESCRIPTOR_ENTRIES) as u64;
                    put(text, slot.pointer, &unused.to_le_bytes());
                    continue;
                };
                part.write(text, slot.descriptor);
                // the first phase of a move writes the stage region and its
                // second reads it
                let (to, from) = match (self.bulk, phase) {
                    (Bulk::Move, 0) => (Some(stage), None),
                    (Bulk::Move, _) => (None, Some(stage)),
                    (Bulk::Copy | Bulk::Fill, _) => (None, None),
                };
                for (field, base, start, at) in [
                    (slot.to, to, part.destination, DESCRIPTOR_DESTINATION),
                    (slot.from, from, part.source, DESCRIPTOR_SOURCE),
                ] {
                    match (field, base) {
                        (_, Some(base)) => {
                            let address = (base + start).to_le_bytes();
                            put(text, slot.descriptor + at, &address);
                        }
                        (Some(field), None) => {
                            let addend = self::word(text, field + 8) + start;
                            put(text, field + 8, &addend.to_le_bytes());
                        }
                        (None, None) => {}
                    }
                }
            }
        }
        if self.bulk == Bulk::Fill {
            let value = word(self.from).unwrap_or(0) as u8;
            let at = self.pattern;
            text[at..at + PATTERN_BYTES as usize].fill(value);
        }
        Ok(true)
    }
}

impl Part {
    /// Answers the bytes the part moves.
    fn bytes(&self) -> u64 {
        self.axes.iter().map(|axis| axis.0).product::<u64>() * self.fragment
    }

    /// Answers the engine seconds of the part, from the costs the card
    /// shows: the rate of the engine for fragments of 1 KiB and more, 5.5 ns
    /// a fragment from 32 bytes, and 170 ns a fragment below 32 bytes.
    fn seconds(&self) -> f64 {
        let fragment = self.fragment as f64;
        let each = if self.fragment >= FRAGMENT_FULL {
            fragment / ENGINE_RATE
        } else if self.fragment >= FRAGMENT_LINE {
            (fragment / ENGINE_RATE).max(FRAGMENT_FLOOR)
        } else {
            FRAGMENT_NARROW
        };
        each * (self.bytes() / self.fragment) as f64
    }

    /// Answers the part over `engines` engines: one part an engine along
    /// its longest axis, or along its fragment in lines of 32 bytes where
    /// the part holds zero loop axes, for a part of 16 KiB or 2 us and more;
    /// the part whole otherwise.
    pub(super) fn split(self, engines: u64) -> Vec<Self> {
        let wide =
            self.bytes() >= ENGINE_BYTES || self.seconds() >= ENGINE_SECONDS;
        if engines < 2 || !wide {
            return vec![self];
        }
        let longest = (0..self.axes.len()).max_by_key(|&k| self.axes[k].0);
        let Some(at) = longest else {
            let unit =
                (self.fragment / engines).next_multiple_of(FRAGMENT_LINE);
            if self.fragment < 2 * FRAGMENT_LINE || unit >= self.fragment {
                return vec![self];
            }
            let piece = |start: u64| Self {
                source: self.source + start,
                destination: self.destination + start,
                fragment: (self.fragment - start).min(unit),
                axes: Vec::new(),
            };
            let starts = (0..self.fragment).step_by(unit as usize);
            return starts.map(piece).collect();
        };
        let (limit, source, destination) = self.axes[at];
        let parts = engines.min(limit);
        let mut pieces = Vec::new();
        let mut start = 0;
        for part in 0..parts {
            let size = (limit - start).div_ceil(parts - part);
            let mut piece = self.clone();
            piece.axes[at].0 = size;
            piece.source += start * source;
            piece.destination += start * destination;
            pieces.push(piece);
            start += size;
        }
        pieces
    }

    /// Writes the shape of the part into the descriptor at `at` in `text`:
    /// axis 0 one step of the fragment, each loop axis its limit and its
    /// stride, both sides.
    fn write(&self, text: &mut [u8], at: usize) {
        let (mut limits, mut strides) = ([1_u16; AXES], [[0_u32; AXES]; 2]);
        strides[0][0] = self.fragment as u32;
        strides[1][0] = self.fragment as u32;
        for (axis, &(limit, source, destination)) in
            self.axes.iter().enumerate()
        {
            limits[axis + 1] = limit as u16;
            strides[0][axis + 1] = source as u32;
            strides[1][axis + 1] = destination as u32;
        }
        let sides = [
            (DESCRIPTOR_SOURCE_LIMITS, DESCRIPTOR_SOURCE_STRIDES, 0),
            (
                DESCRIPTOR_DESTINATION_LIMITS,
                DESCRIPTOR_DESTINATION_STRIDES,
                1,
            ),
        ];
        for (limit, stride, side) in sides {
            for axis in 0..AXES {
                let limits = limits[axis].to_le_bytes();
                put(text, at + limit + 2 * axis, &limits);
                let strides = strides[side][axis].to_le_bytes();
                put(text, at + stride + 4 * axis, &strides);
            }
        }
    }
}

/// Writes `bytes` into `text` at `at`.
fn put(text: &mut [u8], at: usize, bytes: &[u8]) {
    text[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Answers the word at `at` in `text`.
fn word(text: &[u8], at: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&text[at..at + 8]);
    u64::from_le_bytes(bytes)
}
