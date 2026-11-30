//! The text of one call of the Gather or the Scatter row in the take form on
//! the transfer engines, in the composition of the official tasks.
//!
//! An index value becomes the byte offset of its row through transfers
//! alone, in four steps, each behind the `Wait` commands of the step ahead:
//!
//! 1. stage: the index operand moves into a block of the text;
//! 2. shift: three bytes of each index move into bytes 3:1 of an entry of a
//!    lookup descriptor, whose byte 0 holds 0: the entry holds the index times
//!    256;
//! 3. scale: each lookup descriptor reads the offset of each index from the
//!    scale table, a constant of the text whose row `v`, 256 bytes apart, holds
//!    `v` times the row bytes of the table, into the entries of the take
//!    descriptors;
//! 4. take: the take descriptors move the rows, Source Offset for a Gather and
//!    Destination Offset for a Scatter, the selected axis the axis of the
//!    indices, up to 32 rows a descriptor.
//!
//! The take descriptors of each group of 32 indices and each outer point
//! spread over the engines of the fused PEs in turn, and so do the lookup
//! descriptors of each group.
//!
//! A table whose scale table would pass half the text takes the offsets of
//! the vector unit in place of the lookups, for one outer point of a Gather:
//! the low 32 bits of each index move into the slices, Lshift by the binary
//! logarithm of the row bytes where they span a power of two, the FXP Mul by
//! the row bytes elsewhere, turns each into the byte offset of its row, the
//! offsets move into a block of the
//! text, and the take descriptors read them there, as the Scatter of the
//! Compact row reads the destinations of its vector unit.

use ::alloc::{vec, vec::Vec};

use crate::consts::RANK;
use crate::{
    arch::rngd::{
        tuc::{Form, Mode},
        vector::{self, Lane, Main, Unit, UnitOp},
    },
    consts::{
        CELLS_DMA, DESCRIPTOR_BYTES, DESCRIPTOR_ENTRIES, ENTRIES, SCAN_BASE,
        SLICE_STRIDE, SLICES_PE, TAKE_EXTENT, TAKE_INDICES, TAKE_OUTER,
        TAKE_PITCH, TAKE_SHIFT, TAKE_TAGS, TEXT_BYTES, VECTOR_CHUNK,
        VECTOR_STREAM_FIRST,
    },
};

use super::{
    Code, Role, Schedule,
    product::{Place, Walk, group},
    row::map,
    vector::fragment,
};

/// One take: the bytes of each index, the bytes from one index to the next
/// and their count, the rows of the scale table and the bytes of one row
/// along it, the outer points and the bytes from one outer point to the next
/// in the table and in the data operand, the direction, the guest address of
/// the table, the indices and the data in invocation words 0, 1 and 2 past
/// the words of the call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Take {
    index: u64,
    step: u64,
    count: u64,
    extent: u64,
    row: u64,
    outer: u64,
    across: u64,
    down: u64,
    scatter: bool,
    shift: Option<(Unit, u32)>,
}

impl Take {
    /// Answers the take of the records `[table, index, data]` along `axis`
    /// over `memory`, the output of a Gather or the source of a Scatter as
    /// the data, with the element bytes of the table, the element count of
    /// the table and of the data: dense row-major operands of one encoding
    /// in the table and the data, the indices of a 32-bit or 64-bit integer
    /// encoding, dense or one axis at an element stride (a column of the
    /// route pairs of the served experts), each inside the axis, and the
    /// indices of a Scatter each apart from every other; nothing for every
    /// other call.
    pub(crate) fn read(
        memory: &[u8],
        [table, index, data]: [&[u64]; 3],
        axis: u64,
        scatter: bool,
    ) -> Option<(Self, [u64; 3])> {
        let width = self::width(table[1])?;
        let index_width = match Code::of(index[1])? {
            Code::I32 => 4,
            Code::I64 => 8,
            _ => return None,
        };
        let (extents, indices, written) =
            (self::shape(table)?, self::shape(index)?, self::shape(data)?);
        let axis = usize::try_from(axis).ok().filter(|&a| a < extents.len())?;
        let expected = (extents[..axis].iter())
            .chain(indices)
            .chain(&extents[axis + 1..]);
        let same = written.len() == extents.len() + indices.len() - 1
            && expected.zip(written).all(|(a, b)| a == b);
        let idle = [table, index, data]
            .iter()
            .any(|it| it[15] == Role::Absent.word());
        if !same || idle || table[1] != data[1] {
            return None;
        }
        let (count, step) = match self::dense(memory, index, index_width) {
            Some(count) => (count, index_width),
            None => self::strided(memory, index, index_width)?,
        };
        let row = (extents[axis + 1..].iter())
            .try_fold(width, |n, &e| n.checked_mul(e))?;
        let outer = extents[..axis].iter().product::<u64>();
        let extent = extents[axis];
        let across = extent.checked_mul(row)?;
        // a scale table past half the text gives way to the offsets of the
        // vector unit: one outer point of a Gather or a Scatter, Lshift by
        // the logarithm of rows of a power of two bytes, the FXP Mul by the
        // row bytes of every other row; the takes of a Scatter move the data
        // rows into the table rows those offsets name
        let wide = extent * TAKE_PITCH > TEXT_BYTES / 2;
        let shift = (wide
            && outer == 1
            && step == index_width
            && row <= u64::from(u32::MAX))
        .then(|| match row.is_power_of_two() {
            true => (Unit::Lshift, row.trailing_zeros()),
            false => (Unit::FxpMul, row as u32),
        });
        let reach = across <= i32::MAX as u64
            && (extent <= TAKE_EXTENT || shift.is_some())
            && (!wide || shift.is_some())
            && count <= TAKE_INDICES
            && outer <= TAKE_OUTER
            && row / self::fragment(row) <= u64::from(u16::MAX);
        if !reach || row == 0 {
            return None;
        }
        let mut seen = vec![false; extent as usize];
        // the scale table holds the rows up to the largest index alone, a
        // table of any rows whose indices stand below the scale reach
        let mut scale = 0;
        for k in 0..count {
            let at = usize::try_from(index[0] + k * step).ok()?;
            let bytes = memory.get(at..at + index_width as usize)?;
            let mut word = [0_u8; 8];
            word[..bytes.len()].copy_from_slice(bytes);
            let value = match index_width {
                4 => i64::from(i32::from_le_bytes(word[..4].try_into().ok()?)),
                _ => i64::from_le_bytes(word),
            };
            let place = usize::try_from(value)
                .ok()
                .filter(|&v| v < extent as usize)?;
            if scatter && seen[place] {
                return None;
            }
            seen[place] = true;
            scale = scale.max(place as u64 + 1);
        }
        if shift.is_none() && scale > TAKE_EXTENT {
            return None;
        }
        let take = Self {
            index: index_width,
            step,
            count,
            extent: scale,
            row,
            outer,
            across,
            down: count.checked_mul(row)?,
            scatter,
            shift,
        };
        let elements = [table, data].map(|it| self::dense(memory, it, width));
        Some((take, [width, elements[0]?, elements[1]?]))
    }

    /// Answers the take of `count` rows of `row` bytes each from a table of
    /// `extent` rows by indices of `index` bytes each, one outer point.
    pub(crate) const fn rows(
        index: u64,
        count: u64,
        extent: u64,
        row: u64,
    ) -> Self {
        Self {
            index,
            step: index,
            count,
            extent,
            row,
            outer: 1,
            across: extent * row,
            down: count * row,
            scatter: false,
            shift: None,
        }
    }

    /// Answers this take in the direction of a Scatter: the data rows move
    /// into the table rows the indices name.
    pub(crate) const fn scattered(self) -> Self {
        Self {
            scatter: true,
            ..self
        }
    }

    /// Answers the bytes of each index and their count, or for indices at an
    /// element stride 1 byte and the bytes of their span.
    pub(crate) const fn indices(&self) -> [u64; 2] {
        match self.step == self.index {
            true => [self.index, self.count],
            false => [1, (self.count - 1) * self.step + self.index],
        }
    }
}

/// Answers the count of the indices of the operand words `record` of
/// `width` bytes each over `memory` and the bytes from one to the next: one
/// axis of an extent past 1 at an element stride past 1, every other axis
/// of extent 1, the span inside linear memory; nothing for every other
/// operand.
pub(super) fn strided(
    memory: &[u8],
    record: &[u64],
    width: u64,
) -> Option<(u64, u64)> {
    let rank = usize::try_from(record[2]).ok().filter(|&r| r <= RANK)?;
    let mut axes = (0..rank).filter(|&axis| record[3 + axis] != 1);
    let (Some(axis), None) = (axes.next(), axes.next()) else {
        return None;
    };
    let (count, stride) = (record[3 + axis], record[9 + axis]);
    let step = stride.checked_mul(width)?;
    let end = (count - 1)
        .checked_mul(step)
        .and_then(|n| n.checked_add(width))
        .and_then(|n| record[0].checked_add(n));
    let inside = end.is_some_and(|end| end <= memory.len() as u64);
    (inside && stride > 1).then_some((count, step))
}

/// Answers the extents of the operand words `record`.
pub(super) fn shape(record: &[u64]) -> Option<&[u64]> {
    let rank = usize::try_from(record[2])
        .ok()
        .filter(|&r| (1..=RANK).contains(&r))?;
    Some(&record[3..3 + rank])
}

/// Answers the element bytes of the encoding word `encoding` the transfer
/// engines copy.
pub(super) fn width(encoding: u64) -> Option<u64> {
    match Code::of(encoding)? {
        Code::I8 | Code::U8 => Some(1),
        Code::Bf16 | Code::F16 => Some(2),
        Code::F32 | Code::I32 => Some(4),
        Code::F64 | Code::I64 => Some(8),
        _ => None,
    }
}

/// Answers the count of elements of the operand words `record` of `width`
/// bytes each over `memory`: every element in one dense row-major run inside
/// linear memory; nothing for every other operand.
pub(super) fn dense(memory: &[u8], record: &[u64], width: u64) -> Option<u64> {
    let rank = usize::try_from(record[2]).ok().filter(|&r| r <= RANK)?;
    let mut count = 1_u64;
    for axis in (0..rank).rev() {
        let extent = record[3 + axis];
        if extent != 1 && record[9 + axis] != count {
            return None;
        }
        count = count.checked_mul(extent)?;
    }
    let end = count
        .checked_mul(width)
        .and_then(|n| record[0].checked_add(n));
    let inside = end.is_some_and(|end| end <= memory.len() as u64);
    (inside && count > 0).then_some(count)
}

impl Schedule<'_> {
    /// Writes the four steps of `take`, the guest address of its table in
    /// invocation word `words`, of its indices and of its data in the two
    /// words past it.
    pub(super) fn take(&mut self, words: usize, take: &Take) {
        let data = Place::Word(words + 2, 0);
        if let Some(shift) = take.shift {
            self.shifted(words, take, shift);
            return;
        }
        let sides = [words, words + 1].map(|word| Place::Word(word, 0));
        self.taken(words, sides, data, take);
    }

    /// Writes the steps of `take` whose row offsets the vector unit forms,
    /// each index shifted left by `shift` on Lshift or times `shift` on the
    /// FXP Mul, as `unit` names: the dense indices move whole into the
    /// slices, `width` a slice in whole rows and the rest in the row past
    /// them, in fragments of their runs (a word of the slice SRAM moved alone
    /// clobbers its neighbour), `unit` turns each 32-bit word into the byte
    /// offset of its row (the high word of a 64-bit index stays zero), the
    /// low words move into a block of the text, and the takes of
    /// [`Self::placed`] read them there; the table, the indices and the data
    /// in invocation word `words` and the two past it.
    fn shifted(
        &mut self,
        words: usize,
        take: &Take,
        (unit, shift): (Unit, u32),
    ) {
        let (n, each) = (take.count, take.index);
        let rows = n.div_ceil(8).min(SLICES_PE);
        let width = n.div_ceil(rows).next_multiple_of(8);
        let run = width * each;
        let bytes = run.max(32 * VECTOR_CHUNK);
        let [ids, offsets] = [SCAN_BASE, SCAN_BASE + bytes];
        self.prelude();
        let (full, rest) = (n / width, n % width);
        let index = Place::Word(words + 1, 0);
        let mut walks = Vec::new();
        if full > 0 {
            let f = fragment(run);
            walks.push(Walk {
                from: index,
                to: Place::Slice(ids),
                axes: vec![
                    (1, f, f),
                    (run / f, f, f),
                    (full, run, SLICE_STRIDE),
                ],
            });
        }
        if rest > 0 {
            let tail = rest * each;
            let f = fragment(tail);
            walks.push(Walk {
                from: index.offset(full * run),
                to: Place::Slice(ids + full * SLICE_STRIDE),
                axes: vec![(1, f, f), (tail / f, f, f)],
            });
        }
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
        // the shift amount an integer of the scalar word, as the choose op
        // of the Compact row writes its mask
        let left = UnitOp {
            unit,
            mode: vector::scalar(unit.code(), VECTOR_STREAM_FIRST),
            scalars: [shift, 0, 0],
        };
        // one flit eight words of 32 bits
        let lanes = (run / 32) as u32;
        let int = Lane::I32;
        let moved = map((int, ids), lanes, None, vec![left], (int, offsets));
        self.main(&Main::lane(&moved), Form::Vector, &[]);
        let block = self.block(&vec![0; (4 * rows * width) as usize]);
        // the low word of each index, written into the text a word apart
        let back = Walk {
            from: Place::Slice(offsets),
            to: Place::Block(block),
            axes: vec![
                (1, 4, 4),
                (width, each, 4),
                (rows, SLICE_STRIDE, 4 * width),
            ],
        };
        self.walks(words, [Some(back), None, None, None].into_iter(), 0);
        self.wait(0);
        let sides = [Place::Word(words, 0), Place::Block(block)];
        self.placed(words, sides, Place::Word(words + 2, 0), take);
    }

    /// Writes the four steps of `take`, its table and its indices at the
    /// places `table` and `index`, its data at `data`.
    pub(super) fn taken(
        &mut self,
        words: usize,
        [table, index]: [Place; 2],
        data: Place,
        take: &Take,
    ) {
        let takes = self.takes(words, table, data, take);
        self.looked(words, index, &takes, take);
        self.dealt(&takes);
    }

    /// Writes the take steps of `take` whose row offsets stand in the block
    /// `offsets` of the text, 4 bytes an index: the take descriptors, the
    /// offsets moved into their entries, and the takes.
    pub(super) fn placed(
        &mut self,
        words: usize,
        [table, offsets]: [Place; 2],
        data: Place,
        take: &Take,
    ) {
        let entries = ENTRIES as u64;
        let groups = take.count.div_ceil(entries);
        let takes = self.takes(words, table, data, take);
        let walk = Walk {
            from: offsets,
            to: Place::Block(takes[0].1 + DESCRIPTOR_ENTRIES),
            axes: vec![
                (1, 4, 4),
                (entries, 4, 4),
                (groups, 4 * entries, DESCRIPTOR_BYTES as u64),
            ],
        };
        self.walks(words, [Some(walk)].into_iter(), 0);
        self.wait(0);
        self.dealt(&takes);
    }

    /// Writes the take descriptors of `take` from the table at `table` and
    /// the data at `data`, group g and outer point o at g · outer + o, the
    /// outer points of a group in adjacent blocks; answers the engine and
    /// the block of each.
    fn takes(
        &mut self,
        words: usize,
        table: Place,
        data: Place,
        take: &Take,
    ) -> Vec<(usize, usize)> {
        let entries = ENTRIES as u64;
        let groups = take.count.div_ceil(entries);
        let f = self::fragment(take.row);
        let mode = match take.scatter {
            false => Mode::SourceOffset,
            true => Mode::DestinationOffset,
        };
        let mut takes = Vec::new();
        for g in 0..groups {
            let n = (take.count - g * entries).min(entries);
            for o in 0..take.outer {
                let engine = ((g * take.outer + o) % CELLS_DMA as u64) as usize;
                let rows = table.offset(o * take.across);
                let at = o * take.down + g * entries * take.row;
                let (from, to, along) = match take.scatter {
                    false => (rows, data.offset(at), (n, 0, take.row)),
                    true => (data.offset(at), rows, (n, take.row, 0)),
                };
                let walk = Walk {
                    from,
                    to,
                    axes: vec![(1, f, f), (take.row / f, f, f), along],
                };
                let block =
                    self.descriptor(words, &walk, group(engine), mode, 2);
                takes.push((engine, block));
            }
        }
        takes
    }

    /// Writes the stage, the shift and the lookups of `take` from its
    /// indices at `index` into the entries of the take descriptors `takes`.
    fn looked(
        &mut self,
        words: usize,
        index: Place,
        takes: &[(usize, usize)],
        take: &Take,
    ) {
        let entries = ENTRIES as u64;
        let groups = take.count.div_ceil(entries);
        // the scale table: row v holds v times the row bytes
        let pitch = TAKE_PITCH as usize;
        let mut scale = vec![0_u8; take.extent as usize * pitch];
        for (v, row) in scale.chunks_exact_mut(pitch).enumerate() {
            let offset = (v as u64 * take.row) as u32;
            row[..4].copy_from_slice(&offset.to_le_bytes());
        }
        let scale = self.block(&scale);
        let staged =
            self.block(&vec![0; (groups * entries * take.index) as usize]);
        // the lookup descriptors: group g in adjacent blocks
        let mut lookups = Vec::new();
        for g in 0..groups {
            let n = (take.count - g * entries).min(entries);
            let engine = (g % CELLS_DMA as u64) as usize;
            let first = takes[(g * take.outer) as usize].1;
            let walk = Walk {
                from: Place::Block(scale),
                to: Place::Block(first + DESCRIPTOR_ENTRIES),
                axes: vec![
                    (1, 4, 4),
                    (take.outer, 0, DESCRIPTOR_BYTES as u64),
                    (n, 0, 4),
                ],
            };
            let mode = Mode::SourceOffset;
            let block = self.descriptor(words, &walk, group(engine), mode, 2);
            lookups.push((engine, block));
        }
        let bytes = take.count * take.index;
        let g = self::fragment(bytes);
        // indices at an element stride gather one index a fragment
        let axes = match take.step == take.index {
            true => vec![(1, g, g), (bytes / g, g, g)],
            false => {
                let w = take.index;
                vec![(1, w, w), (take.count, take.step, w)]
            }
        };
        let stage = Walk {
            from: index,
            to: Place::Block(staged),
            axes,
        };
        self.walks(words, [Some(stage)].into_iter(), 0);
        self.wait(0);
        let shift = Walk {
            from: Place::Block(staged),
            to: Place::Block(lookups[0].1 + DESCRIPTOR_ENTRIES + 1),
            axes: vec![
                (1, TAKE_SHIFT, TAKE_SHIFT),
                (entries, take.index, 4),
                (groups, entries * take.index, DESCRIPTOR_BYTES as u64),
            ],
        };
        self.walks(words, [Some(shift)].into_iter(), 0);
        self.wait(0);
        self.dealt(&lookups);
    }

    /// Writes a `Direct Memory Access` of each four descriptor blocks of
    /// `blocks`, each in the slot of its engine, each on a tag of its own,
    /// and the `Wait` of each tag behind each `TAKE_TAGS` of them and behind
    /// the last.
    fn dealt(&mut self, blocks: &[(usize, usize)]) {
        let mut tag = 0;
        for chunk in blocks.chunks(CELLS_DMA) {
            let mut slots = [None; CELLS_DMA];
            for &(engine, block) in chunk {
                slots[engine] = Some(block);
            }
            self.post(&slots, tag);
            tag += 1;
            if tag == TAKE_TAGS {
                self.settle(0..tag);
                tag = 0;
            }
        }
        self.settle(0..tag);
    }
}
