//! The text of one call of the Compact row on the vector unit and the
//! transfer engines, in the compositions of the official selections, running
//! folds and takes, shaped by the descriptor of the call.
//!
//! The walk of the mask spreads over `rows` slices of the lead PE, a row of
//! `width` elements a slice, and the text runs the steps of the row in order:
//!
//! 1. select: the Branch compare of each mask element with 0 writes all ones
//!    where the element differs from 0 (the Logic AND to 0, then the Logic OR
//!    of all ones), and the Logic AND with the bits of 1.0 writes the FP32
//!    selection of each element, 1 or 0, into the slot of its row;
//! 2. prefix: the running Sum of the Scan row folds each row, the last fold of
//!    each row moves into a block of the text, the running Sum of that block in
//!    one slot folds the rows, and the fold of the rows ahead moves into every
//!    element of each row: the sum `s` of the two holds the count of the
//!    selected elements up to and including each element;
//! 3. destination: Clip Add of `−1 − E` (`E` the output extent), the Logic AND
//!    with the all-ones mask, then Clip Add of `E` and Clip Min of `E` write `s
//!    − 1` for each selected element and `E`, the dump row past the output, for
//!    every other element and for each selected element past the output; Mul0
//!    by the element bytes turns each destination into the byte offset of its
//!    row, the FP to FXP conversion writes the offsets into 32-bit integer
//!    lanes, and they move into a block of the text;
//! 4. take: the output moves into a block of the text one row longer, the
//!    offsets move into the entries of the take descriptors of the Scatter row,
//!    which move each value (Selection 0) or each position of a sequence block
//!    (Selection 2) into its row, and the block up to the dump row moves back
//!    into the output;
//! 5. count: the running Sum of the rows ends in the count of every selected
//!    element, which the FP to FXP conversion turns into the integer of the
//!    Count operand.

use ::alloc::{vec, vec::Vec};
use ::core::array::from_fn;

use crate::{
    arch::rngd::{
        tuc::Form,
        vector::{self, Lane, Main, Pair, Unit, UnitOp},
    },
    consts::{
        COMPACT_LEAST, ENTRIES, SCAN_BASE, SCAN_SLOT, SLICE_STRIDE, SLICES_PE,
        TAKE_EXTENT, TAKE_INDICES, VECTOR_CHUNK, VECTOR_STREAM_FIRST,
        VECTOR_WHOLE,
    },
};

use super::{
    Code, Role, Schedule,
    product::{Place, Walk},
    row::{condition, map, paired, runs, slot, with},
    take::{Take, dense, shape},
    vector::{Spread, fragment},
};

/// The element count of the values where Selection 0 reads them, the element
/// bytes and the count of the mask, and the extent of the output.
pub(crate) type Counts = (Option<u64>, (u64, u64), u64);

/// One selection: the rows and the width of the walk of the mask, the lane
/// of the mask, the extent of the output and the bytes of each output
/// element, whether the output holds positions, the bytes of the count
/// (0 where the count stays idle), and whether the count lands in the
/// scratch of the run, where it answers the call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Compact {
    rows: u64,
    width: u64,
    mask: Lane,
    extent: u64,
    element: u64,
    positions: bool,
    tally: u64,
    answered: bool,
}

impl Compact {
    /// Answers the selection of the records `[values, mask, output, count]`
    /// under the Selection code `selection` over `memory`, with the element
    /// count of the values where Selection 0 reads them, the element bytes
    /// and the count of the mask, and the extent of the output: a dense mask
    /// of at least [`COMPACT_LEAST`] FP32 or integer lanes whose walk
    /// spreads over the slices of the lead PE in rows of whole 32-byte units,
    /// values of 4 bytes over the walk in the output encoding, positions of a
    /// 32-bit or 64-bit integer
    /// encoding, an output of one axis, and the count of a 32-bit or 64-bit
    /// integer encoding; nothing for every other call. Where `answered`, the
    /// count of 64 bits lands in the scratch of the run and answers the call,
    /// the count record idle.
    pub(crate) fn read(
        memory: &[u8],
        [values, mask, output, count]: [&[u64]; 4],
        selection: u64,
        answered: bool,
    ) -> Option<(Self, Counts)> {
        let lane = condition(mask[1])?;
        let n = dense(memory, mask, lane.bytes())?;
        let positions = match selection {
            0 => false,
            2 => true,
            _ => return None,
        };
        let code = Code::of(output[1])?;
        let element = match positions {
            false
                if matches!(code, Code::F32 | Code::I32)
                    && values[1] == output[1] =>
            {
                4
            }
            true if code == Code::I32 => 4,
            true if code == Code::I64 => 8,
            _ => return None,
        };
        let stands = |record: &[u64]| record[15] != Role::Absent.word();
        let single = shape(output)?.len() == 1 && stands(output);
        let extent = dense(memory, output, element).filter(|_| single)?;
        let values = match positions {
            false => Some(
                dense(memory, values, 4)
                    .filter(|&count| count == n && stands(values))?,
            ),
            true => None,
        };
        let tally = match Code::of(count[1]) {
            _ if answered => 8,
            _ if !stands(count) => 0,
            Some(Code::I32) => 4,
            Some(Code::I64) => 8,
            _ => return None,
        };
        if tally > 0 && !answered {
            dense(memory, count, tally)?;
        }
        let quantum = (32 / lane.bytes()).max(8);
        let rows = (1..=SLICES_PE).find(|&r| {
            let width = n / r;
            n.is_multiple_of(r)
                && width.is_multiple_of(quantum)
                && 4 * slot(width) <= SCAN_SLOT
        })?;
        if !(COMPACT_LEAST..=TAKE_INDICES).contains(&n) || extent >= TAKE_EXTENT
        {
            return None;
        }
        let compact = Self {
            rows,
            width: n / rows,
            mask: lane,
            extent,
            element,
            positions,
            tally,
            answered,
        };
        Some((compact, (values, (lane.bytes(), n), extent)))
    }

    /// Answers the bytes of each output element and of the count.
    pub(crate) const fn bytes(&self) -> [u64; 2] {
        [self.element, self.tally]
    }

    /// Answers whether the count lands in the scratch of the run and
    /// answers the call.
    pub(crate) const fn answered(&self) -> bool {
        self.answered
    }
}

impl Schedule<'_> {
    /// Writes the five steps of `compact`, the guest address of its values
    /// (of its mask where Selection 2 leaves the values idle), of its mask,
    /// of its output and of its count (of its output where the count stays
    /// idle) in invocation words `words` to `words + 3`.
    pub(super) fn compact(&mut self, words: usize, compact: &Compact) {
        let Compact {
            rows,
            width,
            mask,
            extent,
            element,
            positions,
            tally,
            answered,
        } = *compact;
        let [values, selects, output, count] = from_fn(|k| words + k);
        // the count lands in the scratch of the run past the four operand
        // words, where it answers the call, or in its count operand
        let counted = match answered {
            true => Place::Scratch(0),
            false => Place::Word(count, 0),
        };
        let n = rows * width;
        let flits = width / 8;
        let lead = slot(width) - width;
        let bytes = (4 * slot(width)).max(32 * VECTOR_CHUNK);
        let [a, b, c, m, k, off, s, u, v, d, i] =
            from_fn(|at| SCAN_BASE + at as u64 * bytes);
        let small = 32 * VECTOR_CHUNK;
        let base = SCAN_BASE + 11 * bytes;
        let [a2, b2, c2, q] = from_fn(|at| base + at as u64 * small);
        let lead2 = slot(SLICES_PE) - SLICES_PE;
        self.prelude();
        // the zero runs of both folds, the mask rows, and the output in a
        // block one row longer
        let zeros = self.block(&vec![0; bytes as usize]);
        let z = self.block(&vec![0; ((extent + 1) * element) as usize]);
        let large = [(a, bytes), (b, bytes), (c, bytes)];
        let small_runs = [(a2, small), (b2, small), (c2, small)];
        let mut walks: Vec<Walk> = (large.into_iter().chain(small_runs))
            .map(|(run, bytes)| Walk {
                from: Place::Block(zeros),
                to: Place::Slice(run),
                axes: vec![(1, bytes, bytes), (rows, 0, SLICE_STRIDE)],
            })
            .collect();
        let row = mask.bytes() * width;
        let f = fragment(row);
        walks.push(Walk {
            from: Place::Word(selects, 0),
            to: Place::Slice(m),
            axes: vec![(1, f, f), (row / f, f, f), (rows, row, SLICE_STRIDE)],
        });
        let whole = extent * element;
        let g = fragment(whole);
        walks.push(Walk {
            from: Place::Word(output, 0),
            to: Place::Block(z),
            axes: vec![(1, g, g), (whole / g, g, g)],
        });
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
        // 1. select
        let stream = VECTOR_STREAM_FIRST;
        let zero = with(Unit::And, Unit::And.code(), stream, 0.0);
        let choose = UnitOp {
            unit: Unit::Or,
            mode: vector::choose_mode(Unit::Or.code(), stream),
            scalars: [0, u32::MAX, 0],
        };
        let lanes = flits as u32;
        let int = Lane::I32;
        let mut ones =
            map((mask, m), lanes, None, vec![zero, choose], (int, k));
        ones.branch = Some((vector::compare_word(mask == Lane::F32, 1), 0));
        self.main(&Main::lane(&ones), Form::Vector, &[]);
        let one = with(Unit::And, Unit::And.code(), stream, 1.0);
        let unit = map((int, k), lanes, None, vec![one], (int, a + 4 * lead));
        self.main(&Main::lane(&unit), Form::Vector, &[]);
        // 2. prefix: each row, then the rows
        let folds =
            self.passes(words, [rows, width], [a, b, c], Pair::Add, false);
        let totals = self.block(&vec![0; 4 * SLICES_PE as usize]);
        let walk = Walk {
            from: Place::Slice(folds + 4 * (lead + width - 1)),
            to: Place::Block(totals),
            axes: vec![(1, 4, 4), (rows, SLICE_STRIDE, 4)],
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
        let h = fragment(4 * SLICES_PE);
        let walk = Walk {
            from: Place::Block(totals),
            to: Place::Slice(a2 + 4 * lead2),
            axes: vec![(1, h, h), (4 * SLICES_PE / h, h, h)],
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
        let ahead =
            self.passes(words, [1, SLICES_PE], [a2, b2, c2], Pair::Add, false);
        let spread_rows = self.block(&vec![0; (32 * rows) as usize]);
        let walk = Walk {
            from: Place::Slice(ahead + 4 * (lead2 - 1)),
            to: Place::Block(spread_rows),
            axes: vec![(1, 4, 4), (8, 0, 4), (rows, 4, 32)],
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
        let walk = Walk {
            from: Place::Block(spread_rows),
            to: Place::Slice(off),
            axes: vec![(1, 32, 32), (flits, 0, 32), (rows, 32, SLICE_STRIDE)],
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
        // 3. destination
        let chunks = flits.div_ceil(VECTOR_CHUNK);
        let sum = Main::pair(Pair::Add, folds + 4 * lead, off, s, chunks, 0);
        self.branch(&sum, &[]);
        let e = extent as f32;
        let add =
            |value| with(Unit::ClipAdd, Unit::ClipAdd.code(), stream, value);
        let fp = Lane::F32;
        let back = map((fp, s), lanes, None, vec![add(-1.0 - e)], (fp, u));
        self.main(&Main::lane(&back), Form::Vector, &[]);
        let spread = Spread {
            count: n,
            group: rows,
            segment: width,
        };
        let and = paired(Unit::And, Unit::And.code(), stream);
        let sides = [(int, k), (int, u)];
        if let Some(kept) = runs(spread, sides, Unit::And, vec![and], (int, v))
        {
            self.branch(&Main::lane(&kept), &[]);
        }
        let min = with(Unit::ClipMin, Unit::ClipMin.code(), stream, e);
        let place = map((fp, v), lanes, None, vec![add(e), min], (fp, d));
        self.main(&Main::lane(&place), Form::Vector, &[]);
        let scale = with(Unit::Mul0, Unit::Mul0.code(), stream, element as f32);
        let offsets = map((fp, d), lanes, None, vec![scale], (fp, u));
        self.main(&Main::lane(&offsets), Form::Vector, &[]);
        let mut cast = map((fp, u), lanes, None, vec![], (int, i));
        cast.convert = (0, VECTOR_WHOLE);
        self.main(&Main::lane(&cast), Form::Vector, &[]);
        let each = (SLICES_PE / 8) as u32;
        let mut total =
            map((fp, ahead + 4 * lead2), each, None, vec![], (int, q));
        total.convert = (0, VECTOR_WHOLE);
        self.main(&Main::lane(&total), Form::Vector, &[]);
        let entries = ENTRIES as u64;
        let held = 4 * n.div_ceil(entries) * entries;
        let destinations = self.block(&vec![0; held as usize]);
        let f = fragment(4 * width);
        let mut walks = vec![Walk {
            from: Place::Slice(i),
            to: Place::Block(destinations),
            axes: vec![
                (1, f, f),
                (4 * width / f, f, f),
                (rows, SLICE_STRIDE, 4 * width),
            ],
        }];
        // 5. count
        if tally > 0 {
            walks.push(Walk {
                from: Place::Slice(q + 4 * (rows - 1)),
                to: counted,
                axes: vec![(1, 4, 4)],
            });
        }
        if tally == 8 {
            walks.push(Walk {
                from: Place::Block(zeros),
                to: counted.offset(4),
                axes: vec![(1, 4, 4)],
            });
        }
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words + 4, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
        // 4. take
        let data = match positions {
            false => Place::Word(values, 0),
            true => {
                let sequence: Vec<u8> = (0..n)
                    .flat_map(|k| k.to_le_bytes()[..element as usize].to_vec())
                    .collect();
                Place::Block(self.block(&sequence))
            }
        };
        let take = Take::rows(4, n, extent + 1, element).scattered();
        let sides = [Place::Block(z), Place::Block(destinations)];
        self.placed(words, sides, data, &take);
        let walk = Walk {
            from: Place::Block(z),
            to: Place::Word(output, 0),
            axes: vec![(1, g, g), (whole / g, g, g)],
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
    }
}
