//! The text of one call of a row of the operator set on the vector unit, in
//! the compositions of the official element maps, shaped by the descriptor of
//! the call.
//!
//! The session reads the descriptor of each call from linear memory: the row
//! answers on the card where its operation, the encodings of its operands
//! and their layout match a composition of the vector unit, and every other
//! descriptor runs the portable body of the row. The walk of a carried row
//! is one dense run of `n` elements over every operand. It spreads over a
//! group of slices of the lead PE as the functions of the vector unit
//! spread: each input moves into a region of its slices, the lane Mains of
//! the operation run over the regions (fetch, Logic, FXP, the FP chain, the
//! divider, Clip, cast, commit), and the last region moves into the output
//! operand. A second input of a pair enters as the first run of each pair of
//! 16 flits, which writes the register file the stream's run reads. The
//! address of each operand rides in an invocation word past the words of the
//! call.

use ::alloc::{vec, vec::Vec};
use ::core::{
    f32::consts::{FRAC_1_SQRT_2, LN_2, LOG2_E},
    iter::once,
};

use ::polyasm_plugin_dense::{
    self as dense,
    consts::{Binary, Rounding, Unary},
};
use ::polyasm_plugin_lane as lane;
use ::polyasm_plugin_operator as operator;
use ::polyasm_plugin_tensor as tensor;
use ::polyasm_plugin_transfer as transfer;
use ::polytime_core::{Result, ir::Type};

use crate::{
    arch::rngd::{
        tuc::Form,
        vector::{
            self, Arith, Fp, Function, Lane, LaneMain, Logic, Main, Module,
            Operand as Source, Pair, Reduction, Route, Unit, UnitOp, ring_mode,
            runs_mode, scalar,
        },
    },
    consts::{
        ATTEND_FLOOR, ATTRIBUTES, AXES, CELLS_DMA, COMPACT_ANSWER,
        COMPOSED_LEAST, DEALT_SLICES, DENSE_CACHE_CHANNELS, DENSE_CODES,
        DENSE_LEAST, DENSE_RECORDED, DENSE_ZIP_LEAST, DESCRIPTOR_WORDS,
        ENCODING_TRUTH, FRAGMENT_BYTES, GATED_SEGMENT, MXFP4_CODE,
        MXFP4_EXPONENTS, MXFP4_FRAGMENT, MXFP4_SCALE_BYTES, MXFP4_WORDS,
        NARROW_HEADS, OPERAND_WORDS, OPERANDS, PATTERN_BYTES, RANK,
        ROW_COLUMNS, SCAN_BASE, SCAN_SLOT, SET_BINARY, SET_FUNCTION, SET_UNARY,
        SLICE_STRIDE, SLICES_PE, TOP_LEAST, TOP_ROUNDS, UNARY_COS, UNARY_SIN,
        VECTOR_AND, VECTOR_CHUNK, VECTOR_DIV, VECTOR_FILE_RUNS, VECTOR_FLOOR,
        VECTOR_MARK, VECTOR_OPERAND_FIRST, VECTOR_OR, VECTOR_PAIR_CHUNKS,
        VECTOR_PAIR_ROWS, VECTOR_SRAM, VECTOR_STREAM_BOTH, VECTOR_STREAM_FIRST,
        VECTOR_WHOLE, WINDOW_FIELDS,
    },
    extension,
};

use super::{
    Access, Code, Role, Row, Schedule, Set, Spelled, Text,
    attend::Attend,
    compact::Compact,
    grouped::Grouped,
    product::{Dims, Element, Place, Walk, Weights},
    shape::Part,
    take::{self, Take, width},
    vector::{
        NEG_INFINITY, OUT, REGIONS, Spread, ZERO, dealt, fragment, piece,
        spans, stride, within,
    },
    window::{Convolve, Pool},
};

/// One call of a carried row: the spread of its walk, each input operand by
/// its operand word, its element bytes, its region and its count of
/// elements, the output operand alike, and the lane Mains over the regions
/// in order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Call {
    count: u64,
    group: u64,
    segment: u64,
    inputs: Vec<[u64; 4]>,
    output: [u64; 4],
    mains: Vec<LaneMain>,
    fold: Option<Fold>,
    /// The element of a constant fill, whose pattern the transfers copy
    /// over the output.
    pattern: Option<u32>,
    /// The extents of a product of two matrices, whose text the DPE walks
    /// over the left, the right and the output operand in order.
    product: Option<Dims>,
    /// The take of a Gather or a Scatter, whose text the transfer engines
    /// walk over the table, the indices and the data in order.
    take: Option<Take>,
    /// The attention of an Attend row, whose text the DPE and the vector
    /// unit walk over the queries, the keys, the values and the output.
    attend: Option<Attend>,
    /// The grouped product of a Grouped General Matrix Multiply row, whose
    /// text the transfer engines, the DPE and the vector unit walk over the
    /// input, the group weights, the route, the route weights, the output
    /// and the group bias.
    grouped: Option<Grouped>,
    /// The window fold of a Pooling row, whose text the transfer engines and
    /// the vector unit walk over the input and the output.
    pool: Option<Pool>,
    /// The window products of a Convolution row, whose text the transfer
    /// engines, the DPE and the vector unit walk over the input, the weights,
    /// the bias and the output.
    convolve: Option<Convolve>,
    /// The selection of a Compact row, whose text the vector unit and the
    /// transfer engines walk over the values, the mask, the output and the
    /// count.
    compact: Option<Compact>,
    /// The strided copy of a Convert row within one encoding, whose parts
    /// the transfer engines walk from the input into the output.
    copy: Option<Part>,
    /// The batch of a General Matrix Multiply row: the count of products
    /// and the bytes from one product to the next in the left, the right
    /// and the output matrix, each product a run of the product text.
    batch: Option<(u64, [u64; 3])>,
    /// The operand of a map of pairs that broadcasts onto the output: its
    /// input slot, the strided copy that expands it into the scratch (source
    /// stride 0 on each broadcast axis) and the bytes of its elements.
    expand: Option<(usize, Part, u64)>,
    /// The parts of a call of the Gated row past [`GATED_SEGMENT`] elements a
    /// slice: the count of runs of its text and the bytes from one run to the
    /// next in each of its three operands.
    parts: Option<(u64, [u64; 3])>,
    /// Whether the call runs its text twice, the operand addresses of the
    /// second run past those of the first: the keys and then the values of
    /// a cache write.
    twin: bool,
}

/// A fold of each row of the innermost axis, a row a slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fold {
    Softmax,
    /// The softmax of one row spread over a group of slices, the largest
    /// element and the total folded over the group.
    Spread,
    Sum,
    Largest,
    Normalize(Norm),
    Rotate(Rotation),
    /// The 8-bit integer codes of each row under the scale of the row, the
    /// row byte stride of the scales (0 for one scale every row shares).
    Quantize(u64),
    /// The K largest or smallest elements of each row and their positions.
    Top(Top),
    /// The running fold of each row.
    Scan(Running),
    /// The softmax of each row of the width in BF16 or FP32, a row a slice,
    /// the tail lanes of each slice the identity of the largest element.
    #[expect(
        dead_code,
        reason = "the padded softmax rows returned in their round; the fold of the form before serves"
    )]
    Rows(Lane, u64),
    /// The sum or the mean of each row over a group of slices.
    Statistic(Statistic),
    /// The map of pairs of each row with one value of the row.
    Scaled(Scaled),
}

/// The fold of each row into one value as the official RMS statistic Main
/// folds its rows: the lane of the rows, the mean (the sum over the count
/// of the row) or the sum, and the slices of the group that holds one row.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Statistic {
    lane: Lane,
    mean: bool,
    columns: u64,
}

/// The map of pairs whose second operand holds one value a row, broadcast
/// along the row: the operation of the Map Binary row, the lanes of the rows
/// and of the output, the byte stride of the values (0 for one value every
/// row shares), and the slices of the group that holds one row.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Scaled {
    op: u64,
    lane: Lane,
    out: Lane,
    stride: u64,
    columns: u64,
}

/// The running fold of each row along its last axis: the Running Fold word
/// (Sum, Product, Largest or Smallest) and whether the fold runs from the
/// last position.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Running {
    fold: u64,
    reverse: bool,
}

/// The selection of the K largest elements of each row, or the K smallest
/// where `largest` is false, the operand word of the values and of the
/// positions where the descriptor names them.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Top {
    k: u64,
    largest: bool,
    values: Option<usize>,
    indices: Option<usize>,
}

/// The normalization of each row: the Layer statistics (the centred row)
/// or the root mean square, the FP32 bits of epsilon, the gain read as 1
/// plus the stored gain, the row byte stride of the gain and of the shift
/// where they stand (0 for one row every row shares), the residual, and the
/// slices of the group that holds one row; `once` where the gain rides the
/// product before its one commit, a call whose rows pass the register file
/// left to its body.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Norm {
    lane: Lane,
    layer: bool,
    epsilon: u32,
    offset: bool,
    once: bool,
    gain: Option<u64>,
    shift: Option<u64>,
    residual: bool,
    columns: u64,
}

/// The rotation of the split-half pairs of the first `rotary` elements of
/// each row of `width` elements, the row byte stride of the cosine and of
/// the sine table (0 for one row every row shares).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rotation {
    rotary: u64,
    width: u64,
    tables: [u64; 2],
}

/// One operand record of a descriptor: the guest address of its first
/// element, its lane, its count of elements and its role.
#[derive(Copy, Clone)]
struct Record {
    at: u64,
    lane: Lane,
    count: u64,
    role: u64,
}

/// The unit operation of `unit` with the scalar `value` in its first scalar
/// word, the stream first or the scalar first by `order`.
pub(super) fn with(unit: Unit, op: u64, order: u64, value: f32) -> UnitOp {
    UnitOp {
        unit,
        mode: scalar(op, order),
        scalars: [value.to_bits(), 0, 0],
    }
}

/// The unit operation of `unit` over the stream alone.
fn alone(unit: Unit, op: u64) -> UnitOp {
    self::with(unit, op, VECTOR_STREAM_FIRST, 0.0)
}

/// The unit operation of `unit` whose operand is the ring of the stream's
/// own flits.
fn ringed(unit: Unit, op: u64) -> UnitOp {
    UnitOp {
        unit,
        mode: ring_mode(op, VECTOR_OPERAND_FIRST),
        scalars: [0; 3],
    }
}

/// The unit operation of `unit` whose operand is the register file the first
/// run of each pair writes, in `order`.
pub(super) fn paired(unit: Unit, op: u64, order: u64) -> UnitOp {
    UnitOp {
        unit,
        mode: runs_mode(op, order),
        scalars: [0; 3],
    }
}

/// Answers the operation word `mode` applied to the first run's chunks of
/// an alternating run alone (register comparator equal, ID 0, mask 8): the
/// first run's chunks reach the register file through the unit, and the
/// stream's chunks pass it unchanged, as the official gated Main clips the
/// up run ahead of its FMA.
const fn first_only(mode: u64) -> u64 {
    mode & !0xff00_0f00 | 2 << 8 | 8 << 28
}

/// Answers whether the operation word `mode` works on the first run's
/// chunks alone.
const fn on_first(mode: u64) -> bool {
    (mode >> 8) & 0xf == 2 && (mode >> 24) & 0xff == 0x80
}

/// Answers the lane Main of `ops` over `flits` flits of the run at
/// `source`, the ring of the stream's own flits feeding `reader` where it
/// stands, committed at `target`.
pub(super) fn map(
    source: (Lane, u64),
    flits: u32,
    reader: Option<Unit>,
    ops: Vec<UnitOp>,
    target: (Lane, u64),
) -> LaneMain {
    LaneMain {
        source: source.1 as u32,
        lane: source.0,
        flits,
        repeat: false,
        operand: reader.map_or(Source::None, |reader| Source::Ring { reader }),
        ops,
        branch: None,
        convert: (0, 0),
        target: target.1 as u32,
        out: target.0,
    }
}

/// Answers the alternating-run Main of `ops` over the runs `[first,
/// stream]` of the slices of `spread`: chunks of 16 flits of the first run
/// write the register file of `reader` from the last unit that works on the
/// first run's chunks alone (the reader where none does), the stream's
/// chunks read it, and their results commit at `target`; nothing where the
/// two runs take different lanes.
pub(super) fn runs(
    spread: Spread,
    [first, stream]: [(Lane, u64); 2],
    reader: Unit,
    ops: Vec<UnitOp>,
    target: (Lane, u64),
) -> Option<LaneMain> {
    if first.0 != stream.0 {
        return None;
    }
    let ahead = ops.iter().rev().find(|op| self::on_first(op.mode));
    let writer = ahead.map_or(reader, |op| op.unit);
    let flits = (spread.segment / 8) as u32;
    let mut main = self::map(stream, flits, None, ops, target);
    main.operand = Source::Runs {
        first: first.1 as u32,
        reader,
        writer,
        chunk: VECTOR_CHUNK as u16,
    };
    Some(main)
}

/// Answers the `count` words of `size` bytes each at `at` of `memory`,
/// little-endian; nothing where they pass the end of memory.
fn words_at(
    memory: &[u8],
    at: u64,
    size: usize,
    count: usize,
) -> Option<Vec<u64>> {
    let start = usize::try_from(at).ok()?;
    let bytes = memory.get(start..start.checked_add(size * count)?)?;
    let mut words = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(size) {
        let mut wide = [0; 8];
        wide[..size].copy_from_slice(chunk);
        words.push(u64::from_le_bytes(wide));
    }
    Some(words)
}

/// Answers the operand record of the dense row-major block of `extents` of
/// `code` elements at `at` in the role `role`.
fn dense(
    at: u64,
    code: Code,
    extents: &[u64],
    role: Role,
) -> [u64; OPERAND_WORDS] {
    let mut record = [0; OPERAND_WORDS];
    record[0] = at;
    record[1] = code.word();
    record[2] = extents.len() as u64;
    record[3..3 + RANK].fill(1);
    let mut stride = 1;
    for axis in (0..extents.len().min(RANK)).rev() {
        record[3 + axis] = extents[axis];
        record[3 + RANK + axis] = stride;
        stride *= extents[axis];
    }
    record[3 + 2 * RANK] = role.word();
    record
}

/// Answers the first value and the count of the indices of the operand
/// words `index` over `memory` where each stands one past the one ahead of
/// it from a first value of 0 or more: 32-bit or 64-bit integers, dense or
/// one axis at an element stride; nothing for every other operand.
fn consecutive(memory: &[u8], index: &[u64]) -> Option<(u64, u64)> {
    let width = match Code::of(index[1])? {
        Code::I32 => 4,
        Code::I64 => 8,
        _ => return None,
    };
    let (count, step) = match take::dense(memory, index, width) {
        Some(count) => (count, width),
        None => take::strided(memory, index, width)?,
    };
    let value = |k: u64| {
        let at = k.checked_mul(step)?.checked_add(index[0])?;
        let at = usize::try_from(at).ok()?;
        let bytes = memory.get(at..at + width as usize)?;
        let mut word = [0_u8; 8];
        word[..bytes.len()].copy_from_slice(bytes);
        match width {
            4 => {
                Some(i64::from(i32::from_le_bytes(word[..4].try_into().ok()?)))
            }
            _ => Some(i64::from_le_bytes(word)),
        }
    };
    let first = u64::try_from(value(0)?).ok()?;
    let run = (1..count).all(|k| {
        let next = first.checked_add(k).and_then(|v| i64::try_from(v).ok());
        next.is_some() && value(k) == next
    });
    run.then_some((first, count))
}

/// Answers the operand words of the window of `count` places of `table`
/// along `axis` from place `first`: its address moved by the bytes of
/// `first` places, its extent along `axis` the count; nothing where the
/// window passes the extent of the table.
fn window(
    mut table: [u64; OPERAND_WORDS],
    axis: usize,
    first: u64,
    count: u64,
) -> Option<[u64; OPERAND_WORDS]> {
    let rank = usize::try_from(table[2]).ok().filter(|&r| r <= RANK)?;
    let end = first.checked_add(count)?;
    if axis >= rank || end > table[3 + axis] {
        return None;
    }
    let bytes = first
        .checked_mul(table[9 + axis])?
        .checked_mul(width(table[1])?)?;
    table[0] = table[0].checked_add(bytes)?;
    table[3 + axis] = count;
    Some(table)
}

/// Answers the plan of a row over `records` and `attributes`: the head word
/// with their counts in its third and fourth bytes, each record, then each
/// attribute word.
fn plan(records: &[&[u64; OPERAND_WORDS]], attributes: &[u64]) -> Vec<u64> {
    let head = (records.len() as u64) << 16 | (attributes.len() as u64) << 24;
    let mut words = vec![head];
    for record in records {
        words.extend_from_slice(*record);
    }
    words.extend_from_slice(attributes);
    words
}

/// Answers the binary64 value of the binary32 bits in the low half of the
/// invocation word `word`.
fn real(word: u64) -> f64 {
    f64::from(f32::from_bits(word as u32))
}

/// Answers the operand record in the role `role` of the dense operand at
/// `at` of `memory`, its fields in their declared order: the address, the
/// encoding byte (its record word the place of the encoding plus one), then
/// the rank, the extents and the strides in elements, each a word of
/// `wide`; an absent operand (the niche of the encoding byte) in the absent
/// role; nothing for an encoding past those the records read or a rank past
/// [`RANK`].
fn operand(
    memory: &[u8],
    at: u64,
    wide: Type,
    role: Role,
) -> Option<[u64; OPERAND_WORDS]> {
    let address = self::words_at(memory, at, 8, 1)?[0];
    let code = self::words_at(memory, at.checked_add(8)?, 1, 1)?[0];
    let mut record = [0; OPERAND_WORDS];
    record[3..3 + RANK].fill(1);
    if code >= DENSE_CODES {
        record[3 + 2 * RANK] = Role::Absent.word();
        return Some(record);
    }
    if code >= DENSE_RECORDED {
        return None;
    }
    let size = match wide {
        Type::I64 => 8,
        _ => 4,
    };
    let first = at.checked_add(8 + size as u64)?;
    let fields = self::words_at(memory, first, size, 1 + 2 * RANK)?;
    let rank = usize::try_from(fields[0]).ok().filter(|&r| r <= RANK)?;
    (record[0], record[1], record[2]) = (address, code + 1, fields[0]);
    for axis in 0..rank {
        let stride = fields[1 + RANK + axis];
        record[3 + axis] = fields[1 + axis];
        record[3 + RANK + axis] = match wide {
            Type::I64 => stride,
            _ => i64::from((stride as u32).cast_signed()).cast_unsigned(),
        };
    }
    record[3 + 2 * RANK] = role.word();
    Some(record)
}

/// Answers the operand record of a run of `count` binary32 elements at
/// `at` in the role `role`.
fn run_record(at: u64, count: u64, role: Role) -> [u64; OPERAND_WORDS] {
    let mut record = [0; OPERAND_WORDS];
    record[0] = at;
    record[1] = Code::F32.word();
    record[2] = 1;
    record[3..3 + RANK].fill(1);
    record[3] = count;
    record[3 + RANK] = 1;
    record[3 + 2 * RANK] = role.word();
    record
}

/// Answers the lane of the element encoding word `encoding`: the plain
/// encodings the fetch widens and the commit narrows, with zero scale and
/// zero-point slots and the nearest-even rounding.
fn lane(encoding: u64) -> Option<Lane> {
    if encoding >> 8 != 0 {
        return None;
    }
    Some(match Code::of(encoding)? {
        Code::F32 => Lane::F32,
        Code::Bf16 => Lane::Bf16,
        Code::F16 => Lane::F16,
        _ => return None,
    })
}

impl Call {
    /// Answers the call of the row `row` of the plan `words` (the head word
    /// with the counts of its operand records and of its attribute words in
    /// its third and fourth bytes, then each operand record, then each
    /// attribute word) over `memory`, with the guest address of each operand
    /// in the order of the operand records; nothing where the vector unit
    /// leaves its operation, its encodings or its layout, so the fallback
    /// body of the function answers it.
    fn carried(
        row: Row,
        words: &[u64],
        memory: &[u8],
    ) -> Option<(Self, Vec<u64>)> {
        let head = *words.first()?;
        let operands = (head >> 16 & 0xff) as usize;
        let attributes = (head >> 24 & 0xff) as usize;
        if operands > OPERANDS || attributes > ATTRIBUTES {
            return None;
        }
        let count = 1 + operands * OPERAND_WORDS + attributes;
        let words = words.get(..count)?;
        let attribute = |k: usize| {
            let at = 1 + operands * OPERAND_WORDS + k;
            if k < attributes { words[at] } else { 0 }
        };
        let record = |slot: usize| {
            (slot < operands)
                .then(|| &words[1 + slot * OPERAND_WORDS..][..OPERAND_WORDS])
        };
        match row {
            Row::MapUnary => {
                let (x, y) = (record(0)?, record(1)?);
                if record(2).is_some_and(|it| it[15] != Role::Absent.word()) {
                    return None;
                }
                let scalars = [attribute(1), attribute(2)];
                Self::unary(memory, x, y, attribute(0), scalars)
            }
            Row::MapBinary => {
                let (a, b, y) = (record(0)?, record(1)?, record(2)?);
                if record(3).is_some_and(|it| it[15] != Role::Absent.word()) {
                    return None;
                }
                let scalars = [attribute(1), attribute(2)];
                // an idle second input reads the Constant word as b
                if b[15] == Role::Absent.word() {
                    return Self::constant(memory, a, y, attribute(0), scalars);
                }
                Self::binary(memory, [a, b, y], attribute(0), scalars)
            }
            Row::Gated => {
                let records = [record(0)?, record(1)?, record(2)?];
                let words = ::core::array::from_fn(attribute);
                Self::gated(memory, records, words)
            }
            Row::MapTernary => {
                let records = [record(0)?, record(1)?, record(2)?, record(3)?];
                if record(4).is_some_and(|it| it[15] != Role::Absent.word()) {
                    return None;
                }
                Self::ternary(memory, records, attribute(0), attribute(1))
            }
            Row::Softmax => {
                let (x, y) = (record(0)?, record(3)?);
                let idle = [1, 2].map(|k| {
                    record(k).is_none_or(|it| it[15] == Role::Absent.word())
                });
                let plain =
                    attribute(0) == 0 || f64::from_bits(attribute(0)) == 1.0;
                if idle != [true; 2]
                    || !plain
                    || attribute(1) != 0
                    || attribute(2) != 0
                {
                    return None;
                }
                Self::fold(memory, x, y, Fold::Softmax)
            }
            Row::Reduce => {
                let (x, y) = (record(0)?, record(1)?);
                let rank = usize::try_from(x[2]).ok().filter(|&r| r >= 1)?;
                if attribute(1) != 1 << (rank - 1) {
                    return None;
                }
                // the sum and the mean of rows a group of slices folds take
                // the composition of the official RMS statistic Main
                match attribute(0) {
                    0 => Self::fold(memory, x, y, Fold::Sum)
                        .or_else(|| Self::statistic(memory, x, y, false)),
                    1 => Self::statistic(memory, x, y, true),
                    2 => Self::fold(memory, x, y, Fold::Largest),
                    _ => None,
                }
            }
            Row::Fill => {
                let y = self::record(memory, record(0)?)?;
                let plain = [y.lane, Lane::F32] == [Lane::F32; 2];
                if attribute(0) != 0 || !plain || y.role == Role::Absent.word()
                {
                    return None;
                }
                let start = f64::from_bits(attribute(1)) as f32;
                let spread = Spread {
                    count: y.count,
                    group: 1,
                    segment: y.count,
                };
                let mut call = Self::of(spread, &[], (y, 0), vec![]);
                call.pattern = Some(start.to_bits());
                Some((call, vec![y.at]))
            }
            Row::Convert => {
                let (x, y) = (record(0)?, record(1)?);
                let busy = |k| {
                    record(k).is_some_and(|it| it[15] != Role::Absent.word())
                };
                if (2..operands).any(busy) {
                    return None;
                }
                // a copy within one encoding runs on the transfer engines,
                // a BF16 element transpose as DPE products
                if x[1] == y[1] {
                    return Self::turn(memory, x, y)
                        .or_else(|| Self::copy(memory, x, y));
                }
                Self::unary(memory, x, y, 0, [0, 0])
            }
            Row::Normalize => {
                let (x, y) = (record(0)?, record(4)?);
                let slot =
                    |k| record(k).filter(|it| it[15] != Role::Absent.word());
                let layer = match attribute(0) {
                    0 => false,
                    1 => true,
                    2 if attribute(3) <= 1 => true,
                    _ => return None,
                };
                let norm = Norm {
                    lane: Lane::F32,
                    layer,
                    epsilon: (f64::from_bits(attribute(1)) as f32).to_bits(),
                    offset: attribute(2) == 1,
                    once: attribute(2) == 2,
                    gain: None,
                    shift: None,
                    residual: false,
                    columns: 1,
                };
                let extras = [slot(1), slot(2), slot(3)];
                Self::normalize(memory, x, extras, y, norm)
            }
            Row::Rotate => {
                let records = [record(0)?, record(1)?, record(2)?, record(3)?];
                let scales =
                    record(4).is_some_and(|it| it[15] != Role::Absent.word());
                if attribute(0) != 0 || scales {
                    return None;
                }
                Self::rotate(memory, records, attribute(1))
            }
            Row::Select => {
                let records = [record(0)?, record(1)?, record(2)?, record(3)?];
                Self::select(memory, records)
            }
            Row::Quantize => {
                let records = [record(0)?, record(1)?, record(2)?];
                let busy = |k| {
                    record(k).is_some_and(|it| it[15] != Role::Absent.word())
                };
                let stated = records[2][15] == Role::Read.word();
                let bounds = [attribute(1), attribute(3)] == [0, 0];
                if !stated || !bounds || busy(3) || busy(4) {
                    return None;
                }
                Self::quantize(memory, records)
            }
            Row::Attend => {
                let records = [record(0)?, record(1)?, record(2)?, record(3)?];
                let busy = |k| {
                    record(k).is_some_and(|it| it[15] != Role::Absent.word())
                };
                if (4..6).any(busy) {
                    return None;
                }
                let slot = |k| match record(k) {
                    Some(it) if busy(k) => self::integers(memory, it).map(Some),
                    _ => Some(None),
                };
                let slots = [slot(6)?, slot(7)?];
                let words = ::core::array::from_fn(attribute);
                Self::attend(memory, records, words, slots)
            }
            Row::Pool => {
                let records = [record(0)?, record(1)?];
                let words = ::core::array::from_fn(attribute);
                Self::pool(memory, records, words)
            }
            Row::Convolve => {
                let idle = [0; OPERAND_WORDS];
                let bias = record(2).unwrap_or(&idle);
                let records = [record(0)?, record(1)?, bias, record(3)?];
                let words = ::core::array::from_fn(attribute);
                Self::convolve(memory, records, words)
            }
            Row::Scan => {
                let idle = [0; OPERAND_WORDS];
                let slot = |k| record(k).unwrap_or(&idle);
                let busy = |k| slot(k)[15] != Role::Absent.word();
                if [1, 2, 3, 4].into_iter().any(busy) || attribute(2) > 1 {
                    return None;
                }
                let running = Running {
                    fold: attribute(0),
                    reverse: attribute(2) == 1,
                };
                Self::scan(
                    memory,
                    [record(0)?, record(5)?],
                    attribute(1),
                    running,
                )
            }
            Row::TopK => {
                let x = record(0)?;
                let slot =
                    |k| record(k).filter(|it| it[15] != Role::Absent.word());
                let outputs = [slot(1), slot(2)];
                Self::top(memory, x, outputs, attribute(0), attribute(1) == 1)
            }
            Row::Gather => {
                let records = [record(0)?, record(1)?, record(2)?];
                let scales =
                    record(3).is_some_and(|it| it[15] != Role::Absent.word());
                if scales || attribute(1) > 2 || attribute(2) != 0 {
                    return None;
                }
                Self::take(memory, records, attribute(0), false)
            }
            Row::Scatter => {
                let records = [record(0)?, record(1)?, record(2)?];
                if attribute(1) != 0 || attribute(2) != 0 {
                    return None;
                }
                Self::take(memory, records, attribute(0), true)
            }
            Row::GemmGrouped => {
                let idle = [0; OPERAND_WORDS];
                let slot = |k| record(k).unwrap_or(&idle);
                let busy = |k| slot(k)[15] != Role::Absent.word();
                if (6..8).any(busy) {
                    return None;
                }
                let records = ::core::array::from_fn(slot);
                Self::grouped(memory, records, attribute(0))
            }
            Row::Compact => {
                let records = [record(0)?, record(1)?, record(2)?, record(3)?];
                Self::compact(memory, records, attribute(0), attribute(1) == 1)
            }
            Row::Gemm => {
                let records = [record(0)?, record(1)?, record(2)?];
                let busy = |k| {
                    record(k).is_some_and(|it| it[15] != Role::Absent.word())
                };
                let alpha = attribute(0);
                let unit = alpha == 0 || f64::from_bits(alpha) == 1.0;
                // the E8M0 block exponents of an MXFP4 right matrix in the
                // fifth operand
                let scales = record(4).filter(|it| {
                    it[15] != Role::Absent.word() && records[1][1] == MXFP4_CODE
                });
                // the bias row of the fourth operand
                let bias = record(3).filter(|it| it[15] != Role::Absent.word());
                let busy = |k| {
                    busy(k)
                        && (k != 4 || scales.is_none())
                        && (k != 3 || bias.is_none())
                };
                // an Output Scale past zero reads output elements, which the
                // product text overwrites
                let plain = attribute(1) == 0;
                if !unit || !plain || (3..operands).any(busy) {
                    return None;
                }
                match (scales, bias) {
                    (Some(scales), Some(bias)) => {
                        let call = Self::mxfp4(memory, records, scales)?;
                        Self::narrowed(records, call, bias)
                    }
                    (Some(scales), None) => {
                        Self::mxfp4(memory, records, scales)
                    }
                    (None, Some(bias)) => Self::biased(memory, records, bias),
                    (None, None) => Self::gemm(memory, records),
                }
            }
        }
    }

    /// Answers the call of the Normalize row `norm` over the input record
    /// `x`, the gain, the shift and the residual records where they stand
    /// and the output record `y`: a row a group of slices dealt over the
    /// fused PEs ([`self::columns`]), each segment a whole count of flits;
    /// the gain and the shift either one row every row shares or a row
    /// each, and the residual a row each.
    fn normalize(
        memory: &[u8],
        x: &[u64],
        extras: [Option<&[u64]>; 3],
        y: &[u64],
        mut norm: Norm,
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(x[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let width = x[2 + rank];
        let [x, y] = [x, y].map(|it| self::record(memory, it));
        let (x, y) = (x?, y?);
        let rows = x.count / width;
        let floating = matches!(x.lane, Lane::F32 | Lane::Bf16);
        let plain = floating && y.lane == x.lane;
        let shaped = rows > 0 && width.is_multiple_of(8);
        let roles = [x.role, y.role].contains(&Role::Absent.word());
        if !plain || !shaped || roles || y.count != x.count {
            return None;
        }
        let mut records = vec![x];
        let mut strides = [None; 3];
        for (k, extra) in extras.into_iter().enumerate() {
            let Some(extra) = extra else { continue };
            let it = self::record(memory, extra)?;
            strides[k] = match it.count {
                _ if it.lane != x.lane => return None,
                count if count == x.count => Some(x.lane.bytes() * width),
                count if count == width && k < 2 => Some(0),
                _ => return None,
            };
            records.push(it);
        }
        norm.lane = x.lane;
        [norm.gain, norm.shift] = [strides[0], strides[1]];
        norm.residual = strides[2].is_some();
        norm.columns = self::columns(rows, width)?;
        let segment = width / norm.columns;
        // the gain and the shift the register file holds, as the text of
        // Self::normalize counts them; past it the gain follows the commit
        let held = [norm.gain, norm.shift].iter().flatten().count() as u64;
        let wide = VECTOR_FILE_RUNS + held * (segment / 8) > VECTOR_PAIR_ROWS;
        if norm.once && wide {
            return None;
        }
        let pad = segment.next_multiple_of(8 * VECTOR_CHUNK);
        let fits = REGIONS + 7 * 4 * pad <= VECTOR_SRAM;
        if !fits {
            return None;
        }
        let spread = Spread {
            count: x.count,
            group: rows * norm.columns,
            segment,
        };
        let mut call = Self::of(spread, &[], (y, 0), vec![]);
        call.inputs = (records.iter().enumerate())
            .map(|(k, it)| [k as u64, it.lane.bytes(), 0, it.count])
            .collect();
        call.output[0] = records.len() as u64;
        call.fold = Some(Fold::Normalize(norm));
        let mut addresses: Vec<u64> = records.iter().map(|it| it.at).collect();
        addresses.push(y.at);
        Some((call, addresses))
    }

    /// Answers the call of the Rotate row over the split-half pairs of the
    /// records `[x, cos, sin, y]`, the rotary width of the word `rotary`: a
    /// row a slice of the lead PE, each half a whole count of flits, each
    /// table one row every row shares or a row each.
    fn rotate(
        memory: &[u8],
        records: [&[u64]; 4],
        rotary: u64,
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(records[0][2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let width = records[0][2 + rank];
        let [x, cos, sin, y] = records.map(|it| self::record(memory, it));
        let (x, cos, sin, y) = (x?, cos?, sin?, y?);
        let rotary = match rotary {
            0 => width,
            words => words.min(width),
        };
        let (rows, half) = (x.count / width, rotary / 2);
        let lanes = [x.lane, cos.lane, sin.lane, y.lane];
        let roles = [x.role, cos.role, sin.role, y.role];
        let shaped = rows > 0 && half > 0 && half.is_multiple_of(8);
        if lanes != [Lane::F32; 4] || roles.contains(&Role::Absent.word()) {
            return None;
        }
        if !shaped || !rotary.is_multiple_of(2) || y.count != x.count {
            return None;
        }
        let stride = |table: Record| match table.count {
            count if count == half => Some(0),
            count if count == rows * half => Some(4 * half),
            _ => None,
        };
        let tables = [stride(cos)?, stride(sin)?];
        let pad = rotary.next_multiple_of(8 * VECTOR_CHUNK);
        if REGIONS + 7 * 4 * pad > VECTOR_SRAM {
            return None;
        }
        let spread = Spread {
            count: x.count,
            group: rows,
            segment: width,
        };
        let inputs = [(x, 0), (cos, 0), (sin, 0)];
        let mut call = Self::of(spread, &inputs, (y, 0), vec![]);
        for (entry, table) in call.inputs[1..].iter_mut().zip([cos, sin]) {
            entry[3] = table.count;
        }
        call.fold = Some(Fold::Rotate(Rotation {
            rotary,
            width,
            tables,
        }));
        Some((call, vec![x.at, cos.at, sin.at, y.at]))
    }

    /// Answers the call of the Quantize row over the records `[x, codes,
    /// scales]` of FP32 input rows, 8-bit integer codes and the stated FP32
    /// scales, one scale a row or one scale every row shares: a row a slice
    /// of the lead PE, each row a whole count of flits.
    fn quantize(
        memory: &[u8],
        records: [&[u64]; 3],
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(records[0][2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let width = records[0][2 + rank];
        let x = self::record(memory, records[0])?;
        let codes = match Code::of(records[1][1])? {
            Code::I8 => self::run(memory, records[1], Lane::I8)?,
            _ => return None,
        };
        let scales = self::record(memory, records[2])?;
        let rows = x.count / width;
        let shaped = rows <= SLICES_PE && width.is_multiple_of(8);
        let lanes = [x.lane, scales.lane] == [Lane::F32; 2];
        if !shaped
            || !lanes
            || codes.count != x.count
            || codes.role == Role::Absent.word()
        {
            return None;
        }
        let stride = match scales.count {
            1 => 0,
            count if count == rows => 4,
            _ => return None,
        };
        if REGIONS + 3 * 4 * width > VECTOR_SRAM {
            return None;
        }
        let spread = Spread {
            count: x.count,
            group: rows,
            segment: width,
        };
        let mut call =
            Self::of(spread, &[(x, 0), (scales, 0)], (codes, 0), vec![]);
        call.inputs[1][3] = scales.count;
        call.fold = Some(Fold::Quantize(stride));
        Some((call, vec![x.at, scales.at, codes.at]))
    }

    /// Answers the call of the Select row over the records `[c, a, b, y]`:
    /// the mask of each lane from the Branch compare of the condition with
    /// 0 (the Logic AND to 0, then the Logic OR of all ones where the
    /// condition differs from 0), then `b ^ (mask & (a ^ b))` by three
    /// alternating-run Logic Mains, as the official selections compose.
    fn select(memory: &[u8], records: [&[u64]; 4]) -> Option<(Self, Vec<u64>)> {
        let c = self::run(memory, records[0], self::condition(records[0][1])?);
        let [a, b, y] = [1, 2, 3].map(|k| self::record(memory, records[k]));
        let (c, a, b, y) = (c?, a?, b?, y?);
        let roles = [c.role, a.role, b.role, y.role];
        let counts = [c.count, a.count, b.count];
        if roles.contains(&Role::Absent.word()) || counts != [y.count; 3] {
            return None;
        }
        if [a.lane, b.lane, y.lane] != [Lane::F32; 3] {
            return None;
        }
        let spread = within(y.count, 7, 8 * VECTOR_CHUNK, DEALT_SLICES).ok()?;
        let region = |k: u64| REGIONS + k * stride(spread);
        let [cr, ar, br, mr, tr, ur, yr] = [0, 1, 2, 3, 4, 5, 6].map(region);
        let flits = (spread.segment / 8) as u32;
        let stream = VECTOR_STREAM_FIRST;
        let zero = self::with(Unit::And, Unit::And.code(), stream, 0.0);
        let choose = UnitOp {
            unit: Unit::Or,
            mode: vector::choose_mode(Unit::Or.code(), stream),
            scalars: [0, u32::MAX, 0],
        };
        let int = Lane::I32;
        let mut mask =
            self::map((c.lane, cr), flits, None, vec![zero, choose], (int, mr));
        let floating = c.lane == Lane::F32;
        mask.branch = Some((vector::compare_word(floating, 1), 0));
        let logic = |unit: Unit| self::paired(unit, unit.code(), stream);
        let xor = logic(Unit::Xor);
        let runs = [(int, ar), (int, br)];
        let t = self::runs(spread, runs, Unit::Xor, vec![xor], (int, tr))?;
        let runs = [(int, mr), (int, tr)];
        let and = logic(Unit::And);
        let u = self::runs(spread, runs, Unit::And, vec![and], (int, ur))?;
        let runs = [(int, br), (int, ur)];
        let out = self::runs(spread, runs, Unit::Xor, vec![xor], (y.lane, yr))?;
        let inputs = [(c, cr), (a, ar), (b, br)];
        let mains = vec![mask, t, u, out];
        let call = Self::of(spread, &inputs, (y, yr), mains);
        Some((call, vec![c.at, a.at, b.at, y.at]))
    }

    /// Answers the call of a map of one input over the records `x` and `y`:
    /// the operation `op` of the Map Single row with its two scalars, one
    /// lane Main.
    fn unary(
        memory: &[u8],
        x: &[u64],
        y: &[u64],
        op: u64,
        scalars: [u64; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let [x, y] = [x, y].map(|it| self::record(memory, it));
        let (x, y) = (x?, y?);
        if x.count != y.count || [x.role, y.role].contains(&Role::Absent.word())
        {
            return None;
        }
        let [a, b] = scalars.map(|bits| f64::from_bits(bits) as f32);
        let spread = self::passing(y.count, [2, 8], u64::MAX)?;
        let [xr, yr] = [0, 1].map(|k| REGIONS + k * stride(spread));
        let (reader, ops) = self::unary_ops(op, a, b)?;
        let flits = (spread.segment / 8) as u32;
        let main = self::map((x.lane, xr), flits, reader, ops, (y.lane, yr));
        let call = Self::of(spread, &[(x, xr)], (y, yr), vec![main]);
        Some((call, vec![x.at, y.at]))
    }

    /// Answers the call of a map of pairs over the records `x` and `y` whose
    /// second input stands idle, so the Constant word reads as b for every
    /// pair (the scaled scores of the served attention): the sum and the
    /// difference on the Clip Add unit with `γ·b`, the product on the Mul0
    /// unit with `b`, each scalar in binary32 as the portable body rounds
    /// it, one lane Main; rows below `COMPOSED_LEAST` elements run their
    /// portable body, which costs less than one card call.
    fn constant(
        memory: &[u8],
        x: &[u64],
        y: &[u64],
        op: u64,
        [constant, gamma]: [u64; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let [x, y] = [x, y].map(|it| self::record(memory, it));
        let (x, y) = (x?, y?);
        let roles = [x.role, y.role].contains(&Role::Absent.word());
        if x.count != y.count || roles || y.count < COMPOSED_LEAST {
            return None;
        }
        let b = f64::from_bits(constant) as f32;
        let gamma = match gamma {
            0 => 1.0,
            bits => f64::from_bits(bits) as f32,
        };
        let scaled = if gamma == 1.0 { b } else { gamma * b };
        let stream = VECTOR_STREAM_FIRST;
        let one =
            |unit: Unit, value| self::with(unit, unit.code(), stream, value);
        let ops = match op {
            0 => vec![one(Unit::ClipAdd, scaled)],
            1 => vec![one(Unit::ClipAdd, -scaled)],
            2 => vec![one(Unit::Mul0, b)],
            _ => return None,
        };
        let spread = self::passing(y.count, [2, 8], u64::MAX)?;
        let [xr, yr] = [0, 1].map(|k| REGIONS + k * stride(spread));
        let flits = (spread.segment / 8) as u32;
        let main = self::map((x.lane, xr), flits, None, ops, (y.lane, yr));
        let call = Self::of(spread, &[(x, xr)], (y, yr), vec![main]);
        Some((call, vec![x.at, y.at]))
    }

    /// Answers the call of a map of pairs over the records `a`, `b` and
    /// `y`: the operation `op` of the Map Binary row with its constant and
    /// its second scale `γ`, one alternating-run Main of the official binary
    /// compositions (the sum and the bounds on the Clip units, the
    /// difference and the product on the FMA unit, the quotient on the
    /// FPU).
    fn binary(
        memory: &[u8],
        records: [&[u64]; 3],
        op: u64,
        scalars: [u64; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let [a, b, y] = records.map(|it| self::record(memory, it));
        let y = y?;
        let dense = |it: Option<Record>| it.filter(|it| it.count == y.count);
        let (Some(a), Some(b)) = (dense(a), dense(b)) else {
            return Self::broadcast(memory, records, op, scalars);
        };
        Self::pair([a, b, y], op, scalars)
    }

    /// Answers the call of a map of pairs whose operand `b` (or `a`, for the
    /// sum and the product) broadcasts onto `y`: one value a row along the
    /// innermost axes from the register file of each slice, as the quotient
    /// of a Quantize row reads the scale of its row; every other broadcast
    /// operand expanded into the scratch by a strided copy on the transfer
    /// engines (source stride 0 on each broadcast axis) ahead of the pair
    /// Main.
    fn broadcast(
        memory: &[u8],
        records: [&[u64]; 3],
        op: u64,
        scalars: [u64; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let y = self::record(memory, records[2])?;
        if y.count < COMPOSED_LEAST {
            return None;
        }
        let dense = |k: usize| {
            self::record(memory, records[k]).filter(|it| it.count == y.count)
        };
        let unit = scalars[1] == 0 || f64::from_bits(scalars[1]) == 1.0;
        let (held, x) = match (dense(0), dense(1)) {
            (Some(x), None) => (1, x),
            (None, Some(x)) if matches!(op, 0 | 2) && unit => (0, x),
            _ => return None,
        };
        let values = records[held];
        Self::scaled(memory, x, values, records[2], [op, u64::from(unit)])
            .or_else(|| Self::expanded(memory, records, held, op, scalars))
    }

    /// Answers the call of a map of pairs of the dense records `x` and `y`
    /// with the one value a row of the record `values`, the operation and
    /// whether its second scale is 1 in `[op, unit]`: a row a group of
    /// slices dealt over the fused PEs ([`self::columns`]), the value of the
    /// row in the answer cell of each of its slices.
    fn scaled(
        memory: &[u8],
        x: Record,
        values: &[u64],
        y: &[u64],
        [op, unit]: [u64; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(y[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let held = self::held(values);
        let inner = usize::try_from(held[2]).ok().filter(|&r| r <= rank)?;
        let extent = |axis: usize| match (axis + inner).checked_sub(rank) {
            Some(k) => held[3 + k],
            None => 1,
        };
        let split = (0..rank).rev().find(|&axis| extent(axis) != 1);
        let split = split.map_or(0, |axis| axis + 1);
        let width: u64 = y[3 + split..3 + rank].iter().product();
        let outer = (0..split).all(|axis| extent(axis) == y[3 + axis]);
        let y = self::record(memory, y)?;
        let values = self::record(memory, &held)?;
        let rows = y.count / width.max(1);
        let stride = match values.count {
            1 => 0,
            count if outer && count == rows => 4,
            _ => return None,
        };
        let ops = matches!(op, 0..=3) && (unit == 1 || op >= 2);
        let roles =
            [x.role, y.role, values.role].contains(&Role::Absent.word());
        if width < 8 || values.lane != Lane::F32 || !ops || roles {
            return None;
        }
        let columns = self::columns(rows, width)?;
        let spread = Spread {
            count: y.count,
            group: rows * columns,
            segment: width / columns,
        };
        let mut call = Self::of(spread, &[(x, 0), (values, 0)], (y, 0), vec![]);
        call.inputs[1][3] = values.count;
        let lane = x.lane;
        let out = y.lane;
        let scaled = Scaled {
            op,
            lane,
            out,
            stride,
            columns,
        };
        call.fold = Some(Fold::Scaled(scaled));
        Some((call, vec![x.at, values.at, y.at]))
    }

    /// Answers the call of a map of pairs whose operand in slot `held` of
    /// `records` broadcasts onto `y` by the rule of the Map Single row: the
    /// operand over the axes of `y`, stride 0 on each broadcast axis, copied
    /// into the scratch in the layout of `y`, then the pair Main of
    /// [`Self::pair`] over the scratch.
    fn expanded(
        memory: &[u8],
        records: [&[u64]; 3],
        held: usize,
        op: u64,
        scalars: [u64; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let y = records[2];
        let rank = usize::try_from(y[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let it = records[held];
        let inner = usize::try_from(it[2]).ok().filter(|&r| r <= rank)?;
        let mut wide = [0_u64; OPERAND_WORDS];
        wide[..3].copy_from_slice(&[it[0], it[1], y[2]]);
        wide[3..9].fill(1);
        wide[15] = it[15];
        for axis in 0..rank {
            let (extent, stride) = match (axis + inner).checked_sub(rank) {
                Some(k) if it[3 + k] == y[3 + axis] => (it[3 + k], it[9 + k]),
                Some(k) if it[3 + k] != 1 => return None,
                _ => (y[3 + axis], 0),
            };
            (wide[3 + axis], wide[9 + axis]) = (extent, stride);
        }
        let lane = self::lane(it[1])?;
        let (part, [read, _], _) = self::strided(&wide, y, lane.bytes())?;
        let inside = it[0]
            .checked_add(read)
            .is_some_and(|end| end <= memory.len() as u64);
        let out = self::record(memory, y)?;
        let x = self::record(memory, records[1 - held])?;
        if !inside || x.count != out.count {
            return None;
        }
        let expanded = Record {
            at: it[0],
            lane,
            count: out.count,
            role: it[15],
        };
        let pair = match held {
            0 => [expanded, x, out],
            _ => [x, expanded, out],
        };
        let (mut call, addresses) = Self::pair(pair, op, scalars)?;
        call.inputs[held] = [held as u64, 1, call.inputs[held][2], read];
        call.expand = Some((held, part, lane.bytes()));
        Some((call, addresses))
    }

    /// Answers the call of a map of pairs over the records `[a, b, y]` of one
    /// count: the operation `op` of the Map Binary row with its constant and
    /// its second scale `γ`, one alternating-run Main of the official binary
    /// compositions.
    fn pair(
        [a, b, y]: [Record; 3],
        op: u64,
        scalars: [u64; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let roles = [a.role, b.role, y.role];
        if roles.contains(&Role::Absent.word()) {
            return None;
        }
        let gamma = match scalars[1] {
            0 => 1.0,
            bits => f64::from_bits(bits) as f32,
        };
        // an alternating-run Main takes up to its count of chunks
        let quantum = 8 * VECTOR_CHUNK;
        let limit = quantum * VECTOR_PAIR_CHUNKS;
        let spread = self::passing(y.count, [3, quantum], limit)?;
        let [ar, br, yr] = [0, 1, 2].map(|k| REGIONS + k * stride(spread));
        let (stream, operand) = (VECTOR_STREAM_FIRST, VECTOR_OPERAND_FIRST);
        let scaled = |value: f32| UnitOp {
            unit: Unit::Mul0,
            mode: vector::stream(Unit::Mul0.code(), stream),
            scalars: [value.to_bits(), 0, 0],
        };
        let clip = |unit: Unit| self::paired(unit, unit.code(), operand);
        let (first, reader, ops) = match op {
            0 if gamma == 1.0 => (ar, Unit::ClipAdd, vec![clip(Unit::ClipAdd)]),
            0 => {
                let ops = vec![scaled(gamma), clip(Unit::ClipAdd)];
                (ar, Unit::ClipAdd, ops)
            }
            1 if gamma == 1.0 => {
                let sub = self::paired(Unit::Fma, Arith::Sub as u64, stream);
                (br, Unit::Fma, vec![sub])
            }
            1 => {
                let ops = vec![scaled(-gamma), clip(Unit::ClipAdd)];
                (ar, Unit::ClipAdd, ops)
            }
            2 => {
                let mul = self::paired(Unit::Fma, Arith::Mul as u64, operand);
                (ar, Unit::Fma, vec![mul])
            }
            3 => {
                let div = self::paired(Unit::Fpu, Function::Div as u64, stream);
                (br, Unit::Fpu, vec![div])
            }
            4 => (ar, Unit::ClipMax, vec![clip(Unit::ClipMax)]),
            5 => (ar, Unit::ClipMin, vec![clip(Unit::ClipMin)]),
            _ => return None,
        };
        let source = if first == ar { br } else { ar };
        let runs = [(a.lane, first), (b.lane, source)];
        let main = self::runs(spread, runs, reader, ops, (y.lane, yr))?;
        let call = Self::of(spread, &[(a, ar), (b, br)], (y, yr), vec![main]);
        Some((call, vec![a.at, b.at, y.at]))
    }

    /// Answers the call of the Gated row over the records `g`, `u` and `y`
    /// with its attribute words: the gate bounded above (a Clip pass where
    /// the bound holds), the activation committed in the output's lane as
    /// the official gated Mains commit it, then one alternating-run FMA Main
    /// whose first run, the up operand, takes its bounds and its offset on
    /// the Clip units ahead of the product.
    fn gated(
        memory: &[u8],
        records: [&[u64]; 3],
        attributes: [u64; 6],
    ) -> Option<(Self, Vec<u64>)> {
        let [g, u, y] = records.map(|it| self::record(memory, it));
        let (g, u, y) = (g?, u?, y?);
        let roles = [g.role, u.role, y.role];
        let counts = [g.count, u.count];
        if roles.contains(&Role::Absent.word()) || counts != [y.count; 2] {
            return None;
        }
        if u.lane != y.lane {
            return None;
        }
        let real = |k: usize| f64::from_bits(attributes[k]) as f32;
        let beta = if attributes[1] == 0 { 1.0 } else { real(1) };
        let unary = match attributes[0] {
            0 => 13,
            1 => 16,
            3 => 12,
            4 => 18,
            5 => 0,
            _ => return None,
        };
        let spread = within(y.count, 5, 8 * VECTOR_CHUNK, DEALT_SLICES).ok()?;
        let region = |k: u64| REGIONS + k * stride(spread);
        let [gr, ur, tr, br, yr] = [0, 1, 2, 3, 4].map(region);
        let flits = (spread.segment / 8) as u32;
        let mut mains = Vec::new();
        let mut gate = (g.lane, gr);
        if !real(2).is_nan() {
            let ceiling = self::with(
                Unit::ClipMin,
                Unit::ClipMin.code(),
                VECTOR_STREAM_FIRST,
                real(2),
            );
            let bounded = (Lane::F32, br);
            mains.push(self::map(gate, flits, None, vec![ceiling], bounded));
            gate = bounded;
        }
        let (reader, ops) = self::unary_ops(unary, beta, 0.0)?;
        mains.push(self::map(gate, flits, reader, ops, (y.lane, tr)));
        let first = |op: UnitOp| UnitOp {
            mode: self::first_only(op.mode),
            ..op
        };
        let mut ops = Vec::new();
        for (k, unit) in [(3, Unit::ClipMax), (4, Unit::ClipMin)] {
            if !real(k).is_nan() {
                let bound = self::with(unit, unit.code(), 0, real(k));
                ops.push(first(bound));
            }
        }
        if real(5) != 0.0 {
            let add = Unit::ClipAdd;
            ops.push(first(self::with(add, add.code(), 0, real(5))));
        }
        let operand = VECTOR_OPERAND_FIRST;
        ops.push(self::paired(Unit::Fma, Arith::Mul as u64, operand));
        let runs = [(u.lane, ur), (y.lane, tr)];
        mains.push(self::runs(spread, runs, Unit::Fma, ops, (y.lane, yr))?);
        let call = Self::of(spread, &[(g, gr), (u, ur)], (y, yr), mains);
        Some((call, vec![g.at, u.at, y.at]))
    }

    /// Answers the call of the Map Ternary row over the records `a`, `b`,
    /// `c` and `y`: the product, the scaled product or the scaled quotient of
    /// `a` and `b` into the register file and its sum with `c` on Clip Add,
    /// or the larger of `a` and `b` and its smaller with `c`, two
    /// alternating-run Mains.
    fn ternary(
        memory: &[u8],
        records: [&[u64]; 4],
        op: u64,
        value: u64,
    ) -> Option<(Self, Vec<u64>)> {
        let [a, b, c, y] = records.map(|it| self::record(memory, it));
        let (a, b, c, y) = (a?, b?, c?, y?);
        let roles = [a.role, b.role, c.role, y.role];
        let counts = [a.count, b.count, c.count];
        if roles.contains(&Role::Absent.word()) || counts != [y.count; 3] {
            return None;
        }
        let lane = a.lane;
        if [b.lane, c.lane] != [lane; 2] {
            return None;
        }
        let value = match value {
            0 => 1.0,
            bits => f64::from_bits(bits) as f32,
        };
        let spread = within(y.count, 5, 8 * VECTOR_CHUNK, DEALT_SLICES).ok()?;
        let region = |k: u64| REGIONS + k * stride(spread);
        let [ar, br, cr, tr, yr] = [0, 1, 2, 3, 4].map(region);
        let (stream, operand) = (VECTOR_STREAM_FIRST, VECTOR_OPERAND_FIRST);
        let scaled = UnitOp {
            unit: Unit::Mul0,
            mode: vector::stream(Unit::Mul0.code(), stream),
            scalars: [value.to_bits(), 0, 0],
        };
        let clip = |unit: Unit| self::paired(unit, unit.code(), operand);
        let mul = self::paired(Unit::Fma, Arith::Mul as u64, operand);
        let div = self::paired(Unit::Fpu, Function::Div as u64, stream);
        let (first, reader, ops, last) = match op {
            0 => (ar, Unit::Fma, vec![mul], Unit::ClipAdd),
            1 => (br, Unit::Fma, vec![scaled, mul], Unit::ClipAdd),
            2 => (br, Unit::Fpu, vec![scaled, div], Unit::ClipAdd),
            4 => (ar, Unit::ClipMax, vec![clip(Unit::ClipMax)], Unit::ClipMin),
            _ => return None,
        };
        let source = if first == ar { br } else { ar };
        let runs = [(lane, first), (lane, source)];
        let pair = self::runs(spread, runs, reader, ops, (lane, tr))?;
        let runs = [(lane, tr), (lane, cr)];
        let join =
            self::runs(spread, runs, last, vec![clip(last)], (y.lane, yr));
        let inputs = [(a, ar), (b, br), (c, cr)];
        let call = Self::of(spread, &inputs, (y, yr), vec![pair, join?]);
        Some((call, vec![a.at, b.at, c.at, y.at]))
    }

    /// Answers the call of a fold of each row of the innermost axis of `x`
    /// into `y`: a row a slice of the lead PE, up to one row a slice, each row
    /// of `width` elements past one flit a multiple of whole flits; the
    /// softmax of each row (the official softmax reduction: the largest
    /// element, the total of `exp(x − max)`, each quotient) or its sum or its
    /// largest element (the official row reduction into the register file
    /// and its statistic into the answer flit of each slice).
    fn fold(
        memory: &[u8],
        x: &[u64],
        y: &[u64],
        fold: Fold,
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(x[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let width = x[2 + rank];
        let [x, y] = [x, y].map(|it| self::record(memory, it));
        let (x, y) = (x?, y?);
        let rows = x.count / width;
        let wide = rows > 1 && !width.is_multiple_of(8);
        let folds = matches!(fold, Fold::Sum | Fold::Largest);
        let lanes = [x.lane, y.lane] != [Lane::F32; 2];
        // a softmax over BF16 rows, or over rows of a width off a multiple
        // of 8, takes a row a slice, the tail lanes the identity
        if fold == Fold::Softmax && rows > 1 && (lanes || wide) {
            return None;
        }
        if lanes || folds && rows > SLICES_PE {
            return None;
        }
        if wide {
            return None;
        }
        let answers = match fold {
            Fold::Sum | Fold::Largest => rows,
            Fold::Softmax
            | Fold::Spread
            | Fold::Normalize(_)
            | Fold::Rotate(_)
            | Fold::Quantize(_)
            | Fold::Scan(_)
            | Fold::Top(_)
            | Fold::Rows(..)
            | Fold::Statistic(_)
            | Fold::Scaled(_) => x.count,
        };
        if [x.role, y.role].contains(&Role::Absent.word()) || y.count != answers
        {
            return None;
        }
        let spread = Spread {
            count: x.count,
            group: rows,
            segment: width.next_multiple_of(8),
        };
        let fits = REGIONS + 2 * stride(spread) <= VECTOR_SRAM;
        if !fits && rows == 1 && fold == Fold::Softmax {
            // one row past the SRAM of a slice spreads over a group
            let spread = self::wide(x.count)?;
            let region = REGIONS + stride(spread);
            let mut call =
                Self::of(spread, &[(x, REGIONS)], (y, region), vec![]);
            call.fold = Some(Fold::Spread);
            return Some((call, vec![x.at, y.at]));
        }
        if !fits {
            return None;
        }
        let region = REGIONS + stride(spread);
        let mut call = Self::of(spread, &[(x, REGIONS)], (y, region), vec![]);
        call.output[3] = answers;
        call.fold = Some(fold);
        Some((call, vec![x.at, y.at]))
    }

    /// Answers the call of the Softmax row over the rows of `width` elements
    /// of `x` into `y`, BF16 or FP32: a row a slice dealt over the fused PEs,
    /// each segment the row filled to whole flits with the identity of the
    /// largest element, as the official softmax reduction pads its tail
    /// lanes.
    #[expect(
        dead_code,
        reason = "the padded softmax rows returned in their round; the fold of the form before serves"
    )]
    fn padded(x: Record, y: Record, width: u64) -> Option<(Self, Vec<u64>)> {
        let floating = matches!(x.lane, Lane::F32 | Lane::Bf16);
        let roles = [x.role, y.role].contains(&Role::Absent.word());
        let row = width * x.lane.bytes();
        if !floating || y.lane != x.lane || roles || y.count != x.count {
            return None;
        }
        let segment = width.next_multiple_of(8);
        let spread = Spread {
            count: x.count / width * segment,
            group: x.count / width,
            segment,
        };
        let fits = REGIONS + 2 * stride(spread) <= VECTOR_SRAM;
        if !fits || segment > ROW_COLUMNS || row > FRAGMENT_BYTES {
            return None;
        }
        let region = REGIONS + stride(spread);
        let mut call = Self::of(spread, &[(x, REGIONS)], (y, region), vec![]);
        (call.inputs[0][3], call.output[3]) = (x.count, y.count);
        call.fold = Some(Fold::Rows(x.lane, width));
        Some((call, vec![x.at, y.at]))
    }

    /// Answers the call of the Reduce row that folds the last axis of `x`
    /// into `y` by its sum or, where `mean`, its mean: a row a group of
    /// slices dealt over the fused PEs ([`self::columns`]), each segment a
    /// whole count of flits, the statistic of each row FP32.
    fn statistic(
        memory: &[u8],
        x: &[u64],
        y: &[u64],
        mean: bool,
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(x[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let width = x[2 + rank];
        let [x, y] = [x, y].map(|it| self::record(memory, it));
        let (x, y) = (x?, y?);
        if x.count < COMPOSED_LEAST {
            return None;
        }
        let rows = x.count / width;
        let floating = matches!(x.lane, Lane::F32 | Lane::Bf16);
        let roles = [x.role, y.role].contains(&Role::Absent.word());
        if !floating || y.lane != Lane::F32 || roles || y.count != rows {
            return None;
        }
        let columns = self::columns(rows, width)?;
        let spread = Spread {
            count: x.count,
            group: rows * columns,
            segment: width / columns,
        };
        let mut call = Self::of(spread, &[(x, 0)], (y, 0), vec![]);
        call.output[3] = rows;
        let lane = x.lane;
        let statistic = Statistic {
            lane,
            mean,
            columns,
        };
        call.fold = Some(Fold::Statistic(statistic));
        Some((call, vec![x.at, y.at]))
    }

    /// Answers the call over `spread` of the inputs and the output at their
    /// regions, each operand word in the order of the inputs then the output.
    fn of(
        spread: Spread,
        inputs: &[(Record, u64)],
        output: (Record, u64),
        mains: Vec<LaneMain>,
    ) -> Self {
        let place = |k: usize, (it, region): (Record, u64)| {
            [k as u64, it.lane.bytes(), region, spread.count]
        };
        let inputs: Vec<[u64; 4]> = (inputs.iter().enumerate())
            .map(|(k, &each)| place(k, each))
            .collect();
        let output = place(inputs.len(), output);
        Self {
            count: spread.count,
            group: spread.group,
            segment: spread.segment,
            inputs,
            output,
            mains,
            fold: None,
            pattern: None,
            product: None,
            take: None,
            attend: None,
            grouped: None,
            pool: None,
            convolve: None,
            compact: None,
            copy: None,
            batch: None,
            expand: None,
            parts: None,
            twin: false,
        }
    }

    /// Answers the extents of the product of two matrices the call names,
    /// whose text the DPE walks.
    pub(crate) const fn product(&self) -> Option<Dims> {
        self.product
    }

    /// Answers the batch of the products of the call.
    pub(crate) const fn batch(&self) -> Option<(u64, [u64; 3])> {
        self.batch
    }

    /// Answers the call of the General Matrix Multiply row over the records
    /// `[a, b, y]` of FP32 or BF16 matrices, each of rank 2 or of one outer
    /// axis past extent 1 at most, the batch, at an 8-byte boundary, `a` and
    /// `y` with their columns adjacent, `b` with its columns adjacent or its
    /// rows adjacent (N rows of K, the layout of served weights), the batch
    /// of `b` that of `a` or one matrix every product shares: the product
    /// text of the DPE over the extents and the row strides the descriptor
    /// names, one run a product of the batch, where the DPE takes them.
    fn gemm(memory: &[u8], records: [&[u64]; 3]) -> Option<(Self, Vec<u64>)> {
        let matrix = |it: &[u64]| {
            let rank = usize::try_from(it[2])
                .ok()
                .filter(|&r| (2..=RANK).contains(&r))?;
            let (extents, strides) = (&it[3..3 + rank], &it[9..9 + rank]);
            let mut outer = (0..rank - 2).filter(|&axis| extents[axis] != 1);
            let batch = match (outer.next(), outer.next()) {
                (None, _) => (1, 0),
                (Some(axis), None) => (extents[axis], strides[axis]),
                (Some(_), Some(_)) => return None,
            };
            let [rows, columns] = [extents[rank - 2], extents[rank - 1]];
            let [down, across] = [strides[rank - 2], strides[rank - 1]];
            let (weights, pitch, lines, width) = if across == 1 || columns == 1
            {
                (Weights::Columns, down, rows, columns)
            } else if down == 1 || rows == 1 {
                (Weights::Rows, across, columns, rows)
            } else {
                return None;
            };
            let element = match Code::of(it[1])? {
                Code::F32 => Element::F32,
                Code::Bf16 => Element::Bf16,
                _ => return None,
            };
            let bytes = element.bytes();
            let step = batch.1.checked_mul(bytes)?;
            let end = (lines.checked_sub(1)?)
                .checked_mul(pitch)
                .and_then(|n| n.checked_add(width))
                .and_then(|n| n.checked_mul(bytes))
                .and_then(|n| n.checked_add((batch.0 - 1).checked_mul(step)?))
                .and_then(|n| n.checked_add(it[0]))?;
            let inside = end <= memory.len() as u64;
            let aligned = (it[0] | (pitch * bytes) | step).is_multiple_of(8);
            let plain = it[15] != Role::Absent.word() && batch.0 > 0;
            (plain && inside).then_some((
                element,
                weights,
                [rows, columns, pitch],
                (batch.0, step, aligned),
            ))
        };
        let [a, b, y] = records;
        let (left, a_layout, [m, k, across], a_batch) = matrix(a)?;
        let (right, weights, [depth, n, down], b_batch) = matrix(b)?;
        let (out, y_layout, [rows, columns, to], y_batch) = matrix(y)?;
        let (count, a_step) = (a_batch.0, a_batch.1);
        let plain = [a_layout, y_layout] == [Weights::Columns; 2];
        let shared = b_batch.0 == count || b_batch.0 == 1;
        if [depth, rows, columns] != [k, m, n]
            || !plain
            || y_batch.0 != count
            || !shared
        {
            return None;
        }
        // the prompt P x V of heads 64 wide answers apart from the binary32
        // product where its sums cancel (a prompt record 10 BF16 places
        // apart), which parts the official tokens: such a batch runs
        // its portable body
        if count > 1 && m > 1 && n == NARROW_HEADS {
            return None;
        }
        // the walk reads each matrix in place at 8-byte boundaries; a BF16
        // product of K or N off whole flits moves the left matrix (K), the
        // right matrix and the product matrix (N) through the scratch
        let padded = false;
        let flits = |extent: u64| extent.is_multiple_of(16);
        let staged = [
            padded && !flits(k),
            padded && !(flits(k) && flits(n)),
            padded && !flits(n),
        ];
        let aligned = [a_batch.2, b_batch.2, y_batch.2];
        if (0..3).any(|side| !aligned[side] && !staged[side]) {
            return None;
        }
        let b_step = if b_batch.0 == 1 { 0 } else { b_batch.1 };
        let elements = [left, right, out];
        let dims = Dims::new(m, n, k, [across, down, to], elements, weights)?;
        let spread = Spread {
            count: 0,
            group: 1,
            segment: 0,
        };
        let output = Record {
            at: y[0],
            lane: match out {
                Element::F32 => Lane::F32,
                Element::Bf16 => Lane::Bf16,
            },
            count: m * n,
            role: y[15],
        };
        let mut call = Self::of(spread, &[], (output, 0), vec![]);
        call.product = Some(dims);
        call.batch =
            (count > 1).then_some((count, [a_step, b_step, y_batch.1]));
        Some((call, vec![a[0], b[0], y[0]]))
    }

    /// Answers the call of the General Matrix Multiply row over the records
    /// `[a, b, y]` plus the bias record `bias`: one row of N elements every
    /// product row shares (each outer axis of extent 1 or stride 0, the row
    /// dense), FP32 or BF16, which the vector unit adds to the FP32 sums of
    /// a single product ahead of the product matrix.
    fn biased(
        memory: &[u8],
        records: [&[u64]; 3],
        bias: &[u64],
    ) -> Option<(Self, Vec<u64>)> {
        let (mut call, mut words) = Self::gemm(memory, records)?;
        let rank = usize::try_from(bias[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let y = records[2];
        let n = y[2 + usize::try_from(y[2]).ok()?];
        let shared = (0..rank - 1)
            .all(|axis| bias[3 + axis] == 1 || bias[9 + axis] == 0);
        let element = match Code::of(bias[1])? {
            Code::F32 => Element::F32,
            Code::Bf16 => Element::Bf16,
            _ => return None,
        };
        let fits = n <= 8 * VECTOR_CHUNK * VECTOR_PAIR_CHUNKS;
        let dense = bias[2 + rank] == n && bias[8 + rank] == 1;
        if !shared || !dense || !fits || call.batch.is_some() {
            return None;
        }
        call.product = Some(call.product?.biased(element));
        words.push(bias[0]);
        Some((call, words))
    }

    /// Answers the call `(call, words)` of the General Matrix Multiply row
    /// over the records `[a, b, y]` whose right matrix holds MXFP4 codes,
    /// plus the bias record `bias`: one dense row of N elements every
    /// product row shares (each outer axis of extent 1 or stride 0), FP32
    /// or BF16, which the vector unit adds to the product rows narrowed into
    /// a BF16 product matrix (to the FP32 sums of an FP32 one), as the
    /// product and the sum of its bias write them.
    fn narrowed(
        records: [&[u64]; 3],
        (mut call, mut words): (Self, Vec<u64>),
        bias: &[u64],
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(bias[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let y = records[2];
        let n = y[2 + usize::try_from(y[2]).ok()?];
        let shared = (0..rank - 1)
            .all(|axis| bias[3 + axis] == 1 || bias[9 + axis] == 0);
        let element = match Code::of(bias[1])? {
            Code::F32 => Element::F32,
            Code::Bf16 => Element::Bf16,
            _ => return None,
        };
        let fits = n <= 8 * VECTOR_CHUNK * VECTOR_PAIR_CHUNKS;
        let dense = bias[2 + rank] == n && bias[8 + rank] == 1;
        if !shared || !dense || !fits {
            return None;
        }
        let product = call.product?;
        call.product = Some(match Code::of(y[1])? {
            Code::Bf16 => product.narrowed(element),
            _ => product.biased(element),
        });
        words.push(bias[0]);
        Some((call, words))
    }

    /// Answers the call of the General Matrix Multiply row over the records
    /// `[a, b, y]` whose right matrix `b` holds MXFP4 codes (E2M1, two codes
    /// a byte, N rows of K, the layout of served weights) under the E8M0
    /// block exponents of the record `scales` (N rows of K / 32): the BF16
    /// dequantization of the vector units into the scratch ahead of the
    /// product text of the DPE, as the official mid_tokenwise_moe tasks
    /// dequantize their experts. Each matrix of rank 2 past outer axes of
    /// extent 1; K in whole blocks of 64 codes up to one code row fragment,
    /// N in whole groups of four rows, the code rows of whole 32-byte runs.
    fn mxfp4(
        memory: &[u8],
        records: [&[u64]; 3],
        scales: &[u64],
    ) -> Option<(Self, Vec<u64>)> {
        let [a, b, y] = records;
        // rows, columns and the element strides of both of a record of rank
        // 2 past its outer axes of extent 1
        let plane = |it: &[u64]| {
            let rank = usize::try_from(it[2])
                .ok()
                .filter(|&r| (2..=RANK).contains(&r))?;
            let outer = (0..rank - 2).all(|axis| it[3 + axis] == 1);
            let [rows, columns] = [it[3 + rank - 2], it[3 + rank - 1]];
            let [down, across] = [it[9 + rank - 2], it[9 + rank - 1]];
            (outer && it[15] != Role::Absent.word())
                .then_some([rows, columns, down, across])
        };
        let element = |code: u64| match Code::of(code)? {
            Code::F32 => Some(Element::F32),
            Code::Bf16 => Some(Element::Bf16),
            _ => None,
        };
        let [m, k, across, unit_a] = plane(a)?;
        let [depth, n, unit_b, down] = plane(b)?;
        let [rows, columns, to, unit_y] = plane(y)?;
        let [groups, channels, unit_s, pitch] = plane(scales)?;
        let (left, out) = (element(a[1])?, element(y[1])?);
        let shape = [depth, rows, columns, channels, 32 * groups];
        if b[1] != MXFP4_CODE
            || scales[1] != Code::E8m0.word()
            || [unit_a, unit_b, unit_y, unit_s] != [1; 4]
            || shape != [k, m, n, n, k]
        {
            return None;
        }
        // the dequantization geometry: whole blocks of 64 codes up to one
        // fragment of a code row, whole groups of four rows, one pass of
        // four rows a slice within the register file
        let blocks = k / 32;
        let words = MXFP4_WORDS.min(MXFP4_SCALE_BYTES) - 7;
        let geometry = k.is_multiple_of(64)
            && 2 * k <= MXFP4_FRAGMENT
            && n.is_multiple_of(4)
            && down.is_multiple_of(64)
            && pitch > 0
            && 4 * pitch <= u64::from(u16::MAX)
            && words >= blocks + 3 * pitch;
        let [left_bytes, out_bytes] = [left, out].map(Element::bytes);
        let ends = [
            (a[0], ((m - 1) * across + k) * left_bytes),
            (b[0], ((n - 1) * down + k) / 2),
            (y[0], ((m - 1) * to + n) * out_bytes),
            (scales[0], (n - 1) * pitch + groups),
        ];
        let inside = ends.iter().all(|&(at, bytes)| {
            at.checked_add(bytes)
                .is_some_and(|end| end <= memory.len() as u64)
        });
        // the walk reads the input and writes the product rows at 8-byte
        // boundaries; the transfer engines move the code and exponent rows
        // into slice SRAM from any byte
        let aligned = (a[0] | y[0]).is_multiple_of(8)
            && (across * left_bytes).is_multiple_of(8)
            && (to * out_bytes).is_multiple_of(8);
        if !geometry || !inside || !aligned {
            return None;
        }
        let strides = [across, down, to];
        let elements = [left, Element::Bf16, out];
        let dims =
            Dims::new(m, n, k, strides, elements, Weights::Rows)?.scaled(pitch);
        let spread = Spread {
            count: 0,
            group: 1,
            segment: 0,
        };
        let output = Record {
            at: y[0],
            lane: match out {
                Element::F32 => Lane::F32,
                Element::Bf16 => Lane::Bf16,
            },
            count: m * n,
            role: y[15],
        };
        let mut call = Self::of(spread, &[], (output, 0), vec![]);
        call.product = Some(dims);
        Some((call, vec![a[0], b[0], y[0], scales[0]]))
    }

    /// Answers the call of the dequantization alone of `count` MXFP4 codes
    /// at `codes` (two E2M1 codes a byte, the low code first) under their
    /// E8M0 block exponents at `exponents` into `count` BF16 elements at
    /// `out`, as the vector units dequantize the experts of the official
    /// mid_tokenwise_moe tasks: the codes as N rows of K, K the widest whole
    /// count of 64-code blocks up to one code row fragment whose four
    /// exponent spans fit the register file, N in whole groups of four rows.
    fn dequantized(
        memory: &[u8],
        [codes, exponents, out]: [u64; 3],
        count: u64,
    ) -> Option<(Self, Vec<u64>)> {
        let words = MXFP4_WORDS.min(MXFP4_SCALE_BYTES) - 7;
        let depth = (1..=MXFP4_FRAGMENT / 128)
            .rev()
            .map(|blocks| 64 * blocks)
            .find(|&k| count.is_multiple_of(4 * k) && words >= k / 8)?;
        let rows = count / depth;
        let ends = [
            (codes, count / 2),
            (exponents, count / 32),
            (out, 2 * count),
        ];
        let inside = ends.iter().all(|&(at, bytes)| {
            at.checked_add(bytes)
                .is_some_and(|end| end <= memory.len() as u64)
        });
        // the transfer engines write the BF16 rows at 8-byte boundaries
        if !inside || !out.is_multiple_of(8) {
            return None;
        }
        // every block exponent within the span the card answers bit for bit
        let [first, last] = MXFP4_EXPONENTS;
        let blocks = usize::try_from(exponents).ok()?;
        let blocks = memory.get(blocks..blocks + (count / 32) as usize)?;
        if !blocks.iter().all(|it| (first..=last).contains(it)) {
            return None;
        }
        let spread = Spread {
            count: 0,
            group: 1,
            segment: 0,
        };
        let output = Record {
            at: out,
            lane: Lane::Bf16,
            count,
            role: Role::Write.word(),
        };
        let mut call = Self::of(spread, &[], (output, 0), vec![]);
        call.product = Some(Dims::dequantized(rows, depth, depth / 32));
        Some((call, vec![codes, codes, out, exponents]))
    }

    /// Answers the call of the Attend row over the records `[queries, keys,
    /// values, output]` under the attribute words `words`, each operand word
    /// in that order.
    fn attend(
        memory: &[u8],
        records: [&[u64]; 4],
        words: [u64; 4],
        slots: [Option<Vec<u64>>; 2],
    ) -> Option<(Self, Vec<u64>)> {
        let [q, k, v, o] = records.map(|it| self::record(memory, it));
        let [q, k, v, o] = [q?, k?, v?, o?];
        let counts = [q.count, k.count, v.count, o.count];
        let attend = Attend::read(records, words, counts, slots)?;
        let spread = Spread {
            count: 0,
            group: 1,
            segment: 0,
        };
        let mut call = Self::of(spread, &[], (o, 0), vec![]);
        let place = |k: u64, it: Record| [k, it.lane.bytes(), 0, it.count];
        call.inputs = vec![place(0, q), place(1, k), place(2, v)];
        call.output = place(3, o);
        call.attend = Some(attend);
        Some((call, vec![q.at, k.at, v.at, o.at]))
    }

    /// Answers the call of the Attend row over the dense operands `[y,
    /// query, key, value, mask]` of the attention of a decoder under the
    /// binary64 bits `scale`: BF16 query heads `[1, key heads, groups,
    /// positions, width]` (or `[1, heads, positions, width]`) of a
    /// position-major query, BF16 keys and values `[1, key heads, 1, keys,
    /// width]` (or `[1, key heads, keys, width]`) whose positions and key
    /// heads stand the same whole rows apart in both, a mask of zero where
    /// the last query positions see a key causally and of the finite BF16
    /// minimum or below for each key past them, and the position-major output
    /// `[1, positions, heads, width]` in BF16 or FP32.
    fn attention(
        memory: &[u8],
        [y, q, k, v, mask]: [&[u64; OPERAND_WORDS]; 5],
        scale: u64,
    ) -> Option<(Self, Vec<u64>)> {
        let axes = |it: &[u64]| {
            let rank = usize::try_from(it[2]).ok().filter(|&r| r <= RANK)?;
            let pairs = (0..rank).map(|axis| (it[3 + axis], it[9 + axis]));
            Some(pairs.collect::<Vec<_>>())
        };
        let &[(1, _), (lq, sq), (heads, sh), (e, 1)] = axes(y)?.as_slice()
        else {
            return None;
        };
        if (lq > 1 && sq != heads * e) || (heads > 1 && sh != e) {
            return None;
        }
        let (grouped, d) = match *axes(q)?.as_slice() {
            [(1, _), (g, sg), (r, sr), (l, sl), (d, 1)] => {
                let dense = (g == 1 || sg == r * d)
                    && (r == 1 || sr == d)
                    && (lq == 1 || sl == heads * d);
                (dense && g * r == heads && l == lq).then_some((Some(g), d))?
            }
            [(1, _), (h, sh), (l, sl), (d, 1)] => {
                let dense = (h == 1 || sh == d) && (lq == 1 || sl == heads * d);
                (dense && h == heads && l == lq).then_some((None, d))?
            }
            _ => return None,
        };
        // the key heads, the keys, and the rows a key head and a position
        // apart
        let laid = |it: &[u64], width: u64| {
            let (g, sg, s, ss) = match *axes(it)?.as_slice() {
                [(1, _), (g, sg), (1, _), (s, ss), (w, 1)] if w == width => {
                    (g, sg, s, ss)
                }
                [(1, _), (g, sg), (s, ss), (w, 1)] if w == width => {
                    (g, sg, s, ss)
                }
                _ => return None,
            };
            let rows = |stride: u64, extent: u64| match extent {
                1 => Some(1),
                _ => stride.is_multiple_of(width).then_some(stride / width),
            };
            Some((g, s, rows(sg, g)?, rows(ss, s)?))
        };
        let (key_heads, keys, step, pitch) = laid(k, d)?;
        let apart =
            (step == 1 && pitch == key_heads) || (pitch == 1 && step >= keys);
        if laid(v, e)? != (key_heads, keys, step, pitch)
            || grouped.is_some_and(|g| g != key_heads)
            || !apart
            || keys < lq
        {
            return None;
        }
        // the mask sees the keys up to the position of each query, the
        // queries the last positions of the keys
        let bytes = match Code::of(mask[1])? {
            Code::Bf16 => 2,
            Code::F32 => 4,
            _ => return None,
        };
        let shape = axes(mask)?;
        let (&(columns, across), outer) = shape.split_last()?;
        let (&(rows, down), outer) = outer.split_last()?;
        if columns != keys
            || (keys > 1 && across != 1)
            || rows != lq
            || outer.iter().any(|&(extent, _)| extent != 1)
        {
            return None;
        }
        let floor = f32::from_bits(u32::from(ATTEND_FLOOR) << 16);
        let first = keys - lq;
        let mut causal = true;
        for query in 0..lq {
            for key in 0..keys {
                let at = (query * down + key).checked_mul(bytes)?;
                let at = usize::try_from(mask[0].checked_add(at)?).ok()?;
                let cell = memory.get(at..at + bytes as usize)?;
                let value = match *cell {
                    [low, high] => f32::from_bits(
                        u32::from(u16::from_le_bytes([low, high])) << 16,
                    ),
                    [b0, b1, b2, b3] => f32::from_le_bytes([b0, b1, b2, b3]),
                    _ => return None,
                };
                if value != 0.0 && value > floor {
                    return None;
                }
                causal &= (value == 0.0) == (key <= first + query);
            }
        }
        // the queries past the query rows of one run take runs of query
        // positions of their own, each reading the rows of its queries in
        // the BF16 mask in place; one run holds the causal visibility rows
        let chunk = (1..=DEALT_SLICES.min(lq))
            .rev()
            .find(|&c| lq.is_multiple_of(c))?;
        let chunks = lq / chunk;
        let inplace = bytes == 2 && (lq == 1 || down == keys);
        if (chunks == 1 && !causal) || (chunks > 1 && !inplace) {
            return None;
        }
        let brain = Code::Bf16.word();
        if [q[1], k[1], v[1]] != [brain; 3] {
            return None;
        }
        // one run over a head-major cache reads its keys up to a whole
        // flit of 16 positions within the rows of each key head, the keys
        // past the count hidden through the Lengths slot
        let whole = match (chunks, pitch) {
            (1, 1) if step >= keys.next_multiple_of(16) => {
                keys.next_multiple_of(16)
            }
            _ => keys,
        };
        let lengths = (whole > keys).then(|| vec![keys]);
        let records = [
            self::dense(q[0], Code::Bf16, &[1, chunk, heads, d], Role::Read),
            self::dense(
                k[0],
                Code::Bf16,
                &[1, whole, key_heads, d],
                Role::Read,
            ),
            self::dense(
                v[0],
                Code::Bf16,
                &[1, whole, key_heads, e],
                Role::Read,
            ),
            {
                let mut o = self::dense(
                    y[0],
                    Code::Bf16,
                    &[1, chunk, heads, e],
                    Role::Write,
                );
                o[1] = y[1];
                o
            },
        ];
        let counts = [
            chunk * heads * d,
            whole * key_heads * d,
            whole * key_heads * e,
            chunk * heads * e,
        ];
        let records = records.each_ref().map(|it| it.as_slice());
        let attributes = [scale, 0, 0, 1];
        let mut attend =
            Attend::read(records, attributes, counts, [None, lengths])?
                .laid(pitch, step);
        if chunks > 1 {
            attend = attend.masked(chunks, 2 * keys);
        }
        let output = Record {
            at: y[0],
            lane: match Code::of(y[1])? {
                Code::Bf16 => Lane::Bf16,
                Code::F32 => Lane::F32,
                _ => return None,
            },
            count: lq * heads * e,
            role: y[15],
        };
        let spread = Spread {
            count: 0,
            group: 1,
            segment: 0,
        };
        let mut call = Self::of(spread, &[], (output, 0), vec![]);
        // the keys and the values span the rows of every key head
        let span = (key_heads - 1) * step + (whole - 1) * pitch + 1;
        call.inputs = vec![
            [0, 2, 0, lq * heads * d],
            [1, 2, 0, span * d],
            [2, 2, 0, span * e],
        ];
        call.output = [3, output.lane.bytes(), 0, output.count];
        call.attend = Some(attend);
        let mut words = vec![q[0], k[0], v[0], y[0]];
        if chunks > 1 {
            call.inputs.push([4, 2, 0, lq * keys]);
            words.push(mask[0]);
        }
        Some((call, words))
    }

    /// Answers the call of the Grouped General Matrix Multiply row over the
    /// records `[input, group weights, route, route weights, output, group
    /// bias]` under the Output Form word `form`, each operand word in that
    /// order.
    fn grouped(
        memory: &[u8],
        records: [&[u64]; 6],
        form: u64,
    ) -> Option<(Self, Vec<u64>)> {
        let (grouped, counts) = Grouped::read(memory, records, form)?;
        let (index, weights, bias) = grouped.sides();
        let mut inputs = vec![[0, 2, 0, counts[0]], [1, 2, 0, counts[1]]];
        inputs.push([2, index, 0, counts[2]]);
        if weights {
            inputs.push([3, 4, 0, counts[3]]);
        }
        if bias {
            inputs.push([5, 4, 0, counts[5]]);
        }
        let mut call = Self::bare(inputs, [4, 4, 0, counts[4]]);
        call.grouped = Some(grouped);
        Some((call, records.map(|it| it[0]).to_vec()))
    }

    /// Answers the call over the operand places `inputs` and `output` with
    /// zero lane Mains and every text form unset.
    const fn bare(inputs: Vec<[u64; 4]>, output: [u64; 4]) -> Self {
        Self {
            count: 0,
            group: 1,
            segment: 0,
            inputs,
            output,
            mains: Vec::new(),
            fold: None,
            pattern: None,
            product: None,
            take: None,
            attend: None,
            grouped: None,
            pool: None,
            convolve: None,
            compact: None,
            copy: None,
            batch: None,
            expand: None,
            parts: None,
            twin: false,
        }
    }

    /// Answers the call of the Scan row `running` over the records `[x, y]`
    /// along `axis`: FP32 rows along the last axis, a row a slice of the lead
    /// PE, each row in a slot of a power of two of elements within 2 KiB
    /// behind (ahead of, for the reverse fold) the identity over the largest
    /// shift, the Sum, Product, Largest and Smallest folds.
    fn scan(
        memory: &[u8],
        [x, y]: [&[u64]; 2],
        axis: u64,
        running: Running,
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(x[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let width = x[2 + rank];
        if width < 8 || !width.is_multiple_of(8) {
            return None;
        }
        let (x, y) = (self::record(memory, x)?, self::record(memory, y)?);
        let rows = x.count / width;
        let slot = 4 * self::slot(width);
        let fits = SCAN_BASE + 3 * slot.max(32 * VECTOR_CHUNK) <= VECTOR_SRAM;
        let reach = axis + 1 == rank as u64
            && running.fold <= 3
            && slot <= SCAN_SLOT
            && (1..=SLICES_PE).contains(&rows);
        let lanes = [x.lane, y.lane] == [Lane::F32; 2];
        if !reach || !fits || !lanes || y.count != x.count {
            return None;
        }
        let spread = Spread {
            count: x.count,
            group: rows,
            segment: width,
        };
        let mut call = Self::of(spread, &[(x, 0)], (y, 0), vec![]);
        call.fold = Some(Fold::Scan(running));
        Some((call, vec![x.at, y.at]))
    }

    /// Answers the call of the Pooling row over the records `[x, y]` under
    /// the attribute words `words`, each operand word in that order.
    fn pool(
        memory: &[u8],
        records: [&[u64]; 2],
        words: [u64; 14],
    ) -> Option<(Self, Vec<u64>)> {
        let (pool, [x, y]) = Pool::read(memory, records, words)?;
        let mut call = Self::bare(vec![[0, 4, 0, x]], [1, 4, 0, y]);
        call.pool = Some(pool);
        Some((call, records.map(|it| it[0]).to_vec()))
    }

    /// Answers the call of the Convolution row over the records `[x, w,
    /// bias, y]` under the attribute words `words`, each operand word in
    /// that order.
    fn convolve(
        memory: &[u8],
        records: [&[u64]; 4],
        words: [u64; 11],
    ) -> Option<(Self, Vec<u64>)> {
        let (convolve, [x, w, bias, y]) =
            Convolve::read(memory, records, words)?;
        let mut inputs = vec![[0, 2, 0, x], [1, 2, 0, w]];
        if convolve.bias() {
            inputs.push([2, 4, 0, bias]);
        }
        let mut call = Self::bare(inputs, [3, 4, 0, y]);
        call.convolve = Some(convolve);
        Some((call, records.map(|it| it[0]).to_vec()))
    }

    /// Answers the call of the Top K row over the input record `x` and the
    /// value and position records where they stand: FP32 rows of a whole
    /// count of flits, a row a slice of the lead PE, FP32 values and 32-bit
    /// integer positions, up to `TOP_ROUNDS` ranks, over `TOP_LEAST` elements
    /// at least.
    fn top(
        memory: &[u8],
        x: &[u64],
        [values, indices]: [Option<&[u64]>; 2],
        k: u64,
        largest: bool,
    ) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(x[2])
            .ok()
            .filter(|&r| (1..=RANK).contains(&r))?;
        let width = x[2 + rank];
        let x = self::record(memory, x)?;
        let rows = x.count / width;
        let size = 4 * width.next_multiple_of(8 * VECTOR_CHUNK);
        let fits = REGIONS + 8 * size + 64 * k <= VECTOR_SRAM;
        let reach = (1..=TOP_ROUNDS.min(width)).contains(&k)
            && width.is_multiple_of(8)
            && x.count >= TOP_LEAST
            && rows <= SLICES_PE
            && (width / 8).div_ceil(VECTOR_CHUNK) <= VECTOR_PAIR_CHUNKS;
        if x.lane != Lane::F32
            || x.role == Role::Absent.word()
            || !reach
            || !fits
        {
            return None;
        }
        let values = match values {
            Some(it) => Some(self::record(memory, it)?),
            None => None,
        };
        let indices = match indices {
            Some(it) if it[1] == Code::I32.word() => {
                Some(self::run(memory, it, Lane::I32)?)
            }
            Some(_) => return None,
            None => None,
        };
        let plain = values.is_none_or(|it| it.lane == Lane::F32);
        let counts = [values, indices]
            .iter()
            .flatten()
            .all(|it| it.count == rows * k);
        if !plain || !counts {
            return None;
        }
        let spread = Spread {
            count: x.count,
            group: rows,
            segment: width,
        };
        let (inputs, output, top) = match (values, indices) {
            (Some(v), Some(i)) => {
                (vec![(x, REGIONS), (i, 0)], v, (Some(2), Some(1)))
            }
            (Some(v), None) => (vec![(x, REGIONS)], v, (Some(1), None)),
            (None, Some(i)) => (vec![(x, REGIONS)], i, (None, Some(1))),
            (None, None) => return None,
        };
        let mut addresses: Vec<u64> = inputs.iter().map(|it| it.0.at).collect();
        addresses.push(output.at);
        let mut call = Self::of(spread, &inputs, (output, 0), vec![]);
        call.fold = Some(Fold::Top(Top {
            k,
            largest,
            values: top.0,
            indices: top.1,
        }));
        Some((call, addresses))
    }

    /// Answers the call of the Gather or, where `scatter`, the Scatter row in
    /// the take form over the records `[table, index, data]` along `axis`:
    /// the table and the indices the inputs and the data the output of a
    /// Gather, the table, the indices and the source the inputs and the
    /// table the output of a Scatter, each operand word in that order.
    /// Answers the call of the Compact row over the records `[values, mask,
    /// output, count]` under the Selection code `selection`, each operand
    /// word in that order: the mask in the place of the values where
    /// Selection 2 leaves them idle, the output in the place of the count
    /// where the count stays idle; where `answered`, the count lands in the
    /// scratch of the run and answers the call.
    fn compact(
        memory: &[u8],
        records: [&[u64]; 4],
        selection: u64,
        answered: bool,
    ) -> Option<(Self, Vec<u64>)> {
        let (compact, (values, mask, output)) =
            Compact::read(memory, records, selection, answered)?;
        let [v, m, o, c] = records.map(|it| it[0]);
        let [element, tally] = compact.bytes();
        let mut inputs = vec![[1, mask.0, 0, mask.1], [2, element, 0, output]];
        let first = match values {
            Some(count) => {
                inputs.push([0, element, 0, count]);
                v
            }
            None => m,
        };
        let mut call = Self::bare(inputs, [2, element, 0, output]);
        call.compact = Some(compact);
        let count = if tally == 0 || answered { o } else { c };
        Some((call, vec![first, m, o, count]))
    }

    /// Answers the call of the function `set` of the vector set over its
    /// parameters among `inputs`: the map of one slice as the Map Single row
    /// and the zip of two slices as the Map Binary row, over the elements
    /// the slices share; nothing for an operation the vector unit leaves to
    /// the fallback body.
    pub(crate) fn set(
        set: &Set,
        inputs: &[u64],
        memory: &[u8],
    ) -> Option<(Self, Vec<u64>)> {
        let slices = set.slices;
        let mut at = [0; 3];
        let mut counts = [u64::MAX; 3];
        for k in 0..slices {
            at[k] = *inputs.get(*set.words.get(2 * k)?)?;
            counts[k] = *inputs.get(*set.words.get(2 * k + 1)?)?;
        }
        let count = counts.into_iter().min()?;
        let to = self::run_record(at[0], count, Role::Write);
        let a = self::run_record(at[1], count, Role::Read);
        let b = self::run_record(at[2], count, Role::Read);
        match slices {
            2 => {
                let op = match set.map {
                    Some(place) => SET_FUNCTION.get(place as usize).copied(),
                    None => SET_UNARY.get(set.operation).copied(),
                };
                Self::unary(memory, &a, &to, op.filter(|&op| op != 0)?, [0; 2])
            }
            _ => {
                let op = SET_BINARY.get(set.operation).copied();
                let op = op.filter(|&op| op <= 5)?;
                Self::binary(memory, [&a, &b, &to], op, [0; 2])
            }
        }
    }

    /// Answers the call of the function `spelled` of the lane or the transfer
    /// set over its parameters among `inputs`: a BF16 or binary16 run as the
    /// Map Single row of the identity between its two encodings (the fetch
    /// conversion and the commit cast of the vector unit), over the elements
    /// the slices share; a transpose and a strided copy as the strided copy
    /// of the Convert row within one encoding on the transfer engines;
    /// nothing for every other function, whose fallback body runs.
    pub(crate) fn spelled(
        spelled: &Spelled,
        inputs: &[u64],
        memory: &[u8],
    ) -> Option<(Self, Vec<u64>)> {
        let word = |k: usize| inputs.get(spelled.words[k]).copied();
        let record = |at: u64, code: u64, axes: &[(u64, u64)], role: u64| {
            let mut record = [0; OPERAND_WORDS];
            (record[0], record[1], record[2]) = (at, code, axes.len() as u64);
            record[3..3 + RANK].fill(1);
            for (axis, &(extent, stride)) in axes.iter().enumerate() {
                (record[3 + axis], record[3 + RANK + axis]) = (extent, stride);
            }
            record[3 + 2 * RANK] = role;
            record
        };
        match spelled.function {
            extension::Function::Lane(
                name @ (lane::Name::WidenBf16Run
                | lane::Name::NarrowBf16Run
                | lane::Name::WidenF16Run
                | lane::Name::NarrowF16Run),
            ) => {
                let (from, to) = match name {
                    lane::Name::WidenBf16Run => {
                        (Code::Bf16.word(), Code::F32.word())
                    }
                    lane::Name::NarrowBf16Run => {
                        (Code::F32.word(), Code::Bf16.word())
                    }
                    lane::Name::WidenF16Run => {
                        (Code::F16.word(), Code::F32.word())
                    }
                    _ => (Code::F32.word(), Code::F16.word()),
                };
                let count = word(1)?.min(word(3)?);
                let x =
                    record(word(0)?, from, &[(count, 1)], Role::Read.word());
                let y = record(word(2)?, to, &[(count, 1)], Role::Write.word());
                Self::unary(memory, &x, &y, 0, [0; 2])
            }
            extension::Function::Lane(
                name @ (lane::Name::TransposeU16 | lane::Name::TransposeU32),
            ) => {
                let encoding = match name {
                    lane::Name::TransposeU16 => Code::F16.word(),
                    _ => Code::F32.word(),
                };
                let (rows, columns) = (word(0)?, word(1)?);
                let cells = rows.checked_mul(columns)?;
                if word(3)? < cells || word(5)? < cells {
                    return None;
                }
                let read = [(rows, columns), (columns, 1)];
                let write = [(rows, 1), (columns, rows)];
                let x = record(word(2)?, encoding, &read, Role::Read.word());
                let y = record(word(4)?, encoding, &write, Role::Write.word());
                Self::copy(memory, &x, &y)
            }
            extension::Function::Transfer(transfer::Name::CopyStrided) => {
                let size = match spelled.wide {
                    Type::I64 => 8,
                    _ => 4,
                };
                let at = usize::try_from(word(0)?).ok()?;
                let words = DESCRIPTOR_WORDS * size;
                let bytes = memory.get(at..at.checked_add(words)?)?;
                let value = |k: usize| {
                    let mut wide = [0; 8];
                    wide[..size].copy_from_slice(&bytes[k * size..][..size]);
                    u64::from_le_bytes(wide)
                };
                let loops = transfer::consts::AXES;
                let mut read = Vec::new();
                let mut write = Vec::new();
                for axis in (0..loops).rev() {
                    let extent = value(1 + axis);
                    if extent != 1 {
                        read.push((extent, value(1 + loops + axis)));
                        write.push((extent, value(1 + 2 * loops + axis)));
                    }
                }
                read.push((value(0), 1));
                write.push((value(0), 1));
                if read.len() > RANK {
                    return None;
                }
                let x =
                    record(word(2)?, Code::U8.word(), &read, Role::Read.word());
                let y = record(
                    word(1)?,
                    Code::U8.word(),
                    &write,
                    Role::Write.word(),
                );
                Self::copy(memory, &x, &y)
            }
            extension::Function::Lane(
                name @ (lane::Name::WidenF8e4m3Run
                | lane::Name::NarrowF8e4m3SatRun
                | lane::Name::WidenF8e5m2Run
                | lane::Name::NarrowF8e5m2Run
                | lane::Name::WidenI8Run
                | lane::Name::WidenI16Run),
            ) => {
                let (from, to) = match name {
                    lane::Name::WidenF8e4m3Run => (Lane::F8E4m3, Lane::F32),
                    lane::Name::NarrowF8e4m3SatRun => (Lane::F32, Lane::F8E4m3),
                    lane::Name::WidenF8e5m2Run => (Lane::F8E5m2, Lane::F32),
                    lane::Name::NarrowF8e5m2Run => (Lane::F32, Lane::F8E5m2),
                    lane::Name::WidenI8Run => (Lane::I8, Lane::I32),
                    _ => (Lane::I16, Lane::I32),
                };
                let count = word(1)?.min(word(3)?);
                let x = record(
                    word(0)?,
                    Code::U8.word(),
                    &[(count, 1)],
                    Role::Read.word(),
                );
                let y = record(
                    word(2)?,
                    Code::U8.word(),
                    &[(count, 1)],
                    Role::Write.word(),
                );
                Self::lanes(memory, (&x, from), (&y, to), vec![])
            }
            extension::Function::Lane(
                name @ (lane::Name::AndU32
                | lane::Name::OrU32
                | lane::Name::XorU32
                | lane::Name::AddI32
                | lane::Name::MulI32),
            ) => {
                let unit = match name {
                    lane::Name::AndU32 => Unit::And,
                    lane::Name::OrU32 => Unit::Or,
                    lane::Name::XorU32 => Unit::Xor,
                    lane::Name::AddI32 => Unit::FxpAdd,
                    _ => Unit::FxpMul,
                };
                let count = word(1)?.min(word(3)?).min(word(5)?);
                let side = |k: usize, role| {
                    Some(record(
                        word(k)?,
                        Code::I32.word(),
                        &[(count, 1)],
                        role,
                    ))
                };
                let (a, b) =
                    (side(0, Role::Read.word())?, side(2, Role::Read.word())?);
                let y = side(4, Role::Write.word())?;
                let op = self::paired(unit, unit.code(), VECTOR_STREAM_FIRST);
                Self::lanes_pair(memory, [&a, &b, &y], Lane::I32, op)
            }
            extension::Function::Lane(
                name @ (lane::Name::ShlU32 | lane::Name::ShrU32),
            ) => {
                let unit = match name {
                    lane::Name::ShlU32 => Unit::Lshift,
                    _ => Unit::Rshift,
                };
                let count = word(1)?.min(word(4)?);
                let shift = u32::try_from(word(2)? % 32).ok()?;
                let x = record(
                    word(0)?,
                    Code::I32.word(),
                    &[(count, 1)],
                    Role::Read.word(),
                );
                let y = record(
                    word(3)?,
                    Code::I32.word(),
                    &[(count, 1)],
                    Role::Write.word(),
                );
                let op = UnitOp {
                    unit,
                    mode: scalar(unit.code(), VECTOR_STREAM_FIRST),
                    scalars: [shift, 0, 0],
                };
                Self::lanes(memory, (&x, Lane::I32), (&y, Lane::I32), vec![op])
            }
            extension::Function::Lane(lane::Name::ScaleF32) => {
                let alpha = u32::try_from(word(0)? & 0xffff_ffff).ok()?;
                let count = word(2)?.min(word(4)?);
                let x = record(
                    word(1)?,
                    Code::F32.word(),
                    &[(count, 1)],
                    Role::Read.word(),
                );
                let y = record(
                    word(3)?,
                    Code::F32.word(),
                    &[(count, 1)],
                    Role::Write.word(),
                );
                let op = UnitOp {
                    unit: Unit::Mul0,
                    mode: scalar(Unit::Mul0.code(), VECTOR_STREAM_FIRST),
                    scalars: [alpha, 0, 0],
                };
                Self::lanes(memory, (&x, Lane::F32), (&y, Lane::F32), vec![op])
            }
            extension::Function::Lane(lane::Name::DequantizeMxfp4Bf16) => {
                let (codes, exponents, out) = (word(0)?, word(2)?, word(4)?);
                let count = word(5)?;
                if word(1)? < count / 2 || word(3)? < count / 32 {
                    return None;
                }
                Self::dequantized(memory, [codes, exponents, out], count)
            }
            extension::Function::Lane(
                name @ (lane::Name::RowsSumF32WithinMilli
                | lane::Name::RowsMeanF32WithinMilli
                | lane::Name::RowsMaxF32Exact),
            ) => {
                let (columns, rows) = (word(0)?, word(4)?);
                if word(2)? < rows.checked_mul(columns)? {
                    return None;
                }
                let read = [(rows, columns), (columns, 1)];
                let x = record(
                    word(1)?,
                    Code::F32.word(),
                    &read,
                    Role::Read.word(),
                );
                let y = record(
                    word(3)?,
                    Code::F32.word(),
                    &[(rows, 1)],
                    Role::Write.word(),
                );
                match name {
                    lane::Name::RowsSumF32WithinMilli => {
                        Self::fold(memory, &x, &y, Fold::Sum)
                            .or_else(|| Self::statistic(memory, &x, &y, false))
                    }
                    // the official RMS statistic Main with its divider by
                    // the row width
                    lane::Name::RowsMeanF32WithinMilli => {
                        Self::statistic(memory, &x, &y, true)
                    }
                    _ => Self::fold(memory, &x, &y, Fold::Largest),
                }
            }
            extension::Function::Tensor(
                name @ (tensor::Name::GemmBf16WithinMilli
                | tensor::Name::GemmNarrowBf16WithinMilli),
            ) => {
                let size = match spelled.wide {
                    Type::I64 => 8,
                    _ => 4,
                };
                let at = usize::try_from(word(0)?).ok()?;
                let bytes = memory.get(at..at.checked_add(6 * size)?)?;
                let value = |k: usize| {
                    let mut wide = [0; 8];
                    wide[..size].copy_from_slice(&bytes[k * size..][..size]);
                    u64::from_le_bytes(wide)
                };
                let [rows, columns, depth, across, down, out] =
                    [0, 1, 2, 3, 4, 5].map(value);
                let reach = |lines: u64, pitch: u64, width: u64| {
                    lines.checked_sub(1)?.checked_mul(pitch)?.checked_add(width)
                };
                let inside = [
                    (reach(rows, across, depth)?, word(2)?),
                    (reach(depth, down, columns)?, word(4)?),
                    (reach(rows, out, columns)?, word(6)?),
                ];
                if inside.iter().any(|&(end, count)| end > count) {
                    return None;
                }
                let output = match name {
                    tensor::Name::GemmBf16WithinMilli => Code::F32.word(),
                    _ => Code::Bf16.word(),
                };
                let left = [(rows, across), (depth, 1)];
                let right = [(depth, down), (columns, 1)];
                let product = [(rows, out), (columns, 1)];
                let a = record(
                    word(1)?,
                    Code::Bf16.word(),
                    &left,
                    Role::Read.word(),
                );
                let b = record(
                    word(3)?,
                    Code::Bf16.word(),
                    &right,
                    Role::Read.word(),
                );
                let c = record(word(5)?, output, &product, Role::Write.word());
                Self::gemm(memory, [&a, &b, &c])
            }
            extension::Function::Transfer(
                name @ (transfer::Name::GatherRows
                | transfer::Name::ScatterRows),
            ) => {
                let width = word(0)?;
                let count = word(2)?;
                let (table, rows, data, lines) = match name {
                    transfer::Name::GatherRows => (3, 4, 5, 6),
                    _ => (5, 6, 3, 4),
                };
                let lines = word(lines)? / width.max(1);
                let rows = word(rows)? / width.max(1);
                if width == 0 || lines < count {
                    return None;
                }
                let indices = match spelled.wide {
                    Type::I64 => Code::I64.word(),
                    _ => Code::I32.word(),
                };
                let scatter = name == transfer::Name::ScatterRows;
                let (held, moved) = match scatter {
                    true => (Role::Write.word(), Role::Read.word()),
                    false => (Role::Read.word(), Role::Write.word()),
                };
                let shape = |rows: u64| [(rows, width), (width, 1)];
                let t =
                    record(word(table)?, Code::U8.word(), &shape(rows), held);
                let i =
                    record(word(1)?, indices, &[(count, 1)], Role::Read.word());
                let d =
                    record(word(data)?, Code::U8.word(), &shape(count), moved);
                Self::take(memory, [&t, &i, &d], 0, scatter)
            }
            extension::Function::Operator(name) => {
                let op = match name {
                    operator::Name::FmaF32 => 0,
                    operator::Name::AddcmulF32 => 1,
                    operator::Name::AddcdivF32 => 2,
                    operator::Name::ClampF32 => 4,
                    _ => return None,
                };
                // the scaled operators take their value ahead of the count;
                // a value of positive zero reads as one on the row, so it
                // keeps the fallback body
                let first = match op {
                    1 | 2 => 1,
                    _ => 0,
                };
                let value = match first {
                    1 => real(word(0)?).to_bits(),
                    _ => 0,
                };
                if first == 1 && value == 0 {
                    return None;
                }
                // dense runs alone: each of the four strides the call passes
                // by value one
                let strides = [
                    word(first + 1)?,
                    word(first + 2)?,
                    word(first + 3)?,
                    word(first + 4)?,
                ];
                if strides != [1; 4] {
                    return None;
                }
                let at = first + 5;
                let count = word(first)?
                    .min(word(at + 1)?)
                    .min(word(at + 3)?)
                    .min(word(at + 5)?)
                    .min(word(at + 7)?);
                let a = self::dense(word(at)?, Code::F32, &[count], Role::Read);
                let b =
                    self::dense(word(at + 2)?, Code::F32, &[count], Role::Read);
                let c =
                    self::dense(word(at + 4)?, Code::F32, &[count], Role::Read);
                let y = self::dense(
                    word(at + 6)?,
                    Code::F32,
                    &[count],
                    Role::Write,
                );
                let plan = self::plan(&[&a, &b, &c, &y], &[op, value]);
                Self::carried(Row::MapTernary, &plan, memory)
            }
            // the count of the selected elements lands in the scratch of the
            // run and answers the call
            extension::Function::Lane(lane::Name::CompactF32) => {
                let count = word(1)?.min(word(3)?);
                let m = self::dense(word(0)?, Code::F32, &[count], Role::Read);
                let x = self::dense(word(2)?, Code::F32, &[count], Role::Read);
                let y =
                    self::dense(word(4)?, Code::F32, &[word(5)?], Role::Write);
                let absent = [0; OPERAND_WORDS];
                let plan = self::plan(&[&x, &m, &y, &absent], &[0, 1]);
                Self::carried(Row::Compact, &plan, memory)
            }
            extension::Function::Lane(lane::Name::CompactPositionsF32) => {
                let m =
                    self::dense(word(0)?, Code::F32, &[word(1)?], Role::Read);
                let y =
                    self::dense(word(2)?, Code::I32, &[word(3)?], Role::Write);
                let absent = [0; OPERAND_WORDS];
                let plan = self::plan(&[&absent, &m, &y, &absent], &[2, 1]);
                Self::carried(Row::Compact, &plan, memory)
            }
            extension::Function::Lane(lane::Name::SelectF32) => {
                let count = word(1)?.min(word(3)?).min(word(5)?).min(word(7)?);
                let c = self::dense(word(0)?, Code::F32, &[count], Role::Read);
                let a = self::dense(word(2)?, Code::F32, &[count], Role::Read);
                let b = self::dense(word(4)?, Code::F32, &[count], Role::Read);
                let y = self::dense(word(6)?, Code::F32, &[count], Role::Write);
                let plan = self::plan(&[&c, &a, &b, &y], &[]);
                Self::carried(Row::Select, &plan, memory)
            }
            extension::Function::Lane(
                name @ (lane::Name::GatedSiluF32WithinMilli
                | lane::Name::GatedGeluF32WithinMilli
                | lane::Name::GatedSigmoidF32WithinMilli
                | lane::Name::GatedReluF32WithinMilli),
            ) => {
                let activation = match name {
                    lane::Name::GatedSiluF32WithinMilli => 0,
                    lane::Name::GatedGeluF32WithinMilli => 1,
                    lane::Name::GatedSigmoidF32WithinMilli => 3,
                    _ => 4,
                };
                let count = word(1)?.min(word(3)?).min(word(5)?);
                let g = self::dense(word(0)?, Code::F32, &[count], Role::Read);
                let u = self::dense(word(2)?, Code::F32, &[count], Role::Read);
                let y = self::dense(word(4)?, Code::F32, &[count], Role::Write);
                let open = f64::NAN.to_bits();
                let attributes = [activation, 0, open, open, open, 0];
                let plan = self::plan(&[&g, &u, &y], &attributes);
                Self::carried(Row::Gated, &plan, memory)
            }
            extension::Function::Lane(
                lane::Name::GatedClampedSiluF32WithinMilli,
            ) => {
                let alpha = self::real(word(0)?);
                let limit = self::real(word(1)?);
                let count = word(3)?.min(word(5)?).min(word(7)?);
                let g = self::dense(word(2)?, Code::F32, &[count], Role::Read);
                let u = self::dense(word(4)?, Code::F32, &[count], Role::Read);
                let y = self::dense(word(6)?, Code::F32, &[count], Role::Write);
                let attributes = [
                    0,
                    alpha.to_bits(),
                    limit.to_bits(),
                    (-limit).to_bits(),
                    limit.to_bits(),
                    1.0_f64.to_bits(),
                ];
                let plan = self::plan(&[&g, &u, &y], &attributes);
                Self::carried(Row::Gated, &plan, memory)
            }
            extension::Function::Lane(
                name @ (lane::Name::RmsNormF32WithinMilli
                | lane::Name::RmsNormOffsetF32WithinMilli
                | lane::Name::LayerNormF32WithinMilli),
            ) => {
                let epsilon = self::real(word(0)?).to_bits();
                let columns = word(1)?;
                let layer = name == lane::Name::LayerNormF32WithinMilli;
                // the offset attribute: the gain plus one
                let offset =
                    u64::from(name == lane::Name::RmsNormOffsetF32WithinMilli);
                let output = match layer {
                    true => 8,
                    false => 6,
                };
                let rows = word(3)?.min(word(output + 1)?) / columns.max(1);
                let block = [rows, columns];
                let x = self::dense(word(2)?, Code::F32, &block, Role::Read);
                let gain =
                    self::dense(word(4)?, Code::F32, &[columns], Role::Read);
                let shift = match layer {
                    true => {
                        self::dense(word(6)?, Code::F32, &[columns], Role::Read)
                    }
                    false => [0; OPERAND_WORDS],
                };
                let absent = [0; OPERAND_WORDS];
                let y =
                    self::dense(word(output)?, Code::F32, &block, Role::Write);
                let kind = u64::from(layer);
                let plan = self::plan(
                    &[&x, &gain, &shift, &absent, &y],
                    &[kind, epsilon, offset],
                );
                Self::carried(Row::Normalize, &plan, memory)
            }
            extension::Function::Lane(
                lane::Name::ResidualRmsNormF32WithinMilli,
            ) => {
                // the row writes the sum back over its residual record, so
                // the residual operand of the call takes the place of the
                // input and the input that of the residual
                let epsilon = self::real(word(0)?).to_bits();
                let columns = word(1)?;
                let count = word(3)?.min(word(5)?).min(word(9)?);
                let rows = count / columns.max(1);
                let block = [rows, columns];
                let x = self::dense(word(4)?, Code::F32, &block, Role::Read);
                let gain =
                    self::dense(word(6)?, Code::F32, &[columns], Role::Read);
                let absent = [0; OPERAND_WORDS];
                let sum = self::dense(word(2)?, Code::F32, &block, Role::Write);
                let y = self::dense(word(8)?, Code::F32, &block, Role::Write);
                let plan = self::plan(
                    &[&x, &gain, &absent, &sum, &y],
                    &[0, epsilon, 0],
                );
                Self::carried(Row::Normalize, &plan, memory)
            }
            extension::Function::Lane(
                lane::Name::RowsSoftmaxF32WithinMicro
                | lane::Name::RowsSoftmaxF32WithinMilli,
            ) => {
                let columns = word(0)?;
                let count = word(2)?.min(word(4)?);
                if columns == 0 || !count.is_multiple_of(columns) {
                    return None;
                }
                let block = [count / columns, columns];
                let x = self::dense(word(1)?, Code::F32, &block, Role::Read);
                let y = self::dense(word(3)?, Code::F32, &block, Role::Write);
                let absent = [0; OPERAND_WORDS];
                let plan = self::plan(&[&x, &absent, &absent, &y], &[0, 0, 0]);
                Self::carried(Row::Softmax, &plan, memory)
            }
            extension::Function::Lane(
                name @ (lane::Name::ScanSumF32WithinMilli
                | lane::Name::ScanProductF32WithinMilli
                | lane::Name::ScanLargestF32WithinMilli
                | lane::Name::ScanSmallestF32WithinMilli
                | lane::Name::ScanSumReverseF32WithinMilli
                | lane::Name::ScanProductReverseF32WithinMilli
                | lane::Name::ScanLargestReverseF32WithinMilli
                | lane::Name::ScanSmallestReverseF32WithinMilli),
            ) => {
                let fold = match name {
                    lane::Name::ScanSumF32WithinMilli
                    | lane::Name::ScanSumReverseF32WithinMilli => 0,
                    lane::Name::ScanProductF32WithinMilli
                    | lane::Name::ScanProductReverseF32WithinMilli => 1,
                    lane::Name::ScanLargestF32WithinMilli
                    | lane::Name::ScanLargestReverseF32WithinMilli => 2,
                    _ => 3,
                };
                let reverse = matches!(
                    name,
                    lane::Name::ScanSumReverseF32WithinMilli
                        | lane::Name::ScanProductReverseF32WithinMilli
                        | lane::Name::ScanLargestReverseF32WithinMilli
                        | lane::Name::ScanSmallestReverseF32WithinMilli
                );
                let columns = word(0)?;
                let count = word(2)?.min(word(4)?);
                if columns == 0 || !count.is_multiple_of(columns) {
                    return None;
                }
                let block = [count / columns, columns];
                let x = self::dense(word(1)?, Code::F32, &block, Role::Read);
                let y = self::dense(word(3)?, Code::F32, &block, Role::Write);
                let absent = [0; OPERAND_WORDS];
                let plan = self::plan(
                    &[&x, &absent, &absent, &absent, &absent, &y],
                    &[fold, 1, u64::from(reverse)],
                );
                Self::carried(Row::Scan, &plan, memory)
            }
            extension::Function::Lane(
                name @ (lane::Name::TopLargestF32 | lane::Name::TopSmallestF32),
            ) => {
                let k = word(0)?;
                let columns = word(1)?;
                let rows = word(3)? / columns.max(1);
                if word(5)? < rows * k || word(7)? < rows * k {
                    return None;
                }
                let block = [rows, columns];
                let ranks = [rows, k];
                let x = self::dense(word(2)?, Code::F32, &block, Role::Read);
                let values =
                    self::dense(word(4)?, Code::F32, &ranks, Role::Write);
                let positions =
                    self::dense(word(6)?, Code::I32, &ranks, Role::Write);
                let largest = u64::from(name == lane::Name::TopLargestF32);
                let plan =
                    self::plan(&[&x, &values, &positions], &[k, largest]);
                Self::carried(Row::TopK, &plan, memory)
            }
            extension::Function::Lane(lane::Name::RotateF32) => {
                let columns = word(0)?;
                let rotary = word(1)?;
                let stride = word(2)?;
                let half = rotary / 2;
                let rows = word(4)?.min(word(10)?) / columns.max(1);
                let table = match stride {
                    0 => [half, 1],
                    _ if stride == half => [rows, half],
                    _ => return None,
                };
                let block = [rows, columns];
                let x = self::dense(word(3)?, Code::F32, &block, Role::Read);
                let cos = self::dense(word(5)?, Code::F32, &table, Role::Read);
                let sin = self::dense(word(7)?, Code::F32, &table, Role::Read);
                let y = self::dense(word(9)?, Code::F32, &block, Role::Write);
                let plan = self::plan(&[&x, &cos, &sin, &y], &[0, rotary]);
                Self::carried(Row::Rotate, &plan, memory)
            }
            extension::Function::Lane(lane::Name::QuantizeI8F32) => {
                let columns = word(0)?;
                let stride = word(1)?;
                let rows = word(3)?.min(word(7)?) / columns.max(1);
                let scales = match stride {
                    0 => 1,
                    1 => rows,
                    _ => return None,
                };
                let block = [rows, columns];
                let x = self::dense(word(2)?, Code::F32, &block, Role::Read);
                let codes =
                    self::dense(word(6)?, Code::I8, &block, Role::Write);
                let scales =
                    self::dense(word(4)?, Code::F32, &[scales], Role::Read);
                let plan = self::plan(&[&x, &codes, &scales], &[0, 0, 0, 0]);
                Self::carried(Row::Quantize, &plan, memory)
            }
            extension::Function::Lane(
                name @ (lane::Name::PoolLargestF32
                | lane::Name::PoolMeanF32
                | lane::Name::PoolMeanPaddedF32),
            ) => {
                let fold = match name {
                    lane::Name::PoolLargestF32 => 0,
                    lane::Name::PoolMeanF32 => 1,
                    _ => 2,
                };
                let size = match spelled.wide {
                    Type::I64 => 8,
                    _ => 4,
                };
                let window =
                    self::words_at(memory, word(1)?, size, WINDOW_FIELDS)?;
                let channels = word(0)?;
                let input = [1, channels, window[0], window[1], window[2]];
                let output = [1, channels, window[3], window[4], window[5]];
                let reads = input.iter().product::<u64>();
                let writes = output.iter().product::<u64>();
                if word(3)? < reads || word(5)? < writes {
                    return None;
                }
                let x = self::dense(word(2)?, Code::F32, &input, Role::Read);
                let y = self::dense(word(4)?, Code::F32, &output, Role::Write);
                let mut attributes = vec![fold, 3];
                attributes.extend_from_slice(&window[6..]);
                let plan = self::plan(&[&x, &y], &attributes);
                Self::carried(Row::Pool, &plan, memory)
            }
            extension::Function::Tensor(
                tensor::Name::AttendBf16WithinMilli,
            ) => {
                let size = match spelled.wide {
                    Type::I64 => 8,
                    _ => 4,
                };
                let extents = self::words_at(memory, word(0)?, size, 7)?;
                let queries = extents[0];
                let keys = extents[1];
                let heads = extents[2];
                let key_heads = extents[3];
                let head = extents[4];
                let cached = extents[5];
                let window = extents[6];
                // the row takes the queries as the last positions of the
                // keys when its Positions slot stands idle
                if cached.checked_add(queries)? != keys {
                    return None;
                }
                let asked = queries * heads * head;
                let held = keys * key_heads * head;
                if word(3)? < asked
                    || word(5)? < held
                    || word(7)? < held
                    || word(9)? < asked
                {
                    return None;
                }
                let scale = self::real(word(1)?).to_bits();
                let q_block = [1, queries, heads, head];
                let k_block = [1, keys, key_heads, head];
                let q = self::dense(word(2)?, Code::Bf16, &q_block, Role::Read);
                let k = self::dense(word(4)?, Code::Bf16, &k_block, Role::Read);
                let v = self::dense(word(6)?, Code::Bf16, &k_block, Role::Read);
                let o =
                    self::dense(word(8)?, Code::Bf16, &q_block, Role::Write);
                let plan =
                    self::plan(&[&q, &k, &v, &o], &[scale, 0, window, 1]);
                Self::carried(Row::Attend, &plan, memory)
            }
            extension::Function::Tensor(
                name @ (tensor::Name::ConvolveBf16WithinMilli
                | tensor::Name::ConvolveBiasBf16WithinMilli),
            ) => {
                let size = match spelled.wide {
                    Type::I64 => 8,
                    _ => 4,
                };
                let fields = 4 + WINDOW_FIELDS;
                let extents = self::words_at(memory, word(0)?, size, fields)?;
                // the fields in the order the compiler lays the struct: the
                // window first, then the images, the inputs, the outputs and
                // the groups
                let images = extents[WINDOW_FIELDS];
                let inputs = extents[WINDOW_FIELDS + 1];
                let outputs = extents[WINDOW_FIELDS + 2];
                let groups = extents[WINDOW_FIELDS + 3].max(1);
                let window = &extents[..WINDOW_FIELDS];
                let per = inputs / groups;
                let input = [images, inputs, window[0], window[1], window[2]];
                let output = [images, outputs, window[3], window[4], window[5]];
                let kernel = [outputs, per, window[6], window[7], window[8]];
                let biased = name == tensor::Name::ConvolveBiasBf16WithinMilli;
                let out = match biased {
                    true => 7,
                    false => 5,
                };
                let reads = input.iter().product::<u64>();
                let taps = kernel.iter().product::<u64>();
                let writes = output.iter().product::<u64>();
                if word(2)? < reads
                    || word(4)? < taps
                    || word(out + 1)? < writes
                {
                    return None;
                }
                let x = self::dense(word(1)?, Code::Bf16, &input, Role::Read);
                let w = self::dense(word(3)?, Code::Bf16, &kernel, Role::Read);
                let bias = match biased {
                    true => {
                        self::dense(word(5)?, Code::F32, &[outputs], Role::Read)
                    }
                    false => [0; OPERAND_WORDS],
                };
                let y =
                    self::dense(word(out)?, Code::F32, &output, Role::Write);
                let mut attributes = vec![3];
                attributes.extend_from_slice(&window[9..]);
                attributes.push(groups);
                let plan = self::plan(&[&x, &w, &bias, &y], &attributes);
                Self::carried(Row::Convolve, &plan, memory)
            }
            extension::Function::Tensor(
                tensor::Name::GemmGroupedBf16WithinMilli,
            ) => {
                let size = match spelled.wide {
                    Type::I64 => 8,
                    _ => 4,
                };
                let shape = self::words_at(memory, word(0)?, size, 6)?;
                let rows = shape[0];
                let columns = shape[1];
                let depth = shape[2];
                let dense =
                    [shape[3], shape[4], shape[5]] == [depth, columns, columns];
                let plane = depth.checked_mul(columns)?;
                if !dense || plane == 0 || word(2)? < rows {
                    return None;
                }
                let groups = word(6)? / plane;
                if word(4)? < rows * depth || word(8)? < rows * columns {
                    return None;
                }
                let index = match spelled.wide {
                    Type::I64 => Code::I64,
                    _ => Code::I32,
                };
                let x = self::dense(
                    word(3)?,
                    Code::Bf16,
                    &[rows, depth],
                    Role::Read,
                );
                let w = self::dense(
                    word(5)?,
                    Code::Bf16,
                    &[groups, depth, columns],
                    Role::Read,
                );
                let route =
                    self::dense(word(1)?, index, &[rows, 1], Role::Read);
                let absent = [0; OPERAND_WORDS];
                let y = self::dense(
                    word(7)?,
                    Code::F32,
                    &[rows, columns],
                    Role::Write,
                );
                let plan =
                    self::plan(&[&x, &w, &route, &absent, &y, &absent], &[0]);
                Self::carried(Row::GemmGrouped, &plan, memory)
            }
            extension::Function::Dense(name) => {
                let operand = |k: usize, role: Role| {
                    self::operand(memory, word(k)?, spelled.wide, role)
                };
                // a map, a fill or a take of fewer than DENSE_LEAST output
                // elements, a zip of fewer than DENSE_ZIP_LEAST, and a put of
                // fewer than DENSE_LEAST source elements, runs its portable
                // body, which costs less than one card call; a copy keeps its
                // card row at every size, since a small BF16 transpose on its
                // body answers apart from the card row, which the official
                // device path agrees with
                let counted = match name {
                    dense::Name::Zip(..) => {
                        Some((operand(0, Role::Write)?, DENSE_ZIP_LEAST))
                    }
                    dense::Name::Map(..)
                    | dense::Name::Fill
                    | dense::Name::Take => {
                        Some((operand(0, Role::Write)?, DENSE_LEAST))
                    }
                    dense::Name::Put => {
                        Some((operand(3, Role::Read)?, DENSE_LEAST))
                    }
                    _ => None,
                };
                if let Some((record, least)) = counted {
                    let elements = record[3..3 + RANK].iter().product::<u64>();
                    if elements < least {
                        return None;
                    }
                }
                match name {
                    dense::Name::Zip(op, _) => {
                        let y = operand(0, Role::Write)?;
                        let a = operand(1, Role::Read)?;
                        let b = operand(2, Role::Read)?;
                        let op = match op {
                            Binary::Add => 0,
                            Binary::Sub => 1,
                            Binary::Mul => 2,
                            Binary::Max => 4,
                            Binary::Min => 5,
                            _ => return None,
                        };
                        let attributes = [op, word(3)?, word(4)?];
                        let plan = self::plan(&[&a, &b, &y], &attributes);
                        Self::carried(Row::MapBinary, &plan, memory)
                    }
                    dense::Name::Map(op, _) => {
                        let y = operand(0, Role::Write)?;
                        let x = operand(1, Role::Read)?;
                        let op = match op {
                            Unary::Identity => 0,
                            Unary::Neg => 1,
                            Unary::Abs => 2,
                            Unary::Square => 37,
                            Unary::Reciprocal => 11,
                            Unary::Relu => 18,
                            Unary::HardSigmoid => 22,
                            Unary::Clamp => 33,
                            Unary::Affine => 34,
                            _ => return None,
                        };
                        // the Mul0 factor and the FMA term take binary32
                        // scalars, which the affine body reads in binary64
                        let held = |bits: u64| {
                            let value = f64::from_bits(bits);
                            f64::from(value as f32) == value
                        };
                        if op == 34 && !(held(word(2)?) && held(word(3)?)) {
                            return None;
                        }
                        let attributes = [op, word(2)?, word(3)?];
                        let plan = self::plan(&[&x, &y], &attributes);
                        Self::carried(Row::MapUnary, &plan, memory)
                    }
                    dense::Name::Fold(dense::consts::Fold::Max, _) => {
                        let y = operand(0, Role::Write)?;
                        let x = operand(1, Role::Read)?;
                        let plan = self::plan(&[&x, &y], &[2, word(2)?]);
                        Self::carried(Row::Reduce, &plan, memory)
                    }
                    // a copy within one encoding on the transfer engines; the
                    // fetch conversion of a float widening answers apart
                    // from the fallback body in some bit (the widenings of
                    // the lane set on the card), so a copy across encodings
                    // keeps its body
                    dense::Name::Copy(Rounding::Kept) => {
                        let y = operand(0, Role::Write)?;
                        let x = operand(1, Role::Read)?;
                        if x[1] != y[1] {
                            return None;
                        }
                        let plan = self::plan(&[&x, &y], &[]);
                        Self::carried(Row::Convert, &plan, memory)
                    }
                    dense::Name::Fill => {
                        let y = operand(0, Role::Write)?;
                        let plan = self::plan(&[&y], &[word(2)?, word(1)?]);
                        Self::carried(Row::Fill, &plan, memory)
                    }
                    dense::Name::Select => {
                        let y = operand(0, Role::Write)?;
                        let condition = operand(1, Role::Read)?;
                        let a = operand(2, Role::Read)?;
                        let b = operand(3, Role::Read)?;
                        let plan = self::plan(&[&condition, &a, &b, &y], &[]);
                        Self::carried(Row::Select, &plan, memory)
                    }
                    dense::Name::Take => {
                        let y = operand(0, Role::Write)?;
                        let table = operand(1, Role::Read)?;
                        let index = operand(3, Role::Read)?;
                        let plan = self::plan(
                            &[&table, &index, &y],
                            &[word(2)?, 0, 0],
                        );
                        Self::carried(Row::Gather, &plan, memory)
                    }
                    // the root mean square normalizations of a decoder over
                    // the last axis as the Normalize row of the lane form,
                    // the weight its gain where the layer holds one:
                    // binary32 operands, or BF16 ones with a gain where the
                    // layer narrows before the gain, each one dense run
                    dense::Name::Layer(
                        layer @ (dense::consts::Layer::RmsNorm
                        | dense::consts::Layer::RmsNormWide
                        | dense::consts::Layer::RmsNormalized),
                    ) => {
                        let y = operand(0, Role::Write)?;
                        let x = operand(1, Role::Read)?;
                        let (weight, epsilon) = match layer {
                            dense::consts::Layer::RmsNorm
                            | dense::consts::Layer::RmsNormWide => {
                                (Some(operand(2, Role::Read)?), word(3)?)
                            }
                            _ => (None, word(2)?),
                        };
                        let rank = usize::try_from(x[2])
                            .ok()
                            .filter(|&rank| (1..=RANK).contains(&rank))?;
                        let columns = x[2 + rank];
                        let input = self::record(memory, &x)?;
                        let output = self::record(memory, &y)?;
                        // BF16 operands for the layer with its gain alone:
                        // Mul1 by the gain the register file holds before the
                        // one commit, the gain by FMA past the commit of the
                        // product on rows too wide for the file
                        // BF16 RmsNormWide asks the gain before the one
                        // commit, the rows the register file holds alone
                        let (code, once) = match (input.lane, layer) {
                            (Lane::F32, _) => (Code::F32, 0),
                            (Lane::Bf16, dense::consts::Layer::RmsNorm) => {
                                (Code::Bf16, 0)
                            }
                            (Lane::Bf16, dense::consts::Layer::RmsNormWide) => {
                                (Code::Bf16, 2)
                            }
                            _ => return None,
                        };
                        let reach = output.lane == input.lane
                            && columns > 0
                            && output.count == input.count;
                        if !reach {
                            return None;
                        }
                        let absent = [0; OPERAND_WORDS];
                        let gain = match weight {
                            Some(weight) => {
                                let gain = self::record(memory, &weight)?;
                                let lined = gain.lane == input.lane
                                    && gain.count == columns;
                                if !lined {
                                    return None;
                                }
                                let (at, read) = (gain.at, Role::Read);
                                self::dense(at, code, &[columns], read)
                            }
                            None => absent,
                        };
                        let block = [input.count / columns, columns];
                        let (read, write) = (Role::Read, Role::Write);
                        let x = self::dense(input.at, code, &block, read);
                        let at = output.at;
                        let y = self::dense(at, code, &block, write);
                        let plan = self::plan(
                            &[&x, &gain, &absent, &absent, &y],
                            &[0, epsilon, once],
                        );
                        Self::carried(Row::Normalize, &plan, memory)
                    }
                    // the embedding of a decoder as the Gather row of its
                    // table at axis 0, one row a id, as the official
                    // embedding Mains compose
                    dense::Name::Layer(dense::consts::Layer::Embedding) => {
                        let y = operand(0, Role::Write)?;
                        let table = operand(1, Role::Read)?;
                        let index = operand(2, Role::Read)?;
                        // one id, the step of a decode: the one row of the
                        // table it names as one strided copy on the transfer
                        // engines, a table of any rows
                        let ids = (0..usize::try_from(index[2]).ok()?)
                            .map(|axis| index[3 + axis])
                            .product::<u64>();
                        let (rows, columns) = (table[3], table[4]);
                        // the bytes of one id, I64 or I32
                        let integral = [Code::I64, Code::I32]
                            .map(Code::word)
                            .contains(&index[1]);
                        let lined = table[2] == 2
                            && table[3 + RANK] == columns
                            && table[3 + RANK + 1] == 1
                            && integral;
                        if ids == 1 && lined {
                            let at = usize::try_from(index[0]).ok()?;
                            let each = usize::try_from(width(index[1])?).ok()?;
                            let mut id = [0; 8];
                            let bytes = memory.get(at..at + each)?;
                            id[..each].copy_from_slice(bytes);
                            let id = u64::from_le_bytes(id);
                            let id = Some(id).filter(|&id| id < rows)?;
                            let bytes = columns * width(table[1])?;
                            let source = table[0] + id * bytes;
                            let read = Role::Read.word();
                            let line = [(columns, 1)];
                            let x = record(source, table[1], &line, read);
                            let write = Role::Write.word();
                            let y = record(y[0], y[1], &[(columns, 1)], write);
                            return Self::copy(memory, &x, &y);
                        }
                        let plan =
                            self::plan(&[&table, &index, &y], &[0, 0, 0]);
                        Self::carried(Row::Gather, &plan, memory)
                    }
                    dense::Name::Put => {
                        let table = operand(0, Role::Write)?;
                        let index = operand(2, Role::Read)?;
                        let source = operand(3, Role::Read)?;
                        let records = [&table, &index, &source];
                        let plan = self::plan(&records, &[word(1)?, 0, 0]);
                        Self::carried(Row::Scatter, &plan, memory)
                    }
                    // the attention of a decoder as the official attention
                    // tasks compose it on the Attend row (Q·Kᵀ with the
                    // scale on the DPE, the hidden keys at the finite BF16
                    // minimum, the softmax on the vector unit, P·V on the
                    // DPE) where its mask stands causal over the last query
                    // positions
                    dense::Name::Layer(
                        dense::consts::Layer::Attention
                        | dense::consts::Layer::AttentionBiased,
                    ) => {
                        let y = operand(0, Role::Write)?;
                        let q = operand(1, Role::Read)?;
                        let k = operand(2, Role::Read)?;
                        let v = operand(3, Role::Read)?;
                        let mask = operand(4, Role::Read)?;
                        let records = [&y, &q, &k, &v, &mask];
                        Self::attention(memory, records, word(5)?)
                    }
                    // the cache write of a decoder at positions one after the
                    // other, as the official tokenwise tasks write it on the
                    // transfer engines: the keys and then the values each one
                    // strided copy on the Convert row into the window of the
                    // cache from the first position, one run of its text each,
                    // where both take one shape of DENSE_LEAST source elements
                    // or more in heads of DENSE_CACHE_CHANNELS channels or
                    // more; fewer elements and narrower heads run the body
                    dense::Name::Layer(dense::consts::Layer::CacheUpdate) => {
                        let keys = operand(0, Role::Write)?;
                        let values = operand(1, Role::Write)?;
                        let axis = usize::try_from(word(2)?).ok()?;
                        let positions = operand(3, Role::Read)?;
                        let key = operand(4, Role::Read)?;
                        let value = operand(5, Role::Read)?;
                        let elements = key[3..3 + RANK].iter().product::<u64>();
                        let rank = usize::try_from(key[2]).ok()?;
                        let channels = *key.get(2 + rank)?;
                        let codes = [keys[1], values[1], value[1]];
                        if elements < DENSE_LEAST
                            || channels < DENSE_CACHE_CHANNELS
                            || codes != [key[1]; 3]
                        {
                            return None;
                        }
                        let (first, count) =
                            self::consecutive(memory, &positions)?;
                        let window = |table: [u64; OPERAND_WORDS]| {
                            self::window(table, axis, first, count)
                        };
                        let (mut call, mut addresses) =
                            Self::copy(memory, &key, &window(keys)?)?;
                        let (twin, others) =
                            Self::copy(memory, &value, &window(values)?)?;
                        if twin != call {
                            return None;
                        }
                        call.twin = true;
                        addresses.extend(others);
                        Some((call, addresses))
                    }
                    // the gated activation of a decoder MLP as the official
                    // MLP Mains compose it on the Gated row: the SiLU Main of
                    // the BF16 or binary32 gate committed in BF16 and the pair
                    // Main of its product with the BF16 up projection, where
                    // the output holds DENSE_LEAST elements or more; fewer
                    // elements run the body, which costs less than one card
                    // call
                    dense::Name::Layer(dense::consts::Layer::GatedSilu) => {
                        let y = operand(0, Role::Write)?;
                        let gate = operand(1, Role::Read)?;
                        let up = operand(2, Role::Read)?;
                        let brain = Code::Bf16.word();
                        let gates = [brain, Code::F32.word()];
                        let elements = y[3..3 + RANK].iter().product::<u64>();
                        if [y[1], up[1]] != [brain; 2]
                            || !gates.contains(&gate[1])
                            || elements < DENSE_LEAST
                        {
                            return None;
                        }
                        let open = f64::NAN.to_bits();
                        let attributes = [0, 0, open, open, open, 0];
                        // a call whose slices pass the lead PE at more than
                        // GATED_SEGMENT elements a slice takes the row in
                        // parts of whole rows, one run of its text a part,
                        // where its three operands run dense
                        let rank = usize::try_from(y[2]).ok()?;
                        let width = (*y.get(2 + rank)?).max(1);
                        let rows = elements / width;
                        let fits = |count: u64| {
                            within(count, 5, 8 * VECTOR_CHUNK, DEALT_SLICES)
                                .is_ok_and(|it| {
                                    it.segment <= GATED_SEGMENT
                                        || it.group <= SLICES_PE
                                })
                        };
                        let parts = (1..=rows).find(|&parts| {
                            rows.is_multiple_of(parts)
                                && fits(rows / parts * width)
                        })?;
                        if parts == 1 {
                            let plan =
                                self::plan(&[&gate, &up, &y], &attributes);
                            return Self::carried(Row::Gated, &plan, memory);
                        }
                        let dense = [&gate, &up, &y].into_iter().all(|it| {
                            self::record(memory, it)
                                .is_some_and(|it| it.count == elements)
                        });
                        if !dense {
                            return None;
                        }
                        let part = rows / parts * width;
                        let code = Code::of(gate[1])?;
                        let wide = if gate[1] == brain { 2 } else { 4 };
                        let sides = [
                            (gate[0], code, Role::Read),
                            (up[0], Code::Bf16, Role::Read),
                            (y[0], Code::Bf16, Role::Write),
                        ];
                        let [g, u, o] = sides.map(|(at, code, role)| {
                            self::dense(at, code, &[part], role)
                        });
                        let plan = self::plan(&[&g, &u, &o], &attributes);
                        let (mut call, addresses) =
                            Self::carried(Row::Gated, &plan, memory)?;
                        call.parts =
                            Some((parts, [wide * part, 2 * part, 2 * part]));
                        Some((call, addresses))
                    }
                    // the projection of one expert as the official
                    // mid_tokenwise_moe tasks compose it: the vector units
                    // dequantize the MXFP4 codes into BF16 rows of the
                    // scratch, the DPE sums the product in the order and the
                    // precision of the body, and the vector unit adds the
                    // bias row to the product rows the body narrows ahead
                    // of its bias zip; the BF16 weights stay in the scratch
                    dense::Name::Layer(dense::consts::Layer::ExpertLinear) => {
                        let y = operand(0, Role::Write)?;
                        let x = operand(1, Role::Read)?;
                        let mut blocks = operand(2, Role::Read)?;
                        let scales = operand(3, Role::Read)?;
                        let bias = operand(4, Role::Read)?;
                        if blocks[1] != Code::E2m1.word() {
                            return None;
                        }
                        blocks[1] = MXFP4_CODE;
                        let records = [&x, &blocks, &y, &bias, &scales];
                        let plan = self::plan(&records, &[0, 0]);
                        Self::carried(Row::Gemm, &plan, memory)
                    }
                    // the DPE sums a product of two BF16 matrices in the
                    // order and the precision of the fallback body; a binary32
                    // matrix reaches the DPE in BF16, apart from it
                    dense::Name::Gemm(_) => {
                        let y = operand(0, Role::Write)?;
                        let a = operand(1, Role::Read)?;
                        let b = operand(2, Role::Read)?;
                        let bias = operand(3, Role::Read)?;
                        let brain = Code::Bf16.word();
                        if [a[1], b[1]] != [brain; 2] {
                            return None;
                        }
                        let plan =
                            self::plan(&[&a, &b, &y, &bias], &[word(4)?, 0]);
                        Self::carried(Row::Gemm, &plan, memory)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Answers the call of one lane Main over the runs of the records `x` in
    /// the lane `from` and `y` in the lane `to`, `ops` on the units between
    /// the fetch conversion of `from` and the commit cast of `to`: the Map
    /// Single row of [`Self::unary`] over lanes its records name.
    fn lanes(
        memory: &[u8],
        (x, from): (&[u64], Lane),
        (y, to): (&[u64], Lane),
        ops: Vec<UnitOp>,
    ) -> Option<(Self, Vec<u64>)> {
        let (x, y) = (self::run(memory, x, from)?, self::run(memory, y, to)?);
        if x.count != y.count || [x.role, y.role].contains(&Role::Absent.word())
        {
            return None;
        }
        let spread = self::passing(y.count, [2, 8], u64::MAX)?;
        let [xr, yr] = [0, 1].map(|k| REGIONS + k * stride(spread));
        let flits = (spread.segment / 8) as u32;
        let main = self::map((x.lane, xr), flits, None, ops, (y.lane, yr));
        let call = Self::of(spread, &[(x, xr)], (y, yr), vec![main]);
        Some((call, vec![x.at, y.at]))
    }

    /// Answers the call of one alternating-run Main over the records `a`,
    /// `b` and `y` in `lane`, the operation `op` of one unit over each pair:
    /// the pair Main of [`Self::pair`] over lanes its records name.
    fn lanes_pair(
        memory: &[u8],
        records: [&[u64]; 3],
        lane: Lane,
        op: UnitOp,
    ) -> Option<(Self, Vec<u64>)> {
        let [a, b, y] = records.map(|it| self::run(memory, it, lane));
        let (a, b, y) = (a?, b?, y?);
        let roles = [a.role, b.role, y.role];
        if a.count != y.count
            || b.count != y.count
            || roles.contains(&Role::Absent.word())
        {
            return None;
        }
        let quantum = 8 * VECTOR_CHUNK;
        let limit = quantum * VECTOR_PAIR_CHUNKS;
        let spread = self::passing(y.count, [3, quantum], limit)?;
        let [ar, br, yr] = [0, 1, 2].map(|k| REGIONS + k * stride(spread));
        let runs = [(a.lane, ar), (b.lane, br)];
        let main = self::runs(spread, runs, op.unit, vec![op], (y.lane, yr))?;
        let call = Self::of(spread, &[(a, ar), (b, br)], (y, yr), vec![main]);
        Some((call, vec![a.at, b.at, y.at]))
    }

    /// Answers the call of the Convert row within BF16 from the input record
    /// `x` into the output record `y` whose unit axis steps whole rows of
    /// `x`, the element transpose the transfer engines move one fragment an
    /// element: the identity products of the DPE over a selection matrix of
    /// the scratch. The rows of `x` along the unit axis of `y`, and along
    /// each axis `y` continues it by where `x` continues their pitch, are the
    /// channel rows; the dense axes of `x` from its unit axis the depth;
    /// those axes in the order of `y`, dense from one row pitch of `y`, the
    /// rows of the product, each selection row a 1 at the element its
    /// digits take; one product a point of the one axis left, the batch.
    /// Nothing where an extent leaves whole flits, a matrix leaves 8-byte
    /// boundaries, the two spans overlap or a span passes the end of memory.
    fn turn(memory: &[u8], x: &[u64], y: &[u64]) -> Option<(Self, Vec<u64>)> {
        let rank = usize::try_from(x[2])
            .ok()
            .filter(|&r| r <= RANK && y[2] == x[2])?;
        if x[1] != Code::Bf16.word()
            || [x[15], y[15]].contains(&Role::Absent.word())
        {
            return None;
        }
        // each axis of an extent past 1: its extent and the element strides
        // of `x` and `y`
        let mut axes = Vec::new();
        for axis in 0..rank {
            let extent = x[3 + axis];
            if extent != y[3 + axis] || x[9 + axis] == 0 || y[9 + axis] == 0 {
                return None;
            }
            if extent > 1 {
                axes.push([extent, x[9 + axis], y[9 + axis]]);
            }
        }
        let reach = |side: usize| {
            (axes.iter()).try_fold(1_u64, |sum, axis| {
                let span = (axis[0] - 1).checked_mul(axis[1 + side])?;
                sum.checked_add(span)
            })
        };
        let [read, write] = [reach(0)?, reach(1)?].map(|elements| 2 * elements);
        let pick = |axes: &mut Vec<[u64; 3]>,
                    test: &dyn Fn(&[u64; 3]) -> bool| {
            let at = axes.iter().position(test)?;
            Some(axes.swap_remove(at))
        };
        // the channel rows: the unit axis of `y`, continued by each axis `y`
        // continues it by where `x` continues the channel pitch
        let [mut columns, down, _] = pick(&mut axes, &|axis| axis[2] == 1)?;
        if down == 1 {
            return None;
        }
        loop {
            let (along, across) = (columns, columns.checked_mul(down)?);
            let test =
                move |axis: &[u64; 3]| axis[2] == along && axis[1] == across;
            let Some([extent, ..]) = pick(&mut axes, &test) else {
                break;
            };
            columns = columns.checked_mul(extent)?;
        }
        // the depth: the unit axis of `x`, continued by each axis whose
        // stride `x` continues
        let unit = pick(&mut axes, &|axis| axis[1] == 1)?;
        let (mut depth, mut lines) = (unit[0], vec![unit]);
        loop {
            let reached = depth;
            let test = move |axis: &[u64; 3]| axis[1] == reached;
            let Some(axis) = pick(&mut axes, &test) else {
                break;
            };
            depth = depth.checked_mul(axis[0])?;
            lines.push(axis);
        }
        // the rows: the depth axes in the order of `y`, dense from the row
        // pitch
        lines.sort_by_key(|axis| axis[2]);
        let pitch = lines[0][2];
        let mut next = pitch;
        for axis in &lines {
            if axis[2] != next {
                return None;
            }
            next = next.checked_mul(axis[0])?;
        }
        let select = match lines[..] {
            [[extent, stride, _]] => [(extent, stride), (1, 0)],
            [[inner, near, _], [outer, far, _]] => {
                [(inner, near), (outer, far)]
            }
            _ => return None,
        };
        // the batch: the one axis left
        let (count, steps) = match axes[..] {
            [] => (1, [0, 0]),
            [[extent, from, to]] => (extent, [2 * from, 2 * to]),
            _ => return None,
        };
        let bounds = [x[0], y[0], 2 * down, 2 * pitch, steps[0], steps[1]];
        let inside = |at: u64, bytes: u64| {
            at.checked_add(bytes)
                .is_some_and(|end| end <= memory.len() as u64)
        };
        let apart = x[0] + read <= y[0] || y[0] + write <= x[0];
        if !bounds.iter().all(|it| it.is_multiple_of(8))
            || !inside(x[0], read)
            || !inside(y[0], write)
            || !apart
        {
            return None;
        }
        let strides = [depth, down, pitch];
        let elements = [Element::Bf16; 3];
        let dims =
            Dims::new(depth, columns, depth, strides, elements, Weights::Rows)?
                .selecting(select);
        let spread = Spread {
            count: 0,
            group: 1,
            segment: 0,
        };
        let output = Record {
            at: y[0],
            lane: Lane::Bf16,
            count: depth * columns,
            role: y[15],
        };
        let mut call = Self::of(spread, &[], (output, 0), vec![]);
        call.product = Some(dims);
        // the left word names `x` as well, at the step of `x`
        call.batch =
            (count > 1).then_some((count, [steps[0], steps[0], steps[1]]));
        Some((call, vec![x[0], x[0], y[0]]))
    }

    /// Answers the call of the Convert row within one encoding from the
    /// input record `x` into the output record `y`: one strided copy on the
    /// transfer engines, the contiguous run of the innermost axes its
    /// fragment and every other axis of an extent past 1 a loop axis with
    /// the byte stride of each side, a broadcast axis a source stride of 0;
    /// the output, where its span leaves gaps, a region the card reads as
    /// well. Nothing where the two spans overlap or the copy passes the axes
    /// of a descriptor.
    fn copy(memory: &[u8], x: &[u64], y: &[u64]) -> Option<(Self, Vec<u64>)> {
        let element = width(x[1])?;
        if [x[15], y[15]].contains(&Role::Absent.word()) {
            return None;
        }
        let (part, [read, write], count) = self::strided(x, y, element)?;
        let inside = |at: u64, bytes: u64| {
            at.checked_add(bytes)
                .is_some_and(|end| end <= memory.len() as u64)
        };
        let apart = x[0] + read <= y[0] || y[0] + write <= x[0];
        if !inside(x[0], read) || !inside(y[0], write) || !apart {
            return None;
        }
        let mut call = Self {
            count: 0,
            group: 1,
            segment: 0,
            inputs: vec![[0, 1, 0, read]],
            output: [1, 1, 0, write],
            mains: Vec::new(),
            fold: None,
            pattern: None,
            product: None,
            take: None,
            attend: None,
            grouped: None,
            pool: None,
            convolve: None,
            compact: None,
            copy: Some(part),
            batch: None,
            expand: None,
            parts: None,
            twin: false,
        };
        if write > count * element {
            call.inputs.push([1, 1, 0, write]);
        }
        Some((call, vec![x[0], y[0]]))
    }

    fn take(
        memory: &[u8],
        records: [&[u64]; 3],
        axis: u64,
        scatter: bool,
    ) -> Option<(Self, Vec<u64>)> {
        let (take, [width, table, data]) =
            Take::read(memory, records, axis, scatter)?;
        let [index, count] = take.indices();
        let [t, i, d] = records.map(|it| it[0]);
        let mut call = Self {
            count: 0,
            group: 1,
            segment: 0,
            inputs: vec![[0, width, 0, table], [1, index, 0, count]],
            output: [2, width, 0, data],
            mains: Vec::new(),
            fold: None,
            pattern: None,
            product: None,
            take: Some(take),
            attend: None,
            grouped: None,
            pool: None,
            convolve: None,
            compact: None,
            copy: None,
            batch: None,
            expand: None,
            parts: None,
            twin: false,
        };
        if !scatter {
            return Some((call, vec![t, i, d]));
        }
        call.inputs.push([2, width, 0, data]);
        call.output = [3, width, 0, table];
        Some((call, vec![t, i, d, t]))
    }

    /// Answers the regions of linear memory the call over the guest
    /// addresses `addresses` names: each input the card reads and the output
    /// it writes, and the residual a normalization writes back.
    pub(crate) fn regions(&self, addresses: &[u64]) -> Vec<(Access, u64, u64)> {
        // a twin call names the regions of each of its two runs, the
        // operand addresses of the second past those of the first
        if self.twin {
            let (first, second) = addresses.split_at(addresses.len() / 2);
            let once = Self {
                twin: false,
                ..self.clone()
            };
            let mut regions = once.regions(first);
            regions.extend(once.regions(second));
            return regions;
        }
        let span = |[word, bytes, _, count]: [u64; 4]| {
            let at = addresses.get(word as usize).copied().unwrap_or(0);
            (at, bytes * count)
        };
        let mut regions: Vec<_> = (self.inputs.iter())
            .map(|&each| span(each))
            .map(|(at, bytes)| (Access::Read, at, bytes))
            .collect();
        let (at, bytes) = span(self.output);
        regions.push((Access::Write, at, bytes));
        if let Some(Fold::Normalize(norm)) = self.fold
            && norm.residual
            && let Some(&residual) = self.inputs.last()
        {
            let (at, bytes) = span(residual);
            regions.push((Access::Write, at, bytes));
        }
        // the positions of a Top K that writes the values as well
        if let Some(Fold::Top(top)) = self.fold
            && top.values.is_some()
            && top.indices.is_some()
            && let Some(&indices) = self.inputs.last()
        {
            let (at, bytes) = span(indices);
            regions.push((Access::Write, at, bytes));
        }
        // the count of a Compact row whose count operand stands
        if let Some(compact) = self.compact
            && let [_, tally] = compact.bytes()
            && tally > 0
            && !compact.answered()
        {
            let at = addresses.get(3).copied().unwrap_or(0);
            regions.push((Access::Write, at, tally));
        }
        // each region of a call in parts spans its operand over every part,
        // the regions in the order of the operand words
        if let Some((count, steps)) = self.parts {
            for (region, step) in regions.iter_mut().zip(steps) {
                region.2 += (count - 1) * step;
            }
        }
        regions
    }

    /// Answers the operand words of each run of the text of the call among
    /// the operand `addresses`: one run over them, one run an image and a
    /// key head of an Attend row, one run a part of a call in parts, each
    /// operand word moved by the bytes of a part of its operand, or the two
    /// runs of a twin call.
    pub(crate) fn runs(&self, addresses: &[u64]) -> Vec<Vec<u64>> {
        match (&self.attend, self.parts) {
            _ if self.twin => {
                let (first, second) = addresses.split_at(addresses.len() / 2);
                vec![first.to_vec(), second.to_vec()]
            }
            (Some(attend), _) => attend.runs(addresses),
            (None, Some((count, steps))) => (0..count)
                .map(|k| {
                    (addresses.iter().zip(steps))
                        .map(|(at, step)| at + k * step)
                        .collect()
                })
                .collect(),
            (None, None) => vec![addresses.to_vec()],
        }
    }

    /// Answers the bytes of the scratch of the call in card memory: the
    /// answer cell of a Compact row whose count answers the call.
    pub(crate) fn scratch(&self) -> u64 {
        match &self.expand {
            Some((_, _, element)) => element * self.count,
            None => match self.compact {
                Some(compact) if compact.answered() => COMPACT_ANSWER,
                _ => self.attend.as_ref().map_or(0, Attend::scratch),
            },
        }
    }

    /// Answers whether the call answers a value from the scratch of its run:
    /// the count of a Compact row.
    pub(crate) fn answers(&self) -> bool {
        self.compact.is_some_and(|compact| compact.answered())
    }

    /// Answers the spread of the walk of the call.
    const fn spread(&self) -> Spread {
        Spread {
            count: self.count,
            group: self.group,
            segment: self.segment,
        }
    }
}

/// Answers the strided copy from the operand words `x` into `y` of one
/// rank, elements of `element` bytes: the contiguous run of the innermost
/// axes its fragment and every other axis of an extent past 1 a loop axis
/// with the byte stride of each side, a broadcast axis a source stride of 0;
/// the bytes each side spans and the count of elements; nothing where the
/// copy passes the axes of a descriptor.
fn strided(
    x: &[u64],
    y: &[u64],
    element: u64,
) -> Option<(Part, [u64; 2], u64)> {
    let rank = usize::try_from(x[2])
        .ok()
        .filter(|&r| r <= RANK && y[2] == x[2])?;
    // the axes of an extent past 1, innermost first, each merged into
    // the axis inside it where both sides continue its stride
    let mut axes: Vec<(u64, u64, u64)> = Vec::new();
    for axis in (0..rank).rev() {
        let extent = x[3 + axis];
        if extent != y[3 + axis] {
            return None;
        }
        if extent == 1 {
            continue;
        }
        let bytes = |stride: u64| {
            (stride.checked_mul(element)).filter(|&b| b <= u64::from(u32::MAX))
        };
        let (from, to) = (bytes(x[9 + axis])?, bytes(y[9 + axis])?);
        match axes.last_mut() {
            Some(inner)
                if from == inner.0 * inner.1 && to == inner.0 * inner.2 =>
            {
                inner.0 *= extent;
            }
            _ => axes.push((extent, from, to)),
        }
    }
    let count = axes.iter().map(|axis| axis.0).product::<u64>();
    let (fragment, loops) = match axes.first() {
        Some(&(limit, from, to)) if from == element && to == element => {
            let run = limit * element;
            let fragment = if run <= FRAGMENT_BYTES {
                run
            } else {
                fragment(run)
            };
            let runs = (run > fragment).then_some((
                run / fragment,
                fragment,
                fragment,
            ));
            (
                fragment,
                runs.into_iter().chain(axes[1..].to_vec()).collect(),
            )
        }
        _ => (element, axes),
    };
    let limits = loops.iter().all(|axis| axis.0 <= u64::from(u16::MAX));
    if count == 0 || loops.len() >= AXES || !limits {
        return None;
    }
    let span = |side: usize| {
        let reach = loops
            .iter()
            .map(|axis| (axis.0 - 1) * [axis.1, axis.2][side]);
        fragment + reach.sum::<u64>()
    };
    let spans = [span(0), span(1)];
    let part = Part {
        source: 0,
        destination: 0,
        fragment,
        axes: loops,
    };
    Some((part, spans, count))
}

/// Answers the operand words `it` with each axis of stride 0 at extent 1:
/// a broadcast axis by its stride reads as one by its extent.
fn held(it: &[u64]) -> [u64; OPERAND_WORDS] {
    let mut words = [0; OPERAND_WORDS];
    words.copy_from_slice(&it[..OPERAND_WORDS]);
    for axis in 0..RANK {
        if words[9 + axis] == 0 {
            words[3 + axis] = 1;
        }
    }
    words
}

/// Answers the spread of `count` elements over the slices dealt over the
/// fused PEs, `regions` regions a slice in whole `quantum`s of up to
/// `limit` elements a segment: one pass where the elements fit, else the
/// widest pass over every slice, the passes walking the elements in turn.
fn passing(
    count: u64,
    [regions, quantum]: [u64; 2],
    limit: u64,
) -> Option<Spread> {
    let spread = within(count, regions, quantum, DEALT_SLICES).ok();
    if let Some(spread) = spread.filter(|it| it.segment <= limit) {
        return Some(spread);
    }
    let room = (VECTOR_SRAM - REGIONS) / regions / 256 * 256 / 4;
    let segment = room.min(limit) / quantum * quantum;
    (segment > 0).then_some(Spread {
        count,
        group: DEALT_SLICES,
        segment,
    })
}

/// Answers the elements of the slot of a Scan row of `width` elements: the
/// row behind the identity over its largest shift (at least 8), a power of
/// two.
pub(super) const fn slot(width: u64) -> u64 {
    let prefix = 1 << (width - 1).ilog2();
    let prefix = if prefix < 8 { 8 } else { prefix };
    (prefix + width).next_power_of_two()
}

/// Answers the spread of one softmax row of `count` elements over a group of
/// slices of the lead PE, as the official softmax reduction folds a row past
/// one slice over its group: the least power of two whose segment, whole
/// flits, stays within the columns the statistics Mains of a slice fold.
fn wide(count: u64) -> Option<Spread> {
    let groups = (0..=SLICES_PE.ilog2()).map(|log| 1 << log);
    groups.into_iter().find_map(|group| {
        let segment = count.div_ceil(group).next_multiple_of(8);
        (segment <= ROW_COLUMNS).then_some(Spread {
            count,
            group,
            segment,
        })
    })
}

/// Answers the slices of the group that holds one of `rows` rows of `width`
/// columns, as the official Normalize spreads its rows: the widest power of
/// two up to the slices of a PE whose rows all take groups of their own over
/// the fused PEs at once, slice `m` of a group holding columns `[m·W/G,
/// (m+1)·W/G)`, each segment whole flits; a wider group where the segment
/// passes the columns the statistics Mains of a slice fold.
fn columns(rows: u64, width: u64) -> Option<u64> {
    let groups = (0..=SLICES_PE.ilog2()).map(|log| 1 << log);
    let whole = |&group: &u64| width.is_multiple_of(8 * group);
    let mut fitting = groups.clone().filter(whole);
    let widest = fitting.rfind(|&group| rows * group <= DEALT_SLICES);
    let least = groups
        .filter(whole)
        .find(|&group| width / group <= ROW_COLUMNS)?;
    Some(widest.unwrap_or(1).max(least))
}

/// Answers the record of the operand words `record` over `memory`: a plain
/// lane, every element in one dense row-major run inside linear memory from
/// an 8-byte boundary, the run the vector unit fetches; nothing for every
/// other operand.
fn record(memory: &[u8], record: &[u64]) -> Option<Record> {
    self::run(memory, record, self::lane(record[1])?)
}

/// Answers the values of the integer operand of the operand words `record`
/// over `memory`: 32-bit or 64-bit integers, every element in one dense
/// row-major run, each value at 0 or past it.
fn integers(memory: &[u8], record: &[u64]) -> Option<Vec<u64>> {
    let bytes = match Code::of(record[1])? {
        Code::I32 => 4,
        Code::I64 => 8,
        _ => return None,
    };
    let it = self::run(memory, record, Lane::I32)?;
    let at = usize::try_from(it.at).ok()?;
    let span = memory.get(at..at + bytes * it.count as usize)?;
    (span.chunks_exact(bytes))
        .map(|word| {
            let mut wide = [0; 8];
            wide[..bytes].copy_from_slice(word);
            let value = i64::from_le_bytes(wide);
            let value = if bytes == 4 {
                value as i32 as i64
            } else {
                value
            };
            u64::try_from(value).ok()
        })
        .collect()
}

/// Answers the lane of the condition encoding word `encoding` of a
/// selection: the plain FP32 lanes and the 32-bit and 8-bit integer and
/// truth lanes the fetch widens, each compared with 0.
pub(super) fn condition(encoding: u64) -> Option<Lane> {
    match Code::of(encoding) {
        Some(Code::I32) => Some(Lane::I32),
        Some(Code::I8 | Code::U8) => Some(Lane::I8),
        _ if encoding == ENCODING_TRUTH => Some(Lane::I8),
        _ => self::lane(encoding).filter(|&lane| lane == Lane::F32),
    }
}

/// Answers the record of the operand words `record` in `lane` over
/// `memory`: every element in one dense row-major run inside linear memory
/// from an 8-byte boundary; nothing for every other operand.
fn run(memory: &[u8], record: &[u64], lane: Lane) -> Option<Record> {
    let rank = usize::try_from(record[2]).ok().filter(|&r| r <= RANK)?;
    let mut count = 1_u64;
    for axis in (0..rank).rev() {
        let extent = record[3 + axis];
        if extent != 1 && record[9 + axis] != count {
            return None;
        }
        count = count.checked_mul(extent)?;
    }
    let at = record[0];
    let end = count
        .checked_mul(lane.bytes())
        .and_then(|n| at.checked_add(n));
    let inside = end.is_some_and(|end| end <= memory.len() as u64);
    (inside && count > 0 && at.is_multiple_of(8)).then_some(Record {
        at,
        lane,
        count,
        role: record[15],
    })
}

/// Answers the move of the one row of invocation word `word` into the
/// region at `at` of every slice of the group of `spread`, a row over
/// `columns` slices: slice `m` of each row's slices takes segment `m` of the
/// row, and the source stride of the row axis is zero.
fn shared(
    spread: Spread,
    size: u64,
    word: usize,
    at: u64,
    columns: u64,
) -> Walk {
    let bytes = size * spread.segment;
    let f = piece(bytes);
    let mut axes = vec![(1, f, f), (bytes / f, f, f)];
    if columns > 1 {
        axes.push((columns, bytes, SLICE_STRIDE));
    }
    axes.push((spread.group / columns, 0, columns * SLICE_STRIDE));
    Walk {
        from: Place::Word(word, 0),
        to: Place::Slice(at),
        axes,
    }
}

/// Answers the units of the Map Single operation `op` over the scalars `a`
/// and `b`: the reader of the ring of the stream's own flits where the
/// operation reads the input twice, and the unit operations in route order;
/// nothing for an operation the vector unit composes past one Main.
fn unary_ops(op: u64, a: f32, b: f32) -> Option<(Option<Unit>, Vec<UnitOp>)> {
    let stream = VECTOR_STREAM_FIRST;
    let operand = VECTOR_OPERAND_FIRST;
    let fpu = |function: Function| self::alone(Unit::Fpu, function as u64);
    let exp = || self::alone(Unit::Exp, Unit::Exp.code());
    let one = |unit: Unit, value| self::with(unit, unit.code(), stream, value);
    let divide =
        |order, value| self::with(Unit::Div, Unit::Div.code(), order, value);
    let square = || (Some(Unit::Mul0), vec![self::ringed(Unit::Mul0, 1)]);
    Some(match op {
        0 => (None, vec![]),
        1 => (None, vec![one(Unit::Mul0, -1.0)]),
        2 => {
            let and = Unit::And;
            let mut op = self::with(and, and.code(), stream, 0.0);
            op.scalars[0] = 0x7fff_ffff;
            (None, vec![op])
        }
        3 => (None, vec![exp()]),
        4 => (None, vec![one(Unit::Mul0, LN_2), exp()]),
        6 => (None, vec![fpu(Function::Log)]),
        7 => (None, vec![fpu(Function::Log), one(Unit::Mul0, LOG2_E)]),
        9 => (None, vec![fpu(Function::Sqrt)]),
        10 => (None, vec![fpu(Function::Sqrt), divide(operand, 1.0)]),
        11 => (None, vec![divide(operand, 1.0)]),
        12 => (None, vec![fpu(Function::Sigmoid)]),
        13 if a == 0.0 || a == 1.0 => (
            Some(Unit::Mul0),
            vec![fpu(Function::Sigmoid), self::ringed(Unit::Mul0, 1)],
        ),
        13 => (
            Some(Unit::Mul1),
            vec![
                one(Unit::Mul0, a),
                fpu(Function::Sigmoid),
                self::ringed(Unit::Mul1, 1),
            ],
        ),
        14 => (None, vec![fpu(Function::Tanh)]),
        UNARY_SIN => (None, vec![fpu(Function::Sin)]),
        UNARY_COS => (None, vec![fpu(Function::Cos)]),
        15 => (None, vec![fpu(Function::Erf)]),
        16 => (
            Some(Unit::Mul1),
            vec![
                one(Unit::Mul0, FRAC_1_SQRT_2),
                fpu(Function::Erf),
                self::with(Unit::Fma, Arith::Add as u64, stream, 1.0),
                self::ringed(Unit::Mul1, 1),
                divide(stream, 2.0),
            ],
        ),
        18 => (None, vec![one(Unit::ClipMax, 0.0)]),
        22 => (
            None,
            vec![
                divide(stream, 6.0),
                one(Unit::ClipAdd, 0.5),
                one(Unit::ClipMax, 0.0),
                one(Unit::ClipMin, 1.0),
            ],
        ),
        32 if a == 2.0 => square(),
        32 if a == 1.0 => (None, vec![]),
        32 if a == 0.5 => (None, vec![fpu(Function::Sqrt)]),
        32 if a == -0.5 => {
            (None, vec![fpu(Function::Sqrt), divide(operand, 1.0)])
        }
        32 if a == -1.0 => (None, vec![divide(operand, 1.0)]),
        32 if a.fract() != 0.0 => {
            (None, vec![fpu(Function::Log), one(Unit::Mul0, a), exp()])
        }
        33 => {
            let mut ops = Vec::new();
            if !a.is_nan() {
                ops.push(one(Unit::ClipMax, a));
            }
            if !b.is_nan() {
                ops.push(one(Unit::ClipMin, b));
            }
            (None, ops)
        }
        34 => (
            None,
            vec![
                one(Unit::Mul0, a),
                self::with(Unit::Fma, Arith::Add as u64, stream, b),
            ],
        ),
        37 => square(),
        _ => return None,
    })
}

/// Answers the text of `call`, the guest address of its first operand in
/// invocation word `words`.
pub(crate) fn text(call: &Call, words: usize) -> Result<Text> {
    let mut schedule = Schedule::default();
    if let Some(part) = &call.copy {
        schedule.copied(words, part);
        return schedule.finish();
    }
    if let Some(take) = &call.take {
        schedule.take(words, take);
        return schedule.finish();
    }
    if let Some(attend) = &call.attend {
        schedule.attend(words, attend)?;
        return schedule.finish();
    }
    if let Some(grouped) = &call.grouped {
        schedule.grouped(words, grouped)?;
        return schedule.finish();
    }
    if let Some(pool) = &call.pool {
        schedule.pool(words, pool);
        return schedule.finish();
    }
    if let Some(convolve) = &call.convolve {
        schedule.convolve(words, convolve)?;
        return schedule.finish();
    }
    if let Some(compact) = &call.compact {
        schedule.compact(words, compact);
        return schedule.finish();
    }
    schedule.prelude();
    let spread = call.spread();
    if let Some(fold) = call.fold {
        schedule.rows(words, spread, fold, words + 1);
        return schedule.finish();
    }
    if let Some(element) = call.pattern {
        schedule.pattern(words, element, 4 * call.count);
        return schedule.finish();
    }
    let place = |[word, bytes, region, _]: [u64; 4]| {
        (words + word as usize, bytes, region)
    };
    let mut inputs: Vec<_> = call.inputs.iter().map(|&it| place(it)).collect();
    // the scratch address rides past the operand words of the call
    let scratch = words + call.inputs.len() + 1;
    let mut expanded = None;
    if let Some((slot, part, element)) = &call.expand {
        schedule.expand(words + slot, scratch, part);
        inputs[*slot].1 = *element;
        expanded = Some(words + slot);
    }
    // each pass walks the slices of the spread over the next elements
    let span = spread.group * spread.segment;
    let mut origin = 0;
    while origin < spread.count {
        let count = (spread.count - origin).min(span);
        let pass = Spread { count, ..spread };
        schedule.moves(scratch, pass, &inputs, [origin, 1], expanded);
        for main in &call.mains {
            let image = Main::lane(main);
            match main.operand {
                Source::Runs { .. } => schedule.branch(&image, &[]),
                Source::None | Source::Ring { .. } => {
                    schedule.main(&image, Form::Vector, &[]);
                }
            }
        }
        let output = [place(call.output)];
        schedule.moves(scratch, pass, &output, [origin, 0], None);
        origin += span;
    }
    schedule.finish()
}

impl Schedule<'_> {
    /// Writes the strided copy `part` from the input of invocation word
    /// `input` into the output of the word past it: one part an engine of
    /// the fused PEs along its longest axis, all on tag 0.
    fn copied(&mut self, input: usize, part: &Part) {
        self.spread(input, Place::Word(input + 1, 0), input, part);
    }

    /// Writes the strided copy `part` of the operand of invocation word
    /// `input` into the scratch of invocation word `scratch`, as
    /// [`Self::copied`] writes a copy.
    fn expand(&mut self, input: usize, scratch: usize, part: &Part) {
        self.spread(input, Place::Scratch(0), scratch, part);
    }

    /// Writes the strided copy `part` from the operand of invocation word
    /// `input` into `to`: one part an engine of the fused PEs along its
    /// longest axis, all on tag 0.
    fn spread(&mut self, input: usize, to: Place, scratch: usize, part: &Part) {
        let parts = part.clone().split(CELLS_DMA as u64);
        let walks = parts.into_iter().map(|part| {
            let run = (1, part.fragment, part.fragment);
            Some(Walk {
                from: Place::Word(input, part.source),
                to: to.offset(part.destination),
                axes: once(run).chain(part.axes).collect(),
            })
        });
        self.walks(scratch, walks, 0);
        self.wait(0);
    }

    /// Writes the transfers of the constant fill of `bytes` bytes of the
    /// output of invocation word `output` from the pattern of 4 KiB of
    /// `element`: whole patterns along one axis whose source stride is 0,
    /// then the rest from the head of the pattern, each on a tag of its own.
    fn pattern(&mut self, output: usize, element: u32, bytes: u64) {
        let pattern: Vec<u8> = (0..PATTERN_BYTES / 4)
            .flat_map(|_| element.to_le_bytes())
            .collect();
        let block = self.block(&pattern);
        let whole = bytes / PATTERN_BYTES * PATTERN_BYTES;
        let rest = bytes - whole;
        let mut tag = 0;
        let mut walk = |at: u64, axes: Vec<(u64, u64, u64)>| {
            let walk = Walk {
                from: Place::Block(block),
                to: Place::Word(output, at),
                axes,
            };
            self.walks(output, [Some(walk), None, None, None].into_iter(), tag);
            tag += 1;
        };
        if whole > 0 {
            let f = PATTERN_BYTES;
            walk(0, vec![(1, f, f), (whole / f, 0, f)]);
        }
        if rest > 0 {
            walk(whole, vec![(1, rest, rest)]);
        }
        self.settle(0..tag);
    }

    /// Writes the fold `fold` of each row of the input region of the slices
    /// of `spread`, a row a slice, and moves its answers into the output of
    /// invocation word `output`.
    fn rows(
        &mut self,
        words: usize,
        spread: Spread,
        fold: Fold,
        output: usize,
    ) {
        let input = words;
        let one = Spread { group: 1, ..spread };
        let width = spread.count / spread.group;
        let blocks = (0..spread.group).step_by(DEALT_SLICES as usize);
        let blocks = blocks.map(|first| {
            let rows = (spread.group - first).min(DEALT_SLICES);
            let count = rows * width;
            (
                first,
                Spread {
                    count,
                    group: rows,
                    ..spread
                },
            )
        });
        match fold {
            Fold::Softmax => {
                for (first, part) in blocks {
                    let inputs = &[input];
                    let origin = first * width;
                    self.inward_at(words, part, inputs, NEG_INFINITY, origin);
                    self.softmax(one, Lane::F32);
                    let region = REGIONS + stride(part);
                    self.land_at(words, part, output, region, origin, 4);
                }
            }
            Fold::Spread => {
                self.inward(words, spread, &[input], NEG_INFINITY, true);
                self.softmax(spread, Lane::F32);
                self.land(words, spread, output, REGIONS + stride(spread));
            }
            Fold::Normalize(norm) => {
                for (first, part) in blocks {
                    self.normalize(words, part, norm, first);
                }
            }
            Fold::Top(top) => self.top(words, spread, top),
            Fold::Rows(lane, width) => {
                let pad = match lane {
                    Lane::Bf16 => 0xff80_ff80,
                    _ => NEG_INFINITY,
                };
                let fill: Vec<u8> = (0..PATTERN_BYTES / 4)
                    .flat_map(|_| u32::to_le_bytes(pad))
                    .collect();
                let fill = self.block(&fill);
                for (first, part) in blocks {
                    let places = [output, fill];
                    self.padded(words, part, (lane, width), first, places);
                }
            }
            Fold::Statistic(statistic) => {
                for (first, part) in blocks {
                    self.statistic(words, part, statistic, first);
                }
            }
            Fold::Scaled(scaled) => {
                for (first, part) in blocks {
                    self.scaled(words, part, scaled, first);
                }
            }
            Fold::Rotate(rotation) => {
                for (first, part) in blocks {
                    self.rotate(words, part, rotation, first);
                }
            }
            Fold::Quantize(stride) => self.quantize(words, spread, stride),
            Fold::Scan(running) => self.scan(words, spread, running),
            Fold::Sum | Fold::Largest => {
                let (op, pad) = match fold {
                    Fold::Largest => (Reduction::FloatMax, NEG_INFINITY),
                    _ => (Reduction::FloatAdd, 0),
                };
                self.inward(words, spread, &[input], pad, false);
                let zeros = self.block(&[0; PATTERN_BYTES as usize]);
                let walk = Walk {
                    from: Place::Block(zeros),
                    to: Place::Slice(ZERO),
                    axes: vec![(1, 32, 32), (spread.group, 0, SLICE_STRIDE)],
                };
                self.walks(
                    words,
                    [Some(walk), None, None, None].into_iter(),
                    0,
                );
                self.wait(0);
                let mut reduce = Main::new(Route::File);
                reduce.fetch_run(REGIONS, spread.segment / 8);
                reduce.reduce(op, spread.segment / 4, 1, pad);
                self.file(&reduce, 0);
                let mut statistic = Main::new(Route::Commit);
                statistic.fetch_run(ZERO, 1);
                statistic.chain(&[Fp::Fma]);
                statistic.mode(Fp::Fma.at(), vector::file(1));
                statistic.per_lane(0, Module::Fma, 0, 1);
                statistic.commit_run(OUT, 1);
                self.main(&statistic, Form::Vector, &[]);
                let walk = Walk {
                    from: Place::Slice(OUT),
                    to: Place::Word(output, 0),
                    axes: vec![(1, 4, 4), (spread.group, SLICE_STRIDE, 4)],
                };
                self.walks(
                    words,
                    [Some(walk), None, None, None].into_iter(),
                    0,
                );
                self.wait(0);
            }
        }
    }

    /// Writes the passes of the Top K row `top` over each row of the slices
    /// of `spread` (a row a slice) in the composition of the official
    /// selection: the rows, the zero flit and the integer and FP32 column
    /// labels into each slice, the negated rows for the smallest, then per
    /// pass the largest value into register row 0 (FloatMax fold), the
    /// distance `d = max − v` (Mul0 by −1, FMA AddF of the row value), the
    /// label keys (the sentinel past the row where `d > 0` by Logic AND under
    /// Branch Greater, Logic OR of the labels by the alternating run), the
    /// first column into register row 1 (IntMin fold), the value (FMA AddF,
    /// Mul0 by −1 for the smallest) and the position (Logic OR) into flit
    /// `r` of the value and the position runs, and the removal of the cell
    /// ahead of the next pass (the FP32 label keys, their least into register
    /// row 2, `e = key − least` by FMA SubF, the lowest finite value at the
    /// cell by Logic AND of FLT_MAX where `e > 0` and FMA AddF of the floor,
    /// added to the row by the alternating run on Clip Add); lane 0 of flit
    /// `r` of each slice moves into column `r` of its row of each output.
    fn top(&mut self, words: usize, spread: Spread, top: Top) {
        let (width, flits) = (spread.segment, spread.segment / 8);
        let size = 4 * width.next_multiple_of(8 * VECTOR_CHUNK);
        let region = |k: u64| REGIONS + k * size;
        let [xr, dr, sr, kr, lr, fr, v0, pr] =
            [0, 1, 2, 3, 4, 5, 6, 7].map(region);
        let (ov, oi) = (region(8), region(8) + 32 * top.k);
        let chunks = flits.div_ceil(VECTOR_CHUNK);
        let greater = u64::from(vector::compare_word(true, 3));
        self.inward(words, spread, &[words], NEG_INFINITY, false);
        let span = (width + 1).next_power_of_two();
        let labels: Vec<u8> =
            (0..width as u32).flat_map(u32::to_le_bytes).collect();
        let floats: Vec<u8> = (0..width)
            .flat_map(|j| ((span + j) as f32).to_bits().to_le_bytes())
            .collect();
        let zeros = self.block(&[0; PATTERN_BYTES as usize]);
        let mut walks = vec![Walk {
            from: Place::Block(zeros),
            to: Place::Slice(ZERO),
            axes: vec![(1, 32, 32), (spread.group, 0, SLICE_STRIDE)],
        }];
        let f = fragment(4 * width);
        for (bytes, at) in [(labels, lr), (floats, fr)] {
            let block = self.block(&bytes);
            walks.push(Walk {
                from: Place::Block(block),
                to: Place::Slice(at),
                axes: vec![
                    (1, f, f),
                    (4 * width / f, f, f),
                    (spread.group, 0, SLICE_STRIDE),
                ],
            });
        }
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
        let negate = vector::scalar(Unit::Mul0.code(), VECTOR_STREAM_FIRST);
        let minus = (-1.0_f32).to_bits();
        let (mut current, mut other) = (xr, v0);
        if !top.largest {
            let mut flip = Main::new(Route::Commit);
            flip.fetch_run(xr, flits);
            flip.chain(&[Fp::Mul0]);
            flip.unit(Fp::Mul0.at(), negate, minus);
            flip.commit_run(v0, flits);
            self.main(&flip, Form::Vector, &[]);
            (current, other) = (v0, xr);
        }
        let fold = |source: u64, op: Reduction, seed: u32| {
            let mut fold = Main::new(Route::File);
            fold.fetch_run(source, flits);
            fold.reduce(op, width / 4, 1, seed);
            fold
        };
        // the label keys of `labels` with `sentinel` where `d > 0`
        let keys = |schedule: &mut Self, sentinel: u32, labels: u64| {
            let mut mark = Main::new(Route::Commit);
            mark.fetch_run(dr, flits);
            mark.logic(&[Logic::And]);
            mark.unit(VECTOR_AND, VECTOR_MARK, sentinel);
            mark.commit_run(sr, flits);
            schedule.branch_word(&mark, &[], greater);
            let (first, second) = (sr.min(labels), sr.max(labels));
            let or = Main::pair(Pair::Or, first, second, kr, chunks, 0);
            schedule.branch(&or, &[]);
        };
        for round in 0..top.k {
            self.file(&fold(current, Reduction::FloatMax, NEG_INFINITY), 0);
            let mut distance = Main::new(Route::Commit);
            distance.fetch_run(current, flits);
            distance.chain(&[Fp::Mul0, Fp::Fma]);
            distance.unit(Fp::Mul0.at(), negate, minus);
            distance.mode(Fp::Fma.at(), vector::file(Arith::Add as u64));
            distance.per_row(0, Module::Fma, 0, flits, 1);
            distance.commit_run(dr, flits);
            self.main(&distance, Form::Vector, &[]);
            keys(self, width as u32, lr);
            self.file(&fold(kr, Reduction::IntMin, i32::MAX as u32), 1);
            if top.values.is_some() {
                let mut value = Main::new(Route::Commit);
                value.fetch_run(ZERO, 1);
                if top.largest {
                    value.chain(&[Fp::Fma]);
                } else {
                    value.chain(&[Fp::Fma, Fp::Mul0]);
                    value.unit(Fp::Mul0.at(), negate, minus);
                }
                value.mode(Fp::Fma.at(), vector::file(Arith::Add as u64));
                value.per_lane(0, Module::Fma, 0, 1);
                value.commit_run(ov + 32 * round, 1);
                self.main(&value, Form::Vector, &[]);
            }
            if top.indices.is_some() {
                let mut index = Main::new(Route::Commit);
                index.fetch_run(ZERO, 1);
                index.logic(&[Logic::Or]);
                index.mode(VECTOR_OR, vector::file(1));
                index.reader(0, Module::Or, 0x26, 32, &[(1, 32)]);
                index.commit_run(oi + 32 * round, 1);
                self.main(&index, Form::Vector, &[]);
            }
            if round + 1 == top.k {
                break;
            }
            keys(self, ((2 * span - 1) as f32).to_bits(), fr);
            self.file(&fold(kr, Reduction::IntMin, i32::MAX as u32), 2);
            let mut excess = Main::new(Route::Commit);
            excess.fetch_run(kr, flits);
            excess.chain(&[Fp::Fma]);
            excess.mode(Fp::Fma.at(), vector::file(Arith::Sub as u64));
            excess.per_row(0, Module::Fma, 64, flits, 1);
            excess.commit_run(dr, flits);
            self.main(&excess, Form::Vector, &[]);
            let mut removal = Main::new(Route::Commit);
            removal.fetch_run(dr, flits);
            removal.logic(&[Logic::And]);
            removal.unit(VECTOR_AND, VECTOR_MARK, VECTOR_FLOOR & 0x7fff_ffff);
            removal.chain(&[Fp::Fma]);
            let add = vector::scalar(Arith::Add as u64, VECTOR_STREAM_FIRST);
            removal.unit(Fp::Fma.at(), add, VECTOR_FLOOR);
            removal.commit_run(pr, flits);
            self.branch_word(&removal, &[], greater);
            let (first, second) = (current.min(pr), current.max(pr));
            let sum = Main::pair(Pair::Add, first, second, other, chunks, 0);
            self.branch(&sum, &[]);
            ::core::mem::swap(&mut current, &mut other);
        }
        // lane 0 of flit r of each slice into column r of its row
        let mut walks = Vec::new();
        for (word, at) in [(top.values, ov), (top.indices, oi)] {
            let Some(word) = word else { continue };
            walks.push(Walk {
                from: Place::Slice(at),
                to: Place::Word(words + word, 0),
                axes: vec![
                    (1, 4, 4),
                    (top.k, 32, 4),
                    (spread.group, SLICE_STRIDE, 4 * top.k),
                ],
            });
        }
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
    }

    /// Writes the normalization `norm` of each row of the slices of `spread`
    /// (a row a group of `norm.columns` slices, a segment a slice) in the
    /// composition of the supplied RMS Mains: the residual sum by the
    /// alternating run on Clip Add, written back; for Layer statistics the
    /// mean into register row 0 and the centred row (FMA SubF of the row's
    /// register value); the mean square (Mul0 of the stream by itself, the
    /// row fold, the divider by the width, Clip Add of epsilon over the
    /// group on every slice, the VRU fold of the group) into one 8-byte cell
    /// (`0x8e40`); its reciprocal root (FPU square root, divider of 1.0) into
    /// the register file (`0x9468`); the gain and the shift into register
    /// rows, segment `m` into slice `m` of each group; then each element
    /// times the row's reciprocal root by Mul0, times the gain by Mul1 and
    /// plus the shift by FMA (`0x9990`).
    fn normalize(
        &mut self,
        words: usize,
        spread: Spread,
        norm: Norm,
        first: u64,
    ) {
        let segment = spread.segment.next_multiple_of(8 * VECTOR_CHUNK);
        let pad = Spread { segment, ..spread };
        let region = |k: u64| REGIONS + k * stride(pad);
        let [xr, rr, sr, gr, br, cr, yr] = [0, 1, 2, 3, 4, 5, 6].map(region);
        let (width, flits) = (spread.segment, spread.segment / 8);
        let mut next = words;
        let mut take = || {
            next += 1;
            next - 1
        };
        let x = take();
        let gain = norm.gain.map(|stride| (take(), stride));
        let shift = norm.shift.map(|stride| (take(), stride));
        let residual = norm.residual.then(&mut take);
        let y = take();
        let origin = first * width;
        let (lane, size) = (norm.lane, norm.lane.bytes());
        let mut walks = dealt(spread, size, x, xr, true, origin);
        if let Some(word) = residual {
            walks.extend(dealt(spread, size, word, rr, true, origin));
        }
        let mut shared = Vec::new();
        for (operand, at) in [(gain, gr), (shift, br)] {
            match operand {
                Some((word, 0)) => shared.push((word, at)),
                Some((word, _)) => {
                    walks.extend(dealt(spread, size, word, at, true, origin))
                }
                None => {}
            }
        }
        let tags = (walks.len() + shared.len()) as u8;
        let mut tag = 0;
        for walks in walks {
            self.walks(words, walks.into_iter(), tag);
            tag += 1;
        }
        for (word, at) in shared {
            self.deal(words, spread.group, tag, |_, rows| {
                self::shared(
                    Spread {
                        group: rows,
                        ..spread
                    },
                    size,
                    word,
                    at,
                    norm.columns,
                )
            });
            tag += 1;
        }
        self.settle(0..tags);
        let mut source = xr;
        if let Some(word) = residual {
            let add = Unit::ClipAdd;
            let clip = self::paired(add, add.code(), VECTOR_OPERAND_FIRST);
            let runs = [(lane, xr), (lane, rr)];
            let target = (lane, sr);
            if let Some(main) = self::runs(pad, runs, add, vec![clip], target) {
                self.branch(&Main::lane(&main), &[]);
            }
            self.land_at(words, spread, word, sr, origin, size);
            source = sr;
        }
        let accesses = width / 4;
        let divide = scalar(Unit::Div.code(), VECTOR_STREAM_FIRST);
        let divisor = ((width * norm.columns) as f32).to_bits();
        let log = norm.columns.ilog2() as u8;
        let epsilon = f32::from_bits(norm.epsilon) / norm.columns as f32;
        let mut scaled = source;
        let at = if norm.layer {
            let mut mean = Main::new(Route::File);
            mean.fetch_lane(source, flits, lane);
            mean.reduce(Reduction::FloatAdd, accesses, 1, 0);
            mean.group(Reduction::FloatAdd, log);
            mean.unit(VECTOR_DIV, divide, divisor);
            self.file(&mean, 0);
            let mut centred = Main::new(Route::Commit);
            centred.fetch_lane(source, flits, lane);
            centred.chain(&[Fp::Fma]);
            centred.mode(Fp::Fma.at(), vector::file(Arith::Sub as u64));
            centred.per_row(0, Module::Fma, 0, flits, 1);
            centred.commit_run(cr, flits);
            self.main(&centred, Form::Vector, &[]);
            scaled = cr;
            1
        } else {
            0
        };
        // the centred rows stand in FP32, the others in the lane of the row
        let held_lane = if scaled == source { lane } else { Lane::F32 };
        let mut square = Main::new(Route::Commit);
        square.fetch_lane(scaled, flits, held_lane);
        square.chain(&[Fp::Mul0]);
        let both = scalar(Unit::Mul0.code(), VECTOR_STREAM_BOTH);
        square.unit(Fp::Mul0.at(), both, 0);
        square.reduce(Reduction::FloatAdd, accesses, 1, 0);
        square.group(Reduction::FloatAdd, log);
        square.unit(VECTOR_DIV, divide, divisor);
        square.offset(epsilon.to_bits());
        square.cells(OUT, 1);
        self.main(&square, Form::Vector, &[]);
        let mut inverse = Main::new(Route::File);
        inverse.fetch_cells(OUT, 1);
        inverse.chain(&[Fp::Fpu]);
        let root = scalar(Function::Sqrt as u64, VECTOR_STREAM_FIRST);
        inverse.unit(Fp::Fpu.at(), root, 0);
        let over = scalar(Unit::Div.code(), VECTOR_OPERAND_FIRST);
        inverse.unit(VECTOR_DIV, over, 1.0_f32.to_bits());
        self.file(&inverse, at);
        // a gain and a shift the register file holds ride the product as
        // lane operands; wider rows take them by alternating runs
        let held = [gain.is_some(), shift.is_some()];
        let rows = held.into_iter().filter(|it| *it).count() as u64;
        let wide = VECTOR_FILE_RUNS + rows * flits > VECTOR_PAIR_ROWS;
        let mut row = VECTOR_FILE_RUNS;
        let mut held = [None; 2];
        let runs = [(gain.is_some(), gr), (shift.is_some(), br)];
        for (k, (present, at)) in runs.into_iter().enumerate() {
            if !present || wide {
                continue;
            }
            let mut fill = Main::new(Route::File);
            fill.fetch_lane(at, flits, lane);
            if k == 0 && norm.offset {
                fill.chain(&[Fp::Fma]);
                let add = scalar(Arith::Add as u64, VECTOR_STREAM_FIRST);
                fill.unit(Fp::Fma.at(), add, 1.0_f32.to_bits());
            }
            fill.join();
            self.file_rows(&fill, row, flits);
            held[k] = Some(row);
            row += flits;
        }
        let mut product = Main::new(Route::Commit);
        product.fetch_lane(scaled, flits, held_lane);
        let mut chain = vec![Fp::Mul0];
        product.mode(Fp::Mul0.at(), vector::file(Unit::Mul0.code()));
        product.per_row(0, Module::Mul0, 32 * at, flits, 1);
        if let Some(row) = held[0] {
            chain.push(Fp::Mul1);
            product.mode(Fp::Mul1.at(), vector::file(Unit::Mul1.code()));
            product.per_lane(1, Module::Mul1, 32 * row, flits);
        }
        if let Some(row) = held[1] {
            chain.push(Fp::Fma);
            product.mode(Fp::Fma.at(), vector::file(Arith::Add as u64));
            product.per_lane(2, Module::Fma, 32 * row, flits);
        }
        product.chain(&chain);
        product.commit_lane(yr, flits, lane);
        self.main(&product, Form::Vector, &[]);
        let mut last = yr;
        if wide && gain.is_some() {
            let mut factor = gr;
            if norm.offset {
                let mut fill = Main::new(Route::Commit);
                fill.fetch_lane(gr, flits, lane);
                fill.chain(&[Fp::Fma]);
                let add = scalar(Arith::Add as u64, VECTOR_STREAM_FIRST);
                fill.unit(Fp::Fma.at(), add, 1.0_f32.to_bits());
                fill.commit_lane(sr, flits, lane);
                self.main(&fill, Form::Vector, &[]);
                factor = sr;
            }
            let mul = Arith::Mul as u64;
            let ops = vec![self::paired(Unit::Fma, mul, VECTOR_OPERAND_FIRST)];
            let runs = [(lane, factor), (lane, last)];
            let target = (lane, cr);
            if let Some(main) = self::runs(pad, runs, Unit::Fma, ops, target) {
                self.branch(&Main::lane(&main), &[]);
            }
            last = cr;
        }
        if wide && shift.is_some() {
            let add = Unit::ClipAdd;
            let ops = vec![self::paired(add, add.code(), VECTOR_OPERAND_FIRST)];
            let runs = [(lane, br), (lane, last)];
            let to = if last == yr { cr } else { yr };
            if let Some(main) = self::runs(pad, runs, add, ops, (lane, to)) {
                self.branch(&Main::lane(&main), &[]);
            }
            last = to;
        }
        self.land_at(words, spread, y, last, origin, size);
    }

    /// Writes the 8-bit integer codes of each row of the slices of `spread`
    /// (a row a slice) under the scale of the row, the scales `stride` bytes
    /// apart: each row's scale into the cell of its slice and into register
    /// row 0; each element over the scale on the divider bounded to the
    /// codes by Clip Max and Clip Min; the nearest integer of each lane (FP
    /// to FXP, half away from zero) through the VRU cast to 8-bit integers
    /// (`0x12`), as the official quantization Mains commit their codes.
    /// Writes the running fold `running` of each row of `spread`, a row a
    /// slice, by log-step prefixes (suffixes for the reverse fold): each row
    /// in a slot behind (ahead of) the identity over the largest shift, every
    /// slot of the three runs holding the identity elsewhere; pass `s` copies
    /// each row from `s` elements back (ahead) into the second run and the
    /// alternating run combines the two runs into the third.
    fn scan(&mut self, words: usize, spread: Spread, running: Running) {
        let (x, y) = (words, words + 1);
        let (rows, width) = (spread.group, spread.segment);
        let pitch = self::slot(width);
        let lead = if running.reverse { 0 } else { pitch - width };
        let bytes = (4 * pitch).max(32 * VECTOR_CHUNK);
        let [a, b, c] = [0, 1, 2].map(|k| SCAN_BASE + k * bytes);
        let (combine, identity) = match running.fold {
            0 => (Pair::Add, 0.0_f32),
            1 => (Pair::Mul, 1.0),
            2 => (Pair::Max, f32::NEG_INFINITY),
            _ => (Pair::Min, f32::INFINITY),
        };
        self.prelude();
        let pattern: Vec<u8> = (0..bytes / 4)
            .flat_map(|_| identity.to_bits().to_le_bytes())
            .collect();
        let pattern = self.block(&pattern);
        for (tag, run) in [a, b, c].into_iter().enumerate() {
            let walk = Walk {
                from: Place::Block(pattern),
                to: Place::Slice(run),
                axes: vec![(1, bytes, bytes), (rows, 0, SLICE_STRIDE)],
            };
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..3);
        let f = fragment(4 * width);
        let axes = |from: u64, to: u64| {
            vec![(1, f, f), (4 * width / f, f, f), (rows, from, to)]
        };
        let walk = Walk {
            from: Place::Word(x, 0),
            to: Place::Slice(a + 4 * lead),
            axes: axes(4 * width, SLICE_STRIDE),
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
        let reverse = running.reverse;
        let current =
            self.passes(words, [rows, width], [a, b, c], combine, reverse);
        let walk = Walk {
            from: Place::Slice(current + 4 * lead),
            to: Place::Word(y, 0),
            axes: axes(SLICE_STRIDE, 4 * width),
        };
        self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
        self.wait(0);
    }

    /// Writes the log-step passes of the running fold `combine` over the
    /// rows of `width` elements of the first `rows` slices, each row in its
    /// slot of the run `a` behind (ahead of, for the `reverse` fold) the
    /// identity: pass `s` copies each row from `s` elements back (ahead) into
    /// the run `b` and the alternating run combines the two runs into the
    /// other run; answers the run that holds the folds.
    pub(super) fn passes(
        &mut self,
        words: usize,
        [rows, width]: [u64; 2],
        [a, b, c]: [u64; 3],
        combine: Pair,
        reverse: bool,
    ) -> u64 {
        let pitch = self::slot(width);
        let lead = if reverse { 0 } else { pitch - width };
        let chunks = (pitch / 8).div_ceil(VECTOR_CHUNK);
        let f = fragment(4 * width);
        let axes = vec![
            (1, f, f),
            (4 * width / f, f, f),
            (rows, SLICE_STRIDE, SLICE_STRIDE),
        ];
        let (mut current, mut other) = (a, c);
        let mut shift = 1;
        while shift < width {
            let from = match reverse {
                true => current + 4 * shift,
                false => current + 4 * (lead - shift),
            };
            let walk = Walk {
                from: Place::Slice(from),
                to: Place::Slice(b + 4 * lead),
                axes: axes.clone(),
            };
            self.walks(words, [Some(walk), None, None, None].into_iter(), 0);
            self.wait(0);
            let (first, second) = (current.min(b), current.max(b));
            let main = Main::pair(combine, first, second, other, chunks, 0);
            self.branch(&main, &[]);
            ::core::mem::swap(&mut current, &mut other);
            shift *= 2;
        }
        current
    }

    fn quantize(&mut self, words: usize, spread: Spread, stride: u64) {
        let region = |k: u64| REGIONS + k * self::stride(spread);
        let [xr, tr, cr] = [0, 1, 2].map(region);
        let [x, scales, codes] = [0, 1, 2].map(|k| words + k);
        let flits = spread.segment / 8;
        let mut walks = spans(spread, 4, x, xr, true);
        walks.push(Walk {
            from: Place::Word(scales, 0),
            to: Place::Slice(OUT),
            axes: vec![(1, 4, 4), (spread.group, stride, SLICE_STRIDE)],
        });
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
        let mut scale = Main::new(Route::File);
        scale.fetch_cells(OUT, 1);
        self.file(&scale, 0);
        let mut divide = Main::new(Route::Commit);
        divide.fetch_run(xr, flits);
        divide.mode(VECTOR_DIV, vector::file(Unit::Div.code()));
        divide.per_row(0, Module::Divide, 0, flits, 1);
        let [low, high] = [i8::MIN, i8::MAX].map(|it| f32::from(it).to_bits());
        divide.bound(low, high);
        divide.commit_run(tr, flits);
        self.main(&divide, Form::Vector, &[]);
        let mut cast = self::map(
            (Lane::F32, tr),
            flits as u32,
            None,
            vec![],
            (Lane::I8, cr),
        );
        cast.convert = (0, VECTOR_WHOLE);
        self.main(&Main::lane(&cast), Form::Vector, &[]);
        let walks = spans(spread, 1, codes, cr, false);
        let tags = walks.len() as u8;
        for (tag, walk) in walks.into_iter().enumerate() {
            let walks = [Some(walk), None, None, None];
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
    }

    /// Writes the rotation of the split-half pairs of each row of the slices
    /// of `spread` (a row a slice): the rotary part of the row, the row with
    /// its halves swapped, `[cos | cos]` and `[sin | sin]` by the transfer
    /// engines; the left half of the sines negated by Mul0; `x · [cos |
    /// cos]` and `swapped · [−sin | sin]` by the alternating run on FMA, and
    /// their sum on Clip Add; the elements past the rotary width copied.
    fn rotate(
        &mut self,
        words: usize,
        spread: Spread,
        rotation: Rotation,
        first: u64,
    ) {
        let Rotation {
            rotary,
            width,
            tables,
        } = rotation;
        let segment = rotary.next_multiple_of(8 * VECTOR_CHUNK);
        let pad = Spread { segment, ..spread };
        let region = |k: u64| REGIONS + k * stride(pad);
        let [xr, cr, xs, sr, ur, vr, yr] = [0, 1, 2, 3, 4, 5, 6].map(region);
        let [x, cos, sin, y] = [0, 1, 2, 3].map(|k| words + k);
        let (row, half) = (4 * width, 2 * rotary);
        let group = spread.group;
        let part = |word: usize, at: u64, bytes: u64, step: u64, to: u64| {
            move |pe: u64, rows: u64| {
                let f = fragment(bytes);
                Walk {
                    from: Place::Word(word, at + (first + pe) * step),
                    to: Place::Slice(to),
                    axes: vec![
                        (1, f, f),
                        (bytes / f, f, f),
                        (rows, step, SLICE_STRIDE),
                    ],
                }
            }
        };
        let walks = [
            part(x, 0, 2 * half, row, xr),
            part(x, half, half, row, xs),
            part(x, 0, half, row, xs + half),
            part(cos, 0, half, tables[0], cr),
            part(cos, 0, half, tables[0], cr + half),
            part(sin, 0, half, tables[1], sr),
            part(sin, 0, half, tables[1], sr + half),
        ];
        for (tag, walk) in walks.into_iter().enumerate() {
            self.deal(words, group, tag as u8, walk);
        }
        self.settle(0..7);
        let stream = VECTOR_STREAM_FIRST;
        let negate = self::with(Unit::Mul0, Unit::Mul0.code(), stream, -1.0);
        let left = (Lane::F32, sr);
        let negate =
            self::map(left, (rotary / 16) as u32, None, vec![negate], left);
        self.main(&Main::lane(&negate), Form::Vector, &[]);
        let operand = VECTOR_OPERAND_FIRST;
        let mul = self::paired(Unit::Fma, Arith::Mul as u64, operand);
        let add = self::paired(Unit::ClipAdd, Unit::ClipAdd.code(), operand);
        let f = Lane::F32;
        for (runs, reader, op, target) in [
            ([(f, xr), (f, cr)], Unit::Fma, mul, ur),
            ([(f, xs), (f, sr)], Unit::Fma, mul, vr),
            ([(f, ur), (f, vr)], Unit::ClipAdd, add, yr),
        ] {
            let target = (f, target);
            if let Some(main) = self::runs(pad, runs, reader, vec![op], target)
            {
                self.branch(&Main::lane(&main), &[]);
            }
        }
        let bytes = 2 * half;
        let f = fragment(bytes);
        self.deal(words, group, 0, |pe, rows| Walk {
            from: Place::Slice(yr),
            to: Place::Word(y, (first + pe) * row),
            axes: vec![(1, f, f), (bytes / f, f, f), (rows, SLICE_STRIDE, row)],
        });
        let mut tags = 1;
        if rotary < width {
            let bytes = 4 * (width - rotary);
            let f = fragment(bytes);
            let at = first * row + 2 * half;
            let rest = Walk {
                from: Place::Word(x, at),
                to: Place::Word(y, at),
                axes: vec![(1, f, f), (bytes / f, f, f), (group, row, row)],
            };
            self.walks(words, [Some(rest), None, None, None].into_iter(), 1);
            tags = 2;
        }
        self.settle(0..tags);
    }

    /// Writes the moves between each operand of `operands` (its invocation
    /// word, its element bytes and its region) and its region of the
    /// slices of `spread`, into the regions where `inward`, each move on a
    /// tag of its own, then the `Wait` of each tag.
    fn moves(
        &mut self,
        scratch: usize,
        spread: Spread,
        operands: &[(usize, u64, u64)],
        [origin, inward]: [u64; 2],
        expanded: Option<usize>,
    ) {
        let mut tag = 0;
        // the expanded operand moves from its copy in the scratch
        let from = |walk: Walk| match walk.from {
            Place::Word(word, at) if Some(word) == expanded => Walk {
                from: Place::Scratch(at),
                ..walk
            },
            Place::Word(..) | Place::Scratch(_) | Place::Slice(_) => walk,
            Place::Block(_) => walk,
        };
        for &(word, bytes, region) in operands {
            let inward = inward == 1;
            for walks in dealt(spread, bytes, word, region, inward, origin) {
                let walks = walks.into_iter().map(|walk| walk.map(from));
                self.walks(scratch, walks, tag);
                tag += 1;
            }
        }
        self.settle(0..tag);
    }

    /// Writes the fold of each row of `spread` (a row a group of slices,
    /// from slice `first` of the call on) into one value, as the official
    /// RMS statistic Main folds its rows: the rows into their slices, the
    /// total of the accesses of each slice folded over the slices of its
    /// row through the VRU and divided by the count of the row for the mean,
    /// into the answer cell of each slice, and the cell of the first slice
    /// of each row into the output.
    fn statistic(
        &mut self,
        words: usize,
        spread: Spread,
        statistic: Statistic,
        first: u64,
    ) {
        let (x, y) = (words, words + 1);
        let (lane, size) = (statistic.lane, statistic.lane.bytes());
        let (width, flits) = (spread.segment, spread.segment / 8);
        let columns = statistic.columns;
        let origin = first * width;
        let walks = dealt(spread, size, x, REGIONS, true, origin);
        let tags = walks.len() as u8;
        for (tag, walks) in walks.into_iter().enumerate() {
            self.walks(words, walks.into_iter(), tag as u8);
        }
        self.settle(0..tags);
        let mut total = Main::new(Route::Commit);
        total.fetch_lane(REGIONS, flits, lane);
        // the statistic Main of the Normalize row, each lane taken once
        total.chain(&[Fp::Mul0]);
        let stream = scalar(Unit::Mul0.code(), VECTOR_STREAM_FIRST);
        total.unit(Fp::Mul0.at(), stream, 1.0_f32.to_bits());
        total.reduce(Reduction::FloatAdd, width / 4, 1, 0);
        total.group(Reduction::FloatAdd, columns.ilog2() as u8);
        if statistic.mean {
            let divide = scalar(Unit::Div.code(), VECTOR_STREAM_FIRST);
            let divisor = ((width * columns) as f32).to_bits();
            total.unit(VECTOR_DIV, divide, divisor);
        }
        total.cells(OUT, 1);
        self.main(&total, Form::Vector, &[]);
        let row = first / columns;
        self.deal(words, spread.group, 0, |at, slices| Walk {
            from: Place::Slice(OUT),
            to: Place::Word(y, 4 * (row + at / columns)),
            axes: vec![
                (1, 4, 4),
                (slices / columns, columns * SLICE_STRIDE, 4),
            ],
        });
        self.wait(0);
    }

    /// Writes the map of pairs `scaled` of each row of `spread` (a row a
    /// group of slices, from slice `first` of the call on) with the one
    /// value of the row, as the quotient of a Quantize row reads the scale
    /// of its row: the rows into their slices and the value of each row
    /// into the answer cell of each of its slices, the cell into register
    /// row 0, one Main of the operation over the register file (Mul0 for
    /// the product, FMA for the sum and the difference, the divider for the
    /// quotient), and the rows into the output.
    fn scaled(
        &mut self,
        words: usize,
        spread: Spread,
        scaled: Scaled,
        first: u64,
    ) {
        let [xr, yr] = [0, 1].map(|k| REGIONS + k * stride(spread));
        let [x, values, y] = [0, 1, 2].map(|k| words + k);
        let (width, flits) = (spread.segment, spread.segment / 8);
        let columns = scaled.columns;
        let origin = first * width;
        let mut tag = 0;
        for walks in dealt(spread, scaled.lane.bytes(), x, xr, true, origin) {
            self.walks(words, walks.into_iter(), tag);
            tag += 1;
        }
        let (row, step) = (first / columns, scaled.stride);
        self.deal(words, spread.group, tag, |at, slices| Walk {
            from: Place::Word(values, step * (row + at / columns)),
            to: Place::Slice(OUT),
            axes: vec![
                (1, 4, 4),
                (columns, 0, SLICE_STRIDE),
                (slices / columns, step, columns * SLICE_STRIDE),
            ],
        });
        self.settle(0..tag + 1);
        let mut value = Main::new(Route::File);
        value.fetch_cells(OUT, 1);
        self.file(&value, 0);
        let mut map = Main::new(Route::Commit);
        map.fetch_lane(xr, flits, scaled.lane);
        let (at, module, mode) = match scaled.op {
            0 => (Fp::Fma.at(), Module::Fma, Arith::Add as u64),
            1 => (Fp::Fma.at(), Module::Fma, Arith::Sub as u64),
            2 => (Fp::Mul0.at(), Module::Mul0, Unit::Mul0.code()),
            _ => (VECTOR_DIV, Module::Divide, Unit::Div.code()),
        };
        match module {
            Module::Fma => map.chain(&[Fp::Fma]),
            Module::Mul0 => map.chain(&[Fp::Mul0]),
            _ => {}
        }
        map.mode(at, vector::file(mode));
        map.per_row(0, module, 0, flits, 1);
        map.commit_lane(yr, flits, scaled.out);
        self.main(&map, Form::Vector, &[]);
        self.land_at(words, spread, y, yr, origin, scaled.out.bytes());
    }

    /// Writes the softmax of each row of `width` elements of `lane` of
    /// `spread` (a row a slice, from row `first` on): the identity of the
    /// largest element over each segment, the rows over it, the official
    /// softmax reduction, and the rows into the output of invocation word
    /// `output`.
    fn padded(
        &mut self,
        words: usize,
        spread: Spread,
        (lane, width): (Lane, u64),
        first: u64,
        [output, fill]: [usize; 2],
    ) {
        let input = words;
        let size = lane.bytes();
        let row = width * size;
        let bytes = size * spread.segment;
        let f = fragment(bytes).min(PATTERN_BYTES);
        // a row off whole 8-byte words moves in the widest fragment that
        // divides it, as every other run into or out of a slice
        let p = piece(row);
        self.deal(words, spread.group, 0, |_, rows| Walk {
            from: Place::Block(fill),
            to: Place::Slice(REGIONS),
            axes: vec![(1, f, f), (bytes / f, 0, f), (rows, 0, SLICE_STRIDE)],
        });
        self.wait(0);
        self.deal(words, spread.group, 0, |at, rows| Walk {
            from: Place::Word(input, (first + at) * row),
            to: Place::Slice(REGIONS),
            axes: vec![(1, p, p), (row / p, p, p), (rows, row, SLICE_STRIDE)],
        });
        self.wait(0);
        self.softmax(Spread { group: 1, ..spread }, lane);
        let region = REGIONS + stride(spread);
        self.deal(words, spread.group, 0, |at, rows| Walk {
            from: Place::Slice(region),
            to: Place::Word(output, (first + at) * row),
            axes: vec![(1, p, p), (row / p, p, p), (rows, SLICE_STRIDE, row)],
        });
        self.wait(0);
    }
}
