//! A stage that replays its call's operator rows.
//!
//! A stepped call whose control and addresses read no value its rows write
//! (`trace::ReplayEvent`) is, for every call of its exact bucket, its rows
//! over their descriptors, the stores of its own code past its frames and
//! its allocations. Its plan ([`plan`], [`plan_rows`]) becomes unit-command
//! steps ([`Planned::schedule`]) that `rows::compile` makes one static TUC
//! command schedule: each descriptor's addresses count from the call's
//! argument words, the arena or the rewrites' constants, and a zeroed
//! allocation the rows read before writing whole is cleared by a `Fill` row.
//!
//! [`plan`] folds rows by their descriptors alone (layout `replay_folds`, on
//! by default):
//!
//! - a `Convert` that copies or widens exactly into a temporary allocation that
//!   only it writes, read by matrix-row factors and conversions alone, leaves
//!   its readers reading its source through the composed view: each reader axis
//!   takes the source stride of the temporary's axis it walks, and an axis that
//!   walks several temporary axes splits into them in every operand of a
//!   conversion or of a matrix row's batch axes;
//! - a `MapBinary` product with a constant whose temporary feeds one matrix
//!   row's factor leaves the factor reading the product's input, and the matrix
//!   row's FP32 output takes the constant after it as one product row in place;
//! - masked attention probabilities, `Softmax(s + where(c, 0, -inf))` with the
//!   safe form that answers fully masked rows zero, become one `Softmax` of `s`
//!   under the Bool8 mask `c` (its masked positions and fully masked rows
//!   answer zero), with the constant product after `s`'s matrix row as its
//!   scale;
//! - rows whose outputs no later row reads leave.
//!
//! The matrix-body rewrites ([`plan_rows`] with `matrix`) shape matrix rows
//! for a matrix body that reads B at unit stride along K:
//!
//! - a B factor that walks N at unit stride takes a row before it that writes
//!   its distinct batch points transposed (for BF16 the product with a constant
//!   identity, else a `Convert`);
//! - a batch axis that B broadcasts (grouped-query attention) becomes M;
//! - K past the stationary width with at most 128 FP32 outputs per row splits
//!   into even parts, later parts into temporaries added into Y.
//!
//! [`Planned::schedule`] adds the schedule's own folds: a `Scatter` of one
//! index the call passes in memory becomes a copy at that entry index, a
//! reduction into FP64 for one FP32 conversion writes FP32, the RMS chain
//! becomes one `Normalize` row, a zeroed allocation the rows write whole
//! first takes no clearing, and overlapping stores join.

use polyasm_format::{
    executable::Opcode,
    operator::{self, OPERAND_WORDS, RANK, field},
};
use polytime_core::json::Value;

use super::rows;
use crate::compiler::trace::{ExtentLaw, ReplayLaws};
use crate::consts::compiler::lower::rngd::replay::{
    ALIGNMENT, BF16, BINARY_ADD, BINARY_DIV, BINARY_EQ, BINARY_GE, BINARY_MIN,
    BINARY_MUL, BINARY_NE, BINARY_SUB, BOOL8, CLASS_BINARY_AND,
    CLASS_BINARY_GT, CLASS_BINARY_LT, CLASS_FOLD_ALL, CLASS_FOLD_ANY,
    CLASS_FOLD_ARG_MAX, CLASS_FOLD_ARG_MIN, CLASS_FOLD_LOG_SUM_EXP,
    CLASS_FOLD_MAX, CLASS_FOLD_MIN, CLASS_FOLD_PROD, CLASS_FOLD_SUM,
    CLASS_FOLD_SUM_SQUARES, CLASS_VALUES, COMBINE_ADD, COMBINE_ASSIGN,
    COMPACT_ELEMENTS, DEPTH_PART, DESTINATION_ELEMENTS, DIRECT_RUN, E2M1,
    EXACT_INTEGERS, F8_E4M3, F8_E5M2, F16, F32, F64, FILL_CONSTANT, FOLD_MAX,
    FOLD_SUM, I32, I64, INDEXING_ELEMENTWISE, INDEXING_TAKE, LIVE_BLOCK,
    LIVE_FUSED_BLOCKS, NARROW_OUTPUTS, ONEHOT_DEPTH, OUTSIDE_FAULT,
    POSITION_SPAN, RANKED_COUNT, ROLE_READ, ROLE_WRITE, RUNNING_SUM,
    SELECTING_COORDINATES, SELECTING_POSITIONS, SELECTION_FLIT,
    SELECTION_ROW_ALIGN, SMALL_DEPTH, SUMMED_POINTS,
};
use crate::consts::compiler::lower::rngd::rows::CHAIN_LOOKAHEAD;

/// What a replayed address counts from.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    /// An invocation word.
    Word(u64),
    /// An allocation of the call, by ordinal.
    Fresh(u64),
    /// A constant of the replay, by ordinal: bytes the text's linear memory
    /// holds from load on.
    Constant(u64),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct At {
    place: Place,
    offset: i64,
    /// The row-written integer the address counts past its place.
    index: Option<Count>,
}

/// A row-written integer an address counts: where it lies, its bytes and
/// signedness, and the bytes one unit of it moves the address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Count {
    place: Place,
    offset: i64,
    bytes: u8,
    signed: bool,
    scale: i64,
}

/// One allocation's place.
#[derive(Copy, Clone, Debug)]
enum Slot {
    /// A fresh port: its invocation word.
    Port(u64),
    /// Arena bytes.
    Arena(u64),
}

#[derive(Clone, Debug)]
enum Event {
    /// Descriptor words, the address word index of each relocated word, and
    /// the constant the row's FP32 output takes after it.
    Row {
        row: Opcode,
        words: Vec<u64>,
        relocations: Vec<(u32, At)>,
        scale: f64,
    },
    Store {
        at: At,
        bytes: Vec<u8>,
        pointer: Option<At>,
    },
    Allocate {
        fresh: u64,
        zeroed: bool,
    },
    /// The traced path holds where the integer `at` names (scale 0) lies in
    /// `low..=high` and equals none of `except`.
    Guard {
        at: Count,
        low: i64,
        high: i64,
        except: Vec<i64>,
    },
    /// The events up to the `Land` of `to` run where the integer `at` names
    /// lies in `low..=high` and equals none of `except`.
    Skip {
        at: Count,
        low: i64,
        high: i64,
        except: Vec<i64>,
        to: u64,
    },
    /// Where the skips of `id` land.
    Land {
        id: u64,
    },
    /// The `events` events after this one are one loop iteration at
    /// `capacity` rows of the extent the integer `at` names: descriptor word
    /// `word` of the `offset`th of them follows that extent, for each
    /// `(offset, word)` of `fields`.
    Live {
        at: Count,
        capacity: u64,
        events: usize,
        fields: Vec<(usize, usize)>,
    },
    /// The events up to the `Again` of `id` are one loop pass, run at most
    /// `copies` times; pass `k` moves each `(event past this one, field)` of
    /// `slopes` by `k` times its step. [`Planned::passes`] leaves the
    /// slopes counted by the pass word, and the event marks the top of the
    /// pass.
    Repeat {
        id: u64,
        copies: u64,
        slopes: Vec<(usize, Slope, i64)>,
    },
    /// After pass `k` the loop runs again where the integer `at` names less
    /// `step · k` lies in `low..=high` and equals none of `except`;
    /// [`Planned::passes`] leaves `at` the trip word, which counts the step
    /// down itself, and `step` zero.
    Again {
        at: Count,
        low: i64,
        high: i64,
        except: Vec<i64>,
        step: i64,
        to: u64,
    },
    Removed,
}

/// A field of a loop pass that moves with the pass.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Slope {
    /// The address of a row's relocated word.
    Relocation(u32),
    /// The place of the integer a row's relocated word counts.
    Index(u32),
    /// The place of a store, a guard or a `Live` event's integer.
    At,
    /// The pointer a store writes.
    Pointer,
}

/// The planned replay of one stage.
#[derive(Clone)]
pub(crate) struct Planned {
    events: Vec<Event>,
    slots: Vec<Slot>,
    bytes: Vec<u64>,
    /// Places of the integers guards and addresses read at run time.
    counted: std::collections::BTreeSet<Place>,
    /// Constant operands the rewrites add.
    constants: Vec<Vec<u8>>,
    /// The class's word values `low..=high`, and each mask its pass
    /// computes at entry (`Planned::mask`): the mask's place and, per
    /// capacity position, the first and the last value that keep it.
    span: Option<(u64, u64)>,
    classed: Vec<(At, Vec<u64>, Vec<u64>)>,
    /// Converts and constant products folded into their readers.
    pub(crate) folds: (usize, usize),
    /// Masked softmax chains made one row, and rows no later row reads.
    pub(crate) softmaxes: usize,
    pub(crate) dead: usize,
    /// Attention chains made one `Attend` row.
    pub(crate) attended: usize,
    /// Matrix-row factors transposed into the matrix body's layout.
    pub(crate) transposed: usize,
    /// Matrix rows whose B-broadcast batch axis became M.
    pub(crate) stacked: usize,
    /// Matrix rows split along K.
    pub(crate) split: usize,
    /// Folds take elementwise readers that stream their source (past the
    /// small-depth products).
    streamed: bool,
}

fn at(value: &Value) -> Result<At, String> {
    let parts = value.as_array().ok_or("replay address")?;
    let kind = parts
        .first()
        .and_then(Value::as_str)
        .ok_or("replay address kind")?;
    let index = parts
        .get(1)
        .and_then(Value::as_u64)
        .ok_or("replay address index")?;
    let offset = parts
        .get(2)
        .and_then(Value::as_i64)
        .ok_or("replay address offset")?;
    let place = match kind {
        "w" => Place::Word(index),
        "f" => Place::Fresh(index),
        "c" => Place::Constant(index),
        other => return Err(format!("replay base kind {other}")),
    };
    Ok(At {
        place,
        offset,
        index: None,
    })
}

/// A row-written integer `[kind, index, offset, bytes, signed]` and the
/// bytes one unit of it moves an address.
fn count_at(parts: &[Value], scale: i64) -> Result<Count, String> {
    let at = at(&Value::Array(
        parts.get(..3).ok_or("replay integer")?.to_vec(),
    ))?;
    let bytes = parts
        .get(3)
        .and_then(Value::as_u64)
        .and_then(|bytes| u8::try_from(bytes).ok())
        .filter(|bytes| matches!(bytes, 1 | 2 | 4 | 8))
        .ok_or("replay integer bytes")?;
    let signed = parts
        .get(4)
        .and_then(Value::as_bool)
        .ok_or("replay integer signedness")?;
    Ok(Count {
        place: at.place,
        offset: at.offset,
        bytes,
        signed,
        scale,
    })
}

/// Bytes of one element of an encoding code; nothing for block encodings.
fn element(code: u64) -> Option<i64> {
    Some(match code & 0xff {
        1 | 10 => 4,
        2 | 11 => 8,
        3 | 4 | 9 => 2,
        5..=8 | 12 => 1,
        _ => return None,
    })
}

/// A conversion that every element keeps exactly.
fn exact(from: u64, to: u64) -> bool {
    let (from, to) = (from & 0xff, to & 0xff);
    from == to
        || matches!(
            (from, to),
            (BF16 | F16, F32)
                | (BF16 | F16 | F32, F64)
                | (F8_E4M3 | F8_E5M2, BF16 | F16 | F32 | F64)
                | (7..=10, 11)
                | (7 | 8, 9 | 10)
                | (9, 10)
        )
}

/// One operand record of a descriptor.
#[derive(Copy, Clone, Debug)]
struct Operand {
    encoding: u64,
    rank: usize,
    extents: [u64; RANK],
    strides: [i64; RANK],
    role: u64,
}

fn head(words: &[u64]) -> (usize, usize) {
    let head = words.first().copied().unwrap_or(0);
    (
        ((head >> 16) & 0xff) as usize,
        ((head >> 24) & 0xff) as usize,
    )
}

/// A row's descriptor words with the address word of each relocated
/// operand cleared: the relocation names that address.
fn unrelocated(words: &[u64], relocations: &[(u32, At)]) -> Vec<u64> {
    let mut words = words.to_vec();
    for &(word, _) in relocations {
        if let Some(held) = words.get_mut(word as usize) {
            *held = 0;
        }
    }
    words
}

fn operand(words: &[u64], slot: usize) -> Option<Operand> {
    let base = 1 + slot * OPERAND_WORDS;
    let record = words.get(base..base + OPERAND_WORDS)?;
    if record[field::ROLE] == 0 {
        return None;
    }
    let rank = usize::try_from(record[field::RANK])
        .ok()
        .filter(|&rank| rank <= RANK)?;
    let mut extents = [1_u64; RANK];
    let mut strides = [0_i64; RANK];
    for axis in 0..rank {
        extents[axis] = record[field::EXTENTS + axis];
        strides[axis] = record[field::STRIDES + axis] as i64;
    }
    Some(Operand {
        encoding: record[field::ENCODING],
        rank,
        extents,
        strides,
        role: record[field::ROLE],
    })
}

fn put(words: &mut [u64], slot: usize, operand: &Operand) {
    let base = 1 + slot * OPERAND_WORDS;
    words[base + field::ENCODING] = operand.encoding;
    words[base + field::RANK] = operand.rank as u64;
    for axis in 0..RANK {
        words[base + field::EXTENTS + axis] = if axis < operand.rank {
            operand.extents[axis]
        } else {
            1
        };
        words[base + field::STRIDES + axis] = if axis < operand.rank {
            operand.strides[axis] as u64
        } else {
            0
        };
    }
    words[base + field::ROLE] = operand.role;
}

fn count(operand: &Operand) -> u64 {
    operand.extents[..operand.rank].iter().product()
}

/// Attribute word `index` of a descriptor.
fn attribute(words: &[u64], index: usize) -> u64 {
    let (operands, _) = head(words);
    words
        .get(1 + operands * OPERAND_WORDS + index)
        .copied()
        .unwrap_or(0)
}

/// The axes of `view` ordered from the largest stride, where its strides
/// walk every element of its extents' product once (a permuted dense span).
fn dense_order(view: &Operand) -> Option<Vec<usize>> {
    let mut axes = (0..view.rank)
        .filter(|&axis| view.extents[axis] > 1)
        .collect::<Vec<_>>();
    axes.sort_by_key(|&axis| view.strides[axis]);
    let mut step = 1_i64;
    for &axis in &axes {
        if view.strides[axis] != step {
            return None;
        }
        step = step.checked_mul(view.extents[axis] as i64)?;
    }
    axes.reverse();
    Some(axes)
}

/// The written temporary `y` (a permuted dense span at its allocation's
/// start) read through `reader` at `offset` bytes from that start: for
/// each reader axis, the temporary's axes it walks, outermost first, and
/// the temporary's multi-index of the reader's first element.
fn walk(
    reader: &Operand,
    offset: i64,
    y: &Operand,
) -> Option<(Vec<Vec<usize>>, [u64; RANK])> {
    let bytes = element(y.encoding)?;
    if offset % bytes != 0
        || offset < 0
        || reader.encoding & 0xff != y.encoding & 0xff
    {
        return None;
    }
    let order = dense_order(y)?;
    let mut rest = offset / bytes;
    let mut start = [0_u64; RANK];
    for &axis in &order {
        start[axis] = (rest / y.strides[axis]) as u64;
        rest %= y.strides[axis];
    }
    if rest != 0 {
        return None;
    }
    let mut groups = Vec::with_capacity(reader.rank);
    for axis in 0..reader.rank {
        let (extent, stride) = (reader.extents[axis], reader.strides[axis]);
        if extent == 1 || stride == 0 {
            groups.push(Vec::new());
            continue;
        }
        if stride < 0 {
            return None;
        }
        let inner = *order.iter().find(|&&held| y.strides[held] == stride)?;
        let mut group = vec![inner];
        let mut product = y.extents[inner];
        while product < extent {
            let first = group[0];
            let outer = *order.iter().find(|&&held| {
                y.strides[held] == y.strides[first] * y.extents[first] as i64
            })?;
            group.insert(0, outer);
            product = product.checked_mul(y.extents[outer])?;
        }
        if group.len() == 1 {
            if start[inner] + extent > y.extents[inner] {
                return None;
            }
        } else if product != extent
            || group.iter().any(|&held| start[held] != 0)
        {
            return None;
        }
        groups.push(group);
    }
    Some((groups, start))
}

/// Splits axis `axis` of every operand of a row into `extents`: a walking
/// operand linearly, a broadcast one into axes of extent one.
fn split(words: &mut [u64], axis: usize, extents: &[u64]) -> bool {
    let (operands, _) = head(words);
    for slot in 0..operands {
        let Some(mut held) = operand(words, slot) else {
            continue;
        };
        if axis >= held.rank || held.rank + extents.len() - 1 > RANK {
            return false;
        }
        let (extent, stride) = (held.extents[axis], held.strides[axis]);
        let mut parts = Vec::with_capacity(extents.len());
        let mut inner = 1_i64;
        for &part in extents.iter().rev() {
            parts.push(if extent == 1 {
                (1, 0)
            } else {
                (part, stride * inner)
            });
            inner *= part as i64;
        }
        parts.reverse();
        let mut new = held;
        new.rank = held.rank + extents.len() - 1;
        let mut at = 0;
        for index in 0..held.rank {
            if index == axis {
                for &(part, step) in &parts {
                    new.extents[at] = part;
                    new.strides[at] = step;
                    at += 1;
                }
            } else {
                new.extents[at] = held.extents[index];
                new.strides[at] = held.strides[index];
                at += 1;
            }
        }
        held = new;
        put(words, slot, &held);
    }
    true
}

/// One planned row: its opcode, descriptor words and relocations.
type RowParts<'a> = (&'a Opcode, &'a Vec<u64>, &'a Vec<(u32, At)>);

/// One gating chain a `Gated` row takes: the gate and up operands with
/// their addresses, the row's attributes and the rows it replaces.
type Gating = ((Operand, At), (Operand, At), [u64; 6], Vec<usize>);

impl Planned {
    fn row(&self, index: usize) -> Option<RowParts<'_>> {
        match &self.events[index] {
            Event::Row {
                row,
                words,
                relocations,
                ..
            } => Some((row, words, relocations)),
            _ => None,
        }
    }

    /// The address of operand `slot` of row `index`.
    fn address(&self, index: usize, slot: usize) -> Option<At> {
        let (_, _, relocations) = self.row(index)?;
        let word = (1 + slot * OPERAND_WORDS) as u32;
        relocations
            .iter()
            .find(|(held, _)| *held == word)
            .map(|(_, address)| *address)
    }

    /// Rows other than `except` whose operands name `place`, each with its
    /// slots and whether it writes there.
    fn touching(
        &self,
        place: Place,
        except: usize,
    ) -> Vec<(usize, Vec<usize>, bool)> {
        let mut found = Vec::new();
        for index in 0..self.events.len() {
            if index == except {
                continue;
            }
            let Some((_, words, _)) = self.row(index) else {
                continue;
            };
            let (operands, _) = head(words);
            let mut slots = Vec::new();
            let mut writes = false;
            for slot in 0..operands {
                if self
                    .address(index, slot)
                    .is_some_and(|held| held.place == place)
                    && let Some(held) = operand(words, slot)
                {
                    slots.push(slot);
                    writes |= held.role != ROLE_READ;
                }
            }
            if !slots.is_empty() {
                found.push((index, slots, writes));
            }
        }
        found
    }

    /// Whether a store names `place` as its target or its pointer.
    fn stored(&self, place: Place) -> bool {
        self.events.iter().any(|event| matches!(event, Event::Store { at, pointer, .. }
            if at.place == place || pointer.is_some_and(|pointer| pointer.place == place)))
    }

    /// The writer at `writer` reads `source` (slot `from`) and writes the
    /// temporary `target` (slot `to`) element by element; its readers read
    /// the source instead. `gemm_only` admits matrix-row factors alone.
    fn fold(
        &mut self,
        writer: usize,
        from: usize,
        to: usize,
        gemm_only: bool,
    ) -> bool {
        let Some((_, words, _)) = self.row(writer) else {
            return false;
        };
        let (Some(x), Some(y)) = (operand(words, from), operand(words, to))
        else {
            return false;
        };
        let (Some(x_at), Some(y_at)) =
            (self.address(writer, from), self.address(writer, to))
        else {
            return false;
        };
        let Place::Fresh(fresh) = y_at.place else {
            return false;
        };
        if !matches!(self.slots.get(fresh as usize), Some(Slot::Arena(_)))
            || y_at.offset != 0
        {
            return false;
        }
        if count(&y) as i64 * element(y.encoding).unwrap_or(0)
            < self.bytes[fresh as usize] as i64
        {
            return false;
        }
        if count(&x) != count(&y)
            || x.rank != y.rank
            || x.extents[..x.rank] != y.extents[..y.rank]
        {
            return false;
        }
        if x_at.place == y_at.place
            || self.stored(y_at.place)
            || self.counted(y_at.place)
            || y_at.index.is_some()
        {
            return false;
        }
        let readers = self.touching(y_at.place, writer);
        if readers.is_empty()
            || readers
                .iter()
                .any(|&(index, _, writes)| writes || index < writer)
        {
            return false;
        }
        let last = readers
            .iter()
            .map(|&(index, _, _)| index)
            .max()
            .unwrap_or(writer);
        if self.touching(x_at.place, writer).iter().any(|&(index, _, writes)| writes && index > writer && index <= last)
            || self.events[writer..=last].iter().any(|event| matches!(event, Event::Store { at, .. } if at.place == x_at.place)) {
            return false;
        }
        let Some(x_bytes) = element(x.encoding) else {
            return false;
        };
        // Every reader's rewrite first, then commit.
        let mut rewritten = Vec::new();
        for (index, slots, _) in &readers {
            let Some((row, words, relocations)) = self.row(*index) else {
                return false;
            };
            // Matrix-row factors take the folds; a conversion reader takes
            // them as one strided conversion. Other readers keep the rows
            // their programs stream.
            let factor =
                *row == Opcode::Gemm && slots.iter().all(|&slot| slot <= 1);
            let streamed = self.streamed
                && *row == Opcode::MapBinary
                && matches!(x.encoding & 0xff, BF16 | F16);
            if !factor && !streamed && (gemm_only || *row != Opcode::Convert) {
                return false;
            }
            let mut words = words.clone();
            let mut relocations = relocations.clone();
            for &slot in slots {
                let Some(reader) = operand(&words, slot) else {
                    return false;
                };
                let offset =
                    self.address(*index, slot).map_or(0, |held| held.offset);
                let Some((groups, start)) = walk(&reader, offset, &y) else {
                    return false;
                };
                // Split the reader axes that walk several temporary axes.
                for axis in (0..groups.len()).rev() {
                    if groups[axis].len() < 2 {
                        continue;
                    }
                    let gemm_batch =
                        *row == Opcode::Gemm && axis + 2 < reader.rank;
                    let elementwise = matches!(
                        row,
                        Opcode::MapUnary
                            | Opcode::MapBinary
                            | Opcode::Select
                            | Opcode::Convert
                    );
                    if !gemm_batch && !elementwise {
                        return false;
                    }
                    let extents = groups[axis]
                        .iter()
                        .map(|&held| y.extents[held])
                        .collect::<Vec<_>>();
                    if !split(&mut words, axis, &extents) {
                        return false;
                    }
                }
                let Some(mut reader) = operand(&words, slot) else {
                    return false;
                };
                let flat = groups
                    .iter()
                    .flat_map(|group| {
                        if group.is_empty() {
                            vec![None]
                        } else {
                            group.iter().map(|&held| Some(held)).collect()
                        }
                    })
                    .collect::<Vec<_>>();
                if flat.len() != reader.rank {
                    return false;
                }
                for (axis, held) in flat.iter().enumerate() {
                    reader.strides[axis] = match held {
                        Some(held) => x.strides[*held],
                        None => 0,
                    };
                }
                reader.encoding = x.encoding;
                if streamed {
                    // A streaming reader walks its output's element order:
                    // the source holds one element there, or runs at unit
                    // stride along the output's innermost axis over
                    // [`DIRECT_RUN`] elements or more.
                    let Some(out) = operand(&words, 2) else {
                        return false;
                    };
                    let inner = (0..out.rank)
                        .filter(|&axis| out.extents[axis] > 1)
                        .min_by_key(|&axis| out.strides[axis].unsigned_abs());
                    let uniform = (0..reader.rank).all(|axis| {
                        reader.extents[axis] == 1 || reader.strides[axis] == 0
                    });
                    if !uniform
                        && !inner.is_some_and(|axis| {
                            reader.strides[axis] == 1
                                && reader.extents[axis] >= DIRECT_RUN
                        })
                    {
                        return false;
                    }
                }
                let first = (0..y.rank)
                    .map(|axis| start[axis] as i64 * x.strides[axis])
                    .sum::<i64>();
                if *row == Opcode::Gemm {
                    // The matrix body reads factors at unit stride along K;
                    // a B factor of rows along N it takes transposed.
                    let k = if slot == 0 {
                        reader.rank - 1
                    } else {
                        reader.rank - 2
                    };
                    let along_k =
                        reader.extents[k] == 1 || reader.strides[k] == 1;
                    let rows = slot == 1
                        && reader.strides[reader.rank - 1] == 1
                        && reader.strides[k]
                            == reader.extents[reader.rank - 1] as i64;
                    if !along_k && !rows {
                        return false;
                    }
                    if !matches!(
                        x.encoding & 0xff,
                        F32 | BF16 | F8_E4M3 | F8_E5M2
                    ) {
                        return false;
                    }
                }
                put(&mut words, slot, &reader);
                let word = (1 + slot * OPERAND_WORDS) as u32;
                let address = At {
                    place: x_at.place,
                    offset: x_at.offset + first * x_bytes,
                    index: x_at.index,
                };
                match relocations.iter_mut().find(|(held, _)| *held == word) {
                    Some(entry) => entry.1 = address,
                    None => relocations.push((word, address)),
                }
            }
            rewritten.push((*index, words, relocations));
        }
        for (index, words, relocations) in rewritten {
            if let Event::Row {
                words: held,
                relocations: moved,
                ..
            } = &mut self.events[index]
            {
                *held = words;
                *moved = relocations;
            }
        }
        self.events[writer] = Event::Removed;
        for event in &mut self.events {
            if let Event::Allocate {
                fresh: held,
                zeroed,
            } = event
                && *held == fresh
            {
                *zeroed = false;
            }
        }
        true
    }

    /// One fold pass; answers the folds it made.
    fn pass(&mut self) -> (usize, usize) {
        let (mut converts, mut products) = (0, 0);
        for index in 0..self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                continue;
            };
            let (row, words) = (*row, words.clone());
            match row {
                Opcode::Convert => {
                    let (Some(x), Some(y)) =
                        (operand(&words, 0), operand(&words, 1))
                    else {
                        continue;
                    };
                    if exact(x.encoding, y.encoding)
                        && self.fold(index, 0, 1, false)
                    {
                        converts += 1;
                    }
                }
                Opcode::MapBinary => {
                    // y = x · c: op Mul, no right operand, alpha one.
                    let (operands, attributes) = head(&words);
                    let attribute = |at: usize| {
                        words
                            .get(1 + operands * OPERAND_WORDS + at)
                            .copied()
                            .unwrap_or(0)
                    };
                    if attributes < 3
                        || attribute(0) != 2
                        || operand(&words, 1).is_some()
                    {
                        continue;
                    }
                    if attribute(2) != 0 && attribute(2) != 1.0_f64.to_bits() {
                        continue;
                    }
                    let constant = f64::from_bits(attribute(1));
                    let (Some(x), Some(y)) =
                        (operand(&words, 0), operand(&words, 2))
                    else {
                        continue;
                    };
                    if y.encoding & 0xff != F32
                        || !matches!(x.encoding & 0xff, F32 | BF16 | F16)
                    {
                        continue;
                    }
                    let Some(target) = self.address(index, 2) else {
                        continue;
                    };
                    // The one reader: a matrix row without bias, alpha one,
                    // beta zero, an FP32 output.
                    let readers = self.touching(target.place, index);
                    let [(reader, _, false)] = readers.as_slice() else {
                        continue;
                    };
                    let Some((Opcode::Gemm, gemm, _)) = self.row(*reader)
                    else {
                        continue;
                    };
                    let gemm_operands = head(gemm).0;
                    let gemm_attribute = |at: usize| {
                        gemm.get(1 + gemm_operands * OPERAND_WORDS + at)
                            .copied()
                            .unwrap_or(0)
                    };
                    if operand(gemm, 3).is_some()
                        || (gemm_attribute(0) != 0
                            && gemm_attribute(0) != 1.0_f64.to_bits())
                        || gemm_attribute(1) != 0
                        || operand(gemm, 2)
                            .is_none_or(|out| out.encoding & 0xff != F32)
                    {
                        continue;
                    }
                    let reader = *reader;
                    if self.fold(index, 0, 2, true) {
                        if let Event::Row { scale, .. } =
                            &mut self.events[reader]
                        {
                            *scale *= constant;
                        }
                        products += 1;
                    }
                }
                _ => {}
            }
        }
        (converts, products)
    }

    /// Guards and skips whose integer a plain copy row moved unchanged into
    /// an arena temporary read it where the copy read it, while both places
    /// hold their bytes from the copy to the guard: the copy and the
    /// temporary then reach nobody. Answers the guards moved.
    fn forwarded_guards(&mut self) -> usize {
        let mut forwarded = 0;
        for index in 0..self.events.len() {
            let (Event::Guard { at, .. } | Event::Skip { at, .. }) =
                &self.events[index]
            else {
                continue;
            };
            let count = *at;
            if !matches!(count.place, Place::Fresh(fresh)
                if matches!(self.slots.get(fresh as usize), Some(Slot::Arena(_))))
            {
                continue;
            }
            let Some(source) = self.copied_integer(index, count) else {
                continue;
            };
            if let Event::Guard { at, .. } | Event::Skip { at, .. } =
                &mut self.events[index]
            {
                at.place = source.place;
                at.offset = source.offset;
                forwarded += 1;
            }
        }
        forwarded
    }

    /// Where the integer `count` reads at event `index` lies unchanged: the
    /// source bytes of the plain copy row that last wrote it, when every
    /// event between the copy and `index` leaves both places as they are.
    fn copied_integer(&self, index: usize, count: Count) -> Option<At> {
        let span = (count.offset, count.offset + i64::from(count.bytes));
        let overlaps = |from: i64, to: i64| from < span.1 && span.0 < to;
        // The last event before `index` that writes the integer's place.
        let mut copy = None;
        for earlier in (0..index).rev() {
            match &self.events[earlier] {
                Event::Store { at, bytes, .. } if at.place == count.place => {
                    if at.index.is_some()
                        || overlaps(at.offset, at.offset + bytes.len() as i64)
                    {
                        return None;
                    }
                }
                Event::Row { .. } => {
                    let (_, words, _) = self.row(earlier)?;
                    let (operands, _) = head(words);
                    let writes = (0..operands).any(|slot| {
                        operand(words, slot).is_some_and(|held| {
                            held.role != ROLE_READ
                                && self
                                    .address(earlier, slot)
                                    .is_none_or(|at| at.place == count.place)
                        })
                    });
                    if writes {
                        copy = Some(earlier);
                        break;
                    }
                }
                Event::Allocate { fresh, .. }
                    if Place::Fresh(*fresh) == count.place =>
                {
                    return None;
                }
                Event::Land { .. }
                | Event::Repeat { .. }
                | Event::Again { .. } => {
                    return None;
                }
                _ => {}
            }
        }
        let copy = copy?;
        let (row, words, _) = self.row(copy)?;
        let (operands, _) = head(words);
        let (from, to) = (operand(words, 0)?, operand(words, 1)?);
        let (from_at, to_at) = (self.address(copy, 0)?, self.address(copy, 1)?);
        let bytes = element(to.encoding)?;
        let elements = to.extents[..to.rank].iter().product::<u64>() as i64;
        let unit = |view: &Operand| {
            view.rank == 1 && (view.extents[0] == 1 || view.strides[0] == 1)
        };
        if *row != Opcode::Convert
            || (2..operands).any(|slot| operand(words, slot).is_some())
            || from.role != ROLE_READ
            || to.role == ROLE_READ
            || from.encoding != to.encoding
            || from.extents[..from.rank] != to.extents[..to.rank]
            || !unit(&from)
            || !unit(&to)
            || from_at.index.is_some()
            || to_at.index.is_some()
            || to_at.place != count.place
            || to_at.offset > span.0
            || span.1 > to_at.offset + elements * bytes
        {
            return None;
        }
        let source = At {
            place: from_at.place,
            offset: from_at.offset + (span.0 - to_at.offset),
            index: None,
        };
        // Both places hold their bytes from the copy to the guard.
        for between in copy + 1..index {
            match &self.events[between] {
                Event::Store { at, .. }
                    if at.place == source.place || at.place == count.place =>
                {
                    return None;
                }
                Event::Row { .. } => {
                    let (_, words, _) = self.row(between)?;
                    let (operands, _) = head(words);
                    let writes = (0..operands).any(|slot| {
                        operand(words, slot).is_some_and(|held| {
                            held.role != ROLE_READ
                                && self.address(between, slot).is_none_or(
                                    |at| {
                                        at.place == source.place
                                            || at.place == count.place
                                    },
                                )
                        })
                    });
                    if writes {
                        return None;
                    }
                }
                Event::Land { .. }
                | Event::Repeat { .. }
                | Event::Again { .. } => {
                    return None;
                }
                _ => {}
            }
        }
        Some(source)
    }

    /// Stores into arena temporaries whose bytes no row, guard, address,
    /// loop word or stored pointer reads leave: the arena is the stage's
    /// own memory, so those bytes reach nobody. Answers the stores removed.
    fn dead_stores(&mut self) -> usize {
        let mut read = std::collections::BTreeSet::new();
        for event in &self.events {
            match event {
                Event::Row {
                    words, relocations, ..
                } => {
                    for (word, at) in relocations {
                        if let Some(count) = at.index {
                            read.insert(count.place);
                        }
                        let slot = (*word as usize).saturating_sub(1);
                        let writes = slot.is_multiple_of(OPERAND_WORDS)
                            && operand(words, slot / OPERAND_WORDS)
                                .is_some_and(|held| held.role == ROLE_WRITE);
                        if !writes {
                            read.insert(at.place);
                        }
                    }
                }
                Event::Store { at, pointer, .. } => {
                    if let Some(count) = at.index {
                        read.insert(count.place);
                    }
                    if let Some(pointer) = pointer {
                        read.insert(pointer.place);
                    }
                }
                Event::Guard { at, .. }
                | Event::Skip { at, .. }
                | Event::Live { at, .. }
                | Event::Again { at, .. } => {
                    read.insert(at.place);
                }
                Event::Allocate { .. }
                | Event::Land { .. }
                | Event::Repeat { .. }
                | Event::Removed => {}
            }
        }
        let (slots, counted) = (&self.slots, &self.counted);
        let mut removed = 0;
        for event in &mut self.events {
            if let Event::Store { at, .. } = event
                && let Place::Fresh(fresh) = at.place
                && matches!(slots.get(fresh as usize), Some(Slot::Arena(_)))
                && !read.contains(&at.place)
                && !counted.contains(&at.place)
            {
                *event = Event::Removed;
                removed += 1;
            }
        }
        removed
    }

    /// Copies that move into their writers ([`Planned::destination`]).
    /// Answers the copies removed.
    fn destinations(&mut self) -> usize {
        (0..self.events.len())
            .filter(|&index| self.destination(index))
            .count()
    }

    /// The `Convert` at `copy` reads the arena temporary `T` whole (a
    /// permuted dense span from its start) and writes `F` in the same
    /// encoding: every row writing `T` is an elementwise row or an `Attend`
    /// row (its axes kept whole) before it with one write-only operand
    /// there, and those rows together write every element of `T`. Each writer
    /// then writes its elements where the copy would have moved them in
    /// `F`, and the copy leaves. Every other row, store, zeroing and loop
    /// boundary stays off `F` and `T` from the first writer through the
    /// copy. A BF16 `T` whose writers are all `Convert` rows of BF16
    /// operands (exact copies) moves into an FP32 `F` alike: each copy
    /// widens its elements into `F` as the copy at `copy` widens them.
    fn destination(&mut self, copy: usize) -> bool {
        let Some((Opcode::Convert, words, _)) = self.row(copy) else {
            return false;
        };
        let (Some(x), Some(y)) = (operand(words, 0), operand(words, 1)) else {
            return false;
        };
        let (Some(x_at), Some(y_at)) =
            (self.address(copy, 0), self.address(copy, 1))
        else {
            return false;
        };
        let widened = x.encoding & 0xff == BF16 && y.encoding & 0xff == F32;
        if (x.encoding & 0xff != y.encoding & 0xff && !widened)
            || x.rank != y.rank
            || x.extents[..x.rank] != y.extents[..y.rank]
            || x_at.offset != 0
            || x_at.index.is_some()
            || y_at.index.is_some()
            || x_at.place == y_at.place
            || !self.temporary(x_at.place)
            || y.strides[..y.rank].iter().any(|&stride| stride < 0)
        {
            return false;
        }
        let Place::Fresh(fresh) = x_at.place else {
            return false;
        };
        let (Some(bytes), Some(y_bytes)) =
            (element(x.encoding), element(y.encoding))
        else {
            return false;
        };
        let elements = count(&x);
        if elements as i64 * bytes < self.bytes[fresh as usize] as i64
            || elements > DESTINATION_ELEMENTS
            || dense_order(&x).is_none()
        {
            return false;
        }
        let mut writers = Vec::new();
        for (index, slots, writes) in self.touching(x_at.place, copy) {
            let [slot] = slots.as_slice() else {
                return false;
            };
            let Some((row, held, _)) = self.row(index) else {
                return false;
            };
            if !writes
                || index > copy
                || !matches!(
                    row,
                    Opcode::MapUnary
                        | Opcode::MapBinary
                        | Opcode::Select
                        | Opcode::Convert
                        | Opcode::Attend
                )
                || operand(held, *slot).is_none_or(|out| out.role != ROLE_WRITE)
                || (widened
                    && (!matches!(row, Opcode::Convert)
                        || operand(held, 0)
                            .is_none_or(|input| input.encoding & 0xff != BF16)))
            {
                return false;
            }
            writers.push((index, *slot));
        }
        let Some(first) = writers.iter().map(|&(index, _)| index).min() else {
            return false;
        };
        if self
            .touching(y_at.place, copy)
            .iter()
            .any(|&(index, _, _)| index >= first && index < copy)
        {
            return false;
        }
        let boundary =
            self.events[first..copy].iter().any(|event| match event {
                Event::Store { at, pointer, .. } => {
                    at.place == x_at.place
                        || at.place == y_at.place
                        || pointer.is_some_and(|pointer| {
                            pointer.place == x_at.place
                                || pointer.place == y_at.place
                        })
                }
                Event::Allocate { fresh, zeroed } => {
                    *zeroed && Place::Fresh(*fresh) == y_at.place
                }
                Event::Skip { .. }
                | Event::Land { .. }
                | Event::Repeat { .. }
                | Event::Again { .. }
                | Event::Live { .. } => true,
                Event::Row { .. } | Event::Guard { .. } | Event::Removed => {
                    false
                }
            });
        if boundary {
            return false;
        }
        // Every element of T takes a writer.
        let mut covered = vec![false; elements as usize];
        let mut rewritten = Vec::new();
        for &(index, slot) in &writers {
            let Some((_, held, relocations)) = self.row(index) else {
                return false;
            };
            let (mut words, mut relocations) =
                (held.clone(), relocations.clone());
            let Some(out) = operand(&words, slot) else {
                return false;
            };
            let offset = self.address(index, slot).map_or(0, |at| at.offset);
            if offset % bytes != 0 {
                return false;
            }
            let base = offset / bytes;
            let mut at = vec![0_u64; out.rank];
            'cover: loop {
                let element = base
                    + (0..out.rank)
                        .map(|axis| at[axis] as i64 * out.strides[axis])
                        .sum::<i64>();
                match usize::try_from(element)
                    .ok()
                    .and_then(|element| covered.get_mut(element))
                {
                    Some(mark) => *mark = true,
                    None => return false,
                }
                for axis in (0..out.rank).rev() {
                    at[axis] += 1;
                    if at[axis] < out.extents[axis] {
                        continue 'cover;
                    }
                    at[axis] = 0;
                }
                break;
            }
            let Some((groups, start)) = walk(&out, offset, &x) else {
                return false;
            };
            // An `Attend` row keeps its four axes: its output takes the
            // copy's places axis for axis, in its own element order, so its
            // rows leave in the runs they leave in now.
            let attend =
                matches!(self.row(index), Some((Opcode::Attend, _, _)));
            if attend && groups.iter().any(|group| group.len() > 1) {
                return false;
            }
            for axis in (0..groups.len()).rev() {
                if groups[axis].len() < 2 {
                    continue;
                }
                let extents = groups[axis]
                    .iter()
                    .map(|&held| x.extents[held])
                    .collect::<Vec<_>>();
                if !split(&mut words, axis, &extents) {
                    return false;
                }
            }
            let Some(mut out) = operand(&words, slot) else {
                return false;
            };
            let flat = groups
                .iter()
                .flat_map(|group| {
                    if group.is_empty() {
                        vec![None]
                    } else {
                        group.iter().map(|&held| Some(held)).collect()
                    }
                })
                .collect::<Vec<_>>();
            if flat.len() != out.rank {
                return false;
            }
            let walked = |view: &Operand| {
                let mut axes = (0..view.rank)
                    .filter(|&axis| view.extents[axis] > 1)
                    .collect::<Vec<_>>();
                axes.sort_by_key(|&axis| view.strides[axis]);
                axes
            };
            let order = walked(&out);
            for (axis, held) in flat.iter().enumerate() {
                out.strides[axis] = match held {
                    Some(held) => y.strides[*held],
                    None if out.extents[axis] == 1 => 0,
                    None => return false,
                };
            }
            if attend && walked(&out) != order {
                return false;
            }
            out.encoding = y.encoding;
            let moved = (0..x.rank)
                .map(|axis| start[axis] as i64 * y.strides[axis])
                .sum::<i64>();
            put(&mut words, slot, &out);
            let word = (1 + slot * OPERAND_WORDS) as u32;
            let address = At {
                place: y_at.place,
                offset: y_at.offset + moved * y_bytes,
                index: None,
            };
            match relocations.iter_mut().find(|(held, _)| *held == word) {
                Some(entry) => entry.1 = address,
                None => relocations.push((word, address)),
            }
            rewritten.push((index, words, relocations));
        }
        if covered.iter().any(|&mark| !mark) {
            return false;
        }
        for (index, words, relocations) in rewritten {
            if let Event::Row {
                words: held,
                relocations: moved,
                ..
            } = &mut self.events[index]
            {
                *held = words;
                *moved = relocations;
            }
        }
        self.events[copy] = Event::Removed;
        for event in &mut self.events {
            if let Event::Allocate {
                fresh: held,
                zeroed,
            } = event
                && *held == fresh
            {
                *zeroed = false;
            }
        }
        true
    }

    /// A row that repeats an earlier row over the same inputs gives way to
    /// it: the same descriptor words past the relocated addresses and the
    /// same input places, every input as it was between the two, and each
    /// output a temporary its row alone writes.
    /// The later row's readers read the earlier row's output. Answers the
    /// rows removed.
    fn shared_rows(&mut self) -> usize {
        let mut removed = 0;
        for later in 0..self.events.len() {
            let Some((row, words, relocations)) = self.row(later) else {
                continue;
            };
            let (row, words, relocations) =
                (*row, words.clone(), relocations.clone());
            let scale = match &self.events[later] {
                Event::Row { scale, .. } => *scale,
                _ => continue,
            };
            let described = unrelocated(&words, &relocations);
            let (operands, _) = head(&words);
            let mut output = None;
            let mut inputs = Vec::new();
            let mut plain = true;
            for slot in 0..operands {
                let Some(held) = operand(&words, slot) else {
                    continue;
                };
                let Some(at) = self.address(later, slot) else {
                    plain = false;
                    break;
                };
                if at.index.is_some() {
                    plain = false;
                    break;
                }
                if held.role == ROLE_READ {
                    inputs.push(at);
                } else if output.is_none() && at.offset == 0 {
                    output = Some(at.place);
                } else {
                    plain = false;
                    break;
                }
            }
            let Some(output) = output.filter(|_| plain) else {
                continue;
            };
            if !self.temporary(output) || self.writer(output) != Some(later) {
                continue;
            }
            let earlier = (0..later).rev().find(|&earlier| {
                let Some((held_row, held_words, held_relocations)) =
                    self.row(earlier)
                else {
                    return false;
                };
                if *held_row != row
                    || held_words.len() != words.len()
                    || unrelocated(held_words, held_relocations) != described
                    || !matches!(&self.events[earlier], Event::Row { scale: held, .. }
                        if held.to_bits() == scale.to_bits())
                {
                    return false;
                }
                // The same inputs at the same slots, the output aside.
                let same = held_relocations.len() == relocations.len()
                    && held_relocations.iter().zip(&relocations).all(
                        |((held_word, held_at), (word, at))| {
                            held_word == word
                                && (held_at == at
                                    || (at.place == output
                                        && held_at.offset == at.offset))
                        },
                    );
                let Some(source) = same
                    .then(|| {
                        held_relocations
                            .iter()
                            .zip(&relocations)
                            .find(|(_, (_, at))| at.place == output)
                            .map(|((_, held_at), _)| held_at.place)
                    })
                    .flatten()
                else {
                    return false;
                };
                self.temporary(source)
                    && self.writer(source) == Some(earlier)
                    && inputs.iter().all(|at| {
                        !self.written_between(at.place, earlier, later)
                    })
            });
            let Some(earlier) = earlier else {
                continue;
            };
            let Some(source) = self
                .row(earlier)
                .and_then(|(_, _, held)| {
                    held.iter()
                        .zip(&relocations)
                        .find(|(_, (_, at))| at.place == output)
                })
                .map(|((_, held_at), _)| held_at.place)
            else {
                continue;
            };
            for event in &mut self.events[later + 1..] {
                if let Event::Row { relocations, .. } = event {
                    for (_, at) in relocations.iter_mut() {
                        if at.place == output {
                            at.place = source;
                        }
                    }
                }
            }
            self.events[later] = Event::Removed;
            removed += 1;
        }
        removed
    }

    /// A temporary that rows write in parts gives way to an earlier
    /// temporary the same rows wrote in the same parts: each writer repeats
    /// one earlier row over the same inputs ([`Self::repeated`]) into the
    /// earlier temporary at the same offset, the earlier rows alone write
    /// that temporary, all ahead of the first later writer, and the two
    /// take the same arena bytes and the same zeroed allocation. The later
    /// writers' readers read the earlier temporary. Answers the rows
    /// removed.
    fn shared_places(&mut self) -> usize {
        let mut writers =
            std::collections::BTreeMap::<Place, Vec<usize>>::new();
        for index in 0..self.events.len() {
            let Some((_, words, _)) = self.row(index) else {
                continue;
            };
            let (operands, _) = head(words);
            for slot in 0..operands {
                if operand(words, slot)
                    .is_some_and(|held| held.role != ROLE_READ)
                    && let Some(at) = self.address(index, slot)
                {
                    let held = writers.entry(at.place).or_default();
                    if held.last() != Some(&index) {
                        held.push(index);
                    }
                }
            }
        }
        let bytes = |planned: &Self, place: Place| match place {
            Place::Fresh(fresh) => match planned.slots.get(fresh as usize) {
                Some(Slot::Arena(bytes)) => Some(*bytes),
                _ => None,
            },
            _ => None,
        };
        let zeroed = |planned: &Self, place: Place| {
            planned.events.iter().any(|event| {
                matches!(event, Event::Allocate { fresh, zeroed: true }
                    if Place::Fresh(*fresh) == place)
            })
        };
        let places = writers
            .iter()
            .filter(|(place, held)| held.len() > 1 && self.temporary(**place))
            .map(|(place, held)| (held[0], *place))
            .collect::<std::collections::BTreeSet<_>>();
        let mut removed = 0;
        for (first, output) in places {
            let held = writers[&output].clone();
            let mut source = None;
            let mut earlier = Vec::with_capacity(held.len());
            for &later in &held {
                let Some((row, place)) = self.repeated(later, output, source)
                else {
                    break;
                };
                source = Some(place);
                earlier.push(row);
            }
            let Some(source) = source.filter(|_| earlier.len() == held.len())
            else {
                continue;
            };
            earlier.sort_unstable();
            earlier.dedup();
            if writers.get(&source) != Some(&earlier)
                || earlier.len() != held.len()
                || earlier.last().is_some_and(|&last| last > first)
                || bytes(self, source) != bytes(self, output)
                || zeroed(self, source) != zeroed(self, output)
            {
                continue;
            }
            for event in &mut self.events[first + 1..] {
                if let Event::Row { relocations, .. } = event {
                    for (_, at) in relocations.iter_mut() {
                        if at.place == output {
                            at.place = source;
                        }
                    }
                }
            }
            for &later in &held {
                self.events[later] = Event::Removed;
            }
            removed += held.len();
        }
        removed
    }

    /// The earlier row that row `later` repeats, and the temporary it writes
    /// where `later` writes `output` (`want` where given): the same
    /// descriptor words past the relocated addresses, the same scale, the
    /// same input places, every input as it was between the two, and one
    /// written output at the same offset; `later` reads no byte of
    /// `output`.
    fn repeated(
        &self,
        later: usize,
        output: Place,
        want: Option<Place>,
    ) -> Option<(usize, Place)> {
        let (row, words, relocations) = self.row(later)?;
        let Event::Row { scale, .. } = &self.events[later] else {
            return None;
        };
        let described = unrelocated(words, relocations);
        let (operands, _) = head(words);
        let mut written = None;
        let mut inputs = Vec::new();
        for slot in 0..operands {
            let Some(held) = operand(words, slot) else {
                continue;
            };
            let at = self.address(later, slot)?;
            if at.index.is_some() {
                return None;
            }
            if held.role == ROLE_READ && at.place != output {
                inputs.push(at);
            } else if held.role == ROLE_WRITE
                && written.is_none()
                && at.place == output
            {
                written = Some((1 + slot * OPERAND_WORDS) as u32);
            } else {
                return None;
            }
        }
        let word = written?;
        (0..later).rev().find_map(|earlier| {
            let (held_row, held_words, held_relocations) = self.row(earlier)?;
            if held_row != row
                || held_words.len() != words.len()
                || held_relocations.len() != relocations.len()
                || !matches!(&self.events[earlier], Event::Row { scale: held, .. }
                    if held.to_bits() == scale.to_bits())
                || unrelocated(held_words, held_relocations) != described
            {
                return None;
            }
            let mut source = None;
            for ((held_word, held_at), (at_word, at)) in
                held_relocations.iter().zip(relocations)
            {
                if held_word != at_word {
                    return None;
                }
                if *at_word == word {
                    if held_at.offset != at.offset || held_at.index.is_some() {
                        return None;
                    }
                    source = Some(held_at.place);
                } else if held_at != at {
                    return None;
                }
            }
            let source = source.filter(|&place| {
                place != output
                    && want.is_none_or(|want| want == place)
                    && self.temporary(place)
            })?;
            inputs
                .iter()
                .all(|at| !self.written_between(at.place, earlier, later))
                .then_some((earlier, source))
        })
    }

    /// An elementwise row over temporaries whose output a later elementwise
    /// row reads within [`CHAIN_LOOKAHEAD`] rows takes that reader next to
    /// it: the rows and allocations between move ahead of it where none of
    /// them names a place it names. The command schedule then takes the two
    /// as one vector chain (`rows::chained_order`) over places the arena
    /// keeps apart. A plan with loop or skip events keeps its order. Answers
    /// the readers moved next to their writers.
    fn chained_rows(&mut self) -> usize {
        let elementwise = |row: Opcode| {
            matches!(
                row,
                Opcode::MapUnary | Opcode::MapBinary | Opcode::MapTernary
            )
        };
        if self.events.iter().any(|event| {
            !matches!(
                event,
                Event::Row { .. }
                    | Event::Store { .. }
                    | Event::Allocate { .. }
                    | Event::Guard { .. }
                    | Event::Removed
            )
        }) {
            return 0;
        }
        let mut moved = 0;
        let mut index = 0;
        while index < self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                index += 1;
                continue;
            };
            let (operands, _) = head(words);
            let places = (0..operands)
                .filter_map(|slot| self.address(index, slot))
                .map(|at| at.place)
                .collect::<Vec<_>>();
            let output = (0..operands)
                .find(|&slot| {
                    operand(words, slot)
                        .is_some_and(|held| held.role != ROLE_READ)
                })
                .and_then(|slot| self.address(index, slot))
                .map(|at| at.place);
            let Some(output) = output.filter(|_| {
                elementwise(*row)
                    && places.iter().all(|&place| self.temporary(place))
            }) else {
                index += 1;
                continue;
            };
            let mut rows = 0;
            let mut reader = None;
            for at in index + 1..self.events.len() {
                match &self.events[at] {
                    Event::Removed => continue,
                    Event::Allocate { fresh, .. } => {
                        if places.contains(&Place::Fresh(*fresh)) {
                            break;
                        }
                        continue;
                    }
                    Event::Row { .. } => {}
                    _ => break,
                }
                rows += 1;
                if rows > CHAIN_LOOKAHEAD {
                    break;
                }
                let Some((held_row, held_words, _)) = self.row(at) else {
                    break;
                };
                let (held_operands, _) = head(held_words);
                let named = (0..held_operands)
                    .filter_map(|slot| {
                        self.address(at, slot).map(|held| (slot, held.place))
                    })
                    .filter(|(_, place)| places.contains(place))
                    .collect::<Vec<_>>();
                if named.is_empty() {
                    continue;
                }
                let reads_output = named.iter().any(|&(slot, place)| {
                    place == output
                        && operand(held_words, slot)
                            .is_some_and(|held| held.role == ROLE_READ)
                });
                if elementwise(*held_row) && reads_output && at > index + 1 {
                    reader = Some(at);
                }
                break;
            }
            let Some(reader) = reader else {
                index += 1;
                continue;
            };
            self.events[index..reader].rotate_left(1);
            moved += 1;
            index = reader;
        }
        moved
    }

    /// Whether a row writes `place`, a store names it, or a loop boundary
    /// stands strictly between events `from` and `to`.
    fn written_between(&self, place: Place, from: usize, to: usize) -> bool {
        (from + 1..to).any(|index| self.writes(place, index))
    }

    /// Whether event `index` writes `place` (a row with a write slot at it,
    /// a store into it) or is a skip, a landing, a repeat or a liveness
    /// mark (past which the place's bytes stand unknown).
    fn writes(&self, place: Place, index: usize) -> bool {
        match &self.events[index] {
            Event::Row { .. } => {
                self.row(index).is_some_and(|(_, words, _)| {
                    let (operands, _) = head(words);
                    (0..operands).any(|slot| {
                        self.address(index, slot)
                            .is_some_and(|held| held.place == place)
                            && operand(words, slot)
                                .is_some_and(|held| held.role != ROLE_READ)
                    })
                })
            }
            Event::Store { at, .. } => at.place == place,
            Event::Skip { .. }
            | Event::Land { .. }
            | Event::Repeat { .. }
            | Event::Again { .. }
            | Event::Live { .. } => true,
            Event::Allocate { .. } | Event::Guard { .. } | Event::Removed => {
                false
            }
        }
    }

    /// An elementwise row's input that repeats over a broadcast axis (a zero
    /// stride, or one element under an output axis of more) and steps past
    /// its elements along its innermost walking axis reads a dense copy: one
    /// `Convert` in the input's encoding writes the input's distinct
    /// elements into an arena place of its own ahead of the row, and the row
    /// reads that copy, still broadcast. Rows that read the same view with
    /// no write to its place between share one copy. Answers the copies
    /// made.
    fn dense_broadcasts(&mut self) -> usize {
        type Key = (At, u64, Vec<u64>, Vec<i64>);
        let mut copies: Vec<(Key, At, usize)> = Vec::new();
        let mut replacements = Vec::new();
        let mut made = 0;
        for index in 0..self.events.len() {
            let Some(Event::Row {
                row,
                mut words,
                mut relocations,
                scale,
            }) = self.events.get(index).cloned()
            else {
                continue;
            };
            if !matches!(
                row,
                Opcode::MapUnary | Opcode::MapBinary | Opcode::Select
            ) {
                continue;
            }
            let (operands, _) = head(&words);
            // The output's extents: an input axis of one element under an
            // output axis of more repeats as a zero stride does.
            let output = (0..operands)
                .filter_map(|slot| operand(&words, slot))
                .find(|held| held.role != ROLE_READ);
            let mut rows = Vec::new();
            let mut changed = false;
            for slot in 0..operands {
                let (Some(view), Some(view_at)) =
                    (operand(&words, slot), self.address(index, slot))
                else {
                    continue;
                };
                if view.role != ROLE_READ || view_at.index.is_some() {
                    continue;
                }
                let walking = (0..view.rank)
                    .filter(|&axis| {
                        view.extents[axis] > 1 && view.strides[axis] != 0
                    })
                    .collect::<Vec<_>>();
                let repeats = (0..view.rank)
                    .map(|axis| {
                        if view.extents[axis] > 1 && view.strides[axis] == 0 {
                            view.extents[axis]
                        } else if view.extents[axis] == 1 {
                            output
                                .filter(|output| output.rank == view.rank)
                                .map_or(1, |output| output.extents[axis])
                        } else {
                            1
                        }
                    })
                    .product::<u64>();
                let Some(&inner) = walking
                    .iter()
                    .min_by_key(|&&axis| view.strides[axis].unsigned_abs())
                else {
                    continue;
                };
                if repeats < 2
                    || view.strides[inner] == 1
                    || walking.iter().any(|&axis| view.strides[axis] < 0)
                {
                    continue;
                }
                let Some(width) = element(view.encoding) else {
                    continue;
                };
                let extents = walking
                    .iter()
                    .map(|&axis| view.extents[axis])
                    .collect::<Vec<_>>();
                let strides = walking
                    .iter()
                    .map(|&axis| view.strides[axis])
                    .collect::<Vec<_>>();
                let dense = dense_strides(&extents);
                let key = (view_at, view.encoding, extents.clone(), strides);
                let shared = copies
                    .iter()
                    .rev()
                    .find(|(held, _, at)| {
                        *held == key
                            && !self.written_between(view_at.place, *at, index)
                    })
                    .map(|&(_, copy, _)| copy);
                let copy = match shared {
                    Some(copy) => copy,
                    None => {
                        let copy = self.arena(
                            extents.iter().product::<u64>() * width as u64,
                        );
                        let selected = self
                            .selection(&view, view_at, &walking, copy, index);
                        rows.push(selected.unwrap_or_else(|| {
                            row_event(
                                Opcode::Convert,
                                &[
                                    (
                                        0,
                                        record(
                                            view.encoding,
                                            &extents,
                                            &key.3,
                                            ROLE_READ,
                                        ),
                                        view_at,
                                    ),
                                    (
                                        1,
                                        record(
                                            view.encoding,
                                            &extents,
                                            &dense,
                                            ROLE_WRITE,
                                        ),
                                        copy,
                                    ),
                                ],
                                &[0],
                            )
                        }));
                        copies.push((key, copy, index));
                        made += 1;
                        copy
                    }
                };
                let mut moved = view;
                for (position, &axis) in walking.iter().enumerate() {
                    moved.strides[axis] = dense[position];
                }
                put(&mut words, slot, &moved);
                let word = (1 + slot * OPERAND_WORDS) as u32;
                match relocations.iter_mut().find(|(held, _)| *held == word) {
                    Some(entry) => entry.1 = copy,
                    None => relocations.push((word, copy)),
                }
                changed = true;
            }
            if changed {
                rows.push(Event::Row {
                    row,
                    words,
                    relocations,
                    scale,
                });
                replacements.push((index, rows));
            }
        }
        self.splice(replacements);
        made
    }

    /// The dense copy of a strided BF16 view as one matrix row `Y = X · S`:
    /// X is the view's rows over a window of whole flits from the 32-byte
    /// boundary at or before each row's first element, S the constant
    /// selection matrix with one 1.0 per output column at the window column
    /// its element sits in. Every output element is one exact product, so
    /// the copy keeps each bit, and the matrix body moves the window rows in
    /// whole fragments where the vector units gather the elements a fragment
    /// each. Every window byte holds a write of a row ahead of event
    /// `before`, so the zeros of S meet finite bytes. `None` where the
    /// view's place, its row geometry or its width leaves the window outside
    /// one arena allocation's written bytes or the matrix body's rules.
    fn selection(
        &mut self,
        view: &Operand,
        at: At,
        walking: &[usize],
        copy: At,
        before: usize,
    ) -> Option<Event> {
        if view.encoding & 0xff != BF16 || at.index.is_some() {
            return None;
        }
        let Place::Fresh(fresh) = at.place else {
            return None;
        };
        let Some(&Slot::Arena(bytes)) = self.slots.get(fresh as usize) else {
            return None;
        };
        let (rows, pitch, inner) = match *walking {
            [inner] => (1, 0, inner),
            [outer, inner]
                if view.strides[outer] > view.strides[inner]
                    && (view.strides[outer] * 2)
                        .unsigned_abs()
                        .is_multiple_of(SELECTION_ROW_ALIGN) =>
            {
                (
                    view.extents[outer],
                    view.strides[outer].unsigned_abs(),
                    inner,
                )
            }
            _ => return None,
        };
        let (columns, step) =
            (view.extents[inner], view.strides[inner].unsigned_abs());
        let origin = u64::try_from(at.offset).ok()?;
        if !columns.is_multiple_of(SELECTION_FLIT)
            || step <= 1
            || !origin.is_multiple_of(2)
        {
            return None;
        }
        let lead = (origin % SELECTION_ROW_ALIGN) / 2;
        let start = origin - 2 * lead;
        let depth =
            (lead + (columns - 1) * step + 1).next_multiple_of(SELECTION_FLIT);
        if depth > DEPTH_PART
            || start + 2 * ((rows - 1) * pitch + depth) > bytes
        {
            return None;
        }
        let written = self.written_bytes(at.place, before, bytes)?;
        let window = |row: u64| {
            let from = (start + 2 * row * pitch) as usize;
            written
                .get(from..from + 2 * depth as usize)
                .is_some_and(|run| run.iter().all(|&flag| flag))
        };
        if !(0..rows).all(window) {
            return None;
        }
        // S as [columns, depth] rows: column j's 1.0 at window column
        // `lead + j·step`, read as B [depth, columns] at unit stride along K.
        let mut matrix = vec![0_u8; (2 * columns * depth) as usize];
        for column in 0..columns {
            let place = (2 * (column * depth + lead + column * step)) as usize;
            matrix[place..place + 2].copy_from_slice(&0x3f80_u16.to_le_bytes());
        }
        let selector = self.constant_at(matrix);
        let window = At {
            place: at.place,
            offset: i64::try_from(start).ok()?,
            index: None,
        };
        Some(row_event(
            Opcode::Gemm,
            &[
                (
                    0,
                    record(
                        view.encoding,
                        &[rows, depth],
                        &[pitch as i64, 1],
                        ROLE_READ,
                    ),
                    window,
                ),
                (
                    1,
                    record(
                        view.encoding,
                        &[depth, columns],
                        &[1, depth as i64],
                        ROLE_READ,
                    ),
                    selector,
                ),
                (
                    2,
                    record(
                        view.encoding,
                        &[rows, columns],
                        &[columns as i64, 1],
                        ROLE_WRITE,
                    ),
                    copy,
                ),
            ],
            &[],
        ))
    }

    /// The bytes of `place` (an allocation of `bytes` bytes) that rows
    /// ahead of event `before` write, a flag a byte. `None` for an
    /// allocation past one MiB.
    fn written_bytes(
        &self,
        place: Place,
        before: usize,
        bytes: u64,
    ) -> Option<Vec<bool>> {
        if bytes > 1 << 20 {
            return None;
        }
        let mut covered = vec![false; usize::try_from(bytes).ok()?];
        for (row, slots, writes) in self.touching(place, usize::MAX) {
            if row >= before || !writes {
                continue;
            }
            let Some((_, words, _)) = self.row(row) else {
                continue;
            };
            for &slot in &slots {
                let (Some(held), Some(at)) =
                    (operand(words, slot), self.address(row, slot))
                else {
                    continue;
                };
                if held.role == ROLE_READ {
                    continue;
                }
                let Some(width) = element(held.encoding) else {
                    continue;
                };
                let mut index = [0_u64; RANK];
                'elements: loop {
                    let offset = at.offset
                        + width
                            * (0..held.rank)
                                .map(|axis| {
                                    index[axis] as i64 * held.strides[axis]
                                })
                                .sum::<i64>();
                    for byte in offset..offset + width {
                        if let Some(flag) = usize::try_from(byte)
                            .ok()
                            .and_then(|byte| covered.get_mut(byte))
                        {
                            *flag = true;
                        }
                    }
                    let mut axis = held.rank;
                    loop {
                        if axis == 0 {
                            break 'elements;
                        }
                        axis -= 1;
                        index[axis] += 1;
                        if index[axis] < held.extents[axis] {
                            break;
                        }
                        index[axis] = 0;
                    }
                }
            }
        }
        Some(covered)
    }

    /// The row that alone writes `place`.
    fn writer(&self, place: Place) -> Option<usize> {
        let writers = self
            .touching(place, usize::MAX)
            .into_iter()
            .filter(|&(_, _, writes)| writes)
            .collect::<Vec<_>>();
        match writers.as_slice() {
            [(index, _, _)] => Some(*index),
            _ => None,
        }
    }

    /// Rows that read `place`, with their slots.
    fn readers(&self, place: Place) -> Vec<(usize, Vec<usize>)> {
        self.touching(place, usize::MAX)
            .into_iter()
            .filter(|&(_, _, writes)| !writes)
            .map(|(index, slots, _)| (index, slots))
            .collect()
    }

    fn temporary(&self, place: Place) -> bool {
        matches!(place, Place::Fresh(fresh) if matches!(self.slots.get(fresh as usize), Some(Slot::Arena(_))))
            && !self.stored(place)
            && !self.counted(place)
    }

    /// Whether a guard or an address counts an integer at `place`: the
    /// stage reads it at run time.
    fn counted(&self, place: Place) -> bool {
        self.counted.contains(&place)
    }

    /// The constant a `Fill` row alone writes at `place`.
    fn constant(&self, place: Place) -> Option<f64> {
        let index = self.writer(place)?;
        let (row, words, _) = self.row(index)?;
        (*row == Opcode::Fill && attribute(words, 0) == 0)
            .then(|| f64::from_bits(attribute(words, 1)))
    }

    /// Whether operand `slot` of row `index` and operand `other_slot` of row
    /// `other` name the same view.
    fn same(
        &self,
        index: usize,
        slot: usize,
        other: usize,
        other_slot: usize,
    ) -> bool {
        let (Some((_, a, _)), Some((_, b, _))) =
            (self.row(index), self.row(other))
        else {
            return false;
        };
        let (Some(x), Some(y)) = (operand(a, slot), operand(b, other_slot))
        else {
            return false;
        };
        self.address(index, slot) == self.address(other, other_slot)
            && x.encoding & 0xff == y.encoding & 0xff
            && x.rank == y.rank
            && x.extents[..x.rank] == y.extents[..y.rank]
            && x.strides[..x.rank] == y.strides[..y.rank]
    }

    /// Every `Reduce` of a value fold (sum, maximum, minimum, product)
    /// whose folded axes each hold one element answers each element
    /// itself: the row becomes the `Convert` of its input into its output
    /// of the same extents, which the folds then take as any copy. Answers
    /// the rewrites.
    fn single_folds(&mut self) -> usize {
        let mut rewrites = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Reduce, words, _)) = self.row(index) else {
                continue;
            };
            let (Some(x), Some(y)) = (operand(words, 0), operand(words, 1))
            else {
                continue;
            };
            let (fold, axes) = (attribute(words, 0), attribute(words, 1));
            if !matches!(
                fold,
                CLASS_FOLD_SUM
                    | CLASS_FOLD_MAX
                    | CLASS_FOLD_MIN
                    | CLASS_FOLD_PROD
            ) || axes == 0
                || (0..RANK).any(|axis| {
                    axes >> axis & 1 == 1
                        && (axis >= x.rank || x.extents[axis] != 1)
                })
                || y.rank != x.rank
                || y.extents[..y.rank] != x.extents[..x.rank]
            {
                continue;
            }
            let (Some(x_at), Some(y_at)) =
                (self.address(index, 0), self.address(index, 1))
            else {
                continue;
            };
            self.events[index] =
                row_event(Opcode::Convert, &[(0, x, x_at), (1, y, y_at)], &[0]);
            rewrites += 1;
        }
        rewrites
    }

    /// A `MapBinary` divide of a `Softmax`'s answers (the softmax's Y, or
    /// a `Convert` of it) by the sum of those answers along the softmax
    /// axis (a `Reduce` sum over the softmax's whole Y along its last axis,
    /// read by the divide alone) answers its dividend: each answer row sums
    /// to one. The divide becomes the `Convert` of its dividend into its Y,
    /// which the folds take as any copy, and the sum reaches nobody, as the
    /// supplied routing softmax ends at its divide Main (507). Answers the
    /// rewrites.
    fn softmax_sums(&mut self) -> usize {
        let mut rewrites = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::MapBinary, words, _)) = self.row(index) else {
                continue;
            };
            let (Some(v), Some(t), Some(n)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            if attribute(words, 0) != BINARY_DIV
                || v.rank != n.rank
                || v.extents[..v.rank] != n.extents[..n.rank]
                || v.encoding & 0xff != F32
                || n.encoding & 0xff != F32
            {
                continue;
            }
            let (Some(v_at), Some(t_at), Some(n_at)) = (
                self.address(index, 0),
                self.address(index, 1),
                self.address(index, 2),
            ) else {
                continue;
            };
            // The divisor: a sum of the softmax's whole answer rows along
            // their last axis, read by the divide alone.
            let Some(sum) = self.writer(t_at.place) else {
                continue;
            };
            let Some((Opcode::Reduce, sum_words, _)) = self.row(sum) else {
                continue;
            };
            let Some(x) = operand(sum_words, 0) else {
                continue;
            };
            if attribute(sum_words, 0) != CLASS_FOLD_SUM
                || x.rank == 0
                || attribute(sum_words, 1) != 1 << (x.rank - 1)
                || self.readers(t_at.place).len() != 1
                || t.encoding & 0xff != F32
            {
                continue;
            }
            let Some(x_at) = self.address(sum, 0) else {
                continue;
            };
            let Some(softmax) = self.writer(x_at.place) else {
                continue;
            };
            let Some((Opcode::Softmax, softmax_words, _)) = self.row(softmax)
            else {
                continue;
            };
            if operand(softmax_words, 1).is_some()
                || operand(softmax_words, 2).is_some()
                || !self.same(sum, 0, softmax, 3)
            {
                continue;
            }
            // The dividend: the softmax's answers, or a copy of them.
            let dividend = self.writer(v_at.place);
            let answers = dividend == Some(softmax)
                || dividend.is_some_and(|copy| {
                    matches!(self.row(copy), Some((Opcode::Convert, copy_words, _))
                        if operand(copy_words, 0)
                            .is_some_and(|from| from.encoding & 0xff == F32)
                            && self
                                .address(copy, 0)
                                .is_some_and(|from| from.place == x_at.place))
                });
            if !answers {
                continue;
            }
            self.events[index] =
                row_event(Opcode::Convert, &[(0, v, v_at), (1, n, n_at)], &[0]);
            rewrites += 1;
        }
        rewrites
    }

    /// The probability rows of masked attention, `Softmax(s + where(c, 0,
    /// -inf))` whose fully masked rows the safe form answers zero (`Eq`
    /// with -inf, `Not`, `Any` over the row, `Not`, `Select` of a zero
    /// `Fill`), become one `Softmax` of `s` under the Bool8 mask `c`, which
    /// answers masked positions zero and fully masked rows zeros as that
    /// chain does; a constant product after the matrix row writing `s`
    /// becomes the softmax scale. Answers the rewrites.
    fn masked_softmax(&mut self) -> usize {
        let mut rewrites = 0;
        for index in 0..self.events.len() {
            if let Some(rewrite) = self.masked(index) {
                let (words, relocations, removed, scale_from) = rewrite;
                if let Event::Row {
                    words: held,
                    relocations: moved,
                    ..
                } = &mut self.events[index]
                {
                    *held = words;
                    *moved = relocations;
                }
                for gone in removed {
                    self.events[gone] = Event::Removed;
                }
                if let Some(gemm) = scale_from
                    && let Event::Row { scale, .. } = &mut self.events[gemm]
                {
                    *scale = 1.0;
                }
                rewrites += 1;
            }
        }
        rewrites
    }

    #[allow(
        clippy::type_complexity,
        reason = "the tuple carries one masked row's words, relocations, \
                  columns and mask word to its single caller"
    )]
    fn masked(
        &self,
        index: usize,
    ) -> Option<(Vec<u64>, Vec<(u32, At)>, Vec<usize>, Option<usize>)> {
        let (row, words, relocations) = self.row(index)?;
        if *row != Opcode::Softmax
            || operand(words, 1).is_some()
            || operand(words, 2).is_some()
        {
            return None;
        }
        if !matches!(attribute(words, 0), 0 | 0x3ff0_0000_0000_0000)
            || attribute(words, 1) != 0
            || attribute(words, 2) != 0
        {
            return None;
        }
        let x = self.address(index, 0)?;
        let y = self.address(index, 3)?;
        if !self.temporary(x.place) || !self.temporary(y.place) {
            return None;
        }
        // x = s + m, m = where(c, 0, -inf).
        let add = self.writer(x.place)?;
        let (add_row, add_words, _) = self.row(add)?;
        if *add_row != Opcode::MapBinary
            || attribute(add_words, 0) != 0
            || !matches!(attribute(add_words, 2), 0 | 0x3ff0_0000_0000_0000)
            || !self.same(add, 2, index, 0)
        {
            return None;
        }
        let m = self.address(add, 1)?;
        if !self.temporary(m.place) || self.readers(m.place).len() != 1 {
            return None;
        }
        let choose = self.writer(m.place)?;
        let (choose_row, choose_words, _) = self.row(choose)?;
        if *choose_row != Opcode::Select {
            return None;
        }
        let (zero, floor) =
            (self.address(choose, 1)?, self.address(choose, 2)?);
        if self.constant(zero.place)? != 0.0
            || self.constant(floor.place)? != f64::NEG_INFINITY
        {
            return None;
        }
        let condition = operand(choose_words, 0)?;
        let chosen = operand(choose_words, 3)?;
        if condition.encoding & 0xff != BOOL8
            || condition.extents[..condition.rank]
                != chosen.extents[..chosen.rank]
        {
            return None;
        }
        let reader = operand(add_words, 1)?;
        let (groups, start) = walk(&reader, m.offset, &chosen)?;
        if groups.iter().any(|group| group.len() > 1) {
            return None;
        }
        let mut mask = reader;
        for (axis, group) in groups.iter().enumerate() {
            mask.strides[axis] =
                group.first().map_or(0, |&held| condition.strides[held]);
        }
        mask.encoding = condition.encoding;
        mask.role = ROLE_READ;
        if mask.rank == 0
            || (mask.extents[mask.rank - 1] != 1
                && mask.strides[mask.rank - 1] != 1)
        {
            return None;
        }
        let c = self.address(choose, 0)?;
        let first = (0..chosen.rank)
            .map(|axis| start[axis] as i64 * condition.strides[axis])
            .sum::<i64>();
        let mask_at = At {
            place: c.place,
            offset: c.offset + first,
            index: c.index,
        };
        // The safe chain on x, or none.
        let mut removed = vec![add];
        let mut output = (operand(words, 3)?, y);
        let others = self
            .readers(x.place)
            .into_iter()
            .filter(|(held, _)| *held != index)
            .collect::<Vec<_>>();
        if !others.is_empty() {
            let [(equal, _)] = others.as_slice() else {
                return None;
            };
            let (equal_row, equal_words, _) = self.row(*equal)?;
            if *equal_row != Opcode::MapBinary
                || attribute(equal_words, 0) != 10
                || operand(equal_words, 1).is_some()
                || attribute(equal_words, 1) != f64::NEG_INFINITY.to_bits()
                || !self.same(*equal, 0, index, 0)
            {
                return None;
            }
            // Each link: the one reader of the previous link's output.
            let link =
                |from: usize, slot: usize, row: Opcode| -> Option<usize> {
                    let place = self.address(from, slot)?.place;
                    if !self.temporary(place) {
                        return None;
                    }
                    let readers = self.readers(place);
                    let [(next, _)] = readers.as_slice() else {
                        return None;
                    };
                    (self.row(*next).map(|(held, _, _)| *held) == Some(row))
                        .then_some(*next)
                };
            let not = link(*equal, 2, Opcode::MapUnary)?;
            let any = link(not, 1, Opcode::Reduce)?;
            let again = link(any, 1, Opcode::MapUnary)?;
            let select = link(again, 1, Opcode::Select)?;
            let rank = operand(words, 0)?.rank;
            let (_, not_words, _) = self.row(not)?;
            let (_, any_words, _) = self.row(any)?;
            let (_, again_words, _) = self.row(again)?;
            let (_, select_words, _) = self.row(select)?;
            if attribute(not_words, 0) != 35
                || attribute(again_words, 0) != 35
                || attribute(any_words, 0) != 6
                || attribute(any_words, 1) != 1 << (rank - 1)
            {
                return None;
            }
            // where(none, 0, softmax): the zero a Fill writes, the
            // softmax output read by the Select alone.
            let select_zero = self.address(select, 1)?;
            if self.constant(select_zero.place)? != 0.0
                || self.address(select, 2)? != y
                || self.readers(y.place).len() != 1
                || operand(select_words, 0).is_none()
            {
                return None;
            }
            let (Some(out), Some(final_at)) =
                (operand(select_words, 3), self.address(select, 3))
            else {
                return None;
            };
            let held = operand(words, 3)?;
            if out.rank != held.rank
                || out.extents[..out.rank] != held.extents[..held.rank]
                || out.strides[..out.rank] != held.strides[..held.rank]
                || out.encoding & 0xff != F32
            {
                return None;
            }
            output = (out, final_at);
            removed.extend([*equal, not, any, again, select]);
        }
        // The scale of the matrix row writing s, where s feeds the sum alone.
        let s = self.address(add, 0)?;
        let mut scale_bits = attribute(words, 0);
        let mut scale_from = None;
        if let Some(gemm) = self.writer(s.place)
            && self.readers(s.place).len() == 1
            && self.temporary(s.place)
            && let Event::Row {
                row: Opcode::Gemm,
                scale,
                ..
            } = &self.events[gemm]
            && *scale != 1.0
            && scale_bits == 0
        {
            scale_bits = scale.to_bits();
            scale_from = Some(gemm);
        }
        let mut rewritten = words.clone();
        let mut source = operand(add_words, 0)?;
        source.role = ROLE_READ;
        put(&mut rewritten, 0, &source);
        put(&mut rewritten, 1, &mask);
        let mut out = output.0;
        out.role = ROLE_WRITE;
        put(&mut rewritten, 3, &out);
        let (operands, _) = head(&rewritten);
        rewritten[1 + operands * OPERAND_WORDS] = scale_bits;
        let mut moved = relocations
            .iter()
            .filter(|(word, _)| ![1_u32, 17, 49].contains(word))
            .copied()
            .collect::<Vec<_>>();
        moved.push((1, s));
        moved.push((17, mask_at));
        moved.push((49, output.1));
        Some((rewritten, moved, removed, scale_from))
    }

    /// Rows whose every written place is a temporary no later row reads;
    /// answers the rows removed.
    fn dead_rows(&mut self) -> usize {
        let mut removed = 0;
        for index in (0..self.events.len()).rev() {
            let Some((_, words, _)) = self.row(index) else {
                continue;
            };
            let (operands, _) = head(words);
            let mut written = Vec::new();
            for slot in 0..operands {
                if let Some(held) = operand(words, slot)
                    && held.role != ROLE_READ
                {
                    match self.address(index, slot) {
                        Some(at) => written.push(at.place),
                        None => {
                            written.clear();
                            written.push(Place::Word(u64::MAX));
                            break;
                        }
                    }
                }
            }
            if written.is_empty()
                || written
                    .iter()
                    .any(|&place| !self.temporary(place) || self.counted(place))
            {
                continue;
            }
            if written.iter().any(|&place| {
                self.readers(place)
                    .iter()
                    .any(|&(reader, _)| reader > index)
            }) {
                continue;
            }
            self.events[index] = Event::Removed;
            removed += 1;
        }
        // Allocations no row touches take no zeroing.
        let touched = (0..self.events.len())
            .filter_map(|index| self.row(index).map(|_| index))
            .flat_map(|index| {
                self.row(index)
                    .map(|(_, _, relocations)| {
                        relocations
                            .iter()
                            .map(|(_, at)| at.place)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        for event in &mut self.events {
            if let Event::Allocate { fresh, zeroed } = event
                && !touched.contains(&Place::Fresh(*fresh))
            {
                *zeroed = false;
            }
        }
        removed
    }

    /// The constant BF16 identity of `n` rows.
    fn identity(&mut self, n: u64) -> At {
        let mut bytes = vec![0_u8; (2 * n * n) as usize];
        for row in 0..n as usize {
            bytes[2 * (row * n as usize + row)..][..2]
                .copy_from_slice(&0x3f80_u16.to_le_bytes());
        }
        let index = match self.constants.iter().position(|held| *held == bytes)
        {
            Some(index) => index,
            None => {
                self.constants.push(bytes);
                self.constants.len() - 1
            }
        };
        At {
            place: Place::Constant(index as u64),
            offset: 0,
            index: None,
        }
    }

    /// Matrix rows whose B factor walks N at unit stride (each K step one
    /// row of N contiguous 16-bit elements) take B transposed: a row before
    /// the matrix row writes B's distinct batch points as a new temporary
    /// [.., N, K], and the row reads it at unit stride along K, the layout
    /// the matrix body reads. A BF16 B transposes on the matrix body as the
    /// product of the constant identity of N rows with B read as N columns
    /// of contiguous elements (each output element one exact product); any
    /// other encoding takes a transposing `Convert`. Answers the factors
    /// transposed.
    fn transpose_factors(&mut self) -> usize {
        let mut inserted = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, _)) = self.row(index) else {
                continue;
            };
            let words = words.clone();
            let Some(b) = operand(&words, 1) else {
                continue;
            };
            let Some(b_at) = self.address(index, 1) else {
                continue;
            };
            let rank = b.rank;
            if rank < 2 || element(b.encoding) != Some(2) {
                continue;
            }
            let (k, n) = (b.extents[rank - 2], b.extents[rank - 1]);
            if b.strides[rank - 1] != 1
                || b.strides[rank - 2] != n as i64
                || n % 8 != 0
                || n > 128
                || k % 16 != 0
                || k < 64
            {
                continue;
            }
            // The temporary keeps the batch axes B walks.
            let kept = (0..rank - 2)
                .filter(|&axis| b.extents[axis] > 1 && b.strides[axis] != 0)
                .collect::<Vec<_>>();
            let mut source = Operand {
                encoding: b.encoding,
                rank: kept.len() + 2,
                extents: [1; RANK],
                strides: [0; RANK],
                role: ROLE_READ,
            };
            let mut target = source;
            target.role = ROLE_WRITE;
            let mut step = (n * k) as i64;
            for (position, &axis) in kept.iter().enumerate() {
                source.extents[position] = b.extents[axis];
                source.strides[position] = b.strides[axis];
                target.extents[position] = b.extents[axis];
            }
            let last = kept.len();
            source.extents[last] = n;
            source.strides[last] = 1;
            source.extents[last + 1] = k;
            source.strides[last + 1] = n as i64;
            target.extents[last] = n;
            target.extents[last + 1] = k;
            target.strides[last + 1] = 1;
            target.strides[last] = k as i64;
            let mut dense = [0_i64; RANK];
            for position in (0..last).rev() {
                dense[position] = step;
                target.strides[position] = step;
                step *= b.extents[kept[position]] as i64;
            }
            let bytes = (step as u64) * 2;
            let fresh = self.slots.len() as u64;
            self.slots.push(Slot::Arena(bytes));
            self.bytes.push(bytes);
            let temporary = At {
                place: Place::Fresh(fresh),
                offset: 0,
                index: None,
            };
            // BF16 rows take the matrix body: Bᵀ = I · B read as K = N
            // columns of N contiguous elements, each row the identity's one
            // product; any other encoding takes the transposing conversion.
            let transposing = if b.encoding & 0xff == BF16 && n % 16 == 0 {
                let identity = self.identity(n);
                let (operands, attributes) =
                    operator::layout(Opcode::Gemm).unwrap_or((8, 2));
                let mut gemm = vec![
                    operator::Head {
                        tag: Opcode::Gemm.tag(),
                        operands,
                        attributes,
                    }
                    .word(),
                ];
                gemm.resize(
                    1 + usize::from(operands) * OPERAND_WORDS
                        + usize::from(attributes),
                    0,
                );
                let mut unit = Operand {
                    encoding: b.encoding,
                    rank: last + 2,
                    extents: [1; RANK],
                    strides: [0; RANK],
                    role: ROLE_READ,
                };
                unit.extents[last] = n;
                unit.extents[last + 1] = n;
                unit.strides[last] = n as i64;
                unit.strides[last + 1] = 1;
                let mut columns = source;
                columns.extents[last] = n;
                columns.strides[last] = 1;
                columns.extents[last + 1] = k;
                columns.strides[last + 1] = n as i64;
                put(&mut gemm, 0, &unit);
                put(&mut gemm, 1, &columns);
                put(&mut gemm, 2, &target);
                Event::Row {
                    row: Opcode::Gemm,
                    words: gemm,
                    relocations: vec![
                        (1, identity),
                        (17, b_at),
                        (33, temporary),
                    ],
                    scale: 1.0,
                }
            } else {
                let (operands, attributes) =
                    operator::layout(Opcode::Convert).unwrap_or((4, 1));
                let mut convert = vec![
                    operator::Head {
                        tag: Opcode::Convert.tag(),
                        operands,
                        attributes,
                    }
                    .word(),
                ];
                convert.resize(
                    1 + usize::from(operands) * OPERAND_WORDS
                        + usize::from(attributes),
                    0,
                );
                put(&mut convert, 0, &source);
                put(&mut convert, 1, &target);
                Event::Row {
                    row: Opcode::Convert,
                    words: convert,
                    relocations: vec![(1, b_at), (17, temporary)],
                    scale: 1.0,
                }
            };
            // B reads the temporary: kept axes at its strides, broadcast
            // axes at zero, K at one, N at K.
            let mut factor = b;
            for (axis, stride) in
                factor.strides.iter_mut().enumerate().take(rank - 2)
            {
                *stride = kept
                    .iter()
                    .position(|&held| held == axis)
                    .map_or(0, |position| dense[position]);
            }
            factor.strides[rank - 2] = 1;
            factor.strides[rank - 1] = k as i64;
            let mut rewritten = words.clone();
            put(&mut rewritten, 1, &factor);
            if let Event::Row {
                words: held,
                relocations,
                ..
            } = &mut self.events[index]
            {
                *held = rewritten;
                for entry in relocations.iter_mut() {
                    if entry.0 == 17 {
                        entry.1 = temporary;
                    }
                }
            }
            inserted.push((
                index,
                vec![
                    Event::Allocate {
                        fresh,
                        zeroed: false,
                    },
                    transposing,
                ],
            ));
        }
        let count = inserted.len();
        for (index, events) in inserted.into_iter().rev() {
            for event in events.into_iter().rev() {
                self.events.insert(index, event);
            }
        }
        count
    }

    /// Matrix rows of one output row per batch point (M one) over a batch
    /// axis that B broadcasts (extent one or stride zero) take that axis as
    /// M: A's rows and Y's rows walk it at their strides, so the matrix body
    /// reads each B batch point once for all of them. Y's rows along it lie
    /// N apart and A's at least K apart, the layout the matrix body reads;
    /// a row with a bias keeps its axes. Answers the rows rewritten.
    fn stack_rows(&mut self) -> usize {
        let mut stacked = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, _)) = self.row(index) else {
                continue;
            };
            let mut words = words.clone();
            let (Some(a), Some(b), Some(y)) =
                (operand(&words, 0), operand(&words, 1), operand(&words, 2))
            else {
                continue;
            };
            if operand(&words, 3).is_some()
                || a.rank != y.rank
                || b.rank != y.rank
                || y.rank < 3
            {
                continue;
            }
            let rank = y.rank;
            let (m, n, k) =
                (rank - 2, y.extents[rank - 1], a.extents[rank - 1]);
            if a.extents[m] != 1 || y.extents[m] != 1 {
                continue;
            }
            let Some(axis) = (0..m).rev().find(|&axis| {
                y.extents[axis] > 1
                    && a.extents[axis] == y.extents[axis]
                    && (b.extents[axis] == 1 || b.strides[axis] == 0)
                    && y.strides[axis] == n as i64
                    && a.strides[axis] >= k as i64
            }) else {
                continue;
            };
            let (operands, _) = head(&words);
            for slot in 0..operands {
                let Some(mut held) = operand(&words, slot) else {
                    continue;
                };
                if slot != 1 {
                    held.extents[m] = held.extents[axis];
                    held.strides[m] = held.strides[axis];
                }
                for at in axis..held.rank - 1 {
                    held.extents[at] = held.extents[at + 1];
                    held.strides[at] = held.strides[at + 1];
                }
                held.extents[held.rank - 1] = 1;
                held.strides[held.rank - 1] = 0;
                held.rank -= 1;
                put(&mut words, slot, &held);
            }
            if let Event::Row { words: held, .. } = &mut self.events[index] {
                *held = words;
                stacked += 1;
            }
        }
        stacked
    }

    /// Matrix rows of a depth K past [`DEPTH_PART`] and at most
    /// [`NARROW_OUTPUTS`] FP32 outputs per row, both factors at unit stride
    /// along K, split K into the fewest even parts of whole flits within
    /// [`DEPTH_PART`]: the first part writes Y, each later part writes a
    /// fresh FP32 temporary of Y's extents that an `Add` row then adds into
    /// Y in place. Every part then takes the matrix body's stationary form.
    /// Answers the rows split.
    fn split_depth(&mut self) -> usize {
        let mut inserted = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, relocations)) = self.row(index)
            else {
                continue;
            };
            let (words, relocations) = (words.clone(), relocations.clone());
            if let Event::Row { scale, .. } = &self.events[index]
                && *scale != 1.0
            {
                continue;
            }
            let (Some(a), Some(b), Some(y)) =
                (operand(&words, 0), operand(&words, 1), operand(&words, 2))
            else {
                continue;
            };
            if operand(&words, 3).is_some()
                || y.encoding & 0xff != F32
                || a.rank != y.rank
                || b.rank != y.rank
            {
                continue;
            }
            let rank = y.rank;
            let (k, n) = (a.extents[rank - 1], y.extents[rank - 1]);
            if k <= DEPTH_PART
                || n > NARROW_OUTPUTS
                || k % 16 != 0
                || a.strides[rank - 1] != 1
                || b.strides[rank - 2] != 1
                || b.extents[rank - 2] != k
            {
                continue;
            }
            let (Some(a_bytes), Some(b_bytes)) =
                (element(a.encoding), element(b.encoding))
            else {
                continue;
            };
            let (Some(a_at), Some(b_at), Some(y_at)) = (
                self.address(index, 0),
                self.address(index, 1),
                self.address(index, 2),
            ) else {
                continue;
            };
            let parts = k.div_ceil(DEPTH_PART);
            let flits = k / 16;
            let widths = (0..parts)
                .map(|part| {
                    16 * (flits / parts + u64::from(part < flits % parts))
                })
                .collect::<Vec<_>>();
            let part_words = |offset: u64,
                              width: u64|
             -> (Vec<u64>, Vec<(u32, At)>) {
                let mut held = words.clone();
                let (mut left, mut right) = (a, b);
                left.extents[rank - 1] = width;
                right.extents[rank - 2] = width;
                put(&mut held, 0, &left);
                put(&mut held, 1, &right);
                let moved = relocations
                    .iter()
                    .map(|&(word, at)| match word {
                        1 => (
                            word,
                            At {
                                offset: a_at.offset + (offset as i64) * a_bytes,
                                ..a_at
                            },
                        ),
                        17 => (
                            word,
                            At {
                                offset: b_at.offset + (offset as i64) * b_bytes,
                                ..b_at
                            },
                        ),
                        _ => (word, at),
                    })
                    .collect();
                (held, moved)
            };
            let (first, first_moved) = part_words(0, widths[0]);
            let mut events = Vec::new();
            let mut offset = widths[0];
            let mut dense = y;
            let mut step = 1_i64;
            for axis in (0..rank).rev() {
                dense.strides[axis] = step;
                step *= y.extents[axis] as i64;
            }
            let bytes = step as u64 * 4;
            for &width in &widths[1..] {
                let fresh = self.slots.len() as u64;
                self.slots.push(Slot::Arena(bytes));
                self.bytes.push(bytes);
                let temporary = At {
                    place: Place::Fresh(fresh),
                    offset: 0,
                    index: None,
                };
                let (mut held, mut moved) = part_words(offset, width);
                let mut out = dense;
                out.role = ROLE_WRITE;
                put(&mut held, 2, &out);
                for entry in moved.iter_mut() {
                    if entry.0 == 33 {
                        entry.1 = temporary;
                    }
                }
                let (operands, attributes) =
                    operator::layout(Opcode::MapBinary).unwrap_or((4, 3));
                let mut add = vec![
                    operator::Head {
                        tag: Opcode::MapBinary.tag(),
                        operands,
                        attributes,
                    }
                    .word(),
                ];
                add.resize(
                    1 + usize::from(operands) * OPERAND_WORDS
                        + usize::from(attributes),
                    0,
                );
                let (mut sum, mut term) = (y, dense);
                sum.role = ROLE_READ;
                term.role = ROLE_READ;
                put(&mut add, 0, &sum);
                put(&mut add, 1, &term);
                sum.role = ROLE_WRITE;
                put(&mut add, 2, &sum);
                events.push(Event::Allocate {
                    fresh,
                    zeroed: false,
                });
                events.push(Event::Row {
                    row: Opcode::Gemm,
                    words: held,
                    relocations: moved,
                    scale: 1.0,
                });
                events.push(Event::Row {
                    row: Opcode::MapBinary,
                    words: add,
                    relocations: vec![(1, y_at), (17, temporary), (33, y_at)],
                    scale: 1.0,
                });
                offset += width;
            }
            if let Event::Row {
                words: held,
                relocations: moved,
                ..
            } = &mut self.events[index]
            {
                *held = first;
                *moved = first_moved;
            }
            inserted.push((index + 1, events));
        }
        let count = inserted.len();
        for (index, events) in inserted.into_iter().rev() {
            for event in events.into_iter().rev() {
                self.events.insert(index, event);
            }
        }
        count
    }
}

/// The product row `Y ← Y · scale` over the FP32 output of a matrix row's
/// words, and the slots whose address is the output's.
fn scaled(gemm: &[u64], scale: f64) -> (Vec<u64>, [usize; 2]) {
    let (operands, attributes) =
        operator::layout(Opcode::MapBinary).unwrap_or((3, 3));
    let mut words = vec![
        operator::Head {
            tag: Opcode::MapBinary.tag(),
            operands,
            attributes,
        }
        .word(),
    ];
    words.resize(
        1 + usize::from(operands) * OPERAND_WORDS + usize::from(attributes),
        0,
    );
    if let Some(mut out) = operand(gemm, 2) {
        out.role = ROLE_READ;
        put(&mut words, 0, &out);
        out.role = ROLE_WRITE;
        put(&mut words, 2, &out);
    }
    let attribute = 1 + usize::from(operands) * OPERAND_WORDS;
    words[attribute] = 2;
    words[attribute + 1] = scale.to_bits();
    (words, [0, 2])
}

/// One operand record of a row the rewrites write.
fn record(
    encoding: u64,
    extents: &[u64],
    strides: &[i64],
    role: u64,
) -> Operand {
    let mut held = Operand {
        encoding,
        rank: extents.len(),
        extents: [1; RANK],
        strides: [0; RANK],
        role,
    };
    held.extents[..extents.len()].copy_from_slice(extents);
    held.strides[..strides.len()].copy_from_slice(strides);
    held
}

/// The row-major strides of `extents`.
/// Strides of a dense layout whose `outer` axes come first, in that order,
/// and every other axis after them, innermost, in its own order.
fn batches_inside(extents: &[u64], outer: &[usize]) -> Vec<i64> {
    let order = outer
        .iter()
        .copied()
        .chain((0..extents.len()).filter(|axis| !outer.contains(axis)))
        .collect::<Vec<_>>();
    let mut strides = vec![0_i64; extents.len()];
    let mut step = 1_i64;
    for &axis in order.iter().rev() {
        strides[axis] = step;
        step *= extents[axis] as i64;
    }
    strides
}

fn dense_strides(extents: &[u64]) -> Vec<i64> {
    let mut strides = vec![0_i64; extents.len()];
    let mut step = 1_i64;
    for axis in (0..extents.len()).rev() {
        strides[axis] = step;
        step *= extents[axis] as i64;
    }
    strides
}

/// A row of `row` over `operands` (slot, record, place) and `attributes`.
fn row_event(
    row: Opcode,
    operands: &[(usize, Operand, At)],
    attributes: &[u64],
) -> Event {
    let (count, attribute_count) = operator::layout(row).unwrap_or((0, 0));
    let (count, attribute_count) =
        (usize::from(count), usize::from(attribute_count));
    let mut words = vec![
        operator::Head {
            tag: row.tag(),
            operands: count as u8,
            attributes: attribute_count as u8,
        }
        .word(),
    ];
    words.resize(1 + count * OPERAND_WORDS + attribute_count, 0);
    for slot in 0..count {
        let base = 1 + slot * OPERAND_WORDS;
        for axis in 0..RANK {
            words[base + field::EXTENTS + axis] = 1;
        }
    }
    let mut relocations = Vec::with_capacity(operands.len());
    for &(slot, held, at) in operands {
        put(&mut words, slot, &held);
        relocations.push(((1 + slot * OPERAND_WORDS) as u32, at));
    }
    for (index, &attribute) in
        attributes.iter().enumerate().take(attribute_count)
    {
        words[1 + count * OPERAND_WORDS + index] = attribute;
    }
    Event::Row {
        row,
        words,
        relocations,
        scale: 1.0,
    }
}

/// Whether encoding `code` holds integers.
fn integral(code: u64) -> bool {
    matches!(code & 0xff, 7..=12)
}

/// The bytes of `value` in encoding `code`, where it holds it exactly.
fn encoded(value: f64, code: u64) -> Option<Vec<u8>> {
    let whole = value.fract() == 0.0;
    Some(match code & 0xff {
        F64 => value.to_le_bytes().to_vec(),
        F32 => {
            let single = value as f32;
            (f64::from(single) == value)
                .then(|| single.to_le_bytes().to_vec())?
        }
        BF16 => {
            let single = value as f32;
            (f64::from(single) == value && single.to_bits() & 0xffff == 0)
                .then(|| {
                    ((single.to_bits() >> 16) as u16).to_le_bytes().to_vec()
                })?
        }
        I64 if whole && value.abs() < 9.2e18 => {
            (value as i64).to_le_bytes().to_vec()
        }
        I32 if whole && value.abs() < 2.1e9 => {
            (value as i32).to_le_bytes().to_vec()
        }
        BOOL8 | 8 if whole && (0.0..256.0).contains(&value) => {
            vec![value as u8]
        }
        7 if whole && (-128.0..128.0).contains(&value) => {
            vec![value as i8 as u8]
        }
        9 if whole && value.abs() < 32768.0 => {
            (value as i16).to_le_bytes().to_vec()
        }
        _ => return None,
    })
}

/// The value the bytes `bytes` hold in encoding `code`.
fn decoded(bytes: &[u8], code: u64) -> Option<f64> {
    let take = |count: usize| bytes.get(..count);
    Some(match code & 0xff {
        F64 => f64::from_le_bytes(take(8)?.try_into().ok()?),
        F32 => f64::from(f32::from_le_bytes(take(4)?.try_into().ok()?)),
        BF16 => f64::from(f32::from_bits(
            u32::from(u16::from_le_bytes(take(2)?.try_into().ok()?)) << 16,
        )),
        I64 => i64::from_le_bytes(take(8)?.try_into().ok()?) as f64,
        I32 => f64::from(i32::from_le_bytes(take(4)?.try_into().ok()?)),
        9 => f64::from(i16::from_le_bytes(take(2)?.try_into().ok()?)),
        7 => f64::from(*take(1)?.first()? as i8),
        8 | BOOL8 => f64::from(*take(1)?.first()?),
        _ => return None,
    })
}

/// The (extent, stride) axes of `view` past its axes of one element,
/// adjacent axes that continue each other joined: two views of one place
/// and offset with equal axes here walk the same elements in the same order.
fn canonical(view: &Operand) -> Vec<(u64, i64)> {
    let mut axes: Vec<(u64, i64)> = Vec::with_capacity(view.rank);
    for axis in 0..view.rank {
        let (extent, stride) = (view.extents[axis], view.strides[axis]);
        if extent == 1 {
            continue;
        }
        match axes.last_mut() {
            Some(outer) if outer.1 == stride * extent as i64 => {
                outer.0 *= extent;
                outer.1 = stride;
            }
            _ => axes.push((extent, stride)),
        }
    }
    axes
}

/// `view` with its innermost axis cut to its first `extent` elements.
fn narrowed(view: &Operand, extent: Option<u64>) -> Operand {
    let mut held = *view;
    if let Some(extent) = extent
        && held.rank > 0
    {
        held.extents[held.rank - 1] = extent;
    }
    held
}

/// `view` without its axes of one element, rank one at least: the same
/// elements in the same order.
fn squeezed(view: &Operand) -> Operand {
    let mut held = *view;
    let axes = (0..view.rank)
        .filter(|&axis| view.extents[axis] > 1)
        .collect::<Vec<_>>();
    held.rank = axes.len().max(1);
    held.extents = [1; RANK];
    held.strides = [0; RANK];
    held.strides[0] = 1;
    for (kept, &axis) in axes.iter().enumerate() {
        held.extents[kept] = view.extents[axis];
        held.strides[kept] = view.strides[axis];
    }
    held
}

/// Whether attribute bits hold one: the absent word or 1.0.
fn unit(bits: u64) -> bool {
    bits == 0 || bits == 1.0_f64.to_bits()
}

/// Whether encoding `code` holds the floats the vector units convert.
fn floating(code: u64) -> bool {
    matches!(code & 0xff, F32 | BF16 | F16)
}

/// The attention heads among a matrix row's batch axes of more than one
/// element: an image axis and a KV-head axis that A, B and Y walk, and a
/// group axis B broadcasts (the query heads of one KV head), outermost
/// first; query head `h` is `kv · G + g`.
#[derive(Copy, Clone, Debug)]
struct Heads {
    image: Option<usize>,
    kv: Option<usize>,
    group: Option<usize>,
}

impl Heads {
    fn of(a: &Operand, b: &Operand, y: &Operand) -> Option<Self> {
        let rank = y.rank;
        if rank < 2 || a.rank != rank || b.rank != rank {
            return None;
        }
        let (mut walked, mut group) = (Vec::new(), None);
        for axis in 0..rank - 2 {
            let extent = y.extents[axis];
            if extent == 1 {
                continue;
            }
            if a.extents[axis] != extent || group.is_some() {
                return None;
            }
            if b.extents[axis] == 1 || b.strides[axis] == 0 {
                group = Some(axis);
            } else if b.extents[axis] == extent {
                walked.push(axis);
            } else {
                return None;
            }
        }
        let (image, kv) = match walked.as_slice() {
            [] => (None, None),
            [kv] => (None, Some(*kv)),
            [image, kv] => (Some(*image), Some(*kv)),
            _ => return None,
        };
        Some(Self { image, kv, group })
    }

    /// Images, KV heads and query heads per KV head.
    fn extents(&self, view: &Operand) -> [u64; 3] {
        [self.image, self.kv, self.group]
            .map(|axis| axis.map_or(1, |axis| view.extents[axis]))
    }

    fn stride(axis: Option<usize>, view: &Operand) -> i64 {
        axis.map_or(0, |axis| view.strides[axis])
    }

    /// The stride of query head `h` in `view`, whose KV and group axes
    /// continue each other.
    fn head(&self, view: &Operand) -> Option<i64> {
        match (self.kv, self.group) {
            (Some(kv), Some(group)) => (view.strides[kv]
                == view.extents[group] as i64 * view.strides[group])
                .then_some(view.strides[group]),
            (None, Some(axis)) | (Some(axis), None) => Some(view.strides[axis]),
            (None, None) => Some(0),
        }
    }
}

/// One attention chain behind a product `P·V`: the rows it folds, the
/// product `S = Q·Kᵀ` that opens it, the scale of its scores, its additive
/// mask (the view the sum reads, its place and the sum's output) and its
/// sinks (the concatenated column's source and its place).
#[derive(Clone)]
struct Chain {
    rows: Vec<usize>,
    scores: usize,
    scale: f64,
    mask: Option<(Operand, At, Operand)>,
    sinks: Option<(Operand, At)>,
    /// The class selects (`Planned::class_select`) on the chain's
    /// temporaries.
    selects: Vec<usize>,
}

impl Planned {
    /// The class mask row `index` writes its fold's identity under, where
    /// it is one of the in-place `Select` rows of [`Planned::mask`]: the
    /// mask's ordinal in `classed` and the identity.
    fn class_select(&self, index: usize) -> Option<(usize, f64)> {
        let (Opcode::Select, words, _) = self.row(index)? else {
            return None;
        };
        let condition = self.address(index, 0)?;
        let mask = self
            .classed
            .iter()
            .position(|(held, _, _)| *held == condition)?;
        let (input, output) =
            (self.address(index, 1)?, self.address(index, 3)?);
        if input != output {
            return None;
        }
        let identity =
            self.constant_value(self.address(index, 2)?, &operand(words, 2)?)?;
        Some((mask, identity))
    }

    /// The rows writing `place` other than its class selects, and the class
    /// selects.
    fn chain_writers(&self, place: Place) -> (Vec<usize>, Vec<usize>) {
        self.touching(place, usize::MAX)
            .into_iter()
            .filter(|&(_, _, writes)| writes)
            .map(|(index, _, _)| index)
            .partition(|&index| self.class_select(index).is_none())
    }

    /// The key mask the class selects `selects` of an attention chain over
    /// `keys` keys write their identities under: every select masks the
    /// innermost axis of its view from the view's first element, the score
    /// selects with -inf and the probability selects (`probability`) with
    /// zero, all keep the same keys at every value of the word and keep the
    /// positions past the keys (the sink column) at every value. Answers
    /// the mask's place, read from its first position.
    fn key_mask(
        &self,
        selects: &[usize],
        probability: &[usize],
        keys: u64,
    ) -> Option<At> {
        let (low, high) = self.span?;
        let mut kept = None::<(Vec<u64>, Vec<u64>)>;
        let mut place = None;
        for &index in selects {
            let (ordinal, identity) = self.class_select(index)?;
            let expected = if probability.contains(&index) {
                0.0
            } else {
                f64::NEG_INFINITY
            };
            if identity != expected {
                return None;
            }
            let (_, words, _) = self.row(index)?;
            let condition = operand(words, 0)?;
            let rank = condition.rank;
            if rank == 0
                || condition.strides[rank - 1] != 1
                || condition.strides[..rank - 1].iter().any(|&held| held != 0)
            {
                return None;
            }
            let (at, first, last) = &self.classed[ordinal];
            let width = first.len();
            let keys = usize::try_from(keys).ok()?;
            if width < keys
                || (keys..width).any(|position| {
                    first[position] > low || last[position] < high
                })
            {
                return None;
            }
            let held = (first[..keys].to_vec(), last[..keys].to_vec());
            match &kept {
                Some(kept) if *kept != held => return None,
                Some(_) => {}
                None => kept = Some(held),
            }
            place.get_or_insert(*at);
        }
        place
    }

    /// Whether row `reader` reads through operand `slot`, at the place where
    /// row `writer` writes through `out`, the first `extent` elements of
    /// each innermost run `writer` writes (every element without an
    /// extent), in `writer`'s order.
    fn feeds(
        &self,
        writer: usize,
        out: usize,
        reader: usize,
        slot: usize,
        extent: Option<u64>,
    ) -> bool {
        let (Some((_, written, _)), Some((_, read, _))) =
            (self.row(writer), self.row(reader))
        else {
            return false;
        };
        let (Some(y), Some(x)) = (operand(written, out), operand(read, slot))
        else {
            return false;
        };
        let (Some(y_at), Some(x_at)) =
            (self.address(writer, out), self.address(reader, slot))
        else {
            return false;
        };
        y_at == x_at
            && y_at.index.is_none()
            && y.encoding & 0xff == x.encoding & 0xff
            && canonical(&x) == canonical(&narrowed(&y, extent))
    }

    /// The rows that read `place`, in order.
    fn reader_rows(&self, place: Place) -> Vec<usize> {
        let mut rows = self
            .readers(place)
            .into_iter()
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        rows.sort_unstable();
        rows
    }

    /// The softmax whose probabilities row `pv` reads as its factor A (the
    /// first `keys` of each row), through conversions alone, the
    /// conversions, and the class selects on the way.
    #[allow(
        clippy::type_complexity,
        reason = "the softmax row, the conversions and the class selects of \
                  one chain go to the single caller"
    )]
    fn probabilities(
        &self,
        pv: usize,
        keys: u64,
    ) -> Option<(usize, Vec<usize>, Vec<usize>)> {
        let (mut links, mut reader, mut extent) = (Vec::new(), pv, Some(keys));
        let mut selects = Vec::new();
        loop {
            let at = self.address(reader, 0)?;
            if at.offset != 0
                || at.index.is_some()
                || !self.temporary(at.place)
                || self.reader_rows(at.place) != [reader]
            {
                return None;
            }
            let (writers, classed) = self.chain_writers(at.place);
            let [writer] = writers.as_slice() else {
                return None;
            };
            let writer = *writer;
            if classed
                .iter()
                .any(|&select| select <= writer || select >= reader)
            {
                return None;
            }
            selects.extend(classed);
            let (row, words, _) = self.row(writer)?;
            let out = match row {
                Opcode::Softmax => 3,
                Opcode::Convert => 1,
                _ => return None,
            };
            if writer >= reader || !self.feeds(writer, out, reader, 0, extent) {
                return None;
            }
            let (x, y) = (operand(words, 0)?, operand(words, out)?);
            if !floating(x.encoding)
                || !floating(y.encoding)
                || x.rank != y.rank
                || x.extents[..x.rank] != y.extents[..y.rank]
            {
                return None;
            }
            if *row == Opcode::Softmax {
                if operand(words, 1).is_some()
                    || operand(words, 2).is_some()
                    || !unit(attribute(words, 0))
                    || attribute(words, 1) != 0
                    || attribute(words, 2) != 0
                {
                    return None;
                }
                return Some((writer, links, selects));
            }
            links.push(writer);
            reader = writer;
            extent = None;
        }
    }

    /// The chain from the scores row `reader` reads through operand `slot`
    /// (rows of `columns` elements, read by `reader` and `also` alone) back
    /// to the product `S = Q·Kᵀ`: the subtraction of the row maximum next to
    /// the softmax (`shift`), conversions, one concatenated sink column, one
    /// additive mask and products and quotients by constants.
    fn scores(
        &self,
        reader: usize,
        slot: usize,
        also: Option<usize>,
        columns: u64,
        shift: bool,
        mut chain: Chain,
    ) -> Option<Chain> {
        let at = self.address(reader, slot)?;
        if at.offset != 0 || at.index.is_some() || !self.temporary(at.place) {
            return None;
        }
        let mut expected = vec![reader];
        expected.extend(also);
        expected.sort_unstable();
        if self.reader_rows(at.place) != expected {
            return None;
        }
        let (writers, classed) = self.chain_writers(at.place);
        if writers.iter().any(|&writer| writer >= reader)
            || classed.iter().any(|&select| {
                select >= reader
                    || writers.iter().any(|&writer| select <= writer)
            })
        {
            return None;
        }
        chain.selects.extend(classed);
        if let [first, second] = writers.as_slice() {
            return self.concatenated(
                reader,
                slot,
                at,
                columns,
                [*first, *second],
                chain,
            );
        }
        let [writer] = writers.as_slice() else {
            return None;
        };
        self.written(*writer, Some((reader, slot)), columns, shift, chain)
    }

    /// The step of [`Planned::scores`] at the row `writer`: its output read
    /// by `fed` (the reader and its operand), or one part of a
    /// concatenation [`Planned::concatenated`] places (`None`).
    fn written(
        &self,
        writer: usize,
        fed: Option<(usize, usize)>,
        columns: u64,
        shift: bool,
        mut chain: Chain,
    ) -> Option<Chain> {
        let feeds = |out| {
            fed.is_none_or(|(reader, slot)| {
                self.feeds(writer, out, reader, slot, None)
            })
        };
        let (row, words, _) = self.row(writer)?;
        match *row {
            Opcode::Gemm => {
                let (a, b, y) = (
                    operand(words, 0)?,
                    operand(words, 1)?,
                    operand(words, 2)?,
                );
                if !feeds(2)
                    || operand(words, 3).is_some()
                    || attribute(words, 1) != 0
                    || a.encoding & 0xff != BF16
                    || b.encoding & 0xff != BF16
                    || !floating(y.encoding)
                    || y.rank < 2
                    || y.extents[y.rank - 1] != columns
                {
                    return None;
                }
                let alpha = attribute(words, 0);
                if alpha != 0 {
                    chain.scale *= f64::from_bits(alpha);
                }
                if let Event::Row { scale, .. } = &self.events[writer] {
                    chain.scale *= *scale;
                }
                chain.scores = writer;
                Some(chain)
            }
            Opcode::Convert => {
                let (x, y) = (operand(words, 0)?, operand(words, 1)?);
                if !feeds(1)
                    || !floating(x.encoding)
                    || !floating(y.encoding)
                    || x.rank != y.rank
                    || x.extents[..x.rank] != y.extents[..y.rank]
                {
                    return None;
                }
                chain.rows.push(writer);
                self.scores(writer, 0, None, columns, shift, chain)
            }
            Opcode::MapBinary => {
                let y = operand(words, 2)?;
                if !feeds(2)
                    || !unit(attribute(words, 2))
                    || y.rank == 0
                    || y.extents[y.rank - 1] != columns
                {
                    return None;
                }
                chain.rows.push(writer);
                match (attribute(words, 0), operand(words, 1)) {
                    (op @ (BINARY_MUL | BINARY_DIV), None) => {
                        let constant = f64::from_bits(attribute(words, 1));
                        if op == BINARY_MUL {
                            chain.scale *= constant;
                        } else {
                            chain.scale /= constant;
                        }
                        self.scores(writer, 0, None, columns, false, chain)
                    }
                    (BINARY_ADD, Some(_)) if chain.mask.is_none() => (0..2)
                        .find_map(|side| {
                            let mut tried = chain.clone();
                            tried.mask = Some((
                                operand(words, 1 - side)?,
                                self.address(writer, 1 - side)?,
                                y,
                            ));
                            self.scores(
                                writer, side, None, columns, false, tried,
                            )
                        }),
                    (BINARY_SUB, Some(maxima)) if shift => {
                        // `x − max(x)` along the row: x read whole by the
                        // subtraction and the row maximum alone.
                        let maxima_at = self.address(writer, 1)?;
                        if maxima.extents[maxima.rank - 1] != 1
                            || maxima_at.offset != 0
                            || !self.temporary(maxima_at.place)
                            || self.reader_rows(maxima_at.place) != [writer]
                        {
                            return None;
                        }
                        let reduce = self.writer(maxima_at.place)?;
                        let (Opcode::Reduce, reduce_words, _) =
                            self.row(reduce)?
                        else {
                            return None;
                        };
                        let x = operand(reduce_words, 0)?;
                        if reduce > writer
                            || x.rank == 0
                            || attribute(reduce_words, 0) != FOLD_MAX
                            || attribute(reduce_words, 1) != 1 << (x.rank - 1)
                            || self.address(reduce, 0)
                                != self.address(writer, 0)
                            || canonical(&x) != canonical(&operand(words, 0)?)
                            || canonical(&maxima)
                                != canonical(&operand(reduce_words, 1)?)
                        {
                            return None;
                        }
                        chain.rows.push(reduce);
                        self.scores(
                            writer,
                            0,
                            Some(reduce),
                            columns,
                            false,
                            chain,
                        )
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The scores of a concatenation `cat([s, sinks], -1)`: two conversions
    /// write the place `reader` reads, the first the leading `columns − 1`
    /// of each row from the scores `s`, the second the last column from
    /// sinks broadcast over the queries.
    fn concatenated(
        &self,
        reader: usize,
        slot: usize,
        at: At,
        columns: u64,
        writers: [usize; 2],
        mut chain: Chain,
    ) -> Option<Chain> {
        let (_, read, _) = self.row(reader)?;
        let whole = operand(read, slot)?;
        let bytes = element(whole.encoding)?;
        let mut parts = Vec::with_capacity(2);
        for writer in writers {
            let (row, words, _) = self.row(writer)?;
            let out = match row {
                Opcode::Convert => 1,
                Opcode::MapBinary => 2,
                _ => return None,
            };
            let (x, y) = (operand(words, 0)?, operand(words, out)?);
            let (x_at, y_at) =
                (self.address(writer, 0)?, self.address(writer, out)?);
            if !floating(x.encoding)
                || y.encoding & 0xff != whole.encoding & 0xff
                || x.rank != y.rank
                || y.rank == 0
                || x.extents[..x.rank] != y.extents[..y.rank]
                || y_at.place != at.place
                || y_at.index.is_some()
                || (y_at.offset - at.offset) % bytes != 0
            {
                return None;
            }
            let first = ((y_at.offset - at.offset) / bytes) as u64;
            let extent = y.extents[y.rank - 1];
            if canonical(&y) != canonical(&narrowed(&whole, Some(extent))) {
                return None;
            }
            parts.push((first, extent, writer, x, x_at));
        }
        parts.sort_by_key(|part| part.0);
        let [(0, scored, scores, _, _), (after, 1, sunk, sinks, sinks_at)] =
            parts.as_slice()
        else {
            return None;
        };
        if *after != *scored
            || scored + 1 != columns
            || chain.sinks.is_some()
            || self.row(*sunk)?.0 != &Opcode::Convert
        {
            return None;
        }
        chain.sinks = Some((*sinks, *sinks_at));
        chain.rows.push(*sunk);
        self.written(*scores, None, *scored, false, chain)
    }

    /// The `Attend` row of the attention chain whose probabilities matrix
    /// row `pv` multiplies by V, the rows before it (a mask's conversion to
    /// FP32 rows) and the chain's rows it takes the place of.
    fn attending(&mut self, pv: usize) -> Option<(Vec<Event>, Vec<usize>)> {
        let (row, words, _) = self.row(pv)?;
        if *row != Opcode::Gemm
            || operand(words, 3).is_some()
            || !unit(attribute(words, 0))
            || attribute(words, 1) != 0
        {
            return None;
        }
        if let Event::Row { scale, .. } = &self.events[pv]
            && *scale != 1.0
        {
            return None;
        }
        let words = words.clone();
        let (a2, b2, y2) = (
            operand(&words, 0)?,
            operand(&words, 1)?,
            operand(&words, 2)?,
        );
        if b2.encoding & 0xff != BF16
            || !matches!(y2.encoding & 0xff, F32 | BF16)
            || y2.rank < 2
            || a2.rank != y2.rank
        {
            return None;
        }
        let keys = a2.extents[a2.rank - 1];
        let (softmax, converts, probability) = self.probabilities(pv, keys)?;
        let width = operand(self.row(softmax)?.1, 3)
            .map(|y| y.extents[y.rank.max(1) - 1])?;
        let chain = self.scores(
            softmax,
            0,
            None,
            width,
            true,
            Chain {
                rows: vec![softmax],
                scores: usize::MAX,
                scale: 1.0,
                mask: None,
                sinks: None,
                selects: probability.clone(),
            },
        )?;
        // A class stage's selects keep the call's keys: one key mask over
        // the capacity's keys, every select the chain takes the place of.
        let key_mask = if chain.selects.is_empty() {
            None
        } else {
            Some(self.key_mask(&chain.selects, &probability, keys)?)
        };
        if chain.sinks.is_some() != (width == keys + 1)
            || (chain.sinks.is_none() && width != keys)
        {
            return None;
        }
        let qk = chain.scores;
        let (_, qk_words, _) = self.row(qk)?;
        let (a, b, y) = (
            operand(qk_words, 0)?,
            operand(qk_words, 1)?,
            operand(qk_words, 2)?,
        );
        let (heads, value_heads) =
            (Heads::of(&a, &b, &y)?, Heads::of(&a2, &b2, &y2)?);
        let [images, kv, group] = heads.extents(&y);
        let (r, r2) = (y.rank, y2.rank);
        let (queries, depth, value_depth) =
            (a.extents[r - 2], a.extents[r - 1], y2.extents[r2 - 1]);
        if value_heads.extents(&y2) != [images, kv, group]
            || y.extents[r - 1] != keys
            || b.extents[r - 2] != depth
            || y2.extents[r2 - 2] != queries
            || a2.extents[r2 - 2] != queries
            || b2.extents[r2 - 2] != keys
        {
            return None;
        }
        let count = kv * group;
        let q = record(
            a.encoding,
            &[images, queries, count, depth],
            &[
                Heads::stride(heads.image, &a),
                a.strides[r - 2],
                heads.head(&a)?,
                a.strides[r - 1],
            ],
            ROLE_READ,
        );
        let k = record(
            b.encoding,
            &[images, keys, kv, depth],
            &[
                Heads::stride(heads.image, &b),
                b.strides[r - 1],
                Heads::stride(heads.kv, &b),
                b.strides[r - 2],
            ],
            ROLE_READ,
        );
        let v = record(
            b2.encoding,
            &[images, keys, kv, value_depth],
            &[
                Heads::stride(value_heads.image, &b2),
                b2.strides[r2 - 2],
                Heads::stride(value_heads.kv, &b2),
                b2.strides[r2 - 1],
            ],
            ROLE_READ,
        );
        let out = record(
            y2.encoding,
            &[images, queries, count, value_depth],
            &[
                Heads::stride(value_heads.image, &y2),
                y2.strides[r2 - 2],
                value_heads.head(&y2)?,
                y2.strides[r2 - 1],
            ],
            ROLE_WRITE,
        );
        let (q_at, k_at, v_at, out_at) = (
            self.address(qk, 0)?,
            self.address(qk, 1)?,
            self.address(pv, 1)?,
            self.address(pv, 2)?,
        );
        // The mask: one run of keys per query, broadcast over every image
        // and head.
        let mask = match chain.mask {
            None => None,
            Some((m, m_at, sum)) => {
                let rank = m.rank;
                if rank < 2
                    || sum.rank != rank
                    || sum.extents[rank - 2] != queries
                    || m.extents[rank - 1] != keys
                    || (keys > 1 && m.strides[rank - 1] != 1)
                    || m_at.index.is_some()
                    || !matches!(m.encoding & 0xff, F32 | BF16)
                    || (0..rank - 2)
                        .any(|axis| m.extents[axis] > 1 && m.strides[axis] != 0)
                {
                    return None;
                }
                let along = if m.extents[rank - 2] == 1 {
                    0
                } else {
                    m.strides[rank - 2]
                };
                Some((
                    record(
                        m.encoding,
                        &[queries, keys],
                        &[along, m.strides[rank - 1]],
                        ROLE_READ,
                    ),
                    m_at,
                ))
            }
        };
        // The sinks: one per head, broadcast over images and queries.
        let sinks = match chain.sinks {
            None => None,
            Some((s, s_at)) => {
                let walking = (0..s.rank)
                    .filter(|&axis| s.extents[axis] > 1 && s.strides[axis] != 0)
                    .collect::<Vec<_>>();
                let stride = match walking.as_slice() {
                    [] if count == 1 => 0,
                    [axis]
                        if *axis + 2 < s.rank && s.extents[*axis] == count =>
                    {
                        s.strides[*axis]
                    }
                    _ => return None,
                };
                if !matches!(s.encoding & 0xff, F32 | BF16)
                    || s_at.index.is_some()
                {
                    return None;
                }
                Some((record(s.encoding, &[count], &[stride], ROLE_READ), s_at))
            }
        };
        let mut rows = chain.rows;
        rows.extend(converts);
        rows.extend(chain.selects);
        rows.push(qk);
        // Every operand the chain reads before `pv` holds still from the
        // chain's first row to `pv`; `P·V` reads V at `pv` in both forms.
        let first = rows.iter().copied().min()?;
        let inputs = [Some(q_at), Some(k_at)]
            .into_iter()
            .chain([mask.map(|held| held.1), sinks.map(|held| held.1)])
            .flatten();
        for input in inputs {
            if self.touching(input.place, usize::MAX).iter().any(
                |&(index, _, writes)| {
                    writes && index > first && index < pv && !rows.contains(&index)
                },
            ) || self.events[first..pv].iter().any(|event| {
                matches!(event, Event::Store { at, .. } if at.place == input.place)
            }) {
                return None;
            }
        }
        let mut events = Vec::new();
        let mask = match key_mask {
            // A class stage's key mask joins the chain's mask as -inf over
            // the keys the call leaves out, in FP32 rows; a temporary K
            // takes zeros there, so every score the mask leaves out is
            // finite before it.
            Some(key_mask) => {
                let wide = self.arena(queries * keys * 4);
                let dense = |role: u64| {
                    record(F32, &[queries, keys], &[keys as i64, 1], role)
                };
                events.push(match mask {
                    Some((m, m_at)) => row_event(
                        Opcode::Convert,
                        &[(0, m, m_at), (1, dense(ROLE_WRITE), wide)],
                        &[0],
                    ),
                    None => row_event(
                        Opcode::Fill,
                        &[(0, dense(ROLE_WRITE), wide)],
                        &[FILL_CONSTANT, 0.0_f64.to_bits(), 0],
                    ),
                });
                let floor =
                    self.constant_at(identity_bytes(f64::NEG_INFINITY, F32)?);
                events.push(row_event(
                    Opcode::Select,
                    &[
                        (
                            0,
                            record(BOOL8, &[queries, keys], &[0, 1], ROLE_READ),
                            key_mask,
                        ),
                        (1, dense(ROLE_READ), wide),
                        (
                            2,
                            record(F32, &[queries, keys], &[0, 0], ROLE_READ),
                            floor,
                        ),
                        (3, dense(ROLE_WRITE), wide),
                    ],
                    &[],
                ));
                if self.temporary(k_at.place) {
                    let zero =
                        self.constant_at(identity_bytes(0.0, k.encoding)?);
                    let mut condition = record(
                        BOOL8,
                        &k.extents[..k.rank],
                        &[0; RANK][..k.rank],
                        ROLE_READ,
                    );
                    condition.strides[1] = 1;
                    let mut written = k;
                    written.role = ROLE_WRITE;
                    events.push(row_event(
                        Opcode::Select,
                        &[
                            (0, condition, key_mask),
                            (1, k, k_at),
                            (
                                2,
                                record(
                                    k.encoding,
                                    &k.extents[..k.rank],
                                    &[0; RANK][..k.rank],
                                    ROLE_READ,
                                ),
                                zero,
                            ),
                            (3, written, k_at),
                        ],
                        &[],
                    ));
                }
                Some((dense(ROLE_READ), wide))
            }
            // A BF16 mask whose rows differ by query reaches the
            // several-query products as FP32 rows.
            None => match mask {
                Some((m, m_at))
                    if queries > 1
                        && m.strides[0] != 0
                        && m.encoding & 0xff == BF16 =>
                {
                    let wide = self.arena(queries * keys * 4);
                    let dense = |role: u64| {
                        record(F32, &[queries, keys], &[keys as i64, 1], role)
                    };
                    events.push(row_event(
                        Opcode::Convert,
                        &[(0, m, m_at), (1, dense(ROLE_WRITE), wide)],
                        &[0],
                    ));
                    Some((dense(ROLE_READ), wide))
                }
                held => held,
            },
        };
        let mut operands =
            vec![(0, q, q_at), (1, k, k_at), (2, v, v_at), (3, out, out_at)];
        operands.extend(mask.map(|(m, at)| (4, m, at)));
        operands.extend(sinks.map(|(s, at)| (5, s, at)));
        let scale = if chain.scale == 1.0 {
            0
        } else {
            chain.scale.to_bits()
        };
        events.push(row_event(Opcode::Attend, &operands, &[scale, 0, 0, 0]));
        Some((events, rows))
    }

    /// Attention spelled as rows becomes one `Attend` row: `P·V` over
    /// `P = softmax(scale · Q·Kᵀ + mask)` with the row maximum's
    /// subtraction, conversions between float encodings, one concatenated
    /// sink column (dropped from P) and grouped KV heads B broadcasts, the
    /// chain's temporaries read within it alone. The row computes in FP32
    /// and rounds the probabilities to BF16 once (device numerics). Answers
    /// the chains folded.
    fn attention(&mut self) -> usize {
        let mut replacements = Vec::new();
        for pv in 0..self.events.len() {
            let Some((events, rows)) = self.attending(pv) else {
                continue;
            };
            for row in rows {
                self.events[row] = Event::Removed;
            }
            replacements.push((pv, events));
        }
        let folded = replacements.len();
        self.splice(replacements);
        folded
    }
}

/// The replay events of `stage`, folded where `folds` holds.
pub(crate) fn plan(stage: &Value, folds: bool) -> Result<Planned, String> {
    plan_rows(stage, folds, true)
}

/// [`plan`], with the matrix-body rewrites (factors transposed by an
/// identity product, B-broadcast batch axes stacked into M, K split into
/// parts) where `matrix` holds; a unit program that takes those forms
/// itself reads the traced matrix rows.
pub(crate) fn plan_rows(
    stage: &Value,
    folds: bool,
    matrix: bool,
) -> Result<Planned, String> {
    planned(stage, folds, matrix, false)
}

/// The plans a stage's command schedule tries, in order, each with its
/// label: the attention chains as `Attend` rows over the traced and over
/// the rewritten matrix rows (where the stage holds such a chain), then the
/// traced and the rewritten matrix rows.
pub(crate) fn plans(
    stage: &Value,
    folds: bool,
) -> Result<Vec<(&'static str, Planned)>, String> {
    let mut plans = Vec::with_capacity(4);
    for (label, matrix, attention) in [
        ("attending traced", false, true),
        ("attending rewritten", true, true),
        ("traced", false, false),
        ("rewritten", true, false),
    ] {
        let held = planned(stage, folds, matrix, attention)?;
        if !attention || held.attended > 0 {
            plans.push((label, held));
        }
    }
    Ok(plans)
}

fn planned(
    stage: &Value,
    folds: bool,
    matrix: bool,
    attention: bool,
) -> Result<Planned, String> {
    let events = stage
        .get("replay")
        .and_then(Value::as_array)
        .ok_or("the stage carries no replay")?;
    let table = stage
        .get("allocations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let fresh = stage
        .get("fresh")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let slots = table
        .iter()
        .map(|entry| match entry.get("port").and_then(Value::as_u64) {
            Some(word) => Ok(Slot::Port(word)),
            None => entry
                .get("arena")
                .and_then(Value::as_u64)
                .map(Slot::Arena)
                .ok_or_else(|| String::from("allocation entry")),
        })
        .collect::<Result<Vec<_>, String>>()?;
    let bytes = fresh
        .iter()
        .map(|held| held.get("bytes").and_then(Value::as_u64).unwrap_or(0))
        .collect::<Vec<_>>();
    let mut parsed = Vec::with_capacity(events.len());
    for event in events {
        if let Some(tag) = event.get("row").and_then(Value::as_u64) {
            let row = u16::try_from(tag)
                .ok()
                .and_then(Opcode::from_tag)
                .ok_or("replay row tag")?;
            let words = event
                .get("words")
                .and_then(Value::as_array)
                .ok_or("replay row words")?
                .iter()
                .map(|word| word.as_u64().ok_or("replay row word"))
                .collect::<Result<Vec<_>, _>>()?;
            let mut relocations = event
                .get("relocations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|relocation| {
                    let parts =
                        relocation.as_array().ok_or("replay relocation")?;
                    let word = parts
                        .first()
                        .and_then(Value::as_u64)
                        .ok_or("replay relocation word")?;
                    Ok((
                        u32::try_from(word)
                            .map_err(|_| "replay relocation word")?,
                        at(&Value::Array(parts[1..].to_vec()))?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            // Address words that count a row-written integer past their
            // relocated address.
            for index in event
                .get("indices")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let parts = index.as_array().ok_or("replay index")?;
                let word = parts
                    .first()
                    .and_then(Value::as_u64)
                    .and_then(|word| u32::try_from(word).ok())
                    .ok_or("replay index word")?;
                let scale = parts
                    .get(6)
                    .and_then(Value::as_i64)
                    .ok_or("replay index scale")?;
                let count = count_at(&parts[1..], scale)?;
                let held = relocations
                    .iter_mut()
                    .find(|(held, _)| *held == word)
                    .ok_or("replay index of an unrelocated word")?;
                held.1.index = Some(count);
            }
            parsed.push(Event::Row {
                row,
                words,
                relocations,
                scale: 1.0,
            });
        } else if let Some(target) = event.get("store") {
            let held = event
                .get("bytes")
                .and_then(Value::as_array)
                .ok_or("replay store bytes")?
                .iter()
                .map(|byte| {
                    byte.as_u64()
                        .and_then(|byte| u8::try_from(byte).ok())
                        .ok_or("replay store byte")
                })
                .collect::<Result<Vec<_>, _>>()?;
            let pointer = match event.get("pointer") {
                Some(Value::Null) | None => None,
                Some(pointer) => Some(at(pointer)?),
            };
            parsed.push(Event::Store {
                at: at(target)?,
                bytes: held,
                pointer,
            });
        } else if let Some(index) =
            event.get("allocate").and_then(Value::as_u64)
        {
            let zeroed = event
                .get("zeroed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            parsed.push(Event::Allocate {
                fresh: index,
                zeroed,
            });
        } else if let Some(source) = event.get("guard") {
            let parts = source.as_array().ok_or("replay guard")?;
            let bound = |name: &str| {
                event
                    .get(name)
                    .and_then(Value::as_i64)
                    .ok_or_else(|| format!("replay guard {name}"))
            };
            parsed.push(Event::Guard {
                at: count_at(parts, 0)?,
                low: bound("low")?,
                high: bound("high")?,
                except: event
                    .get("except")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|value| value.as_i64().ok_or("replay guard except"))
                    .collect::<Result<Vec<_>, _>>()?,
            });
        } else if let Some(source) = event.get("skip") {
            let parts = source.as_array().ok_or("replay skip")?;
            let number = |name: &str| {
                event
                    .get(name)
                    .and_then(Value::as_i64)
                    .ok_or_else(|| format!("replay skip {name}"))
            };
            parsed.push(Event::Skip {
                at: count_at(parts, 0)?,
                low: number("low")?,
                high: number("high")?,
                except: event
                    .get("except")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|value| value.as_i64().ok_or("replay skip except"))
                    .collect::<Result<Vec<_>, _>>()?,
                to: event
                    .get("to")
                    .and_then(Value::as_u64)
                    .ok_or("replay skip landing")?,
            });
        } else if let Some(id) = event.get("land").and_then(Value::as_u64) {
            parsed.push(Event::Land { id });
        } else if let Some(source) = event.get("live") {
            let parts = source.as_array().ok_or("replay live")?;
            let fields = event
                .get("fields")
                .and_then(Value::as_array)
                .ok_or("replay live fields")?
                .iter()
                .map(|pair| {
                    let pair = pair.as_array().ok_or("replay live field")?;
                    let part = |at: usize| {
                        pair.get(at)
                            .and_then(Value::as_u64)
                            .map(|value| value as usize)
                            .ok_or("replay live field")
                    };
                    Ok((part(0)?, part(1)?))
                })
                .collect::<Result<Vec<_>, String>>()?;
            parsed.push(Event::Live {
                at: count_at(parts, 0)?,
                capacity: event
                    .get("capacity")
                    .and_then(Value::as_u64)
                    .ok_or("replay live capacity")?,
                events: event
                    .get("events")
                    .and_then(Value::as_u64)
                    .ok_or("replay live events")?
                    as usize,
                fields,
            });
        } else if let Some(id) = event.get("repeat").and_then(Value::as_u64) {
            let slopes = event
                .get("slopes")
                .and_then(Value::as_array)
                .ok_or("replay repeat slopes")?
                .iter()
                .map(|entry| {
                    let parts = entry.as_array().ok_or("replay slope")?;
                    let number = |at: usize| {
                        parts
                            .get(at)
                            .and_then(Value::as_i64)
                            .ok_or("replay slope")
                    };
                    let word = u32::try_from(number(2)?)
                        .map_err(|_| "replay slope word")?;
                    let field = match number(1)? {
                        0 => Slope::Relocation(word),
                        1 => Slope::Index(word),
                        2 => Slope::At,
                        3 => Slope::Pointer,
                        _ => return Err(String::from("replay slope kind")),
                    };
                    let offset = usize::try_from(number(0)?)
                        .map_err(|_| "replay slope event")?;
                    Ok((offset, field, number(3)?))
                })
                .collect::<Result<Vec<_>, String>>()?;
            parsed.push(Event::Repeat {
                id,
                copies: event
                    .get("copies")
                    .and_then(Value::as_u64)
                    .ok_or("replay repeat copies")?,
                slopes,
            });
        } else if let Some(source) = event.get("again") {
            let parts = source.as_array().ok_or("replay again")?;
            let number = |name: &str| {
                event
                    .get(name)
                    .and_then(Value::as_i64)
                    .ok_or_else(|| format!("replay again {name}"))
            };
            parsed.push(Event::Again {
                at: count_at(parts, 0)?,
                low: number("low")?,
                high: number("high")?,
                except: event
                    .get("except")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|value| value.as_i64().ok_or("replay again except"))
                    .collect::<Result<Vec<_>, _>>()?,
                step: number("step")?,
                to: event
                    .get("to")
                    .and_then(Value::as_u64)
                    .ok_or("replay again pass")?,
            });
        } else {
            return Err(format!("replay event {event}"));
        }
    }
    // The frame bytes the trace carries take the first constant ordinals.
    let constants = stage
        .get("replay_constants")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|text| {
            let text = text.as_str().ok_or("replay constant")?;
            (0..text.len() / 2)
                .map(|at| {
                    u8::from_str_radix(&text[2 * at..2 * at + 2], 16)
                        .map_err(|_| "replay constant byte")
                })
                .collect::<Result<Vec<u8>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let class = stage.get("replay_class").map(Class::read).transpose()?;
    port_words(&mut parsed, stage);
    let counted = counted_places(&parsed);
    let mut planned = Planned {
        events: parsed,
        slots,
        bytes,
        counted,
        constants,
        span: class.as_ref().map(|class| (class.low, class.high)),
        classed: Vec::new(),
        folds: (0, 0),
        softmaxes: 0,
        dead: 0,
        attended: 0,
        transposed: 0,
        stacked: 0,
        split: 0,
        streamed: false,
    };
    if let Some(class) = &class {
        planned.pad(class)?;
    }
    planned.passes()?;
    planned.live()?;
    // A guard that reads a plain copy of an integer reads the original: the
    // copy and the stores into its temporary then reach nobody.
    if planned.forwarded_guards() > 0 {
        planned.counted = counted_places(&planned.events);
        planned.dead += planned.dead_stores();
    }
    if folds {
        planned.dead += planned.dead_stores();
        loop {
            let (converts, products) = planned.pass();
            let converts = converts
                + planned.single_folds()
                + planned.destinations()
                + planned.softmax_sums();
            let softmaxes = planned.masked_softmax();
            let dead = planned.dead_rows();
            planned.folds.0 += converts;
            planned.folds.1 += products;
            planned.softmaxes += softmaxes;
            planned.dead += dead;
            if converts + products + softmaxes + dead == 0 {
                break;
            }
        }
        if attention {
            planned.attended = planned.attention();
            // A copy of the attention output takes the `Attend` row as its
            // writer.
            loop {
                let converts = planned.destinations();
                let dead = planned.dead_rows();
                planned.folds.0 += converts;
                planned.dead += dead;
                if converts + dead == 0 {
                    break;
                }
            }
        }
        // A matrix row of depth two takes two FP32 products on the vector
        // unit in every plan: each of its batch points as a matrix body
        // spends a DPE walk on four products. The copies around it then
        // meet elementwise rows, so the folds take them again.
        if planned.small_depth_products() > 0 {
            planned.streamed = true;
            loop {
                let (converts, products) = planned.pass();
                let converts = converts + planned.destinations();
                let dead = planned.dead_rows();
                planned.folds.0 += converts;
                planned.folds.1 += products;
                planned.dead += dead;
                if converts + products + dead == 0 {
                    break;
                }
            }
        }
        if matrix {
            planned.transposed = planned.transpose_factors();
            planned.stacked = planned.stack_rows();
            planned.split = planned.split_depth();
        }
    }
    Ok(planned)
}

/// Argument words that address one port name the port's lead word, the
/// word of its least offset: an address `word + offset` becomes `lead +
/// offset` moved by the two words' offsets in the port. A served call keeps
/// every word of a port at the offsets its bucket compiled, so each address
/// names the same bytes, and rows that reach one port through several words
/// touch one place.
fn port_words(events: &mut [Event], stage: &Value) {
    let mut ports =
        std::collections::BTreeMap::<(bool, u64), Vec<(i64, u64)>>::new();
    for (word, argument) in stage
        .get("arguments")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let port = match (
            argument.get("input").and_then(Value::as_u64),
            argument.get("output").and_then(Value::as_u64),
        ) {
            (Some(input), _) => (false, input),
            (None, Some(output)) => (true, output),
            (None, None) => continue,
        };
        let Some(offset) = argument.get("offset").and_then(Value::as_i64)
        else {
            continue;
        };
        ports.entry(port).or_default().push((offset, word as u64));
    }
    let mut moved = std::collections::BTreeMap::<u64, (u64, i64)>::new();
    for words in ports.values() {
        let Some(&(lead_offset, lead)) = words.iter().min() else {
            continue;
        };
        for &(offset, word) in words.iter().filter(|&&(_, word)| word != lead) {
            moved.insert(word, (lead, offset - lead_offset));
        }
    }
    if moved.is_empty() {
        return;
    }
    let rebase = |place: &mut Place, offset: &mut i64| {
        if let Place::Word(word) = *place
            && let Some(&(lead, delta)) = moved.get(&word)
        {
            *place = Place::Word(lead);
            *offset += delta;
        }
    };
    for event in events {
        match event {
            Event::Row { relocations, .. } => {
                for (_, at) in relocations {
                    rebase(&mut at.place, &mut at.offset);
                    if let Some(index) = &mut at.index {
                        rebase(&mut index.place, &mut index.offset);
                    }
                }
            }
            Event::Store { at, pointer, .. } => {
                rebase(&mut at.place, &mut at.offset);
                if let Some(pointer) = pointer {
                    rebase(&mut pointer.place, &mut pointer.offset);
                }
            }
            Event::Guard { at, .. }
            | Event::Skip { at, .. }
            | Event::Live { at, .. }
            | Event::Again { at, .. } => rebase(&mut at.place, &mut at.offset),
            Event::Allocate { .. }
            | Event::Land { .. }
            | Event::Repeat { .. }
            | Event::Removed => {}
        }
    }
}

/// The places a guard, a skip, a loop event or an index counts an integer
/// at: the stage reads them at run time.
fn counted_places(events: &[Event]) -> std::collections::BTreeSet<Place> {
    events
        .iter()
        .flat_map(|event| match event {
            Event::Guard { at, .. }
            | Event::Skip { at, .. }
            | Event::Live { at, .. }
            | Event::Again { at, .. } => vec![at.place],
            Event::Row { relocations, .. } => relocations
                .iter()
                .filter_map(|(_, at)| at.index.map(|index| index.place))
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

/// A planned stage as unit-command steps (`rows::compile`): the steps, the
/// linear-memory constants the rewrites add, and the first linear byte past
/// the arena and those constants.
pub(crate) struct Scheduled {
    pub(crate) steps: Vec<rows::Step>,
    pub(crate) table: (u64, Vec<u8>),
    pub(crate) end: u64,
    /// Scatters whose one index the call's memory holds, made copies at that
    /// index; FP64 reductions narrowed into their FP32 conversions.
    pub(crate) indexed: usize,
    pub(crate) narrowed: usize,
}

/// A one-element integer the stage knows at entry: `constant` plus the
/// integer of `bytes` at the guest address invocation word `word` holds
/// plus `offset`, where present.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Known {
    word: Option<(u64, i64, u8)>,
    constant: i64,
}

impl Planned {
    /// The rows that write the one-element integer temporary `place`, read
    /// as a value the stage knows at entry.
    fn known(
        &self,
        index: usize,
        slot: usize,
        values: &std::collections::BTreeMap<Place, Known>,
    ) -> Option<Known> {
        let (_, words, _) = self.row(index)?;
        let held = operand(words, slot)?;
        if count(&held) != 1 || !matches!(held.encoding & 0xff, 10 | 11) {
            return None;
        }
        let at = self.address(index, slot)?;
        if let Some(known) = values.get(&at.place) {
            return (at.offset == 0).then_some(*known);
        }
        // An input integer: memory the call passes and no row writes.
        let Place::Word(word) = at.place else {
            return None;
        };
        if self
            .touching(at.place, usize::MAX)
            .iter()
            .any(|&(_, _, writes)| writes)
            || self.stored(at.place)
        {
            return None;
        }
        Some(Known {
            word: Some((
                word,
                at.offset,
                if held.encoding & 0xff == 11 { 8 } else { 4 },
            )),
            constant: 0,
        })
    }

    /// Scatters of one index the stage knows at entry become copies into the
    /// table at that index: the index is the scaled entry integer of the
    /// copy's destination address. Answers the copies, by row and address
    /// word.
    fn entry_indices(
        &mut self,
    ) -> std::collections::BTreeMap<(usize, u32), rows::Index> {
        let mut values = std::collections::BTreeMap::<Place, Known>::new();
        let mut found = std::collections::BTreeMap::new();
        for index in 0..self.events.len() {
            let Some((row, words, relocations)) = self.row(index) else {
                continue;
            };
            let (row, words, relocations) =
                (*row, words.clone(), relocations.clone());
            let output = |slot: usize| {
                self.address(index, slot)
                    .filter(|at| at.offset == 0 && self.temporary(at.place))
                    .map(|at| at.place)
            };
            match row {
                Opcode::Fill => {
                    let (Some(held), Some(place)) =
                        (operand(&words, 0), output(0))
                    else {
                        continue;
                    };
                    if count(&held) != 1
                        || !matches!(held.encoding & 0xff, 10 | 11)
                    {
                        continue;
                    }
                    let value = f64::from_bits(attribute(&words, 1));
                    if value.fract() != 0.0 {
                        continue;
                    }
                    values.insert(
                        place,
                        Known {
                            word: None,
                            constant: value as i64,
                        },
                    );
                }
                Opcode::MapBinary => {
                    let op = attribute(&words, 0);
                    let (Some(held), Some(place)) =
                        (operand(&words, 2), output(2))
                    else {
                        continue;
                    };
                    if count(&held) != 1
                        || !matches!(held.encoding & 0xff, 10 | 11)
                        || op > 1
                    {
                        continue;
                    }
                    let (Some(left), Some(right)) = (
                        self.known(index, 0, &values),
                        self.known(index, 1, &values),
                    ) else {
                        continue;
                    };
                    let known = match (op, left.word, right.word) {
                        (0, word, None) | (0, None, word) => Known {
                            word,
                            constant: left.constant + right.constant,
                        },
                        (1, word, None) => Known {
                            word,
                            constant: left.constant - right.constant,
                        },
                        _ => continue,
                    };
                    values.insert(place, known);
                }
                Opcode::Scatter if attribute(&words, 1) == 0 => {
                    let axis = attribute(&words, 0) as usize;
                    let (Some(table), Some(source)) =
                        (operand(&words, 0), operand(&words, 2))
                    else {
                        continue;
                    };
                    let Some(known) = self.known(index, 1, &values) else {
                        continue;
                    };
                    if axis >= table.rank
                        || source.rank != table.rank
                        || source.extents[axis] != 1
                    {
                        continue;
                    }
                    let Some(bytes) = element(table.encoding) else {
                        continue;
                    };
                    if source.encoding & 0xff != table.encoding & 0xff {
                        continue;
                    }
                    let step = table.strides[axis] * bytes;
                    // The copy: source into the table's view at the index.
                    let (operands, attributes) =
                        operator::layout(Opcode::Convert).unwrap_or((4, 1));
                    let mut held = vec![
                        operator::Head {
                            tag: Opcode::Convert.tag(),
                            operands,
                            attributes,
                        }
                        .word(),
                    ];
                    held.resize(
                        1 + usize::from(operands) * OPERAND_WORDS
                            + usize::from(attributes),
                        0,
                    );
                    let mut x = source;
                    x.role = ROLE_READ;
                    put(&mut held, 0, &x);
                    let mut y = table;
                    y.extents[axis] = 1;
                    y.role = ROLE_WRITE;
                    put(&mut held, 1, &y);
                    let Some(table_at) = relocations
                        .iter()
                        .find(|(word, _)| *word == 1)
                        .map(|(_, at)| *at)
                    else {
                        continue;
                    };
                    let Some(source_at) = relocations
                        .iter()
                        .find(|(word, _)| {
                            *word == (1 + 2 * OPERAND_WORDS) as u32
                        })
                        .map(|(_, at)| *at)
                    else {
                        continue;
                    };
                    if table_at.index.is_some() {
                        continue;
                    }
                    let target = At {
                        place: table_at.place,
                        offset: table_at.offset + known.constant * step,
                        index: None,
                    };
                    self.events[index] = Event::Row {
                        row: Opcode::Convert,
                        words: held,
                        relocations: vec![
                            (1, source_at),
                            ((1 + OPERAND_WORDS) as u32, target),
                        ],
                        scale: 1.0,
                    };
                    if let Some((word, offset, bytes)) = known.word {
                        found.insert(
                            (index, (1 + OPERAND_WORDS) as u32),
                            rows::Index {
                                word: Some(word as u32),
                                offset,
                                bytes,
                                scale: step,
                                late: false,
                                bounds: None,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        found
    }

    /// A reduction into an FP64 temporary that one conversion to FP32 alone
    /// reads writes the conversion's output: the FP32 sum within device
    /// numerics. Answers the reductions narrowed.
    fn narrow_reductions(&mut self) -> usize {
        let mut narrowed = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Reduce, words, _)) = self.row(index) else {
                continue;
            };
            let Some(y) = operand(words, 1) else { continue };
            if y.encoding & 0xff != F64 {
                continue;
            }
            let Some(at) = self.address(index, 1) else {
                continue;
            };
            if at.offset != 0 || !self.temporary(at.place) {
                continue;
            }
            let readers = self.readers(at.place);
            let [(reader, slots)] = readers.as_slice() else {
                continue;
            };
            let Some((Opcode::Convert, convert, _)) = self.row(*reader) else {
                continue;
            };
            let (Some(x), Some(out)) =
                (operand(convert, 0), operand(convert, 1))
            else {
                continue;
            };
            if slots.as_slice() != [0]
                || out.encoding & 0xff != F32
                || count(&x) != count(&y)
                || count(&out) != count(&y)
                || self.address(*reader, 0) != Some(at)
            {
                continue;
            }
            let Some(target) = self.address(*reader, 1) else {
                continue;
            };
            let (reader, out) = (*reader, out);
            if let Event::Row {
                words, relocations, ..
            } = &mut self.events[index]
            {
                let mut held = out;
                held.role = ROLE_WRITE;
                put(words, 1, &held);
                for (word, address) in relocations.iter_mut() {
                    if *word == (1 + OPERAND_WORDS) as u32 {
                        *address = target;
                    }
                }
            }
            self.events[reader] = Event::Removed;
            narrowed += 1;
        }
        narrowed
    }

    /// The one row that writes temporary `place` whole at offset 0, with its
    /// readers.
    fn chain(&self, place: Place) -> Option<(usize, Vec<usize>)> {
        if !self.temporary(place) {
            return None;
        }
        let writer = self.writer(place)?;
        Some((
            writer,
            self.readers(place)
                .into_iter()
                .map(|(index, _)| index)
                .collect(),
        ))
    }

    /// The temporary operand `slot` of row `index` names at offset 0.
    fn temporary_at(&self, index: usize, slot: usize) -> Option<Place> {
        self.address(index, slot)
            .filter(|at| at.offset == 0 && self.temporary(at.place))
            .map(|at| at.place)
    }

    /// RMS normalisation spelled as rows becomes one `Normalize` row:
    /// `y = gamma · bf16(f32(x) · rsqrt(mean(f32(x)²) + eps))`, or the gain
    /// taken in FP32 ahead of the one rounding,
    /// `y = bf16(gamma · (f32(x) · rsqrt(mean(f32(x)²) + eps)))`, over the
    /// innermost axis of a BF16 `x`, the chain's temporaries read within the
    /// chain alone. Answers the chains folded.
    fn normalize_chains(&mut self) -> usize {
        let mut folded = 0;
        for index in 0..self.events.len() {
            // The chain's rows: the widening of `x`, the gain's row and slot,
            // the output's slot, the epsilon bits and the rows that leave.
            let found = match self.row(index) {
                Some((Opcode::MapBinary, words, _))
                    if attribute(words, 0) == 2
                        && operand(words, 2)
                            .is_some_and(|y| y.encoding & 0xff == BF16) =>
                {
                    let words = words.clone();
                    (0..2)
                        .find_map(|side| self.rms_chain(index, &words, side))
                        .map(|(x_row, gamma_slot, epsilon, removed)| {
                            (x_row, index, gamma_slot, 2, epsilon, removed)
                        })
                }
                Some((Opcode::Convert, _, _)) => self.rms_chain_wide(index),
                _ => None,
            };
            let Some((x_row, gamma_row, gamma_slot, y_slot, epsilon, removed)) =
                found
            else {
                continue;
            };
            let (Some((_, x_words, _)), Some((_, gamma_words, _))) =
                (self.row(x_row), self.row(gamma_row))
            else {
                continue;
            };
            let Some((_, y_words, _)) = self.row(index) else {
                continue;
            };
            let (Some(x), Some(gamma), Some(y)) = (
                operand(x_words, 0),
                operand(gamma_words, gamma_slot),
                operand(y_words, y_slot),
            ) else {
                continue;
            };
            let (Some(x_at), Some(gamma_at), Some(y_at)) = (
                self.address(x_row, 0),
                self.address(gamma_row, gamma_slot),
                self.address(index, y_slot),
            ) else {
                continue;
            };
            let (operands, attributes) =
                operator::layout(Opcode::Normalize).unwrap_or((5, 4));
            let mut held = vec![
                operator::Head {
                    tag: Opcode::Normalize.tag(),
                    operands,
                    attributes,
                }
                .word(),
            ];
            held.resize(
                1 + usize::from(operands) * OPERAND_WORDS
                    + usize::from(attributes),
                0,
            );
            put(
                &mut held,
                0,
                &Operand {
                    role: ROLE_READ,
                    ..x
                },
            );
            put(
                &mut held,
                1,
                &Operand {
                    role: ROLE_READ,
                    ..gamma
                },
            );
            put(
                &mut held,
                4,
                &Operand {
                    role: ROLE_WRITE,
                    ..y
                },
            );
            let tail = 1 + usize::from(operands) * OPERAND_WORDS;
            held[tail] = 0;
            held[tail + 1] = epsilon;
            held[tail + 2] = 0;
            held[tail + 3] = 1;
            let relocations = vec![
                (1, x_at),
                ((1 + OPERAND_WORDS) as u32, gamma_at),
                ((1 + 4 * OPERAND_WORDS) as u32, y_at),
            ];
            for row in removed {
                self.events[row] = Event::Removed;
            }
            self.events[index] = Event::Row {
                row: Opcode::Normalize,
                words: held,
                relocations,
                scale: 1.0,
            };
            folded += 1;
        }
        folded
    }

    /// The chain behind the gain product at `index` whose input `side`
    /// (0 or 1) is the normalised BF16 temporary: the row that widens `x`,
    /// the gain's slot, the epsilon bits and the rows the fold removes.
    fn rms_chain(
        &self,
        index: usize,
        words: &[u64],
        side: usize,
    ) -> Option<(usize, usize, u64, Vec<usize>)> {
        let only = |place: Place, reader: usize| -> Option<usize> {
            let (writer, readers) = self.chain(place)?;
            (readers == [reader]).then_some(writer)
        };
        let gamma_slot = 1 - side;
        let gamma = operand(words, gamma_slot)?;
        let y = operand(words, 2)?;
        if gamma.encoding & 0xff != BF16
            || gamma.rank == 0
            || gamma.strides[..gamma.rank - 1]
                .iter()
                .any(|&stride| stride != 0)
        {
            return None;
        }
        // t3 = bf16(t2): the narrowing conversion.
        let narrow = only(self.temporary_at(index, side)?, index)?;
        let (Opcode::Convert, narrow_words, _) = self.row(narrow)? else {
            return None;
        };
        if operand(narrow_words, 0)?.encoding & 0xff != F32 {
            return None;
        }
        // t2 = t0 · r.
        let scaled = only(self.temporary_at(narrow, 0)?, narrow)?;
        let (Opcode::MapBinary, scaled_words, _) = self.row(scaled)? else {
            return None;
        };
        if attribute(scaled_words, 0) != 2 {
            return None;
        }
        let wide_slot = (0..2).find(|&slot| {
            operand(scaled_words, slot)
                .is_some_and(|held| count(&held) == count(&y))
        })?;
        let inverse = only(self.temporary_at(scaled, 1 - wide_slot)?, scaled)?;
        // r = rsqrt(m2), m2 = m + eps, m = mean(t1).
        let (Opcode::MapUnary, inverse_words, _) = self.row(inverse)? else {
            return None;
        };
        if attribute(inverse_words, 0) != 10 {
            return None;
        }
        let shifted = only(self.temporary_at(inverse, 0)?, inverse)?;
        let (Opcode::MapBinary, shifted_words, _) = self.row(shifted)? else {
            return None;
        };
        if attribute(shifted_words, 0) != 0
            || operand(shifted_words, 1).is_some()
        {
            return None;
        }
        let epsilon = attribute(shifted_words, 1);
        let mean = only(self.temporary_at(shifted, 0)?, shifted)?;
        let (Opcode::Reduce, mean_words, _) = self.row(mean)? else {
            return None;
        };
        let source = operand(mean_words, 0)?;
        if attribute(mean_words, 0) != 1
            || source.rank == 0
            || attribute(mean_words, 1) != 1 << (source.rank - 1)
            || operand(mean_words, 1)?.encoding & 0xff != F32
        {
            return None;
        }
        // t1 = t0², t0 = f32(x).
        let squares = only(self.temporary_at(mean, 0)?, mean)?;
        let (Opcode::MapUnary, squares_words, _) = self.row(squares)? else {
            return None;
        };
        let op = attribute(squares_words, 0);
        if !(op == 37
            || op == 32 && f64::from_bits(attribute(squares_words, 1)) == 2.0)
        {
            return None;
        }
        let widened = self.temporary_at(squares, 0)?;
        if self.temporary_at(scaled, wide_slot) != Some(widened) {
            return None;
        }
        let (widen, mut readers) = self.chain(widened)?;
        readers.sort_unstable();
        let mut expected = vec![squares, scaled];
        expected.sort_unstable();
        if readers != expected {
            return None;
        }
        let (Opcode::Convert, widen_words, _) = self.row(widen)? else {
            return None;
        };
        let (x, t0) = (operand(widen_words, 0)?, operand(widen_words, 1)?);
        if x.encoding & 0xff != BF16
            || t0.encoding & 0xff != F32
            || x.extents[..x.rank] != y.extents[..y.rank]
        {
            return None;
        }
        Some((
            widen,
            gamma_slot,
            epsilon,
            vec![widen, squares, mean, shifted, inverse, scaled, narrow],
        ))
    }

    /// The wide chain behind the narrowing conversion at `index`:
    /// `y = bf16(gamma · (f32(x) · rsqrt(mean(f32(x)²) + eps)))`, the gain
    /// multiplied in FP32 ahead of the one rounding, as the `Normalize` row
    /// computes it. Answers the row that widens `x`, the gain's row and slot,
    /// the output's slot, the epsilon bits and the rows the fold removes.
    fn rms_chain_wide(
        &self,
        index: usize,
    ) -> Option<(usize, usize, usize, usize, u64, Vec<usize>)> {
        let only = |place: Place, reader: usize| -> Option<usize> {
            let (writer, readers) = self.chain(place)?;
            (readers == [reader]).then_some(writer)
        };
        let (Opcode::Convert, words, _) = self.row(index)? else {
            return None;
        };
        let y = operand(words, 1)?;
        if operand(words, 0)?.encoding & 0xff != F32
            || y.encoding & 0xff != BF16
        {
            return None;
        }
        // t3 = gamma · t2, in FP32.
        let gained = only(self.temporary_at(index, 0)?, index)?;
        let (Opcode::MapBinary, gained_words, _) = self.row(gained)? else {
            return None;
        };
        if attribute(gained_words, 0) != 2 {
            return None;
        }
        let side = (0..2).find(|&slot| {
            operand(gained_words, slot).is_some_and(|held| {
                held.encoding & 0xff == F32 && count(&held) == count(&y)
            })
        })?;
        let gamma_slot = 1 - side;
        let gamma = operand(gained_words, gamma_slot)?;
        if gamma.encoding & 0xff != BF16
            || gamma.rank == 0
            || gamma.strides[..gamma.rank - 1]
                .iter()
                .any(|&stride| stride != 0)
        {
            return None;
        }
        // t2 = t0 · r.
        let scaled = only(self.temporary_at(gained, side)?, gained)?;
        let (Opcode::MapBinary, scaled_words, _) = self.row(scaled)? else {
            return None;
        };
        if attribute(scaled_words, 0) != 2 {
            return None;
        }
        let wide_slot = (0..2).find(|&slot| {
            operand(scaled_words, slot)
                .is_some_and(|held| count(&held) == count(&y))
        })?;
        let inverse = only(self.temporary_at(scaled, 1 - wide_slot)?, scaled)?;
        // r = rsqrt(m2), m2 = m + eps, m = mean(t1).
        let (Opcode::MapUnary, inverse_words, _) = self.row(inverse)? else {
            return None;
        };
        if attribute(inverse_words, 0) != 10 {
            return None;
        }
        let shifted = only(self.temporary_at(inverse, 0)?, inverse)?;
        let (Opcode::MapBinary, shifted_words, _) = self.row(shifted)? else {
            return None;
        };
        if attribute(shifted_words, 0) != 0
            || operand(shifted_words, 1).is_some()
        {
            return None;
        }
        let epsilon = attribute(shifted_words, 1);
        let mean = only(self.temporary_at(shifted, 0)?, shifted)?;
        let (Opcode::Reduce, mean_words, _) = self.row(mean)? else {
            return None;
        };
        let source = operand(mean_words, 0)?;
        if attribute(mean_words, 0) != 1
            || source.rank == 0
            || attribute(mean_words, 1) != 1 << (source.rank - 1)
            || operand(mean_words, 1)?.encoding & 0xff != F32
        {
            return None;
        }
        // t1 = t0², t0 = f32(x).
        let squares = only(self.temporary_at(mean, 0)?, mean)?;
        let (Opcode::MapUnary, squares_words, _) = self.row(squares)? else {
            return None;
        };
        let op = attribute(squares_words, 0);
        if !(op == 37
            || op == 32 && f64::from_bits(attribute(squares_words, 1)) == 2.0)
        {
            return None;
        }
        let widened = self.temporary_at(squares, 0)?;
        if self.temporary_at(scaled, wide_slot) != Some(widened) {
            return None;
        }
        let (widen, mut readers) = self.chain(widened)?;
        readers.sort_unstable();
        let mut expected = vec![squares, scaled];
        expected.sort_unstable();
        if readers != expected {
            return None;
        }
        let (Opcode::Convert, widen_words, _) = self.row(widen)? else {
            return None;
        };
        let (x, t0) = (operand(widen_words, 0)?, operand(widen_words, 1)?);
        if x.encoding & 0xff != BF16
            || t0.encoding & 0xff != F32
            || x.extents[..x.rank] != y.extents[..y.rank]
        {
            return None;
        }
        Some((
            widen,
            gained,
            gamma_slot,
            1,
            epsilon,
            vec![widen, squares, mean, shifted, inverse, scaled, gained],
        ))
    }

    /// SiLU gating spelled as rows becomes one `Gated` row:
    /// `y = bf16(bf16(f32(g) · sigmoid(f32(g))) · u)` over BF16 `g` and `u`
    /// of `y`'s extents, the chain's temporaries read within the chain
    /// alone; the clamped gating `y = (clamp(u, lo, hi) + c) · (g′ ·
    /// sigmoid(α · g′))`, `g′ = min(g, L)`, takes its bounds, `α` and `c`
    /// as the row's attributes ([`Self::clamped_chain`]). Answers the chains
    /// folded.
    fn gated_chains(&mut self) -> usize {
        let mut folded = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::MapBinary, words, _)) = self.row(index) else {
                continue;
            };
            if attribute(words, 0) != 2 {
                continue;
            }
            let Some(y) = operand(words, 2) else { continue };
            if y.encoding & 0xff != BF16 {
                continue;
            }
            let words = words.clone();
            let found = (0..2)
                .find_map(|side| self.silu_chain(index, &words, side))
                .and_then(|(widen, up_slot, removed)| {
                    let (_, widen_words, _) = self.row(widen)?;
                    Some((
                        (operand(widen_words, 0)?, self.address(widen, 0)?),
                        (
                            operand(&words, up_slot)?,
                            self.address(index, up_slot)?,
                        ),
                        // SiLU, beta one, no clamps, no offset.
                        [
                            0,
                            0,
                            f64::NAN.to_bits(),
                            f64::NAN.to_bits(),
                            f64::NAN.to_bits(),
                            0,
                        ],
                        removed,
                    ))
                })
                .or_else(|| {
                    (0..2).find_map(|side| {
                        self.clamped_chain(index, &words, side)
                    })
                });
            let Some(((g, g_at), (up, up_at), gating, removed)) = found else {
                continue;
            };
            let Some(y_at) = self.address(index, 2) else {
                continue;
            };
            let (operands, attributes) =
                operator::layout(Opcode::Gated).unwrap_or((3, 6));
            let mut held = vec![
                operator::Head {
                    tag: Opcode::Gated.tag(),
                    operands,
                    attributes,
                }
                .word(),
            ];
            held.resize(
                1 + usize::from(operands) * OPERAND_WORDS
                    + usize::from(attributes),
                0,
            );
            put(
                &mut held,
                0,
                &Operand {
                    role: ROLE_READ,
                    ..g
                },
            );
            put(
                &mut held,
                1,
                &Operand {
                    role: ROLE_READ,
                    ..up
                },
            );
            put(
                &mut held,
                2,
                &Operand {
                    role: ROLE_WRITE,
                    ..y
                },
            );
            let tail = 1 + usize::from(operands) * OPERAND_WORDS;
            held[tail..tail + 6].copy_from_slice(&gating);
            let relocations = vec![
                (1, g_at),
                ((1 + OPERAND_WORDS) as u32, up_at),
                ((1 + 2 * OPERAND_WORDS) as u32, y_at),
            ];
            for row in removed {
                self.events[row] = Event::Removed;
            }
            self.events[index] = Event::Row {
                row: Opcode::Gated,
                words: held,
                relocations,
                scale: 1.0,
            };
            folded += 1;
        }
        folded
    }

    /// The chain behind the product at `index` whose input `side` is the
    /// rounded SiLU temporary: the widening row, the up operand's slot and
    /// the rows the fold removes.
    fn silu_chain(
        &self,
        index: usize,
        words: &[u64],
        side: usize,
    ) -> Option<(usize, usize, Vec<usize>)> {
        let only = |place: Place, reader: usize| -> Option<usize> {
            let (writer, readers) = self.chain(place)?;
            (readers == [reader]).then_some(writer)
        };
        let up_slot = 1 - side;
        let (up, y) = (operand(words, up_slot)?, operand(words, 2)?);
        if up.encoding & 0xff != BF16
            || up.extents[..up.rank] != y.extents[..y.rank]
        {
            return None;
        }
        // hb = bf16(h).
        let narrow = only(self.temporary_at(index, side)?, index)?;
        let (Opcode::Convert, narrow_words, _) = self.row(narrow)? else {
            return None;
        };
        if operand(narrow_words, 0)?.encoding & 0xff != F32 {
            return None;
        }
        // h = g32 · sigmoid(g32).
        let product = only(self.temporary_at(narrow, 0)?, narrow)?;
        let (Opcode::MapBinary, product_words, _) = self.row(product)? else {
            return None;
        };
        if attribute(product_words, 0) != 2 {
            return None;
        }
        let sigmoid_slot = (0..2).find(|&slot| {
            self.temporary_at(product, slot)
                .and_then(|place| self.writer(place))
                .and_then(|writer| self.row(writer))
                .is_some_and(|(row, held, _)| {
                    *row == Opcode::MapUnary && attribute(held, 0) == 12
                })
        })?;
        let sigmoid = only(self.temporary_at(product, sigmoid_slot)?, product)?;
        let widened = self.temporary_at(sigmoid, 0)?;
        if self.temporary_at(product, 1 - sigmoid_slot) != Some(widened) {
            return None;
        }
        let (widen, mut readers) = self.chain(widened)?;
        readers.sort_unstable();
        let mut expected = vec![sigmoid, product];
        expected.sort_unstable();
        if readers != expected {
            return None;
        }
        let (Opcode::Convert, widen_words, _) = self.row(widen)? else {
            return None;
        };
        let (g, wide) = (operand(widen_words, 0)?, operand(widen_words, 1)?);
        if g.encoding & 0xff != BF16
            || wide.encoding & 0xff != F32
            || g.extents[..g.rank] != y.extents[..y.rank]
        {
            return None;
        }
        Some((widen, up_slot, vec![widen, sigmoid, product, narrow]))
    }

    /// The clamped gating behind the product at `index` whose input `side`
    /// is the offset up temporary `clamp(u, lo, hi) + c`, its other input
    /// `g′ · sigmoid(α · g′)` over `g′ = min(g, L)`: the gate and up operands
    /// with their addresses, the `Gated` attributes (SiLU, `α`, `L`, `lo`,
    /// `hi`, `c`) and the rows the fold removes.
    fn clamped_chain(
        &self,
        index: usize,
        words: &[u64],
        side: usize,
    ) -> Option<Gating> {
        let only = |place: Place, reader: usize| -> Option<usize> {
            let (writer, readers) = self.chain(place)?;
            (readers == [reader]).then_some(writer)
        };
        let y = operand(words, 2)?;
        let alike =
            |view: Operand| view.extents[..view.rank] == y.extents[..y.rank];
        // A `MapUnary` of `op` over an operand of y's extents.
        let unary = |row: usize, op: u64| -> Option<&Vec<u64>> {
            let (Opcode::MapUnary, held, _) = self.row(row)? else {
                return None;
            };
            (attribute(held, 0) == op && alike(operand(held, 0)?))
                .then_some(held)
        };
        // A `MapBinary` of `op` by a scalar, alpha one: the scalar.
        let scalar = |row: usize, op: u64| -> Option<f64> {
            let (Opcode::MapBinary, held, _) = self.row(row)? else {
                return None;
            };
            (attribute(held, 0) == op
                && operand(held, 1).is_none()
                && attribute(held, 2) == 0
                && alike(operand(held, 0)?))
            .then(|| f64::from_bits(attribute(held, 1)))
        };
        let clamp = operator::Unary::Clamp.word();
        // clamp(u, lo, hi) + c.
        let shift = only(self.temporary_at(index, side)?, index)?;
        let offset = scalar(shift, BINARY_ADD)?;
        let up_bound = only(self.temporary_at(shift, 0)?, shift)?;
        let up_words = unary(up_bound, clamp)?;
        let up = (operand(up_words, 0)?, self.address(up_bound, 0)?);
        // g′ · sigmoid(α · g′).
        let product = only(self.temporary_at(index, 1 - side)?, index)?;
        let (Opcode::MapBinary, product_words, _) = self.row(product)? else {
            return None;
        };
        if attribute(product_words, 0) != BINARY_MUL
            || operand(product_words, 1).is_none()
        {
            return None;
        }
        let sigmoid_slot = (0..2).find(|&slot| {
            self.temporary_at(product, slot)
                .and_then(|place| self.writer(place))
                .is_some_and(|writer| {
                    unary(writer, operator::Unary::Sigmoid.word()).is_some()
                })
        })?;
        let sigmoid = only(self.temporary_at(product, sigmoid_slot)?, product)?;
        let scaled = only(self.temporary_at(sigmoid, 0)?, sigmoid)?;
        let alpha = scalar(scaled, BINARY_MUL)?;
        let bounded = self.temporary_at(scaled, 0)?;
        if self.temporary_at(product, 1 - sigmoid_slot) != Some(bounded) {
            return None;
        }
        let (gate_bound, mut readers) = self.chain(bounded)?;
        readers.sort_unstable();
        let mut expected = vec![scaled, product];
        expected.sort_unstable();
        if readers != expected {
            return None;
        }
        // g′ = min(g, L): a clamp bounded above alone.
        let gate_words = unary(gate_bound, clamp)?;
        if !f64::from_bits(attribute(gate_words, 1)).is_nan() {
            return None;
        }
        let gate = (operand(gate_words, 0)?, self.address(gate_bound, 0)?);
        Some((
            gate,
            up,
            [
                operator::Activation::Silu.word(),
                if alpha == 1.0 { 0 } else { alpha.to_bits() },
                attribute(gate_words, 2),
                attribute(up_words, 1),
                attribute(up_words, 2),
                offset.to_bits(),
            ],
            vec![gate_bound, scaled, sigmoid, product, up_bound, shift],
        ))
    }

    /// A `Gated` row whose gate and up operands are the alternate elements
    /// of one matrix row's BF16 output (the gate at the even places, the up
    /// at the odd ones), a temporary the `Gated` row alone reads, takes its
    /// gate in FP32: the matrix row writes its FP32 sums into a temporary
    /// of its own, one `Convert` rounds the up elements to BF16 ahead of the
    /// `Gated` row, and the gate keeps the sums with their bias as the
    /// official gated tasks keep them. Answers the rows widened.
    fn wide_gates(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Gated, words, _)) = self.row(index) else {
                continue;
            };
            let mut words = words.clone();
            let (Some(g), Some(u)) = (operand(&words, 0), operand(&words, 1))
            else {
                continue;
            };
            let (Some(g_at), Some(u_at)) =
                (self.address(index, 0), self.address(index, 1))
            else {
                continue;
            };
            let rank = g.rank;
            if rank == 0
                || g.encoding & 0xff != BF16
                || u.encoding & 0xff != BF16
                || u.rank != rank
                || g.extents != u.extents
                || g.strides != u.strides
                || g.strides[rank - 1] != 2
                || g_at.index.is_some()
                || u_at.index.is_some()
                || g_at.offset != 0
                || u_at != (At { offset: 2, ..g_at })
                || !self.temporary(g_at.place)
            {
                continue;
            }
            let Some(gemm) = self.writer(g_at.place) else {
                continue;
            };
            if self.readers(g_at.place).iter().any(|(at, _)| *at != index) {
                continue;
            }
            let Some((Opcode::Gemm, gemm_words, _)) = self.row(gemm) else {
                continue;
            };
            let Some(y) = operand(gemm_words, 2) else {
                continue;
            };
            // The output dense in row-major order, twice the gate's
            // innermost extent, the gate's other axes at its strides.
            let dense = dense_strides(&y.extents[..y.rank]);
            if y.encoding & 0xff != BF16
                || y.rank != rank
                || y.strides[..rank] != dense[..]
                || y.extents[rank - 1] != 2 * g.extents[rank - 1]
                || (0..rank - 1).any(|axis| {
                    y.extents[axis] != g.extents[axis]
                        || (g.extents[axis] > 1
                            && y.strides[axis] != g.strides[axis])
                })
                || self
                    .address(gemm, 2)
                    .is_none_or(|at| at != (At { offset: 0, ..g_at }))
            {
                continue;
            }
            let wide = self.arena(4 * count(&y));
            let rounded = self.arena(2 * count(&u));
            if let Event::Row {
                words: held,
                relocations,
                ..
            } = &mut self.events[gemm]
            {
                put(
                    held,
                    2,
                    &Operand {
                        encoding: (y.encoding & !0xff) | F32,
                        ..y
                    },
                );
                for (word, address) in relocations.iter_mut() {
                    if *word == (1 + 2 * OPERAND_WORDS) as u32 {
                        *address = wide;
                    }
                }
            }
            let gate = Operand {
                encoding: (g.encoding & !0xff) | F32,
                ..g
            };
            let up = record(
                (u.encoding & !0xff) | BF16,
                &u.extents[..rank],
                &dense_strides(&u.extents[..rank]),
                ROLE_WRITE,
            );
            let convert = row_event(
                Opcode::Convert,
                &[
                    (
                        0,
                        Operand {
                            encoding: (u.encoding & !0xff) | F32,
                            ..u
                        },
                        At { offset: 4, ..wide },
                    ),
                    (1, up, rounded),
                ],
                &[0, 0],
            );
            put(&mut words, 0, &gate);
            put(
                &mut words,
                1,
                &Operand {
                    role: ROLE_READ,
                    ..up
                },
            );
            let Some(Event::Row { relocations, .. }) =
                self.events.get(index).cloned()
            else {
                continue;
            };
            let relocations = relocations
                .into_iter()
                .map(|(word, address)| match word {
                    1 => (word, wide),
                    word if word == (1 + OPERAND_WORDS) as u32 => {
                        (word, rounded)
                    }
                    _ => (word, address),
                })
                .collect();
            replacements.push((
                index,
                vec![
                    convert,
                    Event::Row {
                        row: Opcode::Gated,
                        words,
                        relocations,
                        scale: 1.0,
                    },
                ],
            ));
        }
        let widened = replacements.len();
        self.splice(replacements);
        widened
    }

    /// A sum `y = gemm + r` whose matrix row writes one output row per batch
    /// point (M = 1) into a temporary only the sum reads, with no bias,
    /// alpha one and beta zero, becomes the matrix row with `r` as its bias
    /// writing `y`: one rounding of the FP32 sum plus `r`. A matrix row of
    /// E2M1 codes whose N stays at or below its K keeps its rounded output
    /// and the sum its own row, as the supplied down product rounds its sums
    /// to BF16 (cast `0x16` Main) and adds the bias in BF16 (alternating-run
    /// Main). Answers the sums folded.
    fn residual_bias(&mut self) -> usize {
        let mut folded = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::MapBinary, words, _)) = self.row(index) else {
                continue;
            };
            if attribute(words, 0) != 0 {
                continue;
            }
            let words = words.clone();
            let Some(y) = operand(&words, 2) else {
                continue;
            };
            for side in 0..2 {
                let Some(place) = self.temporary_at(index, side) else {
                    continue;
                };
                let Some((gemm, readers)) = self.chain(place) else {
                    continue;
                };
                if readers != [index] {
                    continue;
                }
                let Some((Opcode::Gemm, gemm_words, _)) = self.row(gemm) else {
                    continue;
                };
                let (Some(out), Some(r)) =
                    (operand(gemm_words, 2), operand(&words, 1 - side))
                else {
                    continue;
                };
                let alpha = attribute(gemm_words, 0);
                if operand(gemm_words, 3).is_some()
                    || (alpha != 0 && alpha != 1.0_f64.to_bits())
                    || attribute(gemm_words, 1) != 0
                    || out.rank < 2
                    || out.extents[out.rank - 2] != 1
                {
                    continue;
                }
                // The sum walks the matrix row's output densely, as `r` does
                // with stride one along N.
                let n = out.extents[out.rank - 1];
                if let (Some(a), Some(b)) =
                    (operand(gemm_words, 0), operand(gemm_words, 1))
                    && b.encoding & 0xff == E2M1
                    && a.rank > 0
                    && n <= a.extents[a.rank - 1]
                {
                    continue;
                }
                if count(&y) != count(&out)
                    || count(&r) != count(&out)
                    || dense_order(&y).is_none()
                    || r.rank == 0
                    || r.extents[r.rank - 1] != n
                    || (n > 1 && r.strides[r.rank - 1] != 1)
                    || r.extents[..r.rank - 1].iter().any(|&extent| extent != 1)
                    || y.extents[y.rank - 1] != n
                    || (n > 1 && y.strides[y.rank - 1] != 1)
                    || out.extents[..out.rank - 2]
                        .iter()
                        .any(|&extent| extent != 1)
                {
                    continue;
                }
                let (Some(r_at), Some(y_at)) =
                    (self.address(index, 1 - side), self.address(index, 2))
                else {
                    continue;
                };
                // The factors hold still between the matrix row and the sum.
                let factors = [self.address(gemm, 0), self.address(gemm, 1)];
                if factors.iter().any(|factor| {
                    factor.is_none_or(|at| {
                        self.touching(at.place, gemm).iter().any(
                            |&(row, _, writes)| {
                                writes && row > gemm && row < index
                            },
                        )
                    })
                }) {
                    continue;
                }
                // Bias [.., 1, N] and Y in the matrix row's rank.
                let mut bias = Operand {
                    encoding: r.encoding,
                    rank: out.rank,
                    extents: [1; RANK],
                    strides: [0; RANK],
                    role: ROLE_READ,
                };
                bias.extents[out.rank - 1] = n;
                bias.strides[out.rank - 1] = 1;
                let mut target = out;
                target.encoding = y.encoding;
                target.role = ROLE_WRITE;
                let mut held = gemm_words.clone();
                put(&mut held, 2, &target);
                put(&mut held, 3, &bias);
                let Event::Row { relocations, .. } = &self.events[gemm] else {
                    continue;
                };
                let mut relocations = relocations
                    .iter()
                    .copied()
                    .filter(|&(word, _)| {
                        word != (1 + 2 * OPERAND_WORDS) as u32
                            && word != (1 + 3 * OPERAND_WORDS) as u32
                    })
                    .collect::<Vec<_>>();
                relocations.push(((1 + 2 * OPERAND_WORDS) as u32, y_at));
                relocations.push(((1 + 3 * OPERAND_WORDS) as u32, r_at));
                let moved = Event::Row {
                    row: Opcode::Gemm,
                    words: held,
                    relocations,
                    scale: 1.0,
                };
                // The matrix row moves to the sum's place: `r` holds its value
                // there.
                self.events[gemm] = Event::Removed;
                self.events[index] = moved;
                folded += 1;
                break;
            }
        }
        folded
    }

    /// A BF16 matrix row of depth two, or of depth up to [`SMALL_DEPTH`]
    /// whose A holds one row and whose B walks N at unit stride, forms its
    /// FP32 products and rounds their FP32 sum in depth order from positive
    /// zero to BF16. Keeping the products in FP32 preserves the matrix row's
    /// accumulation across every depth entry. Rows of several queries over a
    /// few keys (the short prefill's `P·V`) stay matrix rows: their FP32
    /// widenings gather two-byte fragments.
    fn small_depth_products(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, _)) = self.row(index) else {
                continue;
            };
            let alpha = attribute(words, 0);
            if (3..8).any(|slot| operand(words, slot).is_some())
                || (alpha != 0 && alpha != 1.0_f64.to_bits())
                || attribute(words, 1) != 0
            {
                continue;
            }
            let (Some(mut a), Some(mut b), Some(mut y)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let Event::Row { scale, .. } = &self.events[index] else {
                continue;
            };
            let rank = y.rank;
            if *scale != 1.0
                || rank < 2
                || a.rank != rank
                || b.rank != rank
                || [a.encoding, b.encoding, y.encoding]
                    .iter()
                    .any(|&code| code != BF16)
                || !(a.extents[rank - 1] == 2
                    || ((3..=SMALL_DEPTH).contains(&a.extents[rank - 1])
                        && a.extents[rank - 2] == 1
                        && b.strides[rank - 1] == 1
                        && b.extents[rank - 1] > 1))
                || b.extents[rank - 2] != a.extents[rank - 1]
                || a.extents[rank - 2] != y.extents[rank - 2]
                || b.extents[rank - 1] != y.extents[rank - 1]
                || (0..rank - 2).any(|axis| {
                    (a.extents[axis] != 1 && a.extents[axis] != y.extents[axis])
                        || (b.extents[axis] != 1
                            && b.extents[axis] != y.extents[axis])
                })
            {
                continue;
            }
            let (Some(a_at), Some(b_at), Some(y_at)) = (
                self.address(index, 0),
                self.address(index, 1),
                self.address(index, 2),
            ) else {
                continue;
            };
            let storage = |view: &Operand| {
                view.extents[..rank]
                    .iter()
                    .try_fold(4_u64, |n, &extent| n.checked_mul(extent))
                    .filter(|&n| n <= i64::MAX as u64)
            };
            let (Some(a_bytes), Some(b_bytes), Some(bytes)) =
                (storage(&a), storage(&b), storage(&y))
            else {
                continue;
            };
            let depth = a.extents[rank - 1] as i64;
            a.role = ROLE_READ;
            b.role = ROLE_READ;
            // The batch axes innermost in every FP32 temporary, the depth
            // axis outermost: each depth entry of A and of B, and each
            // product, walks its batch points at unit stride, the order
            // the output takes where it lands back in place of the batch
            // copies around the matrix row.
            let mut widened_a = record(
                F32,
                &a.extents[..rank],
                &batches_inside(&a.extents[..rank], &[rank - 1, rank - 2]),
                ROLE_WRITE,
            );
            let mut widened_b = record(
                F32,
                &b.extents[..rank],
                &batches_inside(&b.extents[..rank], &[rank - 2, rank - 1]),
                ROLE_WRITE,
            );
            let wide_a_at = self.arena(a_bytes);
            let wide_b_at = self.arena(b_bytes);
            let mut events = vec![
                row_event(
                    Opcode::Convert,
                    &[(0, a, a_at), (1, widened_a, wide_a_at)],
                    &[0, 0],
                ),
                row_event(
                    Opcode::Convert,
                    &[(0, b, b_at), (1, widened_b, wide_b_at)],
                    &[0, 0],
                ),
            ];
            widened_a.role = ROLE_READ;
            widened_b.role = ROLE_READ;
            a = widened_a;
            b = widened_b;
            let a_at = wide_a_at;
            let b_at = wide_b_at;
            let a_offset = a.strides[rank - 1] * 4;
            let b_offset = b.strides[rank - 2] * 4;
            for axis in 0..rank - 2 {
                if a.extents[axis] == 1 {
                    a.strides[axis] = 0;
                }
                if b.extents[axis] == 1 {
                    b.strides[axis] = 0;
                }
            }
            a.strides[rank - 1] = 0;
            b.strides[rank - 2] = 0;
            a.extents = y.extents;
            b.extents = y.extents;
            a.role = ROLE_READ;
            b.role = ROLE_READ;
            y.role = ROLE_WRITE;
            let mut product = record(
                F32,
                &y.extents[..rank],
                &batches_inside(&y.extents[..rank], &[rank - 2, rank - 1]),
                ROLE_WRITE,
            );
            let places =
                (0..depth).map(|_| self.arena(bytes)).collect::<Vec<_>>();
            let first = places[0];
            for (entry, &place) in places.iter().enumerate() {
                let entry = entry as i64;
                events.push(row_event(
                    Opcode::MapBinary,
                    &[
                        (
                            0,
                            a,
                            At {
                                offset: a_offset * entry,
                                ..a_at
                            },
                        ),
                        (
                            1,
                            b,
                            At {
                                offset: b_offset * entry,
                                ..b_at
                            },
                        ),
                        (2, product, place),
                    ],
                    &[BINARY_MUL, 0, 0],
                ));
            }
            let zero = self.constant_at(vec![0_u8; 4]);
            let scalar = record(F32, &[1], &[1], ROLE_READ);
            let input = Operand {
                role: ROLE_READ,
                ..product
            };
            // The matrix accumulator starts at positive zero, including
            // when both products are negative zero.
            events.push(row_event(
                Opcode::MapBinary,
                &[(0, input, first), (1, scalar, zero), (2, product, first)],
                &[BINARY_ADD, 0, 0],
            ));
            // Each depth entry past the first adds to the sum in depth
            // order; the last writes the BF16 output.
            let sum = product;
            product.role = ROLE_READ;
            for (entry, &place) in places.iter().enumerate().skip(1) {
                let (target, at) = if entry + 1 == places.len() {
                    (y, y_at)
                } else {
                    (sum, first)
                };
                events.push(row_event(
                    Opcode::MapBinary,
                    &[
                        (0, product, first),
                        (1, product, place),
                        (2, target, at),
                    ],
                    &[BINARY_ADD, 0, 0],
                ));
            }
            replacements.push((index, events));
        }
        let rewritten = replacements.len();
        self.splice(replacements);
        rewritten
    }

    /// A matrix row of depth one (K = 1) without bias, alpha or beta whose
    /// factors and output are FP32 is the elementwise product
    /// `y[.., m, n] = a[.., m, 0] · b[.., 0, n]`: one FP32 rounding, as the
    /// row's one product. It becomes a `MapBinary` product whose factors
    /// broadcast along N and M. Answers the rows rewritten.
    fn outer_products(&mut self) -> usize {
        let mut folded = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, _)) = self.row(index) else {
                continue;
            };
            let alpha = attribute(words, 0);
            if operand(words, 3).is_some()
                || (alpha != 0 && alpha != 1.0_f64.to_bits())
                || attribute(words, 1) != 0
            {
                continue;
            }
            let (Some(a), Some(b), Some(y)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let Event::Row {
                relocations, scale, ..
            } = &self.events[index]
            else {
                continue;
            };
            let rank = y.rank;
            if *scale != 1.0
                || rank < 2
                || a.rank != rank
                || b.rank != rank
                || [a.encoding, b.encoding, y.encoding]
                    .iter()
                    .any(|&code| code != F32)
                || a.extents[rank - 1] != 1
                || b.extents[rank - 2] != 1
                || a.extents[rank - 2] != y.extents[rank - 2]
                || b.extents[rank - 1] != y.extents[rank - 1]
            {
                continue;
            }
            // Batch axes: equal extents keep their strides, extent one
            // broadcasts.
            let batch = |view: &Operand| -> Option<[i64; RANK]> {
                let mut strides = [0_i64; RANK];
                for axis in 0..rank - 2 {
                    strides[axis] = if view.extents[axis] == y.extents[axis] {
                        view.strides[axis]
                    } else if view.extents[axis] == 1 {
                        0
                    } else {
                        return None;
                    };
                }
                Some(strides)
            };
            let (Some(mut a_strides), Some(mut b_strides)) =
                (batch(&a), batch(&b))
            else {
                continue;
            };
            a_strides[rank - 2] = if y.extents[rank - 2] == 1 {
                0
            } else {
                a.strides[rank - 2]
            };
            b_strides[rank - 1] = if y.extents[rank - 1] == 1 {
                0
            } else {
                b.strides[rank - 1]
            };
            let relocations = relocations
                .iter()
                .copied()
                .filter(|&(word, _)| (word as usize) < 1 + 3 * OPERAND_WORDS)
                .collect::<Vec<_>>();
            let (operands, attributes) =
                operator::layout(Opcode::MapBinary).unwrap_or((4, 3));
            let mut held = vec![
                operator::Head {
                    tag: Opcode::MapBinary.tag(),
                    operands,
                    attributes,
                }
                .word(),
            ];
            held.resize(
                1 + usize::from(operands) * OPERAND_WORDS
                    + usize::from(attributes),
                0,
            );
            put(
                &mut held,
                0,
                &Operand {
                    extents: y.extents,
                    strides: a_strides,
                    role: ROLE_READ,
                    ..a
                },
            );
            put(
                &mut held,
                1,
                &Operand {
                    extents: y.extents,
                    strides: b_strides,
                    role: ROLE_READ,
                    ..b
                },
            );
            put(
                &mut held,
                2,
                &Operand {
                    role: ROLE_WRITE,
                    ..y
                },
            );
            held[1 + usize::from(operands) * OPERAND_WORDS] =
                operator::Binary::Mul.word();
            self.events[index] = Event::Row {
                row: Opcode::MapBinary,
                words: held,
                relocations,
                scale: 1.0,
            };
            folded += 1;
        }
        folded
    }

    /// A matrix row's dense FP32 temporary that one conversion to BF16 alone
    /// reads, walking it in the same element order into a dense output,
    /// becomes the matrix row's BF16 output: the walks round each FP32 sum to
    /// nearest even once, as the conversion does. Answers the conversions
    /// folded.
    fn narrow_products(&mut self) -> usize {
        let mut folded = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Convert, words, _)) = self.row(index) else {
                continue;
            };
            let (Some(x), Some(y)) = (operand(words, 0), operand(words, 1))
            else {
                continue;
            };
            if x.encoding & 0xff != F32 || y.encoding & 0xff != BF16 {
                continue;
            }
            let Some(place) = self.temporary_at(index, 0) else {
                continue;
            };
            let Some((gemm, readers)) = self.chain(place) else {
                continue;
            };
            if readers != [index] {
                continue;
            }
            let Some((Opcode::Gemm, gemm_words, _)) = self.row(gemm) else {
                continue;
            };
            let Some(out) = operand(gemm_words, 2) else {
                continue;
            };
            if out.encoding & 0xff != F32
                || self.address(gemm, 2).is_none_or(|at| at.offset != 0)
            {
                continue;
            }
            // Both walks dense in row-major order over one count.
            let row_major = |view: &Operand| {
                let mut step = 1_i64;
                (0..view.rank).rev().all(|axis| {
                    let held =
                        view.extents[axis] == 1 || view.strides[axis] == step;
                    step *= view.extents[axis] as i64;
                    held
                })
            };
            if !row_major(&out)
                || !row_major(&x)
                || !row_major(&y)
                || count(&out) != count(&y)
                || count(&x) != count(&y)
                || self.address(index, 0).is_none_or(|at| at.offset != 0)
            {
                continue;
            }
            let Some(target) = self.address(index, 1) else {
                continue;
            };
            let mut narrowed = out;
            narrowed.encoding = (out.encoding & !0xff) | BF16;
            let Event::Row {
                words: held,
                relocations,
                ..
            } = &mut self.events[gemm]
            else {
                continue;
            };
            put(held, 2, &narrowed);
            for (word, address) in relocations.iter_mut() {
                if *word == (1 + 2 * OPERAND_WORDS) as u32 {
                    *address = target;
                }
            }
            self.events[index] = Event::Removed;
            folded += 1;
        }
        folded
    }

    /// A `Softmax` whose FP32 rows one `Gemm` alone reads, as its factor A,
    /// writes them as BF16: the matrix row rounds FP32 factor rows to BF16
    /// (nearest even) before its products, so the rows it multiplies keep
    /// their bits, and the softmax's rows and the factor's reads keep their
    /// element strides over the same temporary. Answers the rows narrowed.
    fn narrow_probabilities(&mut self) -> usize {
        let mut narrowed = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Softmax, words, _)) = self.row(index) else {
                continue;
            };
            let Some(y) = operand(words, 3) else { continue };
            if y.encoding & 0xff != F32 {
                continue;
            }
            let Some(place) = self.temporary_at(index, 3) else {
                continue;
            };
            if self.writer(place) != Some(index) {
                continue;
            }
            let readers = self.readers(place);
            let [(gemm, slots)] = readers.as_slice() else {
                continue;
            };
            let gemm = *gemm;
            let Some((Opcode::Gemm, gemm_words, _)) = self.row(gemm) else {
                continue;
            };
            let Some(a) = operand(gemm_words, 0) else {
                continue;
            };
            if slots.as_slice() != [0]
                || a.encoding & 0xff != F32
                || self
                    .address(gemm, 0)
                    .is_none_or(|at| at.offset != 0 || at.place != place)
            {
                continue;
            }
            let mut written = y;
            written.encoding = (y.encoding & !0xff) | BF16;
            let mut read = a;
            read.encoding = (a.encoding & !0xff) | BF16;
            if let Event::Row { words, .. } = &mut self.events[index] {
                put(words, 3, &written);
            }
            if let Event::Row { words, .. } = &mut self.events[gemm] {
                put(words, 0, &read);
            }
            narrowed += 1;
        }
        narrowed
    }

    /// An elementwise row's read operand of one element held in a replay
    /// constant, of an encoding wider than the row's output, whose value
    /// the output encoding holds exactly, reads that value in the output
    /// encoding: the row computes the same elements. Answers the operands
    /// narrowed.
    fn narrow_constants(&mut self) -> usize {
        let mut narrowed = 0;
        for index in 0..self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                continue;
            };
            if !matches!(
                row,
                Opcode::Select | Opcode::MapBinary | Opcode::MapTernary
            ) {
                continue;
            }
            let (operands, _) = head(words);
            let Some(out) = (0..operands)
                .filter_map(|slot| operand(words, slot))
                .find(|held| held.role == ROLE_WRITE)
            else {
                continue;
            };
            let target = out.encoding & 0xff;
            if !matches!(target, BF16 | F32) {
                continue;
            }
            for slot in 0..operands {
                let Some((_, words, _)) = self.row(index) else {
                    break;
                };
                let Some(held) = operand(words, slot) else {
                    continue;
                };
                let source = held.encoding & 0xff;
                if held.role != ROLE_READ
                    || !matches!(source, F64 | F32)
                    || source == target
                    || (0..held.rank).any(|axis| {
                        held.extents[axis] > 1 && held.strides[axis] != 0
                    })
                {
                    continue;
                }
                let Some(At {
                    place: Place::Constant(constant),
                    offset,
                    index: None,
                }) = self.address(index, slot)
                else {
                    continue;
                };
                let width = if source == F64 { 8 } else { 4 };
                let Some(bytes) =
                    self.constants.get(constant as usize).and_then(|bytes| {
                        bytes.get(
                            usize::try_from(offset).ok()?
                                ..usize::try_from(offset).ok()? + width,
                        )
                    })
                else {
                    continue;
                };
                let value = if source == F64 {
                    f64::from_le_bytes(bytes.try_into().unwrap_or_default())
                } else {
                    f64::from(f32::from_le_bytes(
                        bytes.try_into().unwrap_or_default(),
                    ))
                };
                let single = value as f32;
                let exact = f64::from(single) == value
                    || (value.is_nan() && single.is_nan());
                let narrow = match target {
                    BF16 if exact && single.to_bits() & 0xffff == 0 => {
                        ((single.to_bits() >> 16) as u16).to_le_bytes().to_vec()
                    }
                    F32 if exact => single.to_le_bytes().to_vec(),
                    _ => continue,
                };
                let place = match self
                    .constants
                    .iter()
                    .position(|held| *held == narrow)
                {
                    Some(position) => position,
                    None => {
                        self.constants.push(narrow);
                        self.constants.len() - 1
                    }
                };
                let mut read = held;
                read.encoding = (held.encoding & !0xff) | target;
                if let Event::Row {
                    words, relocations, ..
                } = &mut self.events[index]
                {
                    put(words, slot, &read);
                    let word = (1 + slot * OPERAND_WORDS) as u32;
                    for (held, at) in relocations.iter_mut() {
                        if *held == word {
                            *at = At {
                                place: Place::Constant(place as u64),
                                offset: 0,
                                index: None,
                            };
                        }
                    }
                }
                narrowed += 1;
            }
        }
        narrowed
    }

    /// A zeroed allocation the rows write whole before any row reads it
    /// takes no clearing. Answers the clearings dropped.
    fn whole_writes(&mut self) -> usize {
        let mut dropped = 0;
        for index in 0..self.events.len() {
            let Event::Allocate {
                fresh,
                zeroed: true,
            } = self.events[index]
            else {
                continue;
            };
            let bytes =
                self.bytes.get(fresh as usize).copied().unwrap_or(0) as usize;
            if bytes == 0 || bytes > 1 << 20 {
                continue;
            }
            let place = Place::Fresh(fresh);
            let mut covered = vec![false; bytes];
            let mut whole = false;
            for (row, slots, writes) in self.touching(place, usize::MAX) {
                if row < index {
                    continue;
                }
                let Some((_, words, _)) = self.row(row) else {
                    break;
                };
                let reads = slots.iter().any(|&slot| {
                    operand(words, slot)
                        .is_some_and(|held| held.role != ROLE_WRITE)
                });
                if reads || !writes {
                    break;
                }
                for &slot in &slots {
                    let (Some(held), Some(at)) =
                        (operand(words, slot), self.address(row, slot))
                    else {
                        continue;
                    };
                    let Some(width) = element(held.encoding) else {
                        continue;
                    };
                    let mut index = [0_u64; RANK];
                    'elements: loop {
                        let offset = at.offset
                            + width
                                * (0..held.rank)
                                    .map(|axis| {
                                        index[axis] as i64 * held.strides[axis]
                                    })
                                    .sum::<i64>();
                        for byte in offset..offset + width {
                            if let Some(flag) = usize::try_from(byte)
                                .ok()
                                .and_then(|byte| covered.get_mut(byte))
                            {
                                *flag = true;
                            }
                        }
                        let mut axis = held.rank;
                        loop {
                            if axis == 0 {
                                break 'elements;
                            }
                            axis -= 1;
                            index[axis] += 1;
                            if index[axis] < held.extents[axis] {
                                break;
                            }
                            index[axis] = 0;
                        }
                    }
                }
                if covered.iter().all(|&flag| flag) {
                    whole = true;
                    break;
                }
            }
            if whole {
                self.events[index] = Event::Allocate {
                    fresh,
                    zeroed: false,
                };
                dropped += 1;
            }
        }
        dropped
    }

    /// A new arena temporary of `bytes` bytes.
    fn arena(&mut self, bytes: u64) -> At {
        let fresh = self.slots.len() as u64;
        self.slots.push(Slot::Arena(bytes.max(1)));
        self.bytes.push(bytes.max(1));
        At {
            place: Place::Fresh(fresh),
            offset: 0,
            index: None,
        }
    }

    /// The place of constant `bytes`, equal bytes sharing one.
    fn constant_at(&mut self, bytes: Vec<u8>) -> At {
        let index = match self.constants.iter().position(|held| *held == bytes)
        {
            Some(index) => index,
            None => {
                self.constants.push(bytes);
                self.constants.len() - 1
            }
        };
        At {
            place: Place::Constant(index as u64),
            offset: 0,
            index: None,
        }
    }

    /// The one value a broadcast constant operand (every stride zero) reads.
    fn constant_value(&self, at: At, held: &Operand) -> Option<f64> {
        let Place::Constant(index) = at.place else {
            return None;
        };
        if at.index.is_some()
            || held.strides[..held.rank].iter().any(|&stride| stride != 0)
        {
            return None;
        }
        let bytes = self.constants.get(index as usize)?;
        decoded(
            bytes.get(usize::try_from(at.offset).ok()?..)?,
            held.encoding,
        )
    }

    /// The integers a place holds where `Fill` rows of constants and
    /// assigning `Scatter` rows of broadcast constants alone write it.
    fn integer_range(&self, place: Place) -> Option<(f64, f64)> {
        let writers = self
            .touching(place, usize::MAX)
            .into_iter()
            .filter(|&(_, _, writes)| writes)
            .collect::<Vec<_>>();
        if writers.is_empty() || self.stored(place) {
            return None;
        }
        let mut range: Option<(f64, f64)> = None;
        for (index, _, _) in writers {
            let (row, words, _) = self.row(index)?;
            let value = match row {
                Opcode::Fill if attribute(words, 0) == FILL_CONSTANT => {
                    f64::from_bits(attribute(words, 1))
                }
                Opcode::Scatter if attribute(words, 1) == COMBINE_ASSIGN => {
                    let source = operand(words, 2)?;
                    self.constant_value(self.address(index, 2)?, &source)?
                }
                _ => return None,
            };
            if value.fract() != 0.0 {
                return None;
            }
            range = Some(range.map_or((value, value), |(low, high)| {
                (low.min(value), high.max(value))
            }));
        }
        range
    }

    /// Replace each event of `replacements` by its rows, in place.
    fn splice(&mut self, mut replacements: Vec<(usize, Vec<Event>)>) {
        replacements.sort_by_key(|(index, _)| core::cmp::Reverse(*index));
        for (index, events) in replacements {
            self.events.splice(index..=index, events);
        }
    }

    /// `Gather` and `Scatter` rows of one index per element whose index
    /// walks the row's axis alone (extent one on every other axis) take
    /// along that axis: the table's other axes narrow to their first
    /// element and the index reads as one list. Answers the rows rewritten.
    fn single_lists(&mut self) -> usize {
        let mut rewritten = 0;
        for index in 0..self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                continue;
            };
            if !matches!(row, Opcode::Gather | Opcode::Scatter)
                || attribute(words, 2) != INDEXING_ELEMENTWISE
            {
                continue;
            }
            let mut words = words.clone();
            let axis = attribute(&words, 0) as usize;
            let (Some(mut table), Some(list)) =
                (operand(&words, 0), operand(&words, 1))
            else {
                continue;
            };
            if axis >= list.rank
                || list.rank != table.rank
                || (0..list.rank)
                    .any(|held| held != axis && list.extents[held] != 1)
            {
                continue;
            }
            for held in 0..table.rank {
                if held != axis {
                    table.extents[held] = 1;
                }
            }
            let flat = record(
                list.encoding,
                &[list.extents[axis]],
                &[list.strides[axis]],
                ROLE_READ,
            );
            put(&mut words, 0, &table);
            put(&mut words, 1, &flat);
            let (operands, _) = head(&words);
            words[1 + operands * OPERAND_WORDS + 2] = INDEXING_TAKE;
            if let Event::Row { words: held, .. } = &mut self.events[index] {
                *held = words;
            }
            rewritten += 1;
        }
        rewritten
    }

    /// A `Scatter` whose source is a broadcast constant of another encoding
    /// reads that constant in the table's encoding, where it holds it
    /// exactly. Answers the sources rewritten.
    fn scatter_constants(&mut self) -> usize {
        let mut rewritten = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Scatter, words, _)) = self.row(index) else {
                continue;
            };
            let words = words.clone();
            let (Some(table), Some(mut source), Some(at)) = (
                operand(&words, 0),
                operand(&words, 2),
                self.address(index, 2),
            ) else {
                continue;
            };
            if source.encoding & 0xff == table.encoding & 0xff {
                continue;
            }
            let Some(bytes) = self
                .constant_value(at, &source)
                .and_then(|value| encoded(value, table.encoding))
            else {
                continue;
            };
            let place = self.constant_at(bytes);
            source.encoding =
                (source.encoding & !0xff) | (table.encoding & 0xff);
            if let Event::Row {
                words: held,
                relocations,
                ..
            } = &mut self.events[index]
            {
                put(held, 2, &source);
                let word = (1 + 2 * OPERAND_WORDS) as u32;
                for (slot, address) in relocations.iter_mut() {
                    if *slot == word {
                        *address = place;
                    }
                }
            }
            rewritten += 1;
        }
        rewritten
    }

    /// A BF16 product with channels off whole selection flits reads zero
    /// weight channels and bias entries up to the next whole flit. Each
    /// original channel keeps its own dot product; a final copy writes those
    /// channels into the original output stride. Channels of whole flits
    /// keep their width: a long product short of the fused PEs' K-group
    /// tiles takes the fewer fused PEs whose tiles they fill
    /// ([`super::dpe`]).
    fn padded_channels(&mut self) -> usize {
        let tile = SELECTION_FLIT;
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, _)) = self.row(index) else {
                continue;
            };
            let (Some(a), Some(b), Some(y)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let rank = y.rank;
            if rank < 2
                || a.rank != rank
                || b.rank != rank
                || a.encoding != BF16
                || b.encoding != BF16
                || !matches!(y.encoding, BF16 | F32)
                || b.extents[rank - 2] != a.extents[rank - 1]
                || b.extents[rank - 1] != y.extents[rank - 1]
                || (4..8).any(|slot| operand(words, slot).is_some())
            {
                continue;
            }
            let channels = y.extents[rank - 1];
            if channels == 0 || channels.is_multiple_of(tile) {
                continue;
            }
            let bias = operand(words, 3);
            if bias.is_some() && self.address(index, 3).is_none() {
                continue;
            }
            if bias.is_some_and(|bias| {
                bias.rank != rank
                    || bias.extents[rank - 2] != 1
                    || bias.extents[rank - 1] != channels
                    || !matches!(bias.encoding, BF16 | F32)
            }) {
                continue;
            }
            let (Some(b_at), Some(y_at)) =
                (self.address(index, 1), self.address(index, 2))
            else {
                continue;
            };
            let Some(Event::Row {
                row,
                mut words,
                mut relocations,
                scale,
            }) = self.events.get(index).cloned()
            else {
                continue;
            };
            let wide = channels.next_multiple_of(tile);
            let mut built = Vec::new();
            for (slot, original, at) in [(1, b, b_at)].into_iter().chain(
                bias.zip(self.address(index, 3))
                    .map(|(bias, at)| (3, bias, at)),
            ) {
                let mut extents = original.extents[..rank].to_vec();
                extents[rank - 1] = wide;
                // B's physical rows walk K, just as the published weights.
                let mut physical = extents.clone();
                if slot == 1 {
                    physical.swap(rank - 2, rank - 1);
                }
                let mut strides = dense_strides(&physical);
                if slot == 1 {
                    strides.swap(rank - 2, rank - 1);
                }
                let padded = self.arena(
                    extents.iter().product::<u64>()
                        * element(original.encoding).unwrap() as u64,
                );
                built.push(row_event(
                    Opcode::Fill,
                    &[(
                        0,
                        record(
                            original.encoding,
                            &extents,
                            &strides,
                            ROLE_WRITE,
                        ),
                        padded,
                    )],
                    &[FILL_CONSTANT, 0.0_f64.to_bits(), 0],
                ));
                let mut part = extents.clone();
                part[rank - 1] = channels;
                built.push(row_event(
                    Opcode::Convert,
                    &[
                        (0, original, at),
                        (
                            1,
                            record(
                                original.encoding,
                                &part,
                                &strides,
                                ROLE_WRITE,
                            ),
                            padded,
                        ),
                    ],
                    &[0],
                ));
                put(
                    &mut words,
                    slot,
                    &record(original.encoding, &extents, &strides, ROLE_READ),
                );
                let word = (1 + slot * OPERAND_WORDS) as u32;
                for (held, address) in &mut relocations {
                    if *held == word {
                        *address = padded;
                    }
                }
            }
            let mut extents = y.extents[..rank].to_vec();
            extents[rank - 1] = wide;
            let strides = dense_strides(&extents);
            let output = self.arena(
                extents.iter().product::<u64>()
                    * element(y.encoding).unwrap() as u64,
            );
            put(
                &mut words,
                2,
                &record(y.encoding, &extents, &strides, ROLE_WRITE),
            );
            for (held, address) in &mut relocations {
                if *held == (1 + 2 * OPERAND_WORDS) as u32 {
                    *address = output;
                }
            }
            built.push(Event::Row {
                row,
                words,
                relocations,
                scale,
            });
            extents[rank - 1] = channels;
            built.push(row_event(
                Opcode::Convert,
                &[
                    (
                        0,
                        record(y.encoding, &extents, &strides, ROLE_READ),
                        output,
                    ),
                    (1, y, y_at),
                ],
                &[0],
            ));
            replacements.push((index, built));
        }
        let padded = replacements.len();
        self.splice(replacements);
        padded
    }

    /// Matrix A rows sliced out of a wider tensor retain that tensor's
    /// pitch. A dense copy places each row and batch point on a DPE flit.
    fn aligned_factors(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, _)) = self.row(index) else {
                continue;
            };
            let Some(a) = operand(words, 0) else { continue };
            let rank = a.rank;
            if rank < 2
                || a.encoding != BF16
                || a.extents[..rank].contains(&0)
                || !a.extents[rank - 1].is_multiple_of(SELECTION_FLIT)
            {
                continue;
            }
            if a.strides[rank - 1] == 1
                && (0..rank - 1).all(|axis| {
                    a.extents[axis] <= 1 || (2 * a.strides[axis]) % 32 == 0
                })
            {
                continue;
            }
            let Some(source) = self.address(index, 0) else {
                continue;
            };
            let Some(Event::Row {
                row,
                mut words,
                mut relocations,
                scale,
            }) = self.events.get(index).cloned()
            else {
                continue;
            };
            let extents = &a.extents[..rank];
            let strides = dense_strides(extents);
            let aligned = self.arena(2 * extents.iter().product::<u64>());
            let copy = row_event(
                Opcode::Convert,
                &[
                    (0, a, source),
                    (1, record(BF16, extents, &strides, ROLE_WRITE), aligned),
                ],
                &[0],
            );
            put(&mut words, 0, &record(BF16, extents, &strides, ROLE_READ));
            for (word, at) in &mut relocations {
                if *word == 1 {
                    *at = aligned;
                }
            }
            replacements.push((
                index,
                vec![
                    copy,
                    Event::Row {
                        row,
                        words,
                        relocations,
                        scale,
                    },
                ],
            ));
        }
        let aligned = replacements.len();
        self.splice(replacements);
        aligned
    }

    /// A `Gemm` of 16-bit factors whose depth K stops inside a flit (16
    /// elements) reads both factors out to whole flits: zero columns of A
    /// and zero rows of B past K (`Fill`, factor `Convert`), each copy one
    /// element per point its source names (axes a factor broadcasts stay
    /// broadcast). Zero products leave every FP32 sum as it stands. Answers
    /// the products padded.
    fn padded_depths(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Gemm, words, _)) = self.row(index) else {
                continue;
            };
            let (Some(a), Some(b)) = (operand(words, 0), operand(words, 1))
            else {
                continue;
            };
            let (Some(a_at), Some(b_at)) =
                (self.address(index, 0), self.address(index, 1))
            else {
                continue;
            };
            let rank = a.rank;
            if rank < 2
                || b.rank != rank
                || element(a.encoding) != Some(2)
                || element(b.encoding) != Some(2)
            {
                continue;
            }
            let depth = a.extents[rank - 1];
            if depth <= 1
                || depth.is_multiple_of(16)
                || b.extents[rank - 2] != depth
            {
                continue;
            }
            let wide = depth.next_multiple_of(16);
            let Some(Event::Row {
                row,
                mut words,
                mut relocations,
                scale,
            }) = self.events.get(index).cloned()
            else {
                continue;
            };
            let mut built = Vec::new();
            for (slot, factor, at, axis) in
                [(0, a, a_at, rank - 1), (1, b, b_at, rank - 2)]
            {
                // The padded factor: dense over the axes the factor walks,
                // stride zero where it broadcasts.
                let mut extents = factor.extents[..rank].to_vec();
                extents[axis] = wide;
                let walked = (0..rank)
                    .map(|held| {
                        held == axis
                            || (factor.extents[held] > 1
                                && factor.strides[held] != 0)
                    })
                    .collect::<Vec<_>>();
                let mut strides = vec![0_i64; rank];
                let mut step = 1_i64;
                for held in (0..rank).rev() {
                    if walked[held] {
                        strides[held] = step;
                        step *= extents[held] as i64;
                    }
                }
                let padded = self.arena(step as u64 * 2);
                let mut points = extents.clone();
                for held in 0..rank {
                    if !walked[held] {
                        points[held] = 1;
                    }
                }
                built.push(row_event(
                    Opcode::Fill,
                    &[(
                        0,
                        record(factor.encoding, &points, &strides, ROLE_WRITE),
                        padded,
                    )],
                    &[FILL_CONSTANT, 0.0_f64.to_bits(), 0],
                ));
                let mut part = points.clone();
                part[axis] = factor.extents[axis];
                let mut source = factor;
                source.role = ROLE_READ;
                for (held, &extent) in part.iter().enumerate() {
                    source.extents[held] = extent;
                }
                built.push(row_event(
                    Opcode::Convert,
                    &[
                        (0, source, at),
                        (
                            1,
                            record(
                                factor.encoding,
                                &part,
                                &strides,
                                ROLE_WRITE,
                            ),
                            padded,
                        ),
                    ],
                    &[0],
                ));
                let read =
                    record(factor.encoding, &extents, &strides, ROLE_READ);
                put(&mut words, slot, &read);
                let word = (1 + slot * OPERAND_WORDS) as u32;
                for (held, address) in relocations.iter_mut() {
                    if *held == word {
                        *address = padded;
                    }
                }
            }
            built.push(Event::Row {
                row,
                words,
                relocations,
                scale,
            });
            replacements.push((index, built));
        }
        let padded = replacements.len();
        self.splice(replacements);
        padded
    }

    /// A position `Reduce` (ArgMax, ArgMin) over one row wider than
    /// [`POSITION_SPAN`] runs in two levels: the row, padded with the fold's
    /// extreme finite value out to `spans · POSITION_SPAN` (`spans` a
    /// multiple of eight), folds each span to its position and its extreme;
    /// the extremes fold to the winning span; the answer is the winning
    /// span's first position plus its inner position (two takes and an I32
    /// add). The first of equal elements wins at both levels, so the answer
    /// is the row's first extreme. An I64 answer takes the I32 sum in its
    /// low word and zero in its high word. Answers the rows split.
    fn split_positions(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Reduce, words, _)) = self.row(index) else {
                continue;
            };
            let (position, fold) = match attribute(words, 0) {
                8 => (8, 2),
                9 => (9, 3),
                _ => continue,
            };
            let (Some(x), Some(y)) = (operand(words, 0), operand(words, 1))
            else {
                continue;
            };
            let (Some(x_at), Some(y_at)) =
                (self.address(index, 0), self.address(index, 1))
            else {
                continue;
            };
            let rank = x.rank;
            if rank == 0
                || y.rank != rank
                || attribute(words, 1) != 1 << (rank - 1)
                || (0..rank).any(|axis| y.extents[axis] != 1)
                || (0..rank - 1).any(|axis| x.extents[axis] != 1)
            {
                continue;
            }
            let width = x.extents[rank - 1];
            if width <= POSITION_SPAN {
                continue;
            }
            let largest = match x.encoding & 0xff {
                BF16 => 3.389_531_389_251_535_5e38,
                F32 => f64::from(f32::MAX),
                _ => continue,
            };
            let extreme = if position == 8 { -largest } else { largest };
            let wide64 = match y.encoding & 0xff {
                I32 => false,
                I64 => true,
                _ => continue,
            };
            let Some(bytes) = element(x.encoding) else {
                continue;
            };
            let bytes = bytes as u64;
            let span = POSITION_SPAN;
            let spans = width.div_ceil(span).next_multiple_of(8);
            let padded = self.arena(spans * span * bytes);
            let inner = self.arena(spans * 4);
            let best = self.arena(spans * bytes);
            let winner = self.arena(4);
            let within = self.arena(4);
            let first = self.arena(4);
            let summed = self.arena(4);
            let offsets = (0..spans)
                .flat_map(|at| ((at * span) as i32).to_le_bytes())
                .collect::<Vec<_>>();
            let offsets_at = self.constant_at(offsets);
            let code = x.encoding;
            let mut source = x;
            source.role = ROLE_READ;
            let one = |at: At, role: u64| (record(I32, &[1], &[1], role), at);
            let mut built = vec![
                row_event(
                    Opcode::Fill,
                    &[(
                        0,
                        record(code, &[spans * span], &[1], ROLE_WRITE),
                        padded,
                    )],
                    &[FILL_CONSTANT, extreme.to_bits(), 0],
                ),
                row_event(
                    Opcode::Convert,
                    &[
                        (0, source, x_at),
                        (
                            1,
                            record(
                                code,
                                &x.extents[..rank],
                                &dense_strides(&x.extents[..rank]),
                                ROLE_WRITE,
                            ),
                            padded,
                        ),
                    ],
                    &[0],
                ),
                row_event(
                    Opcode::Reduce,
                    &[
                        (
                            0,
                            record(
                                code,
                                &[spans, span],
                                &[span as i64, 1],
                                ROLE_READ,
                            ),
                            padded,
                        ),
                        (
                            1,
                            record(I32, &[spans, 1], &[1, 1], ROLE_WRITE),
                            inner,
                        ),
                    ],
                    &[position, 2],
                ),
                row_event(
                    Opcode::Reduce,
                    &[
                        (
                            0,
                            record(
                                code,
                                &[spans, span],
                                &[span as i64, 1],
                                ROLE_READ,
                            ),
                            padded,
                        ),
                        (
                            1,
                            record(code, &[spans, 1], &[1, 1], ROLE_WRITE),
                            best,
                        ),
                    ],
                    &[fold, 2],
                ),
                row_event(
                    Opcode::Reduce,
                    &[
                        (
                            0,
                            record(code, &[1, spans], &[0, 1], ROLE_READ),
                            best,
                        ),
                        (1, record(I32, &[1, 1], &[1, 1], ROLE_WRITE), winner),
                    ],
                    &[position, 2],
                ),
            ];
            for (table, taken) in [(inner, within), (offsets_at, first)] {
                let (list, list_at) = one(winner, ROLE_READ);
                let (data, data_at) = one(taken, ROLE_WRITE);
                built.push(row_event(
                    Opcode::Gather,
                    &[
                        (0, record(I32, &[spans], &[1], ROLE_READ), table),
                        (1, list, list_at),
                        (2, data, data_at),
                    ],
                    &[0, OUTSIDE_FAULT, INDEXING_TAKE],
                ));
            }
            let answer = if wide64 { summed } else { y_at };
            built.push(row_event(
                Opcode::MapBinary,
                &[
                    (0, record(I32, &[1], &[1], ROLE_READ), first),
                    (1, record(I32, &[1], &[1], ROLE_READ), within),
                    (2, record(I32, &[1], &[1], ROLE_WRITE), answer),
                ],
                &[BINARY_ADD, 0, 0],
            ));
            if wide64 {
                let high = At {
                    offset: y_at.offset + 4,
                    ..y_at
                };
                built.push(row_event(
                    Opcode::Convert,
                    &[
                        (0, record(I32, &[1], &[1], ROLE_READ), summed),
                        (1, record(I32, &[1], &[1], ROLE_WRITE), y_at),
                    ],
                    &[0],
                ));
                built.push(row_event(
                    Opcode::Fill,
                    &[(0, record(I32, &[1], &[1], ROLE_WRITE), high)],
                    &[FILL_CONSTANT, 0.0_f64.to_bits(), 0],
                ));
            }
            replacements.push((index, built));
        }
        let split = replacements.len();
        self.splice(replacements);
        split
    }

    /// A `Reduce` over a run of trailing axes that X steps through as one
    /// (each axis's stride the product of the next axis's stride and
    /// extent) reduces one innermost axis of their product: the same
    /// elements in the same order. Answers the reductions merged.
    fn merged_reductions(&mut self) -> usize {
        let mut merged = 0;
        for index in 0..self.events.len() {
            let Some((Opcode::Reduce, words, _)) = self.row(index) else {
                continue;
            };
            let mask = attribute(words, 1);
            let (Some(mut x), Some(mut y)) =
                (operand(words, 0), operand(words, 1))
            else {
                continue;
            };
            let rank = x.rank;
            if rank < 2 || y.rank != rank || mask.count_ones() < 2 {
                continue;
            }
            let first = mask.trailing_zeros() as usize;
            if mask != ((1_u64 << rank) - 1) & !((1_u64 << first) - 1) {
                continue;
            }
            let joined = (first..rank - 1).all(|axis| {
                x.strides[axis]
                    == x.strides[axis + 1] * x.extents[axis + 1] as i64
            });
            if !joined || (first..rank).any(|axis| y.extents[axis] != 1) {
                continue;
            }
            let extent = x.extents[first..rank].iter().product::<u64>();
            let (x_stride, y_stride) =
                (x.strides[rank - 1], y.strides[rank - 1]);
            for axis in first..rank {
                x.extents[axis] = 1;
                x.strides[axis] = 0;
                y.extents[axis] = 1;
                y.strides[axis] = 0;
            }
            x.rank = first + 1;
            y.rank = first + 1;
            x.extents[first] = extent;
            x.strides[first] = x_stride;
            y.strides[first] = y_stride;
            let mut words = words.clone();
            put(&mut words, 0, &x);
            put(&mut words, 1, &y);
            let (operands, _) = head(&words);
            words[1 + operands * OPERAND_WORDS + 1] = 1 << first;
            if let Event::Row { words: held, .. } = &mut self.events[index] {
                *held = words;
            }
            merged += 1;
        }
        merged
    }

    /// An elementwise `Gather` or assigning `Scatter` along the last axis
    /// with one index per row runs as a selection over that axis: the
    /// `MapBinary` Eq of the axis's positions with the index's low word
    /// marks each row's element. A gather of a float table selects the
    /// marked element and zero elsewhere and sums the row (one term past
    /// zeros, its own value); a scatter of a constant selects the constant
    /// at the mark and the table elsewhere, in place, over the table's
    /// 32-bit words, each word a whole-table `Fill` ahead already holds
    /// left as it lies. Answers the rows rewritten.
    fn elementwise_takes(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                continue;
            };
            let gather = match row {
                Opcode::Gather => true,
                Opcode::Scatter if attribute(words, 1) == COMBINE_ASSIGN => {
                    false
                }
                _ => continue,
            };
            if attribute(words, 2) != INDEXING_ELEMENTWISE {
                continue;
            }
            let (Some(table), Some(list), Some(other)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let (Some(table_at), Some(list_at), Some(other_at)) = (
                self.address(index, 0),
                self.address(index, 1),
                self.address(index, 2),
            ) else {
                continue;
            };
            let rank = table.rank;
            let axis = attribute(words, 0) as usize;
            if rank == 0
                || axis != rank - 1
                || list.rank != rank
                || other.rank != rank
                || list.extents[axis] != 1
                || other.extents[axis] != 1
                || (0..axis).any(|held| {
                    list.extents[held] != table.extents[held]
                        || other.extents[held] != table.extents[held]
                })
            {
                continue;
            }
            let words_per = match list.encoding & 0xff {
                I32 => 1,
                I64 => 2,
                _ => continue,
            };
            let width = table.extents[axis];
            let shape = table.extents[..rank].to_vec();
            let lead = shape[..axis].to_vec();
            let points = lead.iter().product::<u64>();
            let dense = dense_strides(&shape);
            let positions = (0..width)
                .flat_map(|at| (at as i32).to_le_bytes())
                .collect::<Vec<_>>();
            let positions_at = self.constant_at(positions);
            let mut along = vec![0_i64; rank];
            along[axis] = 1;
            let mut lows = list.strides[..rank]
                .iter()
                .map(|&stride| stride * words_per)
                .collect::<Vec<_>>();
            lows[axis] = 0;
            let hits = self.arena(points * width);
            let mut built = vec![row_event(
                Opcode::MapBinary,
                &[
                    (0, record(I32, &shape, &along, ROLE_READ), positions_at),
                    (1, record(I32, &shape, &lows, ROLE_READ), list_at),
                    (2, record(BOOL8, &shape, &dense, ROLE_WRITE), hits),
                ],
                &[BINARY_EQ, 0, 0],
            )];
            if gather {
                let zero = match table.encoding & 0xff {
                    BF16 => vec![0_u8; 2],
                    F32 => vec![0_u8; 4],
                    _ => continue,
                };
                let zero_at = self.constant_at(zero);
                let Some(element) = element(table.encoding) else {
                    continue;
                };
                let picked = self.arena(points * width * element as u64);
                let mut read_table = table;
                read_table.role = ROLE_READ;
                built.push(row_event(
                    Opcode::Select,
                    &[
                        (0, record(BOOL8, &shape, &dense, ROLE_READ), hits),
                        (1, read_table, table_at),
                        (
                            2,
                            record(
                                table.encoding,
                                &shape,
                                &vec![0; rank],
                                ROLE_READ,
                            ),
                            zero_at,
                        ),
                        (
                            3,
                            record(table.encoding, &shape, &dense, ROLE_WRITE),
                            picked,
                        ),
                    ],
                    &[],
                ));
                built.push(row_event(
                    Opcode::Reduce,
                    &[
                        (
                            0,
                            record(table.encoding, &shape, &dense, ROLE_READ),
                            picked,
                        ),
                        (1, other, other_at),
                    ],
                    &[FOLD_SUM, 1 << axis],
                ));
            } else {
                let Some(constant) = self
                    .constant_value(other_at, &other)
                    .and_then(|value| encoded(value, table.encoding))
                else {
                    continue;
                };
                // The table's elements as 32-bit words: one `Select` a word
                // of the element, each over the marks as they lie, so the
                // marks load dense and the table's words whole.
                let parts = constant.len() / 4;
                if parts == 0 || constant.len() % 4 != 0 {
                    continue;
                }
                // The words a `Fill` of the whole table view wrote with no
                // write between stay: a word of the constant equal to the
                // filled word takes no `Select`.
                let filled = self
                    .touching(table_at.place, index)
                    .into_iter()
                    .filter(|&(at, _, writes)| writes && at < index)
                    .map(|(at, _, _)| at)
                    .max()
                    .filter(|&fill| {
                        self.same(fill, 0, index, 0)
                            && !self.written_between(
                                table_at.place,
                                fill,
                                index,
                            )
                    })
                    .and_then(|fill| {
                        let (row, held, _) = self.row(fill)?;
                        (*row == Opcode::Fill && attribute(held, 0) == 0)
                            .then(|| f64::from_bits(attribute(held, 1)))
                    })
                    .and_then(|value| encoded(value, table.encoding));
                // Ones assigned over a table of zeros: the table is its
                // marks, one `Convert` that writes every element whole.
                if matches!(table.encoding & 0xff, I32 | I64)
                    && filled
                        .as_ref()
                        .is_some_and(|filled| filled.iter().all(|&b| b == 0))
                    && encoded(1.0, table.encoding).as_ref() == Some(&constant)
                {
                    let mut whole = table;
                    whole.role = ROLE_WRITE;
                    built.push(row_event(
                        Opcode::Convert,
                        &[
                            (0, record(BOOL8, &shape, &dense, ROLE_READ), hits),
                            (1, whole, table_at),
                        ],
                        &[0],
                    ));
                    // A float `Convert` of the dense table reads the marks.
                    if table.strides[..rank] == dense[..] {
                        self.mark_readers(
                            index,
                            table_at,
                            table.encoding,
                            hits,
                        );
                    }
                    replacements.push((index, built));
                    continue;
                }
                let kept = (0..parts)
                    .filter(|&part| {
                        filled.as_ref().is_none_or(|filled| {
                            filled[4 * part..4 * part + 4]
                                != constant[4 * part..4 * part + 4]
                        })
                    })
                    .collect::<Vec<_>>();
                let constant_at = self.constant_at(constant);
                let table_words = table.strides[..rank]
                    .iter()
                    .map(|&stride| stride * parts as i64)
                    .collect::<Vec<_>>();
                for part in kept {
                    let part = part as i64;
                    let word = |at: At| At {
                        offset: at.offset + 4 * part,
                        ..at
                    };
                    built.push(row_event(
                        Opcode::Select,
                        &[
                            (0, record(BOOL8, &shape, &dense, ROLE_READ), hits),
                            (
                                1,
                                record(I32, &shape, &vec![0; rank], ROLE_READ),
                                word(constant_at),
                            ),
                            (
                                2,
                                record(I32, &shape, &table_words, ROLE_READ),
                                word(table_at),
                            ),
                            (
                                3,
                                record(I32, &shape, &table_words, ROLE_WRITE),
                                word(table_at),
                            ),
                        ],
                        &[],
                    ));
                }
            }
            replacements.push((index, built));
        }
        let rewritten = replacements.len();
        self.splice(replacements);
        rewritten
    }

    /// Each `Convert` past event `index` that reads the dense integer table
    /// at `table_at` (encoding `code`) whole from its start into a float
    /// encoding, no write of the table between, reads the Bool8 marks at
    /// `marks` in its place: the table holds the marks as 0 and 1.
    fn mark_readers(
        &mut self,
        index: usize,
        table_at: At,
        code: u64,
        marks: At,
    ) {
        for reader in index + 1..self.events.len() {
            // The walk stops past the first write of the table.
            if reader > index + 1 && self.writes(table_at.place, reader - 1) {
                break;
            }
            let Some((Opcode::Convert, words, _)) = self.row(reader) else {
                continue;
            };
            let (Some(mut x), Some(y)) = (operand(words, 0), operand(words, 1))
            else {
                continue;
            };
            let Some(x_at) = self.address(reader, 0) else {
                continue;
            };
            if x.encoding != code
                || !floating(y.encoding)
                || x_at.place != table_at.place
                || x_at.offset != table_at.offset
                || x_at.index.is_some()
            {
                continue;
            }
            x.encoding = BOOL8;
            let Event::Row {
                words, relocations, ..
            } = &mut self.events[reader]
            else {
                continue;
            };
            put(words, 0, &x);
            for (word, at) in relocations.iter_mut() {
                if *word == 1 {
                    *at = marks;
                }
            }
        }
    }

    /// A take whose index list steps past its elements (one column of a
    /// table of index tuples) reads a dense copy of the list: one `Convert`
    /// in the list's encoding stands ahead of the take, into an arena
    /// place of its own. A list of one index stays: its take reads the
    /// index in place. Answers the lists copied.
    fn dense_lists(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                continue;
            };
            if !matches!(row, Opcode::Gather | Opcode::Scatter)
                || attribute(words, 2) != INDEXING_TAKE
            {
                continue;
            }
            let (Some(list), Some(list_at)) =
                (operand(words, 1), self.address(index, 1))
            else {
                continue;
            };
            let extents = list.extents[..list.rank].to_vec();
            let strides = dense_strides(&extents);
            let dense = (0..list.rank).all(|axis| {
                extents[axis] == 1 || list.strides[axis] == strides[axis]
            });
            if dense || count(&list) <= 1 {
                continue;
            }
            let Some(width) = element(list.encoding) else {
                continue;
            };
            let Some(Event::Row {
                row,
                mut words,
                mut relocations,
                scale,
            }) = self.events.get(index).cloned()
            else {
                continue;
            };
            let copied = self.arena(count(&list) * width as u64);
            let record_of =
                |role: u64| record(list.encoding, &extents, &strides, role);
            let mut read = list;
            read.role = ROLE_READ;
            put(&mut words, 1, &record_of(ROLE_READ));
            let word = (1 + OPERAND_WORDS) as u32;
            for (slot, address) in relocations.iter_mut() {
                if *slot == word {
                    *address = copied;
                }
            }
            replacements.push((
                index,
                vec![
                    row_event(
                        Opcode::Convert,
                        &[
                            (0, read, list_at),
                            (1, record_of(ROLE_WRITE), copied),
                        ],
                        &[0],
                    ),
                    Event::Row {
                        row,
                        words,
                        relocations,
                        scale,
                    },
                ],
            ));
        }
        let rewritten = replacements.len();
        self.splice(replacements);
        rewritten
    }

    /// An adding `Scatter` along one index takes the table's row, adds the
    /// source in the table's encoding and writes the row back: one index
    /// names one row, so the sum is the row the adding scatter leaves.
    /// Answers the scatters rewritten.
    fn single_adds(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Scatter, words, _)) = self.row(index) else {
                continue;
            };
            if attribute(words, 1) != COMBINE_ADD
                || attribute(words, 2) != INDEXING_TAKE
            {
                continue;
            }
            let axis = attribute(words, 0);
            let (Some(table), Some(list), Some(source)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let (Some(table_at), Some(list_at), Some(source_at)) = (
                self.address(index, 0),
                self.address(index, 1),
                self.address(index, 2),
            ) else {
                continue;
            };
            let Some(width) = element(table.encoding) else {
                continue;
            };
            if count(&list) != 1 || !integral(list.encoding) {
                continue;
            }
            let extents = source.extents[..source.rank].to_vec();
            let strides = dense_strides(&extents);
            let bytes = count(&source) * width as u64;
            let taken = self.arena(bytes);
            let summed = self.arena(bytes);
            let dense =
                |role: u64| record(table.encoding, &extents, &strides, role);
            let mut read_table = table;
            read_table.role = ROLE_READ;
            let mut write_table = table;
            write_table.role = 3;
            replacements.push((
                index,
                vec![
                    row_event(
                        Opcode::Gather,
                        &[
                            (0, read_table, table_at),
                            (1, list, list_at),
                            (2, dense(ROLE_WRITE), taken),
                        ],
                        &[axis, OUTSIDE_FAULT, INDEXING_TAKE],
                    ),
                    row_event(
                        Opcode::MapBinary,
                        &[
                            (0, dense(ROLE_READ), taken),
                            (1, source, source_at),
                            (2, dense(ROLE_WRITE), summed),
                        ],
                        &[BINARY_ADD, 0, 0],
                    ),
                    row_event(
                        Opcode::Scatter,
                        &[
                            (0, write_table, table_at),
                            (1, list, list_at),
                            (2, dense(ROLE_READ), summed),
                        ],
                        &[axis, COMBINE_ASSIGN, INDEXING_TAKE],
                    ),
                ],
            ));
        }
        let rewritten = replacements.len();
        self.splice(replacements);
        rewritten
    }

    /// A `Gather` take (fault policy) or an assigning `Scatter` take of one
    /// index becomes a copy at that index: the table's view narrows to one
    /// element along the take's axis and its address counts the index
    /// integer by the axis's byte stride (a late `rows::Index`), so the copy
    /// moves the row in one direct transfer behind the gate that reads the
    /// integer, in place of the staged, shifted and scaled deltas of a take.
    /// Answers the takes rewritten.
    fn single_takes(&mut self) -> usize {
        let mut rewritten = 0;
        for index in 0..self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                continue;
            };
            let gather = match row {
                Opcode::Gather => true,
                Opcode::Scatter => false,
                _ => continue,
            };
            let policy = if gather {
                OUTSIDE_FAULT
            } else {
                COMBINE_ASSIGN
            };
            if attribute(words, 2) != INDEXING_TAKE
                || attribute(words, 1) != policy
            {
                continue;
            }
            let axis = attribute(words, 0) as usize;
            let (Some(table), Some(list), Some(other)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let (Some(table_at), Some(list_at), Some(other_at)) = (
                self.address(index, 0),
                self.address(index, 1),
                self.address(index, 2),
            ) else {
                continue;
            };
            let (Some(width), bytes) = (
                element(table.encoding),
                match list.encoding & 0xff {
                    I32 => 4,
                    I64 => 8,
                    _ => continue,
                },
            ) else {
                continue;
            };
            if count(&list) != 1
                || axis >= table.rank
                || table_at.index.is_some()
                || list_at.index.is_some()
                || other_at.index.is_some()
                || other.encoding & 0xff != table.encoding & 0xff
            {
                continue;
            }
            let mut narrowed = table;
            narrowed.extents[axis] = 1;
            let at = At {
                index: Some(Count {
                    place: list_at.place,
                    offset: list_at.offset,
                    bytes,
                    signed: true,
                    scale: table.strides[axis] * width,
                }),
                ..table_at
            };
            let mut moved = other;
            let (x, x_at, y, y_at) = if gather {
                narrowed.role = ROLE_READ;
                moved.role = ROLE_WRITE;
                (narrowed, at, moved, other_at)
            } else {
                narrowed.role = ROLE_WRITE;
                moved.role = ROLE_READ;
                (moved, other_at, narrowed, at)
            };
            if x.rank != y.rank || x.extents[..x.rank] != y.extents[..y.rank] {
                continue;
            }
            self.counted.insert(list_at.place);
            self.events[index] =
                row_event(Opcode::Convert, &[(0, x, x_at), (1, y, y_at)], &[0]);
            rewritten += 1;
        }
        rewritten
    }

    /// A `Reduce` sum of integers that `Fill` and `Scatter` rows of
    /// constants alone write, every sum below the integers FP32 holds
    /// exactly, runs on FP32 lanes: the integers in FP32, the FP32 sum, and
    /// one `Convert` of the sum into the integer output (an I64 element
    /// whole: its low word and its sign word). Answers the sums rewritten.
    fn integer_sums(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Reduce, words, _)) = self.row(index) else {
                continue;
            };
            if attribute(words, 0) != FOLD_SUM {
                continue;
            }
            let mask = attribute(words, 1);
            let (Some(x), Some(y)) = (operand(words, 0), operand(words, 1))
            else {
                continue;
            };
            let (Some(x_at), Some(y_at)) =
                (self.address(index, 0), self.address(index, 1))
            else {
                continue;
            };
            if !integral(x.encoding)
                || !matches!(y.encoding & 0xff, I32 | I64)
                || y.rank != x.rank
                || x_at.index.is_some()
                || y_at.index.is_some()
            {
                continue;
            }
            let Some((low, high)) = self.integer_range(x_at.place) else {
                continue;
            };
            let summed = (0..x.rank)
                .filter(|&axis| mask >> axis & 1 == 1)
                .map(|axis| x.extents[axis])
                .product::<u64>();
            if summed as f64 * low.abs().max(high.abs()) >= EXACT_INTEGERS {
                continue;
            }
            let x_extents = x.extents[..x.rank].to_vec();
            let y_extents = y.extents[..y.rank].to_vec();
            let widened = self.arena(count(&x) * 4);
            let sums = self.arena(count(&y) * 4);
            let mut rows = vec![
                row_event(
                    Opcode::Convert,
                    &[
                        (0, x, x_at),
                        (
                            1,
                            record(
                                F32,
                                &x_extents,
                                &dense_strides(&x_extents),
                                ROLE_WRITE,
                            ),
                            widened,
                        ),
                    ],
                    &[0],
                ),
                row_event(
                    Opcode::Reduce,
                    &[
                        (
                            0,
                            record(
                                F32,
                                &x_extents,
                                &dense_strides(&x_extents),
                                ROLE_READ,
                            ),
                            widened,
                        ),
                        (
                            1,
                            record(
                                F32,
                                &y_extents,
                                &dense_strides(&y_extents),
                                ROLE_WRITE,
                            ),
                            sums,
                        ),
                    ],
                    &[FOLD_SUM, mask],
                ),
            ];
            // A sum over a few points of axes that stride past a kept
            // unit-stride axis adds those points' runs element-wise: the
            // Convert widens X in memory order (summed axes outer), so every
            // run reads whole.
            let summing = |axis: usize| mask >> axis & 1 == 1;
            let kept = (0..x.rank)
                .filter(|&axis| !summing(axis) && x.extents[axis] > 1)
                .collect::<Vec<_>>();
            if (2..=SUMMED_POINTS).contains(&summed)
                && kept.last().is_some_and(|&axis| x.strides[axis] == 1)
                && (0..x.rank).all(|axis| {
                    if summing(axis) {
                        y.extents[axis] == 1
                            && (x.extents[axis] == 1 || x.strides[axis] != 1)
                    } else {
                        y.extents[axis] == x.extents[axis]
                    }
                })
            {
                let order = (0..x.rank)
                    .filter(|&axis| summing(axis))
                    .chain((0..x.rank).filter(|&axis| !summing(axis)))
                    .collect::<Vec<_>>();
                let mut walked = x;
                for (to, &from) in order.iter().enumerate() {
                    walked.extents[to] = x.extents[from];
                    walked.strides[to] = x.strides[from];
                }
                let walked_extents = walked.extents[..x.rank].to_vec();
                let run = |role: u64| {
                    record(F32, &y_extents, &dense_strides(&y_extents), role)
                };
                let point = |point: u64| At {
                    place: widened.place,
                    offset: widened.offset + (point * count(&y) * 4) as i64,
                    index: None,
                };
                rows = vec![row_event(
                    Opcode::Convert,
                    &[
                        (0, walked, x_at),
                        (
                            1,
                            record(
                                F32,
                                &walked_extents,
                                &dense_strides(&walked_extents),
                                ROLE_WRITE,
                            ),
                            widened,
                        ),
                    ],
                    &[0],
                )];
                for summed_point in 1..summed {
                    let first = if summed_point == 1 { point(0) } else { sums };
                    rows.push(row_event(
                        Opcode::MapBinary,
                        &[
                            (0, run(ROLE_READ), first),
                            (1, run(ROLE_READ), point(summed_point)),
                            (2, run(ROLE_WRITE), sums),
                        ],
                        &[BINARY_ADD, 0, 0],
                    ));
                }
            }
            let read_sums =
                record(F32, &y_extents, &dense_strides(&y_extents), ROLE_READ);
            rows.push(row_event(
                Opcode::Convert,
                &[(0, read_sums, sums), (1, y, y_at)],
                &[0],
            ));
            // A comparison of the integers with a constant FP32 holds
            // exactly reads the FP32 sums in their place: each sum is its
            // integer.
            let dense = dense_strides(&y_extents);
            if (0..y.rank).all(|axis| {
                y.extents[axis] == 1 || y.strides[axis] == dense[axis]
            }) && self.writer(y_at.place) == Some(index)
            {
                for (reader, slots) in self.readers(y_at.place) {
                    if reader > index && slots == [0] {
                        self.compared(reader, y_at, &y, sums);
                    }
                }
            }
            replacements.push((index, rows));
        }
        let rewritten = replacements.len();
        self.splice(replacements);
        rewritten
    }

    /// The `MapBinary` comparison at `reader` of integers `y` at `y_at`
    /// (dense in element order) with a constant FP32 holds exactly reads
    /// their FP32 sums at `sums`, element for element. Answers whether the
    /// row reads the sums.
    fn compared(
        &mut self,
        reader: usize,
        y_at: At,
        y: &Operand,
        sums: At,
    ) -> bool {
        let Some((Opcode::MapBinary, words, _)) = self.row(reader) else {
            return false;
        };
        let (Some(mut x), Some(x_at), Some(bytes)) = (
            operand(words, 0),
            self.address(reader, 0),
            element(y.encoding),
        ) else {
            return false;
        };
        let constant = f64::from_bits(attribute(words, 1));
        let shift = x_at.offset - y_at.offset;
        let last = x.extents[..x.rank]
            .iter()
            .zip(&x.strides[..x.rank])
            .map(|(&extent, &stride)| (extent as i64 - 1) * stride)
            .sum::<i64>();
        if !(BINARY_EQ..=BINARY_GE).contains(&attribute(words, 0))
            || operand(words, 1).is_some()
            || f64::from(constant as f32) != constant
            || x.encoding != y.encoding
            || x_at.index.is_some()
            || shift < 0
            || shift % bytes != 0
            || x.strides[..x.rank].iter().any(|&stride| stride < 0)
            || shift / bytes + last >= count(y) as i64
        {
            return false;
        }
        x.encoding = F32;
        let address = At {
            place: sums.place,
            offset: sums.offset + shift / bytes * 4,
            index: None,
        };
        let Event::Row {
            words, relocations, ..
        } = &mut self.events[reader]
        else {
            return false;
        };
        put(words, 0, &x);
        match relocations.iter_mut().find(|(held, _)| *held == 1) {
            Some(entry) => entry.1 = address,
            None => relocations.push((1, address)),
        }
        true
    }

    /// `Compact` rows of coordinates or positions rank their selected
    /// elements by an FP32 running count: the truth of each element, its
    /// running count, the place `count − 1` (past the capacity, the spare
    /// row) of a selected element and the spare row of every other, one
    /// take of the constant coordinates into a table of capacity + 1 rows,
    /// the table's rows into the output and the last count into the count.
    /// Answers the rows rewritten.
    fn compactions(&mut self) -> usize {
        let mut replacements = Vec::new();
        let mut moves = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Compact, words, _)) = self.row(index) else {
                continue;
            };
            let selecting = attribute(words, 0);
            if !matches!(selecting, SELECTING_COORDINATES | SELECTING_POSITIONS)
            {
                continue;
            }
            let (Some(mask), Some(out)) =
                (operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let total = operand(words, 3);
            let (Some(mask_at), Some(out_at)) =
                (self.address(index, 1), self.address(index, 2))
            else {
                continue;
            };
            let total_at = self.address(index, 3);
            let n = count(&mask);
            let width = if selecting == SELECTING_COORDINATES {
                mask.rank as u64
            } else {
                1
            };
            let capacity = out.extents[0];
            let Some(out_bytes) = element(out.encoding) else {
                continue;
            };
            if n == 0
                || n > COMPACT_ELEMENTS
                || !matches!(out.encoding & 0xff, I32 | I64)
                || out_at.index.is_some()
                || (selecting == SELECTING_COORDINATES
                    && (out.rank != 2 || out.extents[1] != width))
                || (selecting == SELECTING_POSITIONS && out.rank != 1)
                || total.is_some_and(|total| {
                    !matches!(total.encoding & 0xff, I32 | I64)
                        || count(&total) != 1
                })
            {
                continue;
            }
            // The coordinates of every element in row-major order.
            let extents = mask.extents[..mask.rank].to_vec();
            let mut coordinates = Vec::with_capacity((n * width * 8) as usize);
            for position in 0..n {
                let mut rest = position;
                let mut point = vec![0_u64; mask.rank];
                for axis in (0..mask.rank).rev() {
                    point[axis] = rest % extents[axis];
                    rest /= extents[axis];
                }
                let values = if selecting == SELECTING_COORDINATES {
                    point
                } else {
                    vec![position]
                };
                for value in values {
                    let Some(bytes) = encoded(value as f64, out.encoding)
                    else {
                        continue;
                    };
                    coordinates.extend(bytes);
                }
            }
            let spare = capacity as f64;
            let Some(spare_bytes) = encoded(spare, F32) else {
                continue;
            };
            let flat = |code: u64, role: u64| record(code, &[n], &[1], role);
            let truth = self.arena(n);
            let ones = self.arena(n * 4);
            let running = self.arena(n * 4);
            let lowered = self.arena(n * 4);
            let bounded = self.arena(n * 4);
            let places = self.arena(n * 4);
            let rows_at = self.arena(n * 4);
            let table = self.arena((capacity + 1) * width * out_bytes as u64);
            let coordinates_at = self.constant_at(coordinates);
            let spare_at = self.constant_at(spare_bytes);
            let table_extents = [capacity + 1, width];
            let table_view = |role: u64| {
                record(
                    out.encoding,
                    &table_extents,
                    &dense_strides(&table_extents),
                    role,
                )
            };
            let mut truth_written = mask;
            truth_written.encoding = BOOL8;
            truth_written.role = ROLE_WRITE;
            truth_written.strides[..mask.rank]
                .copy_from_slice(&dense_strides(&extents));
            // The truths' row walks the mask without its axes of one
            // element: it shares the index space of the flat rows past it,
            // so the two take one vector chain.
            // A count a guard past the row holds at one: the one selected
            // element's coordinates are the sums of the coordinates over the
            // truths. One product of the truths with a table whose row 0 is
            // ones and row 1 + w every element's coordinate w, one sum a
            // row, the sums into the output's first row and into the count.
            // Each integer `c · coordinate a + coordinate b` the rows past it
            // make of the output's first row takes one more table row of
            // every element's `c · a + b` and one Convert of its sum.
            if let (Some(mut total), Some(total_at)) = (total, total_at)
                && self.pinned_at_one(index, total_at, &total)
            {
                let largest = extents.iter().copied().max().unwrap_or(1) as f64;
                let affine = self
                    .affine_lanes(index, &out, out_at, width)
                    .into_iter()
                    .filter(|&(factor, ..)| {
                        (factor.abs() + 1.0) * largest < EXACT_INTEGERS
                    })
                    .collect::<Vec<_>>();
                let lanes = width + 1 + affine.len() as u64;
                let coordinate = |position: u64, lane: u64| -> f64 {
                    if selecting == SELECTING_COORDINATES {
                        let mut rest = position;
                        let mut point = vec![0_u64; mask.rank];
                        for axis in (0..mask.rank).rev() {
                            point[axis] = rest % extents[axis];
                            rest /= extents[axis];
                        }
                        point[lane as usize] as f64
                    } else {
                        position as f64
                    }
                };
                let mut table = Vec::with_capacity((lanes * n * 4) as usize);
                for lane in 0..lanes {
                    for position in 0..n {
                        let value = if lane == 0 {
                            1.0
                        } else if lane <= width {
                            coordinate(position, lane - 1)
                        } else {
                            let (factor, a, b, ..) =
                                affine[(lane - width - 1) as usize];
                            factor * coordinate(position, a)
                                + coordinate(position, b)
                        };
                        table.extend_from_slice(&(value as f32).to_le_bytes());
                    }
                }
                let table_at = self.constant_at(table);
                let picked = self.arena(lanes * n * 4);
                let sums = self.arena(lanes * 4);
                let grid = [lanes, n];
                let along = if out.rank == 2 { out.strides[1] } else { 1 };
                let first =
                    record(out.encoding, &[width, 1], &[along, 1], ROLE_WRITE);
                total.role = ROLE_WRITE;
                let rows = vec![
                    row_event(
                        Opcode::MapBinary,
                        &[
                            (0, squeezed(&mask), mask_at),
                            (2, squeezed(&truth_written), truth),
                        ],
                        &[BINARY_NE, 0, 0],
                    ),
                    row_event(
                        Opcode::Convert,
                        &[
                            (0, flat(BOOL8, ROLE_READ), truth),
                            (1, flat(F32, ROLE_WRITE), ones),
                        ],
                        &[0],
                    ),
                    row_event(
                        Opcode::MapBinary,
                        &[
                            (0, record(F32, &grid, &[0, 1], ROLE_READ), ones),
                            (
                                1,
                                record(
                                    F32,
                                    &grid,
                                    &dense_strides(&grid),
                                    ROLE_READ,
                                ),
                                table_at,
                            ),
                            (
                                2,
                                record(
                                    F32,
                                    &grid,
                                    &dense_strides(&grid),
                                    ROLE_WRITE,
                                ),
                                picked,
                            ),
                        ],
                        &[BINARY_MUL, 0, 0],
                    ),
                    row_event(
                        Opcode::Reduce,
                        &[
                            (
                                0,
                                record(
                                    F32,
                                    &grid,
                                    &dense_strides(&grid),
                                    ROLE_READ,
                                ),
                                picked,
                            ),
                            (
                                1,
                                record(F32, &[lanes, 1], &[1, 1], ROLE_WRITE),
                                sums,
                            ),
                        ],
                        &[FOLD_SUM, 1 << 1],
                    ),
                    row_event(
                        Opcode::Convert,
                        &[
                            (
                                0,
                                record(F32, &[width, 1], &[1, 1], ROLE_READ),
                                At {
                                    offset: sums.offset + 4,
                                    ..sums
                                },
                            ),
                            (1, first, out_at),
                        ],
                        &[0],
                    ),
                    row_event(
                        Opcode::Convert,
                        &[
                            (0, record(F32, &[], &[], ROLE_READ), sums),
                            (1, total, total_at),
                        ],
                        &[0],
                    ),
                ];
                // One Convert takes every lane of the sums into one place of
                // the output's encoding where the count takes that encoding
                // and every reference to the first row, the count and the
                // affine integers stays within their bytes: their readers
                // read their lanes there.
                let lane_bytes = out_bytes;
                let mut lanes_at = vec![
                    (out_at.place, out_at.offset, width as i64, 1_i64),
                    (total_at.place, total_at.offset, 1, 0),
                ];
                for (lane, &(_, _, _, sum, _)) in affine.iter().enumerate() {
                    if let Some(y_at) = self.address(sum, 2) {
                        lanes_at.push((
                            y_at.place,
                            y_at.offset,
                            1,
                            (width + 1 + lane as u64) as i64,
                        ));
                    }
                }
                let except = std::iter::once(index)
                    .chain(
                        affine
                            .iter()
                            .flat_map(|&(.., sum, product)| [sum, product]),
                    )
                    .collect::<Vec<_>>();
                let mut places = lanes_at
                    .iter()
                    .map(|&(place, ..)| place)
                    .collect::<Vec<_>>();
                places.sort_unstable();
                places.dedup();
                if along == 1
                    && total.encoding == out.encoding
                    && lanes_at.len() == 2 + affine.len()
                    && places.len() == lanes_at.len()
                    && lanes_at.iter().all(|&(place, offset, length, _)| {
                        self.held_within(
                            place,
                            offset,
                            offset + length * lane_bytes,
                            &except,
                        )
                    })
                {
                    let combined = self.arena(lanes * out_bytes as u64);
                    let mut rows = rows;
                    rows.truncate(4);
                    rows.push(row_event(
                        Opcode::Convert,
                        &[
                            (0, record(F32, &[lanes], &[1], ROLE_READ), sums),
                            (
                                1,
                                record(
                                    out.encoding,
                                    &[lanes],
                                    &[1],
                                    ROLE_WRITE,
                                ),
                                combined,
                            ),
                        ],
                        &[0],
                    ));
                    replacements.push((index, rows));
                    for &(.., sum, product) in &affine {
                        replacements.push((sum, vec![Event::Removed]));
                        replacements.push((product, vec![Event::Removed]));
                    }
                    for (place, offset, length, lane) in lanes_at {
                        moves.push((
                            place,
                            offset,
                            offset + length * lane_bytes,
                            combined.place,
                            combined.offset + lane * lane_bytes - offset,
                        ));
                    }
                    continue;
                }
                replacements.push((index, rows));
                for (lane, &(_, _, _, sum, product)) in
                    affine.iter().enumerate()
                {
                    let Some((_, words, _)) = self.row(sum) else {
                        continue;
                    };
                    let (Some(mut y), Some(y_at)) =
                        (operand(words, 2), self.address(sum, 2))
                    else {
                        continue;
                    };
                    y.role = ROLE_WRITE;
                    let y_extents = y.extents[..y.rank].to_vec();
                    let read = record(
                        F32,
                        &y_extents,
                        &dense_strides(&y_extents),
                        ROLE_READ,
                    );
                    let lane_at = At {
                        offset: sums.offset
                            + 4 * (width + 1 + lane as u64) as i64,
                        ..sums
                    };
                    replacements.push((
                        sum,
                        vec![row_event(
                            Opcode::Convert,
                            &[(0, read, lane_at), (1, y, y_at)],
                            &[0],
                        )],
                    ));
                    replacements.push((product, vec![Event::Removed]));
                }
                continue;
            }
            // A count a guard past the row holds at c (2..=RANKED_COUNT):
            // rank r of the output is the sum of the selected coordinates
            // whose running count is r + 1.
            let ranked = match (total, total_at) {
                (Some(total), Some(total_at)) => self
                    .pinned_count(index, total_at, &total)
                    .filter(|&c| {
                        (2..=RANKED_COUNT as i64).contains(&c)
                            && c as u64 <= capacity
                    })
                    .map(|c| c as u64),
                _ => None,
            };
            if let Some(c) = ranked {
                let mut coordinates =
                    Vec::with_capacity((width * n * 4) as usize);
                for lane in 0..width {
                    for position in 0..n {
                        let value = if selecting == SELECTING_COORDINATES {
                            let mut rest = position;
                            let mut point = vec![0_u64; mask.rank];
                            for axis in (0..mask.rank).rev() {
                                point[axis] = rest % extents[axis];
                                rest /= extents[axis];
                            }
                            point[lane as usize] as f32
                        } else {
                            position as f32
                        };
                        coordinates.extend_from_slice(&value.to_le_bytes());
                    }
                }
                let ranks = (1..=c)
                    .flat_map(|rank| (rank as f32).to_le_bytes())
                    .collect::<Vec<_>>();
                let (coordinates_at, ranks_at) =
                    (self.constant_at(coordinates), self.constant_at(ranks));
                let selected = self.arena(width * n * 4);
                let hit = self.arena(c * n);
                let hits = self.arena(c * n * 4);
                let picked = self.arena(c * width * n * 4);
                let sums = self.arena(c * width * 4);
                // One coordinate a selected element (width one) drops the
                // lane axis: the truths, their coordinates and the ranks'
                // products walk one index space each, so each run of them
                // takes one vector chain.
                let wide = width > 1;
                let lanes = if wide { vec![width, n] } else { vec![n] };
                let grid = [c, n];
                let cube = if wide { vec![c, width, n] } else { vec![c, n] };
                let summed = if wide { vec![c, width, 1] } else { vec![c, 1] };
                let along = if out.rank == 2 { out.strides[1] } else { 1 };
                let first = if wide {
                    record(
                        out.encoding,
                        &[c, width, 1],
                        &[out.strides[0], along, 1],
                        ROLE_WRITE,
                    )
                } else {
                    record(
                        out.encoding,
                        &[c, 1],
                        &[out.strides[0], along],
                        ROLE_WRITE,
                    )
                };
                let (ones_strides, hits_strides, selected_strides) = if wide {
                    (vec![0, 1], vec![n as i64, 0, 1], vec![0, n as i64, 1])
                } else {
                    (vec![1], vec![n as i64, 1], vec![0, 1])
                };
                let mut rows = vec![
                    row_event(
                        Opcode::MapBinary,
                        &[
                            (0, squeezed(&mask), mask_at),
                            (2, squeezed(&truth_written), truth),
                        ],
                        &[BINARY_NE, 0, 0],
                    ),
                    row_event(
                        Opcode::Convert,
                        &[
                            (0, flat(BOOL8, ROLE_READ), truth),
                            (1, flat(F32, ROLE_WRITE), ones),
                        ],
                        &[0],
                    ),
                    row_event(
                        Opcode::MapBinary,
                        &[
                            (
                                0,
                                record(F32, &lanes, &ones_strides, ROLE_READ),
                                ones,
                            ),
                            (
                                1,
                                record(
                                    F32,
                                    &lanes,
                                    &dense_strides(&lanes),
                                    ROLE_READ,
                                ),
                                coordinates_at,
                            ),
                            (
                                2,
                                record(
                                    F32,
                                    &lanes,
                                    &dense_strides(&lanes),
                                    ROLE_WRITE,
                                ),
                                selected,
                            ),
                        ],
                        &[BINARY_MUL, 0, 0],
                    ),
                    row_event(
                        Opcode::Scan,
                        &[
                            (0, flat(F32, ROLE_READ), ones),
                            (5, flat(F32, ROLE_WRITE), running),
                        ],
                        &[RUNNING_SUM, 0, 0],
                    ),
                    row_event(
                        Opcode::MapBinary,
                        &[
                            (
                                0,
                                record(F32, &grid, &[0, 1], ROLE_READ),
                                running,
                            ),
                            (
                                1,
                                record(F32, &grid, &[1, 0], ROLE_READ),
                                ranks_at,
                            ),
                            (
                                2,
                                record(
                                    BOOL8,
                                    &grid,
                                    &dense_strides(&grid),
                                    ROLE_WRITE,
                                ),
                                hit,
                            ),
                        ],
                        &[BINARY_EQ, 0, 0],
                    ),
                    row_event(
                        Opcode::Convert,
                        &[
                            (
                                0,
                                record(
                                    BOOL8,
                                    &grid,
                                    &dense_strides(&grid),
                                    ROLE_READ,
                                ),
                                hit,
                            ),
                            (
                                1,
                                record(
                                    F32,
                                    &grid,
                                    &dense_strides(&grid),
                                    ROLE_WRITE,
                                ),
                                hits,
                            ),
                        ],
                        &[0],
                    ),
                    row_event(
                        Opcode::MapBinary,
                        &[
                            (
                                0,
                                record(F32, &cube, &hits_strides, ROLE_READ),
                                hits,
                            ),
                            (
                                1,
                                record(
                                    F32,
                                    &cube,
                                    &selected_strides,
                                    ROLE_READ,
                                ),
                                selected,
                            ),
                            (
                                2,
                                record(
                                    F32,
                                    &cube,
                                    &dense_strides(&cube),
                                    ROLE_WRITE,
                                ),
                                picked,
                            ),
                        ],
                        &[BINARY_MUL, 0, 0],
                    ),
                    row_event(
                        Opcode::Reduce,
                        &[
                            (
                                0,
                                record(
                                    F32,
                                    &cube,
                                    &dense_strides(&cube),
                                    ROLE_READ,
                                ),
                                picked,
                            ),
                            (
                                1,
                                record(
                                    F32,
                                    &summed,
                                    &dense_strides(&summed),
                                    ROLE_WRITE,
                                ),
                                sums,
                            ),
                        ],
                        &[FOLD_SUM, 1 << (cube.len() - 1)],
                    ),
                    row_event(
                        Opcode::Convert,
                        &[
                            (
                                0,
                                record(
                                    F32,
                                    &summed,
                                    &dense_strides(&summed),
                                    ROLE_READ,
                                ),
                                sums,
                            ),
                            (1, first, out_at),
                        ],
                        &[0],
                    ),
                ];
                if let (Some(mut total), Some(total_at)) = (total, total_at) {
                    total.role = ROLE_WRITE;
                    let last = record(F32, &[], &[], ROLE_READ);
                    let last_at = At {
                        offset: running.offset + 4 * (n as i64 - 1),
                        ..running
                    };
                    rows.push(row_event(
                        Opcode::Convert,
                        &[(0, last, last_at), (1, total, total_at)],
                        &[0],
                    ));
                }
                replacements.push((index, rows));
                continue;
            }
            let mut rows = vec![
                row_event(
                    Opcode::MapBinary,
                    &[
                        (0, squeezed(&mask), mask_at),
                        (2, squeezed(&truth_written), truth),
                    ],
                    &[BINARY_NE, 0, 0],
                ),
                row_event(
                    Opcode::Convert,
                    &[
                        (0, flat(BOOL8, ROLE_READ), truth),
                        (1, flat(F32, ROLE_WRITE), ones),
                    ],
                    &[0],
                ),
                row_event(
                    Opcode::Scan,
                    &[
                        (0, flat(F32, ROLE_READ), ones),
                        (5, flat(F32, ROLE_WRITE), running),
                    ],
                    &[RUNNING_SUM, 0, 0],
                ),
                row_event(
                    Opcode::MapBinary,
                    &[
                        (0, flat(F32, ROLE_READ), running),
                        (2, flat(F32, ROLE_WRITE), lowered),
                    ],
                    &[BINARY_SUB, 1.0_f64.to_bits(), 0],
                ),
                row_event(
                    Opcode::MapBinary,
                    &[
                        (0, flat(F32, ROLE_READ), lowered),
                        (2, flat(F32, ROLE_WRITE), bounded),
                    ],
                    &[BINARY_MIN, spare.to_bits(), 0],
                ),
                row_event(
                    Opcode::Select,
                    &[
                        (0, flat(BOOL8, ROLE_READ), truth),
                        (1, flat(F32, ROLE_READ), bounded),
                        (2, record(F32, &[n], &[0], ROLE_READ), spare_at),
                        (3, flat(F32, ROLE_WRITE), places),
                    ],
                    &[],
                ),
                row_event(
                    Opcode::Convert,
                    &[
                        (0, flat(F32, ROLE_READ), places),
                        (1, flat(I32, ROLE_WRITE), rows_at),
                    ],
                    &[0],
                ),
                row_event(
                    Opcode::Scatter,
                    &[
                        (0, table_view(3), table),
                        (1, flat(I32, ROLE_READ), rows_at),
                        (
                            2,
                            record(
                                out.encoding,
                                &[n, width],
                                &[width as i64, 1],
                                ROLE_READ,
                            ),
                            coordinates_at,
                        ),
                    ],
                    &[0, COMBINE_ASSIGN, INDEXING_TAKE],
                ),
            ];
            // The table's first rows into the output.
            let mut kept = table_view(ROLE_READ);
            kept.extents[0] = capacity;
            let mut written = out;
            written.role = ROLE_WRITE;
            if out.rank == 1 {
                kept.rank = 1;
                kept.strides[0] = 1;
            }
            rows.push(row_event(
                Opcode::Convert,
                &[(0, kept, table), (1, written, out_at)],
                &[0],
            ));
            // The count: the running count's last element.
            if let (Some(mut total), Some(total_at)) = (total, total_at) {
                total.role = ROLE_WRITE;
                let last = record(F32, &[], &[], ROLE_READ);
                let last_at = At {
                    offset: running.offset + 4 * (n as i64 - 1),
                    ..running
                };
                rows.push(row_event(
                    Opcode::Convert,
                    &[(0, last, last_at), (1, total, total_at)],
                    &[0],
                ));
            }
            replacements.push((index, rows));
        }
        let rewritten = replacements.len();
        self.splice(replacements);
        if !moves.is_empty() {
            self.moved_places(&moves);
            self.counted = counted_places(&self.events);
        }
        rewritten
    }

    /// Whether every reference to `place` past the events of `except` (an
    /// operand view's bytes, a counted integer's bytes) stays within
    /// `low..high`, the place an arena allocation that no store names.
    fn held_within(
        &self,
        place: Place,
        low: i64,
        high: i64,
        except: &[usize],
    ) -> bool {
        let Place::Fresh(fresh) = place else {
            return false;
        };
        if !matches!(self.slots.get(fresh as usize), Some(Slot::Arena(_))) {
            return false;
        }
        let inside = |count: &Count| {
            count.place != place
                || (low <= count.offset
                    && count.offset + i64::from(count.bytes) <= high)
        };
        self.events.iter().enumerate().all(|(index, event)| {
            if except.contains(&index) {
                return true;
            }
            match event {
                Event::Row {
                    words, relocations, ..
                } => relocations.iter().all(|(word, at)| {
                    at.index.as_ref().is_none_or(inside)
                        && (at.place != place || {
                            let slot = (*word as usize)
                                .checked_sub(1)
                                .filter(|held| held % OPERAND_WORDS == 0)
                                .map(|held| held / OPERAND_WORDS);
                            slot.and_then(|slot| operand(words, slot))
                                .and_then(|view| {
                                    let bytes = element(view.encoding)?;
                                    let (mut first, mut last) = (0, bytes);
                                    for axis in 0..view.rank {
                                        let reach = (view.extents[axis] as i64
                                            - 1)
                                            * view.strides[axis]
                                            * bytes;
                                        first += reach.min(0);
                                        last += reach.max(0);
                                    }
                                    Some((first, last))
                                })
                                .is_some_and(|(first, last)| {
                                    low <= at.offset + first
                                        && at.offset + last <= high
                                })
                        })
                }),
                Event::Store { at, pointer, .. } => {
                    at.place != place
                        && pointer.is_none_or(|pointer| pointer.place != place)
                }
                Event::Guard { at, .. }
                | Event::Skip { at, .. }
                | Event::Again { at, .. }
                | Event::Live { at, .. } => inside(at),
                _ => true,
            }
        })
    }

    /// Every reference into `low..high` of a place of `moves` reads the
    /// same byte past `offset + shift` of the move's target place.
    fn moved_places(&mut self, moves: &[(Place, i64, i64, Place, i64)]) {
        let moved = |place: Place, offset: i64| {
            moves.iter().find_map(|&(held, low, high, target, shift)| {
                (held == place && low <= offset && offset < high)
                    .then_some((target, offset + shift))
            })
        };
        let count_moved = |count: &mut Count| {
            if let Some((place, offset)) = moved(count.place, count.offset) {
                count.place = place;
                count.offset = offset;
            }
        };
        for event in &mut self.events {
            match event {
                Event::Row { relocations, .. } => {
                    for (_, at) in relocations.iter_mut() {
                        if let Some((place, offset)) =
                            moved(at.place, at.offset)
                        {
                            at.place = place;
                            at.offset = offset;
                        }
                        if let Some(count) = at.index.as_mut() {
                            count_moved(count);
                        }
                    }
                }
                Event::Guard { at, .. }
                | Event::Skip { at, .. }
                | Event::Again { at, .. }
                | Event::Live { at, .. } => count_moved(at),
                _ => {}
            }
        }
    }

    /// The rows past the `Compact` at `index` that make one integer
    /// `c · coordinate a + coordinate b` of its output's first row: a
    /// `MapBinary` product of coordinate `a` with the constant `c` into a
    /// temporary whose one reader, a `MapBinary` sum, adds coordinate `b`.
    /// Each answers `c`, `a`, `b`, the sum's row and the product's row.
    fn affine_lanes(
        &self,
        index: usize,
        out: &Operand,
        out_at: At,
        width: u64,
    ) -> Vec<(f64, u64, u64, usize, usize)> {
        let mut found = Vec::new();
        let Some(bytes) = element(out.encoding) else {
            return found;
        };
        if self.writer(out_at.place) != Some(index) {
            return found;
        }
        let pitch = bytes * if out.rank == 2 { out.strides[1] } else { 1 };
        // The coordinate one scalar view of the output's first row names.
        let lane = |view: &Operand, at: At| -> Option<u64> {
            let shift = at.offset - out_at.offset;
            (view.encoding == out.encoding
                && count(view) == 1
                && at.place == out_at.place
                && at.index.is_none()
                && pitch > 0
                && shift >= 0
                && shift % pitch == 0)
                .then_some((shift / pitch) as u64)
                .filter(|&lane| lane < width)
        };
        for (product, _) in self.readers(out_at.place) {
            let Some((Opcode::MapBinary, words, _)) = self.row(product) else {
                continue;
            };
            let factor = f64::from_bits(attribute(words, 1));
            let (Some(x), Some(x_at), Some(t), Some(t_at)) = (
                operand(words, 0),
                self.address(product, 0),
                operand(words, 2),
                self.address(product, 2),
            ) else {
                continue;
            };
            let Some(a) = lane(&x, x_at) else {
                continue;
            };
            if product <= index
                || attribute(words, 0) != BINARY_MUL
                || operand(words, 1).is_some()
                || !factor.is_finite()
                || factor.fract() != 0.0
                || t.encoding != out.encoding
                || count(&t) != 1
                || t_at.index.is_some()
                || !self.temporary(t_at.place)
                || self.writer(t_at.place) != Some(product)
            {
                continue;
            }
            let readers = self.readers(t_at.place);
            let [(sum, _)] = readers.as_slice() else {
                continue;
            };
            let sum = *sum;
            let Some((Opcode::MapBinary, words, _)) = self.row(sum) else {
                continue;
            };
            let (Some(p), Some(p_at), Some(q), Some(q_at), Some(y), Some(y_at)) = (
                operand(words, 0),
                self.address(sum, 0),
                operand(words, 1),
                self.address(sum, 1),
                operand(words, 2),
                self.address(sum, 2),
            ) else {
                continue;
            };
            let held = |view: &Operand, at: At| {
                view.encoding == t.encoding
                    && count(view) == 1
                    && at.place == t_at.place
                    && at.offset == t_at.offset
                    && at.index.is_none()
            };
            let b = if held(&p, p_at) {
                lane(&q, q_at)
            } else if held(&q, q_at) {
                lane(&p, p_at)
            } else {
                None
            };
            let Some(b) = b else {
                continue;
            };
            if sum <= product
                || attribute(words, 0) != BINARY_ADD
                || y.encoding != out.encoding
                || count(&y) != 1
                || y_at.index.is_some()
            {
                continue;
            }
            found.push((factor, a, b, sum, product));
        }
        found
    }

    /// Whether a guard past event `index` holds the integer `count` at `at`
    /// at one, with no write of its place between.
    fn pinned_at_one(&self, index: usize, at: At, count: &Operand) -> bool {
        self.pinned_count(index, at, count) == Some(1)
    }

    /// The value a guard past event `index` holds the integer `count` at
    /// `at` at, with no write of its place between.
    fn pinned_count(
        &self,
        index: usize,
        at: At,
        count: &Operand,
    ) -> Option<i64> {
        let bytes = element(count.encoding)?;
        (index + 1..self.events.len()).find_map(|guard| {
            match &self.events[guard] {
                Event::Guard {
                    at: held,
                    low,
                    high,
                    except,
                } if low == high
                    && except.is_empty()
                    && held.place == at.place
                    && held.offset == at.offset
                    && i64::from(held.bytes) == bytes
                    && !self.written_between(at.place, index, guard) =>
                {
                    Some(*low)
                }
                _ => None,
            }
        })
    }

    /// `Softmax` rows (no mask, no sinks) and `Reduce` maxima, minima and
    /// sums along the innermost axis whose rows hold a width off the eight
    /// lanes of a vector flit read their rows padded to the next multiple of
    /// eight with the operation's identity (the lowest finite value for a
    /// softmax and a maximum, the highest for a minimum, zero for a sum):
    /// every answer stays the unpadded row's. A sum over the answers of a
    /// padded `Softmax` reads that row's padded answers whole: its identity
    /// lanes answer zero, the sum's identity. Answers the rows padded.
    fn padded_rows(&mut self) -> usize {
        let mut replacements = Vec::new();
        let mut moved = Vec::new();
        // Each padded `Softmax`'s Y and its padded answers: the place, the
        // view and the padded view.
        let mut answered = Vec::<(At, Operand, At, Operand)>::new();
        for index in 0..self.events.len() {
            let Some((row, words, _)) = self.row(index) else {
                continue;
            };
            let row = *row;
            let (output, identity) = match row {
                Opcode::Softmax
                    if operand(words, 1).is_none()
                        && operand(words, 2).is_none() =>
                {
                    (3, f64::NEG_INFINITY)
                }
                Opcode::Reduce => {
                    let Some(x) = operand(words, 0) else { continue };
                    if x.rank == 0 || attribute(words, 1) != 1 << (x.rank - 1) {
                        continue;
                    }
                    // ArgMax and ArgMin keep the first of equal elements, so
                    // padding past the row's last element stays unpicked.
                    match attribute(words, 0) {
                        0 => (1, 0.0),
                        2 | 8 => (1, f64::NEG_INFINITY),
                        3 | 9 => (1, f64::INFINITY),
                        _ => continue,
                    }
                }
                // A running fold along the last axis: the identity past the
                // row leaves every earlier answer as it stands, both ways.
                Opcode::Scan => {
                    let Some(x) = operand(words, 0) else { continue };
                    if x.rank == 0 || attribute(words, 1) + 1 != x.rank as u64 {
                        continue;
                    }
                    match attribute(words, 0) {
                        0 => (5, 0.0),
                        1 => (5, 1.0),
                        2 => (5, f64::NEG_INFINITY),
                        3 => (5, f64::INFINITY),
                        _ => continue,
                    }
                }
                _ => continue,
            };
            let words = words.clone();
            let (Some(x), Some(y)) =
                (operand(&words, 0), operand(&words, output))
            else {
                continue;
            };
            let (Some(x_at), Some(y_at)) =
                (self.address(index, 0), self.address(index, output))
            else {
                continue;
            };
            let Some(width) = element(x.encoding) else {
                continue;
            };
            if x.rank == 0 || integral(x.encoding) {
                continue;
            }
            let last = x.rank - 1;
            let columns = x.extents[last];
            if columns.is_multiple_of(8) {
                continue;
            }
            // A sum over a padded `Softmax`'s Y reads its padded answers.
            let same = |held: &Operand| {
                held.encoding == x.encoding
                    && held.rank == x.rank
                    && held.extents[..x.rank] == x.extents[..x.rank]
                    && held.strides[..x.rank] == x.strides[..x.rank]
            };
            if row == Opcode::Reduce
                && identity == 0.0
                && let Some(&(_, _, answers, padded)) = answered
                    .iter()
                    .find(|(at, held, ..)| *at == x_at && same(held))
            {
                let mut held = words.clone();
                put(&mut held, 0, &padded);
                replacements.push((
                    index,
                    vec![Event::Row {
                        row,
                        words: held,
                        relocations: vec![
                            (1_u32, answers),
                            ((1 + OPERAND_WORDS) as u32, y_at),
                        ],
                        scale: 1.0,
                    }],
                ));
                continue;
            }
            // The identity as the encoding's own extreme finite value.
            let largest = match x.encoding & 0xff {
                BF16 => 3.389_531_389_251_535_5e38,
                F16 => 65504.0,
                F32 => f64::from(f32::MAX),
                F64 => f64::MAX,
                _ => continue,
            };
            let extreme = if identity.is_infinite() {
                identity.signum() * largest
            } else {
                identity
            };
            let wide = columns.next_multiple_of(8);
            let mut extents = x.extents[..x.rank].to_vec();
            extents[last] = wide;
            let strides = dense_strides(&extents);
            let bytes = extents.iter().product::<u64>() * width as u64;
            let padded = self.arena(bytes);
            let full = record(x.encoding, &extents, &strides, ROLE_WRITE);
            let mut part = full;
            part.extents[last] = columns;
            let fill = row_event(
                Opcode::Fill,
                &[(0, full, padded)],
                &[FILL_CONSTANT, extreme.to_bits(), 0],
            );
            let copy = row_event(
                Opcode::Convert,
                &[(0, x, x_at), (1, part, padded)],
                &[0],
            );
            // A row alone writing X ahead of the row, X read by the row
            // alone: the identity fills the padded rows ahead of that writer,
            // and where [`Planned::destination`] holds the copy moves into
            // it: the writer writes X's elements in their padded places.
            let writer = self.writer(x_at.place).filter(|&writer| {
                writer < index
                    && self.temporary(x_at.place)
                    && self
                        .readers(x_at.place)
                        .iter()
                        .all(|&(reader, _)| reader == index)
                    && replacements.iter().all(|&(held, _)| held != writer)
            });
            let mut rows = match writer {
                Some(writer) => {
                    replacements.push((
                        writer,
                        vec![fill, self.events[writer].clone()],
                    ));
                    moved.push(padded.place);
                    vec![copy]
                }
                None => vec![fill, copy],
            };
            let mut read = full;
            read.role = ROLE_READ;
            let mut held = words.clone();
            put(&mut held, 0, &read);
            let mut relocations = vec![(1_u32, padded)];
            // A row whose answer has X's shape writes the padded rows and
            // its leading columns move to Y.
            if matches!(row, Opcode::Softmax | Opcode::Scan) {
                let Some(y_width) = element(y.encoding) else {
                    continue;
                };
                let answers = self
                    .arena(extents.iter().product::<u64>() * y_width as u64);
                let mut written =
                    record(y.encoding, &extents, &strides, ROLE_WRITE);
                put(&mut held, output, &written);
                relocations
                    .push(((1 + output * OPERAND_WORDS) as u32, answers));
                rows.push(Event::Row {
                    row,
                    words: held,
                    relocations,
                    scale: 1.0,
                });
                written.role = ROLE_READ;
                if row == Opcode::Softmax {
                    answered.push((y_at, y, answers, written));
                }
                written.extents[last] = columns;
                rows.push(row_event(
                    Opcode::Convert,
                    &[(0, written, answers), (1, y, y_at)],
                    &[0],
                ));
            } else {
                relocations.push(((1 + OPERAND_WORDS) as u32, y_at));
                rows.push(Event::Row {
                    row,
                    words: held,
                    relocations,
                    scale: 1.0,
                });
            }
            replacements.push((index, rows));
        }
        let padded = replacements.len() - moved.len();
        self.splice(replacements);
        for place in moved {
            let copy = (0..self.events.len()).find(|&index| {
                matches!(self.row(index), Some((Opcode::Convert, _, _)))
                    && self
                        .address(index, 1)
                        .is_some_and(|at| at.place == place)
            });
            if let Some(copy) = copy {
                self.destination(copy);
            }
        }
        padded
    }

    /// The stage as unit-command steps; the arena and the rewrites'
    /// constants take linear memory from `offset` on.
    pub(crate) fn schedule(
        &mut self,
        offset: u64,
    ) -> Result<Scheduled, String> {
        self.single_lists();
        self.scatter_constants();
        self.onehot_adds();
        self.single_adds();
        self.integer_sums();
        self.compactions();
        self.elementwise_takes();
        self.split_positions();
        self.merged_reductions();
        self.padded_rows();
        self.padded_channels();
        self.padded_depths();
        self.aligned_factors();
        self.outer_products();
        self.narrow_constants();
        let narrowed = self.narrow_reductions();
        self.normalize_chains();
        self.gated_chains();
        self.residual_bias();
        self.wide_gates();
        self.narrow_products();
        self.narrow_probabilities();
        let indexed_rows = self.entry_indices();
        self.single_takes();
        // The copies at entry indices keep their indices through the rows
        // the dense copies add ahead of them: each copy is found again by
        // its descriptor words and relocations.
        let marked = indexed_rows
            .into_iter()
            .filter_map(|((index, word), held)| {
                let (row, words, relocations) = self.row(index)?;
                Some((
                    index,
                    word,
                    held,
                    (*row, words.clone(), relocations.clone()),
                ))
            })
            .collect::<Vec<_>>();
        self.dense_lists();
        self.dense_broadcasts();
        let mut indexed_rows = std::collections::BTreeMap::new();
        for (index, word, held, (row, words, relocations)) in marked {
            let found = (index..self.events.len()).find(|&at| {
                self.row(at).is_some_and(
                    |(held_row, held_words, held_relocations)| {
                        *held_row == row
                            && *held_words == words
                            && *held_relocations == relocations
                            && !indexed_rows.contains_key(&(at, word))
                    },
                )
            });
            if let Some(at) = found {
                indexed_rows.insert((at, word), held);
            }
        }
        self.shared_rows();
        self.shared_places();
        while self.dead_rows() > 0 {}
        self.whole_writes();
        self.chained_rows();
        // Arena places by use: an allocation takes bytes no other
        // allocation holds, and one no event names takes none.
        let start = offset.next_multiple_of(ALIGNMENT);
        let uses = self.uses();
        let mut places = self
            .slots
            .iter()
            .map(|slot| match *slot {
                Slot::Port(word) => (Some(word), 0),
                Slot::Arena(_) => (None, start),
            })
            .collect::<Vec<_>>();
        let mut order = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(fresh, slot)| match *slot {
                Slot::Arena(bytes) => uses
                    .get(&Place::Fresh(fresh as u64))
                    .map(|&(first, last)| (first, last, fresh, bytes)),
                Slot::Port(_) => None,
            })
            .collect::<Vec<_>>();
        order.sort_unstable();
        let mut held = Vec::<(usize, u64, u64)>::new();
        let mut cursor = start;
        for (_, last, fresh, bytes) in order {
            held.sort_unstable_by_key(|&(_, from, _)| from);
            let size = bytes.max(1).next_multiple_of(ALIGNMENT);
            let mut at = start;
            for &(_, from, to) in &held {
                if at + size <= from {
                    break;
                }
                at = at.max(to);
            }
            places[fresh].1 = at;
            held.push((last, at, at + size));
            cursor = cursor.max(at + size);
        }
        let constants_start = cursor.next_multiple_of(ALIGNMENT);
        let mut constant_places = Vec::with_capacity(self.constants.len());
        let mut constant_bytes = Vec::new();
        for constant in &self.constants {
            constant_places.push(constants_start + constant_bytes.len() as u64);
            constant_bytes.extend_from_slice(constant);
            constant_bytes.resize(
                constant_bytes.len().next_multiple_of(ALIGNMENT as usize),
                0,
            );
        }
        let end = (constants_start + constant_bytes.len() as u64)
            .next_multiple_of(ALIGNMENT);
        // Device addresses of guest places, and the guest values of pointers.
        let placed = |place: Place,
                      offset: i64|
         -> Result<rows::Address, String> {
            Ok(match place {
                Place::Word(word) => rows::Address::word(word as u32, offset),
                Place::Constant(index) => rows::Address::linear(
                    *constant_places
                        .get(index as usize)
                        .ok_or_else(|| format!("replay constant {index}"))?,
                )
                .offset(offset),
                Place::Fresh(fresh) => match places.get(fresh as usize) {
                    Some(&(Some(word), _)) => {
                        rows::Address::word(word as u32, offset)
                    }
                    Some(&(None, place)) => {
                        rows::Address::linear(place).offset(offset)
                    }
                    None => {
                        return Err(format!(
                            "replay names allocation {fresh} past the call's {}",
                            places.len()
                        ));
                    }
                },
            })
        };
        // A row-written integer an address counts: the stage reads it once
        // the steps before have retired.
        let address = |at: At| -> Result<rows::Address, String> {
            let mut resolved = placed(at.place, at.offset)?;
            if let Some(count) = at.index {
                // A late field reads an integer of 4 or 8 bytes.
                if !matches!(count.bytes, 4 | 8) {
                    return Err(format!(
                        "an address counts an integer of {} bytes",
                        count.bytes
                    ));
                }
                let integer = placed(count.place, count.offset)?;
                // An arena allocation or a stage constant holds every
                // address it indexes.
                let bounds = match (at.place, resolved.base) {
                    (Place::Fresh(fresh), rows::Base::Linear) => {
                        match self.slots.get(fresh as usize) {
                            Some(&Slot::Arena(bytes)) => {
                                let start = places[fresh as usize].1 as i64;
                                Some((start, start + bytes as i64))
                            }
                            _ => None,
                        }
                    }
                    (Place::Constant(held), rows::Base::Linear) => {
                        let held = held as usize;
                        match (
                            constant_places.get(held),
                            self.constants.get(held),
                        ) {
                            (Some(&start), Some(bytes)) => Some((
                                start as i64,
                                start as i64 + bytes.len() as i64,
                            )),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                resolved.index = Some(rows::Index {
                    word: match integer.base {
                        rows::Base::Word(word) => Some(word),
                        _ => None,
                    },
                    offset: integer.addend,
                    bytes: count.bytes,
                    scale: count.scale,
                    late: true,
                    bounds,
                });
            }
            Ok(resolved)
        };
        let value = |at: At| -> Result<rows::Address, String> {
            Ok(match address(at)?.base {
                rows::Base::Word(word) => rows::Address {
                    base: rows::Base::Value(word),
                    addend: at.offset,
                    index: None,
                },
                rows::Base::Linear => {
                    rows::Address::zero(address(at)?.addend as u64)
                }
                other => {
                    return Err(format!("a stored pointer of base {other:?}"));
                }
            })
        };
        let form = |row: Opcode,
                    words: &[u64],
                    relocated: &[(u32, rows::Address)]|
         -> Result<rows::Form, String> {
            let descriptor = operator::Descriptor::read(words)
                .ok_or("replay row descriptor")?;
            let mut operands =
                Vec::with_capacity(usize::from(descriptor.head.operands));
            for slot in 0..usize::from(descriptor.head.operands) {
                operands.push(descriptor.operand(slot).map(|held| {
                    let word = (1 + slot * OPERAND_WORDS) as u32;
                    let at = relocated
                        .iter()
                        .find(|(held, _)| *held == word)
                        .map(|(_, at)| *at)
                        .unwrap_or_else(|| rows::Address::linear(held.address));
                    rows::View::of(held, at)
                }));
            }
            let attributes = (0..usize::from(descriptor.head.attributes))
                .map(|index| descriptor.attribute(index))
                .collect();
            Ok(rows::Form {
                row,
                operands,
                attributes,
            })
        };
        let mut steps = Vec::new();
        // The last step is a four-byte pointer store.
        let mut narrow_before = false;
        for (index, event) in self.events.iter().enumerate() {
            match event {
                Event::Row {
                    row,
                    words: held,
                    relocations,
                    scale,
                } => {
                    let relocated = relocations
                        .iter()
                        .map(|&(word, at)| {
                            let mut resolved = address(at)?;
                            if let Some(&entry) =
                                indexed_rows.get(&(index, word))
                            {
                                resolved.index = Some(entry);
                            }
                            Ok((word, resolved))
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    steps.push(rows::Step::Row(form(*row, held, &relocated)?));
                    if *scale != 1.0 {
                        let output = relocated.iter().find(|(word, _)| *word == (1 + 2 * OPERAND_WORDS) as u32)
                            .map(|(_, at)| *at).ok_or("a scaled matrix row writes no relocated output")?;
                        let (words, slots) = scaled(held, *scale);
                        let moved = slots
                            .iter()
                            .map(|&slot| {
                                ((1 + slot * OPERAND_WORDS) as u32, output)
                            })
                            .collect::<Vec<_>>();
                        steps.push(rows::Step::Row(form(
                            Opcode::MapBinary,
                            &words,
                            &moved,
                        )?));
                    }
                }
                Event::Store { at, bytes, pointer } => {
                    let target = address(*at)?;
                    let mut held = bytes.clone();
                    let mut fields = Vec::new();
                    // A pointer field resolves to eight bytes in the store's
                    // source; the store moves the pointer's own width, four
                    // bytes for a polyasm32 guest and eight for polyasm64.
                    if let Some(pointer) = pointer {
                        if bytes.len() != 4 && bytes.len() != 8 {
                            return Err(format!(
                                "a stored pointer of {} bytes",
                                bytes.len()
                            ));
                        }
                        held = vec![0; bytes.len()];
                        fields.push((0_u32, value(*pointer)?));
                    }
                    let narrow = pointer.is_some() && bytes.len() < 8;
                    // A store that overlaps or continues the one before joins
                    // it: its bytes and fields take their places over the
                    // earlier ones. A four-byte pointer stands as its own
                    // store, since its field writes eight source bytes.
                    if !narrow
                        && !narrow_before
                        && let Some(rows::Step::Store {
                            at: before,
                            bytes: joined,
                            fields: joined_fields,
                        }) = steps.last_mut()
                        && before.base == target.base
                        && before.index.is_none()
                        && target.index.is_none()
                        && target.addend >= before.addend
                        && target.addend <= before.addend + joined.len() as i64
                    {
                        let start = (target.addend - before.addend) as usize;
                        let end = start + held.len();
                        if joined.len() < end {
                            joined.resize(end, 0);
                        }
                        joined[start..end].copy_from_slice(&held);
                        joined_fields.retain(|&(offset, _)| {
                            offset as usize + 8 <= start
                                || offset as usize >= end
                        });
                        joined_fields.extend(
                            fields.into_iter().map(|(offset, at)| {
                                (offset + start as u32, at)
                            }),
                        );
                        continue;
                    }
                    narrow_before = narrow;
                    steps.push(rows::Step::Store {
                        at: target,
                        bytes: held,
                        fields,
                    });
                }
                Event::Allocate {
                    fresh,
                    zeroed: true,
                } => {
                    let bytes = self
                        .bytes
                        .get(*fresh as usize)
                        .copied()
                        .ok_or("zeroed allocation bytes")?;
                    if bytes == 0 {
                        continue;
                    }
                    let (operands, attributes) =
                        operator::layout(Opcode::Fill).ok_or("Fill layout")?;
                    let mut held = vec![
                        operator::Head {
                            tag: Opcode::Fill.tag(),
                            operands,
                            attributes,
                        }
                        .word(),
                    ];
                    held.resize(
                        1 + usize::from(operands) * OPERAND_WORDS
                            + usize::from(attributes),
                        0,
                    );
                    put(
                        &mut held,
                        0,
                        &Operand {
                            encoding: BOOL8,
                            rank: 1,
                            extents: [bytes, 1, 1, 1, 1, 1],
                            strides: [1, 0, 0, 0, 0, 0],
                            role: ROLE_WRITE,
                        },
                    );
                    let base = address(At {
                        place: Place::Fresh(*fresh),
                        offset: 0,
                        index: None,
                    })?;
                    steps.push(rows::Step::Row(form(
                        Opcode::Fill,
                        &held,
                        &[(1, base)],
                    )?));
                }
                Event::Guard {
                    at,
                    low,
                    high,
                    except,
                } => {
                    steps.push(rows::Step::Guard(rows::Guard {
                        at: placed(at.place, at.offset)?,
                        bytes: at.bytes,
                        signed: at.signed,
                        low: *low,
                        high: *high,
                        except: except.clone(),
                    }));
                }
                Event::Skip {
                    at,
                    low,
                    high,
                    except,
                    to,
                } => steps.push(rows::Step::Skip {
                    guard: rows::Guard {
                        at: placed(at.place, at.offset)?,
                        bytes: at.bytes,
                        signed: at.signed,
                        low: *low,
                        high: *high,
                        except: except.clone(),
                    },
                    to: *to as u32,
                }),
                Event::Land { id } | Event::Repeat { id, .. } => {
                    steps.push(rows::Step::Land(*id as u32))
                }
                Event::Again {
                    at,
                    low,
                    high,
                    except,
                    to,
                    ..
                } => steps.push(rows::Step::Again {
                    guard: rows::Guard {
                        at: placed(at.place, at.offset)?,
                        bytes: at.bytes,
                        signed: at.signed,
                        low: *low,
                        high: *high,
                        except: except.clone(),
                    },
                    to: *to as u32,
                }),
                Event::Allocate { .. }
                | Event::Live { .. }
                | Event::Removed => {}
            }
        }
        Ok(Scheduled {
            steps,
            table: (constants_start, constant_bytes),
            end,
            indexed: indexed_rows.len(),
            narrowed,
        })
    }
}

impl Planned {
    /// Every loop pass ([`Event::Repeat`] to its [`Event::Again`]) as rows
    /// the stage runs again. Ahead of the loop the pass word (I32, the
    /// pass's number) takes zero and the trip word the trip integer's low
    /// word. A relocation or a store that moves with the pass counts the
    /// pass word by its step; an integer whose place moves with the pass is
    /// copied at the top of the pass to a place of its own, which the
    /// fields that read it read in its stead. Past the pass the pass word
    /// takes one more and the trip word one step less, and the stage lands
    /// back at the top where the trip word lies in the continuation's range
    /// moved by one step. Answers the loops.
    fn passes(&mut self) -> Result<usize, String> {
        let tops = self
            .events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| match event {
                Event::Repeat { id, slopes, .. } => {
                    Some((index, *id, slopes.clone()))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let mut replacements = Vec::with_capacity(2 * tops.len());
        for (top, id, slopes) in &tops {
            let (top, id) = (*top, *id);
            let end = (top + 1..self.events.len())
                .find(|&index| {
                    matches!(&self.events[index],
                        Event::Again { to, .. } if *to == id)
                })
                .ok_or("a loop pass without its end")?;
            let Event::Again {
                at: trip,
                low,
                high,
                except,
                step,
                ..
            } = self.events[end].clone()
            else {
                return Err(String::from("a loop pass without its end"));
            };
            let pass = self.arena(4);
            let left = self.arena(4);
            self.counted.insert(pass.place);
            self.counted.insert(left.place);
            let by_pass = |scale: i64| Count {
                place: pass.place,
                offset: pass.offset,
                bytes: 4,
                signed: true,
                scale,
            };
            // Integers whose place moves with the pass, each copied once at
            // the top of the pass.
            let mut copied = Vec::<((Place, i64, u8, i64), At)>::new();
            let mut head = Vec::<Event>::new();
            let mut moved = |planned: &mut Self,
                             count: Count,
                             slope: i64|
             -> Result<Count, String> {
                let key = (count.place, count.offset, count.bytes, slope);
                if let Some((_, slot)) =
                    copied.iter().find(|(held, _)| *held == key)
                {
                    return Ok(Count {
                        place: slot.place,
                        offset: slot.offset,
                        ..count
                    });
                }
                let written =
                    planned.touching(count.place, usize::MAX).iter().any(
                        |(at, _, writes)| *writes && (top..=end).contains(at),
                    ) || planned.events[top..=end].iter().any(|event| {
                        matches!(event, Event::Store { at, .. }
                            if at.place == count.place)
                    });
                if written {
                    return Err(String::from(
                        "a pass writes an integer whose place moves with the pass",
                    ));
                }
                if !matches!(count.bytes, 4 | 8) {
                    return Err(format!(
                        "a pass moves an integer of {} bytes",
                        count.bytes
                    ));
                }
                let slot = planned.arena(8);
                planned.counted.insert(slot.place);
                let code = if count.bytes == 8 { I64 } else { I32 };
                head.push(row_event(
                    Opcode::Convert,
                    &[
                        (
                            0,
                            record(code, &[1], &[1], ROLE_READ),
                            At {
                                place: count.place,
                                offset: count.offset,
                                index: Some(by_pass(slope)),
                            },
                        ),
                        (1, record(code, &[1], &[1], ROLE_WRITE), slot),
                    ],
                    &[0],
                ));
                copied.push((key, slot));
                Ok(Count {
                    place: slot.place,
                    offset: slot.offset,
                    ..count
                })
            };
            for &(offset, field, slope) in slopes {
                let index = top + 1 + offset;
                if slope == 0 {
                    continue;
                }
                if index >= end {
                    return Err(String::from("a moving field past its pass"));
                }
                match field {
                    Slope::Relocation(word) => {
                        let Event::Row { relocations, .. } =
                            &mut self.events[index]
                        else {
                            return Err(String::from(
                                "a moving relocation of no row",
                            ));
                        };
                        let (_, at) = relocations
                            .iter_mut()
                            .find(|(held, _)| *held == word)
                            .ok_or("a moving relocation of no word")?;
                        if at.index.is_some() {
                            return Err(String::from(
                                "a moving relocation that counts an integer",
                            ));
                        }
                        at.index = Some(by_pass(slope));
                    }
                    Slope::Index(word) => {
                        let count = match &self.events[index] {
                            Event::Row { relocations, .. } => relocations
                                .iter()
                                .find(|(held, _)| *held == word)
                                .and_then(|(_, at)| at.index),
                            _ => None,
                        }
                        .ok_or("a moving index of no word")?;
                        let count = moved(self, count, slope)?;
                        if let Event::Row { relocations, .. } =
                            &mut self.events[index]
                            && let Some((_, at)) = relocations
                                .iter_mut()
                                .find(|(held, _)| *held == word)
                        {
                            at.index = Some(count);
                        }
                    }
                    Slope::At => match self.events[index].clone() {
                        Event::Guard { at, .. } | Event::Live { at, .. } => {
                            let count =
                                moved(self, Count { scale: 0, ..at }, slope)?;
                            if let Event::Guard { at, .. }
                            | Event::Live { at, .. } =
                                &mut self.events[index]
                            {
                                *at = count;
                            }
                        }
                        Event::Store { at, .. } if at.index.is_none() => {
                            if let Event::Store { at, .. } =
                                &mut self.events[index]
                            {
                                at.index = Some(by_pass(slope));
                            }
                        }
                        _ => {
                            return Err(String::from(
                                "a moving place of no guard, store or live iteration",
                            ));
                        }
                    },
                    Slope::Pointer => {
                        return Err(String::from(
                            "a stored pointer that moves with the pass",
                        ));
                    }
                }
            }
            let narrow = i32::try_from(step)
                .map_err(|_| String::from("a trip step past 32 bits"))?;
            let zero = self.constant_at(0_i32.to_le_bytes().to_vec());
            let one = self.constant_at(1_i32.to_le_bytes().to_vec());
            let stride = self.constant_at(narrow.to_le_bytes().to_vec());
            let word =
                |role: u64, stride: i64| record(I32, &[1], &[stride], role);
            let trip_word = At {
                place: trip.place,
                offset: trip.offset,
                index: None,
            };
            let mut ahead = vec![
                row_event(
                    Opcode::Convert,
                    &[
                        (0, word(ROLE_READ, 1), zero),
                        (1, word(ROLE_WRITE, 1), pass),
                    ],
                    &[0],
                ),
                row_event(
                    Opcode::Convert,
                    &[
                        (0, word(ROLE_READ, 1), trip_word),
                        (1, word(ROLE_WRITE, 1), left),
                    ],
                    &[0],
                ),
            ];
            let Event::Repeat { copies, .. } = self.events[top].clone() else {
                return Err(String::from("a loop pass without its top"));
            };
            ahead.push(Event::Repeat {
                id,
                copies,
                slopes: Vec::new(),
            });
            ahead.extend(head);
            let mut behind = vec![row_event(
                Opcode::MapBinary,
                &[
                    (0, word(ROLE_READ, 1), pass),
                    (1, word(ROLE_READ, 0), one),
                    (2, word(ROLE_WRITE, 1), pass),
                ],
                &[BINARY_ADD, 0, 0],
            )];
            if step != 0 {
                behind.push(row_event(
                    Opcode::MapBinary,
                    &[
                        (0, word(ROLE_READ, 1), left),
                        (1, word(ROLE_READ, 0), stride),
                        (2, word(ROLE_WRITE, 1), left),
                    ],
                    &[BINARY_SUB, 0, 0],
                ));
            }
            // The trip word after pass `k` is the trip integer less
            // `step · (k + 1)`: the continuation's range moves one step.
            let shifted = |value: i64| match value {
                i64::MIN | i64::MAX => value,
                _ => value.saturating_sub(step),
            };
            behind.push(Event::Again {
                at: Count {
                    place: left.place,
                    offset: left.offset,
                    bytes: 4,
                    signed: true,
                    scale: 0,
                },
                low: shifted(low),
                high: shifted(high),
                except: except.iter().map(|&value| shifted(value)).collect(),
                step: 0,
                to: id,
            });
            replacements.push((top, ahead));
            replacements.push((end, behind));
        }
        let loops = tops.len();
        self.splice(replacements);
        Ok(loops)
    }

    /// Every loop iteration at capacity ([`Event::Live`]) runs its rows of
    /// the extent in blocks: its allocations, guards, stores and rows of a
    /// fixed shape first, then per block (`LIVE_BLOCK` rows twice, then
    /// twice the rows before it) a skip past the iteration where the extent
    /// ends before the block, the block's mask where a gather's index or a
    /// scatter's source follows the extent, and every row of the extent
    /// narrowed to the block. A gather's index past the extent reads row
    /// zero of its table; a scatter's source rows past it add zeros.
    /// Answers the iterations.
    fn live(&mut self) -> Result<usize, String> {
        let regions = self
            .events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| match event {
                Event::Live {
                    at,
                    capacity,
                    events,
                    fields,
                } => Some((index, *at, *capacity, *events, fields.clone())),
                _ => None,
            })
            .collect::<Vec<_>>();
        if regions.is_empty() {
            return Ok(0);
        }
        let landing = self
            .events
            .iter()
            .filter_map(|event| match event {
                Event::Land { id }
                | Event::Skip { to: id, .. }
                | Event::Repeat { id, .. }
                | Event::Again { to: id, .. } => Some(*id + 1),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        let mut replacements = Vec::with_capacity(regions.len());
        for (land, (index, extent, capacity, length, fields)) in
            (landing..).zip(&regions)
        {
            let region = index + 1..index + 1 + length;
            if region.end > self.events.len() || *capacity == 0 {
                return Err(String::from("a live iteration past the replay"));
            }
            let mut following =
                std::collections::BTreeMap::<usize, Vec<usize>>::new();
            for &(offset, word) in fields {
                following.entry(offset).or_default().push(word);
            }
            // The events ahead of the blocks, and the rows of the extent with
            // each operand's axis along it.
            let mut fixed = Vec::new();
            let mut rows = Vec::new();
            for (offset, event) in
                self.events[region.clone()].iter().enumerate()
            {
                match (event, following.get(&offset)) {
                    (
                        Event::Row {
                            row,
                            words,
                            relocations,
                            scale,
                        },
                        Some(own),
                    ) => {
                        let mut axes = std::collections::BTreeMap::new();
                        for &word in own {
                            let inside = word
                                .checked_sub(1)
                                .ok_or("a live field outside every operand")?;
                            let part = inside % OPERAND_WORDS;
                            if !(field::EXTENTS..field::EXTENTS + RANK)
                                .contains(&part)
                            {
                                return Err(String::from(
                                    "a live field outside every extent",
                                ));
                            }
                            axes.insert(
                                inside / OPERAND_WORDS,
                                part - field::EXTENTS,
                            );
                        }
                        rows.push((
                            *row,
                            words.clone(),
                            relocations.clone(),
                            *scale,
                            axes,
                        ));
                    }
                    (Event::Allocate { .. }, None) => fixed.push(event.clone()),
                    (Event::Removed, None) => {}
                    (_, None) if rows.is_empty() => fixed.push(event.clone()),
                    _ => {
                        return Err(format!(
                            "event {offset} of a live iteration follows its rows of the extent"
                        ));
                    }
                }
            }
            let mut built = fixed;
            let iota = (0..*capacity)
                .flat_map(|position| (position as i32).to_le_bytes())
                .collect::<Vec<_>>();
            let iota_at = self.constant_at(iota);
            // The operand a block masks: a gather's index, a scatter's source.
            let masked_slot = |row: Opcode| match row {
                Opcode::Gather => Some(1),
                Opcode::Scatter => Some(2),
                _ => None,
            };
            let needs_mask = rows.iter().any(|(row, _, _, _, axes)| {
                masked_slot(*row).is_some_and(|slot| axes.contains_key(&slot))
            });
            // A matrix row over a block-encoded factor runs the fused GEMV
            // once per block: its blocks hold `LIVE_BLOCK` rows for
            // `LIVE_FUSED_BLOCKS` blocks before they double, any other
            // iteration's for two.
            let fused = rows.iter().any(|(row, words, _, _, _)| {
                *row == Opcode::Gemm
                    && operand(words, 1).is_some_and(|factor| {
                        element(factor.encoding).is_none()
                    })
            });
            let even = if fused { LIVE_FUSED_BLOCKS } else { 2 };
            let mut first = 0_u64;
            let mut block = 0_u32;
            while first < *capacity {
                let widened = if block < even {
                    LIVE_BLOCK
                } else {
                    LIVE_BLOCK << (block - even + 1)
                };
                let size = widened.min(capacity - first);
                block += 1;
                built.push(Event::Skip {
                    at: *extent,
                    low: first as i64 + 1,
                    high: i64::MAX,
                    except: Vec::new(),
                    to: land,
                });
                // Kept where the position lies below the extent.
                let mask = if needs_mask {
                    let mask = self.arena(size);
                    built.push(row_event(
                        Opcode::MapBinary,
                        &[
                            (
                                0,
                                record(I32, &[size], &[1], ROLE_READ),
                                At {
                                    offset: iota_at.offset + 4 * first as i64,
                                    ..iota_at
                                },
                            ),
                            (
                                1,
                                record(I32, &[size], &[0], ROLE_READ),
                                At {
                                    place: extent.place,
                                    offset: extent.offset,
                                    index: None,
                                },
                            ),
                            (2, record(BOOL8, &[size], &[1], ROLE_WRITE), mask),
                        ],
                        &[CLASS_BINARY_LT, 0, 0],
                    ));
                    Some(mask)
                } else {
                    None
                };
                for (row, words, relocations, scale, axes) in &rows {
                    let mut words = words.clone();
                    let mut relocations = relocations.clone();
                    for (&slot, &axis) in axes {
                        let mut held = operand(&words, slot)
                            .ok_or("a live operand outside the row")?;
                        let width = element(held.encoding)
                            .ok_or("a block encoding along the extent")?;
                        let stride = held.strides[axis];
                        held.extents[axis] = size;
                        put(&mut words, slot, &held);
                        let word = (1 + slot * OPERAND_WORDS) as u32;
                        let (_, at) = relocations
                            .iter_mut()
                            .find(|(held, _)| *held == word)
                            .ok_or(
                                "a live operand at an unrelocated address",
                            )?;
                        at.offset += first as i64 * stride * width;
                    }
                    if let (Some(mask), Some(slot)) = (mask, masked_slot(*row))
                        && let Some(&axis) = axes.get(&slot)
                    {
                        let held = operand(&words, slot)
                            .ok_or("a take without its masked operand")?;
                        let word = (1 + slot * OPERAND_WORDS) as u32;
                        let held_at = relocations
                            .iter()
                            .find(|(other, _)| *other == word)
                            .map(|(_, at)| *at)
                            .ok_or(
                                "a take's operand at an unrelocated address",
                            )?;
                        let rank = held.rank;
                        let extents = &held.extents[..rank];
                        let fill = encoded(0.0, held.encoding)
                            .ok_or("a masked operand of a block encoding")?;
                        let fill_at = self.constant_at(fill);
                        let mut condition = record(
                            BOOL8,
                            extents,
                            &[0; RANK][..rank],
                            ROLE_READ,
                        );
                        condition.strides[axis] = 1;
                        let dense = dense_strides(extents);
                        let width = element(held.encoding).unwrap_or(8) as u64;
                        let chosen = self.arena(count(&held) * width);
                        let mut read = held;
                        read.role = ROLE_READ;
                        built.push(row_event(
                            Opcode::Select,
                            &[
                                (0, condition, mask),
                                (1, read, held_at),
                                (
                                    2,
                                    record(
                                        held.encoding,
                                        extents,
                                        &[0; RANK][..rank],
                                        ROLE_READ,
                                    ),
                                    fill_at,
                                ),
                                (
                                    3,
                                    record(
                                        held.encoding,
                                        extents,
                                        &dense,
                                        ROLE_WRITE,
                                    ),
                                    chosen,
                                ),
                            ],
                            &[],
                        ));
                        put(
                            &mut words,
                            slot,
                            &record(held.encoding, extents, &dense, ROLE_READ),
                        );
                        for (other, at) in &mut relocations {
                            if *other == word {
                                *at = chosen;
                            }
                        }
                    }
                    built.push(Event::Row {
                        row: *row,
                        words,
                        relocations,
                        scale: *scale,
                    });
                }
                first += size;
            }
            built.push(Event::Land { id: land });
            replacements.push((*index, built, region));
        }
        let iterations = replacements.len();
        let mut spliced = Vec::with_capacity(iterations);
        for (index, built, region) in replacements {
            for held in &mut self.events[region] {
                *held = Event::Removed;
            }
            spliced.push((index, built));
        }
        self.splice(spliced);
        Ok(iterations)
    }

    /// An adding `Scatter` of a list of indices along the rows of a BF16
    /// matrix runs as a contraction: the one-hot matrix of the list
    /// (`MapBinary` Eq of the table's row numbers with the list's low words,
    /// a `Select` of one and zero) times the source rows, added to the table.
    /// A row the list names once takes its source row in one rounding, the
    /// rounding the adding scatter leaves; a row it names several times
    /// takes their FP32 sum. Answers the scatters rewritten.
    fn onehot_adds(&mut self) -> usize {
        let mut replacements = Vec::new();
        for index in 0..self.events.len() {
            let Some((Opcode::Scatter, words, _)) = self.row(index) else {
                continue;
            };
            if attribute(words, 0) != 0
                || attribute(words, 1) != COMBINE_ADD
                || attribute(words, 2) != INDEXING_TAKE
            {
                continue;
            }
            let (Some(table), Some(list), Some(source)) =
                (operand(words, 0), operand(words, 1), operand(words, 2))
            else {
                continue;
            };
            let (Some(table_at), Some(list_at), Some(source_at)) = (
                self.address(index, 0),
                self.address(index, 1),
                self.address(index, 2),
            ) else {
                continue;
            };
            let length = count(&list);
            let words_per = match list.encoding & 0xff {
                I32 => 1,
                I64 => 2,
                _ => continue,
            };
            if table.rank != 2
                || source.rank != 2
                || list.rank != 1
                || length < 2
                || source.extents[0] != length
                || source.extents[1] != table.extents[1]
                || table.encoding & 0xff != BF16
                || source.encoding & 0xff != BF16
            {
                continue;
            }
            // The contraction's depth: the list, out to whole
            // `ONEHOT_DEPTH` runs of zero columns and zero source rows.
            let depth = length.next_multiple_of(ONEHOT_DEPTH);
            let (rows, width) = (table.extents[0], table.extents[1]);
            let numbers = (0..rows)
                .flat_map(|row| (row as i32).to_le_bytes())
                .collect::<Vec<_>>();
            let numbers_at = self.constant_at(numbers);
            let one_at = self.constant_at(vec![0x80, 0x3f]);
            let zero_at = self.constant_at(vec![0, 0]);
            let hits = self.arena(rows * length);
            let onehot = self.arena(rows * depth * 2);
            let summed = self.arena(rows * width * 2);
            let square = |code: u64, strides: [i64; 2], role: u64| {
                record(code, &[rows, length], &strides, role)
            };
            let dense = [length as i64, 1];
            let wide = [depth as i64, 1];
            let mut read_table = table;
            read_table.role = ROLE_READ;
            let mut write_table = table;
            write_table.role = ROLE_WRITE;
            let mut built = Vec::new();
            let (factor, factor_at) = if depth == length {
                (source, source_at)
            } else {
                let padded = self.arena(depth * width * 2);
                let full = |extent: u64, role: u64| {
                    record(BF16, &[extent, width], &[width as i64, 1], role)
                };
                built.push(row_event(
                    Opcode::Fill,
                    &[(
                        0,
                        record(BF16, &[rows, depth], &wide, ROLE_WRITE),
                        onehot,
                    )],
                    &[FILL_CONSTANT, 0.0_f64.to_bits(), 0],
                ));
                built.push(row_event(
                    Opcode::Fill,
                    &[(0, full(depth, ROLE_WRITE), padded)],
                    &[FILL_CONSTANT, 0.0_f64.to_bits(), 0],
                ));
                built.push(row_event(
                    Opcode::Convert,
                    &[
                        (0, source, source_at),
                        (1, full(length, ROLE_WRITE), padded),
                    ],
                    &[0],
                ));
                (full(depth, ROLE_READ), padded)
            };
            built.push(row_event(
                Opcode::MapBinary,
                &[
                    (
                        0,
                        record(I32, &[rows, 1], &[1, 0], ROLE_READ),
                        numbers_at,
                    ),
                    (
                        1,
                        record(
                            I32,
                            &[1, length],
                            &[0, list.strides[0] * words_per],
                            ROLE_READ,
                        ),
                        list_at,
                    ),
                    (2, square(BOOL8, dense, ROLE_WRITE), hits),
                ],
                &[BINARY_EQ, 0, 0],
            ));
            built.push(row_event(
                Opcode::Select,
                &[
                    (0, square(BOOL8, dense, ROLE_READ), hits),
                    (1, square(BF16, [0, 0], ROLE_READ), one_at),
                    (2, square(BF16, [0, 0], ROLE_READ), zero_at),
                    (3, square(BF16, wide, ROLE_WRITE), onehot),
                ],
                &[],
            ));
            built.push(row_event(
                Opcode::Gemm,
                &[
                    (0, record(BF16, &[rows, depth], &wide, ROLE_READ), onehot),
                    (1, factor, factor_at),
                    (
                        2,
                        record(
                            BF16,
                            &[rows, width],
                            &[width as i64, 1],
                            ROLE_WRITE,
                        ),
                        summed,
                    ),
                ],
                &[],
            ));
            built.push(row_event(
                Opcode::MapBinary,
                &[
                    (0, read_table, table_at),
                    (
                        1,
                        record(
                            BF16,
                            &[rows, width],
                            &[width as i64, 1],
                            ROLE_READ,
                        ),
                        summed,
                    ),
                    (2, write_table, table_at),
                ],
                &[BINARY_ADD, 0, 0],
            ));
            replacements.push((index, built));
        }
        let rewritten = replacements.len();
        self.splice(replacements);
        rewritten
    }

    /// Each place's first and last event: the bytes it holds stay its own
    /// from the one to the other.
    fn uses(&self) -> std::collections::BTreeMap<Place, (usize, usize)> {
        let mut uses =
            std::collections::BTreeMap::<Place, (usize, usize)>::new();
        let mut touch = |place: Place, index: usize| {
            let held = uses.entry(place).or_insert((index, index));
            held.0 = held.0.min(index);
            held.1 = held.1.max(index);
        };
        for (index, event) in self.events.iter().enumerate() {
            match event {
                Event::Row { relocations, .. } => {
                    for (_, at) in relocations {
                        touch(at.place, index);
                        if let Some(count) = at.index {
                            touch(count.place, index);
                        }
                    }
                }
                Event::Store { at, pointer, .. } => {
                    touch(at.place, index);
                    if let Some(pointer) = pointer {
                        touch(pointer.place, index);
                    }
                }
                Event::Allocate {
                    fresh,
                    zeroed: true,
                } => touch(Place::Fresh(*fresh), index),
                Event::Guard { at, .. }
                | Event::Skip { at, .. }
                | Event::Live { at, .. }
                | Event::Again { at, .. } => touch(at.place, index),
                Event::Allocate { .. }
                | Event::Land { .. }
                | Event::Repeat { .. }
                | Event::Removed => {}
            }
        }
        // A place a loop pass touches holds its bytes over the whole loop:
        // a later pass reads what an earlier one left.
        for (top, event) in self.events.iter().enumerate() {
            let Event::Repeat { id, .. } = event else {
                continue;
            };
            let Some(end) = self.events.iter().skip(top).position(
                |held| matches!(held, Event::Again { to, .. } if to == id),
            ) else {
                continue;
            };
            let end = top + end;
            for (first, last) in uses.values_mut() {
                if *first <= end && *last >= top {
                    *first = (*first).min(top);
                    *last = (*last).max(end);
                }
            }
        }
        uses
    }
}

/// Whether `stage` compiles to a command schedule over `pes` fused PEs: one
/// of [`plans`] with every row a unit program takes. Answers the reason of
/// the last plan tried otherwise.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn schedulable(stage: &Value, pes: u8) -> Result<(), String> {
    if stage.get("replay").is_none() {
        return Err(String::from(
            stage
                .get("replay_reason")
                .and_then(Value::as_str)
                .unwrap_or("its call replays no rows"),
        ));
    }
    let mut reason = String::new();
    for (_, mut planned) in plans(stage, true)? {
        match planned
            .schedule(0)
            .map_err(|error| (usize::MAX, error))
            .and_then(|scheduled| {
                rows::compile(&scheduled.steps, pes)
                    .map(|compiled| (scheduled, compiled))
            }) {
            // A plan of stores alone is the guest's own bookkeeping: the call
            // computes nothing the units answer.
            Ok((scheduled, _))
                if !scheduled
                    .steps
                    .iter()
                    .any(|step| matches!(step, rows::Step::Row(_))) =>
            {
                return Err(String::from("the call computes no operator row"));
            }
            // The stage text and its entry services fit one PE task program.
            Ok((scheduled, compiled)) => match compiled.lower(&rows::Layout {
                words: 0,
                offset: scheduled.end,
                profile: None,
                by_kind: false,
            }) {
                Ok(text) if text.text.len() <= rows::TEXT_BYTES => {
                    return Ok(());
                }
                Ok(text) => {
                    reason = format!(
                        "the stage text of {} steps spans {} bytes, past the PE task \
                    program's {} text bytes",
                        compiled.steps.len(),
                        text.text.len(),
                        rows::TEXT_BYTES
                    )
                }
                Err(error) => reason = error,
            },
            Err((step, why)) => reason = format!("step {step}: {why}"),
        }
    }
    Err(reason)
}

// ---------------------------------------------------------------------------
// Class stages: one replay at the class's capacity for every value of its
// runtime word.

/// A class stage: its runtime word lies in `low..=high`, the argument word
/// `reader` holds the address of the runtime port the word reaches the stage
/// through, and `laws` names every replay field that follows the word
/// (`trace::replay_laws`). The stage's replay is the call at `high`, the
/// class's capacity.
struct Class {
    reader: u64,
    low: u64,
    high: u64,
    laws: ReplayLaws,
}

impl Class {
    fn read(value: &Value) -> Result<Self, String> {
        let number = |name: &str| {
            value
                .get(name)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("class replay {name}"))
        };
        let class = Self {
            reader: number("reader")?,
            low: number("low")?,
            high: number("high")?,
            laws: ReplayLaws::read(
                value.get("laws").ok_or("class replay laws")?,
            )?,
        };
        if class.low > class.high || class.high - class.low >= CLASS_VALUES {
            return Err(format!(
                "the class {}..={} spans more values than the pass walks ({CLASS_VALUES})",
                class.low, class.high
            ));
        }
        Ok(class)
    }

    /// The law of descriptor word `word` of event `event`, if one.
    fn word(&self, event: usize, word: usize) -> Option<&ExtentLaw> {
        self.laws
            .words
            .iter()
            .find(|(held, index, _)| *held == event && *index == word)
            .map(|(_, _, law)| law)
    }

    /// The law of the offset of relocated descriptor word `word` of event
    /// `event`, if one.
    fn offset(&self, event: usize, word: u32) -> Option<&ExtentLaw> {
        self.laws
            .offsets
            .iter()
            .find(|(held, index, _)| *held == event && *index == word)
            .map(|(_, _, law)| law)
    }
}

/// One field of the class replay: one value, or a law of the word.
#[derive(Clone, Debug)]
enum Term {
    Fixed(i64),
    Law(ExtentLaw),
}

impl Term {
    fn of(law: Option<&ExtentLaw>, fixed: i64) -> Self {
        law.map_or(Self::Fixed(fixed), |law| Self::Law(law.clone()))
    }

    fn at(&self, value: u64) -> Option<i64> {
        match self {
            Self::Fixed(fixed) => Some(*fixed),
            Self::Law(law) => law.at(value),
        }
    }

    fn varies(&self) -> bool {
        matches!(self, Self::Law(_))
    }
}

/// One operand of a class row: its place, its record at the capacity and
/// the terms of its extents, strides and offset, and the one axis whose
/// extent follows the word.
#[derive(Clone, Debug)]
struct Viewed {
    slot: usize,
    at: At,
    held: Operand,
    extents: Vec<Term>,
    strides: Vec<Term>,
    offset: Term,
    axis: Option<usize>,
}

impl Viewed {
    fn writes(&self) -> bool {
        self.held.role != ROLE_READ
    }

    fn reads(&self) -> bool {
        self.held.role != ROLE_WRITE
    }

    /// The bytes of one element.
    fn element(&self) -> Option<i64> {
        element(self.held.encoding)
    }

    /// The extent of `axis` at the capacity.
    fn capacity(&self, axis: usize) -> i64 {
        self.held.extents[axis] as i64
    }
}

/// `length` positions of a buffer's runtime axis from capacity position
/// `capacity` on hold the call's positions from `call` on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Run {
    capacity: i64,
    call: i64,
    length: i64,
}

/// The runs sorted by capacity position, adjacent runs of one shift joined.
fn runs_normal(mut runs: Vec<Run>) -> Vec<Run> {
    runs.retain(|run| run.length > 0);
    runs.sort_by_key(|run| run.capacity);
    let mut joined: Vec<Run> = Vec::with_capacity(runs.len());
    for run in runs {
        if let Some(last) = joined.last_mut()
            && last.capacity + last.length == run.capacity
            && last.call + last.length == run.call
        {
            last.length += run.length;
            continue;
        }
        joined.push(run);
    }
    joined
}

/// The runs moved by `capacity` and `call` positions.
fn runs_shift(runs: &[Run], capacity: i64, call: i64) -> Vec<Run> {
    runs.iter()
        .map(|run| Run {
            capacity: run.capacity + capacity,
            call: run.call + call,
            length: run.length,
        })
        .collect()
}

/// The positions of `runs` inside capacity positions `capacity` and call
/// positions `call`.
fn runs_clip(runs: &[Run], capacity: (i64, i64), call: (i64, i64)) -> Vec<Run> {
    let mut clipped = Vec::with_capacity(runs.len());
    for run in runs {
        let low = (capacity.0 - run.capacity).max(call.0 - run.call).max(0);
        let high = (capacity.1 - run.capacity)
            .min(call.1 - run.call)
            .min(run.length);
        if low < high {
            clipped.push(Run {
                capacity: run.capacity + low,
                call: run.call + low,
                length: high - low,
            });
        }
    }
    runs_normal(clipped)
}

/// The capacity positions both `left` and `right` hold with one call
/// position.
fn runs_meet(left: &[Run], right: &[Run]) -> Vec<Run> {
    let mut met = Vec::new();
    for a in left {
        for b in right {
            if a.capacity - a.call != b.capacity - b.call {
                continue;
            }
            let low = a.capacity.max(b.capacity);
            let high = (a.capacity + a.length).min(b.capacity + b.length);
            if low < high {
                met.push(Run {
                    capacity: low,
                    call: a.call + (low - a.capacity),
                    length: high - low,
                });
            }
        }
    }
    runs_normal(met)
}

/// `runs` without capacity positions `low..high`.
fn runs_cut(runs: &[Run], low: i64, high: i64) -> Vec<Run> {
    let mut kept = Vec::with_capacity(runs.len() + 1);
    for run in runs {
        let end = run.capacity + run.length;
        if end <= low || run.capacity >= high {
            kept.push(*run);
            continue;
        }
        if run.capacity < low {
            kept.push(Run {
                length: low - run.capacity,
                ..*run
            });
        }
        if end > high {
            kept.push(Run {
                capacity: high,
                call: run.call + (high - run.capacity),
                length: end - high,
            });
        }
    }
    kept
}

/// Whether the call positions of `runs` cover `0..count` once each.
fn runs_onto(runs: &[Run], count: i64) -> bool {
    let mut calls = runs
        .iter()
        .map(|run| (run.call, run.length))
        .collect::<Vec<_>>();
    calls.sort_unstable();
    let mut next = 0;
    for (call, length) in calls {
        if call != next {
            return false;
        }
        next += length;
    }
    next == count
}

/// The runtime axis of one allocation, from the first row that writes it
/// along an axis whose extent follows the word: the bytes one position
/// steps, the positions it holds and the byte offset of position 0, as
/// terms of the word.
#[derive(Clone, Debug)]
struct Geometry {
    writer: Viewed,
    bytes: Term,
}

impl Geometry {
    /// The stride, the positions and the origin at `value`.
    fn at(&self, value: u64) -> Option<(i64, i64, i64)> {
        let view = &self.writer;
        let axis = view.axis?;
        let element = view.element()?;
        let stride = view.strides[axis].at(value)?;
        if stride <= 0 {
            return None;
        }
        let mut positions = None::<i64>;
        for other in 0..view.held.rank {
            if other == axis || view.extents[other].at(value)? <= 1 {
                continue;
            }
            let outer = view.strides[other].at(value)?.abs();
            if outer > stride {
                positions =
                    Some(positions.map_or(outer / stride, |held| {
                        held.min(outer / stride)
                    }));
            }
        }
        let positions = match positions {
            Some(positions) => positions,
            None => self.bytes.at(value)? / (stride * element),
        };
        (positions > 0).then_some((
            stride * element,
            positions,
            view.offset.at(value)?,
        ))
    }
}

/// One reduction a mask readies: its row, its operand and the value the
/// row's fold leaves unchanged.
#[derive(Clone, Debug)]
struct Site {
    event: usize,
    viewed: Viewed,
    identity: f64,
}

/// Per capacity position, the first value of the word (the last, where
/// `last`) whose ranges in `ranges` (one list per value from `low` on) hold
/// it: `u64::MAX` for a position no value holds where `last` is false, 0
/// where it is true. Each position takes its value once.
fn first_values(
    ranges: &[Vec<(i64, i64)>],
    positions: i64,
    low: u64,
    last: bool,
) -> Vec<u64> {
    let count = positions.max(0) as usize;
    let mut values = vec![if last { 0 } else { u64::MAX }; count];
    // The next position at or past each that holds no value yet.
    let mut next = (0..=count).collect::<Vec<_>>();
    fn find(next: &mut [usize], mut at: usize) -> usize {
        let mut root = at;
        while next[root] != root {
            root = next[root];
        }
        while next[at] != root {
            let step = next[at];
            next[at] = root;
            at = step;
        }
        root
    }
    let order: Box<dyn Iterator<Item = usize>> = if last {
        Box::new((0..ranges.len()).rev())
    } else {
        Box::new(0..ranges.len())
    };
    for offset in order {
        let value = low + offset as u64;
        for &(start, end) in &ranges[offset] {
            let end = end.min(positions).max(0) as usize;
            let mut at = find(&mut next, start.max(0) as usize);
            while at < end {
                values[at] = value;
                next[at] = at + 1;
                at = find(&mut next, at + 1);
            }
        }
    }
    values
}

/// The identity of `Reduce` fold `fold`; nothing for a fold that counts its
/// elements.
fn fold_identity(fold: u64) -> Option<f64> {
    Some(match fold {
        CLASS_FOLD_SUM | CLASS_FOLD_SUM_SQUARES | CLASS_FOLD_ANY => 0.0,
        CLASS_FOLD_MAX | CLASS_FOLD_ARG_MAX | CLASS_FOLD_LOG_SUM_EXP => {
            f64::NEG_INFINITY
        }
        CLASS_FOLD_MIN | CLASS_FOLD_ARG_MIN => f64::INFINITY,
        CLASS_FOLD_PROD | CLASS_FOLD_ALL => 1.0,
        _ => return None,
    })
}

/// The bytes of `value` in encoding `code`, infinities as the encoding's
/// infinities or its extreme integers.
fn identity_bytes(value: f64, code: u64) -> Option<Vec<u8>> {
    Some(match code & 0xff {
        F32 => (value as f32).to_le_bytes().to_vec(),
        F64 => value.to_le_bytes().to_vec(),
        BF16 => (((value as f32).to_bits() >> 16) as u16)
            .to_le_bytes()
            .to_vec(),
        F16 => {
            let bits: u16 = if value == f64::INFINITY {
                0x7c00
            } else if value == f64::NEG_INFINITY {
                0xfc00
            } else if value == 1.0 {
                0x3c00
            } else if value == 0.0 {
                0
            } else {
                return None;
            };
            bits.to_le_bytes().to_vec()
        }
        I32 => (if value == f64::INFINITY {
            i32::MAX
        } else if value == f64::NEG_INFINITY {
            i32::MIN
        } else {
            value as i32
        })
        .to_le_bytes()
        .to_vec(),
        I64 => (if value == f64::INFINITY {
            i64::MAX
        } else if value == f64::NEG_INFINITY {
            i64::MIN
        } else {
            value as i64
        })
        .to_le_bytes()
        .to_vec(),
        BOOL8 => vec![u8::from(value != 0.0)],
        _ => return None,
    })
}

impl Planned {
    /// The operands of row `event` as the class reads them.
    fn viewed(
        &self,
        class: &Class,
        event: usize,
    ) -> Result<Vec<Viewed>, String> {
        let Some((row, words, _)) = self.row(event) else {
            return Ok(Vec::new());
        };
        let (operands, attributes) = head(words);
        for index in (1 + operands * OPERAND_WORDS)
            ..(1 + operands * OPERAND_WORDS + attributes)
        {
            if class.word(event, index).is_some() {
                return Err(format!(
                    "attribute word {index} of row {event} ({row:?}) follows the runtime word"
                ));
            }
        }
        if class.word(event, 0).is_some() {
            return Err(format!(
                "the head of row {event} follows the runtime word"
            ));
        }
        let mut viewed = Vec::new();
        for slot in 0..operands {
            let Some(held) = operand(words, slot) else {
                continue;
            };
            let base = 1 + slot * OPERAND_WORDS;
            for field in [field::ENCODING, field::RANK, field::ROLE] {
                if class.word(event, base + field).is_some() {
                    return Err(format!(
                        "the encoding, rank or role of operand {slot} of row {event} \
                         follows the runtime word"
                    ));
                }
            }
            let Some(at) = self.address(event, slot) else {
                if (0..held.rank).any(|axis| {
                    class.word(event, base + field::EXTENTS + axis).is_some()
                }) {
                    return Err(format!(
                        "operand {slot} of row {event} lies at a fixed address and \
                         follows the runtime word"
                    ));
                }
                continue;
            };
            let extents = (0..held.rank)
                .map(|axis| {
                    Term::of(
                        class.word(event, base + field::EXTENTS + axis),
                        held.extents[axis] as i64,
                    )
                })
                .collect::<Vec<_>>();
            // An axis of one element at every value of the word steps
            // nowhere: its stride, such as a decode step's one query row
            // over a key extent that follows the word, names no byte.
            let strides = (0..held.rank)
                .map(|axis| {
                    let single =
                        held.extents[axis] == 1 && !extents[axis].varies();
                    Term::of(
                        class
                            .word(event, base + field::STRIDES + axis)
                            .filter(|_| !single),
                        held.strides[axis],
                    )
                })
                .collect::<Vec<_>>();
            let offset = Term::of(class.offset(event, base as u32), at.offset);
            let varying = (0..held.rank)
                .filter(|&axis| extents[axis].varies())
                .collect::<Vec<_>>();
            if varying.len() > 1 {
                return Err(format!(
                    "operand {slot} of row {event} ({row:?}) follows the runtime word \
                     along {} axes",
                    varying.len()
                ));
            }
            let axis = varying.first().copied();
            match at.place {
                Place::Word(_) => {
                    if strides.iter().any(Term::varies) || offset.varies() {
                        return Err(format!(
                            "operand {slot} of row {event} ({row:?}) reads an argument \
                             buffer whose layout follows the runtime word"
                        ));
                    }
                    if axis.is_some() && held.role != ROLE_READ {
                        return Err(format!(
                            "row {event} ({row:?}) writes an argument buffer along an \
                             axis that follows the runtime word"
                        ));
                    }
                }
                Place::Constant(_) if axis.is_some() => {
                    return Err(format!(
                        "operand {slot} of row {event} reads a constant along an axis \
                         that follows the runtime word"
                    ));
                }
                _ => {}
            }
            if at.index.is_some() && axis.is_some() {
                return Err(format!(
                    "operand {slot} of row {event} counts a row-written integer and \
                     follows the runtime word"
                ));
            }
            viewed.push(Viewed {
                slot,
                at,
                held,
                extents,
                strides,
                offset,
                axis,
            });
        }
        Ok(viewed)
    }

    /// A `Fill` row whose start follows the runtime word as the word itself
    /// becomes a copy of the runtime port: one integer element, the value
    /// the stage reads at run time.
    fn runtime_starts(&mut self, class: &Class) -> Result<(), String> {
        for (event, index, law) in &class.laws.floats {
            let Some((row, words, _)) = self.row(*event) else {
                return Err(format!(
                    "event {event} carries a value law and no row"
                ));
            };
            let (operands, _) = head(words);
            let start = 1 + operands * OPERAND_WORDS + 1;
            let out = operand(words, 0);
            let identity = law.period == 1
                && law.table == [0]
                && law.linear == 1
                && law.square == 0
                && law.denominator == 1;
            let (Some(out), Some(out_at), true, true, true) = (
                out,
                self.address(*event, 0),
                *row == Opcode::Fill,
                *index == start && identity,
                out.is_some_and(|out| {
                    count(&out) == 1 && out.encoding & 0xff == I64
                }),
            ) else {
                return Err(format!(
                    "word {index} of row {event} ({row:?}) holds a value that follows the \
                     runtime word as {}",
                    law.describe()
                ));
            };
            let source = At {
                place: Place::Word(class.reader),
                offset: 0,
                index: None,
            };
            let mut written = out;
            written.role = ROLE_WRITE;
            self.events[*event] = row_event(
                Opcode::Convert,
                &[
                    (
                        0,
                        record(
                            I64,
                            &out.extents[..out.rank],
                            &out.strides[..out.rank],
                            ROLE_READ,
                        ),
                        source,
                    ),
                    (1, written, out_at),
                ],
                &[0],
            );
        }
        Ok(())
    }

    /// Readies every reduction of a class stage over an axis that follows
    /// the runtime word: the capacity replay computes every position of the
    /// class's widest call, and a reduction folds the positions the call
    /// holds alone. For every value of the class the pass follows which
    /// capacity positions hold which of the call's positions (copies,
    /// concatenations and elementwise rows keep them, products keep their
    /// outer axes), and before each reduction it writes the fold's identity
    /// into the positions the call leaves out, by a mask the stage computes
    /// from the runtime word at entry: per position, the values of the word
    /// that keep it. Answers the reductions it readied.
    fn pad(&mut self, class: &Class) -> Result<usize, String> {
        self.runtime_starts(class)?;
        // A live iteration holds its extent's own blocks and masks
        // (`Planned::live`): the class pass leaves its events, which read
        // the rows the call holds through indices the call's data names.
        let mut inside = vec![false; self.events.len()];
        for (index, event) in self.events.iter().enumerate() {
            if let Event::Live { events, .. } = event {
                for held in inside.iter_mut().skip(index + 1).take(*events) {
                    *held = true;
                }
            }
        }
        let mut rows = Vec::new();
        for (event, &held) in inside.iter().enumerate() {
            if held {
                continue;
            }
            let viewed = self.viewed(class, event)?;
            if !viewed.is_empty() {
                rows.push((event, viewed));
            }
        }
        // The runtime axis of every allocation a row writes along an axis
        // that follows the word, from its first such writer.
        let mut geometry = std::collections::BTreeMap::<u64, Geometry>::new();
        for (_, viewed) in &rows {
            for held in viewed {
                if let (Place::Fresh(fresh), Some(_), true) =
                    (held.at.place, held.axis, held.writes())
                {
                    let bytes = Term::of(
                        class
                            .laws
                            .fresh
                            .iter()
                            .find(|(allocation, _)| *allocation as u64 == fresh)
                            .map(|(_, law)| law),
                        self.bytes.get(fresh as usize).copied().unwrap_or(0)
                            as i64,
                    );
                    geometry.entry(fresh).or_insert(Geometry {
                        writer: held.clone(),
                        bytes,
                    });
                }
            }
        }
        // Allocations every writer of which copies argument buffers: their
        // positions past the call hold the argument buffers' finite bytes.
        let copies = rows
            .iter()
            .map(|(event, viewed)| {
                (
                    viewed
                        .iter()
                        .filter(|held| held.writes())
                        .filter_map(|held| match held.at.place {
                            Place::Fresh(fresh) => Some(fresh),
                            _ => None,
                        })
                        .collect::<Vec<_>>(),
                    self.row(*event)
                        .is_some_and(|(row, _, _)| *row == Opcode::Convert)
                        && viewed.iter().filter(|held| held.reads()).all(
                            |held| {
                                matches!(
                                    held.at.place,
                                    Place::Word(_) | Place::Constant(_)
                                )
                            },
                        ),
                )
            })
            .collect::<Vec<_>>();
        let copied = |fresh: u64| {
            copies
                .iter()
                .all(|(written, copy)| !written.contains(&fresh) || *copy)
        };
        let relevant = rows
            .into_iter()
            .filter(|(_, viewed)| {
                viewed.iter().any(|held| {
                    held.axis.is_some()
                        || matches!(held.at.place, Place::Fresh(fresh) if geometry.contains_key(&fresh))
                })
            })
            .collect::<Vec<_>>();
        if relevant.is_empty() {
            return Ok(0);
        }
        // Per reduction, per value of the word, the capacity positions the
        // call holds.
        let mut sites = std::collections::BTreeMap::<
            (usize, usize),
            (Site, Vec<Vec<(i64, i64)>>),
        >::new();
        for value in class.low..=class.high {
            let mut state = std::collections::BTreeMap::<u64, Vec<Run>>::new();
            for (event, viewed) in &relevant {
                let (row, words, _) = self.row(*event).ok_or("a class row")?;
                let fail = |why: &str| {
                    format!(
                        "row {event} ({row:?}) at word value {value}: {why}"
                    )
                };
                // The position of a view's first element along its buffer's
                // runtime axis, at the capacity and in the call.
                let origin =
                    |held: &Viewed,
                     fresh: u64|
                     -> Result<(i64, i64, i64), String> {
                        let geometry = geometry.get(&fresh).ok_or_else(|| fail("a buffer read before any row writes it along the word"))?;
                        let (stride, positions, start) = geometry
                            .at(class.high)
                            .ok_or_else(|| fail("the capacity geometry"))?;
                        let (call_stride, call_positions, call_start) =
                            geometry
                                .at(value)
                                .ok_or_else(|| fail("the call's geometry"))?;
                        let capacity = (held
                            .offset
                            .at(class.high)
                            .ok_or_else(|| fail("an offset"))?
                            - start)
                            .div_euclid(stride)
                            .rem_euclid(positions);
                        let call = (held
                            .offset
                            .at(value)
                            .ok_or_else(|| fail("an offset"))?
                            - call_start)
                            .div_euclid(call_stride)
                            .rem_euclid(call_positions);
                        Ok((capacity, call, stride))
                    };
                // The runs of a view along its runtime axis, in the view's
                // own positions.
                let runs_of = |held: &Viewed| -> Result<Vec<Run>, String> {
                    let axis = held
                        .axis
                        .ok_or_else(|| fail("a view without a runtime axis"))?;
                    let extent = held.extents[axis]
                        .at(value)
                        .ok_or_else(|| fail("an extent"))?;
                    let capacity = held.capacity(axis);
                    match held.at.place {
                        Place::Word(_) => Ok(runs_clip(
                            &[Run {
                                capacity: 0,
                                call: 0,
                                length: extent,
                            }],
                            (0, capacity),
                            (0, extent),
                        )),
                        Place::Fresh(fresh) => {
                            let element = held
                                .element()
                                .ok_or_else(|| fail("a block encoding"))?;
                            let (start, call, stride) = origin(held, fresh)?;
                            let lines = geometry
                                .get(&fresh)
                                .and_then(|geometry| geometry.at(class.high))
                                .map_or(0, |(_, positions, _)| positions);
                            if start + capacity > lines {
                                return Err(fail(
                                    "a view spans several lines of its buffer's runtime axis",
                                ));
                            }
                            let step = held.strides[axis]
                                .at(class.high)
                                .ok_or_else(|| fail("a stride"))?
                                * element;
                            if step != stride {
                                return Err(fail(
                                    "a view steps its buffer's runtime axis by another stride",
                                ));
                            }
                            let runs =
                                state.get(&fresh).cloned().unwrap_or_default();
                            Ok(runs_clip(
                                &runs_shift(&runs, -start, -call),
                                (0, capacity),
                                (0, extent),
                            ))
                        }
                        _ => Err(fail("a constant along the word")),
                    }
                };
                // A view without a runtime axis over a buffer with one: the
                // positions it covers, and that the call holds them.
                let covered = |held: &Viewed| -> Result<
                    Option<(u64, i64, i64, i64)>,
                    String,
                > {
                    let Place::Fresh(fresh) = held.at.place else {
                        return Ok(None);
                    };
                    let Some(geometry) = geometry.get(&fresh) else {
                        return Ok(None);
                    };
                    let (stride, _, _) = geometry
                        .at(class.high)
                        .ok_or_else(|| fail("the capacity geometry"))?;
                    let element = held
                        .element()
                        .ok_or_else(|| fail("a block encoding"))?;
                    let count = (0..held.held.rank)
                        .find(|&axis| {
                            held.held.strides[axis] * element == stride
                                && held.held.extents[axis] > 1
                        })
                        .map_or(1, |axis| held.held.extents[axis] as i64);
                    let (start, call, _) = origin(held, fresh)?;
                    Ok(Some((fresh, start, call, count)))
                };
                for held in viewed
                    .iter()
                    .filter(|held| held.reads() && held.axis.is_none())
                {
                    if let Some((fresh, start, call, count)) = covered(held)? {
                        let runs =
                            state.get(&fresh).cloned().unwrap_or_default();
                        let met = runs_clip(
                            &runs,
                            (start, start + count),
                            (call, call + count),
                        );
                        if met
                            != [Run {
                                capacity: start,
                                call,
                                length: count,
                            }]
                        {
                            return Err(fail(
                                "it reads positions the call leaves out",
                            ));
                        }
                    }
                }
                let slot = |index: usize| {
                    viewed.iter().find(|held| held.slot == index)
                };
                let mut written = Vec::<(usize, Vec<Run>)>::new();
                let mut site = |held: &Viewed,
                                identity: f64,
                                runs: &[Run]|
                 -> Result<(), String> {
                    let axis = held.axis.ok_or_else(|| {
                        fail("a reduction without a runtime axis")
                    })?;
                    let extent = held.extents[axis]
                        .at(value)
                        .ok_or_else(|| fail("an extent"))?;
                    if !runs_onto(runs, extent) {
                        return Err(fail(
                            "the positions it folds hold the call's positions other than once each",
                        ));
                    }
                    if matches!(held.at.place, Place::Word(_)) {
                        return Err(fail(
                            "it folds an argument buffer along the word",
                        ));
                    }
                    let entry =
                        sites.entry((*event, held.slot)).or_insert_with(|| {
                            (
                                Site {
                                    event: *event,
                                    viewed: held.clone(),
                                    identity,
                                },
                                Vec::new(),
                            )
                        });
                    entry.1.push(
                        runs.iter()
                            .map(|run| {
                                (run.capacity, run.capacity + run.length)
                            })
                            .collect(),
                    );
                    Ok(())
                };
                match row {
                    Opcode::MapUnary
                    | Opcode::MapBinary
                    | Opcode::MapTernary
                    | Opcode::Select
                    | Opcode::Gated
                    | Opcode::Convert
                    | Opcode::Fill => {
                        if viewed
                            .iter()
                            .any(|held| held.reads() && held.axis.is_some())
                            && !viewed.iter().any(|held| {
                                held.writes() && held.axis.is_some()
                            })
                        {
                            return Err(fail(
                                "it folds an axis that follows the word into a fixed result",
                            ));
                        }
                        for out in viewed.iter().filter(|held| held.writes()) {
                            let Some(axis) = out.axis else { continue };
                            let mut runs = None::<Vec<Run>>;
                            for input in viewed.iter().filter(|held| {
                                held.reads() && held.slot != out.slot
                            }) {
                                match input.axis {
                                    Some(held) if held == axis => {
                                        let own = runs_of(input)?;
                                        runs = Some(match runs {
                                            Some(runs) => {
                                                runs_meet(&runs, &own)
                                            }
                                            None => own,
                                        });
                                    }
                                    Some(_) => {
                                        return Err(fail(
                                            "its operands follow the word along different axes",
                                        ));
                                    }
                                    None if input.held.rank > axis
                                        && input.held.extents[axis] > 1
                                        && input.held.strides[axis] != 0 =>
                                    {
                                        return Err(fail(
                                            "an operand walks the runtime axis at a fixed extent",
                                        ));
                                    }
                                    None => {}
                                }
                            }
                            let extent = out.extents[axis]
                                .at(value)
                                .ok_or_else(|| fail("an extent"))?;
                            let runs = runs.unwrap_or_else(|| {
                                vec![Run {
                                    capacity: 0,
                                    call: 0,
                                    length: extent,
                                }]
                            });
                            written.push((
                                out.slot,
                                runs_clip(
                                    &runs,
                                    (0, out.capacity(axis)),
                                    (0, extent),
                                ),
                            ));
                        }
                    }
                    Opcode::Reduce => {
                        let (Some(x), Some(y)) = (slot(0), slot(1)) else {
                            return Err(fail(
                                "a reduction without its operands",
                            ));
                        };
                        if let Some(axis) = x.axis {
                            let runs = runs_of(x)?;
                            if attribute(words, 1) >> axis & 1 == 1 {
                                let identity = fold_identity(attribute(words, 0))
                                    .ok_or_else(|| fail("its fold counts the positions it folds"))?;
                                site(x, identity, &runs)?;
                                if y.axis.is_some() {
                                    return Err(fail(
                                        "its result follows the word along a folded axis",
                                    ));
                                }
                            } else if y.axis == Some(axis) {
                                written.push((y.slot, runs));
                            } else {
                                return Err(fail(
                                    "its result leaves the runtime axis",
                                ));
                            }
                        }
                    }
                    Opcode::Softmax | Opcode::TopK => {
                        let Some(x) = slot(0) else {
                            return Err(fail("a row without its input"));
                        };
                        if let Some(axis) = x.axis {
                            let runs = runs_of(x)?;
                            let innermost = axis + 1 == x.held.rank;
                            if innermost {
                                let identity = if *row == Opcode::TopK
                                    && attribute(words, 1) == 0
                                {
                                    f64::INFINITY
                                } else {
                                    f64::NEG_INFINITY
                                };
                                site(x, identity, &runs)?;
                            }
                            for out in
                                viewed.iter().filter(|held| held.writes())
                            {
                                match out.axis {
                                    Some(held) if held == axis => {
                                        written.push((out.slot, runs.clone()))
                                    }
                                    None if innermost => {}
                                    _ => {
                                        return Err(fail(
                                            "its results leave the runtime axis",
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    Opcode::Scan => {
                        let (Some(x), Some(y)) = (slot(0), slot(5)) else {
                            return Err(fail("a scan without its operands"));
                        };
                        if let Some(axis) = x.axis {
                            let runs = runs_of(x)?;
                            let extent = x.extents[axis]
                                .at(value)
                                .ok_or_else(|| fail("an extent"))?;
                            if attribute(words, 1) == axis as u64
                                && runs
                                    != [Run {
                                        capacity: 0,
                                        call: 0,
                                        length: extent,
                                    }]
                            {
                                return Err(fail(
                                    "it runs along positions the call leaves out",
                                ));
                            }
                            if y.axis != Some(axis) {
                                return Err(fail(
                                    "its result leaves the runtime axis",
                                ));
                            }
                            written.push((y.slot, runs));
                        }
                    }
                    Opcode::Gemm => {
                        let (Some(a), Some(b), Some(y)) =
                            (slot(0), slot(1), slot(2))
                        else {
                            return Err(fail("a product without its operands"));
                        };
                        let rank = y.held.rank;
                        if rank < 2
                            || viewed.iter().any(|held| {
                                matches!(held.slot, 4 | 5)
                                    && held.axis.is_some()
                            })
                        {
                            return Err(fail(
                                "a product of its form follows the word",
                            ));
                        }
                        let a_runs = a.axis.map(|_| runs_of(a)).transpose()?;
                        let b_runs = b.axis.map(|_| runs_of(b)).transpose()?;
                        let depth_a = a.axis == Some(rank - 1);
                        let depth_b = b.axis == Some(rank - 2);
                        if depth_a || depth_b {
                            let depth = (if depth_a { a } else { b }).extents
                                [if depth_a { rank - 1 } else { rank - 2 }]
                            .at(value)
                            .ok_or_else(|| fail("an extent"))?;
                            let full = vec![Run {
                                capacity: 0,
                                call: 0,
                                length: depth,
                            }];
                            let left = if depth_a {
                                a_runs.clone().unwrap_or_default()
                            } else {
                                full.clone()
                            };
                            let right = if depth_b {
                                b_runs.clone().unwrap_or_default()
                            } else {
                                full
                            };
                            let met = runs_meet(&left, &right);
                            if met != left || met != right {
                                return Err(fail(
                                    "its factors hold different positions along the depth",
                                ));
                            }
                            let mut masked = 0;
                            if let (true, Place::Fresh(_)) =
                                (depth_a, a.at.place)
                            {
                                site(a, 0.0, &met)?;
                                masked += 1;
                            }
                            if let (true, Place::Fresh(fresh)) =
                                (depth_b, b.at.place)
                                && (masked == 0 || !copied(fresh))
                            {
                                site(b, 0.0, &met)?;
                                masked += 1;
                            }
                            if masked == 0 {
                                return Err(fail(
                                    "both factors read argument buffers along the depth",
                                ));
                            }
                        }
                        if let Some(axis) = y.axis {
                            let runs = if axis == rank - 2 {
                                a_runs.filter(|_| a.axis == Some(axis))
                            } else if axis == rank - 1 {
                                b_runs.filter(|_| b.axis == Some(axis))
                            } else {
                                match (a.axis == Some(axis), b.axis == Some(axis)) {
                                    (true, true) => a_runs.zip(b_runs).map(|(a, b)| runs_meet(&a, &b)),
                                    (true, false) => a_runs,
                                    (false, true) => b_runs,
                                    (false, false) => None,
                                }
                            }
                            .ok_or_else(|| fail("its result follows the word along an axis no factor does"))?;
                            written.push((y.slot, runs));
                        }
                    }
                    _ => {
                        return Err(fail(
                            "a row of its kind over an axis that follows the word",
                        ));
                    }
                }
                // The writes: each written buffer's runs at the positions
                // the row writes.
                for out in viewed.iter().filter(|held| held.writes()) {
                    let Place::Fresh(fresh) = out.at.place else {
                        continue;
                    };
                    if !geometry.contains_key(&fresh) {
                        continue;
                    }
                    let (start, call, _) = origin(out, fresh)?;
                    let (cut, runs) = match out.axis {
                        Some(axis) => {
                            let runs = written
                                .iter()
                                .find(|(slot, _)| *slot == out.slot)
                                .map(|(_, runs)| runs.clone())
                                .unwrap_or_default();
                            (out.capacity(axis), runs_shift(&runs, start, call))
                        }
                        None => {
                            let (_, _, _, count) = covered(out)?
                                .ok_or_else(|| fail("a covered write"))?;
                            (
                                count,
                                vec![Run {
                                    capacity: start,
                                    call,
                                    length: count,
                                }],
                            )
                        }
                    };
                    let held = state.entry(fresh).or_default();
                    let mut kept = runs_cut(held, start, start + cut);
                    kept.extend(runs);
                    *held = runs_normal(kept);
                }
            }
        }
        // Per reduction: the values of the word that keep each capacity
        // position, one span each.
        let mut readied = Vec::new();
        for (_, (site, ranges)) in sites {
            let axis = site.viewed.axis.ok_or("a site without its axis")?;
            let positions = site.viewed.capacity(axis);
            let span = (class.high - class.low + 1) as usize;
            if ranges.len() != span {
                return Err(format!(
                    "row {} folds along the word at {} of the class's {span} values",
                    site.event,
                    ranges.len()
                ));
            }
            let counts = ranges
                .iter()
                .map(|held| {
                    held.iter()
                        .map(|&(low, high)| {
                            (high.min(positions) - low.max(0)).max(0)
                        })
                        .sum::<i64>()
                })
                .collect::<Vec<_>>();
            let first = first_values(&ranges, positions, class.low, false);
            let last = first_values(&ranges, positions, class.low, true);
            // Each position's values form one span: the positions its spans
            // name at a value are the positions the call holds there.
            let mut opened = vec![0_i64; span + 1];
            for position in 0..positions as usize {
                if first[position] <= last[position] {
                    opened[(first[position] - class.low) as usize] += 1;
                    opened[(last[position] - class.low) as usize + 1] -= 1;
                }
            }
            let mut held = 0;
            for offset in 0..span {
                held += opened[offset];
                if held != counts[offset] {
                    return Err(format!(
                        "row {} keeps capacity positions over several spans of the word",
                        site.event
                    ));
                }
            }
            if (0..positions as usize).all(|position| {
                first[position] <= class.low && last[position] >= class.high
            }) {
                continue;
            }
            readied.push((site, first, last));
        }
        let count = readied.len();
        self.mask(class, readied)?;
        Ok(count)
    }

    /// The masks of `readied` computed at entry from the runtime word, and
    /// before each reduction the fold's identity written in place into the
    /// positions the mask leaves out.
    fn mask(
        &mut self,
        class: &Class,
        readied: Vec<(Site, Vec<u64>, Vec<u64>)>,
    ) -> Result<(), String> {
        if readied.is_empty() {
            return Ok(());
        }
        let word = At {
            place: Place::Word(class.reader),
            offset: 0,
            index: None,
        };
        let mut computed = Vec::<(Vec<u64>, Vec<u64>, At)>::new();
        let mut entry = Vec::new();
        let mut before = std::collections::BTreeMap::<usize, Vec<Event>>::new();
        for (site, first, last) in readied {
            let positions = first.len() as u64;
            let mask =
                match computed.iter().find(|(held_first, held_last, _)| {
                    *held_first == first && *held_last == last
                }) {
                    Some((_, _, mask)) => *mask,
                    None => {
                        let table = |values: &[i64]| -> Vec<u8> {
                            values
                                .iter()
                                .flat_map(|&value| {
                                    (value.clamp(
                                        i64::from(i32::MIN),
                                        i64::from(i32::MAX),
                                    )
                                        as i32)
                                        .to_le_bytes()
                                })
                                .collect()
                        };
                        let flat = |code: u64, role: u64| {
                            record(code, &[positions], &[1], role)
                        };
                        let runtime =
                            record(I32, &[positions], &[0], ROLE_READ);
                        // Kept where first − 1 < word.
                        let below = first
                            .iter()
                            .map(|&value| {
                                if value == u64::MAX {
                                    i64::MAX
                                } else {
                                    value as i64 - 1
                                }
                            })
                            .collect::<Vec<_>>();
                        let below_at = self.constant_at(table(&below));
                        let opened = self.arena(positions);
                        entry.push(row_event(
                            Opcode::MapBinary,
                            &[
                                (0, flat(I32, ROLE_READ), below_at),
                                (1, runtime, word),
                                (2, flat(BOOL8, ROLE_WRITE), opened),
                            ],
                            &[CLASS_BINARY_LT, 0, 0],
                        ));
                        let mask =
                            if last.iter().any(|&value| value < class.high) {
                                // And where last + 1 > word.
                                let above = last
                                    .iter()
                                    .zip(&first)
                                    .map(|(&value, &start)| {
                                        if start == u64::MAX {
                                            i64::MIN
                                        } else {
                                            value as i64 + 1
                                        }
                                    })
                                    .collect::<Vec<_>>();
                                let above_at = self.constant_at(table(&above));
                                let closed = self.arena(positions);
                                entry.push(row_event(
                                    Opcode::MapBinary,
                                    &[
                                        (0, flat(I32, ROLE_READ), above_at),
                                        (1, runtime, word),
                                        (2, flat(BOOL8, ROLE_WRITE), closed),
                                    ],
                                    &[CLASS_BINARY_GT, 0, 0],
                                ));
                                let both = self.arena(positions);
                                entry.push(row_event(
                                    Opcode::MapBinary,
                                    &[
                                        (0, flat(BOOL8, ROLE_READ), opened),
                                        (1, flat(BOOL8, ROLE_READ), closed),
                                        (2, flat(BOOL8, ROLE_WRITE), both),
                                    ],
                                    &[CLASS_BINARY_AND, 0, 0],
                                ));
                                both
                            } else {
                                opened
                            };
                        computed.push((first.clone(), last.clone(), mask));
                        self.classed.push((mask, first.clone(), last.clone()));
                        mask
                    }
                };
            let viewed = &site.viewed;
            let axis = viewed.axis.ok_or("a site without its axis")?;
            let held = viewed.held;
            let rank = held.rank;
            let mut condition = record(
                BOOL8,
                &held.extents[..rank],
                &[0; RANK][..rank],
                ROLE_READ,
            );
            condition.strides[axis] = 1;
            let identity = identity_bytes(site.identity, held.encoding)
                .ok_or_else(|| {
                    format!(
                        "row {}: no identity in encoding {}",
                        site.event,
                        held.encoding & 0xff
                    )
                })?;
            let identity_at = self.constant_at(identity);
            let mut input = held;
            input.role = ROLE_READ;
            let mut output = held;
            output.role = ROLE_WRITE;
            before.entry(site.event).or_default().push(row_event(
                Opcode::Select,
                &[
                    (0, condition, mask),
                    (1, input, viewed.at),
                    (
                        2,
                        record(
                            held.encoding,
                            &held.extents[..rank],
                            &[0; RANK][..rank],
                            ROLE_READ,
                        ),
                        identity_at,
                    ),
                    (3, output, viewed.at),
                ],
                &[],
            ));
        }
        let mut replacements = before
            .into_iter()
            .map(|(event, mut selects)| {
                selects.push(self.events[event].clone());
                (event, selects)
            })
            .collect::<Vec<_>>();
        if let Some(first) =
            replacements.iter_mut().find(|(event, _)| *event == 0)
        {
            let mut held = entry;
            held.append(&mut first.1);
            first.1 = held;
        } else {
            let mut held = entry;
            held.push(self.events[0].clone());
            replacements.push((0, held));
        }
        self.splice(replacements);
        Ok(())
    }
}
