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
use serde_json::Value;

use super::rows;
use crate::consts::compiler::lower::rngd::replay::{
    ALIGNMENT, BF16, BOOL8, DEPTH_PART, F16, F32, F64, NARROW_OUTPUTS,
    ROLE_READ, ROLE_WRITE,
};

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
    Removed,
}

/// The planned replay of one stage.
#[derive(Clone)]
pub struct Planned {
    events: Vec<Event>,
    slots: Vec<Slot>,
    bytes: Vec<u64>,
    /// Constant operands the rewrites add.
    constants: Vec<Vec<u8>>,
    /// Converts and constant products folded into their readers.
    pub folds: (usize, usize),
    /// Masked softmax chains made one row, and rows no later row reads.
    pub softmaxes: usize,
    pub dead: usize,
    /// Matrix-row factors transposed into the matrix body's layout.
    pub transposed: usize,
    /// Matrix rows whose B-broadcast batch axis became M.
    pub stacked: usize,
    /// Matrix rows split along K.
    pub split: usize,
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
    Ok(At { place, offset })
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
                | (7 | 8 | 9 | 10, 11)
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

impl Planned {
    fn row(
        &self,
        index: usize,
    ) -> Option<(&Opcode, &Vec<u64>, &Vec<(u32, At)>)> {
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
        if x_at.place == y_at.place || self.stored(y_at.place) {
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
            if !factor && (gemm_only || *row != Opcode::Convert) {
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
                    if !matches!(x.encoding & 0xff, F32 | BF16) {
                        return false;
                    }
                }
                put(&mut words, slot, &reader);
                let word = (1 + slot * OPERAND_WORDS) as u32;
                let address = At {
                    place: x_at.place,
                    offset: x_at.offset + first * x_bytes,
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
            // where(not any, 0, softmax): the zero a Fill writes, the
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
                || written.iter().any(|&place| !self.temporary(place))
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
            for axis in 0..rank - 2 {
                factor.strides[axis] = kept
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
                                place: a_at.place,
                                offset: a_at.offset + (offset as i64) * a_bytes,
                            },
                        ),
                        17 => (
                            word,
                            At {
                                place: b_at.place,
                                offset: b_at.offset + (offset as i64) * b_bytes,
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

    /// The final rows' descriptor words, with the product rows the scales
    /// add.
    pub fn descriptors(&self) -> Vec<Vec<u64>> {
        self.events
            .iter()
            .flat_map(|event| match event {
                Event::Row { words, scale, .. } => {
                    let mut held = vec![words.clone()];
                    if *scale != 1.0 {
                        held.push(scaled(words, *scale).0);
                    }
                    held
                }
                _ => Vec::new(),
            })
            .collect()
    }

    /// The row kinds the replay enters.
    pub fn kinds(&self) -> Vec<Opcode> {
        let mut kinds = self
            .descriptors()
            .iter()
            .filter_map(|words| {
                words
                    .first()
                    .and_then(|&head| Opcode::from_tag(head as u16))
            })
            .collect::<Vec<_>>();
        if self
            .events
            .iter()
            .any(|event| matches!(event, Event::Allocate { zeroed: true, .. }))
        {
            kinds.push(Opcode::Fill);
        }
        kinds.sort_by_key(|row| row.tag());
        kinds.dedup();
        kinds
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

/// The replay events of `stage`, folded where `folds` holds.
pub fn plan(stage: &Value, folds: bool) -> Result<Planned, String> {
    plan_rows(stage, folds, true)
}

/// [`plan`], with the matrix-body rewrites (factors transposed by an
/// identity product, B-broadcast batch axes stacked into M, K split into
/// parts) where `matrix` holds; a unit program that takes those forms
/// itself reads the traced matrix rows.
pub fn plan_rows(
    stage: &Value,
    folds: bool,
    matrix: bool,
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
            let relocations = event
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
    let mut planned = Planned {
        events: parsed,
        slots,
        bytes,
        constants,
        folds: (0, 0),
        softmaxes: 0,
        dead: 0,
        transposed: 0,
        stacked: 0,
        split: 0,
    };
    if folds {
        loop {
            let (converts, products) = planned.pass();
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
        if matrix {
            planned.transposed = planned.transpose_factors();
            planned.stacked = planned.stack_rows();
            planned.split = planned.split_depth();
        }
    }
    Ok(planned)
}

/// A planned stage as unit-command steps (`rows::compile`): the steps, the
/// linear-memory constants the rewrites add, and the first linear byte past
/// the arena and those constants.
pub struct Scheduled {
    pub steps: Vec<rows::Step>,
    pub table: (u64, Vec<u8>),
    pub end: u64,
    /// Scatters whose one index the call's memory holds, made copies at that
    /// index; FP64 reductions narrowed into their FP32 conversions.
    pub indexed: usize,
    pub narrowed: usize,
    /// RMS normalisation chains made `Normalize` rows, and zeroed
    /// allocations the rows write whole first.
    pub normalized: usize,
    pub cleared: usize,
    /// SiLU gating chains made `Gated` rows, and sums after one-row matrix
    /// rows made those rows' biases.
    pub gated: usize,
    pub biased: usize,
    /// FP32 matrix outputs one BF16 conversion alone read, and FP32
    /// softmax rows one matrix row alone reads as its factor, made BF16.
    pub narrowed_products: usize,
    /// Matrix rows of depth one made elementwise products.
    pub outer: usize,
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
                    let target = At {
                        place: table_at.place,
                        offset: table_at.offset + known.constant * step,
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
                                word: word as u32,
                                offset,
                                bytes,
                                scale: step,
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
    /// `y = gamma · bf16(f32(x) · rsqrt(mean(f32(x)²) + eps))` over the
    /// innermost axis of a BF16 `x`, the chain's temporaries read within the
    /// chain alone. Answers the chains folded.
    fn normalize_chains(&mut self) -> usize {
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
            let Some(found) =
                (0..2).find_map(|side| self.rms_chain(index, &words, side))
            else {
                continue;
            };
            let (x_row, gamma_slot, epsilon, removed) = found;
            let Some((_, x_words, _)) = self.row(x_row) else {
                continue;
            };
            let (Some(x), Some(gamma)) =
                (operand(x_words, 0), operand(&words, gamma_slot))
            else {
                continue;
            };
            let (Some(x_at), Some(gamma_at), Some(y_at)) = (
                self.address(x_row, 0),
                self.address(index, gamma_slot),
                self.address(index, 2),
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

    /// SiLU gating spelled as rows becomes one `Gated` row:
    /// `y = bf16(bf16(f32(g) · sigmoid(f32(g))) · u)` over BF16 `g` and `u`
    /// of `y`'s extents, the chain's temporaries read within the chain
    /// alone. Answers the chains folded.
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
            let Some((widen, up_slot, removed)) =
                (0..2).find_map(|side| self.silu_chain(index, &words, side))
            else {
                continue;
            };
            let Some((_, widen_words, _)) = self.row(widen) else {
                continue;
            };
            let (Some(g), Some(up)) =
                (operand(widen_words, 0), operand(&words, up_slot))
            else {
                continue;
            };
            let (Some(g_at), Some(up_at), Some(y_at)) = (
                self.address(widen, 0),
                self.address(index, up_slot),
                self.address(index, 2),
            ) else {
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
            // SiLU, beta one, no clamps, no offset.
            held[tail..tail + 6].copy_from_slice(&[
                0,
                0,
                f64::NAN.to_bits(),
                f64::NAN.to_bits(),
                f64::NAN.to_bits(),
                0,
            ]);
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

    /// A sum `y = gemm + r` whose matrix row writes one output row per batch
    /// point (M = 1) into a temporary only the sum reads, with no bias,
    /// alpha one and beta zero, becomes the matrix row with `r` as its bias
    /// writing `y`: one rounding of the FP32 sum plus `r`. Answers the sums
    /// folded.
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

    /// The stage as unit-command steps; the arena and the rewrites'
    /// constants take linear memory from `offset` on.
    pub fn schedule(&mut self, offset: u64) -> Result<Scheduled, String> {
        let outer = self.outer_products();
        self.narrow_constants();
        let narrowed = self.narrow_reductions();
        // POLYTIME_SCHEDULE_NORMALIZE=0 keeps the RMS chain as its rows.
        let normalized = if std::env::var("POLYTIME_SCHEDULE_NORMALIZE")
            .is_ok_and(|value| value == "0")
        {
            0
        } else {
            self.normalize_chains()
        };
        let gated = self.gated_chains();
        let biased = self.residual_bias();
        let narrowed_products =
            self.narrow_products() + self.narrow_probabilities();
        let indexed_rows = self.entry_indices();
        while self.dead_rows() > 0 {}
        let cleared = self.whole_writes();
        let mut cursor = offset.next_multiple_of(ALIGNMENT);
        let mut places = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            match *slot {
                Slot::Port(word) => places.push((Some(word), 0)),
                Slot::Arena(bytes) => {
                    places.push((None, cursor));
                    cursor =
                        (cursor + bytes.max(1)).next_multiple_of(ALIGNMENT);
                }
            }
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
        let address = |at: At| -> Result<rows::Address, String> {
            Ok(match at.place {
                Place::Word(word) => {
                    rows::Address::word(word as u32, at.offset)
                }
                Place::Constant(index) => rows::Address::linear(
                    *constant_places
                        .get(index as usize)
                        .ok_or_else(|| format!("replay constant {index}"))?,
                )
                .offset(at.offset),
                Place::Fresh(fresh) => match places.get(fresh as usize) {
                    Some(&(Some(word), _)) => {
                        rows::Address::word(word as u32, at.offset)
                    }
                    Some(&(None, place)) => {
                        rows::Address::linear(place).offset(at.offset)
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
                            resolved.index =
                                indexed_rows.get(&(index, word)).copied();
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
                    })?;
                    steps.push(rows::Step::Row(form(
                        Opcode::Fill,
                        &held,
                        &[(1, base)],
                    )?));
                }
                Event::Allocate { .. } | Event::Removed => {}
            }
        }
        Ok(Scheduled {
            steps,
            table: (constants_start, constant_bytes),
            end,
            indexed: indexed_rows.len(),
            narrowed,
            normalized,
            gated,
            cleared,
            biased,
            narrowed_products,
            outer,
        })
    }
}

/// Whether `stage` compiles to a command schedule over `pes` fused PEs: the
/// traced plan or the matrix-body rewrites with every row a unit program
/// takes. Answers the reason of the last plan tried otherwise.
pub fn schedulable(stage: &Value, pes: u8) -> Result<(), String> {
    if stage.get("replay").is_none() {
        return Err(String::from(
            stage
                .get("replay_reason")
                .and_then(Value::as_str)
                .unwrap_or("its call replays no rows"),
        ));
    }
    let mut reason = String::new();
    for matrix in [false, true] {
        let mut planned = plan_rows(stage, true, matrix)?;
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
