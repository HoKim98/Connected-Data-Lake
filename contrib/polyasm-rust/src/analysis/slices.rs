//! Relational bounds facts for slices and their checked subregions.
//!
//! A Rust slice parameter establishes a live byte allocation. Its dynamic
//! length stays apart from fixed bounds: only a dominating length check grants
//! the corresponding minimum extent. Joins retain facts common to every
//! predecessor, and raw slice construction fits that extent.

use crate::prelude::*;
use std::cell::{Cell as StateCell, RefCell};
use std::collections::VecDeque;

use rustc_abi::VariantIdx;
use rustc_data_structures::fx::{FxHashMap, FxHashSet};
use rustc_hir::def_id::DefId;
use rustc_middle::mir::{
    AggregateKind, BasicBlock, BinOp, Body, CastKind, Local, Location, Operand,
    Place, ProjectionElem, Rvalue, START_BLOCK, Statement, StatementKind,
    TerminatorKind, UnOp,
};
use rustc_middle::ty::{self, Instance, Ty, TyCtxt};
use rustc_span::sym;

use super::locals::{Locals, Open};
use super::{constant_integer, memory_layout, monomorphize};

pub(super) struct Analysis<'a, 'tcx> {
    pub(super) runtime: bool,
    pub(super) arguments: Option<&'a Arguments>,
    pub(super) scalars: Option<&'a super::bounds::Arguments>,
    pub(super) numeric: Option<
        &'a dyn Fn(Location, &Operand<'tcx>) -> Option<super::bounds::Value>,
    >,
    pub(super) body: &'a Body<'tcx>,
    pub(super) instance: Instance<'tcx>,
    pub(super) tcx: TyCtxt<'tcx>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Arguments {
    values: Vec<Value>,
}

impl Arguments {
    pub(super) fn unknown(count: usize) -> Self {
        Self { values: vec![Value::Unknown; count] }
    }
    pub(super) fn integers(&self) -> Vec<Option<u64>> {
        self.values.iter().map(|value| match value {
            Value::Integer(value) => Some(*value),
            Value::Signed(value) => Some(*value as u64),
            Value::Truth(value) => Some(u64::from(*value)),
            _ => None,
        }).collect()
    }

    pub(super) fn raw_equality<'tcx>(&self, tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<u64> {
        fn covered(cells: &[Cell], start: u64, bytes: u64, anchor: &Option<(Index, u64)>) -> bool {
            let Some(end) = start.checked_add(bytes) else { return false; };
            let mut cursor = start;
            for cell in cells {
                if cell.offset <= cursor && same_anchor(&cell.anchor, anchor)
                    && cell.value.initialized_value() && !cell.value.contains_address()
                {
                    cursor = cursor.max(cell.offset.saturating_add(cell.bytes));
                }
            }
            cursor >= end
        }
        fn dense<'tcx>(value: &Value, tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, bytes: u64) -> bool {
            match value {
                Value::Data(size) => *size >= bytes,
                Value::Storage { bytes: size, initialized, cells } =>
                    *size >= bytes && (*initialized || covered(cells, 0, bytes, &None)),
                Value::Fields(fields) => {
                    let ty::Array(element, count) = ty.kind() else { return false; };
                    count.try_to_target_usize(tcx) == Some(fields.len() as u64)
                        && dense_scalar_bytes(tcx, *element).is_some_and(|size|
                            fields.iter().all(|value| dense(value, tcx, *element, size)))
                }
                Value::Integer(_) | Value::Integers(_) | Value::Signed(_) | Value::Index(_) | Value::Truth(_) =>
                    matches!(ty.kind(), ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_)),
                _ => false,
            }
        }
        let layout = memory_layout(tcx, ty)?;
        if dense_scalar_bytes(tcx, ty)? != layout.bytes || self.values.len() != 2 { return None; }
        self.values.iter().all(|value| match value {
            Value::Slot { value, .. } => dense(value, tcx, ty, layout.bytes),
            Value::Region(region) => {
                let region = Region { element: Element { size: layout.bytes, align: layout.align },
                    ..region.clone() };
                region.representation == Representation::Pointer && region.permits_element()
                    && (region.initialized || region.finite_positions().map_or_else(
                        || covered(&region.cells, region.offset, layout.bytes, &region.anchor),
                        |positions| positions.into_iter().all(|offset|
                            covered(&region.cells, offset, layout.bytes, &None))))
            }
            _ => false,
        }).then_some(layout.bytes)
    }
    pub(super) fn nullable_pointer(&self, index: usize) -> bool {
        matches!(self.values.get(index), Some(Value::Nullable { .. }))
    }

    pub(super) fn nonnull_pointer(&self, index: usize) -> bool {
        self.values.get(index).is_some_and(|value|
            value.pointer_equal(&Value::Null) == Some(false))
    }

    pub(super) fn moved_offset(
        &self,
        low: i128,
        high: i128,
    ) -> Option<(i128, i128)> {
        let pointer = self.values.first()?;
        let pointer = match pointer { Value::Nullable { value, .. } => &**value, value => value };
        let Value::Region(region) = pointer else { return None; };
        if region.representation != Representation::Pointer {
            return None;
        }
        let (first, last) = if let Some(positions) = region.finite_positions() {
            (i128::from(*positions.first()?), i128::from(*positions.last()?))
        } else {
            let (index, unit) = region.anchor.as_ref()?;
            let (low, high) = if index.terms.iter().any(|(_, subtract)| *subtract) {
                (i128::from(index.scalar.smin()), i128::from(index.scalar.smax()))
            } else {
                (i128::from(index.scalar.umin()), i128::from(index.scalar.umax()))
            };
            (
                low
                    .checked_mul(i128::from(*unit))?
                    .checked_add(i128::from(region.offset))?,
                high
                    .checked_mul(i128::from(*unit))?
                    .checked_add(i128::from(region.offset))?,
            )
        };
        Some((first.checked_add(low)?, last.checked_add(high)?))
    }

    pub(super) fn remap(&self, inputs: &[super::CallInput]) -> Self {
        Self {
            values: inputs
                .iter()
                .map(|input| {
                    let value = self.values.get(input.argument);
                    match input.field {
                        Some(field) => match value {
                            Some(Value::Fields(fields)) => fields
                                .get(field)
                                .cloned()
                                .unwrap_or(Value::Unknown),
                            _ => Value::Unknown,
                        },
                        None => value.cloned().unwrap_or(Value::Unknown),
                    }
                })
                .collect(),
        }
    }

    pub(super) fn pointer_distance(
        &self,
        element_bytes: u64,
        pointer_bits: u64,
        unsigned: bool,
    ) -> Option<i64> {
        let [Value::Region(pointer), Value::Region(base)] =
            self.values.as_slice()
        else {
            return None;
        };
        if element_bytes == 0
            || !(1..=64).contains(&pointer_bits)
            || pointer.representation != Representation::Pointer
            || base.representation != Representation::Pointer
            || !pointer.same_base(base)
            || !pointer.valid_offset
            || !base.valid_offset
        {
            return None;
        }
        let difference = i128::from(pointer.offset) - i128::from(base.offset);
        let limit = (1i128 << (pointer_bits - 1)) - 1;
        (difference.abs() <= limit
            && difference % i128::from(element_bytes) == 0
            && (!unsigned || difference >= 0))
            .then(|| (difference / i128::from(element_bytes)) as i64)
    }

    pub(super) fn retain_used(&mut self, used: &[bool]) {
        for (value, used) in self.values.iter_mut().zip(used) {
            if !used {
                *value = Value::Unknown;
            }
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Witness {
    callbacks: FxHashMap<BasicBlock, Callback>,
    switches: FxHashMap<BasicBlock, Vec<BasicBlock>>,
    scalar_values: FxHashMap<Location, super::bounds::Value>,
    indexed_values: FxHashMap<Location, (Local, Vec<(u64, super::bounds::Value)>)>,
    address_scalars: FxHashSet<Location>,
    initialized_arguments: FxHashMap<BasicBlock, Vec<bool>>,
    copies: FxHashMap<Location, u64>,
    arguments: FxHashMap<BasicBlock, Arguments>,
    assertions: FxHashSet<BasicBlock>,
    memory: FxHashSet<Location>,
    offsets: FxHashSet<Location>,
    writes: FxHashSet<Location>,
    initialized: FxHashSet<Location>,
    bulk_writes: FxHashMap<BasicBlock, u64>,
    initialized_writes: FxHashSet<BasicBlock>,
    exposed_values: FxHashMap<Location, Exposure>,
    possible_addresses: FxHashSet<Location>,
    stored_addresses: FxHashSet<Location>,
    spill_faults: FxHashMap<Location, super::bounds::Held>,
    tracking: Tracking,
    call_values: FxHashMap<BasicBlock, u64>,
}

impl Witness {
    pub(super) fn scalar_value(&self, location: Location) -> Option<&super::bounds::Value> {
        self.scalar_values.get(&location)
    }

    pub(super) fn indexed_scalar(
        &self,
        location: Location,
        index: impl FnOnce(Local) -> Option<u64>,
    ) -> Option<&super::bounds::Value> {
        let (local, values) = self.indexed_values.get(&location)?;
        let index = index(*local)?;
        values.iter().find_map(|(at, value)| (*at == index).then_some(value))
    }

    pub(super) fn address_scalar(&self, location: Location) -> bool {
        self.address_scalars.contains(&location)
    }

    pub(super) fn runtime_rules(&self) -> bool { self.tracking.scalar_rules }

    pub(super) fn scalar_reads_changed(&self, prior: &Self) -> bool {
        self.scalar_values != prior.scalar_values || self.indexed_values != prior.indexed_values
            || self.switches != prior.switches
            || self.offsets != prior.offsets || self.address_scalars != prior.address_scalars
    }

    pub(super) fn bounded_offset(&self, location: Location) -> bool {
        self.offsets.contains(&location)
    }

    pub(super) fn switch_targets(&self, block: BasicBlock) -> Option<&[BasicBlock]> {
        self.switches.get(&block).map(Vec::as_slice)
    }

    pub(super) fn copy_bytes(&self, location: Location) -> Option<u64> {
        self.copies.get(&location).copied()
    }

    pub(super) fn argument_initialized(&self, block: BasicBlock, index: usize) -> bool {
        self.initialized_arguments.get(&block)
            .and_then(|arguments| arguments.get(index)).copied().unwrap_or(false)
    }
    pub(super) fn callback(&self, block: BasicBlock) -> Option<&Callback> {
        self.callbacks.get(&block)
    }

    pub(super) fn possible_address(&self, location: Location) -> bool {
        self.possible_addresses.contains(&location)
    }

    pub(super) fn stored_address(&self, location: Location) -> bool {
        self.stored_addresses.contains(&location)
    }

    pub(super) fn spill_fault(
        &self,
        location: Location,
    ) -> Option<super::bounds::Held> {
        self.spill_faults.get(&location).copied()
    }

    pub(super) fn open_address_storage(&self) -> bool {
        self.tracking.spilled && self.tracking.incomplete
    }

    pub(super) fn call_value(&self, block: BasicBlock) -> Option<u64> {
        self.call_values.get(&block).copied()
    }

    pub(super) fn exposed_value(&self, location: Location) -> Option<Exposure> {
        self.exposed_values.get(&location).copied()
    }

    pub(super) fn arguments(&self, block: BasicBlock) -> Option<&Arguments> {
        self.arguments.get(&block)
    }

    pub(super) fn assertion(&self, block: BasicBlock) -> bool {
        self.assertions.contains(&block)
    }

    pub(super) fn memory(&self, location: Location) -> bool {
        self.memory.contains(&location)
    }

    pub(super) fn write(&self, location: Location) -> bool {
        self.writes.contains(&location)
    }

    pub(super) fn initialized(&self, location: Location) -> bool {
        self.initialized.contains(&location)
    }

    pub(super) fn bulk_write(&self, block: BasicBlock) -> bool {
        self.bulk_writes.contains_key(&block)
    }

    pub(super) fn bulk_write_bytes(&self, block: BasicBlock) -> Option<u64> {
        self.bulk_writes.get(&block).copied()
    }

    pub(super) fn initialized_write(&self, block: BasicBlock) -> bool {
        self.initialized_writes.contains(&block)
    }
}

#[derive(Clone)]
pub(super) struct Callback {
    pub(super) function: DefId,
    pub(super) entries: Vec<Arguments>,
    pub(super) complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Exposure {
    pub(super) bytes: u64,
    pub(super) sign_extended: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Representation {
    Pointer,
    Slice,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Invocation {
    block: BasicBlock,
    caller: DefId,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Origin {
    argument: Local,
    calls: Vec<Invocation>,
    path: Vec<u32>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Element {
    size: u64,
    align: u64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Region {
    // Extents and offsets use bytes; `element` describes the current view.
    exact_bytes: Option<u64>,
    minimum_bytes: u64,
    offset: u64,
    origin: Origin,
    representation: Representation,
    writable: bool,
    tail: u64,
    element: Element,
    alignment: u64,
    initialized: bool,
    valid_offset: bool,
    exact_address: bool,
    // Finite byte displacements from offset; empty uses the ordinary address.
    positions: Vec<u64>,
    anchor: Option<(Index, u64)>,
    limits: Vec<(Index, Element)>,
    cells: Vec<Cell>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Index {
    scalar: super::bounds::Scalar,
    scope: Vec<Invocation>,
    // Same-width additive terms in this call scope; true subtracts a term.
    // Negative intermediate offsets retain the original scalar identities.
    terms: Vec<(super::bounds::Scalar, bool)>,
}

impl Index {
    fn distance(&self, base: &Self) -> Option<u64> {
        if self.scope != base.scope { return None; }
        if self.scalar.bit_width() != base.scalar.bit_width() {
            // A wider length comparison can name the same native offset.
            // Positive additive expressions widen with their actual values;
            // subtractive expressions keep their original modular width.
            if self.scalar.smin() < 0 || base.scalar.smin() < 0
                || self.terms.iter().chain(&base.terms).any(|(_, subtract)| *subtract)
            { return None; }
            let bits = self.scalar.bit_width().max(base.scalar.bit_width());
            return self.cast(bits, false).distance(&base.cast(bits, false));
        }
        if let Some(distance) = self.scalar.ordered_difference(base.scalar) {
            return Some(distance);
        }
        if self.terms.is_empty() && base.terms.is_empty() { return None; }
        let split = |value: &Self| {
            let mut constant = 0i128;
            let mut terms = Vec::new();
            for (scalar, subtract) in value.parts() {
                if let Some(value) = scalar.known() {
                    constant += if subtract { -i128::from(value) } else { i128::from(value) };
                } else { terms.push((scalar.cast(64, false), subtract)); }
            }
            (constant, terms)
        };
        let (left, terms) = split(self);
        let (right, mut remaining) = split(base);
        let mut distance = left - right;
        for (term, subtract) in terms {
            let (index, delta) = remaining.iter().enumerate().find_map(|(index, (other, sign))| {
                if subtract != *sign { return None; }
                term.ordered_difference(*other).map(i128::from)
                    .or_else(|| other.ordered_difference(term).map(|value| -i128::from(value)))
                    .map(|delta| (index, delta))
            })?;
            remaining.remove(index);
            distance += if subtract { -delta } else { delta };
        }
        if !remaining.is_empty() { return None; }
        let modulus = 1i128 << self.scalar.bit_width();
        let distance = distance.rem_euclid(modulus);
        let low = i128::from(self.scalar.umin()) - i128::from(base.scalar.umax());
        let high = i128::from(self.scalar.umax()) - i128::from(base.scalar.umin());
        (distance >= low && distance <= high
            && (distance - modulus < low || distance - modulus > high))
            .then(|| distance as u64)
    }

    fn parts(&self) -> impl Iterator<Item = (super::bounds::Scalar, bool)> + '_ {
        std::iter::once((self.scalar, false)).take(usize::from(self.terms.is_empty()))
            .chain(self.terms.iter().copied())
    }

    fn sum(&self, other: &Self) -> Option<Self> {
        if self.scope != other.scope { return None; }
        let scalar = self.scalar.checked_index_sum(other.scalar)?;
        let terms: Vec<_> = self.parts().chain(other.parts()).collect();
        (terms.len() <= 8).then(|| Self { scalar, scope: self.scope.clone(), terms })
    }

    fn offset_sum(&self, other: &Self) -> Option<Self> {
        if let Some(sum) = self.sum(other) { return Some(sum); }
        if self.scope != other.scope
            || !self.terms.iter().chain(&other.terms).any(|(_, subtract)| *subtract) { return None; }
        let scalar = self.scalar.checked_signed_index_sum(other.scalar)?;
        let terms: Vec<_> = self.parts().chain(other.parts()).collect();
        (terms.len() <= 8).then(|| Self { scalar, scope: self.scope.clone(), terms })
    }

    fn subtract(&self, other: &Self) -> Option<Self> {
        if self.scope != other.scope { return None; }
        let scalar = self.scalar.checked_index_difference(other.scalar)?;
        let terms: Vec<_> = self.parts().chain(other.parts().map(|(value, sign)| (value, !sign))).collect();
        (terms.len() <= 8).then(|| Self { scalar, scope: self.scope.clone(), terms })
    }

    fn negated(&self) -> Option<Self> {
        if self.scalar.smin() < 0 { return None; }
        Some(Self { scalar: self.scalar.negate(), scope: self.scope.clone(),
            terms: self.parts().map(|(value, sign)| (value, !sign)).collect() })
    }

    fn shifted(&self, delta: i64) -> Self {
        let scalar = self.scalar.shifted_index(delta);
        let mut terms = Vec::new();
        if delta >= 0
            && self.scalar.umax().checked_add(delta as u64)
                .is_some_and(|value| value <= (u64::MAX >> (64 - self.scalar.bit_width())))
            && self.parts().count() < 8
        {
            terms.extend(self.parts());
            terms.push((super::bounds::Scalar::constant(self.scalar.bit_width(), delta as u64), false));
        }
        Self { scalar, scope: self.scope.clone(), terms }
    }

    fn cast(&self, bits: u32, signed: bool) -> Self {
        let preserves = bits == self.scalar.bit_width()
            || !self.terms.iter().any(|(_, subtract)| *subtract)
                && self.scalar.umax() <= (u64::MAX >> (64 - bits))
                && (!signed || self.scalar.smin() >= 0);
        Self {
            scalar: self.scalar.cast(bits, signed),
            scope: self.scope.clone(),
            terms: if preserves { self.terms.clone() } else { Vec::new() },
        }
    }
}

impl Region {
    fn same_base(&self, other: &Self) -> bool {
        self.origin == other.origin
            && (self.exact_address && other.exact_address
                || self.anchor.as_ref().zip(other.anchor.as_ref()).is_some_and(
                    |((left, unit), (right, other))| {
                        unit == other && left.distance(right) == Some(0)
                    },
                ))
    }

    fn address_alignment(&self) -> u64 {
        self.positions.iter().copied().chain(std::iter::once(0))
            .fold(self.alignment, |alignment, delta| {
                self.offset.checked_add(delta).map_or(1, |offset| {
                    if offset == 0 { alignment }
                    else { alignment.min(1u64 << offset.trailing_zeros()) }
                })
            })
    }

    fn finite_positions(&self) -> Option<Vec<u64>> {
        if self.anchor.is_some() { return None; }
        if self.exact_address { return Some(vec![self.offset]); }
        if self.positions.is_empty() { return None; }
        self.positions.iter().map(|delta| self.offset.checked_add(*delta)).collect()
    }

    fn at_position(&self, offset: u64) -> Self {
        Self { offset, exact_address: true, positions: Vec::new(), ..self.clone() }
    }

    fn last_position(&self) -> Option<u64> {
        self.offset.checked_add(self.positions.last().copied().unwrap_or(0))
    }

    fn permits_element(&self) -> bool {
        self.valid_offset
            && self.minimum_bytes >= self.element.size
            && self.address_alignment() >= self.element.align
    }
}

/// One complete stored value at an exact byte range. Overlapping writes
/// discard it; a fill restores its value only at the same width and offset.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Cell {
    offset: u64,
    bytes: u64,
    anchor: Option<(Index, u64)>,
    spill: Spill,
    value: Box<Value>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Spill {
    Scalar,
    Pointer,
    PossiblePointer,
}

impl Spill {
    fn join(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            Self::PossiblePointer
        }
    }
}

fn same_anchor(
    left: &Option<(Index, u64)>,
    right: &Option<(Index, u64)>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some((left, unit)), Some((right, other))) => {
            unit == other && left.distance(right) == Some(0)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Default)]
struct Tracking {
    spilled: bool,
    incomplete: bool,
    scalar_rules: bool,
}

fn join_cells(left: &[Cell], right: &[Cell], origin: &Origin) -> Vec<Cell> {
    let mut cells = Vec::new();
    for cell in left {
        if let Some(other) = right.iter().find(|other| {
            other.offset == cell.offset
                && other.bytes == cell.bytes
                && same_anchor(&other.anchor, &cell.anchor)
        }) {
            let mut cell_origin = origin.clone();
            cell_origin.path.extend([9, cell.offset as u32, (cell.offset >> 32) as u32,
                cell.bytes as u32, (cell.bytes >> 32) as u32]);
            let value = cell.value.clone().meet((*other.value).clone(), &cell_origin);
            // An indexed slot has an additional address expression. Its
            // nullable identity needs that expression before a later null
            // check may select aliases of the stored value.
            let value = if cell.anchor.is_some()
                && matches!(&value, Value::Exposed(pointer, _)
                    if matches!(&**pointer, Value::Nullable { .. }))
            {
                Value::AddressBits { bytes: cell.bytes,
                    initialized: cell.value.initialized_value() && other.value.initialized_value() }
            } else { value };
            let value = if value == Value::Unknown && cell.value.initialized_value()
                && other.value.initialized_value() { Value::Data(cell.bytes) } else { value };
            if value != Value::Unknown {
                cells.push(Cell {
                    value: Box::new(value),
                    spill: cell.spill.join(other.spill),
                    ..cell.clone()
                });
            }
        } else if cell.value.address_bits().is_some() {
            cells.push(Cell {
                spill: cell.spill.join(Spill::Scalar),
                value: Box::new(Value::AddressBits {
                    bytes: cell.bytes,
                    initialized: false,
                }),
                ..cell.clone()
            });
        }
    }
    for cell in right {
        if !left.iter().any(|other| {
            other.offset == cell.offset
                && other.bytes == cell.bytes
                && same_anchor(&other.anchor, &cell.anchor)
        }) && cell.value.address_bits().is_some()
        {
            cells.push(Cell {
                spill: cell.spill.join(Spill::Scalar),
                value: Box::new(Value::AddressBits {
                    bytes: cell.bytes,
                    initialized: false,
                }),
                ..cell.clone()
            });
        }
    }
    cells.sort_unstable_by_key(|cell| (cell.offset, cell.bytes));
    cells
}

fn cells_lose_addresses(before: &[Cell], after: &[Cell]) -> bool {
    before
        .iter()
        .filter(|cell| cell.value.address_bits().is_some())
        .any(|cell| {
            let Some(end) = cell.offset.checked_add(cell.bytes) else {
                return true;
            };
            let mut at = cell.offset;
            for next in after.iter().filter(|next| {
                next.value.address_bits().is_some()
                    && same_anchor(&cell.anchor, &next.anchor)
            }) {
                if next.offset <= at
                    && let Some(last) = next.offset.checked_add(next.bytes)
                {
                    at = at.max(last);
                }
            }
            at < end
        })
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Variant {
    index: VariantIdx,
    discriminant: u128,
    fields: Vec<Value>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ReturnCase {
    result: u64,
    memory: Vec<Value>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Value {
    Function(DefId),
    Bound {
        minimum_bytes: u64,
        origin: Origin,
        expected: bool,
    },
    IndexBound {
        end: Index,
        origin: Origin,
        element: Element,
        expected: bool,
    },
    Fields(Vec<Value>),
    Enum(Vec<Variant>),
    Discriminant(Box<Value>),
    // Scalar return alternatives retain the memory state of the same exit.
    Conditional { origin: Origin, cases: Vec<ReturnCase> },
    Integer(u64),
    Integers(Vec<u64>),
    Index(Index),
    // This current integer is at most the length of this same slice view.
    UpperLength { value: Box<Value>, length: Region },
    // The remaining element count after a bounded current index.
    Remaining { index: Index, length: Region },
    // A valid scalar or array value with a dense, fully initialized layout.
    Data(u64),
    Storage {
        bytes: u64,
        initialized: bool,
        cells: Vec<Cell>,
    },
    Exposed(Box<Value>, Exposure),
    // A raw pointer cast retains its original structured slot for a matching
    // cast back. Reads through a different view stay open.
    Erased {
        definition: DefId,
        value: Box<Value>,
    },
    // Address-dependent bits retain their origin as a register category;
    // pointer restoration requires the complete `Exposed` representation.
    AddressBits {
        bytes: u64,
        initialized: bool,
    },
    Signed(i64),
    Null,
    Nullable {
        origin: Origin,
        value: Box<Value>,
    },
    NullCheck {
        origin: Origin,
        expected: bool,
    },
    Length(Region),
    Region(Region),
    Slot {
        origin: Origin,
        writable: bool,
        value: Box<Value>,
    },
    Address {
        origin: Origin,
        writable: bool,
        dirty: bool,
    },
    Truth(bool),
    Unknown,
}

impl Open for Value {
    fn open() -> Self {
        Self::Unknown
    }
}

impl Value {
    fn unbound_cases(cases: Vec<ReturnCase>) -> Self {
        Self::Conditional {
            origin: Origin {
                calls: Vec::new(),
                argument: rustc_middle::mir::RETURN_PLACE,
                path: vec![5],
            },
            cases,
        }
    }

    fn integers(mut values: Vec<u64>) -> Self {
        values.sort_unstable();
        values.dedup();
        match values.as_slice() {
            [value] => Self::Integer(*value),
            [] => Self::Unknown,
            _ if values.len() <= 8 => Self::Integers(values),
            _ => Self::Unknown,
        }
    }

    fn integer_alternatives(&self) -> Option<&[u64]> {
        match self {
            Self::Integer(value) => Some(std::slice::from_ref(value)),
            Self::Integers(values) => Some(values),
            _ => None,
        }
    }

    fn address_bits(&self) -> Option<(u64, bool)> {
        match self {
            Self::Exposed(_, exposure) => Some((exposure.bytes, true)),
            Self::AddressBits { bytes, initialized } => {
                Some((*bytes, *initialized))
            }
            _ => None,
        }
    }

    fn contains_address(&self) -> bool {
        match self {
            Self::Exposed(..) | Self::AddressBits { .. } => true,
            Self::Fields(fields) => fields.iter().any(Self::contains_address),
            Self::Enum(variants) => variants.iter().any(|variant| {
                variant.fields.iter().any(Self::contains_address)
            }),
            Self::Slot { value, .. }
            | Self::Nullable { value, .. }
            | Self::Discriminant(value)
            | Self::Erased { value, .. } => value.contains_address(),
            Self::Region(region) | Self::Length(region) => region
                .cells
                .iter()
                .any(|cell| cell.value.contains_address()),
            Self::Storage { cells, .. } => {
                cells.iter().any(|cell| cell.value.contains_address())
            }
            _ => false,
        }
    }

    fn loses_address(&self, next: &Self) -> bool {
        match (self, next) {
            (Self::Nullable { value, .. }, Self::Nullable { value: next, .. }) => value.loses_address(next),
            (value, Self::Nullable { value: next, .. }) => value.loses_address(next),
            (
                Self::Erased { definition, value },
                Self::Erased {
                    definition: other,
                    value: next,
                },
            ) if definition == other => value.loses_address(next),
            (Self::Exposed(..) | Self::AddressBits { .. }, next) => {
                next.address_bits().is_none()
            }
            (Self::Fields(fields), Self::Fields(next))
                if fields.len() == next.len() =>
            {
                fields
                    .iter()
                    .zip(next)
                    .any(|(value, next)| value.loses_address(next))
            }
            (Self::Enum(variants), Self::Enum(next)) => {
                variants.iter().any(|variant| {
                    next.iter()
                        .find(|other| variant.index == other.index)
                        .is_none_or(|other| {
                            variant.fields.len() != other.fields.len()
                                || variant.fields.iter().zip(&other.fields).any(
                                    |(value, next)| value.loses_address(next),
                                )
                        })
                        && variant.fields.iter().any(Self::contains_address)
                })
            }
            (Self::Slot { value, .. }, Self::Slot { value: next, .. }) => {
                value.loses_address(next)
            }
            (Self::Region(region), Self::Region(next))
                if region.origin == next.origin =>
            {
                cells_lose_addresses(&region.cells, &next.cells)
            }
            (
                Self::Storage { cells, bytes, .. },
                Self::Storage {
                    cells: next,
                    bytes: other,
                    ..
                },
            ) if bytes == other => cells_lose_addresses(cells, next),
            _ => self.contains_address(),
        }
    }

    fn pointer_equal(&self, other: &Self) -> Option<bool> {
        let live = |value: &Self| {
            matches!(
                value,
                Self::Slot { .. }
                    | Self::Region(Region {
                        valid_offset: true,
                        ..
                    })
            )
        };
        match (self, other) {
            (Self::Null, Self::Null) => Some(true),
            (Self::Null, value) | (value, Self::Null) if live(value) => {
                Some(false)
            }
            (Self::Region(left), Self::Region(right))
                if left.same_base(right)
                    && left.valid_offset
                    && right.valid_offset =>
            {
                Some(left.offset == right.offset)
            }
            (
                Self::Slot { origin: left, .. },
                Self::Slot { origin: right, .. },
            ) if left == right => Some(true),
            _ => None,
        }
    }

    fn register_equal(&self, other: &Self) -> Option<bool> {
        let scalar = |value: &Self| match value {
            Self::Integer(value) => Some(*value),
            Self::Signed(value) => Some(*value as u64),
            Self::Index(index) => index.scalar.known(),
            _ => None,
        };
        if let Some((left, right)) = scalar(self).zip(scalar(other)) {
            return Some(left == right);
        }
        match (self, other) {
            (Self::Exposed(left, a), Self::Exposed(right, b)) if a == b =>
                left.pointer_equal(right),
            (Self::Exposed(pointer, _), value)
            | (value, Self::Exposed(pointer, _)) if scalar(value) == Some(0) =>
                pointer.pointer_equal(&Self::Null),
            (Self::Index(left), Self::Index(right)) if left.scope == right.scope =>
                left.scalar.equal(right.scalar),
            _ => None,
        }
    }

    fn meet(self, incoming: Self, origin: &Origin) -> Self {
        if self == incoming {
            return self;
        }
        if let Some(left) = self.integer_alternatives()
            && let Some(right) = incoming.integer_alternatives()
        {
            return Self::integers(left.iter().chain(right).copied().collect());
        }
        match (self, incoming) {
            (Self::Conditional { origin: selection, cases: held },
                Self::Conditional { origin: other, cases: next })
                if selection == other && !selection.calls.is_empty() => {
                let Some(count) = held.first().map(|case| case.memory.len()) else {
                    return Self::Unknown;
                };
                let mut cases: Vec<ReturnCase> = Vec::new();
                for next in held.into_iter().chain(next) {
                    if next.memory.len() != count { return Self::Unknown; }
                    if let Some(held) = cases.iter_mut().find(|case| case.result == next.result) {
                        let result = next.result;
                        // Each scalar result selects all reaching memory
                        // states for that result. Their usual meet retains
                        // only common initialized bytes and access facts.
                        for (index, (held, next)) in held.memory.iter_mut().zip(next.memory).enumerate() {
                            let mut child = origin.clone();
                            child.path.extend([8, result as u32, (result >> 32) as u32, index as u32]);
                            *held = held.clone().meet(next, &child);
                        }
                    } else {
                        if cases.len() == 32 { return Self::Unknown; }
                        cases.push(next);
                    }
                }
                cases.sort_unstable_by_key(|case| case.result);
                Self::Conditional { origin: selection, cases }
            },
            (Self::Null, pointer @ (Self::Region(_) | Self::Slot { .. } | Self::Address { .. } | Self::Erased { .. }))
            | (pointer @ (Self::Region(_) | Self::Slot { .. } | Self::Address { .. } | Self::Erased { .. }), Self::Null) =>
                Self::Nullable { origin: origin.clone(), value: Box::new(pointer) },
            (Self::Null, nullable @ Self::Nullable { .. })
            | (nullable @ Self::Nullable { .. }, Self::Null) => nullable,
            (Self::Nullable { value, .. }, Self::Nullable { value: other, .. }) => {
                let value = value.meet(*other, origin);
                if value == Self::Unknown { Self::Unknown }
                else { Self::Nullable { origin: origin.clone(), value: Box::new(value) } }
            }
            (Self::Nullable { value, .. }, pointer @ (Self::Region(_) | Self::Slot { .. } | Self::Address { .. } | Self::Erased { .. }))
            | (pointer @ (Self::Region(_) | Self::Slot { .. } | Self::Address { .. } | Self::Erased { .. }), Self::Nullable { value, .. }) => {
                let value = value.meet(pointer, origin);
                if value == Self::Unknown { Self::Unknown }
                else { Self::Nullable { origin: origin.clone(), value: Box::new(value) } }
            }
            (
                Self::Address {
                    origin,
                    writable,
                    dirty,
                },
                Self::Address {
                    origin: other,
                    writable: permission,
                    dirty: written,
                },
            ) if origin == other => Self::Address {
                origin,
                writable: writable && permission,
                dirty: dirty || written,
            },
            (
                Self::Erased { definition, value },
                Self::Erased {
                    definition: other,
                    value: next,
                },
            ) if definition == other => Self::Erased {
                definition,
                value: Box::new(value.meet(*next, origin)),
            },
            (Self::Enum(mut variants), Self::Enum(incoming)) => {
                for next in incoming {
                    if let Some(held) = variants
                        .iter_mut()
                        .find(|held| held.index == next.index)
                    {
                        if held.discriminant != next.discriminant
                            || held.fields.len() != next.fields.len()
                        {
                            return Self::Unknown;
                        }
                        let next_variant = held.index.as_u32();
                        for (index, (held, next)) in
                            held.fields.iter_mut().zip(next.fields).enumerate()
                        {
                            let mut child = origin.clone();
                            child.path.extend([
                                0x80000000 | next_variant,
                                index as u32,
                            ]);
                            *held = held.clone().meet(next, &child);
                        }
                    } else {
                        variants.push(next);
                    }
                }
                variants.sort_unstable_by_key(|variant| variant.index);
                Self::Enum(variants)
            }
            (Self::Fields(held), Self::Fields(next))
                if held.len() == next.len() =>
            {
                Self::Fields(
                    held.into_iter()
                        .zip(next)
                        .enumerate()
                        .map(|(index, (held, next))| {
                            let mut child = origin.clone();
                            child.path.push(index as u32);
                            held.meet(next, &child)
                        })
                        .collect(),
                )
            }
            (
                Self::Slot {
                    origin: address,
                    writable,
                    value,
                },
                Self::Slot {
                    origin: other,
                    writable: permission,
                    value: next,
                },
            ) if address == other && writable == permission => Self::Slot {
                origin: address,
                writable,
                value: Box::new(value.meet(*next, origin)),
            },
            (
                Self::Data(bytes),
                Self::Storage {
                    bytes: other,
                    initialized,
                    cells,
                },
            )
            | (
                Self::Storage {
                    bytes: other,
                    initialized,
                    cells,
                },
                Self::Data(bytes),
            ) if bytes == other => Self::Storage {
                bytes,
                initialized,
                cells: join_cells(&[], &cells, origin),
            },
            (
                Self::Storage {
                    bytes,
                    initialized,
                    cells,
                },
                Self::Storage {
                    bytes: other,
                    initialized: next,
                    cells: incoming,
                },
            ) if bytes == other => Self::Storage {
                bytes,
                initialized: initialized && next,
                cells: join_cells(&cells, &incoming, origin),
            },
            (Self::Exposed(value, bytes), Self::Exposed(other, width))
                if bytes == width =>
            {
                let value = value.meet(*other, origin);
                Self::Exposed(Box::new(value), bytes)
            }
            (Self::Exposed(pointer, width), Self::Integer(0) | Self::Signed(0))
            | (Self::Integer(0) | Self::Signed(0), Self::Exposed(pointer, width)) => {
                let value = pointer.meet(Self::Null, origin);
                Self::Exposed(Box::new(value), width)
            }
            (left, right)
                if left.address_bits().is_some()
                    || right.address_bits().is_some() =>
            {
                let bytes = left
                    .address_bits()
                    .or_else(|| right.address_bits())
                    .unwrap()
                    .0;
                Self::AddressBits {
                    bytes,
                    initialized: left.initialized_value()
                        && right.initialized_value(),
                }
            }
            (Self::Region(current), Self::Region(other))
                if current.origin == other.origin
                    && current.representation == Representation::Pointer
                    && current.representation == other.representation
                    && current.element == other.element
                    && current.valid_offset && other.valid_offset
                    && current.finite_positions().is_some()
                    && other.finite_positions().is_some()
                    && (current.offset != other.offset || current.positions != other.positions) =>
            {
                let mut positions = current.finite_positions().unwrap();
                positions.extend(other.finite_positions().unwrap());
                positions.sort_unstable();
                positions.dedup();
                if positions.len() > 16 { return Self::Unknown; }
                let offset = positions[0];
                let positions = positions.into_iter().map(|position| position - offset).collect();
                Self::Region(Region {
                    offset, positions, exact_address: false, anchor: None,
                    exact_bytes: None,
                    minimum_bytes: current.minimum_bytes.min(other.minimum_bytes),
                    tail: current.tail.min(other.tail),
                    writable: current.writable && other.writable,
                    initialized: current.initialized && other.initialized,
                    cells: join_cells(&current.cells, &other.cells, origin),
                    alignment: current.alignment.min(other.alignment),
                    limits: Vec::new(),
                    ..current
                })
            }
            (Self::Region(current), Self::Region(other))
                if current.origin == other.origin
                    && current.positions == other.positions
                    && current.offset == other.offset
                    && current.tail == other.tail
                    && current.representation == other.representation
                    && current.writable == other.writable
                    && current.element == other.element =>
            {
                Self::Region(Region {
                    exact_bytes: (current.exact_bytes == other.exact_bytes)
                        .then_some(current.exact_bytes)
                        .flatten(),
                    minimum_bytes: current
                        .minimum_bytes
                        .min(other.minimum_bytes),
                    cells: join_cells(&current.cells, &other.cells, origin),
                    initialized: current.initialized && other.initialized,
                    limits: current
                        .limits
                        .iter()
                        .filter(|limit| other.limits.contains(limit))
                        .cloned()
                        .collect(),
                    exact_address: current.exact_address && other.exact_address,
                    anchor: (current.anchor == other.anchor)
                        .then_some(current.anchor.clone())
                        .flatten(),
                    alignment: current.alignment.min(other.alignment),
                    valid_offset: current.valid_offset && other.valid_offset,
                    ..current
                })
            }
            (Self::Region(current), Self::Region(other))
                if current.representation == other.representation
                    && current.element == other.element =>
            {
                Self::Region(Region {
                    alignment: current
                        .address_alignment()
                        .min(other.address_alignment()),
                    cells: Vec::new(),
                    limits: Vec::new(),
                    origin: origin.clone(),
                    offset: 0,
                    tail: 0,
                    exact_bytes: (current.exact_bytes == other.exact_bytes)
                        .then_some(current.exact_bytes)
                        .flatten(),
                    minimum_bytes: current
                        .minimum_bytes
                        .min(other.minimum_bytes),
                    writable: current.writable && other.writable,
                    initialized: current.initialized && other.initialized,
                    valid_offset: current.valid_offset && other.valid_offset,
                    exact_address: false,
                    positions: Vec::new(),
                    anchor: None,
                    ..current
                })
            }
            _ => Self::Unknown,
        }
    }

    fn rewrite(&self, change: &impl Fn(&Value) -> Option<Value>) -> Self {
        if let Some(next) = change(self) {
            return next;
        }
        match self {
            Self::UpperLength { value, length } => match Self::Region(length.clone()).rewrite(change) {
                Self::Region(length) => Self::UpperLength {
                    value: Box::new(value.rewrite(change)), length,
                },
                _ => Self::Unknown,
            },
            Self::Remaining { index, length } => match Self::Region(length.clone()).rewrite(change) {
                Self::Region(length) => Self::Remaining { index: index.clone(), length },
                _ => Self::Unknown,
            },
            Self::Nullable { origin, value } => Self::Nullable {
                origin: origin.clone(), value: Box::new(value.rewrite(change)),
            },
            Self::Erased { definition, value } => Self::Erased {
                definition: *definition,
                value: Box::new(value.rewrite(change)),
            },
            Self::Fields(fields) => Self::Fields(
                fields.iter().map(|field| field.rewrite(change)).collect(),
            ),
            Self::Exposed(value, bytes) => {
                Self::Exposed(Box::new(value.rewrite(change)), *bytes)
            }
            Self::Length(region) => {
                match Self::Region(region.clone()).rewrite(change) {
                    Self::Region(region) => Self::Length(region),
                    _ => Self::Unknown,
                }
            }
            Self::Region(region) => Self::Region(Region {
                cells: region
                    .cells
                    .iter()
                    .map(|cell| Cell {
                        value: Box::new(cell.value.rewrite(change)),
                        ..cell.clone()
                    })
                    .collect(),
                ..region.clone()
            }),
            Self::Storage {
                bytes,
                initialized,
                cells,
            } => Self::Storage {
                bytes: *bytes,
                initialized: *initialized,
                cells: cells
                    .iter()
                    .map(|cell| Cell {
                        value: Box::new(cell.value.rewrite(change)),
                        ..cell.clone()
                    })
                    .collect(),
            },
            Self::Slot {
                origin,
                writable,
                value,
            } => Self::Slot {
                origin: origin.clone(),
                writable: *writable,
                value: Box::new(value.rewrite(change)),
            },
            Self::Enum(variants) => Self::Enum(
                variants
                    .iter()
                    .map(|variant| Variant {
                        fields: variant
                            .fields
                            .iter()
                            .map(|field| field.rewrite(change))
                            .collect(),
                        ..variant.clone()
                    })
                    .collect(),
            ),
            Self::Conditional { origin, cases } => Self::Conditional {
                origin: origin.clone(),
                cases: cases
                    .iter()
                    .map(|case| ReturnCase {
                        result: case.result,
                        memory: case
                            .memory
                            .iter()
                            .map(|value| value.rewrite(change))
                            .collect(),
                    })
                    .collect(),
            },
            _ => self.clone(),
        }
    }

    fn initialized_value(&self) -> bool {
        match self {
            Self::Exposed(..) | Self::Data(_) | Self::Erased { .. } => true,
            Self::AddressBits { initialized, .. } => *initialized,
            Self::Storage { initialized, .. } => *initialized,
            Self::Region(_)
            | Self::Slot { .. }
            | Self::Address { .. }
            | Self::Integer(_)
            | Self::Integers(_)
            | Self::Index(_)
            | Self::Null
            | Self::Nullable { .. }
            | Self::NullCheck { .. }
            | Self::Signed(_)
            | Self::Truth(_)
            | Self::Function(_)
            | Self::Conditional { .. }
            | Self::Length(_)
            | Self::Remaining { .. }
            | Self::Bound { .. } => true,
            Self::UpperLength { value, .. } => value.initialized_value(),
            Self::Fields(fields) => fields.iter().all(Self::initialized_value),
            Self::Enum(variants) => {
                variants.iter().all(|variant| {
                    variant.fields.iter().all(Self::initialized_value)
                }) && !variants.is_empty()
            }
            _ => false,
        }
    }

    fn depends_on_call(&self, calls: &[Invocation]) -> bool {
        let origin = |origin: &Origin| origin.calls.starts_with(calls);
        let index = |index: &Index| index.scope.starts_with(calls);
        match self {
            Self::UpperLength { value, length } => value.depends_on_call(calls)
                || Self::Length(length.clone()).depends_on_call(calls),
            Self::Remaining { index: held, length } => index(held)
                || Self::Length(length.clone()).depends_on_call(calls),
            Self::Nullable { origin: address, value } => origin(address) || value.depends_on_call(calls),
            Self::NullCheck { origin: address, .. } => origin(address),
            Self::Slot {
                origin: address,
                value,
                ..
            } => origin(address) || value.depends_on_call(calls),
            Self::Address {
                origin: address, ..
            }
            | Self::Bound {
                origin: address, ..
            } => origin(address),
            Self::Region(region) | Self::Length(region) => {
                origin(&region.origin)
                    || region
                        .anchor
                        .as_ref()
                        .is_some_and(|(anchor, _)| index(anchor))
                    || region.limits.iter().any(|(limit, _)| index(limit))
                    || region.cells.iter().any(|cell| {
                        cell.value.depends_on_call(calls)
                            || cell
                                .anchor
                                .as_ref()
                                .is_some_and(|(anchor, _)| index(anchor))
                    })
            }
            Self::Index(value) => index(value),
            Self::IndexBound {
                end,
                origin: address,
                ..
            } => origin(address) || index(end),
            Self::Storage { cells, .. } => cells.iter().any(|cell| {
                cell.value.depends_on_call(calls)
                    || cell
                        .anchor
                        .as_ref()
                        .is_some_and(|(anchor, _)| index(anchor))
            }),
            Self::Exposed(value, _)
            | Self::Discriminant(value)
            | Self::Erased { value, .. } => value.depends_on_call(calls),
            Self::Fields(fields) => {
                fields.iter().any(|value| value.depends_on_call(calls))
            }
            Self::Conditional { origin: selection, cases } => origin(selection) || cases.iter().any(|case| {
                case.memory.iter().any(|value| value.depends_on_call(calls))
            }),
            Self::Enum(variants) => variants.iter().any(|variant| {
                variant
                    .fields
                    .iter()
                    .any(|value| value.depends_on_call(calls))
            }),
            _ => false,
        }
    }
}

struct Evaluator<'a, 'tcx> {
    analysis: &'a Analysis<'a, 'tcx>,
    calls: &'a [Invocation],
    borrowed: &'a FxHashSet<Local>,
    values: &'a mut Locals<Value>,
    cache: &'a RefCell<FxHashMap<(BasicBlock, Instance<'tcx>, Arguments), Evaluation>>,
    summaries: &'a RefCell<FxHashMap<(Instance<'tcx>, Arguments), Evaluation>>,
    tracking: &'a StateCell<Tracking>,
    location: Location,
}

impl<'tcx> Evaluator<'_, 'tcx> {
    fn open_addresses(&self) {
        self.tracking.set(Tracking {
            incomplete: true,
            ..self.tracking.get()
        });
    }

    fn open_all(&mut self) {
        if self
            .values
            .stated()
            .any(|(_, value)| value.contains_address())
        {
            self.open_addresses();
        }
        self.values.open_all();
    }

    fn constant_storage(
        &self,
        allocation: &rustc_middle::mir::interpret::Allocation,
        offset: u64,
        ty: Ty<'tcx>,
        depth: u32,
    ) -> Option<Value> {
        let tcx = self.analysis.tcx;
        let layout = tcx
            .layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty))
            .ok()?;
        if depth > 16
            || offset.checked_add(layout.size.bytes())?
                > allocation.size().bytes()
        {
            return None;
        }
        match ty.kind() {
            ty::Bool | ty::Int(_) | ty::Uint(_)
                if layout.size.bytes() > 0 && layout.size.bytes() <= 8 =>
            {
                let raw = allocation
                    .read_scalar(
                        &tcx,
                        rustc_middle::mir::interpret::alloc_range(
                            rustc_abi::Size::from_bytes(offset),
                            layout.size,
                        ),
                        false,
                    )
                    .ok()?
                    .try_to_scalar_int()
                    .ok()?
                    .to_bits_unchecked() as u64;
                Some(match ty.kind() {
                    ty::Bool if raw <= 1 => Value::Truth(raw != 0),
                    ty::Int(_) => {
                        let bits = layout.size.bits();
                        Value::Signed(
                            ((raw << (64 - bits)) as i64) >> (64 - bits),
                        )
                    }
                    ty::Uint(_) => Value::Integer(raw),
                    _ => return None,
                })
            }
            ty::Tuple(fields) => Some(Value::Fields(
                fields
                    .iter()
                    .enumerate()
                    .map(|(index, field)| {
                        self.constant_storage(
                            allocation,
                            offset.checked_add(
                                layout.fields.offset(index).bytes(),
                            )?,
                            field,
                            depth + 1,
                        )
                    })
                    .collect::<Option<Vec<_>>>()?,
            )),
            ty::Array(element, count) => {
                let count = count.try_to_target_usize(tcx)?;
                if count > 128 { return None; }
                let stride = memory_layout(tcx, *element)?.bytes;
                Some(Value::Fields((0..count).map(|index| {
                    self.constant_storage(allocation, offset.checked_add(index.checked_mul(stride)?)?,
                        *element, depth + 1)
                }).collect::<Option<Vec<_>>>()?))
            }
            ty::Adt(definition, args) if definition.is_struct() => {
                if definition.non_enum_variant().fields.len() > 32 {
                    return None;
                }
                Some(Value::Fields(
                    definition
                        .non_enum_variant()
                        .fields
                        .iter()
                        .enumerate()
                        .map(|(index, field)| {
                            self.constant_storage(
                                allocation,
                                offset.checked_add(
                                    layout.fields.offset(index).bytes(),
                                )?,
                                field.ty(tcx, args).skip_norm_wip(),
                                depth + 1,
                            )
                        })
                        .collect::<Option<Vec<_>>>()?,
                ))
            }
            _ => None,
        }
    }

    fn operand(&self, operand: &Operand<'tcx>) -> Value {
        let value = self.unrefined_operand(operand);
        if matches!(value, Value::Unknown | Value::Data(_) | Value::Fields(_)
            | Value::Index(_) | Value::Slot { .. } | Value::UpperLength { .. })
            && let Some(numeric) = self
                .analysis
                .numeric
                .and_then(|read| read(self.location, operand))
        {
            let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
                operand.ty(&self.analysis.body.local_decls, self.analysis.tcx));
            if let Value::Index(held) = &value
                && matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
                && let Some(current) = numeric.scalar()
                && operand.place().is_some_and(|place| place.is_indirect()
                    || place.projection.iter().any(|projection| matches!(projection,
                        ProjectionElem::Index(_) | ProjectionElem::ConstantIndex { .. })))
            {
                // This operand reads the current byte cell. Its stored value
                // keeps its identity when the numeric walk supplies a fresh
                // load identity; ordinary local Copy/Move uses its path value.
                let memory = if held.scope == self.calls {
                    held.scalar
                } else { held.scalar.anonymous() };
                return Value::Index(Index {
                    scalar: current.current_load(memory, self.location),
                    scope: self.calls.to_vec(),
                    terms: if held.scope == self.calls { held.terms.clone() } else { Vec::new() },
                });
            }
            numeric_value(self.analysis, self.calls, value, &numeric, ty)
        } else {
            value
        }
    }

    fn unrefined_operand(&self, operand: &Operand<'tcx>) -> Value {
        if let Some(function) = super::reified_function(
            self.analysis.tcx, self.analysis.instance, self.analysis.body, operand,
        ) && function.args.is_empty()
            && matches!(function.def, ty::InstanceKind::Item(_))
            && self.analysis.tcx.def_kind(function.def_id())
                != rustc_hir::def::DefKind::Closure
        {
            return Value::Function(function.def_id());
        }
        if let Some((integer, bits, signed)) =
            constant_integer(self.analysis.tcx, self.analysis.instance, operand)
        {
            if signed && bits <= 64 {
                return Value::Signed(
                    ((integer << (128 - bits)) as i128 >> (128 - bits)) as i64,
                );
            }
            if !signed {
                return u64::try_from(integer)
                    .map_or(Value::Unknown, Value::Integer);
            }
        }
        match operand {
            Operand::RuntimeChecks(checks) => {
                Value::Truth(super::runtime_checks(self.analysis.tcx, *checks))
            }
            Operand::Copy(place) | Operand::Move(place) => self.place(*place),
            Operand::Constant(constant) => {
                let tcx = self.analysis.tcx;
                if let super::MemoryProvenance::Proven {
                    access, origin: super::MemoryOrigin::FixedStatic(id),
                } = super::operand_memory_provenance(tcx, self.analysis.instance,
                    operand, &Locals::new(0))
                    && let (low, high) = access.extent()
                    && low == high
                    && let Ok(offset) = u64::try_from(low)
                    && let Some(minimum_bytes) = access.allocation.bytes.checked_sub(offset)
                {
                    // The allocation and permission are stable. Mutable
                    // contents remain open; initialization tracks their
                    // actual byte state separately through calls and writes.
                    return Value::Region(Region {
                        exact_bytes: Some(access.allocation.bytes), minimum_bytes,
                        offset, origin: Origin {
                            calls: Vec::new(), argument: rustc_middle::mir::RETURN_PLACE,
                            path: vec![7, id.krate.as_u32(), id.index.as_u32()],
                        },
                        representation: Representation::Pointer, writable: access.writable,
                        tail: 0, element: Element { size: access.pointee.bytes, align: access.pointee.align },
                        alignment: access.allocation.align, initialized: false,
                        valid_offset: !access.address_only, exact_address: true, positions: Vec::new(),
                        anchor: None, limits: Vec::new(), cells: Vec::new(),
                    });
                }
                let constant =
                    monomorphize(tcx, self.analysis.instance, constant.const_);
                let ty = constant.ty();
                if let Ok(rustc_middle::mir::ConstValue::Indirect { alloc_id, offset }) =
                    constant.eval(tcx, ty::TypingEnv::fully_monomorphized(), rustc_span::DUMMY_SP)
                    && let Some(rustc_middle::mir::interpret::GlobalAlloc::Memory(allocation)) =
                        tcx.try_get_global_alloc(alloc_id)
                    && let Some(value) = self.constant_storage(allocation.inner(), offset.bytes(), ty, 0)
                {
                    return value;
                }
                if ty.is_raw_ptr()
                    && constant.try_eval_scalar(tcx, ty::TypingEnv::fully_monomorphized())
                        .and_then(|value| value.try_to_scalar_int().ok())
                        .is_some_and(|value| value.to_bits_unchecked() == 0)
                {
                    // CTFE can leave a null pointer directly as a scalar
                    // constant, with no cast in MIR. Its pointer bytes are
                    // initialized while its pointee has no access authority.
                    return Value::Null;
                }
                if ty.is_bool() {
                    return match constant.try_eval_bits(
                        tcx,
                        ty::TypingEnv::fully_monomorphized(),
                    ) {
                        Some(0) => Value::Truth(false),
                        Some(1) => Value::Truth(true),
                        _ => Value::Unknown,
                    };
                }
                if let ty::Ref(_, pointee, rustc_hir::Mutability::Not) =
                    *ty.kind()
                    && pointee
                        .is_freeze(tcx, ty::TypingEnv::fully_monomorphized())
                    && let Some(rustc_middle::mir::interpret::Scalar::Ptr(
                        pointer,
                        _,
                    )) = constant.try_eval_scalar(
                        tcx,
                        ty::TypingEnv::fully_monomorphized(),
                    )
                    && let (address, offset) =
                        pointer.prov_and_relative_offset()
                    && let rustc_middle::mir::interpret::GlobalAlloc::Memory(
                        allocation,
                    ) = tcx.global_alloc(address.alloc_id())
                    && let Some(value) = self.constant_storage(
                        allocation.inner(),
                        offset.bytes(),
                        pointee,
                        0,
                    )
                {
                    let id = address.alloc_id().0.get();
                    let mut origin = self.local_origin(Local::from_usize(0));
                    origin.path = vec![
                        4,
                        id as u32,
                        (id >> 32) as u32,
                        offset.bytes() as u32,
                        (offset.bytes() >> 32) as u32,
                    ];
                    return Value::Slot {
                        origin,
                        writable: false,
                        value: Box::new(value),
                    };
                }
                if matches!(ty.kind(), ty::Array(..))
                    && let Some(bytes) = dense_scalar_bytes(tcx, ty)
                    && constant
                        .eval(
                            tcx,
                            ty::TypingEnv::fully_monomorphized(),
                            rustc_span::DUMMY_SP,
                        )
                        .is_ok()
                {
                    return Value::Data(bytes);
                }
                let ty::Adt(definition, args) = ty.kind() else {
                    return Value::Unknown;
                };
                let environment = ty::TypingEnv::fully_monomorphized();
                // A constant struct of one unsigned integer field, such as the
                // range `..14`, reads as the one field it holds.
                if !definition.is_enum()
                    && let [field] =
                        &definition.non_enum_variant().fields.raw[..]
                    && let Ok(field) = tcx.try_normalize_erasing_regions(
                        environment,
                        field.ty(tcx, args),
                    )
                    && let ty::Uint(_) = field.kind()
                {
                    return constant
                        .try_eval_bits(tcx, environment)
                        .and_then(|integer| u64::try_from(integer).ok())
                        .map_or(Value::Unknown, |integer| {
                            Value::Fields(vec![Value::Integer(integer)])
                        });
                }
                if !definition.is_enum() {
                    return Value::Unknown;
                }
                let Some(contents) = constant
                    .eval(tcx, environment, rustc_span::DUMMY_SP)
                    .ok()
                    .and_then(|value| {
                        tcx.try_destructure_mir_constant_for_user_output(
                            value, ty,
                        )
                    })
                else {
                    return Value::Unknown;
                };
                let Some(index) = contents.variant else {
                    return Value::Unknown;
                };
                if !definition.variant(index).fields.is_empty() {
                    return Value::Unknown;
                }
                Value::Enum(vec![Variant {
                    index,
                    discriminant: definition
                        .discriminant_for_variant(tcx, index)
                        .val,
                    fields: Vec::new(),
                }])
            }
            _ => Value::Unknown,
        }
    }

    fn region_value(&self, region: &Region, ty: Ty<'tcx>) -> Option<Value> {
            if let Some(end) = region.offset.checked_add(region.element.size) {
                let overlapping: Vec<_> = region
                    .cells
                    .iter()
                    .filter(|cell| {
                        (!same_anchor(&cell.anchor, &region.anchor)
                            && cell.value.address_bits().is_some())
                            || (same_anchor(&cell.anchor, &region.anchor)
                                && cell.offset < end
                                && cell
                                    .offset
                                    .checked_add(cell.bytes)
                                    .is_some_and(|last| last > region.offset))
                    })
                    .collect();
                if let [cell] = overlapping.as_slice()
                    && cell.offset == region.offset
                    && cell.bytes == region.element.size
                    && same_anchor(&cell.anchor, &region.anchor)
                {
                    return Some(self.integer_value(self.loaded_cell(&region, cell), ty)
                        .unwrap_or(Value::Unknown));
                }
                if let [cell] = overlapping.as_slice()
                    && cell.offset <= region.offset && cell.offset + cell.bytes >= end
                    && same_anchor(&cell.anchor, &region.anchor)
                    && !cell.value.contains_address()
                    && let Some(mut part) = self.clipped_cell(cell, region.offset, end)
                {
                    // A subword read consumes the selected bytes of the
                    // current scalar cell. Endianness and integer width stay
                    // explicit, and pointer spills follow their own rule.
                    let loaded = self.loaded_cell(&region, cell);
                    if loaded != *cell.value {
                        let original = Cell { value: Box::new(loaded), ..(*cell).clone() };
                        part = self.clipped_cell(&original, region.offset, end).unwrap();
                    }
                    return Some(self.integer_value(*part.value, ty).unwrap_or(Value::Unknown));
                }
                let mut initialized_end = region.offset;
                for cell in &overlapping {
                    if same_anchor(&cell.anchor, &region.anchor)
                        && cell.value.initialized_value()
                        && cell.offset <= initialized_end
                        && let Some(last) = cell.offset.checked_add(cell.bytes)
                    {
                        initialized_end = initialized_end.max(last);
                    }
                }
                let initialized = initialized_end >= end;
                if overlapping.iter().any(|cell| {
                    self.address_range(cell).is_some_and(|(first, last)| {
                        !same_anchor(&cell.anchor, &region.anchor)
                            || first < end && last > region.offset
                    })
                }) {
                    return Some(self
                        .integer_value(
                            Value::AddressBits {
                                bytes: region.element.size,
                                initialized,
                            },
                            ty,
                        )
                        .unwrap_or(Value::Unknown));
                }
                if initialized {
                    return Some(self
                        .integer_value(Value::Data(region.element.size), ty)
                        .unwrap_or(Value::Unknown));
                }
            }
        None
    }

    fn place(&self, place: Place<'tcx>) -> Value {
        if !place.projection.is_empty()
            && let Some(Value::Region(region)) = self.address(place)
            && region.representation == Representation::Pointer
            && region.permits_element()
            && (region.exact_address || region.anchor.is_some() || !region.positions.is_empty())
        {
            let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
                place.ty(&self.analysis.body.local_decls, self.analysis.tcx).ty);
            if !region.positions.is_empty() {
                let mut joined: Option<Value> = None;
                for offset in region.finite_positions().unwrap_or_default() {
                    let value = self.region_value(&region.at_position(offset), ty).unwrap_or(Value::Unknown);
                    joined = Some(joined.map_or(value.clone(), |held| held.meet(value, &region.origin)));
                }
                return joined.unwrap_or(Value::Unknown);
            }
            if let Some(value) = self.region_value(&region, ty) { return value; }
        }
        let mut value = self.values[place.local.as_usize()].clone();
        for projection in place.projection {
            value = match (value, projection) {
                (Value::Slot { value, .. }, ProjectionElem::Deref) => *value,
                (Value::Region(region), ProjectionElem::Deref)
                    if region.representation == Representation::Slice =>
                {
                    Value::Region(region)
                }
                (
                    Value::Enum(variants),
                    ProjectionElem::Downcast(_, selected),
                ) => variants
                    .into_iter()
                    .find(|variant| variant.index == selected)
                    .map_or(Value::Unknown, |variant| {
                        Value::Fields(variant.fields)
                    }),
                (Value::Fields(fields), ProjectionElem::Field(field, _)) => {
                    fields
                        .get(field.as_usize())
                        .cloned()
                        .unwrap_or(Value::Unknown)
                }
                (value, ProjectionElem::OpaqueCast(_)) => value,
                _ => return Value::Unknown,
            };
        }
        value
    }

    fn address_range(&self, cell: &Cell) -> Option<(u64, u64)> {
        let end = cell.offset.checked_add(cell.bytes)?;
        let bytes = match &*cell.value {
            Value::Exposed(_, exposure) if !exposure.sign_extended => cell
                .bytes
                .min(self.analysis.tcx.data_layout.pointer_size().bytes()),
            value if value.address_bits().is_some() => cell.bytes,
            _ => return None,
        };
        Some(match self.analysis.tcx.data_layout.endian {
            rustc_abi::Endian::Little => {
                (cell.offset, cell.offset.checked_add(bytes)?)
            }
            rustc_abi::Endian::Big => (end.checked_sub(bytes)?, end),
        })
    }

    fn fill_fault(
        &self,
        operand: &Operand<'tcx>,
    ) -> Option<super::bounds::Held> {
        let place = operand.place()?;
        if !place.is_indirect() {
            return None;
        }
        let ty = monomorphize(
            self.analysis.tcx,
            self.analysis.instance,
            place
                .ty(&self.analysis.body.local_decls, self.analysis.tcx)
                .ty,
        );
        self.integer_parts(ty)?;
        let Value::Region(region) = self.address(place)? else {
            return None;
        };
        if !region.positions.is_empty() {
            return region.finite_positions()?.into_iter().filter_map(|offset|
                self.region_fill_fault(&region.at_position(offset)))
                .max_by_key(|fault| matches!(fault, super::bounds::Held::FillWidth(true)));
        }
        self.region_fill_fault(&region)
    }

    fn region_fill_fault(&self, region: &Region) -> Option<super::bounds::Held> {
        if !region.origin.path.is_empty() || !region.permits_element() { return None; }
        let end = region.offset.checked_add(region.element.size)?;
        let mut possible = false;
        for cell in &region.cells {
            if cell.spill == Spill::Scalar {
                continue;
            }
            if !(region.exact_address || region.anchor.is_some())
                || !same_anchor(&cell.anchor, &region.anchor)
            {
                possible = true;
                continue;
            }
            if cell.offset >= end
                || cell.offset.checked_add(cell.bytes)? <= region.offset
            {
                continue;
            }
            if region.element.size != 8
                || cell.bytes != 8
                || cell.offset != region.offset
            {
                if cell.spill == Spill::Pointer {
                    return Some(super::bounds::Held::FillWidth(true));
                }
                possible = true;
            }
        }
        possible.then_some(super::bounds::Held::FillWidth(false))
    }

    fn value_fill_fault(
        &self,
        value: &Rvalue<'tcx>,
    ) -> Option<super::bounds::Held> {
        let copied;
        let operands: Vec<_> = match value {
            Rvalue::Use(operand, _)
            | Rvalue::Cast(_, operand, _)
            | Rvalue::UnaryOp(_, operand)
            | Rvalue::Repeat(operand, _)
            | Rvalue::WrapUnsafeBinder(operand, _) => vec![operand],
            Rvalue::BinaryOp(_, operands) => vec![&operands.0, &operands.1],
            Rvalue::Aggregate(_, operands) => operands.iter().collect(),
            Rvalue::CopyForDeref(place) => {
                copied = Operand::Copy(*place);
                vec![&copied]
            }
            _ => Vec::new(),
        };
        operands
            .into_iter()
            .filter_map(|operand| self.fill_fault(operand))
            .max_by_key(|fault| {
                matches!(fault, super::bounds::Held::FillWidth(true))
            })
    }

    fn element(&self, ty: Ty<'tcx>) -> Option<Element> {
        let layout = memory_layout(
            self.analysis.tcx,
            monomorphize(self.analysis.tcx, self.analysis.instance, ty),
        )?;
        Some(Element {
            size: layout.bytes,
            align: layout.align,
        })
    }

    fn slice_element(&self, ty: Ty<'tcx>) -> Option<Element> {
        let ty = monomorphize(self.analysis.tcx, self.analysis.instance, ty);
        let ty::Slice(element) = *ty.kind() else {
            return None;
        };
        self.element(element)
    }

    fn local_origin(&self, local: Local) -> Origin {
        Origin {
            argument: local,
            calls: self.calls.to_vec(),
            path: Vec::new(),
        }
    }

    fn address(&self, place: Place<'tcx>) -> Option<Value> {
        let mut value = self.values[place.local.as_usize()].clone();
        let mut storage = (!place.is_indirect())
            .then(|| (self.local_origin(place.local), true));
        if place.projection.is_empty() {
            return Some(Value::Slot {
                origin: self.local_origin(place.local),
                writable: true,
                value: Box::new(value),
            });
        }
        for (index, projection) in place.projection.iter().enumerate() {
            if let Value::Storage { bytes, initialized, cells } = &value
                && let Some((origin, writable)) = &storage
                && matches!(projection, ProjectionElem::Field(..))
            {
                let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
                    Place::from(place.local).project_deeper(&place.projection[..index], self.analysis.tcx)
                        .ty(&self.analysis.body.local_decls, self.analysis.tcx).ty);
                let allocation = self.element(ty)?;
                if *bytes != allocation.size { return None; }
                let region = Region {
                    exact_bytes: Some(*bytes), minimum_bytes: *bytes, offset: 0,
                    origin: origin.clone(), representation: Representation::Pointer,
                    writable: *writable, tail: 0, element: allocation,
                    alignment: allocation.align, initialized: *initialized, valid_offset: true,
                    exact_address: true, positions: Vec::new(), anchor: None, limits: Vec::new(), cells: cells.clone(),
                };
                return self.field_region(region, ty, &place.projection[index..])
                    .map(Value::Region);
            }
            if index + 1 == place.projection.len()
                && let Some((origin, writable)) = &storage
                && let ty::Array(element_ty, count) = *monomorphize(
                    self.analysis.tcx, self.analysis.instance,
                    Place::from(place.local).project_deeper(&place.projection[..index], self.analysis.tcx)
                        .ty(&self.analysis.body.local_decls, self.analysis.tcx).ty,
                ).kind()
                && let Some(count) = count.try_to_target_usize(self.analysis.tcx)
                && let Some(element) = self.element(element_ty)
                && element.size != 0
                && let Some(bytes) = count.checked_mul(element.size)
            {
                let selected = match projection {
                    ProjectionElem::ConstantIndex { offset, from_end, .. } => {
                        (if from_end { count.checked_sub(offset) } else { Some(offset) })
                            .map(Value::Integer)
                    }
                    ProjectionElem::Index(local) => Some(self.operand(&Operand::Copy(Place::from(local)))),
                    _ => None,
                };
                let position = match selected {
                    Some(Value::Integer(offset)) if offset < count =>
                        Some((offset * element.size, bytes - offset * element.size, None)),
                    Some(Value::Index(index)) if index.scalar.umax() < count =>
                        Some((0, bytes - index.scalar.umax() * element.size, Some((index, element.size)))),
                    _ => None,
                };
                if let Some((offset, minimum_bytes, anchor)) = position {
                    let array = Ty::new_array(self.analysis.tcx, element_ty, count);
                    let (initialized, cells) = match &value {
                        Value::Storage { bytes: size, initialized, cells } if *size == bytes =>
                            (*initialized, cells.clone()),
                        Value::Data(size) => (*size >= bytes, Vec::new()),
                        Value::Fields(fields) if fields.len() as u64 == count =>
                            (fields.iter().all(Value::initialized_value)
                                && dense_scalar_bytes(self.analysis.tcx, array) == Some(bytes),
                                self.value_cells(&value, array).unwrap_or_default()),
                        _ => (false, Vec::new()),
                    };
                    let exact_address = anchor.is_none();
                    return Some(Value::Region(Region {
                        exact_bytes: exact_address.then_some(minimum_bytes), minimum_bytes, offset,
                        origin: origin.clone(), representation: Representation::Pointer, writable: *writable,
                        tail: 0, element, alignment: element.align, initialized, valid_offset: true,
                        exact_address, positions: Vec::new(), anchor, limits: Vec::new(), cells,
                    }));
                }
            }
            match (value, projection) {
                (
                    Value::Slot {
                        origin,
                        writable,
                        value: held,
                    },
                    ProjectionElem::Deref,
                ) => {
                    if index + 1 == place.projection.len() {
                        return Some(Value::Slot {
                            origin,
                            writable,
                            value: held,
                        });
                    }
                    storage = Some((origin, writable));
                    value = *held;
                }
                (value @ Value::Address { .. }, ProjectionElem::Deref) => {
                    return Some(value);
                }
                (Value::Region(mut region), ProjectionElem::Deref) => {
                    let rest = &place.projection[index + 1..];
                    if matches!(rest.first(), Some(ProjectionElem::Field(..))) {
                        let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
                            Place::from(place.local).project_deeper(&place.projection[..=index], self.analysis.tcx)
                                .ty(&self.analysis.body.local_decls, self.analysis.tcx).ty);
                        return self.field_region(region, ty, rest).map(Value::Region);
                    }
                    match rest {
                        [] => return Some(Value::Region(region)),
                        [
                            ProjectionElem::ConstantIndex {
                                offset,
                                from_end: false,
                                ..
                            },
                        ] if region.representation == Representation::Slice
                            && offset
                                .checked_mul(region.element.size)
                                .and_then(|offset| {
                                    offset.checked_add(region.element.size)
                                })
                                .is_some_and(|end| {
                                    end <= region.minimum_bytes
                                }) =>
                        {
                            let offset =
                                offset.checked_mul(region.element.size)?;
                            region.offset =
                                region.offset.checked_add(offset)?;
                            region.minimum_bytes -= offset;
                            region.exact_bytes = region
                                .exact_bytes
                                .and_then(|length| length.checked_sub(offset));
                            region.representation = Representation::Pointer;
                            return Some(Value::Region(region));
                        }
                        [ProjectionElem::Index(index)]
                            if region.representation
                                == Representation::Slice =>
                        {
                            let Value::Integer(offset) =
                                self.values[index.as_usize()]
                            else {
                                return None;
                            };
                            let offset =
                                offset.checked_mul(region.element.size)?;
                            if offset.checked_add(region.element.size)?
                                > region.minimum_bytes
                            {
                                return None;
                            }
                            region.offset =
                                region.offset.checked_add(offset)?;
                            region.minimum_bytes -= offset;
                            region.exact_bytes = region
                                .exact_bytes
                                .and_then(|length| length.checked_sub(offset));
                            region.representation = Representation::Pointer;
                            return Some(Value::Region(region));
                        }
                        [ProjectionElem::Subslice { from, to, from_end }]
                            if region.representation
                                == Representation::Slice =>
                        {
                            let from = from.checked_mul(region.element.size)?;
                            let to = to.checked_mul(region.element.size)?;
                            let removed = if *from_end {
                                from.checked_add(to)?
                            } else {
                                to
                            };
                            if removed > region.minimum_bytes
                                || (!from_end && from > to)
                            {
                                return None;
                            }
                            region.offset = region.offset.checked_add(from)?;
                            if *from_end {
                                region.minimum_bytes -= removed;
                                region.tail = region.tail.checked_add(to)?;
                                region.exact_bytes =
                                    region.exact_bytes.and_then(|length| {
                                        length.checked_sub(removed)
                                    });
                            } else {
                                region.minimum_bytes = to - from;
                                region.exact_bytes = Some(to - from);
                            }
                            return Some(Value::Region(region));
                        }
                        _ => return None,
                    }
                }
                (Value::Fields(fields), ProjectionElem::Field(field, _)) => {
                    value = fields.get(field.as_usize()).cloned()?;
                    if let Some((origin, _)) = &mut storage {
                        origin.path.push(field.as_u32());
                    }
                    if index + 1 == place.projection.len()
                        && let Some((origin, writable)) = storage
                    {
                        return Some(Value::Slot {
                            origin,
                            writable,
                            value: Box::new(value),
                        });
                    }
                }
                (
                    Value::Enum(variants),
                    ProjectionElem::Downcast(_, selected),
                ) => {
                    if let Some((origin, _)) = &mut storage {
                        origin.path.push(0x80000000 | selected.as_u32());
                    }
                    value = Value::Fields(
                        variants
                            .into_iter()
                            .find(|variant| variant.index == selected)?
                            .fields,
                    );
                }
                _ => return None,
            }
        }
        None
    }

    fn field_region(
        &self,
        mut region: Region,
        mut ty: Ty<'tcx>,
        projections: &[rustc_middle::mir::PlaceElem<'tcx>],
    ) -> Option<Region> {
        let tcx = self.analysis.tcx;
        if !region.positions.is_empty() { return None; }
        for projection in projections {
            let ProjectionElem::Field(index, field_ty) = projection else { return None; };
            if !matches!(ty.kind(), ty::Tuple(_))
                && !matches!(ty.kind(), ty::Adt(definition, _) if definition.is_struct())
            { return None; }
            let layout = tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty)).ok()?;
            if index.as_usize() >= layout.fields.count() { return None; }
            let offset = layout.fields.offset(index.as_usize()).bytes();
            ty = monomorphize(tcx, self.analysis.instance, *field_ty);
            let element = self.element(ty)?;
            if offset.checked_add(element.size)? > region.minimum_bytes { return None; }
            region.offset = region.offset.checked_add(offset)?;
            region.minimum_bytes -= offset;
            region.exact_bytes = region.exact_bytes.and_then(|bytes| bytes.checked_sub(offset));
            region.element = element;
        }
        Some(region)
    }

    fn read(&self, operand: &Operand<'tcx>) -> (bool, bool) {
        let Some(place) = operand.place() else {
            return (true, false);
        };
        if !place.is_indirect() {
            return (false, false);
        }
        match self.address(place) {
            Some(Value::Slot { value, .. }) => {
                let ty = monomorphize(
                    self.analysis.tcx,
                    self.analysis.instance,
                    operand
                        .ty(&self.analysis.body.local_decls, self.analysis.tcx),
                );
                let data = match *value {
                    Value::Data(bytes) => memory_layout(self.analysis.tcx, ty)
                        .is_some_and(|layout| layout.bytes <= bytes),
                    _ => false,
                };
                (true, value.initialized_value() || data)
            }
            Some(Value::Region(region))
                if region.representation == Representation::Pointer
                    && region.permits_element() =>
            {
                (
                    true,
                    region.initialized
                        || self.place(place).initialized_value()
                        || region.exact_address
                            && region.cells.iter().any(|cell| {
                                cell.offset == region.offset
                                    && cell.bytes == region.element.size
                                    && same_anchor(&cell.anchor, &region.anchor)
                                    && cell.value.initialized_value()
                            }),
                )
            }
            _ => (false, false),
        }
    }

    fn restrict(value: Value, mutable: bool) -> Option<Value> {
        Some(match value {
            Value::Region(mut region) => {
                if region.representation == Representation::Pointer
                    && !region.permits_element()
                {
                    return None;
                }
                if mutable && !region.writable {
                    return None;
                }
                region.writable &= mutable;
                Value::Region(region)
            }
            Value::Slot {
                origin,
                writable,
                value,
            } => {
                if mutable && !writable {
                    return None;
                }
                Value::Slot {
                    origin,
                    writable: writable && mutable,
                    value,
                }
            }
            _ => return None,
        })
    }

    fn pointer_view(
        &self,
        value: Value,
        source: Ty<'tcx>,
        target: Ty<'tcx>,
    ) -> Option<Value> {
        let tcx = self.analysis.tcx;
        let pointee = target.builtin_deref(true)?;
        let element = self.element(pointee)?;
        match value {
            Value::Nullable { origin, value } => Some(Value::Nullable {
                origin,
                value: Box::new(self.pointer_view(*value, source, target)?),
            }),
            Value::Slot {
                origin,
                writable,
                value,
            } => {
                let from = source.builtin_deref(true)?;
                if !super::plain_bytes(tcx, from)
                    || !(element.size == 0
                        || super::integer_bytes(tcx, pointee))
                {
                    return None;
                }
                let allocation = self.element(from)?;
                let (initialized, cells) = match *value {
                    Value::Storage {
                        bytes,
                        initialized,
                        cells,
                    } if bytes == allocation.size => (initialized, cells),
                    Value::Data(bytes) => {
                        (bytes >= allocation.size, Vec::new())
                    }
                    value => {
                        let initialized = value.initialized_value()
                            && dense_scalar_bytes(tcx, from)
                                == Some(allocation.size);
                        let cells = self.value_cells(&value, from).unwrap_or_default();
                        (initialized, cells)
                    }
                };
                Some(Value::Region(Region {
                    exact_bytes: Some(allocation.size),
                    minimum_bytes: allocation.size,
                    offset: 0,
                    origin,
                    representation: Representation::Pointer,
                    writable,
                    tail: 0,
                    element,
                    alignment: allocation.align,
                    initialized,
                    valid_offset: true,
                    exact_address: true, positions: Vec::new(),
                    anchor: None,
                    limits: Vec::new(),
                    cells,
                }))
            }
            Value::Region(mut region)
                if element.size == 0 || super::integer_bytes(tcx, pointee) =>
            {
                // A zero-sized view retains the address and allocation. Its
                // element size changes only the current view of those bytes.
                region.element = element;
                region.representation = Representation::Pointer;
                Some(Value::Region(region))
            }
            _ => None,
        }
    }

    fn integer_parts(
        &self,
        mut ty: Ty<'tcx>,
    ) -> Option<(Ty<'tcx>, Vec<(usize, usize)>)> {
        let tcx = self.analysis.tcx;
        let mut parts = Vec::new();
        for _ in 0..16 {
            if matches!(ty.kind(), ty::Int(_) | ty::Uint(_)) {
                return Some((ty, parts));
            }
            let ty::Adt(definition, args) = *ty.kind() else {
                return None;
            };
            if !definition.is_struct() {
                return None;
            }
            let layout = tcx
                .layout_of(
                    ty::TypingEnv::fully_monomorphized().as_query_input(ty),
                )
                .ok()?;
            if layout.is_uninhabited() {
                return None;
            }
            let fields = &definition.non_enum_variant().fields;
            let mut inner = None;
            for (index, field) in fields.iter_enumerated() {
                let field = monomorphize(
                    tcx,
                    self.analysis.instance,
                    field.ty(tcx, args).skip_norm_wip(),
                );
                let size = memory_layout(tcx, field)?.bytes;
                if size == 0 {
                    continue;
                }
                if inner.is_some()
                    || size != layout.size.bytes()
                    || layout.fields.offset(index.as_usize()).bytes() != 0
                {
                    return None;
                }
                inner = Some((index.as_usize(), field));
            }
            let (index, field) = inner?;
            parts.push((index, fields.len()));
            ty = field;
        }
        None
    }

    fn value_cells(&self, value: &Value, ty: Ty<'tcx>) -> Option<Vec<Cell>> {
        let tcx = self.analysis.tcx;
        let layout = memory_layout(tcx, ty)?;
        if let Value::Storage { bytes, cells, .. } = value
            && *bytes == layout.bytes
        {
            return Some(cells.clone());
        }
        if let Some(value) = self.integer_contents(value.clone(), ty) {
            return Some(vec![Cell {
                offset: 0, bytes: layout.bytes, anchor: None,
                spill: match value {
                    Value::Exposed(..) => Spill::Pointer,
                    Value::AddressBits { .. } => Spill::PossiblePointer,
                    _ => Spill::Scalar,
                }, value: Box::new(value),
            }]);
        }
        let Value::Fields(fields) = value else { return None; };
        let parts: Vec<(u64, Ty<'tcx>)> = match ty.kind() {
            ty::Array(element, length) => {
                let count = usize::try_from(length.try_to_target_usize(tcx)?).ok()?;
                if count > 128 || fields.len() != count { return None; }
                let stride = memory_layout(tcx, *element)?.bytes;
                (0..count).map(|index| (stride * index as u64, *element)).collect()
            }
            ty::Tuple(types) => {
                if types.len() != fields.len() || fields.len() > 128 { return None; }
                let layout = tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty)).ok()?;
                types.iter().enumerate().map(|(index, ty)| (layout.fields.offset(index).bytes(), ty)).collect()
            }
            ty::Adt(definition, args) if definition.is_struct() => {
                let types = &definition.non_enum_variant().fields;
                if types.len() != fields.len() || fields.len() > 128 { return None; }
                let layout = tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty)).ok()?;
                types.iter().enumerate().map(|(index, field)| {
                    (layout.fields.offset(index).bytes(), monomorphize(tcx, self.analysis.instance,
                        field.ty(tcx, args).skip_norm_wip()))
                }).collect()
            }
            _ => return None,
        };
        let mut cells: Vec<Cell> = Vec::new();
        for (value, (offset, element)) in fields.iter().zip(parts) {
            if memory_layout(tcx, element)?.bytes == 0 { continue; }
            let mut parts = self.value_cells(value, element)?;
            for cell in &mut parts { cell.offset = cell.offset.checked_add(offset)?; }
            for cell in parts {
                // Adjacent concrete scalar bytes share one dense cell of at
                // most a register's width, preserving their actual byte order.
                let integer = |cell: &Cell| -> Option<u64> {
                    if cell.bytes == 0 || cell.bytes > 8 { return None; }
                    let raw = match *cell.value {
                        Value::Integer(value) => value,
                        Value::Signed(value) => value as u64,
                        _ => return None,
                    };
                    Some(raw & (u64::MAX >> (64 - cell.bytes * 8)))
                };
                if let Some(previous) = cells.last_mut()
                    && previous.offset + previous.bytes == cell.offset
                    && previous.bytes + cell.bytes <= 8
                    && let Some(left) = integer(previous)
                    && let Some(right) = integer(&cell)
                {
                    let value = match tcx.data_layout.endian {
                        rustc_abi::Endian::Little => left | (right << (previous.bytes * 8)),
                        rustc_abi::Endian::Big => (left << (cell.bytes * 8)) | right,
                    };
                    previous.bytes += cell.bytes;
                    previous.value = Box::new(Value::Integer(value));
                } else { cells.push(cell); }
            }
            if cells.len() > 128 { return None; }
        }
        Some(cells)
    }

    fn integer_contents(
        &self,
        mut value: Value,
        ty: Ty<'tcx>,
    ) -> Option<Value> {
        let (_, parts) = self.integer_parts(ty)?;
        for (index, _) in parts {
            let Value::Fields(fields) = value else {
                return None;
            };
            value = fields.get(index)?.clone();
        }
        matches!(
            value,
            Value::Integer(_)
                | Value::Integers(_)
                | Value::Signed(_)
                | Value::Exposed(..)
                | Value::AddressBits { .. }
                | Value::Index(_)
                | Value::Data(_)
        )
        .then_some(value)
    }

    fn integer_value(&self, value: Value, ty: Ty<'tcx>) -> Option<Value> {
        let (integer, parts) = self.integer_parts(ty)?;
        let bytes = memory_layout(self.analysis.tcx, integer)?.bytes;
        if bytes == 0 || bytes > 8 {
            return None;
        }
        let value = match value {
            Value::Integers(values) => {
                if matches!(integer.kind(), ty::Uint(_)) {
                    Value::integers(values.into_iter().map(|value|
                        value & (u64::MAX >> (64 - bytes * 8))).collect())
                } else { Value::Data(bytes) }
            }
            Value::Index(index) => Value::Index(index.cast((bytes * 8) as u32, false)),
            Value::AddressBits { initialized, .. } => {
                Value::AddressBits { bytes, initialized }
            }
            value => value,
        };
        let bits = bytes * 8;
        let value = match &value {
            Value::Integer(value) => Some(*value),
            Value::Signed(value) => Some(*value as u64),
            _ => None,
        }
        .map(|raw| {
            let raw = raw & (u64::MAX >> (64 - bits));
            if matches!(integer.kind(), ty::Int(_)) {
                Value::Signed(((raw << (64 - bits)) as i64) >> (64 - bits))
            } else {
                Value::Integer(raw)
            }
        })
        .unwrap_or(value);
        let mut value = value;
        for (index, count) in parts.into_iter().rev() {
            let mut fields = vec![Value::Fields(Vec::new()); count];
            fields[index] = value;
            value = Value::Fields(fields);
        }
        Some(value)
    }

    fn byte_representation(&self, value: Value, source: Ty<'tcx>, target: Ty<'tcx>) -> Option<Value> {
        let tcx = self.analysis.tcx;
        let from = memory_layout(tcx, source)?.bytes;
        let into = memory_layout(tcx, target)?.bytes;
        if from != into || !(1..=8).contains(&from) { return None; }
        let byte_array = |ty: Ty<'tcx>| matches!(ty.kind(), ty::Array(element, count)
            if *element == tcx.types.u8 && count.try_to_target_usize(tcx) == Some(from));
        let byte_at = |index: u64| if tcx.data_layout.endian == rustc_abi::Endian::Little {
            index
        } else { from - index - 1 };
        if byte_array(target) && matches!(source.kind(), ty::Int(_) | ty::Uint(_)) {
            let bytes = (0..from).map(|index| {
                let shift = byte_at(index) * 8;
                Some(match &value {
                    Value::Integer(value) => Value::Integer((value >> shift) & 255),
                    Value::Signed(value) => Value::Integer((*value as u64 >> shift) & 255),
                    Value::Integers(values) => Value::integers(values.iter()
                        .map(|value| (value >> shift) & 255).collect()),
                    Value::Index(index) => Value::Index(Index {
                        scalar: index.scalar.byte_slice(shift / 8, 1), terms: Vec::new(), ..index.clone()
                    }),
                    _ => return None,
                })
            }).collect::<Option<Vec<_>>>()?;
            return Some(Value::Fields(bytes));
        }
        if byte_array(source) && matches!(target.kind(), ty::Int(_) | ty::Uint(_))
            && let Value::Fields(fields) = value
            && fields.len() as u64 == from
        {
            let mut bits = 0;
            for (index, value) in fields.iter().enumerate() {
                let Value::Integer(byte) = value else { return None; };
                if *byte > 255 { return None; }
                bits |= *byte << (byte_at(index as u64) * 8);
            }
            return self.integer_value(Value::Integer(bits), target);
        }
        None
    }

    fn scalar_fact(&self, value: &Value, ty: Ty<'tcx>) -> Option<super::bounds::Value> {
        use super::bounds::{Scalar, Value as Numeric};
        if let Value::UpperLength { value, .. } = value {
            return self.scalar_fact(value, ty);
        }
        if matches!(ty.kind(), ty::Int(_) | ty::Uint(_)) {
            let bytes = memory_layout(self.analysis.tcx, ty)?.bytes;
            if bytes == 0 || bytes > 8 { return None; }
            let bits = (bytes * 8) as u32;
            match value {
                Value::Exposed(value, exposure) if exposure.bytes == bytes =>
                    return Some(Numeric::Pointer(!matches!(&**value, Value::Nullable { .. }), None)),
                Value::AddressBits { bytes: held, .. } if *held == bytes =>
                    return Some(Numeric::Pointer(false, None)),
                _ => {}
            }
            return Some(Numeric::Scalar(match value {
                Value::Integer(value) => Scalar::constant(bits, *value),
                Value::Signed(value) => Scalar::constant(bits, *value as u64),
                Value::Index(index) => {
                    let scalar = index.scalar.cast(bits, false);
                    if index.scope == self.calls { scalar } else { scalar.anonymous() }
                }
                _ => return None,
            }));
        }
        if let Value::Truth(value) = value && ty.is_bool() {
            return Some(Numeric::Scalar(Scalar::constant(1, u64::from(*value))));
        }
        let Value::Fields(values) = value else { return None; };
        let fields = match ty.kind() {
            ty::Tuple(fields) => fields.iter().collect::<Vec<_>>(),
            ty::Adt(definition, args) if definition.is_struct() => definition.non_enum_variant()
                .fields.iter().map(|field| monomorphize(self.analysis.tcx, self.analysis.instance,
                    field.ty(self.analysis.tcx, args).skip_norm_wip())).collect(),
            _ => return None,
        };
        if fields.len() != values.len() { return None; }
        let values = values.iter().zip(fields).map(|(value, ty)| self.scalar_fact(value, ty))
            .collect::<Option<Vec<_>>>()?;
        Some(Numeric::Fields(values.into()))
    }

    /// Current scalar cells of an indexed slice read. The numeric walk
    /// selects a cell with the index held at this same statement; the memory
    /// walk has already joined every incoming allocation and write effect.
    fn indexed_scalars(&self, place: Place<'tcx>) -> Option<(Local, Vec<(u64, super::bounds::Value)>)> {
        let (ProjectionElem::Index(index), prefix) = place.projection.as_slice().split_last()? else {
            return None;
        };
        let base = Place::from(place.local).project_deeper(prefix, self.analysis.tcx);
        let Value::Region(region) = self.place(base) else { return None; };
        if region.representation != Representation::Slice || !region.valid_offset
            || !region.exact_address || region.anchor.is_some() || !region.positions.is_empty()
        {
            return None;
        }
        let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
            place.ty(&self.analysis.body.local_decls, self.analysis.tcx).ty);
        let element = self.element(ty)?;
        if element.size == 0 || element != region.element { return None; }
        let end = region.offset.checked_add(region.minimum_bytes)?;
        let mut values = Vec::new();
        for cell in &region.cells {
            if cell.anchor.is_some() || cell.bytes != element.size
                || !cell.value.initialized_value() { continue; }
            let Some(delta) = cell.offset.checked_sub(region.offset) else { continue; };
            if delta % element.size != 0
                || cell.offset.checked_add(element.size).is_none_or(|last| last > end) { continue; }
            let selected = Region {
                offset: cell.offset,
                minimum_bytes: region.minimum_bytes - delta,
                exact_bytes: region.exact_bytes.and_then(|bytes| bytes.checked_sub(delta)),
                representation: Representation::Pointer,
                ..region.clone()
            };
            if !selected.permits_element() { continue; }
            if let Some(value) = self.region_value(&selected, ty)
                .and_then(|value| self.scalar_fact(&value, ty))
                && matches!(value, super::bounds::Value::Scalar(_))
            {
                values.push((delta / element.size, value));
            }
        }
        (!values.is_empty()).then_some((*index, values))
    }

    fn pointer_parts(
        &self,
        mut ty: Ty<'tcx>,
    ) -> Option<(Ty<'tcx>, Vec<(usize, usize)>)> {
        let tcx = self.analysis.tcx;
        let mut parts = Vec::new();
        for _ in 0..16 {
            match *ty.kind() {
                ty::Ref(..) | ty::RawPtr(..) => return Some((ty, parts)),
                ty::Pat(base, pattern)
                    if matches!(*pattern, ty::PatternKind::NotNull) =>
                {
                    ty = base;
                }
                ty::Adt(definition, args) if definition.is_struct() => {
                    let layout = tcx
                        .layout_of(
                            ty::TypingEnv::fully_monomorphized()
                                .as_query_input(ty),
                        )
                        .ok()?;
                    if layout.is_uninhabited() {
                        return None;
                    }
                    let fields = &definition.non_enum_variant().fields;
                    let mut part = None;
                    for (index, field) in fields.iter_enumerated() {
                        let inner = monomorphize(
                            tcx,
                            self.analysis.instance,
                            field.ty(tcx, args).skip_norm_wip(),
                        );
                        let size = memory_layout(tcx, inner)?.bytes;
                        if size == 0 {
                            continue;
                        }
                        if part.is_some()
                            || size != layout.size.bytes()
                            || layout.fields.offset(index.as_usize()).bytes()
                                != 0
                        {
                            return None;
                        }
                        part = Some((index.as_usize(), inner));
                    }
                    let (index, inner) = part?;
                    parts.push((index, fields.len()));
                    ty = inner;
                }
                _ => return None,
            }
        }
        None
    }

    /// Representation wrappers preserve the live address and, for a wide
    /// pointer, its length. A non-null pattern follows from the allocation
    /// origin carried by the value; arbitrary integer patterns stay open.
    fn pointer_representation(
        &self,
        operand: &Operand<'tcx>,
        target: Ty<'tcx>,
    ) -> Option<Value> {
        let tcx = self.analysis.tcx;
        let source = monomorphize(
            tcx,
            self.analysis.instance,
            operand.ty(&self.analysis.body.local_decls, tcx),
        );
        let target = monomorphize(tcx, self.analysis.instance, target);
        let (source, source_parts) = self.pointer_parts(source)?;
        let (target, target_parts) = self.pointer_parts(target)?;
        if source.builtin_deref(true) != target.builtin_deref(true)
            || target.is_ref()
        {
            return None;
        }
        let mut value = self.operand(operand);
        for (index, _) in source_parts {
            let Value::Fields(fields) = value else {
                return None;
            };
            value = fields.get(index)?.clone();
        }
        if !matches!(
            &value,
            Value::Slot { .. }
                | Value::Address { .. }
                | Value::Region(Region {
                    valid_offset: true,
                    ..
                })
        ) {
            return None;
        }
        for (index, count) in target_parts.into_iter().rev() {
            let mut fields = vec![Value::Fields(Vec::new()); count];
            fields[index] = value;
            value = Value::Fields(fields);
        }
        Some(value)
    }

    fn address_scalar(&self, value: &Rvalue<'tcx>) -> Option<Value> {
        let (operand, other, overflow) = match value {
            Rvalue::BinaryOp(op @ (BinOp::Sub | BinOp::SubUnchecked | BinOp::SubWithOverflow), operands) =>
                (&operands.1, Some(&operands.0), *op == BinOp::SubWithOverflow),
            Rvalue::UnaryOp(UnOp::Neg, operand) => (operand, None, false),
            _ => return None,
        };
        let tcx = self.analysis.tcx;
        let ty = monomorphize(tcx, self.analysis.instance,
            operand.ty(&self.analysis.body.local_decls, tcx));
        if !matches!(ty.kind(), ty::Int(_) | ty::Uint(_)) { return None; }
        let bytes = memory_layout(tcx, ty)?.bytes;
        let pointer = tcx.data_layout.pointer_size().bytes();
        let full_address = |value: Value| match value {
            Value::Exposed(value, exposure) if exposure.bytes == bytes && bytes >= pointer
                && (bytes == pointer || !exposure.sign_extended) => {
                let value = match *value {
                    Value::Nullable { value, .. } => *value,
                    value => value,
                };
                matches!(value, Value::Region(_) | Value::Slot { .. })
            }
            _ => false,
        };
        if !full_address(self.operand(operand)) { return None; }
        if let Some(other) = other {
            let other = self.operand(other);
            if !matches!(other, Value::Integer(0) | Value::Signed(0)) && !full_address(other) {
                return None;
            }
        }
        // NEG and two typed pointer SUB operands produce scalar bits under
        // the exposure capability. Nullable pointer types keep that category;
        // partial address bits retain their separate open interpretation.
        let result = Value::Data(bytes);
        Some(if overflow { Value::Fields(vec![result, Value::Data(1)]) } else { result })
    }

    fn evaluate(&self, value: &Rvalue<'tcx>) -> (Value, bool) {
        let tcx = self.analysis.tcx;
        let instance = self.analysis.instance;
        if let Some(result) = self.address_scalar(value) {
            return (result, false);
        }
        if let Rvalue::Cast(CastKind::Transmute, operand, target) = value {
            let source = monomorphize(
                tcx,
                instance,
                operand.ty(&self.analysis.body.local_decls, tcx),
            );
            let target = monomorphize(tcx, instance, *target);
            if let Some(value) = self.byte_representation(self.operand(operand), source, target) {
                return (value, false);
            }
            if source.is_raw_ptr()
                && matches!(target.kind(), ty::Int(_) | ty::Uint(_))
                && memory_layout(tcx, source)
                    .zip(memory_layout(tcx, target))
                    .is_some_and(|(source, target)| {
                        source.bytes == target.bytes
                            && source.bytes
                                == tcx.data_layout.pointer_size().bytes()
                    })
            {
                let value = self.operand(operand);
                if value == Value::Null {
                    return (Value::Integer(0), true);
                }
                if matches!(
                    value,
                    Value::Region(_)
                        | Value::Slot { .. }
                        | Value::Address { .. }
                        | Value::Nullable { .. }
                ) {
                    return (
                        Value::Exposed(
                            Box::new(value),
                            Exposure {
                                bytes: tcx.data_layout.pointer_size().bytes(),
                                sign_extended: false,
                            },
                        ),
                        true,
                    );
                }
            }
            if memory_layout(tcx, source)
                .zip(memory_layout(tcx, target))
                .is_some_and(|(source, target)| source.bytes == target.bytes)
                && let Some(value) =
                    self.integer_contents(self.operand(operand), source)
                && let Some(value) = self.integer_value(value, target)
            {
                return (value, true);
            }
        }
        if let Rvalue::Cast(
            CastKind::Transmute | CastKind::Subtype,
            operand,
            target,
        ) = value
            && let Some(value) = self.pointer_representation(operand, *target)
        {
            return (value, true);
        }
        match value {
            Rvalue::Use(operand, _) => {
                let next = self.operand(operand);
                (next, self.read(operand).0)
            }
            Rvalue::CopyForDeref(place) => {
                (self.place(*place), self.read(&Operand::Copy(*place)).0)
            }
            Rvalue::Repeat(operand, count) => {
                let ty = monomorphize(
                    tcx,
                    instance,
                    operand.ty(&self.analysis.body.local_decls, tcx),
                );
                let count = monomorphize(tcx, instance, *count)
                    .try_to_target_usize(tcx);
                let repeated = self.operand(operand);
                if let Some(count) = count.filter(|count| *count <= 128)
                    && dense_scalar_bytes(tcx, ty).is_some()
                    && repeated.initialized_value()
                {
                    return (Value::Fields(vec![repeated; count as usize]), false);
                }
                let initialized = matches!(
                    repeated,
                    Value::Integer(_)
                        | Value::Integers(_)
                        | Value::Signed(_)
                        | Value::Truth(_)
                        | Value::Data(_)
                );
                let bytes = initialized
                    .then(|| dense_scalar_bytes(tcx, ty))
                    .flatten()
                    .zip(count)
                    .and_then(|(size, count)| size.checked_mul(count));
                (bytes.map_or(Value::Unknown, Value::Data), false)
            }
            Rvalue::Cast(
                CastKind::PointerCoercion(
                    rustc_middle::ty::adjustment::PointerCoercion::Unsize,
                    _,
                ),
                operand,
                target,
            ) => {
                let source_ty = monomorphize(
                    tcx,
                    instance,
                    operand.ty(&self.analysis.body.local_decls, tcx),
                );
                let target_ty = monomorphize(tcx, instance, *target);
                let Some(ty::Array(element, count)) =
                    source_ty.builtin_deref(true).map(|ty| *ty.kind())
                else {
                    return (Value::Unknown, false);
                };
                let Some(ty::Slice(target)) =
                    target_ty.builtin_deref(true).map(|ty| *ty.kind())
                else {
                    return (Value::Unknown, false);
                };
                if element != target {
                    return (Value::Unknown, false);
                }
                let Some(length) = count.try_to_target_usize(tcx) else {
                    return (Value::Unknown, false);
                };
                let Some(element) = self.element(element) else {
                    return (Value::Unknown, false);
                };
                let Some(bytes) = length.checked_mul(element.size) else {
                    return (Value::Unknown, false);
                };
                if element.size == 0 {
                    return (Value::Unknown, false);
                }
                if let Value::Region(mut region) = self.operand(operand) {
                    // A pointer view of the array still names its current
                    // allocation. Unsize supplies the array's element count;
                    // the existing bytes, origin and access stay attached.
                    if region.representation != Representation::Pointer
                        || !region.valid_offset
                        || region.minimum_bytes < bytes
                        || region.address_alignment() < element.align
                    {
                        return (Value::Unknown, false);
                    }
                    region.element = element;
                    region.exact_bytes = Some(bytes);
                    region.minimum_bytes = bytes;
                    region.representation = Representation::Slice;
                    return (Value::Region(region), true);
                }
                let Value::Slot {
                    origin,
                    writable,
                    value,
                } = self.operand(operand)
                else {
                    return (Value::Unknown, false);
                };
                let array = source_ty.builtin_deref(true).unwrap();
                let (initialized, cells) = match &*value {
                    Value::Storage { bytes: size, initialized, cells } if *size == bytes =>
                        (*initialized, cells.clone()),
                    Value::Data(size) => (*size >= bytes, Vec::new()),
                    Value::Fields(fields) if fields.len() as u64 == length =>
                        (fields.iter().all(Value::initialized_value) && dense_scalar_bytes(tcx, array) == Some(bytes),
                            self.value_cells(&value, array).unwrap_or_default()),
                    _ => (false, Vec::new()),
                };
                (
                    Value::Region(Region {
                        exact_bytes: Some(bytes),
                        minimum_bytes: bytes,
                        offset: 0,
                        tail: 0,
                        origin,
                        representation: Representation::Slice,
                        writable,
                        element,
                        alignment: element.align,
                        initialized,
                        valid_offset: true,
                        exact_address: true, positions: Vec::new(),
                        anchor: None,
                        limits: Vec::new(),
                        cells,
                    }),
                    true,
                )
            }
            Rvalue::Cast(
                CastKind::PointerExposeProvenance,
                operand,
                target,
            ) => {
                let source = monomorphize(
                    tcx,
                    instance,
                    operand.ty(&self.analysis.body.local_decls, tcx),
                );
                let bytes =
                    memory_layout(tcx, monomorphize(tcx, instance, *target))
                        .map(|layout| layout.bytes);
                let value = self.operand(operand);
                if value == Value::Null {
                    return (Value::Integer(0), false);
                }
                let value = self
                    .pointer_view(value.clone(), source, source)
                    .unwrap_or(value);
                if bytes == Some(tcx.data_layout.pointer_size().bytes())
                    && (matches!(value, Value::Region(_) | Value::Slot { .. })
                        || matches!(&value, Value::Nullable { value, .. }
                            if matches!(&**value, Value::Region(_) | Value::Slot { .. })))
                {
                    (
                        Value::Exposed(
                            Box::new(value),
                            Exposure {
                                bytes: bytes.unwrap(),
                                sign_extended: false,
                            },
                        ),
                        false,
                    )
                } else {
                    (Value::Unknown, false)
                }
            }
            Rvalue::Cast(
                CastKind::PointerWithExposedProvenance,
                operand,
                target,
            ) => {
                let target = monomorphize(tcx, instance, *target);
                if target.is_raw_ptr()
                    && self.operand(operand) == Value::Integer(0)
                {
                    return (Value::Null, true);
                }
                let Value::Exposed(value, bytes) = self.operand(operand) else {
                    return (Value::Unknown, false);
                };
                if bytes.bytes < tcx.data_layout.pointer_size().bytes()
                    || !target.is_raw_ptr()
                    || !target.builtin_deref(true).is_some_and(|pointee| {
                        super::integer_bytes(tcx, pointee)
                    })
                {
                    return (Value::Unknown, false);
                }
                let nullable = match &*value {
                    Value::Nullable { origin, .. } => Some(origin.clone()),
                    _ => None,
                };
                let value = match *value {
                    Value::Nullable { value, .. } => *value,
                    value => value,
                };
                match value {
                    Value::Region(mut region) => {
                        let Some(element) = target
                            .builtin_deref(true)
                            .and_then(|ty| self.element(ty))
                        else {
                            return (Value::Unknown, false);
                        };
                        if element.size == 0 {
                            return (Value::Unknown, false);
                        }
                        region.element = element;
                        region.representation = Representation::Pointer;
                        let value = Value::Region(region);
                        (nullable.map_or(value.clone(), |origin| Value::Nullable {
                            origin, value: Box::new(value),
                        }), true)
                    }
                    _ => (Value::Unknown, false),
                }
            }
            Rvalue::Cast(CastKind::IntToInt, operand, target) => {
                if let value @ Value::NullCheck { .. } = self.operand(operand)
                    && matches!(monomorphize(tcx, instance, *target).kind(), ty::Int(_) | ty::Uint(_))
                {
                    // Both values of this predicate, zero and one, survive
                    // every integer cast. Its pointer selection stays intact.
                    return (value, false);
                }
                if let Value::UpperLength { value, length } = self.operand(operand) {
                    let source = monomorphize(tcx, instance,
                        operand.ty(&self.analysis.body.local_decls, tcx));
                    let target = monomorphize(tcx, instance, *target);
                    if let Some(layout) = memory_layout(tcx, target)
                        && layout.bytes >= tcx.data_layout.pointer_size().bytes()
                        && layout.bytes <= 8
                    {
                        let bits = layout.bytes as u32 * 8;
                        let value = match *value {
                            Value::Index(index) => Value::Index(index.cast(bits,
                                matches!(source.kind(), ty::Int(_)))),
                            value => self.integer_value(value, target).unwrap_or(Value::Unknown),
                        };
                        let nonnegative = match &value {
                            Value::Index(index) => index.scalar.smin() >= 0,
                            Value::Integer(value) => *value < (1u64 << (bits - 1)),
                            Value::Signed(value) => *value >= 0,
                            _ => false,
                        };
                        if matches!(target.kind(), ty::Uint(_)) || nonnegative {
                            return (Value::UpperLength { value: Box::new(value), length }, false);
                        }
                        return (value, false);
                    }
                }
                if let value @ Value::Integers(_) = self.operand(operand) {
                    return (self.integer_value(value, monomorphize(tcx, instance, *target))
                        .unwrap_or(Value::Unknown), false);
                }
                if let Value::AddressBits { initialized, .. } =
                    self.operand(operand)
                    && let Some(layout) =
                        memory_layout(tcx, monomorphize(tcx, instance, *target))
                {
                    return (
                        Value::AddressBits {
                            bytes: layout.bytes,
                            initialized,
                        },
                        false,
                    );
                }
                if let Value::Index(index) = self.operand(operand) {
                    let source = monomorphize(
                        tcx,
                        instance,
                        operand.ty(&self.analysis.body.local_decls, tcx),
                    );
                    let target = monomorphize(tcx, instance, *target);
                    if let Some(layout) = memory_layout(tcx, target)
                        && layout.bytes > 0
                        && layout.bytes <= 8
                    {
                        let index = index.cast(
                            layout.bytes as u32 * 8,
                            matches!(source.kind(), ty::Int(_)),
                        );
                        let scalar = index.scalar;
                        if matches!(target.kind(), ty::Uint(_))
                            || scalar.smin() >= 0
                        {
                            return (
                                scalar.known().map_or(
                                    Value::Index(index),
                                    Value::Integer,
                                ),
                                false,
                            );
                        }
                    }
                }
                if let Value::Length(region) = self.operand(operand)
                    && let Some(layout) =
                        memory_layout(tcx, monomorphize(tcx, instance, *target))
                    && layout.bytes >= tcx.data_layout.pointer_size().bytes()
                    && matches!(
                        monomorphize(tcx, instance, *target).kind(),
                        ty::Int(_) | ty::Uint(_)
                    )
                {
                    return (Value::Length(region), false);
                }
                if let Value::Exposed(value, bytes) = self.operand(operand)
                    && let Some(width) =
                        memory_layout(tcx, monomorphize(tcx, instance, *target))
                            .map(|layout| layout.bytes)
                    && bytes.bytes >= tcx.data_layout.pointer_size().bytes()
                    && width >= tcx.data_layout.pointer_size().bytes()
                {
                    let source = monomorphize(
                        tcx,
                        instance,
                        operand.ty(&self.analysis.body.local_decls, tcx),
                    );
                    let sign_extended = width
                        > tcx.data_layout.pointer_size().bytes()
                        && if bytes.bytes
                            == tcx.data_layout.pointer_size().bytes()
                        {
                            matches!(source.kind(), ty::Int(_))
                        } else {
                            bytes.sign_extended
                        };
                    return (
                        Value::Exposed(
                            value,
                            Exposure {
                                bytes: width,
                                sign_extended,
                            },
                        ),
                        false,
                    );
                }

                let bits = match self.operand(operand) {
                    Value::Integer(value) => value,
                    Value::Signed(value) => value as u64,
                    _ => return (Value::Unknown, false),
                };
                let target = monomorphize(tcx, instance, *target);
                let Some(width) =
                    memory_layout(tcx, target).map(|layout| layout.bytes * 8)
                else {
                    return (Value::Unknown, false);
                };
                if width == 0 || width > 64 {
                    return (Value::Unknown, false);
                }
                let value = bits & (u64::MAX >> (64 - width));
                let value = match target.kind() {
                    ty::Int(_) => Value::Signed(
                        ((value << (64 - width)) as i64) >> (64 - width),
                    ),
                    ty::Uint(_) => Value::Integer(value),
                    _ => Value::Unknown,
                };
                (value, false)
            }
            Rvalue::Ref(_, kind, place) => self
                .address(*place)
                .and_then(|value| {
                    Self::restrict(
                        value,
                        matches!(
                            kind,
                            rustc_middle::mir::BorrowKind::Mut { .. }
                        ),
                    )
                })
                .map_or((Value::Unknown, false), |value| (value, true)),
            Rvalue::RawPtr(kind, place) => {
                self.address(*place)
                    .map_or((Value::Unknown, false), |value| {
                        let mutable =
                            matches!(kind, rustc_middle::mir::RawPtrKind::Mut);
                        let pointee = monomorphize(tcx, instance,
                            place.ty(&self.analysis.body.local_decls, tcx).ty);
                        // A pointer formed at an actual UnsafeCell place
                        // carries that cell's interior-write permission.
                        // Casting another pointer type supplies no such fact.
                        let interior = matches!(pointee.kind(),
                            ty::Adt(definition, _) if definition.is_unsafe_cell());
                        let value = match value {
                            Value::Slot {
                                origin,
                                writable,
                                value,
                            } => Value::Slot {
                                origin,
                                writable: writable && mutable || interior,
                                value,
                            },
                            Value::Region(region) => {
                                Value::Region(Region {
                                    writable: region.writable && mutable || interior,
                                    ..region
                                })
                            }
                            value => value,
                        };
                        (value, true)
                    })
            }
            Rvalue::Cast(CastKind::PointerCoercion(
                rustc_middle::ty::adjustment::PointerCoercion::ReifyFnPointer(_), _
            ), operand, _) => (self.operand(operand), true),
            Rvalue::Cast(CastKind::PtrToPtr, operand, target) => {
                let source = self.operand(operand);
                if source == Value::Null {
                    return (Value::Null, true);
                }
                let source_ty = monomorphize(
                    tcx,
                    instance,
                    operand.ty(&self.analysis.body.local_decls, tcx),
                );
                let target_ty = monomorphize(tcx, instance, *target);
                if let Value::Nullable { origin, value } = &source {
                    let next = if source_ty.builtin_deref(true) == target_ty.builtin_deref(true) {
                        Some(*value.clone())
                    } else { self.pointer_view(*value.clone(), source_ty, target_ty) };
                    return (next.map_or(Value::Unknown, |value| Value::Nullable {
                        origin: origin.clone(), value: Box::new(value),
                    }), false);
                }
                if let Value::Erased { definition, value } = &source {
                    if target_ty
                        .builtin_deref(true)
                        .and_then(super::erased_struct)
                        == Some(*definition)
                    {
                        return (*value.clone(), true);
                    }
                    return (source, false);
                }
                if let Some(value) =
                    self.pointer_view(source.clone(), source_ty, target_ty)
                {
                    return (value, true);
                }
                if matches!(source, Value::Slot { .. })
                    && let Some(definition) = source_ty
                        .builtin_deref(true)
                        .and_then(super::erased_struct)
                {
                    return (
                        Value::Erased {
                            definition,
                            value: Box::new(source),
                        },
                        false,
                    );
                }
                if let Value::Slot {
                    origin, writable, ..
                }
                | Value::Address {
                    origin, writable, ..
                } = source
                {
                    return (
                        Value::Address {
                            origin,
                            writable,
                            dirty: false,
                        },
                        false,
                    );
                }
                let Value::Region(mut region) = source else {
                    return (Value::Unknown, false);
                };
                let target = monomorphize(tcx, instance, *target);
                let ty::RawPtr(pointee, _) = *target.kind() else {
                    return (Value::Unknown, false);
                };
                if let Some(element) = self.slice_element(pointee) {
                    if element != region.element
                        || region.representation != Representation::Slice
                    {
                        return (Value::Unknown, false);
                    }
                } else if let Some(element) = self.element(pointee) {
                    let source_ty = monomorphize(
                        tcx,
                        instance,
                        operand.ty(&self.analysis.body.local_decls, tcx),
                    );
                    if element.size == 0
                        || (element != region.element
                            && (!super::integer_bytes(tcx, pointee)
                                || !source_ty.builtin_deref(true).is_some_and(
                                    |source| super::plain_bytes(tcx, source),
                                )))
                    {
                        return (
                            Value::Address {
                                origin: region.origin,
                                writable: region.writable,
                                dirty: false,
                            },
                            true,
                        );
                    }
                    region.element = element;
                    region.representation = Representation::Pointer;
                } else {
                    return (Value::Unknown, false);
                }
                (Value::Region(region), true)
            }
            Rvalue::UnaryOp(UnOp::PtrMetadata, operand) => {
                match self.operand(operand) {
                    Value::Region(region)
                        if region.representation == Representation::Slice =>
                    {
                        (Value::Length(region), true)
                    }
                    _ => (Value::Unknown, false),
                }
            }
            Rvalue::Aggregate(kind, operands) => match &**kind {
                AggregateKind::RawPtr(pointee, mutability)
                    if self.slice_element(*pointee).is_some() =>
                {
                    let [pointer, length] = operands.raw.as_slice() else {
                        return (Value::Unknown, false);
                    };
                    let Value::Region(mut region) = self.operand(pointer)
                    else {
                        return (Value::Unknown, false);
                    };
                    if let Value::Length(length) = self.operand(length)
                        && length.same_base(&region)
                        && length.element == region.element
                        && length.offset == region.offset
                        && length.tail >= region.tail
                        && length.valid_offset
                        && region.valid_offset
                        && region.representation == Representation::Pointer
                        && Some(region.element) == self.slice_element(*pointee)
                        && region.address_alignment() >= region.element.align
                        && (*mutability != rustc_hir::Mutability::Mut
                            || region.writable)
                        && region.exact_bytes.is_none_or(|size| {
                            length
                                .exact_bytes
                                .is_some_and(|length| length <= size)
                        })
                    {
                        region.minimum_bytes =
                            region.minimum_bytes.min(length.minimum_bytes);
                        region.exact_bytes = length.exact_bytes;
                        region.tail = length.tail;
                        region.representation = Representation::Slice;
                        return (Value::Region(region), true);
                    }
                    let length = match self.operand(length) {
                        Value::Integer(length) => Some(length),
                        Value::Length(length) => {
                            length.exact_bytes.and_then(|bytes| {
                                bytes.checked_div(length.element.size)
                            })
                        }
                        _ => None,
                    };
                    let Some(bytes) = length.and_then(|length| {
                        length.checked_mul(region.element.size)
                    }) else {
                        return (Value::Unknown, false);
                    };
                    if region.representation != Representation::Pointer
                        || !region.valid_offset
                        || Some(region.element) != self.slice_element(*pointee)
                        || bytes > region.minimum_bytes
                        || region.address_alignment() < region.element.align
                        || (*mutability == rustc_hir::Mutability::Mut
                            && !region.writable)
                    {
                        return (Value::Unknown, false);
                    }
                    region.exact_bytes = Some(bytes);
                    region.minimum_bytes = bytes;
                    region.representation = Representation::Slice;
                    (Value::Region(region), true)
                }
                AggregateKind::Adt(definition, variant, _, _, _)
                    if tcx.adt_def(*definition).is_enum() =>
                {
                    let discriminant = tcx
                        .adt_def(*definition)
                        .discriminant_for_variant(tcx, *variant);
                    let Some(size) = memory_layout(tcx, discriminant.ty)
                        .map(|layout| layout.bytes)
                    else {
                        return (Value::Unknown, false);
                    };
                    let bits = size * 8;
                    let discriminant = if bits < 128 {
                        discriminant.val & ((1u128 << bits) - 1)
                    } else {
                        discriminant.val
                    };
                    let fields = operands
                        .iter()
                        .map(|operand| self.operand(operand))
                        .collect();
                    (
                        Value::Enum(vec![Variant {
                            index: *variant,
                            discriminant,
                            fields,
                        }]),
                        false,
                    )
                }
                AggregateKind::Array(_) | AggregateKind::Tuple | AggregateKind::Adt(..) => (
                    Value::Fields(
                        operands
                            .iter()
                            .map(|operand| self.operand(operand))
                            .collect(),
                    ),
                    false,
                ),
                _ => (Value::Unknown, false),
            },
            Rvalue::Discriminant(place) => match self.place(*place) {
                Value::Enum(variants) if variants.len() == 1 => (
                    u64::try_from(variants[0].discriminant)
                        .map_or(Value::Unknown, Value::Integer),
                    false,
                ),
                value @ Value::Enum(_) => {
                    (Value::Discriminant(Box::new(value)), false)
                }
                _ => (Value::Unknown, false),
            },
            Rvalue::BinaryOp(operation, operands) => {
                let mut lhs = self.operand(&operands.0);
                let mut rhs = match self.operand(&operands.1) {
                    Value::Length(region) if *operation == BinOp::Offset => {
                        region
                            .exact_bytes
                            .and_then(|bytes| {
                                bytes.checked_div(region.element.size)
                            })
                            .map_or(Value::Length(region), Value::Integer)
                    }
                    value => value,
                };
                // A lower bound on min(x, slice.len()) also bounds that
                // original slice. Keep the result's own value and identity
                // separate from this one-way length implication.
                let lower = match operation {
                    BinOp::Ge => Some((&lhs, &rhs, true)),
                    BinOp::Lt => Some((&lhs, &rhs, false)),
                    BinOp::Le => Some((&rhs, &lhs, true)),
                    BinOp::Gt => Some((&rhs, &lhs, false)),
                    _ => None,
                };
                if let Some((bounded, minimum, expected)) = lower {
                    let length = match bounded {
                        Value::UpperLength { length, .. } | Value::Remaining { length, .. } => Some(length),
                        _ => None,
                    };
                    if let Some(length) = length {
                        let end = match minimum {
                            Value::Integer(value) => Some(Index {
                                scalar: super::bounds::Scalar::constant(tcx.data_layout.pointer_size().bits() as u32, *value),
                                scope: self.calls.to_vec(), terms: Vec::new(),
                            }),
                            Value::Index(index) if index.scalar.smin() >= 0 => Some(index.clone()),
                            _ => None,
                        };
                        if let Some(end) = end {
                            let end = match bounded {
                                Value::Remaining { index, .. } => index.sum(&end),
                                _ => Some(end),
                            };
                            if let Some(end) = end
                                && (matches!(monomorphize(tcx, instance,
                                    operands.0.ty(&self.analysis.body.local_decls, tcx)).kind(), ty::Uint(_))
                                    || end.scalar.smin() >= 0)
                                && length.offset == 0 && length.tail == 0
                                && length.exact_address && length.valid_offset
                                && length.anchor.is_none() && length.positions.is_empty()
                            {
                                if let Some(count) = end.scalar.known()
                                    && let Some(minimum_bytes) = count.checked_mul(length.element.size)
                                {
                                    return (Value::Bound { minimum_bytes,
                                        origin: length.origin.clone(), expected }, false);
                                }
                                return (Value::IndexBound { end,
                                    origin: length.origin.clone(), element: length.element, expected }, false);
                            }
                        }
                    }
                }
                if matches!(operation, BinOp::Sub | BinOp::SubUnchecked)
                    && let (Value::Length(length), Value::UpperLength { value, length: upper }) = (&lhs, &rhs)
                    && length.same_base(upper) && length.element == upper.element
                    && length.offset == upper.offset && length.tail == upper.tail
                    && length.offset == 0 && length.tail == 0
                    && length.exact_address && upper.exact_address
                    && length.valid_offset && upper.valid_offset
                    && length.anchor.is_none() && upper.anchor.is_none()
                    && let Value::Index(index) = &**value
                    && index.scalar.smin() >= 0
                {
                    return (Value::Remaining { index: index.clone(), length: length.clone() }, false);
                }
                if *operation == BinOp::Offset
                    && let (Value::Region(region), Value::UpperLength { value, length }) = (&mut lhs, &rhs)
                    && region.same_base(length) && region.element == length.element
                    && region.offset == length.offset && region.tail == length.tail
                    && region.valid_offset && region.exact_address
                    && region.anchor.is_none() && region.positions.is_empty()
                    && let Value::Index(index) = &**value
                    && index.scalar.smin() >= 0 && region.limits.len() < 16
                {
                    region.limits.push((index.clone(), length.element));
                }
                if let Value::UpperLength { value, .. } = lhs { lhs = *value; }
                if let Value::UpperLength { value, .. } = rhs { rhs = *value; }
                if matches!(operation, BinOp::Eq | BinOp::Ne) {
                    let predicate = match (&lhs, &rhs) {
                        (Value::NullCheck { origin, expected }, Value::Integer(value))
                        | (Value::Integer(value), Value::NullCheck { origin, expected }) if *value <= 1 =>
                            Some((origin, *expected, *value != 0)),
                        (Value::NullCheck { origin, expected }, Value::Truth(value))
                        | (Value::Truth(value), Value::NullCheck { origin, expected }) =>
                            Some((origin, *expected, *value)),
                        _ => None,
                    };
                    if let Some((origin, expected, value)) = predicate {
                        return (Value::NullCheck { origin: origin.clone(),
                            expected: (expected == value) == (*operation == BinOp::Eq) }, false);
                    }
                    let nullable = |value: &Value| match value {
                        Value::Nullable { origin, .. } => Some(origin.clone()),
                        Value::Exposed(value, _) => match &**value {
                            Value::Nullable { origin, .. } => Some(origin.clone()),
                            _ => None,
                        },
                        _ => None,
                    };
                    let zero = |value: &Value| matches!(value, Value::Null | Value::Integer(0));
                    let origin = if zero(&rhs) { nullable(&lhs) }
                        else if zero(&lhs) { nullable(&rhs) } else { None };
                    if let Some(origin) = origin {
                        return (Value::NullCheck { origin, expected: *operation == BinOp::Eq }, false);
                    }
                    let full_pointer = |value: &Value, operand: &Operand<'tcx>| {
                        let Value::Exposed(pointer, exposure) = value else { return None };
                        let ty = monomorphize(tcx, instance,
                            operand.ty(&self.analysis.body.local_decls, tcx));
                        let bytes = memory_layout(tcx, ty)?.bytes;
                        let native = tcx.data_layout.pointer_size().bytes();
                        (matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
                            && exposure.bytes == bytes && bytes >= native
                            && (bytes == native || !exposure.sign_extended))
                            .then_some(pointer.pointer_equal(&Value::Null)).flatten()
                    };
                    let equal = if zero(&rhs) { full_pointer(&lhs, &operands.0) }
                        else if zero(&lhs) { full_pointer(&rhs, &operands.1) }
                        else { None };
                    if let Some(equal) = equal {
                        return (Value::Truth(equal == (*operation == BinOp::Eq)), false);
                    }
                }
                if (matches!(lhs, Value::Integers(_)) || matches!(rhs, Value::Integers(_)))
                    && let Some(left) = lhs.integer_alternatives()
                    && let Some(right) = rhs.integer_alternatives()
                {
                    let ty = monomorphize(tcx, instance,
                        operands.0.ty(&self.analysis.body.local_decls, tcx));
                    if matches!(ty.kind(), ty::Uint(_))
                        && let Some(layout) = memory_layout(tcx, ty)
                        && (1..=8).contains(&layout.bytes)
                    {
                        let mask = u64::MAX >> (64 - layout.bytes * 8);
                        let mut results = Vec::new();
                        for &left in left {
                            for &right in right {
                                let result = match operation {
                                    BinOp::Add => left.wrapping_add(right) & mask,
                                    BinOp::Sub => left.wrapping_sub(right) & mask,
                                    BinOp::Mul => left.wrapping_mul(right) & mask,
                                    BinOp::BitAnd => left & right,
                                    BinOp::BitOr => left | right,
                                    BinOp::BitXor => left ^ right,
                                    BinOp::Div if right != 0 => left / right,
                                    BinOp::Rem if right != 0 => left % right,
                                    BinOp::Eq => u64::from(left == right),
                                    BinOp::Ne => u64::from(left != right),
                                    BinOp::Lt => u64::from(left < right),
                                    BinOp::Le => u64::from(left <= right),
                                    BinOp::Gt => u64::from(left > right),
                                    BinOp::Ge => u64::from(left >= right),
                                    _ => return (Value::Unknown, false),
                                };
                                results.push(result);
                            }
                        }
                        let result = Value::integers(results);
                        let result = match result {
                            Value::Integer(value) if matches!(operation,
                                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge)
                                => Value::Truth(value != 0),
                            value => value,
                        };
                        return (result, false);
                    }
                }
                if matches!(operation, BinOp::Eq | BinOp::Ne) {
                    let selection = match (&lhs, &rhs) {
                        (Value::Conditional { origin, cases }, Value::Integer(value))
                        | (Value::Integer(value), Value::Conditional { origin, cases }) => {
                            Some((origin, cases, *value))
                        }
                        (Value::Conditional { origin, cases }, Value::Truth(value))
                        | (Value::Truth(value), Value::Conditional { origin, cases }) => {
                            Some((origin, cases, u64::from(*value)))
                        }
                        _ => None,
                    };
                    if let Some((origin, cases, value)) = selection {
                        return (
                            Value::Conditional {
                                origin: origin.clone(),
                                cases: cases
                                    .iter()
                                    .map(|case| ReturnCase {
                                        result: u64::from(
                                            (case.result == value)
                                                == (*operation == BinOp::Eq),
                                        ),
                                        memory: case.memory.clone(),
                                    })
                                    .collect(),
                            },
                            false,
                        );
                    }
                }
                if matches!(operation, BinOp::Eq | BinOp::Ne)
                    && let Some(equal) = lhs.pointer_equal(&rhs)
                {
                    return (
                        Value::Truth(equal == (*operation == BinOp::Eq)),
                        false,
                    );
                }
                if let (Value::Index(left), Value::Index(right)) = (&lhs, &rhs)
                    && matches!(operation, BinOp::Add | BinOp::AddUnchecked | BinOp::AddWithOverflow)
                    && matches!(monomorphize(tcx, instance,
                        operands.0.ty(&self.analysis.body.local_decls, tcx)).kind(), ty::Uint(_))
                    && let Some(sum) = left.sum(right)
                {
                    let value = Value::Index(sum);
                    return (if *operation == BinOp::AddWithOverflow {
                        Value::Fields(vec![value, Value::Truth(false)])
                    } else { value }, false);
                }
                if let (Value::Index(left), Value::Index(right)) = (&lhs, &rhs)
                    && (matches!(monomorphize(tcx, instance,
                        operands.0.ty(&self.analysis.body.local_decls, tcx)).kind(), ty::Uint(_))
                        || left.scalar.smin() >= 0 && right.scalar.smin() >= 0)
                    && let Some(distance) = left.distance(right)
                {
                    let value = match operation {
                        BinOp::Sub | BinOp::SubUnchecked => {
                            Some(Value::Integer(distance))
                        }
                        BinOp::SubWithOverflow => Some(Value::Fields(vec![
                            Value::Integer(distance),
                            Value::Truth(false),
                        ])),
                        BinOp::Eq => Some(Value::Truth(distance == 0)),
                        BinOp::Ne => Some(Value::Truth(distance != 0)),
                        BinOp::Ge => Some(Value::Truth(true)),
                        BinOp::Gt => Some(Value::Truth(distance != 0)),
                        BinOp::Le => Some(Value::Truth(distance == 0)),
                        BinOp::Lt => Some(Value::Truth(false)),
                        _ => None,
                    };
                    if let Some(value) = value {
                        return (value, false);
                    }
                }
                if matches!(operation, BinOp::Sub | BinOp::SubUnchecked | BinOp::SubWithOverflow) {
                    let difference = match (&lhs, &rhs) {
                        (Value::Index(left), Value::Index(right)) => left.subtract(right),
                        (Value::Signed(0), Value::Index(right)) => right.negated(),
                        _ => None,
                    };
                    if let Some(difference) = difference {
                        let value = Value::Index(difference);
                        return (if *operation == BinOp::SubWithOverflow {
                            Value::Fields(vec![value, Value::Truth(false)])
                        } else { value }, false);
                    }
                }
                if let (Value::Index(index), Value::Integer(delta)) =
                    (&lhs, &rhs)
                    && matches!(
                        operation,
                        BinOp::Add
                            | BinOp::AddUnchecked
                            | BinOp::AddWithOverflow
                            | BinOp::Sub
                            | BinOp::SubUnchecked
                            | BinOp::SubWithOverflow
                    )
                    && let Ok(delta) = i64::try_from(*delta)
                {
                    let subtract = matches!(
                        operation,
                        BinOp::Sub
                            | BinOp::SubUnchecked
                            | BinOp::SubWithOverflow
                    );
                    let next = index.shifted(if subtract {
                            -delta
                        } else {
                            delta
                        });
                    let value = Value::Index(next);
                    if matches!(
                        operation,
                        BinOp::AddWithOverflow | BinOp::SubWithOverflow
                    ) {
                        let ty = monomorphize(
                            tcx,
                            instance,
                            operands.0.ty(&self.analysis.body.local_decls, tcx),
                        );
                        if let Some(layout) = memory_layout(tcx, ty)
                            && matches!(ty.kind(), ty::Uint(_))
                        {
                            let limit = u64::MAX >> (64 - layout.bytes * 8);
                            let safe = if subtract {
                                index.scalar.umin() >= delta as u64
                            } else {
                                index
                                    .scalar
                                    .umax()
                                    .checked_add(delta as u64)
                                    .is_some_and(|sum| sum <= limit)
                            };
                            return (
                                Value::Fields(vec![
                                    value,
                                    if safe {
                                        Value::Truth(false)
                                    } else {
                                        Value::Unknown
                                    },
                                ]),
                                false,
                            );
                        }
                    } else {
                        return (value, false);
                    }
                }
                let index_bound = match (operation, &lhs, &rhs) {
                    (BinOp::Le, Value::Index(end), Value::Length(region))
                    | (BinOp::Ge, Value::Length(region), Value::Index(end)) => {
                        Some((end, region, true))
                    }
                    (BinOp::Gt, Value::Index(end), Value::Length(region))
                    | (BinOp::Lt, Value::Length(region), Value::Index(end)) => {
                        Some((end, region, false))
                    }
                    _ => None,
                };
                if let Some((end, region, expected)) = index_bound
                    && (matches!(monomorphize(tcx, instance,
                        operands.0.ty(&self.analysis.body.local_decls, tcx)).kind(), ty::Uint(_))
                        || end.scalar.smin() >= 0)
                    && region.offset == 0
                    && region.tail == 0
                    && region.exact_address
                    && region.valid_offset
                {
                    return (
                        Value::IndexBound {
                            end: end.clone(),
                            origin: region.origin.clone(),
                            element: region.element,
                            expected,
                        },
                        false,
                    );
                }
                if let (
                    BinOp::Offset,
                    Value::Region(region),
                    Value::Index(index),
                ) = (operation, &lhs, &rhs)
                    && region.element.size != 0
                    && region.representation == Representation::Pointer
                    && (index.scalar.smin() >= 0 || index.terms.iter().any(|(_, subtract)| *subtract))
                {
                    if !region.positions.is_empty() { return (Value::Unknown, false); }
                    let anchor = if let Some((previous, unit)) = &region.anchor {
                        (*unit == region.element.size)
                            .then(|| previous.offset_sum(index)).flatten()
                    } else {
                        (region.exact_address && region.valid_offset)
                            .then(|| index.clone())
                    };
                    let remaining = (index.scalar.smin() >= 0 && region.valid_offset && region.offset == 0
                        && region.tail == 0
                        && region.exact_address)
                        .then(|| {
                            region
                                .limits
                                .iter()
                                .filter(|(_, element)| {
                                    *element == region.element
                                })
                                .filter_map(|(limit, _)| limit.distance(index))
                                .filter_map(|count| {
                                    count.checked_mul(region.element.size)
                                })
                                .max()
                        })
                        .flatten();
                    let remaining = remaining.or_else(|| (index.scalar.smin() >= 0 && region.valid_offset).then(|| {
                        index
                            .scalar
                            .umax()
                            .checked_mul(region.element.size)
                            .and_then(|offset| {
                                region.minimum_bytes.checked_sub(offset)
                            })
                    }).flatten());
                    let remaining = remaining.or_else(|| {
                        // Moving back inside the known prefix of this same
                        // allocation adds that prefix to the readable suffix.
                        // Keep the variable displacement as the address anchor.
                        if !region.valid_offset || !region.exact_address
                            || region.anchor.is_some() || index.scalar.smax() > 0
                        { return None; }
                        let furthest = index.scalar.smin().unsigned_abs()
                            .checked_mul(region.element.size)?;
                        if furthest > region.offset { return None; }
                        let nearest = index.scalar.smax().unsigned_abs()
                            .checked_mul(region.element.size)?;
                        region.minimum_bytes.checked_add(nearest)
                    });
                    if let Some(minimum_bytes) = remaining {
                        return (
                            Value::Region(Region {
                                offset: if anchor.is_some() { region.offset } else { 0 },
                                minimum_bytes,
                                exact_bytes: None,
                                exact_address: false,
                                anchor: anchor.map(|index| (index, region.element.size)),
                                limits: Vec::new(),
                                alignment: region.address_alignment().min(
                                    1u64 << region
                                        .element
                                        .size
                                        .trailing_zeros(),
                                ),
                                cells: region.cells.clone(),
                                ..region.clone()
                            }),
                            true,
                        );
                    }
                    if let Some(anchor) = anchor {
                        // A wrapping pointer keeps its original allocation
                        // and displacement. A later scalar length condition
                        // can establish its readable extent.
                        return (Value::Region(Region {
                            minimum_bytes: 0,
                            exact_bytes: None,
                            valid_offset: false,
                            exact_address: false,
                            anchor: Some((anchor, region.element.size)),
                            alignment: region.address_alignment().min(
                                1u64 << region.element.size.trailing_zeros()),
                            ..region.clone()
                        }), false);
                    }
                }
                if let (Value::Region(left), Value::Region(right)) =
                    (&lhs, &rhs)
                    && left.same_base(right)
                    && left.valid_offset
                    && right.valid_offset
                    && left.representation == Representation::Pointer
                    && right.representation == Representation::Pointer
                {
                    let comparison = match operation {
                        BinOp::Eq => Some(left.offset == right.offset),
                        BinOp::Ne => Some(left.offset != right.offset),
                        BinOp::Lt => Some(left.offset < right.offset),
                        BinOp::Le => Some(left.offset <= right.offset),
                        BinOp::Gt => Some(left.offset > right.offset),
                        BinOp::Ge => Some(left.offset >= right.offset),
                        _ => None,
                    };
                    if let Some(value) = comparison {
                        return (Value::Truth(value), false);
                    }
                }
                if let (Value::Signed(lhs), Value::Signed(rhs)) = (&lhs, &rhs) {
                    let truth = match operation {
                        BinOp::Eq => Some(lhs == rhs),
                        BinOp::Ne => Some(lhs != rhs),
                        BinOp::Lt => Some(lhs < rhs),
                        BinOp::Le => Some(lhs <= rhs),
                        BinOp::Gt => Some(lhs > rhs),
                        BinOp::Ge => Some(lhs >= rhs),
                        _ => None,
                    };
                    if let Some(truth) = truth {
                        return (Value::Truth(truth), false);
                    }
                    let next = match operation {
                        BinOp::Add | BinOp::AddUnchecked => {
                            lhs.checked_add(*rhs)
                        }
                        BinOp::Sub | BinOp::SubUnchecked => {
                            lhs.checked_sub(*rhs)
                        }
                        _ => None,
                    };
                    let ty = monomorphize(
                        tcx,
                        instance,
                        operands.0.ty(&self.analysis.body.local_decls, tcx),
                    );
                    let next = next.zip(memory_layout(tcx, ty)).and_then(
                        |(value, layout)| {
                            let bits = layout.bytes.checked_mul(8)?;
                            if bits == 0 || bits > 64 {
                                return None;
                            }
                            let shift = 64 - bits;
                            (((value << shift) >> shift) == value)
                                .then_some(Value::Signed(value))
                        },
                    );
                    return (next.unwrap_or(Value::Unknown), false);
                }
                if matches!(operation, BinOp::Offset)
                    && matches!(lhs, Value::Address { .. })
                {
                    return (lhs, false);
                }
                if let (
                    BinOp::Offset,
                    Value::Region(mut region),
                    Value::Integer(offset),
                ) = (operation, lhs.clone(), rhs.clone())
                {
                    let Some(offset) = offset.checked_mul(region.element.size)
                    else {
                        return (Value::Unknown, false);
                    };
                    if region.representation != Representation::Pointer
                        || ((!region.valid_offset || offset > region.minimum_bytes)
                            && region.anchor.is_none())
                    {
                        return (Value::Unknown, false);
                    }
                    if region.last_position().and_then(|last| last.checked_add(offset)).is_none() {
                        return (Value::Unknown, false);
                    }
                    let Some(next_offset) = region.offset.checked_add(offset)
                    else {
                        return (Value::Unknown, false);
                    };
                    region.offset = next_offset;
                    region.valid_offset &= offset <= region.minimum_bytes;
                    region.minimum_bytes = region.minimum_bytes.saturating_sub(offset);
                    region.exact_bytes = region
                        .exact_bytes
                        .and_then(|length| length.checked_sub(offset));
                    let checked = region.valid_offset;
                    return (Value::Region(region), checked);
                }
                if let (Value::Length(region), Value::Integer(count)) =
                    (&lhs, &rhs)
                    && matches!(
                        operation,
                        BinOp::Sub
                            | BinOp::SubUnchecked
                            | BinOp::SubWithOverflow
                    )
                {
                    let bytes = count.checked_mul(region.element.size);
                    let shifted = bytes.and_then(|bytes| {
                        Some((
                            bytes,
                            region.offset.checked_add(bytes)?,
                            region
                                .offset
                                .checked_add(region.tail)?
                                .checked_add(bytes)?,
                        ))
                    });
                    let Some((bytes, offset, required)) = shifted else {
                        return (Value::Unknown, false);
                    };
                    let known =
                        region.valid_offset && bytes <= region.minimum_bytes;
                    let next = Value::Length(Region {
                        offset,
                        minimum_bytes: region
                            .minimum_bytes
                            .saturating_sub(bytes),
                        exact_bytes: region
                            .exact_bytes
                            .and_then(|size| size.checked_sub(bytes)),
                        valid_offset: known,
                        ..region.clone()
                    });
                    if *operation == BinOp::SubWithOverflow {
                        let overflow = if known {
                            Value::Truth(false)
                        } else if let Some(size) = region.exact_bytes {
                            Value::Truth(bytes > size)
                        } else {
                            Value::Bound {
                                minimum_bytes: required,
                                origin: region.origin.clone(),
                                expected: false,
                            }
                        };
                        return (Value::Fields(vec![next, overflow]), false);
                    }
                    return (if known { next } else { Value::Unknown }, false);
                }
                if let (Value::Length(left), Value::Length(right)) =
                    (&lhs, &rhs)
                    && left.origin == right.origin
                    && left.element == right.element
                    && left.exact_bytes.is_none()
                    && right.exact_bytes.is_none()
                    && left.valid_offset
                    && right.valid_offset
                    && left.exact_address
                    && right.exact_address
                    && let (Some(left), Some(right)) = (
                        left.offset.checked_add(left.tail),
                        right.offset.checked_add(right.tail),
                    )
                {
                    let comparison = match operation {
                        BinOp::Eq => Some(left == right),
                        BinOp::Ne => Some(left != right),
                        BinOp::Lt => Some(left > right),
                        BinOp::Le => Some(left >= right),
                        BinOp::Gt => Some(left < right),
                        BinOp::Ge => Some(left <= right),
                        _ => None,
                    };
                    if let Some(value) = comparison {
                        return (Value::Truth(value), false);
                    }
                }
                let exposed_bound = |value: &Value| match value {
                    Value::Exposed(_, exposure) if !exposure.sign_extended => {
                        Some(
                            u64::MAX
                                >> (64 - tcx.data_layout.pointer_size().bits()),
                        )
                    }
                    _ => None,
                };
                let bounded = match (&lhs, &rhs) {
                    (address, Value::Integer(constant))
                        if exposed_bound(address).is_some() =>
                    {
                        Some((
                            exposed_bound(address).unwrap(),
                            *constant,
                            false,
                        ))
                    }
                    (Value::Integer(constant), address)
                        if exposed_bound(address).is_some() =>
                    {
                        Some((exposed_bound(address).unwrap(), *constant, true))
                    }
                    _ => None,
                };
                if let Some((maximum, constant, reversed)) = bounded {
                    let operation = if reversed {
                        match operation {
                            BinOp::Lt => BinOp::Gt,
                            BinOp::Le => BinOp::Ge,
                            BinOp::Gt => BinOp::Lt,
                            BinOp::Ge => BinOp::Le,
                            other => *other,
                        }
                    } else {
                        *operation
                    };
                    let result = match operation {
                        BinOp::Le if constant >= maximum => Some(true),
                        BinOp::Lt if constant > maximum => Some(true),
                        BinOp::Gt if constant >= maximum => Some(false),
                        BinOp::Ge if constant > maximum => Some(false),
                        BinOp::Eq if constant > maximum => Some(false),
                        BinOp::Ne if constant > maximum => Some(true),
                        _ => None,
                    };
                    if let Some(value) = result {
                        return (Value::Truth(value), false);
                    }
                }
                if matches!(operation, BinOp::Offset)
                    && let (Value::Region(pointer), Value::Length(length)) = (&lhs, &rhs)
                    && pointer.representation == Representation::Pointer
                    && pointer.same_base(length)
                    && pointer.element == length.element
                    && pointer.offset == length.offset
                    && length.tail >= pointer.tail
                    && pointer.valid_offset && length.valid_offset
                    && pointer.exact_address && length.exact_address
                    && pointer.positions.is_empty() && length.positions.is_empty()
                {
                    return (Value::Address {
                        origin: pointer.origin.clone(),
                        writable: pointer.writable,
                        dirty: false,
                    }, true);
                }
                if matches!(operation, BinOp::Offset)
                    && let Value::Region(region) = &lhs
                {
                    return (
                        Value::Address {
                            origin: region.origin.clone(),
                            writable: region.writable,
                            dirty: false,
                        },
                        false,
                    );
                }
                let integer = |value: &Value| match value {
                    Value::Integer(value) => Some(*value),
                    Value::Length(region) => {
                        region.exact_bytes.and_then(|bytes| {
                            bytes.checked_div(region.element.size)
                        })
                    }
                    _ => None,
                };
                if let (Some(lhs), Some(rhs)) = (integer(&lhs), integer(&rhs)) {
                    if matches!(
                        operation,
                        BinOp::SubWithOverflow | BinOp::AddWithOverflow
                    ) {
                        let ty = monomorphize(
                            tcx,
                            instance,
                            operands.0.ty(&self.analysis.body.local_decls, tcx),
                        );
                        let Some(bits) = memory_layout(tcx, ty)
                            .map(|layout| layout.bytes * 8)
                        else {
                            return (Value::Unknown, false);
                        };
                        if bits > 64 || !matches!(ty.kind(), ty::Uint(_)) {
                            return (Value::Unknown, false);
                        }
                        let mask = u64::MAX >> (64 - bits);
                        let (result, overflow) =
                            if *operation == BinOp::SubWithOverflow {
                                (lhs.wrapping_sub(rhs) & mask, lhs < rhs)
                            } else {
                                (
                                    lhs.wrapping_add(rhs) & mask,
                                    u128::from(lhs) + u128::from(rhs)
                                        > u128::from(mask),
                                )
                            };
                        return (
                            Value::Fields(vec![
                                Value::Integer(result),
                                Value::Truth(overflow),
                            ]),
                            false,
                        );
                    }
                    if matches!(operation, BinOp::Sub | BinOp::SubUnchecked) {
                        return (
                            lhs.checked_sub(rhs)
                                .map_or(Value::Unknown, Value::Integer),
                            false,
                        );
                    }
                    if matches!(operation, BinOp::Add | BinOp::AddUnchecked) {
                        let ty = monomorphize(
                            tcx,
                            instance,
                            operands.0.ty(&self.analysis.body.local_decls, tcx),
                        );
                        let result = memory_layout(tcx, ty)
                            .filter(|layout| {
                                layout.bytes > 0 && layout.bytes <= 8
                            })
                            .and_then(|layout| {
                                lhs.checked_add(rhs).filter(|value| {
                                    *value
                                        <= (u64::MAX >> (64 - layout.bytes * 8))
                                })
                            });
                        return (
                            result.map_or(Value::Unknown, Value::Integer),
                            false,
                        );
                    }
                    let truth = match operation {
                        BinOp::Eq => lhs == rhs,
                        BinOp::Ne => lhs != rhs,
                        BinOp::Lt => lhs < rhs,
                        BinOp::Le => lhs <= rhs,
                        BinOp::Gt => lhs > rhs,
                        BinOp::Ge => lhs >= rhs,
                        _ => return (Value::Unknown, false),
                    };
                    return (Value::Truth(truth), false);
                }
                let bound = match (operation, lhs, rhs) {
                    (
                        BinOp::Le,
                        Value::Integer(minimum_bytes),
                        Value::Length(region),
                    )
                    | (
                        BinOp::Ge,
                        Value::Length(region),
                        Value::Integer(minimum_bytes),
                    ) => Some((minimum_bytes, region, true)),
                    (
                        BinOp::Lt,
                        Value::Integer(lower),
                        Value::Length(region),
                    )
                    | (
                        BinOp::Gt,
                        Value::Length(region),
                        Value::Integer(lower),
                    ) => lower
                        .checked_add(1)
                        .map(|minimum| (minimum, region, true)),
                    (
                        BinOp::Lt,
                        Value::Length(region),
                        Value::Integer(minimum),
                    )
                    | (
                        BinOp::Gt,
                        Value::Integer(minimum),
                        Value::Length(region),
                    ) => Some((minimum, region, false)),
                    (
                        BinOp::Le,
                        Value::Length(region),
                        Value::Integer(upper),
                    )
                    | (
                        BinOp::Ge,
                        Value::Integer(upper),
                        Value::Length(region),
                    ) => upper
                        .checked_add(1)
                        .map(|minimum| (minimum, region, false)),
                    (BinOp::Eq, Value::Length(region), Value::Integer(0))
                    | (BinOp::Eq, Value::Integer(0), Value::Length(region)) => {
                        Some((1, region, false))
                    }
                    (BinOp::Ne, Value::Length(region), Value::Integer(0))
                    | (BinOp::Ne, Value::Integer(0), Value::Length(region)) => {
                        Some((1, region, true))
                    }
                    _ => None,
                };
                let next = bound.map_or(
                    Value::Unknown,
                    |(minimum_bytes, region, expected)| {
                        let Some(minimum_bytes) =
                            minimum_bytes.checked_mul(region.element.size)
                        else {
                            return Value::Unknown;
                        };
                        // A bound on a truncated subslice leaves every other
                        // slice as it is. The whole argument allocation is the
                        // only origin whose open length grants additional
                        // readable bytes.
                        if minimum_bytes <= region.minimum_bytes {
                            return Value::Truth(expected);
                        }
                        if region.exact_bytes.is_none() {
                            region
                                .offset
                                .checked_add(region.tail)
                                .and_then(|prefix| {
                                    prefix.checked_add(minimum_bytes)
                                })
                                .map_or(Value::Unknown, |minimum_bytes| {
                                    Value::Bound {
                                        minimum_bytes,
                                        origin: region.origin,
                                        expected,
                                    }
                                })
                        } else {
                            Value::Unknown
                        }
                    },
                );
                (next, false)
            }
            Rvalue::UnaryOp(UnOp::Not, operand) => {
                match self.operand(operand) {
                    Value::Truth(value) => (Value::Truth(!value), false),
                    Value::NullCheck { origin, expected }
                        if monomorphize(tcx, instance, operand.ty(&self.analysis.body.local_decls, tcx)).is_bool() =>
                        (Value::NullCheck { origin, expected: !expected }, false),
                    // A bitwise complement keeps the current scalar cell's
                    // identity and call scope through a value-preserving
                    // register operation. Sum terms describe the old value.
                    Value::Index(index) => (Value::Index(Index {
                        scalar: index.scalar.not(),
                        scope: index.scope,
                        terms: Vec::new(),
                    }), false),
                    _ => (Value::Unknown, false),
                }
            }
            _ => (Value::Unknown, false),
        }
    }

    fn rewrite(&mut self, change: impl Fn(&Value) -> Option<Value>) {
        self.values.rewrite(|value| {
            let next = value.rewrite(&change);
            (next != *value).then_some(next)
        });
    }

    fn projected_fields(value: &Value, path: &[u32]) -> Option<Value> {
        let Some((&field, rest)) = path.split_first() else { return Some(value.clone()); };
        match value {
            Value::Fields(fields) if field & 0x80000000 == 0 =>
                Self::projected_fields(fields.get(field as usize)?, rest),
            Value::Enum(variants) if field & 0x80000000 != 0 => {
                let selected = variants.iter().find(|variant|
                    variant.index.as_u32() == field & 0x7fffffff)?;
                Self::projected_fields(&Value::Fields(selected.fields.clone()), rest)
            }
            _ => None,
        }
    }

    fn projected_type(&self, mut ty: Ty<'tcx>, path: &[u32]) -> Option<Ty<'tcx>> {
        let tcx = self.analysis.tcx;
        let mut selected = None;
        for &field in path {
            ty = monomorphize(tcx, self.analysis.instance, ty);
            if field & 0x80000000 != 0 {
                let ty::Adt(definition, _) = ty.kind() else { return None; };
                let index = (field & 0x7fffffff) as usize;
                if !definition.is_enum() || definition.variants().raw.get(index).is_none() {
                    return None;
                }
                selected = Some(index);
                continue;
            }
            ty = match ty.kind() {
                ty::Tuple(fields) if selected.is_none() => fields.iter().nth(field as usize)?,
                ty::Adt(definition, arguments) => {
                    let variant = match selected.take() {
                        Some(index) => definition.variants().raw.get(index)?,
                        None if !definition.is_enum() => definition.non_enum_variant(),
                        _ => return None,
                    };
                    variant.fields.raw.get(field as usize)?.ty(tcx, arguments).skip_norm_wip()
                }
                _ => return None,
            };
        }
        selected.is_none().then(|| monomorphize(tcx, self.analysis.instance, ty))
    }

    fn replaced_fields(value: &Value, path: &[u32], next: &Value) -> Option<Value> {
        let Some((&field, rest)) = path.split_first() else { return Some(next.clone()); };
        match value {
            Value::Fields(fields) if field & 0x80000000 == 0 => {
                let mut fields = fields.clone();
                let held = fields.get_mut(field as usize)?;
                *held = Self::replaced_fields(held, rest, next)?;
                Some(Value::Fields(fields))
            }
            Value::Enum(variants) if field & 0x80000000 != 0 => {
                let mut variants = variants.clone();
                let selected = variants.iter_mut().find(|variant|
                    variant.index.as_u32() == field & 0x7fffffff)?;
                let Value::Fields(fields) = Self::replaced_fields(
                    &Value::Fields(selected.fields.clone()), rest, next)? else { return None; };
                selected.fields = fields;
                Some(Value::Enum(variants))
            }
            _ => None,
        }
    }

    fn store(&mut self, origin: &Origin, next: Value) {
        if origin.calls == self.calls
            && origin.path.is_empty()
            && !self.borrowed.contains(&origin.argument)
        {
            self.values.set(origin.argument.as_usize(), next);
            return;
        }
        self.rewrite(|value| match value {
            Value::Slot { origin: address, writable, value }
                if address.calls == origin.calls && address.argument == origin.argument
                    && origin.path.starts_with(&address.path) => {
                Self::replaced_fields(value, &origin.path[address.path.len()..], &next)
                    .map(|value| Value::Slot {
                        origin: address.clone(), writable: *writable, value: Box::new(value),
                    })
            },
            Value::Slot { origin: address, writable, .. }
                if address.calls == origin.calls && address.argument == origin.argument
                    && address.path.starts_with(&origin.path) => Some(Value::Slot {
                origin: address.clone(), writable: *writable,
                value: Box::new(Self::projected_fields(&next, &address.path[origin.path.len()..])
                    .unwrap_or(Value::Unknown)),
            }),
            Value::Region(region) if region.origin.calls == origin.calls
                && region.origin.argument == origin.argument
                && region.origin.path.starts_with(&origin.path) => {
                let next = Self::projected_fields(&next, &region.origin.path[origin.path.len()..])
                    .unwrap_or(Value::Unknown);
                Some(Value::Region(Region {
                    cells: match &next { Value::Storage { cells, .. } => cells.clone(), _ => Vec::new() },
                    initialized: matches!(&next, Value::Data(bytes)
                        | Value::Storage { bytes, initialized: true, .. }
                        if region.exact_bytes.is_some_and(|size| size <= *bytes)),
                    ..region.clone()
                }))
            },
            _ => None,
        });
        if origin.calls == self.calls {
            if let Some(next) = Self::replaced_fields(
                &self.values[origin.argument.as_usize()], &origin.path, &next)
            {
                self.values.set(origin.argument.as_usize(), next);
            }
        }
    }

    fn region_contents(&mut self, origin: &Origin, cells: &[Cell]) {
        if origin.calls.is_empty() && origin.path.first() == Some(&7) {
            // Shared static values can change outside this invocation. Their
            // address remains usable while stored numeric facts stay open.
            if cells.iter().any(|cell| cell.value.contains_address()) { self.open_addresses(); }
            return;
        }
        self.rewrite(|value| match value {
            Value::Region(region) if &region.origin == origin => {
                Some(Value::Region(Region {
                    cells: cells.to_vec(),
                    ..region.clone()
                }))
            }
            Value::Slot {
                origin: held,
                writable,
                value,
            } if held == origin => {
                let (bytes, initialized) = match **value {
                    Value::Storage {
                        bytes, initialized, ..
                    } => (bytes, initialized),
                    Value::Data(bytes) => (bytes, true),
                    _ => return None,
                };
                Some(Value::Slot {
                    origin: held.clone(),
                    writable: *writable,
                    value: Box::new(Value::Storage {
                        bytes,
                        initialized,
                        cells: cells.to_vec(),
                    }),
                })
            }
            _ => None,
        });
        if origin.calls == self.calls
            && let Some(ty) = self.projected_type(
                self.analysis.body.local_decls[origin.argument].ty, &origin.path)
            && let Some(held) = Self::projected_fields(
                &self.values[origin.argument.as_usize()], &origin.path)
        {
            if let Some(layout) = memory_layout(self.analysis.tcx, ty) {
                let initialized = match held
                {
                    Value::Storage { initialized, .. } => initialized,
                    Value::Data(bytes) => bytes >= layout.bytes,
                    Value::Fields(ref fields) => match ty.kind() {
                        ty::Array(_, count) => count.try_to_target_usize(self.analysis.tcx) == Some(fields.len() as u64)
                            && dense_scalar_bytes(self.analysis.tcx, ty) == Some(layout.bytes)
                            && fields.iter().all(Value::initialized_value),
                        _ => false,
                    },
                    ref value => value.initialized_value()
                        && dense_scalar_bytes(self.analysis.tcx, ty) == Some(layout.bytes),
                };
                // Writes through a byte view update the original aggregate
                // field, so a later fresh borrow sees the same current cells.
                self.store(
                    origin,
                    Value::Storage {
                        bytes: layout.bytes,
                        initialized,
                        cells: cells.to_vec(),
                    },
                );
                // A whole-allocation byte view aliases its projected fields.
                // Rebuild those cells from the updated aggregate so a live
                // parent pointer cannot retain the preceding scalar value.
                let mut parents = Vec::new();
                for count in 0..origin.path.len() {
                    let path = &origin.path[..count];
                    let Some(ty) = self.projected_type(
                        self.analysis.body.local_decls[origin.argument].ty, path)
                        else { continue; };
                    let Some(value) = Self::projected_fields(
                        &self.values[origin.argument.as_usize()], path)
                        else { continue; };
                    let cells = self.value_cells(&value, ty);
                    if cells.is_none() && value.contains_address() { self.open_addresses(); }
                    parents.push((Origin { path: path.to_vec(), ..origin.clone() },
                        cells, value.initialized_value()
                            && dense_scalar_bytes(self.analysis.tcx, ty).is_some()));
                }
                self.rewrite(|value| {
                    let Value::Region(region) = value else { return None; };
                    let (_, cells, initialized) = parents.iter()
                        .find(|(origin, _, _)| *origin == region.origin)?;
                    Some(Value::Region(Region {
                        cells: cells.clone().unwrap_or_else(|| region.cells.iter()
                            .filter(|cell| cell.value.contains_address())
                            .map(|cell| Cell { value: Box::new(Value::AddressBits {
                                bytes: cell.bytes, initialized: false,
                            }), ..cell.clone() }).collect()),
                        initialized: region.initialized && *initialized,
                        ..region.clone()
                    }))
                });
            }
        }
    }

    fn store_region(
        &mut self,
        region: &Region,
        bytes: u64,
        next: Option<(Value, Ty<'tcx>)>,
    ) {
        if bytes == 0 { return; }
        if !region.positions.is_empty() {
            let Some(positions) = region.finite_positions() else { self.open_all(); return; };
            let before = self.values.clone();
            let mut joined: Option<Locals<Value>> = None;
            for offset in positions {
                *self.values = before.clone();
                self.store_region(&region.at_position(offset), bytes, next.clone());
                if let Some(held) = &mut joined {
                    held.join_indexed(self.values, |index, left, right| {
                        let origin = Origin { argument: Local::from_usize(index), calls: self.calls.to_vec(),
                            path: vec![2, self.location.block.as_u32(), self.location.statement_index as u32] };
                        join_value(left, right, &origin, self.tracking)
                    });
                } else { joined = Some(self.values.clone()); }
            }
            *self.values = joined.unwrap_or(before);
            return;
        }
        fn uniform_byte(value: &Value, bytes: u64) -> Option<u8> {
            if bytes == 0 || bytes > 8 { return None; }
            let raw = match value {
                Value::Integer(value) => *value,
                Value::Signed(value) => *value as u64,
                Value::Index(index) => index.scalar.known()?,
                _ => return None,
            };
            let first = raw as u8;
            (0..bytes).all(|byte| (raw >> (byte * 8)) as u8 == first).then_some(first)
        }
        let fill = next.as_ref().and_then(|(value, ty)|
            self.integer_contents(value.clone(), *ty))
            .and_then(|value| uniform_byte(&value, bytes));
        let unchanged = |cell: &Cell| {
            let same = fill.is_some() && uniform_byte(&cell.value, cell.bytes) == fill;
            if same && fill != Some(0) {
                self.tracking.set(Tracking { scalar_rules: true, ..self.tracking.get() });
            }
            same && (self.analysis.runtime || fill == Some(0))
        };
        if !region.exact_address && region.anchor.is_none() {
            let cells: Vec<_> = region
                .cells
                .iter()
                .filter_map(|cell| {
                    if unchanged(cell) { return Some(cell.clone()); }
                    let (first, end) = self.address_range(cell)?;
                    Some(Cell {
                        offset: first,
                        bytes: end - first,
                        anchor: cell.anchor.clone(),
                        spill: cell.spill.join(Spill::Scalar),
                        value: Box::new(Value::AddressBits {
                            bytes: end - first,
                            initialized: false,
                        }),
                    })
                })
                .collect();
            if next
                .as_ref()
                .is_some_and(|(value, _)| value.contains_address())
            {
                self.open_addresses();
            }
            self.region_contents(&region.origin, &cells);
            return;
        }
        let Some(end) = region.offset.checked_add(bytes) else {
            self.open_all();
            return;
        };
        let scalar_write = next.as_ref().and_then(|(value, ty)|
            self.integer_contents(value.clone(), *ty))
            .is_some_and(|value| value.initialized_value() && !value.contains_address());
        if next.as_ref().is_some_and(|(value, ty)| {
            value.contains_address()
                && self.integer_contents(value.clone(), *ty).is_none()
        }) {
            self.open_addresses();
        }
        let mut cells: Vec<Cell> = Vec::new();
        for cell in &region.cells {
            if unchanged(cell) {
                cells.push(cell.clone());
                continue;
            }
            if !same_anchor(&cell.anchor, &region.anchor) {
                if cell.value.address_bits().is_some() {
                    cells.push(Cell {
                        spill: cell.spill.join(Spill::Scalar),
                        value: Box::new(Value::AddressBits {
                            bytes: cell.bytes,
                            initialized: false,
                        }),
                        ..cell.clone()
                    });
                }
                continue;
            }
            let Some(last) = cell.offset.checked_add(cell.bytes) else {
                self.open_addresses();
                continue;
            };
            if last <= region.offset || cell.offset >= end {
                cells.push(cell.clone());
            } else if !self.analysis.runtime
                && region.origin.path.is_empty() && cell.spill == Spill::Pointer
                && cell.bytes == 8 && cell.offset % 8 == 0 && scalar_write
                && cell.value.initialized_value()
                && end.min(last) - region.offset.max(cell.offset) < cell.bytes
            {
                // A definite partial scalar store destroys the kernel's
                // pointer-spill type for this whole eight-byte stack slot.
                // The execution model still carries the untouched address
                // bits. Unknown aliases keep their possible-pointer cells.
                self.tracking.set(Tracking { scalar_rules: true, ..self.tracking.get() });
                for (first, last) in [
                    (cell.offset, last.min(region.offset)),
                    (cell.offset.max(end), last),
                ] {
                    if first < last {
                        cells.push(Cell {
                            offset: first,
                            bytes: last - first,
                            anchor: cell.anchor.clone(),
                            spill: Spill::Scalar,
                            value: Box::new(Value::Data(last - first)),
                        });
                    }
                }
            } else if let Some((first, last)) = self.address_range(cell) {
                for (first, last) in
                    [(first, last.min(region.offset)), (first.max(end), last)]
                {
                    if first < last {
                        cells.push(Cell {
                            offset: first,
                            bytes: last - first,
                            anchor: cell.anchor.clone(),
                            spill: Spill::Scalar,
                            value: Box::new(Value::AddressBits {
                                bytes: last - first,
                                initialized: cell.value.initialized_value(),
                            }),
                        });
                    }
                }
            } else if cell.value.initialized_value() {
                for (first, last) in [
                    (cell.offset, last.min(region.offset)),
                    (cell.offset.max(end), last),
                ] {
                    if first < last {
                        cells.push(Cell {
                            offset: first,
                            bytes: last - first,
                            anchor: cell.anchor.clone(),
                            spill: Spill::Scalar,
                            value: Box::new(Value::Data(last - first)),
                        });
                    }
                }
            }
        }
        if let Some(value) =
            next.and_then(|(value, ty)| self.integer_contents(value, ty))
        {
            if value.address_bits().is_some() {
                self.tracking.set(Tracking {
                    spilled: true,
                    ..self.tracking.get()
                });
            }
            // Nested values retain their allocation identity and permission;
            // stored snapshots of their contents stay open after a reload.
            let value = value.rewrite(&|value| match value {
                Value::Region(region) => {
                    Some(Value::Region(Region {
                        cells: region.cells.iter().map(|cell| Cell {
                            value: Box::new(if cell.value.contains_address() {
                                Value::AddressBits {
                                    bytes: cell.bytes, initialized: cell.value.initialized_value(),
                                }
                            } else if cell.value.initialized_value() { Value::Data(cell.bytes) }
                            else { Value::Unknown }),
                            ..cell.clone()
                        }).collect(),
                        ..region.clone()
                    }))
                }
                Value::Storage {
                    bytes,
                    initialized,
                    cells,
                } => {
                    Some(Value::Storage {
                        bytes: *bytes,
                        initialized: *initialized,
                        cells: cells.iter().map(|cell| Cell {
                            value: Box::new(if cell.value.contains_address() {
                                Value::AddressBits {
                                    bytes: cell.bytes, initialized: cell.value.initialized_value(),
                                }
                            } else if cell.value.initialized_value() { Value::Data(cell.bytes) }
                            else { Value::Unknown }),
                            ..cell.clone()
                        }).collect(),
                    })
                }
                _ => None,
            });
            // Preserved uniform bytes already describe this write when they
            // cover its whole interval. A second overlapping cell would hide
            // the same known value from a subsequent narrow read.
            let covered = fill.is_some() && cells.iter().fold(region.offset, |cursor, cell| {
                if same_anchor(&cell.anchor, &region.anchor)
                    && uniform_byte(&cell.value, cell.bytes) == fill
                    && cell.offset <= cursor
                {
                    cursor.max(cell.offset.saturating_add(cell.bytes))
                } else { cursor }
            }) >= end;
            if !covered && cells.len() < 64 {
                cells.push(Cell {
                    offset: region.offset,
                    bytes,
                    anchor: region.anchor.clone(),
                    spill: match value {
                        Value::Exposed(..) => Spill::Pointer,
                        Value::AddressBits { .. } => Spill::PossiblePointer,
                        _ => Spill::Scalar,
                    },
                    value: Box::new(value),
                });
            } else if !covered && value.contains_address() {
                self.open_addresses();
            }
        }
        cells.sort_by_key(|cell| cell.offset);
        self.region_contents(&region.origin, &cells);
    }

    fn bind_nullable(&mut self, value: Value, ty: Ty<'tcx>, origin: Origin) -> Value {
        let number = self.integer_contents(value.clone(), ty);
        let scalar = number.as_ref().unwrap_or(&value);
        let next = match scalar {
            Value::Nullable { value, .. } => Value::Nullable {
                origin: origin.clone(), value: value.clone(),
            },
            Value::Exposed(pointer, width) => match &**pointer {
                Value::Nullable { value, .. } => Value::Exposed(Box::new(Value::Nullable {
                    origin: origin.clone(), value: value.clone(),
                }), *width),
                _ => return value,
            },
            _ => return value,
        };
        // A new read or call result has its own selection. Reusing that MIR
        // location in a loop expires copies from its preceding visit; their
        // initialized address bits remain, with open correlation.
        let bytes = self.analysis.tcx.data_layout.pointer_size().bytes();
        self.rewrite(|value| match value {
            Value::Nullable { origin: held, .. } if *held == origin =>
                Some(Value::AddressBits { bytes, initialized: true }),
            Value::NullCheck { origin: held, .. } if *held == origin => Some(Value::Unknown),
            _ => None,
        });
        if number.is_some() { self.integer_value(next, ty).unwrap_or(Value::Unknown) }
        else { next }
    }

    fn write_return(&mut self, block: BasicBlock, destination: Place<'tcx>, next: Value) {
        let mut origin = self.local_origin(destination.local);
        origin.path = vec![5, block.as_u32()];
        // A repeated call creates a new result. Copies from its preceding
        // visit retain their scalar alternatives while the old memory
        // selection expires. Each new selection belongs to this call scope.
        self.rewrite(|value| match value {
            Value::Conditional { origin: held, cases } if *held == origin =>
                Some(Value::integers(cases.iter().map(|case| case.result).collect())),
            _ => None,
        });
        let next = match next {
            Value::Conditional { cases, .. } => Value::Conditional { origin, cases },
            value => value,
        };
        let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
            destination.ty(&self.analysis.body.local_decls, self.analysis.tcx).ty);
        let mut selection = self.local_origin(destination.local);
        selection.path = vec![11, block.as_u32()];
        let next = self.bind_nullable(next, ty, selection);
        self.write(destination, next);
    }

    fn write(&mut self, destination: Place<'tcx>, next: Value) -> bool {
        if destination.projection.is_empty() {
            self.store(&self.local_origin(destination.local), next);
            return false;
        }
        if let Some(Value::Slot {
            origin,
            writable: true,
            ..
        }) = self.address(destination)
        {
            self.store(&origin, next);
            return true;
        }
        if let Some(Value::Address {
            origin,
            writable: true,
            ..
        }) = self.address(destination)
        {
            self.store(&origin, Value::Unknown);
            self.rewrite(|value| match value {
                Value::Address {
                    origin: address,
                    writable,
                    ..
                } if *address == origin => Some(Value::Address {
                    origin: address.clone(),
                    writable: *writable,
                    dirty: true,
                }),
                _ => None,
            });
            return false;
        }
        if let Some(Value::Region(region)) = self.address(destination)
            && region.representation == Representation::Pointer
            && region.writable
            && region.permits_element()
            && super::integer_bytes(
                self.analysis.tcx,
                monomorphize(
                    self.analysis.tcx,
                    self.analysis.instance,
                    destination
                        .ty(&self.analysis.body.local_decls, self.analysis.tcx)
                        .ty,
                ),
            )
        {
            let ty = monomorphize(
                self.analysis.tcx,
                self.analysis.instance,
                destination
                    .ty(&self.analysis.body.local_decls, self.analysis.tcx)
                    .ty,
            );
            self.store_region(&region, region.element.size, Some((next, ty)));
            return true;
        }
        // An unmodelled store can change a pointer held by another local.
        self.open_all();
        false
    }

    fn loaded_cell(&self, region: &Region, cell: &Cell) -> Value {
        // Scalar register spills retain precision at an eight-byte slot
        // boundary. Ordinary nonzero stack bytes have an open kernel range.
        if region.origin.path.is_empty() && cell.bytes < 8
            && cell.offset % 8 != 0 && !cell.value.contains_address()
            && cell.value.initialized_value()
            && !match &*cell.value {
                Value::Integer(0) | Value::Signed(0) => true,
                Value::Index(index) => index.scalar.known() == Some(0),
                _ => false,
            }
        {
            self.tracking.set(Tracking { scalar_rules: true, ..self.tracking.get() });
            if !self.analysis.runtime {
                return Value::Index(Index {
                    scalar: super::bounds::Scalar::top((cell.bytes * 8) as u32),
                    scope: self.calls.to_vec(),
                    terms: Vec::new(),
                });
            }
        }
        if let Value::Exposed(value, exposure) = &*cell.value
            && exposure.bytes >= self.analysis.tcx.data_layout.pointer_size().bytes()
        {
            let refresh = |value: &Value| match value {
                Value::Region(held) if held.origin == region.origin => Some(Value::Region(Region {
                    cells: region.cells.clone(), initialized: held.initialized && region.initialized,
                    ..held.clone()
                })),
                _ => None,
            };
            let pointer = match &**value {
                Value::Nullable { origin, value } => refresh(value).map(|value| Value::Nullable {
                    origin: origin.clone(), value: Box::new(value),
                }),
                value => refresh(value),
            };
            if let Some(pointer) = pointer { return Value::Exposed(Box::new(pointer), *exposure); }
        }
        (*cell.value).clone()
    }

    fn copy_spill_fault(&self, source: &Region, target: &Region, bytes: u64)
        -> Option<super::bounds::Held>
    {
        let mut possible = false;
        for cell in &source.cells {
            if cell.offset >= source.offset + bytes || cell.offset + cell.bytes <= source.offset {
                continue;
            }
            if source.origin.path.is_empty() && cell.spill != Spill::Scalar
                && (cell.bytes != 8 || source.offset > cell.offset
                    || source.offset + bytes < cell.offset + cell.bytes)
            {
                if cell.spill == Spill::Pointer {
                    return Some(super::bounds::Held::FillWidth(true));
                }
                possible = true;
            }
            if target.origin.path.is_empty() && target.origin.calls != self.calls
                && let Value::Exposed(value, _) = &*cell.value
                && matches!(&**value, Value::Region(Region { origin, .. })
                    | Value::Slot { origin, .. } | Value::Address { origin, .. }
                    if origin.path.is_empty())
            {
                return Some(super::bounds::Held::CallerFrameSpill);
            }
        }
        possible.then_some(super::bounds::Held::FillWidth(false))
    }

    fn copy_access(
        &self,
        copy: &rustc_middle::mir::CopyNonOverlapping<'tcx>,
    ) -> Option<(Region, Region, u64)> {
        let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
            copy.src.ty(&self.analysis.body.local_decls, self.analysis.tcx));
        let element = self.element(ty.builtin_deref(true)?)?;
        let count = match self.operand(&copy.count) {
            Value::Integer(count) => count,
            Value::Length(length) => {
                let bytes = length.exact_bytes?;
                let count = bytes.checked_div(length.element.size)?;
                (count.checked_mul(length.element.size)? == bytes)
                    .then_some(count)?
            }
            _ => return None,
        };
        let bytes = element.size.checked_mul(count)?;
        let (Value::Region(source), Value::Region(target)) =
            (self.operand(&copy.src), self.operand(&copy.dst)) else { return None };
        if !target.writable || [&source, &target].iter().any(|region| {
            region.representation != Representation::Pointer || !region.exact_address
                || !region.valid_offset || region.minimum_bytes < bytes
                || region.address_alignment() < element.align
                || region.cells.iter().any(|cell| cell.anchor.is_some())
        }) { return None }
        let source_end = source.offset.checked_add(bytes)?;
        let target_end = target.offset.checked_add(bytes)?;
        let separate = bytes == 0 || if source.origin == target.origin {
            source_end <= target.offset || target_end <= source.offset
        } else {
            // Distinct pointers passed as inputs can alias. A separately named
            // local allocation establishes disjoint storage, apart from its
            // own field views which retain the same local and call identity.
            (source.origin.path.is_empty() || target.origin.path.is_empty())
                && (source.origin.calls != target.origin.calls
                    || source.origin.argument != target.origin.argument)
        };
        separate.then_some((source, target, bytes))
    }

    fn clipped_cell(&self, cell: &Cell, first: u64, end: u64) -> Option<Cell> {
        let last = cell.offset.checked_add(cell.bytes)?;
        let first = first.max(cell.offset);
        let end = end.min(last);
        if first >= end { return None }
        if first == cell.offset && end == last { return Some(cell.clone()) }
        let bytes = end - first;
        let from = if self.analysis.tcx.data_layout.endian == rustc_abi::Endian::Little {
            first - cell.offset
        } else { last - end };
        let value = match &*cell.value {
            Value::Integer(_) | Value::Signed(_) if cell.bytes <= 8 => {
                let raw = match *cell.value { Value::Integer(value) => value, Value::Signed(value) => value as u64, _ => unreachable!() };
                Value::Integer((raw >> (from * 8)) & (u64::MAX >> (64 - bytes * 8)))
            }
            Value::Integers(values) if cell.bytes <= 8 => Value::integers(values.iter()
                .map(|value| (value >> (from * 8)) & (u64::MAX >> (64 - bytes * 8)))
                .collect()),
            Value::Index(index) if cell.bytes <= 8 => Value::Index(Index {
                scalar: index.scalar.byte_slice(from, bytes), terms: Vec::new(), ..index.clone()
            }),
            value if value.contains_address() => Value::AddressBits {
                bytes, initialized: value.initialized_value(),
            },
            value if value.initialized_value() => Value::Data(bytes),
            _ => Value::Unknown,
        };
        Some(Cell { offset: first, bytes, anchor: None, spill: Spill::Scalar, value: Box::new(value) })
    }

    fn outside_cells(&self, cells: &[Cell], first: u64, end: u64) -> Vec<Cell> {
        cells.iter().flat_map(|cell| [
            self.clipped_cell(cell, 0, first),
            self.clipped_cell(cell, end, u64::MAX),
        ]).flatten().collect()
    }

    fn region_cells(&self, region: &Region, first: u64, end: u64) -> Vec<Cell> {
        let mut cells = if region.initialized && first < end {
            vec![Cell { offset: first, bytes: end - first, anchor: None,
                spill: Spill::Scalar, value: Box::new(Value::Data(end - first)) }]
        } else { Vec::new() };
        for cell in &region.cells {
            if let Some(cell) = self.clipped_cell(cell, first, end) {
                cells = self.outside_cells(&cells, cell.offset, cell.offset + cell.bytes);
                if !matches!(*cell.value, Value::Unknown) { cells.push(cell); }
            }
        }
        cells.sort_by_key(|cell| cell.offset);
        cells
    }

    fn copy_memory(&mut self, source: &Region, target: &Region, bytes: u64) {
        if bytes == 0 { return }
        let Some(extent) = target.offset.checked_add(target.minimum_bytes)
            .and_then(|bytes| bytes.checked_add(target.tail)) else {
            self.open_all(); return;
        };
        let mut source = source.clone();
        source.cells = source.cells.iter().map(|cell| Cell {
            value: Box::new(self.loaded_cell(&source, cell)), ..cell.clone()
        }).collect();
        let mut copied = self.region_cells(&source, source.offset, source.offset + bytes);
        if copied.iter().any(|cell| cell.value.contains_address()) {
            self.tracking.set(Tracking { spilled: true, ..self.tracking.get() });
        }
        for cell in &mut copied { cell.offset = target.offset + (cell.offset - source.offset); }
        let mut cells = self.outside_cells(&self.region_cells(target, 0, extent),
            target.offset, target.offset + bytes);
        cells.extend(copied);
        if cells.len() > 128 { self.open_all(); self.open_addresses(); return }
        cells.sort_by_key(|cell| cell.offset);
        // The copied range keeps its own initialized pieces; other bytes keep
        // their prior pieces. No allocation-wide initialization flag survives
        // a copy from partly initialized storage.
        self.rewrite(|value| match value {
            Value::Region(region) if region.origin == target.origin => Some(Value::Region(Region {
                initialized: false, ..region.clone()
            })),
            Value::Slot { origin, writable, value } if *origin == target.origin => {
                let bytes = match &**value {
                    Value::Storage { bytes, .. } | Value::Data(bytes) => *bytes,
                    _ => return None,
                };
                Some(Value::Slot { origin: origin.clone(), writable: *writable,
                    value: Box::new(Value::Storage { bytes, initialized: false, cells: Vec::new() }) })
            }
            _ => None,
        });
        if target.origin.calls == self.calls && target.origin.path.is_empty()
            && let Some(layout) = memory_layout(self.analysis.tcx, monomorphize(
                self.analysis.tcx, self.analysis.instance,
                self.analysis.body.local_decls[target.origin.argument].ty))
        {
            self.values.set(target.origin.argument.as_usize(), Value::Storage {
                bytes: layout.bytes, initialized: false, cells: Vec::new(),
            });
        }
        self.region_contents(&target.origin, &cells);
    }

    fn null_diamond(&self, block: BasicBlock) -> Option<(Local, Local, Value)> {
        let body = self.analysis.body;
        let TerminatorKind::SwitchInt { discr, targets } = &body.basic_blocks[block].terminator().kind
            else { return None };
        let condition = discr.place()?.as_local()?;
        let Value::NullCheck { origin, expected } = self.operand(discr) else { return None };
        let branches = [targets.target_for_value(0), targets.target_for_value(1)];
        if branches[0] == branches[1] || branches.contains(&block) { return None; }
        let arm = |branch: BasicBlock| {
            if body.basic_blocks.predecessors()[branch].as_slice() != [block] { return None; }
            let data = &body.basic_blocks[branch];
            let [statement] = data.statements.as_slice() else { return None };
            let StatementKind::Assign(assignment) = &statement.kind else { return None };
            let local = assignment.0.as_local()?;
            if self.borrowed.contains(&local) { return None; }
            let Rvalue::Use(operand @ Operand::Constant(_), _) = &assignment.1 else { return None };
            let value = match self.operand(operand) {
                Value::Integer(value) if value <= 1 => value != 0,
                Value::Signed(value) if value == 0 || value == 1 => value != 0,
                Value::Truth(value) => value,
                _ => return None,
            };
            let TerminatorKind::Goto { target, .. } = data.terminator().kind else { return None };
            (target != block && !branches.contains(&target)).then_some((local, value, target))
        };
        let left = arm(branches[0])?;
        let right = arm(branches[1])?;
        if left.0 != right.0 || left.1 == right.1 || left.2 != right.2 { return None; }
        // This complete diamond only chooses a zero/one scalar. Keep the
        // incoming pointer and byte cells unchanged and represent the chosen
        // value by their existing null selection, through both outgoing edges.
        Some((condition, left.0, Value::NullCheck {
            origin, expected: if expected { right.1 } else { left.1 },
        }))
    }

    fn assign(&mut self, statement: &Statement<'tcx>) -> (bool, bool, bool) {
        match &statement.kind {
            StatementKind::Assign(assignment) => {
                let (destination, rvalue) = &**assignment;
                let (mut next, checked) = self.evaluate(rvalue);
                if let [source] = self.analysis.body.basic_blocks.predecessors()[self.location.block].as_slice()
                    && let Some((_, local, predicate)) = self.null_diamond(*source)
                    && destination.as_local() == Some(local)
                {
                    next = predicate;
                }
                if next == Value::Unknown {
                    let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
                        destination.ty(&self.analysis.body.local_decls, self.analysis.tcx).ty);
                    let operands = match rvalue {
                        Rvalue::BinaryOp(_, operands) => Some(vec![&operands.0, &operands.1]),
                        Rvalue::UnaryOp(_, operand) | Rvalue::Cast(CastKind::IntToInt, operand, _) =>
                            Some(vec![operand]),
                        _ => None,
                    };
                    if matches!(ty.kind(), ty::Int(_) | ty::Uint(_) | ty::Bool)
                        && let Some(operands) = operands
                        && operands.iter().all(|operand| {
                            let value = self.operand(operand);
                            value.initialized_value() && !value.contains_address()
                                && matches!(monomorphize(self.analysis.tcx, self.analysis.instance,
                                    operand.ty(&self.analysis.body.local_decls, self.analysis.tcx)).kind(),
                                    ty::Int(_) | ty::Uint(_) | ty::Bool)
                        })
                        && let Some(bytes) = dense_scalar_bytes(self.analysis.tcx, ty)
                    {
                        // Scalar operations produce initialized scalar bits
                        // from initialized scalar operands. Their arithmetic
                        // validity and control-flow assertions are read by
                        // the ordinary operation and numeric passes.
                        next = Value::Data(bytes);
                    }
                }
                if next == Value::Unknown {
                    let operands: Vec<_> = match rvalue {
                        Rvalue::Use(operand, _)
                        | Rvalue::Cast(_, operand, _)
                        | Rvalue::UnaryOp(_, operand)
                        | Rvalue::Repeat(operand, _)
                        | Rvalue::WrapUnsafeBinder(operand, _) => vec![operand],
                        Rvalue::BinaryOp(
                            BinOp::Eq
                            | BinOp::Ne
                            | BinOp::Lt
                            | BinOp::Le
                            | BinOp::Gt
                            | BinOp::Ge
                            | BinOp::Cmp,
                            _,
                        ) => Vec::new(),
                        Rvalue::BinaryOp(_, operands) => {
                            vec![&operands.0, &operands.1]
                        }
                        Rvalue::Aggregate(_, operands) => {
                            operands.iter().collect()
                        }
                        _ => Vec::new(),
                    };
                    if operands
                        .iter()
                        .any(|operand| self.operand(operand).contains_address())
                    {
                        self.open_addresses();
                    }
                }
                let initialized = match rvalue {
                    Rvalue::Use(operand, _) => self.read(operand).1,
                    Rvalue::CopyForDeref(place) => {
                        self.read(&Operand::Copy(*place)).1
                    }
                    _ => false,
                };
                let memory_read = match rvalue {
                    Rvalue::Use(operand, _) => operand.place().is_some_and(|place| place.is_indirect()),
                    Rvalue::CopyForDeref(place) => place.is_indirect(),
                    _ => false,
                };
                if memory_read {
                    let ty = monomorphize(self.analysis.tcx, self.analysis.instance,
                        destination.ty(&self.analysis.body.local_decls, self.analysis.tcx).ty);
                    let mut selection = self.local_origin(destination.local);
                    selection.path = vec![10, self.location.block.as_u32(), self.location.statement_index as u32];
                    next = self.bind_nullable(next, ty, selection);
                }
                let written = self.write(*destination, next);
                (checked, written, initialized)
            }
            StatementKind::StorageLive(local)
            | StatementKind::StorageDead(local) => {
                if self.borrowed.contains(local) {
                    let origin = self.local_origin(*local);
                    self.rewrite(|value| matches!(value, Value::Slot { origin: held, .. } | Value::Region(Region { origin: held, .. }) if *held == origin).then_some(Value::Unknown));
                }
                self.values.set(local.as_usize(), Value::Unknown);
                (false, false, false)
            }
            StatementKind::Intrinsic(intrinsic) => {
                match &**intrinsic {
                    rustc_middle::mir::NonDivergingIntrinsic::CopyNonOverlapping(copy) => {
                        if let Some((source, target, bytes)) = self.copy_access(copy) {
                            self.copy_memory(&source, &target, bytes);
                        } else {
                            self.open_all();
                        }
                    }
                    rustc_middle::mir::NonDivergingIntrinsic::Assume(_) => {},
                }
                (false, false, false)
            }
            StatementKind::SetDiscriminant { place, .. } => {
                self.write(**place, Value::Unknown);
                (false, false, false)
            }
            _ => (false, false, false),
        }
    }

    fn evaluate_callee(
        &self,
        block: BasicBlock,
        instance: Instance<'tcx>,
        arguments: &Arguments,
    ) -> Option<Evaluation> {
        let tcx = self.analysis.tcx;
        if self.calls.len() >= 32
            || self.calls.iter().any(|call| call.caller == instance.def_id())
        {
            return None;
        }
        let mut calls = self.calls.to_vec();
        calls.push(Invocation { block, caller: self.analysis.instance.def_id() });
            let key = (block, instance, arguments.clone());
            let cached = self.cache.borrow().get(&key).cloned();
            Some(if let Some(cached) = cached {
                cached
            } else {
                let body = tcx.instance_mir(instance.def);
                let used = super::used_arguments(body);
                let mut retained = arguments.clone();
                retained.retain_used(&used);
                let summary_key = (instance, retained);
                let summary =
                    self.summaries.borrow().get(&summary_key).cloned();
                let mut evaluated = summary.unwrap_or_else(|| {
                    let evaluated = evaluate(
                        Analysis {
                            runtime: self.analysis.runtime,
                            arguments: Some(arguments),
                            scalars: None,
                            numeric: None,
                            body,
                            instance,
                            tcx,
                        },
                        &calls,
                        self.summaries,
                    );
                    if !evaluated.returned.depends_on_call(&calls)
                        && evaluated.arguments.iter().zip(&used).all(
                            |(value, used)| {
                                !used || !value.depends_on_call(&calls)
                            },
                        )
                    {
                        let mut summary = evaluated.clone();
                        summary.witness = Witness::default();
                        for (value, used) in
                            summary.arguments.iter_mut().zip(&used)
                        {
                            if !used {
                                *value = Value::Unknown;
                            }
                        }
                        self.summaries
                            .borrow_mut()
                            .insert(summary_key, summary);
                    }
                    evaluated
                });
                evaluated.witness = Witness::default();
                evaluated.used = used.clone();
                for ((value, before), used) in evaluated
                    .arguments
                    .iter_mut()
                    .zip(&arguments.values)
                    .zip(&used)
                {
                    if !used {
                        *value = before.clone();
                    }
                }
                if let Value::Conditional { cases, .. } = &mut evaluated.returned {
                    // An unused input contributes no memory effect. A used
                    // alias applies its actual writes to the same allocation;
                    // restoring the unused input's old cells would erase them.
                    for case in cases {
                        for (value, used) in case.memory.iter_mut().zip(&used)
                        {
                            if !used { *value = Value::Unknown; }
                        }
                    }
                }
                self.cache.borrow_mut().insert(key, evaluated.clone());
                evaluated
            })
    }

    fn call(&mut self, block: BasicBlock) -> Option<Arguments> {
        self.location = self.analysis.body.terminator_loc(block);
        let tcx = self.analysis.tcx;
        let TerminatorKind::Call {
            func,
            args,
            destination,
            target: Some(_),
            ..
        } = &self.analysis.body.basic_blocks[block].terminator().kind
        else {
            return None;
        };
        let arguments = Arguments {
            values: args
                .iter()
                .map(|argument| self.operand(&argument.node))
                .collect(),
        };
        if let Some((callback, evaluated)) = self.loop_evaluation(block, &arguments) {
            if callback.complete && let Some(evaluated) = evaluated {
                self.tracking.set(Tracking {
                    spilled: self.tracking.get().spilled || evaluated.tracking.spilled,
                    incomplete: self.tracking.get().incomplete || evaluated.tracking.incomplete,
                    scalar_rules: self.tracking.get().scalar_rules || evaluated.tracking.scalar_rules,
                });
                if evaluated.used[2] {
                    self.apply_effect(&arguments.values[2], &evaluated.arguments[2]);
                }
                self.write_return(block, *destination, evaluated.returned);
            } else {
                self.open_all();
                self.open_addresses();
                self.write(*destination, Value::Unknown);
            }
            return Some(arguments);
        }
        if let Some((definition, generic_args)) = func.const_fn_def()
            && tcx.intrinsic(definition).is_some_and(|intrinsic|
                intrinsic.name.as_str() == "integer_min")
            && matches!(monomorphize(tcx, self.analysis.instance, generic_args.type_at(0)).kind(),
                ty::Uint(ty::UintTy::Usize))
            && arguments.values.iter().all(|value| !value.contains_address())
            && let Some(length) = arguments.values.iter().find_map(|value| match value {
                Value::Length(length) if length.valid_offset && length.exact_address
                    && length.anchor.is_none() && length.positions.is_empty() => Some(length.clone()),
                _ => None,
            })
        {
            self.write(*destination, Value::UpperLength {
                value: Box::new(Value::Data(tcx.data_layout.pointer_size().bytes())), length,
            });
            return Some(arguments);
        }
        if func.const_fn_def().is_some_and(|(definition, _)| {
            super::instructions::is_alu(tcx, definition)
                || super::instructions::is_input(tcx, definition)
        }) {
            // Numeric facts use the encoded transfer in bounds. Keeping the
            // portable result apart preserves oversized register-shift ranges.
            self.write(*destination, Value::Data(8));
            return Some(arguments);
        }
        if let Some((definition, generic_args)) = func.const_fn_def()
            && let Some(intrinsic) = tcx.intrinsic(definition)
            && matches!(intrinsic.name.as_str(), "atomic_load" | "atomic_store"
                | "atomic_xchg" | "atomic_cxchg" | "atomic_cxchgweak"
                | "atomic_xadd" | "atomic_xsub" | "atomic_and" | "atomic_or" | "atomic_xor")
            && let Some(pointer) = args.first().and_then(|argument| argument.node.place())
            && let Some(ty) = monomorphize(tcx, self.analysis.instance, generic_args).types().next()
            && matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
            && let Some(layout) = memory_layout(tcx, ty)
            && matches!(layout.bytes, 1 | 2 | 4 | 8)
        {
            let place = tcx.mk_place_deref(pointer);
            let origin = match arguments.values.first() {
                Some(Value::Region(region)) => Some(&region.origin),
                Some(Value::Slot { origin, .. }) => Some(origin),
                _ => None,
            };
            // An input Atomic/UnsafeCell or shared static can change outside
            // this invocation. Only a local allocation carries stored values
            // across atomic operations; ordinary access checks remain separate.
            let private = origin.is_some_and(|origin| {
                if origin.path.first() == Some(&7)
                    || !self.calls.starts_with(&origin.calls) { return false; }
                let owner = if origin.calls == self.calls {
                    self.analysis.body
                } else {
                    let caller = self.calls[origin.calls.len()].caller;
                    if !tcx.is_mir_available(caller) { return false; }
                    tcx.optimized_mir(caller)
                };
                origin.argument.as_usize() > owner.arg_count
            }) && !self.tracking.get().incomplete;
            let current = self.place(place);
            let open_value = |value: &Value| {
                if value.contains_address() {
                    Value::AddressBits { bytes: layout.bytes, initialized: value.initialized_value() }
                } else { Value::Data(layout.bytes) }
            };
            let old = if private { current } else { open_value(&current) };
            let name = intrinsic.name.as_str();
            let (answer, updated) = match name {
                "atomic_load" => (old, None),
                "atomic_store" => (Value::Fields(Vec::new()), arguments.values.get(1).cloned()),
                "atomic_xchg" => (old, arguments.values.get(1).cloned()),
                "atomic_xadd" | "atomic_xsub" | "atomic_and" | "atomic_or" | "atomic_xor" => {
                    use super::bounds::{Scalar, Value as Numeric};
                    use super::register::Alu;
                    let operand = arguments.values.get(1).unwrap_or(&Value::Unknown);
                    let initialized = old.initialized_value() && operand.initialized_value();
                    let address_bits = old.contains_address() || operand.contains_address();
                    let open = || if address_bits {
                        Value::AddressBits { bytes: layout.bytes, initialized }
                    } else if initialized { Value::Data(layout.bytes) }
                    else { Value::Unknown };
                    let writable = match self.address(place) {
                        Some(Value::Slot { writable, .. }) => writable,
                        Some(Value::Region(region)) => region.writable
                            && region.element.size == layout.bytes
                            && region.address_alignment() >= layout.align
                            && region.permits_element(),
                        _ => false,
                    };
                    let updated = if private && writable
                        && self.read(&Operand::Copy(place)).1 && initialized
                        && !operand.contains_address()
                    {
                        let bits = (layout.bytes * 8) as u32;
                        if old.contains_address() {
                            // READ/FETCH consumes the old register first. The
                            // kernel's WRITE(-1) then replaces a complete stack
                            // pointer spill with scalar bytes. Existing copies
                            // keep their pointer value and allocation identity.
                            if !self.analysis.runtime && layout.bytes == 8
                                && matches!(&old, Value::Exposed(_, exposure)
                                    if exposure.bytes == layout.bytes)
                            {
                                self.tracking.set(Tracking { scalar_rules: true,
                                    ..self.tracking.get() });
                                Value::Index(Index { scalar: Scalar::top(bits),
                                    scope: self.calls.to_vec(), terms: Vec::new() })
                            } else { open() }
                        } else {
                            let scalar = |value: &Value| match self.scalar_fact(value, ty) {
                                Some(Numeric::Scalar(value)) => value,
                                _ => Scalar::top(bits),
                            };
                            let operation = match name {
                                "atomic_xadd" => Alu::Add,
                                "atomic_xsub" => Alu::Sub,
                                "atomic_and" => Alu::And,
                                "atomic_or" => Alu::Or,
                                _ => Alu::Xor,
                            };
                            Value::Index(Index { scalar: scalar(&old).alu(operation, scalar(operand)),
                                scope: self.calls.to_vec(), terms: Vec::new() })
                        }
                    } else { open() };
                    (old, Some(updated))
                }
                _ => {
                    let expected = arguments.values.get(1).unwrap_or(&Value::Unknown);
                    let replacement = arguments.values.get(2).cloned().unwrap_or(Value::Unknown);
                    let success = match old.register_equal(expected) {
                        Some(false) => Some(false),
                        Some(true) if name == "atomic_cxchg" => Some(true),
                        _ => None,
                    };
                    let updated = match success {
                        Some(true) => replacement,
                        Some(false) => old.clone(),
                        None => old.clone().meet(replacement, &self.local_origin(destination.local)),
                    };
                    (Value::Fields(vec![old, success.map_or(Value::Data(1), Value::Truth)]), Some(updated))
                }
            };
            if let Some(updated) = updated {
                self.write(place, if private { updated } else { open_value(&updated) });
            }
            self.write(*destination, answer);
            return Some(arguments);
        }
        if func.const_fn_def().is_some_and(|(definition, _)| {
            tcx.is_intrinsic(definition, sym::volatile_load)
        }) {
            // The load consumes its pointee and preserves the other memory
            // arguments. Volatile storage may supply any value; its access
            // extent, alignment and initialized bytes are checked separately.
            self.write(*destination, Value::Unknown);
            return Some(arguments);
        }
        if let Some((definition, generic_args)) = func.const_fn_def()
            && (tcx.is_intrinsic(definition, sym::write_via_move)
                || tcx.is_intrinsic(definition, sym::volatile_store))
            && let [pointer, value] = arguments.values.as_slice()
        {
            let ty = monomorphize(
                tcx,
                self.analysis.instance,
                generic_args.type_at(0),
            );
            match pointer {
                Value::Slot {
                    origin,
                    writable: true,
                    ..
                } => self.store(origin, value.clone()),
                Value::Region(region)
                    if region.writable
                        && region.permits_element()
                        && self.element(ty) == Some(region.element)
                        && super::integer_bytes(tcx, ty) =>
                {
                    self.store_region(
                        region,
                        region.element.size,
                        Some((value.clone(), ty)),
                    );
                }
                Value::Address {
                    origin,
                    writable: true,
                    ..
                } => {
                    self.store(origin, Value::Unknown);
                    self.rewrite(|value| match value {
                        Value::Address {
                            origin: address,
                            writable,
                            ..
                        } if address == origin => Some(Value::Address {
                            origin: address.clone(),
                            writable: *writable,
                            dirty: true,
                        }),
                        _ => None,
                    });
                }
                _ => self.open_all(),
            }
            self.write(*destination, Value::Fields(Vec::new()));
            return Some(arguments);
        }
        if let Some((definition, _)) = func.const_fn_def()
            && tcx.is_intrinsic(definition, sym::ptr_guaranteed_cmp)
            && let [left, right] = arguments.values.as_slice()
            && let Some(equal) = left.pointer_equal(right)
        {
            self.write(*destination, Value::Integer(u64::from(equal)));
            return Some(arguments);
        }
        if let Some((definition, generic_args)) = func.const_fn_def()
            && (tcx.is_intrinsic(definition, sym::ptr_offset_from)
                || tcx.is_intrinsic(definition, sym::ptr_offset_from_unsigned))
            && let Some(element) =
                monomorphize(tcx, self.analysis.instance, generic_args)
                    .types()
                    .next()
            && let Some(layout) = memory_layout(tcx, element)
        {
            let unsigned =
                tcx.is_intrinsic(definition, sym::ptr_offset_from_unsigned);
            let value = arguments
                .pointer_distance(
                    layout.bytes,
                    tcx.data_layout.pointer_size().bits(),
                    unsigned,
                )
                .map_or(Value::Unknown, |distance| {
                    if unsigned {
                        Value::Integer(distance as u64)
                    } else {
                        Value::Signed(distance)
                    }
                });
            self.write(*destination, value);
            return Some(arguments);
        }
        if func.const_fn_def().is_some_and(|(definition, _)| {
            tcx.is_intrinsic(definition, sym::cold_path)
        }) {
            self.write(*destination, Value::Fields(Vec::new()));
            return Some(arguments);
        }
        if func.const_fn_def().is_some_and(|(definition, _)| {
            tcx.is_intrinsic(definition, sym::is_val_statically_known)
                || tcx.is_intrinsic(definition, sym::raw_eq)
        }) {
            self.write(*destination, Value::Data(1));
            return Some(arguments);
        }
        if let Some((bytes, _)) = self.bulk_write(block) {
            if let Some(Value::Region(region)) = arguments.values.first() {
                self.store_region(region, bytes, None);
            }
            self.write(*destination, Value::Fields(Vec::new()));
            return Some(arguments);
        }
        if func.const_fn_def().is_some_and(|(definition, _)| {
            tcx.is_intrinsic(definition, sym::arith_offset)
        }) && let [pointer, count] = arguments.values.as_slice()
        {
            let next = match (pointer, count) {
                (value @ Value::Nullable { .. }, Value::Integer(0) | Value::Signed(0)) => value.clone(),
                (value @ Value::Nullable { .. }, Value::Index(index))
                    if index.scalar.known() == Some(0) => value.clone(),
                (value @ Value::Address { .. }, _) => value.clone(),
                (
                    Value::Region(_),
                    Value::Index(_) | Value::Integer(_) | Value::Length(_) | Value::UpperLength { .. },
                ) => {
                    let offset = Rvalue::BinaryOp(
                        BinOp::Offset,
                        Box::new((args[0].node.clone(), args[1].node.clone())),
                    );
                    self.evaluate(&offset).0
                }
                (Value::Region(region), Value::Signed(offset))
                    if *offset >= 0 =>
                {
                    let Some(offset) =
                        (*offset as u64).checked_mul(region.element.size)
                    else {
                        self.write(*destination, Value::Unknown);
                        return Some(arguments);
                    };
                    region.last_position().and_then(|last| last.checked_add(offset))
                        .and_then(|_| region.offset.checked_add(offset)).map_or(
                        Value::Unknown,
                        |next| {
                            Value::Region(Region {
                                offset: next,
                                minimum_bytes: region
                                    .minimum_bytes
                                    .saturating_sub(offset),
                                valid_offset: region.valid_offset
                                    && offset <= region.minimum_bytes,
                                exact_bytes: region.exact_bytes.and_then(
                                    |length| length.checked_sub(offset),
                                ),
                                ..region.clone()
                            })
                        },
                    )
                }
                (Value::Region(region), Value::Signed(offset))
                    if region.valid_offset && *offset < 0 =>
                {
                    let Some(step) =
                        offset.unsigned_abs().checked_mul(region.element.size)
                    else {
                        self.write(*destination, Value::Unknown);
                        return Some(arguments);
                    };
                    region
                        .offset
                        .checked_sub(step)
                        .zip(region.minimum_bytes.checked_add(step))
                        .map_or(Value::Unknown, |(offset, minimum_bytes)| {
                            Value::Region(Region {
                                offset,
                                minimum_bytes,
                                exact_bytes: region.exact_bytes.and_then(
                                    |length| length.checked_add(step),
                                ),
                                ..region.clone()
                            })
                        })
                }
                (Value::Region(region), _) => Value::Address {
                    origin: region.origin.clone(),
                    writable: region.writable,
                    dirty: false,
                },
                _ => Value::Unknown,
            };
            self.write(*destination, next);
            return Some(arguments);
        }
        let mut evaluated_arguments = arguments.clone();
        let mut evaluated_operands = args.to_vec();
        let evaluated = if let Some((definition, generic_args)) =
            func.const_fn_def()
            && (arguments.values.is_empty()
                || arguments.values.iter()
                    .any(|value| !matches!(value, Value::Unknown)))
            && !self.calls.iter().any(|call| call.caller == definition)
            && tcx.intrinsic(definition).is_none()
            && let Ok(Some(instance)) = Instance::try_resolve(
                tcx,
                ty::TypingEnv::fully_monomorphized(),
                definition,
                monomorphize(tcx, self.analysis.instance, generic_args),
            )
            && !tcx.is_foreign_item(instance.def_id())
            && matches!(instance.def, ty::InstanceKind::Item(_))
            && let Some(mapping) =
                super::call_inputs(tcx, instance, definition, args.len())
            && let Some(operands) = super::call_operands(
                tcx,
                self.analysis.instance,
                self.analysis.body,
                args,
                &mapping,
            ) {
            evaluated_arguments = arguments.remap(&mapping);
            evaluated_operands = operands;
            self.evaluate_callee(block, instance, &evaluated_arguments)
        } else {
            None
        };
        let returned = if let Some(evaluated) = evaluated {
            self.tracking.set(Tracking {
                spilled: self.tracking.get().spilled
                    || evaluated.tracking.spilled,
                incomplete: self.tracking.get().incomplete
                    || evaluated.tracking.incomplete,
                scalar_rules: self.tracking.get().scalar_rules
                    || evaluated.tracking.scalar_rules,
            });
            for (((before, after), used), argument) in evaluated_arguments
                .values
                .iter()
                .zip(evaluated.arguments)
                .zip(evaluated.used)
                .zip(&evaluated_operands)
            {
                if !used { continue; }
                let ty = monomorphize(
                    tcx,
                    self.analysis.instance,
                    argument.node.ty(&self.analysis.body.local_decls, tcx),
                );
                if !super::hands_write_access(tcx, ty) {
                    continue;
                }
                self.apply_effect(before, &after);
            }
            evaluated.returned
        } else {
            if arguments.values.iter().any(Value::contains_address) {
                self.open_addresses();
            }
            if args.iter().any(|argument| {
                super::hands_write_access(
                    tcx,
                    monomorphize(
                        tcx,
                        self.analysis.instance,
                        argument.node.ty(&self.analysis.body.local_decls, tcx),
                    ),
                )
            }) {
                self.open_all();
            }
            Value::Unknown
        };
        // A new call result owns its null-selection identity. Earlier values
        // from a preceding visit to this call retain initialized bits while
        // their old correlation expires.
        if let Value::Nullable { origin, .. } = &returned {
            let bytes = tcx.data_layout.pointer_size().bytes();
            self.rewrite(|value| match value {
                Value::Nullable { origin: previous, .. } if previous == origin => Some(Value::Data(bytes)),
                Value::NullCheck { origin: previous, .. } if previous == origin => Some(Value::Unknown),
                _ => None,
            });
        }
        self.write_return(block, *destination, returned);
        Some(arguments)
    }

    fn loop_evaluation(
        &self,
        block: BasicBlock,
        arguments: &Arguments,
    ) -> Option<(Callback, Option<Evaluation>)> {
        let tcx = self.analysis.tcx;
        let TerminatorKind::Call { func, .. } =
            &self.analysis.body.basic_blocks[block].terminator().kind else { return None };
        let (definition, _) = func.const_fn_def()?;
        if !matches!(super::kernel::helper(tcx, definition),
            Some(super::kernel::Helper::Kernel(_, "loop", _))) { return None }
        let [count, Value::Function(function), context, flags] = arguments.values.as_slice()
            else { return None };
        let mut callback = Callback { function: *function, entries: Vec::new(), complete: false };
        let count = match count {
            Value::Integer(count) => *count,
            Value::Index(index) if !self.analysis.runtime => index.scalar.umax(),
            Value::Data(_) | Value::Unknown if !self.analysis.runtime => u64::MAX,
            _ => return Some((callback, None)),
        };
        if self.analysis.runtime && *flags != Value::Integer(0) {
            return Some((callback, None));
        }
        let callee = Instance::mono(tcx, *function);
        if tcx.is_foreign_item(*function) { return Some((callback, None)) }
        let uses_context = super::used_arguments(tcx.instance_mir(callee.def))
            .get(1).copied().unwrap_or(true);
        let mut current = Some(context.clone());
        // The Linux caller proceeds past the helper independently of each
        // callback frame pushed by push_callback_call, including count > 0.
        let mut exits = if self.analysis.runtime && count > 0 {
            Vec::new()
        } else { vec![ReturnCase { result: 0, memory: arguments.values.clone() }] };
        let mut tracking = Tracking::default();
        let mut origin = self.local_origin(rustc_middle::mir::RETURN_PLACE);
        origin.path = vec![6, block.as_u32()];
        let mut seen = FxHashSet::default();
        for index in 0..count {
            let Some(context) = current.take() else { break };
            if !self.analysis.runtime && !seen.insert(context.clone()) {
                // The same complete callback state covers every subsequent
                // visit. Caller bypass exits remain present independently.
                break;
            }
            if index >= 32 { return Some((callback, None)) }
            let input = Arguments { values: vec![
                if self.analysis.runtime { Value::Integer(index) } else { Value::Unknown },
                context.clone(),
            ] };
            callback.entries.push(input.clone());
            let Some(evaluated) = self.evaluate_callee(block, callee, &input) else {
                return Some((callback, None));
            };
            tracking.spilled |= evaluated.tracking.spilled;
            tracking.incomplete |= evaluated.tracking.incomplete;
            tracking.scalar_rules |= evaluated.tracking.scalar_rules;
            if tracking.incomplete { return Some((callback, None)) }
            let cases = match evaluated.returned {
                Value::Conditional { cases, .. } => cases,
                Value::Integer(result) if result <= 1 =>
                    vec![ReturnCase { result, memory: evaluated.arguments }],
                Value::Signed(result) if (0..=1).contains(&result) =>
                    vec![ReturnCase { result: result as u64, memory: evaluated.arguments }],
                Value::Truth(result) => vec![ReturnCase {
                    result: u64::from(result), memory: evaluated.arguments,
                }],
                _ => return Some((callback, None)),
            };
            for case in cases {
                if case.result > 1 { return Some((callback, None)) }
                let context = if uses_context {
                    let Some(context) = case.memory.get(1) else { return Some((callback, None)) };
                    context
                } else {
                    &context
                };
                if (case.result == 0 || !self.analysis.runtime) && index + 1 < count {
                    current = Some(match current {
                        Some(previous) => previous.meet(context.clone(), &origin),
                        None => context.clone(),
                    });
                }
                // Every callback exit also returns to the bypassing Linux
                // caller. Runtime exits retain the actual loop count.
                if !self.analysis.runtime || case.result != 0 || index + 1 == count {
                    let mut memory = arguments.values.clone();
                    memory[2] = context.clone();
                    exits.push(ReturnCase { result: index + 1, memory });
                }
            }
            if !self.analysis.runtime && let Some(next) = current.take() {
                // Join whole memory states before the next visit: exact byte
                // initialization intersects, while pointer origins and live
                // aliases keep their ordinary join rules.
                current = Some(context.meet(next, &origin));
            }
        }
        let Some(first) = exits.first() else { return Some((callback, None)) };
        let mut memory = first.memory.clone();
        for case in exits.iter().skip(1) {
            for (held, next) in memory.iter_mut().zip(&case.memory) {
                *held = held.clone().meet(next.clone(), &origin);
            }
        }
        let returned = if self.analysis.runtime && exits.iter().all(|case| case.result == first.result) {
            Value::Integer(first.result)
        } else if self.analysis.runtime {
            Value::unbound_cases(exits)
        } else {
            Value::Data(8)
        };
        callback.complete = true;
        Some((callback, Some(Evaluation {
            witness: Witness::default(), tracking, returned, arguments: memory,
            used: vec![false, false, uses_context, false],
        })))
    }

    fn forget_effect(&mut self, value: &Value) {
        match value {
            Value::Erased { value, .. } => self.forget_effect(value),
            Value::Fields(fields) => {
                for value in fields { self.forget_effect(value); }
            }
            Value::Slot { origin, value, writable } => {
                self.forget_effect(value);
                if *writable { self.store(origin, Value::Unknown); }
            }
            Value::Region(region) if region.writable => self.open_all(),
            Value::Address { origin, writable: true, .. } => self.store(origin, Value::Unknown),
            _ => {},
        }
    }

    fn apply_effect(&mut self, before: &Value, after: &Value) {
        match (before, after) {
            (Value::Erased { definition, value }, Value::Erased { definition: other, value: next })
                if definition == other => self.apply_effect(value, next),
            (Value::Fields(before), Value::Fields(after)) if before.len() == after.len() => {
                for (before, after) in before.iter().zip(after) { self.apply_effect(before, after); }
            }
            (Value::Slot { origin, value: before, writable },
                Value::Slot { origin: other, value: after, .. }) if origin == other => {
                self.apply_effect(before, after);
                if *writable { self.store(origin, *after.clone()); }
            }
            (Value::Region(before), Value::Region(after)) if before.origin == after.origin => {
                if before.writable {
                    self.region_contents(&before.origin, &after.cells);
                    self.rewrite(|value| match value {
                        Value::Region(region) if region.origin == before.origin => Some(Value::Region(Region {
                            initialized: after.initialized && region.initialized,
                            ..region.clone()
                        })),
                        _ => None,
                    });
                }
            }
            (Value::Address { .. }, Value::Address { dirty: false, .. }) if before == after => {},
            (before, after) if before == after => {},
            _ => self.forget_effect(before),
        }
    }

    fn bulk_write(&self, block: BasicBlock) -> Option<(u64, bool)> {
        let tcx = self.analysis.tcx;
        let TerminatorKind::Call { func, args, .. } =
            &self.analysis.body.basic_blocks[block].terminator().kind
        else {
            return None;
        };
        let (definition, generic_args) = func.const_fn_def()?;
        if !tcx.is_intrinsic(definition, sym::write_bytes) {
            return None;
        }
        let [pointer, _, count] = args.as_ref() else {
            return None;
        };
        let Value::Region(region) = self.operand(&pointer.node) else {
            return None;
        };
        let count = match self.operand(&count.node) {
            Value::Integer(count) => count,
            Value::Length(length) => {
                length.exact_bytes?.checked_div(length.element.size)?
            }
            _ => return None,
        };
        let ty =
            monomorphize(tcx, self.analysis.instance, generic_args.type_at(0));
        let element = self.element(ty)?;
        let bytes = count.checked_mul(element.size)?;
        (region.representation == Representation::Pointer
            && region.valid_offset
            && region.writable
            && region.minimum_bytes >= bytes
            && region.address_alignment() >= element.align
            && super::integer_bytes(tcx, ty))
        .then_some((bytes, region.initialized))
    }

    fn restore_effect(&mut self, value: &Value) {
        match value {
            Value::Erased { value, .. } => self.restore_effect(value),
            Value::Fields(fields) => {
                for field in fields {
                    self.restore_effect(field);
                }
            }
            Value::Slot {
                origin,
                writable: true,
                value,
            } => {
                self.restore_effect(value);
                self.store(origin, *value.clone());
            },
            Value::Region(after) => {
                if after.writable {
                    self.region_contents(&after.origin, &after.cells);
                }
                self.rewrite(|value| {
                    let Value::Region(region) = value else {
                        return None;
                    };
                    if region.origin != after.origin
                        || !after.exact_address
                        || !region.exact_address
                        || !after.valid_offset
                        || region.exact_bytes.is_some()
                    {
                        return None;
                    }
                    let extent = after
                        .offset
                        .checked_add(after.minimum_bytes)?
                        .checked_add(after.tail)?;
                    Some(Value::Region(Region {
                        minimum_bytes: region.minimum_bytes.max(
                            extent
                                .saturating_sub(region.offset)
                                .saturating_sub(region.tail),
                        ),
                        valid_offset: region.valid_offset
                            || extent
                                >= region.offset.checked_add(region.tail)?,
                        ..region.clone()
                    }))
                });
            }
            _ => {}
        }
    }

    fn refine(&mut self, edge: Edge) {
        if self.null_diamond(edge.source).is_some() { return; }
        let TerminatorKind::SwitchInt { discr, targets } =
            &self.analysis.body.basic_blocks[edge.source]
                .terminator()
                .kind
        else {
            return;
        };
        let (minimum_bytes, origin, expected) = match self.operand(discr) {
            Value::NullCheck { origin, expected } => {
                let null = targets.target_for_value(u128::from(expected)) == edge.destination;
                let nonnull = targets.target_for_value(u128::from(!expected)) == edge.destination;
                if null != nonnull {
                    self.rewrite(|value| match value {
                        Value::Nullable { origin: held, value } if *held == origin => {
                            Some(if null { Value::Null } else { *value.clone() })
                        }
                        _ => None,
                    });
                }
                return;
            }
            Value::Integers(values) => {
                // Refine the switched local itself. Other equal-valued
                // locals remain independent, including copies across writes.
                if let Some(local) = discr.place().and_then(|place| place.as_local()) {
                    self.values.set(local.as_usize(), Value::integers(values.into_iter()
                        .filter(|value| targets.target_for_value(u128::from(*value))
                            == edge.destination).collect()));
                }
                return;
            }
            selected @ Value::Conditional { .. } => {
                let Value::Conditional { cases, .. } = &selected else {
                    unreachable!()
                };
                let cases: Vec<_> = cases
                    .iter()
                    .filter(|case| {
                        targets.target_for_value(u128::from(case.result))
                            == edge.destination
                    })
                    .collect();
                let Some(first) = cases.first() else { return };
                let mut memory = first.memory.clone();
                for case in cases.iter().skip(1) {
                    if case.memory.len() != memory.len() {
                        return;
                    }
                    for (index, (held, next)) in
                        memory.iter_mut().zip(&case.memory).enumerate()
                    {
                        let origin = Origin {
                            calls: self.calls.to_vec(),
                            argument: Local::from_usize(index + 1),
                            path: vec![4, edge.source.as_u32()],
                        };
                        *held = held.clone().meet(next.clone(), &origin);
                    }
                }
                if cases.iter().all(|case| case.result == first.result) {
                    let result = first.result;
                    self.rewrite(|value| {
                        (*value == selected).then_some(Value::Integer(result))
                    });
                }
                for value in &memory {
                    self.restore_effect(value);
                }
                return;
            }
            Value::IndexBound {
                end,
                origin,
                element,
                expected,
            } => {
                if targets.target_for_value(expected as u128)
                    == edge.destination
                    && targets.target_for_value(!expected as u128)
                        != edge.destination
                {
                    self.rewrite(|value| match value {
                        Value::Region(region)
                            if region.origin == origin
                                && region.offset == 0
                                && region.tail == 0
                                && region.exact_address =>
                        {
                            let mut region = region.clone();
                            if region.limits.len() < 16
                                && !region
                                    .limits
                                    .contains(&(end.clone(), element))
                            {
                                region.limits.push((end.clone(), element));
                            }
                            Some(Value::Region(region))
                        }
                        Value::Region(region) if region.origin == origin => {
                            let (anchor, unit) = region.anchor.as_ref()?;
                            if *unit != element.size || anchor.scalar.smin() < 0
                                || end.scalar.smin() < 0 { return None; }
                            let bytes = end.distance(anchor)?.checked_mul(*unit)?
                                .checked_sub(region.offset)?.checked_sub(region.tail)?;
                            Some(Value::Region(Region {
                                minimum_bytes: region.minimum_bytes.max(bytes),
                                valid_offset: true,
                                ..region.clone()
                            }))
                        }
                        _ => None,
                    });
                }
                return;
            }
            Value::Bound {
                minimum_bytes,
                origin,
                expected,
            } => (minimum_bytes, origin, expected),
            Value::Discriminant(source) => {
                let Value::Enum(variants) = &*source else {
                    return;
                };
                let selected: Vec<_> = variants
                    .iter()
                    .filter(|variant| {
                        targets.target_for_value(variant.discriminant)
                            == edge.destination
                    })
                    .cloned()
                    .collect();
                self.rewrite(|value| {
                    (*value == *source).then(|| Value::Enum(selected.clone()))
                });
                return;
            }
            _ => return,
        };
        if targets.target_for_value(expected as u128) != edge.destination
            || targets.target_for_value(!expected as u128) == edge.destination
        {
            return;
        }
        self.rewrite(|value| {
            let Value::Region(region) = value else {
                return None;
            };
            if region.origin == origin && region.exact_bytes.is_none()
                && let Some((anchor, unit)) = &region.anchor
            {
                let required = anchor.scalar.umax().checked_mul(*unit)?
                    .checked_add(region.offset)?.checked_add(region.tail)?;
                return Some(Value::Region(Region {
                    valid_offset: region.valid_offset || minimum_bytes >= required,
                    minimum_bytes: region.minimum_bytes.max(minimum_bytes.saturating_sub(required)),
                    ..region.clone()
                }));
            }
            let last_position = region.last_position()?;
            (region.origin == origin && region.exact_bytes.is_none()).then(
                || {
                    Value::Region(Region {
                        valid_offset: region.valid_offset
                            || minimum_bytes
                                >= last_position.saturating_add(region.tail),
                        minimum_bytes: region.minimum_bytes.max(
                            minimum_bytes
                                .saturating_sub(last_position)
                                .saturating_sub(region.tail),
                        ),
                        ..region.clone()
                    })
                },
            )
        });
    }

    fn successors(&self, block: BasicBlock) -> Vec<BasicBlock> {
        let terminator = self.analysis.body.basic_blocks[block].terminator();
        if let TerminatorKind::Drop { place, target, .. } = terminator.kind
            && !super::monomorphize(
                self.analysis.tcx,
                self.analysis.instance,
                place
                    .ty(&self.analysis.body.local_decls, self.analysis.tcx)
                    .ty,
            )
            .needs_drop(self.analysis.tcx, ty::TypingEnv::fully_monomorphized())
        {
            return vec![target];
        }
        if let TerminatorKind::SwitchInt { discr, targets } = &terminator.kind {
            match self.operand(discr) {
                Value::Truth(value) => {
                    return vec![targets.target_for_value(value as u128)];
                }
                Value::Integer(value) => {
                    return vec![targets.target_for_value(value as u128)];
                }
                Value::Integers(values) => {
                    let mut next = Vec::new();
                    for value in values {
                        let target = targets.target_for_value(u128::from(value));
                        if !next.contains(&target) { next.push(target); }
                    }
                    return next;
                }
                Value::Conditional { cases, .. } => {
                    let mut next = Vec::new();
                    for case in cases {
                        let target =
                            targets.target_for_value(u128::from(case.result));
                        if !next.contains(&target) {
                            next.push(target);
                        }
                    }
                    return next;
                }
                Value::Discriminant(source) => {
                    if let Value::Enum(variants) = *source {
                        return variants
                            .iter()
                            .map(|variant| {
                                targets.target_for_value(variant.discriminant)
                            })
                            .collect();
                    }
                }
                _ => {}
            }
        }
        terminator.successors().collect()
    }
}

struct Edge {
    destination: BasicBlock,
    source: BasicBlock,
}

#[derive(Clone)]
struct Evaluation {
    witness: Witness,
    tracking: Tracking,
    returned: Value,
    arguments: Vec<Value>,
    used: Vec<bool>,
}

fn return_cases<'tcx>(
    analysis: &Analysis<'_, 'tcx>,
    calls: &[Invocation],
    borrowed: &FxHashSet<Local>,
    entries: &[Option<Locals<Value>>],
    cache: &RefCell<FxHashMap<(BasicBlock, Instance<'tcx>, Arguments), Evaluation>>,
    summaries: &RefCell<FxHashMap<(Instance<'tcx>, Arguments), Evaluation>>,
) -> Option<Vec<ReturnCase>> {
    // Recover an exit partition from the completed CFG states. Expanding a
    // predecessor replaces its joined successor state with that actual edge;
    // every incoming edge remains represented before a summary is retained.
    let mut pending: Vec<Vec<BasicBlock>> = analysis
        .body
        .basic_blocks
        .iter_enumerated()
        .filter_map(|(block, data)| {
            (entries[block.as_usize()].is_some()
                && matches!(data.terminator().kind, TerminatorKind::Return))
            .then_some(vec![block])
        })
        .collect();
    let mut cases = Vec::new();
    let mut steps = 0usize;
    let used = super::used_arguments(analysis.body);
    while let Some(path) = pending.pop() {
        steps += path.len();
        if steps > 256 || path.len() > 32 || cases.len() >= 32 {
            return None;
        }
        let first = path[0];
        let Some(mut values) = entries[first.as_usize()].clone() else {
            continue;
        };
        let tracking = StateCell::new(Tracking::default());
        let mut reachable = true;
        for (at, &block) in path.iter().enumerate() {
            let data = &analysis.body.basic_blocks[block];
            let mut evaluator = Evaluator {
                analysis,
                calls,
                borrowed,
                values: &mut values,
                cache,
                summaries,
                tracking: &tracking,
                location: Location {
                    block,
                    statement_index: 0,
                },
            };
            for (statement_index, statement) in
                data.statements.iter().enumerate()
            {
                evaluator.location = Location {
                    block,
                    statement_index,
                };
                evaluator.assign(statement);
            }
            evaluator.call(block);
            if matches!(
                data.terminator().kind,
                TerminatorKind::InlineAsm { .. }
            ) || matches!(data.terminator().kind, TerminatorKind::Drop { place, .. }
                    if monomorphize(analysis.tcx, analysis.instance,
                        place.ty(&analysis.body.local_decls, analysis.tcx).ty)
                        .needs_drop(analysis.tcx, ty::TypingEnv::fully_monomorphized()))
            {
                return None;
            }
            if let Some(&next) = path.get(at + 1) {
                if !evaluator.successors(block).contains(&next) {
                    reachable = false;
                    break;
                }
                evaluator.refine(Edge {
                    source: block,
                    destination: next,
                });
            }
        }
        if !reachable {
            continue;
        }
        if tracking.get().incomplete {
            return None;
        }
        let result = match values[rustc_middle::mir::RETURN_PLACE.as_usize()] {
            Value::Integer(value) => Some(value),
            Value::Truth(value) => Some(u64::from(value)),
            Value::Signed(value) => Some(value as u64),
            _ => None,
        };
        if let Some(result) = result {
            let case = ReturnCase {
                result,
                memory: (0..analysis.body.arg_count)
                    .map(|index| {
                        if used[index] {
                            values[analysis.body.local_decls.len() + index]
                                .clone()
                        } else {
                            Value::Unknown
                        }
                    })
                    .collect(),
            };
            if !cases.contains(&case) {
                cases.push(case);
            }
        } else {
            if first == START_BLOCK {
                return None;
            }
            let mut expanded = false;
            for &previous in &analysis.body.basic_blocks.predecessors()[first] {
                if entries[previous.as_usize()].is_none() {
                    continue;
                }
                if path.contains(&previous) {
                    return None;
                }
                let mut extended = vec![previous];
                extended.extend_from_slice(&path);
                pending.push(extended);
                expanded = true;
            }
            if !expanded {
                return None;
            }
        }
    }
    (!cases.is_empty()).then_some(cases)
}

fn return_null_check(cases: &[ReturnCase], arguments: &Arguments) -> Option<Value> {
    for (index, before) in arguments.values.iter().enumerate() {
        let Value::Nullable { origin, value } = before else { continue };
        let expected: Option<Vec<_>> = cases.iter().map(|case| {
            if case.result > 1 { return None; }
            let after = case.memory.get(index)?;
            let null = if *after == Value::Null { true }
                else if after == &**value { false }
                else { return None };
            Some((case.result != 0) == null)
        }).collect();
        if let Some(expected) = expected
            && let Some(&first) = expected.first()
            && expected.iter().all(|expected| *expected == first)
        {
            return Some(Value::NullCheck { origin: origin.clone(), expected: first });
        }
    }
    None
}

fn dense_scalar_bytes<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<u64> {
    match ty.kind() {
        ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_) | ty::Float(_) => {
            memory_layout(tcx, ty).map(|layout| layout.bytes)
        }
        ty::Array(element, count) => dense_scalar_bytes(tcx, *element)?
            .checked_mul(count.try_to_target_usize(tcx)?),
        _ => None,
    }
}

fn parameter<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, origin: Origin) -> Value {
    parameter_value(tcx, ty, origin, 0)
}

fn parameter_value<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    origin: Origin,
    depth: u32,
) -> Value {
    if depth > 16 {
        return Value::Unknown;
    }
    match ty.kind() {
        ty::Tuple(fields) if fields.len() <= 32 => {
            return Value::Fields(
                fields
                    .iter()
                    .enumerate()
                    .map(|(index, field)| {
                        let mut child = origin.clone();
                        child.path.push(index as u32);
                        parameter_value(tcx, field, child, depth + 1)
                    })
                    .collect(),
            );
        }
        ty::Adt(definition, args)
            if definition.is_struct()
                && definition.non_enum_variant().fields.len() <= 32 =>
        {
            return Value::Fields(
                definition
                    .non_enum_variant()
                    .fields
                    .iter()
                    .enumerate()
                    .map(|(index, field)| {
                        let mut child = origin.clone();
                        child.path.push(index as u32);
                        let ty = tcx
                            .try_normalize_erasing_regions(
                                ty::TypingEnv::fully_monomorphized(),
                                field.ty(tcx, args),
                            )
                            .ok();
                        ty.map_or(Value::Unknown, |ty| {
                            parameter_value(tcx, ty, child, depth + 1)
                        })
                    })
                    .collect(),
            );
        }
        ty::Adt(definition, args)
            if definition.is_enum() && definition.variants().len() <= 32 =>
        {
            let variants = definition
                .variants()
                .iter_enumerated()
                .map(|(index, variant)| {
                    if variant.fields.len() > 32 {
                        return None;
                    }
                    let discriminant =
                        definition.discriminant_for_variant(tcx, index);
                    let bits = memory_layout(tcx, discriminant.ty)?
                        .bytes
                        .checked_mul(8)?;
                    let discriminant = if bits < 128 {
                        discriminant.val & ((1u128 << bits) - 1)
                    } else {
                        discriminant.val
                    };
                    let fields = variant
                        .fields
                        .iter()
                        .enumerate()
                        .map(|(field_index, field)| {
                            let mut child = origin.clone();
                            child.path.extend([
                                0x80000000 | index.as_u32(),
                                field_index as u32,
                            ]);
                            let ty = tcx
                                .try_normalize_erasing_regions(
                                    ty::TypingEnv::fully_monomorphized(),
                                    field.ty(tcx, args),
                                )
                                .ok();
                            ty.map_or(Value::Unknown, |ty| {
                                parameter_value(tcx, ty, child, depth + 1)
                            })
                        })
                        .collect();
                    Some(Variant {
                        index,
                        discriminant,
                        fields,
                    })
                })
                .collect::<Option<Vec<_>>>();
            return variants.map_or(Value::Unknown, Value::Enum);
        }
        _ => {}
    }
    let ty::Ref(_, pointee, mutability) = *ty.kind() else {
        return dense_scalar_bytes(tcx, ty).map_or(Value::Unknown, Value::Data);
    };
    let writable = mutability == rustc_hir::Mutability::Mut;
    let mut origin = origin;
    origin.path.push(0);
    if let ty::Slice(element) = *pointee.kind() {
        let Some(layout) = memory_layout(tcx, element) else {
            return Value::Unknown;
        };
        let initialized = matches!(
            element.kind(),
            ty::Bool
                | ty::Char
                | ty::Int(_)
                | ty::Uint(_)
                | ty::Float(_)
                | ty::Ref(..)
                | ty::RawPtr(..)
        );
        if layout.bytes == 0 {
            return Value::Unknown;
        }
        Value::Region(Region {
            exact_bytes: None,
            minimum_bytes: 0,
            offset: 0,
            tail: 0,
            origin,
            representation: Representation::Slice,
            writable,
            element: Element {
                size: layout.bytes,
                align: layout.align,
            },
            alignment: layout.align,
            initialized,
            valid_offset: true,
            exact_address: true, positions: Vec::new(),
            anchor: None,
            limits: Vec::new(),
            cells: Vec::new(),
        })
    } else {
        if memory_layout(tcx, pointee).is_none() {
            return Value::Unknown;
        }
        let value = parameter_value(tcx, pointee, origin.clone(), depth + 1);
        Value::Slot {
            origin,
            writable,
            value: Box::new(value),
        }
    }
}

fn join(
    values: &mut Locals<Value>,
    incoming: &Locals<Value>,
    calls: &[Invocation],
    block: BasicBlock,
    tracking: &StateCell<Tracking>,
) -> bool {
    values.join_indexed(incoming, |index, held, next| {
        let origin = Origin {
            argument: Local::from_usize(index),
            calls: calls.to_vec(),
            path: vec![1, block.as_u32()],
        };
        join_value(held, next, &origin, tracking)
    })
}

fn join_value(
    held: &Value,
    next: &Value,
    origin: &Origin,
    tracking: &StateCell<Tracking>,
) -> Value {
    let joined = held.clone().meet(next.clone(), origin);
    if held.loses_address(&joined) || next.loses_address(&joined) {
        tracking.set(Tracking {
            incomplete: true,
            ..tracking.get()
        });
    }
    joined
}

fn numeric_value<'tcx>(
    analysis: &Analysis<'_, 'tcx>,
    calls: &[Invocation],
    value: Value,
    numeric: &super::bounds::Value,
    ty: Ty<'tcx>,
) -> Value {
    let ty = monomorphize(analysis.tcx, analysis.instance, ty);
    if let Value::UpperLength { value, length } = value {
        return Value::UpperLength {
            value: Box::new(numeric_value(analysis, calls, *value, numeric, ty)), length,
        };
    }
    if let (Value::Slot { origin, writable, value: held }, super::bounds::Value::Slot(number)) = (&value, numeric)
        && let Some(pointee) = ty.builtin_deref(true)
    {
        // Both arguments describe the current caller slot. Its numeric fields
        // refine the current contents while origin and write permission stay
        // attached to the same storage.
        return Value::Slot {
            origin: origin.clone(),
            writable: *writable,
            value: Box::new(numeric_value(analysis, calls, *held.clone(), number, pointee)),
        };
    }
    if let Value::Index(held) = &value
        && matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
        && let Some(current) = numeric.scalar()
    {
        // `operand` supplies both facts at this exact read. The numeric
        // walk retains the current Copy/Move identity even when the memory
        // walk has joined its range across several incoming paths.
        let memory = if held.scope == calls { held.scalar } else { held.scalar.anonymous() };
        return Value::Index(Index {
            scalar: current.current_read(memory),
            scope: calls.to_vec(),
            terms: if held.scope == calls { held.terms.clone() } else { Vec::new() },
        });
    }
    if matches!(value, Value::Unknown | Value::Data(_)) && ty.is_bool() {
        return match numeric.scalar().and_then(|scalar| scalar.known()) {
            Some(0) => Value::Truth(false),
            Some(1) => Value::Truth(true),
            _ => value,
        };
    }
    if matches!(value, Value::Unknown | Value::Data(_))
        && matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
        && let Some(scalar) = numeric.scalar()
    {
        if let Some(number) = scalar.known() {
            return if matches!(ty.kind(), ty::Int(_)) {
                Value::Signed(scalar.smin())
            } else {
                Value::Integer(number)
            };
        }
        if matches!(ty.kind(), ty::Uint(_)) || scalar.smin() >= 0 {
            return Value::Index(Index {
                scalar,
                scope: calls.to_vec(),
                terms: Vec::new(),
            });
        }
    }
    if let super::bounds::Value::Fields(numbers) = numeric {
        let types: Option<Vec<_>> = match ty.kind() {
            ty::Tuple(fields) => Some(fields.iter().collect()),
            ty::Adt(definition, args) if definition.is_struct() => Some(
                definition
                    .non_enum_variant()
                    .fields
                    .iter()
                    .map(|field| field.ty(analysis.tcx, args).skip_norm_wip())
                    .collect(),
            ),
            _ => None,
        };
        if let Some(types) = types
            && types.len() == numbers.len()
        {
            let values = match value {
                Value::Fields(values) if values.len() == numbers.len() => {
                    values
                }
                Value::Unknown => vec![Value::Unknown; numbers.len()],
                value => return value,
            };
            return Value::Fields(
                values
                    .into_iter()
                    .zip(numbers.iter())
                    .zip(types)
                    .map(|((value, numeric), ty)| {
                        numeric_value(analysis, calls, value, numeric, ty)
                    })
                    .collect(),
            );
        }
    }
    value
}

fn evaluate<'tcx>(
    analysis: Analysis<'_, 'tcx>,
    calls: &[Invocation],
    summaries: &RefCell<FxHashMap<(Instance<'tcx>, Arguments), Evaluation>>,
) -> Evaluation {
    let tracking = StateCell::new(Tracking::default());
    let locals = analysis.body.local_decls.len();
    let live =
        super::live_locals(analysis.tcx, analysis.instance, analysis.body);
    let borrowed = super::borrowed_locals(analysis.body);
    let mut initial = Locals::new(locals + analysis.body.arg_count);
    for (index, argument) in analysis.body.args_iter().enumerate() {
        let value = if let Some(arguments) = analysis.arguments {
            arguments
                .values
                .get(index)
                .cloned()
                .unwrap_or(Value::Unknown)
        } else {
            let ty = monomorphize(
                analysis.tcx,
                analysis.instance,
                analysis.body.local_decls[argument].ty,
            );
            parameter(
                analysis.tcx,
                ty,
                Origin {
                    argument,
                    calls: calls.to_vec(),
                    path: Vec::new(),
                },
            )
        };
        let ty = monomorphize(
            analysis.tcx,
            analysis.instance,
            analysis.body.local_decls[argument].ty,
        );
        let value = match analysis
            .scalars
            .and_then(|arguments| arguments.value(index))
        {
            Some(numeric) => {
                numeric_value(&analysis, calls, value, numeric, ty)
            }
            None => value,
        };
        initial.set(argument.as_usize(), value.clone());
        initial.set(locals + index, value);
    }
    let mut entries = vec![None; analysis.body.basic_blocks.len()];
    entries[START_BLOCK.as_usize()] = Some(initial);
    let cache = RefCell::new(FxHashMap::default());
    let mut pending = VecDeque::from([START_BLOCK]);
    let mut queued = vec![false; analysis.body.basic_blocks.len()];
    queued[START_BLOCK.as_usize()] = true;
    let mut steps = 0;
    while let Some(block) = pending.pop_front() {
        queued[block.as_usize()] = false;
        steps += 1;
        if steps > analysis.body.basic_blocks.len().saturating_mul(256) {
            return Evaluation {
                witness: Witness {
                    tracking: Tracking {
                        incomplete: true,
                        ..tracking.get()
                    },
                    ..Witness::default()
                },
                tracking: Tracking {
                    incomplete: true,
                    ..tracking.get()
                },
                returned: Value::Unknown,
                arguments: vec![Value::Unknown; analysis.body.arg_count],
                used: vec![true; analysis.body.arg_count],
            };
        }
        let Some(mut values) = entries[block.as_usize()].clone() else {
            continue;
        };
        let data = &analysis.body.basic_blocks[block];
        let mut evaluator = Evaluator {
            analysis: &analysis,
            calls,
            borrowed: &borrowed,
            values: &mut values,
            cache: &cache,
            summaries,
            tracking: &tracking,
            location: Location {
                block,
                statement_index: 0,
            },
        };
        for (statement_index, statement) in data.statements.iter().enumerate() {
            evaluator.location = Location {
                block,
                statement_index,
            };
            evaluator.assign(statement);
        }
        evaluator.call(block);
        if matches!(data.terminator().kind, TerminatorKind::InlineAsm { .. })
            || matches!(data.terminator().kind, TerminatorKind::Drop { place, .. }
                if super::monomorphize(analysis.tcx, analysis.instance, place.ty(&analysis.body.local_decls, analysis.tcx).ty)
                    .needs_drop(analysis.tcx, ty::TypingEnv::fully_monomorphized()))
        {
            evaluator.open_all();
        }
        let retained_predicate = evaluator.null_diamond(block).map(|(condition, _, _)| condition);
        let successors = evaluator.successors(block);
        for successor in successors {
            let mut incoming = values.clone();
            Evaluator {
                analysis: &analysis,
                calls,
                borrowed: &borrowed,
                values: &mut incoming,
                cache: &cache,
                summaries,
                tracking: &tracking,
                location: analysis.body.terminator_loc(block),
            }
            .refine(Edge {
                destination: successor,
                source: block,
            });
            // Values held by live pointers contain their complete byte cells
            // and index expressions. Borrowed storage and argument effects
            // stay present even when their direct local has no later use.
            incoming.retain(|index| {
                index >= locals
                    || retained_predicate.is_some_and(|local| local.as_usize() == index)
                    || live[successor.as_usize()]
                        .contains(Local::from_usize(index))
            });
            let entry = &mut entries[successor.as_usize()];
            let changed = if let Some(entry) = entry {
                join(entry, &incoming, calls, successor, &tracking)
            } else {
                *entry = Some(incoming);
                true
            };
            if changed && !queued[successor.as_usize()] {
                queued[successor.as_usize()] = true;
                pending.push_back(successor);
            }
        }
    }
    let mut witness = Witness::default();
    let mut returned: Option<Value> = None;
    let mut arguments: Option<Vec<Value>> = None;
    for (block, data) in analysis.body.basic_blocks.iter_enumerated() {
        let Some(mut values) = entries[block.as_usize()].clone() else {
            continue;
        };
        let mut evaluator = Evaluator {
            analysis: &analysis,
            calls,
            borrowed: &borrowed,
            values: &mut values,
            cache: &cache,
            summaries,
            tracking: &tracking,
            location: Location {
                block,
                statement_index: 0,
            },
        };
        for (statement_index, statement) in data.statements.iter().enumerate() {
            evaluator.location = Location {
                block,
                statement_index,
            };
            if let StatementKind::Assign(assignment) = &statement.kind {
                if evaluator.address_scalar(&assignment.1).is_some() {
                    witness.address_scalars.insert(evaluator.location);
                }
                if let Some(fault) = evaluator.value_fill_fault(&assignment.1) {
                    witness.spill_faults.insert(evaluator.location, fault);
                }
                let value = evaluator.evaluate(&assignment.1).0;
                let memory_read = match &assignment.1 {
                    Rvalue::Use(operand, _) => operand.place().is_some_and(|place| place.is_indirect()
                        || place.projection.iter().any(|elem| matches!(elem,
                            ProjectionElem::Index(_) | ProjectionElem::ConstantIndex { .. }))),
                    Rvalue::CopyForDeref(place) => place.is_indirect(),
                    _ => false,
                };
                if memory_read && let Some(scalar) = evaluator.scalar_fact(&value, monomorphize(
                    analysis.tcx, analysis.instance,
                    assignment.0.ty(&analysis.body.local_decls, analysis.tcx).ty,
                )) {
                    witness.scalar_values.insert(evaluator.location, scalar);
                }
                if memory_read && !witness.scalar_values.contains_key(&evaluator.location) {
                    let place = match &assignment.1 {
                        Rvalue::Use(operand, _) => operand.place(),
                        Rvalue::CopyForDeref(place) => Some(*place),
                        _ => None,
                    };
                    if let Some(read) = place.and_then(|place| evaluator.indexed_scalars(place)) {
                        witness.indexed_values.insert(evaluator.location, read);
                    }
                }
                match &value {
                    Value::Exposed(pointer, _) if matches!(&**pointer, Value::Nullable { .. }) => {
                        witness.possible_addresses.insert(evaluator.location);
                    }
                    Value::Exposed(_, exposure) => {
                        witness
                            .exposed_values
                            .insert(evaluator.location, *exposure);
                    }
                    Value::AddressBits { .. } => {
                        witness.possible_addresses.insert(evaluator.location);
                    }
                    _ => {}
                }
                if assignment.0.is_indirect()
                    && let Some(Value::Region(region)) =
                        evaluator.address(assignment.0)
                    && (region.exact_address || !region.positions.is_empty())
                    && region.writable
                    && region.permits_element()
                    && let Some(value) = evaluator.integer_contents(
                        value,
                        monomorphize(
                            analysis.tcx,
                            analysis.instance,
                            assignment
                                .0
                                .ty(&analysis.body.local_decls, analysis.tcx)
                                .ty,
                        ),
                    )
                    && value.address_bits().is_some()
                {
                    let frame = match &value {
                        Value::Exposed(value, _) => {
                            let value = match &**value {
                                Value::Nullable { value, .. } => &**value,
                                value => value,
                            };
                            match value {
                                Value::Region(region) => region.origin.path.is_empty(),
                                Value::Slot { origin, .. } | Value::Address { origin, .. } =>
                                    origin.path.is_empty(),
                                _ => false,
                            }
                        },
                        _ => false,
                    };
                    let fault = if matches!(value, Value::Exposed(..))
                        && region.element.size != 8
                    {
                        Some(super::bounds::Held::SpillWidth)
                    } else if frame
                        && region.origin.path.is_empty()
                        && region.origin.calls != calls
                    {
                        Some(super::bounds::Held::CallerFrameSpill)
                    } else {
                        None
                    };
                    if let Some(fault) = fault {
                        witness.spill_faults.insert(evaluator.location, fault);
                    } else {
                        witness.stored_addresses.insert(evaluator.location);
                    }
                }
            }
            if let StatementKind::Intrinsic(intrinsic) = &statement.kind
                && let rustc_middle::mir::NonDivergingIntrinsic::CopyNonOverlapping(copy) = &**intrinsic
                && let Some((source, target, bytes)) = evaluator.copy_access(copy)
            {
                if let Some(fault) = evaluator.copy_spill_fault(&source, &target, bytes) {
                    witness.spill_faults.insert(evaluator.location, fault);
                }
                witness.copies.insert(evaluator.location, bytes);
            }
            let (read, write, initialized) = evaluator.assign(statement);
            let location = Location {
                block,
                statement_index,
            };
            if read {
                witness.memory.insert(location);
                if let StatementKind::Assign(assignment) = &statement.kind
                    && matches!(assignment.1, Rvalue::BinaryOp(BinOp::Offset, _))
                {
                    witness.offsets.insert(location);
                }
            }
            if write {
                witness.writes.insert(location);
            }
            if initialized {
                witness.initialized.insert(location);
            }
        }
        evaluator.location = analysis.body.terminator_loc(block);
        if let TerminatorKind::SwitchInt { discr, .. } = &data.terminator().kind
            && matches!(evaluator.operand(discr), Value::Integer(_) | Value::Integers(_))
        {
            witness.switches.insert(block, evaluator.successors(block));
        }
        if let TerminatorKind::Call { args, .. } = &data.terminator().kind
            && let Some(fault) = args
                .iter()
                .filter_map(|argument| evaluator.fill_fault(&argument.node))
                .max_by_key(|fault| {
                    matches!(fault, super::bounds::Held::FillWidth(true))
                })
        {
            witness.spill_faults.insert(evaluator.location, fault);
        }
        if let TerminatorKind::Assert { cond, expected, .. } =
            &data.terminator().kind
            && evaluator.operand(cond) == Value::Truth(*expected)
        {
            witness.assertions.insert(block);
        }
        if let Some((bytes, initialized)) = evaluator.bulk_write(block) {
            witness.bulk_writes.insert(block, bytes);
            if initialized {
                witness.initialized_writes.insert(block);
            }
        }
        if let TerminatorKind::Call { func, args, .. } = &data.terminator().kind {
            if let Some((definition, _)) = func.const_fn_def()
                && let Some(intrinsic) = analysis.tcx.intrinsic(definition)
                && matches!(intrinsic.name.as_str(), "atomic_load" | "atomic_xadd"
                    | "atomic_xsub" | "atomic_and" | "atomic_or" | "atomic_xor"
                    | "atomic_xchg" | "atomic_cxchg" | "atomic_cxchgweak")
                && let Some(pointer) = args.first().and_then(|argument| argument.node.place())
                && let Some(fault) = evaluator.fill_fault(
                    &Operand::Copy(analysis.tcx.mk_place_deref(pointer)))
            {
                witness.spill_faults.insert(evaluator.location, fault);
            }
            witness.initialized_arguments.insert(block, args.iter()
                .map(|argument| evaluator.read(&argument.node).1).collect());
            let arguments = Arguments { values: args.iter().map(|arg| evaluator.operand(&arg.node)).collect() };
            if let Some((callback, _)) = evaluator.loop_evaluation(block, &arguments) {
                witness.callbacks.insert(block, callback);
            }
        }
        if let Some(arguments) = evaluator.call(block) {
            witness.arguments.insert(block, arguments);
            if let TerminatorKind::Call { destination, .. } =
                &data.terminator().kind
            {
                if let Some(scalar) = evaluator.scalar_fact(&evaluator.place(*destination),
                    monomorphize(analysis.tcx, analysis.instance,
                        destination.ty(&analysis.body.local_decls, analysis.tcx).ty))
                {
                    witness.scalar_values.insert(evaluator.location, scalar);
                }
                let value = match evaluator.place(*destination) {
                    Value::Integer(value) => Some(value),
                    Value::Signed(value) => Some(value as u64),
                    Value::Truth(value) => Some(u64::from(value)),
                    _ => None,
                };
                if let Some(value) = value {
                    witness.call_values.insert(block, value);
                }
            }
        }
        if matches!(data.terminator().kind, TerminatorKind::Return) {
            let value = values[rustc_middle::mir::RETURN_PLACE.as_usize()].clone().rewrite(&|value| {
                matches!(value, Value::Slot { origin, .. } | Value::Region(Region { origin, .. }) if origin.calls == calls && origin.path.is_empty()).then_some(Value::Unknown)
            });
            let origin = Origin {
                argument: rustc_middle::mir::RETURN_PLACE,
                calls: calls.to_vec(),
                path: vec![2],
            };
            returned = Some(match returned {
                Some(previous) => {
                    join_value(&previous, &value, &origin, &tracking)
                }
                None => value,
            });
            let next: Vec<_> = (0..analysis.body.arg_count)
                .map(|index| values[locals + index].clone())
                .collect();
            arguments = Some(match arguments {
                Some(previous) => previous
                    .into_iter()
                    .zip(next)
                    .enumerate()
                    .map(|(index, (held, next))| {
                        let origin = Origin {
                            argument: Local::from_usize(index + 1),
                            calls: calls.to_vec(),
                            path: vec![3],
                        };
                        join_value(&held, &next, &origin, &tracking)
                    })
                    .collect(),
                None => next,
            });
        }
    }
    let mut returned = returned.unwrap_or(Value::Unknown);
    // A finite set still carries a distinct memory effect for each result.
    // Keep those effects with the result selected by the caller's branch.
    let writes_arguments = analysis.body.args_iter().any(|argument| {
            super::hands_write_access(
                analysis.tcx,
                monomorphize(
                    analysis.tcx,
                    analysis.instance,
                    analysis.body.local_decls[argument].ty,
                ),
            )
        });
    if matches!(returned, Value::Unknown | Value::Data(_) | Value::Integers(_) | Value::Index(_))
        && let Some(input) = analysis.arguments
        && (writes_arguments || input.values.iter().any(|value| matches!(value, Value::Nullable { .. })))
        && let Some(cases) = return_cases(
            &analysis, calls, &borrowed, &entries, &cache, summaries,
        )
        && cases.iter().any(|case| case.result != cases[0].result)
    {
        // Raw pointer arguments grant potential write access. This MIR-only
        // predicate instead records the actual absence of memory effects;
        // bodies with stores or calls keep their complete case memories.
        let reads_only = analysis.body.basic_blocks.iter().all(|data| {
            data.statements.iter().all(|statement| match &statement.kind {
                StatementKind::Assign(assignment) => !assignment.0.is_indirect(),
                StatementKind::StorageLive(_) | StatementKind::StorageDead(_) | StatementKind::Nop => true,
                _ => false,
            }) && matches!(data.terminator().kind,
                TerminatorKind::Goto { .. } | TerminatorKind::SwitchInt { .. }
                    | TerminatorKind::Return | TerminatorKind::Unreachable)
        });
        returned = if reads_only && let Some(predicate) = return_null_check(&cases, input) {
            predicate
        } else if writes_arguments { Value::unbound_cases(cases) }
        else { returned };
    }
    // The receiving caller binds the outer result selection to its own
    // callsite. Memory effects keep their existing allocation identities.
    if let Value::Conditional { cases, .. } = returned {
        returned = Value::unbound_cases(cases);
    }
    witness.tracking = tracking.get();
    Evaluation {
        witness,
        tracking: tracking.get(),
        returned,
        arguments: arguments
            .unwrap_or_else(|| vec![Value::Unknown; analysis.body.arg_count]),
        used: vec![true; analysis.body.arg_count],
    }
}

pub(super) fn analyze(analysis: Analysis<'_, '_>) -> Witness {
    let root = Invocation {
        block: START_BLOCK,
        caller: analysis.instance.def_id(),
    };
    evaluate(analysis, &[root], &RefCell::new(FxHashMap::default())).witness
}
