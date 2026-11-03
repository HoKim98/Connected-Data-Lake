//! Relational bounds facts for slices and their checked subregions.
//!
//! A Rust slice parameter establishes a live byte allocation. Its dynamic
//! length stays apart from fixed bounds: only a dominating length check grants
//! the corresponding minimum extent. Joins retain facts common to every
//! predecessor, and raw slice construction fits that extent.

use crate::prelude::*;
use std::cell::RefCell;
use std::collections::VecDeque;

use rustc_abi::{TagEncoding, VariantIdx, Variants};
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
    pub(super) arguments: Option<&'a Arguments>,
    pub(super) scalars: Option<&'a super::bounds::Arguments>,
    pub(super) body: &'a Body<'tcx>,
    pub(super) instance: Instance<'tcx>,
    pub(super) tcx: TyCtxt<'tcx>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Arguments {
    values: Vec<Value>,
}

impl Arguments {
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
    arguments: FxHashMap<BasicBlock, Arguments>,
    assertions: FxHashSet<BasicBlock>,
    memory: FxHashSet<Location>,
    writes: FxHashSet<Location>,
    initialized: FxHashSet<Location>,
    bulk_writes: FxHashMap<BasicBlock, u64>,
    initialized_writes: FxHashSet<BasicBlock>,
    exposed_values: FxHashMap<Location, Exposure>,
    call_values: FxHashMap<BasicBlock, u64>,
}

impl Witness {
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
    cells: Vec<Cell>,
}

impl Region {
    fn address_alignment(&self) -> u64 {
        if self.offset == 0 {
            self.alignment
        } else {
            self.alignment.min(1u64 << self.offset.trailing_zeros())
        }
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
    value: Box<Value>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Variant {
    index: VariantIdx,
    discriminant: u128,
    fields: Vec<Value>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Value {
    Bound {
        minimum_bytes: u64,
        origin: Origin,
        expected: bool,
    },
    Fields(Vec<Value>),
    Enum(Vec<Variant>),
    Discriminant(Box<Value>),
    Integer(u64),
    Unsigned {
        minimum: u64,
        maximum: u64,
    },
    // A valid scalar or array value with a dense, fully initialized layout.
    Data(u64),
    Storage {
        bytes: u64,
        initialized: bool,
        cells: Vec<Cell>,
    },
    Exposed(Box<Value>, Exposure),
    Signed(i64),
    Null,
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
                if left.origin == right.origin
                    && left.exact_address
                    && right.exact_address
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

    fn meet(self, incoming: Self, origin: &Origin) -> Self {
        if self == incoming {
            return self;
        }
        match (self, incoming) {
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
                cells: cells
                    .into_iter()
                    .filter(|cell| incoming.contains(cell))
                    .collect(),
            },
            (Self::Exposed(value, bytes), Self::Exposed(other, width))
                if bytes == width =>
            {
                let value = value.meet(*other, origin);
                if matches!(value, Self::Unknown) {
                    Self::Unknown
                } else {
                    Self::Exposed(Box::new(value), bytes)
                }
            }
            (Self::Region(current), Self::Region(other))
                if current.origin == other.origin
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
                    cells: current
                        .cells
                        .iter()
                        .filter(|cell| other.cells.contains(cell))
                        .cloned()
                        .collect(),
                    initialized: current.initialized && other.initialized,
                    exact_address: current.exact_address && other.exact_address,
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
            _ => self.clone(),
        }
    }

    fn initialized_value(&self) -> bool {
        match self {
            Self::Exposed(..) | Self::Data(_) => true,
            Self::Storage { initialized, .. } => *initialized,
            Self::Region(_)
            | Self::Slot { .. }
            | Self::Address { .. }
            | Self::Integer(_)
            | Self::Unsigned { .. }
            | Self::Null
            | Self::Signed(_)
            | Self::Truth(_)
            | Self::Length(_)
            | Self::Bound { .. } => true,
            Self::Fields(fields) => fields.iter().all(Self::initialized_value),
            Self::Enum(variants) => {
                variants.iter().all(|variant| {
                    variant.fields.iter().all(Self::initialized_value)
                }) && !variants.is_empty()
            }
            _ => false,
        }
    }

    fn independent(&self) -> bool {
        match self {
            Self::Integer(_)
            | Self::Unsigned { .. }
            | Self::Null
            | Self::Signed(_)
            | Self::Data(_)
            | Self::Truth(_)
            | Self::Unknown => true,
            Self::Fields(fields) => fields.iter().all(Self::independent),
            Self::Enum(variants) => variants
                .iter()
                .all(|variant| variant.fields.iter().all(Self::independent)),
            Self::Discriminant(value) => value.independent(),
            _ => false,
        }
    }
}

struct Evaluator<'a, 'tcx> {
    analysis: &'a Analysis<'a, 'tcx>,
    calls: &'a [Invocation],
    values: &'a mut Locals<Value>,
    cache: &'a RefCell<FxHashMap<(BasicBlock, Arguments), Evaluation>>,
    summaries: &'a RefCell<FxHashMap<(Instance<'tcx>, Arguments), Evaluation>>,
}

impl<'tcx> Evaluator<'_, 'tcx> {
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
            Operand::Copy(place) | Operand::Move(place) => self.place(*place),
            Operand::Constant(constant) => {
                let tcx = self.analysis.tcx;
                let constant =
                    monomorphize(tcx, self.analysis.instance, constant.const_);
                let ty = constant.ty();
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
                if !tcx.is_diagnostic_item(sym::Option, definition.did()) {
                    return Value::Unknown;
                }
                let Ok(layout) = tcx.layout_of(environment.as_query_input(ty))
                else {
                    return Value::Unknown;
                };
                let Variants::Multiple {
                    tag,
                    tag_field,
                    tag_encoding:
                        TagEncoding::Niche {
                            niche_variants,
                            niche_start,
                            ..
                        },
                    ..
                } = &layout.variants
                else {
                    return Value::Unknown;
                };
                let Some((none, _)) = definition
                    .variants()
                    .iter_enumerated()
                    .find(|(_, variant)| variant.fields.is_empty())
                else {
                    return Value::Unknown;
                };
                if niche_variants.start != none || niche_variants.last != none {
                    return Value::Unknown;
                }
                let tag_value =
                    constant.try_eval_bits(tcx, environment).or_else(|| {
                        let rustc_middle::mir::ConstValue::Indirect {
                            alloc_id,
                            offset,
                        } = constant
                            .eval(tcx, environment, rustc_span::DUMMY_SP)
                            .ok()?
                        else {
                            return None;
                        };
                        let allocation =
                            tcx.global_alloc(alloc_id).unwrap_memory();
                        let bytes = allocation
                            .inner()
                            .get_bytes_strip_provenance(
                                &tcx,
                                rustc_middle::mir::interpret::AllocRange {
                                    start: offset
                                        + layout
                                            .fields
                                            .offset(tag_field.as_usize()),
                                    size: tag.size(&tcx),
                                },
                            )
                            .ok()?;
                        if bytes.len() > 16 {
                            return None;
                        }
                        let mut value = [0; 16];
                        match tcx.data_layout.endian {
                            rustc_abi::Endian::Little => {
                                value[..bytes.len()].copy_from_slice(bytes);
                                Some(u128::from_le_bytes(value))
                            }
                            rustc_abi::Endian::Big => {
                                value[16 - bytes.len()..]
                                    .copy_from_slice(bytes);
                                Some(u128::from_be_bytes(value))
                            }
                        }
                    });
                if tag_value == Some(*niche_start) {
                    Value::Enum(vec![Variant {
                        index: none,
                        discriminant: definition
                            .discriminant_for_variant(tcx, none)
                            .val,
                        fields: Vec::new(),
                    }])
                } else {
                    Value::Unknown
                }
            }
            _ => Value::Unknown,
        }
    }

    fn place(&self, place: Place<'tcx>) -> Value {
        if place.is_indirect()
            && let Some(Value::Region(region)) = self.address(place)
            && region.representation == Representation::Pointer
            && region.permits_element()
            && region.exact_address
            && let Some(cell) = region.cells.iter().find(|cell| {
                cell.offset == region.offset
                    && cell.bytes == region.element.size
            })
        {
            let ty = monomorphize(
                self.analysis.tcx,
                self.analysis.instance,
                place
                    .ty(&self.analysis.body.local_decls, self.analysis.tcx)
                    .ty,
            );
            return self
                .integer_value((*cell.value).clone(), ty)
                .unwrap_or(Value::Unknown);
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
        let mut readonly = None;
        if place.projection.is_empty() {
            return Some(Value::Slot {
                origin: self.local_origin(place.local),
                writable: true,
                value: Box::new(value),
            });
        }
        for (index, projection) in place.projection.iter().enumerate() {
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
                    readonly = (!writable).then_some(origin);
                    value = *held;
                }
                (value @ Value::Address { .. }, ProjectionElem::Deref) => {
                    return Some(value);
                }
                (Value::Region(mut region), ProjectionElem::Deref) => {
                    let rest = &place.projection[index + 1..];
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
                    if let Some(origin) = &mut readonly {
                        origin.path.push(field.as_u32());
                    }
                    if index + 1 == place.projection.len()
                        && let Some(origin) = readonly
                    {
                        return Some(Value::Slot {
                            origin,
                            writable: false,
                            value: Box::new(value),
                        });
                    }
                }
                (
                    Value::Enum(variants),
                    ProjectionElem::Downcast(_, selected),
                ) => {
                    if let Some(origin) = &mut readonly {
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
                        || region.exact_address
                            && region.cells.iter().any(|cell| {
                                cell.offset == region.offset
                                    && cell.bytes == region.element.size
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
        if element.size == 0 {
            return None;
        }
        match value {
            Value::Slot {
                origin,
                writable,
                value,
            } => {
                let from = source.builtin_deref(true)?;
                if !super::plain_bytes(tcx, from)
                    || !super::integer_bytes(tcx, pointee)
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
                        let cells = self
                            .integer_contents(value, from)
                            .map(|value| Cell {
                                offset: 0,
                                bytes: allocation.size,
                                value: Box::new(value),
                            })
                            .into_iter()
                            .collect();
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
                    exact_address: true,
                    cells,
                }))
            }
            Value::Region(mut region) if super::integer_bytes(tcx, pointee) => {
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
                | Value::Signed(_)
                | Value::Exposed(..)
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

    fn evaluate(&self, value: &Rvalue<'tcx>) -> (Value, bool) {
        let tcx = self.analysis.tcx;
        let instance = self.analysis.instance;
        if let Rvalue::Cast(CastKind::Transmute, operand, target) = value {
            let source = monomorphize(
                tcx,
                instance,
                operand.ty(&self.analysis.body.local_decls, tcx),
            );
            let target = monomorphize(tcx, instance, *target);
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
                let initialized = matches!(
                    self.operand(operand),
                    Value::Integer(_)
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
                let Value::Slot {
                    origin,
                    writable,
                    value,
                } = self.operand(operand)
                else {
                    return (Value::Unknown, false);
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
                        initialized: matches!(*value, Value::Data(size) if size >= bytes),
                        valid_offset: true,
                        exact_address: true,
                        cells: Vec::new(),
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
                    && matches!(value, Value::Region(_) | Value::Slot { .. })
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
                match *value {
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
                        (Value::Region(region), true)
                    }
                    _ => (Value::Unknown, false),
                }
            }
            Rvalue::Cast(CastKind::IntToInt, operand, target) => {
                if let Value::Unsigned { minimum, maximum } =
                    self.operand(operand)
                {
                    let target = monomorphize(tcx, instance, *target);
                    if let Some(layout) = memory_layout(tcx, target)
                        && layout.bytes > 0
                        && layout.bytes <= 8
                    {
                        let bits = layout.bytes * 8;
                        let limit = (u64::MAX >> (64 - bits))
                            >> u32::from(matches!(target.kind(), ty::Int(_)));
                        if maximum <= limit {
                            return (
                                Value::Unsigned { minimum, maximum },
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
                        let value = value.rewrite(&|value| match value {
                            Value::Slot {
                                origin,
                                writable,
                                value,
                            } => Some(Value::Slot {
                                origin: origin.clone(),
                                writable: *writable && mutable,
                                value: value.clone(),
                            }),
                            Value::Region(region) => {
                                Some(Value::Region(Region {
                                    writable: region.writable && mutable,
                                    ..region.clone()
                                }))
                            }
                            _ => None,
                        });
                        (value, true)
                    })
            }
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
                if let Some(value) =
                    self.pointer_view(source.clone(), source_ty, target_ty)
                {
                    return (value, true);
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
                        && length.origin == region.origin
                        && length.element == region.element
                        && length.offset == region.offset
                        && length.tail >= region.tail
                        && length.valid_offset
                        && region.valid_offset
                        && length.exact_address
                        && region.exact_address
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
                AggregateKind::Tuple | AggregateKind::Adt(..) => (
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
                let lhs = self.operand(&operands.0);
                let rhs = match self.operand(&operands.1) {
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
                if matches!(operation, BinOp::Eq | BinOp::Ne)
                    && let Some(equal) = lhs.pointer_equal(&rhs)
                {
                    return (
                        Value::Truth(equal == (*operation == BinOp::Eq)),
                        false,
                    );
                }
                if let (Value::Region(left), Value::Region(right)) =
                    (&lhs, &rhs)
                    && left.origin == right.origin
                    && left.valid_offset
                    && right.valid_offset
                    && left.exact_address
                    && right.exact_address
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
                    Value::Region(region),
                    Value::Unsigned { minimum, maximum },
                ) = (operation, &lhs, &rhs)
                    && region.valid_offset
                    && region.representation == Representation::Pointer
                    && let (Some(first), Some(last)) = (
                        minimum.checked_mul(region.element.size),
                        maximum.checked_mul(region.element.size),
                    )
                    && last <= region.minimum_bytes
                    && let Some(offset) = region.offset.checked_add(first)
                {
                    let alignment = if minimum == maximum {
                        region.alignment
                    } else {
                        region
                            .alignment
                            .min(1u64 << region.element.size.trailing_zeros())
                    };
                    return (
                        Value::Region(Region {
                            offset,
                            minimum_bytes: region.minimum_bytes - last,
                            exact_bytes: (minimum == maximum)
                                .then(|| {
                                    region.exact_bytes.and_then(|bytes| {
                                        bytes.checked_sub(last)
                                    })
                                })
                                .flatten(),
                            exact_address: region.exact_address
                                && minimum == maximum,
                            alignment,
                            ..region.clone()
                        }),
                        true,
                    );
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
                        || !region.valid_offset
                        || offset > region.minimum_bytes
                    {
                        return (Value::Unknown, false);
                    }
                    let Some(next_offset) = region.offset.checked_add(offset)
                    else {
                        return (Value::Unknown, false);
                    };
                    region.offset = next_offset;
                    region.minimum_bytes -= offset;
                    region.exact_bytes = region
                        .exact_bytes
                        .and_then(|length| length.checked_sub(offset));
                    return (Value::Region(region), true);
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

    fn store(&mut self, origin: &Origin, next: Value) {
        self.rewrite(|value| match value {
            Value::Slot {
                origin: address,
                writable,
                ..
            } if address == origin => Some(Value::Slot {
                origin: address.clone(),
                writable: *writable,
                value: Box::new(next.clone()),
            }),
            Value::Region(region) if &region.origin == origin => Some(Value::Region(Region {
                cells: match &next { Value::Storage { cells, .. } => cells.clone(), _ => Vec::new() },
                initialized: matches!(&next, Value::Data(bytes) if region.exact_bytes.is_some_and(|size| size <= *bytes)),
                ..region.clone()
            })),
            _ => None,
        });
        if origin.calls == self.calls && origin.path.is_empty() {
            self.values.set(origin.argument.as_usize(), next);
        }
    }

    fn region_contents(&mut self, origin: &Origin, cells: &[Cell]) {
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
        if origin.calls == self.calls && origin.path.is_empty() {
            let ty = monomorphize(
                self.analysis.tcx,
                self.analysis.instance,
                self.analysis.body.local_decls[origin.argument].ty,
            );
            if let Some(layout) = memory_layout(self.analysis.tcx, ty) {
                let initialized = match self.values[origin.argument.as_usize()]
                {
                    Value::Storage { initialized, .. } => initialized,
                    Value::Data(bytes) => bytes >= layout.bytes,
                    _ => false,
                };
                self.values.set(
                    origin.argument.as_usize(),
                    Value::Storage {
                        bytes: layout.bytes,
                        initialized,
                        cells: cells.to_vec(),
                    },
                );
            }
        }
    }

    fn store_region(
        &mut self,
        region: &Region,
        bytes: u64,
        next: Option<(Value, Ty<'tcx>)>,
    ) {
        if !region.exact_address {
            self.region_contents(&region.origin, &[]);
            return;
        }
        let Some(end) = region.offset.checked_add(bytes) else {
            self.values.open_all();
            return;
        };
        let mut cells: Vec<Cell> = region
            .cells
            .iter()
            .filter(|cell| {
                cell.offset.checked_add(cell.bytes).is_some_and(|last| {
                    last <= region.offset || cell.offset >= end
                })
            })
            .cloned()
            .collect();
        if let Some(value) =
            next.and_then(|(value, ty)| self.integer_contents(value, ty))
        {
            // Nested values retain their allocation identity and permission;
            // stored snapshots of their contents stay open after a reload.
            let value = value.rewrite(&|value| match value {
                Value::Region(region) => Some(Value::Region(Region {
                    cells: Vec::new(),
                    ..region.clone()
                })),
                Value::Storage {
                    bytes, initialized, ..
                } => Some(Value::Storage {
                    bytes: *bytes,
                    initialized: *initialized,
                    cells: Vec::new(),
                }),
                _ => None,
            });
            if cells.len() < 64 {
                cells.push(Cell {
                    offset: region.offset,
                    bytes,
                    value: Box::new(value),
                });
            }
        }
        cells.sort_by_key(|cell| cell.offset);
        self.region_contents(&region.origin, &cells);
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
        self.values.open_all();
        false
    }

    fn assign(&mut self, statement: &Statement<'tcx>) -> (bool, bool, bool) {
        match &statement.kind {
            StatementKind::Assign(assignment) => {
                let (destination, rvalue) = &**assignment;
                let (next, checked) = self.evaluate(rvalue);
                let initialized = match rvalue {
                    Rvalue::Use(operand, _) => self.read(operand).1,
                    Rvalue::CopyForDeref(place) => {
                        self.read(&Operand::Copy(*place)).1
                    }
                    _ => false,
                };
                let written = self.write(*destination, next);
                (checked, written, initialized)
            }
            StatementKind::StorageLive(local)
            | StatementKind::StorageDead(local) => {
                let origin = self.local_origin(*local);
                self.rewrite(|value| matches!(value, Value::Slot { origin: held, .. } | Value::Region(Region { origin: held, .. }) if *held == origin).then_some(Value::Unknown));
                self.values.set(local.as_usize(), Value::Unknown);
                (false, false, false)
            }
            StatementKind::Intrinsic(_) => {
                self.values.open_all();
                (false, false, false)
            }
            StatementKind::SetDiscriminant { place, .. } => {
                self.write(**place, Value::Unknown);
                (false, false, false)
            }
            _ => (false, false, false),
        }
    }

    fn call(&mut self, block: BasicBlock) -> Option<Arguments> {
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
            && let [Value::Region(pointer), Value::Region(base)] =
                arguments.values.as_slice()
            && pointer.origin == base.origin
            && pointer.valid_offset
            && base.valid_offset
            && pointer.exact_address
            && base.exact_address
            && let Some(element) =
                monomorphize(tcx, self.analysis.instance, generic_args)
                    .types()
                    .next()
            && let Some(layout) = memory_layout(tcx, element)
            && layout.bytes > 0
        {
            let difference =
                i128::from(pointer.offset) - i128::from(base.offset);
            let limit =
                (1i128 << (tcx.data_layout.pointer_size().bits() - 1)) - 1;
            let unsigned =
                tcx.is_intrinsic(definition, sym::ptr_offset_from_unsigned);
            let value = if difference.abs() <= limit
                && difference % i128::from(layout.bytes) == 0
                && (!unsigned || difference >= 0)
            {
                let count = difference / i128::from(layout.bytes);
                if unsigned {
                    Value::Integer(count as u64)
                } else {
                    Value::Signed(count as i64)
                }
            } else {
                Value::Unknown
            };
            self.write(*destination, value);
            return Some(arguments);
        }
        if func.const_fn_def().is_some_and(|(definition, _)| {
            tcx.is_intrinsic(definition, sym::cold_path)
        }) {
            self.write(*destination, Value::Fields(Vec::new()));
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
                (value @ Value::Address { .. }, _) => value.clone(),
                (Value::Region(region), Value::Signed(offset))
                    if *offset >= 0 =>
                {
                    let Some(offset) =
                        (*offset as u64).checked_mul(region.element.size)
                    else {
                        self.write(*destination, Value::Unknown);
                        return Some(arguments);
                    };
                    region.offset.checked_add(offset).map_or(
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
        let mut calls = self.calls.to_vec();
        calls.push(Invocation {
            block,
            caller: self.analysis.instance.def_id(),
        });
        let evaluated = if let Some((definition, generic_args)) =
            func.const_fn_def()
            && arguments
                .values
                .iter()
                .any(|value| !matches!(value, Value::Unknown))
            && calls.len() <= 32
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
        {
            let key = (block, arguments.clone());
            let cached = self.cache.borrow().get(&key).cloned();
            Some(if let Some(cached) = cached {
                cached
            } else {
                let body = tcx.instance_mir(instance.def);
                let used = super::used_arguments(body);
                let mut retained = arguments.clone();
                retained.retain_used(&used);
                let independent =
                    retained.values.iter().all(Value::independent);
                let summary_key = (instance, retained);
                let summary = independent
                    .then(|| self.summaries.borrow().get(&summary_key).cloned())
                    .flatten();
                let mut evaluated =
                    summary.unwrap_or_else(|| {
                        let evaluated = evaluate(
                            Analysis {
                                arguments: Some(&arguments),
                                scalars: None,
                                body,
                                instance,
                                tcx,
                            },
                            &calls,
                            self.summaries,
                        );
                        if independent
                            && evaluated.returned.independent()
                            && evaluated.arguments.iter().zip(&used).all(
                                |(value, used)| !used || value.independent(),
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
                self.cache.borrow_mut().insert(key, evaluated.clone());
                evaluated
            })
        } else {
            None
        };
        let returned = if let Some(evaluated) = evaluated {
            for ((before, after), argument) in
                arguments.values.iter().zip(evaluated.arguments).zip(args)
            {
                let ty = monomorphize(
                    tcx,
                    self.analysis.instance,
                    argument.node.ty(&self.analysis.body.local_decls, tcx),
                );
                if !super::hands_write_access(tcx, ty) {
                    continue;
                }
                match (before, after) {
                    (
                        Value::Slot { origin, .. },
                        Value::Slot {
                            origin: other,
                            value,
                            ..
                        },
                    ) if *origin == other => self.store(origin, *value),
                    (Value::Slot { origin, .. }, _) => {
                        self.store(origin, Value::Unknown)
                    }
                    (
                        Value::Address { origin, .. },
                        Value::Address { dirty: true, .. } | Value::Unknown,
                    ) => self.store(origin, Value::Unknown),
                    (Value::Region(before), Value::Region(after))
                        if before.origin == after.origin =>
                    {
                        self.region_contents(&before.origin, &after.cells);
                        if !after.initialized {
                            self.rewrite(|value| match value {
                                Value::Region(region)
                                    if region.origin == before.origin =>
                                {
                                    Some(Value::Region(Region {
                                        initialized: false,
                                        ..region.clone()
                                    }))
                                }
                                _ => None,
                            });
                        }
                    }
                    (
                        Value::Region(before),
                        Value::Address {
                            origin,
                            dirty: true,
                            ..
                        },
                    ) if before.origin == origin => {
                        self.store(&origin, Value::Unknown);
                    }
                    (Value::Region(region), Value::Unknown)
                        if region.writable =>
                    {
                        self.values.open_all()
                    }
                    _ => {}
                }
            }
            evaluated.returned
        } else {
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
                self.values.open_all();
            }
            Value::Unknown
        };
        self.write(*destination, returned);
        Some(arguments)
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

    fn refine(&mut self, edge: Edge) {
        let TerminatorKind::SwitchInt { discr, targets } =
            &self.analysis.body.basic_blocks[edge.source]
                .terminator()
                .kind
        else {
            return;
        };
        let (minimum_bytes, origin, expected) = match self.operand(discr) {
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
            (region.origin == origin && region.exact_bytes.is_none()).then(
                || {
                    Value::Region(Region {
                        valid_offset: region.valid_offset
                            || minimum_bytes
                                >= region.offset.saturating_add(region.tail),
                        minimum_bytes: region.minimum_bytes.max(
                            minimum_bytes
                                .saturating_sub(region.offset)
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
        if let TerminatorKind::SwitchInt { discr, targets } = &terminator.kind {
            match self.operand(discr) {
                Value::Truth(value) => {
                    return vec![targets.target_for_value(value as u128)];
                }
                Value::Integer(value) => {
                    return vec![targets.target_for_value(value as u128)];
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
    returned: Value,
    arguments: Vec<Value>,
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
            exact_address: true,
            cells: Vec::new(),
        })
    } else if matches!(pointee.kind(), ty::Ref(..)) {
        let value = parameter(tcx, pointee, origin.clone());
        Value::Slot {
            origin,
            writable,
            value: Box::new(value),
        }
    } else {
        if memory_layout(tcx, pointee).is_none() {
            return Value::Unknown;
        }
        Value::Slot {
            origin,
            writable,
            value: Box::new(
                dense_scalar_bytes(tcx, pointee)
                    .map_or(Value::Unknown, Value::Data),
            ),
        }
    }
}

fn join(
    values: &mut Locals<Value>,
    incoming: &Locals<Value>,
    calls: &[Invocation],
    block: BasicBlock,
) -> bool {
    let indices: FxHashSet<_> = values
        .stated()
        .chain(incoming.stated())
        .map(|(index, _)| index)
        .collect();
    let mut changed = false;
    for index in indices {
        let origin = Origin {
            argument: Local::from_usize(index),
            calls: calls.to_vec(),
            path: vec![1, block.as_u32()],
        };
        let next = values[index].clone().meet(incoming[index].clone(), &origin);
        changed |= next != values[index];
        values.set(index, next);
    }
    changed
}

fn evaluate<'tcx>(
    analysis: Analysis<'_, 'tcx>,
    calls: &[Invocation],
    summaries: &RefCell<FxHashMap<(Instance<'tcx>, Arguments), Evaluation>>,
) -> Evaluation {
    let locals = analysis.body.local_decls.len();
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
        let value = if matches!(value, Value::Unknown | Value::Data(_))
            && matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
            && let Some(scalar) = analysis
                .scalars
                .and_then(|arguments| arguments.scalar(index))
        {
            if let Some(value) = scalar.known() {
                if matches!(ty.kind(), ty::Int(_)) {
                    Value::Signed(scalar.smin())
                } else {
                    Value::Integer(value)
                }
            } else if matches!(ty.kind(), ty::Uint(_)) || scalar.smin() >= 0 {
                Value::Unsigned {
                    minimum: scalar.umin(),
                    maximum: scalar.umax(),
                }
            } else {
                value
            }
        } else {
            value
        };
        initial.set(argument.as_usize(), value.clone());
        initial.set(locals + index, value);
    }
    let mut entries = vec![None; analysis.body.basic_blocks.len()];
    entries[START_BLOCK.as_usize()] = Some(initial);
    let cache = RefCell::new(FxHashMap::default());
    let mut pending = VecDeque::from([START_BLOCK]);
    let mut steps = 0;
    while let Some(block) = pending.pop_front() {
        steps += 1;
        if steps > analysis.body.basic_blocks.len().saturating_mul(256) {
            return Evaluation {
                witness: Witness::default(),
                returned: Value::Unknown,
                arguments: vec![Value::Unknown; analysis.body.arg_count],
            };
        }
        let Some(mut values) = entries[block.as_usize()].clone() else {
            continue;
        };
        let data = &analysis.body.basic_blocks[block];
        let mut evaluator = Evaluator {
            analysis: &analysis,
            calls,
            values: &mut values,
            cache: &cache,
            summaries,
        };
        for statement in &data.statements {
            evaluator.assign(statement);
        }
        evaluator.call(block);
        if matches!(
            data.terminator().kind,
            TerminatorKind::Drop { .. } | TerminatorKind::InlineAsm { .. }
        ) {
            evaluator.values.open_all();
        }
        let successors = evaluator.successors(block);
        for successor in successors {
            let mut incoming = values.clone();
            Evaluator {
                analysis: &analysis,
                calls,
                values: &mut incoming,
                cache: &cache,
                summaries,
            }
            .refine(Edge {
                destination: successor,
                source: block,
            });
            let entry = &mut entries[successor.as_usize()];
            let changed = if let Some(entry) = entry {
                join(entry, &incoming, calls, successor)
            } else {
                *entry = Some(incoming);
                true
            };
            if changed {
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
            values: &mut values,
            cache: &cache,
            summaries,
        };
        for (statement_index, statement) in data.statements.iter().enumerate() {
            if let StatementKind::Assign(assignment) = &statement.kind
                && let Value::Exposed(_, exposure) =
                    evaluator.evaluate(&assignment.1).0
            {
                witness.exposed_values.insert(
                    Location {
                        block,
                        statement_index,
                    },
                    exposure,
                );
            }
            let (read, write, initialized) = evaluator.assign(statement);
            let location = Location {
                block,
                statement_index,
            };
            if read {
                witness.memory.insert(location);
            }
            if write {
                witness.writes.insert(location);
            }
            if initialized {
                witness.initialized.insert(location);
            }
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
        if let Some(arguments) = evaluator.call(block) {
            witness.arguments.insert(block, arguments);
            if let TerminatorKind::Call { destination, .. } =
                &data.terminator().kind
            {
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
                Some(previous) => previous.meet(value, &origin),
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
                        held.meet(next, &origin)
                    })
                    .collect(),
                None => next,
            });
        }
    }
    Evaluation {
        witness,
        returned: returned.unwrap_or(Value::Unknown),
        arguments: arguments
            .unwrap_or_else(|| vec![Value::Unknown; analysis.body.arg_count]),
    }
}

pub(super) fn analyze(analysis: Analysis<'_, '_>) -> Witness {
    let root = Invocation {
        block: START_BLOCK,
        caller: analysis.instance.def_id(),
    };
    evaluate(analysis, &[root], &RefCell::new(FxHashMap::default())).witness
}
