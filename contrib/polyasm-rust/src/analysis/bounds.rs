//! Scalar bounds of a body in the abstract domain of the Linux eBPF verifier.
//!
//! Each integer of at most 64 bits reads the register of the Linux verifier
//! that holds it ([`Register`]): the bits it knows (`var_off`) and the arcs
//! of circular numbers its values take at 64 and at 32 bits (`r64`, `r32`),
//! held consistent the way `reg_bounds_sync` holds them. A 64-bit value
//! reads the whole register and a 32-bit value its low half, the subregister
//! a 32-bit instruction reads, so the cut of a 64-bit value to 32 bits and a
//! comparison of that cut narrow the 64-bit value the way a `JMP32` narrows
//! its register. Each arithmetic operation runs the transfer function of its
//! instruction, and a comparison that steers a branch decides the branch the
//! way `is_branch_taken` decides it and narrows both of its operands on each
//! edge (`reg_set_min_max`). A copy, a cut and an extension that leaves the
//! value as it stands share the identity of their source, so the narrowing
//! reaches every value of that identity (`sync_linked_regs`). A comparison
//! of two values with identities records their order, and a later
//! comparison of the same two values reads it, the way a packet range
//! follows a comparison with the packet end. A slice reference carries its
//! length as such a scalar, an enum carries the variant a constructor or a
//! branch settles, and the bytes of an integer carry the integer they come
//! from, so the bytes a value spells and gathers again read the value.
//!
//! The analysis walks every path from the entry. A join takes the hull of
//! both sides, and a loop header widens a bound that keeps moving to the
//! limit of its type. A block the walk never reaches holds no state. A call
//! answers the value the callee returns under the values of its arguments,
//! with the identity of the argument it returns, and a callee that returns
//! on zero paths ends the path of its caller.

use crate::prelude::*;
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::rc::Rc;

use rustc_abi::VariantIdx;
use rustc_data_structures::fx::{FxHashMap, FxHashSet, FxIndexMap};
use rustc_hir::def_id::DefId;
use rustc_middle::mir::interpret::{self, GlobalAlloc, alloc_range};
use rustc_middle::mir::visit::{PlaceContext, Visitor as MirVisitor};
use rustc_middle::mir::{
    AggregateKind, BasicBlock, BinOp, Body, BorrowKind, CastKind, ConstValue, InlineAsmOperand,
    Local, Location, NonDivergingIntrinsic, Operand, Place, ProjectionElem, RETURN_PLACE, Rvalue,
    START_BLOCK, Statement, StatementKind, TerminatorKind, UnOp,
};
use rustc_middle::ty::adjustment::PointerCoercion;
use rustc_middle::ty::{self, Instance, Ty, TyCtxt, TypeVisitableExt};
use rustc_span::{Symbol};
use crate::sym;

use super::locals::{Locals, Open};
use super::monomorphize;
use super::register::{Alu, Jump, Register, sign_extend};

/// The visits after which a loop header widens a bound that keeps moving.
const WIDENING: u32 = 3;
/// Extra exploration after the finite base traversal of a body, or the
/// block visits of a walk that keeps individual loop iterations apart.
const BODY_BUDGET: u32 = 1 << 14;
/// The block visits every walk under one analysis spends together.
const TOTAL_BUDGET: u32 = 1 << 20;
/// The depth of calls a walk follows into their callees.
const DEPTH: u32 = 8;
/// The iterations a walk of one loop takes apart at most.
const ITERATIONS: u64 = 1 << 12;
/// The block visits the walk of one loop that keeps each iteration apart
/// spends ([`Ranges::refine_loops`]).
const LOOP_BUDGET: u32 = 1 << 11;
/// The statements of a block a walk runs on each edge into it apart.
const THREADED_STATEMENTS: usize = 4;
/// The edges into a block a walk runs that block on apart.
const THREADED_EDGES: usize = 4;
/// The blocks one edge runs through apart before it joins.
const THREADED_STEPS: u32 = 8;
/// The conditions a state keeps, the most recent first: a branch reads a
/// condition a few statements after the comparison that records it, and
/// each state of a block keeps its own list.
const CONDITIONS: usize = 64;
/// The orders a state keeps, the most recent first.
const FACTS: usize = 256;
/// The pairs of claims a state keeps apart, the most recent first.
const APART: usize = 16;
/// The largest error number a helper answers negated (`MAX_ERRNO`).
pub(super) const MAX_ERRNO: i64 = 4095;

/// The identities of the registers that may hold null past a join of the
/// locals `left` and `right` into `joined` (`mark_ptr_or_null_regs` on each
/// path the kernel walks apart): the locals that hold null on one side and
/// the register of one identity on the other hold, on every path, null
/// together or that register together, so each of them keeps that identity,
/// and a null check of one settles each. The identity stays apart where the
/// joined locals hold it already, or where some of them hold null on the
/// other side.
fn name_joined_nulls(joined: &mut Locals<Value>, left: &Locals<Value>, right: &Locals<Value>) {
    let mut named: Vec<(usize, bool, u64)> = Vec::new();
    for (index, value) in joined.stated() {
        if !matches!(
            value,
            Value::Pointer(
                _,
                Some(super::kernel::RegisterType::BtfId { nullable: true, id: 0, .. })
            )
        ) {
            continue;
        }
        let (Some(before), Some(incoming)) = (left.get(index), right.get(index)) else {
            continue;
        };
        let side = |null: &Value, held: &Value| {
            null.null_side().then(|| held.btf_payload()).flatten().and_then(|(_, register)| {
                match register {
                    super::kernel::RegisterType::BtfId { id, .. } if id != 0 => Some(id),
                    _ => None,
                }
            })
        };
        if let Some(id) = side(before, incoming) {
            named.push((index, true, id));
        } else if let Some(id) = side(incoming, before) {
            named.push((index, false, id));
        }
    }
    for at in 0..named.len() {
        let (_, null_left, id) = named[at];
        if named.iter().any(|&(_, other, held)| held == id && other != null_left)
            || joined.stated().any(|(_, value)| value.names(&|held| held == id))
        {
            continue;
        }
        for &(index, _, _) in named.iter().filter(|&&(_, _, held)| held == id) {
            if let Value::Pointer(
                flag,
                Some(super::kernel::RegisterType::BtfId { trusted, object, moved, .. }),
            ) = joined[index]
            {
                joined.set(
                    index,
                    Value::Pointer(
                        flag,
                        Some(super::kernel::RegisterType::BtfId {
                            nullable: true,
                            trusted,
                            object,
                            moved,
                            id,
                        }),
                    ),
                );
            }
        }
    }
}

/// Gives the scalars a join of the locals `left` and `right` into `joined`
/// leaves unlinked the identity of the left side where both sides link them
/// the same way (`sync_linked_regs` on each path the kernel walks apart):
/// the locals that hold one identity on the left and one identity on the
/// right, each at the offset zero, hold one register on every path into the
/// join, so they hold one register past it, and a branch on one narrows each
/// of them. The left identity names that group alone on the left, so past
/// the join it names the group alone; a loop head keeps it across the passes
/// of its walk, the identity its entry state holds. Byte views of that same
/// scalar join the group with their original positions and widths.
fn name_joined_scalars(joined: &mut Locals<Value>, left: &Locals<Value>, right: &Locals<Value>) {
    let scalar = |value: &Value| match value {
        Value::Scalar(value) | Value::Bytes(value, ..) | Value::Byte(value, _) => Some(*value),
        _ => None,
    };
    let mut groups: Vec<((u64, u64), Vec<usize>)> = Vec::new();
    for (index, value) in joined.stated() {
        let Some(held) = scalar(value) else {
            continue;
        };
        if held.id != 0 {
            continue;
        }
        let (Some(before), Some(incoming)) =
            (left.get(index).and_then(scalar), right.get(index).and_then(scalar))
        else {
            continue;
        };
        if before.id == 0
            || incoming.id == 0
            || before.offset != Offset::None
            || incoming.offset != Offset::None
            || before.bits != held.bits
            || incoming.bits != held.bits
        {
            continue;
        }
        let key = (before.id, incoming.id);
        match groups.iter_mut().find(|(group, _)| *group == key) {
            Some((_, members)) => members.push(index),
            None => groups.push((key, vec![index])),
        }
    }
    for ((id, _), members) in groups {
        let named = left.stated().filter(|(_, value)| value.names(&|held| held == id)).count();
        if named != members.len()
            || joined.stated().any(|(_, value)| value.names(&|held| held == id))
        {
            continue;
        }
        for index in members {
            let value = joined[index].relabel(&mut |current| if current == 0 { id } else { current });
            joined.set(index, value);
        }
    }
}

/// The BTF register two paths hold where one holds `a` and the other `b`:
/// `PTR_MAYBE_NULL` where either holds it or where `null` holds (the other
/// path holds null), `PTR_TRUSTED` where both hold it, the kernel struct
/// both name, and the identity both hold where the two paths hold one
/// register: a register on one path and null on the other hold a register
/// of its own past the join, which the next copy names.
fn join_btf(
    a: super::kernel::RegisterType,
    b: super::kernel::RegisterType,
    null: bool,
) -> super::kernel::RegisterType {
    match (a, b) {
        (
            super::kernel::RegisterType::BtfId { nullable, trusted, object, moved, id },
            super::kernel::RegisterType::BtfId {
                nullable: other,
                trusted: held,
                object: named,
                moved: away,
                id: same,
            },
        ) => super::kernel::RegisterType::BtfId {
            nullable: nullable || other || null,
            trusted: trusted && held,
            object: if object == named { object } else { None },
            moved: moved || away,
            id: if id == same && !null { id } else { 0 },
        },
        _ => super::kernel::RegisterType::BtfId {
            nullable: true,
            trusted: false,
            object: None,
            moved: true,
            id: 0,
        },
    }
}

fn full(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1 << bits) - 1 }
}

fn signed_min(bits: u32) -> i64 {
    if bits >= 64 { i64::MIN } else { -(1_i64 << (bits - 1)) }
}

fn signed_max(bits: u32) -> i64 {
    if bits >= 64 { i64::MAX } else { (1_i64 << (bits - 1)) - 1 }
}

/// An integer of `bits` bits, read from the register of the Linux verifier
/// that holds it: a value of 64 bits reads the whole register, a value of 32
/// bits its low half (the subregister a 32-bit instruction reads), and a
/// narrower value the register that holds it zero-extended. `id` names the
/// register: every value of one identity reads one register, so a branch
/// that narrows one of them narrows each of them (`sync_linked_regs`), and
/// zero names a register of its value alone.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Scalar {
    bits: u32,
    reg: Register,
    id: u64,
    /// The constant the value adds to the register its identity names
    /// (`BPF_ADD_CONST`, `delta`).
    offset: Offset,
}

/// The constant a linked value adds to the value its identity names: `rX =
/// rY; rX += imm` with the 64-bit or the 32-bit addition.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Offset {
    None,
    Add64(i32),
    Add32(i32),
    /// A bitwise permutation of the same value at this exact integer width.
    Xor(u64),
    /// The extension of the value of `bits` bits that its identity and
    /// `base` name, with its sign or with zeros: a register of its own for
    /// the kernel (`coerce_reg_to_size_sx`, `zext_32_to_64` of a register past
    /// the narrow value), which a branch narrows apart from that value. A
    /// comparison of the extension with a constant leaves the narrow value
    /// within the interval it leaves the extension at, which a checked
    /// operation of the body reads ([`Bound`]).
    Extend {
        bits: u32,
        signed: bool,
        base: Link,
    },
}

/// The link of the value an extension extends to the value its identity
/// names: the same value, or that value plus a constant.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Link {
    None,
    Add64(i32),
    Add32(i32),
}

impl Link {
    fn offset(self) -> Offset {
        match self {
            Self::None => Offset::None,
            Self::Add64(delta) => Offset::Add64(delta),
            Self::Add32(delta) => Offset::Add32(delta),
        }
    }
}

impl Offset {
    fn delta(self) -> i64 {
        match self {
            Self::None | Self::Xor(_) | Self::Extend { .. } => 0,
            Self::Add64(delta) | Self::Add32(delta) => i64::from(delta),
        }
    }

    fn extends(self) -> bool {
        matches!(self, Self::Extend { .. })
    }

    /// The link of a value that is no extension.
    fn link(self) -> Option<Link> {
        match self {
            Self::None => Some(Link::None),
            Self::Add64(delta) => Some(Link::Add64(delta)),
            Self::Add32(delta) => Some(Link::Add32(delta)),
            Self::Xor(_) | Self::Extend { .. } => None,
        }
    }
}

impl Scalar {
    pub(super) fn bit_width(self) -> u32 { self.bits }

    pub(super) fn top(bits: u32) -> Self {
        let reg = if bits >= 64 {
            Register::UNKNOWN
        } else if bits == 32 {
            Register::unknown32()
        } else {
            Register::urange(0, full(bits))
        };
        Self { bits, reg, id: 0, offset: Offset::None }
    }

    pub(super) fn constant(bits: u32, value: u64) -> Self {
        Self { bits, reg: Register::known(value & full(bits)), id: 0, offset: Offset::None }
    }

    /// The value of `bits` bits in `min..=max`, read unsigned.
    fn urange(bits: u32, min: u64, max: u64) -> Self {
        Self {
            bits,
            reg: Register::urange(min & full(bits), max & full(bits)),
            id: 0,
            offset: Offset::None,
        }
    }

    /// The value of `bits` bits in `min..=max` read signed on 64 and on 32
    /// bits, zero among them ([`Register::srange`]).
    fn signed_range(bits: u32, min: i64, max: i64) -> Self {
        Self { bits, reg: Register::srange(min, max), id: 0, offset: Offset::None }
    }

    /// The value of `bits` bits in `min..=max`, read signed.
    fn srange(bits: u32, min: i64, max: i64) -> Self {
        if min >= 0 || max < 0 {
            Self::urange(bits, min as u64, max as u64)
        } else {
            Self::top(bits)
        }
    }

    /// The register that holds the value as a 32-bit or 64-bit instruction
    /// reads it: the register itself for 64 and 32 bits, and the register
    /// cut to the width of a narrower value.
    fn register(self) -> Register {
        if self.bits >= 32 || self.reg.umax() <= full(self.bits) {
            self.reg
        } else {
            let mut reg = self.reg;
            reg.coerce(self.bits);
            reg
        }
    }

    pub(super) fn umin(self) -> u64 {
        match self.bits {
            64 => self.reg.umin(),
            32 => self.reg.u32_min(),
            _ => self.register().u32_min(),
        }
    }

    pub(super) fn umax(self) -> u64 {
        match self.bits {
            64 => self.reg.umax(),
            32 => self.reg.u32_max(),
            _ => self.register().u32_max(),
        }
    }

    pub(super) fn smin(self) -> i64 {
        match self.bits {
            64 => self.reg.smin(),
            32 => self.reg.s32_min(),
            bits => {
                let (low, high) = (self.umin(), self.umax());
                let sign = 1_u64 << (bits - 1);
                if high < sign || low >= sign { sign_extend(bits, low) } else { signed_min(bits) }
            }
        }
    }

    pub(super) fn smax(self) -> i64 {
        match self.bits {
            64 => self.reg.smax(),
            32 => self.reg.s32_max(),
            bits => {
                let (low, high) = (self.umin(), self.umax());
                let sign = 1_u64 << (bits - 1);
                if high < sign || low >= sign { sign_extend(bits, high) } else { signed_max(bits) }
            }
        }
    }

    pub(super) fn known(self) -> Option<u64> {
        (self.umin() == self.umax()).then_some(self.umin())
    }

    /// The power of two every value of the scalar is a multiple of.
    pub(super) fn alignment(self) -> u64 {
        let tnum = self.register().var_off.truncate(self.bits);
        let unknown = tnum.mask | tnum.value;
        if unknown == 0 { 1 << 63 } else { 1 << unknown.trailing_zeros().min(63) }
    }

    fn with_id(self, id: u64) -> Self {
        let offset = if id == 0 { Offset::None } else { self.offset };
        Self { id, offset, ..self }
    }

    pub(super) fn anonymous(self) -> Self { self.with_id(0) }

    /// Two completed walks of the same current value: retain the path's
    /// identity and intersect its numeric facts with the memory summary.
    /// Stores and joins combine separate values through `union` instead.
    pub(super) fn current_read(self, memory: Self) -> Self {
        if self.bits != memory.bits { return self }
        match self.register().meet(memory.register()) {
            Some(reg) => Self { reg, ..if self.id != 0 { self } else { memory } },
            None => self.union(memory, false).anonymous(),
        }
    }

    pub(super) fn current_load(self, memory: Self, location: Location) -> Self {
        if self.id == site(location, LOAD) && self.bits == memory.bits {
            memory.current_read(self)
        } else {
            self.current_read(memory)
        }
    }

    pub(super) fn byte_slice(self, first: u64, bytes: u64) -> Self {
        let value = if first == 0 { self } else { self.shift(Alu::Rsh, Some(first * 8)) };
        value.cast((bytes * 8) as u32, false)
    }

    pub(super) fn union(self, other: Self, widen: bool) -> Self {
        let linked = self.id == other.id && self.offset == other.offset;
        Self {
            bits: self.bits,
            reg: self.reg.union(other.reg, widen),
            id: if linked { self.id } else { 0 },
            offset: if linked { self.offset } else { Offset::None },
        }
    }

    /// The value `self` holds once a branch leaves `known` for a value of
    /// the same identity (`sync_linked_regs`): the register of `known`, plus
    /// the difference of the two offsets where they differ. A 32-bit and a
    /// 64-bit offset hold apart, and so does an extension, a register of its
    /// own: `self` stays as it stands.
    fn linked(self, known: Self) -> Self {
        if self.offset.extends() || known.offset.extends() {
            return self;
        }
        if matches!(self.offset, Offset::Xor(_)) || matches!(known.offset, Offset::Xor(_)) {
            if self.bits != known.bits { return self; }
            let mask = |offset| match offset {
                Offset::None => Some(0), Offset::Xor(mask) => Some(mask), _ => None,
            };
            let Some((left, right)) = mask(self.offset).zip(mask(known.offset)) else { return self; };
            let mut reg = known.register().alu(Alu::Xor, Register::known(left ^ right), self.bits <= 32);
            if self.bits < 32 { reg.coerce(self.bits); }
            return Self { reg, ..self };
        }
        if self.offset == known.offset || self.offset.delta() == known.offset.delta() {
            return Self { reg: known.reg, ..self };
        }
        let add32 = match (self.offset, known.offset) {
            (Offset::Add32(_), Offset::Add64(_)) | (Offset::Add64(_), Offset::Add32(_)) => {
                return self;
            }
            (Offset::Add32(_), _) | (_, Offset::Add32(_)) => true,
            _ => false,
        };
        let reg = known.reg.add_const(self.offset.delta() - known.offset.delta(), add32);
        Self { reg, ..self }
    }

    /// The register `self + constant` links to the identity of `self`
    /// (`BPF_ADD_CONST`): a 64-bit addition of a constant within 32 signed
    /// bits, or a 32-bit addition to a value within 32 bits, to a value of
    /// zero offset.
    fn add_link(self, constant: i64, result: Self) -> Self {
        if self.id == 0 || self.offset != Offset::None || self.bits < 32 {
            return result;
        }
        let Ok(delta) = i32::try_from(constant) else {
            return result;
        };
        let offset = if self.bits == 64 {
            Offset::Add64(delta)
        } else if self.reg.umax() <= u64::from(u32::MAX) {
            Offset::Add32(delta)
        } else {
            return result;
        };
        Self { id: self.id, offset, ..result }
    }

    /// The value of `self <op> other` (`adjust_scalar_min_max_vals`): a
    /// 64-bit value runs the 64-bit instruction, a 32-bit value the 32-bit
    /// one, and a narrower value the 32-bit one on its zero-extended
    /// register, or on its sign-extended one for a signed division,
    /// remainder or right shift, then keeps its low bits.
    pub(super) fn alu(self, op: Alu, other: Self) -> Self {
        let bits = self.bits;
        if matches!(op, Alu::Sub) && let Some(value) = self.difference(other) {
            return Self::constant(bits, value);
        }
        let reg = match bits {
            64 => self.reg.alu(op, other.register(), false),
            32 => self.reg.alu(op, other.register(), true),
            _ => {
                let extend = |scalar: Self| {
                    let mut reg = scalar.register();
                    if bits % 8 == 0 && matches!(op, Alu::SignedDiv | Alu::SignedMod | Alu::Arsh) {
                        reg.coerce_subreg_sx(bits / 8);
                        reg.zext();
                        reg.sync();
                    }
                    reg
                };
                let mut reg = extend(self).alu(op, extend(other), true);
                reg.coerce(bits);
                reg
            }
        };
        let result = Self { bits, reg, id: 0, offset: Offset::None };
        if matches!(op, Alu::Xor) && self.bits == other.bits {
            let linked = |value: Self, mask: u64| {
                if value.id == 0 { return None; }
                let prior = match value.offset {
                    Offset::None => 0, Offset::Xor(mask) => mask, _ => return None,
                };
                let mask = (prior ^ mask) & full(bits);
                Some(Self { id: value.id,
                    offset: if mask == 0 { Offset::None } else { Offset::Xor(mask) }, ..result })
            };
            if let Some(value) = other.known().and_then(|mask| linked(self, mask))
                .or_else(|| self.known().and_then(|mask| linked(other, mask))) {
                return value;
            }
        }
        result
    }

    fn difference(self, other: Self) -> Option<u64> {
        if self.bits != other.bits || self.id == 0 || self.id != other.id { return None; }
        if self.offset == other.offset { return Some(0); }
        let modular = match self.bits {
            64 => matches!(self.offset, Offset::None | Offset::Add64(_))
                && matches!(other.offset, Offset::None | Offset::Add64(_)),
            32 => matches!(self.offset, Offset::None | Offset::Add32(_) | Offset::Add64(_))
                && matches!(other.offset, Offset::None | Offset::Add32(_) | Offset::Add64(_)),
            _ => false,
        };
        modular.then(|| (self.offset.delta() - other.offset.delta()) as u64 & full(self.bits))
    }

    /// Equality of the same current scalar expression, or of disjoint
    /// numeric sets. A width change gives bitwise expressions a fresh identity.
    pub(super) fn equal(self, other: Self) -> Option<bool> {
        if self.bits != other.bits { return None; }
        if let Some(difference) = self.difference(other) { return Some(difference == 0); }
        if self.id != 0 && self.id == other.id {
            let mask = |offset| match offset {
                Offset::None => Some(0), Offset::Xor(mask) => Some(mask), _ => None,
            };
            if let Some((left, right)) = mask(self.offset).zip(mask(other.offset)) {
                return Some(left == right);
            }
        }
        self.register().branch_taken(other.register(), Jump::Eq, self.bits <= 32)
    }

    pub(super) fn ordered_difference(self, other: Self) -> Option<u64> {
        let value = self.difference(other)?;
        let low = i128::from(self.umin()) - i128::from(other.umax());
        let high = i128::from(self.umax()) - i128::from(other.umin());
        let wrapped = i128::from(value) - (1i128 << self.bits);
        (i128::from(value) >= low && i128::from(value) <= high
            && (wrapped < low || wrapped > high)).then_some(value)
    }

    pub(super) fn shifted_index(self, delta: i64) -> Self {
        let value = self.alu(Alu::Add, Self::constant(self.bits, delta as u64));
        self.add_link(delta, value)
    }

    pub(super) fn checked_index_sum(self, other: Self) -> Option<Self> {
        (self.bits == other.bits
            && self.umax().checked_add(other.umax())? <= full(self.bits))
            .then(|| self.alu(Alu::Add, other))
    }

    pub(super) fn checked_signed_index_sum(self, other: Self) -> Option<Self> {
        if self.bits != other.bits { return None; }
        let low = i128::from(self.smin()) + i128::from(other.smin());
        let high = i128::from(self.smax()) + i128::from(other.smax());
        if low < i128::from(signed_min(self.bits))
            || high > i128::from(signed_max(self.bits)) { return None; }
        Some(self.alu(Alu::Add, other).current_read(Self::srange(self.bits, low as i64, high as i64)))
    }

    pub(super) fn checked_index_difference(self, other: Self) -> Option<Self> {
        (self.bits == other.bits && self.smin() >= 0 && other.smin() >= 0
            && self.umin() >= other.umax()).then(|| self.alu(Alu::Sub, other))
    }

    /// A shift by `amount`, the masked amount of a MIR shift.
    fn shift(self, op: Alu, amount: Option<u64>) -> Self {
        match amount {
            Some(amount) => self.alu(op, Self::constant(self.bits, amount % u64::from(self.bits))),
            None => Self::top(self.bits),
        }
    }

    pub(super) fn not(self) -> Self {
        self.alu(Alu::Xor, Self::constant(self.bits, full(self.bits)))
    }

    pub(super) fn negate(self) -> Self {
        let reg = match self.bits {
            64 => self.reg.neg(false),
            32 => self.reg.neg(true),
            bits => {
                let mut reg = self.register().neg(true);
                reg.coerce(bits);
                reg
            }
        };
        Self { bits: self.bits, reg, id: 0, offset: Offset::None }
    }

    /// The value of the register of `self` read at `bits` bits: the same
    /// register with the same identity, apart from an extension, whose
    /// source reads at its own width alone.
    fn resized(self, bits: u32) -> Self {
        if self.offset.extends() || matches!(self.offset, Offset::Xor(_)) {
            Self { bits, id: 0, offset: Offset::None, ..self }
        } else {
            Self { bits, ..self }
        }
    }

    /// The extension of `self` to `bits` bits in the new register `reg`,
    /// with its sign or with zeros as `signed` names: a value of its own,
    /// which names the identity of `self` as its source ([`Offset::Extend`]).
    fn extension(self, bits: u32, reg: Register, signed: bool) -> Self {
        let (id, offset) = match self.offset.link() {
            Some(base) if self.id != 0 => {
                (self.id, Offset::Extend { bits: self.bits, signed, base })
            }
            _ => (0, Offset::None),
        };
        Self { bits, reg, id, offset }
    }

    /// The value at `bits` bits. A cut to 32 bits reads the subregister of
    /// the same register; a cut or an extension that leaves the value as it
    /// stands keeps the register (a `w = w` move of a value within 32 bits,
    /// `get_reg_width`); every other cut writes a new register
    /// (`coerce_reg_to_size`), and every other extension a new register that
    /// names its source ([`Scalar::extension`]: `zext_32_to_64`,
    /// `coerce_reg_to_size_sx`).
    pub(super) fn cast(self, bits: u32, signed: bool) -> Self {
        let from = self.bits;
        if bits == from {
            return self;
        }
        if bits < from {
            if from == 64 && bits == 32 || self.reg.umax() <= full(bits) {
                return self.resized(bits);
            }
            let mut reg = self.reg;
            reg.coerce(bits);
            return Self { bits, reg, id: 0, offset: Offset::None };
        }
        if !signed || self.smin() >= 0 {
            if self.reg.umax() <= full(from) {
                return self.resized(bits);
            }
            let mut reg = self.reg;
            if from == 32 {
                reg.zext();
                reg.sync();
            } else {
                reg.coerce(from);
            }
            return self.extension(bits, reg, false);
        }
        let mut reg = self.register();
        if from % 8 != 0 {
            return Self::top(bits);
        }
        if bits == 64 {
            reg.coerce_sx(from / 8);
            reg.sync();
        } else {
            reg.coerce_subreg_sx(from / 8);
            reg.zext();
            reg.sync();
            if bits < 32 {
                reg.coerce(bits);
            }
        }
        self.extension(bits, reg, true)
    }

    /// The value reading `reg`, the register a branch leaves for it: a
    /// narrower value keeps the low bits of the register, met with what it
    /// holds; `None` where the two hold zero values together.
    fn narrowed(self, reg: Register) -> Option<Self> {
        if self.bits >= 32 {
            return Some(Self { reg, ..self });
        }
        let mut reg = reg;
        reg.coerce(self.bits);
        let reg = self.register().meet(reg)?;
        Some(Self { reg, ..self })
    }

    /// The value a byte swap of its bytes leaves.
    fn swap_bytes(self) -> Self {
        if self.bits % 8 != 0 || self.bits < 16 {
            return self.with_id(0);
        }
        Self { bits: self.bits, reg: self.register().bswap(self.bits), id: 0, offset: Offset::None }
    }

    /// The byte at `index` of the little-endian bytes of the value.
    fn byte(self, index: u8) -> Self {
        self.byte_slice(u64::from(index), 1)
    }
}

/// An order between two values with identities, which a comparison on a
/// branch establishes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Fact {
    lhs: u64,
    rhs: u64,
    signed: bool,
    strict: bool,
    bits: u32,
}

/// An address expression keeps its base separate from its byte displacement.
/// It carries scalar relationships only; memory authority stays in the byte
/// provenance analysis.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Relative {
    base: Scalar,
    offset: Scalar,
    // The byte displacement is an ordinary nonnegative address difference.
    // A byte-allocation fact must establish every nonzero pointer step.
    linear: bool,
    exposed: bool,
    view_bits: u32,
    sign_extended: bool,
}

impl Relative {
    fn new(bits: u32, id: u64) -> Self {
        Self { base: Scalar::top(bits).with_id(id), offset: Scalar::constant(bits, 0), linear: true, exposed: false, view_bits: bits, sign_extended: false }
    }

    fn comparison(self) -> Option<Scalar> {
        (self.offset.known() == Some(0)).then(|| self.base.cast(self.view_bits, self.sign_extended))
    }

    fn relabel(self, label: &mut impl FnMut(u64) -> u64) -> Self {
        Self { base: self.base.with_id(label(self.base.id)), offset: self.offset.with_id(label(self.offset.id)), ..self }
    }

    fn replace(self, id: u64, known: Scalar) -> Self {
        Self {
            base: if self.base.id == id { self.base.linked(known) } else { self.base },
            offset: if self.offset.id == id { self.offset.linked(known) } else { self.offset },
            ..self
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum Value {
    Top,
    Scalar(Scalar),
    /// A reference to a slice, with its length.
    Slice(Scalar, Relative),
    Relative(Relative),
    Fields(Rc<[Value]>),
    Variant(VariantIdx, Rc<[Value]>),
    /// The variants an enum holds past a join of paths that hold different
    /// variants, each with its fields, in the order of their indices: the
    /// kernel walks the register of each path apart (`push_stack`), so a
    /// switch on the discriminant names the variant of each of its edges and
    /// the fields that variant holds there.
    Variants(Rc<[(VariantIdx, Rc<[Value]>)]>),
    /// The `count` bytes from byte `first` of the little-endian bytes of an
    /// integer, an array of `u8`.
    Bytes(Scalar, u8, u8),
    /// The byte at an index of the little-endian bytes of an integer.
    Byte(Scalar, u8),
    /// A pointer into a static, at the byte offset the scalar holds: the
    /// value of the map the loader creates for the data of the program
    /// (`BPF_PSEUDO_MAP_VALUE`), which a load at a constant offset of a
    /// frozen read-only map reads as the constant it holds
    /// (`bpf_map_direct_read`).
    Address(DefId, Scalar),
    /// A reference to a frame slot of a caller, with the value the slot
    /// holds: the register a store spills there (`save_register_state`),
    /// which each load through the reference fills with its identity
    /// (`copy_register_state`), so a branch on one load narrows the slot and
    /// every later load (`sync_linked_regs`).
    Slot(Rc<Value>),
    /// A reference to the frame slot of a local of the body (`PTR_TO_STACK`
    /// at the offset of the local): a load through it reads the value the
    /// local holds, and a store through it writes the local.
    Frame(Local),
    /// An address the program holds as an integer: the register of a pointer
    /// the program reads through `expose_provenance` or `addr`, which the
    /// kernel keeps typed as that pointer (`reg->type` stays a pointer type
    /// through every move, spill and fill). A value that may hold such an
    /// address on some path reads as one, so a join keeps it; the flag holds
    /// where every path holds the address, and clears where some path may
    /// hold a scalar there. A socket a context load answers carries the
    /// register type the kernel gives it (`PTR_TO_SOCKET` and the rest), and
    /// an argument slot of a BTF program or a member of a kernel object the
    /// type BTF gives it (`PTR_TO_BTF_ID`), which the reading of the program
    /// spells: a pointer to a kernel struct holds the object, and an integer
    /// holds the scalar of the member.
    Pointer(bool, Option<super::kernel::RegisterType>),
    /// A pointer into the program context at the byte offset the scalar
    /// holds (`PTR_TO_CTX`), the context the loader hands over in `r1`.
    Context(super::kernel::Context, Scalar),
}

impl Open for Value {
    fn open() -> Self {
        Self::Top
    }
}

impl Value {
    /// The variants an enum value holds with their fields: one for a value of
    /// one variant, each for a value that holds several, and the empty list for
    /// every other value.
    fn variants(&self) -> Rc<[(VariantIdx, Rc<[Value]>)]> {
        match self {
            Self::Variant(variant, fields) => Rc::from([(*variant, fields.clone())]),
            Self::Variants(variants) => variants.clone(),
            _ => Rc::from([]),
        }
    }

    /// The value with `part` applied to each field of each variant it holds.
    fn each_variant(&self, part: impl Fn(&Self) -> Self) -> Self {
        match self {
            Self::Variants(variants) => Self::Variants(
                variants
                    .iter()
                    .map(|(variant, fields)| (*variant, fields.iter().map(&part).collect()))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// The value with a byte read as the scalar it holds.
    fn bytes_read(self) -> Self {
        match self {
            Self::Byte(..) => self.scalar().map_or(Self::Top, Self::Scalar),
            other => other,
        }
    }

    pub(super) fn scalar(&self) -> Option<Scalar> {
        match self {
            Self::Scalar(scalar) => Some(*scalar),
            Self::Byte(source, index) => Some(source.byte(*index)),
            _ => None,
        }
    }

    fn with_memory(self, memory: Self) -> Self {
        match (&self, &memory) {
            // A memory category for this same read supplies address presence;
            // its numeric walk can retain the more precise base expression.
            // Partial address bytes keep their separate open category.
            (Self::Relative(address), Self::Pointer(true, None)) if address.exposed => self,
            (Self::Scalar(value), Self::Scalar(actual)) if value.bits == actual.bits => {
                // Both walks describe this read. Keep the current path's
                // range and identity when the memory summary also covers
                // other loop visits or call inputs.
                Self::Scalar(value.current_read(*actual))
            }
            // A byte keeps its source and position when that representation
            // also captures the current memory range. A narrower current
            // load contributes its range and identity to the scalar read.
            (Self::Byte(source, index), Self::Scalar(actual)) if actual.bits == 8 => {
                let byte = source.byte(*index);
                let current = byte.current_read(*actual);
                if current.register() == byte.register() { self }
                else { Self::Scalar(current) }
            }
            (Self::Fields(values), Self::Fields(actual)) if values.len() == actual.len() => {
                Self::Fields(values.iter().zip(actual.iter())
                    .map(|(value, actual)| value.clone().with_memory(actual.clone())).collect())
            }
            _ => memory,
        }
    }

    fn definite_address(&self, bits: u32, pointer: u32) -> bool {
        bits >= pointer && match self {
            Self::Pointer(true, _) => self.holds_pointer(),
            Self::Relative(address) => address.exposed
                && address.base.bits == pointer && address.view_bits == bits
                && (bits == pointer || !address.sign_extended),
            _ => false,
        }
    }

    fn comparison_scalar(&self) -> Option<Scalar> {
        match self {
            Self::Relative(address) => address.comparison(),
            _ => self.scalar(),
        }
    }

    /// Whether some part of the value may hold an address the program holds
    /// as an integer ([`Value::Pointer`]).
    pub(super) fn holds_pointer(&self) -> bool {
        match self {
            // A BTF register the program computes with reads as the scalar of
            // the member its BTF type names.
            Self::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. })) => false,
            Self::Pointer(..) => true,
            Self::Relative(address) => address.exposed,
            Self::Fields(fields) | Self::Variant(_, fields) => {
                fields.iter().any(Self::holds_pointer)
            }
            Self::Variants(variants) => {
                variants.iter().any(|(_, fields)| fields.iter().any(Self::holds_pointer))
            }
            Self::Slot(held) => held.holds_pointer(),
            Self::Top
            | Self::Scalar(_)
            | Self::Slice(..)
            | Self::Bytes(..)
            | Self::Byte(..)
            | Self::Address(..)
            | Self::Context(..)
            | Self::Frame(_) => false,
        }
    }

    /// Whether some part of the value holds a BTF register
    /// ([`super::kernel::RegisterType::BtfId`]).
    fn holds_btf_register(&self) -> bool {
        match self {
            Self::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. })) => true,
            Self::Fields(fields) | Self::Variant(_, fields) => {
                fields.iter().any(Self::holds_btf_register)
            }
            Self::Variants(variants) => {
                variants.iter().any(|(_, fields)| fields.iter().any(Self::holds_btf_register))
            }
            Self::Slot(held) => held.holds_btf_register(),
            _ => false,
        }
    }

    /// The BTF register a value holds as its one part, past structs whose
    /// other parts hold zero bytes (`NonNull`, `PhantomData`) and the
    /// variant of an enum that holds it (`Some`): its flag and its register
    /// type.
    fn btf_payload(&self) -> Option<(bool, super::kernel::RegisterType)> {
        match self {
            Self::Pointer(flag, Some(register @ super::kernel::RegisterType::BtfId { .. })) => {
                Some((*flag, *register))
            }
            Self::Fields(fields) | Self::Variant(_, fields) => {
                let mut parts = fields
                    .iter()
                    .filter(|part| !matches!(part, Self::Fields(empty) if empty.is_empty()));
                let part = parts.next()?;
                if parts.next().is_some() {
                    return None;
                }
                part.btf_payload()
            }
            _ => None,
        }
    }

    /// Whether the value holds the null of a pointer: a variant without
    /// fields (`None`) or the scalar zero (`ptr::null`).
    fn null_side(&self) -> bool {
        match self {
            Self::Variant(_, fields) => fields.is_empty(),
            Self::Scalar(scalar) => scalar.known() == Some(0),
            _ => false,
        }
    }

    fn join(&self, other: &Self, widen: bool) -> Self {
        match (self, other) {
            // `PTR_MAYBE_NULL`: a BTF register on one path and null on the
            // other (`Some` and `None` of `Option<NonNull<T>>`, an object
            // pointer and `ptr::null`) hold one register that may hold null,
            // which a null check settles (`mark_ptr_or_null_regs`).
            (held, null) | (null, held)
                if null.null_side()
                    && let Some((flag, register)) = held.btf_payload() =>
            {
                Self::Pointer(flag, Some(join_btf(register, register, true)))
            }
            // A BTF register and a struct or a variant that holds it as its
            // one part hold that one register.
            (Self::Pointer(..), Self::Fields(_) | Self::Variant(..))
            | (Self::Fields(_) | Self::Variant(..), Self::Pointer(..))
                if let Some((a, register)) = self.btf_payload()
                    && let Some((b, other)) = other.btf_payload() =>
            {
                Self::Pointer(a && b, Some(join_btf(register, other, false)))
            }
            // Two BTF registers hold `PTR_MAYBE_NULL` where either holds it.
            (
                Self::Pointer(a, Some(register @ super::kernel::RegisterType::BtfId { .. })),
                Self::Pointer(b, Some(other @ super::kernel::RegisterType::BtfId { .. })),
            ) => Self::Pointer(*a && *b, Some(join_btf(*register, *other, false))),
            (Self::Pointer(a, sock), Self::Pointer(b, other)) => {
                Self::Pointer(*a && *b, if sock == other { *sock } else { None })
            }
            // A BTF register on one side and a scalar on the other hold the
            // scalar the member names on both.
            (
                Self::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. })),
                Self::Scalar(scalar),
            )
            | (
                Self::Scalar(scalar),
                Self::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. })),
            ) => Self::Scalar(Scalar::top(scalar.bits)),
            (Self::Pointer(_, sock), _) | (_, Self::Pointer(_, sock)) => {
                Self::Pointer(false, *sock)
            }
            (Self::Context(a, x), Self::Context(b, y)) if a == b && x.bits == y.bits => {
                Self::Context(*a, x.union(*y, widen).with_id(0))
            }
            (Self::Scalar(a), Self::Scalar(b)) if a.bits == b.bits => {
                Self::Scalar(a.union(*b, widen))
            }
            (Self::Slice(a, x), Self::Slice(b, y)) if a.bits == b.bits => {
                let address = if x.base.id != 0 && x.base.id == y.base.id && x.offset == y.offset {
                    Relative { base: x.base.union(y.base, widen), linear: x.linear && y.linear, ..*x }
                } else { Relative::new(a.bits, 0) };
                Self::Slice(a.union(*b, widen), address)
            }
            (Self::Relative(a), Self::Relative(b))
                if a.base.id != 0 && a.base.id == b.base.id && a.exposed == b.exposed && a.view_bits == b.view_bits && a.sign_extended == b.sign_extended => {
                Self::Relative(Relative { base: a.base.union(b.base, widen), offset: a.offset.union(b.offset, widen), linear: a.linear && b.linear, ..*a })
            }
            (Self::Relative(a), Self::Scalar(b)) | (Self::Scalar(b), Self::Relative(a))
                if !a.exposed && a.offset.known() == Some(0) && a.base.bits == b.bits => {
                Self::Relative(Relative { base: a.base.union(*b, widen), ..*a })
            }
            (Self::Relative(a), _) | (_, Self::Relative(a)) if a.exposed => Self::Pointer(false, None),
            (Self::Bytes(a, first, count), Self::Bytes(b, other_first, other_count))
                if a.bits == b.bits && first == other_first && count == other_count =>
            {
                Self::Bytes(a.union(*b, widen), *first, *count)
            }
            (Self::Byte(a, index), Self::Byte(b, other)) if a.bits == b.bits && index == other => {
                Self::Byte(a.union(*b, widen), *index)
            }
            (Self::Address(a, x), Self::Address(b, y)) if a == b && x.bits == y.bits => {
                Self::Address(*a, x.union(*y, widen).with_id(0))
            }
            (Self::Fields(a), Self::Fields(b)) if a.len() == b.len() => {
                Self::Fields(a.iter().zip(b.iter()).map(|(a, b)| a.join(b, widen)).collect())
            }
            (Self::Variant(v, a), Self::Variant(w, b)) if v == w && a.len() == b.len() => {
                Self::Variant(*v, a.iter().zip(b.iter()).map(|(a, b)| a.join(b, widen)).collect())
            }
            // Two paths that hold different variants keep each variant with
            // its fields, the fields of one variant both paths hold joined.
            (Self::Variant(..) | Self::Variants(_), Self::Variant(..) | Self::Variants(_)) => {
                let mut variants: Vec<(VariantIdx, Rc<[Value]>)> = self.variants().to_vec();
                for (variant, fields) in other.variants().iter() {
                    match variants.iter_mut().find(|(held, _)| held == variant) {
                        Some((_, held)) if held.len() == fields.len() => {
                            *held = held
                                .iter()
                                .zip(fields.iter())
                                .map(|(a, b)| a.join(b, widen))
                                .collect();
                        }
                        Some(_) => return Self::Top,
                        None => variants.push((*variant, fields.clone())),
                    }
                }
                variants.sort_by_key(|(variant, _)| *variant);
                Self::Variants(variants.into())
            }
            (Self::Slot(a), Self::Slot(b)) => Self::Slot(Rc::new(a.join(b, widen))),
            (Self::Frame(a), Self::Frame(b)) if a == b => Self::Frame(*a),
            _ => Self::Top,
        }
    }

    /// The value with every reference to a frame slot of the body read as
    /// unknown, for a value that leaves the frame of the body.
    fn without_frames(&self) -> Self {
        match self {
            Self::Frame(_) => Self::Top,
            Self::Fields(fields) => Self::Fields(fields.iter().map(Self::without_frames).collect()),
            Self::Variant(variant, fields) => {
                Self::Variant(*variant, fields.iter().map(Self::without_frames).collect())
            }
            Self::Variants(_) => self.each_variant(Self::without_frames),
            other => other.clone(),
        }
    }

    /// The value with every frame slot it holds read as unknown, or `None`
    /// where it holds none.
    fn without_slots(&self) -> Option<Self> {
        self.with_slots(&Self::clobbered_slot)
    }

    /// The value a write the walk leaves open leaves in place of `held`: an
    /// address the program holds as an integer may stay in the slot, so a
    /// value that may hold one reads as one ([`Value::Pointer`]), and every
    /// other value reads as unknown.
    fn clobbered(held: &Self) -> Self {
        if held.holds_pointer() { Self::Pointer(false, None) } else { Self::Top }
    }

    /// The reference to a frame slot of a caller that held `held`, past a
    /// write the walk leaves open: the slot that may hold an address the
    /// program holds as an integer stays named with that address, and every
    /// other slot reads as unknown.
    fn clobbered_slot(held: &Self) -> Self {
        if held.holds_pointer() {
            Self::Slot(Rc::new(Self::Pointer(false, None)))
        } else {
            Self::Top
        }
    }

    /// The value with every frame slot it holds still named and holding the
    /// unknown register of its shape, or `None` where it holds none: a local
    /// function stores a whole register into a slot of its caller
    /// (`save_register_state`), so the slot keeps a spilled register whose
    /// value the walk reads as unknown.
    fn with_spilled_slots(&self) -> Option<Self> {
        self.with_slots(&|held| {
            held.unknown_register()
                .map_or_else(|| Self::clobbered_slot(held), |held| Self::Slot(Rc::new(held)))
        })
    }

    /// The value with each frame slot it holds replaced by `slot` of the
    /// value the slot holds, or `None` where it holds none.
    fn with_slots(&self, slot: &impl Fn(&Self) -> Self) -> Option<Self> {
        match self {
            Self::Slot(held) => Some(slot(held)),
            Self::Fields(fields) | Self::Variant(_, fields)
                if fields.iter().any(|field| field.with_slots(slot).is_some()) =>
            {
                let fields = fields
                    .iter()
                    .map(|field| field.with_slots(slot).unwrap_or_else(|| field.clone()))
                    .collect();
                Some(match self {
                    Self::Variant(variant, _) => Self::Variant(*variant, fields),
                    _ => Self::Fields(fields),
                })
            }
            Self::Variants(variants)
                if variants.iter().any(|(_, fields)| {
                    fields.iter().any(|field| field.with_slots(slot).is_some())
                }) =>
            {
                Some(
                    self.each_variant(|field| {
                        field.with_slots(slot).unwrap_or_else(|| field.clone())
                    }),
                )
            }
            _ => None,
        }
    }

    /// The unknown register of the shape of a value a frame slot holds: an
    /// integer, or a struct of integers, each the unknown register of its own
    /// slot.
    fn unknown_register(&self) -> Option<Self> {
        match self {
            Self::Scalar(scalar) => Some(Self::Scalar(Scalar::top(scalar.bits))),
            Self::Pointer(..) => Some(Self::Pointer(false, None)),
            Self::Relative(address) => Some(if address.exposed { Self::Pointer(false, None) } else { Self::Top }),
            Self::Fields(fields) => {
                fields.iter().map(Self::unknown_register).collect::<Option<_>>().map(Self::Fields)
            }
            _ => None,
        }
    }

    /// The value a frame slot keeps past a call that reads it alone: each
    /// pointer register it holds stays as the slot spilled it, a register of
    /// a pointer type among them, and each scalar reads as unknown.
    fn kept_registers(&self) -> Self {
        match self {
            Self::Pointer(..)
            | Self::Relative(_)
            | Self::Context(..)
            | Self::Address(..)
            | Self::Frame(_)
            | Self::Slice(..) => self.clone(),
            Self::Fields(fields) => Self::Fields(fields.iter().map(Self::kept_registers).collect()),
            Self::Variant(variant, fields) => {
                Self::Variant(*variant, fields.iter().map(Self::kept_registers).collect())
            }
            Self::Variants(_) => self.each_variant(Self::kept_registers),
            Self::Slot(held) => Self::Slot(Rc::new(held.kept_registers())),
            Self::Scalar(scalar) => Self::Scalar(Scalar::top(scalar.bits)),
            Self::Top | Self::Bytes(..) | Self::Byte(..) => Self::Top,
        }
    }

    /// The value with every identity cleared.
    fn anonymous(&self) -> Self {
        self.relabel(&mut |_| 0)
    }

    fn relabel(&self, label: &mut impl FnMut(u64) -> u64) -> Self {
        match self {
            Self::Top => Self::Top,
            Self::Scalar(scalar) => Self::Scalar(scalar.with_id(label(scalar.id))),
            Self::Slice(length, address) => Self::Slice(length.with_id(label(length.id)), address.relabel(label)),
            Self::Relative(address) => Self::Relative(address.relabel(label)),
            Self::Fields(fields) => Self::Fields(fields.iter().map(|f| f.relabel(label)).collect()),
            Self::Variant(variant, fields) => {
                Self::Variant(*variant, fields.iter().map(|f| f.relabel(label)).collect())
            }
            Self::Variants(variants) => Self::Variants(
                variants
                    .iter()
                    .map(|(variant, fields)| {
                        (*variant, fields.iter().map(|f| f.relabel(label)).collect())
                    })
                    .collect(),
            ),
            Self::Bytes(source, first, count) => {
                Self::Bytes(source.with_id(label(source.id)), *first, *count)
            }
            Self::Byte(source, index) => Self::Byte(source.with_id(label(source.id)), *index),
            // A register that may hold null carries the identity its copies
            // share (`reg->id`).
            Self::Pointer(
                flag,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: true,
                    trusted,
                    object,
                    moved,
                    id,
                }),
            ) => Self::Pointer(
                *flag,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: true,
                    trusted: *trusted,
                    object: *object,
                    moved: *moved,
                    id: label(*id),
                }),
            ),
            Self::Address(..) | Self::Context(..) | Self::Frame(_) | Self::Pointer(..) => {
                self.clone()
            }
            Self::Slot(held) => Self::Slot(Rc::new(held.relabel(label))),
        }
    }

    /// Whether some part of the value carries an identity `same` picks.
    fn names(&self, same: &impl Fn(u64) -> bool) -> bool {
        match self {
            Self::Pointer(_, Some(super::kernel::RegisterType::BtfId { id, .. })) => same(*id),
            Self::Top
            | Self::Address(..)
            | Self::Context(..)
            | Self::Frame(_)
            | Self::Pointer(..) => false,
            Self::Slice(length, address) => same(length.id) || same(address.base.id) || same(address.offset.id),
            Self::Relative(address) => same(address.base.id) || same(address.offset.id),
            Self::Scalar(scalar)
            | Self::Bytes(scalar, ..)
            | Self::Byte(scalar, _) => same(scalar.id),
            Self::Fields(fields) | Self::Variant(_, fields) => {
                fields.iter().any(|field| field.names(same))
            }
            Self::Variants(variants) => {
                variants.iter().any(|(_, fields)| fields.iter().any(|field| field.names(same)))
            }
            Self::Slot(held) => held.names(same),
        }
    }

    fn ids(&self, ids: &mut Vec<u64>) {
        match self {
            Self::Pointer(_, Some(super::kernel::RegisterType::BtfId { id, .. })) => {
                if *id != 0 && !ids.contains(id) {
                    ids.push(*id);
                }
            }
            Self::Top
            | Self::Address(..)
            | Self::Context(..)
            | Self::Frame(_)
            | Self::Pointer(..) => {}
            Self::Slice(length, address) => {
                for id in [length.id, address.base.id, address.offset.id] {
                    if id != 0 && !ids.contains(&id) { ids.push(id); }
                }
            }
            Self::Relative(address) => {
                for id in [address.base.id, address.offset.id] {
                    if id != 0 && !ids.contains(&id) { ids.push(id); }
                }
            }
            Self::Scalar(scalar)
            | Self::Bytes(scalar, ..)
            | Self::Byte(scalar, _) => {
                if scalar.id != 0 && !ids.contains(&scalar.id) {
                    ids.push(scalar.id);
                }
            }
            Self::Fields(fields) | Self::Variant(_, fields) => {
                fields.iter().for_each(|field| field.ids(ids))
            }
            Self::Variants(variants) => variants
                .iter()
                .for_each(|(_, fields)| fields.iter().for_each(|field| field.ids(ids))),
            Self::Slot(held) => held.ids(ids),
        }
    }

    /// The value with each scalar of identity `id` reading the register
    /// `known` leaves for it (`sync_linked_regs`).
    fn replace(&self, id: u64, known: Scalar) -> Self {
        let read = |current: &Scalar| current.linked(known);
        match self {
            Self::Scalar(current) if current.id == id => Self::Scalar(read(current)),
            Self::Slice(current, address) => Self::Slice(if current.id == id { read(current) } else { *current }, address.replace(id, known)),
            Self::Relative(address) => Self::Relative(address.replace(id, known)),
            Self::Bytes(current, first, count) if current.id == id => {
                Self::Bytes(read(current), *first, *count)
            }
            Self::Byte(current, index) if current.id == id => Self::Byte(read(current), *index),
            Self::Fields(fields) => {
                Self::Fields(fields.iter().map(|f| f.replace(id, known)).collect())
            }
            Self::Variant(variant, fields) => {
                Self::Variant(*variant, fields.iter().map(|f| f.replace(id, known)).collect())
            }
            Self::Variants(_) => self.each_variant(|f| f.replace(id, known)),
            Self::Slot(held) => Self::Slot(Rc::new(held.replace(id, known))),
            other => other.clone(),
        }
    }

    /// The value with each register of identity `id` that may hold null
    /// settled by a null check (`mark_ptr_or_null_reg`): the scalar zero of
    /// `bits` bits on the edge where it holds null, and the register without
    /// `PTR_MAYBE_NULL` and its identity on the other.
    fn settled(&self, id: u64, null: bool, bits: u32) -> Self {
        match self {
            Self::Pointer(
                flag,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: true,
                    trusted,
                    object,
                    moved,
                    id: held,
                }),
            ) if *held == id => {
                if null {
                    Self::Scalar(Scalar::constant(bits, 0))
                } else {
                    Self::Pointer(
                        *flag,
                        Some(super::kernel::RegisterType::BtfId {
                            nullable: false,
                            trusted: *trusted,
                            object: *object,
                            moved: *moved,
                            id: 0,
                        }),
                    )
                }
            }
            Self::Fields(fields) => {
                Self::Fields(fields.iter().map(|f| f.settled(id, null, bits)).collect())
            }
            Self::Variant(variant, fields) => {
                Self::Variant(*variant, fields.iter().map(|f| f.settled(id, null, bits)).collect())
            }
            Self::Variants(_) => self.each_variant(|f| f.settled(id, null, bits)),
            Self::Slot(held) => Self::Slot(Rc::new(held.settled(id, null, bits))),
            other => other.clone(),
        }
    }

    /// Whether some part of the value holds a register that may hold null
    /// with the identity zero, a register of its value alone.
    fn holds_unnamed_null(&self) -> bool {
        match self {
            Self::Pointer(
                _,
                Some(super::kernel::RegisterType::BtfId { nullable: true, id: 0, .. }),
            ) => true,
            Self::Fields(fields) | Self::Variant(_, fields) => {
                fields.iter().any(Self::holds_unnamed_null)
            }
            Self::Variants(variants) => {
                variants.iter().any(|(_, fields)| fields.iter().any(Self::holds_unnamed_null))
            }
            Self::Slot(held) => held.holds_unnamed_null(),
            _ => false,
        }
    }

    /// The value with each register that may hold null of the identity zero
    /// named `id` plus the count of such registers up to it, past the 255
    /// identities one site holds.
    fn named_nulls(&self, id: u64, slot: &mut u64) -> Self {
        match self {
            Self::Pointer(
                flag,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: true,
                    trusted,
                    object,
                    moved,
                    id: 0,
                }),
            ) if *slot < 0xff => {
                *slot += 1;
                Self::Pointer(
                    *flag,
                    Some(super::kernel::RegisterType::BtfId {
                        nullable: true,
                        trusted: *trusted,
                        object: *object,
                        moved: *moved,
                        id: id + *slot,
                    }),
                )
            }
            Self::Fields(fields) => {
                Self::Fields(fields.iter().map(|f| f.named_nulls(id, slot)).collect())
            }
            Self::Variant(variant, fields) => {
                Self::Variant(*variant, fields.iter().map(|f| f.named_nulls(id, slot)).collect())
            }
            Self::Variants(variants) => Self::Variants(
                variants
                    .iter()
                    .map(|(variant, fields)| {
                        (*variant, fields.iter().map(|f| f.named_nulls(id, slot)).collect())
                    })
                    .collect(),
            ),
            Self::Slot(held) => Self::Slot(Rc::new(held.named_nulls(id, slot))),
            other => other.clone(),
        }
    }
}

/// One operand of a recorded comparison: a local with the value it held,
/// or a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Term {
    Local(Local, Scalar),
    Value(Scalar),
}

/// A comparison a boolean records: `lhs op rhs`, read through `negated`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Comparison {
    op: BinOp,
    lhs: Term,
    rhs: Term,
    signed: bool,
    negated: bool,
}

/// One side of a [`Claim`]: a value by its identity, or a constant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Side {
    Id(u64),
    Constant(u64, u32),
}

/// A comparison by the identities and the constants it reads, so the same
/// claim on two places names the same comparison of the same values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Claim {
    op: BinOp,
    lhs: Side,
    rhs: Side,
    signed: bool,
    negated: bool,
}

impl Comparison {
    fn reads(&self, local: Local) -> bool {
        let names = |term: Term| matches!(term, Term::Local(read, _) if read == local);
        names(self.lhs) || names(self.rhs)
    }

    fn claim(&self) -> Option<Claim> {
        let side = |term: Term| {
            let scalar = match term {
                Term::Local(_, scalar) | Term::Value(scalar) => scalar,
            };
            match scalar.known() {
                Some(value) => Some(Side::Constant(value, scalar.bits)),
                None if scalar.id != 0 && scalar.offset == Offset::None => {
                    Some(Side::Id(scalar.id))
                }
                None => None,
            }
        };
        Some(Claim {
            op: self.op,
            lhs: side(self.lhs)?,
            rhs: side(self.rhs)?,
            signed: self.signed,
            negated: self.negated,
        })
    }
}

impl Claim {
    fn names(&self, same: &impl Fn(u64) -> bool) -> bool {
        [self.lhs, self.rhs].into_iter().any(|side| matches!(side, Side::Id(id) if same(id)))
    }
}

/// What a boolean or a discriminant local records of the value it came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Condition {
    Compare(Comparison),
    /// `first & second` of two comparisons.
    Both(Comparison, Comparison),
    Discriminant(Local),
    /// `source & mask`, whose comparison with zero reads as `BPF_JSET` on
    /// `source`.
    Masked {
        source: Term,
        mask: u64,
    },
    /// `pointer == NULL` on the BTF register `pointer` holds (`is_null`,
    /// `if r == 0`), or its negation where `negated` holds.
    Null {
        pointer: Local,
        negated: bool,
    },
}

impl Condition {
    fn names(&self, same: &impl Fn(u64) -> bool) -> bool {
        let term = |term: Term| match term {
            Term::Local(_, scalar) | Term::Value(scalar) => same(scalar.id),
        };
        let comparison = |value: Comparison| term(value.lhs) || term(value.rhs);
        match *self {
            Self::Compare(value) => comparison(value),
            Self::Both(first, second) => comparison(first) || comparison(second),
            Self::Masked { source, .. } => term(source),
            Self::Discriminant(_) | Self::Null { .. } => false,
        }
    }

    fn reads(&self, local: Local) -> bool {
        let names = |term: Term| matches!(term, Term::Local(read, _) if read == local);
        match *self {
            Self::Compare(comparison) => comparison.reads(local),
            Self::Both(first, second) => first.reads(local) || second.reads(local),
            Self::Discriminant(source) => source == local,
            Self::Masked { source, .. } => names(source),
            Self::Null { pointer, .. } => pointer == local,
        }
    }
}

/// The values a comparison with a constant leaves a value with an identity
/// (the value its identity and its offset name) on the edge it steers: at
/// `bits` bits, read as signed or unsigned the way
/// `signed` names, the value lies within `low..=high`. The register of the
/// verifier holds one arc of the circle, which may hold more than the values
/// the comparison leaves (the unsigned values from 4 of a sign-extended
/// 32-bit value, two arcs apart); a checked operation of the body reads this
/// interval beside the register, the way the compiler reads the condition
/// that guards it, and the instructions of the program read the register
/// alone.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Bound {
    id: u64,
    /// The constant the value adds to the value its identity names.
    offset: Offset,
    bits: u32,
    signed: bool,
    low: i128,
    high: i128,
}

/// A register a statement writes with the extension of another value
/// (`coerce_reg_to_size_sx`, `zext_32_to_64`): the identity `wide` of the
/// register, and the value of `bits` bits it extends, with its sign or with
/// zeros, which its identity `source` and `base` name.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Extension {
    wide: u64,
    source: u64,
    base: Link,
    bits: u32,
    signed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct State {
    locals: Locals<Value>,
    facts: Vec<Fact>,
    /// The pairs of claims a branch rules out together: the edge where `a &
    /// b` is false leaves `a` and `b` apart, so the same conjunction reads
    /// false again on that path.
    apart: Vec<(Claim, Claim)>,
    conditions: Vec<(Local, Condition)>,
    /// The intervals comparisons with constants leave values at, the most
    /// recent last.
    bounds: Vec<Bound>,
    /// The registers that hold the extension of another value, the most
    /// recent last.
    extensions: Vec<Extension>,
}

impl State {
    pub(super) fn retain(&mut self, live: &rustc_index::bit_set::DenseBitSet<Local>) {
        let mut retained = live.clone();
        loop {
            let mut changed = false;
            for (local, condition) in &self.conditions {
                if retained.contains(*local) {
                    for (index, _) in self.locals.stated() {
                        let dependency = Local::from_usize(index);
                        if condition.reads(dependency) { changed |= retained.insert(dependency); }
                    }
                }
            }
            if !changed { break; }
        }
        self.locals.retain(|index| retained.contains(Local::from_usize(index)));
        self.conditions.retain(|(local, _)| retained.contains(*local));
        let mut ids = Vec::new();
        for (_, value) in self.locals.stated() { value.ids(&mut ids); }
        loop {
            let mut changed = false;
            for extension in &self.extensions {
                if ids.contains(&extension.wide) || ids.contains(&extension.source) {
                    for id in [extension.wide, extension.source] {
                        if id != 0 && !ids.contains(&id) { ids.push(id); changed = true; }
                    }
                }
            }
            if !changed { break; }
        }
        self.facts.retain(|fact| ids.contains(&fact.lhs) && ids.contains(&fact.rhs));
        self.apart.retain(|(a, b)| !a.names(&|id| !ids.contains(&id)) && !b.names(&|id| !ids.contains(&id)));
        self.bounds.retain(|bound| ids.contains(&bound.id));
        self.extensions.retain(|extension| ids.contains(&extension.wide) && ids.contains(&extension.source));
    }
    fn join(&self, other: &Self, widen: bool) -> Self {
        let mut locals = self.locals.clone();
        locals.join(&other.locals, |a, b| a.join(b, widen));
        name_joined_nulls(&mut locals, &self.locals, &other.locals);
        name_joined_scalars(&mut locals, &self.locals, &other.locals);
        Self {
            locals,
            facts: self.facts.iter().copied().filter(|fact| other.facts.contains(fact)).collect(),
            apart: self.apart.iter().copied().filter(|pair| other.apart.contains(pair)).collect(),
            conditions: self
                .conditions
                .iter()
                .copied()
                .filter(|condition| other.conditions.contains(condition))
                .collect(),
            // Each interval both sides hold, as the hull of the two; a loop
            // header that widens keeps the intervals that stay as they are.
            bounds: self
                .bounds
                .iter()
                .filter_map(|bound| {
                    let other = other.bounds.iter().find(|other| {
                        (other.id, other.offset, other.bits, other.signed)
                            == (bound.id, bound.offset, bound.bits, bound.signed)
                    })?;
                    let hull = Bound {
                        low: bound.low.min(other.low),
                        high: bound.high.max(other.high),
                        ..*bound
                    };
                    (!widen || hull == *bound).then_some(hull)
                })
                .collect(),
            extensions: self
                .extensions
                .iter()
                .copied()
                .filter(|extension| other.extensions.contains(extension))
                .collect(),
        }
    }

    /// Whether the state lies within `earlier`: the values of the locals, the
    /// orders, the pairs held apart and the intervals `earlier` holds cover
    /// those of this state. The comparisons a boolean records stand aside,
    /// the way the kernel compares the registers and the frame slots of two
    /// states alone (`states_equal` with `RANGE_WITHIN`).
    fn within(&self, earlier: &Self) -> bool {
        let joined = earlier.join(self, false);
        joined.locals == earlier.locals
            && joined.facts == earlier.facts
            && joined.apart == earlier.apart
            && joined.bounds == earlier.bounds
            && joined.extensions == earlier.extensions
    }

    /// The interval a comparison leaves `scalar` at, read as `signed` names:
    /// an interval of values from zero up to the largest signed value reads
    /// the same both ways.
    fn bound(&self, scalar: Scalar, signed: bool) -> Option<(i128, i128)> {
        if scalar.id == 0 || scalar.offset.extends() {
            return None;
        }
        let find = |signed: bool| {
            self.bounds
                .iter()
                .find(|bound| {
                    (bound.id, bound.offset, bound.bits, bound.signed)
                        == (scalar.id, scalar.offset, scalar.bits, signed)
                })
                .map(|bound| (bound.low, bound.high))
        };
        find(signed).or_else(|| {
            find(!signed)
                .filter(|(low, high)| *low >= 0 && *high <= i128::from(signed_max(scalar.bits)))
        }).or_else(|| {
            // A subregister and a wider register name the same numeric
            // value only while the whole value fits both representations.
            // Extended expressions and modular offsets retain separate facts.
            (scalar.offset == Offset::None).then(|| self.bounds.iter().find_map(|bound| {
                if bound.id != scalar.id || bound.offset != Offset::None
                    || bound.bits == scalar.bits || bound.low < 0 { return None; }
                let common = scalar.bits.min(bound.bits);
                let (mut low, mut high) = (bound.low, bound.high);
                if scalar.bits < bound.bits && scalar.reg.umax() <= full(common) {
                    // A 64-to-32 cast can keep a register identity even when
                    // its high half is live. Its retained full-width range,
                    // rather than the truncated subregister range, decides
                    // whether this stored value is numerically unchanged.
                    low = low.max(i128::from(scalar.reg.umin()));
                    high = high.min(i128::from(scalar.reg.umax()));
                }
                if low > high || high > i128::from(full(common))
                    || (scalar.bits > bound.bits && scalar.umax() > full(common))
                    || (signed && high > i128::from(signed_max(scalar.bits)))
                { return None; }
                Some((low, high))
            })).flatten()
        })
    }

    /// Records that `scalar` lies within `low..=high` read as `signed`
    /// names, met with the interval it holds, past the oldest record where
    /// the list is full. An extension records the interval of the value it
    /// extends as well ([`Offset::Extend`], [`Extension`]).
    fn bound_within(&mut self, scalar: Scalar, signed: bool, low: i128, high: i128) {
        if let Offset::Extend { bits, signed: extended, base } = scalar.offset {
            if let Some((low, high, signed)) =
                extended_interval(scalar.bits, bits, extended, signed, low, high)
            {
                let source = Scalar { bits, offset: base.offset(), ..scalar };
                self.bound_within(source, signed, low, high);
            }
            return;
        }
        if scalar.id == 0 || scalar.bits > 64 {
            return;
        }
        let key = (scalar.id, scalar.offset, scalar.bits, signed);
        let (low, high) = match self.bound(scalar, signed) {
            Some((held_low, held_high)) => (low.max(held_low), high.min(held_high)),
            None => (low, high),
        };
        if low > high {
            return;
        }
        self.bounds.retain(|bound| (bound.id, bound.offset, bound.bits, bound.signed) != key);
        if self.bounds.len() >= FACTS {
            self.bounds.remove(0);
        }
        self.bounds.push(Bound {
            id: scalar.id,
            offset: scalar.offset,
            bits: scalar.bits,
            signed,
            low,
            high,
        });
        if scalar.offset != Offset::None {
            return;
        }
        let sources: Vec<Extension> = self
            .extensions
            .iter()
            .copied()
            .filter(|extension| extension.wide == scalar.id)
            .collect();
        for extension in sources {
            if let Some((low, high, signed)) =
                extended_interval(scalar.bits, extension.bits, extension.signed, signed, low, high)
            {
                let source = Scalar {
                    bits: extension.bits,
                    id: extension.source,
                    offset: extension.base.offset(),
                    ..scalar
                };
                self.bound_within(source, signed, low, high);
            }
        }
    }

    /// The answer the state leaves its caller: a register that holds an
    /// extension answers the extension of the value it extends
    /// ([`Offset::Extend`]), which the caller reads through the identities of
    /// its arguments.
    fn answer(&self) -> Value {
        let value = self.locals[RETURN_PLACE.as_usize()].clone();
        let Value::Scalar(scalar) = value else {
            return value;
        };
        if scalar.id == 0 || scalar.offset != Offset::None {
            return value;
        }
        match self.extensions.iter().rev().find(|extension| extension.wide == scalar.id) {
            Some(extension) => Value::Scalar(Scalar {
                id: extension.source,
                offset: Offset::Extend {
                    bits: extension.bits,
                    signed: extension.signed,
                    base: extension.base,
                },
                ..scalar
            }),
            None => value,
        }
    }

    /// Records that the register `wide` holds an extension, past the oldest
    /// record where the list is full.
    fn extend(&mut self, extension: Extension) {
        if self.extensions.contains(&extension) {
            return;
        }
        if self.extensions.len() >= FACTS {
            self.extensions.remove(0);
        }
        self.extensions.push(extension);
    }

    /// Forgets every link of the identities of one site before the values
    /// of a new pass through that site take them.
    fn release(&mut self, site: u64) {
        let same = |id: u64| id != 0 && id >> 8 == site >> 8;
        self.locals.rewrite(|value| {
            value
                .names(&same)
                .then(|| value.relabel(&mut |current| if same(current) { 0 } else { current }))
        });
        self.facts.retain(|fact| !same(fact.lhs) && !same(fact.rhs));
        self.apart.retain(|(a, b)| !a.names(&same) && !b.names(&same));
        self.conditions.retain(|(_, condition)| !condition.names(&same));
        self.bounds.retain(|bound| !same(bound.id));
        self.extensions.retain(|extension| !same(extension.wide) && !same(extension.source));
    }

    fn forget_conditions(&mut self, local: Local) {
        self.conditions.retain(|(key, condition)| *key != local && !condition.reads(local));
    }

    /// Forgets the condition `local` records and the discriminant condition
    /// of `local`, whose storage ends; a comparison that reads the value
    /// `local` held keeps that value.
    fn forget_condition(&mut self, local: Local) {
        self.conditions.retain(|(key, condition)| {
            *key != local
                && *condition != Condition::Discriminant(local)
                && !matches!(condition, Condition::Null { pointer, .. } if *pointer == local)
        });
    }

    /// Records the condition `local` holds, past the oldest record where the
    /// list is full.
    fn record(&mut self, local: Local, condition: Condition) {
        if self.conditions.len() >= CONDITIONS {
            self.conditions.remove(0);
        }
        self.conditions.push((local, condition));
    }

    /// Records an order, past the oldest one where the list is full.
    fn order(&mut self, fact: Fact) {
        if self.facts.contains(&fact) {
            return;
        }
        if self.facts.len() >= FACTS {
            self.facts.remove(0);
        }
        self.facts.push(fact);
    }

    /// Keeps two claims apart, past the oldest pair where the list is full.
    fn keep_apart(&mut self, pair: (Claim, Claim)) {
        if self.apart.contains(&pair) {
            return;
        }
        if self.apart.len() >= APART {
            self.apart.remove(0);
        }
        self.apart.push(pair);
    }

    fn condition(&self, local: Local) -> Option<Condition> {
        self.conditions.iter().find(|(key, _)| *key == local).map(|(_, condition)| *condition)
    }

    /// Writes the register of `scalar` to every value of its identity, and
    /// `scalar` to `local`; an extension, a register of its own, reaches
    /// `local` alone.
    fn narrow(&mut self, local: Option<Local>, scalar: Scalar) {
        if scalar.id != 0 && !scalar.offset.extends() {
            self.locals.rewrite(|value| {
                value.names(&|id| id == scalar.id).then(|| value.replace(scalar.id, scalar))
            });
        } else if let Some(local) = local
            && let Value::Scalar(current) = &self.locals[local.as_usize()]
            && current.bits == scalar.bits
            && current.id == scalar.id
            && current.offset == scalar.offset
        {
            self.locals.set(local.as_usize(), Value::Scalar(scalar));
        }
    }

    /// Settles every copy of the register of identity `id` that may hold
    /// null on the edge of a null check (`mark_ptr_or_null_regs`), null where
    /// `null` holds.
    fn settle(&mut self, id: u64, null: bool, bits: u32) {
        self.locals.rewrite(|value| {
            value.names(&|held| held == id).then(|| value.settled(id, null, bits))
        });
    }

    fn holds(&self, fact: Fact) -> bool {
        self.facts.contains(&fact)
    }
}

/// The values and orders a caller passes to a callee.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub(super) struct Arguments {
    values: Vec<Value>,
    facts: Vec<Fact>,
}

impl Arguments {
    pub(super) fn constants(values: &[Option<u64>]) -> Self {
        Self {
            values: values.iter().map(|value| value.map_or(Value::Top,
                |value| Value::Scalar(Scalar::constant(64, value)))).collect(),
            facts: Vec::new(),
        }
    }
    pub(super) fn remap(&self, inputs: &[super::CallInput]) -> Self {
        Self {
            values: inputs.iter().map(|input| {
                let value = self.values.get(input.argument);
                match input.field {
                    Some(field) => match value { Some(Value::Fields(fields)) => fields.get(field).cloned().unwrap_or(Value::Top), _ => Value::Top },
                    None => value.cloned().unwrap_or(Value::Top),
                }
            }).collect(),
            facts: self.facts.clone(),
        }
    }
    pub(super) fn value(&self, index: usize) -> Option<&Value> { self.values.get(index) }
    pub(super) fn retain_used(&mut self, used: &[bool]) {
        for (value, used) in self.values.iter_mut().zip(used) {
            if !used { *value = Value::Top; }
        }
        *self = passed(&self.values, &self.facts).0;
    }

    /// Whether some argument holds an address the program holds as an
    /// integer ([`Value::Pointer`]).
    pub(super) fn holds_pointer(&self) -> bool {
        self.values.iter().any(Value::holds_pointer)
    }
}

/// A step of a body at which an address the program holds as an integer
/// ([`Value::Pointer`]) meets a rule of the kernel: the kernel keeps the
/// register typed as the pointer, and the walk reads the step on the state it
/// leaves before the step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Held {
    /// The walk reads the address as a scalar past the step while the
    /// program reads the value again: a cast or a read through an index the
    /// walk spells apart, or a write or a call that may write the frame slot
    /// that holds the address.
    Lost,
    /// An arithmetic operation takes the address as an operand
    /// (`adjust_ptr_min_max_vals`); a bitwise not reads as `BPF_XOR` with -1.
    Arithmetic(BinOp),
    /// The body answers the address.
    Answer,
    /// A store writes the address through a pointer other than a reference
    /// to a local of the body: a spill into a frame slot of a caller, or a
    /// store into the region the pointer names.
    Stored,
    /// Pointer registers occupy one complete eight-byte eBPF stack slot.
    SpillWidth,
    /// A callee spills a stack pointer into another function's frame.
    CallerFrameSpill,
    /// A register fill reads part of a complete pointer spill. The flag
    /// distinguishes a certain pointer slot from a merged register category.
    FillWidth(bool),
}

/// Whether some path from `from` reads `local` before a write of the whole
/// local or the end of its storage. A local whose address the body takes
/// reads again wherever a path reaches a load or a store through a pointer,
/// a call or a drop before the end of its storage, each of which may read the
/// slot through that address.
fn read_again(body: &Body<'_>, borrowed: &[Local], from: Location, local: Local) -> bool {
    struct Reads {
        local: Local,
        borrowed: bool,
        found: bool,
    }
    impl<'tcx> MirVisitor<'tcx> for Reads {
        fn visit_place(&mut self, place: &Place<'tcx>, context: PlaceContext, location: Location) {
            if self.borrowed
                && place
                    .projection
                    .iter()
                    .any(|projection| matches!(projection, ProjectionElem::Deref))
            {
                self.found = true;
            }
            self.super_place(place, context, location);
        }

        fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
            use rustc_middle::mir::visit::MutatingUseContext;
            if local == self.local
                && !matches!(
                    context,
                    PlaceContext::NonUse(_)
                        | PlaceContext::MutatingUse(
                            MutatingUseContext::Store | MutatingUseContext::Call
                        )
                )
            {
                self.found = true;
            }
        }
    }
    let borrowed = borrowed.contains(&local);
    let mut seen = FxHashSet::default();
    let mut pending = vec![from];
    while let Some(Location { block, statement_index }) = pending.pop() {
        let data = &body.basic_blocks[block];
        let mut reads = Reads { local, borrowed, found: false };
        let mut ended = false;
        for (index, statement) in data.statements.iter().enumerate().skip(statement_index) {
            match &statement.kind {
                StatementKind::StorageDead(dead) | StatementKind::StorageLive(dead)
                    if *dead == local =>
                {
                    ended = true;
                    break;
                }
                _ => {}
            }
            reads.visit_statement(statement, Location { block, statement_index: index });
            if reads.found {
                return true;
            }
            if let StatementKind::Assign(assignment) = &statement.kind
                && assignment.0.local == local
                && assignment.0.projection.is_empty()
            {
                ended = true;
                break;
            }
        }
        if ended {
            continue;
        }
        let terminator = data.terminator();
        let location = Location { block, statement_index: data.statements.len() };
        reads.visit_terminator(terminator, location);
        if reads.found
            || borrowed
                && matches!(
                    terminator.kind,
                    TerminatorKind::Call { .. }
                        | TerminatorKind::TailCall { .. }
                        | TerminatorKind::Drop { .. }
                        | TerminatorKind::InlineAsm { .. }
                        | TerminatorKind::Yield { .. }
                )
        {
            return true;
        }
        if let TerminatorKind::Call { destination, .. } = &terminator.kind
            && destination.local == local
            && destination.projection.is_empty()
        {
            continue;
        }
        for successor in terminator.successors() {
            if seen.insert(successor) {
                pending.push(Location { block: successor, statement_index: 0 });
            }
        }
    }
    false
}

/// The walks of one analysis share their callee answers and their budget.
pub(super) struct Context<'tcx> {
    runtime_alu: bool,
    /// The answer of each callee under the arguments of a call, and the
    /// frame slot of the caller each argument names as the callee leaves it
    /// ([`Ranges::written`]).
    answers: RefCell<FxHashMap<(Instance<'tcx>, Arguments, Option<super::slices::Arguments>), (Option<Value>, Rc<[Option<Value>]>)>>,
    visiting: RefCell<FxHashSet<DefId>>,
    remaining: RefCell<u32>,
    /// The parameters of each callee whose registers the callee may mark
    /// precise ([`parameters`]).
    parameters: RefCell<FxHashMap<Instance<'tcx>, Rc<[bool]>>>,
    retained: RefCell<FxHashMap<Instance<'tcx>, Vec<bool>>>,
    links: RefCell<FxHashMap<Instance<'tcx>, Vec<(usize, usize)>>>,
    retained_depth: Cell<usize>,
    memories: RefCell<FxHashMap<(Instance<'tcx>, Option<super::slices::Arguments>, Option<Arguments>), Rc<super::slices::Witness>>>,
}

impl Default for Context<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'tcx> Context<'tcx> {
    pub(super) fn new() -> Self {
        Self {
            runtime_alu: false,
            answers: RefCell::default(),
            visiting: RefCell::default(),
            remaining: RefCell::new(TOTAL_BUDGET),
            parameters: RefCell::default(),
            retained: RefCell::default(),
            links: RefCell::default(),
            retained_depth: Cell::new(0),
            memories: RefCell::default(),
        }
    }

    pub(super) fn runtime_alu() -> Self {
        Self { runtime_alu: true, ..Self::new() }
    }

    pub(super) fn runtime_semantics(&self) -> bool { self.runtime_alu }
}

struct BorrowedLocals(Vec<Local>);

/// The blocks of `body` whose terminator some path reaches past a statement
/// that takes the address of `local` (a borrow or a raw borrow of the local
/// or of a part of it), each block that holds such a statement among them;
/// every block where the body takes the address elsewhere.
fn named_blocks(body: &Body<'_>, local: Local) -> Vec<bool> {
    let mut named = vec![false; body.basic_blocks.len()];
    let mut pending = Vec::new();
    for (block, data) in body.basic_blocks.iter_enumerated() {
        let borrows = data.statements.iter().any(|statement| {
            let StatementKind::Assign(assignment) = &statement.kind else {
                return false;
            };
            matches!(
                &assignment.1,
                Rvalue::Ref(_, _, place) | Rvalue::RawPtr(_, place)
                    if place.local == local
                        && !place
                            .projection
                            .iter()
                            .any(|elem| matches!(elem, ProjectionElem::Deref))
            )
        });
        if borrows {
            named[block.as_usize()] = true;
            pending.push(block);
        }
    }
    if pending.is_empty() {
        return vec![true; body.basic_blocks.len()];
    }
    while let Some(block) = pending.pop() {
        for successor in body.basic_blocks[block].terminator().successors() {
            if !named[successor.as_usize()] {
                named[successor.as_usize()] = true;
                pending.push(successor);
            }
        }
    }
    named
}

/// The arguments of a body that the body writes or borrows as a whole.
struct Reassigned {
    arguments: Vec<Local>,
    hit: Vec<bool>,
}

impl<'tcx> MirVisitor<'tcx> for Reassigned {
    fn visit_place(&mut self, place: &Place<'tcx>, context: PlaceContext, _: Location) {
        if place.projection.is_empty()
            && (context.is_mutating_use() || context.is_borrow() || context.is_address_of())
            && let Some(index) = self.arguments.iter().position(|argument| *argument == place.local)
        {
            self.hit[index] = true;
        }
    }
}

impl<'tcx> MirVisitor<'tcx> for BorrowedLocals {
    fn visit_place(&mut self, place: &Place<'tcx>, context: PlaceContext, location: Location) {
        // Taking a field address borrows the local allocation even when the
        // visitor labels its base local as a projection rather than a borrow.
        if (context.is_borrow() || context.is_address_of()) && !place.is_indirect()
            && !self.0.contains(&place.local)
        {
            self.0.push(place.local);
        }
        self.super_place(place, context, location);
    }

    fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
        if (context.is_borrow() || context.is_address_of()) && !self.0.contains(&local) {
            self.0.push(local);
        }
    }
}

/// The pointers of one body in classes, read the way the kernel reads a
/// pointer to the stack: a register of `PTR_TO_STACK` names a slot of its
/// frame chain alone, and a helper or a local function writes a frame slot
/// of its caller through a pointer argument of the call alone
/// (`check_helper_call`, `check_func_call`). Each local holds one node for
/// the value it holds and one for its frame slot. A value that copies,
/// casts, reborrows or gathers a pointer joins the class of that pointer,
/// and the pointers one call takes join one class with its answer, the
/// pointer a callee may hand back. A class whose pointer the walk loses
/// stands open, and every call reaches it: a pointer stored into memory or
/// loaded from it, an exposed address, a pointer a callee may keep past the
/// call (a raw pointer, a reference to memory that holds pointers), a local
/// that holds a pointer behind its borrowed slot, and an argument of the
/// body its caller may reach apart (every pointer argument but `&mut T` and
/// `&T` of a frozen `T`).
struct Reach {
    /// The root of the class of each node: node `i` for the value of local
    /// `i`, node `locals + i` for the frame slot of local `i`.
    class: Vec<u32>,
    /// Whether every call reaches the class of each root.
    open: Vec<bool>,
    escaped: Vec<bool>,
    locals: usize,
    /// The locals whose value may hold a pointer.
    pointers: Vec<Local>,
}

/// The union of the classes of [`Reach`] while it gathers them.
struct Classes {
    parent: Vec<u32>,
    open: Vec<bool>,
    escaped: Vec<bool>,
}

impl Classes {
    fn find(&mut self, mut node: u32) -> u32 {
        while self.parent[node as usize] != node {
            let up = self.parent[self.parent[node as usize] as usize];
            self.parent[node as usize] = up;
            node = up;
        }
        node
    }

    fn join(&mut self, a: u32, b: u32) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b {
            self.parent[b as usize] = a;
            self.open[a as usize] |= self.open[b as usize];
            self.escaped[a as usize] |= self.escaped[b as usize];
        }
    }

    fn open(&mut self, node: u32) {
        let root = self.find(node);
        self.open[root as usize] = true;
    }

    fn escape(&mut self, node: u32) {
        let root = self.find(node);
        self.escaped[root as usize] = true;
        self.open[root as usize] = true;
    }
}

impl Reach {
    fn new<'tcx>(
        tcx: TyCtxt<'tcx>,
        instance: Instance<'tcx>,
        body: &Body<'tcx>,
        borrowed: &[Local],
        context: &Context<'tcx>,
    ) -> Self {
        let locals = body.local_decls.len();
        let nodes = 2 * locals;
        let mut classes = Classes { parent: (0..nodes as u32).collect(), open: vec![false; nodes], escaped: vec![false; nodes] };
        let carried = RefCell::new(FxHashMap::default());
        let carries = |ty: Ty<'tcx>| {
            let ty = monomorphize(tcx, instance, ty);
            *carried.borrow_mut().entry(ty).or_insert_with(|| super::contains_address(tcx, ty))
        };
        let pointers: Vec<Local> = body
            .local_decls
            .iter_enumerated()
            .filter(|(_, declaration)| carries(declaration.ty))
            .map(|(local, _)| local)
            .collect();
        let value = |local: Local| local.as_u32();
        let slot = |local: Local| (locals + local.as_usize()) as u32;
        let derefs = |place: &Place<'tcx>| {
            place.projection.iter().filter(|elem| matches!(elem, ProjectionElem::Deref)).count()
        };
        // The node a pointer operand reads, `None` for a pointer the body
        // loads from memory; an operand that holds no pointer reads none.
        let operand = |operand: &Operand<'tcx>| -> Option<Option<u32>> {
            let (Operand::Copy(place) | Operand::Move(place)) = operand else {
                return None;
            };
            carries(place.ty(&body.local_decls, tcx).ty)
                .then(|| (derefs(place) == 0).then(|| value(place.local)))
        };
        let protected = |ty: Ty<'tcx>, pointee_free: bool| match ty.kind() {
            ty::Ref(_, _, rustc_hir::Mutability::Mut) => pointee_free,
            ty::Ref(_, pointee, rustc_hir::Mutability::Not) => {
                pointee.is_freeze(tcx, ty::TypingEnv::fully_monomorphized())
            }
            _ => false,
        };
        let mut pointer = vec![false; locals];
        for local in &pointers {
            pointer[local.as_usize()] = true;
        }
        for local in body.args_iter() {
            let ty = monomorphize(tcx, instance, body.local_decls[local].ty);
            if pointer[local.as_usize()] && !protected(ty, true) {
                classes.open(value(local));
            }
        }
        for local in borrowed {
            if pointer[local.as_usize()] {
                classes.open(value(*local));
            }
        }
        for data in body.basic_blocks.iter() {
            for statement in &data.statements {
                if let StatementKind::Intrinsic(intrinsic) = &statement.kind
                    && let NonDivergingIntrinsic::CopyNonOverlapping(copy) = &**intrinsic
                    && monomorphize(tcx, instance, copy.src.ty(&body.local_decls, tcx))
                        .builtin_deref(true).is_none_or(|pointee| carries(pointee))
                {
                    for local in &pointers { classes.escape(value(*local)); }
                    for local in borrowed { classes.escape(slot(*local)); }
                }
                let StatementKind::Assign(assignment) = &statement.kind else { continue };
                let (place, rvalue) = &**assignment;
                let result = carries(rvalue.ty(&body.local_decls, tcx));
                let sources: Vec<Option<u32>> = match rvalue {
                    // An exposed address and a pointer read as its bits leave
                    // the classes the walk follows.
                    Rvalue::Cast(
                        CastKind::PointerExposeProvenance | CastKind::Transmute,
                        op,
                        _,
                    ) if !result => {
                        if let Some(Some(node)) = operand(op) {
                            classes.escape(node);
                        }
                        continue;
                    }
                    _ if !result => continue,
                    Rvalue::Use(op, _)
                    | Rvalue::Repeat(op, _)
                    | Rvalue::Cast(_, op, _)
                    | Rvalue::UnaryOp(_, op)
                    | Rvalue::WrapUnsafeBinder(op, _) => operand(op).into_iter().collect(),
                    Rvalue::BinaryOp(_, operands) => {
                        [operand(&operands.0), operand(&operands.1)].into_iter().flatten().collect()
                    }
                    Rvalue::Aggregate(_, operands) => operands.iter().filter_map(operand).collect(),
                    Rvalue::CopyForDeref(place) => {
                        vec![(derefs(place) == 0).then(|| value(place.local))]
                    }
                    Rvalue::Ref(_, _, place)
                    | Rvalue::RawPtr(_, place)
                    | Rvalue::Reborrow(_, _, place) => vec![match derefs(place) {
                        0 => Some(slot(place.local)),
                        1 => Some(value(place.local)),
                        _ => None,
                    }],
                    Rvalue::ThreadLocalRef(_) => Vec::new(),
                    Rvalue::Discriminant(_) => vec![None],
                };
                let target = (derefs(place) == 0).then(|| value(place.local));
                for source in sources {
                    match (target, source) {
                        (Some(target), Some(source)) => classes.join(target, source),
                        (Some(target), None) => classes.open(target),
                        (None, Some(source)) => classes.escape(source),
                        (None, None) => {
                            for local in &pointers { classes.escape(value(*local)); }
                            for local in borrowed { classes.escape(slot(*local)); }
                        }
                    }
                }
            }
            let (args, destination) = match &data.terminator().kind {
                TerminatorKind::Call { args, destination, .. } => (&args[..], Some(destination)),
                TerminatorKind::TailCall { args, .. } => (&args[..], None),
                TerminatorKind::InlineAsm { operands, .. } => {
                    for asm in operands.iter() {
                        let (input, output) = match asm {
                            InlineAsmOperand::In { value: op, .. } => (Some(op), None),
                            InlineAsmOperand::Out { place, .. } => (None, place.as_ref()),
                            InlineAsmOperand::InOut { in_value: op, out_place, .. } => {
                                (Some(op), out_place.as_ref())
                            }
                            _ => (None, None),
                        };
                        if let Some(Some(Some(node))) = input.map(operand) {
                            classes.escape(node);
                        }
                        if let Some(place) = output
                            && derefs(place) == 0
                        {
                            classes.open(value(place.local));
                        }
                    }
                    continue;
                }
                TerminatorKind::Yield { value: op, resume_arg, .. } => {
                    if let Some(Some(node)) = operand(op) {
                        classes.escape(node);
                    }
                    if derefs(resume_arg) == 0 {
                        classes.open(value(resume_arg.local));
                    }
                    continue;
                }
                _ => continue,
            };
            // The pointers a call takes and answers join one class; a callee
            // that may keep one past the call or link one to another opens it.
            let mut kept = true;
            let mut sources = Vec::new();
            let func = match &data.terminator().kind {
                TerminatorKind::Call { func, .. } | TerminatorKind::TailCall { func, .. } => func,
                _ => unreachable!(),
            };
            let callee = func.const_fn_def().and_then(|(definition, generic_args)| {
                let generic_args = monomorphize(tcx, instance, generic_args);
                Instance::try_resolve(tcx, ty::TypingEnv::fully_monomorphized(), definition, generic_args)
                    .ok().flatten()
            });
            let retained = callee.map(|callee| retained_parameters(tcx, callee, context));
            let links = callee.and_then(|callee| context.links.borrow().get(&callee).cloned())
                .filter(|_| retained.as_ref().is_some_and(|values| values.len() == args.len()));
            let mut inputs = vec![None; args.len() + 1];
            for (index, argument) in args.iter().enumerate() {
                let Some(source) = operand(&argument.node) else { continue };
                let ty = monomorphize(tcx, instance, argument.node.ty(&body.local_decls, tcx));
                let pointee_free = ty.builtin_deref(true).is_none_or(|pointee| !carries(pointee));
                kept &= protected(ty, pointee_free);
                match source {
                    Some(source) => {
                        sources.push(source);
                        inputs[index] = Some(source);
                        if retained.as_ref().and_then(|retained| retained.get(index)).copied().unwrap_or(true) {
                            classes.escape(source);
                        }
                    }
                    None => kept = false,
                }
            }
            if let Some(destination) = destination
                && carries(destination.ty(&body.local_decls, tcx).ty)
            {
                match derefs(destination) {
                    0 => {
                        sources.push(value(destination.local));
                        inputs[args.len()] = Some(value(destination.local));
                    }
                    _ => kept = false,
                }
            }
            if kept && let Some(links) = links {
                for (left, right) in links {
                    if let (Some(left), Some(right)) = (inputs[left], inputs[right]) {
                        classes.join(left, right);
                    }
                }
            } else {
                for pair in sources.windows(2) {
                    classes.join(pair[0], pair[1]);
                }
            }
            if !kept && let Some(&source) = sources.first() {
                classes.open(source);
            }
        }
        let class: Vec<u32> = (0..nodes as u32).map(|node| classes.find(node)).collect();
        Self { class, open: classes.open, escaped: classes.escaped, locals, pointers }
    }

    fn value(&self, local: Local) -> usize {
        local.as_usize()
    }

    fn slot(&self, local: Local) -> usize {
        self.locals + local.as_usize()
    }

    /// The roots of the classes the pointer arguments of a call name.
    fn arguments<'tcx>(&self, args: &[rustc_span::Spanned<Operand<'tcx>>]) -> Vec<u32> {
        args.iter()
            .filter_map(|argument| match &argument.node {
                Operand::Copy(place) | Operand::Move(place)
                    if !place
                        .projection
                        .iter()
                        .any(|elem| matches!(elem, ProjectionElem::Deref)) =>
                {
                    Some(self.class[self.value(place.local)])
                }
                _ => None,
            })
            .collect()
    }

    /// Whether a call that names the classes `roots` reaches `node`.
    fn reaches(&self, node: usize, roots: &[u32]) -> bool {
        let root = self.class[node];
        self.open[root as usize] || roots.contains(&root)
    }

    fn escaped(&self, node: usize) -> bool {
        self.escaped[self.class[node] as usize]
    }
}

/// Pointer arguments retained outside the call, as distinct from arguments
/// merely read, written or returned. Recursive and unresolved callees keep
/// the conservative retained answer. Concrete intrinsics describe their
/// real effects; ordinary functions derive this property from their MIR.
fn retained_parameters<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>, context: &Context<'tcx>) -> Vec<bool> {
    if let Some(answer) = context.retained.borrow().get(&instance) {
        return answer.clone();
    }
    let ordinary = matches!(instance.def, ty::InstanceKind::Item(_))
        && !tcx.is_foreign_item(instance.def_id()) && tcx.intrinsic(instance.def_id()).is_none();
    let count = if ordinary {
        tcx.instance_mir(instance.def).arg_count
    } else if matches!(tcx.def_kind(instance.def_id()),
        rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn)
    {
        tcx.fn_sig(instance.def_id()).instantiate(tcx, instance.args).skip_norm_wip().skip_binder().inputs().len()
    } else { 0 };
    let open = vec![true; count];
    context.retained.borrow_mut().insert(instance, open.clone());
    if let Some(intrinsic) = tcx.intrinsic(instance.def_id()) {
        let scalar = instance.args.types().next().is_some_and(|ty| {
            matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
        });
        let closed = match intrinsic.name.as_str() {
            name if name.starts_with("atomic_") => scalar,
            "arith_offset" | "offset" | "ptr_offset_from" | "ptr_offset_from_unsigned"
            | "ptr_guaranteed_cmp" | "size_of_val" | "align_of_val" | "write_bytes"
            | "read_via_copy" | "volatile_load" => true,
            "copy" | "copy_nonoverlapping" | "write_via_move" | "volatile_store" =>
                instance.args.types().next().is_some_and(|ty| super::plain_bytes(tcx, ty)),
            _ => false,
        };
        let result = vec![!closed; count];
        context.retained.borrow_mut().insert(instance, result.clone());
        return result;
    }
    if !ordinary || context.retained.borrow().len() > 4096 || context.retained_depth.get() >= 64
    {
        return open;
    }
    let body = tcx.instance_mir(instance.def);
    let mut borrowed = BorrowedLocals(Vec::new());
    borrowed.visit_body(body);
    context.retained_depth.set(context.retained_depth.get() + 1);
    let reach = Reach::new(tcx, instance, body, &borrowed.0, context);
    context.retained_depth.set(context.retained_depth.get() - 1);
    let result: Vec<_> = body.args_iter().map(|local| reach.escaped(reach.value(local))).collect();
    let nodes: Vec<_> = body.args_iter().chain(std::iter::once(RETURN_PLACE))
        .map(|local| reach.value(local)).collect();
    if nodes.iter().all(|node| !reach.open[reach.class[*node] as usize]) {
        let mut links = Vec::new();
        for left in 0..nodes.len() {
            for right in left + 1..nodes.len() {
                if reach.class[nodes[left]] == reach.class[nodes[right]] {
                    links.push((left, right));
                }
            }
        }
        context.links.borrow_mut().insert(instance, links);
    }
    context.retained.borrow_mut().insert(instance, result.clone());
    result
}

/// One walk of one body.
pub(super) struct Walker<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &'a Body<'tcx>,
    borrowed: Vec<Local>,
    /// For each borrowed local, the blocks whose terminator some path reaches
    /// past a statement that takes the address of the local
    /// ([`named_blocks`]).
    named: Vec<Vec<bool>>,
    reach: Reach,
    context: &'a Context<'tcx>,
    depth: u32,
    /// Whether the walk runs a block it has run zero times before: no value
    /// carries an identity of a site of that block yet, so a write there
    /// releases none.
    fresh: Cell<bool>,
    /// Whether some value of the walk holds an address the program holds as
    /// an integer ([`Value::Pointer`]): an argument, a cast or the answer of
    /// a call gives one.
    pointers: Cell<bool>,
    /// The frame slot of the caller each argument of the call the walk reads
    /// last names, as the callee leaves it ([`Ranges::written`]), in the
    /// identities of this body.
    written: RefCell<Vec<Option<Value>>>,
    memory: Rc<super::slices::Witness>,
}

/// The states a walk leaves at the entry of each block.
pub(super) struct Ranges<'a, 'tcx> {
    walker: Walker<'a, 'tcx>,
    entries: Vec<Option<State>>,
    returned: Option<Value>,
    /// The argument whose value every return path answers.
    echo: Option<usize>,
    /// The frame slot of the caller each argument names, as the body leaves
    /// it on every return path ([`Ranges::written`]).
    written: Vec<Option<Value>>,
    complete: bool,
    /// The state of each block the walk that keeps every iteration of a loop
    /// apart leaves ([`Ranges::refine_loops`]), where that walk ran, `None`
    /// for a block that walk leaves unreached.
    exact: Option<Vec<Option<State>>>,
    states: RefCell<FxHashMap<Location, State>>,
    exact_states: RefCell<FxHashMap<Location, State>>,
    path_entry: Option<(BasicBlock, State)>,
}

/// What one walk of one body leaves.
struct Walked {
    entries: Vec<Option<State>>,
    returned: Option<Value>,
    echo: Option<usize>,
    written: Vec<Option<Value>>,
    complete: bool,
}

impl<'a, 'tcx> Ranges<'a, 'tcx> {
    pub(super) fn live(&self) -> std::sync::Arc<[rustc_index::bit_set::DenseBitSet<Local>]> {
        super::live_locals(self.walker.tcx, self.walker.instance, self.walker.body)
    }
    pub(super) fn analyze(
        tcx: TyCtxt<'tcx>,
        instance: Instance<'tcx>,
        body: &'a Body<'tcx>,
        arguments: Option<&Arguments>,
        memory: Option<&super::slices::Arguments>,
        context: &'a Context<'tcx>,
        depth: u32,
    ) -> Self {
        let mut borrowed = BorrowedLocals(Vec::new());
        borrowed.visit_body(body);
        let reach = Reach::new(tcx, instance, body, &borrowed.0, context);
        let named = borrowed.0.iter().map(|local| named_blocks(body, *local)).collect();
        let memory_arguments = memory;
        let memory_key = (instance, memory.cloned(), arguments.cloned());
        let cached_memory = context.memories.borrow().get(&memory_key).cloned();
        let memory = cached_memory.unwrap_or_else(|| {
            let witness = Rc::new(super::slices::analyze(super::slices::Analysis { runtime: context.runtime_alu, arguments: memory, scalars: arguments, numeric: None, body, instance, tcx }));
            context.memories.borrow_mut().insert(memory_key, witness.clone());
            witness
        });
        let walker = Walker {
            tcx,
            instance,
            body,
            borrowed: borrowed.0,
            named,
            reach,
            context,
            depth,
            fresh: Cell::new(false),
            pointers: Cell::new(false),
            written: RefCell::default(),
            memory,
        };
        let Walked { entries, returned, echo, written, complete } = walker.walk(arguments);
        let mut ranges = Self {
            walker,
            entries,
            returned,
            echo,
            written,
            complete,
            exact: None,
            states: RefCell::default(),
            exact_states: RefCell::default(),
            path_entry: None,
        };
        // The checks of the body read these states: the walk of a callee
        // answers its value alone, and the body it reads checks itself apart.
        if depth == 0 && complete {
            ranges.refine_loops();
            let numeric = |location, operand: &Operand<'tcx>| ranges.exact_operand(location, operand);
            let memory = super::slices::analyze(super::slices::Analysis {
                runtime: context.runtime_alu,
                arguments: memory_arguments, scalars: arguments, numeric: Some(&numeric), body, instance, tcx,
            });
            let scalar_reads_changed = memory.scalar_reads_changed(&ranges.walker.memory);
            ranges.walker.memory = Rc::new(memory);
            if scalar_reads_changed {
                // A complete numeric walk supplies bounds for every reachable
                // input path. Current memory cells carry those values through
                // loads; one further walk propagates the loaded values to the
                // following arithmetic and branches.
                let Walked { entries, returned, echo, written, complete } = ranges.walker.walk(arguments);
                ranges.entries = entries;
                ranges.returned = returned;
                ranges.echo = echo;
                ranges.written = written;
                ranges.complete = complete;
                ranges.exact = None;
                ranges.states.borrow_mut().clear();
                ranges.exact_states.borrow_mut().clear();
                if complete { ranges.refine_loops(); }
            }
        }
        ranges
    }

    pub(super) fn memory(&self) -> &Rc<super::slices::Witness> { &self.walker.memory }

    /// The states the checked operations of the body read
    /// ([`Ranges::assertion`]), a check of the body alone, outside the
    /// instructions of the program: a second walk of the body, in reverse
    /// postorder over its loops, keeps each iteration of each loop apart, the
    /// way the kernel walks a bounded loop (`is_state_visited` prunes a state
    /// that lies within one it walked there): it runs the blocks of a loop
    /// from the states the edges into it carry, each back edge opens the next
    /// iteration with the state it carries, each block holds the join of the
    /// states every iteration takes there, without widening, and the edges out
    /// of the loop carry the states of the iterations that leave it on. A
    /// state that reaches the head of a back edge within a state an earlier
    /// iteration took there ends its path. A loop whose walk leaves it past
    /// [`LOOP_BUDGET`] or [`ITERATIONS`] keeps the states of the walk that
    /// widens, which hold every state of the loop. A body without loops keeps
    /// the states of its walk alone.
    fn refine_loops(&mut self) {
        let body = self.walker.body;
        let components = rustc_data_structures::graph::scc::Sccs::<BasicBlock, BasicBlock>::new(
            &body.basic_blocks,
        );
        let order = body.basic_blocks.reverse_postorder();
        let mut position = vec![usize::MAX; body.basic_blocks.len()];
        for (at, block) in order.iter().enumerate() {
            position[block.as_usize()] = at;
        }
        // The components in the order of their first block, an order where
        // every edge between two components runs forward.
        let mut components_in_order: Vec<(BasicBlock, Vec<BasicBlock>)> = Vec::new();
        let mut index: FxHashMap<BasicBlock, usize> = FxHashMap::default();
        for &block in order {
            let component = components.scc(block);
            let at = *index.entry(component).or_insert_with(|| {
                components_in_order.push((component, Vec::new()));
                components_in_order.len() - 1
            });
            components_in_order[at].1.push(block);
        }
        let cyclic = |blocks: &[BasicBlock]| {
            blocks.len() > 1
                || body.basic_blocks[blocks[0]]
                    .terminator()
                    .successors()
                    .any(|successor| successor == blocks[0])
        };
        if !components_in_order.iter().any(|(_, blocks)| cyclic(blocks)) {
            return;
        }
        let Some(start) = self.entries[START_BLOCK.as_usize()].clone() else {
            return;
        };
        let walker = &self.walker;
        let join = |states: &mut FxHashMap<BasicBlock, State>, block: BasicBlock, state: State| {
            let joined = match states.remove(&block) {
                Some(held) => held.join(&state, false),
                None => state,
            };
            states.insert(block, joined);
        };
        let mut exact: Vec<Option<State>> = vec![None; body.basic_blocks.len()];
        let mut incoming: FxHashMap<BasicBlock, State> = FxHashMap::default();
        incoming.insert(START_BLOCK, start);
        walker.fresh.set(false);
        let mut spent = 0_u32;
        for (component, blocks) in &components_in_order {
            if !cyclic(blocks) {
                let block = blocks[0];
                let Some(mut state) = incoming.remove(&block) else {
                    continue;
                };
                exact[block.as_usize()] = Some(state.clone());
                spent += 1;
                {
                    let mut remaining = walker.context.remaining.borrow_mut();
                    if spent > BODY_BUDGET || *remaining <= TOTAL_BUDGET / 2 {
                        return;
                    }
                    *remaining -= 1;
                }
                let data = &body.basic_blocks[block];
                let feasible =
                    data.statements.iter().enumerate().all(|(statement_index, statement)| {
                        walker.statement(&mut state, statement, Location { block, statement_index })
                    });
                if !feasible {
                    continue;
                }
                let location = Location { block, statement_index: data.statements.len() };
                for (successor, next) in walker.terminator(&state, location) {
                    join(&mut incoming, successor, next);
                }
                continue;
            }
            let inside = |block: BasicBlock| components.scc(block) == *component;
            let entering: FxHashMap<BasicBlock, State> = blocks
                .iter()
                .filter_map(|block| incoming.remove(block).map(|state| (*block, state)))
                .collect();
            if entering.is_empty() {
                continue;
            }
            match self.walk_loop(blocks, &inside, &position, entering, &mut spent) {
                Some((states, exits)) => {
                    for block in blocks {
                        exact[block.as_usize()] = states.get(block).cloned();
                    }
                    for (successor, state) in exits {
                        join(&mut incoming, successor, state);
                    }
                }
                None => {
                    for &block in blocks {
                        exact[block.as_usize()] = self.entries[block.as_usize()].clone();
                        let Some(state) = self.terminator_state(block) else {
                            continue;
                        };
                        let location = Location {
                            block,
                            statement_index: body.basic_blocks[block].statements.len(),
                        };
                        for (successor, next) in walker.terminator(&state, location) {
                            if !inside(successor) {
                                join(&mut incoming, successor, next);
                            }
                        }
                    }
                }
            }
            if spent > BODY_BUDGET {
                return;
            }
        }
        self.exact = Some(exact);
    }

    /// The walk of one loop of [`Ranges::refine_loops`] from the states the
    /// edges into its blocks carry: the join of the states each block of
    /// `blocks` (in reverse postorder) takes over every iteration, and the
    /// join of the states each edge out of the loop carries into the block it
    /// enters; `None` for a walk past [`ITERATIONS`], past [`LOOP_BUDGET`]
    /// block visits, past the [`BODY_BUDGET`] the walk of one body spends in
    /// `spent`, or past half of the budget every walk shares.
    fn walk_loop(
        &self,
        blocks: &[BasicBlock],
        inside: &impl Fn(BasicBlock) -> bool,
        position: &[usize],
        entering: FxHashMap<BasicBlock, State>,
        spent: &mut u32,
    ) -> Option<(FxHashMap<BasicBlock, State>, FxIndexMap<BasicBlock, State>)> {
        let walker = &self.walker;
        let body = walker.body;
        let join = |states: &mut FxHashMap<BasicBlock, State>, block: BasicBlock, state: State| {
            let joined = match states.remove(&block) {
                Some(held) => held.join(&state, false),
                None => state,
            };
            states.insert(block, joined);
        };
        // The heads of the back edges of the loop, where the kernel compares
        // the state of each iteration with the states it walked there.
        let mut heads = FxHashSet::default();
        for &block in blocks {
            for successor in body.basic_blocks[block].terminator().successors() {
                if inside(successor) && position[successor.as_usize()] <= position[block.as_usize()]
                {
                    heads.insert(successor);
                }
            }
        }
        let mut current = entering;
        let mut collected: FxHashMap<BasicBlock, State> = FxHashMap::default();
        let mut exits: FxIndexMap<BasicBlock, State> = FxIndexMap::default();
        let mut iterations = 0_u64;
        let mut visits = 0_u32;
        let mut visited: FxHashMap<BasicBlock, Vec<State>> = FxHashMap::default();
        while !current.is_empty() {
            iterations += 1;
            if iterations > ITERATIONS {
                return None;
            }
            let mut following = FxHashMap::default();
            for &block in blocks {
                let Some(mut state) = current.remove(&block) else {
                    continue;
                };
                if heads.contains(&block) {
                    let earlier = visited.entry(block).or_default();
                    if earlier.iter().any(|earlier| state.within(earlier)) {
                        continue;
                    }
                    earlier.push(state.clone());
                }
                visits += 1;
                *spent += 1;
                {
                    let mut remaining = walker.context.remaining.borrow_mut();
                    if visits > LOOP_BUDGET
                        || *spent > BODY_BUDGET
                        || *remaining <= TOTAL_BUDGET / 2
                    {
                        return None;
                    }
                    *remaining -= 1;
                }
                join(&mut collected, block, state.clone());
                let data = &body.basic_blocks[block];
                let feasible =
                    data.statements.iter().enumerate().all(|(statement_index, statement)| {
                        walker.statement(&mut state, statement, Location { block, statement_index })
                    });
                if !feasible {
                    continue;
                }
                let location = Location { block, statement_index: data.statements.len() };
                for (successor, next) in walker.terminator(&state, location) {
                    if !inside(successor) {
                        match exits.get_mut(&successor) {
                            Some(held) => *held = held.join(&next, false),
                            None => {
                                exits.insert(successor, next);
                            }
                        }
                    } else if position[successor.as_usize()] > position[block.as_usize()] {
                        join(&mut current, successor, next);
                    } else {
                        join(&mut following, successor, next);
                    }
                }
            }
            current = following;
        }
        Some((collected, exits))
    }

    /// Whether some path from the entry reaches `block`.
    pub(super) fn reachable(&self, block: BasicBlock) -> bool {
        !self.complete || self.entries[block.as_usize()].is_some()
    }

    /// Whether the walk reached every path of the body within its budget.
    pub(super) fn complete(&self) -> bool {
        self.complete
    }

    pub(super) fn initial_path(&self) -> Option<State> {
        if !self.complete || !self.walker.body.basic_blocks.predecessors()[START_BLOCK].is_empty() {
            return None;
        }
        self.entries[START_BLOCK.as_usize()].clone()
    }

    pub(super) fn use_path(&mut self, block: BasicBlock, state: State) {
        self.path_entry = Some((block, state));
    }

    pub(super) fn path_successors(&self, block: BasicBlock) -> Option<Vec<(BasicBlock, State)>> {
        let state = self.terminator_state(block)?;
        Some(self.walker.terminator(&state, self.walker.body.terminator_loc(block)))
    }

    /// Whether some value of the walk holds an address the program holds as
    /// an integer ([`Value::Pointer`]).
    pub(super) fn pointers(&self) -> bool {
        self.walker.pointers.get()
    }

    /// Each step of the body at which an address the program holds as an
    /// integer meets a rule of the kernel ([`Held`]), read on the state the
    /// walk leaves before the step. A walk that holds zero such addresses, or
    /// that ends at its budget, answers none.
    pub(super) fn held(&self) -> Vec<(Location, Held)> {
        let mut held = Vec::new();
        if !self.complete || !self.walker.pointers.get() {
            return held;
        }
        let walker = &self.walker;
        for (block, data) in walker.body.basic_blocks.iter_enumerated() {
            let Some(mut state) = self.entries[block.as_usize()].clone() else {
                continue;
            };
            let mut feasible = true;
            for (statement_index, statement) in data.statements.iter().enumerate() {
                let location = Location { block, statement_index };
                let before = state.clone();
                if !walker.statement(&mut state, statement, location) {
                    feasible = false;
                    break;
                }
                walker.held_statement(&before, &state, statement, location, &mut held);
            }
            if feasible {
                let location = Location { block, statement_index: data.statements.len() };
                walker.held_terminator(&state, location, &mut held);
            }
        }
        held
    }

    /// The iterations the loop of the blocks `inside` names runs at most,
    /// read the way the kernel walks a bounded loop: each iteration keeps a
    /// state of its own (`is_state_visited` prunes an equal state alone), so
    /// the walk runs the blocks of the loop from the states the edges into
    /// it carry, and each back edge opens the next iteration with the state
    /// it carries. The paths of one iteration that meet at a block join
    /// there. The loop runs at most as many iterations as the walk takes
    /// before no state stays inside it; a walk past [`ITERATIONS`] or past
    /// its budget answers `None`.
    ///
    /// A block `pruned` names stands where the kernel prunes a state that
    /// lies within a state it walked there in an earlier iteration, the way
    /// `is_state_visited` prunes at a `may_goto` (`RANGE_WITHIN`): a state
    /// that reaches such a block within a state an earlier iteration took
    /// there ends its path. Where `widen` holds, the state that goes on past
    /// such a block reads each scalar the kernel holds imprecise and that
    /// differs from the state the iteration before took there as unknown
    /// (`widen_imprecise_scalars` of the `may_goto` that branches the loop
    /// out); a walk where such a scalar may be precise ([`Precision`]), or
    /// whose values hold an address the program holds as an integer, keeps
    /// every scalar as it stands.
    ///
    /// Each local of `hidden` holds a counter the loop takes down at a
    /// `may_goto` (the local itself, or the place it references where its flag
    /// holds), which stands for the 8 hidden bytes of the frame the kernel
    /// keeps the counter in (`may_goto_depth`): the walk reads it unknown at
    /// each block `pruned` names, outside the state it compares there.
    pub(super) fn iterations(
        &self,
        inside: &impl Fn(BasicBlock) -> bool,
        pruned: &impl Fn(BasicBlock) -> bool,
        widen: bool,
        hidden: &[(Local, bool)],
    ) -> Option<u64> {
        if !self.complete {
            return None;
        }
        if widen && !self.walker.pointers.get() {
            let walker = &self.walker;
            // The kernel holds the answer of a global function a scalar the
            // caller reads apart (`check_return_code` of a subprogram).
            let answer = !super::kernel::is_global(walker.tcx, walker.instance.def_id());
            let precision = precision(
                walker.tcx,
                walker.instance,
                walker.body,
                walker.context,
                walker.depth,
                &|block| !inside(block),
                answer,
            );
            if let Ok(runs) = self.walk_iterations(inside, pruned, Some(precision), hidden) {
                return runs;
            }
        }
        self.walk_iterations(inside, pruned, None, hidden).ok().flatten()
    }

    /// The walk of [`Ranges::iterations`], with the precision the widening
    /// at each block `pruned` names reads, or with zero widening; `Err`
    /// where the widening meets a scalar that may be precise.
    fn walk_iterations(
        &self,
        inside: &impl Fn(BasicBlock) -> bool,
        pruned: &impl Fn(BasicBlock) -> bool,
        mut precision: Option<Precision>,
        hidden: &[(Local, bool)],
    ) -> Result<Option<u64>, ()> {
        let walker = &self.walker;
        let body = walker.body;
        let order = body.basic_blocks.reverse_postorder();
        let mut position = vec![usize::MAX; body.basic_blocks.len()];
        for (at, block) in order.iter().enumerate() {
            position[block.as_usize()] = at;
        }
        let blocks: Vec<BasicBlock> =
            order.iter().copied().filter(|&block| inside(block)).collect();
        let join = |states: &mut FxHashMap<BasicBlock, State>, block: BasicBlock, state: State| {
            let joined = match states.remove(&block) {
                Some(held) => held.join(&state, false),
                None => state,
            };
            states.insert(block, joined);
        };
        let mut current = FxHashMap::default();
        for (from, data) in body.basic_blocks.iter_enumerated() {
            if inside(from) {
                continue;
            }
            let Some(state) = self.terminator_state(from) else {
                continue;
            };
            let location = Location { block: from, statement_index: data.statements.len() };
            for (successor, next) in walker.terminator(&state, location) {
                if inside(successor) {
                    join(&mut current, successor, next);
                }
            }
        }
        walker.fresh.set(false);
        let mut iterations = 0_u64;
        let mut spent = 0_u32;
        let mut visited: FxHashMap<BasicBlock, Vec<State>> = FxHashMap::default();
        while !current.is_empty() {
            iterations += 1;
            if iterations > ITERATIONS {
                return Ok(None);
            }
            let mut following = FxHashMap::default();
            for &block in &blocks {
                let Some(mut state) = current.remove(&block) else {
                    continue;
                };
                if pruned(block) {
                    for &(counter, through) in hidden {
                        let held = &state.locals[counter.as_usize()];
                        let unknown = match held {
                            Value::Slot(slot) if through => slot
                                .unknown_register()
                                .map_or(Value::Top, |slot| Value::Slot(Rc::new(slot))),
                            _ if through => continue,
                            _ => {
                                walker.top_of(walker.monomorphize(body.local_decls[counter].ty), 0)
                            }
                        };
                        state.forget_conditions(counter);
                        state.locals.set(counter.as_usize(), unknown);
                    }
                    let earlier = visited.entry(block).or_default();
                    if earlier.iter().any(|earlier| state.within(earlier)) {
                        continue;
                    }
                    let previous = earlier.last().cloned();
                    earlier.push(state.clone());
                    if let (Some(previous), Some(precision)) = (previous, &precision) {
                        walker.widen(&previous, &mut state, precision)?;
                    }
                }
                spent += 1;
                {
                    let mut remaining = walker.context.remaining.borrow_mut();
                    if spent > BODY_BUDGET || *remaining == 0 {
                        return Ok(None);
                    }
                    *remaining -= 1;
                }
                let data = &body.basic_blocks[block];
                let mut feasible = true;
                for (statement_index, statement) in data.statements.iter().enumerate() {
                    if !walker.statement(&mut state, statement, Location { block, statement_index })
                    {
                        feasible = false;
                        break;
                    }
                    if let Some(precision) = &mut precision {
                        decided_statement(&state, statement, precision);
                    }
                }
                if !feasible {
                    continue;
                }
                let location = Location { block, statement_index: data.statements.len() };
                // A switch the walk decides is a branch the kernel decides
                // (`is_branch_taken`), which marks the registers it reads.
                if let Some(precision) = &mut precision
                    && let TerminatorKind::SwitchInt { discr, .. } = &data.terminator().kind
                    && walker
                        .operand(&state, discr, location)
                        .scalar()
                        .and_then(Scalar::known)
                        .is_some()
                {
                    let mut nodes = Vec::new();
                    operand_nodes(discr, precision.memory(), &mut nodes, &mut Vec::new());
                    nodes.into_iter().for_each(|node| precision.mark(node));
                }
                for (successor, next) in walker.terminator(&state, location) {
                    if !inside(successor) {
                        continue;
                    }
                    if position[successor.as_usize()] > position[block.as_usize()] {
                        join(&mut current, successor, next);
                    } else {
                        join(&mut following, successor, next);
                    }
                }
            }
            current = following;
        }
        Ok(Some(iterations))
    }

    /// The state before the statement at `location`.
    fn state_at(&self, location: Location) -> Option<State> {
        self.saved_state_at(location, false)
    }

    fn saved_state_at(&self, location: Location, exact: bool) -> Option<State> {
        if let Some((block, entry)) = &self.path_entry
            && *block == location.block
        {
            let mut state = entry.clone();
            for (index, statement) in self.walker.body.basic_blocks[*block].statements
                [..location.statement_index].iter().enumerate()
            {
                if !self.walker.statement(&mut state, statement, Location { block: *block, statement_index: index }) {
                    return None;
                }
            }
            return Some(state);
        }
        if !self.complete {
            return None;
        }
        let entries = if exact { self.exact.as_ref().unwrap_or(&self.entries) } else { &self.entries };
        let saved = if exact { &self.exact_states } else { &self.states };
        let mut first = location.statement_index / 64 * 64;
        let mut state = loop {
            if first == 0 { break entries[location.block.as_usize()].clone()?; }
            if let Some(state) = saved.borrow().get(&Location { block: location.block, statement_index: first }) {
                break state.clone();
            }
            first -= 64;
        };
        let data = &self.walker.body.basic_blocks[location.block];
        for (index, statement) in data.statements[..location.statement_index].iter().enumerate().skip(first) {
            let at = Location { block: location.block, statement_index: index };
            if !self.walker.statement(&mut state, statement, at) {
                return None;
            }
            if (index + 1) % 64 == 0 {
                saved.borrow_mut().insert(Location { block: location.block, statement_index: index + 1 }, state.clone());
            }
        }
        Some(state)
    }

    fn terminator_state(&self, block: BasicBlock) -> Option<State> {
        let statements = self.walker.body.basic_blocks[block].statements.len();
        self.state_at(Location { block, statement_index: statements })
    }

    /// The state before the statement at `location` that the checked
    /// operations of the body read: the state the walk that keeps each
    /// iteration of a loop apart leaves there ([`Ranges::refine_loops`]), or
    /// the state of the walk.
    fn exact_state_at(&self, location: Location) -> Option<State> {
        self.saved_state_at(location, true)
    }

    /// Whether the assertion that ends `block` holds on every path: on the
    /// states of the walk, or on the states of the walk that keeps each
    /// iteration of a loop apart ([`Ranges::refine_loops`]), each of which
    /// holds every state of the body.
    pub(super) fn assertion(&self, block: BasicBlock) -> bool {
        self.assertion_on(block, false) || (self.exact.is_some() && self.assertion_on(block, true))
    }

    /// Whether the assertion that ends `block` holds on every path of the
    /// states of the walk that keeps each iteration of a loop apart where
    /// `exact` holds, and of the walk otherwise.
    fn assertion_on(&self, block: BasicBlock, exact: bool) -> bool {
        let state_at = |location: Location| match exact {
            true => self.exact_state_at(location),
            false => self.state_at(location),
        };
        let TerminatorKind::Assert { cond, expected, .. } =
            &self.walker.body.basic_blocks[block].terminator().kind
        else {
            return false;
        };
        let statements = self.walker.body.basic_blocks[block].statements.len();
        let Some(state) = state_at(Location { block, statement_index: statements }) else {
            return self.complete;
        };
        let value = self.walker.operand(&state, cond, Location::START);
        if value.scalar().and_then(Scalar::known) == Some(u64::from(*expected)) {
            return true;
        }
        // The comparison the condition records (`assert(move t)` of `t =
        // Lt(n as u32, const 64_u32)` that guards a shift), a check of the
        // body alone: each side reads within the interval the comparisons of
        // the path leave it at, the way the compiler reads the condition that
        // guards the operation.
        if let Operand::Copy(place) | Operand::Move(place) = cond
            && place.projection.is_empty()
            && let Some(Condition::Compare(comparison)) = state.condition(place.local)
            && self.walker.comparison_within(&state, comparison) == Some(*expected)
        {
            return true;
        }
        // The overflow check of a checked operation of the block (`assert(!
        // move (t.1))` of `t = SubWithOverflow(x, c)`), a check of the body
        // alone, outside the instructions of the program: each operand reads
        // within the interval the comparisons of the path leave it at, the way
        // the compiler reads the condition that guards the operation.
        let (Operand::Copy(checked) | Operand::Move(checked)) = cond else {
            return false;
        };
        let [ProjectionElem::Field(field, _)] = checked.projection.as_slice() else {
            return false;
        };
        if field.as_usize() != 1 {
            return false;
        }
        let data = &self.walker.body.basic_blocks[block];
        let Some((index, op, operands)) = data
            .statements
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, statement)| {
                let StatementKind::Assign(assignment) = &statement.kind else {
                    return None;
                };
                if assignment.0.local != checked.local {
                    return None;
                }
                // The last write of the checked local answers, whatever it is.
                Some(match &assignment.1 {
                    Rvalue::BinaryOp(
                        op @ (BinOp::AddWithOverflow
                        | BinOp::SubWithOverflow
                        | BinOp::MulWithOverflow),
                        operands,
                    ) if assignment.0.projection.is_empty() => Some((index, *op, operands)),
                    _ => None,
                })
            })
            .flatten()
        else {
            return false;
        };
        let at = Location { block, statement_index: index };
        let Some(before) = state_at(at) else {
            return false;
        };
        let tcx = self.walker.tcx;
        let ty = self.walker.monomorphize(operands.0.ty(&self.walker.body.local_decls, tcx));
        let signed = self.walker.integer_bits(ty).is_some_and(|(_, signed)| signed);
        let (Some(lhs), Some(rhs)) = (
            self.walker.operand(&before, &operands.0, at).scalar(),
            self.walker.operand(&before, &operands.1, at).scalar(),
        ) else {
            return false;
        };
        if lhs.bits != rhs.bits {
            return false;
        }
        let (_, overflow) =
            overflowing(op, lhs, rhs, signed, before.bound(lhs, signed), before.bound(rhs, signed));
        overflow.known() == Some(u64::from(*expected))
    }

    /// The values and orders the call that ends `block` passes.
    pub(super) fn arguments(&self, block: BasicBlock) -> Option<Arguments> {
        let TerminatorKind::Call { args, .. } =
            &self.walker.body.basic_blocks[block].terminator().kind
        else {
            return None;
        };
        let state = self.terminator_state(block)?;
        let location = self.walker.body.terminator_loc(block);
        let values: Vec<Value> = args
            .iter()
            .map(|argument| {
                self.walker
                    .passed_value(&state, self.walker.operand(&state, &argument.node, location), &argument.node)
            })
            .collect();
        Some(passed(&values, &state.facts).0)
    }

    /// The value of `operand` before the statement at `location`.
    pub(super) fn operand(&self, location: Location, operand: &Operand<'tcx>) -> Option<Value> {
        let state = self.state_at(location)?;
        Some(self.walker.operand(&state, operand, location))
    }

    /// A current local whose low bits are the exact value this comparison
    /// reads. The shared scalar identity follows copies, integer views and
    /// byte assembly through the completed walk of this same body.
    pub(super) fn loop_counter(
        &self,
        location: Location,
        operand: &Operand<'tcx>,
        candidate: impl Fn(Local) -> bool,
    ) -> Option<Local> {
        if !self.complete { return None; }
        let state = self.state_at(location)?;
        let value = self.walker.operand(&state, operand, location).scalar()?;
        state.locals.stated().find_map(|(index, held)| {
            let local = Local::from_usize(index);
            let held = held.scalar()?;
            (candidate(local) && held.bits >= value.bits
                && value.difference(held.cast(value.bits, false)) == Some(0))
                .then_some(local)
        })
    }

    /// The modular increase of the same current local at its actual store,
    /// read at the comparison's width. The caller bounds the entire increase
    /// in that width's ordered interval before using it as loop progress.
    pub(super) fn loop_increment(
        &self,
        location: Location,
        counter: Local,
        bits: u32,
    ) -> Option<u128> {
        if !self.complete || bits > 64 { return None; }
        let StatementKind::Assign(assignment) =
            &self.walker.body.basic_blocks[location.block].statements.get(location.statement_index)?.kind
            else { return None };
        if assignment.0.as_local() != Some(counter) { return None; }
        let state = self.state_at(location)?;
        let before = state.locals[counter.as_usize()].scalar()?;
        let after = self.walker.rvalue(&state, &assignment.1, location).0.scalar()?;
        if before.bits < bits || after.bits < bits { return None; }
        let step = after.cast(bits, false).difference(before.cast(bits, false))?;
        (step > 0).then_some(u128::from(step))
    }

    fn exact_operand(&self, location: Location, operand: &Operand<'tcx>) -> Option<Value> {
        let state = self.exact_state_at(location)?;
        Some(self.walker.operand(&state, operand, location))
    }

    /// The largest index of the `Index` projections of `place` where each
    /// index stays below the length of the array or slice it indexes, or
    /// `None` where some index may reach past it.
    pub(super) fn index_bound(&self, location: Location, place: Place<'tcx>) -> Option<u64> {
        let state = self.state_at(location)?;
        let tcx = self.walker.tcx;
        let mut base = Place::from(place.local);
        let mut bound = 0;
        for projection in place.projection.iter() {
            if let ProjectionElem::Index(index) = projection {
                let index = state.locals[index.as_usize()].scalar()?;
                let ty = self.walker.monomorphize(base.ty(&self.walker.body.local_decls, tcx).ty);
                // The largest index the comparison against the length leaves:
                // `regs_refine_cond_op` of `BPF_JLT` holds `umax(index)` below
                // `umax(length)`.
                let mut largest = index.umax();
                let in_bounds = match ty.kind() {
                    ty::Array(_, length) => {
                        length.try_to_target_usize(tcx).is_some_and(|length| index.umax() < length)
                    }
                    ty::Slice(_) => {
                        // `(*s)[i]`: the slice reference `s` carries the length.
                        let length = match base.projection.as_slice() {
                            [ProjectionElem::Deref] => match &state.locals[base.local.as_usize()] {
                                Value::Slice(length, _) => Some(*length),
                                _ => None,
                            },
                            _ => None,
                        };
                        length.is_some_and(|length| {
                            if index.umax() < length.umin() {
                                return true;
                            }
                            let below = index.id != 0
                                && length.id != 0
                                && index.offset == Offset::None
                                && length.offset == Offset::None
                                && state.holds(Fact {
                                    lhs: index.id,
                                    rhs: length.id,
                                    signed: false,
                                    strict: true,
                                    bits: index.bits,
                                });
                            if below {
                                largest = largest.min(length.umax().saturating_sub(1));
                            }
                            below
                        })
                    }
                    _ => false,
                };
                if !in_bounds {
                    return None;
                }
                bound = bound.max(largest);
            }
            base = base.project_deeper(&[projection], tcx);
        }
        Some(bound)
    }

    /// The value the body returns, or `None` when it returns on zero paths.
    pub(super) fn returned(&self) -> Option<Value> {
        if self.complete { self.returned.clone() } else { Some(Value::Top) }
    }

    /// The frame slot of the caller each argument names, as the body leaves
    /// it on every return path, where the argument names one on every path
    /// (a [`Value::Slot`] of what the slot holds), or `None`.
    fn written(&self) -> Vec<Option<Value>> {
        if self.complete { self.written.clone() } else { Vec::new() }
    }
}

/// The registers of a body the kernel may mark precise
/// (`mark_chain_precision`): a branch the kernel decides (`is_branch_taken`),
/// the offset of a pointer, an argument of a helper or a kfunc, the answer of
/// the program and every use a callee makes of a parameter that way mark the
/// registers they read, and each mark reaches every register the marked one
/// takes its value from (`backtrack_insn`). One node stands for each local,
/// and one more for the memory the body reads and writes through pointers,
/// which every borrowed local reaches.
struct Precision {
    /// The nodes each node takes its value from.
    sources: Vec<Vec<usize>>,
    /// Whether the kernel may hold the register of each node precise.
    precise: Vec<bool>,
}

impl Precision {
    fn memory(&self) -> usize {
        self.precise.len() - 1
    }

    /// Marks `node` and every node it takes its value from.
    fn mark(&mut self, node: usize) {
        let mut pending = vec![node];
        while let Some(node) = pending.pop() {
            if std::mem::replace(&mut self.precise[node], true) {
                continue;
            }
            pending.extend(self.sources[node].iter().copied());
        }
    }
}

/// The nodes a read of `place` reads ([`Precision`]): its local and the
/// memory a dereference reads, with each index among `seeds`, the offset of
/// a pointer.
fn place_nodes(place: &Place<'_>, memory: usize, into: &mut Vec<usize>, seeds: &mut Vec<usize>) {
    into.push(place.local.as_usize());
    for projection in place.projection.iter() {
        match projection {
            ProjectionElem::Deref => into.push(memory),
            ProjectionElem::Index(index) => seeds.push(index.as_usize()),
            _ => {}
        }
    }
}

fn operand_nodes(
    operand: &Operand<'_>,
    memory: usize,
    into: &mut Vec<usize>,
    seeds: &mut Vec<usize>,
) {
    if let Operand::Copy(place) | Operand::Move(place) = operand {
        place_nodes(place, memory, into, seeds);
    }
}

/// The node a write of `place` writes: the memory for a write through a
/// pointer, and its local otherwise, with each index among `seeds`.
fn written_node(place: &Place<'_>, memory: usize, seeds: &mut Vec<usize>) -> usize {
    let mut through = false;
    for projection in place.projection.iter() {
        match projection {
            ProjectionElem::Deref => through = true,
            ProjectionElem::Index(index) => seeds.push(index.as_usize()),
            _ => {}
        }
    }
    if through { memory } else { place.local.as_usize() }
}

/// Marks the operands of a comparison `statement` writes where the walk
/// decides it on `state`, a branch the kernel decides.
fn decided_statement(state: &State, statement: &Statement<'_>, precision: &mut Precision) {
    let StatementKind::Assign(assignment) = &statement.kind else {
        return;
    };
    let (
        place,
        Rvalue::BinaryOp(
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Eq | BinOp::Ne | BinOp::Cmp,
            operands,
        ),
    ) = &**assignment
    else {
        return;
    };
    if !place.projection.is_empty()
        || state.locals[place.local.as_usize()].scalar().and_then(Scalar::known).is_none()
    {
        return;
    }
    let memory = precision.memory();
    let mut nodes = Vec::new();
    operand_nodes(&operands.0, memory, &mut nodes, &mut Vec::new());
    operand_nodes(&operands.1, memory, &mut nodes, &mut Vec::new());
    nodes.into_iter().for_each(|node| precision.mark(node));
}

/// How a call reaches the precision of its arguments.
enum Callee {
    /// An access of an arena (a pointer the kernel computes with any
    /// operation, `PTR_TO_ARENA`) or a global function, which the kernel
    /// walks apart: zero marks, and an answer of its own.
    Apart,
    /// A helper, a kfunc and every other foreign function: each argument
    /// may be a size or a constant the kernel marks, and an answer of its
    /// own.
    Helper,
    /// A function of the program, which marks the parameters it names and
    /// answers a value of its arguments.
    Parameters(Rc<[bool]>),
    /// A call the reading leaves open: every argument marked, and an answer
    /// and a memory of every argument.
    Open,
}

/// The precision of `body` ([`Precision`]). `seeded` names the blocks whose
/// comparisons and switches mark what they read whatever a walk decides
/// there, and `answer` whether the answer of the body counts as marked.
fn precision<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    context: &Context<'tcx>,
    depth: u32,
    seeded: &dyn Fn(BasicBlock) -> bool,
    answer: bool,
) -> Precision {
    let locals = body.local_decls.len();
    let memory = locals;
    let mut sources: Vec<Vec<usize>> = vec![Vec::new(); locals + 1];
    let mut seeds: Vec<usize> = Vec::new();
    let mut borrowed = BorrowedLocals(Vec::new());
    borrowed.visit_body(body);
    for local in &borrowed.0 {
        sources[local.as_usize()].push(memory);
        sources[memory].push(local.as_usize());
    }
    let pointer = |operand: &Operand<'tcx>| {
        matches!(
            monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx)).kind(),
            ty::RawPtr(..) | ty::Ref(..)
        )
    };
    for (block, data) in body.basic_blocks.iter_enumerated() {
        for statement in &data.statements {
            let StatementKind::Assign(assignment) = &statement.kind else {
                continue;
            };
            let (place, rvalue) = &**assignment;
            let target = written_node(place, memory, &mut seeds);
            let mut read = Vec::new();
            match rvalue {
                Rvalue::Use(operand, _)
                | Rvalue::Repeat(operand, _)
                | Rvalue::Cast(_, operand, _)
                | Rvalue::UnaryOp(_, operand)
                | Rvalue::WrapUnsafeBinder(operand, _) => {
                    operand_nodes(operand, memory, &mut read, &mut seeds)
                }
                Rvalue::BinaryOp(op, operands) => {
                    operand_nodes(&operands.0, memory, &mut read, &mut seeds);
                    let first = read.len();
                    operand_nodes(&operands.1, memory, &mut read, &mut seeds);
                    if matches!(
                        op,
                        BinOp::Lt
                            | BinOp::Le
                            | BinOp::Gt
                            | BinOp::Ge
                            | BinOp::Eq
                            | BinOp::Ne
                            | BinOp::Cmp
                    ) && seeded(block)
                    {
                        seeds.extend(read.iter().copied());
                    }
                    if *op == BinOp::Offset {
                        seeds.extend(read[first..].iter().copied());
                    }
                }
                Rvalue::Aggregate(_, operands) => {
                    for operand in operands {
                        operand_nodes(operand, memory, &mut read, &mut seeds);
                    }
                }
                Rvalue::Ref(_, _, place)
                | Rvalue::RawPtr(_, place)
                | Rvalue::Reborrow(_, _, place)
                | Rvalue::CopyForDeref(place)
                | Rvalue::Discriminant(place) => place_nodes(place, memory, &mut read, &mut seeds),
                Rvalue::ThreadLocalRef(_) => {}
            }
            sources[target].extend(read);
        }
        let (func, args, destination) = match &data.terminator().kind {
            TerminatorKind::SwitchInt { discr, .. } => {
                if seeded(block) {
                    let mut nodes = Vec::new();
                    operand_nodes(discr, memory, &mut nodes, &mut seeds);
                    seeds.extend(nodes);
                }
                continue;
            }
            TerminatorKind::Return => {
                if answer {
                    seeds.push(RETURN_PLACE.as_usize());
                }
                continue;
            }
            TerminatorKind::InlineAsm { operands, .. } => {
                for asm in operands.iter() {
                    if let InlineAsmOperand::In { value, .. }
                    | InlineAsmOperand::InOut { in_value: value, .. } = asm
                    {
                        let mut nodes = Vec::new();
                        operand_nodes(value, memory, &mut nodes, &mut seeds);
                        seeds.extend(nodes);
                    }
                }
                continue;
            }
            TerminatorKind::Call { func, args, destination, .. } => (func, args, Some(destination)),
            TerminatorKind::TailCall { func, args, .. } => (func, args, None),
            _ => continue,
        };
        let mut nodes: Vec<Vec<usize>> = Vec::with_capacity(args.len());
        for argument in args.iter() {
            let mut read = Vec::new();
            operand_nodes(&argument.node, memory, &mut read, &mut seeds);
            nodes.push(read);
        }
        let pointers = args.iter().any(|argument| pointer(&argument.node));
        let callee = match super::named_callee(tcx, instance, body, func) {
            None => Callee::Open,
            Some((def_id, _)) if tcx.is_foreign_item(def_id) => {
                match super::kernel::helper(tcx, def_id) {
                    Some(super::kernel::Helper::Arena(_)) => Callee::Apart,
                    _ => Callee::Helper,
                }
            }
            Some((def_id, _)) if super::kernel::is_global(tcx, def_id) => Callee::Apart,
            Some((def_id, _)) if tcx.intrinsic(def_id).is_some() => {
                if pointers {
                    Callee::Open
                } else {
                    Callee::Parameters(vec![false; args.len()].into())
                }
            }
            Some((def_id, generic_args)) => {
                let generic_args = monomorphize(tcx, instance, generic_args);
                match Instance::try_resolve(
                    tcx,
                    ty::TypingEnv::fully_monomorphized(),
                    def_id,
                    generic_args,
                ) {
                    Ok(Some(callee))
                        if matches!(callee.def, ty::InstanceKind::Item(_))
                            && tcx.is_mir_available(callee.def_id())
                            && !tcx.is_foreign_item(callee.def_id())
                            && tcx.intrinsic(callee.def_id()).is_none() =>
                    {
                        if super::kernel::is_global(tcx, callee.def_id()) {
                            Callee::Apart
                        } else {
                            Callee::Parameters(parameters(tcx, callee, context, depth + 1))
                        }
                    }
                    _ => Callee::Open,
                }
            }
        };
        let target = destination.map(|destination| written_node(destination, memory, &mut seeds));
        let all = nodes.iter().flatten().copied();
        match callee {
            Callee::Apart => {}
            Callee::Helper => seeds.extend(all),
            Callee::Parameters(parameters) => {
                for (index, read) in nodes.iter().enumerate() {
                    if parameters.get(index).copied().unwrap_or(true) {
                        seeds.extend(read.iter().copied());
                    }
                }
                let all: Vec<usize> = nodes.iter().flatten().copied().collect();
                if let Some(target) = target {
                    sources[target].extend(all.iter().copied());
                }
                if pointers {
                    sources[memory].extend(all);
                }
            }
            Callee::Open => {
                let all: Vec<usize> = all.collect();
                seeds.extend(all.iter().copied());
                if let Some(target) = target {
                    sources[target].extend(all.iter().copied());
                }
                sources[memory].extend(all);
            }
        }
    }
    let mut precision = Precision { sources, precise: vec![false; locals + 1] };
    for seed in seeds {
        precision.mark(seed);
    }
    precision
}

/// The parameters of `callee` whose registers it may mark precise
/// ([`Precision`]): every comparison and switch of the body counts, and its
/// answer counts for its caller alone. A callee past [`DEPTH`] marks every
/// parameter.
fn parameters<'tcx>(
    tcx: TyCtxt<'tcx>,
    callee: Instance<'tcx>,
    context: &Context<'tcx>,
    depth: u32,
) -> Rc<[bool]> {
    if let Some(known) = context.parameters.borrow().get(&callee) {
        return known.clone();
    }
    let body = tcx.instance_mir(callee.def);
    if depth >= DEPTH {
        return vec![true; body.arg_count].into();
    }
    let precision = precision(tcx, callee, body, context, depth, &|_| true, false);
    let marked: Rc<[bool]> =
        body.args_iter().map(|local| precision.precise[local.as_usize()]).collect();
    context.parameters.borrow_mut().insert(callee, marked.clone());
    marked
}

/// The value `current` leaves once the kernel widens it against `previous`
/// (`maybe_widen_reg`): a scalar that differs from the one `previous` holds
/// reads as the unknown register of its width, the scalars of each part of
/// a struct, an enum and a frame slot of a caller alike; `None` where every
/// scalar stays as it stands, and `Err` where a scalar that may be precise
/// differs and holds more than the unknown register.
fn widened(previous: &Value, current: &Value, precise: bool) -> Result<Option<Value>, ()> {
    fn parts(
        previous: &[Value],
        current: &[Value],
        precise: bool,
    ) -> Result<Option<Rc<[Value]>>, ()> {
        let mut changed = false;
        let mut parts = Vec::with_capacity(current.len());
        for (previous, current) in previous.iter().zip(current.iter()) {
            match widened(previous, current, precise)? {
                Some(value) => {
                    changed = true;
                    parts.push(value);
                }
                None => parts.push(current.clone()),
            }
        }
        Ok(changed.then(|| parts.into()))
    }
    Ok(match (previous, current) {
        (Value::Scalar(previous), Value::Scalar(current)) if previous.bits == current.bits => {
            let unknown = Scalar::top(current.bits);
            if previous.reg == current.reg {
                None
            } else if !precise {
                Some(Value::Scalar(unknown))
            } else if current.reg == unknown.reg {
                None
            } else {
                return Err(());
            }
        }
        (Value::Fields(previous), Value::Fields(current)) if previous.len() == current.len() => {
            parts(previous, current, precise)?.map(Value::Fields)
        }
        (Value::Variant(variant, previous), Value::Variant(other, current))
            if variant == other && previous.len() == current.len() =>
        {
            parts(previous, current, precise)?.map(|fields| Value::Variant(*other, fields))
        }
        (Value::Variants(previous), Value::Variants(current))
            if previous.len() == current.len()
                && previous
                    .iter()
                    .zip(current.iter())
                    .all(|((a, x), (b, y))| a == b && x.len() == y.len()) =>
        {
            let mut changed = false;
            let mut variants = Vec::with_capacity(current.len());
            for ((_, previous), (variant, current)) in previous.iter().zip(current.iter()) {
                match parts(previous, current, precise)? {
                    Some(fields) => {
                        changed = true;
                        variants.push((*variant, fields));
                    }
                    None => variants.push((*variant, current.clone())),
                }
            }
            changed.then(|| Value::Variants(variants.into()))
        }
        (Value::Slot(previous), Value::Slot(current)) => {
            widened(previous, current, precise)?.map(|held| Value::Slot(Rc::new(held)))
        }
        _ => None,
    })
}

/// The arguments of a callee, each identity renumbered from one in the order
/// the values name them, and the orders among them, with the identity of the
/// caller each number stands for.
fn passed(values: &[Value], facts: &[Fact]) -> (Arguments, Vec<u64>) {
    let mut ids = Vec::new();
    values.iter().for_each(|value| value.ids(&mut ids));
    let renumber =
        |id: u64| ids.iter().position(|known| *known == id).map_or(0, |at| at as u64 + 1);
    let arguments = Arguments {
        values: values.iter().map(|value| value.relabel(&mut |id| renumber(id))).collect(),
        facts: facts
            .iter()
            .filter_map(|fact| {
                let (lhs, rhs) = (renumber(fact.lhs), renumber(fact.rhs));
                (lhs != 0 && rhs != 0).then_some(Fact { lhs, rhs, ..*fact })
            })
            .collect(),
    };
    (arguments, ids)
}

/// Whether `def_id` is a branch weight (`likely`, `unlikely`), an intrinsic
/// that answers its argument.
fn branch_weight(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.intrinsic(def_id)
        .is_some_and(|intrinsic| matches!(intrinsic.name.as_str(), "likely" | "unlikely"))
}

/// The value `held` with the part the field projections `fields` name
/// replaced by `part`, or `None` where `held` spells that part apart from
/// its fields.
fn with_field(
    held: &Value,
    fields: &[ProjectionElem<Local, Ty<'_>>],
    part: Value,
) -> Option<Value> {
    let Some((ProjectionElem::Field(field, _), rest)) = fields.split_first() else {
        return Some(part);
    };
    let Value::Fields(parts) = held else {
        return None;
    };
    let mut parts = parts.to_vec();
    let slot = parts.get_mut(field.as_usize())?;
    *slot = with_field(slot, rest, part)?;
    Some(Value::Fields(parts.into()))
}

/// The element at `at` of an array of bytes, or the open value.
fn element(array: &Value, at: Option<u64>) -> Value {
    match (array, at) {
        (Value::Bytes(source, first, count), Some(at)) if at < u64::from(*count) => {
            Value::Byte(*source, first + at as u8)
        }
        (Value::Fields(elements), Some(at)) => {
            usize::try_from(at).ok().and_then(|at| elements.get(at)).cloned().unwrap_or(Value::Top)
        }
        // An element at an index the walk leaves open may be the element
        // that holds an address the program holds as an integer.
        (Value::Fields(elements), None) if elements.iter().any(Value::holds_pointer) => {
            Value::Pointer(false, None)
        }
        _ => Value::Top,
    }
}

/// The slot of a site that a value read from memory takes.
const LOAD: u64 = 128;

/// The identity of a value a statement or terminator defines: the site in
/// the high bits and one of its parts in the low eight.
fn site(location: Location, slot: u64) -> u64 {
    ((location.block.as_u32() as u64 + 1) << 32) | ((location.statement_index as u64) << 8) | slot
}

impl<'a, 'tcx> Walker<'a, 'tcx> {
    fn monomorphize(&self, ty: Ty<'tcx>) -> Ty<'tcx> {
        monomorphize(self.tcx, self.instance, ty)
    }

    fn little_endian(&self) -> bool {
        self.tcx.data_layout.endian == rustc_abi::Endian::Little
    }

    /// The trusted member ([`super::kernel::trusted_member`]) the field
    /// `field` of the kernel struct the pointer local of `place` names
    /// holds, read through the name the struct gives the field.
    fn trusted_member(
        &self,
        place: Place<'tcx>,
        field: rustc_abi::FieldIdx,
    ) -> Option<(Symbol, bool)> {
        let pointee =
            self.monomorphize(self.body.local_decls[place.local].ty).builtin_deref(true)?;
        let ty::Adt(definition, _) = pointee.kind() else {
            return None;
        };
        if !definition.is_struct() {
            return None;
        }
        let member = definition.non_enum_variant().fields.get(field)?.name;
        super::kernel::trusted_member(self.tcx, pointee, member)
    }

    /// The register the probe load of a direct member load
    /// ([`super::kernel::member_load`]) fills where the call `terminator`
    /// stands in its body, read the way [`Walker::member_value`] reads it.
    fn member_register(
        &self,
        state: &State,
        terminator: &rustc_middle::mir::Terminator<'tcx>,
        args: &[rustc_span::Spanned<Operand<'tcx>>],
        location: Location,
    ) -> Option<Value> {
        let tcx = self.tcx;
        let TerminatorKind::Call { func, .. } = &terminator.kind else {
            return None;
        };
        let (def_id, _) = super::named_callee(tcx, self.instance, self.body, func)?;
        let Some(super::kernel::Helper::Kernel(..)) = super::kernel::helper(tcx, def_id) else {
            return None;
        };
        if args.is_empty() {
            return None;
        }
        let load =
            super::kernel::member_load(tcx, self.instance, self.body, terminator.source_info.scope)?;
        let base = self.operand(state, load.base.as_ref()?, location);
        let off = self.operand(state, load.off.as_ref()?, location).scalar()?.known()?;
        load.member.is_raw_ptr().then_some(())?;
        self.member_value(load.object, load.member, &base, off)
    }

    /// The register a call of `btf_member::<T, U>(base, off)` answers, read
    /// at the call the way [`Walker::member_value`] reads it.
    fn member_call(
        &self,
        def_id: DefId,
        generic_args: ty::GenericArgsRef<'tcx>,
        values: &[Value],
    ) -> Option<Value> {
        if !super::kernel::is_member_load(self.tcx, def_id) || generic_args.len() < 2 {
            return None;
        }
        let [base, off] = values else {
            return None;
        };
        let off = off.scalar()?.known()?;
        self.member_value(generic_args.type_at(0), generic_args.type_at(1), base, off)
    }

    /// `check_ptr_to_btf_access` of a load of the member of the struct
    /// `object` at the offset `off` through the register `base`, answered as
    /// `member`: through a BTF register of that struct that the kernel holds
    /// non-null, unmoved, outside `PTR_TRUSTED`, the 8 bytes of a member
    /// pointer to a kernel struct answer the BTF register of that struct with
    /// no flag (`mark_btf_ld_reg`, `clear_trusted_flags`), which the kernel
    /// holds non-null, and the bytes of a scalar member answer an unknown
    /// scalar of its width (`SCALAR_VALUE`).
    fn member_value(
        &self,
        object: Ty<'tcx>,
        member: Ty<'tcx>,
        base: &Value,
        off: u64,
    ) -> Option<Value> {
        let tcx = self.tcx;
        let Value::Pointer(
            true,
            Some(super::kernel::RegisterType::BtfId {
                nullable: false,
                trusted: false,
                object: named,
                moved: false,
                ..
            }),
        ) = *base
        else {
            return None;
        };
        let walked = super::kernel::kernel_struct(tcx, object)?;
        if named.is_some_and(|named| named != walked) {
            return None;
        }
        if let ty::RawPtr(pointee, _) = *member.kind() {
            let pointee = super::kernel::kernel_struct(tcx, pointee)?;
            return super::kernel::holds_member(tcx, object, off, 8, true).then_some(
                Value::Pointer(
                    true,
                    Some(super::kernel::RegisterType::BtfId {
                        nullable: false,
                        trusted: false,
                        object: Some(pointee),
                        moved: false,
                        id: 0,
                    }),
                ),
            );
        }
        let (bits, _) = self.integer_bits(member)?;
        super::kernel::holds_member(tcx, object, off, u64::from(bits / 8), false)
            .then_some(Value::Scalar(Scalar::top(bits)))
    }

    /// The length of an array of `u8`.
    fn byte_array(&self, ty: Ty<'tcx>) -> Option<u64> {
        match ty.kind() {
            ty::Array(element, length) if *element.kind() == ty::Uint(ty::UintTy::U8) => {
                length.try_to_target_usize(self.tcx)
            }
            _ => None,
        }
    }

    fn integer_bits(&self, ty: Ty<'tcx>) -> Option<(u32, bool)> {
        let pointer = self.tcx.data_layout.pointer_size().bits() as u32;
        match ty.kind() {
            ty::Bool => Some((1, false)),
            ty::Char => Some((32, false)),
            ty::Int(int) => Some((int.bit_width().map_or(pointer, |bits| bits as u32), true)),
            ty::Uint(uint) => Some((uint.bit_width().map_or(pointer, |bits| bits as u32), false)),
            _ => None,
        }
        .filter(|(bits, _)| *bits <= 64)
    }

    /// The value every instance of `ty` matches, with identity `id`.
    fn top_of(&self, ty: Ty<'tcx>, id: u64) -> Value {
        if let Some((bits, _)) = self.integer_bits(ty) {
            return Value::Scalar(Scalar::top(bits).with_id(id));
        }
        match ty.kind() {
            ty::Ref(_, pointee, _) | ty::RawPtr(pointee, _)
                if matches!(pointee.kind(), ty::Slice(_) | ty::Str) =>
            {
                let pointer = self.tcx.data_layout.pointer_size().bits() as u32;
                let length = Scalar::urange(pointer, 0, signed_max(pointer) as u64);
                Value::Slice(length.with_id(id), Relative::new(pointer, if id == 0 { 0 } else { id + 64 }))
            }
            ty::RawPtr(pointee, _) | ty::Ref(_, pointee, _)
                if pointee.is_sized(self.tcx, ty::TypingEnv::fully_monomorphized()) => {
                Value::Relative(Relative::new(self.tcx.data_layout.pointer_size().bits() as u32, id))
            }
            ty::Tuple(fields) if fields.len() <= 4 => Value::Fields(
                fields
                    .iter()
                    .enumerate()
                    .map(|(at, field)| {
                        self.top_of(field, if id == 0 { 0 } else { id + 1 + at as u64 })
                    })
                    .collect(),
            ),
            _ => Value::Top,
        }
    }

    /// The constant a load of `ty` reads at the byte `offset` of the static
    /// `def_id`, where the program reads the static alone: an immutable
    /// static of a `Freeze` type, which the loader keeps in a frozen
    /// read-only map, and whose bytes a load at a constant offset reads as
    /// the constant they hold (`bpf_map_direct_read`). A struct of one
    /// integer field reads as that field.
    fn static_read(&self, def_id: DefId, offset: u64, ty: Ty<'tcx>) -> Option<Value> {
        let tcx = self.tcx;
        let environment = ty::TypingEnv::fully_monomorphized();
        if tcx.static_mutability(def_id) != Some(rustc_hir::Mutability::Not)
            || tcx.is_thread_local_static(def_id)
            || tcx.is_foreign_item(def_id)
            || !tcx
                .type_of(def_id)
                .instantiate_identity()
                .skip_norm_wip()
                .is_freeze(tcx, environment)
        {
            return None;
        }
        let (bits, field) = match self.integer_bits(ty) {
            Some((bits, _)) => (bits, false),
            None => {
                let ty::Adt(definition, args) = ty.kind() else {
                    return None;
                };
                let fields = &definition.non_enum_variant().fields;
                if !definition.is_struct() || fields.len() != 1 {
                    return None;
                }
                let field = fields.iter().next()?.ty(tcx, args).skip_norm_wip();
                (self.integer_bits(self.monomorphize(field))?.0, true)
            }
        };
        let size = tcx.layout_of(environment.as_query_input(ty)).ok()?.size;
        if size.bits() != u64::from(bits) {
            return None;
        }
        let allocation = tcx.eval_static_initializer(def_id).ok()?;
        let end = offset.checked_add(size.bytes())?;
        if end > allocation.inner().size().bytes() {
            return None;
        }
        let raw = allocation
            .inner()
            .read_scalar(&tcx, alloc_range(rustc_abi::Size::from_bytes(offset), size), false)
            .ok()?
            .try_to_scalar_int()
            .ok()?
            .to_bits_unchecked();
        let value = Value::Scalar(Scalar::constant(bits, raw as u64));
        Some(if field { Value::Fields(Rc::from([value])) } else { value })
    }

    /// The address `count` elements of `pointee` past the byte `offset` of
    /// the static `def_id` (`arith_offset`, `BinOp::Offset`).
    fn moved_address(
        &self,
        def_id: DefId,
        offset: Scalar,
        pointee: Option<Ty<'tcx>>,
        count: Option<Scalar>,
    ) -> Value {
        self.moved_offset(offset, pointee, count)
            .map_or(Value::Top, |moved| Value::Address(def_id, moved))
    }

    /// The byte offset `count` elements of `pointee` past the byte `offset`
    /// (`arith_offset`, `BinOp::Offset`).
    fn moved_offset(
        &self,
        offset: Scalar,
        pointee: Option<Ty<'tcx>>,
        count: Option<Scalar>,
    ) -> Option<Scalar> {
        let environment = ty::TypingEnv::fully_monomorphized();
        let size = pointee
            .and_then(|pointee| self.tcx.layout_of(environment.as_query_input(pointee)).ok())
            .map(|layout| layout.size.bytes())?;
        let bits = offset.bits;
        arithmetic(BinOp::Mul, count?.cast(bits, true), Scalar::constant(bits, size), true)
            .and_then(|product| product.scalar())
            .and_then(|product| arithmetic(BinOp::Add, offset, product, true))
            .and_then(|moved| moved.scalar())
            .map(|moved| moved.with_id(0))
    }

    /// The context a parameter of `ty` takes from the loader: a reference or
    /// a raw pointer to a context struct, the `r1` the program starts with,
    /// at the offset zero (`PTR_TO_CTX`).
    fn context_pointer(&self, ty: Ty<'tcx>) -> Option<Value> {
        let (ty::Ref(_, pointee, _) | ty::RawPtr(pointee, _)) = *ty.kind() else {
            return None;
        };
        let bytes = super::memory_layout(self.tcx, pointee)?.bytes;
        let context = super::kernel::context(self.tcx, pointee, bytes)?;
        let bits = self.tcx.data_layout.pointer_size().bits() as u32;
        Some(Value::Context(context, Scalar::constant(bits, 0)))
    }

    /// The socket register a load of `ty` reads at the constant byte `offset`
    /// of the program context where the program type types the field a
    /// socket pointer (`check_ctx_access`, `info->reg_type`), and the BTF
    /// register of an argument slot of a BTF program (`btf_ctx_access`): an
    /// integer of 64 bits holds the register, and a struct of that one
    /// integer holds it as its field.
    fn context_read(
        &self,
        context: super::kernel::Context,
        offset: u64,
        ty: Ty<'tcx>,
    ) -> Option<Value> {
        let tcx = self.tcx;
        let field = match self.integer_bits(ty) {
            Some(_) => None,
            None => {
                let ty::Adt(definition, args) = ty.kind() else {
                    return None;
                };
                let fields = &definition.non_enum_variant().fields;
                if !definition.is_struct() || fields.len() != 1 {
                    return None;
                }
                Some(self.monomorphize(fields.iter().next()?.ty(tcx, args).skip_norm_wip()))
            }
        };
        // `is_retval`: a load of 4 or 8 bytes of the return slot of an `lsm`
        // program reads the signed 32-bit range of its hook
        // (`__mark_reg_s32_range`), the load of 4 bytes zero-extended into
        // the register (`coerce_reg_to_size`).
        if let Some((bits, _)) = self.integer_bits(field.unwrap_or(ty))
            && matches!(bits, 32 | 64)
            && let Some((low, high)) =
                super::kernel::context_retval(context, i64::try_from(offset).ok()?)
        {
            let mut reg = Register::srange(low, high);
            if bits == 32 {
                reg.coerce(32);
            }
            let value = Value::Scalar(Scalar { bits, reg, id: 0, offset: Offset::None });
            return Some(if field.is_some() { Value::Fields(Rc::from([value])) } else { value });
        }
        if self.integer_bits(field.unwrap_or(ty))?.0 != 64 {
            return None;
        }
        let bytes = i64::try_from(super::memory_layout(tcx, ty)?.bytes).ok()?;
        let offset = i64::try_from(offset).ok()?;
        let register = match super::kernel::context_socket(context, offset, bytes) {
            Some(sock) => super::kernel::RegisterType::Socket(sock),
            None => super::kernel::context_btf_slot(context, offset, bytes)?,
        };
        let register = Value::Pointer(true, Some(register));
        Some(if field.is_some() { Value::Fields(Rc::from([register])) } else { register })
    }

    fn walk(&self, arguments: Option<&Arguments>) -> Walked {
        let body = self.body;
        let mut locals = Locals::new(body.local_decls.len());
        let mut facts = Vec::new();
        for (index, local) in body.args_iter().enumerate() {
            let ty = self.monomorphize(body.local_decls[local].ty);
            let value = match arguments.and_then(|passed| passed.values.get(index)) {
                Some(value) => value.clone(),
                None => self
                    .context_pointer(ty)
                    .unwrap_or_else(|| {
                        let mut part = 0u64;
                        self.top_of(ty, 0).relabel(&mut |_| {
                            part += 1;
                            if part < 256 { (1 << 31) + 256 * index as u64 + part } else { 0 }
                        })
                    }),
            };
            if value.holds_pointer() {
                self.pointers.set(true);
            }
            locals.set(local.as_usize(), value);
        }
        if let Some(passed) = arguments {
            facts.extend(passed.facts.iter().copied());
        }
        let mut entries: Vec<Option<State>> = vec![None; body.basic_blocks.len()];
        entries[START_BLOCK.as_usize()] = Some(State {
            locals,
            facts,
            apart: Vec::new(),
            conditions: Vec::new(),
            bounds: Vec::new(),
            extensions: Vec::new(),
        });

        let order = body.basic_blocks.reverse_postorder();
        let mut position = vec![usize::MAX; body.basic_blocks.len()];
        for (at, block) in order.iter().enumerate() {
            position[block.as_usize()] = at;
        }
        let mut visits = vec![0_u32; body.basic_blocks.len()];
        let mut run = vec![false; body.basic_blocks.len()];
        let predecessors = body.basic_blocks.predecessors();
        let threads: Vec<bool> = body
            .basic_blocks
            .iter_enumerated()
            .map(|(block, data)| {
                block != START_BLOCK
                    && data.statements.len() <= THREADED_STATEMENTS
                    && predecessors[block].len() <= THREADED_EDGES
                    // A loop header must process its joined entry. Updating
                    // that entry while threading only a new forward input
                    // would let the next backedge appear subsumed by a state
                    // whose combined inputs have never run through the body.
                    && predecessors[block].iter().all(|predecessor|
                        position[predecessor.as_usize()] < position[block.as_usize()])
                    && matches!(
                        data.terminator().kind,
                        TerminatorKind::SwitchInt { .. } | TerminatorKind::Return
                    )
            })
            .collect();
        // Each argument whose value every return path answers.
        let mut echoes = vec![true; body.arg_count];
        // `save_register_state` into a frame of the caller: the kernel walks a
        // local function on the stack of its caller, so the slot of the caller
        // an argument names holds, past the call, what the body left there. An
        // argument that names a slot of the caller, which the body writes and
        // borrows through its deref alone, names that slot on every path, and
        // each return path joins the slot as it leaves it; a tail call leaves
        // it open.
        let mut reassigned =
            Reassigned { arguments: body.args_iter().collect(), hit: vec![false; body.arg_count] };
        reassigned.visit_body(body);
        let mut slots: Vec<Option<Value>> = vec![None; body.arg_count];
        let named: Vec<bool> = (0..body.arg_count)
            .map(|index| {
                !reassigned.hit[index]
                    && matches!(
                        arguments.and_then(|passed| passed.values.get(index)),
                        Some(Value::Slot(_))
                    )
            })
            .collect();
        let leave = |slots: &mut [Option<Value>], state: &State, open: bool| {
            for (index, argument) in body.args_iter().enumerate() {
                if !named[index] {
                    continue;
                }
                let held =
                    if open { Value::Top } else { state.locals[argument.as_usize()].clone() };
                slots[index] = Some(match slots[index].take() {
                    Some(current) => current.join(&held, false),
                    None => held,
                });
            }
        };
        // RPO is topological on forward acyclic edges: collect their inputs
        // before running a shared successor. A changed loop entry returns to
        // this same queue and retains the ordinary widening rule below.
        let mut pending = BinaryHeap::from([Reverse((position[START_BLOCK.as_usize()], START_BLOCK.as_usize()))]);
        let mut queued = vec![false; body.basic_blocks.len()];
        queued[START_BLOCK.as_usize()] = true;
        let mut returned: Option<Value> = None;
        let mut spent = 0_u32;
        while let Some(Reverse((_, index))) = pending.pop() {
            let block = BasicBlock::from_usize(index);
            queued[block.as_usize()] = false;
            // Every block has one finite baseline transfer. Reprocessing a
            // joined state, including a separately threaded edge, consumes
            // the extra allowance. The shared total still covers all visits.
            spent += u32::from(run[index]);
            {
                let mut remaining = self.context.remaining.borrow_mut();
                if spent > BODY_BUDGET || *remaining == 0 {
                    return Walked {
                        entries,
                        returned: Some(Value::Top),
                        echo: None,
                        written: Vec::new(),
                        complete: false,
                    };
                }
                *remaining -= 1;
            }
            let Some(mut state) = entries[block.as_usize()].clone() else {
                continue;
            };
            let data = &body.basic_blocks[block];
            self.fresh.set(!run[block.as_usize()]);
            run[block.as_usize()] = true;
            let mut feasible = true;
            for (index, statement) in data.statements.iter().enumerate() {
                if !self.statement(
                    &mut state,
                    statement,
                    Location { block, statement_index: index },
                ) {
                    feasible = false;
                    break;
                }
            }
            if !feasible {
                self.fresh.set(false);
                continue;
            }
            let location = Location { block, statement_index: data.statements.len() };
            let answer = match data.terminator().kind {
                TerminatorKind::Return => Some(state.answer()),
                TerminatorKind::TailCall { .. } => Some(Value::Top),
                _ => None,
            };
            if let Some(value) = answer {
                for (index, argument) in body.args_iter().enumerate() {
                    echoes[index] &= self.answers_argument(&state, argument);
                }
                leave(
                    &mut slots,
                    &state,
                    !matches!(data.terminator().kind, TerminatorKind::Return),
                );
                returned = Some(match returned {
                    Some(current) => current.join(&value, false),
                    None => value,
                });
            }
            let mut edges: Vec<(BasicBlock, State, BasicBlock)> = self
                .terminator(&state, location)
                .into_iter()
                .map(|(successor, next)| (successor, next, block))
                .collect();
            self.fresh.set(false);
            let mut threaded = 0_u32;
            while let Some((successor, next, from)) = edges.pop() {
                let index = successor.as_usize();
                let back = position[index] <= position[from.as_usize()];
                // A short block that ends in a branch runs on the state of
                // each edge into it apart, the way the kernel walks each path,
                // so a branch on a value each incoming path settles (the
                // `if b { cold_path(); true } else { false }` of `unlikely`)
                // takes the state of that path. Its own entry keeps the join
                // of every edge for the reads at its places. A back edge joins
                // at the block itself, the head of its loop, where the walk
                // widens a bound that keeps moving before the branch of the
                // block narrows it again.
                if threads[index] && !back && threaded < THREADED_STEPS {
                    threaded += 1;
                    spent += u32::from(run[index]);
                    {
                        let mut remaining = self.context.remaining.borrow_mut();
                        if spent > BODY_BUDGET || *remaining == 0 {
                            return Walked {
                                entries,
                                returned: Some(Value::Top),
                                echo: None,
                                written: Vec::new(),
                                complete: false,
                            };
                        }
                        *remaining -= 1;
                    }
                    entries[index] = Some(match &entries[index] {
                        None => next.clone(),
                        Some(current) => current.join(&next, false),
                    });
                    let data = &body.basic_blocks[successor];
                    let mut through = next;
                    self.fresh.set(!run[index]);
                    run[index] = true;
                    let feasible =
                        data.statements.iter().enumerate().all(|(statement_index, statement)| {
                            self.statement(
                                &mut through,
                                statement,
                                Location { block: successor, statement_index },
                            )
                        });
                    if feasible && matches!(data.terminator().kind, TerminatorKind::Return) {
                        for (index, argument) in body.args_iter().enumerate() {
                            echoes[index] &= self.answers_argument(&through, argument);
                        }
                        leave(&mut slots, &through, false);
                        let value = through.answer();
                        returned = Some(match returned {
                            Some(current) => current.join(&value, false),
                            None => value,
                        });
                    } else if feasible {
                        let location =
                            Location { block: successor, statement_index: data.statements.len() };
                        edges.extend(
                            self.terminator(&through, location)
                                .into_iter()
                                .map(|(next_block, next)| (next_block, next, successor)),
                        );
                    }
                    self.fresh.set(false);
                    continue;
                }
                let merged = match &entries[index] {
                    None => Some(next),
                    Some(current) => {
                        let widen = back && visits[index] >= WIDENING;
                        let joined = current.join(&next, widen);
                        (joined != *current).then_some(joined)
                    }
                };
                if let Some(merged) = merged {
                    entries[index] = Some(merged);
                    visits[index] += 1;
                    if !queued[index] {
                        queued[index] = true;
                        pending.push(Reverse((position[index], index)));
                    }
                }
            }
        }
        let echo = returned.as_ref().and_then(|_| echoes.iter().position(|echoes| *echoes));
        let written = slots
            .into_iter()
            .map(|slot| slot.filter(|slot| matches!(slot, Value::Slot(_))))
            .collect();
        Walked { entries, returned, echo, written, complete: true }
    }

    /// Widens `state` against `previous`, the state an earlier pass took
    /// through the same `may_goto` (`widen_imprecise_scalars`): each scalar
    /// of each local, of each part of it and of each frame slot of a caller
    /// it names reads as the unknown register of its width where it differs
    /// from the one `previous` holds there; `Err` where such a scalar may be
    /// precise and holds more than the unknown register, which the kernel
    /// keeps as it stands.
    fn widen(&self, previous: &State, state: &mut State, precision: &Precision) -> Result<(), ()> {
        for local in self.body.local_decls.indices() {
            let index = local.as_usize();
            if let Some(value) =
                widened(&previous.locals[index], &state.locals[index], precision.precise[index])?
            {
                state.forget_conditions(local);
                state.locals.set(index, value);
            }
        }
        Ok(())
    }

    /// Whether the answer on one return path holds the value an argument
    /// holds there: the same constant, or the same identity.
    fn answers_argument(&self, state: &State, argument: Local) -> bool {
        let (Some(answer), Some(held)) = (
            state.locals[RETURN_PLACE.as_usize()].scalar(),
            state.locals[argument.as_usize()].scalar(),
        ) else {
            return false;
        };
        answer.bits == held.bits
            && (answer.known().is_some_and(|known| held.known() == Some(known))
                || (answer.id != 0 && answer.id == held.id && answer.offset == held.offset))
    }

    /// The rules of the kernel the statement at `location` meets with an
    /// address the program holds as an integer, read on `before` and on the
    /// state `after` it leaves.
    fn held_statement(
        &self,
        before: &State,
        after: &State,
        statement: &Statement<'tcx>,
        location: Location,
        held: &mut Vec<(Location, Held)>,
    ) {
        if let Some(fault) = self.memory.spill_fault(location) {
            held.push((location, fault));
        }
        let written = match &statement.kind {
            StatementKind::Assign(assignment) => {
                let (place, rvalue) = &**assignment;
                self.held_assignment(before, after, *place, rvalue, location, held);
                Some(*place)
            }
            StatementKind::SetDiscriminant { place, .. } => Some(**place),
            // The storage of the local ends or opens with its value unread.
            StatementKind::StorageLive(_) | StatementKind::StorageDead(_) => return,
            _ => None,
        };
        let next =
            Location { block: location.block, statement_index: location.statement_index + 1 };
        self.held_losses(before, after, written, next, location, held);
    }

    /// The rules an assignment of `rvalue` to `place` meets with an address
    /// the program holds as an integer: a comparison, a negation and a cut
    /// below the width of a pointer read the register the way the loader
    /// with `allow_ptr_leaks` reads it, every other arithmetic operation
    /// meets `adjust_ptr_min_max_vals`, and every other value carries the
    /// address into the place it writes.
    fn held_assignment(
        &self,
        before: &State,
        after: &State,
        place: Place<'tcx>,
        rvalue: &Rvalue<'tcx>,
        location: Location,
        held: &mut Vec<(Location, Held)>,
    ) {
        let read;
        let operands: Vec<&Operand<'tcx>> = match rvalue {
            Rvalue::Use(operand, _)
            | Rvalue::Cast(_, operand, _)
            | Rvalue::UnaryOp(_, operand)
            | Rvalue::Repeat(operand, _)
            | Rvalue::WrapUnsafeBinder(operand, _) => vec![operand],
            Rvalue::BinaryOp(_, operands) => vec![&operands.0, &operands.1],
            Rvalue::Aggregate(_, operands) => operands.iter().collect(),
            Rvalue::CopyForDeref(place) => {
                read = Operand::Copy(*place);
                vec![&read]
            }
            Rvalue::Ref(..)
            | Rvalue::RawPtr(..)
            | Rvalue::Reborrow(..)
            | Rvalue::ThreadLocalRef(_)
            | Rvalue::Discriminant(_) => Vec::new(),
        };
        for operand in &operands {
            if let Operand::Copy(source) | Operand::Move(source) = operand
                && self.index_read_loses(before, *source, location)
            {
                held.push((location, Held::Lost));
            }
        }
        if !operands.iter().any(|operand| self.operand(before, operand, location).holds_pointer()) {
            return;
        }
        if self.memory.address_scalar(location) {
            return;
        }
        let pointer = self.tcx.data_layout.pointer_size().bits() as u32;
        if let Rvalue::BinaryOp(BinOp::Sub | BinOp::SubUnchecked, operands) = rvalue
            && let (Value::Relative(left), Value::Relative(right)) = (
                self.operand(before, &operands.0, location), self.operand(before, &operands.1, location))
            && left.base.id != 0 && left.base.id == right.base.id
            && self.read(after, place, location).scalar().is_some()
        {
            return;
        }
        match rvalue {
            Rvalue::BinaryOp(
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Cmp,
                _,
            )
            | Rvalue::UnaryOp(UnOp::Neg, _) => {}
            // `BPF_SUB` of two pointer registers, which the loader with
            // `allow_ptr_leaks` reads as an unknown scalar.
            Rvalue::BinaryOp(
                BinOp::Sub | BinOp::SubUnchecked | BinOp::SubWithOverflow,
                operands,
            ) if self.integer_bits(self.monomorphize(
                    operands.0.ty(&self.body.local_decls, self.tcx)))
                .is_some_and(|(bits, _)| self.operand(before, &operands.0, location).definite_address(bits, pointer)
                    && self.operand(before, &operands.1, location).definite_address(bits, pointer)) => {}
            Rvalue::BinaryOp(op, _) => held.push((location, Held::Arithmetic(*op))),
            Rvalue::UnaryOp(..) => held.push((location, Held::Arithmetic(BinOp::BitXor))),
            Rvalue::Cast(CastKind::IntToInt, _, target)
                if self
                    .integer_bits(self.monomorphize(*target))
                    .is_some_and(|(bits, _)| bits < pointer) => {}
            _ => {
                let through = matches!(place.projection.first(), Some(ProjectionElem::Deref));
                if through && self.memory.spill_fault(location).is_some() {
                } else if through && self.memory.stored_address(location) {
                    // The byte-addressed memory walk retains the spill and
                    // propagates overlapping writes and address-dependent bits.
                } else if through && !matches!(before.locals[place.local.as_usize()], Value::Frame(_)) {
                    held.push((location, Held::Stored));
                } else if !self.read(after, place, location).holds_pointer() {
                    let next = Location {
                        block: location.block,
                        statement_index: location.statement_index + 1,
                    };
                    let local = match (through, &before.locals[place.local.as_usize()]) {
                        (true, Value::Frame(local)) => *local,
                        _ => place.local,
                    };
                    if read_again(self.body, &self.borrowed, next, local) {
                        held.push((location, Held::Lost));
                    }
                }
            }
        }
    }

    /// Whether a read of `place` through an index takes an element the walk
    /// spells apart from an address the indexed value holds as an integer.
    fn index_read_loses(&self, state: &State, place: Place<'tcx>, location: Location) -> bool {
        if !place.projection.iter().any(|projection| {
            matches!(
                projection,
                ProjectionElem::Index(_)
                    | ProjectionElem::ConstantIndex { .. }
                    | ProjectionElem::Subslice { .. }
            )
        }) {
            return false;
        }
        let held = &state.locals[place.local.as_usize()];
        let base = match (place.projection.first(), held) {
            (Some(ProjectionElem::Deref), Value::Frame(local)) => &state.locals[local.as_usize()],
            (Some(ProjectionElem::Deref), Value::Slot(slot)) => &**slot,
            _ => held,
        };
        base.holds_pointer() && !self.read(state, place, location).holds_pointer()
    }

    /// The locals that hold an address the program holds as an integer on
    /// `before` and read as scalars on `after`, apart from a whole write of
    /// the local `written` names, where the program reads them again from
    /// `next`.
    fn held_losses(
        &self,
        before: &State,
        after: &State,
        written: Option<Place<'tcx>>,
        next: Location,
        location: Location,
        held: &mut Vec<(Location, Held)>,
    ) {
        let whole = written.and_then(|place| match place.projection.as_slice() {
            [] => Some(place.local),
            [ProjectionElem::Deref] => match before.locals[place.local.as_usize()] {
                Value::Frame(local) => Some(local),
                _ => None,
            },
            _ => None,
        });
        for local in self.body.local_decls.indices() {
            if Some(local) != whole
                && before.locals[local.as_usize()].holds_pointer()
                && !after.locals[local.as_usize()].holds_pointer()
                && read_again(self.body, &self.borrowed, next, local)
            {
                held.push((location, Held::Lost));
                return;
            }
        }
    }

    /// The rules of the kernel the terminator at `location` meets with an
    /// address the program holds as an integer: the answer of the body, and
    /// the slots a call or a drop may write.
    fn held_terminator(&self, state: &State, location: Location, held: &mut Vec<(Location, Held)>) {
        if let Some(fault) = self.memory.spill_fault(location) {
            held.push((location, fault));
        }
        let terminator = self.body.basic_blocks[location.block].terminator();
        let (written, target) = match &terminator.kind {
            TerminatorKind::Return => {
                if state.locals[RETURN_PLACE.as_usize()].holds_pointer() {
                    held.push((location, Held::Answer));
                }
                return;
            }
            TerminatorKind::Call { args, destination, target: Some(target), .. } => {
                for argument in args.iter() {
                    if let Operand::Copy(source) | Operand::Move(source) = &argument.node
                        && self.index_read_loses(state, *source, location)
                    {
                        held.push((location, Held::Lost));
                    }
                }
                (Some(*destination), *target)
            }
            TerminatorKind::Drop { place, target, .. } => (Some(*place), *target),
            _ => return,
        };
        for (successor, after) in self.terminator(state, location) {
            if successor == target {
                let next = Location { block: target, statement_index: 0 };
                self.held_losses(state, &after, written, next, location, held);
            }
        }
    }

    fn memory_scalar(&self, state: &State, location: Location) -> Option<Value> {
        fn constrained(value: &Value, state: &State) -> Value {
            match value {
                Value::Scalar(original) => {
                    let mut scalar = *original;
                    for signed in [false, true] {
                        if let Some((low, high)) = state.bound(scalar, signed) {
                            let narrowed = refine(BinOp::Ge, scalar,
                                Scalar::constant(scalar.bits, low as u64), true, signed)
                                .and_then(|(scalar, _)| refine(BinOp::Le, scalar,
                                    Scalar::constant(scalar.bits, high as u64), true, signed));
                            if let Some((next, _)) = narrowed { scalar = next; }
                        }
                    }
                    Value::Scalar(scalar)
                }
                Value::Fields(fields) => Value::Fields(fields.iter()
                    .map(|value| constrained(value, state)).collect()),
                value => value.clone(),
            }
        }
        self.memory.indexed_scalar(location, |local|
            state.locals[local.as_usize()].scalar().and_then(Scalar::known))
            .or_else(|| self.memory.scalar_value(location))
            .map(|value| constrained(value, state))
    }

    fn statement(
        &self,
        state: &mut State,
        statement: &Statement<'tcx>,
        location: Location,
    ) -> bool {
        match &statement.kind {
            StatementKind::Assign(assignment) => {
                let (place, rvalue) = &**assignment;
                self.enter_site(state, location);
                self.fill(state, rvalue, location);
                let (mut value, condition) = self.rvalue(state, rvalue, location);
                if let Some(actual) = self.memory_scalar(state, location) {
                    let loaded = match rvalue {
                        Rvalue::Use(operand, _) => operand.place().is_some_and(|place|
                            place.is_indirect() || place.projection.iter().any(|projection|
                                matches!(projection, ProjectionElem::Index(_) | ProjectionElem::ConstantIndex { .. }))),
                        Rvalue::CopyForDeref(place) => place.is_indirect(),
                        _ => false,
                    };
                    value = match (&value, &actual) {
                        (Value::Scalar(generic), Value::Scalar(stored))
                            if loaded && generic.id == site(location, LOAD)
                                && generic.bits == stored.bits =>
                        {
                            // A fresh unknown load has its own site identity.
                            // The current byte cell supplies the stored value's
                            // identity; later Copy/Move reads keep their existing
                            // path identity through `with_memory` instead.
                            Value::Scalar(generic.current_load(*stored, location))
                        }
                        _ => value.with_memory(actual),
                    };
                }
                // This path can hold a null raw pointer while another visit
                // to the same cast holds an allocation address. A full-width
                // cast of the current null keeps its scalar zero; a partial
                // pointer read keeps the separate address-byte rules below.
                let null_address = match rvalue {
                    Rvalue::Cast(CastKind::PointerExposeProvenance | CastKind::Transmute,
                        operand, target) => {
                        let pointer_bits = self.tcx.data_layout.pointer_size().bits() as u32;
                        matches!(self.monomorphize(operand.ty(&self.body.local_decls, self.tcx)).kind(), ty::RawPtr(..))
                            && self.integer_bits(self.monomorphize(*target))
                                .is_some_and(|(bits, _)| bits == pointer_bits)
                            && self.operand(state, operand, location).scalar()
                                .is_some_and(|value| value.bits == pointer_bits && value.known() == Some(0))
                    }
                    _ => false,
                };
                if self.memory.possible_address(location) && !null_address {
                    value = Value::Pointer(false, None);
                } else if let Some(exposure) = self.memory.exposed_value(location)
                    && (!value.holds_pointer() || matches!(value, Value::Pointer(true, None)))
                    && !null_address
                {
                    let pointer = self.tcx.data_layout.pointer_size().bits() as u32;
                    // A complete address read retains its native width even
                    // inside a wider integer. An anonymous base keeps the
                    // range of that representation without inventing an
                    // identity shared with a different load.
                    value = Value::Relative(Relative {
                        exposed: true,
                        view_bits: (exposure.bytes * 8) as u32,
                        sign_extended: exposure.sign_extended,
                        ..Relative::new(pointer, 0)
                    });
                }
                if value.holds_pointer() {
                    self.pointers.set(true);
                }
                self.write(state, *place, value, location);
                // A copy of an unknown scalar of identity zero gives the
                // source the identity of the copy (`need_id` of `BPF_MOV`), so
                // a branch on either narrows both.
                if let Rvalue::Use(Operand::Copy(source), _) = rvalue
                    && source.projection.is_empty()
                    && place.projection.is_empty()
                    && source.local != place.local
                    && let Value::Scalar(held) = state.locals[source.local.as_usize()]
                    && held.id == 0
                    && held.known().is_none()
                    && let Value::Scalar(copied) = state.locals[place.local.as_usize()]
                    && copied.id != 0
                    && copied.offset == Offset::None
                    && copied.bits == held.bits
                    && copied.reg == held.reg
                {
                    state.locals.set(source.local.as_usize(), Value::Scalar(copied));
                }
                // A copy of a register that may hold null, of identity zero,
                // gives the source the identity of the copy, the identity the
                // kernel gives the register where it makes it (`reg->id`), so
                // a null check of either settles both: a move, a cast of the
                // pointer type and a transmute copy the register whole.
                if let Rvalue::Use(Operand::Copy(source) | Operand::Move(source), _)
                | Rvalue::Cast(
                    CastKind::PtrToPtr | CastKind::Transmute,
                    Operand::Copy(source) | Operand::Move(source),
                    _,
                ) = rvalue
                    && source.projection.is_empty()
                    && place.projection.is_empty()
                    && source.local != place.local
                    && let Value::Pointer(
                        flag,
                        Some(super::kernel::RegisterType::BtfId {
                            nullable: true,
                            trusted,
                            object,
                            moved,
                            id: 0,
                        }),
                    ) = state.locals[source.local.as_usize()]
                    && let Value::Pointer(
                        _,
                        Some(super::kernel::RegisterType::BtfId { nullable: true, id, .. }),
                    ) = state.locals[place.local.as_usize()]
                    && id != 0
                {
                    state.locals.set(
                        source.local.as_usize(),
                        Value::Pointer(
                            flag,
                            Some(super::kernel::RegisterType::BtfId {
                                nullable: true,
                                trusted,
                                object,
                                moved,
                                id,
                            }),
                        ),
                    );
                }
                // A condition reads the value a local holds before this
                // write, so a condition that reads the written local stays
                // with that earlier value and leaves the record.
                if place.projection.is_empty()
                    && let Some(condition) = condition
                    && !condition.reads(place.local)
                {
                    state.record(place.local, condition);
                }
                true
            }
            StatementKind::SetDiscriminant { place, .. } => {
                self.enter_site(state, location);
                self.write(state, **place, Value::Top, location);
                true
            }
            // The storage of a local of the body reaches that local alone:
            // every frame slot the state holds names a slot of a caller.
            StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                state.forget_condition(*local);
                state.locals.set(local.as_usize(), Value::Top);
                true
            }
            StatementKind::Intrinsic(intrinsic) => match &**intrinsic {
                NonDivergingIntrinsic::Assume(operand) => self.refine_operand(state, operand, 1),
                NonDivergingIntrinsic::CopyNonOverlapping(_) => {
                    self.clobber_borrowed(state);
                    true
                }
            },
            _ => true,
        }
    }

    /// The value an argument passes to a callee: a reference to a local of
    /// the body passes the frame slot of that local with the value it holds
    /// (`PTR_TO_STACK` into the frame of the caller), a local the walk holds
    /// unknown passing the unknown register its slot holds.
    fn passed_value(&self, state: &State, value: Value, operand: &Operand<'tcx>) -> Value {
        let Value::Frame(local) = value else {
            if operand.place().is_some_and(|place| self.reach.escaped(self.reach.value(place.local))) {
                return value.without_slots().unwrap_or(value).without_frames();
            }
            return value.without_frames();
        };
        let ty = self.monomorphize(self.body.local_decls[local].ty);
        if !ty.is_freeze(self.tcx, ty::TypingEnv::fully_monomorphized())
            && self.reach.escaped(self.reach.slot(local))
        {
            return Value::Top;
        }
        let held = match &state.locals[local.as_usize()] {
            Value::Top => self.slot_top(self.monomorphize(self.body.local_decls[local].ty)),
            held => held.clone(),
        };
        // A slot that holds an address keeps it for the callee, which reads
        // the pointer register a fill of the slot restores.
        match held {
            Value::Scalar(_) | Value::Fields(_) | Value::Pointer(..) => {
                Value::Slot(Rc::new(held.without_frames()))
            }
            _ if held.holds_pointer() => Value::Slot(Rc::new(held.without_frames())),
            _ => Value::Top,
        }
    }

    /// The unknown value a frame slot of `ty` holds: an integer, or a tuple
    /// or a struct of at most four integers, each field the unknown register
    /// of its own slot.
    fn slot_top(&self, ty: Ty<'tcx>) -> Value {
        let ty::Adt(definition, args) = ty.kind() else {
            return self.top_of(ty, 0);
        };
        if !definition.is_struct() {
            return Value::Top;
        }
        let fields = &definition.non_enum_variant().fields;
        if fields.len() > 4 {
            return Value::Top;
        }
        fields
            .iter()
            .map(|field| {
                let field = self.monomorphize(field.ty(self.tcx, args).skip_norm_wip());
                self.integer_bits(field).map(|(bits, _)| Value::Scalar(Scalar::top(bits)))
            })
            .collect::<Option<Rc<[Value]>>>()
            .map_or(Value::Top, Value::Fields)
    }

    /// The integer type a struct holds as its one part of nonzero size,
    /// through each struct that holds one such part, or the type itself where
    /// it is an integer.
    fn one_integer(&self, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
        let tcx = self.tcx;
        let mut ty = ty;
        for _ in 0..8 {
            if self.integer_bits(ty).is_some() {
                return Some(ty);
            }
            let ty::Adt(definition, args) = ty.kind() else {
                return None;
            };
            if !definition.is_struct() {
                return None;
            }
            let mut parts = definition.non_enum_variant().fields.iter().filter_map(|field| {
                let field = self.monomorphize(field.ty(tcx, args).skip_norm_wip());
                (super::memory_layout(tcx, field)?.bytes > 0).then_some(field)
            });
            let (Some(part), None) = (parts.next(), parts.next()) else {
                return None;
            };
            ty = part;
        }
        None
    }

    /// The integer stored by a representation made of one full-width
    /// integer and zero-sized fields. Field selection follows the actual
    /// layout, so padding and partial-width views retain an open value.
    fn stored_integer(&self, held: &Value, ty: Ty<'tcx>) -> Option<Scalar> {
        let bits = self.integer_bits(self.one_integer(ty)?)?.0;
        let mut held = held;
        let mut ty = ty;
        for _ in 0..8 {
            if let Value::Scalar(scalar) = held {
                return (scalar.bits == bits).then_some(*scalar);
            }
            let (ty::Adt(definition, args), Value::Fields(values)) = (ty.kind(), held) else {
                return None;
            };
            if !definition.is_struct() {
                return None;
            }
            let layout = self.tcx.layout_of(
                ty::TypingEnv::fully_monomorphized().as_query_input(ty),
            ).ok()?;
            let mut parts = definition.non_enum_variant().fields.iter_enumerated().filter_map(
                |(index, field)| {
                    let ty = self.monomorphize(field.ty(self.tcx, args).skip_norm_wip());
                    (super::memory_layout(self.tcx, ty)?.bytes > 0).then_some((index, ty))
                },
            );
            let (Some((index, inner)), None) = (parts.next(), parts.next()) else {
                return None;
            };
            if layout.fields.offset(index.as_usize()).bytes() != 0
                || layout.size.bytes() != u64::from(bits / 8)
            {
                return None;
            }
            held = values.get(index.as_usize())?;
            ty = inner;
        }
        None
    }

    /// Aggregate fields carrying one complete scalar representation. Each
    /// wrapper has one nonzero field at byte zero and the same total size.
    fn representation_path(
        &self,
        mut ty: Ty<'tcx>,
        leaf: impl Fn(Ty<'tcx>) -> bool,
    ) -> Option<(Ty<'tcx>, Vec<(usize, usize)>)> {
        let mut path = Vec::new();
        for _ in 0..8 {
            if let ty::Pat(base, pattern) = *ty.kind()
                && matches!(*pattern, ty::PatternKind::NotNull)
            {
                ty = base;
            }
            if leaf(ty) {
                return Some((ty, path));
            }
            let ty::Adt(definition, args) = ty.kind() else { return None };
            if !definition.is_struct() { return None }
            let layout = self.tcx.layout_of(
                ty::TypingEnv::fully_monomorphized().as_query_input(ty),
            ).ok()?;
            let fields = &definition.non_enum_variant().fields;
            let mut part = None;
            for (index, field) in fields.iter_enumerated() {
                let field = self.monomorphize(field.ty(self.tcx, args).skip_norm_wip());
                let size = super::memory_layout(self.tcx, field)?.bytes;
                if size == 0 { continue }
                if part.is_some() || size != layout.size.bytes()
                    || layout.fields.offset(index.as_usize()).bytes() != 0
                { return None }
                part = Some((index.as_usize(), field));
            }
            let (index, inner) = part?;
            path.push((index, fields.len()));
            ty = inner;
        }
        None
    }

    fn pointer_representation(&self, ty: Ty<'tcx>) -> Option<(Ty<'tcx>, Vec<(usize, usize)>)> {
        self.representation_path(ty, |ty| ty.is_raw_ptr())
    }

    fn pointer_transmute(&self, mut value: Value, source: Ty<'tcx>, target: Ty<'tcx>) -> Option<Value> {
        let (from, source_path) = self.pointer_representation(source)?;
        let (to, target_path) = self.pointer_representation(target)?;
        if from.builtin_deref(true) != to.builtin_deref(true) { return None }
        for (index, count) in source_path {
            let Value::Fields(fields) = value else { return None };
            if fields.len() != count { return None }
            value = fields.get(index)?.clone();
        }
        for (index, count) in target_path.into_iter().rev() {
            let mut fields = vec![Value::Top; count];
            fields[index] = value;
            value = Value::Fields(fields.into());
        }
        Some(value)
    }

    fn integer_representation(&self, ty: Ty<'tcx>) -> Option<(u32, Vec<(usize, usize)>)> {
        let (integer, path) = self.representation_path(ty, |ty| self.integer_bits(ty).is_some())?;
        Some((self.integer_bits(integer)?.0, path))
    }

    fn integer_address_transmute(&self, mut value: Value, source: Ty<'tcx>, target: Ty<'tcx>) -> Option<Value> {
        let (from, source_path) = self.integer_representation(source)?;
        let (to, target_path) = self.integer_representation(target)?;
        if from != to { return None; }
        for (index, count) in source_path {
            let Value::Fields(fields) = value else { return None; };
            if fields.len() != count { return None; }
            value = fields.get(index)?.clone();
        }
        if !matches!(&value, Value::Pointer(..)
            | Value::Relative(Relative { exposed: true, .. })) { return None; }
        for (index, count) in target_path.into_iter().rev() {
            let mut fields = vec![Value::Top; count];
            fields[index] = value;
            value = Value::Fields(fields.into());
        }
        Some(value)
    }

    fn whole_integer_place(&self, place: Place<'tcx>) -> bool {
        let tcx = self.tcx;
        let mut outer = self.monomorphize(self.body.local_decls[place.local].ty);
        let Some(integer) = self.one_integer(outer) else { return false };
        let size = super::memory_layout(tcx, integer).map(|layout| layout.bytes);
        for projection in place.projection {
            let ProjectionElem::Field(index, inner) = projection else { return false };
            let Ok(layout) = tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(outer)) else { return false };
            let inner = self.monomorphize(inner);
            if layout.fields.offset(index.as_usize()).bytes() != 0
                || Some(layout.size.bytes()) != size
                || super::memory_layout(tcx, inner).map(|layout| layout.bytes) != size
                || self.one_integer(inner) != Some(integer)
            {
                return false;
            }
            outer = inner;
        }
        true
    }

    /// The value the part of a frame slot the field projections of `place`
    /// past its deref name holds, where the slot holds `held`: the field of a
    /// struct the slot spells field by field, or the integer of a slot that
    /// holds one integer where the part covers every byte of the slot.
    fn slot_part(&self, held: &Value, place: Place<'tcx>) -> Option<Value> {
        let tcx = self.tcx;
        let mut base = Place::from(place.local).project_deeper(&[ProjectionElem::Deref], tcx);
        let mut part = held.clone();
        for elem in place.projection.iter().skip(1) {
            let ProjectionElem::Field(field, _) = elem else {
                return None;
            };
            let outer = self.monomorphize(base.ty(&self.body.local_decls, tcx).ty);
            base = base.project_deeper(&[elem], tcx);
            let inner = self.monomorphize(base.ty(&self.body.local_decls, tcx).ty);
            part = match part {
                Value::Fields(parts) => parts.get(field.as_usize())?.clone(),
                Value::Scalar(scalar)
                    if super::memory_layout(tcx, outer)?.bytes
                        == super::memory_layout(tcx, inner)?.bytes =>
                {
                    Value::Scalar(scalar)
                }
                _ => return None,
            };
        }
        Some(part)
    }

    /// Reads every borrowed local and every frame slot a reference holds as
    /// unknown: a store through an unknown pointer, a call or an instruction
    /// the walk leaves open may write each of them.
    fn clobber_borrowed(&self, state: &mut State) {
        for local in &self.borrowed {
            state.forget_conditions(*local);
            let clobbered = Value::clobbered(&state.locals[local.as_usize()]);
            state.locals.set(local.as_usize(), clobbered);
        }
        state.locals.rewrite(Value::without_slots);
    }

    /// A store through one caller slot reaches the alias class of its
    /// reference. Independent exclusive references retain their current
    /// fields, while aliases and escaped storage keep open values.
    fn clobber_written_slot(&self, state: &mut State, reference: Local, block: BasicBlock) {
        let argument = rustc_span::Spanned {
            node: Operand::Copy(Place::from(reference)),
            span: self.body.span,
        };
        self.clobber_reached(state, &[argument], true, block);
    }

    /// Reads as unknown each borrowed local and each frame slot of a caller
    /// a call reaches: the slots its pointer arguments name and every slot
    /// of an open class ([`Reach`]), the way a helper or a local function
    /// writes the stack of its caller through its pointer arguments alone.
    /// A reference to a slot of a caller keeps naming its slot past a call of
    /// a local function (`spilled`), which stores whole registers there, and
    /// the slot holds an unknown register; a helper writes bytes the kernel
    /// reads as unknown (`STACK_MISC`). A local function reads the place a
    /// shared reference to a `Freeze` type names and stores zero bytes there,
    /// so a slot the call reaches through such references alone keeps each
    /// pointer register it holds (`save_register_state` stays off it), and
    /// the walk reads its scalars as unknown, as past every other call.
    fn clobber_reached(
        &self,
        state: &mut State,
        args: &[rustc_span::Spanned<Operand<'tcx>>],
        spilled: bool,
        block: BasicBlock,
    ) {
        let reach = &self.reach;
        let roots = reach.arguments(args);
        let written: Vec<_> = args
            .iter()
            .filter(|argument| {
                let ty = self.monomorphize(argument.node.ty(&self.body.local_decls, self.tcx));
                !spilled
                    || !matches!(
                        ty.kind(),
                        ty::Ref(_, pointee, rustc_hir::Mutability::Not)
                            if pointee.is_freeze(self.tcx, ty::TypingEnv::fully_monomorphized())
                    )
            })
            .cloned()
            .collect();
        let written = reach.arguments(&written);
        for (local, named) in self.borrowed.iter().zip(&self.named) {
            // A slot whose address the body takes past the call alone stays
            // apart from the call: the kernel holds a pointer to a frame slot
            // only in a register the program derives from the frame pointer
            // there, and the callee runs on a frame pointer of its own.
            if !named[block.as_usize()] {
                continue;
            }
            let held = &state.locals[local.as_usize()];
            let value = if reach.reaches(reach.slot(*local), &written) {
                Value::clobbered(held)
            } else if reach.reaches(reach.slot(*local), &roots) {
                held.kept_registers()
            } else {
                continue;
            };
            state.forget_conditions(*local);
            state.locals.set(local.as_usize(), value);
        }
        for local in &reach.pointers {
            let held = &state.locals[local.as_usize()];
            let value = if reach.reaches(reach.value(*local), &written) {
                if spilled { held.with_spilled_slots() } else { held.without_slots() }
            } else if reach.reaches(reach.value(*local), &roots) {
                held.with_slots(&|held| Value::Slot(Rc::new(held.kept_registers())))
            } else {
                None
            };
            if let Some(value) = value {
                state.locals.set(local.as_usize(), value);
            }
        }
    }

    /// Expires values from earlier visits before this operation reads its
    /// inputs. Its current fills and destination write then share one visit.
    fn enter_site(&self, state: &mut State, location: Location) {
        if !self.fresh.get() {
            state.release(site(location, 0));
        }
    }

    /// Gives each frame slot the rvalue loads through a reference an
    /// identity where its value holds none, the way a fill gives the slot one
    /// before it copies the slot into the register
    /// (`assign_scalar_id_before_mov`), so every load of the slot reads one
    /// register.
    fn fill(&self, state: &mut State, rvalue: &Rvalue<'tcx>, location: Location) {
        let places: Vec<Place<'tcx>> = match rvalue {
            Rvalue::Use(operand, _)
            | Rvalue::Cast(_, operand, _)
            | Rvalue::UnaryOp(_, operand)
            | Rvalue::Repeat(operand, _) => operand.place().into_iter().collect(),
            Rvalue::BinaryOp(_, operands) => {
                [operands.0.place(), operands.1.place()].into_iter().flatten().collect()
            }
            Rvalue::Aggregate(_, operands) => operands.iter().filter_map(Operand::place).collect(),
            Rvalue::CopyForDeref(place) | Rvalue::Discriminant(place) => vec![*place],
            _ => Vec::new(),
        };
        self.fill_places(state, places, location);
    }

    /// Gives each frame slot a load of `places` reads through a reference an
    /// identity where its value holds none (`assign_scalar_id_before_mov`).
    fn fill_places(
        &self,
        state: &mut State,
        places: impl IntoIterator<Item = Place<'tcx>>,
        location: Location,
    ) {
        let mut part = LOAD + 64;
        for place in places {
            let Some(ProjectionElem::Deref) = place.projection.first() else {
                continue;
            };
            let (local, held, slot) = match state.locals[place.local.as_usize()].clone() {
                // A slot of a caller the reference holds.
                Value::Slot(held) => (place.local, (*held).clone(), true),
                // The local of the body the reference names.
                Value::Frame(local) => {
                    let held = state.locals[local.as_usize()].clone();
                    if !matches!(held, Value::Scalar(_) | Value::Fields(_)) {
                        continue;
                    }
                    (local, held, false)
                }
                _ => continue,
            };
            // Separate operand slots use separate parts of this site. Once
            // its part range is full, further anonymous values stay open.
            let filled = held.relabel(&mut |current| {
                part += 1;
                if current != 0 { current }
                else if part < 256 { site(location, part) }
                else { 0 }
            });
            if filled != held {
                state.locals.set(local.as_usize(),
                    if slot { Value::Slot(Rc::new(filled)) } else { filled });
            }
        }
    }

    fn write(&self, state: &mut State, place: Place<'tcx>, value: Value, location: Location) {
        // A store through a reference to a local of the body writes that
        // local.
        if let [ProjectionElem::Deref, rest @ ..] = place.projection.as_slice()
            && let Value::Frame(local) = state.locals[place.local.as_usize()]
        {
            let place = Place::from(local).project_deeper(rest, self.tcx);
            return self.write(state, place, value, location);
        }
        state.forget_conditions(place.local);
        let local = place.local.as_usize();
        // A direct write to a borrowed local reaches the local alone: a
        // reference of the body to it reads the local itself (`Value::Frame`),
        // and every frame slot the state holds names a slot of a caller, since
        // a callee answers zero frame slots ([`Walker::call`]).
        match place.projection.as_slice() {
            [] => {
                let id = site(location, 0);
                let value = self.extended(state, value, id);
                state.locals.set(local, self.label(value, id));
            }
            // A store through a reference to a frame slot spills the value
            // into that slot (`save_register_state`), with an identity where
            // it holds none (`assign_scalar_id_before_mov`); the borrowed
            // locals and every other slot read as unknown, since the
            // reference may name one of them.
            [ProjectionElem::Deref] if matches!(state.locals[local], Value::Slot(_)) => {
                let id = site(location, 0);
                let value = self.extended(state, value, id);
                let held = self.label(value, id);
                self.clobber_written_slot(state, place.local, location.block);
                state.locals.set(local, Value::Slot(Rc::new(held)));
            }
            // A store through a reference to a frame slot into a field of the
            // struct the slot holds spills the value into the slot of that
            // field (`save_register_state` at the offset of the field), and
            // the slots of the other fields keep what they hold; the borrowed
            // locals and every other slot read as unknown, as above.
            [ProjectionElem::Deref, fields @ ..]
                if !fields.is_empty()
                    && fields.iter().all(|elem| matches!(elem, ProjectionElem::Field(..)))
                    && matches!(state.locals[local], Value::Slot(_)) =>
            {
                let Value::Slot(held) = state.locals[local].clone() else {
                    return;
                };
                let pointee = self.monomorphize(
                    Place::from(place.local)
                        .project_deeper(&[ProjectionElem::Deref], self.tcx)
                        .ty(&self.body.local_decls, self.tcx)
                        .ty,
                );
                let held = match &*held {
                    Value::Top => self.slot_top(pointee),
                    held => held.clone(),
                };
                let id = site(location, 0);
                let value = self.extended(state, value, id);
                let part = self.label(value, id);
                let spilled = with_field(&held, fields, part);
                self.clobber_written_slot(state, place.local, location.block);
                state.locals.set(
                    local,
                    spilled.map_or_else(
                        || Value::clobbered_slot(&held),
                        |held| Value::Slot(Rc::new(held)),
                    ),
                );
            }
            [ProjectionElem::Field(field, _)] => {
                if let Value::Fields(fields) = &state.locals[local] {
                    let mut fields = fields.to_vec();
                    if let Some(slot) = fields.get_mut(field.as_usize()) {
                        *slot = value.anonymous();
                    }
                    state.locals.set(local, Value::Fields(fields.into()));
                } else {
                    let written = Value::clobbered(&state.locals[local].join(&value, false));
                    state.locals.set(local, written);
                }
            }
            projection if projection.iter().any(|elem| matches!(elem, ProjectionElem::Deref)) => {
                self.clobber_borrowed(state);
            }
            // A write of a part the walk spells apart (an element at an index)
            // leaves the local unknown, or holding an address the program
            // holds as an integer where the local or the part may hold one.
            _ => {
                let written = Value::clobbered(&state.locals[local].join(&value, false));
                state.locals.set(local, written);
            }
        }
    }

    /// The value a write at the site `id` leaves in its place: an extension
    /// ([`Offset::Extend`]) reads as a register of its own, with the identity
    /// of the write, which every copy of the place shares
    /// (`assign_scalar_id_before_mov`), and the state records the value it
    /// extends ([`Extension`]).
    fn extended(&self, state: &mut State, value: Value, id: u64) -> Value {
        let Value::Scalar(scalar) = value else {
            return value;
        };
        let Offset::Extend { bits, signed, base } = scalar.offset else {
            return value;
        };
        // The identity [`Walker::label`] gives the one part of the value; a
        // source of the same site names the value this write replaces.
        let wide = id + 1;
        if scalar.id >> 8 != id >> 8 {
            state.extend(Extension { wide, source: scalar.id, base, bits, signed });
        }
        Value::Scalar(Scalar { id: wide, offset: Offset::None, ..scalar })
    }

    /// The value with the identity `id` on each part that holds none.
    fn label(&self, value: Value, id: u64) -> Value {
        let mut slot = 0;
        value.relabel(&mut |current| {
            slot += 1;
            if current != 0 { current } else { id + slot }
        })
    }

    fn read(&self, state: &State, place: Place<'tcx>, location: Location) -> Value {
        // A load through a reference to a local of the body reads that local.
        if let [ProjectionElem::Deref, rest @ ..] = place.projection.as_slice()
            && let Value::Frame(local) = state.locals[place.local.as_usize()]
        {
            return self.read(state, Place::from(local).project_deeper(rest, self.tcx), location);
        }
        let mut value = state.locals[place.local.as_usize()].clone();
        // Whether each dereference the place takes loads a frame slot.
        let mut filled = true;
        for projection in place.projection.iter() {
            if let (ProjectionElem::Deref, Value::Slot(held)) = (projection, &value) {
                value = (**held).clone();
                continue;
            }
            if matches!(projection, ProjectionElem::Deref) {
                filled = false;
            }
            // Each part of a value that may hold an address the program holds
            // as an integer may hold it.
            if matches!(value, Value::Pointer(..)) && !matches!(projection, ProjectionElem::Deref) {
                continue;
            }
            value = match projection {
                ProjectionElem::Field(field, _) => match &value {
                    Value::Fields(fields) | Value::Variant(_, fields) => {
                        fields.get(field.as_usize()).cloned().unwrap_or(Value::Top)
                    }
                    _ => Value::Top,
                },
                ProjectionElem::Downcast(_, variant) => match &value {
                    Value::Variant(current, fields) if *current == variant => {
                        Value::Fields(fields.clone())
                    }
                    Value::Variants(variants) => variants
                        .iter()
                        .find(|(current, _)| *current == variant)
                        .map_or(Value::Top, |(_, fields)| Value::Fields(fields.clone())),
                    _ => Value::Top,
                },
                ProjectionElem::Deref => match &value {
                    // `*s` of a slice keeps the length of `s`.
                    Value::Slice(..) => value.clone(),
                    _ => Value::Top,
                },
                ProjectionElem::ConstantIndex { offset, from_end, .. } => {
                    let at = match &value {
                        Value::Bytes(_, _, count) if from_end => {
                            u64::from(*count).checked_sub(offset)
                        }
                        Value::Fields(elements) if from_end => {
                            (elements.len() as u64).checked_sub(offset)
                        }
                        _ => Some(offset),
                    };
                    element(&value, at)
                }
                ProjectionElem::Index(index) => {
                    element(&value, state.locals[index.as_usize()].scalar().and_then(Scalar::known))
                }
                _ => Value::Top,
            };
        }
        let ty = self.monomorphize(place.ty(&self.body.local_decls, self.tcx).ty);
        // A load at a constant offset of the program context where the program
        // type answers a socket pointer.
        if let [ProjectionElem::Deref] = place.projection.as_slice()
            && let Value::Context(context, offset) = &state.locals[place.local.as_usize()]
            && let Some(offset) = offset.known()
            && let Some(value) = self.context_read(*context, offset, ty)
        {
            return value;
        }
        // A load at a constant offset of a static the program reads alone.
        if let [ProjectionElem::Deref] = place.projection.as_slice()
            && let Value::Address(def_id, offset) = &state.locals[place.local.as_usize()]
            && let Some(offset) = offset.known()
            && let Some(value) = self.static_read(*def_id, offset, ty)
        {
            return value;
        }
        // `btf_struct_access`: a load of the 8 bytes of a member of a kernel
        // object through its BTF register reads the BTF register of the
        // member. `check_ptr_to_btf_access` keeps a member of
        // `BTF_TYPE_SAFE_TRUSTED` trusted past a trusted register, the
        // kernel struct its BTF names, and reads every other member as a
        // register that may hold null.
        if let [ProjectionElem::Deref, members @ ..] = place.projection.as_slice()
            && members.iter().all(|member| matches!(member, ProjectionElem::Field(..)))
            && let Value::Pointer(
                true,
                Some(super::kernel::RegisterType::BtfId { trusted, moved, .. }),
            ) = state.locals[place.local.as_usize()]
            && self.integer_bits(ty).is_some_and(|(bits, _)| bits == 64)
        {
            let member = match members {
                [ProjectionElem::Field(field, _)] if trusted && !moved => {
                    self.trusted_member(place, *field)
                }
                _ => None,
            };
            return Value::Pointer(
                true,
                Some(match member {
                    Some((object, nullable)) => super::kernel::RegisterType::BtfId {
                        nullable,
                        trusted: true,
                        object: Some(object),
                        moved: false,
                        id: 0,
                    },
                    None => super::kernel::RegisterType::BtfId {
                        nullable: true,
                        trusted: false,
                        object: None,
                        moved: false,
                        id: 0,
                    },
                }),
            );
        }
        if matches!(value, Value::Top) {
            // A value read from memory or from an unknown aggregate.
            return self.top_of(ty, site(location, LOAD));
        }
        if !filled && !matches!(value, Value::Slice(..)) {
            return self.top_of(ty, site(location, LOAD));
        }
        value
    }

    fn operand(&self, state: &State, operand: &Operand<'tcx>, location: Location) -> Value {
        match operand {
            Operand::Copy(place) | Operand::Move(place) => self.read(state, *place, location),
            Operand::Constant(operand) => {
                let ty = self.monomorphize(operand.ty());
                let constant = monomorphize(self.tcx, self.instance, operand.const_);
                // A slice or a string constant holds the length the compiler
                // gives it.
                if let ty::Ref(_, pointee, _) | ty::RawPtr(pointee, _) = *ty.kind()
                    && matches!(pointee.kind(), ty::Slice(_) | ty::Str)
                {
                    return match constant.eval(
                        self.tcx,
                        ty::TypingEnv::fully_monomorphized(),
                        operand.span,
                    ) {
                        Ok(ConstValue::Slice { meta, .. }) => {
                            let bits = self.tcx.data_layout.pointer_size().bits() as u32;
                            Value::Slice(Scalar::constant(bits, meta), Relative::new(bits, 0))
                        }
                        _ => self.top_of(ty, 0),
                    };
                }
                // The address of a static (`ld_imm64` of `BPF_PSEUDO_MAP_VALUE`).
                if matches!(ty.kind(), ty::Ref(..) | ty::RawPtr(..))
                    && let Ok(ConstValue::Scalar(interpret::Scalar::Ptr(pointer, _))) =
                        constant.eval(self.tcx, ty::TypingEnv::fully_monomorphized(), operand.span)
                {
                    let (provenance, offset) = pointer.prov_and_relative_offset();
                    match self.tcx.try_get_global_alloc(provenance.alloc_id()) {
                        Some(GlobalAlloc::Static(def_id)) => {
                            let bits = self.tcx.data_layout.pointer_size().bits() as u32;
                            return Value::Address(def_id, Scalar::constant(bits, offset.bytes()));
                        }
                        // A shared reference to the memory of a constant (the
                        // promoted `&(0, 0, 0)` a comparison borrows) names
                        // the value that memory holds: the memory stays
                        // immutable, so every load through the reference
                        // reads that value.
                        Some(GlobalAlloc::Memory(_))
                            if let ty::Ref(_, pointee, rustc_hir::Mutability::Not) = *ty.kind()
                                && pointee
                                    .is_freeze(self.tcx, ty::TypingEnv::fully_monomorphized()) =>
                        {
                            let held = self.memory_constant(provenance.alloc_id(), offset, pointee);
                            if !matches!(held, Value::Top) {
                                return Value::Slot(Rc::new(held));
                            }
                        }
                        _ => {}
                    }
                    return Value::Top;
                }
                let Some((bits, _)) = self.integer_bits(ty) else {
                    // An enum, a struct or a tuple constant holds its variant
                    // and its fields.
                    return match constant.eval(
                        self.tcx,
                        ty::TypingEnv::fully_monomorphized(),
                        operand.span,
                    ) {
                        Ok(value) => self.aggregate_constant(value, ty, 2),
                        Err(_) => Value::Top,
                    };
                };
                match constant.try_eval_bits(self.tcx, ty::TypingEnv::fully_monomorphized()) {
                    Some(value) => Value::Scalar(Scalar::constant(bits, value as u64)),
                    None => Value::Scalar(Scalar::top(bits)),
                }
            }
            // A runtime check the program answers false (`runtime_checks`),
            // an undefined-behavior check among them, reads false, and every
            // other runtime check reads both ways.
            Operand::RuntimeChecks(checks) if !super::runtime_checks(self.tcx, *checks) => {
                Value::Scalar(Scalar::constant(1, 0))
            }
            Operand::RuntimeChecks(_) => Value::Scalar(Scalar::top(1)),
        }
    }

    /// The value of `ty` the immutable memory `alloc_id` of a constant holds
    /// at `offset`.
    fn memory_constant(
        &self,
        alloc_id: interpret::AllocId,
        offset: rustc_abi::Size,
        ty: Ty<'tcx>,
    ) -> Value {
        let tcx = self.tcx;
        let Some((bits, _)) = self.integer_bits(ty) else {
            return self.aggregate_constant(ConstValue::Indirect { alloc_id, offset }, ty, 2);
        };
        let environment = ty::TypingEnv::fully_monomorphized();
        let raw = match (
            tcx.try_get_global_alloc(alloc_id),
            tcx.layout_of(environment.as_query_input(ty)),
        ) {
            (Some(GlobalAlloc::Memory(allocation)), Ok(layout)) => allocation
                .inner()
                .read_scalar(&tcx, alloc_range(offset, layout.size), false)
                .ok()
                .and_then(|scalar| scalar.try_to_scalar_int().ok())
                .map(|scalar| scalar.to_bits_unchecked()),
            _ => None,
        };
        Value::Scalar(raw.map_or(Scalar::top(bits), |raw| Scalar::constant(bits, raw as u64)))
    }

    /// The value of a constant of `ty`: an integer, a thin pointer that holds
    /// an address alone, or the variant and the fields of an enum, a struct or
    /// a tuple, `depth` levels deep.
    fn aggregate_constant(&self, value: ConstValue, ty: Ty<'tcx>, depth: u32) -> Value {
        if let Some((bits, _)) = self.integer_bits(ty) {
            let environment = ty::TypingEnv::fully_monomorphized();
            return Value::Scalar(match value.try_to_bits_for_ty(self.tcx, environment, ty) {
                Some(raw) => Scalar::constant(bits, raw as u64),
                None => Scalar::top(bits),
            });
        }
        // A thin pointer constant that holds an address outside every
        // allocation (`ptr::null`, `ptr::null_mut`, which the compiler folds
        // into the constant `{0x0 as *const T}`) holds the scalar of that
        // address, the register a pointer the program makes of an integer
        // holds: the immediate the kernel tracks as a known scalar, which
        // `register_is_null` and `mark_ptr_or_null_regs` read as null.
        if let ty::RawPtr(pointee, _) = *ty.kind()
            && pointee.is_sized(self.tcx, ty::TypingEnv::fully_monomorphized())
        {
            let environment = ty::TypingEnv::fully_monomorphized();
            let bits = self.tcx.data_layout.pointer_size().bits() as u32;
            return value
                .try_to_bits_for_ty(self.tcx, environment, ty)
                .map_or(Value::Top, |raw| Value::Scalar(Scalar::constant(bits, raw as u64)));
        }
        if depth == 0
            || ty.has_non_region_param()
            || !matches!(ty.kind(), ty::Adt(..) | ty::Tuple(..))
        {
            return Value::Top;
        }
        let Some(contents) = self.tcx.try_destructure_mir_constant_for_user_output(value, ty)
        else {
            return Value::Top;
        };
        let fields: Rc<[Value]> = contents
            .fields
            .iter()
            .map(|(field, field_ty)| self.aggregate_constant(*field, *field_ty, depth - 1))
            .collect();
        match (ty.kind(), contents.variant) {
            (ty::Adt(adt, _), Some(variant)) if adt.is_enum() => Value::Variant(variant, fields),
            _ => Value::Fields(fields),
        }
    }

    fn term(&self, state: &State, operand: &Operand<'tcx>, location: Location) -> Option<Term> {
        match operand {
            Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => state
                .locals[place.local.as_usize()]
            .comparison_scalar()
            .map(|scalar| Term::Local(place.local, scalar)),
            _ => self.operand(state, operand, location).comparison_scalar().map(Term::Value),
        }
    }

    fn term_value(&self, state: &State, term: Term) -> Option<Scalar> {
        match term {
            // The value the local holds, where it still holds the value of
            // the term, or the value of the term as the condition took it.
            Term::Local(local, held) => Some(
                state.locals[local.as_usize()]
                    .comparison_scalar()
                    .filter(|current| {
                        current.id == held.id
                            && current.offset == held.offset
                            && current.bits == held.bits
                            && held.id != 0
                    })
                    .unwrap_or(held),
            ),
            Term::Value(scalar) => Some(scalar),
        }
    }

    fn rvalue(
        &self,
        state: &State,
        rvalue: &Rvalue<'tcx>,
        location: Location,
    ) -> (Value, Option<Condition>) {
        let tcx = self.tcx;
        match rvalue {
            Rvalue::Use(operand, _) => {
                let condition = match operand {
                    Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                        state.condition(place.local)
                    }
                    _ => None,
                };
                (self.operand(state, operand, location), condition)
            }
            Rvalue::CopyForDeref(place) => (self.read(state, *place, location), None),
            Rvalue::BinaryOp(BinOp::Offset, operands)
                if let Value::Relative(address) = self.operand(state, &operands.0, location) => {
                let pointee = self.monomorphize(operands.0.ty(&self.body.local_decls, tcx)).builtin_deref(true);
                let count = self.operand(state, &operands.1, location).scalar();
                let offset = self.moved_offset(address.offset, pointee, count);
                (offset.map_or(Value::Top, |offset| {
                    let linear = address.linear && (count.and_then(Scalar::known) == Some(0)
                        || (self.memory.bounded_offset(location) && count.is_some_and(|count| count.smin() >= 0)
                            && offset.smin() >= 0));
                    Value::Relative(Relative { offset, linear, ..address })
                }), None)
            }
            Rvalue::BinaryOp(BinOp::Offset, operands)
                if let Value::Address(def_id, offset) =
                    self.operand(state, &operands.0, location) =>
            {
                let pointee = self
                    .monomorphize(operands.0.ty(&self.body.local_decls, tcx))
                    .builtin_deref(true);
                let count = self.operand(state, &operands.1, location).scalar();
                (self.moved_address(def_id, offset, pointee, count), None)
            }
            Rvalue::BinaryOp(BinOp::Offset, operands)
                if let Value::Context(context, offset) =
                    self.operand(state, &operands.0, location) =>
            {
                let pointee = self
                    .monomorphize(operands.0.ty(&self.body.local_decls, tcx))
                    .builtin_deref(true);
                let count = self.operand(state, &operands.1, location).scalar();
                let moved = self
                    .moved_offset(offset, pointee, count)
                    .map_or(Value::Top, |moved| Value::Context(context, moved));
                (moved, None)
            }
            // A pointer the program makes of an integer, moved by a count of
            // elements: an addition of scalars.
            Rvalue::BinaryOp(BinOp::Offset, operands)
                if let Value::Scalar(base) = self.operand(state, &operands.0, location) =>
            {
                let pointee = self
                    .monomorphize(operands.0.ty(&self.body.local_decls, tcx))
                    .builtin_deref(true);
                let count = self.operand(state, &operands.1, location).scalar();
                (self.moved_offset(base, pointee, count).map_or(Value::Top, Value::Scalar), None)
            }
            Rvalue::BinaryOp(op, operands) => {
                if matches!(op, BinOp::Sub | BinOp::SubUnchecked)
                    && let (Value::Relative(left), Value::Relative(right)) = (
                        self.operand(state, &operands.0, location), self.operand(state, &operands.1, location))
                    && left.base.id != 0 && left.base.id == right.base.id
                    && left.base.bits == right.base.bits
                    && let Some((bits, signed)) = self.integer_bits(self.monomorphize(rvalue.ty(&self.body.local_decls, tcx)))
                    && left.view_bits == bits && right.view_bits == bits
                    && (bits == left.base.bits || (left.offset.equal(right.offset) == Some(true) && left.sign_extended == right.sign_extended)
                        || (bits > left.base.bits && left.linear && right.linear
                            && !left.sign_extended && !right.sign_extended))
                {
                    let result = if left.offset.equal(right.offset) == Some(true) { Value::Scalar(Scalar::constant(bits, 0)) }
                        else { arithmetic(*op, left.offset.cast(bits, false), right.offset.cast(bits, false), signed)
                            .unwrap_or_else(|| Value::Scalar(Scalar::top(bits))) };
                    return (result, None);
                }
                let ty = self.monomorphize(operands.0.ty(&self.body.local_decls, tcx));
                if self.memory.address_scalar(location)
                    && let Some((bits, _)) = self.integer_bits(ty)
                {
                    let value = Value::Scalar(Scalar::top(bits));
                    return (if *op == BinOp::SubWithOverflow {
                        Value::Fields(vec![value, Value::Scalar(Scalar::top(1))].into())
                    } else { value }, None);
                }
                if matches!(op, BinOp::Sub | BinOp::SubUnchecked | BinOp::SubWithOverflow)
                    && let Some((bits, _)) = self.integer_bits(ty)
                    && let pointer = tcx.data_layout.pointer_size().bits() as u32
                    && self.operand(state, &operands.0, location).definite_address(bits, pointer)
                    && self.operand(state, &operands.1, location).definite_address(bits, pointer)
                {
                    // Full address registers produce scalar differences. Their
                    // exact values and allocations remain separate questions.
                    let value = Value::Scalar(Scalar::top(bits));
                    return (if *op == BinOp::SubWithOverflow {
                        Value::Fields(vec![value, Value::Scalar(Scalar::top(1))].into())
                    } else { value }, None);
                }
                let signed = self.integer_bits(ty).is_some_and(|(_, signed)| signed);
                let lhs = self.operand(state, &operands.0, location).scalar();
                let rhs = self.operand(state, &operands.1, location).scalar();
                if matches!(
                    op,
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Eq | BinOp::Ne
                ) {
                    // A socket register the program narrows to an address of
                    // the target (`usize::try_from` where addresses take 32
                    // bits) names a place inside the address space of the
                    // target: an unsigned comparison against the end of that
                    // space reads it as a value up to `usize::MAX`. Every
                    // other comparison of a pointer register stays open, the
                    // way `is_branch_taken` leaves it.
                    let pointer = self.tcx.data_layout.pointer_size().bits() as u32;
                    let end = |scalar: Option<Scalar>| {
                        scalar.and_then(Scalar::known).is_some_and(|end| end >= full(pointer))
                    };
                    let socket = |operand: &Operand<'tcx>| {
                        matches!(
                            self.operand(state, operand, location),
                            Value::Pointer(true, Some(_))
                        )
                    };
                    let space = self
                        .integer_bits(ty)
                        .filter(|(bits, _)| !signed && *bits >= pointer)
                        .map(|(bits, _)| Scalar::urange(bits, 0, full(pointer)));
                    let lhs = self.operand(state, &operands.0, location).comparison_scalar();
                    let rhs = self.operand(state, &operands.1, location).comparison_scalar();
                    let (left, right) = match (lhs, rhs) {
                        (None, Some(_)) if end(rhs) && socket(&operands.0) => (space, rhs),
                        (Some(_), None) if end(lhs) && socket(&operands.1) => (lhs, space),
                        sides => sides,
                    };
                    let known = left
                        .zip(right)
                        .and_then(|(lhs, rhs)| compare(*op, lhs, rhs, signed, &state.facts));
                    let value =
                        known.map_or(Scalar::top(1), |known| Scalar::constant(1, known as u64));
                    let condition = self
                        .term(state, &operands.0, location)
                        .zip(self.term(state, &operands.1, location))
                        .map(|(lhs, rhs)| {
                            Condition::Compare(Comparison {
                                op: *op,
                                lhs,
                                rhs,
                                signed,
                                negated: false,
                            })
                        });
                    return (Value::Scalar(value), condition);
                }
                let destination = self.monomorphize(rvalue.ty(&self.body.local_decls, tcx));
                // An arithmetic operation on an address the program holds as
                // an integer leaves a register the kernel may keep as a
                // pointer (`adjust_ptr_min_max_vals`), and a difference of two
                // such registers a scalar or, where one of them holds a
                // scalar, a pointer.
                if self.operand(state, &operands.0, location).holds_pointer()
                    || self.operand(state, &operands.1, location).holds_pointer()
                {
                    let moved = Value::Pointer(false, None);
                    return match op {
                        BinOp::AddWithOverflow
                        | BinOp::SubWithOverflow
                        | BinOp::MulWithOverflow => {
                            (Value::Fields(vec![moved, Value::Scalar(Scalar::top(1))].into()), None)
                        }
                        _ => (moved, None),
                    };
                }
                let (Some(lhs), Some(rhs)) = (lhs, rhs) else {
                    return (self.top_of(destination, 0), None);
                };
                // `a & b` of two comparisons records both, and reads each
                // comparison on the values the path holds now: false where a
                // side fails or a branch of the path left the two apart.
                if *op == BinOp::BitAnd
                    && lhs.bits == 1
                    && let Some(Condition::Compare(first)) = self.condition_of(state, &operands.0)
                    && let Some(Condition::Compare(second)) = self.condition_of(state, &operands.1)
                {
                    let apart = first.claim().zip(second.claim()).is_some_and(|(a, b)| {
                        state.apart.contains(&(a, b)) || state.apart.contains(&(b, a))
                    });
                    let sides =
                        (self.comparison_value(state, first), self.comparison_value(state, second));
                    let value = match sides {
                        _ if apart => Scalar::constant(1, 0),
                        (Some(false), _) | (_, Some(false)) => Scalar::constant(1, 0),
                        (Some(true), Some(true)) => Scalar::constant(1, 1),
                        _ => lhs.alu(Alu::And, rhs),
                    };
                    return (Value::Scalar(value), Some(Condition::Both(first, second)));
                }
                let masked = match (
                    self.term(state, &operands.0, location),
                    self.term(state, &operands.1, location),
                ) {
                    _ if *op != BinOp::BitAnd => None,
                    (Some(source @ Term::Local(..)), _) if rhs.known().is_some() => {
                        Some((source, rhs.known()))
                    }
                    (_, Some(source @ Term::Local(..))) if lhs.known().is_some() => {
                        Some((source, lhs.known()))
                    }
                    _ => None,
                }
                .and_then(|(source, mask)| Some(Condition::Masked { source, mask: mask? }));
                let value = arithmetic(*op, lhs, rhs, signed);
                // `rX += imm` links `rX` to the identity of the value it adds
                // the constant to.
                let value = match (op, value, rhs.known()) {
                    (
                        BinOp::Add | BinOp::AddUnchecked,
                        Some(Value::Scalar(result)),
                        Some(constant),
                    ) => Some(Value::Scalar(lhs.add_link(sign_extend(rhs.bits, constant), result))),
                    (
                        BinOp::Sub | BinOp::SubUnchecked,
                        Some(Value::Scalar(result)),
                        Some(constant),
                    ) => {
                        let constant = sign_extend(rhs.bits, constant);
                        Some(Value::Scalar(match constant.checked_neg() {
                            Some(negated) if constant != i64::from(i32::MIN) => {
                                lhs.add_link(negated, result)
                            }
                            _ => result,
                        }))
                    }
                    // A checked addition or subtraction of a constant spells
                    // the same `rX += imm`, its overflow check a check of the
                    // body outside the instructions of the program, so its
                    // wrapped result links the same way.
                    (
                        BinOp::AddWithOverflow | BinOp::SubWithOverflow,
                        Some(Value::Fields(fields)),
                        Some(constant),
                    ) => {
                        let constant = sign_extend(rhs.bits, constant);
                        let delta = match op {
                            BinOp::AddWithOverflow => Some(constant),
                            _ => constant.checked_neg().filter(|_| constant != i64::from(i32::MIN)),
                        };
                        let linked = match (&fields[..], delta) {
                            ([Value::Scalar(result), overflow], Some(delta)) => Value::Fields(
                                vec![Value::Scalar(lhs.add_link(delta, *result)), overflow.clone()]
                                    .into(),
                            ),
                            _ => Value::Fields(fields),
                        };
                        Some(linked)
                    }
                    (_, value, _) => value,
                };
                (value.unwrap_or_else(|| self.top_of(destination, 0)), masked)
            }
            Rvalue::UnaryOp(op, operand) => {
                if self.memory.address_scalar(location)
                    && let Some((bits, _)) = self.integer_bits(self.monomorphize(
                        operand.ty(&self.body.local_decls, tcx)))
                {
                    return (Value::Scalar(Scalar::top(bits)), None);
                }
                let value = self.operand(state, operand, location).bytes_read();
                match (op, &value) {
                    (UnOp::Not, Value::Scalar(scalar)) if scalar.bits == 1 => {
                        let condition = match operand {
                            Operand::Copy(place) | Operand::Move(place)
                                if place.projection.is_empty() =>
                            {
                                match state.condition(place.local) {
                                    Some(Condition::Compare(comparison)) => {
                                        Some(Condition::Compare(Comparison {
                                            negated: !comparison.negated,
                                            ..comparison
                                        }))
                                    }
                                    Some(Condition::Null { pointer, negated }) => {
                                        Some(Condition::Null { pointer, negated: !negated })
                                    }
                                    _ => None,
                                }
                            }
                            _ => None,
                        };
                        (Value::Scalar(scalar.not()), condition)
                    }
                    (UnOp::Not, Value::Scalar(scalar)) => (Value::Scalar(scalar.not()), None),
                    (UnOp::Neg, Value::Scalar(scalar)) => (Value::Scalar(scalar.negate()), None),
                    (UnOp::PtrMetadata, Value::Slice(length, _)) => (Value::Scalar(*length), None),
                    _ => {
                        let ty = self.monomorphize(rvalue.ty(&self.body.local_decls, tcx));
                        (self.top_of(ty, 0), None)
                    }
                }
            }
            Rvalue::Cast(kind, operand, target) => {
                let target = self.monomorphize(*target);
                let source = self.monomorphize(operand.ty(&self.body.local_decls, tcx));
                let value = self.operand(state, operand, location).bytes_read();
                if *kind == CastKind::Transmute
                    && let Some(represented) = self.pointer_transmute(value.clone(), source, target)
                {
                    return (represented, None);
                }
                if *kind == CastKind::Transmute && value.holds_pointer()
                    && let Some(represented) = self.integer_address_transmute(value.clone(), source, target)
                {
                    return (represented, None);
                }
                // `&[T; N] as &[T]`: the slice holds the `N` elements of the
                // array, and a struct whose tail field is the array unsizes
                // to the struct of the slice tail with that length as its
                // metadata (`unsized_info` of the lockstep tails).
                if let CastKind::PointerCoercion(PointerCoercion::Unsize, _) = kind
                    && let (Some(from), Some(to)) =
                        (source.builtin_deref(true), target.builtin_deref(true))
                    && let (&ty::Array(_, length), to) = {
                        let (from, to) = tcx.struct_lockstep_tails_for_codegen(
                            from,
                            to,
                            ty::TypingEnv::fully_monomorphized(),
                        );
                        (from.kind(), to)
                    }
                    && to.is_slice()
                    && let Some(length) = length.try_to_target_usize(tcx)
                {
                    let bits = tcx.data_layout.pointer_size().bits() as u32;
                    return (Value::Slice(Scalar::constant(bits, length), Relative::new(bits, 0)), None);
                }
                match (kind, value, self.integer_bits(source), self.integer_bits(target)) {
                    (CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        Value::Slice(_, address), _, None)
                        if target.builtin_deref(true).is_some_and(|pointee| pointee.is_sized(tcx, ty::TypingEnv::fully_monomorphized())) => (Value::Relative(address), None),
                    (CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        Value::Relative(address), _, None) if target.is_raw_ptr() => (Value::Relative(address), None),
                    (CastKind::PointerExposeProvenance | CastKind::Transmute,
                        Value::Relative(address), None, Some((bits, _))) if bits == address.base.bits =>
                        (Value::Relative(Relative { exposed: true, view_bits: bits, sign_extended: false, ..address }), None),
                    (CastKind::IntToInt, Value::Relative(address), Some((from, signed)), Some((bits, _)))
                        if bits >= address.base.bits => {
                        let sign_extended = bits > address.base.bits && if from == address.base.bits { signed } else { address.sign_extended };
                        (Value::Relative(Relative { view_bits: bits, sign_extended, ..address }), None)
                    },
                    (CastKind::PointerWithExposedProvenance | CastKind::Transmute,
                        Value::Relative(address), Some((bits, _)), None)
                        if bits >= address.base.bits && target.is_raw_ptr() =>
                        (Value::Relative(Relative { view_bits: address.base.bits, sign_extended: false, ..address }), None),
                    // A BTF register the program cuts or extends to an integer
                    // other than an address (`usize`, `isize`) reads as the
                    // scalar of its member.
                    (
                        CastKind::IntToInt,
                        Value::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. })),
                        Some(_),
                        Some((bits, _)),
                    ) if !matches!(
                        target.kind(),
                        ty::Uint(ty::UintTy::Usize) | ty::Int(ty::IntTy::Isize)
                    ) =>
                    {
                        (Value::Scalar(Scalar::top(bits)), None)
                    }
                    // `NonNull::new_unchecked` and `NonNull::as_ptr`: a transmute
                    // between a BTF register and the struct of that one
                    // pointer, a pattern type of it among them, keeps the
                    // register.
                    (
                        CastKind::Transmute,
                        value @ Value::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. })),
                        _,
                        None,
                    ) if let ty::Adt(definition, args) = target.kind()
                        && definition.is_struct()
                        && definition.non_enum_variant().fields.len() == 1
                        && definition.non_enum_variant().fields.iter().all(|field| match *self
                            .monomorphize(field.ty(tcx, args).skip_norm_wip())
                            .kind()
                        {
                            ty::Pat(base, _) => base.is_raw_ptr(),
                            ty::RawPtr(..) => true,
                            _ => false,
                        }) =>
                    {
                        (Value::Fields(Rc::from([value])), None)
                    }
                    (CastKind::Transmute, Value::Fields(fields), None, None)
                        if matches!(
                            &fields[..],
                            [Value::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. }))]
                        ) && target.is_raw_ptr() =>
                    {
                        (fields[0].clone(), None)
                    }
                    (CastKind::Transmute, value, None, Some((bits, _)))
                        if let Some(scalar) = self.stored_integer(&value, source)
                            && scalar.bits == bits =>
                    {
                        (Value::Scalar(scalar), None)
                    }
                    (
                        CastKind::IntToInt,
                        Value::Scalar(scalar),
                        Some((_, signed)),
                        Some((bits, _)),
                    ) => (Value::Scalar(scalar.cast(bits, signed)), None),
                    (
                        CastKind::Transmute,
                        Value::Scalar(scalar),
                        Some((from, _)),
                        Some((bits, _)),
                    ) if from == bits => (Value::Scalar(scalar), None),
                    // The little-endian bytes of an integer, and an integer of
                    // bytes an integer spells.
                    (CastKind::Transmute, Value::Scalar(scalar), Some((from, _)), None)
                        if self.little_endian()
                            && from % 8 == 0
                            && self.byte_array(target) == Some(u64::from(from / 8)) =>
                    {
                        (Value::Bytes(scalar, 0, (from / 8) as u8), None)
                    }
                    (CastKind::Transmute, Value::Scalar(scalar), Some((from, _)), None)
                        if self.one_integer(target).and_then(|inner| self.integer_bits(inner))
                            .is_some_and(|(bits, _)| bits == from)
                            && super::memory_layout(tcx, target).is_some_and(|layout| layout.bytes == u64::from(from / 8)) =>
                    {
                        (Value::Scalar(scalar), None)
                    }
                    (
                        CastKind::Transmute,
                        Value::Bytes(source, first, count),
                        None,
                        Some((bits, _)),
                    ) if self.little_endian() && bits == 8 * u32::from(count) => {
                        let value = if first == 0 {
                            source.cast(bits, false)
                        } else {
                            let shifted = source
                                .shift(Alu::Rsh, Some(8 * u64::from(first)))
                                .cast(bits, false);
                            shifted.with_id(0)
                        };
                        (Value::Scalar(value), None)
                    }
                    (
                        CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        value @ Value::Slice(..),
                        _,
                        _,
                    ) if matches!(self.top_of(target, 0), Value::Slice(..)) => (value, None),
                    // A cast of a thin pointer into a static or into the
                    // context keeps its address.
                    (
                        CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        value @ (Value::Address(..) | Value::Context(..)),
                        _,
                        _,
                    ) if target.builtin_deref(true).is_some_and(|pointee| {
                        !matches!(pointee.kind(), ty::Slice(_) | ty::Str | ty::Dynamic(..))
                    }) =>
                    {
                        (value, None)
                    }
                    // A cast between a reference and a pointer to one type
                    // keeps the frame slot it names.
                    (
                        CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        value @ (Value::Slot(_) | Value::Frame(_)),
                        _,
                        _,
                    ) if source.builtin_deref(true) == target.builtin_deref(true) => (value, None),
                    (CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        value @ Value::Frame(_), _, _)
                        if source.builtin_deref(true).and_then(|pointee| self.one_integer(pointee))
                            .zip(target.builtin_deref(true).and_then(|pointee| self.one_integer(pointee)))
                            .is_some_and(|(from, to)| self.integer_bits(from).map(|bits| bits.0) == self.integer_bits(to).map(|bits| bits.0)) =>
                    {
                        (value, None)
                    }
                    // A cast of a pointer to a frame slot of a caller that holds
                    // one integer into a pointer to an integer of that width,
                    // or to a struct that holds one, keeps the slot: a load
                    // through either reads the one register the slot holds.
                    (
                        CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        Value::Slot(held),
                        _,
                        _,
                    ) if let Some(scalar) = source.builtin_deref(true)
                        .and_then(|pointee| self.stored_integer(&held, pointee))
                        && target
                            .builtin_deref(true)
                            .and_then(|pointee| self.one_integer(pointee))
                            .and_then(|inner| self.integer_bits(inner))
                            .is_some_and(|(bits, _)| bits == scalar.bits) =>
                    {
                        (Value::Slot(Rc::new(Value::Scalar(scalar))), None)
                    }
                    // A cast between two thin raw pointers keeps the scalar a
                    // pointer the program makes of an integer holds: the
                    // register stands as it is.
                    (
                        CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype,
                        value @ Value::Scalar(_),
                        None,
                        None,
                    ) if [source, target].iter().all(|ty| {
                        matches!(ty.kind(), ty::RawPtr(pointee, _)
                            if pointee.is_sized(tcx, ty::TypingEnv::fully_monomorphized()))
                    }) =>
                    {
                        (value, None)
                    }
                    // A pointer the program makes of a scalar holds that
                    // scalar, the register the kernel tracks, and the address
                    // of such a pointer reads it back
                    // (`ptr::with_exposed_provenance`, `ptr::null`, `addr`).
                    (
                        CastKind::PointerWithExposedProvenance | CastKind::Transmute,
                        Value::Scalar(scalar),
                        Some((from, _)),
                        None,
                    ) if from == self.tcx.data_layout.pointer_size().bits() as u32
                        && matches!(target.kind(), ty::RawPtr(pointee, _)
                            if pointee.is_sized(tcx, ty::TypingEnv::fully_monomorphized())) =>
                    {
                        (Value::Scalar(scalar), None)
                    }
                    (
                        CastKind::PointerExposeProvenance | CastKind::Transmute,
                        Value::Scalar(scalar),
                        None,
                        Some((bits, _)),
                    ) if bits == self.tcx.data_layout.pointer_size().bits() as u32
                        && scalar.bits == bits
                        && matches!(source.kind(), ty::RawPtr(..)) =>
                    {
                        (Value::Scalar(scalar), None)
                    }
                    // Every other pointer the program reads as an integer
                    // keeps its register: the move leaves the pointer type
                    // the kernel gives the register as it stands.
                    (
                        CastKind::PointerExposeProvenance | CastKind::Transmute,
                        value,
                        None,
                        Some((bits, _)),
                    ) if bits == self.tcx.data_layout.pointer_size().bits() as u32
                        && matches!(
                            source.kind(),
                            ty::RawPtr(..) | ty::Ref(..) | ty::FnPtr(..)
                        ) =>
                    {
                        match value {
                            value @ Value::Pointer(..) => (value, None),
                            _ => (Value::Pointer(true, None), None),
                        }
                    }
                    // An address held as an integer keeps its register through
                    // a cast to an integer of the width of a pointer or wider,
                    // a cast to a thin pointer and a transmute of its width; a
                    // narrower integer reads the low bits of the register as
                    // a scalar (`R1 partial copy of pointer`, an unknown scalar
                    // for the loader that admits it).
                    (
                        CastKind::IntToInt,
                        Value::Pointer(_, register),
                        Some((from, true)),
                        Some((bits, _)),
                    ) if from == self.tcx.data_layout.pointer_size().bits() as u32 && bits > from => {
                        // This category has only the native address bits.
                        // Signed widening may add upper ones; retain the
                        // possible address separately from a full address
                        // representation with a known extension.
                        (Value::Pointer(false, register), None)
                    }
                    (
                        CastKind::IntToInt | CastKind::Transmute,
                        value @ Value::Pointer(..),
                        Some(_),
                        Some((bits, _)),
                    ) if bits >= self.tcx.data_layout.pointer_size().bits() as u32 => (value, None),
                    (
                        CastKind::PtrToPtr
                        | CastKind::PointerCoercion(..)
                        | CastKind::Subtype
                        | CastKind::PointerWithExposedProvenance
                        | CastKind::Transmute,
                        value @ Value::Pointer(..),
                        _,
                        None,
                    ) if matches!(target.kind(), ty::RawPtr(pointee, _)
                        if pointee.is_sized(tcx, ty::TypingEnv::fully_monomorphized())) =>
                    {
                        // An unmoved BTF register whose kernel struct stays
                        // open (an argument slot, `btf_ctx_access`) takes the
                        // kernel struct the program reads it as, the BTF type
                        // of the slot (`reg->btf_id`).
                        let value = match value {
                            Value::Pointer(
                                flag,
                                Some(super::kernel::RegisterType::BtfId {
                                    nullable,
                                    trusted,
                                    object: None,
                                    moved: false,
                                    id,
                                }),
                            ) => Value::Pointer(
                                flag,
                                Some(super::kernel::RegisterType::BtfId {
                                    nullable,
                                    trusted,
                                    object: target.builtin_deref(true).and_then(|pointee| {
                                        super::kernel::kernel_struct(tcx, pointee)
                                    }),
                                    moved: false,
                                    id,
                                }),
                            ),
                            value => value,
                        };
                        (value, None)
                    }
                    (CastKind::Transmute, Value::Fields(fields), None, Some((bits, _)))
                        if bits >= self.tcx.data_layout.pointer_size().bits() as u32
                            && matches!(&fields[..], [Value::Pointer(..)]) =>
                    {
                        (fields[0].clone(), None)
                    }
                    // A struct of one integer field reads as that integer
                    // (`read_unaligned` reads through `Unaligned<T>`).
                    (CastKind::Transmute, Value::Fields(fields), None, Some((bits, _)))
                        if fields.len() == 1
                            && matches!(fields[0], Value::Scalar(scalar) if scalar.bits == bits) =>
                    {
                        (fields[0].clone(), None)
                    }
                    // An integer read as a struct that holds one integer of its
                    // width (`Atomic::new`, a wrapper) holds that integer, the
                    // one register the struct takes.
                    (CastKind::Transmute, Value::Scalar(scalar), Some((bits, _)), None)
                        if scalar.bits == bits
                            && self
                                .one_integer(target)
                                .and_then(|inner| self.integer_bits(inner))
                                .is_some_and(|(inner, _)| inner == bits) =>
                    {
                        (Value::Scalar(scalar), None)
                    }
                    _ => (self.top_of(target, 0), None),
                }
            }
            Rvalue::Discriminant(place) => {
                let ty = self.monomorphize(place.ty(&self.body.local_decls, tcx).ty);
                let discriminant = self.monomorphize(ty.discriminant_ty(tcx));
                let condition =
                    place.projection.is_empty().then_some(Condition::Discriminant(place.local));
                let value = match self.read(state, *place, location) {
                    Value::Variant(variant, _) => ty
                        .discriminant_for_variant(tcx, variant)
                        .zip(self.integer_bits(discriminant))
                        .map(|(discr, (bits, _))| {
                            Value::Scalar(Scalar::constant(bits, discr.val as u64))
                        }),
                    // The discriminants of the variants the value holds, one
                    // each path.
                    Value::Variants(variants) => {
                        self.integer_bits(discriminant).and_then(|(bits, _)| {
                            variants
                                .iter()
                                .map(|(variant, _)| {
                                    ty.discriminant_for_variant(tcx, *variant).map(|discr| {
                                        Value::Scalar(Scalar::constant(bits, discr.val as u64))
                                    })
                                })
                                .reduce(|a, b| Some(a?.join(&b?, false)))
                                .flatten()
                        })
                    }
                    _ => None,
                };
                (value.unwrap_or_else(|| self.top_of(discriminant, 0)), condition)
            }
            Rvalue::Aggregate(kind, operands) if matches!(**kind, AggregateKind::Array(_)) => {
                // An array of values among which an address the program holds
                // as an integer stands holds each element at its index, the
                // frame slots the kernel spills each register into.
                let elements: Vec<Value> = operands
                    .iter()
                    .map(|operand| self.operand(state, operand, location))
                    .collect();
                if elements.iter().any(Value::holds_pointer) {
                    return (Value::Fields(elements.into()), None);
                }
                // The bytes of one integer in their order gather into the
                // array of those bytes.
                let mut bytes =
                    operands.iter().map(|operand| self.operand(state, operand, location));
                let value = match bytes.next() {
                    Some(Value::Byte(source, first)) => {
                        let mut count = 1_u8;
                        let gathered = bytes.all(|byte| {
                            let next = matches!(
                                byte,
                                Value::Byte(other, index)
                                    if other == source && u32::from(index) == u32::from(first) + u32::from(count)
                            );
                            count += 1;
                            next
                        });
                        if gathered { Value::Bytes(source, first, count) } else { Value::Top }
                    }
                    _ => Value::Top,
                };
                (value, None)
            }
            Rvalue::Aggregate(kind, operands) => {
                // Constructing an aggregate copies or moves each current value.
                // Its fields retain the source identity and displacement, so
                // wrapping a scalar or slice preserves its branch relations.
                let values: Rc<[Value]> = operands
                    .iter()
                    .map(|operand| self.operand(state, operand, location))
                    .collect();
                let value = match **kind {
                    AggregateKind::Tuple => Value::Fields(values),
                    AggregateKind::Adt(def_id, variant, ..) => {
                        if tcx.adt_def(def_id).is_enum() {
                            Value::Variant(variant, values)
                        } else {
                            Value::Fields(values)
                        }
                    }
                    AggregateKind::RawPtr(pointee, _) => {
                        let pointee = self.monomorphize(pointee);
                        match (pointee.kind(), values.get(1).and_then(Value::scalar)) {
                            (ty::Slice(_) | ty::Str, Some(length)) => {
                                let address = match values.first() {
                                    Some(Value::Relative(address)) => *address,
                                    _ => Relative::new(length.bits, 0),
                                };
                                Value::Slice(length, address)
                            },
                            // A thin pointer holds the scalar of its data
                            // pointer (`ptr::null`).
                            _ if pointee.is_sized(tcx, ty::TypingEnv::fully_monomorphized())
                                && matches!(
                                    values.first(),
                                    Some(Value::Scalar(_) | Value::Pointer(..))
                                ) =>
                            {
                                values[0].clone()
                            }
                            _ => Value::Top,
                        }
                    }
                    _ => Value::Top,
                };
                (value, None)
            }
            Rvalue::Ref(_, _, place) | Rvalue::RawPtr(_, place) | Rvalue::Reborrow(_, _, place) => {
                // `&*p` of a BTF register `p`, a local or a place the body
                // loads it from, names the object `p` names.
                if let [prefix @ .., ProjectionElem::Deref] = place.projection.as_slice()
                    && let register @ Value::Pointer(
                        true,
                        Some(super::kernel::RegisterType::BtfId { .. }),
                    ) = self.read(
                        state,
                        Place { local: place.local, projection: tcx.mk_place_elems(prefix) },
                        location,
                    )
                {
                    return (register, None);
                }
                // `&*s` keeps the length of the slice `s`.
                let value = match place.projection.as_slice() {
                    [ProjectionElem::Deref] => match &state.locals[place.local.as_usize()] {
                        Value::Slice(length, address) => Value::Slice(*length, *address),
                        // `&*p` keeps the address of the static `p` points into,
                        // and the frame slot `p` names.
                        address @ (Value::Address(..)
                        | Value::Context(..)
                        | Value::Relative(_)
                        | Value::Slot(_)
                        | Value::Frame(_)) => address.clone(),
                        _ => Value::Top,
                    },
                    // `&(*s).tail` of the slice tail of a struct keeps the
                    // length the pointer `s` carries as its metadata.
                    [ProjectionElem::Deref, fields @ ..]
                        if fields
                            .iter()
                            .all(|projection| matches!(projection, ProjectionElem::Field(..)))
                            && self
                                .monomorphize(place.ty(&self.body.local_decls, tcx).ty)
                                .is_slice() =>
                    {
                        match &state.locals[place.local.as_usize()] {
                            Value::Slice(length, address) => Value::Slice(*length, *address),
                            _ => Value::Top,
                        }
                    }
                    // `&x` names the frame slot of the borrowed local `x`.
                    [] => Value::Frame(place.local),
                    _ if self.whole_integer_place(*place) => Value::Frame(place.local),
                    // `&(*p).f` of a reference `p` to a frame slot of a
                    // caller names the slot of the part `f`, at the offset of
                    // the field (`PTR_TO_STACK` moved by a constant), holding
                    // what the slot holds there.
                    [ProjectionElem::Deref, fields @ ..]
                        if !fields.is_empty()
                            && fields
                                .iter()
                                .all(|elem| matches!(elem, ProjectionElem::Field(..)))
                            && let Value::Slot(held) = &state.locals[place.local.as_usize()]
                            && let Some(part) = self.slot_part(held, *place) =>
                    {
                        Value::Slot(Rc::new(part))
                    }
                    // A shared reference to a part of a value that holds a BTF
                    // register, an immutable place while the reference lives,
                    // names a frame slot that holds that part.
                    _ if matches!(rvalue, Rvalue::Ref(_, BorrowKind::Shared, _))
                        && self
                            .monomorphize(place.ty(&self.body.local_decls, tcx).ty)
                            .is_freeze(tcx, ty::TypingEnv::fully_monomorphized()) =>
                    {
                        let held = self.read(state, *place, location);
                        if held.holds_btf_register() {
                            Value::Slot(Rc::new(held))
                        } else {
                            Value::Top
                        }
                    }
                    _ => Value::Top,
                };
                if matches!(value, Value::Top) {
                    let ty = self.monomorphize(rvalue.ty(&self.body.local_decls, tcx));
                    (self.top_of(ty, 0), None)
                } else {
                    (value, None)
                }
            }
            _ => {
                let ty = self.monomorphize(rvalue.ty(&self.body.local_decls, tcx));
                (self.top_of(ty, 0), None)
            }
        }
    }

    /// Narrows the state on the edge where `operand` holds `value`, and
    /// answers whether that edge stays feasible.
    fn refine_operand(&self, state: &mut State, operand: &Operand<'tcx>, value: u128) -> bool {
        let current = self.operand(state, operand, Location::START);
        if let Some(scalar) = current.scalar() {
            if scalar.known().is_some_and(|known| known as u128 != value) {
                return false;
            }
            if value > full(scalar.bits) as u128
                || value < scalar.umin() as u128
                || value > scalar.umax() as u128
            {
                return false;
            }
        }
        let (Operand::Copy(place) | Operand::Move(place)) = operand else {
            return true;
        };
        if !place.projection.is_empty() {
            return true;
        }
        if let Some(scalar) = current.scalar() {
            let constant = Scalar::constant(scalar.bits, value as u64);
            match refine(BinOp::Eq, scalar, constant, true, false) {
                Some((narrowed, _)) => state.narrow(Some(place.local), narrowed),
                None => return false,
            }
        }
        match state.condition(place.local) {
            Some(Condition::Compare(comparison)) => {
                self.refine_comparison(state, comparison, value != 0)
            }
            Some(Condition::Both(first, second)) if value != 0 => {
                self.refine_comparison(state, first, true)
                    && self.refine_comparison(state, second, true)
            }
            // Where one side holds, the other fails; where neither side is
            // settled, the path keeps the two apart.
            Some(Condition::Both(first, second)) => {
                match (self.comparison_value(state, first), self.comparison_value(state, second)) {
                    (Some(false), _) | (_, Some(false)) => true,
                    (Some(true), _) => self.refine_comparison(state, second, false),
                    (_, Some(true)) => self.refine_comparison(state, first, false),
                    (None, None) => {
                        if let Some(pair) = first.claim().zip(second.claim()) {
                            state.keep_apart(pair);
                        }
                        true
                    }
                }
            }
            Some(Condition::Masked { source, mask }) => self.jset(state, source, mask, value != 0),
            Some(Condition::Null { pointer, negated }) => {
                self.refine_null(state, pointer, (value != 0) != negated)
            }
            Some(Condition::Discriminant(source)) => {
                let ty = self.monomorphize(self.body.local_decls[source].ty);
                let ty::Adt(adt, _) = ty.kind() else {
                    return true;
                };
                if !adt.is_enum() {
                    return true;
                }
                let variant = adt.variants().indices().find(|variant| {
                    ty.discriminant_for_variant(self.tcx, *variant)
                        .is_some_and(|discr| discr.val == value)
                });
                match variant {
                    Some(variant) => self.refine_variant(state, source, ty, variant),
                    None => true,
                }
            }
            None => true,
        }
    }

    /// Narrows the BTF register `pointer` holds on the edge where it holds
    /// null (`null`) or non-null, and answers whether that edge stays
    /// feasible. `mark_ptr_or_null_regs` turns a register the kernel types
    /// `PTR_MAYBE_NULL` into the scalar zero on the null side and drops
    /// `PTR_MAYBE_NULL` on the other, on every copy of the register its
    /// identity names; `is_branch_taken` closes the null side of a trusted
    /// register the kernel holds non-null (`reg_not_null`), and walks both
    /// sides of every other register, which keeps its type.
    fn refine_null(&self, state: &mut State, pointer: Local, null: bool) -> bool {
        let Value::Pointer(
            flag,
            Some(super::kernel::RegisterType::BtfId { nullable, trusted, object, moved, id }),
        ) = state.locals[pointer.as_usize()]
        else {
            return true;
        };
        if !nullable {
            return !(null && trusted && !moved);
        }
        let bits = self.tcx.data_layout.pointer_size().bits() as u32;
        if id != 0 {
            state.settle(id, null, bits);
        }
        let narrowed = if null {
            Value::Scalar(Scalar::constant(bits, 0))
        } else {
            Value::Pointer(
                flag,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: false,
                    trusted,
                    object,
                    moved,
                    id: 0,
                }),
            )
        };
        state.locals.set(pointer.as_usize(), narrowed);
        true
    }

    /// Narrows the enum `source` of `ty` to `variant` on the edge where its
    /// discriminant names that variant, and answers whether that edge stays
    /// feasible. An enum that holds one BTF register, whose other variant the
    /// compiler spells as the null of that register (`Option<NonNull<T>>`),
    /// reads its discriminant as the null check `if r == 0`
    /// (`mark_ptr_or_null_regs`): the register holds non-null on the edge of
    /// the variant that holds it, and null on the other.
    fn refine_variant(
        &self,
        state: &mut State,
        source: Local,
        ty: Ty<'tcx>,
        variant: VariantIdx,
    ) -> bool {
        let ty::Adt(adt, _) = ty.kind() else {
            return true;
        };
        let narrowed = match &state.locals[source.as_usize()] {
            Value::Variant(current, _) => return *current == variant,
            // The edge of one variant holds the fields of that variant, and
            // an edge of a variant the value holds on zero paths stays off.
            Value::Variants(variants) => {
                match variants.iter().find(|(current, _)| *current == variant) {
                    Some((_, fields)) => Value::Variant(variant, fields.clone()),
                    None => return false,
                }
            }
            Value::Pointer(
                flag,
                Some(super::kernel::RegisterType::BtfId { nullable, trusted, object, moved, id }),
            ) if let Some(null) = self.null_variant(ty) => {
                let (flag, trusted, object, moved) = (*flag, *trusted, *object, *moved);
                let (nullable, id) = (*nullable, *id);
                if nullable && id != 0 {
                    let bits = self.tcx.data_layout.pointer_size().bits() as u32;
                    state.settle(id, variant == null, bits);
                }
                if variant == null {
                    Value::Variant(variant, Rc::from([]))
                } else {
                    Value::Pointer(
                        flag,
                        Some(super::kernel::RegisterType::BtfId {
                            nullable: false,
                            trusted,
                            object,
                            moved,
                            id: 0,
                        }),
                    )
                }
            }
            // Every other register keeps its type on both edges.
            Value::Pointer(..) => return true,
            _ => {
                Value::Variant(variant, vec![Value::Top; adt.variant(variant).fields.len()].into())
            }
        };
        state.locals.set(source.as_usize(), narrowed);
        true
    }

    /// The variant of the enum `ty` the compiler spells as the null of the
    /// one pointer the enum holds (`None` of `Option<NonNull<T>>`): a niche
    /// tag of the size of the enum at its start, which holds zero for that
    /// variant alone, a variant without fields.
    fn null_variant(&self, ty: Ty<'tcx>) -> Option<VariantIdx> {
        let tcx = self.tcx;
        let environment = ty::TypingEnv::fully_monomorphized();
        let layout = tcx.layout_of(environment.as_query_input(ty)).ok()?;
        let rustc_abi::Variants::Multiple {
            tag,
            tag_field,
            tag_encoding: rustc_abi::TagEncoding::Niche { niche_variants, niche_start, .. },
            ..
        } = &layout.variants
        else {
            return None;
        };
        let ty::Adt(adt, _) = ty.kind() else {
            return None;
        };
        let null = niche_variants.start;
        (niche_variants.last == null
            && *niche_start == 0
            && adt.variant(null).fields.is_empty()
            && matches!(tag.primitive(), rustc_abi::Primitive::Pointer(_))
            && layout.fields.offset(tag_field.as_usize()).bytes() == 0
            && tag.size(&tcx) == layout.size)
            .then_some(null)
    }

    /// Narrows the state on the edge where the discriminant of a switch
    /// takes none of the listed values.
    fn refine_otherwise(
        &self,
        state: &mut State,
        operand: &Operand<'tcx>,
        values: &[u128],
    ) -> bool {
        let current = self.operand(state, operand, Location::START);
        let Some(scalar) = current.scalar() else {
            return true;
        };
        if scalar.known().is_some_and(|known| values.contains(&(known as u128))) {
            return false;
        }
        if scalar.bits == 1 && values.len() == 1 {
            return self.refine_operand(state, operand, 1 - values[0].min(1));
        }
        let (Operand::Copy(place) | Operand::Move(place)) = operand else {
            return true;
        };
        if !place.projection.is_empty() {
            return true;
        }
        let mut narrowed = scalar;
        for value in values {
            match refine(
                BinOp::Ne,
                narrowed,
                Scalar::constant(scalar.bits, *value as u64),
                true,
                false,
            ) {
                Some((next, _)) => narrowed = next,
                None => return false,
            }
        }
        state.narrow(Some(place.local), narrowed);
        // A switch of `source & mask` past zero reads the bits of `source`.
        match state.condition(place.local) {
            Some(Condition::Masked { source, mask }) if values == [0] => {
                self.jset(state, source, mask, true)
            }
            // A switch of a discriminant past every variant but one names
            // that variant.
            Some(Condition::Discriminant(source)) => {
                let ty = self.monomorphize(self.body.local_decls[source].ty);
                let ty::Adt(adt, _) = ty.kind() else {
                    return true;
                };
                if !adt.is_enum() {
                    return true;
                }
                let mut left = adt.variants().indices().filter(|variant| {
                    ty.discriminant_for_variant(self.tcx, *variant)
                        .is_some_and(|discr| !values.contains(&discr.val))
                });
                match (left.next(), left.next()) {
                    (Some(variant), None) => self.refine_variant(state, source, ty, variant),
                    _ => true,
                }
            }
            _ => true,
        }
    }

    /// The condition the local an operand reads records.
    fn condition_of(&self, state: &State, operand: &Operand<'tcx>) -> Option<Condition> {
        match operand {
            Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                state.condition(place.local)
            }
            _ => None,
        }
    }

    /// The answer every path gives a comparison, read through its negation.
    fn comparison_value(&self, state: &State, comparison: Comparison) -> Option<bool> {
        let a = self.term_value(state, comparison.lhs)?;
        let b = self.term_value(state, comparison.rhs)?;
        compare(comparison.op, a, b, comparison.signed, &state.facts)
            .map(|known| known != comparison.negated)
    }

    /// The answer every pair of values of a comparison gives where each side
    /// reads within the interval the comparisons of the path leave it at
    /// ([`State::bound`]), read through its negation.
    fn comparison_within(&self, state: &State, comparison: Comparison) -> Option<bool> {
        let signed = comparison.signed;
        let interval = |term: Term| {
            let scalar = self.term_value(state, term)?;
            let (low, high) = if signed {
                (i128::from(scalar.smin()), i128::from(scalar.smax()))
            } else {
                (i128::from(scalar.umin()), i128::from(scalar.umax()))
            };
            Some(match state.bound(scalar, signed) {
                Some((min, max)) if min.max(low) <= max.min(high) => (min.max(low), max.min(high)),
                _ => (low, high),
            })
        };
        let ((a, b), (c, d)) = (interval(comparison.lhs)?, interval(comparison.rhs)?);
        let answer = match comparison.op {
            BinOp::Lt if b < c => true,
            BinOp::Lt if a >= d => false,
            BinOp::Le if b <= c => true,
            BinOp::Le if a > d => false,
            BinOp::Gt if a > d => true,
            BinOp::Gt if b <= c => false,
            BinOp::Ge if a >= d => true,
            BinOp::Ge if b < c => false,
            BinOp::Eq | BinOp::Ne if b < c || d < a => comparison.op == BinOp::Ne,
            BinOp::Eq | BinOp::Ne if a == b && c == d && a == c => comparison.op == BinOp::Eq,
            _ => return None,
        };
        Some(answer != comparison.negated)
    }

    /// Narrows the state on the edge where the comparison answers `value`.
    fn refine_comparison(&self, state: &mut State, comparison: Comparison, value: bool) -> bool {
        let Comparison { op, lhs, rhs, signed, negated } = comparison;
        self.refine_compare(state, op, lhs, rhs, signed, value != negated)
    }

    fn refine_compare(
        &self,
        state: &mut State,
        op: BinOp,
        lhs: Term,
        rhs: Term,
        signed: bool,
        outcome: bool,
    ) -> bool {
        let (Some(a), Some(b)) = (self.term_value(state, lhs), self.term_value(state, rhs)) else {
            return true;
        };
        match compare(op, a, b, signed, &state.facts) {
            Some(known) if known != outcome => return false,
            _ => {}
        }
        let Some((a, b)) = refine(op, a, b, outcome, signed) else {
            return false;
        };
        let local = |term: Term| match term {
            Term::Local(local, _) => Some(local),
            Term::Value(_) => None,
        };
        // `source & mask` against zero reads the bits of `source` the way
        // `BPF_JSET` reads them.
        let zero = |term: Term| self.term_value(state, term).and_then(Scalar::known) == Some(0);
        let masked = match (lhs, rhs) {
            (Term::Local(masked, _), other) | (other, Term::Local(masked, _))
                if matches!(op, BinOp::Eq | BinOp::Ne) && zero(other) =>
            {
                match state.condition(masked) {
                    Some(Condition::Masked { source, mask }) => Some((source, mask)),
                    _ => None,
                }
            }
            _ => None,
        };
        state.narrow(local(lhs), a);
        state.narrow(local(rhs), b);
        if let Some(fact) = order(op, a, b, signed, outcome) {
            state.order(fact);
        }
        // A comparison with a constant leaves the other side within an
        // interval of its order.
        let flipped = match op {
            BinOp::Lt => Some(BinOp::Gt),
            BinOp::Le => Some(BinOp::Ge),
            BinOp::Gt => Some(BinOp::Lt),
            BinOp::Ge => Some(BinOp::Le),
            BinOp::Eq | BinOp::Ne => Some(op),
            _ => None,
        };
        let sides = match (a.known(), b.known()) {
            (None, Some(constant)) => Some((a, op, constant)),
            (Some(constant), None) => flipped.map(|op| (b, op, constant)),
            _ => None,
        };
        if let Some((value, op, constant)) = sides
            && let Some((low, high)) = interval(op, outcome, value.bits, signed, constant)
        {
            state.bound_within(value, signed, low, high);
        }
        match masked {
            Some((source, mask)) => self.jset(state, source, mask, (op == BinOp::Ne) == outcome),
            None => true,
        }
    }

    /// Narrows `source` on the edge where `source & mask` is nonzero
    /// (`BPF_JSET`) or zero, and answers whether that edge stays feasible.
    fn jset(&self, state: &mut State, source: Term, mask: u64, nonzero: bool) -> bool {
        let Some(scalar) = self.term_value(state, source) else {
            return true;
        };
        let reg = scalar.register().jset(mask, nonzero, scalar.bits <= 32);
        if reg.violation() {
            return false;
        }
        let Some(narrowed) = scalar.narrowed(reg) else {
            return false;
        };
        let local = match source {
            Term::Local(local, _) => Some(local),
            Term::Value(_) => None,
        };
        state.narrow(local, narrowed);
        true
    }

    /// The state with each anonymous scalar or nullable register argument
    /// named by its argument slot, a site past the statements of the block.
    /// The value passed by copy and the caller's current value share that
    /// identity through the call's return and ordinary alias effects.
    fn name_arguments(
        &self,
        state: &State,
        args: &[rustc_span::Spanned<Operand<'tcx>>],
        location: Location,
    ) -> Option<State> {
        let mut named: Option<State> = None;
        for (index, argument) in args.iter().enumerate() {
            let (Operand::Copy(place) | Operand::Move(place)) = &argument.node else {
                continue;
            };
            let Some(local) = place.as_local() else {
                continue;
            };
            let held = &named.as_ref().unwrap_or(state).locals[local.as_usize()];
            let scalar = matches!(held, Value::Scalar(value) if value.id == 0 && value.known().is_none());
            if !scalar && !held.holds_unnamed_null() {
                continue;
            }
            let slot = Location {
                block: location.block,
                statement_index: location.statement_index + 1 + index,
            };
            let id = site(slot, 0);
            let next = named.get_or_insert_with(|| state.clone());
            next.release(id);
            let value = match &next.locals[local.as_usize()] {
                Value::Scalar(value) if scalar => Value::Scalar(value.with_id(id + 1)),
                value => value.named_nulls(id, &mut 0),
            };
            next.locals.set(local.as_usize(), value);
        }
        named
    }

    fn terminator(&self, state: &State, location: Location) -> Vec<(BasicBlock, State)> {
        let terminator = self.body.basic_blocks[location.block].terminator();
        let mut prepared;
        let state = if !self.fresh.get()
            && matches!(terminator.kind, TerminatorKind::Call { .. } | TerminatorKind::Drop { .. })
        {
            prepared = state.clone();
            self.enter_site(&mut prepared, location);
            &prepared
        } else { state };
        let mut edges = Vec::new();
        match &terminator.kind {
            TerminatorKind::Goto { target, .. } => edges.push((*target, state.clone())),
            TerminatorKind::SwitchInt { discr, targets } => {
                let mut listed = Vec::new();
                for (value, target) in targets.iter() {
                    listed.push(value);
                    let mut next = state.clone();
                    if self.refine_operand(&mut next, discr, value) {
                        edges.push((target, next));
                    }
                }
                let mut next = state.clone();
                if self.refine_otherwise(&mut next, discr, &listed) {
                    edges.push((targets.otherwise(), next));
                }
            }
            TerminatorKind::Assert { cond, expected, target, .. } => {
                let mut next = state.clone();
                if self.refine_operand(&mut next, cond, u128::from(*expected)) {
                    edges.push((*target, next));
                }
            }
            TerminatorKind::Call { func, args, destination, target, .. } => {
                let Some(target) = target else {
                    return edges;
                };
                if let Some(answer) = super::instructions::interpreted(
                    self.tcx, self.body, func, args,
                    |value| monomorphize(self.tcx, self.instance, value),
                ) {
                    let mut next = state.clone();
                    self.written.borrow_mut().clear();
                    self.write(&mut next, *destination, Value::Scalar(Scalar::constant(64, answer)), location);
                    edges.push((*target, next));
                    return edges;
                }
                // A comparison method of two integers through references
                // (`a < b` of a generic body, `PartialOrd::lt(&a, &b)`) compares
                // the two values the references name the way a `JMP` compares
                // two registers: the answer records the comparison, and the
                // branch on it narrows both (`reg_set_min_max`).
                if let Some((op, signed, places)) = self.compared(func, args, location) {
                    let mut next = state.clone();
                    self.fill_places(&mut next, places, location);
                    if let (Some(lhs), Some(rhs)) = (
                        self.read(&next, places[0], location).scalar(),
                        self.read(&next, places[1], location).scalar(),
                    ) && lhs.bits == rhs.bits
                    {
                        let known = compare(op, lhs, rhs, signed, &next.facts);
                        let value =
                            known.map_or(Scalar::top(1), |known| Scalar::constant(1, known as u64));
                        self.write(&mut next, *destination, Value::Scalar(value), location);
                        if destination.projection.is_empty() {
                            next.record(
                                destination.local,
                                Condition::Compare(Comparison {
                                    op,
                                    lhs: Term::Value(lhs),
                                    rhs: Term::Value(rhs),
                                    signed,
                                    negated: false,
                                }),
                            );
                        }
                        edges.push((*target, next));
                        return edges;
                    }
                }
                // A scalar or nullable register passed by copy keeps the
                // current caller value's identity in the returned value.
                // An anonymous local takes the separate identity of its
                // argument slot, released on each repeated visit.
                let named;
                let state = match self.name_arguments(state, args, location) {
                    Some(state) => {
                        named = state;
                        &named
                    }
                    None => state,
                };
                let atomic = super::named_callee(self.tcx, self.instance, self.body, func)
                    .and_then(|(definition, _)| self.tcx.intrinsic(definition))
                    .is_some_and(|intrinsic| matches!(intrinsic.name.as_str(),
                        "atomic_load" | "atomic_store" | "atomic_xchg" | "atomic_cxchg" | "atomic_cxchgweak"
                        | "atomic_xadd" | "atomic_xsub" | "atomic_and" | "atomic_nand" | "atomic_or" | "atomic_xor"
                        | "atomic_max" | "atomic_min" | "atomic_umax" | "atomic_umin"));
                let values: Vec<Value> = args
                    .iter()
                    .map(|argument| {
                        let value = self.operand(state, &argument.node, location);
                        // Atomic intrinsics consume the current caller slot
                        // and retain no pointer beyond this operation. The
                        // alias-aware clobber/writeback below owns its update.
                        if atomic && matches!(value, Value::Slot(_)) { value }
                        else { self.passed_value(state, value, &argument.node) }
                    })
                    .collect();
                let Some(answer) = self.call(func, &values, &state.facts, Some(location.block)) else {
                    return edges;
                };
                let written = self.written.take();
                let mut next = state.clone();
                // A function with a body of the program stores registers; a
                // helper, a kfunc and an intrinsic write bytes.
                let spilled = super::named_callee(self.tcx, self.instance, self.body, func)
                    .is_some_and(|(def_id, _)| {
                        !self.tcx.is_foreign_item(def_id) && self.tcx.intrinsic(def_id).is_none()
                    });
                self.clobber_reached(&mut next, args, spilled, location.block);
                // `check_ptr_to_btf_access` of the direct member load the
                // source spells (`btf_member`), whose probe load fills the
                // register of the load: the member of a pointer to a kernel
                // struct, read through a BTF register the kernel holds with no
                // flag of trust, answers the BTF register of that struct with
                // no flag (`mark_btf_ld_reg`, `clear_trusted_flags`), which the
                // kernel holds non-null.
                if let Some(value) = self.member_register(state, terminator, args, location) {
                    // The register is the frame slot the first argument
                    // alone reaches.
                    let first = self.reach.arguments(&args[..1]);
                    let others = self.reach.arguments(&args[1..]);
                    let words: Vec<Local> = self
                        .borrowed
                        .iter()
                        .copied()
                        .filter(|local| {
                            self.reach.reaches(self.reach.slot(*local), &first)
                                && !self.reach.reaches(self.reach.slot(*local), &others)
                        })
                        .collect();
                    if let [word] = words[..] {
                        next.forget_conditions(word);
                        next.locals.set(word.as_usize(), value);
                    }
                }
                // `save_register_state` into a frame below the callee: the slot
                // of this body an argument names (`Value::Frame`), or the slot
                // of the caller a reference argument names (`Value::Slot`),
                // holds past the call what the callee left there, where that
                // argument alone reaches the slot.
                if written.len() == args.len() {
                    for (index, slot) in written.iter().enumerate() {
                        let Some(Value::Slot(held)) = slot else {
                            continue;
                        };
                        let others: Vec<_> = args
                            .iter()
                            .enumerate()
                            .filter(|(other, _)| *other != index)
                            .map(|(_, argument)| argument.clone())
                            .collect();
                        let roots = self.reach.arguments(&others);
                        // A supported atomic intrinsic accesses its first
                        // pointer alone. Its completed write describes that
                        // same slot even when the raw pointer's alias class
                        // is open. All other aliases keep the clobber above.
                        // Ordinary calls retain the disjoint-argument rule.
                        let atomic_slot = atomic && index == 0;
                        match self.operand(state, &args[index].node, location) {
                            Value::Frame(local)
                                if atomic_slot || !self.reach.reaches(self.reach.slot(local), &roots) =>
                            {
                                next.forget_conditions(local);
                                next.locals.set(local.as_usize(), (**held).clone());
                            }
                            Value::Slot(_) => {
                                let Some(local) =
                                    args[index].node.place().and_then(|place| place.as_local())
                                else {
                                    continue;
                                };
                                if !atomic_slot && self.reach.reaches(self.reach.value(local), &roots) {
                                    continue;
                                }
                                next.forget_conditions(local);
                                next.locals.set(local.as_usize(), Value::Slot(held.clone()));
                            }
                            _ => {}
                        }
                    }
                }
                let ty = self.monomorphize(destination.ty(&self.body.local_decls, self.tcx).ty);
                let memory = self.memory_scalar(&next, location).or_else(||
                    self.memory.call_value(location.block)
                    .and_then(|value| self.integer_bits(ty).map(|(bits, _)| Value::Scalar(Scalar::constant(bits, value))))
                );
                let answer = match memory {
                    Some(memory) => answer.with_memory(memory),
                    None => answer,
                };
                let answer = if matches!(answer, Value::Top) { self.top_of(ty, 0) } else { answer };
                if answer.holds_pointer() {
                    self.pointers.set(true);
                }
                self.write(&mut next, *destination, answer, location);
                // A call that answers the value of an argument (a branch
                // weight, `identity`) carries the condition of that value.
                if destination.projection.is_empty()
                    && let Some(answer) = next.locals[destination.local.as_usize()].scalar()
                    && answer.id != 0
                    && let Some(condition) =
                        args.iter().zip(&values).find_map(|(argument, value)| {
                            let (Operand::Copy(place) | Operand::Move(place)) = &argument.node
                            else {
                                return None;
                            };
                            let held = value.scalar()?;
                            (place.projection.is_empty()
                                && held.id == answer.id
                                && held.offset == answer.offset)
                                .then(|| next.condition(place.local))
                                .flatten()
                        })
                    && !condition.reads(destination.local)
                {
                    next.record(destination.local, condition);
                }
                // `is_null` of a BTF register a local holds answers the null
                // check `if r == 0` on that register (`check_cond_jmp_op`,
                // `mark_ptr_or_null_regs`).
                if destination.projection.is_empty()
                    && let Some((def_id, _)) = func.const_fn_def()
                    && (self.tcx.is_diagnostic_item(sym::ptr_const_is_null, def_id)
                        || self.tcx.is_diagnostic_item(sym::ptr_is_null, def_id))
                    && let [pointer] = &**args
                    && let Some(pointer) = pointer.node.place().and_then(|place| place.as_local())
                    && pointer != destination.local
                    && matches!(
                        next.locals[pointer.as_usize()],
                        Value::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. }))
                    )
                {
                    next.record(destination.local, Condition::Null { pointer, negated: false });
                }
                edges.push((*target, next));
            }
            TerminatorKind::Drop { place, target, .. } => {
                let mut next = state.clone();
                if monomorphize(self.tcx, self.instance, place.ty(&self.body.local_decls, self.tcx).ty)
                    .needs_drop(self.tcx, ty::TypingEnv::fully_monomorphized())
                {
                    self.clobber_borrowed(&mut next);
                    self.write(&mut next, *place, Value::Top, location);
                }
                edges.push((*target, next));
            }
            TerminatorKind::InlineAsm { targets, .. } => {
                let mut next = state.clone();
                self.clobber_borrowed(&mut next);
                for target in targets.iter() {
                    edges.push((*target, next.clone()));
                }
            }
            TerminatorKind::FalseEdge { real_target, imaginary_target } => {
                edges.push((*real_target, state.clone()));
                edges.push((*imaginary_target, state.clone()));
            }
            TerminatorKind::FalseUnwind { real_target, .. } => {
                edges.push((*real_target, state.clone()))
            }
            TerminatorKind::Yield { resume, .. } => {
                let mut next = state.clone();
                self.clobber_borrowed(&mut next);
                edges.push((*resume, next));
            }
            TerminatorKind::Return
            | TerminatorKind::TailCall { .. }
            | TerminatorKind::Unreachable
            | TerminatorKind::UnwindResume
            | TerminatorKind::UnwindTerminate(_)
            | TerminatorKind::CoroutineDrop => {}
        }
        if matches!(terminator.kind, TerminatorKind::SwitchInt { .. })
            && let Some(targets) = self.memory.switch_targets(location.block)
        {
            // The completed memory walk retains every incoming path and
            // every finite scalar alternative of this switch.
            edges.retain(|(target, _)| targets.contains(target));
        }
        edges
    }

    /// The comparison a call of `PartialOrd::lt`, `le`, `gt`, `ge` or
    /// `PartialEq::eq`, `ne` on an integer type spells, its signedness and
    /// the two places its reference arguments name, each borrowed in the
    /// block of the call: the integer implementations compare `*self` with
    /// `*other`.
    fn compared(
        &self,
        func: &Operand<'tcx>,
        args: &[rustc_span::Spanned<Operand<'tcx>>],
        location: Location,
    ) -> Option<(BinOp, bool, [Place<'tcx>; 2])> {
        let tcx = self.tcx;
        let (def_id, generic_args) = func.const_fn_def()?;
        let (_, op) = [
            (sym::cmp_partialord_lt, BinOp::Lt),
            (sym::cmp_partialord_le, BinOp::Le),
            (sym::cmp_partialord_gt, BinOp::Gt),
            (sym::cmp_partialord_ge, BinOp::Ge),
            (sym::cmp_partialeq_eq, BinOp::Eq),
            (sym::cmp_partialeq_ne, BinOp::Ne),
        ]
        .into_iter()
        .find(|(item, _)| tcx.is_diagnostic_item(*item, def_id))?;
        let generic_args = monomorphize(tcx, self.instance, generic_args);
        let compared = generic_args.type_at(0);
        if generic_args.types().any(|ty| ty != compared) {
            return None;
        }
        let (_, signed) = self.integer_bits(compared)?;
        let data = &self.body.basic_blocks[location.block];
        let borrowed = |argument: &rustc_span::Spanned<Operand<'tcx>>| {
            let (Operand::Copy(reference) | Operand::Move(reference)) = &argument.node else {
                return None;
            };
            if !reference.projection.is_empty() {
                return None;
            }
            match super::last_assignment(data, data.statements.len(), reference.local)? {
                (_, super::Definition::Statement(Rvalue::Ref(_, BorrowKind::Shared, place))) => {
                    Some(*place)
                }
                _ => None,
            }
        };
        let [lhs, rhs] = args else { return None };
        Some((op, signed, [borrowed(lhs)?, borrowed(rhs)?]))
    }

    /// The value a call returns, or `None` when the callee returns on zero
    /// paths under these arguments.
    /// `BPF_LSH`, `BPF_RSH` and `BPF_ARSH` by a register, the shift
    /// `wrapping_shl` and `wrapping_shr` spell: the kernel computes the shift
    /// where the register holds one constant below the width of the
    /// instruction (`is_safe_to_compute_dst_reg_range`) and reads every
    /// other shift as an unknown scalar.
    fn register_shift(&self, def_id: DefId, values: &[Value]) -> Option<Value> {
        let tcx = self.tcx;
        if tcx.crate_name(def_id.krate) != sym::core || tcx.trait_of_assoc(def_id).is_some() {
            return None;
        }
        let left = match tcx.item_name(def_id).as_str() {
            "wrapping_shl" => true,
            "wrapping_shr" => false,
            _ => return None,
        };
        let input = *tcx.fn_sig(def_id).skip_binder().inputs().skip_binder().first()?;
        let (bits, signed) = self.integer_bits(input)?;
        let [Value::Scalar(value), Value::Scalar(amount)] = values else {
            return Some(Value::Scalar(Scalar::top(bits)));
        };
        let op = match (left, signed) {
            (true, _) => Alu::Lsh,
            (false, false) => Alu::Rsh,
            (false, true) => Alu::Arsh,
        };
        Some(Value::Scalar(match amount.known() {
            Some(amount) if amount < u64::from(bits) => value.shift(op, Some(amount)),
            _ => Scalar::top(bits),
        }))
    }

    fn call(&self, func: &Operand<'tcx>, values: &[Value], facts: &[Fact], block: Option<BasicBlock>) -> Option<Value> {
        self.written.borrow_mut().clear();
        let tcx = self.tcx;
        let Some((def_id, generic_args)) = super::named_callee(tcx, self.instance, self.body, func)
        else {
            return Some(Value::Top);
        };
        let generic_args = monomorphize(tcx, self.instance, generic_args);
        if super::instructions::is_alu(tcx, def_id) {
            let Some((opcode, immediate)) = super::instructions::alu_encoding(tcx, generic_args)
                .filter(|&(opcode, immediate)| super::instructions::supported_alu(opcode, immediate))
            else {
                return Some(Value::Scalar(Scalar::top(64)));
            };
            let bits = if opcode & 7 == 7 { 64 } else { 32 };
            let left = values.first().and_then(Value::scalar)
                .map_or_else(|| Scalar::top(bits), |value| value.cast(bits, false));
            let source = if opcode & 8 != 0 {
                values.get(1).and_then(Value::scalar).unwrap_or_else(|| Scalar::top(64))
            } else {
                Scalar::constant(64, immediate as i64 as u64)
            };
            let right = source.cast(bits, false);
            if self.context.runtime_alu
                && let Some(value) = left.known().zip(source.known())
                    .and_then(|(left, right)| super::instructions::alu_value(opcode, immediate, left, right))
            {
                return Some(Value::Scalar(Scalar::constant(64, value)));
            }
            let value = match opcode & 0xf0 {
                0x00 => left.alu(Alu::Add, right),
                0x10 => left.alu(Alu::Sub, right),
                0x20 => left.alu(Alu::Mul, right),
                0x40 => left.alu(Alu::Or, right),
                0x50 => left.alu(Alu::And, right),
                0x60 | 0x70 | 0xc0 => {
                    let amount = if self.context.runtime_alu {
                        source.known().map(|amount| amount & u64::from(bits - 1))
                    } else {
                        source.known().filter(|&amount| amount < u64::from(bits))
                    };
                    let Some(amount) = amount else {
                        // Linux opens the destination register before its
                        // ordinary ALU32 zero extension on this path.
                        return Some(Value::Scalar(if self.context.runtime_alu {
                            Scalar::top(bits).cast(64, false)
                        } else { Scalar::top(64) }));
                    };
                    let operation = match opcode & 0xf0 {
                        0x60 => Alu::Lsh,
                        0x70 => Alu::Rsh,
                        _ => Alu::Arsh,
                    };
                    left.shift(operation, Some(amount))
                }
                0x80 => left.negate(),
                0xa0 => left.alu(Alu::Xor, right),
                0xb0 => right,
                // Linux's scalar transfer retains an open register for DIV/MOD.
                _ => return Some(Value::Scalar(if self.context.runtime_alu {
                    Scalar::top(bits).cast(64, false)
                } else { Scalar::top(64) })),
            };
            return Some(Value::Scalar(value.cast(64, false)));
        }
        if super::instructions::is_execute(tcx, def_id) {
            // The instruction pass reads the immutable program separately.
            // The portable machine returns a scalar and writes its own stack.
            return Some(Value::Scalar(Scalar::top(64)));
        }
        if branch_weight(tcx, def_id) {
            // A branch weight: the condition it weighs, unchanged.
            return Some(values.first().cloned().unwrap_or(Value::Top));
        }
        if tcx.is_intrinsic(def_id, sym::is_val_statically_known) {
            return Some(Value::Scalar(Scalar::top(1)));
        }
        if tcx.is_intrinsic(def_id, sym::saturating_add)
            || tcx.is_intrinsic(def_id, sym::saturating_sub)
        {
            let ty = generic_args.types().next()?;
            let (bits, signed) = self.integer_bits(ty)?;
            let [Value::Scalar(lhs), Value::Scalar(rhs)] = values else { return Some(Value::Top); };
            if lhs.bits != bits || rhs.bits != bits { return Some(Value::Top); }
            let add = tcx.is_intrinsic(def_id, sym::saturating_add);
            let result = if signed {
                let clamp = |value: i128| value.clamp(i128::from(signed_min(bits)),
                    i128::from(signed_max(bits))) as i64;
                let (low, high) = if add {
                    (i128::from(lhs.smin()) + i128::from(rhs.smin()),
                     i128::from(lhs.smax()) + i128::from(rhs.smax()))
                } else {
                    (i128::from(lhs.smin()) - i128::from(rhs.smax()),
                     i128::from(lhs.smax()) - i128::from(rhs.smin()))
                };
                Scalar::srange(bits, clamp(low), clamp(high))
            } else if add {
                Scalar::urange(bits, lhs.umin().saturating_add(rhs.umin()).min(full(bits)),
                    lhs.umax().saturating_add(rhs.umax()).min(full(bits)))
            } else {
                Scalar::urange(bits, lhs.umin().saturating_sub(rhs.umax()),
                    lhs.umax().saturating_sub(rhs.umin()))
            };
            return Some(Value::Scalar(result));
        }
        // Atomic integer operations read the original slot value and leave
        // their actual arithmetic result there. Slots supplied by an open
        // caller retain open scalar bounds; a local initialized slot carries
        // the value established by its dominating stores.
        if let Some(intrinsic) = tcx.intrinsic(def_id)
            && matches!(
                intrinsic.name.as_str(),
                "atomic_xadd"
                    | "atomic_xsub"
                    | "atomic_and"
                    | "atomic_nand"
                    | "atomic_or"
                    | "atomic_xor"
                    | "atomic_xchg"
                    | "atomic_max"
                    | "atomic_min"
                    | "atomic_umax"
                    | "atomic_umin"
                    | "atomic_load"
                    | "atomic_store"
                    | "atomic_cxchg"
                    | "atomic_cxchgweak"
            )
            && let Some(Value::Slot(held)) = values.first()
            && let Some(held) = held.scalar()
            && let Some(ty) = generic_args.types().next()
            && let Some((bits, _)) = self.integer_bits(ty)
            && held.bits == bits
        {
            // Argument identities already use this invocation's mapping.
            // Returning or storing the current scalar preserves that mapping;
            // changed arithmetic and alias clobbers assign their own values.
            let other = values.get(1).and_then(Value::scalar).filter(|value| value.bits == bits)
                .unwrap_or_else(|| Scalar::top(bits));
            let mut answer = Value::Scalar(held);
            let updated = match intrinsic.name.as_str() {
                "atomic_xadd" => held.alu(Alu::Add, other),
                "atomic_xsub" => held.alu(Alu::Sub, other),
                "atomic_and" => held.alu(Alu::And, other),
                "atomic_nand" => held.alu(Alu::And, other).not(),
                "atomic_or" => held.alu(Alu::Or, other),
                "atomic_xor" => held.alu(Alu::Xor, other),
                "atomic_xchg" => other,
                "atomic_load" => held,
                "atomic_store" => {
                    answer = Value::Fields(Rc::from([]));
                    other
                }
                "atomic_cxchg" | "atomic_cxchgweak" => {
                    let replacement = values.get(2).and_then(Value::scalar)
                        .filter(|value| value.bits == bits)
                        .unwrap_or_else(|| Scalar::top(bits));
                    let equal = held.equal(other);
                    let success = match (equal, intrinsic.name.as_str()) {
                        (Some(false), _) => Some(false),
                        (Some(true), "atomic_cxchg") => Some(true),
                        _ => None,
                    };
                    answer = Value::Fields(Rc::from([
                        Value::Scalar(held),
                        Value::Scalar(success.map_or_else(
                            || Scalar::top(1), |value| Scalar::constant(1, u64::from(value)),
                        )),
                    ]));
                    match success {
                        Some(true) => replacement,
                        Some(false) => held,
                        None => Value::Scalar(held).join(&Value::Scalar(replacement), false)
                            .scalar().unwrap_or_else(|| Scalar::top(bits)),
                    }
                }
                operation => held.known().zip(other.known()).map_or_else(
                    || Scalar::top(bits),
                    |(a, b)| {
                        let value = match operation {
                            "atomic_umax" => a.max(b),
                            "atomic_umin" => a.min(b),
                            "atomic_max" => sign_extend(bits, a).max(sign_extend(bits, b)) as u64,
                            "atomic_min" => sign_extend(bits, a).min(sign_extend(bits, b)) as u64,
                            _ => return Scalar::top(bits),
                        };
                        Scalar::constant(bits, value & full(bits))
                    },
                ),
            };
            let mut written = vec![None; values.len()];
            written[0] = Some(Value::Slot(Rc::new(Value::Scalar(updated))));
            *self.written.borrow_mut() = written;
            return Some(answer);
        }
        if let Some(intrinsic) = tcx.intrinsic(def_id)
            && matches!(intrinsic.name.as_str(), "integer_min" | "integer_max")
            && let Some((bits, signed)) = self.integer_bits(generic_args.type_at(0))
            && let [left, right] = values
        {
            if left.holds_pointer() || right.holds_pointer() {
                return Some(Value::Pointer(false, None));
            }
            let left = left.scalar().unwrap_or_else(|| Scalar::top(bits));
            let right = right.scalar().unwrap_or_else(|| Scalar::top(bits));
            let minimum = intrinsic.name.as_str() == "integer_min";
            let result = if left.equal(right) == Some(true) { left }
                else if signed {
                    Scalar::srange(bits,
                        if minimum { left.smin().min(right.smin()) } else { left.smin().max(right.smin()) },
                        if minimum { left.smax().min(right.smax()) } else { left.smax().max(right.smax()) })
                } else {
                    Scalar::urange(bits,
                        if minimum { left.umin().min(right.umin()) } else { left.umin().max(right.umin()) },
                        if minimum { left.umax().min(right.umax()) } else { left.umax().max(right.umax()) })
                };
            return Some(Value::Scalar(result));
        }
        if tcx.is_intrinsic(def_id, sym::bswap) {
            // `BPF_END`: a byte swap of the whole value.
            return Some(match values {
                [Value::Scalar(scalar)] => Value::Scalar(scalar.swap_bytes()),
                _ => Value::Top,
            });
        }
        if let Some(value) = self.register_shift(def_id, values) {
            return Some(value);
        }
        // `check_ptr_to_btf_access` of the direct member load a call of
        // `btf_member` spells, read at the call: the register the kernel
        // types by the member.
        if let Some(value) = self.member_call(def_id, generic_args, values) {
            return Some(value);
        }
        // The guard of instructions no edge reaches answers false: no path
        // enters the block it guards.
        if super::kernel::is_unreachable_instruction(tcx, def_id) {
            return Some(Value::Scalar(Scalar::constant(1, 0)));
        }
        if (tcx.is_intrinsic(def_id, sym::arith_offset) || tcx.is_intrinsic(def_id, sym::offset))
            && let [Value::Relative(address), count] = values
        {
            return Some(self.moved_offset(address.offset, Some(generic_args.type_at(0)), count.scalar())
                .map_or(Value::Top, |offset| Value::Relative(Relative { offset,
                    linear: address.linear && count.scalar().and_then(Scalar::known) == Some(0),
                    ..*address })));
        }
        // A pointer into a static moved by a count of elements
        // (`wrapping_offset`).
        if tcx.is_intrinsic(def_id, sym::arith_offset)
            && let [Value::Address(static_id, offset), count] = values
        {
            return Some(self.moved_address(
                *static_id,
                *offset,
                Some(generic_args.type_at(0)),
                count.scalar(),
            ));
        }
        // A BTF register moved by the known count zero is the register
        // itself: the step adds nothing, and the program holds the copy the
        // compiler folds it into (`&ptr->first_member`, a C cast of the
        // pointer), with zero instructions for the kernel to read.
        if tcx.is_intrinsic(def_id, sym::arith_offset)
            && let [
                register @ Value::Pointer(_, Some(super::kernel::RegisterType::BtfId { .. })),
                count,
            ] = values
            && count.scalar().and_then(Scalar::known) == Some(0)
        {
            return Some(register.clone());
        }
        // `adjust_ptr_min_max_vals` of `PTR_TO_BTF_ID`: a BTF register the
        // program holds non-null, moved by a count of elements, names a
        // member of its object at an offset the walk leaves open, its trust
        // and its kernel struct apart.
        if tcx.is_intrinsic(def_id, sym::arith_offset)
            && let [
                Value::Pointer(
                    flag,
                    Some(super::kernel::RegisterType::BtfId { nullable: false, .. }),
                ),
                _,
            ] = values
        {
            return Some(Value::Pointer(
                *flag,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: false,
                    trusted: false,
                    object: None,
                    moved: true,
                    id: 0,
                }),
            ));
        }
        // A pointer into the context moved by a count of elements.
        if tcx.is_intrinsic(def_id, sym::arith_offset)
            && let [Value::Context(context, offset), count] = values
        {
            return Some(
                self.moved_offset(*offset, Some(generic_args.type_at(0)), count.scalar())
                    .map_or(Value::Top, |moved| Value::Context(*context, moved)),
            );
        }
        // The layout of a sized type answers `size_of_val` and `align_of_val`,
        // a constant the compiler folds into the program, and a slice answers
        // the layout of its element, its size times the length its pointer
        // carries.
        if (tcx.is_intrinsic(def_id, sym::size_of_val)
            || tcx.is_intrinsic(def_id, sym::align_of_val))
            && let Some(ty) = generic_args.types().next()
            && let Some((bits, _)) = self.integer_bits(tcx.types.usize)
        {
            let size = tcx.is_intrinsic(def_id, sym::size_of_val);
            if ty.is_sized(tcx, ty::TypingEnv::fully_monomorphized())
                && let Some(layout) = super::memory_layout(tcx, ty)
            {
                let value = if size { layout.bytes } else { layout.align };
                return Some(Value::Scalar(Scalar::constant(bits, value)));
            }
            let element = match ty.kind() {
                ty::Slice(element) => Some(*element),
                ty::Str => Some(tcx.types.u8),
                _ => None,
            };
            if let Some(layout) = element.and_then(|element| super::memory_layout(tcx, element)) {
                return Some(Value::Scalar(match (size, values.first()) {
                    (false, _) => Scalar::constant(bits, layout.align),
                    (true, Some(Value::Slice(length, _))) if length.bits == bits => {
                        length.alu(Alu::Mul, Scalar::constant(bits, layout.bytes)).with_id(0)
                    }
                    (true, _) => Scalar::top(bits),
                }));
            }
        }
        // A load or an atomic through an arena pointer of fewer than 8 bytes
        // answers the bytes zero-extended into the register
        // (`coerce_reg_to_size`).
        if let Some(super::kernel::Helper::Arena(access)) = super::kernel::helper(tcx, def_id)
            && access.answers()
            && let Some(width) = values.get(1).and_then(|width| width.scalar()?.known())
            && access.takes(width)
            && width < 8
        {
            return Some(Value::Scalar(Scalar::urange(64, 0, full(8 * width as u32))));
        }
        // `do_refine_retval_range`: a helper that writes a string or a stack
        // trace into the memory of its size argument answers a count from
        // `-MAX_ERRNO` up to the largest value that argument holds
        // (`msize_max_value`), read signed on 64 and on 32 bits.
        if let Some(super::kernel::Helper::Kernel(_, _, prototype)) =
            super::kernel::helper(tcx, def_id)
            && prototype.answer == super::kernel::Answer::Sized
            && let Some(size) = prototype.arguments.iter().position(|argument| {
                matches!(
                    argument,
                    super::kernel::Argument::Size | super::kernel::Argument::SizeOrZero
                )
            })
            && let Some(largest) = values.get(size).and_then(Value::scalar)
            && let Ok(largest) = i32::try_from(largest.umax())
            && self
                .integer_bits(tcx.fn_sig(def_id).skip_binder().skip_binder().output())
                .is_some_and(|(bits, _)| bits == 64)
        {
            return Some(Value::Scalar(Scalar::signed_range(64, -MAX_ERRNO, i64::from(largest))));
        }
        // `RET_PTR_TO_SOCKET_OR_NULL` and `RET_PTR_TO_TCP_SOCK_OR_NULL`: a
        // socket helper answers the register type the kernel gives the
        // socket.
        if let Some(super::kernel::Helper::Kernel(_, _, prototype)) =
            super::kernel::helper(tcx, def_id)
            && let super::kernel::Answer::Socket(sock) = prototype.answer
        {
            return Some(Value::Pointer(true, Some(super::kernel::RegisterType::Socket(sock))));
        }
        // `RET_PTR_TO_BTF_ID_OR_NULL`: a helper answers null or the object of
        // the kernel struct of its `ret_btf_id`, `PTR_MAYBE_NULL` outside
        // `PTR_TRUSTED` (`check_helper_call`, `regs[BPF_REG_0].type =
        // PTR_TO_BTF_ID | ret_flag`).
        if let Some(super::kernel::Helper::Kernel(_, _, prototype)) =
            super::kernel::helper(tcx, def_id)
            && let super::kernel::Answer::Btf(object) = prototype.answer
        {
            return Some(Value::Pointer(
                true,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: true,
                    trusted: false,
                    object: Some(Symbol::intern(object)),
                    moved: false,
                    id: 0,
                }),
            ));
        }
        // `RET_PTR_TO_BTF_ID`: a helper answers the object of the kernel
        // struct of its `ret_btf_id`, non-null, outside `PTR_TRUSTED`
        // (`regs[BPF_REG_0].type = PTR_TO_BTF_ID`).
        if let Some(super::kernel::Helper::Kernel(_, _, prototype)) =
            super::kernel::helper(tcx, def_id)
            && let super::kernel::Answer::BtfObject(object) = prototype.answer
        {
            return Some(Value::Pointer(
                true,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: false,
                    trusted: false,
                    object: Some(Symbol::intern(object)),
                    moved: false,
                    id: 0,
                }),
            ));
        }
        // `check_kfunc_call` of `bpf_rdonly_cast`: the BTF id the constant
        // argument holds names a struct, whose object the kernel answers
        // non-null and untrusted (`PTR_TO_BTF_ID | PTR_UNTRUSTED`), which the
        // program reads through probe loads alone and which every argument
        // check of a helper and a kfunc ends (`untrusted_ptr_`): the register
        // the walk holds apart from those checks, the way it holds a register
        // moved past the start of its object. The id zero names `void`, zero
        // bytes of read-only memory, which every load through the answer
        // leaves.
        if let Some(super::kernel::Helper::Kernel(_, _, prototype)) =
            super::kernel::helper(tcx, def_id)
            && prototype.answer == super::kernel::Answer::Cast
        {
            return Some(match values.get(1).and_then(Value::scalar).and_then(Scalar::known) {
                Some(id) if id != 0 => Value::Pointer(
                    true,
                    Some(super::kernel::RegisterType::BtfId {
                        nullable: false,
                        trusted: false,
                        object: None,
                        moved: true,
                        id: 0,
                    }),
                ),
                _ => Value::Top,
            });
        }
        // `RET_PTR_TO_BTF_ID_TRUSTED`: a helper whose declaration answers a
        // reference to a kernel struct answers the object of that struct,
        // non-null and trusted (`regs[BPF_REG_0].type = PTR_TO_BTF_ID |
        // PTR_TRUSTED`, `bpf_get_current_task_btf`).
        if let Some(super::kernel::Helper::Kernel(_, _, prototype)) =
            super::kernel::helper(tcx, def_id)
            && prototype.answer == super::kernel::Answer::Scalar
            && let ty::Ref(_, pointee, _) =
                *self.monomorphize(tcx.fn_sig(def_id).skip_binder().skip_binder().output()).kind()
            && let Some(object) = super::kernel::kernel_struct(tcx, pointee)
        {
            return Some(Value::Pointer(
                true,
                Some(super::kernel::RegisterType::BtfId {
                    nullable: false,
                    trusted: true,
                    object: Some(object),
                    moved: false,
                    id: 0,
                }),
            ));
        }
        // A pointer the program makes of an integer, moved by a count of
        // elements (`ptr.wrapping_add`, `ptr.add`): the scalar register the
        // kernel holds plus the bytes of the count, an addition of scalars
        // (`adjust_scalar_min_max_vals`).
        if (tcx.is_intrinsic(def_id, sym::arith_offset) || tcx.is_intrinsic(def_id, sym::offset))
            && let [Value::Scalar(base), count] = values
            && let Some(pointer) = generic_args.types().next()
        {
            let pointee = if tcx.is_intrinsic(def_id, sym::arith_offset) {
                Some(pointer)
            } else {
                pointer.builtin_deref(true)
            };
            return Some(
                self.moved_offset(*base, pointee, count.scalar()).map_or(Value::Top, Value::Scalar),
            );
        }
        if self.depth >= DEPTH || tcx.is_foreign_item(def_id) {
            return Some(Value::Top);
        }
        // An intrinsic whose fallback body states its semantics reads as that
        // body.
        let callee = match tcx.intrinsic(def_id) {
            Some(intrinsic) if intrinsic.must_be_overridden => return Some(Value::Top),
            Some(_) => Instance::new_raw(def_id, generic_args),
            None => {
                let Ok(Some(callee)) = Instance::try_resolve(
                    tcx,
                    ty::TypingEnv::fully_monomorphized(),
                    def_id,
                    generic_args,
                ) else {
                    return Some(Value::Top);
                };
                callee
            }
        };
        // `FnOnce::call_once` of a function item (`Trusted::as_ptr` handed to
        // `Option::map_or`) calls that function with the arguments its tuple
        // holds.
        if let ty::InstanceKind::Shim(ty::ShimKind::FnPtr(_, shim)) = callee.def
            && let ty::FnDef(item, item_args) = *shim.kind()
            && let Some(item_args) = item_args.no_bound_vars()
            && let [_, tuple] = values
        {
            let inputs = tcx.fn_sig(item).skip_binder().inputs().skip_binder().len();
            let untupled = match tuple {
                Value::Fields(fields) if fields.len() == inputs => fields.to_vec(),
                _ => vec![Value::Top; inputs],
            };
            let func = Operand::function_handle(tcx, item, item_args, self.body.span);
            let answer = self.call(&func, &untupled, facts, None);
            self.written.borrow_mut().clear();
            return answer;
        }
        // `FnOnce::call_once` of a closure (`|o| Trusted(o, PhantomData)` handed
        // to `Option::map`) runs the closure body on its captured environment
        // and the arguments its tuple holds, the environment first and then
        // each tuple field in order, the way the body takes them.
        let closure_arguments;
        let (callee, values, untupled) = match callee.def {
            ty::InstanceKind::Shim(ty::ShimKind::ClosureOnce { .. })
                if let ty::Closure(closure, closure_args) = *callee.args.type_at(0).kind()
                    && let [environment, tuple] = values =>
            {
                let inputs =
                    closure_args.as_closure().sig().skip_binder().inputs()[0].tuple_fields().len();
                let untupled = match tuple {
                    Value::Fields(fields) if fields.len() == inputs => fields.to_vec(),
                    _ => vec![Value::Top; inputs],
                };
                let mut passed = Vec::with_capacity(inputs + 1);
                passed.push(environment.clone());
                passed.extend(untupled);
                closure_arguments = passed;
                // The slots the closure body leaves name the parts of the
                // tuple the call hands over, apart from the arguments of the
                // call itself.
                (Instance::new_raw(closure, closure_args), closure_arguments.as_slice(), true)
            }
            _ => (callee, values, false),
        };
        let resolved = callee.def_id();
        let original_count = values.len();
        let mapping = if untupled {
            (0..values.len()).map(|argument| super::CallInput { argument, field: None }).collect()
        } else {
            let Some(mapping) = super::call_inputs(tcx, callee, def_id, values.len()) else { return Some(Value::Top); };
            mapping
        };
        let mapped = Arguments { values: values.to_vec(), facts: Vec::new() }.remap(&mapping);
        let values = mapped.values.as_slice();
        // A global function answers a scalar the caller reads as unknown
        // (`check_func_call`).
        if !matches!(callee.def, ty::InstanceKind::Item(_))
            || !tcx.is_mir_available(resolved)
            || super::kernel::is_global(tcx, resolved)
        {
            return Some(Value::Top);
        }
        let (arguments, ids) = passed(values, facts);
        // The answer names an argument by its number, and the call reads that
        // number as the identity of the caller it stands for.
        let caller = |answer: Option<Value>| {
            answer.map(|value| {
                value.relabel(&mut |id| {
                    usize::try_from(id)
                        .ok()
                        .and_then(|at| at.checked_sub(1))
                        .and_then(|at| ids.get(at).copied())
                        .unwrap_or(0)
                })
            })
        };
        // The frame slot of this body each argument names, as the callee
        // leaves it.
        let leaves = |written: &[Option<Value>]| -> Vec<Option<Value>> {
            if untupled {
                return Vec::new();
            }
            let mut result = vec![None; original_count];
            for (input, slot) in mapping.iter().zip(written) {
                if input.field.is_none() { result[input.argument] = caller(slot.clone()); }
            }
            result
        };
        let mut memory = if untupled { None } else { block.and_then(|block| self.memory.arguments(block)).map(|arguments| arguments.remap(&mapping)) };
        if let Some(memory) = &mut memory { memory.retain_used(&super::used_arguments(tcx.instance_mir(callee.def))); }
        let key = (callee, arguments.clone(), memory.clone());
        if let Some((answer, written)) = self.context.answers.borrow().get(&key) {
            *self.written.borrow_mut() = leaves(written);
            return caller(answer.clone());
        }
        if !self.context.visiting.borrow_mut().insert(resolved) {
            return Some(Value::Top);
        }
        let body = tcx.instance_mir(callee.def);
        let ranges =
            Ranges::analyze(tcx, callee, body, Some(&arguments), memory.as_ref(), self.context, self.depth + 1);
        let count = ids.len() as u64;
        // A callee that answers one of its arguments on every path (`likely`,
        // `unlikely`, `identity`) answers the value of the caller itself.
        let answer = match ranges.echo.filter(|_| ranges.complete) {
            Some(index) => arguments.values.get(index).cloned().or(Some(Value::Top)),
            // A reference to a local of the callee leaves with its frame, and
            // a frame slot the callee answers, which may name a local of the
            // caller, reads as unknown.
            None => ranges.returned().map(|value| {
                let value = value.without_frames();
                value
                    .without_slots()
                    .unwrap_or(value)
                    .relabel(&mut |id| if id <= count { id } else { 0 })
            }),
        };
        let written: Rc<[Option<Value>]> = ranges
            .written()
            .into_iter()
            .map(|slot| slot.map(|slot| slot.relabel(&mut |id| if id <= count { id } else { 0 })))
            .collect();
        self.context.visiting.borrow_mut().remove(&resolved);
        self.context.answers.borrow_mut().insert(key, (answer.clone(), written.clone()));
        *self.written.borrow_mut() = leaves(&written);
        caller(answer)
    }
}

/// The value of an arithmetic operation, or `None` for an operation the
/// domain leaves open.
fn arithmetic(op: BinOp, lhs: Scalar, rhs: Scalar, signed: bool) -> Option<Value> {
    if lhs.bits != rhs.bits
        && !matches!(op, BinOp::Shl | BinOp::ShlUnchecked | BinOp::Shr | BinOp::ShrUnchecked)
    {
        return None;
    }
    let value = match op {
        BinOp::Add | BinOp::AddUnchecked => lhs.alu(Alu::Add, rhs),
        BinOp::Sub | BinOp::SubUnchecked => lhs.alu(Alu::Sub, rhs),
        BinOp::Mul | BinOp::MulUnchecked => lhs.alu(Alu::Mul, rhs),
        BinOp::BitAnd => lhs.alu(Alu::And, rhs),
        BinOp::BitOr => lhs.alu(Alu::Or, rhs),
        BinOp::BitXor => lhs.alu(Alu::Xor, rhs),
        BinOp::Shl | BinOp::ShlUnchecked => lhs.shift(Alu::Lsh, rhs.known()),
        BinOp::Shr | BinOp::ShrUnchecked => {
            lhs.shift(if signed { Alu::Arsh } else { Alu::Rsh }, rhs.known())
        }
        BinOp::Div => lhs.alu(if signed { Alu::SignedDiv } else { Alu::Div }, rhs),
        BinOp::Rem => lhs.alu(if signed { Alu::SignedMod } else { Alu::Mod }, rhs),
        BinOp::AddWithOverflow | BinOp::SubWithOverflow | BinOp::MulWithOverflow => {
            let (result, overflow) = overflowing(op, lhs, rhs, signed, None, None);
            return Some(Value::Fields(
                vec![Value::Scalar(result), Value::Scalar(overflow)].into(),
            ));
        }
        BinOp::Cmp => {
            let less = compare(BinOp::Lt, lhs, rhs, signed, &[]);
            let greater = compare(BinOp::Gt, lhs, rhs, signed, &[]);
            let (low, high) = match (less, greater) {
                (Some(true), _) => (-1, -1),
                (_, Some(true)) => (1, 1),
                (Some(false), Some(false)) => (0, 0),
                (Some(false), None) => (0, 1),
                (None, Some(false)) => (-1, 0),
                (None, None) => (-1, 1),
            };
            Scalar::srange(8, low, high)
        }
        _ => return None,
    };
    Some(Value::Scalar(value))
}

/// The wrapped result of an overflowing operation and whether it overflows,
/// each operand read within the interval a comparison leaves it at, where
/// one does.
fn overflowing(
    op: BinOp,
    lhs: Scalar,
    rhs: Scalar,
    signed: bool,
    lhs_bound: Option<(i128, i128)>,
    rhs_bound: Option<(i128, i128)>,
) -> (Scalar, Scalar) {
    let bits = lhs.bits;
    let (lhs_min, lhs_max, rhs_min, rhs_max) = if signed {
        (lhs.smin() as i128, lhs.smax() as i128, rhs.smin() as i128, rhs.smax() as i128)
    } else {
        (lhs.umin() as i128, lhs.umax() as i128, rhs.umin() as i128, rhs.umax() as i128)
    };
    let within = |min: i128, max: i128, bound: Option<(i128, i128)>| match bound {
        Some((low, high)) if low.max(min) <= high.min(max) => (low.max(min), high.min(max)),
        _ => (min, max),
    };
    let (lhs_min, lhs_max) = within(lhs_min, lhs_max, lhs_bound);
    let (rhs_min, rhs_max) = within(rhs_min, rhs_max, rhs_bound);
    let (result, mut low, mut high) = match op {
        BinOp::AddWithOverflow => (lhs.alu(Alu::Add, rhs), lhs_min + rhs_min, lhs_max + rhs_max),
        BinOp::SubWithOverflow => (lhs.alu(Alu::Sub, rhs), lhs_min - rhs_max, lhs_max - rhs_min),
        _ => {
            let products: Vec<i128> = if signed {
                vec![lhs_min * rhs_min, lhs_min * rhs_max, lhs_max * rhs_min, lhs_max * rhs_max]
            } else {
                vec![
                    lhs_min * rhs_min,
                    (lhs_max as u128 * rhs_max as u128).min(i128::MAX as u128) as i128,
                ]
            };
            (
                lhs.alu(Alu::Mul, rhs),
                products.iter().copied().min().unwrap_or(0),
                products.iter().copied().max().unwrap_or(0),
            )
        }
    };
    if op == BinOp::SubWithOverflow && let Some(value) = lhs.difference(rhs) {
        let period = 1i128 << bits;
        let possibilities: Vec<_> = [i128::from(value), i128::from(value) - period]
            .into_iter().filter(|value| *value >= low && *value <= high).collect();
        if let [value] = possibilities.as_slice() { low = *value; high = *value; }
    }
    let (minimum, maximum) = if signed {
        (signed_min(bits) as i128, signed_max(bits) as i128)
    } else {
        (0, full(bits) as i128)
    };
    let overflow = if low >= minimum && high <= maximum {
        Scalar::constant(1, 0)
    } else if high < minimum || low > maximum {
        Scalar::constant(1, 1)
    } else {
        Scalar::top(1)
    };
    (result, overflow)
}

/// The jump of a comparison: the signed jumps for a signed comparison.
fn jump(op: BinOp, signed: bool) -> Option<Jump> {
    Some(match (op, signed) {
        (BinOp::Eq, _) => Jump::Eq,
        (BinOp::Ne, _) => Jump::Ne,
        (BinOp::Lt, false) => Jump::Lt,
        (BinOp::Le, false) => Jump::Le,
        (BinOp::Gt, false) => Jump::Gt,
        (BinOp::Ge, false) => Jump::Ge,
        (BinOp::Lt, true) => Jump::Slt,
        (BinOp::Le, true) => Jump::Sle,
        (BinOp::Gt, true) => Jump::Sgt,
        (BinOp::Ge, true) => Jump::Sge,
        _ => return None,
    })
}

/// The registers a comparison of two values reads and whether it is a
/// 32-bit jump: a 64-bit value compares its register, a 32-bit value its
/// subregister, and a narrower value its zero-extended register, or its
/// sign-extended one for a signed order. Equality reads the same bits either
/// way, so it reads the zero-extended register.
fn operands(op: BinOp, a: Scalar, b: Scalar, signed: bool) -> (Register, Register, bool) {
    let signed = signed && !matches!(op, BinOp::Eq | BinOp::Ne);
    if a.bits >= 64 {
        return (a.reg, b.reg, false);
    }
    if a.bits == 32 || !signed || a.bits % 8 != 0 {
        return (a.register(), b.register(), true);
    }
    let extend = |scalar: Scalar| {
        let mut reg = scalar.register();
        reg.coerce_subreg_sx(scalar.bits / 8);
        reg.zext();
        reg.sync();
        reg
    };
    (extend(a), extend(b), true)
}

/// The answer of a comparison every pair of values of the two scalars gives
/// (`is_branch_taken`), or `None` where the pairs differ.
pub(super) fn compare(
    op: BinOp,
    a: Scalar,
    b: Scalar,
    signed: bool,
    facts: &[Fact],
) -> Option<bool> {
    let jump = jump(op, signed)?;
    if matches!(op, BinOp::Eq | BinOp::Ne) && let Some(equal) = a.equal(b) {
        return Some(if op == BinOp::Eq { equal } else { !equal });
    }
    let fact = |lhs: Scalar, rhs: Scalar, strict: bool| {
        lhs.id != 0
            && rhs.id != 0
            && lhs.id != rhs.id
            && lhs.offset == Offset::None
            && rhs.offset == Offset::None
            && facts.contains(&Fact { lhs: lhs.id, rhs: rhs.id, signed, strict, bits: lhs.bits })
    };
    let ordered = match op {
        BinOp::Lt if fact(a, b, true) => Some(true),
        BinOp::Lt if fact(b, a, false) || fact(b, a, true) => Some(false),
        BinOp::Gt if fact(b, a, true) => Some(true),
        BinOp::Gt if fact(a, b, false) || fact(a, b, true) => Some(false),
        BinOp::Le if fact(a, b, true) || fact(a, b, false) => Some(true),
        BinOp::Le if fact(b, a, true) => Some(false),
        BinOp::Ge if fact(b, a, true) || fact(b, a, false) => Some(true),
        BinOp::Ge if fact(a, b, true) => Some(false),
        BinOp::Eq if fact(a, b, true) || fact(b, a, true) => Some(false),
        BinOp::Ne if fact(a, b, true) || fact(b, a, true) => Some(true),
        _ => None,
    };
    if ordered.is_some() {
        return ordered;
    }
    let (reg1, reg2, jmp32) = operands(op, a, b, signed);
    reg1.branch_taken(reg2, jump, jmp32)
}

/// Both scalars narrowed to the pairs where the comparison gives `outcome`
/// (`reg_set_min_max`), or `None` where zero pairs do.
pub(super) fn refine(
    op: BinOp,
    a: Scalar,
    b: Scalar,
    outcome: bool,
    signed: bool,
) -> Option<(Scalar, Scalar)> {
    let Some(jump) = jump(op, signed) else {
        return Some((a, b));
    };
    let jump = if outcome { jump } else { jump.reverse() };
    let (reg1, reg2, jmp32) = operands(op, a, b, signed);
    let (reg1, reg2) = Register::refine(reg1, reg2, jump, jmp32);
    if reg1.violation() || reg2.violation() {
        return None;
    }
    Some((a.narrowed(reg1)?, b.narrowed(reg2)?))
}

/// The interval of the values `x` of `bits` bits, read as `signed` names,
/// where `x op constant` answers `outcome`, or `None` where the answer
/// leaves more than one interval (`x != constant` inside the range).
fn interval(
    op: BinOp,
    outcome: bool,
    bits: u32,
    signed: bool,
    constant: u64,
) -> Option<(i128, i128)> {
    let (minimum, maximum, constant) = if signed {
        (
            i128::from(signed_min(bits)),
            i128::from(signed_max(bits)),
            i128::from(sign_extend(bits, constant)),
        )
    } else {
        (0, i128::from(full(bits)), i128::from(constant & full(bits)))
    };
    let op = match (op, outcome) {
        (op, true) => op,
        (BinOp::Lt, false) => BinOp::Ge,
        (BinOp::Le, false) => BinOp::Gt,
        (BinOp::Gt, false) => BinOp::Le,
        (BinOp::Ge, false) => BinOp::Lt,
        (BinOp::Eq, false) => BinOp::Ne,
        (BinOp::Ne, false) => BinOp::Eq,
        _ => return None,
    };
    let (low, high) = match op {
        BinOp::Lt => (minimum, constant - 1),
        BinOp::Le => (minimum, constant),
        BinOp::Gt => (constant + 1, maximum),
        BinOp::Ge => (constant, maximum),
        BinOp::Eq => (constant, constant),
        BinOp::Ne if constant == minimum => (minimum + 1, maximum),
        BinOp::Ne if constant == maximum => (minimum, maximum - 1),
        _ => return None,
    };
    (low <= high).then_some((low, high))
}

/// The interval of a value of `bits` bits whose extension to `wide` bits,
/// with its sign or with zeros as `extended` names, lies within `low..=high`
/// read as `signed` names, with the reading of the value it holds for: the
/// extension holds the value itself where its sign extension stays in one
/// arc of the circle. `None` where the interval holds two arcs or zero values.
fn extended_interval(
    wide: u32,
    bits: u32,
    extended: bool,
    signed: bool,
    low: i128,
    high: i128,
) -> Option<(i128, i128, bool)> {
    if bits >= wide || wide > 64 {
        return None;
    }
    let negative = (1_i128 << wide) - (1_i128 << (bits - 1));
    let (low, high, signed) = match (extended, signed) {
        (true, true) => {
            (low.max(i128::from(signed_min(bits))), high.min(i128::from(signed_max(bits))), true)
        }
        (true, false) if high <= i128::from(signed_max(bits)) => (low, high, true),
        (true, false) if low >= negative => (low - (1 << wide), high - (1 << wide), true),
        (true, false) => return None,
        (false, _) => (low.max(0), high.min(i128::from(full(bits))), false),
    };
    (low <= high).then_some((low, high, signed))
}

/// The order a comparison with `outcome` establishes between two values with
/// identities.
fn order(op: BinOp, a: Scalar, b: Scalar, signed: bool, outcome: bool) -> Option<Fact> {
    if a.id == 0
        || b.id == 0
        || a.id == b.id
        || a.offset != Offset::None
        || b.offset != Offset::None
    {
        return None;
    }
    let (lhs, rhs, strict) = match (op, outcome) {
        (BinOp::Lt, true) | (BinOp::Ge, false) => (a.id, b.id, true),
        (BinOp::Le, true) | (BinOp::Gt, false) => (a.id, b.id, false),
        (BinOp::Gt, true) | (BinOp::Le, false) => (b.id, a.id, true),
        (BinOp::Ge, true) | (BinOp::Lt, false) => (b.id, a.id, false),
        _ => return None,
    };
    Some(Fact { lhs, rhs, signed, strict, bits: a.bits })
}
