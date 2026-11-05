//! The scalar register of the Linux eBPF verifier: the bits it knows
//! (`var_off`) and the arcs its values take on the circle of 64-bit and of
//! 32-bit numbers (`r64`, `r32`), with the transfer function of each
//! instruction and of each branch, as `kernel/bpf/verifier.c`,
//! `kernel/bpf/tnum.c` and `kernel/bpf/cnum.c` of Linux 7.3 define them.

use crate::prelude::*;
use std::mem::swap;

fn shl(value: u64, shift: u64) -> u64 {
    if shift >= 64 { 0 } else { value << shift }
}

fn shr(value: u64, shift: u64) -> u64 {
    if shift >= 64 { 0 } else { value >> shift }
}

/// A tristate number: each bit of `mask` is unknown, and every other bit
/// holds the bit of `value` (`struct tnum`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Tnum {
    pub(super) value: u64,
    pub(super) mask: u64,
}

impl Tnum {
    pub(super) const UNKNOWN: Self = Self { value: 0, mask: u64::MAX };

    pub(super) fn constant(value: u64) -> Self {
        Self { value, mask: 0 }
    }

    /// The bits every value of `min..=max` shares (`tnum_range`).
    pub(super) fn range(min: u64, max: u64) -> Self {
        let chi = min ^ max;
        let bits = 64 - chi.leading_zeros();
        if bits > 63 {
            return Self::UNKNOWN;
        }
        let delta = (1_u64 << bits) - 1;
        Self { value: min & !delta, mask: delta }
    }

    fn lshift(self, shift: u64) -> Self {
        Self { value: shl(self.value, shift), mask: shl(self.mask, shift) }
    }

    fn rshift(self, shift: u64) -> Self {
        Self { value: shr(self.value, shift), mask: shr(self.mask, shift) }
    }

    fn arshift(self, shift: u64, bitness: u32) -> Self {
        if bitness == 32 {
            Self {
                value: u64::from(((self.value as u32 as i32) >> shift) as u32),
                mask: u64::from(((self.mask as u32 as i32) >> shift) as u32),
            }
        } else {
            Self {
                value: ((self.value as i64) >> shift) as u64,
                mask: ((self.mask as i64) >> shift) as u64,
            }
        }
    }

    pub(super) fn add(self, other: Self) -> Self {
        let sm = self.mask.wrapping_add(other.mask);
        let sv = self.value.wrapping_add(other.value);
        let sigma = sm.wrapping_add(sv);
        let chi = sigma ^ sv;
        let mu = chi | self.mask | other.mask;
        Self { value: sv & !mu, mask: mu }
    }

    pub(super) fn sub(self, other: Self) -> Self {
        let dv = self.value.wrapping_sub(other.value);
        let alpha = dv.wrapping_add(self.mask);
        let beta = dv.wrapping_sub(other.mask);
        let chi = alpha ^ beta;
        let mu = chi | self.mask | other.mask;
        Self { value: dv & !mu, mask: mu }
    }

    fn neg(self) -> Self {
        Self::constant(0).sub(self)
    }

    fn and(self, other: Self) -> Self {
        let alpha = self.value | self.mask;
        let beta = other.value | other.mask;
        let value = self.value & other.value;
        Self { value, mask: alpha & beta & !value }
    }

    fn or(self, other: Self) -> Self {
        let value = self.value | other.value;
        let mu = self.mask | other.mask;
        Self { value, mask: mu & !value }
    }

    fn xor(self, other: Self) -> Self {
        let value = self.value ^ other.value;
        let mu = self.mask | other.mask;
        Self { value: value & !mu, mask: mu }
    }

    /// The long multiplication of `tnum_mul`: a certain one bit of `self`
    /// adds `other`, and an unknown one adds the union of both cases.
    fn mul(self, other: Self) -> Self {
        let mut a = self;
        let mut b = other;
        let mut acc = Self::constant(0);
        while a.value != 0 || a.mask != 0 {
            if a.value & 1 != 0 {
                acc = acc.add(b);
            } else if a.mask & 1 != 0 {
                acc = acc.union(acc.add(b));
            }
            a = a.rshift(1);
            b = b.lshift(1);
        }
        acc
    }

    fn overlap(self, other: Self) -> bool {
        let mu = !self.mask & !other.mask;
        self.value & mu == other.value & mu
    }

    /// `tnum_intersect`: a bit the two numbers know differently reads as a
    /// known one.
    pub(super) fn intersect(self, other: Self) -> Self {
        let value = self.value | other.value;
        let mu = self.mask & other.mask;
        Self { value: value & !mu, mask: mu }
    }

    pub(super) fn union(self, other: Self) -> Self {
        let value = self.value & other.value;
        let mu = (self.value ^ other.value) | self.mask | other.mask;
        Self { value: value & !mu, mask: mu }
    }

    /// The low `bits` bits (`tnum_cast`).
    pub(super) fn truncate(self, bits: u32) -> Self {
        let keep = if bits >= 64 { u64::MAX } else { (1_u64 << bits) - 1 };
        Self { value: self.value & keep, mask: self.mask & keep }
    }

    fn subreg(self) -> Self {
        self.truncate(32)
    }

    fn clear_subreg(self) -> Self {
        self.rshift(32).lshift(32)
    }

    fn with_subreg(self, subreg: Self) -> Self {
        self.clear_subreg().or(subreg.subreg())
    }

    pub(super) fn is_const(self) -> bool {
        self.mask == 0
    }

    /// The smallest member of the number above `z` (`tnum_step`).
    fn step(self, z: u64) -> u64 {
        let tmax = self.value | self.mask;
        if z >= tmax {
            return tmax;
        }
        if z < self.value {
            return self.value;
        }
        let d = z - self.value;
        let bits = 64 - (d & !self.mask).leading_zeros();
        let carry_mask = if bits >= 64 { u64::MAX } else { (1_u64 << bits) - 1 };
        let filled = d | carry_mask | !self.mask;
        let inc = filled.wrapping_add(1) & self.mask;
        self.value | inc
    }
}

/// A circular number of `N` bits (`struct cnum32`, `struct cnum64`): the arc
/// of `size + 1` values clockwise from `base` on the circle of `N`-bit
/// numbers, where the signed and the unsigned reading of a value share one
/// point.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Cnum<const N: u32> {
    base: u64,
    size: u64,
}

impl<const N: u32> Cnum<N> {
    const MAX: u64 = u64::MAX >> (64 - N);
    const SMAX: u64 = Self::MAX >> 1;
    const SMIN: u64 = Self::SMAX + 1;
    pub(super) const EMPTY: Self = Self { base: Self::MAX, size: Self::MAX };
    pub(super) const UNBOUNDED: Self = Self { base: 0, size: Self::MAX };

    fn signed(value: u64) -> i64 {
        let shift = 64 - N;
        ((value << shift) as i64) >> shift
    }

    pub(super) fn from_urange(min: u64, max: u64) -> Self {
        Self { base: min & Self::MAX, size: max.wrapping_sub(min) & Self::MAX }
    }

    pub(super) fn from_srange(min: i64, max: i64) -> Self {
        let size = (max as u64).wrapping_sub(min as u64) & Self::MAX;
        let base = if size == Self::MAX { 0 } else { min as u64 & Self::MAX };
        Self { base, size }
    }

    /// Whether the arc passes from the largest unsigned value to zero.
    fn urange_overflow(self) -> bool {
        self.size > Self::MAX - self.base
    }

    fn end(self) -> u64 {
        self.base.wrapping_add(self.size) & Self::MAX
    }

    pub(super) fn umin(self) -> u64 {
        if self.urange_overflow() { 0 } else { self.base }
    }

    pub(super) fn umax(self) -> u64 {
        if self.urange_overflow() { Self::MAX } else { self.base + self.size }
    }

    fn srange_overflow(self) -> bool {
        self.contains(Self::SMAX) && self.contains(Self::SMIN)
    }

    pub(super) fn smin(self) -> i64 {
        if self.srange_overflow() {
            Self::signed(Self::SMIN)
        } else {
            Self::signed(self.base).min(Self::signed(self.end()))
        }
    }

    pub(super) fn smax(self) -> i64 {
        if self.srange_overflow() {
            Self::signed(Self::SMAX)
        } else {
            Self::signed(self.base).max(Self::signed(self.end()))
        }
    }

    pub(super) fn is_empty(self) -> bool {
        self == Self::EMPTY
    }

    fn contains(self, value: u64) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.urange_overflow() {
            value >= self.base || value <= self.end()
        } else {
            value >= self.base && value <= self.base + self.size
        }
    }

    /// The arc both arcs hold; where they meet in two arcs, the smaller of
    /// the two (`cnum_intersect`).
    pub(super) fn intersect(self, other: Self) -> Self {
        let (mut a, mut b) = (self, other);
        if a.is_empty() || b.is_empty() {
            return Self::EMPTY;
        }
        if a.base > b.base {
            swap(&mut a, &mut b);
        }
        let dbase = b.base - a.base;
        let b1 = Self { base: dbase, size: b.size };
        if b1.urange_overflow() {
            if b1.base <= a.size {
                if a.size <= b.size { a } else { b }
            } else {
                Self { base: a.base, size: a.size.min(b1.end()) }
            }
        } else if a.size >= b1.base {
            Self { base: b.base, size: (a.size - dbase).min(b.size) }
        } else {
            Self::EMPTY
        }
    }

    fn normalize(mut self) -> Self {
        if self.size == Self::MAX && self.base != 0 && self.base != Self::SMAX {
            self.base = 0;
        }
        self
    }

    pub(super) fn add(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        if self.size > Self::MAX - other.size {
            Self::UNBOUNDED
        } else {
            Self {
                base: self.base.wrapping_add(other.base) & Self::MAX,
                size: self.size + other.size,
            }
            .normalize()
        }
    }

    pub(super) fn negate(self) -> Self {
        if self.is_empty() {
            return Self::EMPTY;
        }
        Self { base: 0_u64.wrapping_sub(self.base.wrapping_add(self.size)) & Self::MAX, ..self }
            .normalize()
    }

    /// The smallest arc that holds both arcs, the join of two paths.
    pub(super) fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let cover = |a: Self, b: Self| -> u64 {
            let offset = b.base.wrapping_sub(a.base) & Self::MAX;
            match offset.checked_add(b.size) {
                Some(end) if end <= Self::MAX => a.size.max(end),
                _ => Self::MAX,
            }
        };
        let (first, second) = (cover(self, other), cover(other, self));
        let joined = if first <= second {
            Self { base: self.base, size: first }
        } else {
            Self { base: other.base, size: second }
        };
        if joined.size == Self::MAX { Self::UNBOUNDED } else { joined }
    }

    /// The union, with an end that moved past `self` pushed to the next edge
    /// of a width it stands below (the largest signed and unsigned 32-bit
    /// values, then the largest signed and unsigned 64-bit values, up to the
    /// end of the circle) or, below an arc of negative values, to `SMIN`,
    /// and past that edge to the end of the unsigned circle. Each step widens
    /// the arc to a bound the join of a later pass meets or passes, so the
    /// walk keeps the sign and the zero upper bits of a counter that stays
    /// inside its width and still reaches its fixed point in a bounded count
    /// of passes.
    pub(super) fn widen(self, other: Self) -> Self {
        let joined = self.union(other);
        if joined == self {
            self
        } else if joined.base == self.base && !self.urange_overflow() {
            let edge = if joined.urange_overflow() {
                Self::MAX
            } else {
                [u64::from(u32::MAX >> 1), u64::from(u32::MAX), u64::MAX >> 1, u64::MAX]
                    .into_iter()
                    .find(|edge| *edge <= Self::MAX && *edge >= joined.end())
                    .unwrap_or(Self::MAX)
            };
            Self { base: self.base, size: edge - self.base }
        } else if joined.end() == self.end() && !self.urange_overflow() {
            if !joined.urange_overflow() && joined.base >= Self::SMIN {
                Self { base: Self::SMIN, size: self.end() - Self::SMIN }
            } else {
                Self { base: 0, size: self.end() }
            }
        } else {
            Self::UNBOUNDED
        }
    }
}

type Cnum32 = Cnum<32>;
type Cnum64 = Cnum<64>;

const U32_MAX: u64 = u32::MAX as u64;
const S32_MIN_BIT: u64 = 1 << 31;
const S32_MAX_BITS: u64 = S32_MIN_BIT - 1;
const S64_MIN_BIT: u64 = 1 << 63;

fn cnum32_from_cnum64(cnum: Cnum64) -> Cnum32 {
    if cnum.is_empty() {
        return Cnum32::EMPTY;
    }
    if cnum.size >= U32_MAX {
        Cnum32::UNBOUNDED
    } else {
        Cnum32 { base: cnum.base & U32_MAX, size: cnum.size }
    }
}

/// The 64-bit arc of `a` narrowed to the values whose low 32 bits stand on
/// the arc `b` (`cnum64_cnum32_intersect`).
fn cnum64_cnum32_intersect(a: Cnum64, b: Cnum32) -> Cnum64 {
    let b1 = Cnum32 { base: b.base.wrapping_sub(a.base) & U32_MAX, size: b.size };
    let mut t = a;
    if a.is_empty() || b.is_empty() {
        return Cnum64::EMPTY;
    }
    let low_size = a.size & U32_MAX;
    if b1.urange_overflow() {
        let b1_max = b1.base.wrapping_add(b1.size) & U32_MAX;
        if low_size > b1_max && low_size < b1.base {
            let d = low_size - b1_max;
            t.size -= d;
        }
    } else {
        if t.size < b1.base {
            return Cnum64::EMPTY;
        }
        t.base = t.base.wrapping_add(b1.base);
        t.size -= b1.base;
        let b1_max = b1.base + b1.size;
        let mut d = 0;
        if low_size < b1.base {
            d = low_size + ((1_u64 << 32) - b1_max);
        } else if low_size >= b1_max {
            d = low_size - b1_max;
        }
        if t.size < d {
            return Cnum64::EMPTY;
        }
        t.size -= d;
    }
    t
}

fn cnum32_from_tnum(tnum: Tnum) -> Cnum32 {
    let tnum = tnum.subreg();
    if tnum.mask & S32_MIN_BIT != 0 || tnum.value & S32_MIN_BIT != 0 {
        Cnum32::from_srange(
            i64::from((tnum.value | (tnum.mask & S32_MIN_BIT)) as u32 as i32),
            i64::from((tnum.value | (tnum.mask & S32_MAX_BITS)) as u32 as i32),
        )
    } else {
        Cnum32::from_urange(tnum.value, tnum.value | tnum.mask)
    }
}

fn cnum64_from_tnum(tnum: Tnum) -> Cnum64 {
    if tnum.mask & S64_MIN_BIT != 0 || tnum.value & S64_MIN_BIT != 0 {
        Cnum64::from_srange(
            (tnum.value | (tnum.mask & S64_MIN_BIT)) as i64,
            (tnum.value | (tnum.mask & !S64_MIN_BIT)) as i64,
        )
    } else {
        Cnum64::from_urange(tnum.value, tnum.value | tnum.mask)
    }
}

/// An arithmetic instruction (`BPF_OP` of `BPF_ALU` and `BPF_ALU64`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Alu {
    Add,
    Sub,
    Mul,
    Div,
    SignedDiv,
    Mod,
    SignedMod,
    And,
    Or,
    Xor,
    Lsh,
    Rsh,
    Arsh,
}

/// A conditional jump (`BPF_OP` of `BPF_JMP` and `BPF_JMP32`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Jump {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Sgt,
    Sge,
    Slt,
    Sle,
}

impl Jump {
    /// The jump of the false branch (`rev_opcode`).
    pub(super) fn reverse(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Ge => Self::Lt,
            Self::Gt => Self::Le,
            Self::Le => Self::Gt,
            Self::Lt => Self::Ge,
            Self::Sge => Self::Slt,
            Self::Sgt => Self::Sle,
            Self::Sle => Self::Sgt,
            Self::Slt => Self::Sge,
        }
    }

    /// The jump with its operands exchanged (`flip_opcode`).
    fn flip(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Ge => Self::Le,
            Self::Gt => Self::Lt,
            Self::Le => Self::Ge,
            Self::Lt => Self::Gt,
            Self::Sge => Self::Sle,
            Self::Sgt => Self::Slt,
            Self::Sle => Self::Sge,
            Self::Slt => Self::Sgt,
        }
    }
}

/// The state of a scalar register (`struct bpf_reg_state` of a
/// `SCALAR_VALUE`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Register {
    pub(super) var_off: Tnum,
    r64: Cnum64,
    r32: Cnum32,
}

impl Register {
    pub(super) const UNKNOWN: Self =
        Self { var_off: Tnum::UNKNOWN, r64: Cnum64::UNBOUNDED, r32: Cnum32::UNBOUNDED };

    /// `___mark_reg_known`
    pub(super) fn known(imm: u64) -> Self {
        Self {
            var_off: Tnum::constant(imm),
            r64: Cnum64::from_urange(imm, imm),
            r32: Cnum32::from_urange(imm & U32_MAX, imm & U32_MAX),
        }
    }

    /// The register of a 32-bit instruction result, zero-extended, with
    /// every 32-bit value.
    pub(super) fn unknown32() -> Self {
        let mut reg = Self::UNKNOWN;
        reg.zext();
        reg.sync();
        reg
    }

    /// A register whose values stand in `min..=max`.
    pub(super) fn urange(min: u64, max: u64) -> Self {
        let mut reg = Self::UNKNOWN;
        reg.r64 = Cnum64::from_urange(min, max);
        reg.sync();
        reg
    }

    /// A register whose values stand in `min..=max` read signed, on 64 bits
    /// and on 32 bits (`smin_value` to `smax_value`, `s32_min_value` to
    /// `s32_max_value`), each bound of 32 bits the low half of its bound of
    /// 64 bits.
    pub(super) fn srange(min: i64, max: i64) -> Self {
        let mut reg = Self::UNKNOWN;
        reg.r64 = Cnum64::from_srange(min, max);
        reg.r32 = Cnum32::from_srange(min, max);
        reg.sync();
        reg
    }

    pub(super) fn umin(self) -> u64 {
        self.r64.umin()
    }

    pub(super) fn umax(self) -> u64 {
        self.r64.umax()
    }

    pub(super) fn smin(self) -> i64 {
        self.r64.smin()
    }

    pub(super) fn smax(self) -> i64 {
        self.r64.smax()
    }

    pub(super) fn u32_min(self) -> u64 {
        self.r32.umin()
    }

    pub(super) fn u32_max(self) -> u64 {
        self.r32.umax()
    }

    pub(super) fn s32_min(self) -> i64 {
        self.r32.smin()
    }

    pub(super) fn s32_max(self) -> i64 {
        self.r32.smax()
    }

    /// The register with the ranges of both registers and the bits either
    /// knows on both, the state of a join.
    pub(super) fn union(self, other: Self, widen: bool) -> Self {
        let mut joined = if widen {
            Self {
                var_off: self.var_off.union(other.var_off),
                r64: self.r64.widen(other.r64),
                r32: self.r32.widen(other.r32),
            }
        } else {
            Self {
                var_off: self.var_off.union(other.var_off),
                r64: self.r64.union(other.r64),
                r32: self.r32.union(other.r32),
            }
        };
        let unsynced = joined;
        joined.sync();
        if joined.violation() { unsynced } else { joined }
    }

    /// The register both registers describe: each range and the bits of
    /// both.
    pub(super) fn meet(self, other: Self) -> Option<Self> {
        let mut met = Self {
            var_off: self.var_off.intersect(other.var_off),
            r64: self.r64.intersect(other.r64),
            r32: self.r32.intersect(other.r32),
        };
        if !self.var_off.overlap(other.var_off) {
            return None;
        }
        met.sync();
        (!met.violation()).then_some(met)
    }

    fn update32(&mut self) {
        self.r32 = self.r32.intersect(cnum32_from_tnum(self.var_off));
    }

    fn update64(&mut self) {
        self.r64 = self.r64.intersect(cnum64_from_tnum(self.var_off));
        let umin = self.umin();
        let umax = self.umax();
        let tnum_next = self.var_off.step(umin);
        let umin_in_tnum = umin & !self.var_off.mask == self.var_off.value;
        let tmax = self.var_off.value | self.var_off.mask;
        if umin_in_tnum && tnum_next > umax {
            *self = Self::known(umin);
        } else if !umin_in_tnum && tnum_next == tmax {
            *self = Self::known(tmax);
        } else if !umin_in_tnum && tnum_next <= umax && self.var_off.step(tnum_next) > umax {
            *self = Self::known(tnum_next);
        }
    }

    fn update(&mut self) {
        self.update32();
        self.update64();
    }

    fn deduce(&mut self) {
        self.r32 = self.r32.intersect(cnum32_from_cnum64(self.r64));
        self.r64 = cnum64_cnum32_intersect(self.r64, self.r32);
    }

    fn bound_offset(&mut self) {
        let var64 = self.var_off.intersect(Tnum::range(self.umin(), self.umax()));
        let var32 = var64.subreg().intersect(Tnum::range(self.u32_min(), self.u32_max()));
        self.var_off = var64.clear_subreg().or(var32);
    }

    /// Whether some range holds zero values (`range_bounds_violation`).
    pub(super) fn violation(self) -> bool {
        self.r32.is_empty() || self.r64.is_empty()
    }

    /// `reg_bounds_sync`
    pub(super) fn sync(&mut self) {
        if self.violation() {
            return;
        }
        self.update();
        self.deduce();
        self.deduce();
        self.bound_offset();
        self.update();
    }

    /// `zext_32_to_64`
    pub(super) fn zext(&mut self) {
        self.var_off = self.var_off.subreg();
        self.r64 = Cnum64::from_urange(self.u32_min(), self.u32_max());
    }

    /// The low `bits` bits of the register (`coerce_reg_to_size`).
    pub(super) fn coerce(&mut self, bits: u32) {
        self.var_off = self.var_off.truncate(bits);
        let mask = if bits >= 64 { u64::MAX } else { (1_u64 << bits) - 1 };
        if self.umin() & !mask == self.umax() & !mask {
            self.r64 = Cnum64::from_urange(self.umin() & mask, self.umax() & mask);
        } else {
            self.r64 = Cnum64::from_urange(0, mask);
        }
        if bits < 32 {
            self.r32 = Cnum32::UNBOUNDED;
        }
        self.sync();
    }

    /// The low `size` bytes read as a signed number of 64 bits
    /// (`coerce_reg_to_size_sx`).
    pub(super) fn coerce_sx(&mut self, size: u32) {
        let bits = size * 8;
        if self.var_off.is_const() {
            let value = sign_extend(bits, self.var_off.value) as u64;
            *self = Self::known(value);
            return;
        }
        let top_smax = shl(shr(self.smax() as u64, u64::from(bits)), u64::from(bits));
        let top_smin = shl(shr(self.smin() as u64, u64::from(bits)), u64::from(bits));
        if top_smax == top_smin {
            let init_max = sign_extend(bits, self.smax() as u64);
            let init_min = sign_extend(bits, self.smin() as u64);
            let s64_max = init_max.max(init_min);
            let s64_min = init_max.min(init_min);
            if (s64_max >= 0) == (s64_min >= 0) {
                self.r64 = Cnum64::from_srange(s64_min, s64_max);
                self.r32 = Cnum32::from_srange(s64_min, s64_max);
                self.var_off = Tnum::range(s64_min as u64, s64_max as u64);
                return;
            }
        }
        let (min, max) = (-(1_i64 << (bits - 1)), (1_i64 << (bits - 1)) - 1);
        self.r64 = Cnum64::from_srange(min, max);
        self.r32 = Cnum32::from_srange(min, max);
        self.var_off = Tnum::UNKNOWN;
    }

    /// The low `size` bytes read as a signed number of 32 bits
    /// (`coerce_subreg_to_size_sx`).
    pub(super) fn coerce_subreg_sx(&mut self, size: u32) {
        let bits = size * 8;
        if self.var_off.is_const() {
            let value = sign_extend(bits, self.var_off.value) as u64;
            self.var_off = Tnum::constant(value);
            let value = value & U32_MAX;
            self.r32 =
                Cnum32::from_srange(i64::from(value as u32 as i32), i64::from(value as u32 as i32));
            return;
        }
        let top_smax = (self.s32_max() as u64 & U32_MAX) >> bits << bits;
        let top_smin = (self.s32_min() as u64 & U32_MAX) >> bits << bits;
        if top_smax == top_smin {
            let init_max = sign_extend(bits, self.s32_max() as u64);
            let init_min = sign_extend(bits, self.s32_min() as u64);
            let s32_max = init_max.max(init_min);
            let s32_min = init_max.min(init_min);
            if (s32_min >= 0) == (s32_max >= 0) {
                self.r32 = Cnum32::from_srange(s32_min, s32_max);
                self.var_off = Tnum::range(s32_min as u64, s32_max as u64).subreg();
                return;
            }
        }
        let (min, max) = (-(1_i64 << (bits - 1)), (1_i64 << (bits - 1)) - 1);
        self.r32 = Cnum32::from_srange(min, max);
        self.var_off = Tnum::UNKNOWN.subreg();
    }

    /// Whether the source of an instruction is one known value at its width.
    fn is_const(self, alu32: bool) -> bool {
        if alu32 {
            self.var_off.subreg().is_const()
                && self.s32_min() == self.s32_max()
                && self.u32_min() == self.u32_max()
        } else {
            self.var_off.is_const() && self.smin() == self.smax() && self.umin() == self.umax()
        }
    }

    /// The register `dst <op>= src` leaves in `dst`
    /// (`adjust_scalar_min_max_vals`).
    pub(super) fn alu(self, op: Alu, src: Self, alu32: bool) -> Self {
        let bitness = if alu32 { 32 } else { 64 };
        let src_const = src.is_const(alu32);
        let safe = match op {
            Alu::Add | Alu::Sub | Alu::And | Alu::Xor | Alu::Or | Alu::Mul => true,
            Alu::Div | Alu::SignedDiv | Alu::Mod | Alu::SignedMod => src_const,
            Alu::Lsh | Alu::Rsh | Alu::Arsh => src_const && src.umax() < bitness,
        };
        if !safe {
            return if alu32 { Self::unknown32() } else { Self::UNKNOWN };
        }
        // `maybe_fork_scalars`: a register of -1 or 0 masked by a constant
        // takes each of the two values on a path of its own, and the join of
        // both paths holds the two results.
        if matches!(op, Alu::And | Alu::Or) && src.var_off.is_const() {
            let forked = if self.smin() == -1 && self.smax() == 0 {
                Some((Self::known(0), Self::known(u64::MAX)))
            } else if self.s32_min() == -1 && self.s32_max() == 0 {
                Some((self.with_known32(0), self.with_known32(U32_MAX)))
            } else {
                None
            };
            if let Some((zero, ones)) = forked {
                return zero.alu(op, src, alu32).union(ones.alu(op, src, alu32), false);
            }
        }
        let mut dst = self;
        match op {
            Alu::Add => {
                dst.r32 = dst.r32.add(src.r32);
                dst.r64 = dst.r64.add(src.r64);
                dst.var_off = dst.var_off.add(src.var_off);
            }
            Alu::Sub => {
                dst.r32 = dst.r32.add(src.r32.negate());
                dst.r64 = dst.r64.add(src.r64.negate());
                dst.var_off = dst.var_off.sub(src.var_off);
            }
            Alu::Mul => {
                dst.var_off = dst.var_off.mul(src.var_off);
                dst.r32 = mul32(self, src);
                dst.r64 = mul64(self, src);
            }
            Alu::Div | Alu::SignedDiv => {
                let zero = if alu32 { src.u32_min() == 0 } else { src.umin() == 0 };
                if zero {
                    let known = Self::known(0);
                    dst = known;
                } else {
                    dst.divide(src, op == Alu::SignedDiv, alu32);
                }
            }
            Alu::Mod | Alu::SignedMod => {
                let zero = if alu32 { src.u32_min() == 0 } else { src.umin() == 0 };
                if !zero {
                    dst.modulo(src, op == Alu::SignedMod, alu32);
                }
            }
            Alu::And => {
                dst.var_off = dst.var_off.and(src.var_off);
                dst.and32(src);
                dst.and64(src);
            }
            Alu::Or => {
                dst.var_off = dst.var_off.or(src.var_off);
                dst.or32(src);
                dst.or64(src);
            }
            Alu::Xor => {
                dst.var_off = dst.var_off.xor(src.var_off);
                dst.xor32(src);
                dst.xor64(src);
            }
            Alu::Lsh => {
                if alu32 {
                    let (umin, umax) = (src.u32_min(), src.u32_max());
                    let subreg = dst.var_off.subreg();
                    dst.lsh32(umin, umax);
                    dst.var_off = subreg.lshift(umin).subreg();
                    dst.r64 = Cnum64::UNBOUNDED;
                    dst.update32();
                } else {
                    let (umin, umax) = (src.umin(), src.umax());
                    dst.lsh64(umin, umax);
                    dst.lsh32(umin, umax);
                    dst.var_off = dst.var_off.lshift(umin);
                    dst.update();
                }
            }
            Alu::Rsh => {
                if alu32 {
                    let (umin, umax) = (src.u32_min(), src.u32_max());
                    let subreg = dst.var_off.subreg();
                    dst.var_off = subreg.rshift(umin);
                    dst.r32 =
                        Cnum32::from_urange(shr(dst.u32_min(), umax), shr(dst.u32_max(), umin));
                    dst.r64 = Cnum64::UNBOUNDED;
                    dst.update32();
                } else {
                    let (umin, umax) = (src.umin(), src.umax());
                    dst.var_off = dst.var_off.rshift(umin);
                    dst.r64 = Cnum64::from_urange(shr(dst.umin(), umax), shr(dst.umax(), umin));
                    dst.r32 = Cnum32::UNBOUNDED;
                    dst.update();
                }
            }
            Alu::Arsh => {
                if alu32 {
                    let shift = src.u32_min();
                    dst.r32 = Cnum32::from_srange(dst.s32_min() >> shift, dst.s32_max() >> shift);
                    dst.var_off = dst.var_off.subreg().arshift(shift, 32);
                    dst.r64 = Cnum64::UNBOUNDED;
                    dst.update32();
                } else {
                    let shift = src.umin();
                    dst.r64 = Cnum64::from_srange(dst.smin() >> shift, dst.smax() >> shift);
                    dst.var_off = dst.var_off.arshift(shift, 64);
                    dst.r32 = Cnum32::UNBOUNDED;
                    dst.update();
                }
            }
        }
        if alu32 {
            dst.zext();
        }
        dst.sync();
        dst
    }

    /// The register with its low 32 bits known (`__mark_reg32_known`).
    fn with_known32(self, imm: u64) -> Self {
        let mut reg = self;
        reg.var_off = reg.var_off.with_subreg(Tnum::constant(imm & U32_MAX));
        reg.r32 = Cnum32::from_urange(imm & U32_MAX, imm & U32_MAX);
        reg
    }

    /// The register plus a constant, zero-extended after a 32-bit addition:
    /// the move `sync_linked_regs` gives a linked register by the difference
    /// of two offsets.
    pub(super) fn add_const(self, value: i64, add32: bool) -> Self {
        let constant = Self::known(value as u64);
        let mut reg = self;
        reg.r32 = reg.r32.add(constant.r32);
        reg.r64 = reg.r64.add(constant.r64);
        reg.var_off = reg.var_off.add(constant.var_off);
        if add32 {
            reg.zext();
        }
        reg.sync();
        reg
    }

    /// `BPF_NEG`
    pub(super) fn neg(self, alu32: bool) -> Self {
        let mut dst = Self::known(0);
        dst.r32 = dst.r32.add(self.r32.negate());
        dst.r64 = dst.r64.add(self.r64.negate());
        dst.var_off = self.var_off.neg();
        if alu32 {
            dst.zext();
        }
        dst.sync();
        dst
    }

    fn divide(&mut self, src: Self, signed: bool, alu32: bool) {
        match (signed, alu32) {
            (false, true) => {
                let divisor = src.u32_min();
                self.r32 = Cnum32::from_urange(self.u32_min() / divisor, self.u32_max() / divisor);
                self.r64 = Cnum64::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
            (false, false) => {
                let divisor = src.umin();
                self.r64 = Cnum64::from_urange(self.umin() / divisor, self.umax() / divisor);
                self.r32 = Cnum32::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
            (true, true) => {
                let (mut smin, mut smax) = (self.s32_min(), self.s32_max());
                let divisor = src.s32_min();
                if smin == i64::from(i32::MIN) && divisor == -1 {
                    if smax != i64::from(i32::MIN) {
                        smin = i64::from(i32::MIN);
                        smax = i64::from(i32::MAX);
                    }
                } else {
                    let (first, second) = (smin / divisor, smax / divisor);
                    smin = first.min(second);
                    smax = first.max(second);
                }
                self.r32 = Cnum32::from_srange(smin, smax);
                self.r64 = Cnum64::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
            (true, false) => {
                let (mut smin, mut smax) = (self.smin(), self.smax());
                let divisor = src.smin();
                if smin == i64::MIN && divisor == -1 {
                    if smax != i64::MIN {
                        smin = i64::MIN;
                        smax = i64::MAX;
                    }
                } else {
                    let (first, second) = (smin / divisor, smax / divisor);
                    smin = first.min(second);
                    smax = first.max(second);
                }
                self.r64 = Cnum64::from_srange(smin, smax);
                self.r32 = Cnum32::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
        }
    }

    fn modulo(&mut self, src: Self, signed: bool, alu32: bool) {
        match (signed, alu32) {
            (false, true) => {
                let res_max = src.u32_min() - 1;
                if self.u32_max() <= res_max {
                    return;
                }
                self.r32 = Cnum32::from_urange(0, self.u32_max().min(res_max));
                self.r64 = Cnum64::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
            (false, false) => {
                let res_max = src.umin() - 1;
                if self.umax() <= res_max {
                    return;
                }
                self.r64 = Cnum64::from_urange(0, self.umax().min(res_max));
                self.r32 = Cnum32::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
            (true, true) => {
                let divisor = src.s32_min();
                let res_max_abs = (divisor.unsigned_abs() - 1) as i64;
                let (smin, smax) = (self.s32_min(), self.s32_max());
                if smin >= -res_max_abs && smax <= res_max_abs {
                    return;
                }
                self.r32 = if smin >= 0 {
                    Cnum32::from_srange(0, smax.min(res_max_abs))
                } else if smax <= 0 {
                    Cnum32::from_srange(smin.max(-res_max_abs), 0)
                } else {
                    Cnum32::from_srange(-res_max_abs, res_max_abs)
                };
                self.r64 = Cnum64::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
            (true, false) => {
                let divisor = src.smin();
                let res_max_abs = divisor.unsigned_abs().wrapping_sub(1) as i64;
                let (smin, smax) = (self.smin(), self.smax());
                if smin >= -res_max_abs && smax <= res_max_abs {
                    return;
                }
                self.r64 = if smin >= 0 {
                    Cnum64::from_srange(0, smax.min(res_max_abs))
                } else if smax <= 0 {
                    Cnum64::from_srange(smin.max(-res_max_abs), 0)
                } else {
                    Cnum64::from_srange(-res_max_abs, res_max_abs)
                };
                self.r32 = Cnum32::UNBOUNDED;
                self.var_off = Tnum::UNKNOWN;
            }
        }
    }

    fn and32(&mut self, src: Self) {
        let var32 = self.var_off.subreg();
        if src.var_off.subreg().is_const() && var32.is_const() {
            self.r32 = Cnum32::from_urange(var32.value, var32.value);
            return;
        }
        self.r32 = Cnum32::from_urange(var32.value, self.u32_max().min(src.u32_max()));
    }

    fn and64(&mut self, src: Self) {
        if src.var_off.is_const() && self.var_off.is_const() {
            *self = Self::known(self.var_off.value);
            return;
        }
        self.r64 = Cnum64::from_urange(self.var_off.value, self.umax().min(src.umax()));
        self.update();
    }

    fn or32(&mut self, src: Self) {
        let var32 = self.var_off.subreg();
        if src.var_off.subreg().is_const() && var32.is_const() {
            self.r32 = Cnum32::from_urange(var32.value, var32.value);
            return;
        }
        self.r32 = Cnum32::from_urange(self.u32_min().max(src.u32_min()), var32.value | var32.mask);
    }

    fn or64(&mut self, src: Self) {
        if src.var_off.is_const() && self.var_off.is_const() {
            *self = Self::known(self.var_off.value);
            return;
        }
        self.r64 = Cnum64::from_urange(
            self.umin().max(src.umin()),
            self.var_off.value | self.var_off.mask,
        );
        self.update();
    }

    fn xor32(&mut self, src: Self) {
        let var32 = self.var_off.subreg();
        if src.var_off.subreg().is_const() && var32.is_const() {
            self.r32 = Cnum32::from_urange(var32.value, var32.value);
            return;
        }
        self.r32 = Cnum32::from_urange(var32.value, var32.value | var32.mask);
    }

    fn xor64(&mut self, src: Self) {
        if src.var_off.is_const() && self.var_off.is_const() {
            *self = Self::known(self.var_off.value);
            return;
        }
        self.r64 = Cnum64::from_urange(self.var_off.value, self.var_off.value | self.var_off.mask);
    }

    fn lsh32(&mut self, umin: u64, umax: u64) {
        if umax > 31 || self.u32_max() > 1_u64 << (31 - umax) {
            self.r32 = Cnum32::from_urange(0, U32_MAX);
        } else {
            self.r32 = Cnum32::from_urange(self.u32_min() << umin, self.u32_max() << umax);
        }
    }

    fn lsh64(&mut self, umin: u64, umax: u64) {
        let signed = if umin == 32 && umax == 32 {
            Cnum64::from_srange(self.s32_min() << 32, self.s32_max() << 32)
        } else {
            Cnum64::UNBOUNDED
        };
        let unsigned = if umax > 63 || self.umax() > 1_u64 << (63 - umax) {
            Cnum64::UNBOUNDED
        } else {
            Cnum64::from_urange(self.umin() << umin, self.umax() << umax)
        };
        self.r64 = unsigned.intersect(signed);
    }

    /// `is_scalar_branch_taken`: `Some(true)` where the jump goes on every
    /// path, `Some(false)` where the fall-through holds every path.
    pub(super) fn branch_taken(self, other: Self, jump: Jump, jmp32: bool) -> Option<bool> {
        let (reg1, reg2) = (self, other);
        let (t1, t2) = if jmp32 {
            (reg1.var_off.subreg(), reg2.var_off.subreg())
        } else {
            (reg1.var_off, reg2.var_off)
        };
        let (umin1, umax1, smin1, smax1) = if jmp32 {
            (reg1.u32_min(), reg1.u32_max(), reg1.s32_min(), reg1.s32_max())
        } else {
            (reg1.umin(), reg1.umax(), reg1.smin(), reg1.smax())
        };
        let (umin2, umax2, smin2, smax2) = if jmp32 {
            (reg2.u32_min(), reg2.u32_max(), reg2.s32_min(), reg2.s32_max())
        } else {
            (reg2.umin(), reg2.umax(), reg2.smin(), reg2.smax())
        };
        let disjoint32 = || {
            !jmp32
                && (reg1.u32_min() > reg2.u32_max()
                    || reg1.u32_max() < reg2.u32_min()
                    || reg1.s32_min() > reg2.s32_max()
                    || reg1.s32_max() < reg2.s32_min())
        };
        let decided = match jump {
            Jump::Eq | Jump::Ne => {
                let equal = if t1.is_const() && t2.is_const() {
                    Some(t1.value == t2.value)
                } else if !t1.overlap(t2)
                    || umin1 > umax2
                    || umax1 < umin2
                    || smin1 > smax2
                    || smax1 < smin2
                    || disjoint32()
                {
                    Some(false)
                } else {
                    None
                };
                equal.map(|equal| equal == (jump == Jump::Eq))
            }
            Jump::Gt => decide(umin1 > umax2, umax1 <= umin2),
            Jump::Sgt => decide(smin1 > smax2, smax1 <= smin2),
            Jump::Lt => decide(umax1 < umin2, umin1 >= umax2),
            Jump::Slt => decide(smax1 < smin2, smin1 >= smax2),
            Jump::Ge => decide(umin1 >= umax2, umax1 < umin2),
            Jump::Sge => decide(smin1 >= smax2, smax1 < smin2),
            Jump::Le => decide(umax1 <= umin2, umin1 > umax2),
            Jump::Sle => decide(smax1 <= smin2, smin1 > smax2),
        };
        if decided.is_some() {
            return decided;
        }
        // `simulate_both_branches_taken`
        let (false1, false2) = Self::refine(reg1, reg2, jump.reverse(), jmp32);
        if false1.violation() || false2.violation() {
            return Some(true);
        }
        let (true1, true2) = Self::refine(reg1, reg2, jump, jmp32);
        if true1.violation() || true2.violation() {
            return Some(false);
        }
        None
    }

    /// Both registers on the branch where `reg1 <jump> reg2` holds
    /// (`regs_refine_cond_op` and `reg_bounds_sync`).
    pub(super) fn refine(reg1: Self, reg2: Self, jump: Jump, jmp32: bool) -> (Self, Self) {
        let (mut a, mut b, jump, swapped) = match jump {
            Jump::Ge | Jump::Gt | Jump::Sge | Jump::Sgt => (reg2, reg1, jump.flip(), true),
            _ => (reg1, reg2, jump, false),
        };
        match jump {
            Jump::Eq => {
                if jmp32 {
                    a.r32 = a.r32.intersect(b.r32);
                    b.r32 = a.r32;
                    let t = a.var_off.subreg().intersect(b.var_off.subreg());
                    a.var_off = a.var_off.with_subreg(t);
                    b.var_off = b.var_off.with_subreg(t);
                } else {
                    a.r64 = a.r64.intersect(b.r64);
                    b.r64 = a.r64;
                    a.var_off = a.var_off.intersect(b.var_off);
                    b.var_off = a.var_off;
                }
            }
            Jump::Ne => {
                let (target, constant) = if b.is_reg_const(jmp32) {
                    (&mut a, b)
                } else if a.is_reg_const(jmp32) {
                    (&mut b, a)
                } else {
                    (&mut a, b)
                };
                if constant.is_reg_const(jmp32) {
                    let value = if jmp32 {
                        constant.var_off.subreg().value
                    } else {
                        constant.var_off.value
                    };
                    if jmp32 {
                        target.r32 = target.r32.intersect(Cnum32 {
                            base: value.wrapping_add(1) & U32_MAX,
                            size: U32_MAX - 1,
                        });
                    } else {
                        target.r64 = target
                            .r64
                            .intersect(Cnum64 { base: value.wrapping_add(1), size: u64::MAX - 1 });
                    }
                }
            }
            Jump::Le => {
                if jmp32 {
                    a.r32 = a.r32.intersect(Cnum32::from_urange(0, b.u32_max()));
                    b.r32 = b.r32.intersect(Cnum32::from_urange(a.u32_min(), U32_MAX));
                } else {
                    a.r64 = a.r64.intersect(Cnum64::from_urange(0, b.umax()));
                    b.r64 = b.r64.intersect(Cnum64::from_urange(a.umin(), u64::MAX));
                }
            }
            Jump::Lt => {
                if jmp32 {
                    a.r32 = a
                        .r32
                        .intersect(Cnum32::from_urange(0, b.u32_max().wrapping_sub(1) & U32_MAX));
                    b.r32 = b.r32.intersect(Cnum32::from_urange(
                        a.u32_min().wrapping_add(1) & U32_MAX,
                        U32_MAX,
                    ));
                } else {
                    a.r64 = a.r64.intersect(Cnum64::from_urange(0, b.umax().wrapping_sub(1)));
                    b.r64 =
                        b.r64.intersect(Cnum64::from_urange(a.umin().wrapping_add(1), u64::MAX));
                }
            }
            Jump::Sle => {
                if jmp32 {
                    a.r32 = a.r32.intersect(Cnum32::from_srange(i64::from(i32::MIN), b.s32_max()));
                    b.r32 = b.r32.intersect(Cnum32::from_srange(a.s32_min(), i64::from(i32::MAX)));
                } else {
                    a.r64 = a.r64.intersect(Cnum64::from_srange(i64::MIN, b.smax()));
                    b.r64 = b.r64.intersect(Cnum64::from_srange(a.smin(), i64::MAX));
                }
            }
            Jump::Slt => {
                if jmp32 {
                    let high = i64::from((b.s32_max() as i32).wrapping_sub(1));
                    let low = i64::from((a.s32_min() as i32).wrapping_add(1));
                    a.r32 = a.r32.intersect(Cnum32::from_srange(i64::from(i32::MIN), high));
                    b.r32 = b.r32.intersect(Cnum32::from_srange(low, i64::from(i32::MAX)));
                } else {
                    a.r64 =
                        a.r64.intersect(Cnum64::from_srange(i64::MIN, b.smax().wrapping_sub(1)));
                    b.r64 =
                        b.r64.intersect(Cnum64::from_srange(a.smin().wrapping_add(1), i64::MAX));
                }
            }
            Jump::Ge | Jump::Gt | Jump::Sge | Jump::Sgt => {}
        }
        a.sync();
        b.sync();
        if swapped { (b, a) } else { (a, b) }
    }

    fn is_reg_const(self, jmp32: bool) -> bool {
        if jmp32 { self.var_off.subreg().is_const() } else { self.var_off.is_const() }
    }

    /// The register on the branch where `reg & mask` is nonzero (`BPF_JSET`)
    /// or zero (`BPF_JSET | BPF_X`), `regs_refine_cond_op` and
    /// `reg_bounds_sync`.
    pub(super) fn jset(self, mask: u64, nonzero: bool, jmp32: bool) -> Self {
        let mut reg = self;
        if nonzero {
            if mask.is_power_of_two() {
                if jmp32 {
                    let t = reg.var_off.subreg().or(Tnum::constant(mask));
                    reg.var_off = reg.var_off.with_subreg(t);
                } else {
                    reg.var_off = reg.var_off.or(Tnum::constant(mask));
                }
            }
        } else {
            reg.r64 = Cnum64::UNBOUNDED;
            reg.r32 = Cnum32::UNBOUNDED;
            if jmp32 {
                let t = reg.var_off.subreg().and(Tnum::constant(!mask));
                reg.var_off = reg.var_off.with_subreg(t);
            } else {
                reg.var_off = reg.var_off.and(Tnum::constant(!mask));
            }
        }
        reg.sync();
        reg
    }

    /// The register a byte swap of its low `bits` bits leaves
    /// (`scalar_byte_swap` of `BPF_END | BPF_ALU64`).
    pub(super) fn bswap(self, bits: u32) -> Self {
        let mut reg = self;
        reg.var_off = match bits {
            16 => Tnum {
                value: u64::from((reg.var_off.value as u16).swap_bytes()),
                mask: u64::from((reg.var_off.mask as u16).swap_bytes()),
            },
            32 => Tnum {
                value: u64::from((reg.var_off.value as u32).swap_bytes()),
                mask: u64::from((reg.var_off.mask as u32).swap_bytes()),
            },
            _ => {
                Tnum { value: reg.var_off.value.swap_bytes(), mask: reg.var_off.mask.swap_bytes() }
            }
        };
        reg.r64 = Cnum64::UNBOUNDED;
        reg.r32 = Cnum32::UNBOUNDED;
        if bits == 16 || bits == 32 {
            reg.coerce(bits);
        }
        reg.sync();
        reg
    }
}

fn decide(taken: bool, untaken: bool) -> Option<bool> {
    if taken {
        Some(true)
    } else if untaken {
        Some(false)
    } else {
        None
    }
}

pub(super) fn sign_extend(bits: u32, value: u64) -> i64 {
    if bits >= 64 {
        value as i64
    } else {
        let shift = 64 - bits;
        ((value << shift) as i64) >> shift
    }
}

/// `scalar32_min_max_mul`
fn mul32(dst: Register, src: Register) -> Cnum32 {
    let (mut umin, mut umax) = (dst.u32_min() as u32, dst.u32_max() as u32);
    let (smin, smax) = (dst.s32_min() as i32, dst.s32_max() as i32);
    match (umax.checked_mul(src.u32_max() as u32), umin.checked_mul(src.u32_min() as u32)) {
        (Some(high), Some(low)) => {
            umax = high;
            umin = low;
        }
        _ => {
            umin = 0;
            umax = u32::MAX;
        }
    }
    let (src_smin, src_smax) = (src.s32_min() as i32, src.s32_max() as i32);
    let products = [
        smin.checked_mul(src_smin),
        smin.checked_mul(src_smax),
        smax.checked_mul(src_smin),
        smax.checked_mul(src_smax),
    ];
    let (smin, smax) = if products.iter().all(Option::is_some) {
        let values = products.map(Option::unwrap_or_default);
        (values.iter().copied().min().unwrap_or(0), values.iter().copied().max().unwrap_or(0))
    } else {
        (i32::MIN, i32::MAX)
    };
    Cnum32::from_urange(u64::from(umin), u64::from(umax))
        .intersect(Cnum32::from_srange(i64::from(smin), i64::from(smax)))
}

/// `scalar_min_max_mul`
fn mul64(dst: Register, src: Register) -> Cnum64 {
    let (mut umin, mut umax) = (dst.umin(), dst.umax());
    match (umax.checked_mul(src.umax()), umin.checked_mul(src.umin())) {
        (Some(high), Some(low)) => {
            umax = high;
            umin = low;
        }
        _ => {
            umin = 0;
            umax = u64::MAX;
        }
    }
    let (smin, smax) = (dst.smin(), dst.smax());
    let products = [
        smin.checked_mul(src.smin()),
        smin.checked_mul(src.smax()),
        smax.checked_mul(src.smin()),
        smax.checked_mul(src.smax()),
    ];
    let (smin, smax) = if products.iter().all(Option::is_some) {
        let values = products.map(Option::unwrap_or_default);
        (values.iter().copied().min().unwrap_or(0), values.iter().copied().max().unwrap_or(0))
    } else {
        (i64::MIN, i64::MAX)
    };
    Cnum64::from_urange(umin, umax).intersect(Cnum64::from_srange(smin, smax))
}
