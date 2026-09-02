use core::ops::{Add, Div, Mul, Neg, Sub};

use super::{
    ErrorKind, FixedMemory, Instruction, PortableHost, Result,
    state::{Machine, failure},
};
use crate::consts::{
    CONVERSIONS, FIRST_DOUBLE_COMPARE, FIRST_INTEGER_FROM_FLOAT,
    FIRST_SATURATING_FROM_FLOAT, FIRST_SINGLE_COMPARE,
};

impl<M, H> Machine<'_, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Executes one scalar PolyASM float instruction.
    ///
    /// Every operand is a float-bank slot but the ones the opcode itself
    /// names in the integer bank, and an `f32` occupies a slot's low half,
    /// exactly where a single-precision load and constant leave one.
    ///
    /// The four comparison orderings repeat once per width, so the width
    /// chooses the bank and the distance from that width's first ordinal
    /// chooses the ordering.
    pub(super) fn float(
        &mut self,
        operation: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let [dst, src1, src2, src3, ..] = instruction.regs;
        match operation {
            42 => self.set_float_bits64(dst, self.float_bits64(src1)),
            44 => self.set32(dst, self.float_bits32(src1)),
            45 => self.set64(dst, self.float_bits64(src1)),
            46 => self.set_float_bits32(dst, self.get32(src1)),
            47 => self.set_float_bits64(dst, self.get64(src1)),
            48 => self.set_float_bits32(dst, instruction.aux),
            49 => self.set_float_bits64(dst, instruction.immediate as u64),
            50..=57 => {
                let ordered = if operation < FIRST_DOUBLE_COMPARE {
                    compare(
                        operation.wrapping_sub(FIRST_SINGLE_COMPARE),
                        self.float32(src1),
                        self.float32(src2),
                    )
                } else {
                    compare(
                        operation.wrapping_sub(FIRST_DOUBLE_COMPARE),
                        self.float64(src1),
                        self.float64(src2),
                    )
                }
                .ok_or_else(|| {
                    failure(
                        ErrorKind::UnsupportedInstruction,
                        function,
                        instruction.pc,
                    )
                })?;
                self.set32(dst, u32::from(ordered));
            }
            58 => {
                let source = if self.get32(src1) == 0 { src3 } else { src2 };
                self.set_float_bits32(dst, self.float_bits32(source));
            }
            59 => {
                let source = if self.get32(src1) == 0 { src3 } else { src2 };
                self.set_float_bits64(dst, self.float_bits64(source));
            }
            60 => self.set_float32(dst, self.float64(src1) as f32),
            61 => self.set_float64(dst, f64::from(self.float32(src1))),
            62 => self.set_float32(dst, self.get32(src1) as i32 as f32),
            63 => self.set_float32(dst, self.get32(src1) as f32),
            64 => self.set_float32(dst, self.get64(src1) as i64 as f32),
            65 => self.set_float32(dst, self.get64(src1) as f32),
            66 => self.set_float64(dst, f64::from(self.get32(src1) as i32)),
            67 => self.set_float64(dst, f64::from(self.get32(src1))),
            68 => self.set_float64(dst, self.get64(src1) as i64 as f64),
            69 => self.set_float64(dst, self.get64(src1) as f64),
            70..=85 => {
                self.integer_from_float(operation, instruction, function)?
            }
            86 => self.binary32(instruction, f32::copysign),
            87 => self.binary64(instruction, f64::copysign),
            88 => self.binary32(instruction, Add::add),
            89 => self.binary32(instruction, Sub::sub),
            91 => self.binary32(instruction, Mul::mul),
            93 => self.binary32(instruction, Div::div),
            95 => self.binary32(instruction, Float::fmaximum),
            96 => self.binary32(instruction, Float::fminimum),
            97 => self.unary32(instruction, Float::trunc),
            100 => self.unary32(instruction, Float::floor),
            103 => self.unary32(instruction, Float::ceil),
            106 => self.unary32(instruction, Float::nearest),
            107 => self.unary32(instruction, Float::sqrt),
            110 => self.unary32(instruction, Neg::neg),
            112 => self.unary32(instruction, f32::abs),
            113 => self.binary64(instruction, Add::add),
            114 => self.binary64(instruction, Sub::sub),
            115 => self.binary64(instruction, Mul::mul),
            116 => self.binary64(instruction, Div::div),
            118 => self.binary64(instruction, Float::fmaximum),
            119 => self.binary64(instruction, Float::fminimum),
            120 => self.unary64(instruction, Float::trunc),
            121 => self.unary64(instruction, Float::floor),
            122 => self.unary64(instruction, Float::ceil),
            123 => self.unary64(instruction, Float::nearest),
            126 => self.unary64(instruction, Float::sqrt),
            127 => self.unary64(instruction, Neg::neg),
            128 => self.unary64(instruction, f64::abs),
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        }
        Ok(())
    }

    /// Executes one float-to-integer conversion.
    ///
    /// The sixteen opcodes are one regular table: the signedness alternates,
    /// the source width alternates in pairs, the result width halves each
    /// group, and the second group saturates exactly where the first traps.
    /// Every source widens to `f64` first, which is exact for an `f32` and
    /// lets one bound table decide both source widths.
    ///
    /// A NaN names no integer at all and a magnitude outside the bounds names
    /// none of this width; both fail the one way, in the trapping group only.
    fn integer_from_float(
        &mut self,
        operation: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let index =
            operation.wrapping_sub(FIRST_INTEGER_FROM_FLOAT) % CONVERSIONS;
        let signed = index.is_multiple_of(2);
        let wide = index >= CONVERSIONS / 2;
        let [dst, src, ..] = instruction.regs;
        let value = if (index / 2).is_multiple_of(2) {
            f64::from(self.float32(src))
        } else {
            self.float64(src)
        };
        if operation < FIRST_SATURATING_FROM_FLOAT {
            let (low, high) = conversion_bounds(signed, wide);
            if value.is_nan() || value.trunc() <= low || value.trunc() >= high {
                return Err(failure(
                    ErrorKind::NumericOverflow,
                    function,
                    instruction.pc,
                ));
            }
        }
        match (signed, wide) {
            (false, false) => self.set32(dst, value as u32),
            (false, true) => self.set64(dst, value as u64),
            (true, false) => self.set32(dst, value as i32 as u32),
            (true, true) => self.set64(dst, value as i64 as u64),
        }
        Ok(())
    }

    /// Applies a two-operand single-precision operation.
    ///
    /// The operation arrives as a function pointer rather than an opcode, so
    /// the caller's match maps opcode to behaviour once and this holds the
    /// register plumbing that every one of them shares.
    #[inline]
    fn binary32(
        &mut self,
        instruction: &Instruction,
        operation: fn(f32, f32) -> f32,
    ) {
        let [dst, src1, src2, ..] = instruction.regs;
        let value = operation(self.float32(src1), self.float32(src2));
        self.set_float32(dst, value);
    }

    /// The double-precision twin of [`Machine::binary32`], separate because the
    /// register accessors differ in width rather than because the shape does.
    #[inline]
    fn binary64(
        &mut self,
        instruction: &Instruction,
        operation: fn(f64, f64) -> f64,
    ) {
        let [dst, src1, src2, ..] = instruction.regs;
        let value = operation(self.float64(src1), self.float64(src2));
        self.set_float64(dst, value);
    }

    /// Applies a one-operand single-precision operation, with the same split
    /// between plumbing here and opcode mapping at the call site.
    #[inline]
    fn unary32(
        &mut self,
        instruction: &Instruction,
        operation: fn(f32) -> f32,
    ) {
        let [dst, src, ..] = instruction.regs;
        let value = operation(self.float32(src));
        self.set_float32(dst, value);
    }

    /// The double-precision twin of [`Machine::unary32`].
    #[inline]
    fn unary64(
        &mut self,
        instruction: &Instruction,
        operation: fn(f64) -> f64,
    ) {
        let [dst, src, ..] = instruction.regs;
        let value = operation(self.float64(src));
        self.set_float64(dst, value);
    }
}

/// The exclusive bounds one truncated float must fall strictly inside to name
/// an integer of the given signedness and width.
///
/// Both bounds are `f64` at both source widths: every `f32` is an `f64`
/// exactly, and no `f32` lies between an `f64` bound and the nearest `f32`
/// one, so one table decides the `f32` and the `f64` conversions alike.
const fn conversion_bounds(signed: bool, wide: bool) -> (f64, f64) {
    match (signed, wide) {
        (false, false) => (-1.0, 4294967296.0),
        (false, true) => (-1.0, 18446744073709551616.0),
        (true, false) => (-2147483649.0, 2147483648.0),
        (true, true) => (-9223372036854777856.0, 9223372036854775808.0),
    }
}

/// Answers one of the four orderings a float comparison opcode names, or
/// nothing where the position names no ordering.
///
/// An `Option` rather than a fifth ordering: the caller derives the position
/// from an ordinal its own dispatch has already bounded, so the absent answer
/// is unreachable there, and saying so as absence keeps the decision with the
/// caller that has the instruction to report.
fn compare<T>(operation: u32, a: T, b: T) -> Option<bool>
where
    T: PartialOrd,
{
    match operation {
        0 => Some(a == b),
        1 => Some(a != b),
        2 => Some(a < b),
        3 => Some(a <= b),
        _ => None,
    }
}

/// The rounding and the extrema `core` leaves to a `no_std` float.
///
/// `core` offers rounding only as free functions, canonicalizes no NaN when
/// it rounds, and orders `-0` with `+0`. PolyASM is IEEE 754-2019 on all three
/// counts, so both corrections are written here once and each width supplies
/// nothing but the primitive it rounds with.
trait Float: Copy + PartialOrd + Add<Output = Self> {
    /// The one NaN a rounding operation answers.
    const NOT_A_NUMBER: Self;

    /// Whether this value is a NaN, which decides whether a rounding operation
    /// answers [`Float::NOT_A_NUMBER`] instead of the operand.
    fn is_nan(self) -> bool;
    /// Whether the sign bit is set, including for `-0`. This is what lets the
    /// minimum and maximum operations order `-0` below `+0`, which `PartialOrd`
    /// does not.
    fn is_sign_negative(self) -> bool;
    /// The complement, kept as its own method rather than a negation so that
    /// the call sites read as the comparison they are making.
    fn is_sign_positive(self) -> bool;
    /// `core`'s own rounding toward positive infinity, uncorrected.
    ///
    /// Named `raw_` because it does not canonicalize NaN; the wrapper above is
    /// what makes it IEEE 754-2019.
    fn raw_ceil(self) -> Self;
    /// `core`'s rounding toward negative infinity, uncorrected for the same
    /// reason.
    fn raw_floor(self) -> Self;
    /// `core`'s round-half-to-even, uncorrected for the same reason.
    fn raw_nearest(self) -> Self;
    /// `core`'s rounding toward zero, uncorrected for the same reason.
    fn raw_trunc(self) -> Self;
    /// Square root, which needs no correction: it is already correctly rounded
    /// and already propagates NaN the way the spec requires, so there is no
    /// wrapper.
    fn sqrt(self) -> Self;

    /// Rounds up, answering one canonical NaN rather than the operand's own.
    #[inline]
    fn ceil(self) -> Self {
        self.canonical(Self::raw_ceil)
    }

    /// Rounds down, canonicalizing a NaN as `ceil` does.
    #[inline]
    fn floor(self) -> Self {
        self.canonical(Self::raw_floor)
    }

    /// IEEE 754-2019 `maximum`: a NaN answers a NaN, and `+0` outranks `-0`.
    #[inline]
    fn fmaximum(self, other: Self) -> Self {
        if self > other {
            self
        } else if other > self {
            other
        } else if self == other {
            if self.is_sign_positive() && other.is_sign_negative() {
                self
            } else {
                other
            }
        } else {
            // Neither ordered nor equal names a NaN operand, whose own
            // payload the sum carries into the answer.
            self + other
        }
    }

    /// IEEE 754-2019 `minimum`: a NaN answers a NaN, and `-0` outranks `+0`.
    #[inline]
    fn fminimum(self, other: Self) -> Self {
        if self < other {
            self
        } else if other < self {
            other
        } else if self == other {
            if self.is_sign_negative() && other.is_sign_positive() {
                self
            } else {
                other
            }
        } else {
            self + other
        }
    }

    /// Rounds to the nearest integer, ties to even, canonicalizing a NaN.
    #[inline]
    fn nearest(self) -> Self {
        self.canonical(Self::raw_nearest)
    }

    /// Rounds toward zero, canonicalizing a NaN.
    #[inline]
    fn trunc(self) -> Self {
        self.canonical(Self::raw_trunc)
    }

    /// Applies one rounding, which answers a canonical NaN for a NaN.
    #[inline]
    fn canonical(self, round: fn(Self) -> Self) -> Self {
        if self.is_nan() {
            Self::NOT_A_NUMBER
        } else {
            round(self)
        }
    }
}

/// Implements [`Float`] for one width from the `core` primitives it rounds
/// with, the corrections above being the same at every width.
macro_rules! impl_float {
    ($(
        $primitive:ty,
        $ceil:path,
        $floor:path,
        $nearest:path,
        $sqrt:path,
        $trunc:path;
    )*) => {$(
        impl Float for $primitive {
            /// The primitive's own quiet NaN, which is the canonical pattern this
            /// interpreter answers with.
            const NOT_A_NUMBER: Self = <$primitive>::NAN;

            /// Forwards to the primitive; the trait exists to name these uniformly across
            /// widths, not to change them.
            #[inline]
            fn is_nan(self) -> bool {
                <$primitive>::is_nan(self)
            }

            /// Forwards to the primitive.
            #[inline]
            fn is_sign_negative(self) -> bool {
                <$primitive>::is_sign_negative(self)
            }

            /// Forwards to the primitive.
            #[inline]
            fn is_sign_positive(self) -> bool {
                <$primitive>::is_sign_positive(self)
            }

            /// Calls the free function the macro was given, because `core` offers these
            /// only as free functions in a `no_std` build.
            #[inline]
            fn raw_ceil(self) -> Self {
                $ceil(self)
            }

            /// Calls the free function the macro was given.
            #[inline]
            fn raw_floor(self) -> Self {
                $floor(self)
            }

            /// Calls the free function the macro was given.
            #[inline]
            fn raw_nearest(self) -> Self {
                $nearest(self)
            }

            /// Calls the free function the macro was given.
            #[inline]
            fn raw_trunc(self) -> Self {
                $trunc(self)
            }

            /// Calls the free function the macro was given.
            #[inline]
            fn sqrt(self) -> Self {
                $sqrt(self)
            }
        }
    )*};
}

impl_float![
    f32,
    ::core::f32::math::ceil,
    ::core::f32::math::floor,
    ::core::f32::math::round_ties_even,
    ::core::f32::math::sqrt,
    ::core::f32::math::trunc;
    f64,
    ::core::f64::math::ceil,
    ::core::f64::math::floor,
    ::core::f64::math::round_ties_even,
    ::core::f64::math::sqrt,
    ::core::f64::math::trunc;
];
