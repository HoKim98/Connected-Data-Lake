use core::{fmt, iter, marker::Destruct, ops};

mod sealed {
    #[doc(hidden)]
    pub trait Sealed {}
}

/// A trait for primitive types.
///
/// It is a `const trait`, so every method here answers in a `const` context
/// as well as at run time. A crate that calls one from a `const` or a
/// `static` needs `#![feature(const_trait_impl)]` of its own; that gate is
/// what lets a specification's constant be narrowed where it is used instead
/// of being restated at the width the use needs.
///
/// No method here is named for something [`Ord`] names. A trait
/// method that shares a name with an inherent one is ambiguous at every call
/// site that has the trait in scope, so importing the trait would break calls
/// that are written before it arrived. Saturation is spelled `_or_max`,
/// fallible narrowing `try_to_*`, and rounding `_rounded`, none of which
/// collides with a name [`core`] gives a primitive.
pub const trait Primitive
where
    Self: Copy
        + [const] Default
        + [const] Eq
        + [const] Ord
        + [const] Destruct
        + [const] ops::Add<Output = Self>
        + [const] ops::BitAnd<Output = Self>
        + [const] ops::Sub<Output = Self>
        + fmt::Debug
        + fmt::Display
        + iter::Step
        + ::zerocopy::FromBytes
        + ::zerocopy::IntoBytes
        + self::sealed::Sealed,
{
    /// The zero `0`.
    const ZERO: Self;

    /// The one `1`.
    const ONE: Self;

    /// The two `2`.
    const TWO: Self;

    /// The two `3`.
    const THREE: Self;

    /// The minimum.
    const MIN: Self;

    /// The maximum.
    const MAX: Self;

    /// Checked addition.
    /// More documents on [`i32::checked_add`].
    fn checked_add(self, rhs: Self) -> Option<Self>
    where
        Self: Sized;

    /// Checked subtraction.
    /// More documents on [`i32::checked_sub`].
    fn checked_sub(self, rhs: Self) -> Option<Self>
    where
        Self: Sized;

    /// Converts an [`isize`]. The sign bit is retained.
    ///
    /// # Safety
    ///
    /// The value should be in the `T::MIN..=T::MAX`.
    unsafe fn from_isize_unchecked(value: isize) -> Self
    where
        Self: Sized;

    /// Converts an [`isize`]. Returns the maximum if failed. The sign bit is
    /// retained.
    fn from_isize_or_max(value: isize) -> Self
    where
        Self: Sized;

    /// Converts an [`usize`]. The sign bit is retained.
    ///
    /// # Safety
    ///
    /// The value should be in the `T::MIN..=T::MAX`.
    unsafe fn from_usize_unchecked(value: usize) -> Self
    where
        Self: Sized;

    /// Converts an [`isize`]. Returns the maximum if failed. The sign bit is
    /// retained.
    fn from_usize_or_max(value: usize) -> Self
    where
        Self: Sized;

    /// Saturating addition.
    /// More documents on [`i32::saturating_add`].
    fn saturating_add(self, rhs: Self) -> Self
    where
        Self: Sized;

    /// Saturating subtraction.
    /// More documents on [`i32::saturating_sub`].
    fn saturating_sub(self, rhs: Self) -> Self
    where
        Self: Sized;

    /// Converts it into [`f32`], rounded to the value that type holds nearest
    /// to this one.
    ///
    /// The conversion is total and inexact. An [`f32`] carries twenty-four
    /// significand bits, so an integer wider than that answers its nearest
    /// representable neighbour, a tie going to the neighbour whose
    /// significand is even, and a magnitude past the type's range answers an
    /// infinity. The loss is named the way saturation is named `_or_max`, so
    /// a site that cannot afford rounding does not reach this by accident.
    /// Where the conversion is exact, [`f32::from`] says so and should be
    /// preferred.
    fn to_f32_rounded(self) -> f32
    where
        Self: Sized;

    /// Converts it into [`f64`], rounded to the value that type holds nearest
    /// to this one.
    ///
    /// The conversion is total and inexact. An [`f64`] carries fifty-three
    /// significand bits, so an integer wider than that answers its nearest
    /// representable neighbour, a tie going to the neighbour whose significand
    /// is even, and a magnitude past the type's range answers an infinity.
    /// Where the conversion is exact (every type up to and including [`u32`]
    /// and [`i32`]) [`f64::from`] says so and should be preferred.
    fn to_f64_rounded(self) -> f64
    where
        Self: Sized;

    /// Converts it into [`i32`]. The sign bit is retained.
    ///
    /// The name marks the narrowing the way [`Self::to_isize_unchecked`] does:
    /// the value is not checked, so a site reaches this only where something
    /// other than the type says the value fits. A field a kernel fills with a
    /// sub-second count is such a place; a length a caller chose is not, and
    /// [`Self::try_to_i32`] is what answers there.
    ///
    /// # Safety
    ///
    /// The value should be in the `i32::MIN..=i32::MAX`.
    unsafe fn to_i32_unchecked(self) -> i32
    where
        Self: Sized;

    /// Converts it into [`u16`]. The sign bit is retained.
    ///
    /// The name marks the narrowing the way [`Self::to_usize_unchecked`] does,
    /// and the same rule applies: a site reaches this only where something
    /// other than the type says the value fits, such as a count whose keys are
    /// themselves [`u16`]. Where the caller chose the value,
    /// [`Self::try_to_u16`] is what answers.
    ///
    /// # Safety
    ///
    /// The value should be in the `u16::MIN..=u16::MAX`.
    unsafe fn to_u16_unchecked(self) -> u16
    where
        Self: Sized;

    /// Converts it into [`u32`]. The sign bit is retained.
    ///
    /// The name marks the narrowing the way [`Self::to_usize_unchecked`] does,
    /// and the same rule applies: a site reaches this only where something
    /// other than the type says the value fits, such as the size of a struct
    /// a few words wide. Where the caller chose the value,
    /// [`Self::try_to_u32`] is what answers.
    ///
    /// # Safety
    ///
    /// The value should be in the `u32::MIN..=u32::MAX`.
    unsafe fn to_u32_unchecked(self) -> u32
    where
        Self: Sized;

    /// Converts it into [`isize`]. Returns the maximum if failed. The sign bit
    /// is retained.
    fn to_isize_or_max(self) -> isize
    where
        Self: Sized;

    /// Converts it into [`isize`]. The sign bit is retained.
    ///
    /// # Safety
    ///
    /// The value should be in the `isize::MIN..=isize::MAX`.
    unsafe fn to_isize_unchecked(self) -> isize
    where
        Self: Sized;

    /// Converts it into [`usize`]. Returns the maximum if failed. The sign bit
    /// is retained.
    fn to_usize_or_max(self) -> usize
    where
        Self: Sized;

    /// Converts it into [`usize`]. The sign bit is retained.
    ///
    /// # Safety
    ///
    /// The value should be in the `usize::MIN..=usize::MAX`.
    unsafe fn to_usize_unchecked(self) -> usize
    where
        Self: Sized;

    /// Converts an [`isize`] if possible. The sign bit is retained.
    fn try_from_isize(value: isize) -> Option<Self>
    where
        Self: Sized;

    /// Converts an [`isize`] if possible. The sign bit is retained.
    fn try_from_usize(value: usize) -> Option<Self>
    where
        Self: Sized;

    /// Converts it into [`i8`], answering [`None`] when the value does not
    /// fit.
    fn try_to_i8(self) -> Option<i8>
    where
        Self: Sized;

    /// Converts it into [`i16`], answering [`None`] when the value does not
    /// fit.
    fn try_to_i16(self) -> Option<i16>
    where
        Self: Sized;

    /// Converts it into [`i32`], answering [`None`] when the value does not
    /// fit.
    fn try_to_i32(self) -> Option<i32>
    where
        Self: Sized;

    /// Converts it into [`isize`], answering [`None`] when the value does not
    /// fit.
    fn try_to_isize(self) -> Option<isize>
    where
        Self: Sized;

    /// Converts it into [`u8`], answering [`None`] when the value does not
    /// fit.
    fn try_to_u8(self) -> Option<u8>
    where
        Self: Sized;

    /// Converts it into [`u16`], answering [`None`] when the value does not
    /// fit.
    fn try_to_u16(self) -> Option<u16>
    where
        Self: Sized;

    /// Converts it into [`u32`], answering [`None`] when the value does not
    /// fit.
    fn try_to_u32(self) -> Option<u32>
    where
        Self: Sized;

    /// Converts it into [`usize`], answering [`None`] when the value does not
    /// fit.
    fn try_to_usize(self) -> Option<usize>
    where
        Self: Sized;

    /// Unchecked addition.
    /// More documents on [`i32::unchecked_add`].
    ///
    /// # Safety
    ///
    /// This results in undefined behavior when i.e. when [`Self::checked_add`]
    /// would return `None`.
    unsafe fn unchecked_add(self, rhs: Self) -> Self
    where
        Self: Sized;

    /// Unchecked subtraction.
    /// More documents on [`i32::unchecked_sub`].
    ///
    /// # Safety
    ///
    /// This results in undefined behavior when i.e. when [`Self::checked_sub`]
    /// would return `None`.
    unsafe fn unchecked_sub(self, rhs: Self) -> Self
    where
        Self: Sized;

    /// Wrapping (modular) addition.
    /// More documents on [`i32::wrapping_add`].
    fn wrapping_add(self, rhs: Self) -> Self
    where
        Self: Sized;

    /// Wrapping (modular) subtraction.
    /// More documents on [`i32::wrapping_sub`].
    fn wrapping_sub(self, rhs: Self) -> Self
    where
        Self: Sized;
}

/// A trait for floating-point primitive types.
///
/// [`Primitive`] does not reach here. That trait rests on a total order and
/// an equality every value answers, and a float holds neither. What the two
/// widths do share is the pair of conversions between them, so those are
/// what this names, by the same rule the integer trait uses: `_rounded`
/// marks the direction that loses, and the direction that does not carries
/// no mark.
pub const trait FloatPrimitive
where
    Self: Copy
        + [const] Default
        + [const] Destruct
        + fmt::Debug
        + fmt::Display
        + self::sealed::Sealed,
{
    /// Converts it into [`f32`], rounded to the value that type holds nearest
    /// to this one.
    ///
    /// An [`f32`] carries twenty-four significand bits against an [`f64`]'s
    /// fifty-three, so a wider value answers its nearest representable
    /// neighbour, a tie going to the neighbour whose significand is even, and
    /// a magnitude past the narrower type's range answers an infinity. From
    /// an [`f32`] the conversion is the identity and loses nothing.
    fn to_f32_rounded(self) -> f32
    where
        Self: Sized;

    /// Converts it into [`f64`].
    ///
    /// Every [`f32`] names an [`f64`] exactly, so nothing is lost in this
    /// direction and the name carries no `_rounded`. Where the source type is
    /// known to be [`f32`], [`f64::from`] says the same thing and should be
    /// preferred.
    fn to_f64(self) -> f64
    where
        Self: Sized;
}

/// A trait for primitive types whose bits divide into two halves of equal
/// width.
///
/// A command word split across two ABI fields, a register pair and a wide
/// address carried through a narrower channel all say one thing: the whole is
/// exactly its two halves and neither direction loses anything. Naming the
/// halves is what puts that fact where a shift beside a truncating cast
/// leaves it unsaid. Such a pair says which bits it keeps only through
/// arithmetic the reader redoes.
pub const trait SplitPrimitive: [const] Primitive {
    /// The half this type's bits divide into.
    type Half: [const] Primitive;

    /// Answers the whole that two halves name, the first the more
    /// significant.
    fn from_halves(high: Self::Half, low: Self::Half) -> Self
    where
        Self: Sized;

    /// Answers the more significant half.
    fn high_half(self) -> Self::Half
    where
        Self: Sized;

    /// Answers the less significant half.
    fn low_half(self) -> Self::Half
    where
        Self: Sized;
}

/// A trait for primitive types which [`size_of()`] is equal or less than
/// [`usize`]'s one.
pub const trait ShortPrimitive: [const] Primitive {
    /// Converts it into [`isize`]. The sign bit is retained.
    fn to_isize(self) -> isize
    where
        Self: Sized;

    /// Converts it into [`usize`]. The sign bit is retained.
    fn to_usize(self) -> usize
    where
        Self: Sized;
}

/// A trait for primitive types which [`size_of()`] is equal or more than
/// [`usize`]'s one.
pub const trait BigPrimitive: [const] Primitive {
    /// Converts an [`isize`]. The sign bit is retained.
    fn from_isize(value: isize) -> Self
    where
        Self: Sized;

    /// Converts an [`usize`]. The sign bit is retained.
    fn from_usize(value: usize) -> Self
    where
        Self: Sized;
}

/// A trait for signed primitive types.
pub const trait SignedPrimitive: [const] Primitive {
    /// The minus one `-1`.
    const MINUS_ONE: Self;

    /// An unsigned counterpart.
    type Unsigned: [const] Primitive;

    /// Returns the unsigned value. The sign bit is retained.
    fn to_unsigned(self) -> Self::Unsigned
    where
        Self: Sized;
}

/// A trait for unsigned primitive types.
pub const trait UnsignedPrimitive: [const] Primitive {
    /// The maximul power of two.
    const MAX_POWER_OF_TWO: Self;

    /// The maximul signed power of two.
    const MAX_POWER_OF_TWO_SIGNED: Self;

    /// A signed counterpart.
    type Signed: [const] Primitive;

    /// Returns `true` if and only if `self == 2^k` for some unsigned integer
    /// `k`. More documents on [`u32::is_power_of_two`].
    fn is_power_of_two(self) -> bool
    where
        Self: Sized;

    /// Returns the smallest power of two greater than or equal to [self].
    /// More documents on [`u32::next_power_of_two`].
    fn next_power_of_two(self) -> Self
    where
        Self: Sized;

    /// Returns the signed value. The sign bit is retained.
    fn to_signed(self) -> Self::Signed
    where
        Self: Sized;
}

/// A trait for `u64` primitive types.
pub const trait U64Primitive: [const] Primitive {
    /// Converts it into [`i64`]. The sign bit is retained.
    fn to_i64(self) -> i64
    where
        Self: Sized;

    /// Converts it into [`u64`]. The sign bit is retained.
    fn to_u64(self) -> u64
    where
        Self: Sized;
}

macro_rules! impl_primitives {
    [ $( $ty:ty ),* $(,)? ] => {
        $(
            impl self::sealed::Sealed for $ty {}

            const impl Primitive for $ty {
                const ZERO: Self = 0;
                const ONE: Self = 1;
                const TWO: Self = 2;
                const THREE: Self = 3;
                const MIN: Self = <$ty>::MIN;
                const MAX: Self = <$ty>::MAX;

                #[inline]
                fn checked_add(self, rhs: Self) -> Option<Self> {
                    <$ty>::checked_add(self, rhs)
                }

                #[inline]
                fn checked_sub(self, rhs: Self) -> Option<Self> {
                    <$ty>::checked_sub(self, rhs)
                }

                #[inline]
                unsafe fn from_isize_unchecked(value: isize) -> Self {
                    value as Self
                }

                #[inline]
                fn from_isize_or_max(value: isize) -> Self {
                    Self::try_from_isize(value).unwrap_or(Self::MAX)
                }

                #[inline]
                unsafe fn from_usize_unchecked(value: usize) -> Self {
                    value as Self
                }

                #[inline]
                fn from_usize_or_max(value: usize) -> Self {
                    Self::try_from_usize(value).unwrap_or(Self::MAX)
                }

                #[inline]
                fn saturating_add(self, rhs: Self) -> Self {
                    <$ty>::saturating_add(self, rhs)
                }

                #[inline]
                fn saturating_sub(self, rhs: Self) -> Self {
                    <$ty>::saturating_sub(self, rhs)
                }

                #[inline]
                fn to_f32_rounded(self) -> f32 {
                    self as f32
                }

                #[inline]
                fn to_f64_rounded(self) -> f64 {
                    self as f64
                }

                #[inline]
                unsafe fn to_i32_unchecked(self) -> i32 {
                    self as i32
                }

                #[inline]
                unsafe fn to_u16_unchecked(self) -> u16 {
                    self as u16
                }

                #[inline]
                unsafe fn to_u32_unchecked(self) -> u32 {
                    self as u32
                }

                #[inline]
                fn to_isize_or_max(self) -> isize {
                    self.try_to_isize().unwrap_or(isize::MAX)
                }

                #[inline]
                unsafe fn to_isize_unchecked(self) -> isize {
                    self as isize
                }

                #[inline]
                fn to_usize_or_max(self) -> usize {
                    self.try_to_usize().unwrap_or(usize::MAX)
                }

                #[inline]
                unsafe fn to_usize_unchecked(self) -> usize {
                    self as usize
                }

                #[inline]
                fn try_from_isize(value: isize) -> Option<Self> {
                    value.try_into().ok()
                }

                #[inline]
                fn try_from_usize(value: usize) -> Option<Self> {
                    value.try_into().ok()
                }

                #[inline]
                fn try_to_i8(self) -> Option<i8> {
                    self.try_into().ok()
                }

                #[inline]
                fn try_to_i16(self) -> Option<i16> {
                    self.try_into().ok()
                }

                #[inline]
                fn try_to_i32(self) -> Option<i32> {
                    self.try_into().ok()
                }

                #[inline]
                fn try_to_isize(self) -> Option<isize> {
                    self.try_into().ok()
                }

                #[inline]
                fn try_to_u8(self) -> Option<u8> {
                    self.try_into().ok()
                }

                #[inline]
                fn try_to_u16(self) -> Option<u16> {
                    self.try_into().ok()
                }

                #[inline]
                fn try_to_u32(self) -> Option<u32> {
                    self.try_into().ok()
                }

                #[inline]
                fn try_to_usize(self) -> Option<usize> {
                    self.try_into().ok()
                }

                #[inline]
                unsafe fn unchecked_add(self, rhs: Self) -> Self {
                    unsafe { <$ty>::unchecked_add(self, rhs) }
                }

                #[inline]
                unsafe fn unchecked_sub(self, rhs: Self) -> Self {
                    unsafe { <$ty>::unchecked_sub(self, rhs) }
                }

                #[inline]
                fn wrapping_add(self, rhs: Self) -> Self {
                    <$ty>::wrapping_add(self, rhs)
                }

                #[inline]
                fn wrapping_sub(self, rhs: Self) -> Self {
                    <$ty>::wrapping_sub(self, rhs)
                }
            }
        )*
    };
}

macro_rules! impl_float_primitives {
    [ $( $ty:ty ),* $(,)? ] => {
        $(
            impl self::sealed::Sealed for $ty {}

            const impl FloatPrimitive for $ty {
                #[inline]
                fn to_f32_rounded(self) -> f32 {
                    self as f32
                }

                #[inline]
                fn to_f64(self) -> f64 {
                    self as f64
                }
            }
        )*
    };
}

macro_rules! impl_split_primitives {
    [ $( $ty:ty as halves $half:ty ),* $(,)? ] => {
        $(
            const impl SplitPrimitive for $ty {
                type Half = $half;

                #[inline]
                fn from_halves(high: Self::Half, low: Self::Half) -> Self {
                    ((high as Self) << <$half>::BITS) | (low as Self)
                }

                #[inline]
                fn high_half(self) -> Self::Half {
                    (self >> <$half>::BITS) as Self::Half
                }

                #[inline]
                fn low_half(self) -> Self::Half {
                    self as Self::Half
                }
            }
        )*
    };
}

macro_rules! impl_short_primitives {
    [ $( $ty:ty ),* $(,)? ] => {
        $(
            const impl ShortPrimitive for $ty {
                #[inline]
                fn to_isize(self) -> isize {
                    self as isize
                }

                #[inline]
                fn to_usize(self) -> usize {
                    self as usize
                }
            }
        )*
    };
}

macro_rules! impl_big_primitives {
    [ $( $ty:ty ),* $(,)? ] => {
        $(
            const impl BigPrimitive for $ty {
                #[inline]
                fn from_isize(value: isize) -> Self {
                    value as Self
                }

                #[inline]
                fn from_usize(value: usize) -> Self {
                    value as Self
                }
            }
        )*
    };
}

macro_rules! impl_signed_primitives {
    [ $( $ty:ty as unsigned $unsigned:ty ),* $(,)? ] => {
        $(
            const impl SignedPrimitive for $ty {
                const MINUS_ONE: Self = -1;

                type Unsigned = $unsigned;

                #[inline]
                fn to_unsigned(self) -> Self::Unsigned {
                    self.cast_unsigned()
                }
            }
        )*
    };
}

macro_rules! impl_unsigned_primitives {
    [ $( $ty:ty as signed $signed:ty ),* $(,)? ] => {
        $(
            const impl UnsignedPrimitive for $ty {
                const MAX_POWER_OF_TWO: Self = (<$ty>::MAX >> 1).next_power_of_two();
                const MAX_POWER_OF_TWO_SIGNED: Self = (<$ty>::MAX >> 2).next_power_of_two();

                type Signed = $signed;

                #[inline]
                fn is_power_of_two(self) -> bool {
                    <$ty>::is_power_of_two(self)
                }

                #[inline]
                fn next_power_of_two(self) -> Self {
                    <$ty>::next_power_of_two(self)
                }

                #[inline]
                fn to_signed(self) -> Self::Signed {
                    self.cast_signed()
                }
            }
        )*
    };
}

macro_rules! impl_u64_primitive {
    [ $( $ty:ty ),* $(,)? ] => {
        $(
            const impl U64Primitive for $ty {
                #[inline]
                fn to_i64(self) -> i64 {
                    self as i64
                }

                #[inline]
                fn to_u64(self) -> u64 {
                    self as u64
                }
            }
        )*
    };
}

impl_primitives![
    i8, i16, i32, i64, i128, isize, // signed
    u8, u16, u32, u64, u128, usize, // unsigned
];
impl_float_primitives![f32, f64];
impl_split_primitives![
    u16 as halves u8,
    u32 as halves u16,
    u64 as halves u32,
    u128 as halves u64,
];
impl_short_primitives![i8, isize, u8, usize];
impl_big_primitives![i8, isize, u8, usize];
impl_signed_primitives![
    i8 as unsigned u8,
    i16 as unsigned u16,
    i32 as unsigned u32,
    i64 as unsigned u64,
    i128 as unsigned u128,
    isize as unsigned usize,
];
impl_unsigned_primitives![
    u8 as signed i8,
    u16 as signed i16,
    u32 as signed i32,
    u64 as signed i64,
    u128 as signed i128,
    usize as signed isize,
];

#[cfg(any(
    target_pointer_width = "16",
    target_pointer_width = "32",
    target_pointer_width = "64",
    target_pointer_width = "128",
))]
impl_short_primitives![i16, u16];

#[cfg(any(
    target_pointer_width = "32",
    target_pointer_width = "64",
    target_pointer_width = "128",
))]
impl_short_primitives![i32, u32];

#[cfg(any(target_pointer_width = "64", target_pointer_width = "128"))]
impl_short_primitives![i64, u64];

#[cfg(target_pointer_width = "128")]
impl_short_primitives![i128, u128];

#[cfg(target_pointer_width = "16")]
impl_big_primitives![i16, u16];

#[cfg(any(target_pointer_width = "16", target_pointer_width = "32"))]
impl_big_primitives![i32, u32];

#[cfg(any(
    target_pointer_width = "16",
    target_pointer_width = "32",
    target_pointer_width = "64",
))]
impl_big_primitives![i64, u64];

#[cfg(any(
    target_pointer_width = "16",
    target_pointer_width = "32",
    target_pointer_width = "64",
    target_pointer_width = "128",
))]
impl_big_primitives![i128, u128];

impl_u64_primitive![
    i8, i16, i32, i64, // signed
    u8, u16, u32, u64, // unsigned
];

#[cfg(any(
    target_pointer_width = "16",
    target_pointer_width = "32",
    target_pointer_width = "64",
))]
impl_u64_primitive![isize, usize];

#[cfg(test)]
mod narrowing {
    use super::{FloatPrimitive, Primitive, SplitPrimitive};

    /// Holds [`FloatPrimitive`] to the rounding its name promises.
    ///
    /// The two halves are asserted apart. Widening keeps every bit, so an
    /// [`f32`] and the [`f64`] it names compare equal; narrowing does not, so
    /// the checks below name the neighbour a tie rounds to, the value just
    /// past the narrower type's range that answers an infinity, and a value
    /// that survives both directions unchanged. A body that answered the
    /// widening where the narrowing is asked, or truncated instead of
    /// rounding, disagrees with at least two of them.
    #[test]
    fn a_float_narrows_by_rounding_and_widens_exactly() {
        assert_eq!(1.0_f32.to_f64(), 1.0_f64);
        assert_eq!(0.5_f32.to_f64(), 0.5_f64);
        assert_eq!(1.0_f64.to_f32_rounded(), 1.0_f32);
        assert_eq!(0.5_f64.to_f32_rounded(), 0.5_f32);
        assert_eq!(1.0_f32.to_f32_rounded(), 1.0_f32);
        assert_eq!(1.0_f64.to_f64(), 1.0_f64);

        let rounded = f64::from(f32::MAX).to_f32_rounded();
        assert_eq!(rounded, f32::MAX);

        let beyond = f64::from(f32::MAX) * 2.0;
        assert!(beyond.to_f32_rounded().is_infinite());

        let nearest =
            (1.0_f64 + f64::from(f32::EPSILON) / 2.0).to_f32_rounded();
        assert_eq!(nearest, 1.0_f32);
    }

    /// Holds [`SplitPrimitive`] to a whole that is exactly its two halves.
    ///
    /// Every check names both halves of one value with the halves swapped
    /// between them, so a body that answered the low half where the high one
    /// is asked, or shifted by the wrong width, disagrees. The round trip
    /// closes the pair: nothing is lost either way, which is the fact that
    /// separates this from a truncating cast.
    #[test]
    fn a_whole_is_exactly_its_two_halves() {
        assert_eq!(0xABCD_u16.high_half(), 0xAB);
        assert_eq!(0xABCD_u16.low_half(), 0xCD);
        assert_eq!(u16::from_halves(0xAB, 0xCD), 0xABCD);

        assert_eq!(0x1234_5678_u32.high_half(), 0x1234);
        assert_eq!(0x1234_5678_u32.low_half(), 0x5678);
        assert_eq!(u32::from_halves(0x1234, 0x5678), 0x1234_5678);

        let whole = 0x0123_4567_89AB_CDEF_u64;
        assert_eq!(whole.high_half(), 0x0123_4567);
        assert_eq!(whole.low_half(), 0x89AB_CDEF);
        assert_eq!(u64::from_halves(0x0123_4567, 0x89AB_CDEF), whole);
        assert_eq!(
            u64::from_halves(whole.high_half(), whole.low_half()),
            whole
        );

        assert_eq!(u128::MAX.high_half(), u64::MAX);
        assert_eq!(u128::MAX.low_half(), u64::MAX);
        assert_eq!(u128::from_halves(u64::MAX, u64::MAX), u128::MAX);
    }

    /// Holds the unchecked narrowings to the value the checked one names.
    ///
    /// Where [`Primitive::try_to_u16`] answers [`Some`], the unchecked call
    /// answers the same number; that is the whole of its contract, and it is
    /// what makes a site legitimate only when something outside the type
    /// keeps the value in range.
    #[test]
    fn an_unchecked_narrowing_agrees_with_the_checked_one() {
        for value in [0_u64, 1, 999_999_999, u64::from(u16::MAX)] {
            // SAFETY: Every value listed is inside `u16`'s range but the last
            // two, which the assertion below skips.
            if let Some(checked) = value.try_to_u16() {
                assert_eq!(unsafe { value.to_u16_unchecked() }, checked);
            }
            if let Some(checked) = value.try_to_u32() {
                assert_eq!(unsafe { value.to_u32_unchecked() }, checked);
            }
            if let Some(checked) = value.try_to_i32() {
                assert_eq!(unsafe { value.to_i32_unchecked() }, checked);
            }
        }

        let nsecs = 999_999_999_i64;
        assert_eq!(unsafe { nsecs.to_i32_unchecked() }, 999_999_999_i32);
    }
}

#[cfg(test)]
mod names {
    use super::{
        BigPrimitive, Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    };

    /// Holds every name in this module clear of the ones a widely imported
    /// trait gives a primitive.
    ///
    /// A primitive has no inherent `max`, `min`, `clamp` or `cmp`, so those
    /// four reach a primitive only through [`Ord`], which the prelude
    /// imports everywhere. A method here that took one of those names would
    /// be a second equally applicable candidate, and no shadowed one,
    /// and every call written before this trait arrived would stop compiling
    /// with `E0034` in any crate that imported it. That is what happened to
    /// `max`, and this body is what stops it happening twice: it calls all
    /// four with the whole family in scope, so adding such a name back
    /// fails here rather than in a crate that merely imports the trait.
    ///
    /// The names a primitive does hold inherently (`checked_add` and the rest
    /// of the arithmetic) are called too. Those resolve to the inherent method,
    /// which wins over a trait one, so they are shadowed and stay unambiguous;
    /// calling them here records that the shadowing is still only shadowing.
    #[test]
    fn stay_clear_of_the_prelude() {
        let value = 7_u32;
        let signed = 7_i32;

        assert_eq!(value.min(1), 1);
        assert_eq!(value.max(1), 7);
        assert_eq!(value.clamp(0, 9), 7);
        assert!(value.cmp(&1).is_gt());

        assert_eq!(value.checked_add(1), Some(8));
        assert_eq!(value.checked_sub(1), Some(6));
        assert_eq!(value.saturating_add(1), 8);
        assert_eq!(value.saturating_sub(1), 6);
        assert_eq!(value.wrapping_add(1), 8);
        assert_eq!(value.wrapping_sub(1), 6);
        assert!(!value.is_power_of_two());
        assert_eq!(value.next_power_of_two(), 8);

        assert_eq!(value.to_f32_rounded(), 7.0);
        assert_eq!(value.to_f64_rounded(), 7.0);
        assert_eq!(value.to_u64(), 7);
        assert_eq!(value.to_i64(), 7);
        assert_eq!(value.to_signed(), 7_i32);
        assert_eq!(signed.to_unsigned(), 7_u32);
        assert_eq!(value.try_to_u8(), Some(7_u8));
        assert_eq!(value.try_to_i32(), Some(7_i32));
        assert_eq!(value.to_usize_or_max(), 7);
        assert_eq!(usize::from_usize(1), 1);
        assert_eq!(1_usize.to_usize(), 1);
        assert_eq!(<u32 as Primitive>::MAX, u32::MAX);
        assert_eq!(u32::MAX_POWER_OF_TWO, 1 << 31);
    }
}
