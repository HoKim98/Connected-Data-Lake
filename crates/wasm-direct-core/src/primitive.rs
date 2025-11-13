use core::{fmt, iter, marker::Destruct, ops};

mod sealed {
    #[doc(hidden)]
    pub trait Sealed {}
}

/// A trait for primitive types.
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

    /// Compares and returns the maximum of two values.
    /// More documents on [`Ord::max`].
    fn max(self, rhs: Self) -> Self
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

    /// Converts it into [`isize`] if possible. The sign bit is retained.
    fn try_to_isize(self) -> Option<isize>
    where
        Self: Sized;

    /// Converts it into [`usize`] if possible. The sign bit is retained.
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

            impl const Primitive for $ty {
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
                    value as $ty
                }

                #[inline]
                fn from_isize_or_max(value: isize) -> Self {
                    Self::try_from_isize(value).unwrap_or(Self::MAX)
                }

                #[inline]
                unsafe fn from_usize_unchecked(value: usize) -> Self {
                    value as $ty
                }

                #[inline]
                fn from_usize_or_max(value: usize) -> Self {
                    Self::try_from_usize(value).unwrap_or(Self::MAX)
                }

                #[inline]
                fn max(self, rhs: Self) -> Self {
                    if self >= rhs {
                        self
                    } else {
                        rhs
                    }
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
                fn try_to_isize(self) -> Option<isize> {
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

macro_rules! impl_short_primitives {
    [ $( $ty:ty ),* $(,)? ] => {
        $(
            impl const ShortPrimitive for $ty {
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
            impl const BigPrimitive for $ty {
                #[inline]
                fn from_isize(value: isize) -> Self {
                    value as$ty
                }

                #[inline]
                fn from_usize(value: usize) -> Self {
                    value as $ty
                }
            }
        )*
    };
}

macro_rules! impl_signed_primitives {
    [ $( $ty:ty as unsigned $unsigned:ty ),* $(,)? ] => {
        $(
            impl const SignedPrimitive for $ty {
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
            impl const UnsignedPrimitive for $ty {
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
            impl const U64Primitive for $ty {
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
