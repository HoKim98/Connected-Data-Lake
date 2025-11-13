/// A machine-independent primitive types.
#[derive(Copy, Clone, Debug)]
pub enum PrimitiveType {
    Bool,
    I32,
    I64,
    I128,
    U32,
    U64,
    U128,
}

impl PrimitiveType {
    /// Returns the memory size.
    #[inline]
    pub const fn size(&self) -> usize {
        match self {
            Self::Bool => size_of::<bool>(),
            Self::I32 | Self::U32 => size_of::<u32>(),
            Self::I64 | Self::U64 => size_of::<u64>(),
            Self::I128 | Self::U128 => size_of::<u128>(),
        }
    }
}

/// A machine-dependent primitive types.
#[derive(Copy, Clone, Debug)]
pub enum GenericType {
    Primitive(PrimitiveType),
    ConstPtr,
    MutPtr,
}

impl GenericType {
    /// Returns the memory size.
    #[inline]
    pub const fn size<P>(&self) -> usize
    where
        P: [const] PointerWidth,
    {
        match self {
            Self::Primitive(ty) => ty.size(),
            Self::ConstPtr | Self::MutPtr => P::PRIMITIVE.size(),
        }
    }
}

/// A target machine's pointer width.
pub const trait PointerWidth: [const] KnownType {
    /// Target primitive type.
    const PRIMITIVE: PrimitiveType;
}

/// Use `u32` for 32-bit architectures.
const impl PointerWidth for u32 {
    const PRIMITIVE: PrimitiveType = PrimitiveType::U32;
}

/// Use `u64` for 64-bit architectures.
const impl PointerWidth for u64 {
    const PRIMITIVE: PrimitiveType = PrimitiveType::U64;
}

impl GenericType {
    /// Returns `true` if it is a pointer type.
    #[inline]
    const fn is_pointer(&self) -> bool {
        matches!(self, Self::ConstPtr | Self::MutPtr)
    }

    /// Converts it to a [`PrimitiveType`].
    #[inline]
    pub const fn to_primitive<P>(self) -> PrimitiveType
    where
        P: [const] PointerWidth,
    {
        match self {
            Self::Primitive(ty) => ty,
            Self::ConstPtr | Self::MutPtr => P::PRIMITIVE,
        }
    }
}

/// A generic primitive type.
pub const trait KnownType {
    /// Target machine-dependent type.
    const GENERIC: GenericType;
}

const impl KnownType for bool {
    const GENERIC: GenericType = GenericType::Primitive(PrimitiveType::Bool);
}

const impl KnownType for i32 {
    const GENERIC: GenericType = GenericType::Primitive(PrimitiveType::I32);
}

const impl KnownType for i64 {
    const GENERIC: GenericType = GenericType::Primitive(PrimitiveType::I64);
}

const impl KnownType for i128 {
    const GENERIC: GenericType = GenericType::Primitive(PrimitiveType::I128);
}

const impl KnownType for u32 {
    const GENERIC: GenericType = GenericType::Primitive(PrimitiveType::U32);
}

const impl KnownType for u64 {
    const GENERIC: GenericType = GenericType::Primitive(PrimitiveType::U64);
}

const impl KnownType for u128 {
    const GENERIC: GenericType = GenericType::Primitive(PrimitiveType::U128);
}

const impl KnownType for crate::runtime::WorkId {
    const GENERIC: GenericType =
        <crate::runtime::RawWorkId as KnownType>::GENERIC;
}

const impl<T> KnownType for *const T {
    const GENERIC: GenericType = GenericType::ConstPtr;
}

const impl<T> KnownType for *mut T {
    const GENERIC: GenericType = GenericType::MutPtr;
}

const impl<T> KnownType for &T {
    const GENERIC: GenericType = GenericType::ConstPtr;
}

const impl<T> KnownType for &mut T {
    const GENERIC: GenericType = GenericType::MutPtr;
}

/// A tuple of generic primitive types.
pub const trait KnownTypeTuple<const LEN: usize> {
    /// A list of machine-dependent types.
    const GENERIC: [GenericType; LEN];

    /// A list of machine-dependent offsets.
    const OFFSETS: [usize; LEN];

    /// A list of machine-dependent sizes.
    const SIZES: [usize; LEN];

    /// Is it contains a pointer type?
    const HAVE_POINTERS: bool;
}

const impl<T: KnownType> KnownTypeTuple<1> for T {
    const GENERIC: [GenericType; 1] = [T::GENERIC];
    const OFFSETS: [usize; 1] = [0];
    const SIZES: [usize; 1] = [size_of::<T>()];

    const HAVE_POINTERS: bool = T::GENERIC.is_pointer();
}

macro_rules! impl_known_type_tuple {
    [ $({ $size:expr $(, $generic:ident : $index:expr )* $(,)? }),* $(,)? ] => { $(
        const _: () = {
            impl<$($generic: KnownType),* > const KnownTypeTuple<$size> for ($($generic,)*) {
                const GENERIC: [GenericType; $size] = [$($generic::GENERIC),*];
                const OFFSETS: [usize; $size] = [$(::core::mem::offset_of!(Self, $index)),*];
                const SIZES: [usize; $size] = [$(size_of::<$generic>()),*];

                const HAVE_POINTERS: bool = $($generic::GENERIC.is_pointer() ||)* false;
            }
        };
    )* };
}

impl_known_type_tuple![
    { 0, },
    { 1, A1: 0 },
    { 2, A1: 0, A2: 1 },
    { 3, A1: 0, A2: 1, A3: 2 },
    { 4, A1: 0, A2: 1, A3: 2, A4: 3 },
    { 5, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4 },
    { 6, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4, A6: 5 },
    { 7, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4, A6: 5, A7: 6 },
    { 8, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4, A6: 5, A7: 6, A8: 7 },
    { 9, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4, A6: 5, A7: 6, A8: 7, A9: 8 },
    { 10, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4, A6: 5, A7: 6, A8: 7, A9: 8, A10: 9 },
    { 11, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4, A6: 5, A7: 6, A8: 7, A9: 8, A10: 9, A11: 10 },
    { 12, A1: 0, A2: 1, A3: 2, A4: 3, A5: 4, A6: 5, A7: 6, A8: 7, A9: 8, A10: 9, A11: 10, A12: 11 },
];
