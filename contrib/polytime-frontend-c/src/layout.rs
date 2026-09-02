//! How a C or C++ object is classified for PolyASM.
//!
//! Nothing here decides how wide a `long` is or how a `struct` is padded.
//! Clang decides that, under the triple named by
//! [`crate::Options::triple`], and this module only reads the answer and says
//! which of PolyASM's three storage kinds it falls into: a value that fits a
//! register, a value that fits a floating register, and everything else,
//! which lives in memory and is reached by address.
//!
//! # The register invariant
//!
//! A C integer narrower than a register is held in one **extended to sixty-
//! four bits by its own signedness**: an `int` holding `-1` is all ones and an
//! `unsigned` holding the same bit pattern is `0x0000_0000_ffff_ffff`. One
//! invariant, stated once, is what makes widening a conversion that emits
//! nothing and makes every arithmetic spelling in the lowering the
//! sixty-four bit one -- a narrower result is brought back to the invariant
//! by a single extension rather than by a differently-shaped instruction per
//! width.

use ::wasm_direct_core::{error::bail, result::Result};

use crate::clang::{Type, TypeKind, Unit};
pub use crate::consts::{PREDICATE, REGISTER_BYTES};

/// One value that fits a single PolyASM register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Scalar {
    /// An integer of `bytes` width, read as signed where `signed`.
    ///
    /// `bool` arrives here as an unsigned one-byte integer, which is what C
    /// promises of it and what makes `!x` and `x != 0` the same lowering.
    Integer {
        /// How many bytes the C type occupies.
        bytes: u32,

        /// Whether the type is signed.
        signed: bool,
    },

    /// An address.
    ///
    /// Distinguished from an eight-byte unsigned integer because pointer
    /// arithmetic scales by the pointee and integer arithmetic does not, and
    /// because a comparison of two of these is always unsigned.
    Pointer,

    /// A `float`.
    Single,

    /// A `double`.
    Double,
}

/// What one C or C++ type is, for the purposes of placing it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `void`, which no object has and no register holds.
    Void,

    /// A value one register holds.
    Scalar(Scalar),

    /// A `struct`, `union` or array, which lives in memory.
    Aggregate {
        /// How many bytes one object occupies.
        bytes: u32,

        /// How one object is aligned.
        align: u32,
    },
}

impl Scalar {
    /// Answers how many bytes one value of this kind occupies.
    #[inline]
    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::Integer { bytes, .. } => bytes,
            Self::Pointer | Self::Double => REGISTER_BYTES,
            Self::Single => 4,
        }
    }

    /// Answers whether this kind is read as signed.
    ///
    /// A pointer is not: every comparison and every conversion of one is
    /// unsigned, which is what makes an address above half the space compare
    /// above one below it.
    #[inline]
    #[must_use]
    pub const fn signed(self) -> bool {
        match self {
            Self::Integer { signed, .. } => signed,
            Self::Pointer => false,
            Self::Single | Self::Double => true,
        }
    }

    /// Answers whether this kind lives in the floating register bank.
    #[inline]
    #[must_use]
    pub const fn floating(self) -> bool {
        matches!(self, Self::Single | Self::Double)
    }

    /// Answers whether a value of this kind already satisfies the register
    /// invariant whatever bits an operation left above its width.
    ///
    /// Only a full-width value does, which is why every narrower result is
    /// followed by one extension.
    #[inline]
    #[must_use]
    pub const fn whole(self) -> bool {
        self.bytes() == REGISTER_BYTES
    }
}

impl Shape {
    /// Answers the scalar this shape is, or `None` where it is not one.
    #[inline]
    #[must_use]
    pub const fn scalar(self) -> Option<Scalar> {
        match self {
            Self::Scalar(scalar) => Some(scalar),
            Self::Void | Self::Aggregate { .. } => None,
        }
    }

    /// Answers how many bytes one object of this shape occupies.
    #[inline]
    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::Void => 0,
            Self::Scalar(scalar) => scalar.bytes(),
            Self::Aggregate { bytes, .. } => bytes,
        }
    }

    /// Answers how one object of this shape is aligned.
    #[inline]
    #[must_use]
    pub const fn align(self) -> u32 {
        match self {
            Self::Void => 1,
            Self::Scalar(scalar) => scalar.bytes(),
            Self::Aggregate { align, .. } => align,
        }
    }
}

/// Answers what one clang type is.
///
/// A reference is answered as a pointer, which is the whole of how C++
/// references are carried through this frontend: clang has already decided
/// where one is bound and where it is read, and what is left is an address
/// that is dereferenced on every use.
///
/// # Errors
///
/// Answers `Err` for a type PolyASM has no register or memory shape for --
/// a `long double`, a vector, a variable-length array, a member pointer, or
/// anything clang could not lay out.
pub fn shape_of(unit: &Unit, ty: Type) -> Result<Shape> {
    let kind = unit.type_kind(ty);
    let integer = |bytes: u32, signed: bool| {
        Ok(Shape::Scalar(Scalar::Integer { bytes, signed }))
    };
    match kind {
        TypeKind::Void => Ok(Shape::Void),
        TypeKind::Bool => integer(1, false),
        TypeKind::UnsignedPlainChar | TypeKind::UnsignedChar => {
            integer(1, false)
        }
        TypeKind::SignedPlainChar | TypeKind::SignedChar => integer(1, true),
        TypeKind::Char16 => integer(2, false),
        TypeKind::Char32 | TypeKind::WideChar => {
            integer(width(unit, ty)?, false)
        }
        TypeKind::UnsignedShort
        | TypeKind::UnsignedInt
        | TypeKind::UnsignedLong
        | TypeKind::UnsignedLongLong => integer(width(unit, ty)?, false),
        TypeKind::Short
        | TypeKind::Int
        | TypeKind::Long
        | TypeKind::LongLong => integer(width(unit, ty)?, true),
        TypeKind::Enum => {
            integer(width(unit, ty)?, enumeration_signed(unit, ty))
        }
        TypeKind::Float => Ok(Shape::Scalar(Scalar::Single)),
        TypeKind::Double => Ok(Shape::Scalar(Scalar::Double)),
        TypeKind::Pointer
        | TypeKind::NullPtr
        | TypeKind::LValueReference
        | TypeKind::RValueReference => Ok(Shape::Scalar(Scalar::Pointer)),
        TypeKind::Record | TypeKind::ConstantArray => {
            let bytes = width(unit, ty)?;
            let align = alignment(unit, ty)?;
            Ok(Shape::Aggregate { bytes, align })
        }
        TypeKind::IncompleteArray => Ok(Shape::Aggregate {
            bytes: 0,
            align: alignment(unit, ty).unwrap_or(1),
        }),
        _ => bail!(
            Unsupported,
            "no PolyASM shape for the C type `{}`",
            unit.type_spelling(ty),
        ),
    }
}

/// Answers whether one array or pointer's element is addressable and how
/// wide one element is.
///
/// # Errors
///
/// Answers `Err` where the element has no shape, which is what a pointer to
/// a function or to an incomplete type answers.
pub fn stride_of(unit: &Unit, ty: Type) -> Result<u32> {
    let kind = unit.type_kind(ty);
    let element = match kind {
        TypeKind::Pointer
        | TypeKind::LValueReference
        | TypeKind::RValueReference => unit.pointee(ty),
        TypeKind::ConstantArray
        | TypeKind::IncompleteArray
        | TypeKind::VariableArray => unit.element(ty),
        _ => bail!(
            Unsupported,
            "`{}` addresses nothing, so it has no stride",
            unit.type_spelling(ty),
        ),
    };
    if matches!(unit.type_kind(element), TypeKind::Void) {
        return Ok(1);
    }
    width(unit, element)
}

/// Answers what one pointer or array addresses.
///
/// # Errors
///
/// Answers `Err` where the type addresses nothing.
pub fn pointee_of(unit: &Unit, ty: Type) -> Result<Type> {
    match unit.type_kind(ty) {
        TypeKind::Pointer
        | TypeKind::LValueReference
        | TypeKind::RValueReference => Ok(unit.pointee(ty)),
        TypeKind::ConstantArray
        | TypeKind::IncompleteArray
        | TypeKind::VariableArray => Ok(unit.element(ty)),
        _ => bail!(
            Unsupported,
            "`{}` addresses nothing",
            unit.type_spelling(ty),
        ),
    }
}

/// Answers whether one type is an array, which decays to its first
/// element's address wherever it is used as a value.
#[must_use]
pub fn is_array(unit: &Unit, ty: Type) -> bool {
    matches!(
        unit.type_kind(ty),
        TypeKind::ConstantArray
            | TypeKind::IncompleteArray
            | TypeKind::VariableArray
    )
}

/// Answers whether one type is a `struct`, `union` or `class`.
#[must_use]
pub fn is_record(unit: &Unit, ty: Type) -> bool {
    matches!(unit.type_kind(ty), TypeKind::Record)
}

/// The size of one C type in bytes, as clang computed it.
///
/// Refused rather than defaulted when clang has no size: an incomplete type
/// reports a negative size, and treating that as zero would lay out a struct
/// whose fields all share an offset. The type is named in the error because at
/// this point the source site is no longer available.
fn width(unit: &Unit, ty: Type) -> Result<u32> {
    let bytes = unit.size_of(ty);
    match u32::try_from(bytes) {
        Err(_) => bail!(
            Unsupported,
            "clang gave `{}` no size",
            unit.type_spelling(ty),
        ),
        Ok(bytes) => Ok(bytes),
    }
}

/// The alignment of one C type, never zero.
///
/// Clamped to one because an alignment of zero would divide by zero in every
/// rounding computation downstream, and a type with no stated alignment is
/// byte-aligned rather than unaligned. Refused for the same reason as
/// [`width`] when clang reports none at all.
fn alignment(unit: &Unit, ty: Type) -> Result<u32> {
    let align = unit.align_of(ty);
    match u32::try_from(align) {
        Err(_) => bail!(
            Unsupported,
            "clang gave `{}` no alignment",
            unit.type_spelling(ty),
        ),
        Ok(align) => Ok(align.max(1)),
    }
}

/// Answers whether one enumeration's underlying type is signed.
///
/// Clang answers the underlying type through the declaration, and where it
/// answers nothing an enumeration is read as signed, which is what C
/// promises of one whose enumerators all fit `int`.
fn enumeration_signed(unit: &Unit, ty: Type) -> bool {
    let Some(declaration) = unit.declaration(ty) else {
        return true;
    };
    let underlying = unit.enum_integer(declaration);
    !matches!(
        unit.type_kind(underlying),
        TypeKind::UnsignedShort
            | TypeKind::UnsignedInt
            | TypeKind::UnsignedLong
            | TypeKind::UnsignedLongLong
            | TypeKind::UnsignedChar
            | TypeKind::UnsignedPlainChar
            | TypeKind::Bool
    )
}
