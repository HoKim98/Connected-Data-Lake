use polyasm::ValueType;

use ::polytime_core::portable::error::{Error, ErrorKind, InSite, Result};
use ::polytime_core::portable::site::Site;
use ::wasm_direct_core::primitive::{
    Primitive, SignedPrimitive, U64Primitive, UnsignedPrimitive,
};

use crate::consts::SINGLE_WIDTH_VALUE_MASK;

macro_rules! define_values {
    [
        $(
            {
                $constructor:ident, $accessor:ident: $primitive:ty,
                $ty:ident,
                |$value:ident| $encode:expr,
                |$bits:ident| $decode:expr
            }
        ),* $(,)?
    ] => {
        $(
            #[doc = concat!("Creates an `", stringify!($primitive), "` value.")]
            #[inline]
            pub const fn $constructor($value: $primitive) -> Self {
                Self {
                    bits: $encode,
                    ty: ValueType::$ty,
                }
            }

            #[doc = concat!("Returns this value as `", stringify!($primitive), "`.")]
            pub fn $accessor(
                self,
                site: Option<Site>,
            ) -> Result<$primitive> {
                if self.ty == ValueType::$ty {
                    let $bits = self.bits;
                    $decode.ok_or_else(|| {
                        Error::in_site(InSite {
                            kind: ErrorKind::InvalidArgument,
                            site,
                        })
                    })
                } else {
                    Err(Error::in_site(InSite {
                        kind: ErrorKind::InvalidArgument,
                        site,
                    }))
                }
            }
        )*
    };
}

/// A target-independent PolyASM runtime value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Value {
    bits: u64,
    ty: ValueType,
}

impl Value {
    define_values![
        { f32, as_f32: f32, F32, |value| value.to_bits().to_u64(),
            |bits| bits.try_to_u32().map(f32::from_bits) },
        { f64, as_f64: f64, F64, |value| value.to_bits(),
            |bits| Some(f64::from_bits(bits)) },
        { i32, as_i32: i32, I32, |value| value.to_unsigned().to_u64(),
            |bits| bits.try_to_u32().map(UnsignedPrimitive::to_signed) },
        { i64, as_i64: i64, I64, |value| value.to_unsigned(),
            |bits| Some(bits.to_signed()) },
        { u32, as_u32: u32, U32, |value| value.to_u64(),
            |bits| bits.try_to_u32() },
        { u64, as_u64: u64, U64, |value| value,
            |bits| Some(bits) },
    ];

    /// Restores a value from its canonical bit representation.
    #[inline]
    pub const fn from_bits(ty: ValueType, bits: u64) -> Self {
        let bits = match ty {
            ValueType::F32 | ValueType::I32 | ValueType::U32 => {
                bits & SINGLE_WIDTH_VALUE_MASK
            }
            ValueType::F64
            | ValueType::I64
            | ValueType::U64
            | ValueType::V128
            | ValueType::V256
            | ValueType::V512 => bits,
        };
        Self { bits, ty }
    }

    /// Creates the zero value of `ty`.
    #[inline]
    pub const fn zero(ty: ValueType) -> Self {
        Self { bits: 0, ty }
    }

    /// Returns the canonical bit representation.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.bits
    }

    /// Returns the value type.
    #[inline]
    pub const fn ty(self) -> ValueType {
        self.ty
    }
}
