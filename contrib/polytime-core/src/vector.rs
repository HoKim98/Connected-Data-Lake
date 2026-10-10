//! The lane-generic vector instructions a guest reaches through
//! `core::polyasm::intrinsics`, and the shapes their operands carry.
//!
//! The registry spells PolyASM's vector rows one register width per row and
//! one lane width, the byte (`VectorShiftLeft8X128`, `VectorSwizzle8X256`,
//! `VectorLoadX512`). Five guest-visible intrinsics are generic over the
//! vector they take: `simd_shl_scalar`, `simd_shr_scalar`,
//! `simd_load_unaligned`, `simd_store_unaligned` and `simd_swizzle_dyn`. Each
//! one is one `Emitter` method (`emit_SimdShlScalar` and its four siblings),
//! and its operands carry the shape beside the registers: the register width
//! and, for the shifts, the lane width and the fill.
//!
//! Every method carries a default body, and that body is the functions
//! below: a shape the registry spells reaches the machine's own byte or
//! whole-register row, and a lane wider than a byte reaches the machine whose
//! vector unit shifts at that lane width. A machine with such a unit
//! overrides the method, answers the shapes it owns, and hands every other
//! shape back to these functions.

use ::polyasm_format::{
    bank::{IntegerFile, VectorFile},
    operands::carried,
    register::Banked,
};
use ::wasm_direct_core::error::bail;

use crate::{Result, machine::Emitter};

/// How many bits one PolyASM vector register holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Width {
    /// One hundred and twenty-eight bits, sixteen bytes.
    X128,
    /// Two hundred and fifty-six bits, thirty-two bytes.
    X256,
    /// Five hundred and twelve bits, sixty-four bytes.
    X512,
}

impl Width {
    /// Answers the bytes one register of this width holds.
    #[inline]
    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::X128 => 16,
            Self::X256 => 32,
            Self::X512 => 64,
        }
    }
}

/// How many bits one lane of a vector holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Lane {
    /// Eight-bit lanes, the lane the registry's vector rows spell.
    Byte,
    /// Sixteen-bit lanes.
    Word,
    /// Thirty-two-bit lanes.
    Doubleword,
    /// Sixty-four-bit lanes.
    Quadword,
}

impl Lane {
    /// Answers the bits one lane of this width holds.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u32 {
        match self {
            Self::Byte => u8::BITS,
            Self::Word => u16::BITS,
            Self::Doubleword => u32::BITS,
            Self::Quadword => u64::BITS,
        }
    }
}

/// The shape of one lane-wise vector instruction: the register width and the
/// lane width it reads the register at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    /// How many bits the register holds.
    pub width: Width,
    /// How many bits one lane holds.
    pub lane: Lane,
}

impl Shape {
    /// Answers how many lanes one register of this shape holds.
    #[inline]
    #[must_use]
    pub const fn lanes(self) -> u32 {
        self.width.bytes() * u8::BITS / self.lane.bits()
    }
}

/// What a right shift writes into the bits it vacates.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Fill {
    /// Zeros, the shift of an unsigned lane.
    Zero,
    /// Copies of the lane's highest bit, the shift of a signed lane.
    Sign,
}

/// The operands of `simd_shl_scalar`: every lane of `lhs` shifted towards its
/// high end by the count `bits` holds, written into `into`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SimdShlScalar {
    /// The shape every lane is read at.
    pub shape: Shape,
    /// The vector register the shifted lanes go to.
    pub into: Banked<VectorFile>,
    /// The vector register whose lanes are shifted.
    pub lhs: Banked<VectorFile>,
    /// The integer register holding the one count every lane shifts by,
    /// within `0..` the lane's bits.
    pub bits: Banked<IntegerFile>,
}

/// The operands of `simd_shr_scalar`: every lane of `lhs` shifted towards its
/// low end by the count `bits` holds, filled as `fill` names, written into
/// `into`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SimdShrScalar {
    /// The shape every lane is read at.
    pub shape: Shape,
    /// What the vacated bits hold: zeros for an unsigned lane, the sign for a
    /// signed one.
    pub fill: Fill,
    /// The vector register the shifted lanes go to.
    pub into: Banked<VectorFile>,
    /// The vector register whose lanes are shifted.
    pub lhs: Banked<VectorFile>,
    /// The integer register holding the one count every lane shifts by,
    /// within `0..` the lane's bits.
    pub bits: Banked<IntegerFile>,
}

/// The operands of `simd_load_unaligned`: one whole register read from guest
/// memory at any byte address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SimdLoadUnaligned {
    /// How many bits the register and the read hold.
    pub width: Width,
    /// The vector register the bytes go to.
    pub value: Banked<VectorFile>,
    /// The integer register holding the guest address.
    pub base: Banked<IntegerFile>,
    /// The bytes added to the address before the read.
    pub displacement: i32,
}

/// The operands of `simd_store_unaligned`: one whole register written to
/// guest memory at any byte address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SimdStoreUnaligned {
    /// How many bits the register and the write hold.
    pub width: Width,
    /// The vector register whose bytes are written.
    pub value: Banked<VectorFile>,
    /// The integer register holding the guest address.
    pub base: Banked<IntegerFile>,
    /// The bytes added to the address before the write.
    pub displacement: i32,
}

/// The operands of `simd_swizzle_dyn`: every byte of `into` taken from the
/// byte of `table` the matching byte of `indices` names, within its own block
/// of sixteen, and zero where that index has its highest bit set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SimdSwizzleDyn {
    /// How many bits the three registers hold.
    pub width: Width,
    /// The vector register the gathered bytes go to.
    pub into: Banked<VectorFile>,
    /// The vector register the bytes are taken from.
    pub table: Banked<VectorFile>,
    /// The vector register whose bytes name the table bytes.
    pub indices: Banked<VectorFile>,
}

/// Answers `simd_shl_scalar` through the registry's rows, the default body of
/// [`Emitter::emit_SimdShlScalar`].
///
/// Byte lanes are the `VectorShiftLeft8` row of the register's width. A wider
/// lane reaches a machine whose vector unit shifts at that lane width, which
/// overrides the method.
#[inline]
pub fn shl_scalar<E: Emitter + ?Sized>(
    emitter: &mut E,
    operands: &SimdShlScalar,
) -> Result<()> {
    let SimdShlScalar {
        shape,
        into,
        lhs,
        bits,
    } = *operands;
    match (shape.lane, shape.width) {
        (Lane::Byte, Width::X128) => {
            emitter.emit_VectorShiftLeft8X128(&carried::VectorShiftLeft8X128 {
                into,
                lhs,
                rhs: bits,
            })
        }
        (Lane::Byte, Width::X256) => {
            emitter.emit_VectorShiftLeft8X256(&carried::VectorShiftLeft8X256 {
                into,
                lhs,
                rhs: bits,
            })
        }
        (Lane::Byte, Width::X512) => {
            emitter.emit_VectorShiftLeft8X512(&carried::VectorShiftLeft8X512 {
                into,
                lhs,
                rhs: bits,
            })
        }
        (lane, width) => bail!(
            Unsupported,
            "shifting the {}-bit lanes of vector register {} left by integer \
             register {} across {} bytes takes a vector unit that shifts at \
             that lane width",
            lane.bits(),
            lhs.register.number(),
            bits.register.number(),
            width.bytes()
        ),
    }
}

/// Answers `simd_shr_scalar` through the registry's rows, the default body of
/// [`Emitter::emit_SimdShrScalar`].
///
/// Byte lanes are the `VectorShiftRightUnsigned8` or `VectorShiftRightSigned8`
/// row of the register's width, as the fill names. A wider lane reaches a
/// machine whose vector unit shifts at that lane width, which overrides the
/// method.
#[inline]
pub fn shr_scalar<E: Emitter + ?Sized>(
    emitter: &mut E,
    operands: &SimdShrScalar,
) -> Result<()> {
    let SimdShrScalar {
        shape,
        fill,
        into,
        lhs,
        bits,
    } = *operands;
    match (shape.lane, shape.width, fill) {
        (Lane::Byte, Width::X128, Fill::Zero) => emitter
            .emit_VectorShiftRightUnsigned8X128(
                &carried::VectorShiftRightUnsigned8X128 {
                    into,
                    lhs,
                    rhs: bits,
                },
            ),
        (Lane::Byte, Width::X256, Fill::Zero) => emitter
            .emit_VectorShiftRightUnsigned8X256(
                &carried::VectorShiftRightUnsigned8X256 {
                    into,
                    lhs,
                    rhs: bits,
                },
            ),
        (Lane::Byte, Width::X512, Fill::Zero) => emitter
            .emit_VectorShiftRightUnsigned8X512(
                &carried::VectorShiftRightUnsigned8X512 {
                    into,
                    lhs,
                    rhs: bits,
                },
            ),
        (Lane::Byte, Width::X128, Fill::Sign) => emitter
            .emit_VectorShiftRightSigned8X128(
                &carried::VectorShiftRightSigned8X128 {
                    into,
                    lhs,
                    rhs: bits,
                },
            ),
        (Lane::Byte, Width::X256, Fill::Sign) => emitter
            .emit_VectorShiftRightSigned8X256(
                &carried::VectorShiftRightSigned8X256 {
                    into,
                    lhs,
                    rhs: bits,
                },
            ),
        (Lane::Byte, Width::X512, Fill::Sign) => emitter
            .emit_VectorShiftRightSigned8X512(
                &carried::VectorShiftRightSigned8X512 {
                    into,
                    lhs,
                    rhs: bits,
                },
            ),
        (lane, width, fill) => bail!(
            Unsupported,
            "shifting the {}-bit lanes of vector register {} right by integer \
             register {} with a {fill:?} fill across {} bytes takes a vector \
             unit that shifts at that lane width",
            lane.bits(),
            lhs.register.number(),
            bits.register.number(),
            width.bytes()
        ),
    }
}

/// Answers `simd_load_unaligned` through the registry's whole-register read
/// of the register's width, the default body of
/// [`Emitter::emit_SimdLoadUnaligned`].
#[inline]
pub fn load_unaligned<E: Emitter + ?Sized>(
    emitter: &mut E,
    operands: &SimdLoadUnaligned,
) -> Result<()> {
    let SimdLoadUnaligned {
        width,
        value,
        base,
        displacement,
    } = *operands;
    match width {
        Width::X128 => emitter.emit_VectorLoadX128(&carried::VectorLoadX128 {
            value,
            base,
            displacement,
        }),
        Width::X256 => emitter.emit_VectorLoadX256(&carried::VectorLoadX256 {
            value,
            base,
            displacement,
        }),
        Width::X512 => emitter.emit_VectorLoadX512(&carried::VectorLoadX512 {
            value,
            base,
            displacement,
        }),
    }
}

/// Answers `simd_store_unaligned` through the registry's whole-register write
/// of the register's width, the default body of
/// [`Emitter::emit_SimdStoreUnaligned`].
#[inline]
pub fn store_unaligned<E: Emitter + ?Sized>(
    emitter: &mut E,
    operands: &SimdStoreUnaligned,
) -> Result<()> {
    let SimdStoreUnaligned {
        width,
        value,
        base,
        displacement,
    } = *operands;
    match width {
        Width::X128 => {
            emitter.emit_VectorStoreX128(&carried::VectorStoreX128 {
                value,
                base,
                displacement,
            })
        }
        Width::X256 => {
            emitter.emit_VectorStoreX256(&carried::VectorStoreX256 {
                value,
                base,
                displacement,
            })
        }
        Width::X512 => {
            emitter.emit_VectorStoreX512(&carried::VectorStoreX512 {
                value,
                base,
                displacement,
            })
        }
    }
}

/// Answers `simd_swizzle_dyn` through the registry's byte gather of the
/// register's width, the default body of [`Emitter::emit_SimdSwizzleDyn`].
#[inline]
pub fn swizzle_dyn<E: Emitter + ?Sized>(
    emitter: &mut E,
    operands: &SimdSwizzleDyn,
) -> Result<()> {
    let SimdSwizzleDyn {
        width,
        into,
        table,
        indices,
    } = *operands;
    match width {
        Width::X128 => {
            emitter.emit_VectorSwizzle8X128(&carried::VectorSwizzle8X128 {
                into,
                lhs: table,
                rhs: indices,
            })
        }
        Width::X256 => {
            emitter.emit_VectorSwizzle8X256(&carried::VectorSwizzle8X256 {
                into,
                lhs: table,
                rhs: indices,
            })
        }
        Width::X512 => {
            emitter.emit_VectorSwizzle8X512(&carried::VectorSwizzle8X512 {
                into,
                lhs: table,
                rhs: indices,
            })
        }
    }
}
