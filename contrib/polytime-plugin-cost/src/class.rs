//! What one PolyASM instruction is priced as.
//!
//! A price is charged per class rather than per opcode, so the table below is
//! the only place an opcode is read as anything but its own name. Every name
//! comes from [`::polyasm_format::executable::Opcode`]: the bytecode spec owns
//! the registry and this crate imports it rather than restating a tag.
//!
//! An opcode the registry adds after this table is written prices as
//! [`CostClass::Scalar`], which is the cheapest class a body can be charged
//! for, so a new instruction can never make a body look more expensive than
//! it is.

use ::polyasm_format::executable::Opcode;

/// The class one instruction is priced under.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CostClass {
    /// One integer operation on registers alone.
    #[default]
    Scalar,

    /// One touch of linear memory or of the frame.
    Memory,

    /// One floating-point operation.
    Float,

    /// One quotient or remainder.
    Division,

    /// One atomic read-modify-write or fence.
    Atomic,

    /// One lane-parallel operation.
    Vector,

    /// One transfer into another body.
    Call,

    /// One transfer inside a body.
    Control,
}

impl CostClass {
    /// Names this class, so a refusal can say what is being priced.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scalar => "scalar",
            Self::Memory => "memory",
            Self::Float => "float",
            Self::Division => "division",
            Self::Atomic => "atomic",
            Self::Vector => "vector",
            Self::Call => "call",
            Self::Control => "control",
        }
    }

    /// Answers the class one decoded instruction is priced under.
    pub const fn of_opcode(opcode: Opcode) -> Self {
        match opcode {
            Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost => CostClass::Call,

            Opcode::Ret
            | Opcode::Jump
            | Opcode::XJump
            | Opcode::BrIf
            | Opcode::BrIfNot
            | Opcode::BrIfXeq32
            | Opcode::BrIfXneq32
            | Opcode::BrIfXslt32
            | Opcode::BrIfXslteq32
            | Opcode::BrIfXult32
            | Opcode::BrIfXulteq32
            | Opcode::BrIfXeq64
            | Opcode::BrIfXneq64
            | Opcode::BrIfXslt64
            | Opcode::BrIfXslteq64
            | Opcode::BrIfXult64
            | Opcode::BrIfXulteq64
            | Opcode::BrIfXeq32I8
            | Opcode::BrIfXeq32I32
            | Opcode::BrIfXneq32I8
            | Opcode::BrIfXneq32I32
            | Opcode::BrIfXslt32I8
            | Opcode::BrIfXslt32I32
            | Opcode::BrIfXsgt32I8
            | Opcode::BrIfXsgt32I32
            | Opcode::BrIfXslteq32I8
            | Opcode::BrIfXslteq32I32
            | Opcode::BrIfXsgteq32I8
            | Opcode::BrIfXsgteq32I32
            | Opcode::BrIfXult32U8
            | Opcode::BrIfXult32U32
            | Opcode::BrIfXulteq32U8
            | Opcode::BrIfXulteq32U32
            | Opcode::BrIfXugt32U8
            | Opcode::BrIfXugt32U32
            | Opcode::BrIfXugteq32U8
            | Opcode::BrIfXugteq32U32
            | Opcode::BrIfXeq64I8
            | Opcode::BrIfXeq64I32
            | Opcode::BrIfXneq64I8
            | Opcode::BrIfXneq64I32
            | Opcode::BrIfXslt64I8
            | Opcode::BrIfXslt64I32
            | Opcode::BrIfXsgt64I8
            | Opcode::BrIfXsgt64I32
            | Opcode::BrIfXslteq64I8
            | Opcode::BrIfXslteq64I32
            | Opcode::BrIfXsgteq64I8
            | Opcode::BrIfXsgteq64I32
            | Opcode::BrIfXult64U8
            | Opcode::BrIfXult64U32
            | Opcode::BrIfXulteq64U8
            | Opcode::BrIfXulteq64U32
            | Opcode::BrIfXugt64U8
            | Opcode::BrIfXugt64U32
            | Opcode::BrIfXugteq64U8
            | Opcode::BrIfXugteq64U32
            | Opcode::BrTable32
            | Opcode::Trap => CostClass::Control,

            Opcode::XLoad8U32O32
            | Opcode::XLoad8S32O32
            | Opcode::XLoad16LeU32O32
            | Opcode::XLoad16LeS32O32
            | Opcode::XLoad32LeO32
            | Opcode::XLoad64LeO32
            | Opcode::XStore8O32
            | Opcode::XStore16LeO32
            | Opcode::XStore32LeO32
            | Opcode::XStore64LeO32
            | Opcode::XLoad8U32Z
            | Opcode::XLoad8S32Z
            | Opcode::XLoad16LeU32Z
            | Opcode::XLoad16LeS32Z
            | Opcode::XLoad32LeZ
            | Opcode::XLoad64LeZ
            | Opcode::XStore8Z
            | Opcode::XStore16LeZ
            | Opcode::XStore32LeZ
            | Opcode::XStore64LeZ
            | Opcode::XLoad8U32G32
            | Opcode::XLoad8S32G32
            | Opcode::XLoad16LeU32G32
            | Opcode::XLoad16LeS32G32
            | Opcode::XLoad32LeG32
            | Opcode::XLoad64LeG32
            | Opcode::XStore8G32
            | Opcode::XStore16LeG32
            | Opcode::XStore32LeG32
            | Opcode::XStore64LeG32
            | Opcode::XLoad8U32G32Bne
            | Opcode::XLoad8S32G32Bne
            | Opcode::XLoad16LeU32G32Bne
            | Opcode::XLoad16LeS32G32Bne
            | Opcode::XLoad32LeG32Bne
            | Opcode::XLoad64LeG32Bne
            | Opcode::XStore8G32Bne
            | Opcode::XStore16LeG32Bne
            | Opcode::XStore32LeG32Bne
            | Opcode::XStore64LeG32Bne
            | Opcode::PushFrame
            | Opcode::PopFrame
            | Opcode::PushFrameSave
            | Opcode::PopFrameRestore
            | Opcode::StackAlloc32
            | Opcode::StackFree32
            | Opcode::XLoad16BeU32O32
            | Opcode::XLoad16BeS32O32
            | Opcode::XLoad32BeO32
            | Opcode::XLoad64BeO32
            | Opcode::XStore16BeO32
            | Opcode::XStore32BeO32
            | Opcode::XStore64BeO32
            | Opcode::Fload32BeO32
            | Opcode::Fload64BeO32
            | Opcode::Fstore32BeO32
            | Opcode::Fstore64BeO32
            | Opcode::Fload32LeO32
            | Opcode::Fload64LeO32
            | Opcode::Fstore32LeO32
            | Opcode::Fstore64LeO32
            | Opcode::Fload32LeZ
            | Opcode::Fload64LeZ
            | Opcode::Fstore32LeZ
            | Opcode::Fstore64LeZ
            | Opcode::Fload32LeG32
            | Opcode::Fload64LeG32
            | Opcode::Fstore32LeG32
            | Opcode::Fstore64LeG32
            | Opcode::VLoad128O32
            | Opcode::Vstore128LeO32
            | Opcode::VLoad128Z
            | Opcode::Vstore128LeZ
            | Opcode::VLoad128G32
            | Opcode::Vstore128LeG32
            | Opcode::VLoad8x8SZ
            | Opcode::VLoad8x8UZ
            | Opcode::VLoad16x4LeSZ
            | Opcode::VLoad16x4LeUZ
            | Opcode::VLoad32x2LeSZ
            | Opcode::VLoad32x2LeUZ
            | Opcode::AtomicLoadI8
            | Opcode::AtomicLoadI16Little
            | Opcode::AtomicLoadI16Big
            | Opcode::AtomicLoadI32Little
            | Opcode::AtomicLoadI32Big
            | Opcode::AtomicLoadI64Little
            | Opcode::AtomicLoadI64Big
            | Opcode::AtomicStoreI8
            | Opcode::AtomicStoreI16Little
            | Opcode::AtomicStoreI16Big
            | Opcode::AtomicStoreI32Little
            | Opcode::AtomicStoreI32Big
            | Opcode::AtomicStoreI64Little
            | Opcode::AtomicStoreI64Big
            | Opcode::VectorLoadX128
            | Opcode::VectorStoreX128
            | Opcode::VectorLoadX256
            | Opcode::VectorStoreX256
            | Opcode::VectorLoadX512
            | Opcode::VectorStoreX512 => CostClass::Memory,

            Opcode::XDiv32S
            | Opcode::XDiv64S
            | Opcode::XDiv32U
            | Opcode::XDiv64U
            | Opcode::XRem32S
            | Opcode::XRem64S
            | Opcode::XRem32U
            | Opcode::XRem64U
            | Opcode::Fdiv32
            | Opcode::Vdivf32x4
            | Opcode::Fdiv64
            | Opcode::VDivF64x2 => CostClass::Division,

            Opcode::AtomicCompareAndSwapI8
            | Opcode::AtomicCompareAndSwapI16Little
            | Opcode::AtomicCompareAndSwapI16Big
            | Opcode::AtomicCompareAndSwapI32Little
            | Opcode::AtomicCompareAndSwapI32Big
            | Opcode::AtomicCompareAndSwapI64Little
            | Opcode::AtomicCompareAndSwapI64Big
            | Opcode::AtomicAddI8
            | Opcode::AtomicAddI16Little
            | Opcode::AtomicAddI16Big
            | Opcode::AtomicAddI32Little
            | Opcode::AtomicAddI32Big
            | Opcode::AtomicAddI64Little
            | Opcode::AtomicAddI64Big
            | Opcode::AtomicSubI8
            | Opcode::AtomicSubI16Little
            | Opcode::AtomicSubI16Big
            | Opcode::AtomicSubI32Little
            | Opcode::AtomicSubI32Big
            | Opcode::AtomicSubI64Little
            | Opcode::AtomicSubI64Big
            | Opcode::AtomicAndI8
            | Opcode::AtomicAndI16Little
            | Opcode::AtomicAndI16Big
            | Opcode::AtomicAndI32Little
            | Opcode::AtomicAndI32Big
            | Opcode::AtomicAndI64Little
            | Opcode::AtomicAndI64Big
            | Opcode::AtomicNandI8
            | Opcode::AtomicNandI16Little
            | Opcode::AtomicNandI16Big
            | Opcode::AtomicNandI32Little
            | Opcode::AtomicNandI32Big
            | Opcode::AtomicNandI64Little
            | Opcode::AtomicNandI64Big
            | Opcode::AtomicOrI8
            | Opcode::AtomicOrI16Little
            | Opcode::AtomicOrI16Big
            | Opcode::AtomicOrI32Little
            | Opcode::AtomicOrI32Big
            | Opcode::AtomicOrI64Little
            | Opcode::AtomicOrI64Big
            | Opcode::AtomicXorI8
            | Opcode::AtomicXorI16Little
            | Opcode::AtomicXorI16Big
            | Opcode::AtomicXorI32Little
            | Opcode::AtomicXorI32Big
            | Opcode::AtomicXorI64Little
            | Opcode::AtomicXorI64Big
            | Opcode::AtomicExchangeI8
            | Opcode::AtomicExchangeI16Little
            | Opcode::AtomicExchangeI16Big
            | Opcode::AtomicExchangeI32Little
            | Opcode::AtomicExchangeI32Big
            | Opcode::AtomicExchangeI64Little
            | Opcode::AtomicExchangeI64Big
            | Opcode::AtomicSignedMinI8
            | Opcode::AtomicSignedMinI16Little
            | Opcode::AtomicSignedMinI16Big
            | Opcode::AtomicSignedMinI32Little
            | Opcode::AtomicSignedMinI32Big
            | Opcode::AtomicSignedMinI64Little
            | Opcode::AtomicSignedMinI64Big
            | Opcode::AtomicSignedMaxI8
            | Opcode::AtomicSignedMaxI16Little
            | Opcode::AtomicSignedMaxI16Big
            | Opcode::AtomicSignedMaxI32Little
            | Opcode::AtomicSignedMaxI32Big
            | Opcode::AtomicSignedMaxI64Little
            | Opcode::AtomicSignedMaxI64Big
            | Opcode::AtomicUnsignedMinI8
            | Opcode::AtomicUnsignedMinI16Little
            | Opcode::AtomicUnsignedMinI16Big
            | Opcode::AtomicUnsignedMinI32Little
            | Opcode::AtomicUnsignedMinI32Big
            | Opcode::AtomicUnsignedMinI64Little
            | Opcode::AtomicUnsignedMinI64Big
            | Opcode::AtomicUnsignedMaxI8
            | Opcode::AtomicUnsignedMaxI16Little
            | Opcode::AtomicUnsignedMaxI16Big
            | Opcode::AtomicUnsignedMaxI32Little
            | Opcode::AtomicUnsignedMaxI32Big
            | Opcode::AtomicUnsignedMaxI64Little
            | Opcode::AtomicUnsignedMaxI64Big
            | Opcode::AtomicFence => CostClass::Atomic,

            Opcode::Vmov
            | Opcode::Vsubf32x4
            | Opcode::Vmulf32x4
            | Opcode::Vtrunc32x4
            | Opcode::Vtrunc64x2
            | Opcode::Vfloor32x4
            | Opcode::Vfloor64x2
            | Opcode::Vceil32x4
            | Opcode::Vceil64x2
            | Opcode::Vsqrt32x4
            | Opcode::Vsqrt64x2
            | Opcode::Vnegf32x4
            | Opcode::Vnearest32x4
            | Opcode::Vnearest64x2
            | Opcode::Vconst128
            | Opcode::VAddI8x16
            | Opcode::VAddI16x8
            | Opcode::VAddI32x4
            | Opcode::VAddI64x2
            | Opcode::VAddF32x4
            | Opcode::VAddF64x2
            | Opcode::VAddI8x16Sat
            | Opcode::VAddU8x16Sat
            | Opcode::VAddI16x8Sat
            | Opcode::VAddU16x8Sat
            | Opcode::VAddpairwiseI16x8S
            | Opcode::VAddpairwiseI32x4S
            | Opcode::VShlI8x16
            | Opcode::VShlI16x8
            | Opcode::VShlI32x4
            | Opcode::VShlI64x2
            | Opcode::VShrI8x16S
            | Opcode::VShrI16x8S
            | Opcode::VShrI32x4S
            | Opcode::VShrI64x2S
            | Opcode::VShrI8x16U
            | Opcode::VShrI16x8U
            | Opcode::VShrI32x4U
            | Opcode::VShrI64x2U
            | Opcode::VSplatX8
            | Opcode::VSplatX16
            | Opcode::VSplatX32
            | Opcode::VSplatX64
            | Opcode::VSplatF32
            | Opcode::VSplatF64
            | Opcode::VBand128
            | Opcode::VBor128
            | Opcode::VBxor128
            | Opcode::VBnot128
            | Opcode::VBitselect128
            | Opcode::Vbitmask8x16
            | Opcode::Vbitmask16x8
            | Opcode::Vbitmask32x4
            | Opcode::Vbitmask64x2
            | Opcode::Valltrue8x16
            | Opcode::Valltrue16x8
            | Opcode::Valltrue32x4
            | Opcode::Valltrue64x2
            | Opcode::Vanytrue8x16
            | Opcode::Vanytrue16x8
            | Opcode::Vanytrue32x4
            | Opcode::Vanytrue64x2
            | Opcode::VF32x4FromI32x4S
            | Opcode::VF32x4FromI32x4U
            | Opcode::VF64x2FromI64x2S
            | Opcode::VF64x2FromI64x2U
            | Opcode::VI32x4FromF32x4S
            | Opcode::VI32x4FromF32x4U
            | Opcode::VI64x2FromF64x2S
            | Opcode::VI64x2FromF64x2U
            | Opcode::VWidenLow8x16S
            | Opcode::VWidenLow8x16U
            | Opcode::VWidenLow16x8S
            | Opcode::VWidenLow16x8U
            | Opcode::VWidenLow32x4S
            | Opcode::VWidenLow32x4U
            | Opcode::VWidenHigh8x16S
            | Opcode::VWidenHigh8x16U
            | Opcode::VWidenHigh16x8S
            | Opcode::VWidenHigh16x8U
            | Opcode::VWidenHigh32x4S
            | Opcode::VWidenHigh32x4U
            | Opcode::Vnarrow16x8S
            | Opcode::Vnarrow16x8U
            | Opcode::Vnarrow32x4S
            | Opcode::Vnarrow32x4U
            | Opcode::Vnarrow64x2S
            | Opcode::Vnarrow64x2U
            | Opcode::Vunarrow64x2U
            | Opcode::VFpromoteLow
            | Opcode::VFdemote
            | Opcode::VSubI8x16
            | Opcode::VSubI16x8
            | Opcode::VSubI32x4
            | Opcode::VSubI64x2
            | Opcode::VSubF64x2
            | Opcode::VSubI8x16Sat
            | Opcode::VSubU8x16Sat
            | Opcode::VSubI16x8Sat
            | Opcode::VSubU16x8Sat
            | Opcode::VMulI8x16
            | Opcode::VMulI16x8
            | Opcode::VMulI32x4
            | Opcode::VMulI64x2
            | Opcode::VMulF64x2
            | Opcode::VQmulrsI16x8
            | Opcode::VPopcnt8x16
            | Opcode::XExtractV8x16
            | Opcode::XExtractV16x8
            | Opcode::XExtractV32x4
            | Opcode::XExtractV64x2
            | Opcode::FExtractV32x4
            | Opcode::FExtractV64x2
            | Opcode::VInsertX8
            | Opcode::VInsertX16
            | Opcode::VInsertX32
            | Opcode::VInsertX64
            | Opcode::VInsertF32
            | Opcode::VInsertF64
            | Opcode::Veq8x16
            | Opcode::Vneq8x16
            | Opcode::Vslt8x16
            | Opcode::Vslteq8x16
            | Opcode::Vult8x16
            | Opcode::Vulteq8x16
            | Opcode::Veq16x8
            | Opcode::Vneq16x8
            | Opcode::Vslt16x8
            | Opcode::Vslteq16x8
            | Opcode::Vult16x8
            | Opcode::Vulteq16x8
            | Opcode::Veq32x4
            | Opcode::Vneq32x4
            | Opcode::Vslt32x4
            | Opcode::Vslteq32x4
            | Opcode::Vult32x4
            | Opcode::Vulteq32x4
            | Opcode::Veq64x2
            | Opcode::Vneq64x2
            | Opcode::Vslt64x2
            | Opcode::Vslteq64x2
            | Opcode::Vult64x2
            | Opcode::Vulteq64x2
            | Opcode::Vneg8x16
            | Opcode::Vneg16x8
            | Opcode::Vneg32x4
            | Opcode::Vneg64x2
            | Opcode::VnegF64x2
            | Opcode::Vmin8x16S
            | Opcode::Vmin8x16U
            | Opcode::Vmin16x8S
            | Opcode::Vmin16x8U
            | Opcode::Vmax8x16S
            | Opcode::Vmax8x16U
            | Opcode::Vmax16x8S
            | Opcode::Vmax16x8U
            | Opcode::Vmin32x4S
            | Opcode::Vmin32x4U
            | Opcode::Vmax32x4S
            | Opcode::Vmax32x4U
            | Opcode::Vabs8x16
            | Opcode::Vabs16x8
            | Opcode::Vabs32x4
            | Opcode::Vabs64x2
            | Opcode::Vabsf32x4
            | Opcode::Vabsf64x2
            | Opcode::Vmaximumf32x4
            | Opcode::Vmaximumf64x2
            | Opcode::Vminimumf32x4
            | Opcode::Vminimumf64x2
            | Opcode::VShuffle
            | Opcode::Vswizzlei8x16
            | Opcode::Vavground8x16
            | Opcode::Vavground16x8
            | Opcode::VeqF32x4
            | Opcode::VneqF32x4
            | Opcode::VltF32x4
            | Opcode::VlteqF32x4
            | Opcode::VeqF64x2
            | Opcode::VneqF64x2
            | Opcode::VltF64x2
            | Opcode::VlteqF64x2
            | Opcode::Vfma32x4
            | Opcode::Vfma64x2
            | Opcode::Vselect
            | Opcode::VectorSplat8X128
            | Opcode::VectorCompareEq8X128
            | Opcode::VectorCompareSlt8X128
            | Opcode::VectorCompareSlteq8X128
            | Opcode::VectorCompareUlt8X128
            | Opcode::VectorCompareUlteq8X128
            | Opcode::VectorAndX128
            | Opcode::VectorOrX128
            | Opcode::VectorXorX128
            | Opcode::VectorBitmask8X128
            | Opcode::VectorSwizzle8X128
            | Opcode::VectorShiftLeft8X128
            | Opcode::VectorShiftRightUnsigned8X128
            | Opcode::VectorShiftRightSigned8X128
            | Opcode::VectorShuffle8X128
            | Opcode::VectorSplat8X256
            | Opcode::VectorCompareEq8X256
            | Opcode::VectorAndX256
            | Opcode::VectorOrX256
            | Opcode::VectorBitmask8X256
            | Opcode::VectorSwizzle8X256
            | Opcode::VectorShiftLeft8X256
            | Opcode::VectorShiftRightUnsigned8X256
            | Opcode::VectorShiftRightSigned8X256
            | Opcode::VectorShuffle8X256
            | Opcode::VectorSplat8X512
            | Opcode::VectorCompareEq8X512
            | Opcode::VectorAndX512
            | Opcode::VectorOrX512
            | Opcode::VectorBitmask8X512
            | Opcode::VectorSwizzle8X512
            | Opcode::VectorShiftLeft8X512
            | Opcode::VectorShiftRightUnsigned8X512
            | Opcode::VectorShiftRightSigned8X512
            | Opcode::VectorShuffle8X512 => CostClass::Vector,

            Opcode::Fmov
            | Opcode::BitcastIntFromFloat32
            | Opcode::BitcastIntFromFloat64
            | Opcode::BitcastFloatFromInt32
            | Opcode::BitcastFloatFromInt64
            | Opcode::FConst32
            | Opcode::FConst64
            | Opcode::Feq32
            | Opcode::Fneq32
            | Opcode::Flt32
            | Opcode::Flteq32
            | Opcode::Feq64
            | Opcode::Fneq64
            | Opcode::Flt64
            | Opcode::Flteq64
            | Opcode::FSelect32
            | Opcode::FSelect64
            | Opcode::F32FromF64
            | Opcode::F64FromF32
            | Opcode::F32FromX32S
            | Opcode::F32FromX32U
            | Opcode::F32FromX64S
            | Opcode::F32FromX64U
            | Opcode::F64FromX32S
            | Opcode::F64FromX32U
            | Opcode::F64FromX64S
            | Opcode::F64FromX64U
            | Opcode::X32FromF32S
            | Opcode::X32FromF32U
            | Opcode::X32FromF64S
            | Opcode::X32FromF64U
            | Opcode::X64FromF32S
            | Opcode::X64FromF32U
            | Opcode::X64FromF64S
            | Opcode::X64FromF64U
            | Opcode::X32FromF32SSat
            | Opcode::X32FromF32USat
            | Opcode::X32FromF64SSat
            | Opcode::X32FromF64USat
            | Opcode::X64FromF32SSat
            | Opcode::X64FromF32USat
            | Opcode::X64FromF64SSat
            | Opcode::X64FromF64USat
            | Opcode::FCopySign32
            | Opcode::FCopySign64
            | Opcode::Fadd32
            | Opcode::Fsub32
            | Opcode::Fmul32
            | Opcode::Fmaximum32
            | Opcode::Fminimum32
            | Opcode::Ftrunc32
            | Opcode::Ffloor32
            | Opcode::Fceil32
            | Opcode::Fnearest32
            | Opcode::Fsqrt32
            | Opcode::Fneg32
            | Opcode::Fabs32
            | Opcode::Fadd64
            | Opcode::Fsub64
            | Opcode::Fmul64
            | Opcode::Fmaximum64
            | Opcode::Fminimum64
            | Opcode::Ftrunc64
            | Opcode::Ffloor64
            | Opcode::Fceil64
            | Opcode::Fnearest64
            | Opcode::Fsqrt64
            | Opcode::Fneg64
            | Opcode::Fabs64 => CostClass::Float,

            _ => CostClass::Scalar,
        }
    }

    /// Answers the class one wire tag is priced under.
    ///
    /// `None` is an opcode the spec does not name, which is not a thing this
    /// check knows a price for and so is refused rather than charged.
    #[inline]
    pub fn of_tag(tag: u32) -> Option<Self> {
        let tag = u16::try_from(tag).ok()?;
        Opcode::from_tag(tag).map(Self::of_opcode)
    }
}
