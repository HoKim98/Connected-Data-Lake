//! What one PolyASM instruction is priced as.
//!
//! A price is charged per class rather than per opcode, so the table below is
//! the only place an opcode is read as anything but its own name. Every name
//! comes from [`::polyasm_format::executable::Opcode`]: the bytecode spec owns
//! the registry and this crate imports it rather than restating a tag.
//!
//! The classes a board schedule names too are its own: an opcode the board's
//! [`InstructionClass`] classes is priced through
//! [`CostClass::of_instruction`], so the cost table and the board schedule read
//! one opcode taxonomy.
//!
//! Every opcode is named explicitly. Adding one to the registry therefore
//! makes this table fail to compile until the new instruction is assigned its
//! own class, instead of silently pricing unfamiliar work as a scalar.

use ::polyasm_format::{board::InstructionClass, executable::Opcode};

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

    /// One common operation over an in-memory descriptor: a call of its
    /// portable body that a machine with engines for it answers itself.
    Operator,

    /// One transfer inside a body.
    Control,
}

impl CostClass {
    /// Answers the class one instruction class of a board schedule is priced
    /// under.
    ///
    /// The two taxonomies name the same work wherever a board schedule names
    /// it: a constant, an integer operation and a comparison are each one
    /// register operation, and memory, float, atomic, control and call work
    /// keep their names. [`CostClass::of_opcode`] reads an opcode through
    /// this for every class the two share, so an opcode has one class in
    /// both.
    #[inline]
    pub const fn of_instruction(class: InstructionClass) -> Self {
        match class {
            InstructionClass::Constant
            | InstructionClass::Integer
            | InstructionClass::Compare => Self::Scalar,
            InstructionClass::Memory => Self::Memory,
            InstructionClass::Float => Self::Float,
            InstructionClass::Atomic => Self::Atomic,
            InstructionClass::Control => Self::Control,
            InstructionClass::Call => Self::Call,
        }
    }

    /// Answers the class one decoded instruction is priced under.
    ///
    /// An instruction a board schedule classes is priced through
    /// [`CostClass::of_instruction`]; division, vector work and operator
    /// rows are this table's own classes, priced apart from the board's.
    #[inline]
    pub const fn of_opcode(opcode: Opcode) -> Self {
        match opcode {
            Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
            | Opcode::EpipeRunHost
            | Opcode::RuntimeWorkRead
            | Opcode::RuntimeWorkAbort
            | Opcode::RuntimeWorkWake
            | Opcode::RuntimeWorkWakeCurrent => {
                Self::of_instruction(InstructionClass::Call)
            }

            ::polyasm_format::operator_rows!() => Self::Operator,

            Opcode::Ret
            | Opcode::Jump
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
            | Opcode::BrIfXsgt32
            | Opcode::BrIfXsgteq32
            | Opcode::BrIfXugt32
            | Opcode::BrIfXugteq32
            | Opcode::BrIfXsgt64
            | Opcode::BrIfXsgteq64
            | Opcode::BrIfXugt64
            | Opcode::BrIfXugteq64
            | Opcode::XaddBrIfXneq32I32
            | Opcode::XaddBrIfXneq64I32
            | Opcode::BrTable32
            | Opcode::Trap => Self::of_instruction(InstructionClass::Control),

            Opcode::XLoad8U32O32
            | Opcode::XSpill64
            | Opcode::XRestore64
            | Opcode::PacketDataLoad8Abs
            | Opcode::PacketDataLoad16BeAbs
            | Opcode::PacketDataLoad32BeAbs
            | Opcode::PacketDataLoad8Ind
            | Opcode::PacketDataLoad16BeInd
            | Opcode::PacketDataLoad32BeInd
            | Opcode::PacketMacLoad8Abs
            | Opcode::PacketMacLoad16BeAbs
            | Opcode::PacketMacLoad32BeAbs
            | Opcode::PacketMacLoad8Ind
            | Opcode::PacketMacLoad16BeInd
            | Opcode::PacketMacLoad32BeInd
            | Opcode::PacketNetworkLoad8Abs
            | Opcode::PacketNetworkLoad16BeAbs
            | Opcode::PacketNetworkLoad32BeAbs
            | Opcode::PacketNetworkLoad8Ind
            | Opcode::PacketNetworkLoad16BeInd
            | Opcode::PacketNetworkLoad32BeInd
            | Opcode::PacketDataStart
            | Opcode::PacketDataEnd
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
            | Opcode::Fload32LeO64
            | Opcode::Fload64LeO64
            | Opcode::Fstore32LeO64
            | Opcode::Fstore64LeO64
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
            | Opcode::XLoad8U32O64
            | Opcode::XLoad8S32O64
            | Opcode::XLoad16LeU32O64
            | Opcode::XLoad16LeS32O64
            | Opcode::XLoad32LeO64
            | Opcode::XLoad64LeO64
            | Opcode::XStore8O64
            | Opcode::XStore16LeO64
            | Opcode::XStore32LeO64
            | Opcode::XStore64LeO64
            | Opcode::XLoad8U32G64
            | Opcode::XLoad8S32G64
            | Opcode::XLoad16LeU32G64
            | Opcode::XLoad16LeS32G64
            | Opcode::XLoad32LeG64
            | Opcode::XLoad64LeG64
            | Opcode::XStore8G64
            | Opcode::XStore16LeG64
            | Opcode::XStore32LeG64
            | Opcode::XStore64LeG64
            | Opcode::XLoad32LeS64O32
            | Opcode::XLoad32LeS64Z
            | Opcode::XLoad32LeS64G32
            | Opcode::XLoad32LeS64G32Bne
            | Opcode::XLoad32LeS64O64
            | Opcode::XLoad32LeS64G64
            | Opcode::XLoad32BeS64O32
            | Opcode::XLoad8U32X32
            | Opcode::XLoad8S32X32
            | Opcode::XLoad16LeU32X32
            | Opcode::XLoad16LeS32X32
            | Opcode::XLoad32LeX32
            | Opcode::XLoad64LeX32
            | Opcode::XLoad32LeS64X32
            | Opcode::XStore8X32
            | Opcode::XStore16LeX32
            | Opcode::XStore32LeX32
            | Opcode::XStore64LeX32
            | Opcode::XLoad8U32X64
            | Opcode::XLoad8S32X64
            | Opcode::XLoad16LeU32X64
            | Opcode::XLoad16LeS32X64
            | Opcode::XLoad32LeX64
            | Opcode::XLoad64LeX64
            | Opcode::XLoad32LeS64X64
            | Opcode::XStore8X64
            | Opcode::XStore16LeX64
            | Opcode::XStore32LeX64
            | Opcode::XStore64LeX64
            | Opcode::MemoryCopy
            | Opcode::MemoryMove
            | Opcode::MemorySet
            | Opcode::MemoryCompare
            | Opcode::MemoryCopy8
            | Opcode::MemoryCopy64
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
            | Opcode::VectorStoreX512 => {
                Self::of_instruction(InstructionClass::Memory)
            }

            Opcode::XDiv32S
            | Opcode::XDiv64S
            | Opcode::XDiv32U
            | Opcode::XDiv64U
            | Opcode::XRem32S
            | Opcode::XRem64S
            | Opcode::XRem32U
            | Opcode::XRem64U
            | Opcode::Fdiv32
            | Opcode::Fdiv64 => Self::Division,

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
            | Opcode::AtomicFence => {
                Self::of_instruction(InstructionClass::Atomic)
            }

            Opcode::Vmov
            | Opcode::Vconst128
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
            | Opcode::VShuffle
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
            | Opcode::VectorShuffle8X512 => Self::Vector,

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
            | Opcode::Fexp32
            | Opcode::Fexp64
            | Opcode::Flog32
            | Opcode::Flog64
            | Opcode::Fsin32
            | Opcode::Fsin64
            | Opcode::Fcos32
            | Opcode::Fcos64
            | Opcode::Ftanh32
            | Opcode::Ftanh64
            | Opcode::Ferf32
            | Opcode::Ferf64
            | Opcode::Fround32
            | Opcode::Fround64
            | Opcode::Fpow32
            | Opcode::Fpow64
            | Opcode::F32FromF16
            | Opcode::F32FromBf16
            | Opcode::F32FromF8E4m3
            | Opcode::F32FromF8E5m2
            | Opcode::F16FromF32
            | Opcode::Bf16FromF32
            | Opcode::F8E4m3FromF32
            | Opcode::F8E5m2FromF32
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
            | Opcode::Fabs64 => Self::of_instruction(InstructionClass::Float),

            Opcode::Xzero
            | Opcode::Xone
            | Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64 => {
                Self::of_instruction(InstructionClass::Constant)
            }

            Opcode::Xeq64
            | Opcode::Xneq64
            | Opcode::Xslt64
            | Opcode::Xslteq64
            | Opcode::Xult64
            | Opcode::Xulteq64
            | Opcode::Xeq32
            | Opcode::Xneq32
            | Opcode::Xslt32
            | Opcode::Xslteq32
            | Opcode::Xult32
            | Opcode::Xulteq32
            | Opcode::Xsgt32
            | Opcode::Xsgteq32
            | Opcode::Xugt32
            | Opcode::Xugteq32
            | Opcode::Xsgt64
            | Opcode::Xsgteq64
            | Opcode::Xugt64
            | Opcode::Xugteq64 => {
                Self::of_instruction(InstructionClass::Compare)
            }

            Opcode::Nop
            | Opcode::Xmov
            | Opcode::Xadd32
            | Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xadd64
            | Opcode::Xadd64U8
            | Opcode::Xadd64U32
            | Opcode::Xmadd32
            | Opcode::Xmadd64
            | Opcode::Xsub32
            | Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xsub64
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32
            | Opcode::XMul32
            | Opcode::Xmul32S8
            | Opcode::Xmul32S32
            | Opcode::XMul64
            | Opcode::Xmul64S8
            | Opcode::Xmul64S32
            | Opcode::Xctz32
            | Opcode::Xctz64
            | Opcode::Xclz32
            | Opcode::Xclz64
            | Opcode::Xpopcnt32
            | Opcode::Xpopcnt64
            | Opcode::Xrotl32
            | Opcode::Xrotl64
            | Opcode::Xrotr32
            | Opcode::Xrotr64
            | Opcode::Xshl32
            | Opcode::Xshr32S
            | Opcode::Xshr32U
            | Opcode::Xshl64
            | Opcode::Xshr64S
            | Opcode::Xshr64U
            | Opcode::Xshl32U6
            | Opcode::Xshr32SU6
            | Opcode::Xshr32UU6
            | Opcode::Xshl64U6
            | Opcode::Xshr64SU6
            | Opcode::Xshr64UU6
            | Opcode::Xneg32
            | Opcode::Xneg64
            | Opcode::Zext8
            | Opcode::Zext16
            | Opcode::Zext32
            | Opcode::Sext8
            | Opcode::Sext16
            | Opcode::Sext32
            | Opcode::XAbs32
            | Opcode::XAbs64
            | Opcode::XBand32
            | Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::XBand64
            | Opcode::Xband64S8
            | Opcode::Xband64S32
            | Opcode::XBor32
            | Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::XBor64
            | Opcode::Xbor64S8
            | Opcode::Xbor64S32
            | Opcode::XBxor32
            | Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::XBxor64
            | Opcode::Xbxor64S8
            | Opcode::Xbxor64S32
            | Opcode::XBnot32
            | Opcode::XBnot64
            | Opcode::Xmin32U
            | Opcode::Xmin32S
            | Opcode::Xmax32U
            | Opcode::Xmax32S
            | Opcode::Xmin64U
            | Opcode::Xmin64S
            | Opcode::Xmax64U
            | Opcode::Xmax64S
            | Opcode::XSelect32
            | Opcode::XSelect64
            | Opcode::Xpcadd
            | Opcode::XmovFp
            | Opcode::XmovLr
            | Opcode::Bswap32
            | Opcode::Bswap16
            | Opcode::Bswap64
            | Opcode::PacketDataRange
            | Opcode::Xadd32UoverflowTrap
            | Opcode::Xadd64UoverflowTrap
            | Opcode::XMulHi64S
            | Opcode::XMulHi64U
            | Opcode::Xbmask32
            | Opcode::Xbmask64
            | Opcode::Xadd128
            | Opcode::Xsub128
            | Opcode::Xwidemul64S
            | Opcode::Xwidemul64U
            | Opcode::DataAddress
            | Opcode::FunctionAddress
            | Opcode::Xlowbits32U6
            | Opcode::Xlowbits64U6
            | Opcode::Xacc32U32
            | Opcode::Xacc64U32
            | Opcode::Xand32U32
            | Opcode::Xand64U32 => {
                Self::of_instruction(InstructionClass::Integer)
            }
        }
    }

    /// Answers the class one wire tag is priced under.
    ///
    /// `None` is an opcode the spec leaves unnamed, which has no price here
    /// and so is stopped rather than charged.
    #[inline]
    pub fn of_tag(tag: u32) -> Option<Self> {
        let tag = u16::try_from(tag).ok()?;
        Opcode::from_tag(tag).map(Self::of_opcode)
    }
}
