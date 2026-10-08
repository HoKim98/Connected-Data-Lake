use polyasm_format::stable_enum;

use crate::{
    consts::{EDMA_PARAMETERS, EPIPE_PARAMETERS},
    register::Register,
};
pub use polyasm_format::record::INSTRUCTION_SIZE;

macro_rules! value_types {
    ($($variant:ident = $tag:literal: $bytes:literal, $float:literal,
        $signed:literal),+ $(,)?) => {
        stable_enum! {
            /// A scalar PolyASM register type.
            #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub enum ValueType: u8 {
                $($variant = $tag),+
            }
            from_byte(u8), "Decodes a stable bytecode type tag.",
            to_byte() -> u8, "Encodes this type as its stable tag."

            /// An explicit byte order for observable scalar-memory conversions.
            ///
            /// Every guest memory operation selects one of these two portable
            /// orders.
            #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub enum ByteOrder: u8 {
                Little = 0,
                Big = 1
            }
            from_byte(u8), "Decodes a stable explicit byte-order tag.",
            to_byte() -> u8, "Encodes this byte order as its stable tag."

            /// A stable PolyASM opcode.
            #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub enum Opcode: u8 {
                Nop = 0x00,
                Const = 0x01,
                Move = 0x02,
                Neg = 0x03,
                Not = 0x04,
                ReinterpretLittle = 0x05,
                ReinterpretBig = 0x06,
                Add = 0x10,
                And = 0x11,
                Div = 0x12,
                Mul = 0x13,
                Or = 0x14,
                Rem = 0x15,
                ShiftLeft = 0x16,
                ShiftRight = 0x17,
                Sub = 0x18,
                Xor = 0x19,
                CompareEq = 0x20,
                CompareGe = 0x21,
                CompareGt = 0x22,
                CompareLe = 0x23,
                CompareLt = 0x24,
                CompareNe = 0x25,
                LoadLittle = 0x30,
                StoreLittle = 0x33,
                LoadBig = 0x34,
                StoreBig = 0x35,
                AtomicAddLittle = 0x38,
                AtomicAndLittle = 0x39,
                AtomicExchangeLittle = 0x3a,
                AtomicOrLittle = 0x3b,
                AtomicXorLittle = 0x3c,
                AtomicLoadLittle = 0x3d,
                AtomicStoreLittle = 0x3e,
                Branch = 0x40,
                BranchIf = 0x41,
                Call = 0x42,
                Return = 0x43,
                Syscall = 0x44,
                Trap = 0x45,
                PortableFallback = 0x46,
                AtomicAddBig = 0x50,
                AtomicAndBig = 0x51,
                AtomicExchangeBig = 0x52,
                AtomicOrBig = 0x53,
                AtomicXorBig = 0x54,
                AtomicLoadBig = 0x55,
                AtomicStoreBig = 0x56,
                VectorSplat8 = 0x60,
                VectorLoad = 0x61,
                VectorStore = 0x62,
                VectorCompareEq8 = 0x63,
                VectorAnd = 0x64,
                VectorOr = 0x65,
                VectorBitmask8 = 0x66,
            }
            from_byte(u8), "Decodes a stable bytecode opcode.",
            to_byte() -> u8, "Encodes this opcode as its stable tag."

            /// A host operation replacing dynamic imports and exports.
            #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub enum Syscall: u16 {
                EdmaRead = 0x0100,
                EdmaWrite = 0x0101,
                EpipeReceive = 0x0200,
                EpipeSend = 0x0201,
            }
            from_number(u16), "Decodes a stable syscall number.",
            to_number() -> u16, "Encodes this host operation as its stable number."
        }

        impl ValueType {
            /// Returns the value width in bytes.
            #[inline]
            pub const fn bytes(self) -> usize {
                match self {
                    $(Self::$variant => $bytes),+
                }
            }

            /// Returns whether this type is floating point.
            #[inline]
            pub const fn is_float(self) -> bool {
                match self {
                    $(Self::$variant => $float),+
                }
            }

            /// Returns whether this type is an integer.
            #[inline]
            pub const fn is_integer(self) -> bool {
                !self.is_float()
            }

            /// Returns whether this type is signed.
            #[inline]
            pub const fn is_signed(self) -> bool {
                match self {
                    $(Self::$variant => $signed),+
                }
            }

            /// Returns whether `source` can be bit-reinterpreted as this type.
            #[inline]
            pub const fn reinterprets(self, source: Self) -> bool {
                matches!(
                    (source, self),
                    (Self::F32, Self::U32)
                        | (Self::U32, Self::F32)
                        | (Self::F64, Self::U64)
                        | (Self::U64, Self::F64)
                )
            }
        }
    };
}

value_types! {
    F32 = 0: 4, true, false,
    F64 = 1: 8, true, false,
    I32 = 2: 4, false, true,
    I64 = 3: 8, false, true,
    U32 = 4: 4, false, false,
    U64 = 5: 8, false, false,
    V128 = 6: 16, false, false,
    V256 = 7: 32, false, false,
    V512 = 8: 64, false, false,
}

impl Syscall {
    /// Returns `(memory_offset, length)` parameter indices.
    #[inline]
    pub const fn memory_parameters(self) -> (usize, usize) {
        match self {
            Self::EdmaRead | Self::EdmaWrite => (2, 3),
            Self::EpipeReceive | Self::EpipeSend => (1, 2),
        }
    }

    /// Returns the canonical parameter types in register order.
    ///
    /// eDMA uses `(endpoint, remote_offset, memory_offset, length)`. ePipe
    /// uses `(pipe, memory_offset, length)`. Handles, offsets, lengths, and
    /// the transferred-byte result are all unsigned 64-bit values.
    #[inline]
    pub const fn parameters(self) -> &'static [ValueType] {
        match self {
            Self::EdmaRead | Self::EdmaWrite => &EDMA_PARAMETERS,
            Self::EpipeReceive | Self::EpipeSend => &EPIPE_PARAMETERS,
        }
    }

    /// Returns how many argument registers this operation reads.
    ///
    /// The parameter slice's own length, so the arity has one statement.
    #[inline]
    pub const fn arity(self) -> usize {
        self.parameters().len()
    }

    /// Returns the canonical transferred-byte result type.
    #[inline]
    pub const fn result(self) -> ValueType {
        ValueType::U64
    }
}

/// A fixed-width, hardware-friendly PolyASM instruction.
///
/// # The literal is the constructor
///
/// The fields are public and a caller writes the struct literal, which names
/// every field it fills, so three same-typed registers stay in their named
/// slots. The opcode carries its byte order: `LoadLittle` *is* the
/// little-endian load, so a caller that names the opcode states the order
/// once.
///
/// # Every register slot is an [`Option`]
///
/// [`Register`] is a register and nothing else, and an empty slot is
/// [`None`], so a call's argument count, a syscall's arity and an immediate
/// each stay in their own typed field.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct Instruction {
    /// Which operation this is, including its byte order where it has one.
    pub opcode: Opcode,

    /// The type every register operand of this instruction is read at.
    pub ty: ValueType,

    /// The register this instruction writes, where it writes one.
    pub dst: Option<Register>,

    /// The first register this instruction reads, where it reads one.
    pub src0: Option<Register>,

    /// The second register this instruction reads, where it reads one.
    pub src1: Option<Register>,

    /// The immediate this instruction carries: a constant's bits, a branch
    /// target, a memory offset, a callee index or a syscall number.
    ///
    /// Always a value, and every register operand stands in a register slot.
    pub immediate: i64,
}

impl Opcode {
    /// Returns the explicit byte order carried by an ordered operation.
    #[inline]
    pub const fn byte_order(self) -> Option<ByteOrder> {
        match self {
            Self::LoadLittle
            | Self::ReinterpretLittle
            | Self::StoreLittle
            | Self::AtomicAddLittle
            | Self::AtomicAndLittle
            | Self::AtomicExchangeLittle
            | Self::AtomicLoadLittle
            | Self::AtomicOrLittle
            | Self::AtomicStoreLittle
            | Self::AtomicXorLittle => Some(ByteOrder::Little),
            Self::LoadBig
            | Self::ReinterpretBig
            | Self::StoreBig
            | Self::AtomicAddBig
            | Self::AtomicAndBig
            | Self::AtomicExchangeBig
            | Self::AtomicLoadBig
            | Self::AtomicOrBig
            | Self::AtomicStoreBig
            | Self::AtomicXorBig => Some(ByteOrder::Big),
            _ => None,
        }
    }

    /// Returns whether this is an explicitly ordered atomic operation.
    #[inline]
    pub const fn is_atomic(self) -> bool {
        matches!(
            self,
            Self::AtomicAddLittle
                | Self::AtomicAddBig
                | Self::AtomicAndLittle
                | Self::AtomicAndBig
                | Self::AtomicExchangeLittle
                | Self::AtomicExchangeBig
                | Self::AtomicLoadLittle
                | Self::AtomicLoadBig
                | Self::AtomicOrLittle
                | Self::AtomicOrBig
                | Self::AtomicStoreLittle
                | Self::AtomicStoreBig
                | Self::AtomicXorLittle
                | Self::AtomicXorBig
        )
    }

    /// Returns whether this is an explicitly ordered load operation.
    #[inline]
    pub const fn is_load(self) -> bool {
        matches!(self, Self::LoadLittle | Self::LoadBig)
    }

    /// Returns whether this is an explicitly ordered store operation.
    #[inline]
    pub const fn is_store(self) -> bool {
        matches!(self, Self::StoreLittle | Self::StoreBig)
    }
}
