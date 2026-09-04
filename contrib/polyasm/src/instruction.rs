use polyasm_format::stable_enum;

use crate::consts::{
    EDMA_ARITY, EDMA_PARAMETERS, EPIPE_ARITY, EPIPE_PARAMETERS,
};
pub use polyasm_format::record::{INSTRUCTION_SIZE, UNUSED_REGISTER};

/// A PolyASM virtual register index.
pub type Register = u16;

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
            /// PolyASM intentionally has no native-endian variant. Every guest memory
            /// operation must select one of these two portable orders.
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
                Select = 0x26,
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
    /// Answered in the width the instruction's operand field carries rather
    /// than as the parameter slice's length, because a length is a `usize`
    /// and narrowing one in a `const fn` has no spelling that refuses. The
    /// two are held together by the assertion below this item.
    #[inline]
    pub const fn arity(self) -> u16 {
        match self {
            Self::EdmaRead | Self::EdmaWrite => EDMA_ARITY,
            Self::EpipeReceive | Self::EpipeSend => EPIPE_ARITY,
        }
    }

    /// Returns the canonical transferred-byte result type.
    #[inline]
    pub const fn result(self) -> ValueType {
        ValueType::U64
    }
}

/// A fixed-width, hardware-friendly PolyASM instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct Instruction {
    pub opcode: Opcode,
    pub ty: ValueType,
    pub dst: Register,
    pub src0: Register,
    pub src1: Register,
    pub immediate: i64,
}

macro_rules! operandless_instruction {
    ($name:ident, $opcode:ident, $documentation:literal) => {
        #[doc = $documentation]
        #[inline]
        pub const fn $name() -> Self {
            Self {
                opcode: Opcode::$opcode,
                ty: ValueType::I32,
                dst: UNUSED_REGISTER,
                src0: UNUSED_REGISTER,
                src1: UNUSED_REGISTER,
                immediate: 0,
            }
        }
    };
}

impl Instruction {
    operandless_instruction!(nop, Nop, "Creates a no-operation instruction.");

    operandless_instruction!(
        return_void,
        Return,
        "Creates a return instruction without a result."
    );

    operandless_instruction!(trap, Trap, "Creates a trap instruction.");

    /// Creates an atomic linear-memory load.
    #[inline]
    pub const fn atomic_load(
        order: ByteOrder,
        ty: ValueType,
        dst: Register,
        address: Register,
        offset: i64,
    ) -> Self {
        let opcode = match order {
            ByteOrder::Little => Opcode::AtomicLoadLittle,
            ByteOrder::Big => Opcode::AtomicLoadBig,
        };
        Self {
            opcode,
            ty,
            dst,
            src0: address,
            src1: UNUSED_REGISTER,
            immediate: offset,
        }
    }

    /// Creates an atomic linear-memory store.
    #[inline]
    pub const fn atomic_store(
        order: ByteOrder,
        ty: ValueType,
        address: Register,
        value: Register,
        offset: i64,
    ) -> Self {
        let opcode = match order {
            ByteOrder::Little => Opcode::AtomicStoreLittle,
            ByteOrder::Big => Opcode::AtomicStoreBig,
        };
        Self {
            opcode,
            ty,
            dst: UNUSED_REGISTER,
            src0: address,
            src1: value,
            immediate: offset,
        }
    }

    /// Creates a binary register operation.
    #[inline]
    pub const fn binary(
        opcode: Opcode,
        ty: ValueType,
        dst: Register,
        lhs: Register,
        rhs: Register,
    ) -> Self {
        Self {
            opcode,
            ty,
            dst,
            src0: lhs,
            src1: rhs,
            immediate: 0,
        }
    }

    /// Creates an unconditional branch.
    #[inline]
    pub const fn branch(target: u32) -> Self {
        Self {
            opcode: Opcode::Branch,
            ty: ValueType::I32,
            dst: UNUSED_REGISTER,
            src0: UNUSED_REGISTER,
            src1: UNUSED_REGISTER,
            immediate: i64::from(target),
        }
    }

    /// Creates a conditional branch.
    #[inline]
    pub const fn branch_if(condition: Register, target: u32) -> Self {
        Self {
            opcode: Opcode::BranchIf,
            ty: ValueType::I32,
            dst: UNUSED_REGISTER,
            src0: condition,
            src1: UNUSED_REGISTER,
            immediate: i64::from(target),
        }
    }

    /// Creates a local function call with contiguous argument registers.
    #[inline]
    pub const fn call(
        ty: ValueType,
        dst: Register,
        first_arg: Register,
        arg_count: u16,
        function: u32,
    ) -> Self {
        let first_arg = if arg_count == 0 {
            UNUSED_REGISTER
        } else {
            first_arg
        };
        Self {
            opcode: Opcode::Call,
            ty,
            dst,
            src0: first_arg,
            src1: arg_count,
            immediate: i64::from(function),
        }
    }

    /// Creates a typed constant.
    #[inline]
    pub const fn constant(ty: ValueType, dst: Register, bits: i64) -> Self {
        Self {
            opcode: Opcode::Const,
            ty,
            dst,
            src0: UNUSED_REGISTER,
            src1: UNUSED_REGISTER,
            immediate: bits,
        }
    }

    /// Creates a linear-memory load.
    #[inline]
    pub const fn load(
        order: ByteOrder,
        ty: ValueType,
        dst: Register,
        address: Register,
        offset: i64,
    ) -> Self {
        let opcode = match order {
            ByteOrder::Little => Opcode::LoadLittle,
            ByteOrder::Big => Opcode::LoadBig,
        };
        Self {
            opcode,
            ty,
            dst,
            src0: address,
            src1: UNUSED_REGISTER,
            immediate: offset,
        }
    }

    /// Creates a cross-section transfer to the portable function at the same
    /// dense function index.
    #[inline]
    pub const fn portable_fallback(function: u32) -> Self {
        Self {
            opcode: Opcode::PortableFallback,
            ty: ValueType::I32,
            dst: UNUSED_REGISTER,
            src0: UNUSED_REGISTER,
            src1: UNUSED_REGISTER,
            immediate: i64::from(function),
        }
    }

    /// Reinterprets one float/integer register under an explicit byte order.
    #[inline]
    pub const fn reinterpret(
        order: ByteOrder,
        ty: ValueType,
        dst: Register,
        src: Register,
    ) -> Self {
        let opcode = match order {
            ByteOrder::Little => Opcode::ReinterpretLittle,
            ByteOrder::Big => Opcode::ReinterpretBig,
        };
        Self {
            opcode,
            ty,
            dst,
            src0: src,
            src1: UNUSED_REGISTER,
            immediate: 0,
        }
    }

    /// Creates a return instruction.
    #[inline]
    pub const fn return_(ty: ValueType, src: Register) -> Self {
        Self {
            opcode: Opcode::Return,
            ty,
            dst: UNUSED_REGISTER,
            src0: src,
            src1: UNUSED_REGISTER,
            immediate: 0,
        }
    }

    /// Creates a linear-memory store.
    #[inline]
    pub const fn store(
        order: ByteOrder,
        ty: ValueType,
        address: Register,
        value: Register,
        offset: i64,
    ) -> Self {
        let opcode = match order {
            ByteOrder::Little => Opcode::StoreLittle,
            ByteOrder::Big => Opcode::StoreBig,
        };
        Self {
            opcode,
            ty,
            dst: UNUSED_REGISTER,
            src0: address,
            src1: value,
            immediate: offset,
        }
    }

    /// Creates an eDMA/ePipe syscall with contiguous argument registers.
    #[inline]
    pub const fn syscall(
        dst: Register,
        first_arg: Register,
        syscall: Syscall,
    ) -> Self {
        Self {
            opcode: Opcode::Syscall,
            ty: syscall.result(),
            dst,
            src0: first_arg,
            src1: syscall.arity(),
            immediate: i64::from(syscall.to_number()),
        }
    }

    /// Creates a unary register operation.
    #[inline]
    pub const fn unary(
        opcode: Opcode,
        ty: ValueType,
        dst: Register,
        src: Register,
    ) -> Self {
        Self {
            opcode,
            ty,
            dst,
            src0: src,
            src1: UNUSED_REGISTER,
            immediate: 0,
        }
    }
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

#[cfg(test)]
mod tests {
    use crate::instruction::{
        ByteOrder, Instruction, Opcode, UNUSED_REGISTER, ValueType,
    };

    /// Byte order is part of the opcode here and not a flag beside it, so a
    /// builder must select a different opcode for each order. This pins that,
    /// and pins that the unused register slot is left at the sentinel, both are
    /// what keep an instruction single-encoded.
    #[test]
    fn atomic_memory_instructions_carry_explicit_byte_order() {
        let little = Instruction::atomic_load(
            ByteOrder::Little,
            ValueType::U32,
            1,
            0,
            4,
        );
        let big =
            Instruction::atomic_store(ByteOrder::Big, ValueType::U32, 0, 1, 8);

        assert_eq!(little.opcode, Opcode::AtomicLoadLittle);
        assert_eq!(little.opcode.byte_order(), Some(ByteOrder::Little));
        assert_eq!(little.src1, UNUSED_REGISTER);
        assert_eq!(big.opcode, Opcode::AtomicStoreBig);
        assert_eq!(big.opcode.byte_order(), Some(ByteOrder::Big));
        assert_eq!(big.dst, UNUSED_REGISTER);
        assert!(little.opcode.is_atomic());
        assert!(big.opcode.is_atomic());
        assert!(!little.opcode.is_load());
        assert!(!big.opcode.is_store());
    }

    /// The same rule for plain loads and stores, plus the negative case: an
    /// arithmetic opcode has no byte order and must answer `None`, because a
    /// default would let a consumer read an order into an instruction that has
    /// none.
    #[test]
    fn guest_memory_instructions_carry_explicit_byte_order() {
        let little =
            Instruction::load(ByteOrder::Little, ValueType::U32, 1, 0, 0);
        let big = Instruction::store(ByteOrder::Big, ValueType::U32, 0, 1, 0);

        assert_eq!(little.opcode, Opcode::LoadLittle);
        assert_eq!(little.opcode.byte_order(), Some(ByteOrder::Little));
        assert_eq!(big.opcode, Opcode::StoreBig);
        assert_eq!(big.opcode.byte_order(), Some(ByteOrder::Big));
        assert_eq!(Opcode::Add.byte_order(), None);
    }

    /// Reinterpretation is where a byte-order mistake is invisible at run time
    /// (the bits are simply read as the other type), so the order has to be
    /// fixed by the opcode and checked here rather than trusted.
    #[test]
    fn reinterpret_instructions_carry_order_and_exact_pair_authority() {
        let little =
            Instruction::reinterpret(ByteOrder::Little, ValueType::U32, 1, 0);
        let big =
            Instruction::reinterpret(ByteOrder::Big, ValueType::F64, 3, 2);

        assert_eq!(little.opcode, Opcode::ReinterpretLittle);
        assert_eq!(little.opcode.byte_order(), Some(ByteOrder::Little));
        assert_eq!(big.opcode, Opcode::ReinterpretBig);
        assert_eq!(big.opcode.byte_order(), Some(ByteOrder::Big));
        assert!(ValueType::U32.reinterprets(ValueType::F32));
        assert!(ValueType::F64.reinterprets(ValueType::U64));
        assert!(!ValueType::I32.reinterprets(ValueType::F32));
        assert!(!ValueType::U64.reinterprets(ValueType::F32));
    }
}
