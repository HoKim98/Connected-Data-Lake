/// A PolyASM virtual register index.
pub type Register = u16;

/// The encoded size of one PolyASM instruction.
pub const INSTRUCTION_SIZE: usize = 16;

/// A sentinel used when an instruction has no register operand.
pub const UNUSED_REGISTER: Register = Register::MAX;

macro_rules! value_types {
    ($($variant:ident = $tag:literal: $bytes:literal, $float:literal,
        $signed:literal),+ $(,)?) => {
        stable_enum! {
            /// A scalar PolyASM register type.
            #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub enum ValueType: u8 {
                $($variant = $tag),+
            }
            from_byte(u8), "Decodes a stable bytecode type tag."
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
}

stable_enum! {
    /// A stable PolyASM opcode.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Opcode: u8 {
        Nop = 0x00,
        Const = 0x01,
        Move = 0x02,
        Neg = 0x03,
        Not = 0x04,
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
        Load = 0x30,
        MemoryGrow = 0x31,
        MemorySize = 0x32,
        Store = 0x33,
        AtomicAdd = 0x38,
        AtomicAnd = 0x39,
        AtomicExchange = 0x3a,
        AtomicOr = 0x3b,
        AtomicXor = 0x3c,
        Branch = 0x40,
        BranchIf = 0x41,
        Call = 0x42,
        Return = 0x43,
        Syscall = 0x44,
        Trap = 0x45,
    }
    from_byte(u8), "Decodes a stable bytecode opcode."
}

stable_enum! {
    /// A host operation replacing dynamic imports and exports.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Syscall: u16 {
        EdmaRead = 0x0100,
        EdmaWrite = 0x0101,
        EpipeReceive = 0x0200,
        EpipeSend = 0x0201,
    }
    from_number(u16), "Decodes a stable syscall number."
}

const EDMA_PARAMETERS: [ValueType; 4] = [
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
];
const EPIPE_PARAMETERS: [ValueType; 3] =
    [ValueType::U64, ValueType::U64, ValueType::U64];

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

const _: () = assert!(size_of::<Instruction>() == INSTRUCTION_SIZE);

impl Instruction {
    /// Creates a binary register operation.
    #[inline]
    pub const fn binary(
        opcode: Opcode,
        ty: ValueType,
        dst: Register,
        lhs: Register,
        rhs: Register,
    ) -> Self {
        Self::new(opcode, ty, dst, lhs, rhs, 0)
    }

    /// Creates an unconditional branch.
    #[inline]
    pub const fn branch(target: u32) -> Self {
        Self::new(
            Opcode::Branch,
            ValueType::I32,
            UNUSED_REGISTER,
            UNUSED_REGISTER,
            UNUSED_REGISTER,
            target as i64,
        )
    }

    /// Creates a conditional branch.
    #[inline]
    pub const fn branch_if(condition: Register, target: u32) -> Self {
        Self::new(
            Opcode::BranchIf,
            ValueType::I32,
            UNUSED_REGISTER,
            condition,
            UNUSED_REGISTER,
            target as i64,
        )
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
        Self::new(Opcode::Call, ty, dst, first_arg, arg_count, function as i64)
    }

    /// Creates a typed constant.
    #[inline]
    pub const fn constant(ty: ValueType, dst: Register, bits: i64) -> Self {
        Self::new(
            Opcode::Const,
            ty,
            dst,
            UNUSED_REGISTER,
            UNUSED_REGISTER,
            bits,
        )
    }

    /// Creates a linear-memory load.
    #[inline]
    pub const fn load(
        ty: ValueType,
        dst: Register,
        address: Register,
        offset: i64,
    ) -> Self {
        Self::new(Opcode::Load, ty, dst, address, UNUSED_REGISTER, offset)
    }

    /// Creates a raw instruction.
    #[inline]
    pub const fn new(
        opcode: Opcode,
        ty: ValueType,
        dst: Register,
        src0: Register,
        src1: Register,
        immediate: i64,
    ) -> Self {
        Self {
            opcode,
            ty,
            dst,
            src0,
            src1,
            immediate,
        }
    }

    /// Creates a return instruction.
    #[inline]
    pub const fn return_(ty: ValueType, src: Register) -> Self {
        Self::new(Opcode::Return, ty, UNUSED_REGISTER, src, UNUSED_REGISTER, 0)
    }

    /// Creates a return instruction without a result.
    #[inline]
    pub const fn return_void() -> Self {
        Self::new(
            Opcode::Return,
            ValueType::I32,
            UNUSED_REGISTER,
            UNUSED_REGISTER,
            UNUSED_REGISTER,
            0,
        )
    }

    /// Creates a linear-memory store.
    #[inline]
    pub const fn store(
        ty: ValueType,
        address: Register,
        value: Register,
        offset: i64,
    ) -> Self {
        Self::new(Opcode::Store, ty, UNUSED_REGISTER, address, value, offset)
    }

    /// Creates an eDMA/ePipe syscall with contiguous argument registers.
    #[inline]
    pub const fn syscall(
        dst: Register,
        first_arg: Register,
        syscall: Syscall,
    ) -> Self {
        Self::new(
            Opcode::Syscall,
            syscall.result(),
            dst,
            first_arg,
            syscall.parameters().len() as u16,
            syscall as u16 as i64,
        )
    }

    /// Creates a unary register operation.
    #[inline]
    pub const fn unary(
        opcode: Opcode,
        ty: ValueType,
        dst: Register,
        src: Register,
    ) -> Self {
        Self::new(opcode, ty, dst, src, UNUSED_REGISTER, 0)
    }
}
