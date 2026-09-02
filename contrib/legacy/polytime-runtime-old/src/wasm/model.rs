extern crate alloc;

use alloc::vec::Vec;

use polyasm::ByteOrder;
use polytime_compiler::graph::AtomicOperator;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ValueType {
    I32,
    I64,
    F32,
    F64,
}

impl ValueType {
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x7f => Some(Self::I32),
            0x7e => Some(Self::I64),
            0x7d => Some(Self::F32),
            0x7c => Some(Self::F64),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub params: Vec<ValueType>,
    pub returns: Vec<ValueType>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub body: Vec<Instruction>,
    pub locals: Vec<ValueType>,
    pub signature: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    pub entry: u32,
    pub functions: Vec<Function>,
    pub memory_pages: u32,
    pub signatures: Vec<Signature>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemoryGuard {
    Elided,
    Guarded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instruction {
    Atomic {
        offset: u32,
        operator: AtomicOperator,
        width: u8,
        order: ByteOrder,
    },
    Block(Vec<Self>),
    Branch(u32),
    Call(u32),
    Const(Scalar),
    If {
        when_false: Vec<Self>,
        when_true: Vec<Self>,
    },
    Load {
        align: u32,
        guard: MemoryGuard,
        offset: u32,
        opcode: u8,
    },
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    Loop(Vec<Self>),
    MemorySize,
    Nop,
    Numeric(u8),
    Return,
    Select,
    Store {
        align: u32,
        guard: MemoryGuard,
        offset: u32,
        opcode: u8,
    },
    Syscall {
        offset: u32,
        operation: ::polyasm::Syscall,
    },
    Unreachable(u32),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Scalar {
    I32(u32),
    I64(u64),
    F32(u32),
    F64(u64),
}

impl Scalar {
    pub const fn zero(ty: ValueType) -> Self {
        match ty {
            ValueType::I32 => Self::I32(0),
            ValueType::I64 => Self::I64(0),
            ValueType::F32 => Self::F32(0),
            ValueType::F64 => Self::F64(0),
        }
    }

    pub const fn ty(self) -> ValueType {
        match self {
            Self::I32(_) => ValueType::I32,
            Self::I64(_) => ValueType::I64,
            Self::F32(_) => ValueType::F32,
            Self::F64(_) => ValueType::F64,
        }
    }
}
