extern crate alloc;

use alloc::vec::Vec;

use polyasm_compiler::graph::{
    AtomicOperator, BinaryOperator, CompareOperator, MemoryWidth,
    UnaryOperator, ValueType,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct EmittedDesign {
    pub(super) atomic_cycles: u64,
    pub(super) clock_hz: u64,
    pub(super) instructions: Vec<EmittedInstruction>,
    pub(super) params: Vec<ValueType>,
    pub(super) registers: Vec<ValueType>,
    pub(super) returns: Vec<u16>,
    pub(super) static_cycles: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum EmittedInstruction {
    /// An atomic unit request.
    ///
    /// `dst` is named exactly when the operator defines a destination and
    /// `src` exactly when it reads a source operand, so an atomic load names
    /// no operand register and an atomic store names no result register.
    Atomic {
        address: u32,
        dst: Option<u16>,
        expected: Option<u16>,
        operator: AtomicOperator,
        order: ::polyasm::ByteOrder,
        src: Option<u16>,
        width: MemoryWidth,
    },
    Binary {
        dst: u16,
        lhs: EmittedOperand,
        operator: BinaryOperator,
        rhs: EmittedOperand,
        ty: ValueType,
    },
    Compare {
        dst: u16,
        lhs: EmittedOperand,
        operator: CompareOperator,
        rhs: EmittedOperand,
        ty: ValueType,
    },
    Const {
        dst: u16,
        value: u64,
    },
    Move {
        dst: u16,
        src: u16,
    },
    Select {
        condition: u16,
        dst: u16,
        ty: ValueType,
        when_false: u16,
        when_true: u16,
    },
    Unary {
        dst: u16,
        operator: UnaryOperator,
        src: u16,
        ty: ValueType,
    },
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum EmittedOperand {
    Immediate { bits: u64, width: u8 },
    Register(u16),
}
