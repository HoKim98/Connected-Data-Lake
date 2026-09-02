extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    ast::{BinaryOperator, ScalarType},
    hint::LoweredHint,
};

/// A typed register instruction ready for conversion into PolyASM.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Instruction {
    Binary {
        destination: Register,
        lhs: Register,
        offset: usize,
        operator: BinaryOperator,
        rhs: Register,
        ty: ScalarType,
    },
    Branch {
        offset: usize,
        target: u32,
    },
    BranchIf {
        condition: Register,
        offset: usize,
        target: u32,
    },
    Call {
        argument_count: u16,
        destination: Option<Register>,
        first_argument: Register,
        function: u32,
        offset: usize,
        ty: Option<ScalarType>,
    },
    Constant {
        destination: Register,
        offset: usize,
        ty: ScalarType,
        value: u64,
    },
    Load {
        address: Register,
        destination: Register,
        offset: usize,
        ty: ScalarType,
    },
    Move {
        destination: Register,
        offset: usize,
        source: Register,
        ty: ScalarType,
    },
    Negate {
        destination: Register,
        offset: usize,
        source: Register,
        ty: ScalarType,
    },
    Not {
        destination: Register,
        offset: usize,
        source: Register,
        ty: ScalarType,
    },
    Return {
        offset: usize,
        source: Option<Register>,
    },
    Select {
        condition: Register,
        destination: Register,
        offset: usize,
        ty: ScalarType,
        when_false: Register,
        when_true: Register,
    },
    Store {
        address: Register,
        offset: usize,
        source: Register,
        ty: ScalarType,
    },
}

impl Instruction {
    /// Returns the byte offset represented by this instruction.
    #[inline]
    pub(crate) const fn offset(self) -> usize {
        match self {
            Self::Binary { offset, .. }
            | Self::Branch { offset, .. }
            | Self::BranchIf { offset, .. }
            | Self::Call { offset, .. }
            | Self::Constant { offset, .. }
            | Self::Load { offset, .. }
            | Self::Move { offset, .. }
            | Self::Negate { offset, .. }
            | Self::Not { offset, .. }
            | Self::Return { offset, .. }
            | Self::Select { offset, .. }
            | Self::Store { offset, .. } => offset,
        }
    }
}

/// A typed register function ready for conversion into PolyASM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoweredFunction {
    pub(crate) hints: Vec<LoweredHint>,
    pub(crate) instructions: Vec<Instruction>,
    pub(crate) name: String,
    pub(crate) parameters: Vec<LoweredParameter>,
    pub(crate) registers: Vec<ScalarType>,
    pub(crate) result: Option<ScalarType>,
}

/// A fully linked source program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoweredProgram {
    pub(crate) entry: u32,
    pub(crate) functions: Vec<LoweredFunction>,
}

/// A typed parameter and its entry register.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoweredParameter {
    pub(crate) name: String,
    pub(crate) register: Register,
    pub(crate) ty: ScalarType,
}

/// An index in the frontend register graph.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Register(pub(crate) u32);

#[cfg(test)]
mod tests {
    use crate::ast::ScalarType;

    use crate::ir::{Instruction, Register};

    #[test]
    fn instruction_offsets_are_uniform() {
        assert_eq!(
            Instruction::Move {
                destination: Register(0),
                offset: 17,
                source: Register(1),
                ty: ScalarType::I32,
            }
            .offset(),
            17
        );
    }
}
