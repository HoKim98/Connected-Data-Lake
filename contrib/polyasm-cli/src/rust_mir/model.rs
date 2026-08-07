use alloc::{string::String, vec::Vec};

use polyasm::{Opcode, ValueType};

macro_rules! binary_operations {
    ($callback:ident) => {
        $callback! {
            Add => Add;
            BitAnd => And;
            BitOr => Or;
            BitXor => Xor;
            Div => Div;
            Eq => CompareEq;
            Ge => CompareGe;
            Gt => CompareGt;
            Le => CompareLe;
            Lt => CompareLt;
            Mul => Mul;
            Ne => CompareNe;
            Rem => Rem;
            Shl => ShiftLeft;
            Shr => ShiftRight;
            Sub => Sub;
        }
    };
}

macro_rules! define_binary_operation {
    ($($name:ident => $opcode:ident;)+) => {
        /// A scalar operation present in rustc's textual MIR.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub(crate) enum BinaryOperation {
            $($name,)+
        }

        impl BinaryOperation {
            #[inline]
            pub(crate) const fn is_comparison(self) -> bool {
                matches!(
                    self,
                    Self::Eq
                        | Self::Ge
                        | Self::Gt
                        | Self::Le
                        | Self::Lt
                        | Self::Ne
                )
            }

            #[inline]
            pub(crate) const fn opcode(self) -> Opcode {
                match self {
                    $(Self::$name => Opcode::$opcode,)+
                }
            }

            pub(crate) fn parse(name: &str) -> Option<Self> {
                match name {
                    $(stringify!($name) => Some(Self::$name),)+
                    _ => None,
                }
            }
        }
    };
}

binary_operations!(define_binary_operation);

/// One typed MIR literal.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Constant {
    pub(crate) bits: u64,
    pub(crate) ty: ValueType,
}

/// A MIR local or one scalar tuple field.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) field: Option<usize>,
    pub(crate) local: usize,
}

/// An SSA input preserved from MIR copy/move semantics.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Constant(Constant),
    Place(Place),
}

/// A supported MIR right-hand value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rvalue {
    Binary(BinaryOperation, Operand, Operand),
    Cast(Operand, ValueType),
    CheckedBinary(BinaryOperation, Operand, Operand),
    Tuple(Vec<Operand>),
    Unary(Opcode, Operand),
    Use(Operand),
}

/// A scalar assignment in one basic block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Assignment {
    pub(crate) destination: Place,
    pub(crate) value: Rvalue,
}

/// A switch case and its MIR basic-block destination.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SwitchCase {
    pub(crate) value: u64,
    pub(crate) target: u32,
}

/// A call terminator with an explicit continuation block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Call {
    pub(crate) arguments: Vec<Operand>,
    pub(crate) destination: Place,
    pub(crate) function: String,
    pub(crate) target: u32,
}

/// A supported MIR basic-block terminator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Terminator {
    Assert {
        condition: Operand,
        expected: bool,
        target: u32,
    },
    Call(Call),
    Goto(u32),
    Return,
    Switch {
        cases: Vec<SwitchCase>,
        discriminator: Operand,
        otherwise: u32,
    },
    Trap,
}

/// One parsed MIR basic block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) assignments: Vec<Assignment>,
    pub(crate) index: u32,
    pub(crate) terminator: Terminator,
}

/// The register-relevant shape of one MIR local.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalType {
    Never,
    Scalar(ValueType),
    Tuple(Vec<ValueType>),
    Unit,
}

/// One typed function parsed from rustc's textual MIR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Function {
    pub(crate) blocks: Vec<Block>,
    pub(crate) locals: Vec<Option<LocalType>>,
    pub(crate) name: String,
    pub(crate) parameters: Vec<ValueType>,
    pub(crate) result: Option<ValueType>,
}

impl Function {
    pub(crate) fn callees(&self) -> impl Iterator<Item = &str> {
        self.blocks
            .iter()
            .filter_map(|block| match &block.terminator {
                Terminator::Call(call) => Some(call.function.as_str()),
                _ => None,
            })
    }
}

/// A complete MIR translation unit before reachability pruning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Program {
    pub(crate) functions: Vec<Function>,
}
