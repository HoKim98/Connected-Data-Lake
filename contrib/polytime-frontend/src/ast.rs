extern crate alloc;

use alloc::{boxed::Box, string::String, vec::Vec};

/// A source program containing one or more functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Program {
    pub(crate) functions: Vec<Function>,
}

/// A parsed source function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Function {
    pub(crate) body: Block,
    pub(crate) name: String,
    pub(crate) offset: usize,
    pub(crate) parameters: Vec<Parameter>,
    pub(crate) result: Option<ScalarType>,
    pub(crate) wrapped: bool,
}

/// A lexical block and its optional Rust tail expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) statements: Vec<Statement>,
    pub(crate) tail: Option<Expression>,
}

/// A statement with its byte offset in the original source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Statement {
    pub(crate) kind: StatementKind,
    pub(crate) offset: usize,
}

/// A source statement accepted by all three frontends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StatementKind {
    Assign {
        name: String,
        value: Expression,
    },
    Expression(Expression),
    If {
        condition: Expression,
        else_block: Option<Block>,
        then_block: Block,
    },
    Let {
        mutable: bool,
        name: String,
        ty: Option<ScalarType>,
        value: Expression,
    },
    Return(Option<Expression>),
    While {
        body: Block,
        condition: Expression,
    },
}

/// An expression accepted by the source frontends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Expression {
    pub(crate) kind: ExpressionKind,
    pub(crate) offset: usize,
}

/// The syntactic form of an expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExpressionKind {
    AddressOf {
        mutable: bool,
        name: String,
    },
    Binary {
        lhs: Box<Expression>,
        operator: BinaryOperator,
        rhs: Box<Expression>,
    },
    Call {
        arguments: Vec<Expression>,
        function: String,
    },
    Deref(Box<Expression>),
    Float(FloatLiteral),
    Integer(IntegerLiteral),
    PointerCast {
        expression: Box<Expression>,
        mutable: bool,
        pointee: ScalarType,
    },
    Select {
        condition: Box<Expression>,
        when_false: Box<Expression>,
        when_true: Box<Expression>,
    },
    Unary {
        expression: Box<Expression>,
        operator: UnaryOperator,
    },
    Variable(String),
}

/// A binary operation accepted by the source frontends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum BinaryOperator {
    Add,
    BitAnd,
    BitOr,
    BitXor,
    Divide,
    Equal,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
    Multiply,
    NotEqual,
    Remainder,
    ShiftLeft,
    ShiftRight,
    Subtract,
}

/// A unary operation accepted by the source frontends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnaryOperator {
    BitNot,
    LogicalNot,
    Negate,
    Plus,
}

/// A parsed integer literal and its optional explicit type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegerLiteral {
    pub(crate) ty: Option<ScalarType>,
    pub(crate) value: u64,
}

/// A validated decimal floating-point literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FloatLiteral {
    pub(crate) text: String,
    pub(crate) ty: Option<ScalarType>,
}

/// A parsed function parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Parameter {
    pub(crate) mutable: bool,
    pub(crate) name: String,
    pub(crate) ty: ScalarType,
}

macro_rules! define_scalar_types {
    ($($variant:ident: $signed:literal, $float:literal,
        $maximum:expr, $rust:literal, $c:literal;)+) => {
        /// A scalar type accepted by the source frontends.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub(crate) enum ScalarType {
            $($variant),+
        }

        impl ScalarType {
            /// Returns the maximum non-negative integer value, when applicable.
            #[inline]
            pub(crate) const fn maximum_integer(self) -> Option<u64> {
                match self {
                    $(Self::$variant => $maximum),+
                }
            }

            /// Returns whether this is a floating-point type.
            #[inline]
            pub(crate) const fn is_float(self) -> bool {
                match self {
                    $(Self::$variant => $float),+
                }
            }

            /// Returns whether this is an integer type.
            #[inline]
            pub(crate) const fn is_integer(self) -> bool {
                !self.is_float()
            }

            /// Returns whether this is a signed integer type.
            #[inline]
            pub(crate) const fn is_signed(self) -> bool {
                match self {
                    $(Self::$variant => $signed),+
                }
            }
        }
    };
}

scalar_types!(define_scalar_types);

impl BinaryOperator {
    /// Returns whether this operation produces a comparison result.
    #[inline]
    pub(crate) const fn is_comparison(self) -> bool {
        matches!(
            self,
            Self::Equal
                | Self::Greater
                | Self::GreaterEqual
                | Self::Less
                | Self::LessEqual
                | Self::NotEqual
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::{BinaryOperator, ScalarType};

    #[test]
    fn scalar_and_operator_properties_are_stable() {
        assert!(BinaryOperator::Equal.is_comparison());
        assert!(!BinaryOperator::Add.is_comparison());
        assert!(ScalarType::I32.is_signed());
        assert!(!ScalarType::U64.is_signed());
        assert!(ScalarType::F64.is_float());
        assert_eq!(ScalarType::U32.maximum_integer(), Some(u32::MAX as u64));
    }
}
