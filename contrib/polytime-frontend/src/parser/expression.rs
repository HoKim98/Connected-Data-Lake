extern crate alloc;

use alloc::{boxed::Box, vec::Vec};

use polyasm::SourceLanguage;
use wasm_direct_core::result::Result;

use crate::{
    ast::{
        BinaryOperator, Expression, ExpressionKind, FloatLiteral,
        IntegerLiteral, ScalarType, UnaryOperator,
    },
    lexer::Token,
    literal::{self, LiteralType},
};

use crate::parser::{Conditional, Parser};

/// One binary precedence level and whether its operators may chain.
struct Precedence {
    associative: bool,
    operator: fn(Token) -> Option<BinaryOperator>,
}

/// C and C++ separate equality from relational; both levels chain.
const C_PRECEDENCE: &[Precedence] = &[
    Precedence {
        associative: true,
        operator: bit_or_operator,
    },
    Precedence {
        associative: true,
        operator: bit_xor_operator,
    },
    Precedence {
        associative: true,
        operator: bit_and_operator,
    },
    Precedence {
        associative: true,
        operator: equality_operator,
    },
    Precedence {
        associative: true,
        operator: relational_operator,
    },
    Precedence {
        associative: true,
        operator: shift_operator,
    },
    Precedence {
        associative: true,
        operator: additive_operator,
    },
    Precedence {
        associative: true,
        operator: multiplicative_operator,
    },
];

/// Rust joins them into one level that a second operator may not extend.
const RUST_PRECEDENCE: &[Precedence] = &[
    Precedence {
        associative: true,
        operator: bit_or_operator,
    },
    Precedence {
        associative: true,
        operator: bit_xor_operator,
    },
    Precedence {
        associative: true,
        operator: bit_and_operator,
    },
    Precedence {
        associative: false,
        operator: comparison_operator,
    },
    Precedence {
        associative: true,
        operator: shift_operator,
    },
    Precedence {
        associative: true,
        operator: additive_operator,
    },
    Precedence {
        associative: true,
        operator: multiplicative_operator,
    },
];

impl Parser<'_> {
    pub(super) fn parse_expression(&mut self) -> Result<Expression> {
        match self.language {
            SourceLanguage::Rust => self.parse_binary(0),
            SourceLanguage::C | SourceLanguage::Cpp => self.parse_c_select(),
        }
    }

    fn parse_c_select(&mut self) -> Result<Expression> {
        let condition = self.parse_binary(0)?;
        if self.peek() != Some(Token::Question) {
            return Ok(condition);
        }
        let offset = self.offset();
        self.cursor += 1;
        let when_true = self.parse_c_select()?;
        self.expect(Token::Colon)?;
        let when_false = self.parse_c_select()?;
        Ok(Expression {
            kind: ExpressionKind::Select {
                condition: Box::new(condition),
                when_false: Box::new(when_false),
                when_true: Box::new(when_true),
            },
            offset,
        })
    }

    fn parse_binary(&mut self, level: usize) -> Result<Expression> {
        let operand = self.parse_cast()?;
        self.parse_binary_from(operand, level)
    }

    /// Reduces the Rust raw-pointer casts that bind tighter than any operator.
    ///
    /// Only a raw-pointer target is accepted: a scalar `as` conversion would
    /// silently reinterpret bytes, which rule 27 refuses without an order.
    fn parse_cast(&mut self) -> Result<Expression> {
        let mut expression = self.parse_unary()?;
        while self.language == SourceLanguage::Rust
            && self.peek() == Some(Token::As)
        {
            let offset = self.offset();
            self.cursor += 1;
            self.expect(Token::Star)?;
            let mutable = if self.take(Token::Const) {
                false
            } else {
                self.expect(Token::Mut)?;
                true
            };
            let pointee = self.parse_scalar_type()?;
            expression = Expression {
                kind: ExpressionKind::PointerCast {
                    expression: Box::new(expression),
                    mutable,
                    pointee,
                },
                offset,
            };
        }
        Ok(expression)
    }

    /// Climbs the language's precedence table from an already reduced operand.
    ///
    /// Resuming from an operand is what lets a Rust conditional be classified
    /// before the level that may still extend it into a larger expression.
    pub(super) fn parse_binary_from(
        &mut self,
        operand: Expression,
        level: usize,
    ) -> Result<Expression> {
        let table = match self.language {
            SourceLanguage::Rust => RUST_PRECEDENCE,
            SourceLanguage::C | SourceLanguage::Cpp => C_PRECEDENCE,
        };
        let Some(precedence) = table.get(level) else {
            return Ok(operand);
        };
        let mut expression = self.parse_binary_from(operand, level + 1)?;
        let mut reduced = false;
        while let Some(operator) = self.peek().and_then(precedence.operator) {
            if reduced && !precedence.associative {
                return Err(self.invalid());
            }
            let offset = self.offset();
            self.cursor += 1;
            let rhs = self.parse_binary(level + 1)?;
            expression = Expression {
                kind: ExpressionKind::Binary {
                    lhs: Box::new(expression),
                    operator,
                    rhs: Box::new(rhs),
                },
                offset,
            };
            reduced = true;
        }
        Ok(expression)
    }

    fn parse_unary(&mut self) -> Result<Expression> {
        let rust = self.language == SourceLanguage::Rust;
        if rust && matches!(self.peek(), Some(Token::Ampersand | Token::Star)) {
            return self.parse_rust_pointer();
        }
        let operator = match self.peek() {
            Some(Token::Bang) if rust => UnaryOperator::BitNot,
            Some(Token::Bang) => UnaryOperator::LogicalNot,
            Some(Token::Tilde) if !rust => UnaryOperator::BitNot,
            Some(Token::Minus) => UnaryOperator::Negate,
            Some(Token::Plus) => UnaryOperator::Plus,
            _ => return self.parse_primary(),
        };
        let offset = self.offset();
        self.cursor += 1;
        let expression = self.parse_unary()?;
        Ok(Expression {
            kind: ExpressionKind::Unary {
                expression: Box::new(expression),
                operator,
            },
            offset,
        })
    }

    /// Reduces a prefix `&name`, `&mut name` or `*pointer`.
    ///
    /// A reference is taken of a named place alone: the subset has no
    /// temporary whose address could outlive the expression that made it.
    fn parse_rust_pointer(&mut self) -> Result<Expression> {
        let offset = self.offset();
        if self.take(Token::Star) {
            if self.unsafe_depth == 0 {
                return Err(self.invalid());
            }
            let expression = self.parse_unary()?;
            return Ok(Expression {
                kind: ExpressionKind::Deref(Box::new(expression)),
                offset,
            });
        }
        self.expect(Token::Ampersand)?;
        let mutable = self.take(Token::Mut);
        let name = self.parse_identifier()?;
        Ok(Expression {
            kind: ExpressionKind::AddressOf { mutable, name },
            offset,
        })
    }

    fn parse_primary(&mut self) -> Result<Expression> {
        let offset = self.offset();
        let kind = match self.peek() {
            Some(Token::LeftParenthesis) => {
                self.cursor += 1;
                let expression = self.parse_expression()?;
                self.expect(Token::RightParenthesis)?;
                return Ok(expression);
            }
            Some(Token::Unsafe) if self.language == SourceLanguage::Rust => {
                self.cursor += 1;
                self.unsafe_depth += 1;
                let block = self.parse_rust_block();
                self.unsafe_depth -= 1;
                let block = block?;
                let (true, Some(tail)) =
                    (block.statements.is_empty(), block.tail)
                else {
                    return Err(self.invalid());
                };
                return Ok(tail);
            }
            Some(Token::If) if self.language == SourceLanguage::Rust => {
                return match self.parse_rust_conditional()? {
                    Conditional::Select(expression) => Ok(expression),
                    Conditional::Statement(_) => Err(self.invalid()),
                };
            }
            Some(token @ (Token::False | Token::True)) => {
                self.cursor += 1;
                ExpressionKind::Integer(IntegerLiteral {
                    ty: Some(ScalarType::I32),
                    value: u64::from(token == Token::True),
                })
            }
            Some(Token::Integer) => {
                let (start, _, end) = self.expect(Token::Integer)?;
                let (value, ty) =
                    literal::parse(&self.source[start..end], self.language)?;
                ExpressionKind::Integer(IntegerLiteral {
                    ty: ty.map(scalar_type),
                    value,
                })
            }
            Some(Token::Float) => {
                let (start, _, end) = self.expect(Token::Float)?;
                let (text, ty) = literal::parse_float(
                    &self.source[start..end],
                    self.language,
                )?;
                ExpressionKind::Float(FloatLiteral {
                    text,
                    ty: ty.map(scalar_type),
                })
            }
            Some(Token::Identifier)
                if self.peek_at(1) == Some(Token::LeftParenthesis) =>
            {
                let function = self.parse_identifier()?;
                self.expect(Token::LeftParenthesis)?;
                let arguments = self.parse_arguments()?;
                self.expect(Token::RightParenthesis)?;
                ExpressionKind::Call {
                    arguments,
                    function,
                }
            }
            Some(Token::Identifier) => {
                ExpressionKind::Variable(self.parse_identifier()?)
            }
            _ => return Err(self.invalid()),
        };
        Ok(Expression { kind, offset })
    }

    fn parse_arguments(&mut self) -> Result<Vec<Expression>> {
        let mut arguments = Vec::new();
        if self.peek() == Some(Token::RightParenthesis) {
            return Ok(arguments);
        }
        arguments.push(self.parse_expression()?);
        while self.take(Token::Comma) {
            arguments.push(self.parse_expression()?);
        }
        Ok(arguments)
    }
}

const fn scalar_type(ty: LiteralType) -> ScalarType {
    match ty {
        LiteralType::F32 => ScalarType::F32,
        LiteralType::F64 => ScalarType::F64,
        LiteralType::I32 => ScalarType::I32,
        LiteralType::I64 => ScalarType::I64,
        LiteralType::U32 => ScalarType::U32,
        LiteralType::U64 => ScalarType::U64,
    }
}

#[inline]
const fn bit_or_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Pipe => Some(BinaryOperator::BitOr),
        _ => None,
    }
}

#[inline]
const fn bit_xor_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Caret => Some(BinaryOperator::BitXor),
        _ => None,
    }
}

#[inline]
const fn bit_and_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Ampersand => Some(BinaryOperator::BitAnd),
        _ => None,
    }
}

const fn equality_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::EqualEqual => Some(BinaryOperator::Equal),
        Token::BangEqual => Some(BinaryOperator::NotEqual),
        _ => None,
    }
}

const fn relational_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Greater => Some(BinaryOperator::Greater),
        Token::GreaterEqual => Some(BinaryOperator::GreaterEqual),
        Token::Less => Some(BinaryOperator::Less),
        Token::LessEqual => Some(BinaryOperator::LessEqual),
        _ => None,
    }
}

const fn comparison_operator(token: Token) -> Option<BinaryOperator> {
    match equality_operator(token) {
        Some(operator) => Some(operator),
        None => relational_operator(token),
    }
}

const fn shift_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::ShiftLeft => Some(BinaryOperator::ShiftLeft),
        Token::ShiftRight => Some(BinaryOperator::ShiftRight),
        _ => None,
    }
}

const fn additive_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Minus => Some(BinaryOperator::Subtract),
        Token::Plus => Some(BinaryOperator::Add),
        _ => None,
    }
}

const fn multiplicative_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Percent => Some(BinaryOperator::Remainder),
        Token::Slash => Some(BinaryOperator::Divide),
        Token::Star => Some(BinaryOperator::Multiply),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use polyasm::SourceLanguage;

    use crate::{
        ast::{BinaryOperator, ExpressionKind},
        parser::parse,
    };

    fn tail(source: &str, language: SourceLanguage) -> ExpressionKind {
        let program = parse(source, language).unwrap();
        let function = &program.functions[0];
        match &function.body.tail {
            Some(expression) => expression.kind.clone(),
            None => match &function.body.statements[0].kind {
                crate::ast::StatementKind::Return(Some(expression)) => {
                    expression.kind.clone()
                }
                _ => panic!("expected a returned expression"),
            },
        }
    }

    #[test]
    fn every_binary_level_binds_tighter_than_the_one_below_it() {
        let source =
            "int f(int a) { return a | a ^ a & a == a < a << a + a * a; }";
        let mut kind = tail(source, SourceLanguage::C);
        for expected in [
            BinaryOperator::BitOr,
            BinaryOperator::BitXor,
            BinaryOperator::BitAnd,
            BinaryOperator::Equal,
            BinaryOperator::Less,
            BinaryOperator::ShiftLeft,
            BinaryOperator::Add,
            BinaryOperator::Multiply,
        ] {
            let ExpressionKind::Binary { operator, rhs, .. } = kind else {
                panic!("expected {expected:?}")
            };
            assert_eq!(operator, expected);
            kind = rhs.kind;
        }
    }

    #[test]
    fn shared_levels_chain_left_and_the_ternary_chains_right() {
        let ExpressionKind::Binary { lhs, .. } =
            tail("fn f(a: i32) -> i32 { a - a - a }", SourceLanguage::Rust)
        else {
            panic!("expected a subtraction")
        };
        assert!(matches!(lhs.kind, ExpressionKind::Binary { .. }));
        let ExpressionKind::Select { when_false, .. } = tail(
            "int f(int a) { return a ? a : a ? a : a; }",
            SourceLanguage::C,
        ) else {
            panic!("expected a conditional")
        };
        assert!(matches!(when_false.kind, ExpressionKind::Select { .. }));
    }

    #[test]
    fn unary_operators_and_literals_follow_their_own_language() {
        assert!(matches!(
            tail("fn f(a: i32) -> i32 { !a }", SourceLanguage::Rust),
            ExpressionKind::Unary {
                operator: crate::ast::UnaryOperator::BitNot,
                ..
            }
        ));
        assert!(matches!(
            tail("int f(int a) { return !a; }", SourceLanguage::C),
            ExpressionKind::Unary {
                operator: crate::ast::UnaryOperator::LogicalNot,
                ..
            }
        ));
        assert!(
            parse("fn f(a: i32) -> i32 { ~a }", SourceLanguage::Rust).is_err()
        );
        assert!(matches!(
            tail("fn f() -> i32 { true }", SourceLanguage::Rust),
            ExpressionKind::Integer(literal) if literal.value == 1
        ));
        assert!(matches!(
            tail("fn f() -> f32 { 1.5f32 }", SourceLanguage::Rust),
            ExpressionKind::Float(_)
        ));
    }
}
