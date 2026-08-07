extern crate alloc;

use alloc::{boxed::Box, vec::Vec};

use polyasm::SourceLanguage;
use wasm_direct_core::{error::bail, result::Result};

use crate::{
    ast::{
        BinaryOperator, Expression, ExpressionKind, IntegerLiteral, ScalarType,
        UnaryOperator,
    },
    lexer::TokenKind,
    literal,
};

use super::Parser;

impl Parser<'_> {
    pub(super) fn parse_expression(
        &mut self,
        minimum_binding_power: u8,
    ) -> Result<Expression> {
        let mut lhs = self.parse_prefix()?;
        let mut saw_comparison = false;
        while let Some((left_binding_power, operator, right_binding_power)) =
            infix_binding_power(self.current().kind)
        {
            if left_binding_power < minimum_binding_power {
                break;
            }
            if self.language == SourceLanguage::Rust
                && operator.is_comparison()
                && saw_comparison
            {
                let offset = self.current().start;
                bail!(
                    InvalidInput,
                    "Rust comparison operators cannot be chained at source offset {offset}"
                )
            }

            let offset = self.current().start;
            self.cursor += 1;
            let rhs = self.parse_expression(right_binding_power)?;
            lhs = Expression {
                kind: ExpressionKind::Binary {
                    lhs: Box::new(lhs),
                    operator,
                    rhs: Box::new(rhs),
                },
                offset,
            };
            saw_comparison |= operator.is_comparison();
        }

        if minimum_binding_power == 0
            && self.language != SourceLanguage::Rust
            && self.consume(TokenKind::Question)
        {
            let offset = self.tokens[self.cursor - 1].start;
            let when_true = self.parse_expression(0)?;
            self.expect(TokenKind::Colon)?;
            let when_false = self.parse_expression(0)?;
            lhs = Expression {
                kind: ExpressionKind::Select {
                    condition: Box::new(lhs),
                    when_false: Box::new(when_false),
                    when_true: Box::new(when_true),
                },
                offset,
            };
        }
        Ok(lhs)
    }

    fn parse_prefix(&mut self) -> Result<Expression> {
        let token = *self.current();
        match token.kind {
            TokenKind::Identifier if self.keyword_is("if") => {
                self.parse_rust_select()
            }
            TokenKind::Identifier => {
                let name = self.identifier()?;
                if name == "true" || name == "false" {
                    return Ok(Expression {
                        kind: ExpressionKind::Integer(IntegerLiteral {
                            ty: Some(ScalarType::I32),
                            value: u64::from(name == "true"),
                        }),
                        offset: token.start,
                    });
                }
                if self.consume(TokenKind::LeftParenthesis) {
                    let arguments = self.parse_arguments()?;
                    self.expect(TokenKind::RightParenthesis)?;
                    Ok(Expression {
                        kind: ExpressionKind::Call {
                            arguments,
                            function: name,
                        },
                        offset: token.start,
                    })
                } else {
                    Ok(Expression {
                        kind: ExpressionKind::Variable(name),
                        offset: token.start,
                    })
                }
            }
            TokenKind::Integer => Ok(Expression {
                kind: ExpressionKind::Integer(self.parse_integer()?),
                offset: token.start,
            }),
            TokenKind::Float => {
                self.cursor += 1;
                Ok(Expression {
                    kind: ExpressionKind::Float(literal::parse_float(
                        token.text(self.source),
                        self.language,
                    )?),
                    offset: token.start,
                })
            }
            TokenKind::LeftParenthesis => {
                self.cursor += 1;
                let expression = self.parse_expression(0)?;
                self.expect(TokenKind::RightParenthesis)?;
                Ok(expression)
            }
            TokenKind::Bang
            | TokenKind::Minus
            | TokenKind::Plus
            | TokenKind::Tilde => {
                self.cursor += 1;
                let operator = match (token.kind, self.language) {
                    (TokenKind::Bang, SourceLanguage::Rust)
                    | (TokenKind::Tilde, SourceLanguage::C)
                    | (TokenKind::Tilde, SourceLanguage::Cpp) => {
                        UnaryOperator::BitNot
                    }
                    (TokenKind::Bang, _) => UnaryOperator::LogicalNot,
                    (TokenKind::Minus, _) => UnaryOperator::Negate,
                    (TokenKind::Plus, _) => UnaryOperator::Plus,
                    (TokenKind::Tilde, SourceLanguage::Rust) => bail!(
                        InvalidInput,
                        "Rust uses ! rather than ~ for integer bitwise not"
                    ),
                    _ => unreachable!(),
                };
                let expression = self.parse_expression(17)?;
                Ok(Expression {
                    kind: ExpressionKind::Unary {
                        expression: Box::new(expression),
                        operator,
                    },
                    offset: token.start,
                })
            }
            _ => bail!(
                InvalidInput,
                "expected expression at source offset {}",
                token.start
            ),
        }
    }

    fn parse_rust_select(&mut self) -> Result<Expression> {
        let offset = self.current().start;
        if self.language != SourceLanguage::Rust {
            bail!(InvalidInput, "C and C++ select expressions use ?: syntax")
        }
        self.expect_keyword("if")?;
        let condition = self.parse_expression(0)?;
        let when_true = self.parse_select_arm()?;
        self.expect_keyword("else")?;
        let when_false = self.parse_select_arm()?;
        Ok(Expression {
            kind: ExpressionKind::Select {
                condition: Box::new(condition),
                when_false: Box::new(when_false),
                when_true: Box::new(when_true),
            },
            offset,
        })
    }

    fn parse_select_arm(&mut self) -> Result<Expression> {
        self.expect(TokenKind::LeftBrace)?;
        let expression = self.parse_expression(0)?;
        if self.consume(TokenKind::Semicolon) {
            bail!(
                InvalidInput,
                "select expression arms cannot end in semicolon"
            )
        }
        self.expect(TokenKind::RightBrace)?;
        Ok(expression)
    }

    fn parse_arguments(&mut self) -> Result<Vec<Expression>> {
        let mut arguments = Vec::new();
        if self.current().kind == TokenKind::RightParenthesis {
            return Ok(arguments);
        }
        loop {
            arguments.push(self.parse_expression(0)?);
            if !self.consume(TokenKind::Comma) {
                return Ok(arguments);
            }
        }
    }
}

fn infix_binding_power(kind: TokenKind) -> Option<(u8, BinaryOperator, u8)> {
    let (left, operator) = match kind {
        TokenKind::Pipe => (1, BinaryOperator::BitOr),
        TokenKind::Caret => (3, BinaryOperator::BitXor),
        TokenKind::Ampersand => (5, BinaryOperator::BitAnd),
        TokenKind::BangEqual => (7, BinaryOperator::NotEqual),
        TokenKind::EqualEqual => (7, BinaryOperator::Equal),
        TokenKind::Greater => (9, BinaryOperator::Greater),
        TokenKind::GreaterEqual => (9, BinaryOperator::GreaterEqual),
        TokenKind::Less => (9, BinaryOperator::Less),
        TokenKind::LessEqual => (9, BinaryOperator::LessEqual),
        TokenKind::ShiftLeft => (11, BinaryOperator::ShiftLeft),
        TokenKind::ShiftRight => (11, BinaryOperator::ShiftRight),
        TokenKind::Minus => (13, BinaryOperator::Subtract),
        TokenKind::Plus => (13, BinaryOperator::Add),
        TokenKind::Percent => (15, BinaryOperator::Remainder),
        TokenKind::Slash => (15, BinaryOperator::Divide),
        TokenKind::Star => (15, BinaryOperator::Multiply),
        _ => return None,
    };
    Some((left, operator, left + 1))
}
