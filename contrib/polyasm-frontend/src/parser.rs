extern crate alloc;

mod expression;

use alloc::{string::String, string::ToString, vec, vec::Vec};

use polyasm::SourceLanguage;
use wasm_direct_core::{error::bail, result::Result};

use crate::{
    ast::{
        Block, Expression, Function, IntegerLiteral, Parameter, Program,
        ScalarType, Statement, StatementKind,
    },
    lexer::{Token, TokenKind, tokenize},
    literal,
};

/// Parses a dependency-free source translation unit.
pub(crate) fn parse(source: &str, language: SourceLanguage) -> Result<Program> {
    Parser::new(source, language)?.parse()
}

struct Parser<'a> {
    cursor: usize,
    language: SourceLanguage,
    source: &'a str,
    tokens: Vec<Token>,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str, language: SourceLanguage) -> Result<Self> {
        Ok(Self {
            cursor: 0,
            language,
            source,
            tokens: tokenize(source)?,
        })
    }

    fn parse(mut self) -> Result<Program> {
        let mut functions = Vec::new();
        while self.current().kind != TokenKind::End {
            functions.push(match self.language {
                SourceLanguage::Rust => self.parse_rust_function()?,
                SourceLanguage::C | SourceLanguage::Cpp => {
                    self.parse_c_function()?
                }
            });
        }
        if functions.is_empty() {
            bail!(InvalidInput, "source contains no functions")
        }
        Ok(Program { functions })
    }

    fn parse_rust_function(&mut self) -> Result<Function> {
        let offset = self.current().start;
        let mut wrapped = self.consume_keyword("wrap");
        self.consume_keyword("pub");
        if self.consume_keyword("wrap") {
            if wrapped {
                bail!(InvalidInput, "duplicate wrap function qualifier")
            }
            wrapped = true;
        }
        self.expect_keyword("fn")?;
        let name = self.identifier()?;
        self.expect(TokenKind::LeftParenthesis)?;
        let parameters = self.parse_rust_parameters()?;
        self.expect(TokenKind::RightParenthesis)?;
        let result = if self.consume(TokenKind::Arrow) {
            Some(self.parse_rust_type()?)
        } else {
            None
        };
        let body = self.parse_block(true)?;
        Ok(Function {
            body,
            name,
            offset,
            parameters,
            result,
            wrapped,
        })
    }

    fn parse_c_function(&mut self) -> Result<Function> {
        let offset = self.current().start;
        while ["constexpr", "extern", "inline", "static"]
            .iter()
            .any(|qualifier| self.consume_keyword(qualifier))
        {}
        self.consume_keyword("const");
        let result = if self.consume_keyword("void") {
            None
        } else {
            Some(self.parse_c_type()?)
        };
        let name = self.identifier()?;
        self.expect(TokenKind::LeftParenthesis)?;
        let parameters = self.parse_c_parameters()?;
        self.expect(TokenKind::RightParenthesis)?;
        if self.language == SourceLanguage::Cpp {
            self.consume_keyword("noexcept");
        }
        let body = self.parse_block(false)?;
        Ok(Function {
            body,
            name,
            offset,
            parameters,
            result,
            wrapped: false,
        })
    }

    fn parse_block(&mut self, allow_tail: bool) -> Result<Block> {
        self.expect(TokenKind::LeftBrace)?;
        let mut statements = Vec::new();
        let mut tail = None;
        while self.current().kind != TokenKind::RightBrace {
            if self.current().kind == TokenKind::End {
                bail!(InvalidInput, "unterminated function or statement block")
            }
            if self.starts_statement() {
                statements.push(self.parse_statement()?);
                continue;
            }

            let expression = self.parse_expression(0)?;
            if self.consume(TokenKind::Semicolon) {
                statements.push(Statement {
                    offset: expression.offset,
                    kind: StatementKind::Expression(expression),
                });
            } else if allow_tail && self.current().kind == TokenKind::RightBrace
            {
                tail = Some(expression);
                break;
            } else {
                let offset = self.current().start;
                bail!(
                    InvalidInput,
                    "expected statement semicolon at source offset {offset}"
                )
            }
        }
        self.expect(TokenKind::RightBrace)?;
        Ok(Block { statements, tail })
    }

    fn starts_statement(&self) -> bool {
        self.keyword_is("return")
            || self.keyword_is("if")
            || self.keyword_is("while")
            || self.language == SourceLanguage::Rust && self.keyword_is("let")
            || self.language != SourceLanguage::Rust
                && self.starts_c_declaration()
            || self.current().kind == TokenKind::Identifier
                && self.peek_kind(1) == TokenKind::Assign
    }

    fn parse_statement(&mut self) -> Result<Statement> {
        if self.keyword_is("return") {
            return self.parse_return();
        }
        if self.keyword_is("if") {
            return self.parse_if();
        }
        if self.keyword_is("while") {
            return self.parse_while();
        }
        if self.language == SourceLanguage::Rust && self.keyword_is("let") {
            return self.parse_rust_let();
        }
        if self.language != SourceLanguage::Rust && self.starts_c_declaration()
        {
            return self.parse_c_let();
        }
        self.parse_assignment()
    }

    fn parse_return(&mut self) -> Result<Statement> {
        let offset = self.current().start;
        self.expect_keyword("return")?;
        let expression = if self.current().kind == TokenKind::Semicolon {
            None
        } else {
            Some(self.parse_expression(0)?)
        };
        self.expect(TokenKind::Semicolon)?;
        Ok(Statement {
            kind: StatementKind::Return(expression),
            offset,
        })
    }

    fn parse_rust_let(&mut self) -> Result<Statement> {
        let offset = self.current().start;
        self.expect_keyword("let")?;
        let mutable = self.consume_keyword("mut");
        let name = self.identifier()?;
        let ty = if self.consume(TokenKind::Colon) {
            Some(self.parse_rust_type()?)
        } else {
            None
        };
        self.expect(TokenKind::Assign)?;
        let value = self.parse_expression(0)?;
        self.expect(TokenKind::Semicolon)?;
        Ok(Statement {
            kind: StatementKind::Let {
                mutable,
                name,
                ty,
                value,
            },
            offset,
        })
    }

    fn parse_c_let(&mut self) -> Result<Statement> {
        let offset = self.current().start;
        let mutable = !self.consume_keyword("const");
        let ty = self.parse_c_type()?;
        let name = self.identifier()?;
        self.expect(TokenKind::Assign)?;
        let value = self.parse_expression(0)?;
        self.expect(TokenKind::Semicolon)?;
        Ok(Statement {
            kind: StatementKind::Let {
                mutable,
                name,
                ty: Some(ty),
                value,
            },
            offset,
        })
    }

    fn parse_assignment(&mut self) -> Result<Statement> {
        let offset = self.current().start;
        let name = self.identifier()?;
        self.expect(TokenKind::Assign)?;
        let value = self.parse_expression(0)?;
        self.expect(TokenKind::Semicolon)?;
        Ok(Statement {
            kind: StatementKind::Assign { name, value },
            offset,
        })
    }

    fn parse_if(&mut self) -> Result<Statement> {
        let offset = self.current().start;
        self.expect_keyword("if")?;
        let condition = self.parse_condition()?;
        let then_block = self.parse_block(false)?;
        let else_block = if self.consume_keyword("else") {
            if self.keyword_is("if") {
                Some(Block {
                    statements: vec![self.parse_if()?],
                    tail: None,
                })
            } else {
                Some(self.parse_block(false)?)
            }
        } else {
            None
        };
        Ok(Statement {
            kind: StatementKind::If {
                condition,
                else_block,
                then_block,
            },
            offset,
        })
    }

    fn parse_while(&mut self) -> Result<Statement> {
        let offset = self.current().start;
        self.expect_keyword("while")?;
        let condition = self.parse_condition()?;
        let body = self.parse_block(false)?;
        Ok(Statement {
            kind: StatementKind::While { body, condition },
            offset,
        })
    }

    fn parse_condition(&mut self) -> Result<Expression> {
        if self.language == SourceLanguage::Rust {
            self.parse_expression(0)
        } else {
            self.expect(TokenKind::LeftParenthesis)?;
            let condition = self.parse_expression(0)?;
            self.expect(TokenKind::RightParenthesis)?;
            Ok(condition)
        }
    }

    fn parse_rust_parameters(&mut self) -> Result<Vec<Parameter>> {
        let mut parameters = Vec::new();
        if self.current().kind == TokenKind::RightParenthesis {
            return Ok(parameters);
        }
        loop {
            let mutable = self.consume_keyword("mut");
            let name = self.identifier()?;
            self.expect(TokenKind::Colon)?;
            let ty = self.parse_rust_type()?;
            self.push_parameter(
                &mut parameters,
                Parameter { mutable, name, ty },
            )?;
            if !self.consume(TokenKind::Comma)
                || self.current().kind == TokenKind::RightParenthesis
            {
                return Ok(parameters);
            }
        }
    }

    fn parse_c_parameters(&mut self) -> Result<Vec<Parameter>> {
        let mut parameters = Vec::new();
        if self.current().kind == TokenKind::RightParenthesis {
            return Ok(parameters);
        }
        if self.keyword_is("void")
            && self.peek_kind(1) == TokenKind::RightParenthesis
        {
            self.cursor += 1;
            return Ok(parameters);
        }
        loop {
            let mutable = !self.consume_keyword("const");
            let ty = self.parse_c_type()?;
            let name = self.identifier()?;
            self.push_parameter(
                &mut parameters,
                Parameter { mutable, name, ty },
            )?;
            if !self.consume(TokenKind::Comma) {
                return Ok(parameters);
            }
        }
    }

    fn parse_rust_type(&mut self) -> Result<ScalarType> {
        let Some(ty) = fixed_scalar_type(self.current_text()) else {
            let offset = self.current().start;
            bail!(
                InvalidInput,
                "expected Rust integer type at source offset {offset}"
            )
        };
        self.cursor += 1;
        Ok(ty)
    }

    fn parse_c_type(&mut self) -> Result<ScalarType> {
        if let Some(ty) = fixed_scalar_type(self.current_text()) {
            self.cursor += 1;
            return Ok(ty);
        }

        let mut has_int = false;
        let mut long_count = 0;
        let mut unsigned = None;
        loop {
            match self.current_text() {
                "int" if !has_int => {
                    has_int = true;
                    self.cursor += 1;
                }
                "long" if long_count < 3 => {
                    long_count += 1;
                    self.cursor += 1;
                }
                "signed" if unsigned.is_none() => {
                    unsigned = Some(false);
                    self.cursor += 1;
                }
                "unsigned" if unsigned.is_none() => {
                    unsigned = Some(true);
                    self.cursor += 1;
                }
                _ => break,
            }
        }
        if long_count > 2 {
            bail!(InvalidInput, "C integer type contains too many long words")
        }
        if unsigned.is_none() && long_count == 0 && !has_int {
            let offset = self.current().start;
            bail!(
                InvalidInput,
                "expected integer type at source offset {offset}"
            )
        }
        Ok(match (unsigned == Some(true), long_count > 0) {
            (false, false) => ScalarType::I32,
            (false, true) => ScalarType::I64,
            (true, false) => ScalarType::U32,
            (true, true) => ScalarType::U64,
        })
    }

    fn parse_integer(&mut self) -> Result<IntegerLiteral> {
        let token = *self.current();
        self.expect(TokenKind::Integer)?;
        literal::parse(token.text(self.source), self.language)
    }

    fn starts_c_declaration(&self) -> bool {
        let text = self.current_text();
        text == "const"
            || fixed_scalar_type(text).is_some()
            || matches!(text, "int" | "long" | "signed" | "unsigned")
    }

    fn push_parameter(
        &self,
        parameters: &mut Vec<Parameter>,
        parameter: Parameter,
    ) -> Result<()> {
        if parameters
            .iter()
            .any(|existing| existing.name == parameter.name)
        {
            bail!(InvalidInput, "duplicate parameter {:?}", parameter.name)
        }
        parameters.push(parameter);
        Ok(())
    }

    fn consume(&mut self, kind: TokenKind) -> bool {
        if self.current().kind == kind {
            self.cursor += 1;
            true
        } else {
            false
        }
    }

    fn consume_keyword(&mut self, keyword: &str) -> bool {
        if self.keyword_is(keyword) {
            self.cursor += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: TokenKind) -> Result<()> {
        if self.consume(kind) {
            Ok(())
        } else {
            let offset = self.current().start;
            bail!(InvalidInput, "expected {kind:?} at source offset {offset}")
        }
    }

    fn expect_keyword(&mut self, keyword: &str) -> Result<()> {
        if self.consume_keyword(keyword) {
            Ok(())
        } else {
            let offset = self.current().start;
            bail!(
                InvalidInput,
                "expected {keyword:?} at source offset {offset}"
            )
        }
    }

    fn identifier(&mut self) -> Result<String> {
        let token = *self.current();
        if token.kind != TokenKind::Identifier {
            bail!(
                InvalidInput,
                "expected identifier at source offset {}",
                token.start
            )
        }
        self.cursor += 1;
        Ok(token.text(self.source).to_string())
    }

    #[inline]
    fn current(&self) -> &Token {
        &self.tokens[self.cursor]
    }

    #[inline]
    fn current_text(&self) -> &str {
        self.current().text(self.source)
    }

    #[inline]
    fn keyword_is(&self, keyword: &str) -> bool {
        self.current().kind == TokenKind::Identifier
            && self.current_text() == keyword
    }

    #[inline]
    fn peek_kind(&self, offset: usize) -> TokenKind {
        self.tokens
            .get(self.cursor + offset)
            .map_or(TokenKind::End, |token| token.kind)
    }
}

#[inline]
fn fixed_scalar_type(text: &str) -> Option<ScalarType> {
    macro_rules! match_scalar_type {
        ($($variant:ident: $signed:literal, $float:literal,
            $maximum:expr, $rust:literal, $c:literal;)+) => {
            match text {
                $($rust | $c => Some(ScalarType::$variant),)+
                _ => None,
            }
        };
    }
    scalar_types!(match_scalar_type)
}

#[cfg(test)]
mod tests {
    use polyasm::SourceLanguage;
    use wasm_direct_core::error::ErrorKind;

    use crate::ast::{
        BinaryOperator, ExpressionKind, ScalarType, StatementKind,
    };

    use super::parse;

    #[test]
    fn multiple_functions_statements_and_calls_are_parsed() {
        let program = parse(
            "fn twice(x: i32) -> i32 { x * 2 }\n\
             fn run(mut x: i32) -> i32 { let y = twice(x); x = y; return x; }",
            SourceLanguage::Rust,
        )
        .unwrap();
        assert_eq!(program.functions.len(), 2);
        assert_eq!(program.functions[1].body.statements.len(), 3);
        assert!(matches!(
            program.functions[1].body.statements[0].kind,
            StatementKind::Let { .. }
        ));
    }

    #[test]
    fn wrap_function_qualifier_is_explicit_and_order_independent() {
        for source in [
            "wrap fn run() -> i32 { 1 }",
            "pub wrap fn run() -> i32 { 1 }",
            "wrap pub fn run() -> i32 { 1 }",
        ] {
            let program = parse(source, SourceLanguage::Rust).unwrap();
            assert!(program.functions[0].wrapped);
            assert_eq!(program.functions[0].offset, 0);
        }
        let program =
            parse("fn run() -> i32 { 1 }", SourceLanguage::Rust).unwrap();
        assert!(!program.functions[0].wrapped);
        assert!(
            parse("wrap pub wrap fn run() -> i32 { 1 }", SourceLanguage::Rust,)
                .is_err()
        );
    }

    #[test]
    fn c_integer_types_and_control_flow_are_normalized() {
        let program = parse(
            "unsigned long f(signed int a, long long b) {\n\
             int x = 0; while (x < 2) { x = x + 1; }\n\
             if (a) { return b; } else { return x; } }",
            SourceLanguage::C,
        )
        .unwrap();
        assert_eq!(program.functions[0].result, Some(ScalarType::U64));
        assert_eq!(program.functions[0].parameters[0].ty, ScalarType::I32);
        assert_eq!(program.functions[0].parameters[1].ty, ScalarType::I64);
    }

    #[test]
    fn precedence_and_select_forms_are_parsed() {
        let rust = parse(
            "fn f(a: i32, b: i32) -> i32 { a + b * 2 }",
            SourceLanguage::Rust,
        )
        .unwrap();
        let ExpressionKind::Binary { operator, rhs, .. } =
            rust.functions[0].body.tail.as_ref().unwrap().kind.clone()
        else {
            panic!("expected binary expression")
        };
        assert_eq!(operator, BinaryOperator::Add);
        assert!(matches!(rhs.kind, ExpressionKind::Binary { .. }));

        parse(
            "int choose(int c, int a, int b) { return c ? a : b; }",
            SourceLanguage::C,
        )
        .unwrap();
        parse(
            "fn choose(c: i32, a: i32, b: i32) -> i32 {\n\
             let x = if c { a } else { b }; x }",
            SourceLanguage::Rust,
        )
        .unwrap();
    }

    #[test]
    fn duplicate_parameters_and_unbraced_control_flow_are_rejected() {
        let error =
            parse("fn f(a: i32, a: i32) -> i32 { a }", SourceLanguage::Rust)
                .unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
        assert!(
            parse(
                "int f(int a) { if (a) return 1; return 0; }",
                SourceLanguage::C,
            )
            .is_err()
        );
    }
}
