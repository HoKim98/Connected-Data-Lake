extern crate alloc;

pub(crate) mod expression;

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use polyasm::SourceLanguage;
use wasm_direct_core::{
    error::{Error, bail, error},
    result::Result,
};

use crate::{
    ast::{
        BinaryOperator, Block, Expression, ExpressionKind, Function, Parameter,
        Program, ScalarType, Statement, StatementKind,
    },
    lexer::{Lexer, Token},
};

type SpannedToken = (usize, Token, usize);

/// Maps one assignment token onto the operator it folds in, if any.
///
/// `Some(None)` is the plain `=`; `Some(Some(op))` is `op=`; `None` is not an
/// assignment at all. One table keeps every compound form from drifting.
const fn compound_operator(token: Token) -> Option<Option<BinaryOperator>> {
    macro_rules! compound_operators {
        ($($token:ident => $operator:ident;)+) => {
            match token {
                Token::Assign => Some(None),
                $(Token::$token => Some(Some(BinaryOperator::$operator)),)+
                _ => None,
            }
        };
    }
    compound_operators! {
        AmpersandAssign => BitAnd;
        CaretAssign => BitXor;
        MinusAssign => Subtract;
        PercentAssign => Remainder;
        PipeAssign => BitOr;
        PlusAssign => Add;
        ShiftLeftAssign => ShiftLeft;
        ShiftRightAssign => ShiftRight;
        SlashAssign => Divide;
        StarAssign => Multiply;
    }
}

/// Parses a source translation unit with the internal source parser.
#[inline]
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "parse",
    level = tracing::Level::INFO,
    skip(source),
    err(Display),
))]
pub(crate) fn parse(source: &str, language: SourceLanguage) -> Result<Program> {
    Parser::new(source, language)?.parse_program()
}

/// A block item that is either a statement or the Rust tail expression.
enum BlockItem {
    Statement(Statement),
    Tail(Expression),
}

/// A Rust conditional reduced before its statement or expression role is known.
enum Conditional {
    Select(Expression),
    Statement(Statement),
}

/// A word that only participates in a multi-word C integer type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CTypeWord {
    Int,
    Long,
    Signed,
    Unsigned,
}

/// Fail-closed recursive-descent parser for the exact accepted source subset.
///
/// Tokenization, syntax reduction, and AST construction are implemented in
/// this crate. No parser generator, generated runtime, build hook, or host
/// library participates in production parsing.
struct Parser<'source> {
    cursor: usize,
    language: SourceLanguage,
    source: &'source str,
    tokens: Vec<SpannedToken>,
    /// How many enclosing `unsafe` blocks the reduction is inside.
    ///
    /// Rust admits a raw-pointer dereference only under one, so the subset
    /// refuses a bare `*p` exactly where the language does.
    unsafe_depth: u32,
}

impl<'source> Parser<'source> {
    fn new(source: &'source str, language: SourceLanguage) -> Result<Self> {
        let tokens = Lexer::new(source).collect::<Result<Vec<_>>>()?;
        Ok(Self {
            cursor: 0,
            language,
            source,
            tokens,
            unsafe_depth: 0,
        })
    }

    fn parse_program(mut self) -> Result<Program> {
        let mut functions = Vec::new();
        while self.peek().is_some() {
            functions.push(match self.language {
                SourceLanguage::Rust => self.parse_rust_function()?,
                SourceLanguage::C | SourceLanguage::Cpp => {
                    self.parse_c_function()?
                }
            });
        }
        if functions.is_empty() {
            return Err(self.invalid());
        }
        Ok(Program { functions })
    }

    fn parse_rust_function(&mut self) -> Result<Function> {
        let offset = self.offset();
        let wrapped = self.parse_rust_qualifiers();
        self.expect(Token::Fn)?;
        let name = self.parse_identifier()?;
        self.expect(Token::LeftParenthesis)?;
        let parameters = self.parse_rust_parameters()?;
        self.expect(Token::RightParenthesis)?;
        let result = if self.take(Token::Arrow) {
            Some(self.parse_scalar_type()?)
        } else {
            None
        };
        let body = self.parse_rust_block()?;
        validate_parameters(&parameters)?;
        Ok(Function {
            body,
            name,
            offset,
            parameters,
            result,
            wrapped,
        })
    }

    fn parse_rust_qualifiers(&mut self) -> bool {
        let mut public = false;
        let mut wrapped = false;
        loop {
            match self.peek() {
                Some(Token::Pub) if !public => public = true,
                Some(Token::Wrap) if !wrapped => wrapped = true,
                _ => return wrapped,
            }
            self.cursor += 1;
        }
    }

    fn parse_rust_parameters(&mut self) -> Result<Vec<Parameter>> {
        let mut parameters = Vec::new();
        if self.peek() == Some(Token::RightParenthesis) {
            return Ok(parameters);
        }
        parameters.push(self.parse_rust_parameter()?);
        while self.take(Token::Comma) {
            if self.peek() == Some(Token::RightParenthesis) {
                break;
            }
            parameters.push(self.parse_rust_parameter()?);
        }
        Ok(parameters)
    }

    fn parse_rust_parameter(&mut self) -> Result<Parameter> {
        let mutable = self.take(Token::Mut);
        let name = self.parse_identifier()?;
        self.expect(Token::Colon)?;
        let ty = self.parse_scalar_type()?;
        Ok(Parameter { mutable, name, ty })
    }

    fn parse_rust_block(&mut self) -> Result<Block> {
        self.expect(Token::LeftBrace)?;
        let mut statements = Vec::new();
        let mut tail = None;
        while !self.take(Token::RightBrace) {
            if tail.is_some() {
                return Err(self.invalid());
            }
            match self.parse_rust_block_item()? {
                BlockItem::Statement(statement) => statements.push(statement),
                BlockItem::Tail(expression) => tail = Some(expression),
            }
        }
        Ok(Block { statements, tail })
    }

    fn parse_rust_statement_block(&mut self) -> Result<Block> {
        let block = self.parse_rust_block()?;
        if block.tail.is_some() {
            return Err(self.invalid());
        }
        Ok(block)
    }

    fn parse_rust_block_item(&mut self) -> Result<BlockItem> {
        let offset = self.offset();
        let kind = match self.peek() {
            Some(Token::Return) => {
                self.cursor += 1;
                let value = if self.peek() == Some(Token::Semicolon) {
                    None
                } else {
                    Some(self.parse_expression()?)
                };
                self.expect(Token::Semicolon)?;
                StatementKind::Return(value)
            }
            Some(Token::Let) => {
                self.cursor += 1;
                let mutable = self.take(Token::Mut);
                let name = self.parse_identifier()?;
                let ty = if self.take(Token::Colon) {
                    Some(self.parse_scalar_type()?)
                } else {
                    None
                };
                self.expect(Token::Assign)?;
                let value = self.parse_expression()?;
                self.expect(Token::Semicolon)?;
                StatementKind::Let {
                    mutable,
                    name,
                    ty,
                    value,
                }
            }
            Some(Token::While) => {
                self.cursor += 1;
                let condition = self.parse_expression()?;
                let body = self.parse_rust_statement_block()?;
                StatementKind::While { body, condition }
            }
            Some(Token::If) => match self.parse_rust_conditional()? {
                Conditional::Statement(statement) => {
                    return Ok(BlockItem::Statement(statement));
                }
                Conditional::Select(expression) => {
                    let expression = self.parse_binary_from(expression, 0)?;
                    return self.finish_expression_item(expression);
                }
            },
            Some(Token::Identifier)
                if self.peek_at(1).is_some_and(|token| {
                    compound_operator(token).is_some()
                }) =>
            {
                self.parse_assignment()?
            }
            _ => {
                let expression = self.parse_expression()?;
                return self.finish_expression_item(expression);
            }
        };
        Ok(BlockItem::Statement(Statement { kind, offset }))
    }

    fn finish_expression_item(
        &mut self,
        expression: Expression,
    ) -> Result<BlockItem> {
        if self.take(Token::Semicolon) {
            let offset = expression.offset;
            return Ok(BlockItem::Statement(Statement {
                kind: StatementKind::Expression(expression),
                offset,
            }));
        }
        if self.peek() != Some(Token::RightBrace) {
            return Err(self.invalid());
        }
        Ok(BlockItem::Tail(expression))
    }

    /// Reduces one Rust `if`, then classifies it by the shape of its blocks.
    ///
    /// A statement conditional carries no tail anywhere; a select carries a
    /// tail and no statement in both of its two blocks. Every mixed shape is
    /// rejected instead of being coerced into either role.
    fn parse_rust_conditional(&mut self) -> Result<Conditional> {
        let offset = self.offset();
        self.expect(Token::If)?;
        let condition = self.parse_expression()?;
        let then_block = self.parse_rust_block()?;
        let else_block = if self.take(Token::Else) {
            Some(if self.peek() == Some(Token::If) {
                match self.parse_rust_conditional()? {
                    Conditional::Statement(statement) => Block {
                        statements: vec![statement],
                        tail: None,
                    },
                    Conditional::Select(_) => return Err(self.invalid()),
                }
            } else {
                self.parse_rust_block()?
            })
        } else {
            None
        };
        if then_block.tail.is_none() {
            if else_block
                .as_ref()
                .is_some_and(|block| block.tail.is_some())
            {
                return Err(self.invalid());
            }
            return Ok(Conditional::Statement(Statement {
                kind: StatementKind::If {
                    condition,
                    else_block,
                    then_block,
                },
                offset,
            }));
        }
        let (Some(when_true), Some(when_false)) = (
            select_branch(then_block),
            else_block.and_then(select_branch),
        ) else {
            return Err(self.invalid());
        };
        Ok(Conditional::Select(Expression {
            kind: ExpressionKind::Select {
                condition: Box::new(condition),
                when_false: Box::new(when_false),
                when_true: Box::new(when_true),
            },
            offset,
        }))
    }

    fn parse_c_function(&mut self) -> Result<Function> {
        let offset = self.offset();
        while matches!(
            self.peek(),
            Some(
                Token::Const
                    | Token::Constexpr
                    | Token::Extern
                    | Token::Inline
                    | Token::Static
            )
        ) {
            self.cursor += 1;
        }
        let result = if self.take(Token::Void) {
            None
        } else {
            Some(self.parse_c_type()?)
        };
        let name = self.parse_identifier()?;
        self.expect(Token::LeftParenthesis)?;
        let parameters = self.parse_c_parameters()?;
        self.expect(Token::RightParenthesis)?;
        let noexcept = self.take(Token::Noexcept);
        let body = self.parse_c_block()?;
        if noexcept && self.language == SourceLanguage::C {
            return Err(error!(
                InvalidInput,
                "C++ noexcept qualifier is invalid in C source"
            ));
        }
        validate_parameters(&parameters)?;
        Ok(Function {
            body,
            name,
            offset,
            parameters,
            result,
            wrapped: false,
        })
    }

    fn parse_c_parameters(&mut self) -> Result<Vec<Parameter>> {
        let mut parameters = Vec::new();
        if self.peek() == Some(Token::RightParenthesis) {
            return Ok(parameters);
        }
        if self.peek() == Some(Token::Void)
            && self.peek_at(1) == Some(Token::RightParenthesis)
        {
            self.cursor += 1;
            return Ok(parameters);
        }
        parameters.push(self.parse_c_parameter()?);
        while self.take(Token::Comma) {
            parameters.push(self.parse_c_parameter()?);
        }
        Ok(parameters)
    }

    fn parse_c_parameter(&mut self) -> Result<Parameter> {
        let constant = self.take(Token::Const);
        let ty = self.parse_c_type()?;
        let name = self.parse_identifier()?;
        Ok(Parameter {
            mutable: !constant,
            name,
            ty,
        })
    }

    fn parse_c_type(&mut self) -> Result<ScalarType> {
        if let Some(ty) = self.take_scalar_type() {
            return Ok(ty);
        }
        let mut words = Vec::new();
        while let Some(word) = self.peek().and_then(c_type_word) {
            self.cursor += 1;
            words.push(word);
        }
        if words.is_empty() {
            return Err(self.invalid());
        }
        Ok(match validate_c_type(&words)? {
            (false, false) => ScalarType::I32,
            (false, true) => ScalarType::I64,
            (true, false) => ScalarType::U32,
            (true, true) => ScalarType::U64,
        })
    }

    fn parse_c_block(&mut self) -> Result<Block> {
        self.expect(Token::LeftBrace)?;
        let mut statements = Vec::new();
        while !self.take(Token::RightBrace) {
            statements.push(self.parse_c_statement()?);
        }
        Ok(Block {
            statements,
            tail: None,
        })
    }

    fn parse_c_statement(&mut self) -> Result<Statement> {
        let offset = self.offset();
        let kind = match self.peek() {
            Some(Token::Return) => {
                self.cursor += 1;
                let value = if self.peek() == Some(Token::Semicolon) {
                    None
                } else {
                    Some(self.parse_expression()?)
                };
                self.expect(Token::Semicolon)?;
                StatementKind::Return(value)
            }
            Some(Token::While) => {
                self.cursor += 1;
                self.expect(Token::LeftParenthesis)?;
                let condition = self.parse_expression()?;
                self.expect(Token::RightParenthesis)?;
                let body = self.parse_c_block()?;
                StatementKind::While { body, condition }
            }
            Some(Token::If) => return self.parse_c_if_statement(),
            Some(token) if is_c_declaration(token) => {
                let constant = self.take(Token::Const);
                let ty = self.parse_c_type()?;
                let name = self.parse_identifier()?;
                self.expect(Token::Assign)?;
                let value = self.parse_expression()?;
                self.expect(Token::Semicolon)?;
                StatementKind::Let {
                    mutable: !constant,
                    name,
                    ty: Some(ty),
                    value,
                }
            }
            Some(Token::Identifier)
                if self.peek_at(1).is_some_and(|token| {
                    compound_operator(token).is_some()
                }) =>
            {
                self.parse_assignment()?
            }
            _ => {
                let expression = self.parse_expression()?;
                self.expect(Token::Semicolon)?;
                let offset = expression.offset;
                return Ok(Statement {
                    kind: StatementKind::Expression(expression),
                    offset,
                });
            }
        };
        Ok(Statement { kind, offset })
    }

    fn parse_c_if_statement(&mut self) -> Result<Statement> {
        let offset = self.offset();
        self.expect(Token::If)?;
        self.expect(Token::LeftParenthesis)?;
        let condition = self.parse_expression()?;
        self.expect(Token::RightParenthesis)?;
        let then_block = self.parse_c_block()?;
        let else_block = if self.take(Token::Else) {
            Some(if self.peek() == Some(Token::If) {
                let statement = self.parse_c_if_statement()?;
                Block {
                    statements: vec![statement],
                    tail: None,
                }
            } else {
                self.parse_c_block()?
            })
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

    fn parse_scalar_type(&mut self) -> Result<ScalarType> {
        match self.take_scalar_type() {
            Some(ty) => Ok(ty),
            None => Err(self.invalid()),
        }
    }

    fn take_scalar_type(&mut self) -> Option<ScalarType> {
        let ty = match self.peek()? {
            Token::F32 => ScalarType::F32,
            Token::F64 => ScalarType::F64,
            Token::I32 => ScalarType::I32,
            Token::I64 => ScalarType::I64,
            Token::U32 => ScalarType::U32,
            Token::U64 => ScalarType::U64,
            _ => return None,
        };
        self.cursor += 1;
        Some(ty)
    }

    fn parse_identifier(&mut self) -> Result<String> {
        let (start, _, end) = self.expect(Token::Identifier)?;
        Ok(self.source[start..end].to_string())
    }

    /// Reduces one plain or compound assignment statement.
    ///
    /// Rust and C spell `place op= value` identically, and both mean
    /// `place = place op value`, so the compound form is reduced here rather
    /// than reaching lowering as a second statement shape.
    fn parse_assignment(&mut self) -> Result<StatementKind> {
        let offset = self.offset();
        let name = self.parse_identifier()?;
        let token = self
            .peek()
            .ok_or_else(|| error!(InvalidInput, "assignment is truncated"))?;
        let Some(operator) = compound_operator(token) else {
            bail!(InvalidInput, "statement is not an assignment")
        };
        self.cursor += 1;
        let value = self.parse_expression()?;
        self.expect(Token::Semicolon)?;
        let value = match operator {
            None => value,
            Some(operator) => Expression {
                kind: ExpressionKind::Binary {
                    lhs: Box::new(Expression {
                        kind: ExpressionKind::Variable(name.clone()),
                        offset,
                    }),
                    operator,
                    rhs: Box::new(value),
                },
                offset,
            },
        };
        Ok(StatementKind::Assign { name, value })
    }

    #[inline]
    fn peek(&self) -> Option<Token> {
        self.peek_at(0)
    }

    #[inline]
    fn peek_at(&self, ahead: usize) -> Option<Token> {
        self.tokens.get(self.cursor + ahead).map(|token| token.1)
    }

    #[inline]
    fn offset(&self) -> usize {
        self.tokens
            .get(self.cursor)
            .map_or(self.source.len(), |token| token.0)
    }

    fn take(&mut self, expected: Token) -> bool {
        if self.peek() != Some(expected) {
            return false;
        }
        self.cursor += 1;
        true
    }

    fn expect(&mut self, expected: Token) -> Result<SpannedToken> {
        let token = self
            .tokens
            .get(self.cursor)
            .copied()
            .ok_or_else(|| self.invalid())?;
        if token.1 != expected {
            return Err(self.invalid());
        }
        self.cursor += 1;
        Ok(token)
    }

    fn invalid(&self) -> Error {
        match self.tokens.get(self.cursor) {
            Some(&(offset, _, _)) => {
                error!(
                    InvalidInput,
                    "unexpected token at source offset {offset}"
                )
            }
            None => error!(
                InvalidInput,
                "unexpected end of source at offset {}",
                self.source.len()
            ),
        }
    }
}

fn select_branch(block: Block) -> Option<Expression> {
    block.statements.is_empty().then_some(block.tail?)
}

const fn is_c_declaration(token: Token) -> bool {
    matches!(
        token,
        Token::Const
            | Token::F32
            | Token::F64
            | Token::I32
            | Token::I64
            | Token::Int
            | Token::Long
            | Token::Signed
            | Token::U32
            | Token::U64
            | Token::Unsigned
    )
}

const fn c_type_word(token: Token) -> Option<CTypeWord> {
    Some(match token {
        Token::Int => CTypeWord::Int,
        Token::Long => CTypeWord::Long,
        Token::Signed => CTypeWord::Signed,
        Token::Unsigned => CTypeWord::Unsigned,
        _ => return None,
    })
}

fn validate_c_type(words: &[CTypeWord]) -> Result<(bool, bool)> {
    let mut int_count = 0;
    let mut long_count = 0;
    let mut signed_count = 0;
    let mut unsigned_count = 0;
    for word in words {
        match word {
            CTypeWord::Int => int_count += 1,
            CTypeWord::Long => long_count += 1,
            CTypeWord::Signed => signed_count += 1,
            CTypeWord::Unsigned => unsigned_count += 1,
        }
    }
    if int_count > 1 {
        return Err(error!(
            InvalidInput,
            "C integer type contains duplicate int words"
        ));
    }
    if long_count > 2 {
        return Err(error!(
            InvalidInput,
            "C integer type contains too many long words"
        ));
    }
    if signed_count > 1 || unsigned_count > 1 {
        return Err(error!(
            InvalidInput,
            "C integer type contains a duplicate signedness word"
        ));
    }
    if signed_count != 0 && unsigned_count != 0 {
        return Err(error!(
            InvalidInput,
            "C integer type cannot be both signed and unsigned"
        ));
    }
    Ok((unsigned_count != 0, long_count > 0))
}

fn validate_parameters(parameters: &[Parameter]) -> Result<()> {
    for (index, parameter) in parameters.iter().enumerate() {
        if parameters[..index]
            .iter()
            .any(|existing| existing.name == parameter.name)
        {
            return Err(error!(
                InvalidInput,
                "duplicate parameter {:?}", parameter.name
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use polyasm::SourceLanguage;
    use wasm_direct_core::error::ErrorKind;

    use crate::ast::{
        BinaryOperator, ExpressionKind, ScalarType, StatementKind,
    };

    use crate::parser::parse;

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

    #[test]
    fn rust_comparison_chains_and_c_noexcept_are_language_specific() {
        assert!(
            parse(
                "fn f(a: i32, b: i32, c: i32) -> i32 { a < b < c }",
                SourceLanguage::Rust,
            )
            .is_err()
        );
        assert!(
            parse("int f(void) noexcept { return 1; }", SourceLanguage::C)
                .is_err()
        );
        parse("int f(void) noexcept { return 1; }", SourceLanguage::Cpp)
            .unwrap();
    }

    #[test]
    fn a_rust_conditional_takes_its_role_from_both_of_its_blocks() {
        let program = parse(
            "fn f(a: i32) -> i32 { if a { return 1; } else { return 2; } }",
            SourceLanguage::Rust,
        )
        .unwrap();
        assert!(matches!(
            program.functions[0].body.statements[0].kind,
            StatementKind::If { .. }
        ));
        let program = parse(
            "fn f(a: i32) -> i32 { if a { 1 } else { 2 } }",
            SourceLanguage::Rust,
        )
        .unwrap();
        assert!(matches!(
            program.functions[0].body.tail.as_ref().unwrap().kind,
            ExpressionKind::Select { .. }
        ));
        for source in [
            "fn f(a: i32) -> i32 { if a { 1; } else { 2 } }",
            "fn f(a: i32) -> i32 { if a { 1 } else { 2; } }",
            "fn f(a: i32) -> i32 { if a { 1 } }",
            "fn f(a: i32) -> i32 { if a { 1 } else if a { 2 } else { 3 } }",
            "fn f(a: i32) -> i32 { 1 2 }",
        ] {
            assert!(parse(source, SourceLanguage::Rust).is_err(), "{source}");
        }
    }

    #[test]
    fn parameter_and_argument_commas_follow_their_own_language() {
        parse(
            "fn f(a: i32, b: i32,) -> i32 { g(a, b) }",
            SourceLanguage::Rust,
        )
        .unwrap();
        for source in [
            "fn f(a: i32,, b: i32) -> i32 { a }",
            "fn f(a: i32) -> i32 { g(a,) }",
            "fn f(,) -> i32 { 1 }",
        ] {
            assert!(parse(source, SourceLanguage::Rust).is_err(), "{source}");
        }
        for source in [
            "int f(int a,) { return a; }",
            "int f(void, int a) { return a; }",
            "int f(int a) { return g(a,); }",
        ] {
            assert!(parse(source, SourceLanguage::C).is_err(), "{source}");
        }
    }

    #[test]
    fn malformed_c_types_and_truncated_sources_fail_closed() {
        for source in [
            "signed unsigned int f(void) { return 1; }",
            "int int f(void) { return 1; }",
            "long long long f(void) { return 1; }",
            "int f(void) { return 1; ",
            "int f(void) { return 1 }",
            "",
        ] {
            assert!(parse(source, SourceLanguage::C).is_err(), "{source}");
        }
    }
}
