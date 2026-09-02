extern crate alloc;

use alloc::{boxed::Box, string::ToString, vec::Vec};

use crate::{
    Error, ErrorKind, Result,
    verilog::{
        lexer::{Lexer, Token},
        syntax::{
            Always, Assignment, Attribute, BinaryOperator, CaseArm, Connection,
            Declaration, Design, Direction, Event, Expression, Instance, Item,
            Module, NetKind, Number, Parameter, Port, Range, Statement,
            UnaryOperator, parse_string,
        },
    },
};

type SpannedToken = (usize, Token, usize);

/// Parses a complete emitted design with the internal Verilog parser.
#[inline]
pub(super) fn parse_design(source: &str) -> Result<Design> {
    Parser::new(source)?.parse_design()
}

/// Parses one canonical expression for structural conformance checks.
#[inline]
pub(super) fn parse_expression(source: &str) -> Result<Expression> {
    Parser::new(source)?.parse_complete_expression()
}

/// Fail-closed recursive-descent parser for the exact emitted RTL subset.
///
/// Tokenization, syntax reduction, and AST construction are implemented in
/// this crate. No parser generator, foreign runtime, process, or host library
/// participates in production parsing.
struct Parser<'source> {
    cursor: usize,
    source: &'source str,
    tokens: Vec<SpannedToken>,
}

impl<'source> Parser<'source> {
    fn new(source: &'source str) -> Result<Self> {
        let tokens = Lexer::new(source).collect::<Result<Vec<_>>>()?;
        Ok(Self {
            cursor: 0,
            source,
            tokens,
        })
    }

    fn parse_design(mut self) -> Result<Design> {
        let mut modules = Vec::new();
        while self.peek() == Some(Token::Module) {
            modules.push(self.parse_module()?);
        }
        if modules.is_empty() || self.peek().is_some() {
            return Err(self.invalid());
        }
        Ok(Design { modules })
    }

    #[inline]
    fn parse_complete_expression(mut self) -> Result<Expression> {
        let expression = self.parse_expression()?;
        if self.peek().is_some() {
            return Err(self.invalid());
        }
        Ok(expression)
    }

    fn parse_module(&mut self) -> Result<Module> {
        self.expect(Token::Module)?;
        let name = self.parse_identifier()?;
        let parameters = if self.take(Token::Hash) {
            self.expect(Token::LeftParenthesis)?;
            let parameters = self.parse_parameter_list()?;
            self.expect(Token::RightParenthesis)?;
            parameters
        } else {
            Vec::new()
        };
        self.expect(Token::LeftParenthesis)?;
        let ports = self.parse_port_list()?;
        self.expect(Token::RightParenthesis)?;
        self.expect(Token::Semicolon)?;
        let mut items = Vec::new();
        while self.peek() != Some(Token::EndModule) {
            if self.peek().is_none() {
                return Err(self.invalid());
            }
            items.push(self.parse_item()?);
        }
        self.expect(Token::EndModule)?;
        Ok(Module {
            items,
            name,
            parameters,
            ports,
        })
    }

    fn parse_parameter_list(&mut self) -> Result<Vec<Parameter>> {
        let mut parameters = Vec::new();
        parameters.push(self.parse_parameter_declaration()?);
        while self.take(Token::Comma) {
            parameters.push(self.parse_parameter_declaration()?);
        }
        Ok(parameters)
    }

    fn parse_parameter_declaration(&mut self) -> Result<Parameter> {
        self.expect(Token::Parameter)?;
        let range = self.parse_optional_range()?;
        let name = self.parse_identifier()?;
        self.expect(Token::Assign)?;
        let value = self.parse_expression()?;
        Ok(Parameter { name, range, value })
    }

    fn parse_port_list(&mut self) -> Result<Vec<Port>> {
        if self.peek() == Some(Token::RightParenthesis) {
            return Ok(Vec::new());
        }
        let mut ports = Vec::new();
        ports.push(self.parse_port()?);
        while self.take(Token::Comma) {
            ports.push(self.parse_port()?);
        }
        Ok(ports)
    }

    fn parse_port(&mut self) -> Result<Port> {
        let direction = match self.peek() {
            Some(Token::Input) => {
                self.cursor += 1;
                Direction::Input
            }
            Some(Token::Output) => {
                self.cursor += 1;
                Direction::Output
            }
            _ => return Err(self.invalid()),
        };
        let kind = self.parse_net_kind()?;
        let range = self.parse_optional_range()?;
        let name = self.parse_identifier()?;
        Ok(Port {
            direction,
            kind,
            name,
            range,
        })
    }

    fn parse_item(&mut self) -> Result<Item> {
        match self.peek() {
            Some(Token::LocalParam) => self.parse_local_parameter(),
            Some(Token::ContinuousAssign) => self.parse_continuous_assignment(),
            Some(Token::AttributeStart | Token::Reg | Token::Wire) => {
                self.parse_declaration()
            }
            Some(Token::Identifier) => self.parse_instance(),
            Some(Token::Always) => self.parse_always(),
            _ => Err(self.invalid()),
        }
    }

    fn parse_local_parameter(&mut self) -> Result<Item> {
        self.expect(Token::LocalParam)?;
        let range = self.parse_optional_range()?;
        let name = self.parse_identifier()?;
        self.expect(Token::Assign)?;
        let value = self.parse_expression()?;
        self.expect(Token::Semicolon)?;
        Ok(Item::Parameter(Parameter { name, range, value }))
    }

    fn parse_continuous_assignment(&mut self) -> Result<Item> {
        self.expect(Token::ContinuousAssign)?;
        let target = self.parse_lvalue()?;
        self.expect(Token::Assign)?;
        let value = self.parse_expression()?;
        self.expect(Token::Semicolon)?;
        Ok(Item::Assignment(Assignment {
            nonblocking: false,
            target,
            value,
        }))
    }

    fn parse_declaration(&mut self) -> Result<Item> {
        let mut attributes = Vec::new();
        while self.peek() == Some(Token::AttributeStart) {
            attributes.push(self.parse_attribute()?);
        }
        let kind = self.parse_net_kind()?;
        let range = self.parse_optional_range()?;
        let name = self.parse_identifier()?;
        let array = self.parse_optional_range()?;
        let initial = if self.take(Token::Assign) {
            Some(self.parse_expression()?)
        } else {
            None
        };
        self.expect(Token::Semicolon)?;
        Ok(Item::Declaration(Declaration {
            array,
            attributes,
            initial,
            kind,
            name,
            range,
        }))
    }

    fn parse_attribute(&mut self) -> Result<Attribute> {
        self.expect(Token::AttributeStart)?;
        let name = self.parse_identifier()?;
        self.expect(Token::Assign)?;
        let (start, _, end) = self.expect(Token::String)?;
        let value = parse_string(&self.source[start..end], start)?;
        self.expect(Token::AttributeEnd)?;
        Ok(Attribute { name, value })
    }

    fn parse_instance(&mut self) -> Result<Item> {
        let module = self.parse_identifier()?;
        let name = self.parse_identifier()?;
        self.expect(Token::LeftParenthesis)?;
        let connections = self.parse_connection_list()?;
        self.expect(Token::RightParenthesis)?;
        self.expect(Token::Semicolon)?;
        Ok(Item::Instance(Instance {
            connections,
            module,
            name,
        }))
    }

    fn parse_connection_list(&mut self) -> Result<Vec<Connection>> {
        if self.peek() == Some(Token::RightParenthesis) {
            return Ok(Vec::new());
        }
        let mut connections = Vec::new();
        connections.push(self.parse_connection()?);
        while self.take(Token::Comma) {
            connections.push(self.parse_connection()?);
        }
        Ok(connections)
    }

    fn parse_connection(&mut self) -> Result<Connection> {
        self.expect(Token::Dot)?;
        let name = self.parse_identifier()?;
        self.expect(Token::LeftParenthesis)?;
        let value = self.parse_expression()?;
        self.expect(Token::RightParenthesis)?;
        Ok(Connection { name, value })
    }

    #[inline]
    fn parse_always(&mut self) -> Result<Item> {
        self.expect(Token::Always)?;
        let event = self.parse_event()?;
        let statement = self.parse_statement()?;
        Ok(Item::Always(Always { event, statement }))
    }

    fn parse_event(&mut self) -> Result<Event> {
        self.expect(Token::At)?;
        if self.take(Token::Star) {
            return Ok(Event::Any);
        }
        self.expect(Token::LeftParenthesis)?;
        self.expect(Token::Posedge)?;
        let expression = self.parse_expression()?;
        self.expect(Token::RightParenthesis)?;
        Ok(Event::Posedge(expression))
    }

    fn parse_statement(&mut self) -> Result<Statement> {
        match self.peek() {
            Some(Token::Begin) => self.parse_block_statement(),
            Some(Token::If) => self.parse_if_statement(),
            Some(Token::Case) => self.parse_case_statement(),
            Some(Token::Identifier) => self.parse_assignment_statement(),
            _ => Err(self.invalid()),
        }
    }

    fn parse_if_body(&mut self) -> Result<Statement> {
        match self.peek() {
            Some(Token::Begin) => self.parse_block_statement(),
            Some(Token::Case) => self.parse_case_statement(),
            Some(Token::Identifier) => self.parse_assignment_statement(),
            _ => Err(self.invalid()),
        }
    }

    #[inline]
    fn parse_else_body(&mut self) -> Result<Statement> {
        if self.peek() == Some(Token::If) {
            self.parse_if_statement()
        } else {
            self.parse_if_body()
        }
    }

    fn parse_block_statement(&mut self) -> Result<Statement> {
        self.expect(Token::Begin)?;
        let mut statements = Vec::new();
        while self.peek() != Some(Token::End) {
            if self.peek().is_none() {
                return Err(self.invalid());
            }
            statements.push(self.parse_statement()?);
        }
        self.expect(Token::End)?;
        Ok(Statement::Block(statements))
    }

    fn parse_if_statement(&mut self) -> Result<Statement> {
        self.expect(Token::If)?;
        self.expect(Token::LeftParenthesis)?;
        let condition = self.parse_expression()?;
        self.expect(Token::RightParenthesis)?;
        let then = Box::new(self.parse_if_body()?);
        let otherwise = if self.take(Token::Else) {
            Some(Box::new(self.parse_else_body()?))
        } else {
            None
        };
        Ok(Statement::If {
            condition,
            otherwise,
            then,
        })
    }

    fn parse_case_statement(&mut self) -> Result<Statement> {
        self.expect(Token::Case)?;
        self.expect(Token::LeftParenthesis)?;
        let selector = self.parse_expression()?;
        self.expect(Token::RightParenthesis)?;
        let mut arms = Vec::new();
        while self.peek() != Some(Token::EndCase) {
            if self.peek().is_none() {
                return Err(self.invalid());
            }
            arms.push(self.parse_case_arm()?);
        }
        if arms.is_empty() {
            return Err(self.invalid());
        }
        self.expect(Token::EndCase)?;
        Ok(Statement::Case { arms, selector })
    }

    fn parse_case_arm(&mut self) -> Result<CaseArm> {
        let label = if self.take(Token::Default) {
            None
        } else {
            Some(self.parse_number()?)
        };
        self.expect(Token::Colon)?;
        let statement = self.parse_if_body()?;
        Ok(CaseArm { label, statement })
    }

    fn parse_assignment_statement(&mut self) -> Result<Statement> {
        let target = self.parse_lvalue()?;
        let nonblocking = match self.peek() {
            Some(Token::Assign) => {
                self.cursor += 1;
                false
            }
            Some(Token::LessEqual) => {
                self.cursor += 1;
                true
            }
            _ => return Err(self.invalid()),
        };
        let value = self.parse_expression()?;
        self.expect(Token::Semicolon)?;
        Ok(Statement::Assignment(Assignment {
            nonblocking,
            target,
            value,
        }))
    }

    #[inline]
    fn parse_optional_range(&mut self) -> Result<Option<Range>> {
        if self.peek() == Some(Token::LeftBracket) {
            self.parse_range().map(Some)
        } else {
            Ok(None)
        }
    }

    fn parse_range(&mut self) -> Result<Range> {
        self.expect(Token::LeftBracket)?;
        let upper = self.parse_expression()?;
        self.expect(Token::Colon)?;
        let lower = self.parse_expression()?;
        self.expect(Token::RightBracket)?;
        Ok(Range { lower, upper })
    }

    #[inline]
    fn parse_lvalue(&mut self) -> Result<Expression> {
        let name = self.parse_identifier()?;
        let expression = Expression::Identifier(name);
        self.parse_postfix_suffix(expression)
    }

    #[inline]
    fn parse_expression(&mut self) -> Result<Expression> {
        self.parse_conditional_expression()
    }

    fn parse_conditional_expression(&mut self) -> Result<Expression> {
        let condition = self.parse_logical_or_expression()?;
        if !self.take(Token::Question) {
            return Ok(condition);
        }
        let when_true = self.parse_expression()?;
        self.expect(Token::Colon)?;
        let when_false = self.parse_conditional_expression()?;
        Ok(Expression::Select {
            condition: Box::new(condition),
            when_false: Box::new(when_false),
            when_true: Box::new(when_true),
        })
    }

    #[inline]
    fn parse_logical_or_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_logical_and_expression,
            logical_or_operator,
        )
    }

    #[inline]
    fn parse_logical_and_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_bit_or_expression,
            logical_and_operator,
        )
    }

    #[inline]
    fn parse_bit_or_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_bit_xor_expression,
            bit_or_operator,
        )
    }

    #[inline]
    fn parse_bit_xor_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_bit_and_expression,
            bit_xor_operator,
        )
    }

    #[inline]
    fn parse_bit_and_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_equality_expression,
            bit_and_operator,
        )
    }

    #[inline]
    fn parse_equality_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_relational_expression,
            equality_operator,
        )
    }

    #[inline]
    fn parse_relational_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_shift_expression,
            relational_operator,
        )
    }

    #[inline]
    fn parse_shift_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_additive_expression,
            shift_operator,
        )
    }

    #[inline]
    fn parse_additive_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_multiplicative_expression,
            additive_operator,
        )
    }

    #[inline]
    fn parse_multiplicative_expression(&mut self) -> Result<Expression> {
        self.parse_binary_expression(
            Self::parse_unary_expression,
            multiplicative_operator,
        )
    }

    fn parse_binary_expression(
        &mut self,
        operand: fn(&mut Self) -> Result<Expression>,
        operator: fn(Token) -> Option<BinaryOperator>,
    ) -> Result<Expression> {
        let mut expression = operand(self)?;
        while let Some(binary_operator) = self.peek().and_then(operator) {
            self.cursor += 1;
            let rhs = operand(self)?;
            expression = Expression::Binary {
                lhs: Box::new(expression),
                operator: binary_operator,
                rhs: Box::new(rhs),
            };
        }
        Ok(expression)
    }

    fn parse_unary_expression(&mut self) -> Result<Expression> {
        let operator = match self.peek() {
            Some(Token::Bang) => UnaryOperator::LogicalNot,
            Some(Token::Tilde) => UnaryOperator::BitNot,
            Some(Token::Minus) => UnaryOperator::Negate,
            _ => return self.parse_postfix_expression(),
        };
        self.cursor += 1;
        let expression = self.parse_unary_expression()?;
        Ok(Expression::Unary {
            expression: Box::new(expression),
            operator,
        })
    }

    #[inline]
    fn parse_postfix_expression(&mut self) -> Result<Expression> {
        let expression = self.parse_primary_expression()?;
        self.parse_postfix_suffix(expression)
    }

    fn parse_postfix_suffix(
        &mut self,
        mut expression: Expression,
    ) -> Result<Expression> {
        while self.take(Token::LeftBracket) {
            let upper = self.parse_expression()?;
            expression = if self.take(Token::Colon) {
                let lower = self.parse_expression()?;
                Expression::Slice {
                    base: Box::new(expression),
                    lower: Box::new(lower),
                    upper: Box::new(upper),
                }
            } else {
                Expression::Index {
                    base: Box::new(expression),
                    index: Box::new(upper),
                }
            };
            self.expect(Token::RightBracket)?;
        }
        Ok(expression)
    }

    fn parse_primary_expression(&mut self) -> Result<Expression> {
        match self.peek() {
            Some(Token::Identifier) => {
                self.parse_identifier().map(Expression::Identifier)
            }
            Some(Token::Number) => self.parse_number().map(Expression::Number),
            Some(Token::LeftParenthesis) => {
                self.cursor += 1;
                let expression = self.parse_expression()?;
                self.expect(Token::RightParenthesis)?;
                Ok(expression)
            }
            Some(Token::LeftBrace) => self.parse_concat_expression(),
            Some(Token::Signed) => {
                self.cursor += 1;
                self.expect(Token::LeftParenthesis)?;
                let expression = self.parse_expression()?;
                self.expect(Token::RightParenthesis)?;
                Ok(Expression::Signed(Box::new(expression)))
            }
            _ => Err(self.invalid()),
        }
    }

    fn parse_concat_expression(&mut self) -> Result<Expression> {
        self.expect(Token::LeftBrace)?;
        let mut expressions = Vec::new();
        expressions.push(self.parse_expression()?);
        while self.take(Token::Comma) {
            expressions.push(self.parse_expression()?);
        }
        self.expect(Token::RightBrace)?;
        Ok(Expression::Concat(expressions))
    }

    fn parse_net_kind(&mut self) -> Result<NetKind> {
        match self.peek() {
            Some(Token::Reg) => {
                self.cursor += 1;
                Ok(NetKind::Reg)
            }
            Some(Token::Wire) => {
                self.cursor += 1;
                Ok(NetKind::Wire)
            }
            _ => Err(self.invalid()),
        }
    }

    #[inline]
    fn parse_identifier(&mut self) -> Result<::alloc::string::String> {
        let (start, _, end) = self.expect(Token::Identifier)?;
        Ok(self.source[start..end].to_string())
    }

    #[inline]
    fn parse_number(&mut self) -> Result<Number> {
        let (start, _, end) = self.expect(Token::Number)?;
        Number::parse(&self.source[start..end], start)
    }

    #[inline]
    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.cursor).map(|token| token.1)
    }

    #[inline]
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
        let location = self
            .tokens
            .get(self.cursor)
            .map_or(self.source.len(), |token| token.0);
        Error::new(
            ErrorKind::InvalidModule,
            u32::MAX,
            u32::try_from(location).unwrap_or(u32::MAX),
        )
    }
}

#[inline]
fn logical_or_operator(token: Token) -> Option<BinaryOperator> {
    (token == Token::LogicalOr).then_some(BinaryOperator::LogicalOr)
}

#[inline]
fn logical_and_operator(token: Token) -> Option<BinaryOperator> {
    (token == Token::LogicalAnd).then_some(BinaryOperator::LogicalAnd)
}

#[inline]
fn bit_or_operator(token: Token) -> Option<BinaryOperator> {
    (token == Token::Pipe).then_some(BinaryOperator::BitOr)
}

#[inline]
fn bit_xor_operator(token: Token) -> Option<BinaryOperator> {
    (token == Token::Caret).then_some(BinaryOperator::BitXor)
}

#[inline]
fn bit_and_operator(token: Token) -> Option<BinaryOperator> {
    (token == Token::Ampersand).then_some(BinaryOperator::BitAnd)
}

fn equality_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::EqualEqual => Some(BinaryOperator::Equal),
        Token::BangEqual => Some(BinaryOperator::NotEqual),
        _ => None,
    }
}

fn relational_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Less => Some(BinaryOperator::Less),
        Token::LessEqual => Some(BinaryOperator::LessEqual),
        Token::Greater => Some(BinaryOperator::Greater),
        Token::GreaterEqual => Some(BinaryOperator::GreaterEqual),
        _ => None,
    }
}

fn shift_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::ShiftLeft => Some(BinaryOperator::ShiftLeft),
        Token::ShiftRight => Some(BinaryOperator::ShiftRight),
        Token::ShiftRightSigned => Some(BinaryOperator::ShiftRightSigned),
        _ => None,
    }
}

fn additive_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Plus => Some(BinaryOperator::Add),
        Token::Minus => Some(BinaryOperator::Subtract),
        _ => None,
    }
}

fn multiplicative_operator(token: Token) -> Option<BinaryOperator> {
    match token {
        Token::Star => Some(BinaryOperator::Multiply),
        Token::Slash => Some(BinaryOperator::Divide),
        Token::Percent => Some(BinaryOperator::Remainder),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::verilog::{
        parser::{parse_design, parse_expression},
        syntax::{BinaryOperator, Expression, Item},
    };

    #[test]
    fn internal_parser_owns_module_statement_and_expression_reductions() {
        let source = "module m (input wire [31:0] in_0, \
                      output wire [31:0] out_0);\n\
                      localparam [63:0] CLOCK = 64'd1;\n\
                      wire [31:0] r0 = in_0;\n\
                      wire [31:0] r1;\n\
                      assign r1 = (r0 + 32'h00000001);\n\
                      assign out_0 = r1;\n\
                      endmodule";
        let design = parse_design(source).unwrap();
        assert_eq!(design.modules.len(), 1);
        assert!(matches!(design.modules[0].items[0], Item::Parameter(_)));
        assert_eq!(
            parse_expression("(r0 + 32'h00000001)").unwrap(),
            Expression::Binary {
                lhs: ::alloc::boxed::Box::new(Expression::Identifier(
                    ::alloc::string::String::from("r0"),
                )),
                operator: BinaryOperator::Add,
                rhs: ::alloc::boxed::Box::new(Expression::Number(
                    crate::verilog::syntax::Number::parse("32'h00000001", 0,)
                        .unwrap(),
                )),
            }
        );
    }

    #[test]
    fn precedence_and_postfix_forms_are_reduced_structurally() {
        let expression = parse_expression(
            "!flag || word[7:0] == {4'd1, 4'd2} && $signed(value) < -1",
        )
        .unwrap();
        assert!(matches!(
            expression,
            Expression::Binary {
                operator: BinaryOperator::LogicalOr,
                ..
            }
        ));
    }

    #[test]
    fn unsupported_or_incomplete_verilog_is_rejected_instead_of_skipped() {
        for source in [
            "module m(); initial begin end endmodule",
            "module m(); endmodule trailing",
            "module m(); always @* case (x) endcase endmodule",
            "module m(); wire [7:0] value = ; endmodule",
            "module m();",
        ] {
            assert!(parse_design(source).is_err(), "{source}");
        }
        for source in ["value junk", "{value,}", "value[7:]"] {
            assert!(parse_expression(source).is_err(), "{source}");
        }
    }
}
