extern crate alloc;

use alloc::{boxed::Box, string::String, vec::Vec};

use crate::{Error, ErrorKind, Result};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Design {
    pub(super) modules: Vec<Module>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Module {
    pub(super) items: Vec<Item>,
    pub(super) name: String,
    pub(super) parameters: Vec<Parameter>,
    pub(super) ports: Vec<Port>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Parameter {
    pub(super) name: String,
    pub(super) range: Option<Range>,
    pub(super) value: Expression,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum Direction {
    Input,
    Output,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum NetKind {
    Reg,
    Wire,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Port {
    pub(super) direction: Direction,
    pub(super) kind: NetKind,
    pub(super) name: String,
    pub(super) range: Option<Range>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Item {
    Always(Always),
    Assignment(Assignment),
    Declaration(Declaration),
    Instance(Instance),
    Parameter(Parameter),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Attribute {
    pub(super) name: String,
    pub(super) value: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Declaration {
    pub(super) array: Option<Range>,
    pub(super) attributes: Vec<Attribute>,
    pub(super) initial: Option<Expression>,
    pub(super) kind: NetKind,
    pub(super) name: String,
    pub(super) range: Option<Range>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Instance {
    pub(super) connections: Vec<Connection>,
    pub(super) module: String,
    pub(super) name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Connection {
    pub(super) name: String,
    pub(super) value: Expression,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Always {
    pub(super) event: Event,
    pub(super) statement: Statement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Event {
    Any,
    Posedge(Expression),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Statement {
    Assignment(Assignment),
    Block(Vec<Statement>),
    Case {
        arms: Vec<CaseArm>,
        selector: Expression,
    },
    If {
        condition: Expression,
        otherwise: Option<Box<Statement>>,
        then: Box<Statement>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Assignment {
    pub(super) nonblocking: bool,
    pub(super) target: Expression,
    pub(super) value: Expression,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CaseArm {
    pub(super) label: Option<Number>,
    pub(super) statement: Statement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Range {
    pub(super) lower: Expression,
    pub(super) upper: Expression,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Expression {
    Binary {
        lhs: Box<Expression>,
        operator: BinaryOperator,
        rhs: Box<Expression>,
    },
    Concat(Vec<Expression>),
    Identifier(String),
    Index {
        base: Box<Expression>,
        index: Box<Expression>,
    },
    Number(Number),
    Select {
        condition: Box<Expression>,
        when_false: Box<Expression>,
        when_true: Box<Expression>,
    },
    Signed(Box<Expression>),
    Slice {
        base: Box<Expression>,
        lower: Box<Expression>,
        upper: Box<Expression>,
    },
    Unary {
        expression: Box<Expression>,
        operator: UnaryOperator,
    },
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum BinaryOperator {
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
    LogicalAnd,
    LogicalOr,
    Multiply,
    NotEqual,
    Remainder,
    ShiftLeft,
    ShiftRight,
    ShiftRightSigned,
    Subtract,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum UnaryOperator {
    BitNot,
    LogicalNot,
    Negate,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum Radix {
    Binary,
    Decimal,
    Hexadecimal,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct Number {
    pub(super) radix: Radix,
    pub(super) value: u64,
    pub(super) width: Option<u16>,
}

impl Number {
    pub(super) fn parse(literal: &str, offset: usize) -> Result<Self> {
        let (width, radix, digits) = if let Some(apostrophe) =
            literal.bytes().position(|byte| byte == b'\'')
        {
            let width = if apostrophe == 0 {
                None
            } else {
                Some(
                    u16::try_from(parse_decimal(
                        &literal[..apostrophe],
                        offset,
                    )?)
                    .map_err(|_| invalid(offset))?,
                )
            };
            let suffix = literal
                .get(apostrophe + 1..)
                .ok_or_else(|| invalid(offset))?;
            let (base, digits) =
                suffix.split_at_checked(1).ok_or_else(|| invalid(offset))?;
            let radix = match base.as_bytes()[0] {
                b'b' | b'B' => Radix::Binary,
                b'd' | b'D' => Radix::Decimal,
                b'h' | b'H' => Radix::Hexadecimal,
                _ => return Err(invalid(offset)),
            };
            (width, radix, digits)
        } else {
            (None, Radix::Decimal, literal)
        };
        if width == Some(0) || width.is_some_and(|width| width > 64) {
            return Err(invalid(offset));
        }
        let radix_value = match radix {
            Radix::Binary => 2,
            Radix::Decimal => 10,
            Radix::Hexadecimal => 16,
        };
        let mut value = 0_u64;
        let mut found = false;
        for byte in digits.bytes() {
            if byte == b'_' {
                continue;
            }
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return Err(invalid(offset)),
            };
            if digit >= radix_value {
                return Err(invalid(offset));
            }
            value = value
                .checked_mul(u64::from(radix_value))
                .and_then(|value| value.checked_add(u64::from(digit)))
                .ok_or_else(|| invalid(offset))?;
            found = true;
        }
        if !found
            || width.is_none() && !matches!(radix, Radix::Decimal)
            || width.is_some_and(|width| {
                width < 64 && value >= (1_u64 << u32::from(width))
            })
        {
            return Err(invalid(offset));
        }
        Ok(Self {
            radix,
            value,
            width,
        })
    }
}

pub(super) fn parse_string(literal: &str, offset: usize) -> Result<String> {
    let bytes = literal.as_bytes();
    if bytes.len() < 2
        || bytes.first() != Some(&b'"')
        || bytes.last() != Some(&b'"')
    {
        return Err(invalid(offset));
    }
    let mut output = String::with_capacity(bytes.len() - 2);
    let mut cursor = 1;
    while cursor + 1 < bytes.len() {
        let byte = bytes[cursor];
        if byte == b'\\' {
            cursor += 1;
            let escaped = *bytes.get(cursor).ok_or_else(|| invalid(offset))?;
            match escaped {
                b'"' | b'\\' => output.push(char::from(escaped)),
                _ => return Err(invalid(offset)),
            }
        } else if byte.is_ascii() {
            output.push(char::from(byte));
        } else {
            return Err(invalid(offset));
        }
        cursor += 1;
    }
    Ok(output)
}

fn parse_decimal(value: &str, offset: usize) -> Result<u64> {
    let mut output = 0_u64;
    let mut found = false;
    for byte in value.bytes() {
        if byte == b'_' {
            continue;
        }
        if !byte.is_ascii_digit() {
            return Err(invalid(offset));
        }
        output = output
            .checked_mul(10)
            .and_then(|output| output.checked_add(u64::from(byte - b'0')))
            .ok_or_else(|| invalid(offset))?;
        found = true;
    }
    if !found {
        return Err(invalid(offset));
    }
    Ok(output)
}

#[inline]
fn invalid(offset: usize) -> Error {
    Error::new(
        ErrorKind::InvalidModule,
        u32::MAX,
        u32::try_from(offset).unwrap_or(u32::MAX),
    )
}
