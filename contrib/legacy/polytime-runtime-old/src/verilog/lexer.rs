use core::fmt;

use crate::{Error, ErrorKind};

/// One lexical token consumed by the internal Verilog parser.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Token {
    Always,
    Ampersand,
    Assign,
    At,
    AttributeEnd,
    AttributeStart,
    Bang,
    BangEqual,
    Begin,
    Caret,
    Case,
    Colon,
    Comma,
    ContinuousAssign,
    Default,
    Dot,
    Else,
    End,
    EndCase,
    EndModule,
    EqualEqual,
    Greater,
    GreaterEqual,
    Hash,
    Identifier,
    If,
    Input,
    LeftBrace,
    LeftBracket,
    LeftParenthesis,
    Less,
    LessEqual,
    LocalParam,
    LogicalAnd,
    LogicalOr,
    Minus,
    Module,
    Number,
    Output,
    Parameter,
    Percent,
    Pipe,
    Plus,
    Posedge,
    Question,
    Reg,
    RightBrace,
    RightBracket,
    RightParenthesis,
    Semicolon,
    ShiftLeft,
    ShiftRight,
    ShiftRightSigned,
    Signed,
    Slash,
    Star,
    String,
    Tilde,
    Wire,
}

impl fmt::Display for Token {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

/// Allocation-free tokenization for the emitted Verilog subset.
///
/// This lexer performs no reductions and creates no syntax nodes. Module,
/// statement, and expression structure is created only by the internal
/// recursive-descent parser.
pub(super) struct Lexer<'input> {
    bytes: &'input [u8],
    cursor: usize,
}

impl<'input> Lexer<'input> {
    #[inline]
    pub(super) const fn new(source: &'input str) -> Self {
        Self {
            bytes: source.as_bytes(),
            cursor: 0,
        }
    }

    #[inline]
    fn peek(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.cursor + offset).copied()
    }

    fn scan_identifier(&mut self) -> Token {
        let start = self.cursor;
        self.cursor += 1;
        while self
            .bytes
            .get(self.cursor)
            .is_some_and(|&byte| is_identifier_continue(byte))
        {
            self.cursor += 1;
        }
        keyword(&self.bytes[start..self.cursor]).unwrap_or(Token::Identifier)
    }

    fn scan_number(&mut self) -> Token {
        while self
            .peek(0)
            .is_some_and(|byte| byte.is_ascii_digit() || byte == b'_')
        {
            self.cursor += 1;
        }
        if self.peek(0) == Some(b'\'') {
            self.cursor += 1;
            if matches!(
                self.peek(0),
                Some(b'b' | b'B' | b'd' | b'D' | b'h' | b'H')
            ) {
                self.cursor += 1;
            }
            while self.peek(0).is_some_and(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'_'
            }) {
                self.cursor += 1;
            }
        }
        Token::Number
    }

    fn scan_string(&mut self, start: usize) -> Result<Token, Error> {
        self.cursor += 1;
        loop {
            match self.peek(0) {
                Some(b'"') => {
                    self.cursor += 1;
                    return Ok(Token::String);
                }
                Some(b'\\') => {
                    self.cursor += 1;
                    if self.peek(0).is_none() {
                        return Err(invalid(start));
                    }
                    self.cursor += 1;
                }
                Some(b'\n' | b'\r') | None => return Err(invalid(start)),
                Some(_) => self.cursor += 1,
            }
        }
    }

    fn skip_ignored(&mut self) -> Result<(), Error> {
        loop {
            while self
                .bytes
                .get(self.cursor)
                .is_some_and(|byte| byte.is_ascii_whitespace())
            {
                self.cursor += 1;
            }
            match (self.peek(0), self.peek(1)) {
                (Some(b'/'), Some(b'/')) => {
                    self.cursor += 2;
                    while self.peek(0).is_some_and(|byte| byte != b'\n') {
                        self.cursor += 1;
                    }
                }
                (Some(b'/'), Some(b'*')) => {
                    let start = self.cursor;
                    self.cursor += 2;
                    loop {
                        match (self.peek(0), self.peek(1)) {
                            (Some(b'*'), Some(b'/')) => {
                                self.cursor += 2;
                                break;
                            }
                            (Some(_), _) => self.cursor += 1,
                            (None, _) => return Err(invalid(start)),
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }
}

impl Iterator for Lexer<'_> {
    type Item = Result<(usize, Token, usize), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Err(error) = self.skip_ignored() {
            self.cursor = self.bytes.len();
            return Some(Err(error));
        }
        let start = self.cursor;
        let byte = self.peek(0)?;
        let (token, length) = match (byte, self.peek(1), self.peek(2)) {
            (b'(', Some(b'*'), _) => (Token::AttributeStart, 2),
            (b'*', Some(b')'), _) => (Token::AttributeEnd, 2),
            (b'>', Some(b'>'), Some(b'>')) => (Token::ShiftRightSigned, 3),
            (b'&', Some(b'&'), _) => (Token::LogicalAnd, 2),
            (b'|', Some(b'|'), _) => (Token::LogicalOr, 2),
            (b'!', Some(b'='), _) => (Token::BangEqual, 2),
            (b'=', Some(b'='), _) => (Token::EqualEqual, 2),
            (b'>', Some(b'='), _) => (Token::GreaterEqual, 2),
            (b'>', Some(b'>'), _) => (Token::ShiftRight, 2),
            (b'<', Some(b'='), _) => (Token::LessEqual, 2),
            (b'<', Some(b'<'), _) => (Token::ShiftLeft, 2),
            (b'&', _, _) => (Token::Ampersand, 1),
            (b'@', _, _) => (Token::At, 1),
            (b'!', _, _) => (Token::Bang, 1),
            (b'^', _, _) => (Token::Caret, 1),
            (b':', _, _) => (Token::Colon, 1),
            (b',', _, _) => (Token::Comma, 1),
            (b'.', _, _) => (Token::Dot, 1),
            (b'=', _, _) => (Token::Assign, 1),
            (b'>', _, _) => (Token::Greater, 1),
            (b'#', _, _) => (Token::Hash, 1),
            (b'{', _, _) => (Token::LeftBrace, 1),
            (b'[', _, _) => (Token::LeftBracket, 1),
            (b'(', _, _) => (Token::LeftParenthesis, 1),
            (b'<', _, _) => (Token::Less, 1),
            (b'-', _, _) => (Token::Minus, 1),
            (b'%', _, _) => (Token::Percent, 1),
            (b'|', _, _) => (Token::Pipe, 1),
            (b'+', _, _) => (Token::Plus, 1),
            (b'?', _, _) => (Token::Question, 1),
            (b'}', _, _) => (Token::RightBrace, 1),
            (b']', _, _) => (Token::RightBracket, 1),
            (b')', _, _) => (Token::RightParenthesis, 1),
            (b';', _, _) => (Token::Semicolon, 1),
            (b'/', _, _) => (Token::Slash, 1),
            (b'*', _, _) => (Token::Star, 1),
            (b'~', _, _) => (Token::Tilde, 1),
            (b'"', _, _) => {
                return Some(
                    self.scan_string(start)
                        .map(|token| (start, token, self.cursor)),
                );
            }
            (byte, _, _) if byte.is_ascii_digit() || byte == b'\'' => {
                let token = self.scan_number();
                return Some(Ok((start, token, self.cursor)));
            }
            (byte, _, _) if is_identifier_start(byte) => {
                let token = self.scan_identifier();
                return Some(Ok((start, token, self.cursor)));
            }
            _ => {
                self.cursor = self.bytes.len();
                return Some(Err(invalid(start)));
            }
        };
        self.cursor += length;
        Some(Ok((start, token, self.cursor)))
    }
}

#[inline]
const fn is_identifier_continue(byte: u8) -> bool {
    is_identifier_start(byte) || byte.is_ascii_digit()
}

#[inline]
const fn is_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$')
}

fn keyword(bytes: &[u8]) -> Option<Token> {
    Some(match bytes {
        b"$signed" => Token::Signed,
        b"always" => Token::Always,
        b"assign" => Token::ContinuousAssign,
        b"begin" => Token::Begin,
        b"case" => Token::Case,
        b"default" => Token::Default,
        b"else" => Token::Else,
        b"end" => Token::End,
        b"endcase" => Token::EndCase,
        b"endmodule" => Token::EndModule,
        b"if" => Token::If,
        b"input" => Token::Input,
        b"localparam" => Token::LocalParam,
        b"module" => Token::Module,
        b"output" => Token::Output,
        b"parameter" => Token::Parameter,
        b"posedge" => Token::Posedge,
        b"reg" => Token::Reg,
        b"wire" => Token::Wire,
        _ => return None,
    })
}

#[inline]
fn invalid(offset: usize) -> Error {
    Error::new(
        ErrorKind::InvalidModule,
        u32::MAX,
        u32::try_from(offset).unwrap_or(u32::MAX),
    )
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use crate::verilog::lexer::{Lexer, Token};

    fn tokens(source: &str) -> Vec<Token> {
        Lexer::new(source).map(|token| token.unwrap().1).collect()
    }

    #[test]
    fn verilog_operators_and_literals_are_lexical_only() {
        assert_eq!(
            tokens("(* a = \"b\" *) 32'h2a 'd0 <= >>> && $signed"),
            [
                Token::AttributeStart,
                Token::Identifier,
                Token::Assign,
                Token::String,
                Token::AttributeEnd,
                Token::Number,
                Token::Number,
                Token::LessEqual,
                Token::ShiftRightSigned,
                Token::LogicalAnd,
                Token::Signed,
            ]
        );
    }

    #[test]
    fn comments_are_ignored_without_constructing_syntax() {
        assert_eq!(
            tokens("// a\nmodule /* b */ m(); endmodule"),
            [
                Token::Module,
                Token::Identifier,
                Token::LeftParenthesis,
                Token::RightParenthesis,
                Token::Semicolon,
                Token::EndModule,
            ]
        );
    }
}
