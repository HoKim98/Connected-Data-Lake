extern crate alloc;

use alloc::vec::Vec;

use wasm_direct_core::{error::bail, result::Result};

/// A lexical token with a byte range in the original source.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) end: usize,
    pub(crate) kind: TokenKind,
    pub(crate) start: usize,
}

impl Token {
    /// Returns the original token text.
    #[inline]
    pub(crate) fn text<'a>(&self, source: &'a str) -> &'a str {
        &source[self.start..self.end]
    }
}

/// A token kind shared by the Rust, C, and C++ parsers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Ampersand,
    Arrow,
    Assign,
    Bang,
    BangEqual,
    Caret,
    Colon,
    Comma,
    End,
    EqualEqual,
    Float,
    Greater,
    GreaterEqual,
    Identifier,
    Integer,
    LeftBrace,
    LeftParenthesis,
    Less,
    LessEqual,
    Minus,
    Percent,
    Pipe,
    Plus,
    Question,
    RightBrace,
    RightParenthesis,
    Semicolon,
    ShiftLeft,
    ShiftRight,
    Slash,
    Star,
    Tilde,
}

/// Converts source text into punctuation, identifier, and scalar tokens.
pub(crate) fn tokenize(source: &str) -> Result<Vec<Token>> {
    Lexer::new(source).tokenize()
}

struct Lexer<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> Lexer<'a> {
    #[inline]
    const fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            cursor: 0,
        }
    }

    fn next(&mut self) -> Result<Token> {
        self.skip_ignored()?;

        let start = self.cursor;
        let Some(&byte) = self.bytes.get(start) else {
            return Ok(Token {
                end: start,
                kind: TokenKind::End,
                start,
            });
        };

        let (kind, len) = match byte {
            b'&' => (TokenKind::Ampersand, 1),
            b':' => (TokenKind::Colon, 1),
            b',' => (TokenKind::Comma, 1),
            b'{' => (TokenKind::LeftBrace, 1),
            b'(' => (TokenKind::LeftParenthesis, 1),
            b'%' => (TokenKind::Percent, 1),
            b'|' => (TokenKind::Pipe, 1),
            b'+' => (TokenKind::Plus, 1),
            b'?' => (TokenKind::Question, 1),
            b'}' => (TokenKind::RightBrace, 1),
            b')' => (TokenKind::RightParenthesis, 1),
            b';' => (TokenKind::Semicolon, 1),
            b'/' => (TokenKind::Slash, 1),
            b'*' => (TokenKind::Star, 1),
            b'~' => (TokenKind::Tilde, 1),
            b'^' => (TokenKind::Caret, 1),
            b'-' if self.peek(1) == Some(b'>') => (TokenKind::Arrow, 2),
            b'-' => (TokenKind::Minus, 1),
            b'!' if self.peek(1) == Some(b'=') => (TokenKind::BangEqual, 2),
            b'!' => (TokenKind::Bang, 1),
            b'=' if self.peek(1) == Some(b'=') => (TokenKind::EqualEqual, 2),
            b'=' => (TokenKind::Assign, 1),
            b'>' if self.peek(1) == Some(b'=') => (TokenKind::GreaterEqual, 2),
            b'>' if self.peek(1) == Some(b'>') => (TokenKind::ShiftRight, 2),
            b'>' => (TokenKind::Greater, 1),
            b'<' if self.peek(1) == Some(b'=') => (TokenKind::LessEqual, 2),
            b'<' if self.peek(1) == Some(b'<') => (TokenKind::ShiftLeft, 2),
            b'<' => (TokenKind::Less, 1),
            b'.' if self.peek(1).is_some_and(|byte| byte.is_ascii_digit()) => {
                return Ok(self.scan_number());
            }
            byte if byte.is_ascii_digit() => return Ok(self.scan_number()),
            byte if is_identifier_start(byte) => {
                return Ok(self.scan_identifier());
            }
            _ => {
                bail!(InvalidInput, "unsupported source byte at offset {start}")
            }
        };

        self.cursor += len;
        Ok(Token {
            end: self.cursor,
            kind,
            start,
        })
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
        Token {
            end: self.cursor,
            kind: TokenKind::Identifier,
            start,
        }
    }

    fn scan_number(&mut self) -> Token {
        let start = self.cursor;
        if self.peek(0) == Some(b'0')
            && matches!(
                self.peek(1),
                Some(b'b' | b'B' | b'o' | b'O' | b'x' | b'X')
            )
        {
            self.cursor += 2;
            while self.bytes.get(self.cursor).is_some_and(|byte| {
                byte.is_ascii_alphanumeric() || *byte == b'_'
            }) {
                self.cursor += 1;
            }
            return Token {
                end: self.cursor,
                kind: TokenKind::Integer,
                start,
            };
        }

        let mut exponent = false;
        let mut float = self.peek(0) == Some(b'.');
        self.cursor += 1;
        loop {
            match self.peek(0) {
                Some(byte) if byte.is_ascii_digit() || byte == b'_' => {
                    self.cursor += 1;
                }
                Some(b'.') if !float && !exponent => {
                    float = true;
                    self.cursor += 1;
                }
                Some(b'e' | b'E') if !exponent => {
                    exponent = true;
                    float = true;
                    self.cursor += 1;
                    if matches!(self.peek(0), Some(b'+' | b'-')) {
                        self.cursor += 1;
                    }
                }
                Some(byte) if byte.is_ascii_alphabetic() => {
                    float |= matches!(byte, b'f' | b'F');
                    self.cursor += 1;
                    while self.peek(0).is_some_and(|byte| {
                        byte.is_ascii_alphanumeric() || byte == b'_'
                    }) {
                        self.cursor += 1;
                    }
                    break;
                }
                _ => break,
            }
        }
        Token {
            end: self.cursor,
            kind: if float {
                TokenKind::Float
            } else {
                TokenKind::Integer
            },
            start,
        }
    }

    fn skip_ignored(&mut self) -> Result<()> {
        loop {
            while self
                .bytes
                .get(self.cursor)
                .is_some_and(|byte| byte.is_ascii_whitespace())
            {
                self.cursor += 1;
            }

            match (self.peek(0), self.peek(1)) {
                (Some(b'#'), _) => {
                    while self
                        .bytes
                        .get(self.cursor)
                        .is_some_and(|&byte| byte != b'\n')
                    {
                        self.cursor += 1;
                    }
                }
                (Some(b'/'), Some(b'/')) => {
                    self.cursor += 2;
                    while self
                        .bytes
                        .get(self.cursor)
                        .is_some_and(|&byte| byte != b'\n')
                    {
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
                            (None, _) => bail!(
                                InvalidInput,
                                "unterminated block comment at offset {start}"
                            ),
                        }
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn tokenize(mut self) -> Result<Vec<Token>> {
        let mut tokens = Vec::new();
        loop {
            let token = self.next()?;
            let end = token.kind == TokenKind::End;
            tokens.push(token);
            if end {
                return Ok(tokens);
            }
        }
    }
}

#[inline]
const fn is_identifier_continue(byte: u8) -> bool {
    is_identifier_start(byte) || byte.is_ascii_digit()
}

#[inline]
const fn is_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

#[cfg(test)]
mod tests {
    use wasm_direct_core::error::ErrorKind;

    use super::{TokenKind, tokenize};

    #[test]
    fn comments_and_preprocessor_lines_are_ignored() {
        let source =
            "#include <stdint.h>\n/* a */ int f(int x) { // b\n return x; }";
        let tokens = tokenize(source).unwrap();
        let kinds = tokens
            .iter()
            .map(|token| token.kind)
            .collect::<alloc::vec::Vec<_>>();
        assert_eq!(
            kinds,
            [
                TokenKind::Identifier,
                TokenKind::Identifier,
                TokenKind::LeftParenthesis,
                TokenKind::Identifier,
                TokenKind::Identifier,
                TokenKind::RightParenthesis,
                TokenKind::LeftBrace,
                TokenKind::Identifier,
                TokenKind::Identifier,
                TokenKind::Semicolon,
                TokenKind::RightBrace,
                TokenKind::End,
            ]
        );
    }

    #[test]
    fn operators_are_maximally_tokenized() {
        let tokens = tokenize("a->b == c != d <= e >= f << g >> h").unwrap();
        let kinds = tokens
            .iter()
            .map(|token| token.kind)
            .collect::<alloc::vec::Vec<_>>();
        assert_eq!(
            kinds,
            [
                TokenKind::Identifier,
                TokenKind::Arrow,
                TokenKind::Identifier,
                TokenKind::EqualEqual,
                TokenKind::Identifier,
                TokenKind::BangEqual,
                TokenKind::Identifier,
                TokenKind::LessEqual,
                TokenKind::Identifier,
                TokenKind::GreaterEqual,
                TokenKind::Identifier,
                TokenKind::ShiftLeft,
                TokenKind::Identifier,
                TokenKind::ShiftRight,
                TokenKind::Identifier,
                TokenKind::End,
            ]
        );
    }

    #[test]
    fn decimal_floats_are_single_tokens() {
        let tokens = tokenize("1.5f32 .25 2e-3 4F").unwrap();
        assert!(
            tokens[..4]
                .iter()
                .all(|token| token.kind == TokenKind::Float)
        );
    }

    #[test]
    fn unterminated_comments_are_rejected() {
        let error = tokenize("/*").unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }
}
