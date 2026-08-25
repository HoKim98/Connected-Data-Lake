use wasm_direct_core::error::{Error, error};

/// A lexical token consumed by the recursive-descent source parser.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    Ampersand,
    AmpersandAssign,
    Arrow,
    As,
    Assign,
    Bang,
    BangEqual,
    Caret,
    CaretAssign,
    Colon,
    Comma,
    Const,
    Constexpr,
    Else,
    EqualEqual,
    Extern,
    F32,
    F64,
    False,
    Float,
    Fn,
    Greater,
    GreaterEqual,
    I32,
    I64,
    Identifier,
    If,
    Inline,
    Int,
    Integer,
    LeftBrace,
    LeftParenthesis,
    Less,
    LessEqual,
    Let,
    Long,
    Minus,
    MinusAssign,
    Mut,
    Noexcept,
    Percent,
    PercentAssign,
    Pipe,
    PipeAssign,
    Plus,
    PlusAssign,
    Pub,
    Question,
    Return,
    RightBrace,
    RightParenthesis,
    Semicolon,
    ShiftLeft,
    ShiftLeftAssign,
    ShiftRight,
    ShiftRightAssign,
    Signed,
    Slash,
    SlashAssign,
    Star,
    StarAssign,
    Static,
    Tilde,
    True,
    U32,
    U64,
    Unsafe,
    Unsigned,
    Void,
    While,
    Wrap,
}

/// A deterministic, allocation-free token source.
///
/// This lexer performs no grammar reductions and constructs no AST nodes.
/// Those operations belong exclusively to `parser.rs` and its expression
/// module.
pub(crate) struct Lexer<'input> {
    bytes: &'input [u8],
    cursor: usize,
}

impl<'input> Lexer<'input> {
    #[inline]
    pub(crate) const fn new(source: &'input str) -> Self {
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
            return Token::Integer;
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
        if float { Token::Float } else { Token::Integer }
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
                            (None, _) => {
                                return Err(error!(
                                    InvalidInput,
                                    "unterminated block comment at offset {start}"
                                ));
                            }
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
        let byte = self.bytes.get(start).copied()?;
        // Every single-byte operator that also spells one compound assignment
        // is declared once here, so `op` and `op=` cannot drift apart. A
        // repeated lead byte still lexes as two operators, exactly as before.
        macro_rules! compound_operator {
            ($($lead:literal => $plain:ident, $assign:ident;)+) => {
                match byte {
                    $($lead => Some(if self.peek(1) == Some(b'=') {
                        (Token::$assign, 2)
                    } else {
                        (Token::$plain, 1)
                    }),)+
                    _ => None,
                }
            };
        }
        if let Some((token, len)) = compound_operator! {
            b'&' => Ampersand, AmpersandAssign;
            b'|' => Pipe, PipeAssign;
            b'^' => Caret, CaretAssign;
            b'+' => Plus, PlusAssign;
            b'*' => Star, StarAssign;
            b'/' => Slash, SlashAssign;
            b'%' => Percent, PercentAssign;
        } {
            self.cursor += len;
            return Some(Ok((start, token, self.cursor)));
        }

        let (token, len) = match byte {
            b':' => (Token::Colon, 1),
            b',' => (Token::Comma, 1),
            b'{' => (Token::LeftBrace, 1),
            b'(' => (Token::LeftParenthesis, 1),
            b'?' => (Token::Question, 1),
            b'}' => (Token::RightBrace, 1),
            b')' => (Token::RightParenthesis, 1),
            b';' => (Token::Semicolon, 1),
            b'~' => (Token::Tilde, 1),
            b'-' if self.peek(1) == Some(b'>') => (Token::Arrow, 2),
            b'-' if self.peek(1) == Some(b'=') => (Token::MinusAssign, 2),
            b'-' => (Token::Minus, 1),
            b'!' if self.peek(1) == Some(b'=') => (Token::BangEqual, 2),
            b'!' => (Token::Bang, 1),
            b'=' if self.peek(1) == Some(b'=') => (Token::EqualEqual, 2),
            b'=' => (Token::Assign, 1),
            b'>' if self.peek(1) == Some(b'=') => (Token::GreaterEqual, 2),
            b'>' if self.peek(1) == Some(b'>') => {
                if self.peek(2) == Some(b'=') {
                    (Token::ShiftRightAssign, 3)
                } else {
                    (Token::ShiftRight, 2)
                }
            }
            b'>' => (Token::Greater, 1),
            b'<' if self.peek(1) == Some(b'=') => (Token::LessEqual, 2),
            b'<' if self.peek(1) == Some(b'<') => {
                if self.peek(2) == Some(b'=') {
                    (Token::ShiftLeftAssign, 3)
                } else {
                    (Token::ShiftLeft, 2)
                }
            }
            b'<' => (Token::Less, 1),
            b'.' if self.peek(1).is_some_and(|byte| byte.is_ascii_digit()) => {
                let token = self.scan_number();
                return Some(Ok((start, token, self.cursor)));
            }
            byte if byte.is_ascii_digit() => {
                let token = self.scan_number();
                return Some(Ok((start, token, self.cursor)));
            }
            byte if is_identifier_start(byte) => {
                let token = self.scan_identifier();
                return Some(Ok((start, token, self.cursor)));
            }
            _ => {
                self.cursor = self.bytes.len();
                return Some(Err(error!(
                    InvalidInput,
                    "unsupported source byte at offset {start}"
                )));
            }
        };

        self.cursor += len;
        Some(Ok((start, token, self.cursor)))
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

fn keyword(bytes: &[u8]) -> Option<Token> {
    Some(match bytes {
        b"as" => Token::As,
        b"const" => Token::Const,
        b"constexpr" => Token::Constexpr,
        b"else" => Token::Else,
        b"extern" => Token::Extern,
        b"f32" | b"float" => Token::F32,
        b"f64" | b"double" => Token::F64,
        b"false" => Token::False,
        b"fn" => Token::Fn,
        b"i32" | b"int32_t" => Token::I32,
        b"i64" | b"int64_t" => Token::I64,
        b"if" => Token::If,
        b"inline" => Token::Inline,
        b"int" => Token::Int,
        b"let" => Token::Let,
        b"long" => Token::Long,
        b"mut" => Token::Mut,
        b"noexcept" => Token::Noexcept,
        b"pub" => Token::Pub,
        b"return" => Token::Return,
        b"signed" => Token::Signed,
        b"static" => Token::Static,
        b"true" => Token::True,
        b"u32" | b"uint32_t" => Token::U32,
        b"u64" | b"uint64_t" => Token::U64,
        b"unsafe" => Token::Unsafe,
        b"unsigned" => Token::Unsigned,
        b"void" => Token::Void,
        b"while" => Token::While,
        b"wrap" => Token::Wrap,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use self::alloc::vec::Vec;

    use wasm_direct_core::{error::ErrorKind, result::Result};

    use crate::lexer::{Lexer, Token};

    fn tokens(source: &str) -> Result<Vec<Token>> {
        Lexer::new(source)
            .map(|token| token.map(|(_, token, _)| token))
            .collect()
    }

    #[test]
    fn comments_preprocessor_lines_and_keywords_are_lexical_only() {
        let source =
            "#include <stdint.h>\n/* a */ int f(int x) { // b\n return x; }";
        assert_eq!(
            tokens(source).unwrap(),
            [
                Token::Int,
                Token::Identifier,
                Token::LeftParenthesis,
                Token::Int,
                Token::Identifier,
                Token::RightParenthesis,
                Token::LeftBrace,
                Token::Return,
                Token::Identifier,
                Token::Semicolon,
                Token::RightBrace,
            ]
        );
    }

    #[test]
    fn compound_assignments_never_swallow_a_repeated_operator() {
        assert_eq!(
            tokens("a &= b |= c ^= d += e -= f *= g /= h %= i <<= j >>= k")
                .unwrap()
                .into_iter()
                .filter(|token| !matches!(token, Token::Identifier))
                .collect::<Vec<_>>(),
            [
                Token::AmpersandAssign,
                Token::PipeAssign,
                Token::CaretAssign,
                Token::PlusAssign,
                Token::MinusAssign,
                Token::StarAssign,
                Token::SlashAssign,
                Token::PercentAssign,
                Token::ShiftLeftAssign,
                Token::ShiftRightAssign,
            ]
        );
        // A doubled lead byte stays two operators, never one wide token.
        assert_eq!(
            tokens("a && b || c").unwrap(),
            [
                Token::Identifier,
                Token::Ampersand,
                Token::Ampersand,
                Token::Identifier,
                Token::Pipe,
                Token::Pipe,
                Token::Identifier,
            ]
        );
        assert_eq!(
            tokens("a << b >> c").unwrap(),
            [
                Token::Identifier,
                Token::ShiftLeft,
                Token::Identifier,
                Token::ShiftRight,
                Token::Identifier,
            ]
        );
    }

    #[test]
    fn operators_are_maximally_tokenized() {
        assert_eq!(
            tokens("a->b == c != d <= e >= f << g >> h").unwrap(),
            [
                Token::Identifier,
                Token::Arrow,
                Token::Identifier,
                Token::EqualEqual,
                Token::Identifier,
                Token::BangEqual,
                Token::Identifier,
                Token::LessEqual,
                Token::Identifier,
                Token::GreaterEqual,
                Token::Identifier,
                Token::ShiftLeft,
                Token::Identifier,
                Token::ShiftRight,
                Token::Identifier,
            ]
        );
    }

    #[test]
    fn decimal_floats_are_single_tokens() {
        assert_eq!(
            tokens("1.5f32 .25 2e-3 4F").unwrap(),
            [Token::Float, Token::Float, Token::Float, Token::Float]
        );
    }

    #[test]
    fn unterminated_comments_are_rejected_once() {
        let mut lexer = Lexer::new("/*");
        let error = lexer.next().unwrap().unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
        assert!(lexer.next().is_none());
    }
}
