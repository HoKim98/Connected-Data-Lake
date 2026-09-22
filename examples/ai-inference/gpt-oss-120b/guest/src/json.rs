//! The JSON reader and writer the OpenAI exchange is carried over.
//!
//! The guest holds one package, `wasm-direct-core`, and that package exposes
//! no JSON codec to a guest that does not also carry `serde`. The chat
//! completions request and response are small, fully specified shapes, so the
//! reader below decodes the whole grammar and the writer emits the escapes
//! the grammar requires. Both answer every malformed input as a value.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

/// Nested containers one document may carry.
///
/// A request body arrives from the network, so the nesting a reader follows is
/// bounded here rather than by the call stack it would otherwise consume.
const DEPTH: usize = 32;

/// One decoded JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    /// The `null` literal.
    Null,
    /// The `true` and `false` literals.
    Flag(bool),
    /// One number, held as the double the grammar defines.
    Number(f64),
    /// One string, with every escape already resolved.
    Text(String),
    /// One array, in document order.
    List(Vec<Json>),
    /// One object, in document order.
    Map(Vec<(String, Json)>),
}

impl Json {
    /// Decodes one whole document, which carries exactly one value.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader { bytes, at: 0 };
        let value = reader.value(DEPTH)?;
        reader.space();
        if reader.at == bytes.len() {
            Some(value)
        } else {
            None
        }
    }

    /// The value one object holds under `name`.
    pub fn field(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Map(fields) => fields
                .iter()
                .find(|(held, _)| held == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The string this value carries.
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The number this value carries.
    pub fn number(&self) -> Option<f64> {
        match self {
            Self::Number(value) => Some(*value),
            _ => None,
        }
    }

    /// The boolean this value carries.
    pub fn flag(&self) -> Option<bool> {
        match self {
            Self::Flag(value) => Some(*value),
            _ => None,
        }
    }

    /// The elements this array carries.
    pub fn list(&self) -> Option<&[Self]> {
        match self {
            Self::List(values) => Some(values),
            _ => None,
        }
    }

    /// The whole count this value carries, at or below `limit`.
    ///
    /// A count is read through the double the grammar defines, so a value
    /// carrying a fraction, a sign or a magnitude the limit excludes answers
    /// nothing rather than a rounded neighbour.
    pub fn count(&self, limit: usize) -> Option<usize> {
        let value = self.number()?;
        let ceiling = crate::serving::whole_to_double(limit);
        if !(value >= 0.0 && value <= ceiling) {
            return None;
        }
        let truncated = crate::serving::double_to_whole(value);
        if crate::serving::whole_to_double(truncated) == value {
            Some(truncated)
        } else {
            None
        }
    }
}

/// One document under decode.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    /// The byte the reader stands on.
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// The byte the reader stands on, stepping past it.
    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at = self.at.checked_add(1)?;
        Some(byte)
    }

    /// Steps past the whitespace the grammar allows between values.
    fn space(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.at = self.at.saturating_add(1);
            } else {
                break;
            }
        }
    }

    /// Steps past `text` where the reader stands on it.
    fn literal(&mut self, text: &[u8]) -> Option<()> {
        let end = self.at.checked_add(text.len())?;
        if self.bytes.get(self.at..end)? == text {
            self.at = end;
            Some(())
        } else {
            None
        }
    }

    /// Decodes one value, at the nesting room `depth` leaves.
    fn value(&mut self, depth: usize) -> Option<Json> {
        let depth = depth.checked_sub(1)?;
        self.space();
        match self.peek()? {
            b'n' => {
                self.literal(b"null")?;
                Some(Json::Null)
            }
            b't' => {
                self.literal(b"true")?;
                Some(Json::Flag(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Some(Json::Flag(false))
            }
            b'"' => Some(Json::Text(self.text()?)),
            b'[' => self.list(depth),
            b'{' => self.map(depth),
            _ => Some(Json::Number(self.number()?)),
        }
    }

    /// Decodes one string, resolving every escape the grammar defines.
    fn text(&mut self) -> Option<String> {
        if self.bump()? != b'"' {
            return None;
        }
        let mut bytes = Vec::new();
        let mut point = [0_u8; 4];
        loop {
            match self.bump()? {
                b'"' => return String::from_utf8(bytes).ok(),
                b'\\' => {
                    let resolved = match self.bump()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.escaped()?,
                        _ => return None,
                    };
                    let encoded = resolved.encode_utf8(&mut point);
                    bytes.extend_from_slice(encoded.as_bytes());
                }
                byte if byte < 0x20 => return None,
                byte => bytes.push(byte),
            }
        }
    }

    /// Resolves one `\u` escape, joining a surrogate pair where it opens one.
    fn escaped(&mut self) -> Option<char> {
        let high = self.hex()?;
        if (0xD800..0xDC00).contains(&high) {
            self.literal(b"\\u")?;
            let low = self.hex()?;
            if !(0xDC00..0xE000).contains(&low) {
                return None;
            }
            let point = 0x1_0000_u32
                .checked_add(high.checked_sub(0xD800)?.checked_mul(0x400)?)?
                .checked_add(low.checked_sub(0xDC00)?)?;
            char::from_u32(point)
        } else {
            char::from_u32(high)
        }
    }

    /// Reads the four hexadecimal digits one escape carries.
    fn hex(&mut self) -> Option<u32> {
        let mut value = 0_u32;
        for _ in 0..4 {
            let digit = match self.bump()? {
                byte @ b'0'..=b'9' => u32::from(byte.checked_sub(b'0')?),
                byte @ b'a'..=b'f' => {
                    u32::from(byte.checked_sub(b'a')?).checked_add(10)?
                }
                byte @ b'A'..=b'F' => {
                    u32::from(byte.checked_sub(b'A')?).checked_add(10)?
                }
                _ => return None,
            };
            value = value.checked_mul(16)?.checked_add(digit)?;
        }
        Some(value)
    }

    /// Decodes one number through the double the grammar defines.
    fn number(&mut self) -> Option<f64> {
        let start = self.at;
        if self.peek()? == b'-' {
            self.at = self.at.checked_add(1)?;
        }
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit()
                || matches!(byte, b'.' | b'e' | b'E' | b'+' | b'-')
            {
                self.at = self.at.saturating_add(1);
            } else {
                break;
            }
        }
        let text = core::str::from_utf8(self.bytes.get(start..self.at)?).ok()?;
        text.parse().ok()
    }

    /// Decodes one array.
    fn list(&mut self, depth: usize) -> Option<Json> {
        if self.bump()? != b'[' {
            return None;
        }
        let mut values = Vec::new();
        self.space();
        if self.peek()? == b']' {
            self.at = self.at.checked_add(1)?;
            return Some(Json::List(values));
        }
        loop {
            values.push(self.value(depth)?);
            self.space();
            match self.bump()? {
                b',' => continue,
                b']' => return Some(Json::List(values)),
                _ => return None,
            }
        }
    }

    /// Decodes one object.
    fn map(&mut self, depth: usize) -> Option<Json> {
        if self.bump()? != b'{' {
            return None;
        }
        let mut fields = Vec::new();
        self.space();
        if self.peek()? == b'}' {
            self.at = self.at.checked_add(1)?;
            return Some(Json::Map(fields));
        }
        loop {
            self.space();
            let name = self.text()?;
            self.space();
            if self.bump()? != b':' {
                return None;
            }
            fields.push((name, self.value(depth)?));
            self.space();
            match self.bump()? {
                b',' => continue,
                b'}' => return Some(Json::Map(fields)),
                _ => return None,
            }
        }
    }
}

/// Writes one string with the escapes the grammar requires.
pub fn write_text(into: &mut String, text: &str) {
    into.push('"');
    for point in text.chars() {
        match point {
            '"' => into.push_str("\\\""),
            '\\' => into.push_str("\\\\"),
            '\n' => into.push_str("\\n"),
            '\r' => into.push_str("\\r"),
            '\t' => into.push_str("\\t"),
            point if u32::from(point) < 0x20 => {
                into.push_str("\\u");
                let value = u32::from(point);
                for shift in [12_u32, 8, 4, 0] {
                    let digit = value.wrapping_shr(shift) & 0xF;
                    into.push(char::from_digit(digit, 16).unwrap_or('0'));
                }
            }
            point => into.push(point),
        }
    }
    into.push('"');
}

/// Writes one whole count.
pub fn write_count(into: &mut String, count: usize) {
    into.push_str(&count.to_string());
}
