//! Borrowed, non-recursive JSON tokens for checkpoint and inference documents.

use crate::consts::*;
use core::cmp::Ordering;
use wasm_direct_core::math::consts::{ONE, ZERO};

#[derive(Clone, Copy, Debug)]
pub struct Text<'a> {
    raw: &'a str,
    escaped: bool,
}

impl Eq for Text<'_> {}

impl Ord for Text<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        if !self.escaped && !other.escaped {
            // UTF-8 byte order preserves Unicode scalar order.
            self.raw.cmp(other.raw)
        } else {
            self.chars().cmp(other.chars())
        }
    }
}

impl PartialEq for Text<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl PartialOrd for Text<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn hex(chars: &mut core::str::Chars<'_>) -> Option<u32> {
    let mut value = u32::try_from(ZERO).ok()?;
    for _ in ZERO..JSON_HEX_DIGITS {
        value = value
            .checked_mul(JSON_HEX_RADIX)?
            .checked_add(chars.next()?.to_digit(JSON_HEX_RADIX)?)?;
    }
    Some(value)
}

fn character(chars: &mut core::str::Chars<'_>) -> Option<char> {
    let value = chars.next()?;
    if value < JSON_CONTROL_LIMIT {
        return None;
    }
    if value != '\\' {
        return Some(value);
    }
    Some(match chars.next()? {
        '"' => '"',
        '\\' => '\\',
        '/' => '/',
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'u' => {
            let mut code = hex(chars)?;
            if (SURROGATE_HIGH_START..=SURROGATE_HIGH_END).contains(&code) {
                if chars.next()? != '\\' || chars.next()? != 'u' {
                    return None;
                }
                let low = hex(chars)?;
                if !(SURROGATE_LOW_START..=SURROGATE_LOW_END).contains(&low) {
                    return None;
                }
                code = SURROGATE_BASE
                    + ((code - SURROGATE_HIGH_START) << SURROGATE_SHIFT)
                    + low
                    - SURROGATE_LOW_START;
            }
            char::from_u32(code)?
        }
        _ => return None,
    })
}

impl Text<'_> {
    pub fn chars(&self) -> impl Iterator<Item = char> + '_ {
        let mut chars = self.raw.chars();
        core::iter::from_fn(move || character(&mut chars))
    }

    pub fn is(&self, value: &str) -> bool {
        if self.escaped {
            self.chars().eq(value.chars())
        } else {
            self.raw == value
        }
    }

    pub(crate) fn same(&self, value: &Self) -> bool {
        self == value
    }
}

pub struct Cursor<'a> {
    remaining: &'a str,
}

impl<'a> Cursor<'a> {
    pub fn new(value: &'a str) -> Self {
        Self { remaining: value }
    }

    fn whitespace(&mut self) {
        let end = self
            .remaining
            .as_bytes()
            .iter()
            .position(|byte| !matches!(byte, b' ' | b'\r' | b'\n' | b'\t'))
            .unwrap_or(self.remaining.len());
        self.remaining = &self.remaining[end..];
    }

    pub fn take(&mut self, byte: char) -> bool {
        self.whitespace();
        if let Some(tail) = self.remaining.strip_prefix(byte) {
            self.remaining = tail;
            true
        } else {
            false
        }
    }

    pub fn require(&mut self, byte: char) -> Option<()> {
        self.take(byte).then_some(())
    }

    pub fn done(&mut self) -> bool {
        self.whitespace();
        self.remaining.is_empty()
    }

    pub fn text(&mut self) -> Option<Text<'a>> {
        self.require('"')?;
        let original = self.remaining;
        let mut escaped = false;
        let mut has_escape = false;
        for (index, value) in original.char_indices() {
            if !escaped && value == '"' {
                let raw = original.get(..index)?;
                let mut chars = raw.chars();
                while !chars.as_str().is_empty() {
                    character(&mut chars)?;
                }
                self.remaining = original.get(index.checked_add(ONE)?..)?;
                return Some(Text {
                    raw,
                    escaped: has_escape,
                });
            }
            if escaped {
                escaped = false;
            } else if value == '\\' {
                escaped = true;
                has_escape = true;
            }
        }
        None
    }

    pub fn integer(&mut self) -> Option<usize> {
        self.whitespace();
        let original = self.remaining;
        let mut count = ZERO;
        let mut value = ZERO;
        for byte in original.bytes().take_while(u8::is_ascii_digit) {
            value = value
                .checked_mul(JSON_DECIMAL_RADIX)?
                .checked_add(usize::from(byte - b'0'))?;
            count = count.checked_add(ONE)?;
        }
        if count == ZERO || (count > ONE && original.starts_with('0')) {
            return None;
        }
        self.remaining = original.get(count..)?;
        Some(value)
    }

    /// Consumes an exact JSON keyword at a token boundary.
    pub fn literal(&mut self, value: &str) -> bool {
        self.whitespace();
        let Some(tail) = self.remaining.strip_prefix(value) else {
            return false;
        };
        if tail.chars().next().is_some_and(|value| {
            !matches!(value, ' ' | '\r' | '\n' | '\t' | ',' | ']' | '}')
        }) {
            return false;
        }
        self.remaining = tail;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::Cursor;

    #[test]
    fn text_order_uses_decoded_unicode_scalars() {
        let spellings = [
            (r#""""#, ""),
            (r#""a""#, "a"),
            (r#""aa""#, "aa"),
            (r#""\u0061""#, "a"),
            (r#""\u0061a""#, "aa"),
            (r#""\n""#, "\n"),
            (r#""\u000a""#, "\n"),
            (r#""\\""#, "\\"),
            (r#""\"""#, "\""),
            (r#""/""#, "/"),
            (r#""\/""#, "/"),
            (r#""Ġ""#, "Ġ"),
            (r#""\u0120""#, "Ġ"),
            (r#""한""#, "한"),
            (r#""\ud55c""#, "한"),
            (r#""😀""#, "😀"),
            (r#""\ud83d\ude00""#, "😀"),
            (r#""\uffff""#, "\u{ffff}"),
            (r#""\ud800\udc00""#, "\u{10000}"),
        ];
        for (left, decoded_left) in spellings {
            let left = Cursor::new(left).text().unwrap();
            for (right, decoded_right) in spellings {
                let right = Cursor::new(right).text().unwrap();
                let order = decoded_left.chars().cmp(decoded_right.chars());
                assert_eq!(left.cmp(&right), order);
                assert_eq!(left.partial_cmp(&right), Some(order));
                assert_eq!(left == right, order.is_eq());
                assert_eq!(left.is(decoded_right), order.is_eq());
                assert_eq!(left.same(&right), order.is_eq());
            }
        }
    }

    #[test]
    fn whitespace_consumes_only_the_json_prefix() {
        for prefix in ["", " ", "\r\n", "\t", " \r\n\t "] {
            let mut cursor = Cursor::new(prefix);
            cursor.whitespace();
            assert_eq!(cursor.remaining, "");
        }
        for input in ["한 글", "\u{a0} ", "\u{2003}\t", "\u{b}"] {
            let mut cursor = Cursor::new(input);
            cursor.whitespace();
            assert_eq!(cursor.remaining, input);
        }
        let mut cursor = Cursor::new(" \r\n\t\"한 글\" \t");
        assert!(cursor.text().unwrap().is("한 글"));
        assert!(cursor.done());
    }
}
