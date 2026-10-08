//! Borrowed, non-recursive JSON tokens for checkpoint and inference documents.

use core::cmp::Ordering;

use wasm_direct_core::math::consts::{ONE, U32_ZERO, ZERO};

use crate::consts::*;

/// One JSON string token, borrowed with its escapes.
#[derive(Copy, Clone, Debug)]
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

/// Reads a nonempty run of ASCII decimal digits, and stops on any other byte
/// and on an overflow.
pub(crate) fn decimal(digits: &str) -> Option<usize> {
    if digits.is_empty() {
        return None;
    }
    digits.bytes().try_fold(ZERO, |value, byte| {
        value
            .checked_mul(JSON_DECIMAL_RADIX)?
            .checked_add(usize::from(
                byte.is_ascii_digit().then(|| byte - b'0')?,
            ))
    })
}

/// Reads the four hexadecimal digits of one `\u` escape.
fn hex(chars: &mut core::str::Chars<'_>) -> Option<u32> {
    let mut value = U32_ZERO;
    for _ in ZERO..JSON_HEX_DIGITS {
        value = value
            .checked_mul(JSON_HEX_RADIX)?
            .checked_add(chars.next()?.to_digit(JSON_HEX_RADIX)?)?;
    }
    Some(value)
}

/// Reads one string character, resolving its escape.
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
    /// The decoded characters, with escapes resolved.
    pub fn chars(&self) -> impl Iterator<Item = char> + '_ {
        let mut chars = self.raw.chars();
        core::iter::from_fn(move || character(&mut chars))
    }

    /// Whether the decoded text equals `value`.
    pub fn is(&self, value: &str) -> bool {
        if self.escaped {
            self.chars().eq(value.chars())
        } else {
            self.raw == value
        }
    }
}

/// A forward reader over the remaining JSON text.
pub struct Cursor<'a> {
    remaining: &'a str,
}

impl<'a> Cursor<'a> {
    /// Starts reading at the beginning of `value`.
    pub fn new(value: &'a str) -> Self {
        Self { remaining: value }
    }

    /// Skips JSON whitespace.
    fn whitespace(&mut self) {
        let end = self
            .remaining
            .as_bytes()
            .iter()
            .position(|byte| !matches!(byte, b' ' | b'\r' | b'\n' | b'\t'))
            .unwrap_or(self.remaining.len());
        self.remaining = &self.remaining[end..];
    }

    /// Consumes `byte` after whitespace when it comes next.
    pub fn take(&mut self, byte: char) -> bool {
        self.whitespace();
        if let Some(tail) = self.remaining.strip_prefix(byte) {
            self.remaining = tail;
            true
        } else {
            false
        }
    }

    /// Consumes `byte` after whitespace, or fails.
    pub fn require(&mut self, byte: char) -> Option<()> {
        self.take(byte).then_some(())
    }

    /// Whether only whitespace remains.
    pub fn done(&mut self) -> bool {
        self.whitespace();
        self.remaining.is_empty()
    }

    /// Reads one string token, borrowed with its escapes.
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

    /// Reads one JSON object, handing `entry` each key with the cursor on its
    /// value.
    pub fn object(
        &mut self,
        mut entry: impl FnMut(&mut Self, Text<'a>) -> Option<()>,
    ) -> Option<()> {
        self.sequence('{', '}', |cursor| {
            let key = cursor.text()?;
            cursor.require(':')?;
            entry(cursor, key)
        })
    }

    /// Reads one JSON array, handing `item` the cursor on each element.
    pub fn array(
        &mut self,
        item: impl FnMut(&mut Self) -> Option<()>,
    ) -> Option<()> {
        self.sequence('[', ']', item)
    }

    /// Reads `open`, the comma-separated elements `item` reads, and `close`.
    fn sequence(
        &mut self,
        open: char,
        close: char,
        mut item: impl FnMut(&mut Self) -> Option<()>,
    ) -> Option<()> {
        self.require(open)?;
        if self.take(close) {
            return Some(());
        }
        loop {
            item(self)?;
            if self.take(close) {
                return Some(());
            }
            self.require(',')?;
        }
    }

    /// Reads one unsigned decimal integer in canonical form.
    pub fn integer(&mut self) -> Option<usize> {
        self.whitespace();
        let count = self
            .remaining
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let (digits, tail) = self.remaining.split_at_checked(count)?;
        if count > ONE && digits.starts_with('0') {
            return None;
        }
        let value = decimal(digits)?;
        self.remaining = tail;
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
