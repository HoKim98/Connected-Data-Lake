//! The non-recursive JSON tokens required by checkpoint tensor headers.

use crate::consts::*;
use wasm_direct_core::math::consts::{ONE, ZERO};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Text<'a>(&'a str);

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
    pub(crate) fn chars(&self) -> impl Iterator<Item = char> + '_ {
        let mut chars = self.0.chars();
        core::iter::from_fn(move || character(&mut chars))
    }

    pub(crate) fn is(&self, value: &str) -> bool {
        self.chars().eq(value.chars())
    }

    pub(crate) fn same(&self, value: &Self) -> bool {
        self.chars().eq(value.chars())
    }
}

pub(crate) struct Cursor<'a> {
    remaining: &'a str,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(value: &'a str) -> Self {
        Self { remaining: value }
    }

    fn whitespace(&mut self) {
        self.remaining =
            self.remaining.trim_start_matches([' ', '\r', '\n', '\t']);
    }

    pub(crate) fn take(&mut self, byte: char) -> bool {
        self.whitespace();
        if let Some(tail) = self.remaining.strip_prefix(byte) {
            self.remaining = tail;
            true
        } else {
            false
        }
    }

    pub(crate) fn require(&mut self, byte: char) -> Option<()> {
        self.take(byte).then_some(())
    }

    pub(crate) fn done(&mut self) -> bool {
        self.whitespace();
        self.remaining.is_empty()
    }

    pub(crate) fn text(&mut self) -> Option<Text<'a>> {
        self.require('"')?;
        let original = self.remaining;
        let mut escaped = false;
        for (index, value) in original.char_indices() {
            if !escaped && value == '"' {
                let raw = original.get(..index)?;
                let mut chars = raw.chars();
                while !chars.as_str().is_empty() {
                    character(&mut chars)?;
                }
                self.remaining = original.get(index.checked_add(ONE)?..)?;
                return Some(Text(raw));
            }
            if escaped {
                escaped = false;
            } else if value == '\\' {
                escaped = true;
            }
        }
        None
    }

    pub(crate) fn integer(&mut self) -> Option<usize> {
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
}
