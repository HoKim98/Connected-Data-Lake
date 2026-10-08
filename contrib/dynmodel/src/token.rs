//! Reversible byte-level BPE alphabet operations.
//!
//! These convert vocabulary pieces; token IDs and BPE merges live in
//! `vocabulary` and `merges`. Concatenate
//! decoded bytes before interpreting UTF-8: a piece may end within a character.
//! Added special tokens need their tokenizer-defined handling separately.

use crate::consts::{TOKEN_BYTE_COUNT, TOKEN_DIRECT_RANGES, TOKEN_STEP};
use wasm_direct_core::math::consts::{ONE, ZERO};

/// Stateless byte-level vocabulary alphabet used by GPT-2-style tokenizers.
#[derive(Copy, Clone, Debug, Default)]
pub struct ByteLevel;

impl ByteLevel {
    fn direct(code: u32) -> bool {
        TOKEN_DIRECT_RANGES
            .iter()
            .any(|&(start, end)| (start..=end).contains(&code))
    }

    /// Recovers one byte, and answers `None` for a character outside the
    /// alphabet.
    pub fn decode(character: char) -> Option<u8> {
        let code = u32::from(character);
        if Self::direct(code) {
            return u8::try_from(code).ok();
        }
        let mut index = code.checked_sub(TOKEN_BYTE_COUNT)?;
        let mut first = u32::MIN;
        for &(start, end) in &TOKEN_DIRECT_RANGES {
            let gap = start - first;
            if index < gap {
                return u8::try_from(first + index).ok();
            }
            index -= gap;
            first = end + TOKEN_STEP;
        }
        first
            .checked_add(index)
            .and_then(|byte| u8::try_from(byte).ok())
    }

    /// Decodes into caller storage and returns the initialized prefix. A
    /// piece outside the alphabet or beyond the capacity keeps the whole
    /// output intact.
    pub fn decode_into<'a>(
        piece: &str,
        output: &'a mut [u8],
    ) -> Option<&'a mut [u8]> {
        Self::decode_chars(|| piece.chars(), output)
    }

    /// Decodes the characters `chars` yields into caller storage: one pass
    /// counts and checks them, a second pass writes them.
    pub(crate) fn decode_chars<I: Iterator<Item = char>>(
        chars: impl Fn() -> I,
        output: &mut [u8],
    ) -> Option<&mut [u8]> {
        let mut count = ZERO;
        for character in chars() {
            Self::decode(character)?;
            count += ONE;
        }
        let output = output.get_mut(..count)?;
        for (byte, character) in output.iter_mut().zip(chars()) {
            *byte = Self::decode(character)?;
        }
        Some(output)
    }

    /// Maps every possible byte to one reversible Unicode alphabet character.
    pub fn encode(byte: u8) -> char {
        let code = u32::from(byte);
        if Self::direct(code) {
            return char::from(byte);
        }
        let mut preceding = code;
        for &(start, end) in &TOKEN_DIRECT_RANGES {
            preceding -= code.min(end + TOKEN_STEP).saturating_sub(start);
        }
        // At most 256 additional characters, all below the surrogate range.
        char::from_u32(TOKEN_BYTE_COUNT + preceding).unwrap()
    }
}
