//! Reversible byte-level BPE alphabet operations.
//!
//! These convert vocabulary pieces, not token IDs or BPE merges. Concatenate
//! decoded bytes before interpreting UTF-8: a piece may end within a character.
//! Added special tokens need their tokenizer-defined handling separately.

use crate::consts::{TOKEN_BYTE_COUNT, TOKEN_DIRECT_RANGES};
use wasm_direct_core::math::consts::ONE;

/// Stateless byte-level vocabulary alphabet used by GPT-2-style tokenizers.
#[derive(Clone, Copy, Debug, Default)]
pub struct ByteLevel;

impl ByteLevel {
    fn direct(code: u32) -> bool {
        TOKEN_DIRECT_RANGES
            .iter()
            .any(|&(start, end)| (start..=end).contains(&code))
    }

    /// Recovers one byte; characters outside the alphabet are rejected.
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
            first = end + ONE as u32;
        }
        first
            .checked_add(index)
            .and_then(|byte| u8::try_from(byte).ok())
    }

    /// Decodes into caller storage. Invalid pieces or insufficient capacity
    /// leave the entire output unchanged. Returns the initialized prefix.
    pub fn decode_into<'a>(
        piece: &str,
        output: &'a mut [u8],
    ) -> Option<&'a mut [u8]> {
        let count = piece.chars().count();
        if count > output.len()
            || piece.chars().any(|c| Self::decode(c).is_none())
        {
            return None;
        }
        let output = output.get_mut(..count)?;
        for (byte, character) in output.iter_mut().zip(piece.chars()) {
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
            preceding -= code.min(end + ONE as u32).saturating_sub(start);
        }
        // At most 256 additional characters, all below the surrogate range.
        char::from_u32(TOKEN_BYTE_COUNT + preceding).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alphabet_is_bijective_and_rejects_every_other_character() {
        let mut extended = TOKEN_BYTE_COUNT;
        let alphabet = core::array::from_fn::<_, 256, _>(|byte| {
            let code = byte as u32;
            let expected = if TOKEN_DIRECT_RANGES
                .iter()
                .any(|&(start, end)| (start..=end).contains(&code))
            {
                char::from(byte as u8)
            } else {
                let character = char::from_u32(extended).unwrap();
                extended += ONE as u32;
                character
            };
            assert_eq!(ByteLevel::encode(byte as u8), expected);
            expected
        });
        for (byte, &character) in alphabet.iter().enumerate() {
            assert_eq!(ByteLevel::decode(character), Some(byte as u8));
            assert!(!alphabet[..byte].contains(&character));
        }
        for code in 0..=0x10ffff {
            if let Some(character) = char::from_u32(code) {
                assert_eq!(
                    ByteLevel::decode(character).is_some(),
                    alphabet.contains(&character)
                );
            }
        }
    }

    #[test]
    fn pieces_preserve_split_utf8_and_fail_atomically() {
        let mut output = [0; 8];
        assert_eq!(
            ByteLevel::decode_into("ĠIĊ", &mut output).unwrap(),
            b" I\n"
        );
        let korean = "한".as_bytes();
        for &byte in korean {
            let mut encoded = [0; 4];
            let piece = ByteLevel::encode(byte).encode_utf8(&mut encoded);
            assert_eq!(
                ByteLevel::decode_into(piece, &mut output).unwrap(),
                &[byte]
            );
        }
        output.fill(7);
        assert!(ByteLevel::decode_into("valid한", &mut output).is_none());
        assert_eq!(output, [7; 8]);
        assert!(ByteLevel::decode_into("too long!", &mut output).is_none());
        assert_eq!(output, [7; 8]);
        assert_eq!(ByteLevel::decode_into("", &mut output).unwrap(), &[]);
    }
}
