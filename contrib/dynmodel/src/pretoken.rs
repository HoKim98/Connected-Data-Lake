//! Allocation-free Qwen3 text segmentation before byte-level BPE.
//!
//! Character properties are supplied by the caller so their Unicode version
//! can match the tokenizer. In particular, Unicode `Letter` is not Rust's
//! `char::is_alphabetic`: the latter also includes some combining marks.
//! Added special tokens must be separated before passing ordinary text here.

use crate::consts::QWEN_CONTRACTIONS;
use wasm_direct_core::math::consts::{ONE, ZERO};

/// Disjoint properties used by the model's split expression.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// General categories Lu, Ll, Lt, Lm and Lo.
    Letter,
    /// General categories Nd, Nl and No.
    Number,
    /// The tokenizer regular expression engine's whitespace property.
    Whitespace,
    Other,
}

/// Borrowed pieces in original byte order. This implements the ordered
/// alternatives in Qwen3's split expression without a regex engine or heap.
/// The property callback must return stable classifications, and classify
/// ASCII spaces, carriage returns and line feeds as whitespace.
pub struct Pieces<'a, C> {
    remaining: &'a str,
    classify: C,
}

impl<'a, C: Fn(char) -> Class> Pieces<'a, C> {
    pub fn new(text: &'a str, classify: C) -> Self {
        Self {
            remaining: text,
            classify,
        }
    }

    fn prefix(&self, text: &str, predicate: impl Fn(char) -> bool) -> usize {
        text.chars()
            .take_while(|&value| predicate(value))
            .map(char::len_utf8)
            .sum()
    }

    fn length(&self) -> Option<usize> {
        let text = self.remaining;
        let first = text.chars().next()?;
        for suffix in QWEN_CONTRACTIONS {
            if text
                .get(..suffix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(suffix))
            {
                return Some(suffix.len());
            }
        }
        let letter = |value| (self.classify)(value) == Class::Letter;
        let number = |value| (self.classify)(value) == Class::Number;
        let whitespace = |value| (self.classify)(value) == Class::Whitespace;
        let newline = |value| matches!(value, '\r' | '\n');
        // An optional non-letter/non-number prefix belongs to the next word.
        let prefix = if !newline(first) && !letter(first) && !number(first) {
            first.len_utf8()
        } else {
            ZERO
        };
        let letters = self.prefix(&text[prefix..], letter);
        if letters != ZERO {
            return Some(prefix + letters);
        }
        if number(first) {
            return Some(first.len_utf8());
        }
        let prefix = if first == ' ' { ONE } else { ZERO };
        let symbols = self.prefix(&text[prefix..], |value| {
            !whitespace(value) && !letter(value) && !number(value)
        });
        if symbols != ZERO {
            let end = prefix + symbols;
            return Some(end + self.prefix(&text[end..], newline));
        }
        let spaces = self.prefix(text, whitespace);
        if spaces != ZERO {
            // Greedy whitespace backtracks to the last newline first.
            if let Some((at, value)) = text[..spaces]
                .char_indices()
                .rev()
                .find(|&(_, value)| newline(value))
            {
                return Some(at + value.len_utf8());
            }
            // Before non-whitespace, the negative lookahead leaves the final
            // whitespace character for the following alternative or word.
            if spaces < text.len() {
                if let Some((at, _)) = text[..spaces].char_indices().next_back()
                {
                    if at != ZERO {
                        return Some(at);
                    }
                }
            }
            return Some(spaces);
        }
        // Also guarantees progress if a caller supplies inconsistent newline
        // properties; the classifier contract is required for matching IDs.
        Some(first.len_utf8())
    }
}

impl<'a, C: Fn(char) -> Class> Iterator for Pieces<'a, C> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let end = self.length()?;
        let (piece, remaining) = self.remaining.split_at(end);
        self.remaining = remaining;
        Some(piece)
    }
}

impl<C: Fn(char) -> Class> core::iter::FusedIterator for Pieces<'_, C> {}

#[cfg(test)]
mod tests {
    use super::*;

    // Deliberately explicit fixture properties, not an approximate Unicode
    // implementation exposed to callers.
    fn classify(value: char) -> Class {
        match value {
            'a'..='z' | 'A'..='Z' | '한' | '글' | '中' | '文' | 'ſ' => {
                Class::Letter
            }
            '0'..='9' | '²' | 'Ⅲ' => Class::Number,
            ' ' | '\t' | '\r' | '\n' | '\u{a0}' => Class::Whitespace,
            _ => Class::Other,
        }
    }

    fn check(text: &str, expected: &[&str]) {
        assert!(Pieces::new(text, classify).eq(expected.iter().copied()));
        let mut pieces = Pieces::new(text, classify);
        let mut offset = ZERO;
        for piece in pieces.by_ref() {
            assert!(!piece.is_empty());
            assert_eq!(piece.as_ptr(), text[offset..].as_ptr());
            offset += piece.len();
        }
        assert_eq!(offset, text.len());
        assert_eq!(pieces.next(), None);
        assert_eq!(pieces.next(), None);
    }

    #[test]
    fn words_contractions_numbers_and_unicode_boundaries() {
        check(
            "I'm WE'RE can't 123²Ⅲ 한글中文!",
            &[
                "I",
                "'m",
                " WE",
                "'RE",
                " can",
                "'t",
                " ",
                "1",
                "2",
                "3",
                "²",
                "Ⅲ",
                " 한글中文",
                "!",
            ],
        );
        check("a\u{301}b🙂中文", &["a", "\u{301}b", "🙂中文"]);
        check("a'ſ", &["a", "'ſ"]);
    }

    #[test]
    fn whitespace_backtracking_newlines_and_punctuation() {
        check("", &[]);
        check("  hello\t world  ", &[" ", " hello", "\t", " world", "  "]);
        check("a \r\n  b", &["a", " \r\n", " ", " b"]);
        check(" !!\r\n\n x", &[" !!\r\n\n", " x"]);
        check("\u{a0}中\t\t!", &["\u{a0}中", "\t", "\t", "!"]);
    }
}
