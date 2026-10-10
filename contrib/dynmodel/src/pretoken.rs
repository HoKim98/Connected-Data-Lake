//! Allocation-free Qwen3 text segmentation before byte-level BPE.
//!
//! Character properties are supplied by the caller so their Unicode version
//! matches the tokenizer. Unicode `Letter` is narrower than Rust's
//! `char::is_alphabetic`, which also admits some combining marks. Added
//! special tokens leave the text before it reaches this segmenter.

use wasm_direct_core::math::consts::{ONE, ZERO};

use crate::consts::QWEN_APOSTROPHE_SUFFIXES;

/// Disjoint properties used by the model's split expression.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Class {
    /// General categories Lu, Ll, Lt, Lm and Lo.
    Letter,
    /// General categories Nd, Nl and No.
    Number,
    /// The tokenizer regular expression engine's whitespace property.
    Whitespace,
    /// Every other character.
    Other,
}

/// Borrowed pieces in original byte order. This implements the ordered
/// alternatives in Qwen3's split expression through character classes on the
/// stack.
/// The property callback must return stable classifications, and classify
/// ASCII spaces, carriage returns and line feeds as whitespace.
pub struct Pieces<'a, C> {
    remaining: &'a str,
    classify: C,
}

impl<'a, C: Fn(char) -> Class> Pieces<'a, C> {
    /// Segments `text` with the caller's character classifier.
    pub fn new(text: &'a str, classify: C) -> Self {
        Self {
            remaining: text,
            classify,
        }
    }

    /// Measures the bytes of the leading run of `text` that `predicate`
    /// accepts.
    fn prefix(&self, text: &str, predicate: impl Fn(char) -> bool) -> usize {
        text.chars()
            .take_while(|&value| predicate(value))
            .map(char::len_utf8)
            .sum()
    }

    /// Measures the next piece, in the order of Qwen3's split alternatives.
    fn length(&self) -> Option<usize> {
        let text = self.remaining;
        let first = text.chars().next()?;
        for suffix in QWEN_APOSTROPHE_SUFFIXES {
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
        // An optional prefix outside the letter and number classes belongs to
        // the next word.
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
            if spaces < text.len()
                && let Some((at, _)) = text[..spaces].char_indices().next_back()
                && at != ZERO
            {
                return Some(at);
            }
            return Some(spaces);
        }
        // Also guarantees progress if a caller supplies inconsistent newline
        // properties; matching IDs rest on the classifier's guarantees.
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
