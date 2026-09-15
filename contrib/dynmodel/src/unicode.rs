//! Caller-owned Unicode general-category index for tokenizer segmentation.
//!
//! Reads the Unicode Character Database's `DerivedGeneralCategory.txt`.
//! The caller pins the data version to its tokenizer; no platform Unicode
//! library or approximate alphabetic predicate participates in classification.
//! Format: <https://www.unicode.org/reports/tr44/>.

use crate::{consts::*, pretoken::Class};
use wasm_direct_core::math::consts::{ONE, ZERO};

/// One inclusive scalar range, with a letter or number category.
#[derive(Clone, Copy, Debug)]
pub struct Range {
    start: u32,
    end: u32,
    class: Class,
}

/// Sorted ranges in a const array, runtime slice or caller-owned buffer.
pub struct Categories<B> {
    ranges: B,
    count: usize,
}

impl<B: AsRef<[Option<Range>]>> Categories<B> {
    /// Classifies in O(log n), without allocating or consulting source text.
    pub fn classify(&self, value: char) -> Class {
        let code = u32::from(value);
        let ranges = &self.ranges.as_ref()[..self.count];
        let index =
            ranges.partition_point(|range| range.as_ref().unwrap().end < code);
        if let Some(range) = ranges.get(index).and_then(Option::as_ref) {
            if range.start <= code {
                return range.class;
            }
        }
        if UNICODE_WHITE_SPACE
            .iter()
            .any(|&(start, end)| (start..=end).contains(&code))
        {
            Class::Whitespace
        } else {
            Class::Other
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == ZERO
    }
}

impl<B: AsRef<[Option<Range>]> + AsMut<[Option<Range>]>> Categories<B> {
    /// Parses letter and number ranges and rejects overlap, invalid bounds
    /// and insufficient capacity. Storage is reset first and may retain a
    /// parsed prefix on failure. Other category records are ignored.
    pub fn new(document: &str, mut ranges: B) -> Option<Self> {
        ranges.as_mut().fill(None);
        let mut count = ZERO;
        for line in document.lines() {
            let line = line.split('#').next()?.trim();
            if line.is_empty() {
                continue;
            }
            let (bounds, category) = line.split_once(';')?;
            let category = category.trim();
            let class = if UNICODE_LETTER_CATEGORIES.contains(&category) {
                Class::Letter
            } else if UNICODE_NUMBER_CATEGORIES.contains(&category) {
                Class::Number
            } else {
                continue;
            };
            let bounds = bounds.trim();
            let (start, end) =
                bounds.split_once("..").unwrap_or((bounds, bounds));
            let start = u32::from_str_radix(start, JSON_HEX_RADIX).ok()?;
            let end = u32::from_str_radix(end, JSON_HEX_RADIX).ok()?;
            if start > end || end > UNICODE_MAX {
                return None;
            }
            *ranges.as_mut().get_mut(count)? =
                Some(Range { start, end, class });
            count += ONE;
        }
        if count == ZERO {
            return None;
        }
        let initialized = &mut ranges.as_mut()[..count];
        initialized.sort_unstable_by_key(|range| range.as_ref().unwrap().start);
        if initialized.windows(ONE + ONE).any(|pair| {
            pair[ZERO].as_ref().unwrap().end
                >= pair[ONE].as_ref().unwrap().start
        }) {
            return None;
        }
        Some(Self { ranges, count })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_are_exact_and_independent_of_input_order() {
        let data = "2160..2182 ; Nl # Roman numerals\n0300..036F ; Mn\n0061..007A ; Ll\n0030..0039 ; Nd\n00B2 ; No\n4E00..9FFF ; Lo\nAC00..D7A3 ; Lo";
        let categories = Categories::new(data, [None; 8]).unwrap();
        assert_eq!(categories.len(), 6);
        for value in ['a', '中', '한'] {
            assert_eq!(categories.classify(value), Class::Letter);
        }
        for value in ['2', '²', 'Ⅲ'] {
            assert_eq!(categories.classify(value), Class::Number);
        }
        for value in [' ', '\n', '\u{85}', '\u{3000}'] {
            assert_eq!(categories.classify(value), Class::Whitespace);
        }
        for value in ['\u{345}', '🙂', '\u{200b}'] {
            assert_eq!(categories.classify(value), Class::Other);
        }
        assert!(
            crate::pretoken::Pieces::new("a\u{345}한²", |value| categories
                .classify(value))
            .eq(["a", "\u{345}한", "²"])
        );
    }

    #[test]
    fn malformed_overlapping_and_oversized_indexes_are_rejected() {
        for document in [
            "",
            "0061; Ll\n0061; Lo",
            "0061..007a; Ll\n0070..0080; Lo",
            "007a..0061; Ll",
            "110000; Lo",
            "xxxx; Nd",
            "0061 Ll",
        ] {
            assert!(Categories::new(document, [None; 8]).is_none());
        }
        assert!(Categories::new("0061; Ll", [None; 0]).is_none());
        let mut storage = [None; 1];
        assert!(Categories::new("0061; Ll", &mut storage[..]).is_some());
    }
}
