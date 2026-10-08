//! Caller-owned Unicode general-category index for tokenizer segmentation.
//!
//! Reads the Unicode Character Database's `DerivedGeneralCategory.txt`.
//! The caller pins the data version to its tokenizer; this index alone
//! classifies, with the exact categories of that data.
//! Format: <https://www.unicode.org/reports/tr44/>.

use crate::{consts::*, pretoken::Class};
use wasm_direct_core::math::consts::{ONE, ZERO};

/// One inclusive scalar range, with a letter or number category.
#[derive(Copy, Clone, Debug)]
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
    /// Classifies in O(log n) over the parsed ranges, allocation-free.
    pub fn classify(&self, value: char) -> Class {
        let code = u32::from(value);
        let ranges = &self.ranges.as_ref()[..self.count];
        let index =
            ranges.partition_point(|range| range.as_ref().unwrap().end < code);
        if let Some(range) = ranges.get(index).and_then(Option::as_ref)
            && range.start <= code
        {
            return range.class;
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

    /// The number of category ranges.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether the index holds zero ranges.
    pub fn is_empty(&self) -> bool {
        self.count == ZERO
    }
}

impl<B: AsRef<[Option<Range>]> + AsMut<[Option<Range>]>> Categories<B> {
    /// Parses letter and number ranges and stops on overlap, inverted or
    /// out-of-range bounds and a short capacity. Storage is reset first and may
    /// retain a parsed prefix on failure. Other category records are
    /// ignored.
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
