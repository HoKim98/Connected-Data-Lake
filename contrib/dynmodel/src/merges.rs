//! Borrowed GPT-2-style `merges.txt` priorities for byte-level BPE.

use crate::{consts::BPE_MERGES_HEADER, token::ByteLevel};
use wasm_direct_core::math::consts::{ONE, ZERO};

/// One merge pair with its file priority.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry<'a> {
    left: &'a str,
    right: &'a str,
    priority: usize,
}

/// Sorted borrowed spellings with original file priorities. Storage can be a
/// const array, a mutable slice, or an owned buffer; the index stays
/// allocation-free.
pub struct Index<'a, B> {
    entries: B,
    count: usize,
    lifetime: core::marker::PhantomData<&'a str>,
}

impl<'a, B: AsRef<[Option<Entry<'a>>]>> Index<'a, B> {
    /// O(log n) spelling comparisons, preserving the first duplicate priority.
    pub fn rank(&self, left: &[u8], right: &[u8]) -> Option<usize> {
        let entries = &self.entries.as_ref()[..self.count];
        let compare = |entry: &Option<Entry<'a>>| {
            let entry = entry.as_ref().unwrap();
            entry
                .left
                .chars()
                .cmp(left.iter().copied().map(ByteLevel::encode))
                .then_with(|| {
                    entry
                        .right
                        .chars()
                        .cmp(right.iter().copied().map(ByteLevel::encode))
                })
        };
        let index = entries.partition_point(|entry| compare(entry).is_lt());
        let entry = entries.get(index)?;
        compare(entry)
            .is_eq()
            .then(|| entry.as_ref().unwrap().priority)
    }
}

/// A checked `merges.txt` document, borrowed.
pub struct Merges<'a> {
    document: &'a str,
}

impl<'a> Merges<'a> {
    /// Builds a reusable index. Capacity failure preserves storage; successful
    /// construction clears unused slots. Spellings remain borrowed from text.
    pub fn index<B: AsRef<[Option<Entry<'a>>]> + AsMut<[Option<Entry<'a>>]>>(
        &self,
        mut storage: B,
    ) -> Option<Index<'a, B>> {
        let count = self.document.lines().skip(ONE).count();
        if count > storage.as_ref().len() {
            return None;
        }
        storage.as_mut().fill(None);
        for (priority, line) in self.document.lines().skip(ONE).enumerate() {
            let (left, right) = line.split_once(' ')?;
            storage.as_mut()[priority] = Some(Entry {
                left,
                right,
                priority,
            });
        }
        storage.as_mut()[ZERO..count].sort_unstable();
        Some(Index {
            entries: storage,
            count,
            lifetime: core::marker::PhantomData,
        })
    }

    /// Checks the version and two nonempty alphabet spellings per line.
    /// Repeated pairs retain their first priority. CRLF and LF are accepted.
    pub fn new(document: &'a str) -> Option<Self> {
        let mut lines = document.lines();
        if lines.next()? != BPE_MERGES_HEADER {
            return None;
        }
        for line in lines {
            let (left, right) = line.split_once(' ')?;
            if left.is_empty()
                || right.is_empty()
                || left
                    .chars()
                    .chain(right.chars())
                    .any(|c| ByteLevel::decode(c).is_none())
            {
                return None;
            }
        }
        Some(Self { document })
    }

    /// Linear lookup over the document. Large workloads hand `bpe::merge` a
    /// cached or indexed callback instead.
    pub fn rank(&self, left: &[u8], right: &[u8]) -> Option<usize> {
        self.document.lines().skip(ONE).position(|line| {
            let Some((first, second)) = line.split_once(' ') else {
                return false;
            };
            first
                .chars()
                .eq(left.iter().copied().map(ByteLevel::encode))
                && second
                    .chars()
                    .eq(right.iter().copied().map(ByteLevel::encode))
        })
    }
}
