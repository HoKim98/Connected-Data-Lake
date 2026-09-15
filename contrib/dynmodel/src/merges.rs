//! Borrowed GPT-2-style `merges.txt` priorities for byte-level BPE.

use crate::{consts::BPE_MERGES_HEADER, token::ByteLevel};
use wasm_direct_core::math::consts::{ONE, ZERO};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Entry<'a> {
    left: &'a str,
    right: &'a str,
    priority: usize,
}

/// Sorted borrowed spellings with original file priorities. Storage can be a
/// const array, a mutable slice, or an owned buffer; the index never allocates.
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

    /// Linear lookup without a heap index. Callers can replace this with a
    /// cached or indexed callback to `bpe::merge` for large workloads.
    pub fn rank(&self, left: &[u8], right: &[u8]) -> Option<usize> {
        self.document
            .lines()
            .skip(wasm_direct_core::math::consts::ONE)
            .position(|line| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_matches_scan_for_all_byte_pairs_and_duplicates() {
        let merges =
            Merges::new("#version: 0.2\nz a\nĠ I\na b\nĠ I\nÿ Ā\n").unwrap();
        let mut storage = [None; 8];
        let index = merges.index(&mut storage[..]).unwrap();
        for left in u8::MIN..=u8::MAX {
            for right in u8::MIN..=u8::MAX {
                assert_eq!(
                    index.rank(&[left], &[right]),
                    merges.rank(&[left], &[right])
                );
            }
        }
        assert_eq!(index.rank(b"", b"a"), None);
        assert_eq!(index.rank(b"a", b"bb"), None);
        drop(index);
        let before = storage;
        assert!(merges.index(&mut storage[..2]).is_none());
        assert_eq!(storage, before);
        let empty = Merges::new("#version: 0.2\n")
            .unwrap()
            .index([None; 0])
            .unwrap();
        assert_eq!(empty.rank(b"a", b"b"), None);
    }

    #[test]
    fn ranks_are_file_order_and_byte_alphabet() {
        let merges =
            Merges::new("#version: 0.2\r\nĠ I\r\na b\r\nĠ I\r\n").unwrap();
        assert_eq!(merges.rank(b" ", b"I"), Some(0));
        assert_eq!(merges.rank(b"a", b"b"), Some(1));
        assert_eq!(merges.rank(b"b", b"a"), None);
        for document in [
            "",
            "#version: 1.0\n",
            "#version: 0.2\na\n",
            "#version: 0.2\na  b\n",
            "#version: 0.2\n a\n",
            "#version: 0.2\na 한\n",
        ] {
            assert!(Merges::new(document).is_none(), "{document}");
        }
    }
}
