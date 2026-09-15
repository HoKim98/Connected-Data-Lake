//! Borrowed byte-level `vocab.json` lookup with caller-owned index storage.

use crate::{
    json::{Cursor, Text},
    token::ByteLevel,
};
use wasm_direct_core::math::consts::{ONE, ZERO};

/// One JSON-escaped vocabulary spelling, borrowed from the source document.
#[derive(Clone, Copy, Debug)]
pub struct Piece<'a>(Text<'a>);

/// A borrowed spelling and its original vocabulary ID.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    piece: Piece<'a>,
    id: usize,
}

/// Reverse vocabulary index in caller-owned storage, sorted by decoded JSON
/// spelling. It borrows the document, independently of the source vocabulary.
pub struct Index<'a, B> {
    entries: B,
    count: usize,
    lifetime: core::marker::PhantomData<&'a str>,
}

impl<'a, B: AsRef<[Option<Entry<'a>>]>> Index<'a, B> {
    /// Finds the lowest matching ID in O(log n) spelling comparisons.
    pub fn find(&self, bytes: &[u8]) -> Option<usize> {
        let entries = &self.entries.as_ref()[..self.count];
        let compare = |entry: &Option<Entry<'a>>| {
            entry
                .as_ref()
                .unwrap()
                .piece
                .0
                .chars()
                .cmp(bytes.iter().copied().map(ByteLevel::encode))
        };
        let index = entries.partition_point(|entry| compare(entry).is_lt());
        let entry = entries.get(index)?;
        compare(entry).is_eq().then(|| entry.as_ref().unwrap().id)
    }
}

impl Piece<'_> {
    /// Decode raw bytes, preserving partial UTF-8. Failure leaves output
    /// intact.
    pub fn decode_into<'b>(
        &self,
        output: &'b mut [u8],
    ) -> Option<&'b mut [u8]> {
        let count = self.0.chars().count();
        if count > output.len()
            || self.0.chars().any(|c| ByteLevel::decode(c).is_none())
        {
            return None;
        }
        let output = output.get_mut(..count)?;
        for (byte, character) in output.iter_mut().zip(self.0.chars()) {
            *byte = ByteLevel::decode(character)?;
        }
        Some(output)
    }
}

/// IDs directly address slots. Arrays provide const capacity; slices provide
/// runtime capacity. Missing IDs remain `None`; storage does not allocate.
pub struct Vocabulary<'a, B> {
    entries: B,
    lifetime: core::marker::PhantomData<&'a str>,
}

impl<'a, B: AsRef<[Option<Piece<'a>>]>> Vocabulary<'a, B> {
    /// Builds a reverse index without allocating. Capacity failure leaves
    /// storage unchanged; successful construction clears unused slots.
    pub fn index<S: AsRef<[Option<Entry<'a>>]> + AsMut<[Option<Entry<'a>>]>>(
        &self,
        mut storage: S,
    ) -> Option<Index<'a, S>> {
        let count = self.entries.as_ref().iter().flatten().count();
        if count > storage.as_ref().len() {
            return None;
        }
        storage.as_mut().fill(None);
        for (slot, (id, piece)) in storage.as_mut().iter_mut().zip(
            self.entries
                .as_ref()
                .iter()
                .enumerate()
                .filter_map(|(id, piece)| piece.map(|piece| (id, piece))),
        ) {
            *slot = Some(Entry { piece, id });
        }
        storage.as_mut()[..count].sort_unstable_by(|left, right| {
            let left = left.as_ref().unwrap();
            let right = right.as_ref().unwrap();
            left.piece
                .0
                .chars()
                .cmp(right.piece.0.chars())
                .then_with(|| left.id.cmp(&right.id))
        });
        Some(Index {
            entries: storage,
            count,
            lifetime: core::marker::PhantomData,
        })
    }

    /// Finds the lowest ID with exactly these decoded bytes, without
    /// allocation.
    pub fn find(&self, bytes: &[u8]) -> Option<usize> {
        self.entries.as_ref().iter().position(|entry| {
            entry.is_some_and(|piece| {
                piece
                    .0
                    .chars()
                    .map(ByteLevel::decode)
                    .eq(bytes.iter().copied().map(Some))
            })
        })
    }

    pub fn get(&self, id: usize) -> Option<Piece<'a>> {
        self.entries.as_ref().get(id).copied().flatten()
    }
}

impl<'a, B: AsRef<[Option<Piece<'a>>]> + AsMut<[Option<Piece<'a>>]>>
    Vocabulary<'a, B>
{
    /// Reads an entire spelling-to-ID JSON object. Duplicate IDs, out-of-range
    /// IDs and malformed JSON are rejected. Distinct IDs may alias a spelling.
    /// Storage is reset first and may contain a parsed prefix on failure.
    /// This reads `vocab.json`, not the surrounding `tokenizer.json` container.
    pub fn new(document: &'a str, mut entries: B) -> Option<Self> {
        entries.as_mut().fill(None);
        let mut cursor = Cursor::new(document);
        cursor.require('{')?;
        if !cursor.take('}') {
            loop {
                let piece = Piece(cursor.text()?);
                cursor.require(':')?;
                let id = cursor.integer()?;
                let slot = entries.as_mut().get_mut(id)?;
                if slot.is_some() {
                    return None;
                }
                *slot = Some(piece);
                if cursor.take('}') {
                    break;
                }
                cursor.require(',')?;
            }
        }
        cursor.done().then_some(Self {
            entries,
            lifetime: core::marker::PhantomData,
        })
    }

    /// Number of populated IDs, including aliases.
    pub fn len(&self) -> usize {
        self.entries.as_ref().iter().fold(ZERO, |count, entry| {
            count + if entry.is_some() { ONE } else { ZERO }
        })
    }

    pub fn is_empty(&self) -> bool {
        self.len() == ZERO
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_index_handles_escapes_aliases_prefixes_and_sparse_ids() {
        let vocabulary = Vocabulary::new(
            r#"{"x":12,"\u0120I":9,"ĠI":2,"":7,"xx":3,"Ġ":5,"한":0,"ÿ":15}"#,
            [None; 16],
        )
        .unwrap();
        let mut storage = [None; 10];
        let index = vocabulary.index(&mut storage[..]).unwrap();
        for bytes in [
            b"".as_slice(),
            b"x",
            b"xx",
            b"xxx",
            b" ",
            b" I",
            b" Ix",
            "한".as_bytes(),
        ] {
            assert_eq!(index.find(bytes), vocabulary.find(bytes));
        }
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(index.find(&[byte]), vocabulary.find(&[byte]));
        }
        assert_eq!(index.find(b" I"), Some(2));
        drop(vocabulary);
        assert_eq!(index.find(b"x"), Some(12));
        drop(index);
        assert!(storage[8..].iter().all(Option::is_none));
        let empty = Vocabulary::new("{}", [None; 0]).unwrap();
        assert_eq!(empty.index([None; 0]).unwrap().find(b""), None);
        let one = Vocabulary::new(r#"{"a":0}"#, [None; 1]).unwrap();
        assert!(one.index([None; 0]).is_none());
    }

    #[test]
    fn escaped_sparse_vocabulary_and_dynamic_storage() {
        let mut slots = [None; 8];
        let vocab =
            Vocabulary::new(r#"{"\u0120I":3,"Ċ":1,"x":7}"#, &mut slots[..])
                .unwrap();
        let mut output = [0; 8];
        assert_eq!(vocab.len(), 3);
        assert_eq!(
            vocab.get(3).unwrap().decode_into(&mut output).unwrap(),
            b" I"
        );
        assert_eq!(
            vocab.get(1).unwrap().decode_into(&mut output).unwrap(),
            b"\n"
        );
        assert!(vocab.get(0).is_none());
        assert!(vocab.get(8).is_none());
        let piece = vocab.get(7).unwrap();
        drop(vocab);
        assert_eq!(piece.decode_into(&mut output).unwrap(), b"x");
    }

    #[test]
    fn malformed_documents_and_non_byte_pieces() {
        for document in [
            r#"{"a":0,"b":0}"#,
            r#"{"a":8}"#,
            r#"{"a":01}"#,
            r#"{"a":-1}"#,
            r#"{"a":0,}"#,
            r#"{"a":0}x"#,
            r#"{"\uD800":0}"#,
        ] {
            assert!(
                Vocabulary::new(document, [None; 8]).is_none(),
                "{document}"
            );
        }
        let vocab = Vocabulary::new(r#"{"한":0}"#, [None; 1]).unwrap();
        let mut output = [7; 8];
        assert!(vocab.get(0).unwrap().decode_into(&mut output).is_none());
        assert_eq!(output, [7; 8]);
        assert!(Vocabulary::new("{}", [None; 0]).unwrap().is_empty());
    }
}
