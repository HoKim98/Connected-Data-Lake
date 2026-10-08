//! Borrowed byte-level `vocab.json` lookup with caller-owned index storage.

use crate::{
    json::{Cursor, Text},
    token::ByteLevel,
};
use wasm_direct_core::math::consts::ZERO;

/// One JSON-escaped vocabulary spelling, borrowed from the source document.
#[derive(Copy, Clone, Debug)]
pub struct Piece<'a>(Text<'a>);

/// A borrowed spelling and its original vocabulary ID.
#[derive(Copy, Clone, Debug)]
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
    /// Decodes raw bytes and keeps partial UTF-8 as it stands. A failure
    /// keeps the output intact.
    pub fn decode_into<'b>(
        &self,
        output: &'b mut [u8],
    ) -> Option<&'b mut [u8]> {
        ByteLevel::decode_chars(|| self.0.chars(), output)
    }
}

/// IDs directly address slots. Arrays provide const capacity; slices provide
/// runtime capacity. Absent IDs stay `None`; storage stays allocation-free.
pub struct Vocabulary<'a, B> {
    entries: B,
    lifetime: core::marker::PhantomData<&'a str>,
}

impl<'a, B: AsRef<[Option<Piece<'a>>]>> Vocabulary<'a, B> {
    /// Builds a reverse index in place. A capacity failure keeps the storage
    /// intact; a successful construction clears the spare slots.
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
                .cmp(&right.piece.0)
                .then_with(|| left.id.cmp(&right.id))
        });
        Some(Index {
            entries: storage,
            count,
            lifetime: core::marker::PhantomData,
        })
    }

    /// Finds the lowest ID with exactly these decoded bytes, allocation-free.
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

    /// The spelling of token `id`.
    pub fn get(&self, id: usize) -> Option<Piece<'a>> {
        self.entries.as_ref().get(id).copied().flatten()
    }
}

impl<'a, B: AsRef<[Option<Piece<'a>>]> + AsMut<[Option<Piece<'a>>]>>
    Vocabulary<'a, B>
{
    /// Reads an entire spelling-to-ID JSON object, and answers `None` for
    /// duplicate IDs, out-of-range IDs and malformed JSON. Distinct IDs may
    /// alias a spelling.
    /// Storage is reset first and may contain a parsed prefix on failure.
    /// This reads `vocab.json` itself; `tokenizer.json` wraps it.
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
        self.entries.as_ref().iter().flatten().count()
    }

    /// Whether every ID slot is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == ZERO
    }
}
