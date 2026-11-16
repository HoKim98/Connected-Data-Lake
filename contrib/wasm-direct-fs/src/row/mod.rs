//! The row file of a name in the table area.

mod consts;

use alloc::vec::Vec;
use core::str;

use wasm_direct_core::{error::ErrorKind, result::Result};

use self::consts::{
    ALGORITHM, CARRIED_LIMIT, CHUNK, CODEC, COLUMNS, CREATED_BY, DATA_PAGE,
    ENCODINGS, GROUP, I32, I64, KEY_DIGITS, LEAF, LIST_SHIFT, LOW, MARK, MORE,
    OFFSET, PAGE, ROOT, ROW_GROUP, SHIFT, SIGN, STOP, STRUCT, VERSION, WORD,
};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The row of a file: the name, the object key of the contents, the count of
/// bytes of the contents, the first and the last write instants in
/// milliseconds from the start of 1970 in Coordinated Universal Time, and the
/// carried contents of a file of up to 4,096 bytes.
pub struct Row<'a> {
    contents: Option<&'a [u8]>,
    first: i64,
    key: &'a str,
    last: i64,
    name: &'a str,
    size: u64,
}

impl<'a> Row<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Takes the columns of a row: a file of up to 4,096 bytes carries its
    /// `contents`, and a larger file names the object of its contents by
    /// `key` alone.
    pub fn new(
        name: &'a str,
        key: &'a str,
        size: u64,
        first: i64,
        last: i64,
        contents: Option<&'a [u8]>,
    ) -> Self {
        Self {
            contents,
            first,
            key,
            last,
            name,
            size,
        }
    }

    /// Takes the row of the row file `bytes`, and answers invalid data for
    /// bytes outside the Row File Format.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        Self::columns(bytes).ok_or_else(|| ErrorKind::InvalidData.into())
    }

    /// Answers the row file of the row in the Row File Format: a column chunk
    /// of a single data page for each column, then the file metadata of a
    /// single row group with a single row.
    pub fn encode(&self) -> Vec<u8> {
        let size = self.size.to_le_bytes();
        let first = self.first.to_le_bytes();
        let last = self.last.to_le_bytes();
        let values: [(&[u8], bool); COLUMNS.len()] = [
            (self.name.as_bytes(), true),
            (ALGORITHM, true),
            (self.key.as_bytes(), true),
            (&size, false),
            (&first, false),
            (&last, false),
            (self.contents.unwrap_or_default(), true),
        ];
        let count = COLUMNS.len() - usize::from(self.contents.is_none());
        let mut bytes = MARK.to_vec();
        let mut chunks = Vec::with_capacity(count);
        for (value, text) in &values[..count] {
            let start = bytes.len();
            let length = value.len() + usize::from(*text) * WORD;
            field(&mut bytes, PAGE, length);
            field(&mut bytes, &[I32], length);
            bytes.extend_from_slice(DATA_PAGE);
            if *text {
                bytes.extend_from_slice(&value.len().to_le_bytes()[..WORD]);
            }
            bytes.extend_from_slice(value);
            chunks.push((start, bytes.len() - start));
        }
        let total = bytes.len() - MARK.len();
        let footer = bytes.len();
        bytes.extend_from_slice(VERSION);
        bytes.push(list(count + 1));
        field(&mut bytes, ROOT, count);
        bytes.push(STOP);
        for (column, kind, annotation) in &COLUMNS[..count] {
            bytes.extend_from_slice(&[I32, *kind]);
            bytes.extend_from_slice(LEAF);
            put(&mut bytes, column.len());
            bytes.extend_from_slice(column);
            bytes.extend_from_slice(annotation);
            bytes.push(STOP);
        }
        bytes.extend_from_slice(ROW_GROUP);
        bytes.push(list(count));
        for ((column, kind, _), (start, length)) in COLUMNS.iter().zip(chunks) {
            field(&mut bytes, &[OFFSET], start);
            bytes.extend_from_slice(CHUNK);
            bytes.push(*kind);
            bytes.extend_from_slice(ENCODINGS);
            put(&mut bytes, column.len());
            bytes.extend_from_slice(column);
            field(&mut bytes, CODEC, length);
            field(&mut bytes, &[I64], length);
            field(&mut bytes, &[OFFSET], start);
            bytes.extend_from_slice(&[STOP, STOP]);
        }
        field(&mut bytes, &[I64], total);
        field(&mut bytes, GROUP, total);
        bytes.extend_from_slice(CREATED_BY);
        let footer = bytes.len() - footer;
        bytes.extend_from_slice(&footer.to_le_bytes()[..WORD]);
        bytes.extend_from_slice(MARK);
        bytes
    }

    /// Answers the carried contents of a file of up to 4,096 bytes.
    pub fn contents(&self) -> Option<&'a [u8]> {
        self.contents
    }

    /// Answers the First Write Instant.
    pub fn first(&self) -> i64 {
        self.first
    }

    /// Answers the object key: 64 lowercase hexadecimal digits.
    pub fn key(&self) -> &'a str {
        self.key
    }

    /// Answers the Last Write Instant.
    pub fn last(&self) -> i64 {
        self.last
    }

    /// Answers the name of the file.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// Answers the count of bytes of the contents.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Takes the columns of the row file `bytes` in the column order: the
    /// carried contents column follows the six common columns for a file of
    /// up to 4,096 bytes alone.
    fn columns(bytes: &'a [u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(MARK)?.strip_suffix(MARK)?;
        let (rest, footer) = rest.split_last_chunk::<WORD>()?;
        let footer = usize::try_from(u32::from_le_bytes(*footer)).ok()?;
        let mut columns = rest.get(..rest.len().checked_sub(footer)?)?;
        let name = str::from_utf8(text(chunk(&mut columns)?)?).ok()?;
        let algorithm = text(chunk(&mut columns)?)?;
        let key = str::from_utf8(text(chunk(&mut columns)?)?).ok()?;
        let size = u64::from_le_bytes(chunk(&mut columns)?.try_into().ok()?);
        let first = i64::from_le_bytes(chunk(&mut columns)?.try_into().ok()?);
        let last = i64::from_le_bytes(chunk(&mut columns)?.try_into().ok()?);
        let contents = match columns {
            [] => None,
            _ => Some(text(chunk(&mut columns)?)?),
        };
        let carried = match contents {
            Some(contents) => {
                u64::try_from(contents.len()).ok() == Some(size)
                    && size <= CARRIED_LIMIT
            }
            None => size > CARRIED_LIMIT,
        };
        let digits = key.len() == KEY_DIGITS
            && key.bytes().all(|byte| {
                byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
            });
        (algorithm == ALGORITHM && columns.is_empty() && carried && digits)
            .then_some(Self {
                contents,
                first,
                key,
                last,
                name,
                size,
            })
    }
}

/// Takes the value of the column chunk at the front of `columns`: a page
/// header naming two equal page sizes, then the value of that size.
fn chunk<'a>(columns: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = take(columns.strip_prefix(PAGE)?)?;
    let (compressed, rest) = take(rest.strip_prefix(&[I32])?)?;
    let rest = rest.strip_prefix(DATA_PAGE)?;
    let size =
        (size == compressed && size & SIGN == 0).then_some(size >> SIGN)?;
    let (value, rest) = rest.split_at_checked(size)?;
    *columns = rest;
    Some(value)
}

/// Appends the field `head`, then `value` in the zigzag form.
fn field(bytes: &mut Vec<u8>, head: &[u8], value: usize) {
    bytes.extend_from_slice(head);
    put(bytes, value << SIGN);
}

/// Answers the head of a list of `count` structures.
fn list(count: usize) -> u8 {
    let [count, ..] = count.to_le_bytes();
    (count << LIST_SHIFT) | STRUCT
}

/// Appends `value` in the variable length form of the compact protocol.
fn put(bytes: &mut Vec<u8>, mut value: usize) {
    while value > usize::from(LOW) {
        let [low, ..] = value.to_le_bytes();
        bytes.push(low | MORE);
        value >>= SHIFT;
    }
    let [low, ..] = value.to_le_bytes();
    bytes.push(low);
}

/// Takes a value of the variable length form from the front of `bytes`.
fn take(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let end = bytes.iter().position(|byte| byte & MORE == 0)?;
    let (value, rest) = bytes.split_at(end + 1);
    let value = value.iter().rev().try_fold(0, |value: usize, byte| {
        value
            .checked_mul(usize::from(MORE))?
            .checked_add(usize::from(byte & LOW))
    })?;
    Some((value, rest))
}

/// Takes the text of a Byte Array value in the plain encoding: the 32-bit
/// length, then the bytes of that length.
fn text(value: &[u8]) -> Option<&[u8]> {
    let (length, text) = value.split_first_chunk::<WORD>()?;
    let length = usize::try_from(u32::from_le_bytes(*length)).ok()?;
    (length == text.len()).then_some(text)
}

#[cfg(test)]
mod cases {
    use super::Row;

    #[test]
    fn stored_row_file() {
        let key =
            "ee14e2d60ee67334ac77df1e05ae38b52300aca9a6e65632df9defe72b5fd0b6";
        let file = b"\
            PAR1\x15\0\x15\x22\x15\x22,\x15\x02\x15\0\x15\x06\x15\x06\0\0\x0d\
            \0\0\0manifest.json\x15\0\x15\x14\x15\x14,\x15\x02\x15\0\x15\x06\
            \x15\x06\0\0\x06\0\0\0sha256\x15\0\x15\x88\x01\x15\x88\x01,\x15\
            \x02\x15\0\x15\x06\x15\x06\0\0@\0\0\0ee14e2d60ee67334ac77df1e05ae3\
            8b52300aca9a6e65632df9defe72b5fd0b6\x15\0\x15\x10\x15\x10,\x15\x02\
            \x15\0\x15\x06\x15\x06\0\0\x81\x12\0\0\0\0\0\0\x15\0\x15\x10\x15\
            \x10,\x15\x02\x15\0\x15\x06\x15\x06\0\0\xbe\x8c\x14\x9d\xa1\x01\0\
            \0\x15\0\x15\x10\x15\x10,\x15\x02\x15\0\x15\x06\x15\x06\0\0\xbe\
            \x8c\x14\x9d\xa1\x01\0\0\x15\x02\x19|H\x06schema\x15\x0c\0\x15\x0c\
            %\0\x18\x04name%\0L\x1c\0\0\0\x15\x0c%\0\x18\x09algorithm%\0L\x1c\
            \0\0\0\x15\x0c%\0\x18\x06object%\0L\x1c\0\0\0\x15\x04%\0\x18\x04si\
            ze\0\x15\x04%\0\x18\x07created%\x12L\x8c\x11\x1c\x1c\0\0\0\0\0\x15\
            \x04%\0\x18\x08modified%\x12L\x8c\x11\x1c\x1c\0\0\0\0\0\x16\x02\
            \x19\x1c\x19l&\x08\x1c\x15\x0c\x19%\0\x06\x19\x18\x04name\x15\0\
            \x16\x02\x16D\x16D&\x08\0\0&L\x1c\x15\x0c\x19%\0\x06\x19\x18\x09al\
            gorithm\x15\0\x16\x02\x166\x166&L\0\0&\x82\x01\x1c\x15\x0c\x19%\0\
            \x06\x19\x18\x06object\x15\0\x16\x02\x16\xae\x01\x16\xae\x01&\x82\
            \x01\0\0&\xb0\x02\x1c\x15\x04\x19%\0\x06\x19\x18\x04size\x15\0\x16\
            \x02\x162\x162&\xb0\x02\0\0&\xe2\x02\x1c\x15\x04\x19%\0\x06\x19\
            \x18\x07created\x15\0\x16\x02\x162\x162&\xe2\x02\0\0&\x94\x03\x1c\
            \x15\x04\x19%\0\x06\x19\x18\x08modified\x15\0\x16\x02\x162\x162&\
            \x94\x03\0\0\x16\xbe\x03\x16\x02&\x08\x16\xbe\x03\0(\x0ewasm-direc\
            t-fs\0i\x01\0\0PAR1";
        let row = Row::decode(file).unwrap();
        assert_eq!((row.name(), row.key()), ("manifest.json", key));
        assert_eq!((row.size(), row.contents()), (4_737, None));
        assert_eq!(row.first(), 1_793_636_732_094);
        assert_eq!(row.last(), 1_793_636_732_094);
        assert_eq!(row.encode(), file);
    }

    #[test]
    fn carried_contents() {
        let key = &"0a".repeat(32);
        let row = Row::new("a/b", key, 3, 1, 2, Some(b"abc".as_slice()));
        let bytes = row.encode();
        let row = Row::decode(&bytes).unwrap();
        assert_eq!((row.name(), row.key(), row.size()), ("a/b", &**key, 3));
        assert_eq!((row.first(), row.last()), (1, 2));
        assert_eq!(row.contents(), Some(b"abc".as_slice()));
    }

    #[test]
    fn bytes_outside_the_row_file_format() {
        let key = &"0a".repeat(32);
        let large = [0; 4_097];
        for row in [
            Row::new("a", key, 4, 1, 2, Some(b"abc".as_slice())),
            Row::new("a", key, 4_097, 1, 2, Some(large.as_slice())),
            Row::new("a", key, 4_096, 1, 2, None),
            Row::new(
                "a",
                &key.to_uppercase(),
                3,
                1,
                2,
                Some(b"abc".as_slice()),
            ),
            Row::new("a", &key[1..], 3, 1, 2, Some(b"abc".as_slice())),
        ] {
            assert!(Row::decode(&row.encode()).is_err());
        }
        let row = Row::new("a", key, 4_097, 1, 2, None).encode();
        for end in 0..row.len() {
            assert!(Row::decode(&row[..end]).is_err());
        }
        let mut row = row;
        let at = row.windows(6).position(|bytes| bytes == b"sha256").unwrap();
        row[at] = b'S';
        assert!(Row::decode(&row).is_err());
    }
}
