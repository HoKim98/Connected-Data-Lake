//! Parquet files with one row group, required columns, PLAIN pages and the
//! UNCOMPRESSED codec: the smallest layout every Parquet reader accepts.
//!
//! Three readers serve three paths: [`row`] reads the one row of a table
//! file in place, [`extents`] and [`values`] find the PLAIN values of each
//! column of a data file without decoding a value, and [`decode`] reads any
//! file of this layout into owned columns.

use alloc::{string::String, vec::Vec};
use core::ops::Range;

use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

use crate::consts::parquet::{BYTE_ARRAY, INT64, MAGIC};
use crate::thrift::{
    self, BINARY, Cursor, I32, I64, LIST, Reader, STRUCT, Value, Writer,
};

#[derive(Copy, Clone)]
pub(crate) enum Kind {
    Text,
    /// Plain bytes, a BYTE_ARRAY column alone: the contents a row carries.
    Binary,
    Integer,
    Millis,
    Micros,
}

impl Kind {
    const fn physical(self) -> i32 {
        match self {
            Self::Text | Self::Binary => BYTE_ARRAY,
            Self::Integer | Self::Millis | Self::Micros => INT64,
        }
    }
}

/// Texts packed into one buffer: text `i` ends at `ends[i]` and starts
/// where text `i - 1` ends.
#[derive(Default)]
pub(crate) struct Packed {
    bytes: Vec<u8>,
    ends: Vec<u32>,
}

impl Packed {
    pub(crate) fn push(&mut self, text: &[u8]) {
        self.bytes.extend_from_slice(text);
        self.ends
            .push(u32::try_from(self.bytes.len()).unwrap_or(u32::MAX));
    }

    /// Makes room for `texts` more texts of `bytes` bytes in all.
    pub(crate) fn reserve(&mut self, texts: usize, bytes: usize) {
        self.bytes.reserve(bytes);
        self.ends.reserve(texts);
    }

    /// Drops every text and keeps the room.
    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    /// Moves every text of `other` behind the texts of `self`.
    pub(crate) fn append(&mut self, other: &mut Self) {
        let base = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        self.bytes.append(&mut other.bytes);
        self.ends
            .extend(other.ends.drain(..).map(|end| end.saturating_add(base)));
    }

    fn texts(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0usize;
        self.ends.iter().map(move |end| {
            let end = usize::try_from(*end)
                .unwrap_or(usize::MAX)
                .min(self.bytes.len());
            let text = &self.bytes[start.min(end)..end];
            start = end;
            text
        })
    }
}

pub(crate) enum Column<'a> {
    Text(Vec<String>),
    Integer(Vec<i64>),
    Packed(&'a Packed),
    Numbers(&'a [i64]),
    /// One BYTE_ARRAY value.
    Blob(&'a [u8]),
    /// The BYTE_ARRAY values [`decode`] reads.
    Blobs(Vec<Vec<u8>>),
}

fn plain_text(bytes: &mut Vec<u8>, value: &[u8]) {
    let length = u32::try_from(value.len()).unwrap_or(u32::MAX);
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(value);
}

impl Column<'_> {
    fn plain(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Self::Text(values) => {
                for value in values {
                    plain_text(&mut bytes, value.as_bytes());
                }
            }
            Self::Packed(packed) => {
                for value in packed.texts() {
                    plain_text(&mut bytes, value);
                }
            }
            Self::Blob(value) => plain_text(&mut bytes, value),
            Self::Blobs(values) => {
                for value in values {
                    plain_text(&mut bytes, value);
                }
            }
            Self::Integer(values) => {
                for value in values {
                    bytes.extend_from_slice(&value.to_le_bytes());
                }
            }
            Self::Numbers(values) => {
                for value in *values {
                    bytes.extend_from_slice(&value.to_le_bytes());
                }
            }
        }
        bytes
    }
}

fn int32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn int64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn logical(writer: &mut Writer, kind: Kind) {
    match kind {
        Kind::Text => {
            writer.i32(6, 0);
            writer.begin(10);
            writer.begin(1);
            writer.end();
            writer.end();
        }
        Kind::Binary | Kind::Integer => {}
        Kind::Millis | Kind::Micros => {
            let millis = matches!(kind, Kind::Millis);
            writer.i32(6, if millis { 9 } else { 10 });
            writer.begin(10);
            writer.begin(8);
            writer.bool(1, true);
            writer.begin(2);
            writer.begin(if millis { 1 } else { 2 });
            writer.end();
            writer.end();
            writer.end();
            writer.end();
        }
    }
}

/// Encodes the columns as one Parquet file.
pub(crate) fn encode(
    schema: &[(&str, Kind)],
    columns: &[Column<'_>],
    rows: usize,
) -> Vec<u8> {
    let mut output = MAGIC.to_vec();
    let mut chunks = Vec::new();
    for column in columns {
        let data = column.plain();
        let mut header = Writer::new();
        header.i32(1, 0);
        header.i32(2, int32(data.len()));
        header.i32(3, int32(data.len()));
        header.begin(5);
        header.i32(1, int32(rows));
        header.i32(2, 0);
        header.i32(3, 3);
        header.i32(4, 3);
        header.end();
        let offset = output.len();
        output.extend_from_slice(&header.finish());
        output.extend_from_slice(&data);
        chunks.push((offset, output.len() - offset));
    }
    let total: usize = chunks.iter().map(|(_, length)| length).sum();
    let mut footer = Writer::new();
    footer.i32(1, 1);
    footer.list(2, STRUCT, schema.len() + 1);
    footer.item_begin();
    footer.binary(4, b"schema");
    footer.i32(5, int32(schema.len()));
    footer.end();
    for (name, kind) in schema {
        footer.item_begin();
        footer.i32(1, kind.physical());
        footer.i32(3, 0);
        footer.binary(4, name.as_bytes());
        logical(&mut footer, *kind);
        footer.end();
    }
    footer.i64(3, int64(rows));
    footer.list(4, STRUCT, 1);
    footer.item_begin();
    footer.list(1, STRUCT, chunks.len());
    for ((name, kind), (offset, length)) in schema.iter().zip(&chunks) {
        footer.item_begin();
        footer.i64(2, int64(*offset));
        footer.begin(3);
        footer.i32(1, kind.physical());
        footer.list(2, I32, 2);
        footer.item_i32(0);
        footer.item_i32(3);
        footer.list(3, BINARY, 1);
        footer.item_binary(name.as_bytes());
        footer.i32(4, 0);
        footer.i64(5, int64(rows));
        footer.i64(6, int64(*length));
        footer.i64(7, int64(*length));
        footer.i64(9, int64(*offset));
        footer.end();
        footer.end();
    }
    footer.i64(2, int64(total));
    footer.i64(3, int64(rows));
    footer.i64(5, int64(chunks.first().map_or(4, |(offset, _)| *offset)));
    footer.i64(6, int64(total));
    footer.end();
    footer.binary(6, b"wasm-direct-fs");
    let footer = footer.finish();
    output.extend_from_slice(&footer);
    output.extend_from_slice(
        &u32::try_from(footer.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    output.extend_from_slice(MAGIC);
    output
}

fn index(value: i64) -> Result<usize> {
    usize::try_from(value).map_err(|_| ErrorKind::InvalidData.into())
}

fn plain(
    bytes: &[u8],
    physical: i64,
    count: usize,
    column: &mut Column<'_>,
) -> Result<()> {
    let mut at = 0usize;
    for _ in 0..count {
        match (physical, &mut *column) {
            (6, Column::Blobs(values)) => {
                let length =
                    bytes.get(at..at + 4).ok_or(ErrorKind::UnexpectedEof)?;
                let length = u32::from_le_bytes([
                    length[0], length[1], length[2], length[3],
                ]);
                let length = usize::try_from(length)
                    .map_err(|_| ErrorKind::InvalidData)?;
                let value = bytes
                    .get(at + 4..at + 4 + length)
                    .ok_or(ErrorKind::UnexpectedEof)?;
                values.push(value.to_vec());
                at += 4 + length;
            }
            (2, Column::Integer(values)) => {
                let value =
                    bytes.get(at..at + 8).ok_or(ErrorKind::UnexpectedEof)?;
                let mut word = [0u8; 8];
                word.copy_from_slice(value);
                values.push(i64::from_le_bytes(word));
                at += 8;
            }
            _ => bail!(InvalidData, "parquet column type mismatch"),
        }
    }
    Ok(())
}

/// Decodes every required PLAIN column of a Parquet file by name: a
/// BYTE_ARRAY column answers its values as [`Column::Blobs`].
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<(String, Column<'static>)>> {
    let length = bytes.len();
    if length < 12 || &bytes[..4] != MAGIC || &bytes[length - 4..] != MAGIC {
        bail!(InvalidData, "parquet magic mismatch");
    }
    let size = &bytes[length - 8..length - 4];
    let size = u32::from_le_bytes([size[0], size[1], size[2], size[3]]);
    let size = usize::try_from(size).map_err(|_| ErrorKind::InvalidData)?;
    let start = length.checked_sub(8 + size).ok_or(ErrorKind::InvalidData)?;
    let meta = Reader::new(&bytes[..length - 8], start).structure()?;
    let mut columns = Vec::new();
    for element in thrift::list(&meta, 2)? {
        let Value::Struct(element) = element else {
            bail!(InvalidData, "parquet schema element");
        };
        if thrift::field(element, 5).is_some() {
            continue;
        }
        if thrift::int(element, 3).unwrap_or_default() != 0 {
            bail!(Unsupported, "parquet optional column");
        }
        let name = match thrift::field(element, 4) {
            Some(Value::Bytes(name)) => String::from_utf8(name.clone())?,
            _ => bail!(InvalidData, "parquet column name"),
        };
        let column = match thrift::int(element, 1)? {
            6 => Column::Blobs(Vec::new()),
            2 => Column::Integer(Vec::new()),
            _ => bail!(Unsupported, "parquet physical type"),
        };
        columns.push((name, column));
    }
    for group in thrift::list(&meta, 4)? {
        let Value::Struct(group) = group else {
            bail!(InvalidData, "parquet row group");
        };
        for (chunk, (_, column)) in
            thrift::list(group, 1)?.iter().zip(columns.iter_mut())
        {
            let Value::Struct(chunk) = chunk else {
                bail!(InvalidData, "parquet column chunk");
            };
            let meta = thrift::structure(chunk, 3)?;
            if thrift::int(meta, 4)? != 0 || thrift::field(meta, 11).is_some() {
                bail!(Unsupported, "parquet codec or dictionary");
            }
            let physical = thrift::int(meta, 1)?;
            let mut remaining = index(thrift::int(meta, 5)?)?;
            let mut at = index(thrift::int(meta, 9)?)?;
            while remaining > 0 {
                let mut reader = Reader::new(bytes, at);
                let page = reader.structure()?;
                let body = reader.at;
                let size = index(thrift::int(&page, 3)?)?;
                let data = bytes
                    .get(body..body + size)
                    .ok_or(ErrorKind::UnexpectedEof)?;
                let (count, data) = match thrift::int(&page, 1)? {
                    0 => {
                        let header = thrift::structure(&page, 5)?;
                        if thrift::int(header, 2)? != 0 {
                            bail!(Unsupported, "parquet page encoding");
                        }
                        (index(thrift::int(header, 1)?)?, data)
                    }
                    3 => {
                        let header = thrift::structure(&page, 8)?;
                        if thrift::int(header, 2)? != 0
                            || thrift::int(header, 4)? != 0
                        {
                            bail!(Unsupported, "parquet page encoding");
                        }
                        let levels = index(thrift::int(header, 5)?)?
                            + index(thrift::int(header, 6)?)?;
                        (
                            index(thrift::int(header, 1)?)?,
                            data.get(levels..)
                                .ok_or(ErrorKind::UnexpectedEof)?,
                        )
                    }
                    _ => bail!(Unsupported, "parquet page type"),
                };
                plain(data, physical, count, column)?;
                remaining = remaining.saturating_sub(count);
                at = body + size;
            }
        }
    }
    Ok(columns)
}

/// One page header: its type, the byte span of its body, and for a data
/// page its value count, its value encoding and the level bytes at the head
/// of its body (v2 pages).
struct Page {
    kind: i64,
    body: usize,
    size: usize,
    values: usize,
    encoding: i64,
    levels: usize,
}

/// Reads the page header at `at`.
fn page(bytes: &[u8], at: usize) -> Result<Page> {
    let mut cursor = Cursor::new(bytes, at);
    let mut page = Page {
        kind: -1,
        body: 0,
        size: usize::MAX,
        values: 0,
        encoding: 0,
        levels: 0,
    };
    while let Some((id, kind)) = cursor.field()? {
        match (id, kind) {
            (1, I32) => page.kind = cursor.int()?,
            (3, I32) => page.size = index(cursor.int()?)?,
            (5 | 8, STRUCT) => {
                let second = id == 8;
                cursor.enter()?;
                while let Some((id, kind)) = cursor.field()? {
                    match (second, id, kind) {
                        (_, 1, I32) => page.values = index(cursor.int()?)?,
                        (false, 2, I32) | (true, 4, I32) => {
                            page.encoding = cursor.int()?
                        }
                        (true, 5 | 6, I32) => {
                            page.levels += index(cursor.int()?)?
                        }
                        _ => cursor.skip(kind)?,
                    }
                }
            }
            _ => cursor.skip(kind)?,
        }
    }
    if page.size == usize::MAX {
        bail!(InvalidData, "parquet page size");
    }
    page.body = cursor.at();
    Ok(page)
}

/// One value of a one-row file, borrowed from its bytes.
#[derive(Copy, Clone)]
pub(crate) enum Plain<'a> {
    Text(&'a [u8]),
    Integer(i64),
}

/// The one row of a file [`encode`] wrote for the leading columns of
/// `schema`, read in place, beside the count of columns it holds: the page
/// header of each column in schema order from byte 4, its one PLAIN value
/// right behind it, the footer right behind the last page and `PAR1` at the
/// end. `None` for any other layout, which [`decode`] reads.
pub(crate) fn row<'a, const N: usize>(
    bytes: &'a [u8],
    schema: &[(&str, Kind); N],
) -> Option<([Plain<'a>; N], usize)> {
    let length = bytes.len();
    if length < 12 || bytes[..4] != *MAGIC || bytes[length - 4..] != *MAGIC {
        return None;
    }
    let footer =
        u32::from_le_bytes(bytes[length - 8..length - 4].try_into().ok()?);
    let end =
        length.checked_sub(usize::try_from(footer).ok()?.checked_add(8)?)?;
    let mut cells = [Plain::Integer(0); N];
    let mut at = 4;
    let mut count = 0;
    for (cell, (_, kind)) in cells.iter_mut().zip(schema) {
        if at == end {
            break;
        }
        count += 1;
        let page = page(bytes, at).ok()?;
        if page.kind != 0 || page.values != 1 || page.encoding != 0 {
            return None;
        }
        at = page.body.checked_add(page.size)?;
        let value = bytes.get(page.body..at)?;
        *cell = match kind {
            Kind::Text | Kind::Binary => {
                let (head, text) = value.split_first_chunk::<4>()?;
                if usize::try_from(u32::from_le_bytes(*head)).ok()?
                    != text.len()
                {
                    return None;
                }
                Plain::Text(text)
            }
            Kind::Integer | Kind::Millis | Kind::Micros => {
                Plain::Integer(i64::from_le_bytes(value.try_into().ok()?))
            }
        };
    }
    (at == end).then_some((cells, count))
}

/// The physical type of one column.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Physical {
    Int32,
    Int64,
    Float,
    Double,
    ByteArray,
}

impl Physical {
    const fn of(value: i64) -> Option<Self> {
        match value {
            1 => Some(Self::Int32),
            2 => Some(Self::Int64),
            4 => Some(Self::Float),
            5 => Some(Self::Double),
            6 => Some(Self::ByteArray),
            _ => None,
        }
    }

    /// The bytes of one PLAIN value; `None` for a variable width.
    pub const fn width(self) -> Option<usize> {
        match self {
            Self::Int32 | Self::Float => Some(4),
            Self::Int64 | Self::Double => Some(8),
            Self::ByteArray => None,
        }
    }

    /// The Parquet name of the type.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Int32 => "INT32",
            Self::Int64 => "INT64",
            Self::Float => "FLOAT",
            Self::Double => "DOUBLE",
            Self::ByteArray => "BYTE_ARRAY",
        }
    }
}

/// Where one column of a data file lives: its column chunk spans
/// `offset..offset + length` of the file and holds `rows` PLAIN values.
/// `scale` is the decimal scale of the column, zero for other columns.
#[derive(Clone, Debug)]
pub struct ColumnExtent {
    pub name: String,
    pub physical: Physical,
    pub scale: i32,
    pub rows: u64,
    pub offset: u64,
    pub length: u64,
}

/// The answer of [`extents`] for one file tail.
pub(crate) enum Extents {
    /// Every leaf column in schema order.
    Ready(Vec<ColumnExtent>),
    /// The footer reaches past the tail at hand: the caller reads
    /// `offset..offset + length` of the file and asks again.
    Footer { offset: u64, length: u64 },
}

fn number(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| ErrorKind::InvalidData.into())
}

/// One schema element of a footer.
struct Element<'a> {
    physical: Option<i64>,
    repetition: i64,
    name: &'a [u8],
    children: bool,
    scale: Option<i64>,
    decimal: Option<i64>,
}

fn element<'a>(cursor: &mut Cursor<'a>) -> Result<Element<'a>> {
    let mut element = Element {
        physical: None,
        repetition: 0,
        name: &[],
        children: false,
        scale: None,
        decimal: None,
    };
    cursor.enter()?;
    while let Some((id, kind)) = cursor.field()? {
        match (id, kind) {
            (1, I32) => element.physical = Some(cursor.int()?),
            (3, I32) => element.repetition = cursor.int()?,
            (4, BINARY) => element.name = cursor.binary()?,
            (5, I32) => {
                cursor.int()?;
                element.children = true;
            }
            (7, I32) => element.scale = Some(cursor.int()?),
            (10, STRUCT) => {
                cursor.enter()?;
                while let Some((id, kind)) = cursor.field()? {
                    if (id, kind) != (5, STRUCT) {
                        cursor.skip(kind)?;
                        continue;
                    }
                    cursor.enter()?;
                    while let Some((id, kind)) = cursor.field()? {
                        if (id, kind) == (1, I32) {
                            element.decimal = Some(cursor.int()?);
                        } else {
                            cursor.skip(kind)?;
                        }
                    }
                }
            }
            _ => cursor.skip(kind)?,
        }
    }
    Ok(element)
}

/// The column chunks of one row group as `(offset, length, values)`.
fn chunks(
    cursor: &mut Cursor<'_>,
    spans: &mut Vec<(u64, u64, u64)>,
) -> Result<()> {
    cursor.enter()?;
    while let Some((id, kind)) = cursor.field()? {
        if (id, kind) != (1, LIST) {
            cursor.skip(kind)?;
            continue;
        }
        let (_, count) = cursor.list()?;
        for _ in 0..count {
            let (mut offset, mut length, mut values) = (None, None, 0);
            cursor.enter()?;
            while let Some((id, kind)) = cursor.field()? {
                match (id, kind) {
                    (1, BINARY) => bail!(
                        Unsupported,
                        "parquet column chunk in another file"
                    ),
                    (3, STRUCT) => {
                        cursor.enter()?;
                        while let Some((id, kind)) = cursor.field()? {
                            match (id, kind) {
                                (4, I32) => {
                                    if cursor.int()? != 0 {
                                        bail!(Unsupported, "parquet codec");
                                    }
                                }
                                (5, I64) => values = number(cursor.int()?)?,
                                (7, I64) => {
                                    length = Some(number(cursor.int()?)?)
                                }
                                (9, I64) => {
                                    offset = Some(number(cursor.int()?)?)
                                }
                                (11, I64) => bail!(
                                    Unsupported,
                                    "parquet dictionary page"
                                ),
                                _ => cursor.skip(kind)?,
                            }
                        }
                    }
                    _ => cursor.skip(kind)?,
                }
            }
            match (offset, length) {
                (Some(offset), Some(length)) => {
                    spans.push((offset, length, values))
                }
                _ => bail!(InvalidData, "parquet column chunk span"),
            }
        }
    }
    Ok(())
}

/// The column extents of a Parquet file of `size` bytes from its last
/// bytes `tail`, read in place: one row group, required flat columns, the
/// UNCOMPRESSED codec and zero dictionary pages; any other layout answers
/// `Unsupported`.
pub(crate) fn extents(tail: &[u8], size: u64) -> Result<Extents> {
    let length = tail.len();
    if length < 8 || tail[length - 4..] != *MAGIC {
        bail!(InvalidData, "parquet magic mismatch");
    }
    let footer = u64::from(u32::from_le_bytes([
        tail[length - 8],
        tail[length - 7],
        tail[length - 6],
        tail[length - 5],
    ]));
    let needed = footer + 8;
    let limit = size
        .checked_sub(needed)
        .filter(|start| *start >= 4)
        .ok_or(ErrorKind::InvalidData)?;
    if needed > u64::try_from(length).unwrap_or(u64::MAX) {
        return Ok(Extents::Footer {
            offset: limit,
            length: needed,
        });
    }
    let start =
        length - usize::try_from(needed).map_err(|_| ErrorKind::InvalidData)?;
    let mut cursor = Cursor::new(&tail[..length - 8], start);
    let mut columns = Vec::new();
    let mut spans = Vec::new();
    let mut groups = 0;
    while let Some((id, kind)) = cursor.field()? {
        match (id, kind) {
            (2, LIST) => {
                let (_, count) = cursor.list()?;
                for position in 0..count {
                    let element = element(&mut cursor)?;
                    if position == 0 {
                        continue;
                    }
                    if element.children {
                        bail!(Unsupported, "parquet nested column");
                    }
                    if element.repetition != 0 {
                        bail!(Unsupported, "parquet optional column");
                    }
                    let physical = element
                        .physical
                        .and_then(Physical::of)
                        .ok_or(ErrorKind::Unsupported)?;
                    let scale =
                        element.scale.or(element.decimal).unwrap_or_default();
                    columns.push(ColumnExtent {
                        name: String::from_utf8(element.name.to_vec())?,
                        physical,
                        scale: i32::try_from(scale)
                            .map_err(|_| ErrorKind::InvalidData)?,
                        rows: 0,
                        offset: 0,
                        length: 0,
                    });
                }
            }
            (4, LIST) => {
                let (_, count) = cursor.list()?;
                groups = count;
                if count > 1 {
                    bail!(Unsupported, "parquet file of several row groups");
                }
                for _ in 0..count {
                    chunks(&mut cursor, &mut spans)?;
                }
            }
            _ => cursor.skip(kind)?,
        }
    }
    if groups == 1 {
        if spans.len() != columns.len() {
            bail!(InvalidData, "parquet column chunk count");
        }
        for (column, (offset, length, rows)) in columns.iter_mut().zip(spans) {
            if offset < 4
                || offset.checked_add(length).is_none_or(|end| end > limit)
            {
                bail!(InvalidData, "parquet column chunk span");
            }
            column.offset = offset;
            column.length = length;
            column.rows = rows;
        }
    }
    Ok(Extents::Ready(columns))
}

/// The PLAIN values of a column chunk of `rows` values: the byte range of
/// `chunk` that holds them back to back. The data pages (v1 or v2, PLAIN)
/// follow one another inside the chunk; with one page the range is its
/// body, and with several the values of each later page move up behind
/// those before it.
pub(crate) fn values(
    chunk: &mut [u8],
    physical: Physical,
    rows: u64,
) -> Result<Range<usize>> {
    let rows = usize::try_from(rows).map_err(|_| ErrorKind::InvalidData)?;
    let mut packed: Option<Range<usize>> = None;
    let mut taken = 0usize;
    let mut at = 0usize;
    while taken < rows {
        let page = page(chunk, at)?;
        let end = page
            .body
            .checked_add(page.size)
            .filter(|end| *end <= chunk.len())
            .ok_or(ErrorKind::UnexpectedEof)?;
        at = end;
        match page.kind {
            0 | 3 => {}
            2 => bail!(Unsupported, "parquet dictionary page"),
            _ => continue,
        }
        if page.encoding != 0 {
            bail!(Unsupported, "parquet page encoding");
        }
        let start = page
            .body
            .checked_add(page.levels)
            .filter(|start| *start <= end)
            .ok_or(ErrorKind::InvalidData)?;
        let stop = match physical.width() {
            Some(width) => page
                .values
                .checked_mul(width)
                .and_then(|span| start.checked_add(span))
                .filter(|stop| *stop <= end)
                .ok_or(ErrorKind::UnexpectedEof)?,
            None => end,
        };
        taken += page.values;
        packed = Some(match packed {
            None => start..stop,
            Some(done) => {
                chunk.copy_within(start..stop, done.end);
                done.start..done.end + (stop - start)
            }
        });
    }
    if taken != rows {
        bail!(InvalidData, "parquet value count");
    }
    Ok(packed.unwrap_or(0..0))
}
