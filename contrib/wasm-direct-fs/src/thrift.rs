//! Thrift compact protocol for Parquet page headers and file footers.

use alloc::vec::Vec;

pub(crate) use crate::consts::thrift::{BINARY, I32, I64, LIST, STRUCT};
use crate::consts::thrift::{
    BYTE, DEPTH, DOUBLE, FALSE, I16, LONG_LIST, MAP, SET, TRUE,
};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

/// The zigzag form of `value`: small magnitudes take small varints.
fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)).cast_unsigned()
}

/// Encodes one top-level struct; nested structs open with `begin`.
pub(crate) struct Writer {
    bytes: Vec<u8>,
    last: Vec<i16>,
}

impl Writer {
    /// An empty top-level struct.
    pub(crate) fn new() -> Self {
        Self {
            bytes: Vec::new(),
            last: alloc::vec![0],
        }
    }

    /// One unsigned varint.
    fn varint(&mut self, mut value: u64) {
        loop {
            let low = u8::try_from(value & 0x7F).unwrap_or_default();
            value >>= 7;
            if value == 0 {
                self.bytes.push(low);
                return;
            }
            self.bytes.push(low | 0x80);
        }
    }

    /// One field header: the id as a delta from the last one, else in full.
    fn header(&mut self, id: i16, kind: u8) {
        let last = self.last.last().copied().unwrap_or_default();
        let delta = id - last;
        match u8::try_from(delta) {
            Ok(delta @ 1..=15) => self.bytes.push((delta << 4) | kind),
            _ => {
                self.bytes.push(kind);
                self.varint(zigzag(i64::from(id)));
            }
        }
        if let Some(slot) = self.last.last_mut() {
            *slot = id;
        }
    }

    /// One `i32` field.
    pub(crate) fn i32(&mut self, id: i16, value: i32) {
        self.header(id, I32);
        self.varint(zigzag(i64::from(value)));
    }

    /// One `i64` field.
    pub(crate) fn i64(&mut self, id: i16, value: i64) {
        self.header(id, I64);
        self.varint(zigzag(value));
    }

    /// One binary field.
    pub(crate) fn binary(&mut self, id: i16, value: &[u8]) {
        self.header(id, BINARY);
        self.item_binary(value);
    }

    /// One boolean field, its value carried in the field type.
    pub(crate) fn bool(&mut self, id: i16, value: bool) {
        self.header(id, if value { TRUE } else { FALSE });
    }

    /// Opens a nested struct field.
    pub(crate) fn begin(&mut self, id: i16) {
        self.header(id, STRUCT);
        self.last.push(0);
    }

    /// Closes the innermost open struct.
    pub(crate) fn end(&mut self) {
        self.bytes.push(0);
        self.last.pop();
    }

    /// One list field header; its `length` items follow.
    pub(crate) fn list(&mut self, id: i16, element: u8, length: usize) {
        self.header(id, LIST);
        match u8::try_from(length) {
            Ok(short) if short < LONG_LIST => {
                self.bytes.push((short << 4) | element);
            }
            _ => {
                self.bytes.push((LONG_LIST << 4) | element);
                self.varint(u64::try_from(length).unwrap_or(u64::MAX));
            }
        }
    }

    /// One `i32` list item.
    pub(crate) fn item_i32(&mut self, value: i32) {
        self.varint(zigzag(i64::from(value)));
    }

    /// One binary list item.
    pub(crate) fn item_binary(&mut self, value: &[u8]) {
        self.varint(u64::try_from(value.len()).unwrap_or(u64::MAX));
        self.bytes.extend_from_slice(value);
    }

    /// Opens a struct element inside a list.
    pub(crate) fn item_begin(&mut self) {
        self.last.push(0);
    }

    /// Closes the top-level struct and answers its bytes.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.bytes.push(0);
        self.bytes
    }
}

/// A decoded compact-protocol value.
pub(crate) enum Value {
    /// A boolean, byte or zigzag integer.
    Int(i64),
    /// A binary or string value.
    Bytes(Vec<u8>),
    /// A list or set.
    List(Vec<Value>),
    /// A struct as `(field id, value)` pairs.
    Struct(Vec<(i16, Value)>),
    /// A double or map, stepped over.
    Other,
}

/// Compact-protocol input: the bytes and the read position.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pub(crate) at: usize,
}

impl<'a> Reader<'a> {
    /// Reads `bytes` from `at`.
    pub(crate) const fn new(bytes: &'a [u8], at: usize) -> Self {
        Self { bytes, at }
    }

    /// One byte.
    fn byte(&mut self) -> Result<u8> {
        let byte = *self.bytes.get(self.at).ok_or(ErrorKind::UnexpectedEof)?;
        self.at += 1;
        Ok(byte)
    }

    /// One unsigned varint of up to ten bytes.
    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!(InvalidData, "thrift varint overflow")
    }

    /// One zigzag integer: an `i16`, `i32` or `i64` value.
    fn int(&mut self) -> Result<i64> {
        let value = self.varint()?;
        Ok((value >> 1).cast_signed() ^ -((value & 1).cast_signed()))
    }

    /// The next `length` bytes, borrowed from the input.
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(length).ok_or(ErrorKind::InvalidData)?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or(ErrorKind::UnexpectedEof)?;
        self.at = end;
        Ok(slice)
    }

    /// One binary value, borrowed from the input.
    fn binary(&mut self) -> Result<&'a [u8]> {
        let length = usize::try_from(self.varint()?)
            .map_err(|_| ErrorKind::InvalidData)?;
        self.take(length)
    }

    /// One list or set header as `(element kind, count)`.
    fn list(&mut self) -> Result<(u8, usize)> {
        let header = self.byte()?;
        let mut length = u64::from(header >> 4);
        if length == u64::from(LONG_LIST) {
            length = self.varint()?;
        }
        Ok((
            header & 0x0F,
            usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?,
        ))
    }

    /// One map header as `(key kind, value kind, count)`.
    fn map(&mut self) -> Result<(u8, u8, u64)> {
        let count = self.varint()?;
        if count == 0 {
            return Ok((0, 0, 0));
        }
        let kinds = self.byte()?;
        Ok((kinds >> 4, kinds & 0x0F, count))
    }

    /// One struct, decoded field by field up to its stop byte.
    pub(crate) fn structure(&mut self) -> Result<Vec<(i16, Value)>> {
        let mut fields = Vec::new();
        let mut last = 0i16;
        loop {
            let byte = self.byte()?;
            if byte == 0 {
                return Ok(fields);
            }
            let kind = byte & 0x0F;
            let delta = byte >> 4;
            let id = if delta == 0 {
                i16::try_from(self.int()?)
                    .map_err(|_| ErrorKind::InvalidData)?
            } else {
                last + i16::from(delta)
            };
            last = id;
            let value = self.value(kind)?;
            fields.push((id, value));
        }
    }

    /// One list, set or map element of `kind`: a boolean element takes one
    /// byte of its own.
    fn element(&mut self, kind: u8) -> Result<Value> {
        match kind {
            TRUE | FALSE => Ok(Value::Int(i64::from(self.byte()?))),
            other => self.value(other),
        }
    }

    /// One field value of `kind`.
    fn value(&mut self, kind: u8) -> Result<Value> {
        Ok(match kind {
            TRUE => Value::Int(1),
            FALSE => Value::Int(0),
            BYTE => Value::Int(i64::from(self.byte()?.cast_signed())),
            I16..=I64 => Value::Int(self.int()?),
            DOUBLE => {
                self.take(8)?;
                Value::Other
            }
            BINARY => Value::Bytes(self.binary()?.to_vec()),
            LIST | SET => {
                let (element, count) = self.list()?;
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(self.element(element)?);
                }
                Value::List(items)
            }
            MAP => {
                let (key, value, count) = self.map()?;
                for _ in 0..count {
                    self.element(key)?;
                    self.element(value)?;
                }
                Value::Other
            }
            STRUCT => Value::Struct(self.structure()?),
            _ => bail!(InvalidData, "unknown thrift type"),
        })
    }
}

/// Reads compact-protocol fields in place, one at a time, with zero
/// allocations: the reader of footers and page headers on the lookup path.
/// It starts inside one struct; [`Cursor::enter`] steps into a nested
/// struct, and the stop byte of a struct steps back out.
pub(crate) struct Cursor<'a> {
    input: Reader<'a>,
    last: [i16; DEPTH],
    depth: usize,
}

impl<'a> Cursor<'a> {
    /// Reads the fields of the struct at `at` of `bytes`.
    pub(crate) const fn new(bytes: &'a [u8], at: usize) -> Self {
        Self {
            input: Reader::new(bytes, at),
            last: [0; DEPTH],
            depth: 0,
        }
    }

    /// The read position.
    pub(crate) const fn at(&self) -> usize {
        self.input.at
    }

    /// The next field header of the current struct as `(id, kind)`; `None`
    /// at its stop byte, which also steps out to the enclosing struct.
    pub(crate) fn field(&mut self) -> Result<Option<(i16, u8)>> {
        let byte = self.input.byte()?;
        if byte == 0 {
            self.depth = self.depth.saturating_sub(1);
            return Ok(None);
        }
        let kind = byte & 0x0F;
        let delta = byte >> 4;
        let id = if delta == 0 {
            i16::try_from(self.int()?).map_err(|_| ErrorKind::InvalidData)?
        } else {
            self.last[self.depth]
                .checked_add(i16::from(delta))
                .ok_or(ErrorKind::InvalidData)?
        };
        self.last[self.depth] = id;
        Ok(Some((id, kind)))
    }

    /// One zigzag integer: an `i16`, `i32` or `i64` value.
    pub(crate) fn int(&mut self) -> Result<i64> {
        self.input.int()
    }

    /// One binary value, borrowed from the input.
    pub(crate) fn binary(&mut self) -> Result<&'a [u8]> {
        self.input.binary()
    }

    /// One list header as `(element kind, count)`.
    pub(crate) fn list(&mut self) -> Result<(u8, usize)> {
        self.input.list()
    }

    /// Steps into a nested struct: a struct field or a struct list element.
    pub(crate) fn enter(&mut self) -> Result<()> {
        if self.depth + 1 >= self.last.len() {
            bail!(InvalidData, "thrift nesting too deep");
        }
        self.depth += 1;
        self.last[self.depth] = 0;
        Ok(())
    }

    /// Steps over one list, set or map element of `kind`: a boolean element
    /// takes one byte of its own.
    fn skip_element(&mut self, kind: u8) -> Result<()> {
        if matches!(kind, TRUE | FALSE) {
            self.input.byte().map(drop)
        } else {
            self.skip(kind)
        }
    }

    /// Steps over one field value of `kind`.
    pub(crate) fn skip(&mut self, kind: u8) -> Result<()> {
        match kind {
            TRUE | FALSE => {}
            BYTE => {
                self.input.byte()?;
            }
            I16..=I64 => {
                self.input.varint()?;
            }
            DOUBLE => {
                self.input.take(8)?;
            }
            BINARY => {
                self.binary()?;
            }
            LIST | SET => {
                let (element, count) = self.list()?;
                for _ in 0..count {
                    self.skip_element(element)?;
                }
            }
            MAP => {
                let (key, value, count) = self.input.map()?;
                for _ in 0..count {
                    self.skip_element(key)?;
                    self.skip_element(value)?;
                }
            }
            STRUCT => {
                self.enter()?;
                while let Some((_, kind)) = self.field()? {
                    self.skip(kind)?;
                }
            }
            _ => bail!(InvalidData, "unknown thrift type"),
        }
        Ok(())
    }
}

/// The value of field `id`.
pub(crate) fn field(fields: &[(i16, Value)], id: i16) -> Option<&Value> {
    fields
        .iter()
        .find(|(key, _)| *key == id)
        .map(|(_, value)| value)
}

/// The integer field `id`.
pub(crate) fn int(fields: &[(i16, Value)], id: i16) -> Result<i64> {
    match field(fields, id) {
        Some(Value::Int(value)) => Ok(*value),
        _ => bail!(InvalidData, "missing thrift integer"),
    }
}

/// The list field `id`.
pub(crate) fn list(fields: &[(i16, Value)], id: i16) -> Result<&[Value]> {
    match field(fields, id) {
        Some(Value::List(items)) => Ok(items),
        _ => bail!(InvalidData, "missing thrift list"),
    }
}

/// The struct field `id`.
pub(crate) fn structure(
    fields: &[(i16, Value)],
    id: i16,
) -> Result<&[(i16, Value)]> {
    match field(fields, id) {
        Some(Value::Struct(items)) => Ok(items),
        _ => bail!(InvalidData, "missing thrift struct"),
    }
}
