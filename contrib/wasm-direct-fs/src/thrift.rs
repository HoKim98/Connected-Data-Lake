//! Thrift compact protocol for Parquet page headers and file footers.

use alloc::vec::Vec;

pub(crate) use crate::consts::thrift::{BINARY, I32, I64, LIST, STRUCT};
use crate::consts::thrift::{FALSE, TRUE};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)).cast_unsigned()
}

/// Encodes one top-level struct; nested structs open with `begin`.
pub(crate) struct Writer {
    bytes: Vec<u8>,
    last: Vec<i16>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self {
            bytes: Vec::new(),
            last: alloc::vec![0],
        }
    }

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

    pub(crate) fn i32(&mut self, id: i16, value: i32) {
        self.header(id, I32);
        self.varint(zigzag(i64::from(value)));
    }

    pub(crate) fn i64(&mut self, id: i16, value: i64) {
        self.header(id, I64);
        self.varint(zigzag(value));
    }

    pub(crate) fn binary(&mut self, id: i16, value: &[u8]) {
        self.header(id, BINARY);
        self.item_binary(value);
    }

    pub(crate) fn bool(&mut self, id: i16, value: bool) {
        self.header(id, if value { TRUE } else { FALSE });
    }

    pub(crate) fn begin(&mut self, id: i16) {
        self.header(id, STRUCT);
        self.last.push(0);
    }

    pub(crate) fn end(&mut self) {
        self.bytes.push(0);
        self.last.pop();
    }

    pub(crate) fn list(&mut self, id: i16, element: u8, length: usize) {
        self.header(id, LIST);
        match u8::try_from(length) {
            Ok(short @ 0..=14) => self.bytes.push((short << 4) | element),
            _ => {
                self.bytes.push(0xF0 | element);
                self.varint(u64::try_from(length).unwrap_or(u64::MAX));
            }
        }
    }

    pub(crate) fn item_i32(&mut self, value: i32) {
        self.varint(zigzag(i64::from(value)));
    }

    pub(crate) fn item_binary(&mut self, value: &[u8]) {
        self.varint(u64::try_from(value.len()).unwrap_or(u64::MAX));
        self.bytes.extend_from_slice(value);
    }

    /// Opens a struct element inside a list.
    pub(crate) fn item_begin(&mut self) {
        self.last.push(0);
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.bytes.push(0);
        self.bytes
    }
}

/// A decoded compact-protocol value.
pub(crate) enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Struct(Vec<(i16, Value)>),
    Other,
}

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pub(crate) at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8], at: usize) -> Self {
        Self { bytes, at }
    }

    fn byte(&mut self) -> Result<u8> {
        let byte = *self.bytes.get(self.at).ok_or(ErrorKind::UnexpectedEof)?;
        self.at += 1;
        Ok(byte)
    }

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

    fn signed(&mut self) -> Result<i64> {
        let value = self.varint()?;
        Ok((value >> 1).cast_signed() ^ -((value & 1).cast_signed()))
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(length).ok_or(ErrorKind::InvalidData)?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or(ErrorKind::UnexpectedEof)?;
        self.at = end;
        Ok(slice)
    }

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
                i16::try_from(self.signed()?)
                    .map_err(|_| ErrorKind::InvalidData)?
            } else {
                last + i16::from(delta)
            };
            last = id;
            let value = self.value(kind)?;
            fields.push((id, value));
        }
    }

    fn value(&mut self, kind: u8) -> Result<Value> {
        Ok(match kind {
            TRUE => Value::Int(1),
            FALSE => Value::Int(0),
            3 => Value::Int(i64::from(self.byte()?.cast_signed())),
            4..=6 => Value::Int(self.signed()?),
            7 => {
                self.take(8)?;
                Value::Other
            }
            BINARY => {
                let length = usize::try_from(self.varint()?)
                    .map_err(|_| ErrorKind::InvalidData)?;
                Value::Bytes(self.take(length)?.to_vec())
            }
            LIST | 10 => {
                let header = self.byte()?;
                let element = header & 0x0F;
                let mut length = u64::from(header >> 4);
                if length == 15 {
                    length = self.varint()?;
                }
                let mut items = Vec::new();
                for _ in 0..length {
                    items.push(match element {
                        TRUE | FALSE => Value::Int(i64::from(self.byte()?)),
                        other => self.value(other)?,
                    });
                }
                Value::List(items)
            }
            11 => {
                let length = self.varint()?;
                if length > 0 {
                    let kinds = self.byte()?;
                    for _ in 0..length {
                        self.value(kinds >> 4)?;
                        self.value(kinds & 0x0F)?;
                    }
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
    bytes: &'a [u8],
    pub(crate) at: usize,
    last: [i16; 8],
    depth: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) const fn new(bytes: &'a [u8], at: usize) -> Self {
        Self {
            bytes,
            at,
            last: [0; 8],
            depth: 0,
        }
    }

    fn byte(&mut self) -> Result<u8> {
        let byte = *self.bytes.get(self.at).ok_or(ErrorKind::UnexpectedEof)?;
        self.at += 1;
        Ok(byte)
    }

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

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(length).ok_or(ErrorKind::InvalidData)?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or(ErrorKind::UnexpectedEof)?;
        self.at = end;
        Ok(slice)
    }

    /// The next field header of the current struct as `(id, kind)`; `None`
    /// at its stop byte, which also steps out to the enclosing struct.
    pub(crate) fn field(&mut self) -> Result<Option<(i16, u8)>> {
        let byte = self.byte()?;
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
        let value = self.varint()?;
        Ok((value >> 1).cast_signed() ^ -((value & 1).cast_signed()))
    }

    /// One binary value, borrowed from the input.
    pub(crate) fn binary(&mut self) -> Result<&'a [u8]> {
        let length = usize::try_from(self.varint()?)
            .map_err(|_| ErrorKind::InvalidData)?;
        self.take(length)
    }

    /// One list header as `(element kind, count)`.
    pub(crate) fn list(&mut self) -> Result<(u8, usize)> {
        let header = self.byte()?;
        let mut length = u64::from(header >> 4);
        if length == 15 {
            length = self.varint()?;
        }
        Ok((
            header & 0x0F,
            usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?,
        ))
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

    /// Steps over one list or map element of `kind`: a boolean element
    /// takes one byte of its own.
    fn skip_element(&mut self, kind: u8) -> Result<()> {
        if matches!(kind, TRUE | FALSE) {
            self.byte().map(drop)
        } else {
            self.skip(kind)
        }
    }

    /// Steps over one field value of `kind`.
    pub(crate) fn skip(&mut self, kind: u8) -> Result<()> {
        match kind {
            TRUE | FALSE => {}
            3 => {
                self.byte()?;
            }
            4..=6 => {
                self.varint()?;
            }
            7 => {
                self.take(8)?;
            }
            BINARY => {
                self.binary()?;
            }
            LIST | 10 => {
                let (element, count) = self.list()?;
                for _ in 0..count {
                    self.skip_element(element)?;
                }
            }
            11 => {
                let count = self.varint()?;
                if count > 0 {
                    let kinds = self.byte()?;
                    for _ in 0..count {
                        self.skip_element(kinds >> 4)?;
                        self.skip_element(kinds & 0x0F)?;
                    }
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

pub(crate) fn field(fields: &[(i16, Value)], id: i16) -> Option<&Value> {
    fields
        .iter()
        .find(|(key, _)| *key == id)
        .map(|(_, value)| value)
}

pub(crate) fn int(fields: &[(i16, Value)], id: i16) -> Result<i64> {
    match field(fields, id) {
        Some(Value::Int(value)) => Ok(*value),
        _ => bail!(InvalidData, "missing thrift integer"),
    }
}

pub(crate) fn list(fields: &[(i16, Value)], id: i16) -> Result<&[Value]> {
    match field(fields, id) {
        Some(Value::List(items)) => Ok(items),
        _ => bail!(InvalidData, "missing thrift list"),
    }
}

pub(crate) fn structure(
    fields: &[(i16, Value)],
    id: i16,
) -> Result<&[(i16, Value)]> {
    match field(fields, id) {
        Some(Value::Struct(items)) => Ok(items),
        _ => bail!(InvalidData, "missing thrift struct"),
    }
}
