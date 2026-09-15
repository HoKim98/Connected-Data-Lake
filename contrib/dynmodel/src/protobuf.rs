//! Bounded borrowed protobuf wire traversal, without generated code.

use crate::consts::*;
use wasm_direct_core::math::consts::{ONE, ZERO};

#[derive(Clone, Copy)]
pub(crate) enum Value<'a> {
    Integer(u64),
    Bytes(&'a [u8]),
    Fixed,
}
impl<'a> Value<'a> {
    pub(crate) fn bytes(self) -> Option<&'a [u8]> {
        if let Self::Bytes(value) = self {
            Some(value)
        } else {
            None
        }
    }

    pub(crate) fn integer(self) -> Option<u64> {
        if let Self::Integer(value) = self {
            Some(value)
        } else {
            None
        }
    }
}

pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
}
impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub(crate) fn empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.bytes.split_at_checked(length)?;
        self.bytes = tail;
        Some(head)
    }

    pub(crate) fn integer(&mut self) -> Option<u64> {
        let mut value = u64::try_from(ZERO).ok()?;
        let mut shift = u32::try_from(ZERO).ok()?;
        loop {
            let byte = *self.take(ONE)?.first()?;
            if shift == PROTO_LAST_SHIFT && byte > u8::try_from(ONE).ok()? {
                return None;
            }
            value |= u64::from(byte & PROTO_VARINT_MASK) << shift;
            if byte & PROTO_CONTINUATION == u8::try_from(ZERO).ok()? {
                return Some(value);
            }
            shift += PROTO_VARINT_BITS;
        }
    }

    pub(crate) fn next(&mut self) -> Option<Option<(u32, Value<'a>)>> {
        if self.empty() {
            return Some(None);
        }
        let key = self.integer()?;
        let field = key >> PROTO_FIELD_SHIFT;
        if field == u64::try_from(ZERO).ok()? || field > PROTO_FIELD_MAX {
            return None;
        }
        let value = match key & PROTO_WIRE_MASK {
            PROTO_VARINT => Value::Integer(self.integer()?),
            PROTO_BYTES => {
                let length = usize::try_from(self.integer()?).ok()?;
                Value::Bytes(self.take(length)?)
            }
            PROTO_FIXED32 => {
                self.take(PROTO_U32_BYTES)?;
                Value::Fixed
            }
            PROTO_FIXED64 => {
                self.take(PROTO_U64_BYTES)?;
                Value::Fixed
            }
            _ => return None,
        };
        Some(Some((u32::try_from(field).ok()?, value)))
    }
}
