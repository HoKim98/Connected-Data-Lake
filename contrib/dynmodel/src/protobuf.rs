//! Bounded borrowed protobuf wire traversal over hand-written field readers.

use wasm_direct_core::math::consts::ONE;

use crate::consts::*;

/// One protobuf field value, as its wire type spells it.
#[derive(Copy, Clone)]
pub(crate) enum Value<'a> {
    /// A varint.
    Integer(u64),
    /// A length-delimited byte run.
    Bytes(&'a [u8]),
    /// A fixed-width value this crate steps over.
    Fixed,
}

impl<'a> Value<'a> {
    /// The byte run of a length-delimited value.
    pub(crate) fn bytes(self) -> Option<&'a [u8]> {
        if let Self::Bytes(value) = self {
            Some(value)
        } else {
            None
        }
    }

    /// The integer of a varint value.
    pub(crate) fn integer(self) -> Option<u64> {
        if let Self::Integer(value) = self {
            Some(value)
        } else {
            None
        }
    }
}

/// A forward reader over the remaining protobuf bytes.
pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    /// Starts reading at the beginning of `bytes`.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Whether the cursor stands at the end of its bytes.
    pub(crate) fn empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Takes the next `length` bytes.
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.bytes.split_at_checked(length)?;
        self.bytes = tail;
        Some(head)
    }

    /// Reads one varint, and stops on one wider than 64 bits.
    pub(crate) fn integer(&mut self) -> Option<u64> {
        let mut value = PROTO_ZERO;
        let mut shift = PROTO_SHIFT_START;
        loop {
            let byte = *self.take(ONE)?.first()?;
            if shift == PROTO_LAST_SHIFT && byte > PROTO_LAST_MAX {
                return None;
            }
            value |= u64::from(byte & PROTO_VARINT_MASK) << shift;
            if byte & PROTO_CONTINUATION == PROTO_FINAL {
                return Some(value);
            }
            shift += PROTO_VARINT_BITS;
        }
    }

    /// Reads the next field and its value: `Some(None)` at the end and
    /// `None` on malformed bytes.
    pub(crate) fn next(&mut self) -> Option<Option<(u32, Value<'a>)>> {
        if self.empty() {
            return Some(None);
        }
        let key = self.integer()?;
        let field = key >> PROTO_FIELD_SHIFT;
        if field == PROTO_ZERO || field > PROTO_FIELD_MAX {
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
