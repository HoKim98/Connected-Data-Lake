//! The bounded little-endian reader and writer every `POBJ` field goes
//! through.

use alloc::{borrow::ToOwned, string::String, vec::Vec};

use crate::consts::object::{MAX_BLOB, MAX_RECORDS};

/// The bytes of one object, written field by field.
#[derive(Default)]
pub(super) struct Writer(pub(super) Vec<u8>);

impl Writer {
    pub(super) fn blob(&mut self, value: &[u8]) -> Result<(), String> {
        if value.len() > MAX_BLOB {
            return Err(
                "compiler-private PolyASM object blob limit exceeded".to_owned()
            );
        }
        let length = u32::try_from(value.len()).map_err(|_| {
            "compiler-private PolyASM object blob exceeds u32".to_owned()
        })?;
        self.u32(length);
        self.bytes(value);
        Ok(())
    }

    pub(super) fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    pub(super) fn bytes(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value);
    }

    pub(super) fn count(&mut self, value: usize) -> Result<(), String> {
        if value > MAX_RECORDS {
            return Err(
                "compiler-private PolyASM object record limit exceeded"
                    .to_owned(),
            );
        }
        let value = u32::try_from(value).map_err(|_| {
            "compiler-private PolyASM object count exceeds u32".to_owned()
        })?;
        self.u32(value);
        Ok(())
    }

    pub(super) fn i64(&mut self, value: i64) {
        self.bytes(&value.to_le_bytes());
    }

    pub(super) fn optional_blob(
        &mut self,
        value: Option<&[u8]>,
    ) -> Result<(), String> {
        self.byte(u8::from(value.is_some()));
        if let Some(value) = value {
            self.blob(value)?;
        }
        Ok(())
    }

    pub(super) fn optional_string(
        &mut self,
        value: Option<&str>,
    ) -> Result<(), String> {
        self.byte(u8::from(value.is_some()));
        if let Some(value) = value {
            self.string(value)?;
        }
        Ok(())
    }

    pub(super) fn optional_u16(&mut self, value: Option<u16>) {
        self.byte(u8::from(value.is_some()));
        if let Some(value) = value {
            self.u16(value);
        }
    }

    pub(super) fn optional_u32(&mut self, value: Option<u32>) {
        self.byte(u8::from(value.is_some()));
        if let Some(value) = value {
            self.u32(value);
        }
    }

    pub(super) fn string(&mut self, value: &str) -> Result<(), String> {
        self.blob(value.as_bytes())
    }

    pub(super) fn u16(&mut self, value: u16) {
        self.bytes(&value.to_le_bytes());
    }

    pub(super) fn u32(&mut self, value: u32) {
        self.bytes(&value.to_le_bytes());
    }

    pub(super) fn u64(&mut self, value: u64) {
        self.bytes(&value.to_le_bytes());
    }
}

/// A cursor over the bytes of one object, or of a run of objects.
pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn blob(&mut self) -> Result<Vec<u8>, String> {
        let length = self.length()?;
        if length > MAX_BLOB {
            return Err(
                "compiler-private PolyASM object blob limit exceeded".to_owned()
            );
        }
        Ok(self.bytes(length)?.to_vec())
    }

    pub(super) fn boolean(&mut self) -> Result<bool, String> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(
                "invalid boolean in compiler-private PolyASM object".to_owned()
            ),
        }
    }

    pub(super) fn byte(&mut self) -> Result<u8, String> {
        let [byte] = self.array::<1>()?;
        Ok(byte)
    }

    pub(super) fn bytes(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| {
                "truncated compiler-private PolyASM object".to_owned()
            })?;
        let value = self.bytes.get(self.offset..end).ok_or_else(|| {
            "truncated compiler-private PolyASM object".to_owned()
        })?;
        self.offset = end;
        Ok(value)
    }

    pub(super) fn count(&mut self) -> Result<usize, String> {
        let count = self.length()?;
        if count > MAX_RECORDS {
            return Err(
                "compiler-private PolyASM object record limit exceeded"
                    .to_owned(),
            );
        }
        Ok(count)
    }

    pub(super) fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub(super) fn optional_blob(&mut self) -> Result<Option<Vec<u8>>, String> {
        self.boolean()?.then(|| self.blob()).transpose()
    }

    pub(super) fn optional_string(&mut self) -> Result<Option<String>, String> {
        self.boolean()?.then(|| self.string()).transpose()
    }

    pub(super) fn optional_u16(&mut self) -> Result<Option<u16>, String> {
        self.boolean()?.then(|| self.u16()).transpose()
    }

    pub(super) fn optional_u32(&mut self) -> Result<Option<u32>, String> {
        self.boolean()?.then(|| self.u32()).transpose()
    }

    pub(super) fn string(&mut self) -> Result<String, String> {
        String::from_utf8(self.blob()?).map_err(|_| {
            "non-UTF-8 name in compiler-private PolyASM object".to_owned()
        })
    }

    pub(super) fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(super) fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(super) fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Reads one fixed-width field.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        <[u8; N]>::try_from(self.bytes(N)?).map_err(|_| {
            "truncated compiler-private PolyASM object".to_owned()
        })
    }

    /// Reads one `u32` length as a host count.
    fn length(&mut self) -> Result<usize, String> {
        usize::try_from(self.u32()?).map_err(|_| {
            "compiler-private PolyASM object count exceeds the host".to_owned()
        })
    }
}
