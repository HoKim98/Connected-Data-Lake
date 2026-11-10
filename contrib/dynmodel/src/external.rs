//! ONNX external-data metadata over the caller's protobuf bytes.

use wasm_direct_core::math::consts::ZERO;

use crate::{consts::*, json::decimal, once, protobuf::Cursor};

/// The external-data entries of one ONNX tensor.
#[derive(Default)]
pub(crate) struct External<'a> {
    location: Option<&'a str>,
    offset: Option<usize>,
    length: Option<usize>,
}

impl<'a> External<'a> {
    /// Whether the tensor names any external-data entry.
    pub(crate) fn present(&self) -> bool {
        self.location.is_some()
            || self.offset.is_some()
            || self.length.is_some()
    }

    /// Reads one key-value entry, and stops on a repeated or unknown key.
    pub(crate) fn field(&mut self, bytes: &'a [u8]) -> Option<()> {
        let mut cursor = Cursor::new(bytes);
        let mut key = None;
        let mut value = None;
        while let Some((field, wire)) = cursor.next()? {
            let slot = match field {
                ONNX_EXTERNAL_KEY => &mut key,
                ONNX_EXTERNAL_VALUE => &mut value,
                _ => return None,
            };
            once(slot, core::str::from_utf8(wire.bytes()?).ok()?)?;
        }
        let value = value?;
        match Key::of(key?)? {
            Key::Location => {
                if value.is_empty()
                    || value.contains(['\\', ':', '\0'])
                    || value.split('/').any(|part| {
                        part.is_empty() || part == ".." || part == "."
                    })
                {
                    return None;
                }
                once(&mut self.location, value)
            }
            Key::Offset => once(&mut self.offset, decimal(value)?),
            Key::Length => once(&mut self.length, decimal(value)?),
        }
    }

    /// Reads the named file through `read` and answers its declared range.
    pub(crate) fn resolve(
        &self,
        mut read: impl FnMut(&str) -> Option<&'a [u8]>,
    ) -> Option<&'a [u8]> {
        let bytes = read(self.location?)?;
        let start = self.offset.unwrap_or(ZERO);
        let end = match self.length {
            Some(length) => start.checked_add(length)?,
            None => bytes.len(),
        };
        bytes.get(start..end)
    }
}

/// A key of an external-data entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Key {
    Location,
    Offset,
    Length,
}

impl Key {
    /// The key `text` names.
    fn of(text: &str) -> Option<Self> {
        match text {
            "location" => Some(Self::Location),
            "offset" => Some(Self::Offset),
            "length" => Some(Self::Length),
            // Checksummed and extension metadata take an explicit checker.
            _ => None,
        }
    }
}
