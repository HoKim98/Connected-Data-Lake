//! ONNX external-data metadata without filesystem access.

use crate::{consts::*, protobuf::Cursor};
use wasm_direct_core::math::consts::ZERO;

#[derive(Default)]
pub(crate) struct External<'a> {
    location: Option<&'a str>,
    offset: Option<usize>,
    length: Option<usize>,
}

fn number(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.bytes().try_fold(ZERO, |result, byte| {
        result
            .checked_mul(JSON_DECIMAL_RADIX)?
            .checked_add(usize::from(byte - b'0'))
    })
}

impl<'a> External<'a> {
    pub(crate) fn present(&self) -> bool {
        self.location.is_some()
            || self.offset.is_some()
            || self.length.is_some()
    }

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
            if slot.is_some() {
                return None;
            }
            *slot = Some(core::str::from_utf8(wire.bytes()?).ok()?);
        }
        let value = value?;
        match key? {
            "location" => {
                if self.location.is_some()
                    || value.is_empty()
                    || value.contains(['\\', ':', '\0'])
                    || value.split('/').any(|part| {
                        part.is_empty() || part == ".." || part == "."
                    })
                {
                    return None;
                }
                self.location = Some(value);
            }
            "offset" => {
                if self.offset.is_some() {
                    return None;
                }
                self.offset = Some(number(value)?);
            }
            "length" => {
                if self.length.is_some() {
                    return None;
                }
                self.length = Some(number(value)?);
            }
            // Checksummed and extension metadata require an explicit verifier.
            _ => return None,
        }
        Some(())
    }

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
