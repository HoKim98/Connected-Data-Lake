//! Safetensors framing. Header schema validation is a separate parsing step.

use crate::{consts::*, payload::Payload};
use wasm_direct_core::math::weights::Encoding;

/// Borrowed UTF-8 header and tensor byte buffer. Construction checks framing,
/// not JSON schema, duplicate names, or global payload coverage.
#[derive(Clone, Copy, Debug)]
pub struct Safetensors<'a> {
    header: &'a str,
    data: &'a [u8],
}

impl<'a> Safetensors<'a> {
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let length = u64::from_le_bytes(
            bytes.get(..SAFETENSORS_PREFIX_BYTES)?.try_into().ok()?,
        );
        let end = SAFETENSORS_PREFIX_BYTES
            .checked_add(usize::try_from(length).ok()?)?;
        let header =
            core::str::from_utf8(bytes.get(SAFETENSORS_PREFIX_BYTES..end)?)
                .ok()?;
        if header.as_bytes().first().copied() != Some(JSON_OBJECT_START) {
            return None;
        }
        Some(Self {
            header,
            data: bytes.get(end..)?,
        })
    }

    /// Builds a fully validated index for F32/F16/BF16 tensors. `TENSORS`
    /// also bounds the number of optional metadata entries.
    pub fn index<const TENSORS: usize, const RANK: usize>(
        &self,
    ) -> Option<crate::index::Index<'a, TENSORS, RANK>> {
        let index = crate::index::Index::parse(self.header, self.data);
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            format = "safetensors",
            valid = index.is_some(),
            "checkpoint index validation completed"
        );
        index
    }

    pub fn header(&self) -> &'a str {
        self.header
    }

    /// Resolves metadata offsets relative to the tensor buffer, not the file.
    pub fn payload<const RANK: usize, E: Encoding>(
        &self,
        range: core::ops::Range<usize>,
        dimensions: [usize; RANK],
        encoding: E,
    ) -> Option<Payload<'a, RANK, E>> {
        Payload::new(self.data.get(range)?, dimensions, encoding)
    }
}
