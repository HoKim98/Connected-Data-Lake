//! Bounded, borrowed GGUF v3 tensor import (explicit little endian).

use crate::{consts::*, payload::Payload};
use wasm_direct_core::math::{
    consts::{ONE, ZERO},
    weights::{Dtype, Encoding},
};

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(length)?;
        let bytes = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(
            self.take(GGUF_U32_BYTES)?.try_into().ok()?,
        ))
    }

    fn size(&mut self) -> Option<usize> {
        usize::try_from(u64::from_le_bytes(
            self.take(GGUF_U64_BYTES)?.try_into().ok()?,
        ))
        .ok()
    }

    fn text(&mut self) -> Option<&'a str> {
        let length = self.size()?;
        core::str::from_utf8(self.take(length)?).ok()
    }

    /// Iterative traversal avoids recursive guest calls even for nested arrays.
    fn skip<const DEPTH: usize>(&mut self, kind: u32) -> Option<()> {
        let mut parents = [None; DEPTH];
        let mut depth = ZERO;
        let mut current = (kind, ONE);
        loop {
            let (kind, remaining) = current;
            let width = *GGUF_VALUE_WIDTHS.get(usize::try_from(kind).ok()?)?;
            if remaining == ZERO {
                if depth == ZERO {
                    return Some(());
                }
                depth -= ONE;
                current = parents[depth].take()?;
                continue;
            }
            current.1 -= ONE;
            match kind {
                GGUF_VALUE_ARRAY => {
                    let child = self.u32()?;
                    GGUF_VALUE_WIDTHS.get(usize::try_from(child).ok()?)?;
                    let count = self.size()?;
                    if count > self.bytes.len().checked_sub(self.offset)? {
                        return None;
                    }
                    if count != ZERO {
                        *parents.get_mut(depth)? = Some(current);
                        depth += ONE;
                        current = (child, count);
                    }
                }
                GGUF_VALUE_STRING => {
                    self.text()?;
                }
                GGUF_VALUE_BOOL => {
                    if self.take(width)?[ZERO] > GGUF_BOOL_MAX {
                        return None;
                    }
                }
                _ => {
                    self.take(width)?;
                }
            }
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct Entry<'a, const RANK: usize> {
    name: &'a str,
    dimensions: [usize; RANK],
    rank: usize,
    dtype: Dtype,
    start: usize,
    end: usize,
}

/// Const bounds for tensor count, rank, metadata count and array nesting.
/// Decodes F32/F16/BF16 and Q4_0/Q8_0 version-two blocks.
#[derive(Debug)]
pub struct Gguf<
    'a,
    const TENSORS: usize,
    const RANK: usize,
    const METADATA: usize = TENSORS,
    const DEPTH: usize = GGUF_METADATA_DEPTH,
> {
    entries: [Option<Entry<'a, RANK>>; TENSORS],
    data: &'a [u8],
    len: usize,
}

fn aligned(value: usize, alignment: usize) -> Option<usize> {
    let remainder = value.checked_rem(alignment)?;
    value.checked_add((alignment - remainder) % alignment)
}

impl<
    'a,
    const TENSORS: usize,
    const RANK: usize,
    const METADATA: usize,
    const DEPTH: usize,
> Gguf<'a, TENSORS, RANK, METADATA, DEPTH>
{
    /// Reads the header, metadata and tensor descriptors and checks the data
    /// layout.
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let mut cursor = Cursor {
            bytes,
            offset: ZERO,
        };
        if cursor.take(GGUF_MAGIC.len())? != GGUF_MAGIC
            || cursor.u32()? != GGUF_VERSION
        {
            return None;
        }
        let len = cursor.size()?;
        let metadata = cursor.size()?;
        if len > TENSORS || metadata > METADATA {
            return None;
        }
        let mut keys = [None; METADATA];
        let mut alignment = None;
        let mut quantization = None;
        for index in ZERO..metadata {
            let key = cursor.text()?;
            if key.is_empty()
                || key.len() > GGUF_KEY_BYTES
                || !key.is_ascii()
                || key.split('.').any(|part| {
                    part.is_empty()
                        || !part.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || b == b'_'
                        })
                })
                || keys[..index].contains(&Some(key))
            {
                return None;
            }
            keys[index] = Some(key);
            let kind = cursor.u32()?;
            if key == "general.alignment" {
                if kind != GGUF_VALUE_U32 {
                    return None;
                }
                let value = usize::try_from(cursor.u32()?).ok()?;
                if value == ZERO || value % GGUF_ALIGNMENT_UNIT != ZERO {
                    return None;
                }
                alignment = Some(value);
            } else if key == "general.quantization_version" {
                if kind != GGUF_VALUE_U32 {
                    return None;
                }
                quantization = Some(cursor.u32()?);
            } else {
                cursor.skip::<DEPTH>(kind)?;
            }
        }
        let alignment = alignment.unwrap_or(GGUF_ALIGNMENT);
        let mut entries: [Option<Entry<'a, RANK>>; TENSORS] = [None; TENSORS];
        for index in ZERO..len {
            let name = cursor.text()?;
            if name.is_empty()
                || name.len() > GGUF_NAME_BYTES
                || entries[..index]
                    .iter()
                    .flatten()
                    .any(|old| old.name == name)
            {
                return None;
            }
            let rank = usize::try_from(cursor.u32()?).ok()?;
            if rank > RANK || rank > GGUF_MAX_RANK {
                return None;
            }
            let mut dimensions = [ZERO; RANK];
            for axis in (ZERO..rank).rev() {
                dimensions[axis] = cursor.size()?;
            }
            let dtype = match cursor.u32()? {
                GGUF_TYPE_F32 => Dtype::F32,
                GGUF_TYPE_F16 => Dtype::F16,
                GGUF_TYPE_BF16 => Dtype::BF16,
                GGUF_TYPE_Q4_0 => Dtype::Q4_0,
                GGUF_TYPE_Q8_0 => Dtype::Q8_0,
                _ => return None,
            };
            let block = dtype.elements();
            if block != ONE
                && (quantization != Some(GGUF_QUANTIZATION_VERSION)
                    || rank == ZERO
                    || dimensions[rank - ONE] % block != ZERO)
            {
                return None;
            }
            let count = if dimensions[..rank].contains(&ZERO) {
                ZERO
            } else {
                dimensions[..rank]
                    .iter()
                    .try_fold(ONE, |n, &dim| n.checked_mul(dim))?
            };
            let start = cursor.size()?;
            if start % alignment != ZERO {
                return None;
            }
            let end = start
                .checked_add((count / block).checked_mul(dtype.bytes())?)?;
            entries[index] = Some(Entry {
                name,
                dimensions,
                rank,
                dtype,
                start,
                end,
            });
        }
        let data_start = aligned(cursor.offset, alignment)?;
        if cursor
            .take(data_start.checked_sub(cursor.offset)?)?
            .iter()
            .any(|&b| b != GGUF_PADDING)
        {
            return None;
        }
        let data = bytes.get(data_start..)?;
        entries[..len].sort_unstable_by_key(|entry| {
            entry.map(|entry| (entry.start, entry.end))
        });
        let mut end = ZERO;
        for entry in entries[..len].iter().flatten() {
            if entry.start < end || entry.end > data.len() {
                return None;
            }
            end = entry.end;
        }
        ::wasm_direct_core::tracing::info!(
            tensors = len,
            "GGUF index check completed"
        );
        Some(Self { entries, data, len })
    }

    /// The number of tensors.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the checkpoint holds zero tensors.
    pub fn is_empty(&self) -> bool {
        self.len == ZERO
    }

    /// Shape is returned in conventional row-major order (GGML axes reversed).
    pub fn tensor<const DIMENSIONS: usize>(
        &self,
        name: &str,
    ) -> Option<Payload<'a, DIMENSIONS, Dtype>> {
        let entry = self.entries[..self.len]
            .iter()
            .flatten()
            .find(|entry| entry.name == name)?;
        if entry.rank != DIMENSIONS {
            return None;
        }
        let dimensions = entry.dimensions.get(..DIMENSIONS)?.try_into().ok()?;
        Payload::new(
            self.data.get(entry.start..entry.end)?,
            dimensions,
            entry.dtype,
        )
    }
}
