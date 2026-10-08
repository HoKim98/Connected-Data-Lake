//! A bounded index of checked Safetensors descriptors.

use crate::{
    json::{Cursor, Text},
    payload::Payload,
};
use wasm_direct_core::math::{
    consts::{ONE, ZERO},
    weights::{Dtype, Encoding},
};

#[derive(Copy, Clone, Debug)]
struct Entry<'a, const RANK: usize> {
    name: Text<'a>,
    dimensions: [usize; RANK],
    rank: usize,
    dtype: Dtype,
    start: usize,
    end: usize,
}

/// Name lookup after complete schema, shape, duplicate and byte-coverage
/// checks. Capacity and maximum tensor rank are const parameters; active counts
/// vary.
#[derive(Debug)]
pub struct Index<'a, const TENSORS: usize, const RANK: usize> {
    entries: [Option<Entry<'a, RANK>>; TENSORS],
    data: &'a [u8],
    len: usize,
}

fn metadata<const CAPACITY: usize>(cursor: &mut Cursor<'_>) -> Option<()> {
    let mut keys = [None; CAPACITY];
    let mut count = ZERO;
    cursor.require('{')?;
    if cursor.take('}') {
        return Some(());
    }
    loop {
        let key = cursor.text()?;
        if keys[..count]
            .iter()
            .flatten()
            .any(|old: &Text<'_>| *old == key)
        {
            return None;
        }
        *keys.get_mut(count)? = Some(key);
        count += ONE;
        cursor.require(':')?;
        cursor.text()?;
        if cursor.take('}') {
            break;
        }
        cursor.require(',')?;
    }
    Some(())
}

fn descriptor<'a, const RANK: usize>(
    cursor: &mut Cursor<'a>,
    name: Text<'a>,
) -> Option<Entry<'a, RANK>> {
    let mut dimensions = [ZERO; RANK];
    let mut rank = None;
    let mut dtype = None;
    let mut range = None;
    cursor.require('{')?;
    loop {
        let field = cursor.text()?;
        cursor.require(':')?;
        if field.is("dtype") {
            if dtype.is_some() {
                return None;
            }
            let value = cursor.text()?;
            dtype = Some(if value.is("F32") {
                Dtype::F32
            } else if value.is("F16") {
                Dtype::F16
            } else if value.is("BF16") {
                Dtype::BF16
            } else {
                return None;
            });
        } else if field.is("shape") {
            if rank.is_some() {
                return None;
            }
            let mut count = ZERO;
            cursor.require('[')?;
            if !cursor.take(']') {
                loop {
                    *dimensions.get_mut(count)? = cursor.integer()?;
                    count += ONE;
                    if cursor.take(']') {
                        break;
                    }
                    cursor.require(',')?;
                }
            }
            rank = Some(count);
        } else if field.is("data_offsets") {
            if range.is_some() {
                return None;
            }
            cursor.require('[')?;
            let start = cursor.integer()?;
            cursor.require(',')?;
            let end = cursor.integer()?;
            cursor.require(']')?;
            range = Some((start, end));
        } else {
            return None;
        }
        if cursor.take('}') {
            break;
        }
        cursor.require(',')?;
    }
    let rank = rank?;
    let dtype = dtype?;
    let (start, end) = range?;
    let count = if dimensions[..rank].contains(&ZERO) {
        ZERO
    } else {
        dimensions[..rank]
            .iter()
            .try_fold(ONE, |value, &axis| value.checked_mul(axis))?
    };
    if end.checked_sub(start)? != count.checked_mul(dtype.bytes())? {
        return None;
    }
    Some(Entry {
        name,
        dimensions,
        rank,
        dtype,
        start,
        end,
    })
}

impl<'a, const TENSORS: usize, const RANK: usize> Index<'a, TENSORS, RANK> {
    pub(crate) fn parse(header: &'a str, data: &'a [u8]) -> Option<Self> {
        let mut cursor = Cursor::new(header);
        let mut entries: [Option<Entry<'a, RANK>>; TENSORS] = [None; TENSORS];
        let mut len = ZERO;
        let mut has_metadata = false;
        cursor.require('{')?;
        if !cursor.take('}') {
            loop {
                let name = cursor.text()?;
                cursor.require(':')?;
                if name.is("__metadata__") {
                    if has_metadata {
                        return None;
                    }
                    metadata::<TENSORS>(&mut cursor)?;
                    has_metadata = true;
                } else {
                    if entries[..len]
                        .iter()
                        .flatten()
                        .any(|old| old.name == name)
                    {
                        return None;
                    }
                    let entry = descriptor(&mut cursor, name)?;
                    if entry.end > data.len() {
                        return None;
                    }
                    *entries.get_mut(len)? = Some(entry);
                    len += ONE;
                }
                if cursor.take('}') {
                    break;
                }
                cursor.require(',')?;
            }
        }
        if !cursor.done() {
            return None;
        }
        entries[..len].sort_unstable_by_key(|entry| {
            entry.map(|value| (value.start, value.end))
        });
        let mut end = ZERO;
        for entry in entries[..len].iter().flatten() {
            if entry.start != end {
                return None;
            }
            end = entry.end;
        }
        if end != data.len() {
            return None;
        }
        Some(Self { entries, data, len })
    }

    /// The number of tensors.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the index holds zero tensors.
    pub fn is_empty(&self) -> bool {
        self.len == ZERO
    }

    /// Decodes JSON escapes before matching; scalar rank zero is supported.
    pub fn tensor<const DIMENSIONS: usize>(
        &self,
        name: &str,
    ) -> Option<Payload<'a, DIMENSIONS, Dtype>> {
        let entry = self.entries[..self.len]
            .iter()
            .flatten()
            .find(|entry| entry.name.is(name))?;
        if entry.rank != DIMENSIONS {
            return None;
        }
        Payload::new(
            self.data.get(entry.start..entry.end)?,
            entry.dimensions[..entry.rank].try_into().ok()?,
            entry.dtype,
        )
    }
}
