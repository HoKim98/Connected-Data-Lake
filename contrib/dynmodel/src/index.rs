//! A bounded index of checked Safetensors descriptors.

use wasm_direct_core::math::{
    consts::{ONE, ZERO},
    weights::{Dtype, Encoding},
};

use crate::{
    json::{Cursor, Text},
    once,
    payload::{Entries, Entry, Payload, elements},
};

/// Name lookup after complete schema, shape, duplicate and byte-coverage
/// checks. Capacity and maximum tensor rank are const parameters; active counts
/// vary.
#[derive(Debug)]
pub struct Index<'a, const TENSORS: usize, const RANK: usize> {
    entries: Entries<Text<'a>, TENSORS, RANK>,
    data: &'a [u8],
}

/// Reads the string-valued `__metadata__` object, holding at most `CAPACITY`
/// distinct keys.
fn metadata<const CAPACITY: usize>(cursor: &mut Cursor<'_>) -> Option<()> {
    let mut keys = [None; CAPACITY];
    let mut count = ZERO;
    cursor.object(|cursor, key| {
        if keys[..count]
            .iter()
            .flatten()
            .any(|old: &Text<'_>| *old == key)
        {
            return None;
        }
        *keys.get_mut(count)? = Some(key);
        count += ONE;
        cursor.text()?;
        Some(())
    })
}

/// Reads one tensor descriptor object: its dtype, its shape and its data
/// offsets, each exactly once.
fn descriptor<'a, const RANK: usize>(
    cursor: &mut Cursor<'a>,
    name: Text<'a>,
) -> Option<Entry<Text<'a>, RANK>> {
    let mut dimensions = [ZERO; RANK];
    let mut rank = None;
    let mut dtype = None;
    let mut range = None;
    cursor.object(|cursor, field| {
        if field.is("dtype") {
            let value = cursor.text()?;
            once(
                &mut dtype,
                if value.is("F32") {
                    Dtype::F32
                } else if value.is("F16") {
                    Dtype::F16
                } else if value.is("BF16") {
                    Dtype::BF16
                } else {
                    return None;
                },
            )
        } else if field.is("shape") {
            let mut count = ZERO;
            cursor.array(|cursor| {
                *dimensions.get_mut(count)? = cursor.integer()?;
                count += ONE;
                Some(())
            })?;
            once(&mut rank, count)
        } else if field.is("data_offsets") {
            cursor.require('[')?;
            let start = cursor.integer()?;
            cursor.require(',')?;
            let end = cursor.integer()?;
            cursor.require(']')?;
            once(&mut range, (start, end))
        } else {
            None
        }
    })?;
    let rank = rank?;
    let dtype = dtype?;
    let (start, end) = range?;
    let count = elements(dimensions.get(..rank)?)?;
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
    /// Reads a Safetensors JSON header over its tensor data.
    pub(crate) fn parse(header: &'a str, data: &'a [u8]) -> Option<Self> {
        let mut cursor = Cursor::new(header);
        let mut entries = Entries::new();
        let mut has_metadata = false;
        cursor.object(|cursor, name| {
            if name.is("__metadata__") {
                if has_metadata {
                    return None;
                }
                has_metadata = true;
                metadata::<TENSORS>(cursor)
            } else if entries.contains(name) {
                None
            } else {
                entries.push(descriptor(cursor, name)?)
            }
        })?;
        if !cursor.done() {
            return None;
        }
        entries.layout(data.len(), true)?;
        Some(Self { entries, data })
    }

    /// The number of tensors.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the index holds zero tensors.
    pub fn is_empty(&self) -> bool {
        self.entries.len() == ZERO
    }

    /// Decodes JSON escapes before matching; scalar rank zero is supported.
    pub fn tensor<const DIMENSIONS: usize>(
        &self,
        name: &str,
    ) -> Option<Payload<'a, DIMENSIONS, Dtype>> {
        self.entries
            .find(|entry| entry.is(name))?
            .payload(self.data)
    }
}
