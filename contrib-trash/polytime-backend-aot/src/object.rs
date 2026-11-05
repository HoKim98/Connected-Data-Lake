//! The shape of one ahead-of-time object, and how it is written.
//!
//! An ahead-of-time image is every record's compiled body laid down at once,
//! so the object is an index over those bodies plus the call graph that
//! joining them produced. The graph is the part an eager backend alone
//! writes: it says, for every call site, whether the callee stands in the
//! image and the call binds straight to it, or whether a host trampoline
//! takes the call.

use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::Primitive};

pub(crate) use crate::consts::{
    EDGE_BYTES, HEADER_BYTES, MAGIC, NO_RECORD, RECORD_BYTES,
};

/// Where one record's compiled body sits in the object.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Placed {
    /// Byte length of the compiled body.
    pub(crate) length: u32,
    /// Byte offset from the start of the object.
    pub(crate) offset: u32,
    /// The record this body is compiled from.
    pub(crate) record: u32,
}

/// One call site, and what joining the image bound it to.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Edge {
    /// The record the call site lives in.
    pub(crate) caller: u32,
    /// The record it reaches, absent for a host trampoline.
    ///
    /// An `Option` in memory while the object format spells the absent case
    /// as [`NO_RECORD`], so every reader names the absent case at the type
    /// and a trampoline keeps its own spelling apart from record four
    /// thousand million.
    pub(crate) callee: Option<u32>,
    /// The call site's place in the caller's virtual code.
    pub(crate) site: u32,
}

/// Writes fixed-width fields into a caller's buffer.
pub(crate) struct Writer<'a> {
    bytes: &'a mut [u8],
    position: usize,
}

impl<'a> Writer<'a> {
    /// Opens a writer at the start of a caller's buffer.
    #[inline]
    pub(crate) const fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// Answers how far the writer has advanced.
    #[inline]
    pub(crate) const fn position(&self) -> usize {
        self.position
    }

    /// Writes one unsigned 16-bit field.
    #[inline]
    pub(crate) fn u16(&mut self, value: u16) -> Result<()> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes one unsigned 32-bit field.
    #[inline]
    pub(crate) fn u32(&mut self, value: u32) -> Result<()> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes raw bytes.
    pub(crate) fn bytes(&mut self, value: &[u8]) -> Result<()> {
        let end = self.position + value.len();
        let Some(slot) = self.bytes.get_mut(self.position..end) else {
            bail!(
                StorageFull,
                "the object needs {end} bytes and the buffer holds {}",
                self.bytes.len()
            );
        };
        slot.copy_from_slice(value);
        self.position = end;
        Ok(())
    }
}

/// Writes one object's index and call graph into a caller's buffer.
///
/// The bodies belong to the machine that emitted them, and this crate spells
/// zero instructions, so the caller lays the bodies after this table. What is
/// written here is what joining the records produced (where each body is
/// placed and what every call site bound to), so a reader learns from the
/// object what a timer would otherwise have to measure.
///
/// `code_start` and `code_bytes` describe the span the machine's bodies
/// occupy, so a loader maps the code before it walks the index.
/// Answers how far the writer advanced.
pub(crate) fn write(
    version: u16,
    records: &[Placed],
    edges: &[Edge],
    code_start: u32,
    code_bytes: u32,
    into: &mut [u8],
) -> Result<usize> {
    let mut writer = Writer::new(into);
    writer.bytes(&MAGIC)?;
    writer.u16(version)?;
    writer.u16(0)?;
    let (Some(record_count), Some(edge_count)) = (
        u32::try_from_usize(records.len()),
        u32::try_from_usize(edges.len()),
    ) else {
        bail!(
            StorageFull,
            "the table names more records or edges than its header counts"
        )
    };
    writer.u32(record_count)?;
    writer.u32(edge_count)?;
    writer.u32(code_bytes)?;
    writer.u32(code_start)?;
    for entry in records {
        writer.u32(entry.record)?;
        writer.u32(entry.offset)?;
        writer.u32(entry.length)?;
    }
    for edge in edges {
        writer.u32(edge.caller)?;
        writer.u32(edge.callee.unwrap_or(NO_RECORD))?;
        writer.u32(edge.site)?;
    }
    Ok(writer.position())
}
