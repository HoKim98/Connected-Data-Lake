//! The shape of one ahead-of-time object, and how to read it back.
//!
//! An ahead-of-time image is every record's compiled body laid down at once,
//! so the object is an index over those bodies plus the call graph that
//! joining them produced. The graph is the part a lazy backend cannot write:
//! it says, for every call site, whether the callee was already present and
//! the call was therefore bound straight to it, or whether it was left to a
//! host trampoline.

use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::Primitive};

/// The object magic.
pub const MAGIC: [u8; 4] = *b"PAOT";

/// Fixed byte size of the object header.
pub const HEADER_BYTES: usize = 24;

/// Fixed byte size of one record index entry.
pub const RECORD_BYTES: usize = 12;

/// Fixed byte size of one call-graph edge.
pub const EDGE_BYTES: usize = 12;

/// The callee an edge carries on disk where it reached no record.
///
/// This one is the object format's, not the program's: an edge occupies a
/// fixed [`EDGE_BYTES`] on disk and its callee field is four bytes wide
/// whether or not a record was bound, so the absent case has to have a
/// spelling in those four bytes. In memory it is [`Edge::callee`], an
/// `Option`, and the sentinel exists only between [`emit`] and [`shape`].
pub const NO_RECORD: u32 = u32::MAX;

/// Where one record's compiled body sits in the object.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Placed {
    /// Byte length of the compiled body.
    pub length: u32,
    /// Byte offset from the start of the object.
    pub offset: u32,
    /// The record this body was compiled from.
    pub record: u32,
}

/// One call site, and what joining the image bound it to.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Edge {
    /// The record the call site lives in.
    pub caller: u32,
    /// The record it reaches, absent for a host trampoline.
    ///
    /// An `Option` in memory even though the object format spells the absent
    /// case as [`NO_RECORD`]: a reader that forgot the comparison would
    /// otherwise bind a trampoline to record four thousand million.
    pub callee: Option<u32>,
    /// The call site's place in the caller's virtual code.
    pub site: u32,
}

impl Edge {
    /// Answers whether this call reaches a record directly.
    #[inline]
    pub const fn is_bound(&self) -> bool {
        self.callee.is_some()
    }
}

/// What one emitted object turned out to be.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AotShape {
    /// Call sites, in caller order.
    pub edges: Vec<Edge>,
    /// Compiled bodies, in record order.
    pub records: Vec<Placed>,
    /// Bytes of compiled body the object carries.
    pub code_bytes: u32,
    /// The version the emitting backend stamped.
    pub version: u16,
}

impl AotShape {
    /// Answers how many call sites were bound straight to a record.
    #[inline]
    pub fn bound(&self) -> usize {
        self.edges.iter().filter(|edge| edge.is_bound()).count()
    }

    /// Answers how many call sites were left to a host trampoline.
    #[inline]
    pub fn trampolines(&self) -> usize {
        self.edges.iter().filter(|edge| !edge.is_bound()).count()
    }

    /// Answers one record's placement.
    #[inline]
    pub fn record(&self, record: u32) -> Option<Placed> {
        self.records
            .iter()
            .find(|placed| placed.record == record)
            .copied()
    }
}

/// Writes fixed-width fields into a caller's buffer.
pub struct Writer<'a> {
    bytes: &'a mut [u8],
    position: usize,
}

impl<'a> Writer<'a> {
    /// Opens a writer at the start of a caller's buffer.
    #[inline]
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// Answers how far the writer has advanced.
    #[inline]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Moves the writer to one absolute offset.
    #[inline]
    pub fn seek(&mut self, position: usize) -> Result<()> {
        if position > self.bytes.len() {
            bail!(StorageFull, "the object buffer ends before {position}");
        }
        self.position = position;
        Ok(())
    }

    /// Writes one unsigned 16-bit field.
    #[inline]
    pub fn u16(&mut self, value: u16) -> Result<()> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes one unsigned 32-bit field.
    #[inline]
    pub fn u32(&mut self, value: u32) -> Result<()> {
        self.bytes(&value.to_le_bytes())
    }

    /// Writes raw bytes.
    pub fn bytes(&mut self, value: &[u8]) -> Result<()> {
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
/// The bodies themselves are not written here and never could be: a body is
/// whatever machine emitted it, and this crate spells no instruction. What is
/// written is what joining the records produced -- where each body was placed
/// and what every call site bound to -- so a reader learns from the object
/// what would otherwise have to be timed.
///
/// `code_start` and `code_bytes` describe the span the machine's bodies
/// occupy, so a loader can map the code without walking the index first.
/// Answers how far the writer advanced.
pub fn write(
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
            "the table names more records or edges than its header can count"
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

/// Reads a finished ahead-of-time object back into its shape.
pub fn shape(object: &[u8]) -> Result<AotShape> {
    let Some(header) = object.get(..HEADER_BYTES) else {
        bail!(InvalidData, "the object is shorter than its header");
    };
    if header.get(..MAGIC.len()) != Some(&MAGIC[..]) {
        bail!(InvalidData, "the object carries no ahead-of-time magic");
    }
    let version = read16(header, 4)?;
    let records = read32(header, 8)?;
    let edges = read32(header, 12)?;
    let code_bytes = read32(header, 16)?;
    let mut answer = AotShape {
        code_bytes,
        version,
        ..AotShape::default()
    };
    let mut cursor = HEADER_BYTES;
    for _ in 0..records {
        let Some(entry) = object.get(cursor..cursor + RECORD_BYTES) else {
            bail!(InvalidData, "the record index is truncated");
        };
        answer.records.push(Placed {
            record: read32(entry, 0)?,
            offset: read32(entry, 4)?,
            length: read32(entry, 8)?,
        });
        cursor += RECORD_BYTES;
    }
    for _ in 0..edges {
        let Some(entry) = object.get(cursor..cursor + EDGE_BYTES) else {
            bail!(InvalidData, "the call graph is truncated");
        };
        answer.edges.push(Edge {
            caller: read32(entry, 0)?,
            callee: match read32(entry, 4)? {
                NO_RECORD => None,
                record => Some(record),
            },
            site: read32(entry, 8)?,
        });
        cursor += EDGE_BYTES;
    }
    Ok(answer)
}

fn read16(bytes: &[u8], at: usize) -> Result<u16> {
    match bytes.get(at..at + 2).and_then(|slot| slot.try_into().ok()) {
        None => bail!(InvalidData, "the object ends inside a field"),
        Some(slot) => Ok(u16::from_le_bytes(slot)),
    }
}

fn read32(bytes: &[u8], at: usize) -> Result<u32> {
    match bytes.get(at..at + 4).and_then(|slot| slot.try_into().ok()) {
        None => bail!(InvalidData, "the object ends inside a field"),
        Some(slot) => Ok(u32::from_le_bytes(slot)),
    }
}
