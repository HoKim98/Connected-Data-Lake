//! Numeric work-lifecycle authority shared by every executable backend.

extern crate alloc;

use alloc::vec::Vec;

pub use crate::consts::NO_FUNCTION;
pub use crate::consts::work::{
    GUEST_SYMBOL_PREFIX, MANIFEST_LENGTH_KIND, MANIFEST_POINTER_KIND,
    SYMBOL_SEPARATOR,
};
use crate::{
    Section, SectionKind,
    consts::{WORK_HEADER_SIZE, WORK_TABLE_HEADER_SIZE},
    error::{Error, ErrorKind},
    result::Result,
};

stable_enum! {
    /// A required function in the guest-work lifecycle.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Role: u8 {
        Alloc = 0,
        Start = 1,
        Poll = 2,
        Drop = 3,
        Dealloc = 4
    }
    from_byte(u8), "Decodes a stable guest-work role.",
    to_byte() -> u8, "Encodes a stable guest-work role."
}

/// Five execution-authoritative function indexes for one guest work.
///
/// **The fields are public and there is no constructor.** Six of them were
/// consecutive `u32` parameters of a `Work::new`, so every permutation of
/// them compiled: a table built with `start` and `poll` the wrong way round
/// produces an image that links, loads, and runs the wrong function at every
/// step of the lifecycle, and the wire record it writes is well-formed either
/// way.
///
/// **A caller writes the literal**, `Work { id: .., alloc: .., .. }`, and the
/// compiler reads every name, the way [`Role`] names the five roles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    /// The function record that reserves the work's memory.
    pub alloc: u32,

    /// The function record that releases the work's memory.
    pub dealloc: u32,

    /// The function record that tears the work down.
    pub drop: u32,

    /// The number this work is known by.
    pub id: u32,

    /// The manifest bytes the work carries.
    pub manifest: Vec<u8>,

    /// The function record that advances the work.
    pub poll: u32,

    /// The function record that begins the work.
    pub start: u32,
}

impl Work {
    /// Returns the function-record index for `role`.
    #[inline]
    pub const fn roles() -> [Role; 5] {
        [
            Role::Alloc,
            Role::Start,
            Role::Poll,
            Role::Drop,
            Role::Dealloc,
        ]
    }

    /// Returns the guest-ABI spelling of one lifecycle role.
    pub const fn kind(role: Role) -> &'static str {
        match role {
            Role::Alloc => "alloc",
            Role::Start => "start",
            Role::Poll => "poll",
            Role::Drop => "drop",
            Role::Dealloc => "dealloc",
        }
    }

    /// Returns the execution-authoritative function index of one role.
    pub const fn function(&self, role: Role) -> u32 {
        match role {
            Role::Alloc => self.alloc,
            Role::Start => self.start,
            Role::Poll => self.poll,
            Role::Drop => self.drop,
            Role::Dealloc => self.dealloc,
        }
    }

    /// Returns the manifest bytes a guest library publishes for this work.
    ///
    /// The carried bytes and one NUL terminator, counted in the published
    /// length: a host reads the manifest as the text before the first NUL of
    /// that count. A manifest that already ends in NUL is published as it is.
    pub fn published_manifest(&self) -> Vec<u8> {
        let mut carried = self.manifest.clone();
        if carried.last() != Some(&0) {
            carried.push(0);
        }
        carried
    }
}

/// Answers the namespace and the name one lifecycle record is named after.
///
/// `role` is the role that record is entered as; the record's name ends with
/// its [`Work::kind`]. Answers a pair only for a record named under
/// [`GUEST_SYMBOL_PREFIX`], entered as `role`, with both halves present.
#[must_use]
pub fn work_label(record: &str, role: Role) -> Option<(&str, &str)> {
    let label = record.strip_prefix(GUEST_SYMBOL_PREFIX)?;
    let (label, held) = label.rsplit_once(SYMBOL_SEPARATOR)?;
    if held != Work::kind(role) {
        return None;
    }
    let (namespace, name) = label.split_once(SYMBOL_SEPARATOR)?;
    if namespace.is_empty() || name.is_empty() {
        return None;
    }
    Some((namespace, name))
}

/// Module allocator authority and its sorted work lifecycle table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// The guest heap-allocation function-record index.
    pub heap_alloc: u32,

    /// The guest heap-deallocation function-record index.
    pub heap_dealloc: u32,

    /// Every work record, in canonical numeric identity order.
    pub works: Vec<Work>,
}

impl Table {
    /// Finds a lifecycle exclusively by numeric work identity.
    #[inline]
    pub fn get(&self, id: u32) -> Option<&Work> {
        self.works
            .binary_search_by_key(&id, |work| work.id)
            .ok()
            .and_then(|index| self.works.get(index))
    }
}

/// The two halves of one compiler-visible symbol.
///
/// **They were two adjacent `&str` parameters.** A call with them the wrong
/// way round hashes `name::namespace`, which is a perfectly good number and
/// is not the number anything else in the image computed, so the work it
/// identifies is simply never found and nothing anywhere says why. The
/// compiler has nothing to check the order against; the field names are the
/// only thing that can.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Symbol<'a> {
    /// What the symbol is spelled inside.
    pub namespace: &'a str,

    /// What the symbol is spelled.
    pub name: &'a str,
}

/// Answers the numeric identity one compiler-visible symbol carries.
pub fn compiler_id(symbol: Symbol<'_>) -> u32 {
    let mut state = 0x811c_9dc5_u32;
    let mut mix = |bytes: &[u8]| {
        for byte in bytes {
            state ^= u32::from(*byte);
            state = state.wrapping_mul(0x0100_0193);
        }
    };
    mix(symbol.namespace.as_bytes());
    mix(b"::");
    mix(symbol.name.as_bytes());
    state
}

pub fn encode(table: &Table) -> Result<Section> {
    verify(table)?;
    let work_count = u32::try_from(table.works.len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let capacity =
        table
            .works
            .iter()
            .try_fold(WORK_TABLE_HEADER_SIZE, |len, work| {
                len.checked_add(WORK_HEADER_SIZE)
                    .and_then(|len| len.checked_add(work.manifest.len()))
                    .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))
            })?;
    let mut writer = Writer::with_capacity(capacity)?;
    writer.u32(table.heap_alloc);
    writer.u32(table.heap_dealloc);
    writer.u32(work_count);
    if writer.0.len() != WORK_TABLE_HEADER_SIZE {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    for work in &table.works {
        let manifest_len = u32::try_from(work.manifest.len())
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let start = writer.0.len();
        writer.u32(work.id);
        writer.u32(work.alloc);
        writer.u32(work.start);
        writer.u32(work.poll);
        writer.u32(work.drop);
        writer.u32(work.dealloc);
        writer.u32(manifest_len);
        if writer.0.len().checked_sub(start) != Some(WORK_HEADER_SIZE) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        writer.bytes(&work.manifest);
    }
    Ok(Section::standardized(SectionKind::WorkLifecycle, writer.0))
}

/// Decodes and structurally verifies one numeric work-lifecycle section.
pub fn decode(section: &Section) -> Result<Table> {
    if section.standardized_kind() != SectionKind::WorkLifecycle {
        return Err(Error::at_offset(ErrorKind::InvalidSection, 0));
    }
    let mut cursor = Cursor {
        base: 0,
        bytes: section.contents(),
        position: 0,
    };
    let heap_alloc = cursor.u32()?;
    let heap_dealloc = cursor.u32()?;
    let work_count = cursor.count(WORK_HEADER_SIZE)?;
    let mut table = Table {
        heap_alloc,
        heap_dealloc,
        works: Vec::new(),
    };
    table
        .works
        .try_reserve_exact(work_count)
        .map_err(|_| cursor.error(ErrorKind::LimitExceeded))?;
    for _ in 0..work_count {
        let id = cursor.u32()?;
        let alloc = cursor.u32()?;
        let start = cursor.u32()?;
        let poll = cursor.u32()?;
        let drop = cursor.u32()?;
        let dealloc = cursor.u32()?;
        let manifest_len = cursor.len()?;
        let manifest = cursor.take(manifest_len)?.to_vec();
        table.works.push(Work {
            id,
            alloc,
            start,
            poll,
            drop,
            dealloc,
            manifest,
        });
    }
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    verify(&table)?;
    Ok(table)
}

/// Finds the unique work lifecycle in a module and verifies every referenced
/// function index. This is the authority that lets a surrounding module use
/// the absent-entry sentinel without inventing an ordinary start function.
pub fn decode_for_module(
    sections: &[Section],
    function_count: u32,
) -> Result<Option<Table>> {
    let mut lifecycle = None;
    for section in sections {
        if section.standardized_kind() != SectionKind::WorkLifecycle {
            continue;
        }
        if lifecycle.is_some() {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        lifecycle = Some(decode(section)?);
    }
    if let Some(table) = &lifecycle {
        verify_functions(table, function_count)?;
    }
    Ok(lifecycle)
}

/// Verifies canonical identities, indexes, and manifest representation.
pub fn verify(table: &Table) -> Result<()> {
    if table.works.is_empty() {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    verify_function(table.heap_alloc)?;
    verify_function(table.heap_dealloc)?;
    let mut previous = None;
    let mut encoded_len = WORK_TABLE_HEADER_SIZE;
    for work in &table.works {
        if previous.is_some_and(|previous| previous >= work.id) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        previous = Some(work.id);
        for role in [
            Role::Alloc,
            Role::Start,
            Role::Poll,
            Role::Drop,
            Role::Dealloc,
        ] {
            verify_function(work.function(role))?;
        }
        verify_manifest(&work.manifest)?;
        encoded_len = encoded_len
            .checked_add(WORK_HEADER_SIZE)
            .and_then(|len| len.checked_add(work.manifest.len()))
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    }
    u32::try_from(encoded_len)
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    Ok(())
}

/// Checks every numeric function index against a module function count.
pub fn verify_functions(table: &Table, function_count: u32) -> Result<()> {
    let valid = |function| function < function_count;
    if !valid(table.heap_alloc) || !valid(table.heap_dealloc) {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    for work in &table.works {
        for role in [
            Role::Alloc,
            Role::Start,
            Role::Poll,
            Role::Drop,
            Role::Dealloc,
        ] {
            if !valid(work.function(role)) {
                return Err(Error::module(ErrorKind::InvalidEntry));
            }
        }
    }
    Ok(())
}

#[inline]
fn verify_function(function: u32) -> Result<()> {
    if function == NO_FUNCTION {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    Ok(())
}

fn verify_manifest(manifest: &[u8]) -> Result<()> {
    if let Some((terminator, names)) = manifest.split_last()
        && (*terminator != 0 || names.contains(&0))
    {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

little_endian_writer! {
    #[derive(Debug)]
    struct Writer {
        u32,
        with_capacity,
    }
}

little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor {
        count,
        len,
        u32,
    }
}
