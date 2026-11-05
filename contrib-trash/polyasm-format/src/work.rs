//! Numeric work-lifecycle authority shared by every executable backend.

extern crate alloc;

use alloc::vec::Vec;

pub use crate::consts::NO_FUNCTION;
pub use crate::consts::work::{
    GUEST_SYMBOL_PREFIX, HEAP_ALLOC_SYMBOL, HEAP_DEALLOC_SYMBOL,
    MANIFEST_LENGTH_KIND, MANIFEST_POINTER_KIND, SYMBOL_SEPARATOR,
};
use crate::{
    Section, SectionKind,
    consts::{WORK_HEADER_SIZE, WORK_TABLE_HEADER_SIZE},
    error::{Error, ErrorKind},
    executable::{AbiParam, Extension, Purpose, ScalarType},
    result::Result,
    syscall::PointerWidth,
};

crate::stable_enum! {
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

impl Role {
    /// Answers the role one guest-ABI spelling names, the inverse of
    /// [`Work::kind`].
    #[must_use]
    pub fn spelled(kind: &str) -> Option<Self> {
        Work::roles()
            .into_iter()
            .find(|role| Work::kind(*role) == kind)
    }
}

/// Five execution-authoritative function indexes for one guest work.
///
/// A caller writes the literal, `Work { id: .., alloc: .., .. }`, so the
/// compiler reads the name of every `u32` field, the way [`Role`] names the
/// five roles.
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
    /// Returns every lifecycle role, in the order a work runs through them.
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

/// One lifecycle record's place in the ABI the runtime calls it through.
///
/// The runtime calls a lifecycle record, so the record's signature is the
/// runtime's to state and every frontend holds the record to it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AbiPlace {
    /// Answers a state pointer for a state size.
    Alloc,
    /// Answers a poll outcome for a state pointer.
    Advance,
    /// Answers the unit value for a state pointer.
    Release,
    /// Answers a pointer for a size and an alignment.
    HeapAlloc,
    /// Answers the unit value for a pointer, a size and an alignment.
    HeapDealloc,
}

impl AbiPlace {
    /// Answers the exact signature one record of this place carries at a
    /// pointer width.
    ///
    /// Every value a lifecycle record passes is an address, a size or an
    /// alignment, each a guest address wide, and a poll outcome is one
    /// unsigned byte.
    pub fn signature_at(
        self,
        width: PointerWidth,
    ) -> (Vec<AbiParam>, Vec<AbiParam>) {
        let word = width.address();
        let outcome = AbiParam {
            extension: Extension::Unsigned,
            purpose: Purpose::Normal,
            struct_size: None,
            ty: ScalarType::I8,
        };
        match self {
            Self::Alloc => (alloc::vec![word], alloc::vec![word]),
            Self::Advance => (alloc::vec![word], alloc::vec![outcome]),
            Self::Release => (alloc::vec![word], Vec::new()),
            Self::HeapAlloc => (alloc::vec![word, word], alloc::vec![word]),
            Self::HeapDealloc => (alloc::vec![word, word, word], Vec::new()),
        }
    }
}

impl From<Role> for AbiPlace {
    /// Answers the place a lifecycle role holds in the ABI.
    #[inline]
    fn from(role: Role) -> Self {
        match role {
            Role::Alloc => Self::Alloc,
            Role::Start | Role::Poll => Self::Advance,
            Role::Drop | Role::Dealloc => Self::Release,
        }
    }
}

/// Answers the wire form of one manifest's bytes.
///
/// The wire form is NUL-terminated and carries zero NUL bytes of its own, and a
/// guest declares a manifest with its terminator or with it left off. One
/// trailing NUL is therefore the terminator, and any other NUL answers `None`,
/// since the manifest would read shorter than it is.
pub fn terminated(mut bytes: Vec<u8>) -> Option<Vec<u8>> {
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.contains(&0) {
        return None;
    }
    if !bytes.is_empty() {
        bytes.push(0);
    }
    Some(bytes)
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

/// Reads one record name as a lifecycle record named under `prefix`.
///
/// Answers the work's label (`<namespace>::<name>`) and the role the record
/// plays, for a record whose name is `prefix`, the label, the separator and
/// one role's [`Work::kind`]. Every frontend groups its records into works
/// through this one reading.
#[must_use]
pub fn lifecycle_role<'a>(
    record: &'a str,
    prefix: &str,
) -> Option<(&'a str, Role)> {
    let label = record.strip_prefix(prefix)?;
    let (label, role) = label.rsplit_once(SYMBOL_SEPARATOR)?;
    Some((label, Role::spelled(role)?))
}

/// Closes one table into the lifecycle section of an image of
/// `function_count` records.
///
/// The works stand in ascending identity, every index stays below the record
/// count, and the table encodes; every frontend writes its section through
/// this one closing.
///
/// # Errors
///
/// Answers [`ErrorKind::InvalidEntry`] for an index at or past
/// `function_count`, and the encoder's error for a table outside the format.
pub fn closed(mut table: Table, function_count: u32) -> Result<Section> {
    table.works.sort_by_key(|work| work.id);
    check_functions(&table, function_count)?;
    encode(&table)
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
/// **Named fields, in place of two adjacent `&str` parameters.** A call with
/// two positional halves the wrong way round mixes `name::namespace`, which is
/// a perfectly good number and differs from the number everything else in the
/// image computed, so the work it identifies stays unfound and silent. The
/// field names are what checks the order.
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
    check(table)?;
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

/// Decodes and structurally checks one numeric work-lifecycle section.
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
    check(&table)?;
    Ok(table)
}

/// Finds the unique work lifecycle in a module and checks every referenced
/// function index. This is the authority that lets a surrounding module use
/// the absent-entry sentinel while inventing zero ordinary start functions.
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
        check_functions(table, function_count)?;
    }
    Ok(lifecycle)
}

/// Checks canonical identities, indexes, and manifest representation.
pub fn check(table: &Table) -> Result<()> {
    if table.works.is_empty() {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    check_function(table.heap_alloc)?;
    check_function(table.heap_dealloc)?;
    let mut previous = None;
    let mut encoded_len = WORK_TABLE_HEADER_SIZE;
    for work in &table.works {
        if previous.is_some_and(|previous| previous >= work.id) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        previous = Some(work.id);
        for role in Work::roles() {
            check_function(work.function(role))?;
        }
        check_manifest(&work.manifest)?;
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
pub fn check_functions(table: &Table, function_count: u32) -> Result<()> {
    let valid = |function| function < function_count;
    if !valid(table.heap_alloc) || !valid(table.heap_dealloc) {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    for work in &table.works {
        for role in Work::roles() {
            if !valid(work.function(role)) {
                return Err(Error::module(ErrorKind::InvalidEntry));
            }
        }
    }
    Ok(())
}

#[inline]
fn check_function(function: u32) -> Result<()> {
    if function == NO_FUNCTION {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    Ok(())
}

fn check_manifest(manifest: &[u8]) -> Result<()> {
    if let Some((terminator, names)) = manifest.split_last()
        && (*terminator != 0 || names.contains(&0))
    {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

crate::little_endian_writer! {
    #[derive(Debug)]
    struct Writer {
        u32,
        with_capacity,
    }
}

crate::little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor {
        count,
        len,
        u32,
    }
}
