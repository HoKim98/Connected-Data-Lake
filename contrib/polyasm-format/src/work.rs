//! Numeric work-lifecycle authority shared by every executable backend.

extern crate alloc;

use alloc::vec::Vec;

#[cfg(any(feature = "guard-verify", test))]
use crate::consts::NO_FUNCTION;
#[cfg(test)]
use crate::consts::WORK_ID;
pub use crate::consts::WORK_TABLE_VERSION;
use crate::{
    Section, SectionKind,
    consts::{WORK_HEADER_SIZE, WORK_TABLE_HEADER_SIZE},
    error::{Error, ErrorKind},
    limits::{MAX_SECTION_BYTES, MAX_WORKS},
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
    from_byte(u8), "Decodes a stable guest-work role."
}

/// Five execution-authoritative function indexes for one guest work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    alloc: u32,
    dealloc: u32,
    drop: u32,
    id: u32,
    manifest: Vec<u8>,
    poll: u32,
    start: u32,
}

impl Work {
    /// Creates one numerically identified guest-work lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u32,
        alloc: u32,
        start: u32,
        poll: u32,
        drop: u32,
        dealloc: u32,
        manifest: Vec<u8>,
    ) -> Self {
        Self {
            alloc,
            dealloc,
            drop,
            id,
            manifest,
            poll,
            start,
        }
    }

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

    /// Returns the execution-authoritative numeric work identity.
    #[inline]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Returns the optional NUL-terminated manifest bytes.
    #[inline]
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }
}

/// Module allocator authority and its sorted work lifecycle table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    heap_alloc: u32,
    heap_dealloc: u32,
    works: Vec<Work>,
}

impl Table {
    /// Creates an empty table with numeric guest-heap function indexes.
    #[inline]
    pub const fn new(heap_alloc: u32, heap_dealloc: u32) -> Self {
        Self {
            heap_alloc,
            heap_dealloc,
            works: Vec::new(),
        }
    }

    /// Returns the guest heap-allocation function-record index.
    #[inline]
    pub const fn heap_alloc(&self) -> u32 {
        self.heap_alloc
    }

    /// Returns the guest heap-deallocation function-record index.
    #[inline]
    pub const fn heap_dealloc(&self) -> u32 {
        self.heap_dealloc
    }

    /// Finds a lifecycle exclusively by numeric work identity.
    #[inline]
    pub fn get(&self, id: u32) -> Option<&Work> {
        self.works
            .binary_search_by_key(&id, Work::id)
            .ok()
            .and_then(|index| self.works.get(index))
    }

    /// Appends one work in strictly increasing numeric identity order.
    #[inline]
    pub fn push(&mut self, work: Work) {
        self.works.push(work)
    }

    /// Returns all work records in canonical numeric identity order.
    #[inline]
    pub fn works(&self) -> &[Work] {
        &self.works
    }
}

/// Encodes one canonical numeric work-lifecycle section.
#[cfg(feature = "compiler-private")]
pub fn compiler_id(namespace: &str, name: &str) -> u32 {
    let mut state = 0x811c_9dc5_u32;
    let mut mix = |bytes: &[u8]| {
        for byte in bytes {
            state ^= u32::from(*byte);
            state = state.wrapping_mul(0x0100_0193);
        }
    };
    mix(namespace.as_bytes());
    mix(b"::");
    mix(name.as_bytes());
    state
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "encode_work",
    level = tracing::Level::INFO,
    skip(table),
    err(Display),
))]
pub fn encode(table: &Table) -> Result<Section> {
    #[cfg(feature = "guard-verify")]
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
                    .filter(|len| *len <= MAX_SECTION_BYTES)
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
    Ok(Section::standardized(
        SectionKind::WorkLifecycle,
        WORK_TABLE_VERSION,
        writer.0,
    ))
}

/// Decodes and structurally verifies one numeric work-lifecycle section.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_work",
    level = tracing::Level::INFO,
    skip(section),
    err(Display),
))]
pub fn decode(section: &Section) -> Result<Table> {
    if section.standardized_kind() != Some(SectionKind::WorkLifecycle)
        || section.version() != WORK_TABLE_VERSION
    {
        return Err(Error::at_offset(ErrorKind::InvalidSection, 0));
    }
    let mut cursor = Cursor::new(section.contents(), 0);
    let heap_alloc = cursor.u32()?;
    let heap_dealloc = cursor.u32()?;
    let work_count = cursor.count(MAX_WORKS)?;
    let mut table = Table::new(heap_alloc, heap_dealloc);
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
        table.push(Work::new(id, alloc, start, poll, drop, dealloc, manifest));
    }
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    #[cfg(feature = "guard-verify")]
    verify(&table)?;
    Ok(table)
}

/// Finds the unique work lifecycle in a module and verifies every referenced
/// function index. This is the authority that lets a surrounding module use
/// the absent-entry sentinel without inventing an ordinary start function.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_work_for_module",
    level = tracing::Level::INFO,
    skip(sections),
    err(Display),
))]
pub fn decode_for_module(
    sections: &[Section],
    function_count: u32,
) -> Result<Option<Table>> {
    let mut lifecycle = None;
    for section in sections {
        if section.standardized_kind() != Some(SectionKind::WorkLifecycle) {
            continue;
        }
        if lifecycle.is_some() {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        lifecycle = Some(decode(section)?);
    }
    #[cfg(feature = "guard-verify")]
    if let Some(table) = &lifecycle {
        verify_functions(table, function_count)?;
    }
    let _ = function_count;
    Ok(lifecycle)
}

/// Verifies canonical identities, indexes, and manifest representation.
#[cfg(feature = "guard-verify")]
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "verify_work",
    level = tracing::Level::INFO,
    skip(table),
    err(Display),
))]
pub fn verify(table: &Table) -> Result<()> {
    if table.works.is_empty() || table.works.len() > MAX_WORKS {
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
            .filter(|len| *len <= MAX_SECTION_BYTES)
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
    }
    let _ = encoded_len;
    Ok(())
}

/// Checks every numeric function index against a module function count.
#[cfg(feature = "guard-verify")]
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
#[cfg(feature = "guard-verify")]
fn verify_function(function: u32) -> Result<()> {
    if function == NO_FUNCTION {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    Ok(())
}

#[cfg(feature = "guard-verify")]
fn verify_manifest(manifest: &[u8]) -> Result<()> {
    if !manifest.is_empty()
        && (manifest.last() != Some(&0)
            || manifest[..manifest.len() - 1].contains(&0))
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

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn work(id: u32) -> Work {
        Work::new(id, 9, 10, 11, 12, 13, b"{\"path\":\"/\"}\0".to_vec())
    }

    fn table() -> Table {
        let mut table = Table::new(7, 8);
        table.push(work(WORK_ID));
        table
    }

    #[test]
    fn numeric_lifecycle_round_trips_without_names() {
        let table = table();
        let section = encode(&table).unwrap();

        assert_eq!(section.kind(), SectionKind::WorkLifecycle as u16);
        assert_eq!(decode(&section).unwrap(), table);
        assert_eq!(table.heap_alloc(), 7);
        assert_eq!(table.heap_dealloc(), 8);
        assert_eq!(table.get(WORK_ID).unwrap().function(Role::Poll), 11);
    }

    /// Accepts a table whose every index is inside the module.
    ///
    /// Split from the round trip and gated because [`verify_functions`] is
    /// itself gated: an ungated test naming a gated item leaves this whole
    /// module uncompilable under default features, which is what it did.
    #[test]
    #[cfg(feature = "guard-verify")]
    fn every_numeric_function_index_is_inside_the_module() {
        assert_eq!(verify_functions(&table(), 14), Ok(()));
    }

    /// Refuses a lifecycle table whose records are not closed and unique.
    ///
    /// Gated because the refusal is: [`encode`] and [`decode`] call [`verify`]
    /// only under `guard-verify`, so a build without the guard deliberately
    /// does not check this and a test asserting the refusal would fail for
    /// stating what that build does not promise. Every "fails closed" test in
    /// this module carries the gate for the same reason.
    #[test]
    #[cfg(feature = "guard-verify")]
    fn module_lifecycle_is_unique_and_closes_function_indexes() {
        let lifecycle = encode(&table()).unwrap();
        let unknown = Section::new(0x8000, 1, Vec::new());
        assert_eq!(decode_for_module(&[], 14).unwrap(), None);
        assert_eq!(
            decode_for_module(&[unknown, lifecycle.clone()], 14).unwrap(),
            Some(table())
        );
        assert_eq!(
            decode_for_module(&[lifecycle.clone(), lifecycle.clone()], 14)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSection
        );
        assert_eq!(
            decode_for_module(&[lifecycle], 13).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );
    }

    #[test]
    fn arbitrary_works_round_trip_and_select_independently() {
        let mut ids = vec![0x0000_0001, 0x0000_0002, 0x0000_0003, 0x8000_0001];
        ids.sort_unstable();
        let mut table = Table::new(0, 1);
        for (index, id) in ids.iter().copied().enumerate() {
            let function = u32::try_from(index).unwrap() + 2;
            table.push(Work::new(
                id,
                function,
                function,
                function,
                function,
                function,
                Vec::new(),
            ));
        }
        let decoded = decode(&encode(&table).unwrap()).unwrap();

        assert_eq!(decoded.works().len(), ids.len());
        for id in ids {
            assert_eq!(decoded.get(id).unwrap().id(), id);
        }
    }

    #[test]
    #[cfg(feature = "guard-verify")]
    fn duplicate_identity_fails_closed() {
        let mut duplicate = table();
        duplicate.push(work(WORK_ID));
        assert_eq!(
            encode(&duplicate).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }

    #[test]
    #[cfg(feature = "guard-verify")]
    fn unsorted_identity_fails_closed() {
        let mut unsorted = Table::new(0, 1);
        unsorted.push(work(2));
        unsorted.push(work(1));
        assert_eq!(
            encode(&unsorted).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }

    #[test]
    #[cfg(feature = "guard-verify")]
    fn missing_terminal_nul_fails_closed() {
        let mut bad_manifest = Table::new(0, 1);
        bad_manifest.push(Work::new(1, 2, 3, 4, 5, 6, vec![1]));
        assert_eq!(
            encode(&bad_manifest).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }

    #[test]
    #[cfg(feature = "guard-verify")]
    fn out_of_range_function_fails_closed() {
        assert_eq!(
            verify_functions(&table(), 13).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );
    }

    #[test]
    #[cfg(feature = "guard-verify")]
    fn invalid_heap_authority_fails_closed() {
        let mut sentinel = Table::new(NO_FUNCTION, 1);
        sentinel.push(work(1));
        assert_eq!(
            encode(&sentinel).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );
    }

    /// Refuses a heap authority the module has no function for.
    ///
    /// Gated for the reason
    /// [`every_numeric_function_index_is_inside_the_module`] is; the encoder
    /// half of this refusal is checked above and stays ungated.
    #[test]
    #[cfg(feature = "guard-verify")]
    fn out_of_range_heap_authority_fails_closed() {
        let table = Table {
            heap_alloc: 14,
            heap_dealloc: 8,
            works: table().works,
        };
        assert_eq!(
            verify_functions(&table, 14).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );
    }

    #[test]
    fn trailing_bytes_fail_closed() {
        let section = encode(&table()).unwrap();
        let mut contents = section.contents().to_vec();
        contents.push(0);
        let section = Section::standardized(
            SectionKind::WorkLifecycle,
            WORK_TABLE_VERSION,
            contents,
        );
        assert_eq!(
            decode(&section).unwrap_err().kind(),
            ErrorKind::TrailingData
        );
    }

    #[test]
    fn count_overflow_fails_before_record_allocation() {
        let section = encode(&table()).unwrap();
        let mut contents = section.contents().to_vec();
        contents[8..12].copy_from_slice(&(MAX_WORKS as u32 + 1).to_le_bytes());
        let section = Section::standardized(
            SectionKind::WorkLifecycle,
            WORK_TABLE_VERSION,
            contents,
        );
        assert_eq!(
            decode(&section).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );
    }

    #[test]
    fn truncation_fails_closed() {
        let section = encode(&table()).unwrap();
        let truncated = Section::standardized(
            SectionKind::WorkLifecycle,
            WORK_TABLE_VERSION,
            &section.contents()[..section.contents().len() - 1],
        );
        assert_eq!(
            decode(&truncated).unwrap_err().kind(),
            ErrorKind::UnexpectedEnd
        );
    }

    #[test]
    fn unknown_section_fails_closed() {
        assert_eq!(
            decode(&Section::new(
                0x8000,
                WORK_TABLE_VERSION,
                vec![0; WORK_TABLE_HEADER_SIZE]
            ))
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidSection
        );
    }
}
