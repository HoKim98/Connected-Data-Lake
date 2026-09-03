extern crate alloc;

use alloc::{vec, vec::Vec};
use core::{ops::Range, panic::Location};

use ::wasm_direct_core::primitive::BigPrimitive;

use polyasm_format::{
    Header, Section, SectionKind,
    executable::{
        self, AbiParam, Image, Relocation, RelocationKind, RelocationTarget,
    },
    options::{HEAP_BASE_SYMBOL, HEAP_END_SYMBOL},
    syscall::{self, Id, PointerWidth},
    work::{self, Table},
};

pub use crate::consts::{
    GUEST_LAYOUT_FIELDS, guest_layout_align, guest_layout_bytes,
    guest_layout_field_bytes,
};
use crate::{
    consts::{NULL_BYTE, NULL_DATA_BYTES},
    portable::error::{Error, ErrorKind, Result},
};

#[derive(Clone, Debug)]
pub struct RawFunction {
    pub code: Vec<u8>,
    pub code_size: u32,
    /// Whether this body is one of the compiler's closed memory helpers.
    pub memory_helper: Option<super::decode::MemoryHelper>,
    /// The name the compiler gave this body, kept for emitted symbols.
    pub name: ::alloc::string::String,
    pub params: Vec<AbiParam>,
    pub record: u32,
    pub returns: Vec<AbiParam>,
    pub start: u32,
}

#[derive(Clone, Debug)]
pub struct LinkedImage {
    /// Every function start a relocation resolved to, anywhere in the image.
    ///
    /// A linked program counter reaches a register through a relocation and
    /// through nothing else, so this is the complete set of records an
    /// indirect call can name. Both sites matter: code carries them through
    /// `Xpcadd`, and read-only data carries them in vtables and function
    /// tables, which no instruction of the image ever mentions.
    pub addressed: Vec<u32>,
    pub data: Vec<u8>,
    pub pointers: Vec<(u32, u32)>,
    pub entry: Option<u32>,
    pub functions: Vec<RawFunction>,
    pub imports: Vec<Id>,
    pub lifecycle: Option<Table>,
    /// The width every guest address of this image is spelled at.
    ///
    /// Settled once here, where the image that states it still stands, so no
    /// later pass re-derives it from bytes this one reads. A pass that spells
    /// a guest word at its own width reads the guest's second half as the
    /// next field.
    pub pointer_width: PointerWidth,
    pub read_only: Vec<Range<usize>>,
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "link_image",
    level = tracing::Level::INFO,
    skip(sections, header),
    err(Display),
))]
pub fn link(
    sections: &[Section],
    header: Header,
    heap_end: Option<u64>,
) -> Result<LinkedImage> {
    let mut executable_section = None;
    for section in sections {
        if section.standardized_kind() == SectionKind::PolytimeExecutable {
            set_once(&mut executable_section, section)?;
        }
    }
    let section =
        executable_section.ok_or_else(|| module(ErrorKind::InvalidModule))?;
    let executable = executable::decode(section)
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    let image = &executable;
    let function_count = u32::try_from(image.functions().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    if image.entry() != header.entry()
        || function_count != header.function_count()
    {
        return Err(module(ErrorKind::InvalidModule));
    }
    let lifecycle = work::decode_for_module(sections, function_count)
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    if let Some(table) = &lifecycle {
        verify_work_abi(image, table)?;
    }
    let mut linked = link_image(image, lifecycle.is_some(), heap_end)?;
    linked.lifecycle = lifecycle;
    Ok(linked)
}

fn set_once<'a>(
    slot: &mut Option<&'a Section>,
    section: &'a Section,
) -> Result<()> {
    if slot.replace(section).is_some() {
        return Err(module(ErrorKind::InvalidModule));
    }
    Ok(())
}

/// Places one decoded image's code and data and resolves its relocations.
///
/// The guest's own heap begins immediately past the image, at an address its
/// code carries as a constant rather than through a relocation, so the image
/// can be re-placed but never grown: a grouped placement is taken only where
/// it ends no further out than the placement the constant is fixed against.
/// Every reference into the image is relocated, so moving an object inside
/// that footprint is invisible to the guest.
///
/// The grouped extent that placement produces is one range covering every
/// non-writable object and the padding between and around them. The padding
/// belongs to no object, so naming it non-writable refuses nothing the guest
/// can reach, and it is pushed onto the read-only ranges whole.
fn link_image(
    image: &Image,
    allow_absent_entry: bool,
    heap_end: Option<u64>,
) -> Result<LinkedImage> {
    let pointer_width = image
        .pointer_width()
        .ok_or_else(|| module(ErrorKind::InvalidModule))?;
    let mut function_starts = vec![None; image.functions().len()];
    let mut code_len = 0_u32;
    for (record, function) in image.functions().iter().enumerate() {
        if !function.is_defined() {
            continue;
        }
        code_len = align(code_len, function.alignment())?;
        let slot = function_starts
            .get_mut(record)
            .ok_or_else(|| invalid(record))?;
        *slot = Some(code_len);
        code_len = code_len
            .checked_add(function.code_size())
            .ok_or_else(|| overflow(record))?;
    }

    let plain = place(image, false)?;
    let grouped = place(image, true)?;
    let Placement {
        mut data_starts,
        data_len,
        protected,
    } = if grouped.protected.is_some() && grouped.data_len <= plain.data_len {
        grouped
    } else {
        plain
    };
    let boundaries =
        place_heap_boundaries(image, &mut data_starts, data_len, heap_end)?;

    let mut addressed = Vec::new();
    let mut pointers = Vec::new();
    let mut functions = Vec::new();
    functions
        .try_reserve_exact(image.functions().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    for (record, function) in image.functions().iter().enumerate() {
        let Some(start) = function_starts.get(record).copied().flatten() else {
            continue;
        };
        let mut code = function.code().to_vec();
        relocate(
            &mut code,
            function.relocations(),
            start,
            &function_starts,
            &data_starts,
            record_ordinal(record)?,
            RelocationSite::Code,
            &mut addressed,
            &mut pointers,
            0,
        )?;
        functions.push(RawFunction {
            code,
            code_size: function.code_size(),
            memory_helper: super::decode::MemoryHelper::named(function.name()),
            name: ::alloc::string::String::from(function.name()),
            params: function.params().to_vec(),
            record: record_ordinal(record)?,
            returns: function.returns().to_vec(),
            start,
        });
    }

    let mut data = Vec::new();
    let data_bytes = usize::try_from(data_len)
        .map_err(|_| module(ErrorKind::NumericOverflow))?;
    data.try_reserve_exact(data_bytes)
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    data.resize(data_bytes, NULL_BYTE);
    let mut read_only = Vec::new();
    for (record, object) in image.data().iter().enumerate() {
        if boundaries.contains(&record) {
            continue;
        }
        let start = data_starts
            .get(record)
            .copied()
            .ok_or_else(|| invalid(record))?;
        let start_usize =
            usize::try_from(start).map_err(|_| overflow(record))?;
        let end = start_usize
            .checked_add(object.bytes().len())
            .ok_or_else(|| overflow(record))?;
        let placed = data
            .get_mut(start_usize..end)
            .ok_or_else(|| invalid(record))?;
        placed.copy_from_slice(object.bytes());
        relocate(
            placed,
            object.relocations(),
            start,
            &function_starts,
            &data_starts,
            record_ordinal(record)?,
            RelocationSite::Data,
            &mut addressed,
            &mut pointers,
            start,
        )?;
        if protected.is_none() && !object.is_writable() && start_usize != end {
            read_only.push(start_usize..end);
        }
    }
    if let Some(protected) = protected {
        read_only.push(protected);
    }

    let entry = match image.entry() {
        None if allow_absent_entry => None,
        None => return Err(module(ErrorKind::InvalidModule)),
        Some(record) => Some(
            usize::try_from(record)
                .ok()
                .and_then(|record| {
                    function_starts.get(record).copied().flatten()
                })
                .ok_or_else(|| invalid(record))?,
        ),
    };
    let mut imports = Vec::new();
    for function in image.functions() {
        let Some(id) = function.syscall_id() else {
            continue;
        };
        let id = syscall::by_id(id)
            .map(|descriptor| descriptor.id())
            .ok_or_else(|| invalid(u32::from(id)))?;
        if !imports.contains(&id) {
            imports.push(id);
        }
    }
    imports.sort_unstable();

    addressed.sort_unstable();
    addressed.dedup();
    Ok(LinkedImage {
        addressed,
        data,
        pointers,
        entry,
        functions,
        imports,
        lifecycle: None,
        pointer_width,
        read_only,
    })
}

/// Answers whether every entry the work table names carries the ABI the host
/// enters it through.
///
/// Each of these seven entries takes and answers guest addresses and the
/// lengths that go with them, so what a slot is spelled as is the guest's own
/// pointer width and never a width written here. A thirty-two-bit guest
/// spells all seven with `I32` and a sixty-four-bit one spells them with
/// `I64`, and a table fixed at either would refuse the other guest whole,
/// naming its allocator as the record at fault when the disagreement is this
/// pass's.
///
/// The poll answer is the exception, and stays one byte at every width: it is
/// a state and not an address, so nothing about it moves with the target.
fn verify_work_abi(image: &Image, table: &Table) -> Result<()> {
    use polyasm_format::{
        executable::{AbiParam, Extension, Purpose, ScalarType},
        work::Role,
    };

    let address = image
        .pointer_width()
        .ok_or_else(|| module(ErrorKind::InvalidModule))?
        .address();
    let guest_poll = AbiParam::new(
        ScalarType::I8,
        Extension::Unsigned,
        Purpose::Normal,
        None,
    );
    verify_signature(
        image,
        table.heap_alloc(),
        &[address, address],
        &[address],
    )?;
    verify_signature(
        image,
        table.heap_dealloc(),
        &[address, address, address],
        &[],
    )?;
    for work in table.works() {
        verify_signature(
            image,
            work.function(Role::Alloc),
            &[address],
            &[address],
        )?;
        verify_signature(
            image,
            work.function(Role::Start),
            &[address],
            &[guest_poll],
        )?;
        verify_signature(
            image,
            work.function(Role::Poll),
            &[address],
            &[guest_poll],
        )?;
        verify_signature(image, work.function(Role::Drop), &[address], &[])?;
        verify_signature(image, work.function(Role::Dealloc), &[address], &[])?;
    }
    Ok(())
}

fn verify_signature(
    image: &Image,
    record: u32,
    params: &[::polyasm_format::executable::AbiParam],
    returns: &[::polyasm_format::executable::AbiParam],
) -> Result<()> {
    let function = usize::try_from(record)
        .ok()
        .and_then(|record| image.functions().get(record))
        .filter(|function| function.is_defined())
        .ok_or_else(|| invalid(record))?;
    if function.params() != params || function.returns() != returns {
        return Err(invalid(record));
    }
    Ok(())
}

/// Resolves one object's relocations in place and reports what they addressed.
///
/// A relocation onto a function records two starts. The unoffset start is the
/// record's entry, which is what an indirect call can name; the offset one is
/// a place inside a body, which it cannot. Both are recorded, because a lane
/// that refused to compile a record it could have compiled is worse than one
/// that compiled a record nothing calls.
fn relocate(
    bytes: &mut [u8],
    relocations: &[Relocation],
    base: u32,
    function_starts: &[Option<u32>],
    data_starts: &[u32],
    record: u32,
    site: RelocationSite,
    addressed: &mut Vec<u32>,
    pointers: &mut Vec<(u32, u32)>,
    origin: u32,
) -> Result<()> {
    let mut previous_end = 0_usize;
    for relocation in relocations {
        let offset = usize::try_from(relocation.offset())
            .map_err(|_| overflow(record))?;
        let width = relocation_width(relocation.kind(), site);
        let end = offset
            .checked_add(width)
            .filter(|end| *end <= bytes.len() && offset >= previous_end)
            .ok_or_else(|| invalid(record))?;
        previous_end = end;
        let target = match relocation.target() {
            RelocationTarget::Function => {
                let start = usize::try_from(relocation.target_index())
                    .ok()
                    .and_then(|index| function_starts.get(index))
                    .copied()
                    .flatten()
                    .ok_or_else(|| invalid(record))?;
                addressed.push(start);
                if matches!(site, RelocationSite::Data) {
                    let place = u32::try_from(offset)
                        .ok()
                        .and_then(|offset| origin.checked_add(offset))
                        .ok_or_else(|| overflow(record))?;
                    pointers.push((place, start));
                }
                start
                    .checked_add(relocation.target_offset())
                    .map(u64::from)
                    .ok_or_else(|| invalid(record))?
            }
            RelocationTarget::Data => {
                usize::try_from(relocation.target_index())
                    .ok()
                    .and_then(|index| data_starts.get(index))
                    .copied()
                    .and_then(|start| {
                        start.checked_add(relocation.target_offset())
                    })
                    .map(u64::from)
                    .ok_or_else(|| invalid(record))?
            }
            RelocationTarget::Syscall => {
                let id = u8::try_from(relocation.target_index())
                    .ok()
                    .and_then(syscall::by_id)
                    .map(|descriptor| descriptor.id().to_byte())
                    .ok_or_else(|| invalid(record))?;
                if relocation.kind() != RelocationKind::HostCall8 {
                    return Err(invalid(record));
                }
                let slot =
                    bytes.get_mut(offset).ok_or_else(|| invalid(record))?;
                *slot = id;
                continue;
            }
            RelocationTarget::FunctionOffset => base
                .checked_add(relocation.target_offset())
                .map(u64::from)
                .ok_or_else(|| overflow(record))?,
        };
        let target =
            add(target, relocation.addend()).ok_or_else(|| overflow(record))?;
        match relocation.kind() {
            RelocationKind::Absolute32 => {
                let value = u32::try_from(target)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                place_bytes(bytes, offset, end, &value, record)?;
            }
            RelocationKind::Absolute64 if width == 4 => {
                let value = u32::try_from(target)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                place_bytes(bytes, offset, end, &value, record)?;
            }
            RelocationKind::Absolute64 => {
                place_bytes(bytes, offset, end, &target.to_le_bytes(), record)?;
            }
            RelocationKind::PcRelative32 => {
                let place = base
                    .checked_add(relocation.place_offset())
                    .ok_or_else(|| overflow(record))?;
                let Ok(encoded) = bytes
                    .get(offset..end)
                    .ok_or(())
                    .and_then(|held| held.try_into().map_err(|_| ()))
                    .map(i32::from_le_bytes)
                else {
                    return Err(invalid(record));
                };
                let relative = i128::from(target)
                    .checked_sub(i128::from(place))
                    .and_then(|value| value.checked_add(i128::from(encoded)))
                    .ok_or_else(|| overflow(record))?;
                let value = i32::try_from(relative)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                place_bytes(bytes, offset, end, &value, record)?;
            }
            RelocationKind::HostCall8 => return Err(invalid(record)),
        }
    }
    Ok(())
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum RelocationSite {
    Code,
    Data,
}

/// Answers how many wire bytes one relocation of `kind` occupies at `site`.
///
/// A wide symbol relocation is eight bytes in data and four in code: the
/// compiler translation inlet normalizes it over a 32-bit executable
/// instruction operand, so the site decides the width rather than the kind
/// alone.
const fn relocation_width(kind: RelocationKind, site: RelocationSite) -> usize {
    match (kind, site) {
        (RelocationKind::Absolute32 | RelocationKind::PcRelative32, _) => 4,
        (RelocationKind::Absolute64, RelocationSite::Code) => 4,
        (RelocationKind::Absolute64, RelocationSite::Data) => 8,
        (RelocationKind::HostCall8, _) => 1,
    }
}

fn add(value: u64, addend: i64) -> Option<u64> {
    let value = i128::from(value).checked_add(i128::from(addend))?;
    u64::try_from(value).ok()
}

/// Where every data object of one image is placed, and what of it is
/// non-writable.
struct Placement {
    data_starts: Vec<u32>,
    data_len: u32,
    protected: Option<Range<usize>>,
}

/// Assigns one address to every data object of `image`.
///
/// With `group`, every non-writable object is placed first, in one unbroken
/// extent, so that the host can make one range non-writable and the compiled
/// lane can stop testing. The extent ends where the last such object ends and
/// is rounded to nothing here: what a page is belongs to the host that maps
/// it, and a linker that rounded to a page of its own would either hand the
/// host a range reaching over writable bytes or one the host has to shrink
/// anyway. The host narrows the extent to its own pages when it protects.
/// Without `group` the objects keep the order the image declares them in,
/// which is the placement to fall back to when grouping does not fit the
/// guest's own declared memory.
///
/// The first byte of the data image belongs to no object. The portable ABI
/// uses zero as the Rust null-pointer representation, so a byte is left
/// unmapped from every initialized-data symbol and a valid first object can
/// never become indistinguishable from null.
///
/// A grouped extent is laid out by descending alignment. Placed in
/// declaration order the objects leave a gap wherever a stricter alignment
/// follows a looser one, and a gap inside the extent is a byte the host
/// refuses that no object owns. Placing the strictest first leaves every
/// later start aligned, so the extent is one unbroken run of object
/// bytes and the only padding is the tail that reaches the page. It begins at
/// byte zero, because the null reservation belongs to no object and a page is
/// the smallest thing a host can refuse, so the reservation shares the
/// extent's first page rather than pushing the extent onto the next one.
///
/// Distinct constants get one address each. Two non-writable objects with the
/// same bytes, alignment and length are the same constant, and every reference
/// to either is relocated, so giving both the one address changes nothing a
/// guest can observe. It is also what brings the extent inside the page it has
/// to fit in: the guest's heap begins at a constant its code carries, so the
/// extent may only be re-placed, never grown, and merging is the one thing that
/// makes it smaller. An object carrying relocations is never merged, its bytes
/// are not its contents until they are relocated, and two that start alike can
/// end apart.
fn place(image: &Image, group: bool) -> Result<Placement> {
    let mut data_starts = Vec::new();
    data_starts
        .try_reserve_exact(image.data().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    data_starts.resize(image.data().len(), 0);
    let mut data_len = if image.data().is_empty() {
        0
    } else {
        NULL_DATA_BYTES
    };
    for (record, data) in image.data().iter().enumerate() {
        if data.is_tls() {
            return Err(invalid(record));
        }
    }
    let protectable = group
        && image
            .data()
            .iter()
            .any(|data| !data.is_writable() && !data.bytes().is_empty());
    let mut protected = None;
    if protectable {
        let mut order: Vec<(Option<u32>, usize)> = image
            .data()
            .iter()
            .enumerate()
            .filter(|(_, data)| !data.is_writable() && !data.bytes().is_empty())
            .map(|(record, data)| (data.alignment(), record))
            .collect();
        order.sort_by(|left, right| right.0.cmp(&left.0));
        let start = 0_u32;
        let mut distinct: Vec<(u64, usize)> = Vec::new();
        for (_, record) in order {
            let data =
                image.data().get(record).ok_or_else(|| invalid(record))?;
            let bytes = data.bytes();
            let digest = fingerprint(bytes, data.alignment());
            let shared = data.relocations().is_empty().then(|| {
                distinct.iter().copied().find_map(|(seen, at)| {
                    let other = image.data().get(at)?;
                    let start = data_starts.get(at).copied()?;
                    (seen == digest
                        && other.alignment() == data.alignment()
                        && other.bytes() == bytes)
                        .then_some(start)
                })
            });
            if let Some(at) = shared.flatten() {
                let slot = data_starts
                    .get_mut(record)
                    .ok_or_else(|| invalid(record))?;
                *slot = at;
                continue;
            }
            if let Some(alignment) = data.alignment() {
                data_len = align(data_len, alignment)?;
            }
            let slot =
                data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
            *slot = data_len;
            let len =
                u32::try_from(bytes.len()).map_err(|_| invalid(record))?;
            data_len =
                data_len.checked_add(len).ok_or_else(|| overflow(record))?;
            distinct.push((digest, record));
        }
        data_len = align(
            data_len,
            u32::try_from(::wasm_direct_core::page::PAGE_SIZE)
                .map_err(|_| module(ErrorKind::NumericOverflow))?,
        )?;
        let (Ok(start), Ok(end)) =
            (usize::try_from(start), usize::try_from(data_len))
        else {
            return Err(module(ErrorKind::NumericOverflow));
        };
        protected = Some(start..end);
    }
    for (record, data) in image.data().iter().enumerate() {
        if protectable && !data.is_writable() && !data.bytes().is_empty() {
            continue;
        }
        if let Some(alignment) = data.alignment() {
            data_len = align(data_len, alignment)?;
        }
        let slot =
            data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
        *slot = data_len;
        data_len = data_len
            .checked_add(
                u32::try_from(data.bytes().len())
                    .map_err(|_| invalid(record))?,
            )
            .ok_or_else(|| overflow(record))?;
    }
    Ok(Placement {
        data_starts,
        data_len,
        protected,
    })
}

/// Returns one value that differs whenever two constants differ.
///
/// Only a match is followed by the byte comparison that decides, so this
/// needs no more than to make a mismatch cheap: a full comparison against
/// every placed constant is what it exists to avoid on an image whose
/// non-writable objects number in the thousands.
fn fingerprint(bytes: &[u8], alignment: Option<u32>) -> u64 {
    let mut digest = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        digest ^= u64::from(*byte);
        digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    }
    digest ^= u64::from(alignment.is_some());
    digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    digest ^= u64::from(alignment.unwrap_or_default());
    digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    digest ^= u64::from_usize(bytes.len());
    digest.wrapping_mul(0x0000_0100_0000_01b3)
}

/// Gives the two heap boundary symbols the addresses the linker fixes them at,
/// and answers which records they are.
///
/// [`HEAP_BASE_SYMBOL`] and [`HEAP_END_SYMBOL`] name an address and never an
/// object. An allocator reads them to learn the one extent it is given, and
/// only a linker knows that extent, because the heap begins past the last
/// initialized byte and ends where the memory the loader lends ends. So the
/// two arrive as records carrying no bytes, and this is where they stop being
/// placed like data and become the two numbers they stand for.
///
/// A record that carries bytes under either name is refused rather than
/// placed. Two answers to where the heap starts is one heap the allocator and
/// the loader disagree about, and the disagreement shows as a guest writing
/// past the end of the memory it holds, which nothing here would otherwise
/// catch.
///
/// The end is the host's answer and arrives as `heap_end`.
///
/// A `.poly` is read at zero trust, so a size stated inside one would be the
/// image fixing how much memory every thread that runs it reserves. The extent
/// belongs to whoever lends the memory: the caller that mapped, on that run.
/// It is an `Option` because not every caller has mapped anything, and an
/// image that names a boundary while nobody holds a reservation is refused
/// rather than placed at an address no mapping covers.
///
/// The answer names which records this takes, so the placement loop can pass
/// over them: their start is an address in the guest's heap and the byte
/// buffer it fills reaches only to the end of the initialized data.
fn place_heap_boundaries(
    image: &Image,
    data_starts: &mut [u32],
    data_len: u32,
    heap_end: Option<u64>,
) -> Result<Vec<usize>> {
    let mut taken = Vec::new();
    if !image
        .data()
        .iter()
        .any(|object| is_heap_boundary(object.name()))
    {
        return Ok(taken);
    }
    let heap_base = data_len.max(1);
    let heap_end = heap_end
        .and_then(|end| u32::try_from(end).ok())
        .filter(|end| *end >= heap_base)
        .ok_or_else(|| module(ErrorKind::InvalidModule))?;
    for (record, object) in image.data().iter().enumerate() {
        let address = match object.name() {
            HEAP_BASE_SYMBOL => heap_base,
            HEAP_END_SYMBOL => heap_end,
            _ => continue,
        };
        if !object.bytes().is_empty() {
            return Err(invalid(record));
        }
        let slot =
            data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
        *slot = address;
        taken.push(record);
    }
    Ok(taken)
}

/// Whether one data record names a boundary of the heap the linker fixes.
fn is_heap_boundary(name: &str) -> bool {
    name == HEAP_BASE_SYMBOL || name == HEAP_END_SYMBOL
}

fn align(value: u32, alignment: u32) -> Result<u32> {
    let mask = alignment
        .checked_sub(1)
        .ok_or_else(|| module(ErrorKind::InvalidModule))?;
    value
        .checked_add(mask)
        .map(|value| value & !mask)
        .ok_or_else(|| module(ErrorKind::NumericOverflow))
}

/// Writes one relocated value into the place the relocation named.
///
/// The range is resolved through `get_mut` rather than indexed, and the value
/// is narrowed to the place's own width, so a relocation whose place is
/// shorter than its value is refused in one function, and never at each of
/// the four kinds that write.
fn place_bytes(
    bytes: &mut [u8],
    offset: usize,
    end: usize,
    value: &[u8],
    record: u32,
) -> Result<()> {
    let place = bytes.get_mut(offset..end).ok_or_else(|| invalid(record))?;
    let value = value.get(..place.len()).ok_or_else(|| invalid(record))?;
    place.copy_from_slice(value);
    Ok(())
}

/// Refuses the module, and records which of this pass's refusals answered.
///
/// The sibling of [`invalid`] for the failures that belong to no record: a
/// header that disagrees with the image under it, a section that is absent, a
/// reservation the allocator declines. Each answers one category and names
/// nothing else, so fifteen of them read alike until the caller's coordinate
/// separates them.
#[inline]
#[track_caller]
fn module(kind: ErrorKind) -> Error {
    Error::in_module(kind).from_origin(Location::caller())
}

/// Refuses one record, and records which of this pass's refusals answered.
///
/// This pass refuses in seventeen places and every one of them names a record
/// and the same category, so the value a caller reads names the guest's half
/// of the failure and none of this pass's own. The caller's coordinate is what
/// separates them, and it is taken here rather than spelled at each branch
/// because a branch that spelled its own could spell a neighbour's.
///
/// A record is a function ordinal at some of those places and a data ordinal
/// at others. Which one this is is the coordinate's answer, so the value stays
/// one number and the reader stops having to guess which numbering it belongs
/// to.
#[inline]
#[track_caller]
fn invalid(record: impl TryInto<u32>) -> Error {
    let origin = Location::caller();
    match record.try_into() {
        Ok(record) => Error::in_function(ErrorKind::InvalidModule, record),
        Err(_) => Error::in_module(ErrorKind::InvalidModule),
    }
    .from_origin(origin)
}

/// Refuses one record for a number that will not fit, and records which of
/// this pass's refusals answered.
///
/// The companion of [`invalid`], and it carries the caller's coordinate for
/// the same reason.
#[inline]
#[track_caller]
fn overflow(record: impl TryInto<u32>) -> Error {
    let origin = Location::caller();
    match record.try_into() {
        Ok(record) => Error::in_function(ErrorKind::NumericOverflow, record),
        Err(_) => Error::in_module(ErrorKind::NumericOverflow),
    }
    .from_origin(origin)
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use super::*;
    use polyasm_format::executable::{
        CallingConvention, Data, Function, InstructionRecord,
        InstructionStream, Linkage, NO_TARGET_INDEX, Opcode, ScalarType,
    };

    fn constant_stream() -> (InstructionStream, u32) {
        let stream = InstructionStream::new(&[
            InstructionRecord::new(Opcode::Xconst32, 6, 1, vec![0, 0, 0, 0, 0])
                .unwrap(),
            InstructionRecord::new(Opcode::Ret, 1, 1, vec![]).unwrap(),
        ])
        .unwrap();
        let immediate = stream.operand_wire_offset(0, 1).unwrap();
        (stream, immediate)
    }

    fn image(name: &str, addend: i64) -> Image {
        let (stream, immediate) = constant_stream();
        let mut image = Image::new(Some(0));
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            vec![],
            vec![],
            1,
            stream,
            vec![Relocation::new(
                immediate,
                2,
                RelocationKind::Absolute32,
                RelocationTarget::FunctionOffset,
                name.to_string(),
                addend,
                NO_TARGET_INDEX,
                0,
            )],
        ));
        image
    }

    #[test]
    fn audit_names_never_select_a_link_target() {
        let left = link_image(&image("left", 0), false, None).unwrap();
        let right = link_image(&image("right", 0), false, None).unwrap();

        assert_eq!(left.functions[0].code, right.functions[0].code);
    }

    #[test]
    fn relocation_overflow_fails_closed() {
        assert_eq!(
            link_image(&image("audit", i64::MAX), false, None)
                .unwrap_err()
                .kind(),
            ErrorKind::NumericOverflow
        );
    }

    #[test]
    fn absent_entry_requires_lifecycle_authority() {
        let mut image = Image::new(None);
        image.push_function(Function::defined(
            "role",
            Linkage::Local,
            CallingConvention::Fast,
            vec![],
            vec![],
            1,
            InstructionStream::new(&[InstructionRecord::new(
                Opcode::Ret,
                1,
                1,
                vec![],
            )
            .unwrap()])
            .unwrap(),
            vec![],
        ));

        assert!(link_image(&image, false, None).is_err());
        assert_eq!(link_image(&image, true, None).unwrap().entry, None);
    }

    #[test]
    fn pc_relative_relocation_preserves_the_instruction_prefix() {
        let mut bytes = 3_i32.to_le_bytes();
        let relocation = Relocation::new(
            0,
            0,
            RelocationKind::PcRelative32,
            RelocationTarget::FunctionOffset,
            "local".to_string(),
            0,
            NO_TARGET_INDEX,
            8,
        );

        relocate(
            &mut bytes,
            &[relocation],
            16,
            &[],
            &[],
            0,
            RelocationSite::Code,
            &mut Vec::new(),
            &mut Vec::new(),
            0,
        )
        .unwrap();

        assert_eq!(i32::from_le_bytes(bytes), 11);
    }

    #[test]
    fn executable_absolute_code_relocations_preserve_the_next_instruction() {
        let (stream, immediate) = constant_stream();
        let mut image = Image::new(Some(0));
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            vec![],
            vec![],
            1,
            stream,
            vec![Relocation::new(
                immediate,
                2,
                RelocationKind::Absolute64,
                RelocationTarget::Function,
                "target".to_string(),
                0,
                1,
                0,
            )],
        ));
        image.push_function(Function::defined(
            "target",
            Linkage::Local,
            CallingConvention::Fast,
            vec![],
            vec![],
            1,
            InstructionStream::new(&[InstructionRecord::new(
                Opcode::Ret,
                1,
                1,
                vec![],
            )
            .unwrap()])
            .unwrap(),
            vec![],
        ));
        image.push_data(Data::new(
            "pointer",
            Linkage::Local,
            Some(1),
            true,
            false,
            vec![0; 8],
            vec![Relocation::new(
                0,
                0,
                RelocationKind::Absolute64,
                RelocationTarget::Function,
                "target".to_string(),
                0,
                1,
                0,
            )],
        ));

        let linked = link_image(&image, false, None).unwrap();
        let immediate =
            usize::try_from(immediate).expect("a fixture offset fits a length");

        assert_eq!(
            u32::from_le_bytes(
                linked.functions[0].code[immediate..immediate + 4]
                    .try_into()
                    .unwrap(),
            ),
            7,
        );
        let decoded = executable::instructions(
            &linked.functions[0].code,
            linked.functions[0].code_size,
        )
        .unwrap()
        .map(|instruction| instruction.opcode())
        .collect::<Vec<_>>();
        assert_eq!(decoded, [Opcode::Xconst32, Opcode::Ret]);
        assert_eq!(linked.data[0], 0);
        assert_eq!(&linked.data[1..], &7_u64.to_le_bytes());
    }

    /// A `dyn` dispatch table is a read-only data object whose entries are
    /// relocations onto functions, and no instruction of the image ever
    /// mentions those functions: a walk over code alone finds none of them. An
    /// indirect call through such a table is exactly what a guest built on
    /// trait objects performs, so the linker reports every function start a
    /// relocation resolved to, from either site.
    #[test]
    fn a_function_pointer_in_data_is_reported_as_an_addressed_record() {
        let mut image = Image::new(Some(0));
        let body = InstructionStream::new(&[InstructionRecord::new(
            Opcode::Ret,
            1,
            1,
            vec![],
        )
        .unwrap()])
        .unwrap();
        for name in ["entry", "only_in_the_table"] {
            image.push_function(Function::defined(
                name,
                Linkage::Export,
                CallingConvention::Fast,
                vec![],
                vec![],
                1,
                body.clone(),
                vec![],
            ));
        }
        image.push_data(Data::new(
            "vtable",
            Linkage::Local,
            Some(4),
            false,
            false,
            vec![0; 4],
            vec![Relocation::new(
                0,
                0,
                RelocationKind::Absolute32,
                RelocationTarget::Function,
                "only_in_the_table",
                0,
                1,
                0,
            )],
        ));

        let linked = link_image(&image, false, None).unwrap();
        let target = linked.functions[1].start;
        assert!(
            linked.addressed.contains(&target),
            "the table entry names {target}, and only the table names it",
        );
    }

    #[test]
    fn initialized_data_symbols_never_alias_the_null_pointer() {
        let (stream, immediate) = constant_stream();
        let mut image = Image::new(Some(0));
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            vec![],
            vec![],
            1,
            stream,
            vec![Relocation::new(
                immediate,
                2,
                RelocationKind::Absolute32,
                RelocationTarget::Data,
                "first",
                0,
                0,
                0,
            )],
        ));
        image.push_data(Data::new(
            "first",
            Linkage::Local,
            Some(1),
            false,
            false,
            vec![7],
            vec![],
        ));

        let linked = link_image(&image, false, None).unwrap();
        let immediate =
            usize::try_from(immediate).expect("a fixture offset fits a length");

        assert_eq!(
            &linked.functions[0].code[immediate..immediate + 4],
            &1_u32.to_le_bytes(),
        );
        assert_eq!(linked.data, [0, 7]);
        assert_eq!(linked.read_only, [1..2]);
    }

    #[test]
    fn domain_header_and_executable_entry_contracts_must_match() {
        let section = executable::encode(&image("audit", 0)).unwrap();

        assert!(
            link(
                ::core::slice::from_ref(&section),
                Header::new(1, Some(1), 1, 0),
                None
            )
            .is_err()
        );
        assert!(
            link(
                ::core::slice::from_ref(&section),
                Header::new(1, Some(0), 2, 0),
                None
            )
            .is_err()
        );
        assert!(link(&[section], Header::new(1, Some(0), 1, 0), None).is_ok());
    }

    #[test]
    fn link_preserves_the_encoded_parameter_signature() {
        let params = vec![
            AbiParam::normal(ScalarType::F32),
            AbiParam::normal(ScalarType::I32),
            AbiParam::normal(ScalarType::F64),
            AbiParam::normal(ScalarType::I64),
        ];
        let mut image = Image::new(Some(0));
        image.push_function(Function::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            params.clone(),
            vec![AbiParam::normal(ScalarType::F64)],
            1,
            InstructionStream::new(&[InstructionRecord::new(
                Opcode::Ret,
                1,
                1,
                vec![],
            )
            .unwrap()])
            .unwrap(),
            vec![],
        ));
        let section = executable::encode(&image).unwrap();

        let linked =
            link(&[section], Header::new(1, Some(0), 1, 0), None).unwrap();

        assert_eq!(linked.functions[0].params, params);
    }
}

/// Answers one image position as the record ordinal a linked body carries.
///
/// A record is named by a `u32` everywhere below the linker, so a position
/// past that numbering is a module this linker cannot describe, and no
/// number to truncate into one that names some other body.
#[inline]
fn record_ordinal(record: usize) -> Result<u32> {
    u32::try_from(record).map_err(|_| overflow(record))
}
