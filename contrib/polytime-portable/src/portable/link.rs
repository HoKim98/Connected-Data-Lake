extern crate alloc;

use alloc::{vec, vec::Vec};
use core::ops::Range;

use polyasm_format::{
    Header, Section, SectionKind,
    executable::{
        self, AbiParam, Image, Relocation, RelocationKind,
        RelocationTarget,
    },
    syscall::{self, Id},
    work::{self, Table},
};

pub use crate::consts::{
    GUEST_LAYOUT_ALIGN, GUEST_LAYOUT_BYTES, PROTECT_ALIGNMENT,
};
use crate::{
    consts::NULL_DATA_BYTES,
    error::{Error, ErrorKind, Result},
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
    pub read_only: Vec<Range<usize>>,
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "link_image",
    level = tracing::Level::INFO,
    skip(sections, header),
    err(Display),
))]
pub fn link(sections: &[Section], header: Header) -> Result<LinkedImage> {
    let mut executable_section = None;
    for section in sections {
        match section.standardized_kind() {
            Some(SectionKind::PolytimeExecutable) => {
                set_once(&mut executable_section, section)?;
            }
            Some(SectionKind::ReservedLegacyExecutable1) => {
                return Err(invalid(u32::MAX));
            }
            Some(SectionKind::WorkLifecycle) => {
                // Decoded once below together with its function-index closure.
            }
            _ => {}
        }
    }
    let section = executable_section.ok_or_else(|| invalid(u32::MAX))?;
    let executable =
        executable::decode(section).map_err(|_| invalid(u32::MAX))?;
    let image = &executable;
    let function_count = u32::try_from(image.functions().len())
        .map_err(|_| invalid(u32::MAX))?;
    if image.entry() != header.entry()
        || function_count != header.function_count()
    {
        return Err(invalid(u32::MAX));
    }
    let lifecycle = work::decode_for_module(sections, function_count)
        .map_err(|_| invalid(u32::MAX))?;
    #[cfg(feature = "guard-verify")]
    if let Some(table) = &lifecycle {
        verify_work_abi(image, table)?;
    }
    let mut linked =
        link_image(image, lifecycle.is_some(), header.memory_pages())?;
    linked.lifecycle = lifecycle;
    Ok(linked)
}

fn set_once<'a>(
    slot: &mut Option<&'a Section>,
    section: &'a Section,
) -> Result<()> {
    if slot.replace(section).is_some() {
        return Err(invalid(u32::MAX));
    }
    Ok(())
}

fn link_image(
    image: &Image,
    allow_absent_entry: bool,
    capacity_pages: u32,
) -> Result<LinkedImage> {
    let mut function_starts = vec![None; image.functions().len()];
    let mut code_len = 0_u32;
    for (record, function) in image.functions().iter().enumerate() {
        if !function.is_defined() {
            continue;
        }
        code_len = align(code_len, function.alignment())?;
        let slot = function_starts
            .get_mut(record)
            .ok_or_else(|| invalid(record as u32))?;
        *slot = Some(code_len);
        code_len = code_len
            .checked_add(function.code_size())
            .ok_or_else(|| overflow(record as u32))?;
    }

    let _ = capacity_pages;
    let plain = place(image, false)?;
    // The guest's own heap begins immediately past the image, at an address
    // its code carries as a constant rather than through a relocation, so the
    // image may be re-placed but never grown: a grouped placement is taken
    // only where it ends no further out than the placement the constant was
    // fixed against. Every reference into the image is relocated, so moving
    // an object inside that footprint is invisible to the guest.
    let grouped = place(image, true)?;
    let Placement {
        data_starts,
        data_len,
        protected,
    } = if grouped.protected.is_some() && grouped.data_len <= plain.data_len {
        grouped
    } else {
        plain
    };

    let mut addressed = Vec::new();
    let mut pointers = Vec::new();
    let mut functions = Vec::new();
    functions
        .try_reserve_exact(image.functions().len())
        .map_err(|_| invalid(u32::MAX))?;
    for (record, function) in image.functions().iter().enumerate() {
        let Some(start) =
            function_starts.get(record).copied().flatten()
        else {
            continue;
        };
        let mut code = function.code().to_vec();
        relocate(
            &mut code,
            function.relocations(),
            start,
            &function_starts,
            &data_starts,
            record as u32,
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
            record: record as u32,
            returns: function.returns().to_vec(),
            start,
        });
    }

    let mut data = Vec::new();
    data.try_reserve_exact(data_len as usize)
        .map_err(|_| invalid(u32::MAX))?;
    data.resize(data_len as usize, 0);
    let mut read_only = Vec::new();
    for (record, object) in image.data().iter().enumerate() {
        let start = data_starts
            .get(record)
            .copied()
            .ok_or_else(|| invalid(record as u32))?;
        let start_usize = start as usize;
        let end = start_usize
            .checked_add(object.bytes().len())
            .ok_or_else(|| overflow(record as u32))?;
        let placed = data
            .get_mut(start_usize..end)
            .ok_or_else(|| invalid(record as u32))?;
        placed.copy_from_slice(object.bytes());
        relocate(
            placed,
            object.relocations(),
            start,
            &function_starts,
            &data_starts,
            record as u32,
            RelocationSite::Data,
            &mut addressed,
            &mut pointers,
            start,
        )?;
        if protected.is_none() && !object.is_writable() && start_usize != end {
            read_only.push(start_usize..end);
        }
    }
    // The grouped extent is one range covering every non-writable object and
    // the padding between and around them. The padding belongs to no object,
    // so naming it non-writable refuses nothing the guest can reach.
    if let Some(protected) = protected {
        read_only.push(protected);
    }

    let entry = match image.entry() {
        None if allow_absent_entry => None,
        None => return Err(invalid(u32::MAX)),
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
        read_only,
    })
}

#[cfg(feature = "guard-verify")]
fn verify_work_abi(image: &Image, table: &Table) -> Result<()> {
    use polyasm_format::{
        executable::{AbiParam, Extension, Purpose, ScalarType},
        work::Role,
    };

    let i32 = AbiParam::normal(ScalarType::I32);
    let guest_poll =
        AbiParam::new(ScalarType::I8, Extension::Unsigned, Purpose::Normal, 0);
    verify_signature(image, table.heap_alloc(), &[i32, i32], &[i32])?;
    verify_signature(image, table.heap_dealloc(), &[i32, i32, i32], &[])?;
    for work in table.works() {
        verify_signature(image, work.function(Role::Alloc), &[i32], &[i32])?;
        verify_signature(
            image,
            work.function(Role::Start),
            &[i32],
            &[guest_poll],
        )?;
        verify_signature(
            image,
            work.function(Role::Poll),
            &[i32],
            &[guest_poll],
        )?;
        verify_signature(image, work.function(Role::Drop), &[i32], &[])?;
        verify_signature(image, work.function(Role::Dealloc), &[i32], &[])?;
    }
    Ok(())
}

#[cfg(feature = "guard-verify")]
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
        let offset = relocation.offset() as usize;
        let width = relocation_width(relocation.kind(), site);
        let end = offset
            .checked_add(width)
            .filter(|end| *end <= bytes.len() && offset >= previous_end)
            .ok_or_else(|| invalid(record))?;
        previous_end = end;
        let target = match relocation.target() {
            RelocationTarget::Function => {
                // The unoffset start is the record's entry, which is what an
                // indirect call can name; the offset one is a place inside a
                // body, which it cannot. Both are recorded, because a lane
                // that refused to compile a record it could have compiled is
                // worse than one that compiled a record nothing calls.
                let start = function_starts
                    .get(relocation.target_index() as usize)
                    .copied()
                    .flatten()
                    .ok_or_else(|| invalid(record))?;
                addressed.push(start);
                if matches!(site, RelocationSite::Data) {
                    let place = origin
                        .checked_add(offset as u32)
                        .ok_or_else(|| overflow(record))?;
                    pointers.push((place, start));
                }
                start
                    .checked_add(relocation.target_offset())
                    .map(u64::from)
                    .ok_or_else(|| invalid(record))?
            }
            RelocationTarget::Data => data_starts
                .get(relocation.target_index() as usize)
                .copied()
                .and_then(|start| start.checked_add(relocation.target_offset()))
                .map(u64::from)
                .ok_or_else(|| invalid(record))?,
            RelocationTarget::Syscall => {
                let id = u8::try_from(relocation.target_index())
                    .ok()
                    .and_then(syscall::by_id)
                    .map(|descriptor| descriptor.id() as u8)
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
                place_bytes(
                    bytes,
                    offset,
                    end,
                    &target.to_le_bytes(),
                    record,
                )?;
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

const fn relocation_width(kind: RelocationKind, site: RelocationSite) -> usize {
    match (kind, site) {
        (RelocationKind::Absolute32 | RelocationKind::PcRelative32, _) => 4,
        // The compiler translation inlet normalizes a wide symbol relocation
        // over a 32-bit executable instruction operand to four wire bytes.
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
/// With `group`, every non-writable object is placed first, in one extent
/// beginning and ending on [`PROTECT_ALIGNMENT`], so that the host can make
/// exactly that extent non-writable and the compiled lane can stop testing.
/// Without it the objects keep the order the image declares them in, which is
/// the placement to fall back to when grouping does not fit the guest's own
/// declared memory.
fn place(image: &Image, group: bool) -> Result<Placement> {
    let mut data_starts = Vec::new();
    data_starts
        .try_reserve_exact(image.data().len())
        .map_err(|_| invalid(u32::MAX))?;
    data_starts.resize(image.data().len(), 0);
    // The portable ABI uses zero as the Rust null-pointer representation. Keep
    // the first byte unmapped from every initialized-data symbol so that a
    // valid first object can never become indistinguishable from null.
    let mut data_len = if image.data().is_empty() {
        0
    } else {
        NULL_DATA_BYTES
    };
    for (record, data) in image.data().iter().enumerate() {
        if data.is_tls() {
            return Err(invalid(record as u32));
        }
    }
    let protectable = group
        && image
            .data()
            .iter()
            .any(|data| !data.is_writable() && !data.bytes().is_empty());
    let mut protected = None;
    if protectable {
        // Descending alignment first. Placed in declaration order the
        // objects leave a gap wherever a stricter alignment follows a looser
        // one, and a gap inside the extent is a byte the host refuses that
        // no object owns. Placing the strictest first leaves every later
        // start already aligned, so the extent is one unbroken run of object
        // bytes and the only padding is the tail that reaches the page.
        let mut order: Vec<(u32, usize)> = image
            .data()
            .iter()
            .enumerate()
            .filter(|(_, data)| {
                !data.is_writable() && !data.bytes().is_empty()
            })
            .map(|(record, data)| (data.alignment(), record))
            .collect();
        order.sort_by(|left, right| right.0.cmp(&left.0));
        // The extent begins at byte zero. The first byte belongs to no
        // object -- it is the null reservation -- and a page is the smallest
        // thing a host can refuse, so the reservation shares the extent's
        // first page rather than pushing the extent onto the next one.
        let start = 0_u32;
        // One address per distinct constant. Two non-writable objects with
        // the same bytes, alignment and length are the same constant, and
        // every reference to either is relocated, so giving both the one
        // address changes nothing a guest can observe. It is also what brings
        // the extent inside the page it has to fit in: the guest's heap
        // begins at a constant its code carries, so the extent may only be
        // re-placed, never grown, and merging is the one thing that makes it
        // smaller. An object carrying relocations is never merged -- its
        // bytes are not its contents until they are relocated, and two that
        // start alike can end apart.
        let mut distinct: Vec<(u64, usize)> = Vec::new();
        for (_, record) in order {
            let data = image
                .data()
                .get(record)
                .ok_or_else(|| invalid(record as u32))?;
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
                    .ok_or_else(|| invalid(record as u32))?;
                *slot = at;
                continue;
            }
            data_len = align(data_len, data.alignment())?;
            let slot = data_starts
                .get_mut(record)
                .ok_or_else(|| invalid(record as u32))?;
            *slot = data_len;
            let len = u32::try_from(bytes.len())
                .map_err(|_| invalid(record as u32))?;
            data_len = data_len
                .checked_add(len)
                .ok_or_else(|| overflow(record as u32))?;
            distinct.push((digest, record));
        }
        data_len = align(data_len, PROTECT_ALIGNMENT)?;
        protected = Some(start as usize..data_len as usize);
    }
    for (record, data) in image.data().iter().enumerate() {
        if protectable && !data.is_writable() && !data.bytes().is_empty() {
            continue;
        }
        data_len = align(data_len, data.alignment())?;
        let slot = data_starts
            .get_mut(record)
            .ok_or_else(|| invalid(record as u32))?;
        *slot = data_len;
        data_len = data_len
            .checked_add(
                u32::try_from(data.bytes().len())
                    .map_err(|_| invalid(record as u32))?,
            )
            .ok_or_else(|| overflow(record as u32))?;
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
/// every constant already placed is what it exists to avoid on an image whose
/// non-writable objects number in the thousands.
fn fingerprint(bytes: &[u8], alignment: u32) -> u64 {
    let mut digest = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        digest ^= u64::from(*byte);
        digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    }
    digest ^= u64::from(alignment);
    digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    digest ^= bytes.len() as u64;
    digest.wrapping_mul(0x0000_0100_0000_01b3)
}

fn align(value: u32, alignment: u32) -> Result<u32> {
    let mask = alignment.checked_sub(1).ok_or_else(|| invalid(u32::MAX))?;
    value
        .checked_add(mask)
        .map(|value| value & !mask)
        .ok_or_else(|| overflow(u32::MAX))
}

/// Writes one relocated value into the place the relocation named.
///
/// The range is resolved through `get_mut` rather than indexed, and the value
/// is narrowed to the place's own width, so a relocation whose place is
/// shorter than its value is refused in one function rather than at each of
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

#[inline]
fn invalid(record: u32) -> Error {
    Error::new(ErrorKind::InvalidModule, record, u32::MAX)
}

#[inline]
fn overflow(record: u32) -> Error {
    Error::new(ErrorKind::NumericOverflow, record, u32::MAX)
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use polyasm_format::executable::{
        CallingConvention, Data, Function, InstructionRecord,
        InstructionStream, Linkage, NO_TARGET_INDEX, Opcode, ScalarType,
    };

    use super::*;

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
        let left = link_image(&image("left", 0), false, u32::MAX).unwrap();
        let right = link_image(&image("right", 0), false, u32::MAX).unwrap();

        assert_eq!(left.functions[0].code, right.functions[0].code);
    }

    #[test]
    fn relocation_overflow_fails_closed() {
        assert_eq!(
            link_image(&image("audit", i64::MAX), false, u32::MAX)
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

        assert!(link_image(&image, false, u32::MAX).is_err());
        assert_eq!(link_image(&image, true, u32::MAX).unwrap().entry, None);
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
            1,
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

        let linked = link_image(&image, false, u32::MAX).unwrap();
        let immediate = immediate as usize;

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

    #[test]
    fn a_function_pointer_in_data_is_reported_as_an_addressed_record() {
        // A `dyn` dispatch table is a read-only data object whose entries are
        // relocations onto functions, and no instruction of the image ever
        // mentions those functions: a walk over code alone finds none of
        // them. An indirect call through such a table is exactly what a guest
        // built on trait objects performs, so the linker reports every
        // function start a relocation resolved to, from either site.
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
            4,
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

        let linked = link_image(&image, false, u32::MAX).unwrap();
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
            1,
            false,
            false,
            vec![7],
            vec![],
        ));

        let linked = link_image(&image, false, u32::MAX).unwrap();
        let immediate = immediate as usize;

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
            link(::core::slice::from_ref(&section), Header::new(1, Some(1), 1, 0))
                .is_err()
        );
        assert!(
            link(::core::slice::from_ref(&section), Header::new(1, Some(0), 2, 0))
                .is_err()
        );
        assert!(link(&[section], Header::new(1, Some(0), 1, 0)).is_ok());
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

        let linked = link(&[section], Header::new(1, Some(0), 1, 0)).unwrap();

        assert_eq!(linked.functions[0].params, params);
    }
}
