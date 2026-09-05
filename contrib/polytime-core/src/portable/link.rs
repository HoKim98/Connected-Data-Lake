extern crate alloc;

use alloc::{vec, vec::Vec};
use core::{ops::Range, panic::Location};

use ::wasm_direct_core::primitive::BigPrimitive;

use polyasm_format::{
    Header, Section, SectionKind,
    executable::{
        self, AbiParam, Image, Relocation, RelocationKind, RelocationTarget,
    },
    options::{Boundary, boundary},
    syscall::{self, Id, PointerWidth},
    work::{self, Table},
};

pub use crate::consts::{
    GUEST_LAYOUT_FIELDS, guest_layout_align, guest_layout_bytes,
    guest_layout_field_bytes,
};
use crate::{
    consts::{NULL_BYTE, NULL_DATA_BYTES},
    portable::error::{Error, ErrorKind, InFunction, Result},
};

#[derive(Clone, Debug)]
pub struct RawFunction {
    pub code: Vec<u8>,
    pub code_size: u32,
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

/// One image offered to the linker.
///
/// The three stood as a parameter list, and the two that are not the section
/// table are both about extent: a `Header` states what the image claims and
/// `heap_end` states what the caller built against. Bound into one value they
/// are named at the call, so a caller cannot state one where the other
/// belongs, and the thirty call sites below this crate say which is which.
pub struct Linkable<'a> {
    /// The section table the image carries.
    pub sections: &'a [Section],

    /// What the image claims about itself.
    pub header: Header,

    /// The extent the heap boundary records are placed against, and nothing
    /// where the caller states none.
    pub heap_end: Option<u64>,
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "link_image",
    level = tracing::Level::INFO,
    skip(linkable),
    err(Display),
))]
pub fn link(linkable: Linkable<'_>) -> Result<LinkedImage> {
    let Linkable {
        sections,
        header,
        heap_end,
    } = linkable;
    let mut executable_section = None;
    for section in sections {
        if section.standardized_kind() == SectionKind::PolytimeExecutable {
            set_once(Claimed {
                section,
                slot: &mut executable_section,
            })?;
        }
    }
    let section =
        executable_section.ok_or_else(|| module(ErrorKind::InvalidModule))?;
    let executable = executable::decode(section)
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    let image = &executable;
    let function_count = u32::try_from(image.functions().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    if image.entry() != header.entry || function_count != header.function_count
    {
        return Err(module(ErrorKind::InvalidModule));
    }
    let lifecycle = work::decode_for_module(sections, function_count)
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    if let Some(table) = &lifecycle {
        verify_work_abi(WorkAbi { image, table })?;
    }
    let mut linked = link_image(Linking {
        entry: match lifecycle {
            Some(_) => Entry::Optional,
            None => Entry::Required,
        },
        heap_end,
        image,
    })?;
    linked.lifecycle = lifecycle;
    Ok(linked)
}

/// One section claiming a slot only one section may hold.
struct Claimed<'a, 'slot> {
    /// The section claiming it.
    section: &'a Section,
    /// The slot, empty until this claim.
    slot: &'slot mut Option<&'a Section>,
}

fn set_once(claimed: Claimed<'_, '_>) -> Result<()> {
    let Claimed { section, slot } = claimed;
    if slot.replace(section).is_some() {
        return Err(module(ErrorKind::InvalidModule));
    }
    Ok(())
}

/// What an image naming no entry record is.
///
/// This stood as `allow_absent_entry: bool`, which is a caller asking the
/// image's own schema back: whether an entry may be absent is decided by
/// whether the module carries a work table, and a `false` written at a call
/// site says which answer somebody expected rather than which answer the
/// module gave.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Entry {
    /// The image has to name one, and is refused where it names none. A
    /// module nothing else enters is entered here or nowhere.
    Required,
    /// The image may name none. Its work table is what a host enters it
    /// through, and the roles the table names are entries of their own.
    Optional,
}

/// One decoded image, and the two answers only its caller holds.
struct Linking<'a> {
    /// What an image naming no entry record is.
    entry: Entry,
    /// Where the memory the caller lends ends, and nothing where the caller
    /// lends none.
    heap_end: Option<u64>,
    /// The image being placed.
    image: &'a Image,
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
fn link_image(linking: Linking<'_>) -> Result<LinkedImage> {
    let Linking {
        entry: entry_requirement,
        heap_end,
        image,
    } = linking;
    let pointer_width = image
        .pointer_width()
        .ok_or_else(|| module(ErrorKind::InvalidModule))?;
    let mut function_starts = vec![None; image.functions().len()];
    let mut code_len = 0_u32;
    for (record, function) in image.functions().iter().enumerate() {
        if !function.is_defined() {
            continue;
        }
        code_len = align(Rounded {
            alignment: function.alignment(),
            value: code_len,
        })?;
        let slot = function_starts
            .get_mut(record)
            .ok_or_else(|| invalid(record))?;
        *slot = Some(code_len);
        code_len = code_len
            .checked_add(function.code_size())
            .ok_or_else(|| overflow(record))?;
    }

    let plain = place_declared(image)?;
    let grouped = place_grouped(image)?;
    let Placement {
        mut data_starts,
        data_len,
        protected,
    } = if grouped.protected.is_some() && grouped.data_len <= plain.data_len {
        grouped
    } else {
        plain
    };
    let boundaries = place_heap_boundaries(HeapBoundaries {
        data_len,
        data_starts: &mut data_starts,
        heap_end,
        image,
    })?;

    let mut addressed = Vec::new();
    let mut pointers = Vec::new();
    let mut functions = Vec::new();
    functions
        .try_reserve_exact(image.functions().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    for (record, function) in image.functions().iter().enumerate() {
        if let Some(start) = function_starts.get(record).copied().flatten() {
            let mut code = function.code().to_vec();
            relocate(Relocating {
                addressed: &mut addressed,
                base: start,
                bytes: &mut code,
                data_starts: &data_starts,
                function_starts: &function_starts,
                origin: 0,
                pointers: &mut pointers,
                record: record_ordinal(record)?,
                relocations: function.relocations(),
                site: RelocationSite::Code,
            })?;
            functions.push(RawFunction {
                code,
                code_size: function.code_size(),
                name: ::alloc::string::String::from(function.name()),
                params: function.params().to_vec(),
                record: record_ordinal(record)?,
                returns: function.returns().to_vec(),
                start,
            });
        }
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
            .checked_add(object.bytes.len())
            .ok_or_else(|| overflow(record))?;
        let placed = data
            .get_mut(start_usize..end)
            .ok_or_else(|| invalid(record))?;
        placed.copy_from_slice(&object.bytes);
        relocate(Relocating {
            addressed: &mut addressed,
            base: start,
            bytes: placed,
            data_starts: &data_starts,
            function_starts: &function_starts,
            origin: start,
            pointers: &mut pointers,
            record: record_ordinal(record)?,
            relocations: &object.relocations,
            site: RelocationSite::Data,
        })?;
        if protected.is_none() && !object.writable && start_usize != end {
            read_only.push(start_usize..end);
        }
    }
    if let Some(protected) = protected {
        read_only.push(protected);
    }

    let entry = match image.entry() {
        None => match entry_requirement {
            Entry::Optional => None,
            Entry::Required => return Err(module(ErrorKind::InvalidModule)),
        },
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
    for id in image
        .functions()
        .iter()
        .filter_map(|function| function.syscall_id())
    {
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
/// One image and the work table it declares.
struct WorkAbi<'a> {
    /// The image whose records the table names.
    image: &'a Image,
    /// The table naming them.
    table: &'a Table,
}

fn verify_work_abi(abi: WorkAbi<'_>) -> Result<()> {
    use polyasm_format::{
        executable::{AbiParam, Extension, Purpose, ScalarType},
        work::Role,
    };

    let WorkAbi { image, table } = abi;
    let address = image
        .pointer_width()
        .ok_or_else(|| module(ErrorKind::InvalidModule))?
        .address();
    let guest_poll = AbiParam {
        extension: Extension::Unsigned,
        purpose: Purpose::Normal,
        struct_size: None,
        ty: ScalarType::I8,
    };
    verify_signature(Signature {
        image,
        params: &[address, address],
        record: table.heap_alloc,
        returns: &[address],
    })?;
    verify_signature(Signature {
        image,
        params: &[address, address, address],
        record: table.heap_dealloc,
        returns: &[],
    })?;
    for work in &table.works {
        verify_signature(Signature {
            image,
            params: &[address],
            record: work.function(Role::Alloc),
            returns: &[address],
        })?;
        verify_signature(Signature {
            image,
            params: &[address],
            record: work.function(Role::Start),
            returns: &[guest_poll],
        })?;
        verify_signature(Signature {
            image,
            params: &[address],
            record: work.function(Role::Poll),
            returns: &[guest_poll],
        })?;
        verify_signature(Signature {
            image,
            params: &[address],
            record: work.function(Role::Drop),
            returns: &[],
        })?;
        verify_signature(Signature {
            image,
            params: &[address],
            record: work.function(Role::Dealloc),
            returns: &[],
        })?;
    }
    Ok(())
}

/// One entry of the work table, and the shape the host enters it through.
///
/// `params` and `returns` stood as two neighbouring `&[AbiParam]`. Two
/// slices of one element type exchange without a word from the compiler, and
/// a call that exchanged them checks an allocator's answer against the
/// arguments it takes: the table verifies, and the host enters a body whose
/// registers hold nothing it named.
struct Signature<'a> {
    /// The image the record is read out of.
    image: &'a Image,
    /// The arguments the entry has to take.
    params: &'a [::polyasm_format::executable::AbiParam],
    /// The record the table names for this role.
    record: u32,
    /// The results the entry has to answer.
    returns: &'a [::polyasm_format::executable::AbiParam],
}

fn verify_signature(signature: Signature<'_>) -> Result<()> {
    let Signature {
        image,
        params,
        record,
        returns,
    } = signature;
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
/// One carrier's relocations, and everything they resolve against.
///
/// `base`, `record` and `origin` stood as three separate `u32` parameters
/// with slices between them, so no two were neighbours and every pair of them
/// still exchanged silently: a call handing the record ordinal where the
/// placement base belongs writes every address in that carrier at an offset
/// from the wrong start, and the image links.
struct Relocating<'a> {
    /// Every record an address was taken of, appended to as they are found.
    addressed: &'a mut Vec<u32>,
    /// The linked address the carrier's own bytes begin at.
    base: u32,
    /// The carrier's placed bytes, written in place.
    bytes: &'a mut [u8],
    /// Where each data record was placed, by ordinal.
    data_starts: &'a [u32],
    /// Where each function record was placed, absent where none was.
    function_starts: &'a [Option<u32>],
    /// The address a place-relative field is measured from.
    origin: u32,
    /// Each placed pointer as the place it sits in and the record it names.
    pointers: &'a mut Vec<(u32, u32)>,
    /// The record blamed when a relocation cannot be resolved.
    record: u32,
    /// The relocations this carrier's bytes carry.
    relocations: &'a [Relocation],
    /// Which of the two carriers this is, which decides a field's width.
    site: RelocationSite,
}

fn relocate(relocating: Relocating<'_>) -> Result<()> {
    let Relocating {
        addressed,
        base,
        bytes,
        data_starts,
        function_starts,
        origin,
        pointers,
        record,
        relocations,
        site,
    } = relocating;
    let mut previous_end = 0_usize;
    for relocation in relocations {
        let offset =
            usize::try_from(relocation.offset).map_err(|_| overflow(record))?;
        let width = relocation_width(RelocationWidth {
            kind: relocation.kind,
            site,
        });
        let end = offset
            .checked_add(width)
            .filter(|end| *end <= bytes.len() && offset >= previous_end)
            .ok_or_else(|| invalid(record))?;
        previous_end = end;
        let target = match relocation.target {
            RelocationTarget::Function => {
                let start = usize::try_from(relocation.target_index)
                    .ok()
                    .and_then(|index| function_starts.get(index))
                    .copied()
                    .flatten()
                    .ok_or_else(|| invalid(record))?;
                addressed.push(start);
                let lands_in_data = match site {
                    RelocationSite::Code => false,
                    RelocationSite::Data => true,
                };
                if lands_in_data {
                    let place = u32::try_from(offset)
                        .ok()
                        .and_then(|offset| origin.checked_add(offset))
                        .ok_or_else(|| overflow(record))?;
                    pointers.push((place, start));
                }
                start
                    .checked_add(relocation.target_offset)
                    .map(u64::from)
                    .ok_or_else(|| invalid(record))?
            }
            RelocationTarget::Data => usize::try_from(relocation.target_index)
                .ok()
                .and_then(|index| data_starts.get(index))
                .copied()
                .and_then(|start| start.checked_add(relocation.target_offset))
                .map(u64::from)
                .ok_or_else(|| invalid(record))?,
            RelocationTarget::Syscall => {
                let id = u8::try_from(relocation.target_index)
                    .ok()
                    .and_then(syscall::by_id)
                    .map(|descriptor| descriptor.id().to_byte())
                    .ok_or_else(|| invalid(record))?;
                if relocation.kind != RelocationKind::HostCall8 {
                    return Err(invalid(record));
                }
                let slot =
                    bytes.get_mut(offset).ok_or_else(|| invalid(record))?;
                *slot = id;
                continue;
            }
            RelocationTarget::FunctionOffset => base
                .checked_add(relocation.target_offset)
                .map(u64::from)
                .ok_or_else(|| overflow(record))?,
        };
        let target = add(Displaced {
            addend: relocation.addend,
            value: target,
        })
        .ok_or_else(|| overflow(record))?;
        match relocation.kind {
            RelocationKind::Absolute32 => {
                let value = u32::try_from(target)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                place_bytes(Placed {
                    bytes,
                    end,
                    offset,
                    record,
                    value: &value,
                })?;
            }
            RelocationKind::Absolute64 if width == 4 => {
                let value = u32::try_from(target)
                    .map_err(|_| overflow(record))?
                    .to_le_bytes();
                place_bytes(Placed {
                    bytes,
                    end,
                    offset,
                    record,
                    value: &value,
                })?;
            }
            RelocationKind::Absolute64 => {
                place_bytes(Placed {
                    bytes,
                    end,
                    offset,
                    record,
                    value: &target.to_le_bytes(),
                })?;
            }
            RelocationKind::PcRelative32 => {
                let place = base
                    .checked_add(relocation.place_offset)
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
                place_bytes(Placed {
                    bytes,
                    end,
                    offset,
                    record,
                    value: &value,
                })?;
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
struct RelocationWidth {
    /// Which relocation the field carries.
    kind: RelocationKind,
    /// Which of the two carriers the field sits in.
    site: RelocationSite,
}

const fn relocation_width(width: RelocationWidth) -> usize {
    let RelocationWidth { kind, site } = width;
    match (kind, site) {
        (RelocationKind::Absolute32 | RelocationKind::PcRelative32, _) => 4,
        (RelocationKind::Absolute64, RelocationSite::Code) => 4,
        (RelocationKind::Absolute64, RelocationSite::Data) => 8,
        (RelocationKind::HostCall8, _) => 1,
    }
}

/// One resolved address and the displacement its relocation carries.
struct Displaced {
    /// What the relocation adds to the address it resolved.
    addend: i64,
    /// The address the relocation resolved to.
    value: u64,
}

fn add(displaced: Displaced) -> Option<u64> {
    let Displaced { addend, value } = displaced;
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

/// Assigns one address to every data object of `image`, in the order the
/// image declares them.
///
/// The placement to fall back to when grouping does not fit the guest's own
/// declared memory. Nothing here is protected, because the objects a host
/// could refuse are spread through the writable ones and no single range
/// covers them.
///
/// The first byte of the data image belongs to no object. The portable ABI
/// uses zero as the Rust null-pointer representation, so a byte is left
/// unmapped from every initialized-data symbol and a valid first object can
/// never become indistinguishable from null.
///
/// [`place_grouped`] is the other placement, and the two are two functions
/// rather than one taking `group: bool`. A caller that passes the flag has
/// already decided which placement it wants and is asking the callee to
/// decide it again, and the body it reaches is two bodies with a branch drawn
/// through them; both are asked for here, one line apart, and each answers
/// with nothing to read but the image.
fn place_declared(image: &Image) -> Result<Placement> {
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
        if data.tls {
            return Err(invalid(record));
        }
    }
    for (record, data) in image.data().iter().enumerate() {
        if let Some(alignment) = data.alignment {
            data_len = align(Rounded {
                alignment,
                value: data_len,
            })?;
        }
        let slot =
            data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
        *slot = data_len;
        data_len = data_len
            .checked_add(
                u32::try_from(data.bytes.len()).map_err(|_| invalid(record))?,
            )
            .ok_or_else(|| overflow(record))?;
    }
    Ok(Placement {
        data_starts,
        data_len,
        protected: None,
    })
}

/// Assigns one address to every data object of `image`, every non-writable
/// object first.
///
/// The non-writable objects are placed in one unbroken extent, so that the
/// host can make one range non-writable and the compiled lane can stop
/// testing. The extent ends where the last such object ends and is rounded to
/// nothing here: what a page is belongs to the host that maps it, and a linker
/// that rounded to a page of its own would either hand the host a range
/// reaching over writable bytes or one the host has to shrink anyway. The host
/// narrows the extent to its own pages when it protects.
///
/// The first byte of the data image belongs to no object, for the reason
/// [`place_declared`] states.
///
/// The extent is laid out by descending alignment. Placed in declaration order
/// the objects leave a gap wherever a stricter alignment follows a looser one,
/// and a gap inside the extent is a byte the host refuses that no object owns.
/// Placing the strictest first leaves every later start aligned, so the extent
/// is one unbroken run of object bytes and carries no padding at all. It
/// begins at byte zero, because the null reservation belongs to no object and
/// a page is the smallest thing a host can refuse, so the reservation shares
/// the extent's first page rather than pushing the extent onto the next one.
///
/// The extent is **not** rounded to a page here, and the writable objects
/// follow it immediately. A round up to a page is up to a page short of a byte
/// of padding that no object owns, and it is spent three times over: it stands
/// inside the range the host is handed, so the host protects bytes belonging
/// to whatever writable object follows; it pushes every writable object up by
/// that much; and it lands in the total this placement is judged by, so a
/// grouped placement that is genuinely the smaller one loses to the declared
/// one by its own padding. The heap base is the end of that total, so the
/// guest's writable window closes by the same amount at the far end while its
/// heap constant does not move — which is a store past the end of the memory
/// the loader lent. What a page is belongs to the host that maps it, and the
/// host narrows this extent to its own pages when it protects.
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
///
/// An image whose objects are all writable has no extent to protect, and this
/// answers the declared placement with nothing protected, which is the answer
/// the caller then declines in favour of [`place_declared`]'s own.
fn place_grouped(image: &Image) -> Result<Placement> {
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
        if data.tls {
            return Err(invalid(record));
        }
    }
    let protectable = image
        .data()
        .iter()
        .any(|data| !data.writable && !data.bytes.is_empty());
    let mut protected = None;
    if protectable {
        let mut order: Vec<(Option<u32>, usize)> = image
            .data()
            .iter()
            .enumerate()
            .filter(|(_, data)| !data.writable && !data.bytes.is_empty())
            .map(|(record, data)| (data.alignment, record))
            .collect();
        order.sort_by(|left, right| right.0.cmp(&left.0));
        let start = 0_u32;
        let mut distinct: Vec<(u64, usize)> = Vec::new();
        for (_, record) in order {
            let data =
                image.data().get(record).ok_or_else(|| invalid(record))?;
            let bytes = &data.bytes;
            let digest = fingerprint(Fingerprinted {
                alignment: data.alignment,
                bytes,
            });
            let shared = data.relocations.is_empty().then(|| {
                distinct.iter().copied().find_map(|(seen, at)| {
                    let other = image.data().get(at)?;
                    let start = data_starts.get(at).copied()?;
                    (seen == digest
                        && other.alignment == data.alignment
                        && &other.bytes == bytes)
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
            if let Some(alignment) = data.alignment {
                data_len = align(Rounded {
                    alignment,
                    value: data_len,
                })?;
            }
            let slot =
                data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
            *slot = data_len;
            let len =
                u32::try_from(bytes.len()).map_err(|_| invalid(record))?;
            data_len =
                data_len.checked_add(len).ok_or_else(|| overflow(record))?;
            if data.relocations.is_empty() {
                distinct.push((digest, record));
            }
        }
        let (Ok(start), Ok(end)) =
            (usize::try_from(start), usize::try_from(data_len))
        else {
            return Err(module(ErrorKind::NumericOverflow));
        };
        protected = Some(start..end);
    }
    for (record, data) in image.data().iter().enumerate() {
        if protectable && !data.writable && !data.bytes.is_empty() {
            continue;
        }
        if let Some(alignment) = data.alignment {
            data_len = align(Rounded {
                alignment,
                value: data_len,
            })?;
        }
        let slot =
            data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
        *slot = data_len;
        data_len = data_len
            .checked_add(
                u32::try_from(data.bytes.len()).map_err(|_| invalid(record))?,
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
/// One placed constant, as the digest reads it.
struct Fingerprinted<'a> {
    /// What the object asks its placement be a multiple of, and nothing where
    /// it asks for none.
    alignment: Option<u32>,
    /// The object's own bytes.
    bytes: &'a [u8],
}

fn fingerprint(fingerprinted: Fingerprinted<'_>) -> u64 {
    let Fingerprinted { alignment, bytes } = fingerprinted;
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
/// The one extent an allocator is given, and where the placement writes it.
///
/// `data_len` and `heap_end` are both a place the data ends, one where the
/// initialized bytes stop and one where the lent memory does. Loose, the
/// second was an `Option<u64>` and the first a `u32`, which is the only
/// reason exchanging them did not compile; named, neither can arrive as the
/// other whatever they are spelled as.
struct HeapBoundaries<'a> {
    /// How far the initialized data reaches.
    data_len: u32,
    /// Where each data record was placed, written in place for the two
    /// boundary records.
    data_starts: &'a mut [u32],
    /// Where the memory the caller lends ends, and nothing where the caller
    /// lends none.
    heap_end: Option<u64>,
    /// The image the two boundary records are read out of.
    image: &'a Image,
}

fn place_heap_boundaries(boundaries: HeapBoundaries<'_>) -> Result<Vec<usize>> {
    let HeapBoundaries {
        data_len,
        data_starts,
        heap_end,
        image,
    } = boundaries;
    let mut bases = Vec::new();
    let mut ends = Vec::new();
    for (record, object) in image.data().iter().enumerate() {
        if let Some(end) = boundary(&object.name) {
            match end {
                Boundary::Base => bases.push(record),
                Boundary::End => ends.push(record),
            }
            if !object.bytes.is_empty() {
                return Err(invalid(record));
            }
        }
    }
    let mut taken = Vec::new();
    if bases.is_empty() && ends.is_empty() {
        return Ok(taken);
    }
    let heap_base = data_len.max(NULL_DATA_BYTES);
    let heap_end = heap_end
        .and_then(|end| u32::try_from(end).ok())
        .filter(|end| *end >= heap_base)
        .ok_or_else(|| module(ErrorKind::InvalidModule))?;
    for record in bases {
        let slot =
            data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
        *slot = heap_base;
        taken.push(record);
    }
    for record in ends {
        let slot =
            data_starts.get_mut(record).ok_or_else(|| invalid(record))?;
        *slot = heap_end;
        taken.push(record);
    }
    Ok(taken)
}

/// One rounding of a placement cursor up to what an object asks of it.
///
/// The two numbers were adjacent `u32` parameters, and exchanged they still
/// compile: rounding an alignment up to a cursor answers a number, and the
/// number is a plausible offset, so the image lays out and every object after
/// it sits somewhere no alignment asked for.
struct Rounded {
    /// What the object asks its placement be a multiple of.
    alignment: u32,
    /// The cursor being rounded up.
    value: u32,
}

fn align(rounded: Rounded) -> Result<u32> {
    let mask = rounded
        .alignment
        .checked_sub(1)
        .ok_or_else(|| module(ErrorKind::InvalidModule))?;
    rounded
        .value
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
fn place_bytes(placed: Placed<'_>) -> Result<()> {
    let place = placed
        .bytes
        .get_mut(placed.offset..placed.end)
        .ok_or_else(|| invalid(placed.record))?;
    let value = placed
        .value
        .get(..place.len())
        .ok_or_else(|| invalid(placed.record))?;
    place.copy_from_slice(value);
    Ok(())
}

/// One write of a relocated value into the carrier's own bytes.
///
/// `offset` and `end` were adjacent `usize` parameters, and exchanged they
/// name an empty range rather than failing: `get_mut(end..offset)` answers
/// `None` for a backwards range, so the refusal that follows blames the
/// relocation for a place the caller described backwards.
struct Placed<'a> {
    /// The carrier's bytes, which the place is cut out of.
    bytes: &'a mut [u8],
    /// Where in the carrier the place stops.
    end: usize,
    /// Where in the carrier the place begins.
    offset: usize,
    /// The record blamed if the place is not there.
    record: u32,
    /// The resolved address, in the width the place holds or wider.
    value: &'a [u8],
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
        Ok(record) => Error::in_function(InFunction {
            function: record,
            kind: ErrorKind::InvalidModule,
        }),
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
        Ok(record) => Error::in_function(InFunction {
            function: record,
            kind: ErrorKind::NumericOverflow,
        }),
        Err(_) => Error::in_module(ErrorKind::NumericOverflow),
    }
    .from_origin(origin)
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use super::*;
    use polyasm_format::executable::{
        CallingConvention, Data, DefinedFunction, Function, InstructionRecord,
        InstructionStream, Linkage, NO_TARGET_INDEX, Opcode, OperandSite,
        ScalarType,
    };

    fn constant_stream() -> (InstructionStream, u32) {
        let stream = InstructionStream::try_encoded(&[
            InstructionRecord {
                advance: 6,
                opcode: Opcode::Xconst32,
                operand_offset: 1,
                operands: vec![0, 0, 0, 0, 0],
            },
            InstructionRecord {
                advance: 1,
                opcode: Opcode::Ret,
                operand_offset: 1,
                operands: vec![],
            },
        ])
        .unwrap();
        let immediate = stream
            .operand_wire_offset(OperandSite {
                instruction: 0,
                operand: 1,
            })
            .unwrap();
        (stream, immediate)
    }

    /// The one relocation the built image carries.
    struct Referencing<'a> {
        /// What the relocation adds to the address it resolves.
        addend: i64,
        /// The symbol the relocation names.
        name: &'a str,
    }

    fn image(referencing: Referencing<'_>) -> Image {
        let Referencing { addend, name } = referencing;
        let (stream, immediate) = constant_stream();
        let mut image = Image::empty(Some(0));
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: "entry".to_string(),
            params: vec![],
            returns: vec![],
            stream,
            relocations: vec![Relocation {
                addend,
                kind: RelocationKind::Absolute32,
                name: name.to_string(),
                offset: immediate,
                place_offset: 2,
                target: RelocationTarget::FunctionOffset,
                target_index: NO_TARGET_INDEX,
                target_offset: 0,
            }],
        }));
        image
    }

    #[test]
    fn audit_names_never_select_a_link_target() {
        let left = link_image(Linking {
            entry: Entry::Required,
            heap_end: None,
            image: &image(Referencing {
                addend: 0,
                name: "left",
            }),
        })
        .unwrap();
        let right = link_image(Linking {
            entry: Entry::Required,
            heap_end: None,
            image: &image(Referencing {
                addend: 0,
                name: "right",
            }),
        })
        .unwrap();

        assert_eq!(left.functions[0].code, right.functions[0].code);
    }

    #[test]
    fn relocation_overflow_fails_closed() {
        assert_eq!(
            link_image(Linking {
                entry: Entry::Required,
                heap_end: None,
                image: &image(Referencing {
                    addend: i64::MAX,
                    name: "audit",
                }),
            })
            .unwrap_err()
            .kind(),
            ErrorKind::NumericOverflow
        );
    }

    #[test]
    fn absent_entry_requires_lifecycle_authority() {
        let mut image = Image::empty(None);
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Local,
            name: "role".to_string(),
            params: vec![],
            returns: vec![],
            stream: InstructionStream::try_encoded(&[InstructionRecord {
                advance: 1,
                opcode: Opcode::Ret,
                operand_offset: 1,
                operands: vec![],
            }])
            .unwrap(),
            relocations: vec![],
        }));

        assert!(
            link_image(Linking {
                entry: Entry::Required,
                heap_end: None,
                image: &image,
            })
            .is_err()
        );
        assert_eq!(
            link_image(Linking {
                entry: Entry::Optional,
                heap_end: None,
                image: &image,
            })
            .unwrap()
            .entry,
            None
        );
    }

    #[test]
    fn pc_relative_relocation_preserves_the_instruction_prefix() {
        let mut bytes = 3_i32.to_le_bytes();
        let relocation = Relocation {
            addend: 0,
            kind: RelocationKind::PcRelative32,
            name: "local".to_string(),
            offset: 0,
            place_offset: 0,
            target: RelocationTarget::FunctionOffset,
            target_index: NO_TARGET_INDEX,
            target_offset: 8,
        };

        relocate(Relocating {
            addressed: &mut Vec::new(),
            base: 16,
            bytes: &mut bytes,
            data_starts: &[],
            function_starts: &[],
            origin: 0,
            pointers: &mut Vec::new(),
            record: 0,
            relocations: &[relocation],
            site: RelocationSite::Code,
        })
        .unwrap();

        assert_eq!(i32::from_le_bytes(bytes), 11);
    }

    #[test]
    fn executable_absolute_code_relocations_preserve_the_next_instruction() {
        let (stream, immediate) = constant_stream();
        let mut image = Image::empty(Some(0));
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: "entry".to_string(),
            params: vec![],
            returns: vec![],
            stream,
            relocations: vec![Relocation {
                addend: 0,
                kind: RelocationKind::Absolute64,
                name: "target".to_string(),
                offset: immediate,
                place_offset: 2,
                target: RelocationTarget::Function,
                target_index: 1,
                target_offset: 0,
            }],
        }));
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Local,
            name: "target".to_string(),
            params: vec![],
            returns: vec![],
            stream: InstructionStream::try_encoded(&[InstructionRecord {
                advance: 1,
                opcode: Opcode::Ret,
                operand_offset: 1,
                operands: vec![],
            }])
            .unwrap(),
            relocations: vec![],
        }));
        image.push_data(Data {
            alignment: Some(1),
            bytes: vec![0; 8],
            linkage: Linkage::Local,
            name: "pointer".to_string(),
            relocations: vec![Relocation {
                addend: 0,
                kind: RelocationKind::Absolute64,
                name: "target".to_string(),
                offset: 0,
                place_offset: 0,
                target: RelocationTarget::Function,
                target_index: 1,
                target_offset: 0,
            }],
            tls: false,
            writable: true,
        });

        let linked = link_image(Linking {
            entry: Entry::Required,
            heap_end: None,
            image: &image,
        })
        .unwrap();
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
        let mut image = Image::empty(Some(0));
        let body = InstructionStream::try_encoded(&[InstructionRecord {
            advance: 1,
            opcode: Opcode::Ret,
            operand_offset: 1,
            operands: vec![],
        }])
        .unwrap();
        for name in ["entry", "only_in_the_table"] {
            image.push_function(Function::defined(DefinedFunction {
                alignment: 1,
                call_conv: CallingConvention::Fast,
                linkage: Linkage::Export,
                name: name.to_string(),
                params: vec![],
                returns: vec![],
                stream: body.clone(),
                relocations: vec![],
            }));
        }
        image.push_data(Data {
            alignment: Some(4),
            bytes: vec![0; 4],
            linkage: Linkage::Local,
            name: "vtable".to_string(),
            relocations: vec![Relocation {
                addend: 0,
                kind: RelocationKind::Absolute32,
                name: "only_in_the_table".to_string(),
                offset: 0,
                place_offset: 0,
                target: RelocationTarget::Function,
                target_index: 1,
                target_offset: 0,
            }],
            tls: false,
            writable: false,
        });

        let linked = link_image(Linking {
            entry: Entry::Required,
            heap_end: None,
            image: &image,
        })
        .unwrap();
        let target = linked.functions[1].start;
        assert!(
            linked.addressed.contains(&target),
            "the table entry names {target}, and only the table names it",
        );
    }

    #[test]
    fn relocated_data_never_shares_storage_with_plain_data() {
        let mut image = Image::empty(Some(0));
        let body = InstructionStream::try_encoded(&[InstructionRecord {
            advance: 1,
            opcode: Opcode::Ret,
            operand_offset: 1,
            operands: vec![],
        }])
        .unwrap();
        for name in ["entry", "target"] {
            image.push_function(Function::defined(DefinedFunction {
                alignment: 1,
                call_conv: CallingConvention::Fast,
                linkage: Linkage::Export,
                name: name.to_string(),
                params: vec![],
                returns: vec![],
                stream: body.clone(),
                relocations: vec![],
            }));
        }
        image.push_data(Data {
            alignment: Some(4),
            bytes: vec![0; 4],
            linkage: Linkage::Local,
            name: "relocated".to_string(),
            relocations: vec![Relocation {
                addend: 0,
                kind: RelocationKind::Absolute32,
                name: "target".to_string(),
                offset: 0,
                place_offset: 0,
                target: RelocationTarget::Function,
                target_index: 1,
                target_offset: 0,
            }],
            tls: false,
            writable: false,
        });
        image.push_data(Data {
            alignment: Some(4),
            bytes: vec![0; 4],
            linkage: Linkage::Local,
            name: "plain".to_string(),
            relocations: vec![],
            tls: false,
            writable: false,
        });

        let linked = link_image(Linking {
            entry: Entry::Required,
            heap_end: None,
            image: &image,
        })
        .unwrap();
        let (place, target) = linked.pointers[0];
        let place = usize::try_from(place).unwrap();

        assert_eq!(
            u32::from_le_bytes(
                linked.data[place..place + 4].try_into().unwrap()
            ),
            target,
        );
    }

    /// The first object starts past the null reservation, and the grouped
    /// placement is the one that answers.
    ///
    /// The read-only extent reaching from byte zero is [`place_grouped`]'s
    /// own: the reservation belongs to no object, so the extent that begins at
    /// it costs nothing and does not push the objects onto a later page. This
    /// asserted the per-object ranges of [`place_declared`] before, which is
    /// what the linker fell back to whenever the grouped placement rounded
    /// itself to a page and then lost the comparison to the padding it had
    /// just added.
    #[test]
    fn initialized_data_symbols_never_alias_the_null_pointer() {
        let (stream, immediate) = constant_stream();
        let mut image = Image::empty(Some(0));
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: "entry".to_string(),
            params: vec![],
            returns: vec![],
            stream,
            relocations: vec![Relocation {
                addend: 0,
                kind: RelocationKind::Absolute32,
                name: "first".to_string(),
                offset: immediate,
                place_offset: 2,
                target: RelocationTarget::Data,
                target_index: 0,
                target_offset: 0,
            }],
        }));
        image.push_data(Data {
            alignment: Some(1),
            bytes: vec![7],
            linkage: Linkage::Local,
            name: "first".to_string(),
            relocations: vec![],
            tls: false,
            writable: false,
        });

        let linked = link_image(Linking {
            entry: Entry::Required,
            heap_end: None,
            image: &image,
        })
        .unwrap();
        let immediate =
            usize::try_from(immediate).expect("a fixture offset fits a length");

        assert_eq!(
            &linked.functions[0].code[immediate..immediate + 4],
            &1_u32.to_le_bytes(),
        );
        assert_eq!(linked.data, [0, 7]);
        assert_eq!(linked.read_only, [0..2]);
    }

    #[test]
    fn domain_header_and_executable_entry_contracts_must_match() {
        let section = executable::encode(&image(Referencing {
            addend: 0,
            name: "audit",
        }))
        .unwrap();

        assert!(
            link(Linkable {
                sections: ::core::slice::from_ref(&section),
                header: Header {
                    memory_bytes: 1,
                    entry: Some(1),
                    function_count: 1,
                    source_count: 0,
                },
                heap_end: None,
            })
            .is_err()
        );
        assert!(
            link(Linkable {
                sections: ::core::slice::from_ref(&section),
                header: Header {
                    memory_bytes: 1,
                    entry: Some(0),
                    function_count: 2,
                    source_count: 0,
                },
                heap_end: None,
            })
            .is_err()
        );
        assert!(
            link(Linkable {
                sections: &[section],
                header: Header {
                    memory_bytes: 1,
                    entry: Some(0),
                    function_count: 1,
                    source_count: 0,
                },
                heap_end: None,
            })
            .is_ok()
        );
    }

    #[test]
    fn link_preserves_the_encoded_parameter_signature() {
        let params = vec![
            AbiParam::normal(ScalarType::F32),
            AbiParam::normal(ScalarType::I32),
            AbiParam::normal(ScalarType::F64),
            AbiParam::normal(ScalarType::I64),
        ];
        let mut image = Image::empty(Some(0));
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: "entry".to_string(),
            params: params.clone(),
            returns: vec![AbiParam::normal(ScalarType::F64)],
            stream: InstructionStream::try_encoded(&[InstructionRecord {
                advance: 1,
                opcode: Opcode::Ret,
                operand_offset: 1,
                operands: vec![],
            }])
            .unwrap(),
            relocations: vec![],
        }));
        let section = executable::encode(&image).unwrap();

        let linked = link(Linkable {
            sections: &[section],
            header: Header {
                memory_bytes: 1,
                entry: Some(0),
                function_count: 1,
                source_count: 0,
            },
            heap_end: None,
        })
        .unwrap();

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
