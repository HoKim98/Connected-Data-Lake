use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use core::{cmp::Reverse, ops::Range, panic::Location};

use ::polyasm_format::{
    Header, Section, SectionKind,
    executable::{
        self, AbiParam, Data, Extension, Image, Purpose, Relocation,
        RelocationKind, RelocationTarget, ScalarType,
    },
    ir::{Architecture, Attributes, Request},
    options::{Boundary, boundary, heap_grain},
    syscall::{self, Id, PointerWidth},
    work::{self, Role, Table, Work},
};

use crate::{
    consts::{NULL_BYTE, NULL_DATA_BYTES},
    portable::{
        container::ContainerReason,
        error::{Error, ErrorKind, InFunction, Result},
    },
};

#[derive(Clone, Debug)]
pub struct RawFunction {
    /// The numerical request the image states, carried unchanged and
    /// untrusted for placement to weigh on its own terms.
    pub approximate_dot: Option<executable::ApproximateDot>,
    /// The target this record's offload request names, carried from the
    /// image unchanged and absent where the record names none.
    ///
    /// The half of the request that says *where*. It sits beside the claims
    /// because the two combine differently: claims intersect, and a target
    /// stands alone, since two targets name two places.
    /// [`RawFunction::requested`] answers both together, the way the image
    /// spells them.
    pub architecture: Option<Architecture>,
    /// What the record claims of itself, carried from the image unchanged.
    ///
    /// An offload request, written by the producer and open to rewriting by
    /// whoever holds the file: a policy reads these bits to decide which
    /// machines are worth weighing, and whether a machine accepts the record
    /// rests on that machine's own reading of it.
    pub attributes: Attributes,
    pub code: Vec<u8>,
    pub code_size: u32,
    /// The name the compiler gave this body, kept for emitted symbols.
    pub name: String,
    pub params: Vec<AbiParam>,
    pub record: u32,
    pub returns: Vec<AbiParam>,
    pub start: u32,
}

impl RawFunction {
    /// Answers this record's whole offload request, as the image wrote it.
    ///
    /// The two fields read as the one value they encode as. A caller that is
    /// about to weigh machines wants both halves at once, and assembling them
    /// here rather than at each caller is what keeps one reading of what a
    /// record asked for.
    #[inline]
    pub const fn requested(&self) -> Request {
        match self.architecture {
            None => Request::claiming(self.attributes),
            Some(architecture) => Request::onto(self.attributes, architecture),
        }
    }
}

/// One data record, named by the ordinal the image declares it at;
/// [`LinkedAddress`] holds the address side.
///
/// The wire operand holds this ordinal before placement. The placement table
/// carries the full guest address at the image's pointer width.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DataOrdinal {
    /// The ordinal, in the image's own data numbering.
    pub ordinal: u32,
}

/// One guest address a linked carrier holds; [`DataOrdinal`] holds the
/// record side.
///
/// The other half of [`DataOrdinal`]'s separation: what a relocated field
/// holds once the linker has written it, which is the one number a consumer
/// of a linked body decodes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LinkedAddress {
    /// The address, measured from the start of the guest's data image.
    pub address: u64,
}

/// Where the linker placed one data record.
///
/// The record's identity and its placed extent, held together so the two
/// directions a consumer needs are both one lookup: a pre-link carrier names
/// records by ordinal and asks where one landed, and a linked carrier holds
/// only addresses and asks which record owns one. A heap boundary record is
/// placed like any other and answers here with an extent of no bytes, because
/// it names an address alone.
///
/// Two merged constants answer the one extent. The grouped placement gives
/// two non-writable objects with the same bytes, alignment and length a
/// single address, so their placements differ in nothing but the ordinal, and
/// either record is the constant.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DataPlacement {
    /// The address one past the record's last placed byte.
    pub end: LinkedAddress,
    /// The record placed.
    pub record: DataOrdinal,
    /// The address the record's first placed byte holds.
    pub start: LinkedAddress,
    /// Whether the record's bytes are writable by the guest.
    pub writable: bool,
}

#[derive(Clone, Debug)]
pub struct LinkedImage {
    /// The linked program counter of every `DataAddress` and
    /// `FunctionAddress` row whose operand this linker overwrote with the
    /// placed address, ascending.
    ///
    /// The decoded program reads its linked addresses from this list
    /// ([`super::decode::decode_linked`]): a row named here holds the address
    /// its relocation resolved to in its `target_index` field, which is the
    /// same pairing of row and relocation the byte-level opening of a body
    /// makes against the original image.
    pub address_rows: Vec<u32>,
    /// Every function start a relocation resolved to, anywhere in the image.
    ///
    /// A linked program counter reaches a register through a relocation and
    /// through nothing else, so this is the complete set of records an
    /// indirect call names. Both sites matter: code carries them through
    /// `Xpcadd`, and read-only data carries them in vtables and function
    /// tables, which no instruction of the image ever mentions.
    pub addressed: Vec<u32>,
    pub data: Vec<u8>,
    /// Where every data record of the image was placed, by ordinal.
    ///
    /// The linked bytes above carry addresses alone: every relocated field, a
    /// `DataAddress` operand included, holds the address its record was
    /// placed at, displaced by the relocation's own `target_offset` and
    /// addend. A consumer decoding a linked body reads such a field as a
    /// [`LinkedAddress`], and this table reads a record identity back out of
    /// one: it keeps the placement the linker resolves against for every
    /// stage downstream.
    pub data_placements: Vec<DataPlacement>,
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
    pub pointers: Vec<(u32, u32)>,
    pub read_only: Vec<Range<usize>>,
}

impl LinkedImage {
    /// Answers where one data record was placed.
    ///
    /// The direction a consumer still holding the image's own numbering
    /// reads. A consumer holding a linked operand holds an address, and reads
    /// [`LinkedImage::data_record_holding`] instead; the parameter type keeps
    /// each number on its own side.
    #[inline]
    pub fn data_placement(&self, record: DataOrdinal) -> Option<DataPlacement> {
        usize::try_from(record.ordinal)
            .ok()
            .and_then(|ordinal| self.data_placements.get(ordinal))
            .copied()
    }

    /// Answers which data record owns one linked guest address.
    ///
    /// An address is owned where it lands on a placed byte, so the extent
    /// read here is half-open: the one-past-end address a slice's end pointer
    /// holds is adjacent to whatever record follows, and a record of no bytes
    /// — a heap boundary — owns no byte at all. Both answer nothing rather
    /// than a neighbour. Two merged constants both hold the address and the
    /// first of them answers, which loses nothing: their placements differ in
    /// nothing but the ordinal.
    pub fn data_record_holding(
        &self,
        address: LinkedAddress,
    ) -> Option<DataPlacement> {
        self.data_placements.iter().copied().find(|placement| {
            (placement.start.address..placement.end.address)
                .contains(&address.address)
        })
    }
}

/// One image offered to the linker.
///
/// Beside the section table, two fields are about extent: a `Header` states
/// what the image claims and `heap_end` states what the caller built against.
/// Bound into one value they are named at the call, so each arrives where it
/// belongs and every call site says which is which.
pub struct Linkable<'a> {
    /// What the image claims about itself.
    pub header: Header,

    /// The extent the heap boundary records are placed against, and nothing
    /// where the caller states none.
    pub heap_end: Option<u64>,

    /// The section table the image carries.
    pub sections: &'a [Section],
}

#[::wasm_direct_core::tracing::instrument(
    name = "link_image",
    level = Level::INFO,
    err(Display),
)]
pub fn link(linkable: Linkable<'_>) -> Result<LinkedImage> {
    let Linkable {
        header,
        heap_end,
        sections,
    } = linkable;
    let executable = self::executable_image(sections)?;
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
        require_work_abi(WorkAbi { image, table })?;
    }
    let unowned = self::unowned_records(image, lifecycle.as_ref());
    if let Some(&(record, _)) = unowned.first() {
        for (record, name) in &unowned {
            ::wasm_direct_core::tracing::error!(
                "PolyASM image publishes `{name}` (record {record}) outside \
                 its work table and wasm-direct-core"
            );
        }
        return Err(Error::in_function(InFunction {
            function: record,
            kind: ErrorKind::UnownedPublication,
        })
        .from_origin(Location::caller()));
    }
    let mut linked = link_image(Linking { heap_end, image })?;
    linked.lifecycle = lifecycle;
    Ok(linked)
}

/// Answers every record an image publishes that neither its work table nor
/// wasm-direct-core owns, each with the name it publishes.
///
/// A host reaches a guest by name only inside the guest namespace
/// [`work::GUEST_SYMBOL_PREFIX`], and `#[export]` and `#[offload]` are what
/// spell names there: the five lifecycle records of a work and, for a served
/// route, the two readers of its manifest. Every other name of the
/// `wasm-direct` namespace (the allocator, the runtime and the interfaces)
/// belongs to wasm-direct-core, which defines those symbols itself, and a
/// name outside the namespace is one no host looks up.
///
/// So a defined record named inside the guest namespace is owned when the
/// work table enters it at the role its name ends in, under the work its
/// start record names, or when it reads the manifest of a work the table
/// holds. Every other record named there was published by hand, and an
/// image that carries one is stopped at [`link`].
#[must_use]
pub fn unowned_records<'a>(
    image: &'a Image,
    table: Option<&Table>,
) -> Vec<(u32, &'a str)> {
    let functions = image.functions();
    let works = table.map_or(&[][..], |table| table.works.as_slice());
    let named = |record: u32| {
        usize::try_from(record)
            .ok()
            .and_then(|index| functions.get(index))
            .map(executable::Function::name)
    };
    let owned = |record: u32, name: &str| {
        works.iter().any(|held| {
            let Some(label) = named(held.function(Role::Start))
                .and_then(|start| work::work_label(start, Role::Start))
            else {
                return false;
            };
            let entered = Work::roles().into_iter().any(|role| {
                held.function(role) == record
                    && work::work_label(name, role) == Some(label)
            });
            let reads_manifest =
                [work::MANIFEST_POINTER_KIND, work::MANIFEST_LENGTH_KIND]
                    .into_iter()
                    .any(|kind| manifest_label(name, kind) == Some(label));
            entered || reads_manifest
        })
    };
    functions
        .iter()
        .zip(0_u32..)
        .filter(|(function, record)| {
            function.is_defined()
                && function.name().starts_with(work::GUEST_SYMBOL_PREFIX)
                && !owned(*record, function.name())
        })
        .map(|(function, record)| (record, function.name()))
        .collect()
}

/// Answers the namespace and the name a manifest reader of `kind` is named
/// after, the way [`work::work_label`] answers them for a lifecycle role.
fn manifest_label<'a>(
    record: &'a str,
    kind: &str,
) -> Option<(&'a str, &'a str)> {
    let label = record.strip_prefix(work::GUEST_SYMBOL_PREFIX)?;
    let (label, held) = label.rsplit_once(work::SYMBOL_SEPARATOR)?;
    if held != kind {
        return None;
    }
    let (namespace, name) = label.split_once(work::SYMBOL_SEPARATOR)?;
    (!namespace.is_empty() && !name.is_empty()).then_some((namespace, name))
}

/// Decodes the one executable section a module carries.
///
/// A module with no executable section, or with two, has no single image to
/// place and is stopped here, before any placement starts.
pub fn executable_image(sections: &[Section]) -> Result<Image> {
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
    executable::decode(section).map_err(|error| {
        module(ErrorKind::InvalidModule)
            .from_container(ContainerReason::Executable { error })
    })
}

/// Answers the width every guest address of a module is spelled at.
///
/// The width [`link`] settles in [`LinkedImage::pointer_width`], read ahead of
/// the link: the heap extent a caller hands [`link`] in [`Linkable::heap_end`]
/// is the host's answer for this width.
pub fn pointer_width(sections: &[Section]) -> Result<PointerWidth> {
    self::executable_image(sections)?
        .pointer_width()
        .ok_or_else(|| module(ErrorKind::InvalidModule))
}

/// One section claiming a slot that holds one section at most.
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

/// One decoded image and the heap end only its caller holds.
struct Linking<'a> {
    /// Where the memory the caller lends ends, and nothing where the caller
    /// lends none.
    heap_end: Option<u64>,
    /// The image being placed.
    image: &'a Image,
}

/// Places one decoded image's code and data and resolves its relocations.
///
/// The guest's own heap begins immediately past the image, at an address its
/// code carries as a constant rather than through a relocation, so a
/// re-placement keeps the image inside its original end: a grouped placement
/// is taken only where it ends no further out than the placement the constant
/// is fixed against. Every reference into the image is relocated, so moving
/// an object inside that footprint is invisible to the guest.
///
/// The grouped extent that placement produces is one range covering every
/// non-writable object and the padding between and around them. The padding
/// belongs to no object and lies outside every guest reach, so it joins the
/// read-only ranges whole.
fn link_image(linking: Linking<'_>) -> Result<LinkedImage> {
    let Linking { heap_end, image } = linking;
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

    if let Some(record) = image.data().iter().position(|data| data.tls) {
        return Err(invalid(record));
    }
    let plain = place_declared(image)?;
    let grouped = place_grouped(image)?;
    let Placement {
        data_len,
        mut data_starts,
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

    let mut function_reach = Vec::new();
    function_reach
        .try_reserve_exact(image.functions().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    for (record, function) in image.functions().iter().enumerate() {
        let held = match function_starts.get(record).copied().flatten() {
            None => None,
            Some(start) => Some(Reach {
                end: u64::from(start)
                    .checked_add(u64::from(function.code_size()))
                    .ok_or_else(|| overflow(record))?,
                start: u64::from(start),
            }),
        };
        function_reach.push(held);
    }
    let mut data_reach = Vec::new();
    data_reach
        .try_reserve_exact(image.data().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    let mut data_placements = Vec::new();
    data_placements
        .try_reserve_exact(image.data().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    for (record, object) in image.data().iter().enumerate() {
        let start = data_starts
            .get(record)
            .copied()
            .ok_or_else(|| invalid(record))?;
        let end = u64::try_from(object.bytes.len())
            .ok()
            .and_then(|len| start.checked_add(len))
            .ok_or_else(|| overflow(record))?;
        data_reach.push(Reach { end, start });
        data_placements.push(DataPlacement {
            end: LinkedAddress { address: end },
            record: DataOrdinal {
                ordinal: record_ordinal(record)?,
            },
            start: LinkedAddress { address: start },
            writable: object.writable,
        });
    }

    let mut addressed = Vec::new();
    let mut address_rows = Vec::new();
    let mut pointers = Vec::new();
    let mut functions = Vec::new();
    functions
        .try_reserve_exact(image.functions().len())
        .map_err(|_| module(ErrorKind::InvalidModule))?;
    for (record, function) in image.functions().iter().enumerate() {
        if let Some(start) = function_starts.get(record).copied().flatten() {
            let ordinal = record_ordinal(record)?;
            let mut code = function.code().to_vec();
            let mut data_address_frames = Vec::new();
            let mut wide_immediates = Vec::new();
            let mut address_frames = Vec::new();
            let mut frame_start = 0;
            let mut counter = 0_u32;
            for instruction in function.instructions() {
                let operands = instruction.operands();
                let operand_start =
                    operands.as_ptr().addr() - function.code().as_ptr().addr();
                if instruction.opcode() == executable::Opcode::DataAddress {
                    data_address_frames.push((operand_start + 1, frame_start));
                }
                if instruction.opcode() == executable::Opcode::Xconst64 {
                    wide_immediates.push(operand_start + 1);
                }
                if let Some(target) = address_namespace(instruction.opcode()) {
                    address_frames.push(AddressFrame {
                        counter,
                        frame: frame_start,
                        opcode: instruction.opcode(),
                        operand: operand_start + 1,
                        target,
                    });
                }
                frame_start = operand_start + operands.len();
                counter = counter
                    .checked_add(u32::from(instruction.advance()))
                    .ok_or_else(|| overflow(record))?;
            }
            relocate(Relocating {
                addressed: &mut addressed,
                base: u64::from(start),
                bytes: &mut code,
                data_address_frames: &data_address_frames,
                data_reach: &data_reach,
                function_reach: &function_reach,
                origin: 0,
                pointers: &mut pointers,
                record: ordinal,
                relocations: function.relocations(),
                site: RelocationSite::Code,
                wide_immediates: &wide_immediates,
            })?;
            linked_rows(LinkedRows {
                code: &code,
                frames: &address_frames,
                record: ordinal,
                relocations: function.relocations(),
                rows: &mut address_rows,
                start,
            })?;
            functions.push(RawFunction {
                approximate_dot: function.approximate_dot(),
                architecture: function.architecture(),
                attributes: function.attributes(),
                code,
                code_size: function.code_size(),
                name: String::from(function.name()),
                params: function.params().to_vec(),
                record: ordinal,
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
            data_address_frames: &[],
            data_reach: &data_reach,
            function_reach: &function_reach,
            origin: u32::try_from(start).map_err(|_| overflow(record))?,
            pointers: &mut pointers,
            record: record_ordinal(record)?,
            relocations: &object.relocations,
            site: RelocationSite::Data,
            wide_immediates: &[],
        })?;
        if protected.is_none() && !object.writable && start_usize != end {
            read_only.push(start_usize..end);
        }
    }
    if let Some(protected) = protected {
        read_only.push(protected);
    }

    let entry = image
        .entry()
        .map(|record| {
            usize::try_from(record)
                .ok()
                .and_then(|record| {
                    function_starts.get(record).copied().flatten()
                })
                .ok_or_else(|| invalid(record))
        })
        .transpose()?;
    let mut imports = image
        .functions()
        .iter()
        .filter_map(|function| function.syscall_id())
        .map(|id| {
            syscall::by_id(id)
                .map(|descriptor| descriptor.id())
                .ok_or_else(|| invalid(u32::from(id)))
        })
        .collect::<Result<Vec<_>>>()?;
    imports.sort_unstable();
    imports.dedup();

    addressed.sort_unstable();
    addressed.dedup();
    address_rows.sort_unstable();
    Ok(LinkedImage {
        address_rows,
        addressed,
        data,
        data_placements,
        entry,
        functions,
        imports,
        lifecycle: None,
        pointer_width,
        pointers,
        read_only,
    })
}

/// One image and the work table it declares.
struct WorkAbi<'a> {
    /// The image whose records the table names.
    image: &'a Image,
    /// The table naming them.
    table: &'a Table,
}

/// Requires every entry the work table names to carry the ABI the host
/// enters it through.
///
/// Each of these seven entries takes and answers guest addresses and the
/// lengths that go with them, so a slot is spelled at the guest's own pointer
/// width, read from the image. A thirty-two-bit guest spells all seven with
/// `I32` and a sixty-four-bit one spells them with `I64`; a table fixed at
/// either width would stop the other guest whole and blame its allocator for
/// this pass's own disagreement.
///
/// The poll answer is the exception, and stays one byte at every width: it is
/// a state, and a state keeps one width on every target.
fn require_work_abi(abi: WorkAbi<'_>) -> Result<()> {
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
    require_signature(Signature {
        image,
        params: &[address, address],
        record: table.heap_alloc,
        returns: &[address],
    })?;
    require_signature(Signature {
        image,
        params: &[address, address, address],
        record: table.heap_dealloc,
        returns: &[],
    })?;
    let roles: [(Role, &[AbiParam]); 5] = [
        (Role::Alloc, &[address]),
        (Role::Start, &[guest_poll]),
        (Role::Poll, &[guest_poll]),
        (Role::Drop, &[]),
        (Role::Dealloc, &[]),
    ];
    for work in &table.works {
        for (role, returns) in roles {
            require_signature(Signature {
                image,
                params: &[address],
                record: work.function(role),
                returns,
            })?;
        }
    }
    Ok(())
}

/// One entry of the work table, and the shape the host enters it through.
///
/// `params` and `returns` are two slices of one element type, so they travel
/// as named fields: an exchange would check an allocator's answer against the
/// arguments it takes, pass the table, and enter a body whose registers hold
/// nothing it named.
struct Signature<'a> {
    /// The image the record is read out of.
    image: &'a Image,
    /// The arguments the entry has to take.
    params: &'a [AbiParam],
    /// The record the table names for this role.
    record: u32,
    /// The results the entry has to answer.
    returns: &'a [AbiParam],
}

fn require_signature(signature: Signature<'_>) -> Result<()> {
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

/// One address-producing row of a body, as the linker reads its frame.
struct AddressFrame {
    /// The program counter the row stands at, counted from the body's start
    /// by the frames' own advances.
    counter: u32,
    /// The code offset the row's frame begins at, its opcode tag first.
    frame: usize,
    /// The row's opcode before relocation.
    opcode: executable::Opcode,
    /// The code offset of the row's `target_index` field, which is where an
    /// address relocation for the row is placed.
    operand: usize,
    /// The namespace a relocation for this row resolves in.
    target: RelocationTarget,
}

/// The relocation namespace an address-producing row reads, for the two
/// rows that carry a relocated address operand.
const fn address_namespace(
    opcode: executable::Opcode,
) -> Option<RelocationTarget> {
    match opcode {
        executable::Opcode::DataAddress => Some(RelocationTarget::Data),
        executable::Opcode::FunctionAddress => Some(RelocationTarget::Function),
        _ => None,
    }
}

/// One relocated body and the list its linked address rows join.
struct LinkedRows<'a> {
    /// The body's bytes after [`relocate`] wrote them.
    code: &'a [u8],
    /// Every address-producing row of the body, ascending by offset.
    frames: &'a [AddressFrame],
    /// The record blamed when a row's counter leaves the code range.
    record: u32,
    /// The relocations the body's bytes carry.
    relocations: &'a [Relocation],
    /// The linked counters of every resolved address row, appended to.
    rows: &'a mut Vec<u32>,
    /// The linked address the body begins at.
    start: u32,
}

/// Records the linked counter of every address row an absolute relocation
/// of the row's own namespace resolved and the row still spells.
///
/// The pairing is the byte-level one: a relocation placed at the row's
/// `target_index` field resolves that row. A row the linker widened into an
/// `Xconst64` carries its address as an immediate and keeps out of the list.
fn linked_rows(linking: LinkedRows<'_>) -> Result<()> {
    let LinkedRows {
        code,
        frames,
        record,
        relocations,
        rows,
        start,
    } = linking;
    for relocation in relocations {
        if !matches!(
            relocation.kind,
            RelocationKind::Absolute32 | RelocationKind::Absolute64
        ) {
            continue;
        }
        let Ok(offset) = usize::try_from(relocation.offset) else {
            continue;
        };
        let Ok(at) =
            frames.binary_search_by_key(&offset, |frame| frame.operand)
        else {
            continue;
        };
        let Some(frame) = frames.get(at) else {
            continue;
        };
        let tag = frame.opcode.tag().to_le_bytes();
        let spelled = code
            .get(frame.frame..frame.frame.saturating_add(tag.len()))
            .is_some_and(|held| held == tag);
        if frame.target != relocation.target || !spelled {
            continue;
        }
        let pc = start
            .checked_add(frame.counter)
            .ok_or_else(|| overflow(record))?;
        rows.push(pc);
    }
    Ok(())
}

/// One carrier's relocations, and everything they resolve against.
///
/// `base`, `origin` and `record` are three numbers of one carrier, so they
/// travel as named fields: a record ordinal handed where the placement base
/// belongs would write every address in that carrier at an offset from the
/// wrong start, and the image would still link.
struct Relocating<'a> {
    /// Every record an address was taken of, appended to as they are found.
    addressed: &'a mut Vec<u32>,
    /// The linked address the carrier's own bytes begin at.
    base: u64,
    /// The carrier's placed bytes, written in place.
    bytes: &'a mut [u8],
    /// The operand offset and the frame start of every `DataAddress` row in
    /// the carrier, ascending by operand offset.
    data_address_frames: &'a [(usize, usize)],
    /// Every address a reference to each data record forms, by ordinal.
    data_reach: &'a [Reach],
    /// Every address a reference to each function record forms, and `None`
    /// where the record stays unplaced.
    function_reach: &'a [Option<Reach>],
    /// The address a place-relative field is measured from.
    origin: u32,
    /// Each placed pointer as the place it sits in and the record it names.
    pointers: &'a mut Vec<(u32, u32)>,
    /// The record blamed when a relocation fails to resolve.
    record: u32,
    /// The relocations this carrier's bytes carry.
    relocations: &'a [Relocation],
    /// Which of the two carriers this is, which decides a field's width.
    site: RelocationSite,
    /// The operand offset of every `Xconst64` immediate in the carrier,
    /// ascending.
    ///
    /// A 64-bit relocation in code fills four bytes wherever the translation
    /// inlet narrowed its operand, and the full eight bytes where it lands on
    /// the eight-byte immediate of an `Xconst64`: the address a 64-bit image
    /// forms there spans the whole immediate, beyond four gigabytes
    /// included.
    wide_immediates: &'a [usize],
}

/// Resolves one object's relocations in place and reports what they addressed.
///
/// A relocation onto a function records two starts. The unoffset start is the
/// record's entry, the one place an indirect call names; the offset one is a
/// place inside a body. Both are recorded, because a lane that compiles a
/// record nothing calls costs less than one that stops short of a record it
/// needs.
fn relocate(relocating: Relocating<'_>) -> Result<()> {
    let Relocating {
        addressed,
        base,
        bytes,
        data_address_frames,
        data_reach,
        function_reach,
        origin,
        pointers,
        record,
        relocations,
        site,
        wide_immediates,
    } = relocating;
    let mut previous_end = 0_usize;
    for relocation in relocations {
        let offset =
            usize::try_from(relocation.offset).map_err(|_| overflow(record))?;
        let width = match relocation.kind {
            RelocationKind::Absolute64
                if wide_immediates.binary_search(&offset).is_ok() =>
            {
                8
            }
            kind => relocation_width(RelocationWidth { kind, site }),
        };
        let end = offset
            .checked_add(width)
            .filter(|end| *end <= bytes.len() && offset >= previous_end)
            .ok_or_else(|| invalid(record))?;
        previous_end = end;
        let resolved = match relocation.target {
            RelocationTarget::Function => {
                let reach = usize::try_from(relocation.target_index)
                    .ok()
                    .and_then(|index| function_reach.get(index))
                    .copied()
                    .flatten()
                    .ok_or_else(|| invalid(record))?;
                let function_start =
                    u32::try_from(reach.start).map_err(|_| overflow(record))?;
                addressed.push(function_start);
                if site == RelocationSite::Data {
                    let place = u32::try_from(offset)
                        .ok()
                        .and_then(|offset| origin.checked_add(offset))
                        .ok_or_else(|| overflow(record))?;
                    pointers.push((place, function_start));
                }
                Resolved {
                    address: reach
                        .start
                        .checked_add(u64::from(relocation.target_offset))
                        .ok_or_else(|| invalid(record))?,
                    reach: Some(reach),
                }
            }
            RelocationTarget::Data => {
                let reach = usize::try_from(relocation.target_index)
                    .ok()
                    .and_then(|index| data_reach.get(index))
                    .copied()
                    .ok_or_else(|| invalid(record))?;
                Resolved {
                    address: reach
                        .start
                        .checked_add(u64::from(relocation.target_offset))
                        .ok_or_else(|| invalid(record))?,
                    reach: Some(reach),
                }
            }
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
            RelocationTarget::FunctionOffset => Resolved {
                address: base
                    .checked_add(u64::from(relocation.target_offset))
                    .ok_or_else(|| overflow(record))?,
                reach: None,
            },
        };
        let Resolved { address, reach } = resolved;
        let target = add(Displaced {
            addend: relocation.addend,
            value: address,
        })
        .ok_or_else(|| overflow(record))?;
        if let Some(reach) = reach
            && !reach.holds(target)
        {
            ::wasm_direct_core::tracing::event!(
                ::wasm_direct_core::tracing::Level::ERROR,
                end = reach.end,
                record,
                start = reach.start,
                symbol = %relocation.name,
                target,
                "a relocation formed an address outside the record it names",
            );
            return Err(invalid(record));
        }
        if target > u64::from(u32::MAX)
            && width == 4
            && site == RelocationSite::Code
            && relocation.target == RelocationTarget::Data
            && matches!(
                relocation.kind,
                RelocationKind::Absolute32 | RelocationKind::Absolute64
            )
        {
            let frame = data_address_frames
                .binary_search_by_key(&offset, |&(at, _)| at)
                .ok()
                .and_then(|index| data_address_frames.get(index))
                .map(|&(_, frame)| frame)
                .ok_or_else(|| invalid(record))?;
            let wide_end =
                offset.checked_add(8).ok_or_else(|| overflow(record))?;
            bytes
                .get_mut(offset..wide_end)
                .ok_or_else(|| invalid(record))?
                .copy_from_slice(&target.to_le_bytes());
            bytes
                .get_mut(frame..frame + 2)
                .ok_or_else(|| invalid(record))?
                .copy_from_slice(
                    &executable::Opcode::Xconst64.tag().to_le_bytes(),
                );
            previous_end = wide_end;
            continue;
        }
        match relocation.kind {
            RelocationKind::Absolute32 | RelocationKind::Absolute64
                if width == 4 =>
            {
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
            RelocationKind::Absolute32 | RelocationKind::Absolute64 => {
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
                    .checked_add(u64::from(relocation.place_offset))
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

/// Where one record was placed, and every address a reference to it forms.
///
/// A relocation names a record and adds a displacement to where the placement
/// put it. Every legitimate address it forms lands inside that record's own
/// bytes, or one past the last of them, which is the address a pointer to the
/// end of a slice holds and the one address outside the object a reference to
/// it names.
///
/// Anything further is an address outside the record, and the placement makes
/// that silent rather than loud. The data buffer is sized to the placement and
/// filled with [`NULL_BYTE`], so an address past the last placed object reads
/// back as zeroes: a guest allocator reads those zeroes as a granularity of
/// none, rounds a request up to nothing, answers the null pointer, and the
/// guest writes through it. Five steps separate the relocation that formed
/// the address from the fault, and the relocation is the one step that still
/// knows the symbol, so the stop happens here.
#[derive(Copy, Clone)]
struct Reach {
    /// The address one past the record's last placed byte.
    end: u64,
    /// The address the record's first placed byte holds.
    start: u64,
}

impl Reach {
    /// Answers whether one resolved address is one this record owns.
    #[inline]
    fn holds(&self, address: u64) -> bool {
        (self.start..=self.end).contains(&address)
    }
}

/// One relocation's target before its displacement, and what bounds it.
///
/// Three of the four targets resolve against a record whose extent the linker
/// knows, and the fourth resolves against the carrier's own placement with no
/// record to stay inside. Carrying the extent beside the address states in the
/// type which of the two a target is, so the bound check below runs exactly
/// where a bound exists.
struct Resolved {
    /// The address the relocation resolved to, before the addend.
    address: u64,
    /// The extent the displaced address has to stay inside, and nothing where
    /// the relocation names a place in the carrier rather than a record.
    reach: Option<Reach>,
}

/// Where every data object of one image is placed, and what of it is
/// non-writable.
struct Placement {
    data_len: u32,
    data_starts: Vec<u64>,
    protected: Option<Range<usize>>,
}

impl Placement {
    /// Starts a placement of `image`: one start slot per data object, the
    /// cursor past the null reservation, and nothing protected.
    fn start(image: &Image) -> Result<Self> {
        let mut data_starts = Vec::new();
        data_starts
            .try_reserve_exact(image.data().len())
            .map_err(|_| module(ErrorKind::InvalidModule))?;
        data_starts.resize(image.data().len(), 0);
        let data_len = if image.data().is_empty() {
            0
        } else {
            NULL_DATA_BYTES
        };
        Ok(Self {
            data_len,
            data_starts,
            protected: None,
        })
    }

    /// Places one data object at the cursor, rounded up to the alignment it
    /// asks for, and answers the address it starts at.
    fn push(&mut self, record: usize, data: &Data) -> Result<u64> {
        if let Some(alignment) = data.alignment {
            self.data_len = align(Rounded {
                alignment,
                value: self.data_len,
            })?;
        }
        let start = u64::from(self.data_len);
        let slot = self
            .data_starts
            .get_mut(record)
            .ok_or_else(|| invalid(record))?;
        *slot = start;
        let len =
            u32::try_from(data.bytes.len()).map_err(|_| invalid(record))?;
        self.data_len = self
            .data_len
            .checked_add(len)
            .ok_or_else(|| overflow(record))?;
        Ok(start)
    }
}

/// Assigns one address to every data object of `image`, in the order the
/// image declares them.
///
/// The placement to fall back to when grouping outgrows the guest's own
/// declared memory. Nothing here is protected, because the objects a host
/// protects are spread through the writable ones and no single range covers
/// them.
///
/// The first byte of the data image belongs to no object. The portable ABI
/// uses zero as the Rust null-pointer representation, so a byte stays
/// unmapped from every initialized-data symbol and a valid first object stays
/// distinct from null.
///
/// [`place_grouped`] is the other placement, and the two are two functions
/// rather than one taking `group: bool`. A caller that passes the flag has
/// already decided which placement it wants and is asking the callee to
/// decide it again, and the body it reaches is two bodies with a branch drawn
/// through them; both are asked for here, one line apart, and each answers
/// with nothing to read but the image.
fn place_declared(image: &Image) -> Result<Placement> {
    let mut placement = Placement::start(image)?;
    for (record, data) in image.data().iter().enumerate() {
        placement.push(record, data)?;
    }
    Ok(placement)
}

/// Assigns one address to every data object of `image`, every non-writable
/// object first.
///
/// The non-writable objects sit in one unbroken extent, so the host makes one
/// range non-writable and the compiled lane leaves read-only enforcement to
/// it. The extent ends where the last such object ends, and the writable
/// objects follow it immediately. What a page is belongs to the host that
/// maps it, and the host narrows the extent to its own pages when it
/// protects. A round up to a page here would add up to a page of padding that
/// no object owns and spend it three times over: inside the range the host is
/// handed, so the host protects bytes of whatever writable object follows;
/// under every writable object, pushed up by that much; and in the total this
/// placement is judged by, so a grouped placement that is genuinely the
/// smaller one loses to the declared one by its own padding. The heap base is
/// the end of that total, so the guest's writable window would close by the
/// same amount at the far end while its heap constant stays put, which is a
/// store past the end of the memory the loader lent.
///
/// The first byte of the data image belongs to no object, for the reason
/// [`place_declared`] states.
///
/// The extent is laid out by descending alignment. Placed in declaration order
/// the objects leave a gap wherever a stricter alignment follows a looser one,
/// and a gap inside the extent is a byte the host stops that no object owns.
/// Placing the strictest first leaves every later start aligned, so the extent
/// is one unbroken run of object bytes with zero padding. It begins at byte
/// zero, because the null reservation belongs to no object and a page is the
/// smallest unit a host stops, so the reservation shares the extent's first
/// page and leaves the next one free.
///
/// Distinct constants get one address each. Two non-writable objects with the
/// same bytes, alignment and length are the same constant, and every reference
/// to either is relocated, so giving both the one address is invisible to the
/// guest. It is also what brings the extent inside the page it has to fit in:
/// the guest's heap begins at a constant its code carries, so the extent
/// moves at a fixed size at most, and merging is the one step that shrinks
/// it. An object carrying relocations stays unmerged: its bytes become its
/// contents once relocated, so equal bytes before relocation say nothing of
/// equal contents. The merge looks each constant up by its alignment and
/// bytes in an ordered map, so an image with thousands of immutable tensors
/// links in `n log n` lookups, and the first record of a constant in
/// placement order holds its address.
///
/// An image whose objects are all writable has no extent to protect, and this
/// answers the declared placement with nothing protected, which is the answer
/// the caller then declines in favour of [`place_declared`]'s own.
fn place_grouped(image: &Image) -> Result<Placement> {
    let grouped = |data: &Data| !data.writable && !data.bytes.is_empty();
    let mut placement = Placement::start(image)?;
    let mut order: Vec<(Option<u32>, usize)> = image
        .data()
        .iter()
        .enumerate()
        .filter(|&(_, data)| grouped(data))
        .map(|(record, data)| (data.alignment, record))
        .collect();
    if !order.is_empty() {
        order.sort_by_key(|entry| Reverse(entry.0));
        let mut distinct: BTreeMap<(Option<u32>, &[u8]), u64> = BTreeMap::new();
        for (_, record) in order {
            let data =
                image.data().get(record).ok_or_else(|| invalid(record))?;
            if !data.relocations.is_empty() {
                placement.push(record, data)?;
                continue;
            }
            let constant = (data.alignment, data.bytes.as_slice());
            if let Some(&at) = distinct.get(&constant) {
                let slot = placement
                    .data_starts
                    .get_mut(record)
                    .ok_or_else(|| invalid(record))?;
                *slot = at;
                continue;
            }
            let at = placement.push(record, data)?;
            distinct.insert(constant, at);
        }
        let end = usize::try_from(placement.data_len)
            .map_err(|_| module(ErrorKind::NumericOverflow))?;
        placement.protected = Some(0..end);
    }
    for (record, data) in image.data().iter().enumerate() {
        if !grouped(data) {
            placement.push(record, data)?;
        }
    }
    Ok(placement)
}

/// The one extent an allocator is given, and where the placement writes it.
///
/// `data_len` and `heap_end` are both a place the data ends, one where the
/// initialized bytes stop and one where the lent memory does, so they travel
/// as named fields and each arrives as itself whatever type it is spelled as.
struct HeapBoundaries<'a> {
    /// How far the initialized data reaches.
    data_len: u32,
    /// Where each data record was placed, written in place for the two
    /// boundary records.
    data_starts: &'a mut [u64],
    /// Where the memory the caller lends ends, and nothing where the caller
    /// lends none.
    heap_end: Option<u64>,
    /// The image the two boundary records are read out of.
    image: &'a Image,
}

/// The record naming each end of the heap, and `None` where none names it.
///
/// One slot per end states a boundary once or leaves it out, and the pair
/// states an extent whole or leaves it out: a second record naming one
/// boundary finds its slot taken and stops the image, so the allocator reads
/// exactly one base and one end.
struct StatedBoundaries {
    /// The record naming the first byte of the guest heap.
    base: Option<usize>,
    /// The record naming the byte past the guest heap.
    end: Option<usize>,
}

/// Gives the two heap boundary symbols the addresses the linker fixes them at,
/// and answers which records they are.
///
/// [`HEAP_BASE_SYMBOL`](::polyasm_format::options::HEAP_BASE_SYMBOL) and
/// [`HEAP_END_SYMBOL`](::polyasm_format::options::HEAP_END_SYMBOL) name an
/// address alone. An allocator reads them to learn the one extent it is
/// given, and only a linker knows that extent, because the heap begins past
/// the last initialized byte and ends where the memory the loader lends ends.
/// So the two arrive as records carrying no bytes, and this is where they stop
/// being placed like data and become the two numbers they stand for.
///
/// A record that carries bytes under either name is stopped rather than
/// placed. Two answers to where the heap starts is one heap the allocator and
/// the loader disagree about, and the disagreement shows as a guest writing
/// past the end of the memory it holds, which this step alone catches.
///
/// The end is the host's answer and arrives as `heap_end`.
///
/// A `.poly` is read at zero trust, so a size stated inside one would be the
/// image fixing how much memory every thread that runs it reserves. The extent
/// belongs to whoever lends the memory: the caller that mapped, on that run.
/// It is an `Option` because some callers map nothing, and an image that
/// names a boundary while no caller holds a reservation is stopped rather
/// than placed at an address outside every mapping.
///
/// The answer names which records this takes, so the placement loop passes
/// over them: their start is an address in the guest's heap and the byte
/// buffer it fills reaches only to the end of the initialized data.
///
/// An extent is a pair, and the three ways an image misstates one are stopped
/// here by name rather than placed. An image naming one boundary alone hands
/// an allocator half an extent, which it reads as an absent heap. An image
/// naming one boundary twice states two answers to one address. And an image
/// whose lent memory ends where its initialized data ends states a heap of no
/// bytes, which every allocator reports as the null pointer its caller then
/// writes through. Each of the three would reach the guest as an address of
/// zero rather than as a stop, because zero is the one absence a linked
/// address has room for.
fn place_heap_boundaries(boundaries: HeapBoundaries<'_>) -> Result<Vec<usize>> {
    let HeapBoundaries {
        data_len,
        data_starts,
        heap_end,
        image,
    } = boundaries;
    let mut stated = StatedBoundaries {
        base: None,
        end: None,
    };
    for (record, object) in image.data().iter().enumerate() {
        let Some(named) = boundary(&object.name) else {
            continue;
        };
        if !object.bytes.is_empty() {
            return Err(invalid(record));
        }
        let slot = match named {
            Boundary::Base => &mut stated.base,
            Boundary::End => &mut stated.end,
        };
        if slot.replace(record).is_some() {
            return Err(invalid(record));
        }
    }
    let (base_record, end_record) = match (stated.base, stated.end) {
        (None, None) => return Ok(Vec::new()),
        (Some(base), None) => return Err(invalid(base)),
        (None, Some(end)) => return Err(invalid(end)),
        (Some(base), Some(end)) => (base, end),
    };
    let heap_base = align(Rounded {
        alignment: u32::from(heap_grain().bytes()),
        value: data_len.max(NULL_DATA_BYTES),
    })?;
    let heap_end = heap_end
        .filter(|end| *end > u64::from(heap_base))
        .filter(|end| {
            image.pointer_width() == Some(PointerWidth::Bits64)
                || *end <= u64::from(u32::MAX)
        })
        .ok_or_else(|| module(ErrorKind::InvalidModule))?;
    let base_slot = data_starts
        .get_mut(base_record)
        .ok_or_else(|| invalid(base_record))?;
    *base_slot = u64::from(heap_base);
    let end_slot = data_starts
        .get_mut(end_record)
        .ok_or_else(|| invalid(end_record))?;
    *end_slot = heap_end;
    Ok(vec![base_record, end_record])
}

/// One rounding of a placement cursor up to what an object asks of it.
///
/// Both numbers are `u32`, so they travel as named fields: rounding an
/// alignment up to a cursor answers a plausible offset, and an exchange would
/// lay out the image with every later object somewhere no alignment asked
/// for.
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
/// shorter than its value is stopped in this one function for all four kinds
/// that write.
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
/// `offset` and `end` are both `usize`, so they travel as named fields: an
/// exchange names a backwards range, `get_mut(end..offset)` answers `None`,
/// and the stop that follows would blame the relocation for a place the
/// caller described backwards.
struct Placed<'a> {
    /// The carrier's bytes, which the place is cut out of.
    bytes: &'a mut [u8],
    /// Where in the carrier the place stops.
    end: usize,
    /// Where in the carrier the place begins.
    offset: usize,
    /// The record blamed when the place lies outside the carrier.
    record: u32,
    /// The resolved address, in the width the place holds or wider.
    value: &'a [u8],
}

/// Stops the module, and records which of this pass's stops answered.
///
/// The sibling of [`invalid`] for the failures that belong to no record: a
/// header that disagrees with the image under it, a section that is absent, a
/// reservation the allocator declines. Each answers one category and names
/// nothing else, so they read alike until the caller's coordinate separates
/// them.
#[inline]
#[track_caller]
fn module(kind: ErrorKind) -> Error {
    Error::in_module(kind).from_origin(Location::caller())
}

/// Stops one record, and records which of this pass's stops answered.
///
/// Many stops of this pass name a record and the same category, so the value
/// a caller reads names the guest's half of the failure alone. The caller's
/// coordinate separates them, and taking it here keeps each branch's
/// coordinate its own, where one spelled by hand at each branch drifts to a
/// neighbour's.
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

/// Stops one record for a number past its width, and records which of this
/// pass's stops answered.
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

/// Answers one image position as the record ordinal a linked body carries.
///
/// A record is named by a `u32` everywhere below the linker, so a position
/// past that numbering stops the module as an overflow rather than
/// truncating into a number that names some other body.
#[inline]
fn record_ordinal(record: usize) -> Result<u32> {
    u32::try_from(record).map_err(|_| overflow(record))
}
