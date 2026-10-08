extern crate alloc;

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::{ops::Range, panic::Location};

use ::wasm_direct_core::primitive::BigPrimitive;

use polyasm_format::{
    Header, Section, SectionKind,
    executable::{
        self, AbiParam, Image, Relocation, RelocationKind, RelocationTarget,
    },
    ir::{Architecture, Attributes, Request},
    options::{Boundary, boundary, heap_grain},
    syscall::{self, Id, PointerWidth},
    work::{self, Role, Table, Work},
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
    /// Untrusted numerical request retained for independent placement proof.
    pub approximate_dot: Option<executable::ApproximateDot>,
    /// The target this record's offload request names, carried from the
    /// image unchanged and absent where the record names none.
    ///
    /// The half of the request that says *where*. It is kept beside the
    /// claims rather than folded into them because the two combine
    /// differently: claims intersect, and a union of two targets is not a
    /// target. [`RawFunction::requested`] answers both together, which is how
    /// the image wrote them.
    pub architecture: Option<Architecture>,
    /// What the record claims of itself, carried from the image unchanged.
    ///
    /// An offload request and never a proof: the producer wrote these bits
    /// and whoever holds the file may rewrite them, so a policy may read them
    /// to decide which machines are worth weighing and may never read them to
    /// decide that a machine will accept the record.
    pub attributes: Attributes,
    pub code: Vec<u8>,
    pub code_size: u32,
    /// The name the compiler gave this body, kept for emitted symbols.
    pub name: ::alloc::string::String,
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

/// One data record named by the ordinal the image declares it at, and never
/// by an address.
///
/// The wire operand holds this ordinal before placement. The placement table
/// carries the full guest address at the image's pointer width.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DataOrdinal {
    /// The ordinal, in the image's own data numbering.
    pub ordinal: u32,
}

/// One guest address a linked carrier holds, and never a record ordinal.
///
/// The other half of [`DataOrdinal`]'s separation: what a relocated field
/// holds once the linker has written it, which is the only number a consumer
/// of a linked body ever decodes.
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
/// it names an address and never an object.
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
    /// Whether the guest may write the record's bytes.
    pub writable: bool,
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
    pub data: Vec<u8>,
    /// Where every data record of the image was placed, by ordinal.
    ///
    /// The linked bytes above carry addresses and never ordinals: every
    /// relocated field, a `DataAddress` operand included, is overwritten with
    /// the address its record was placed at, displaced by the relocation's
    /// own `target_offset` and addend. A consumer decoding a linked body must
    /// read such a field as a [`LinkedAddress`], and this table is how it
    /// reads a record identity back out of one — the placement the linker
    /// held privately while it resolved, and dropped before anything
    /// downstream could ask.
    pub data_placements: Vec<DataPlacement>,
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

impl LinkedImage {
    /// Answers where one data record was placed.
    ///
    /// The direction a consumer still holding the image's own numbering
    /// reads. A consumer holding a linked operand holds an address and not an
    /// ordinal, and reads [`LinkedImage::data_record_holding`] instead; the
    /// parameter type is what keeps it from asking here with the number it
    /// has.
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
        verify_work_abi(WorkAbi { image, table })?;
    }
    let unowned = self::unowned_records(image, lifecycle.as_ref());
    if let Some(&(record, _)) = unowned.first() {
        #[cfg(feature = "tracing")]
        for (record, name) in &unowned {
            ::tracing::error!(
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
    let mut linked = link_image(Linking {
        entry: Entry::Optional,
        heap_end,
        image,
    })?;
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
/// image that carries one is refused at [`link`].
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
            let reads_manifest = [
                work::MANIFEST_POINTER_KIND,
                work::MANIFEST_LENGTH_KIND,
            ]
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
fn manifest_label<'a>(record: &'a str, kind: &str) -> Option<(&'a str, &'a str)> {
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
/// place and is refused here, before any placement starts.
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
    executable::decode(section).map_err(|_| module(ErrorKind::InvalidModule))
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
            let mut code = function.code().to_vec();
            let mut data_address_frames = Vec::new();
            let mut wide_immediates = Vec::new();
            let mut address_frames = Vec::new();
            let mut frame_start = 0;
            let mut counter = 0_u32;
            for instruction in function.instructions() {
                let operands = instruction.operands();
                let operand_start = operands.as_ptr().addr() - function.code().as_ptr().addr();
                if instruction.opcode() == executable::Opcode::DataAddress {
                    data_address_frames.push((operand_start + 1, frame_start));
                }
                if instruction.opcode() == executable::Opcode::Xconst64 {
                    wide_immediates.push(operand_start + 1);
                }
                if let Some(target) = address_namespace(instruction.opcode()) {
                    address_frames.push(AddressFrame {
                        operand: operand_start + 1,
                        frame: frame_start,
                        counter,
                        opcode: instruction.opcode(),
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
                wide_immediates: &wide_immediates,
                data_reach: &data_reach,
                function_reach: &function_reach,
                origin: 0,
                pointers: &mut pointers,
                record: record_ordinal(record)?,
                relocations: function.relocations(),
                site: RelocationSite::Code,
            })?;
            linked_rows(LinkedRows {
                code: &code,
                frames: &address_frames,
                record: record_ordinal(record)?,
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
            data_address_frames: &[],
            wide_immediates: &[],
            data_reach: &data_reach,
            function_reach: &function_reach,
            origin: u32::try_from(start).map_err(|_| overflow(record))?,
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
    address_rows.sort_unstable();
    Ok(LinkedImage {
        addressed,
        address_rows,
        data,
        data_placements,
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
    use polyasm_format::executable::{
        AbiParam, Extension, Purpose, ScalarType,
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

/// One address-producing row of a body, as the linker reads its frame.
struct AddressFrame {
    /// The code offset of the row's `target_index` field, which is where an
    /// address relocation for the row is placed.
    operand: usize,
    /// The code offset the row's frame begins at, its opcode tag first.
    frame: usize,
    /// The program counter the row stands at, counted from the body's start
    /// by the frames' own advances.
    counter: u32,
    /// The row's opcode before relocation.
    opcode: executable::Opcode,
    /// The namespace a relocation for this row resolves in.
    target: RelocationTarget,
}

/// The relocation namespace an address-producing row reads, for the two
/// rows that carry a relocated address operand.
const fn address_namespace(opcode: executable::Opcode) -> Option<RelocationTarget> {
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
        let Ok(at) = frames.binary_search_by_key(&offset, |frame| frame.operand)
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
    base: u64,
    /// The carrier's placed bytes, written in place.
    bytes: &'a mut [u8],
    data_address_frames: &'a [(usize, usize)],
    /// The operand offset of every `Xconst64` immediate in the carrier.
    ///
    /// A 64-bit relocation in code fills four bytes wherever the translation
    /// inlet narrowed its operand, and the full eight bytes where it lands on
    /// the eight-byte immediate of an `Xconst64`: the address a 64-bit image
    /// forms there spans the whole immediate, beyond four gigabytes
    /// included.
    wide_immediates: &'a [usize],
    /// Every address a reference to each data record may form, by ordinal.
    data_reach: &'a [Reach],
    /// Every address a reference to each function record may form, absent
    /// where the record was never placed.
    function_reach: &'a [Option<Reach>],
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
        data_address_frames,
        wide_immediates,
        data_reach,
        function_reach,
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
        let width = match relocation.kind {
            RelocationKind::Absolute64 if wide_immediates.contains(&offset) => 8,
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
                let function_start = u32::try_from(reach.start).map_err(|_| overflow(record))?;
                addressed.push(function_start);
                let lands_in_data = match site {
                    RelocationSite::Code => false,
                    RelocationSite::Data => true,
                };
                if lands_in_data {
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
            #[cfg(feature = "tracing")]
            ::tracing::event!(
                ::tracing::Level::ERROR,
                end = reach.end,
                record,
                start = reach.start,
                symbol = %relocation.name,
                target,
                "a relocation formed an address the record it names does not own",
            );
            return Err(invalid(record));
        }
        if target > u64::from(u32::MAX)
            && width == 4
            && site == RelocationSite::Code
            && relocation.target == RelocationTarget::Data
            && matches!(relocation.kind, RelocationKind::Absolute32 | RelocationKind::Absolute64)
        {
            let frame = data_address_frames.iter()
                .find_map(|&(at, frame)| (at == offset).then_some(frame))
                .ok_or_else(|| invalid(record))?;
            let wide_end = offset.checked_add(8).ok_or_else(|| overflow(record))?;
            bytes.get_mut(offset..wide_end).ok_or_else(|| invalid(record))?
                .copy_from_slice(&target.to_le_bytes());
            bytes.get_mut(frame..frame + 2).ok_or_else(|| invalid(record))?
                .copy_from_slice(&executable::Opcode::Xconst64.tag().to_le_bytes());
            previous_end = wide_end;
            continue;
        }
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

/// Where one record was placed, and every address a reference to it may form.
///
/// A relocation names a record and adds a displacement to where the placement
/// put it. Every address it can legitimately form lands inside that record's
/// own bytes, or one past the last of them, which is the address a pointer to
/// the end of a slice holds and the only one outside the object a reference to
/// it may name.
///
/// Anything further is an address the record does not own, and the placement
/// is what makes that unreadable rather than loud. The data buffer is sized to
/// the placement and filled with [`NULL_BYTE`], so an address past the last
/// placed object is not an address at all: it reads back as zeroes, a guest
/// allocator reads those zeroes as a granularity of none, rounds a request up
/// to nothing, answers the null pointer, and the guest writes through it. Five
/// steps separate the relocation that formed the address from the fault, and
/// none of them can name the symbol that started it. This is the step that
/// can, so the refusal happens here.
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
/// The address and the bound stood as one `u64`, which is the bound thrown
/// away: three of the four targets resolve against a record whose extent the
/// linker knows, and the fourth resolves against the carrier's own placement
/// and has no record to stay inside. Carrying the extent alongside the address
/// says which of the two a target is in the type, so the check below cannot be
/// written against a target that has nothing to be checked against.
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
    data_starts: Vec<u64>,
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
        *slot = u64::from(data_len);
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
        // Group prior constants by digest. A linear scan of every preceding
        // constant for every object makes linking a model with thousands of
        // immutable tensors quadratic. Exact bytes and alignment still
        // decide sharing, with records in their original placement order.
        let mut distinct: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for (_, record) in order {
            let data =
                image.data().get(record).ok_or_else(|| invalid(record))?;
            let bytes = &data.bytes;
            let digest = fingerprint(Fingerprinted {
                alignment: data.alignment,
                bytes,
            });
            let shared = data.relocations.is_empty().then(|| {
                distinct.get(&digest)?.iter().copied().find_map(|at| {
                    let other = image.data().get(at)?;
                    let start = data_starts.get(at).copied()?;
                    (other.alignment == data.alignment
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
            *slot = u64::from(data_len);
            let len =
                u32::try_from(bytes.len()).map_err(|_| invalid(record))?;
            data_len =
                data_len.checked_add(len).ok_or_else(|| overflow(record))?;
            if data.relocations.is_empty() {
                distinct.entry(digest).or_default().push(record);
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
        *slot = u64::from(data_len);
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
///
/// An extent is a pair, and the three ways an image can fail to state one are
/// refused here by name rather than placed. An image naming one boundary and
/// not the other hands an allocator half an extent, which it can only read as
/// a heap that is not there. An image naming one boundary twice states two
/// answers to one address. And an image whose lent memory ends where its
/// initialized data ends states a heap of no bytes, which every allocator
/// reports as the null pointer its caller then writes through. All three used
/// to link, and each of them reaches the guest as an address of zero rather
/// than as a refusal, because zero is the only absence a linked address has
/// room for.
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
    data_starts: &'a mut [u64],
    /// Where the memory the caller lends ends, and nothing where the caller
    /// lends none.
    heap_end: Option<u64>,
    /// The image the two boundary records are read out of.
    image: &'a Image,
}

/// The record naming each end of the heap, and nothing where none names it.
///
/// The two ends stood as a `Vec<usize>` apiece, which is a count where a
/// presence belongs: a second record naming one boundary appended to its list
/// and both were placed, so an image stating `polyasm::heap-base` twice linked
/// and the allocator read whichever of the two the compiler reached first. One
/// slot per end says a boundary is stated once or not at all, and the pair
/// says an extent is stated whole or not at all.
struct StatedBoundaries {
    /// The record naming the first byte of the guest heap.
    base: Option<usize>,
    /// The record naming the byte past the guest heap.
    end: Option<usize>,
}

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
        .filter(|end| image.pointer_width() == Some(PointerWidth::Bits64) || *end <= u64::from(u32::MAX))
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

    /// The heap boundary records one image states, and the record a body
    /// takes the address of.
    ///
    /// `names` and `read` are both about the same records, one saying which
    /// exist and one saying which the guest reaches. Loose, the second was a
    /// `usize` beside a slice, and a call that handed the ordinal of a record
    /// the image never pushed linked against a data start nothing wrote.
    struct Stating<'a> {
        /// The boundary symbols the image carries, in the order it carries
        /// them.
        names: &'a [&'a str],
        /// The data record the one body takes the address of.
        read: u32,
    }

    /// Builds an image whose only body loads the address of one boundary.
    ///
    /// The address is the whole point: a boundary record holds no bytes, so
    /// the only thing a guest can learn from it is where it was placed, and
    /// the immediate this leaves in the linked body is that answer.
    fn stated_image(stating: Stating<'_>) -> Image {
        let Stating { names, read } = stating;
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
                name: "boundary".to_string(),
                offset: immediate,
                place_offset: 2,
                target: RelocationTarget::Data,
                target_index: read,
                target_offset: 0,
            }],
        }));
        for name in names {
            image.push_data(Data {
                alignment: None,
                bytes: vec![],
                linkage: Linkage::Local,
                name: name.to_string(),
                relocations: vec![],
                tls: false,
                writable: false,
            });
        }
        image
    }

    /// Reads the immediate the one relocated body carries.
    fn stated_address(linked: &LinkedImage) -> u32 {
        let (_, immediate) = constant_stream();
        let offset = usize::try_from(immediate).unwrap();
        let bytes = &linked.functions[0].code[offset..offset + 4];
        u32::from_le_bytes(bytes.try_into().unwrap())
    }

    #[test]
    fn a_stated_heap_extent_reaches_the_guest_as_two_addresses() {
        let base = link_image(Linking {
            entry: Entry::Required,
            heap_end: Some(4096),
            image: &stated_image(Stating {
                names: &[Boundary::Base.symbol(), Boundary::End.symbol()],
                read: 0,
            }),
        })
        .unwrap();
        let end = link_image(Linking {
            entry: Entry::Required,
            heap_end: Some(4096),
            image: &stated_image(Stating {
                names: &[Boundary::Base.symbol(), Boundary::End.symbol()],
                read: 1,
            }),
        })
        .unwrap();

        assert_eq!(stated_address(&base), u32::from(heap_grain().bytes()));
        assert_eq!(stated_address(&end), 4096);
    }

    #[test]
    fn half_a_heap_extent_is_refused_rather_than_placed() {
        for names in [
            &[Boundary::Base.symbol()][..],
            &[Boundary::End.symbol()][..],
        ] {
            assert_eq!(
                link_image(Linking {
                    entry: Entry::Required,
                    heap_end: Some(4096),
                    image: &stated_image(Stating { names, read: 0 }),
                })
                .unwrap_err()
                .kind(),
                ErrorKind::InvalidModule
            );
        }
    }

    #[test]
    fn one_boundary_stated_twice_is_refused() {
        assert_eq!(
            link_image(Linking {
                entry: Entry::Required,
                heap_end: Some(4096),
                image: &stated_image(Stating {
                    names: &[
                        Boundary::Base.symbol(),
                        Boundary::End.symbol(),
                        Boundary::Base.symbol(),
                    ],
                    read: 0,
                }),
            })
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidModule
        );
    }

    #[test]
    fn a_heap_of_no_bytes_is_refused_rather_than_handed_over() {
        assert_eq!(
            link_image(Linking {
                entry: Entry::Required,
                heap_end: Some(u64::from(heap_grain().bytes())),
                image: &stated_image(Stating {
                    names: &[Boundary::Base.symbol(), Boundary::End.symbol()],
                    read: 0,
                }),
            })
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidModule
        );
    }

    #[test]
    fn a_stated_boundary_without_a_reservation_is_refused() {
        assert_eq!(
            link_image(Linking {
                entry: Entry::Required,
                heap_end: None,
                image: &stated_image(Stating {
                    names: &[Boundary::Base.symbol(), Boundary::End.symbol()],
                    read: 0,
                }),
            })
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidModule
        );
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
            data_reach: &[],
            function_reach: &[],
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

    /// The one data reference an image's only body carries.
    ///
    /// The displacement is the whole of it. The record is placed at an address
    /// the linker fixes and holds a length the image states, so the addend
    /// alone decides whether the address the linked body ends up carrying is
    /// one the record owns.
    struct Reaching {
        /// What the relocation adds to the address the record was placed at.
        addend: i64,
    }

    fn reaching_image(reaching: Reaching) -> Image {
        let Reaching { addend } = reaching;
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
                name: "constant".to_string(),
                offset: immediate,
                place_offset: 2,
                target: RelocationTarget::Data,
                target_index: 0,
                target_offset: 0,
            }],
        }));
        image.push_data(Data {
            alignment: Some(1),
            bytes: vec![1, 2, 3, 4],
            linkage: Linkage::Local,
            name: "constant".to_string(),
            relocations: vec![],
            tls: false,
            writable: false,
        });
        image
    }

    /// An address past the record that formed it is refused where the symbol
    /// is still named, rather than placed and handed to the guest.
    ///
    /// The placement sizes the data buffer to what it placed and fills it with
    /// [`NULL_BYTE`], so an address beyond the last placed object reads back as
    /// zeroes wherever the guest loads it. A guest allocator reads those
    /// zeroes as a granularity of none, rounds every request up to nothing,
    /// answers the null pointer, and the first bulk write through it faults.
    /// Nothing along those five steps can name the symbol whose relocation
    /// formed the address; this pass can, and this is where it does.
    ///
    /// The two displacements are the boundary either side. Four bytes reaches
    /// one past the record's last byte, which is the address a pointer to the
    /// end of a slice holds and the furthest a reference to the record may
    /// name. Five bytes reaches an address the record does not own.
    #[test]
    fn a_reference_past_the_record_it_names_is_refused_rather_than_placed() {
        let held = link_image(Linking {
            entry: Entry::Required,
            heap_end: None,
            image: &reaching_image(Reaching { addend: 4 }),
        })
        .unwrap();

        assert_eq!(stated_address(&held), NULL_DATA_BYTES + 4);
        assert_eq!(
            link_image(Linking {
                entry: Entry::Required,
                heap_end: None,
                image: &reaching_image(Reaching { addend: 5 }),
            })
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidModule
        );
    }

    /// The request one record carries survives the link, on that record.
    ///
    /// The step this crate owns of the chain the guest's marker starts: the
    /// compiler proves `Always<P, Arch>`, a producer writes the pair onto the
    /// record, the container carries it as two bytes, and this is where the
    /// linker hands it to everything above. Two records, so a linker that
    /// carried a request program-wide, or that paired it with the wrong body,
    /// fails here rather than passing on the one record it was handed.
    ///
    /// The expectation is written as the pair the guest named, not as
    /// whatever the encoder produced: `Accelerator` onto `arch::Npu` for the
    /// marked body, and nothing at all for the body beside it.
    #[test]
    fn a_records_request_reaches_the_linked_record_it_was_written_on() {
        let mut image = Image::empty(Some(0));
        for name in ["marked", "plain"] {
            image.push_function(Function::defined(DefinedFunction {
                alignment: 1,
                call_conv: CallingConvention::Fast,
                linkage: Linkage::Export,
                name: name.to_string(),
                params: vec![],
                relocations: vec![],
                returns: vec![],
                stream: InstructionStream::try_encoded(&[InstructionRecord {
                    advance: 1,
                    opcode: Opcode::Ret,
                    operand_offset: 1,
                    operands: vec![],
                }])
                .unwrap(),
            }));
        }
        assert!(image.request_offload(
            "marked",
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
        ));
        let section = executable::encode(&image).unwrap();
        let linked = link(Linkable {
            sections: ::core::slice::from_ref(&section),
            header: Header {
                memory_bytes: 1,
                entry: Some(0),
                function_count: 2,
                source_count: 0,
            },
            heap_end: None,
        })
        .expect("two bodies and one request link");

        let marked = linked
            .functions
            .iter()
            .find(|function| function.name == "marked")
            .expect("the marked body linked");
        let plain = linked
            .functions
            .iter()
            .find(|function| function.name == "plain")
            .expect("the unmarked body linked");

        assert_eq!(
            marked.requested(),
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
            "the marked record lost the request the image wrote on it",
        );
        assert_eq!(marked.attributes, Attributes::ACCELERATOR);
        assert_eq!(marked.architecture, Some(Architecture::Npu));
        assert_eq!(
            plain.requested(),
            Request::NONE,
            "a record nobody marked was given another record's request",
        );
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

    /// Encodes one `DataAddress` body and answers where its `target_index`
    /// field landed on the wire.
    ///
    /// The field is the placement contract's whole subject: it carries a
    /// [`DataOrdinal`] until the linker resolves the relocation pinned on it,
    /// and a [`LinkedAddress`] afterwards.
    fn address_stream() -> (InstructionStream, u32) {
        let stream = InstructionStream::try_encoded(&[
            InstructionRecord {
                advance: 10,
                opcode: Opcode::DataAddress,
                operand_offset: 1,
                operands: vec![0; 9],
            },
            InstructionRecord {
                advance: 1,
                opcode: Opcode::Ret,
                operand_offset: 1,
                operands: vec![],
            },
        ])
        .unwrap();
        let index = stream
            .operand_wire_offset(OperandSite {
                instruction: 0,
                operand: 1,
            })
            .unwrap();
        (stream, index)
    }

    /// The image whose one body takes a data record's address.
    ///
    /// Two data records, so the referenced record's ordinal and its placed
    /// address cannot coincide: the writable record is declared first and the
    /// read-only one it references second, and the grouped placement moves
    /// the read-only one ahead of it anyway.
    struct Addressing {
        /// What the relocation adds beyond the field it resolves.
        addend: i64,
        /// Which absolute spelling the relocation uses.
        kind: RelocationKind,
        /// Where inside the record the reference points.
        target_offset: u32,
    }

    fn addressing_image(addressing: Addressing) -> (Image, u32) {
        let Addressing {
            addend,
            kind,
            target_offset,
        } = addressing;
        let (stream, index) = address_stream();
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
                kind,
                name: "constant".to_string(),
                offset: index,
                place_offset: 2,
                target: RelocationTarget::Data,
                target_index: 1,
                target_offset,
            }],
        }));
        image.push_data(Data {
            alignment: Some(8),
            bytes: vec![0xAA; 8],
            linkage: Linkage::Local,
            name: "mutable".to_string(),
            relocations: vec![],
            tls: false,
            writable: true,
        });
        image.push_data(Data {
            alignment: Some(4),
            bytes: vec![1, 2, 3, 4, 5, 6, 7, 8],
            linkage: Linkage::Local,
            name: "constant".to_string(),
            relocations: vec![],
            tls: false,
            writable: false,
        });
        (image, index)
    }

    /// A linked `DataAddress` operand is an address, and the placement table
    /// is how a consumer reads the record back out of it.
    ///
    /// The exact confusion this refuses ran: a lane decoded the resolved
    /// field of a linked body as the record ordinal it held before linking,
    /// and blamed a record ordinal in the tens of thousands that no image
    /// declares. Both absolute spellings are exercised, because a wide symbol
    /// relocation is four bytes in code and eight in data, and the code width
    /// is the one a decoded operand carries.
    #[test]
    fn a_linked_data_address_operand_is_an_address_and_never_an_ordinal() {
        for kind in [RelocationKind::Absolute32, RelocationKind::Absolute64] {
            let (image, index) = addressing_image(Addressing {
                addend: 1,
                kind,
                target_offset: 2,
            });
            let linked = link_image(Linking {
                entry: Entry::Required,
                heap_end: None,
                image: &image,
            })
            .unwrap();
            let offset = usize::try_from(index).unwrap();
            let operand = u32::from_le_bytes(
                linked.functions[0].code[offset..offset + 4]
                    .try_into()
                    .unwrap(),
            );
            let placement =
                linked.data_placement(DataOrdinal { ordinal: 1 }).unwrap();

            assert_eq!(operand, placement.start.address + 2 + 1);
            assert_ne!(operand, 1, "the operand kept the ordinal it held");
            assert!(!placement.writable);
            assert!(
                linked
                    .data_placement(DataOrdinal { ordinal: 0 })
                    .unwrap()
                    .writable
            );
            let holding = linked
                .data_record_holding(LinkedAddress { address: operand })
                .unwrap();
            assert_eq!(holding.record, DataOrdinal { ordinal: 1 });
            assert_eq!(holding.start, placement.start);
        }
    }

    /// Two merged constants answer one extent under two ordinals.
    ///
    /// The grouped placement gives two non-writable objects with the same
    /// bytes, alignment and length a single address, so the table has to
    /// answer both ordinals with that address rather than an address only one
    /// of them was placed at.
    #[test]
    fn merged_constants_answer_one_placement_under_two_ordinals() {
        let (image, _) = addressing_image(Addressing {
            addend: 0,
            kind: RelocationKind::Absolute32,
            target_offset: 0,
        });
        let mut image = image;
        image.push_data(Data {
            alignment: Some(4),
            bytes: vec![1, 2, 3, 4, 5, 6, 7, 8],
            linkage: Linkage::Local,
            name: "constant_again".to_string(),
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
        let first = linked.data_placement(DataOrdinal { ordinal: 1 }).unwrap();
        let second = linked.data_placement(DataOrdinal { ordinal: 2 }).unwrap();

        assert_eq!(first.start, second.start);
        assert_eq!(first.end, second.end);
        assert_ne!(first.record, second.record);
        assert_eq!(
            linked.data_record_holding(first.start).unwrap().start,
            first.start,
        );
    }

    /// A heap boundary is placed as an address that owns no byte.
    ///
    /// The two boundary records carry no bytes, so their placements state the
    /// two numbers they stand for and nothing a reverse lookup may answer: an
    /// address inside the heap belongs to the guest's allocator and never to
    /// a record of the image.
    #[test]
    fn heap_boundaries_are_placed_as_addresses_that_own_no_byte() {
        let linked = link_image(Linking {
            entry: Entry::Required,
            heap_end: Some(4096),
            image: &stated_image(Stating {
                names: &[Boundary::Base.symbol(), Boundary::End.symbol()],
                read: 0,
            }),
        })
        .unwrap();
        let base = linked.data_placement(DataOrdinal { ordinal: 0 }).unwrap();
        let end = linked.data_placement(DataOrdinal { ordinal: 1 }).unwrap();

        assert_eq!(base.start.address, u32::from(heap_grain().bytes()));
        assert_eq!(base.end, base.start);
        assert_eq!(end.start.address, 4096);
        assert_eq!(end.end, end.start);
        assert_eq!(linked.data_record_holding(base.start), None);
        assert_eq!(
            linked.data_record_holding(LinkedAddress { address: 0 }),
            None,
        );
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
