//! Freestanding AArch64 bodies with caller-owned registers and linear memory.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use polyasm_format::{
    ir::{Program as _, Site},
    operands::OpCode,
};
use polytime_backend_jit::analysis::Bodies;
use polytime_core::{
    Result,
    portable::{container, link},
};
use wasm_direct_core::error::{bail, error};

pub use crate::consts::raw::{
    BULK_COPY_RECORD, OPERATOR_DECLINED, PAGE_LOG_BYTES,
    PAGE_LOG_GRANULE_SHIFT, PAGE_LOG_REGISTER, PAGE_LOG_SCRATCH,
};
use crate::executable::{FunctionEntry, Plan};

/// One relocatable image entered with X0 pointing at its PolyASM register
/// file and X1 pointing at its linear memory. The caller supplies an AAPCS64
/// native stack. X0 returns the native execution status; guest results remain
/// in the register file. Every instruction executes on the target processor.
#[derive(Clone, Debug)]
pub struct Aarch64Image {
    pub text: Vec<u8>,
    pub data: Vec<u8>,
    pub entry_offset: usize,
    pub records: Vec<(u32, usize)>,
    pub relocations: Vec<Aarch64Relocation>,
    pub indirect_index_offset: usize,
    /// Guest PC and text offset pairs materialized at final text placement.
    pub indirect_entries: Vec<(u64, usize)>,
    pub register_file_bytes: usize,
    /// Complete native stack extent, including the raw entry and its callees.
    /// Recursive or dynamically selected call chains use caller-owned storage.
    pub native_stack_bytes: Option<usize>,
    pub linear_memory_bytes: u64,
    /// Upper edge of the reserved linear-memory frame area. Caller-stack
    /// entries compute their live guest R30 from the incoming native SP.
    pub guest_stack_top: u64,
    /// Guest frame bytes the closure claims below its entry R30 at most.
    pub guest_frame_bytes: u64,
}

/// Storage selected for a callable's PolyASM frame addresses.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Aarch64GuestStack {
    #[default]
    LinearMemory,
    /// Place frames below the caller's SP when the closure uses 64-bit
    /// memory addresses throughout. Other closures retain linear frames.
    Caller,
    /// Keep the guest R30 the caller stores in the register file before
    /// entry: frames grow below it inside the caller's own guest stack, at
    /// the addresses the CPU body uses. The entry enters the record whose
    /// text offset X2 holds.
    Incoming,
}

/// Target routine for MemoryCopy spans of at least `threshold` bytes.
///
/// The emitted copy enters it with X9 = destination, X10 = source and
/// X11 = byte count, all native addresses. The routine returns with the
/// three registers advanced past the bytes it moved and preserves every
/// other general-purpose register; the inline loops copy the rest.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64BulkCopy<'a> {
    pub text: &'a [u8],
    pub alignment: usize,
    pub threshold: u64,
    /// Native stack the routine claims below its caller's SP.
    pub native_stack_bytes: usize,
}

/// A routine that several replacements enter through the `B` word that ends
/// each of their texts; the image holds it once.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64SharedBody<'a> {
    pub text: &'a [u8],
    pub alignment: usize,
    /// Records whose replacement text ends with a `B` that enters this body.
    pub records: &'a [u32],
}

/// A replacement that keeps its record's own body as the answer for the
/// calls it leaves to the source: the record lowers as usual beside the
/// replacement, and each `B` word at `branches` (byte offsets into the
/// replacement text) lands on that body. A call enters the replacement; a
/// replacement that declines a call releases its frame and takes one of
/// those branches with the caller's registers and link intact, so the
/// record's own body answers the call.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64Kept<'a> {
    pub record: u32,
    pub branches: &'a [usize],
}

/// A target routine that answers the rows of one operator kind in a
/// freestanding image, chosen by the row's opcode.
///
/// The emitted row stores its descriptor register into guest R0, as the
/// call it carries does, and enters the routine with X19, X20 and X22 as
/// every body holds them. The routine preserves X19..X30 and answers 0 in
/// X0 with guest R0 set to 0, or [`OPERATOR_DECLINED`], and the row then
/// executes the call it carries, or any other status, which the row hands
/// on as a call's status.
///
/// Several row kinds may share one text, each at its own entry: the image
/// places a text once.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64Operator<'a> {
    pub row: polyasm_format::executable::Opcode,
    pub text: &'a [u8],
    /// Byte offset of the row kind's entry into `text`.
    pub entry: usize,
    pub alignment: usize,
    /// Native stack the routine claims below its caller's SP.
    pub native_stack_bytes: usize,
}

/// Target routines the freestanding lowering calls from inline operations.
#[derive(Clone, Copy, Debug, Default)]
pub struct Aarch64Services<'a> {
    pub bulk_copy: Option<Aarch64BulkCopy<'a>>,
    pub shared: &'a [Aarch64SharedBody<'a>],
    /// Replacements whose records keep their own bodies.
    pub kept: &'a [Aarch64Kept<'a>],
    /// Routines that answer operator rows by opcode.
    pub operators: &'a [Aarch64Operator<'a>],
    /// Replacements that enter operator routines themselves.
    pub routed: &'a [Aarch64Routed<'a>],
}

/// A replacement that enters operator routines from its own text: each
/// `BL 0` word at a byte offset of `operators` lands on the routine of its
/// row kind ([`Aarch64Operator`]), as an operator row's call does.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64Routed<'a> {
    pub record: u32,
    pub operators: &'a [(usize, polyasm_format::executable::Opcode)],
}

/// Linker fields whose value depends on the final device text address.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64Relocation {
    pub patch: usize,
    pub target: usize,
    pub kind: Aarch64RelocationKind,
}

#[derive(Clone, Copy, Debug)]
pub enum Aarch64RelocationKind {
    Absolute64,
    Page21,
    PageOffset12,
    Address21,
}

/// Target-generated instructions replacing one source-selected callable.
///
/// The body uses X19 for PolyASM register storage, X20 for its linear-memory
/// base and X22 for the enclosing text base. It preserves AAPCS64 callee-saved
/// registers and returns the native execution status in X0.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64Replacement<'a> {
    pub record: u32,
    pub text: &'a [u8],
    pub alignment: usize,
    /// Native stack occupied by this replacement and all of its callees.
    pub native_stack_bytes: Option<usize>,
}

impl Aarch64Image {
    /// The entry computes its text address through a local ADR instruction.
    pub fn relocate(&mut self, _text_address: u64) -> Result<()> {
        Ok(())
    }
}

/// Cross-compiles a callable PolyASM record and its transitive direct and
/// address-taken callees. The output uses the existing native row emitters.
pub fn aarch64(container_bytes: &[u8], entry: u32) -> Result<Aarch64Image> {
    aarch64_with_replacements(
        container_bytes,
        entry,
        &[],
        Aarch64GuestStack::LinearMemory,
    )
}

/// Substitutes target-selected callable bodies while resolving their incoming
/// direct calls and function-pointer table entries at the replacement entry.
///
/// The closure holds the entry, every record a row of the closure calls or
/// takes the address of, and, once any row of it calls indirectly, every
/// callable whose address the linked image takes anywhere: a function
/// pointer static data holds ([`link::LinkedImage::pointers`]) and the target
/// of every `FunctionAddress` and `Xpcadd` row. A linked program counter
/// reaches a register through one of those alone, so that set is every
/// target an indirect call can name, whichever entry stored the pointer.
/// Records the lowering enters beyond the closure join it, and the closure
/// lowers again until the two agree.
pub fn aarch64_with_replacements(
    container_bytes: &[u8],
    entry: u32,
    replacements: &[Aarch64Replacement<'_>],
    guest_stack: Aarch64GuestStack,
) -> Result<Aarch64Image> {
    aarch64_with_services(
        container_bytes,
        entry,
        replacements,
        guest_stack,
        Aarch64Services::default(),
    )
}

/// [`aarch64_with_replacements`] with target routines for inline operations.
pub fn aarch64_with_services(
    container_bytes: &[u8],
    entry: u32,
    replacements: &[Aarch64Replacement<'_>],
    guest_stack: Aarch64GuestStack,
    services: Aarch64Services<'_>,
) -> Result<Aarch64Image> {
    lower(
        container_bytes,
        &[entry],
        replacements,
        guest_stack,
        services,
        false,
    )
}

/// Lowers several roots into one image over identity-mapped guest memory:
/// [`Aarch64GuestStack::Incoming`] frames, one closure for every root, and
/// the entry at offset 0 enters the record whose text offset X2 holds
/// (`records`). With `page_log`, every guest store first clears the byte of
/// its 64 KiB granule in the log X23 points at ([`PAGE_LOG_BYTES`]); X24 is
/// the mark scratch.
pub fn aarch64_entries(
    container_bytes: &[u8],
    roots: &[u32],
    replacements: &[Aarch64Replacement<'_>],
    page_log: bool,
) -> Result<Aarch64Image> {
    if roots.is_empty() {
        bail!(InvalidInput, "a device image enters at least one root")
    }
    lower(
        container_bytes,
        roots,
        replacements,
        Aarch64GuestStack::Incoming,
        Aarch64Services::default(),
        page_log,
    )
}

fn lower(
    container_bytes: &[u8],
    entries: &[u32],
    replacements: &[Aarch64Replacement<'_>],
    guest_stack: Aarch64GuestStack,
    services: Aarch64Services<'_>,
    page_log: bool,
) -> Result<Aarch64Image> {
    let entry = entries[0];
    let opened = container::decode(container_bytes).map_err(|failure| {
        error!(InvalidData, "PolyASM container: {failure}")
    })?;
    let memory_bytes = opened.header.memory_bytes;
    let linked = link::link(link::Linkable {
        sections: &opened.sections,
        header: opened.header,
        heap_end: Some(memory_bytes),
    })
    .map_err(|failure| error!(InvalidData, "PolyASM linking: {failure}"))?;
    let mut roots = entries.to_vec();
    loop {
        // The bodies link against the same heap boundary as `linked`, so the
        // rows name the addresses the data image places.
        let mut bodies =
            Bodies::open_with_heap_end(container_bytes, Some(memory_bytes))?;
        bodies.mark_landings();
        let closure =
            closure(&bodies, &linked, &roots, replacements, services.kept)?;
        let stack_bottom =
            memory_bytes.checked_next_multiple_of(16).ok_or_else(|| {
                error!(OutOfMemory, "device memory alignment overflow")
            })?;
        let stack_top = stack_bottom
            .checked_add(closure.stack_bytes)
            .and_then(|bytes| bytes.checked_next_multiple_of(16))
            .ok_or_else(|| {
                error!(OutOfMemory, "device guest stack address overflow")
            })?;
        let plan = Plan {
            bodies,
            records: closure.records,
            entry,
            data: linked.data.clone(),
            data_placements: linked.data_placements.clone(),
            function_entries: linked
                .functions
                .iter()
                .map(|function| FunctionEntry {
                    record: function.record,
                    address: function.start,
                })
                .collect(),
            memory_bytes,
            stack_bottom,
            stack_top,
            packet: None,
        };
        let caller_guest_stack = guest_stack == Aarch64GuestStack::Caller
            && closure.wide_addresses
            && !closure.narrow_addresses;
        let incoming =
            (guest_stack == Aarch64GuestStack::Incoming).then_some(entries);
        match crate::arch::aarch64::Machine::raw_image(
            &plan,
            replacements,
            caller_guest_stack,
            services,
            incoming,
            page_log,
        )? {
            Raw::Image(image) => return Ok(image),
            Raw::Entered(entered) => {
                let before = roots.len();
                for record in entered {
                    if !roots.contains(&record) {
                        roots.push(record);
                    }
                }
                if roots.len() == before {
                    bail!(
                        InvalidData,
                        "device lowering enters records its closure already holds"
                    )
                }
            }
        }
    }
}

/// What one lowering of a closure answers.
pub(crate) enum Raw {
    /// The finished image.
    Image(Aarch64Image),
    /// Records the lowering entered that the closure left out.
    Entered(Vec<u32>),
}

/// The records one lowering emits, and the guest frame extent they claim.
struct Closure {
    records: Vec<u32>,
    stack_bytes: u64,
    wide_addresses: bool,
    narrow_addresses: bool,
}

/// Walks every record reachable from `roots`. [`Bodies`] answers rows by
/// body position, so each record is looked up by name first.
///
/// Guest frames live while their record runs, so the guest stack of an
/// acyclic graph of direct calls holds the deepest chain of frames from a
/// root: each record's own frames plus its deepest callee chain. A cycle or an
/// indirect call bounds it by the sum of every reachable frame.
fn closure(
    bodies: &Bodies,
    linked: &link::LinkedImage,
    roots: &[u32],
    replacements: &[Aarch64Replacement<'_>],
    kept: &[Aarch64Kept<'_>],
) -> Result<Closure> {
    let mut records: Vec<u32> = Vec::new();
    let mut held = BTreeSet::new();
    for &root in roots {
        if held.insert(root) {
            records.push(root);
        }
    }
    let mut next = 0;
    let mut stack_bytes = 0_u64;
    let mut wide_addresses = false;
    let mut narrow_addresses = false;
    let mut indirect = false;
    let mut dynamic = false;
    // Own frame bytes and direct callees of each walked record.
    let mut frames = BTreeMap::<u32, (u64, Vec<u32>)>::new();
    loop {
        while let Some(&record) = records.get(next) {
            next += 1;
            if replacements
                .iter()
                .any(|replacement| replacement.record == record)
                && !kept.iter().any(|body| body.record == record)
            {
                continue;
            }
            let position = bodies
                .bodies()
                .iter()
                .position(|body| body.record == record)
                .ok_or_else(|| {
                    error!(
                        Unsupported,
                        "device callable {record} requires a definition"
                    )
                })?;
            let position = u32::try_from(position).map_err(|_| {
                error!(OutOfMemory, "device body position overflow")
            })?;
            let (own, callees) = frames.entry(record).or_default();
            for index in 0..bodies.length(position) {
                let site = Site {
                    record: position,
                    index,
                };
                let row = bodies.at(site);
                if let Some(access) = row.and_then(|row| row.opcode().access())
                {
                    wide_addresses |= access.address_bytes == 8;
                    narrow_addresses |= access.address_bytes == 4;
                }
                let callee = match row {
                    Some(OpCode::FunctionAddress(address)) => {
                        if address.target_offset != 0 {
                            bail!(
                                Unsupported,
                                "device function address requires a callable entry"
                            )
                        }
                        Some(address.target_index)
                    }
                    Some(OpCode::Xpcadd(address)) => linked
                        .functions
                        .iter()
                        .find(|function| function.start == address.address)
                        .map(|function| function.record),
                    Some(OpCode::CallIndirect(_)) => {
                        indirect = true;
                        None
                    }
                    _ => bodies.callee(site),
                };
                if let Some(callee) = callee {
                    if held.insert(callee) {
                        records.push(callee);
                    }
                    if !callees.contains(&callee) {
                        callees.push(callee);
                    }
                }
                let frame = match row {
                    Some(OpCode::PushFrameSave(row)) => {
                        row.extent.map(|n| n.get()).unwrap_or(0)
                    }
                    Some(OpCode::StackAlloc32(row)) => row.word,
                    _ => 0,
                };
                stack_bytes = stack_bytes
                    .checked_add(u64::from(frame))
                    .ok_or_else(|| {
                        error!(
                            OutOfMemory,
                            "device guest stack extent overflow"
                        )
                    })?;
                *own = own.checked_add(u64::from(frame)).ok_or_else(|| {
                    error!(OutOfMemory, "device guest stack extent overflow")
                })?;
            }
        }
        if !indirect {
            break;
        }
        // An indirect call names any callable the image takes the address
        // of, so every one joins once.
        indirect = false;
        dynamic = true;
        let before = records.len();
        for record in address_taken(bodies, linked)? {
            if held.insert(record) {
                records.push(record);
            }
        }
        if records.len() == before {
            break;
        }
    }
    if !dynamic && let Some(deepest) = deepest_chain(&frames, roots) {
        stack_bytes = deepest;
    }
    Ok(Closure {
        records,
        stack_bytes,
        wide_addresses,
        narrow_addresses,
    })
}

/// Largest sum of own frames along a chain of direct calls from any root,
/// or `None` once a chain returns to a record it holds.
fn deepest_chain(
    frames: &BTreeMap<u32, (u64, Vec<u32>)>,
    roots: &[u32],
) -> Option<u64> {
    // Each record's chain extent, filled in post order by an explicit walk.
    let mut extents = BTreeMap::<u32, u64>::new();
    let mut active = BTreeSet::new();
    let mut deepest = 0_u64;
    for &root in roots {
        let mut walk = vec![(root, 0_usize)];
        active.insert(root);
        while let Some(&mut (record, ref mut next)) = walk.last_mut() {
            let callees = frames
                .get(&record)
                .map_or(&[][..], |(_, callees)| callees.as_slice());
            if let Some(&callee) = callees.get(*next) {
                *next += 1;
                if extents.contains_key(&callee) {
                    continue;
                }
                if !active.insert(callee) {
                    return None;
                }
                walk.push((callee, 0));
                continue;
            }
            let own = frames.get(&record).map_or(0, |(own, _)| *own);
            let below = callees
                .iter()
                .filter_map(|callee| extents.get(callee))
                .copied()
                .max()
                .unwrap_or(0);
            extents.insert(record, own.checked_add(below)?);
            active.remove(&record);
            walk.pop();
        }
        deepest = deepest.max(extents.get(&root).copied().unwrap_or(0));
    }
    Some(deepest)
}

/// Every defined record whose address the linked image takes: the function
/// pointers static data holds and the targets of every `FunctionAddress` and
/// `Xpcadd` row of every body.
fn address_taken(
    bodies: &Bodies,
    linked: &link::LinkedImage,
) -> Result<Vec<u32>> {
    let record_at = |start: u32| {
        linked
            .functions
            .iter()
            .find(|function| function.start == start)
            .map(|function| function.record)
    };
    let mut taken = BTreeSet::new();
    for &(_, start) in &linked.pointers {
        if let Some(record) = record_at(start) {
            taken.insert(record);
        }
    }
    for position in 0..bodies.records() {
        for index in 0..bodies.length(position) {
            match bodies.at(Site {
                record: position,
                index,
            }) {
                Some(OpCode::FunctionAddress(address))
                    if address.target_offset == 0 =>
                {
                    taken.insert(address.target_index);
                }
                Some(OpCode::Xpcadd(address)) => {
                    if let Some(record) = record_at(address.address) {
                        taken.insert(record);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(taken
        .into_iter()
        .filter(|record| {
            bodies.bodies().iter().any(|body| body.record == *record)
        })
        .collect())
}
