//! Freestanding AArch64 bodies with caller-owned registers and linear memory.

use alloc::{collections::BTreeSet, vec, vec::Vec};
use polyasm_format::{ir::{Program as _, Site}, operands::OpCode};
use polytime_backend_jit::analysis::Bodies;
use polytime_core::{Result, portable::{container, link}};
use wasm_direct_core::error::{bail, error};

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
}

/// Storage selected for a callable's PolyASM frame addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Aarch64GuestStack {
    #[default]
    LinearMemory,
    /// Place frames below the caller's SP when the closure uses 64-bit
    /// memory addresses throughout. Other closures retain linear frames.
    Caller,
}

/// Record number that MemoryCopy calls name for the bulk-copy routine.
pub const BULK_COPY_RECORD: u32 = u32::MAX;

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

/// Target routines the freestanding lowering calls from inline operations.
#[derive(Clone, Copy, Debug, Default)]
pub struct Aarch64Services<'a> {
    pub bulk_copy: Option<Aarch64BulkCopy<'a>>,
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
    aarch64_with_replacements(container_bytes, entry, &[], Aarch64GuestStack::LinearMemory)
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
    aarch64_with_services(container_bytes, entry, replacements, guest_stack,
        Aarch64Services::default())
}

/// [`aarch64_with_replacements`] with target routines for inline operations.
pub fn aarch64_with_services(
    container_bytes: &[u8],
    entry: u32,
    replacements: &[Aarch64Replacement<'_>],
    guest_stack: Aarch64GuestStack,
    services: Aarch64Services<'_>,
) -> Result<Aarch64Image> {
    let opened = container::decode(container_bytes)
        .map_err(|failure| error!(InvalidData, "PolyASM container: {failure}"))?;
    let memory_bytes = opened.header.memory_bytes;
    let linked = link::link(link::Linkable {
        sections: &opened.sections,
        header: opened.header,
        heap_end: Some(memory_bytes),
    }).map_err(|failure| error!(InvalidData, "PolyASM linking: {failure}"))?;
    let mut roots = vec![entry];
    loop {
        // The bodies link against the same heap boundary as `linked`, so the
        // rows name the addresses the data image places.
        let mut bodies = Bodies::open_with_heap_end(container_bytes, Some(memory_bytes))?;
        bodies.mark_landings();
        let closure = closure(&bodies, &linked, &roots, replacements)?;
        let stack_bottom = memory_bytes.checked_next_multiple_of(16)
            .ok_or_else(|| error!(OutOfMemory, "device memory alignment overflow"))?;
        let stack_top = stack_bottom.checked_add(closure.stack_bytes)
            .and_then(|bytes| bytes.checked_next_multiple_of(16))
            .ok_or_else(|| error!(OutOfMemory, "device guest stack address overflow"))?;
        let plan = Plan {
            bodies, records: closure.records, entry, data: linked.data.clone(),
            data_placements: linked.data_placements.clone(),
            function_entries: linked.functions.iter().map(|function| FunctionEntry {
                record: function.record, address: function.start,
            }).collect(),
            memory_bytes, stack_bottom, stack_top, packet: None,
        };
        let caller_guest_stack = guest_stack == Aarch64GuestStack::Caller
            && closure.wide_addresses && !closure.narrow_addresses;
        match crate::arch::aarch64::Machine::raw_image(&plan, replacements, caller_guest_stack,
            services)? {
            Raw::Image(image) => return Ok(image),
            Raw::Entered(entered) => {
                let before = roots.len();
                for record in entered {
                    if !roots.contains(&record) { roots.push(record); }
                }
                if roots.len() == before {
                    bail!(InvalidData, "device lowering enters records its closure already holds")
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
fn closure(
    bodies: &Bodies,
    linked: &link::LinkedImage,
    roots: &[u32],
    replacements: &[Aarch64Replacement<'_>],
) -> Result<Closure> {
    let mut records: Vec<u32> = Vec::new();
    let mut held = BTreeSet::new();
    for &root in roots {
        if held.insert(root) { records.push(root); }
    }
    let mut next = 0;
    let mut stack_bytes = 0_u64;
    let mut wide_addresses = false;
    let mut narrow_addresses = false;
    let mut indirect = false;
    loop {
        while let Some(&record) = records.get(next) {
            next += 1;
            if replacements.iter().any(|replacement| replacement.record == record) {
                continue;
            }
            let position = bodies.bodies().iter().position(|body| body.record == record)
                .ok_or_else(|| error!(Unsupported, "device callable {record} requires a definition"))?;
            let position = u32::try_from(position)
                .map_err(|_| error!(OutOfMemory, "device body position overflow"))?;
            for index in 0..bodies.length(position) {
                let site = Site { record: position, index };
                let row = bodies.at(site);
                if let Some(access) = row.and_then(|row| row.opcode().access()) {
                    wide_addresses |= access.address_bytes == 8;
                    narrow_addresses |= access.address_bytes == 4;
                }
                let callee = match row {
                    Some(OpCode::FunctionAddress(address)) => {
                        if address.target_offset != 0 {
                            bail!(Unsupported, "device function address requires a callable entry")
                        }
                        Some(address.target_index)
                    }
                    Some(OpCode::Xpcadd(address)) => linked.functions.iter()
                        .find(|function| function.start == address.address)
                        .map(|function| function.record),
                    Some(OpCode::CallIndirect(_)) => {
                        indirect = true;
                        None
                    }
                    _ => bodies.callee(site),
                };
                if let Some(callee) = callee {
                    if held.insert(callee) { records.push(callee); }
                }
                let frame = match row {
                    Some(OpCode::PushFrameSave(row)) => row.extent.map(|n| n.get()).unwrap_or(0),
                    Some(OpCode::StackAlloc32(row)) => row.word,
                    _ => 0,
                };
                stack_bytes = stack_bytes.checked_add(u64::from(frame))
                    .ok_or_else(|| error!(OutOfMemory, "device guest stack extent overflow"))?;
            }
        }
        if !indirect {
            break;
        }
        // An indirect call names any callable the image takes the address
        // of, so every one joins once.
        indirect = false;
        let before = records.len();
        for record in address_taken(bodies, linked)? {
            if held.insert(record) { records.push(record); }
        }
        if records.len() == before {
            break;
        }
    }
    Ok(Closure { records, stack_bytes, wide_addresses, narrow_addresses })
}

/// Every defined record whose address the linked image takes: the function
/// pointers static data holds and the targets of every `FunctionAddress` and
/// `Xpcadd` row of every body.
fn address_taken(bodies: &Bodies, linked: &link::LinkedImage) -> Result<Vec<u32>> {
    let record_at = |start: u32| linked.functions.iter()
        .find(|function| function.start == start)
        .map(|function| function.record);
    let mut taken = BTreeSet::new();
    for &(_, start) in &linked.pointers {
        if let Some(record) = record_at(start) { taken.insert(record); }
    }
    for position in 0..bodies.records() {
        for index in 0..bodies.length(position) {
            match bodies.at(Site { record: position, index }) {
                Some(OpCode::FunctionAddress(address)) if address.target_offset == 0 => {
                    taken.insert(address.target_index);
                }
                Some(OpCode::Xpcadd(address)) => {
                    if let Some(record) = record_at(address.address) { taken.insert(record); }
                }
                _ => {}
            }
        }
    }
    Ok(taken.into_iter()
        .filter(|record| bodies.bodies().iter().any(|body| body.record == *record))
        .collect())
}
