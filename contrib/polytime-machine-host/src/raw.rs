//! Freestanding AArch64 bodies with caller-owned registers and linear memory.

use alloc::{vec, vec::Vec};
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
pub fn aarch64_with_replacements(
    container_bytes: &[u8],
    entry: u32,
    replacements: &[Aarch64Replacement<'_>],
    guest_stack: Aarch64GuestStack,
) -> Result<Aarch64Image> {
    let opened = container::decode(container_bytes)
        .map_err(|failure| error!(InvalidData, "PolyASM container: {failure}"))?;
    let memory_bytes = opened.header.memory_bytes;
    let linked = link::link(link::Linkable {
        sections: &opened.sections,
        header: opened.header,
        heap_end: Some(memory_bytes),
    }).map_err(|failure| error!(InvalidData, "PolyASM linking: {failure}"))?;
    let mut bodies = Bodies::open(container_bytes)?;
    bodies.mark_landings();
    let mut records = vec![entry];
    let mut next = 0;
    let mut stack_bytes = 0_u64;
    let mut wide_addresses = false;
    let mut narrow_addresses = false;
    while let Some(&record) = records.get(next) {
        next += 1;
        if replacements.iter().any(|replacement| replacement.record == record) {
            continue;
        }
        let body = bodies.bodies().iter().find(|body| body.record == record)
            .ok_or_else(|| error!(Unsupported, "device callable {record} requires a definition"))?;
        for index in 0..body.count {
            let site = Site { record, index };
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
                _ => bodies.callee(site),
            };
            if let Some(callee) = callee {
                if !records.contains(&callee) { records.push(callee); }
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
    let stack_bottom = memory_bytes.checked_next_multiple_of(16)
        .ok_or_else(|| error!(OutOfMemory, "device memory alignment overflow"))?;
    let stack_top = stack_bottom.checked_add(stack_bytes)
        .and_then(|bytes| bytes.checked_next_multiple_of(16))
        .ok_or_else(|| error!(OutOfMemory, "device guest stack address overflow"))?;
    let plan = Plan {
        bodies, records, entry, data: linked.data,
        data_placements: linked.data_placements,
        function_entries: linked.functions.iter().map(|function| FunctionEntry {
            record: function.record, address: function.start,
        }).collect(),
        memory_bytes, stack_bottom, stack_top, packet: None,
    };
    let caller_guest_stack = guest_stack == Aarch64GuestStack::Caller
        && wide_addresses && !narrow_addresses;
    crate::arch::aarch64::Machine::raw_image(&plan, replacements, caller_guest_stack)
}
