//! Allocations of a stage's closure on the device.
//!
//! Every allocator entry point of the Rust language ABI the closure calls
//! (`crate::lift::calls::allocator`) takes a body that hands out, in
//! allocation order, the stage's fresh ports (allocations whose address the
//! caller receives, which the runtime places in guest allocations) and a
//! per-call arena in linear memory for every other allocation. The task entry
//! stores the arena start into the header's bump, count and base words, so
//! every call starts from an empty arena; a deallocation keeps its bytes for
//! the rest of the call. Bodies run with X19 the guest register file and X20
//! the linear-memory base, and answer the guest address in register 0.
//!
//! An arena allocation of at least [`DEVICE_ALIGNMENT`] bytes starts on a
//! [`DEVICE_ALIGNMENT`] boundary, the alignment the tensor DMA and the
//! vector-unit streams take whole fragments at. A zeroed allocation clears
//! its whole fragments with the tensor DMA from a zero block past the arena
//! and its tail bytes on the core.

use crate::lift::calls::{self, Allocator};
use polytime_core::json::Value;

use crate::compiler::{
    descriptor::LeafBody,
    device::NativeDeviceTask,
    isa::{Condition, RngdAssembler, Width},
};
pub(crate) use crate::consts::compiler::lower::rngd::fresh::DEVICE_ALIGNMENT;
use crate::consts::compiler::lower::rngd::fresh::{HEADER, SLACK, ZERO_BYTES};

/// The allocator bodies of one stage and the linear memory they take.
pub(crate) struct Allocations {
    pub(crate) bodies: Vec<LeafBody>,
    /// Linear-memory offset of the header words.
    pub(crate) header: u64,
    /// Linear-memory offset of the arena.
    pub(crate) arena: u64,
    /// First linear-memory byte past the arena, 256-byte aligned.
    pub(crate) end: u64,
}

/// The allocator bodies of `stage` for every allocator entry point the
/// records of `closure` call, the header and arena from `offset` on; `None`
/// for a closure that calls none.
pub(crate) fn lower(
    image: &polytime_core::ir::Image,
    closure: &[u32],
    stage: &Value,
    invocation_offset: u64,
    offset: u64,
) -> Result<Option<Allocations>, String> {
    let entries = crate::compiler::source::allocator_callees(image, closure)?
        .into_iter()
        .filter_map(|record| {
            calls::allocator(::polyasm_format::ir::Program::record_name(
                image, record,
            ))
            .map(|kind| (record, kind))
        })
        .collect::<Vec<_>>();
    if entries.is_empty() {
        return Ok(None);
    }
    let table = stage
        .get("allocations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let ports = table
        .iter()
        .enumerate()
        .filter_map(|(allocation, entry)| {
            entry
                .get("port")
                .and_then(Value::as_u64)
                .map(|word| (allocation as u64, word))
        })
        .collect::<Vec<_>>();
    let arena_bytes = stage
        .get("arena_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let header = offset.next_multiple_of(256);
    let arena = header + HEADER;
    // Every allocation rounds its start up to the device alignment.
    let zero =
        (arena + arena_bytes + SLACK + DEVICE_ALIGNMENT * table.len() as u64)
            .next_multiple_of(256);
    let end = zero + ZERO_BYTES;
    let bodies = entries
        .into_iter()
        .map(|(record, kind)| {
            Ok(LeafBody {
                record,
                task: body(kind, &ports, header, invocation_offset, zero)?,
                native_stack_bytes: if kind == Allocator::AllocZeroed {
                    crate::compiler::native_copy::STACK_BYTES + 16
                } else {
                    0
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(Some(Allocations {
        bodies,
        header,
        arena,
        end,
    }))
}

/// One allocator entry point: allocations hand out the port of their
/// ordinal or arena bytes, a reallocation copies the kept bytes, a
/// deallocation answers at once. Uses X9 through X17.
fn body(
    kind: Allocator,
    ports: &[(u64, u64)],
    header: u64,
    invocation_offset: u64,
    zero: u64,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy = a.label();
    if kind == Allocator::Dealloc {
        a.mov_imm64(0, 0)?;
        a.ret(30)?;
        return Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 64,
        });
    }
    // Registers of the language ABI: (size, align) or (pointer, old size,
    // align, new size).
    let (size, align) = if kind == Allocator::Realloc {
        (3u32, 2u32)
    } else {
        (0, 1)
    };
    a.load(Width::Dword, 11, 19, size * 8)?;
    a.load(Width::Dword, 12, 19, align * 8)?;
    // Device alignment for allocations of whole fragments.
    let aligned = a.label();
    a.cmp_imm64(11, DEVICE_ALIGNMENT as u16)?;
    a.b_cond(Condition::Cc, aligned)?;
    a.cmp_imm64(12, DEVICE_ALIGNMENT as u16)?;
    a.b_cond(Condition::Cs, aligned)?;
    a.mov_imm64(12, DEVICE_ALIGNMENT)?;
    a.bind(aligned)?;
    a.mov_imm64(9, header)?;
    a.add_reg64(9, 20, 9)?;
    // Allocation ordinal from the count word, which advances.
    a.load(Width::Dword, 10, 9, 8)?;
    a.load(Width::Dword, 13, 9, 16)?;
    a.add_imm64(14, 10, 8)?;
    a.store(Width::Dword, 14, 9, 8)?;
    a.sub_reg64(10, 10, 13)?;
    a.lsr_imm64(10, 10, 3)?;
    let placed = a.label();
    let labels = ports.iter().map(|_| a.label()).collect::<Vec<_>>();
    for (&(allocation, _), &label) in ports.iter().zip(&labels) {
        let ordinal = u16::try_from(allocation)
            .ok()
            .filter(|&ordinal| ordinal <= 4095)
            .ok_or_else(|| {
                format!("allocation ordinal {allocation} of a fresh port")
            })?;
        a.cmp_imm64(10, ordinal)?;
        a.b_cond(Condition::Eq, label)?;
    }
    // Arena bytes: the bump rounds up to the alignment and advances by the
    // size; the guest address is the offset from the linear-memory base.
    a.load(Width::Dword, 13, 9, 0)?;
    a.sub_imm64(14, 12, 1)?;
    a.add_reg64(13, 13, 14)?;
    a.sub_reg64(15, 31, 12)?;
    a.and_reg64(13, 13, 15)?;
    a.add_reg64(14, 13, 11)?;
    a.store(Width::Dword, 14, 9, 0)?;
    a.sub_reg64(13, 13, 20)?;
    a.b(placed)?;
    // A port: its guest address is its invocation word in linear memory.
    for (&(_, word), &label) in ports.iter().zip(&labels) {
        a.bind(label)?;
        a.mov_imm64(13, invocation_offset + word * 8)?;
        a.add_reg64(13, 20, 13)?;
        a.load(Width::Dword, 13, 13, 0)?;
        a.b(placed)?;
    }
    a.bind(placed)?;
    match kind {
        Allocator::AllocZeroed => {
            // Zero the size bytes from the buffer start: whole 256-byte
            // fragments by DMA from the zero block, ZERO_BYTES a transfer.
            a.add_reg64(14, 20, 13)?;
            a.mov_reg64(15, 11)?;
            a.sub_imm64(31, 31, 16)?;
            a.store(Width::Dword, 30, 31, 0)?;
            let (chunk, cleared) = (a.label(), a.label());
            a.bind(chunk)?;
            a.cmp_imm64(15, 256)?;
            a.b_cond(Condition::Cc, cleared)?;
            a.mov_reg64(9, 14)?;
            a.mov_imm64(10, zero)?;
            a.add_reg64(10, 20, 10)?;
            a.mov_imm64(11, ZERO_BYTES)?;
            a.cmp_reg64(15, 11)?;
            a.csel64(11, 15, 11, Condition::Cc)?;
            a.lsr_imm64(11, 11, 8)?;
            a.lsl_imm64(11, 11, 8)?;
            a.mov_reg64(16, 11)?;
            a.bl(copy)?;
            a.sub_reg64(16, 16, 11)?;
            a.cmp_imm64(16, 0)?;
            a.b_cond(Condition::Eq, cleared)?;
            a.add_reg64(14, 14, 16)?;
            a.sub_reg64(15, 15, 16)?;
            a.b(chunk)?;
            a.bind(cleared)?;
            a.load(Width::Dword, 30, 31, 0)?;
            a.add_imm64(31, 31, 16)?;
            let (step, done) = (a.label(), a.label());
            a.bind(step)?;
            a.cmp_imm64(15, 0)?;
            a.b_cond(Condition::Eq, done)?;
            a.store(Width::Byte, 31, 14, 0)?;
            a.add_imm64(14, 14, 1)?;
            a.sub_imm64(15, 15, 1)?;
            a.b(step)?;
            a.bind(done)?;
        }
        Allocator::Realloc => {
            // Copy the smaller of the old and the new size.
            a.load(Width::Dword, 16, 19, 0)?;
            a.add_reg64(16, 20, 16)?;
            a.load(Width::Dword, 17, 19, 8)?;
            a.cmp_reg64(17, 11)?;
            a.csel64(17, 17, 11, Condition::Ls)?;
            a.add_reg64(14, 20, 13)?;
            let (step, done) = (a.label(), a.label());
            a.bind(step)?;
            a.cmp_imm64(17, 0)?;
            a.b_cond(Condition::Eq, done)?;
            a.load(Width::Byte, 15, 16, 0)?;
            a.store(Width::Byte, 15, 14, 0)?;
            a.add_imm64(14, 14, 1)?;
            a.add_imm64(16, 16, 1)?;
            a.sub_imm64(17, 17, 1)?;
            a.b(step)?;
            a.bind(done)?;
        }
        Allocator::Alloc | Allocator::Dealloc => {}
    }
    a.store(Width::Dword, 13, 19, 0)?;
    a.mov_imm64(0, 0)?;
    a.ret(30)?;
    if kind == Allocator::AllocZeroed {
        let routine =
            a.append_data_aligned(&crate::compiler::native_copy::emit()?, 64)?;
        a.bind(copy)?;
        a.b(routine)?;
    }
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 64,
    })
}
