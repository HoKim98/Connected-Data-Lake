//! Invocation-private full-width storage for the independent native ISA.
//!
//! These words are separate native operations, not Linux memory instructions.
//! Their nonzero tag markers prevent ordinary BPF words from acquiring access.

use crate::machine::PacketPointer;
use ::polyasm_format::spill::Slot;

/// Dedicated native private-store word.
pub(crate) const SPILL: u8 = 0xd8;
/// Dedicated native private-load word.
pub(crate) const RESTORE: u8 = 0xc8;

/// One aligned snapshot in the machine-owned private address space.
#[derive(Copy, Clone)]
#[repr(align(8))]
pub(crate) struct Stored {
    pub slot: Slot,
    pub invocation: usize,
    pub value: u64,
    pub provenance: Option<PacketPointer>,
}

/// Inputs to the storage admission check, before any guest instruction runs.
pub(crate) struct Planning<'a> {
    pub instructions: &'a [::polytime_machine_ebpf::Insn],
    pub records: &'a [::polytime_machine_ebpf::Opened],
    pub relocations: &'a [::polytime_machine_ebpf::Relocation],
    pub entry: usize,
    pub call_depth: usize,
    pub frame_bytes: u32,
    pub guest_bytes: usize,
}

/// Bounds simultaneous private cells and guest frames over the native call
/// graph. Recursive edges are evaluated to the machine's declared call-depth
/// limit. Distinct u16 identities consume cells only within their own
/// invocation.
pub(crate) fn admit<const CELLS: usize>(
    planning: Planning<'_>,
) -> ::polytime_core::Result<()> {
    use ::polytime_machine_ebpf::consts::{CALL_PSEUDO, JMP, OP_CALL};
    use ::wasm_direct_core::error::{bail, error};
    let Planning {
        instructions,
        records,
        relocations,
        entry,
        call_depth,
        frame_bytes,
        guest_bytes,
    } = planning;
    if !instructions
        .iter()
        .any(|word| word.opcode == SPILL || word.opcode == RESTORE)
    {
        return Ok(());
    }
    if instructions.len() > CELLS || entry >= instructions.len() {
        bail!(
            InvalidData,
            "private admission received an invalid instruction arena"
        )
    }
    let mut entries = [false; CELLS];
    entries[entry] = true;
    let mut callees = [None; CELLS];
    for record in records {
        let position = record.first as usize;
        *entries.get_mut(position).ok_or_else(|| {
            error!(InvalidData, "a record leaves the private admission arena")
        })? = true;
    }
    for (position, word) in instructions.iter().enumerate() {
        if word.opcode != JMP | OP_CALL || word.source() != CALL_PSEUDO {
            continue;
        }
        let target = if let Some(relocation) = relocations
            .iter()
            .find(|relocation| relocation.at as usize == position)
        {
            records
                .iter()
                .find(|record| record.record == relocation.record)
                .map(|record| record.first as usize)
                .ok_or_else(|| {
                    error!(
                        InvalidData,
                        "a private-storage call names an absent record"
                    )
                })?
        } else {
            i64::try_from(position)
                .ok()
                .and_then(|position| position.checked_add(1))
                .and_then(|position| {
                    position.checked_add(i64::from(word.immediate))
                })
                .and_then(|position| usize::try_from(position).ok())
                .ok_or_else(|| {
                    error!(
                        InvalidData,
                        "a private-storage call target overflows"
                    )
                })?
        };
        if target >= instructions.len() {
            bail!(
                InvalidData,
                "a private-storage call leaves the written instructions"
            )
        }
        *entries.get_mut(target).ok_or_else(|| {
            error!(
                InvalidData,
                "a private-storage call leaves the instruction arena"
            )
        })? = true;
        callees[position] = Some(target);
    }
    let mut local_cells = [0_usize; CELLS];
    let mut local_guest = [0_usize; CELLS];
    let mut owner = 0;
    for (position, word) in instructions.iter().enumerate() {
        if entries[position] {
            owner = position;
        }
        if word.opcode == SPILL
            && !instructions[owner..position].iter().any(|previous| {
                previous.opcode == SPILL && previous.immediate == word.immediate
            })
        {
            local_cells[owner] += 1;
        }
    }
    for record in records {
        local_guest[record.first as usize] = record.frame_bytes as usize;
    }
    let mut held_cells = local_cells;
    let mut held_guest = local_guest;
    for _ in 0..call_depth {
        let mut next_cells = local_cells;
        let mut next_guest = local_guest;
        let mut owner = 0;
        for position in 0..instructions.len() {
            if entries[position] {
                owner = position;
            }
            if let Some(callee) = callees[position] {
                next_cells[owner] = next_cells[owner]
                    .max(local_cells[owner].saturating_add(held_cells[callee]));
                next_guest[owner] = next_guest[owner].max(
                    (frame_bytes as usize).saturating_add(held_guest[callee]),
                );
            }
        }
        if next_cells == held_cells && next_guest == held_guest {
            break;
        }
        held_cells = next_cells;
        held_guest = next_guest;
    }
    if held_cells[entry] > CELLS {
        bail!(
            OutOfMemory,
            "the call graph requires {} private cells, but the arena holds {CELLS}",
            held_cells[entry]
        )
    }
    if held_guest[entry] > guest_bytes {
        bail!(
            OutOfMemory,
            "the call graph requires {} guest frame bytes, but memory holds {guest_bytes}",
            held_guest[entry]
        )
    }
    Ok(())
}
