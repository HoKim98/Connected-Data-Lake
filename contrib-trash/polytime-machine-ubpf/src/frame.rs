//! Guest frame extents follow control-flow paths within a record.

use ::polytime_core::Result;
use ::polytime_machine_ebpf::{Fixup, Insn};
use ::wasm_direct_core::error::{bail, error};

#[derive(Copy, Clone, Debug, Default)]
pub(crate) enum Change {
    #[default]
    Unchanged,
    Address {
        instruction: usize,
    },
    Reserve {
        bytes: u32,
    },
    Release {
        bytes: u32,
    },
    Arguments {
        count: usize,
        first: usize,
    },
    Scratch {
        bytes: u32,
        first: usize,
        end: usize,
    },
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct Step {
    pub(crate) change: Change,
    pub(crate) continues: bool,
}

impl Step {
    pub(crate) const EMPTY: Self = Self {
        change: Change::Unchanged,
        continues: true,
    };
}

pub(crate) struct Resolving<'a> {
    pub(crate) steps: &'a [Step],
    pub(crate) transfers: &'a [Fixup],
    pub(crate) origins: &'a [u32],
    pub(crate) code: &'a mut [Insn],
    pub(crate) maximum: u32,
}

/// A block receives one frame extent from all predecessors. Argument copies
/// are placed below that extent after the complete graph has been emitted.
pub(crate) fn resolve<const CAPACITY: usize>(
    resolving: Resolving<'_>,
) -> Result<u32> {
    let Resolving {
        steps,
        transfers,
        origins,
        code,
        maximum,
    } = resolving;
    if steps.is_empty() {
        return Ok(0);
    }
    let mut extents = [None; CAPACITY];
    let mut pending = [0; CAPACITY];
    extents[0] = Some(0_u32);
    let mut head = 0;
    let mut tail = 1;
    let mut peak = 0;
    while head < tail {
        let index = pending[head];
        head += 1;
        let step = steps.get(index).ok_or_else(|| {
            error!(InvalidData, "a frame path leaves the current record")
        })?;
        let before = extents[index].ok_or_else(|| {
            error!(InvalidData, "a frame path has no incoming extent")
        })?;
        let after = match step.change {
            Change::Scratch { bytes, first, end } => {
                use ::polytime_machine_ebpf::consts::{
                    FRAME_POINTER, LDX, MODE_MEM, SIZE_DW, STX,
                };
                let held = before.checked_add(bytes).ok_or_else(|| {
                    error!(InvalidInput, "temporary storage exceeds the frame")
                })?;
                peak = peak.max(held);
                for instruction in
                    code.get_mut(first..end).ok_or_else(|| {
                        error!(
                            InvalidData,
                            "temporary instructions leave the record"
                        )
                    })?
                {
                    if (instruction.opcode == (STX | MODE_MEM | SIZE_DW)
                        && instruction.destination() == FRAME_POINTER)
                        || (instruction.opcode == (LDX | MODE_MEM | SIZE_DW)
                            && instruction.source() == FRAME_POINTER)
                    {
                        instruction.offset = i16::try_from(
                            i64::from(instruction.offset) - i64::from(before),
                        )
                        .map_err(|_| {
                            error!(
                                InvalidInput,
                                "temporary storage exceeds a BPF displacement"
                            )
                        })?;
                    }
                }
                before
            }
            Change::Unchanged => before,
            Change::Address { instruction } => {
                code.get_mut(instruction)
                    .ok_or_else(|| {
                        error!(
                            InvalidData,
                            "a frame address instruction is absent"
                        )
                    })?
                    .immediate =
                    i32::try_from(-i64::from(before)).map_err(|_| {
                        error!(
                            InvalidInput,
                            "a frame address exceeds its native immediate"
                        )
                    })?;
                before
            }
            Change::Reserve { bytes } => {
                before.checked_add(bytes).ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "a frame reservation exceeds its extent"
                    )
                })?
            }
            Change::Release { bytes } => {
                before.checked_sub(bytes).ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "a frame release exceeds its incoming extent"
                    )
                })?
            }
            Change::Arguments { count, first } => {
                let held = before.checked_add((count as u32) * 8).ok_or_else(
                    || {
                        error!(
                            OutOfMemory,
                            "call arguments exceed the frame extent"
                        )
                    },
                )?;
                peak = peak.max(held);
                for argument in 0..count {
                    let offset = i16::try_from(-i64::from(before) - (argument as i64 + 1) * 8).map_err(|_| {
                        error!(InvalidInput, "a call argument exceeds the native frame displacement")
                    })?;
                    code.get_mut(first + argument)
                        .ok_or_else(|| {
                            error!(
                                InvalidData,
                                "a call argument store is absent"
                            )
                        })?
                        .offset = offset;
                    code.get_mut(first + count + argument)
                        .ok_or_else(|| {
                            error!(
                                InvalidData,
                                "a call argument load is absent"
                            )
                        })?
                        .offset = offset;
                }
                before
            }
        };
        peak = peak.max(after);
        if peak > maximum {
            bail!(OutOfMemory, "the record exceeds its configured guest frame")
        }
        let successors = transfers
            .iter()
            .zip(origins)
            .filter_map(|(transfer, origin)| {
                (*origin as usize == index).then_some(transfer.step as usize)
            })
            .chain(
                (step.continues && index + 1 < steps.len())
                    .then_some(index + 1),
            );
        for successor in successors {
            if successor >= steps.len() {
                bail!(InvalidData, "a frame path targets a missing step")
            }
            match extents[successor] {
                Some(existing) if existing != after => {
                    bail!(
                        InvalidInput,
                        "a control-flow merge disagrees on the guest frame extent"
                    )
                }
                Some(_) => {}
                None => {
                    extents[successor] = Some(after);
                    *pending.get_mut(tail).ok_or_else(|| {
                        error!(
                            OutOfMemory,
                            "a frame graph exceeds its step capacity"
                        )
                    })? = successor;
                    tail += 1;
                }
            }
        }
    }
    Ok(peak)
}
