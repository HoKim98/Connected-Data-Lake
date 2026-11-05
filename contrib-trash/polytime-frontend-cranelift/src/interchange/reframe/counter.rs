//! Readdresses branches and relocations when a native row needs more operand
//! bytes.
//!
//! An interchange call occupies up to five counters after its ABI moves
//! disappear. A packet absolute row carries two registers and an i32,
//! requiring six. Every in-body landing and symbolic fixup follows the same
//! checked counter map.

use ::alloc::vec::Vec;
use ::polyasm_format::{
    executable::{InstructionRecord, RelocationKind},
    result::Result,
    wire::{self, WireExtent, WireOperand},
};

use super::invalid;
use ::polyasm::object::{Relocation, RelocationTarget};

/// One frame that grew past the source instruction it replaced.
pub(super) struct Expansion {
    /// The framed record that grew.
    pub(super) record: usize,
    /// The source counter one past the instruction it replaced.
    pub(super) source_end: u32,
    /// How many counters the frame grew by.
    pub(super) bytes: u16,
}

/// Every growth of one body, in source order.
pub(super) struct Map {
    pub(super) expansions: Vec<Expansion>,
}

/// The records and relocations one map readdresses.
pub(super) struct Rewrite<'a> {
    pub(super) records: &'a mut [InstructionRecord],
    pub(super) relocations: &'a [Relocation],
}

impl Map {
    /// Restates every self-relative relocation in the grown counter space.
    pub(super) fn relocations(
        &self,
        source: &[Relocation],
    ) -> Result<Vec<Relocation>> {
        source
            .iter()
            .cloned()
            .map(|mut relocation| {
                if let RelocationTarget::SelfFunctionOffset(offset) =
                    &mut relocation.target
                {
                    *offset = self.translate(*offset)?;
                }
                Ok(relocation)
            })
            .collect()
    }

    /// Restates every in-body landing of `rewrite` in the grown counter
    /// space.
    pub(super) fn rewrite(&self, rewrite: Rewrite<'_>) -> Result<()> {
        if self.expansions.iter().all(|growth| growth.bytes == 0) {
            return Ok(());
        }
        let Rewrite {
            records,
            relocations,
        } = rewrite;
        let mut source_counter = 0_u32;
        for (index, record) in records.iter_mut().enumerate() {
            let target_counter = self.translate(source_counter)?;
            let growth = self
                .expansions
                .iter()
                .find(|growth| growth.record == index)
                .map_or(0, |growth| growth.bytes);
            let source_advance =
                record.advance.checked_sub(growth).ok_or_else(invalid)?;
            let mut position = 0_usize;
            let mut arms = 0_usize;
            for field in wire::fields(record.opcode.operand_layout()) {
                let width = field.extent.width().bytes();
                let repeats = match field.extent {
                    WireExtent::Once(_) => 1,
                    WireExtent::Counted(_) => arms,
                };
                for _ in 0..repeats {
                    let end =
                        position.checked_add(width).ok_or_else(invalid)?;
                    let held = record
                        .operands
                        .get_mut(position..end)
                        .ok_or_else(invalid)?;
                    let source_offset = source_counter
                        .checked_add(u32::from(record.operand_offset))
                        .ok_or_else(invalid)?
                        .checked_add(
                            u32::try_from(position).map_err(|_| invalid())?,
                        )
                        .ok_or_else(invalid)?;
                    let origin = match field.operand {
                        WireOperand::ArmCount => {
                            arms = usize::try_from(u32::from_le_bytes(
                                <[u8; 4]>::try_from(&*held)
                                    .map_err(|_| invalid())?,
                            ))
                            .map_err(|_| invalid())?;
                            None
                        }
                        WireOperand::Address
                        | WireOperand::Record
                        | WireOperand::Target => {
                            Some((source_counter, target_counter))
                        }
                        WireOperand::Arm => Some((
                            source_offset,
                            self.translate(source_offset)?,
                        )),
                        WireOperand::FrameSaveWord
                        | WireOperand::GuardedAddressWord
                        | WireOperand::PackedRegisterWord
                        | WireOperand::PackedShiftWord
                        | WireOperand::Register(_)
                        | WireOperand::Signed
                        | WireOperand::SpillSlot
                        | WireOperand::SyscallId
                        | WireOperand::TargetIndex
                        | WireOperand::TargetOffset
                        | WireOperand::Unsigned
                        | WireOperand::Wide => None,
                    };
                    if let Some((source_origin, target_origin)) = origin {
                        let relocated = relocations.iter().any(|relocation| {
                            relocation.offset == source_offset
                                && relocation.kind
                                    == RelocationKind::PcRelative32
                        });
                        if !relocated {
                            let displacement = i32::from_le_bytes(
                                <[u8; 4]>::try_from(&*held)
                                    .map_err(|_| invalid())?,
                            );
                            let landing = i64::from(source_origin)
                                .checked_add(i64::from(displacement))
                                .and_then(|landing| u32::try_from(landing).ok())
                                .ok_or_else(invalid)?;
                            let translated =
                                i64::from(self.translate(landing)?)
                                    - i64::from(target_origin);
                            let translated = i32::try_from(translated)
                                .map_err(|_| invalid())?;
                            held.copy_from_slice(&translated.to_le_bytes());
                        }
                    }
                    position = end;
                }
            }
            source_counter = source_counter
                .checked_add(u32::from(source_advance))
                .ok_or_else(invalid)?;
        }
        Ok(())
    }

    /// Answers where one source counter lands once every earlier frame grew.
    pub(super) fn translate(&self, source: u32) -> Result<u32> {
        self.expansions
            .iter()
            .filter(|growth| growth.source_end <= source)
            .try_fold(source, |counter, growth| {
                counter
                    .checked_add(u32::from(growth.bytes))
                    .ok_or_else(invalid)
            })
    }
}
