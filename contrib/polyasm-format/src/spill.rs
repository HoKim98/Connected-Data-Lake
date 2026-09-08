//! Invocation-private storage for complete integer register values.
//!
//! A slot is not a guest address, a register, or a frame displacement. Only
//! `XSpill64` and `XRestore64` can name it. Each record invocation owns fresh,
//! initially undefined slots; a call keeps its caller's slots intact and a
//! return discards only the returning invocation's slots. Guest frame
//! reservation and release do not change this lifetime.
//!
//! A spill copies all 64 bits and their provenance. A restore copies that
//! same value and provenance without consuming the slot. This includes
//! packet context identity, original packet boundaries, and the exact
//! boolean and path-sensitive proof produced by `PacketDataRange`.
//! Replacing the value with integer bytes, rematerializing a boundary, or
//! allowing guest memory to alias the slot does not implement these rows.
//!
//! Restoring a slot without a reaching spill on the executed path is an
//! invalid program. A native verifier may reject it before execution. A
//! slot's value belongs to that path; a merge must not manufacture provenance
//! absent from either predecessor. Implementations must preserve the normal
//! calling convention as well as this separate slot lifetime.

use crate::executable::Opcode;

/// One invocation-private, eight-byte integer value slot.
///
/// The index is encoded little-endian as two bytes. It is an identity, not a
/// byte offset, and has no conversion to a guest pointer. A machine assigns
/// physical storage and checks its actual stack limits before execution.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    /// The slot's identity within one invocation.
    pub index: u16,
}

/// The private-storage effect fixed by one opcode, for analysis only.
///
/// This is never an emitter selector or an instruction operand.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Writes `slot` from `value`; no register is changed.
    Write,

    /// Reads `slot` into `answer`; the complete register is replaced.
    Read,
}

/// Answers the private-storage effect, separately from guest memory traffic.
///
/// Both rows are effectful even though `Opcode::touch` is absent. A liveness
/// walk must track the slot dependency, and may not infer purity from the
/// absence of a guest memory access.
#[inline]
#[must_use]
pub const fn effect(opcode: Opcode) -> Option<Effect> {
    match opcode {
        Opcode::XSpill64 => Some(Effect::Write),
        Opcode::XRestore64 => Some(Effect::Read),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Effect, Slot, effect};
    use crate::{
        bank::{IntegerFile, banks},
        decode::{Fields, decoded},
        executable::Opcode,
        operands::{OpCode, XRestore64, XSpill64},
        register::{Banked, Register},
        wire::{SchemaSlot, WireOperand, extent, offset},
        written::{Field, Written, written},
    };

    #[test]
    fn private_slots_have_no_guest_address_or_register_operand() {
        for opcode in [Opcode::XSpill64, Opcode::XRestore64] {
            let layout = opcode.operand_layout();
            assert_eq!(banks(opcode).named(), 1);
            assert_eq!(offset(layout, WireOperand::SpillSlot), Some(1));
            assert_eq!(
                offset(layout, WireOperand::Register(SchemaSlot::First)),
                Some(0),
            );
            assert_eq!(offset(layout, WireOperand::Unsigned), None);
            assert_eq!(opcode.touch(), None);
            assert_eq!(opcode.immediate(), None);
            assert_eq!(crate::frame::frame(opcode), None);
            assert_eq!(crate::packet::effects(opcode), None);
        }
        assert_eq!(effect(Opcode::XSpill64), Some(Effect::Write));
        assert_eq!(effect(Opcode::XRestore64), Some(Effect::Read));
        assert_eq!(written(Opcode::XSpill64), Written::Spill);
        assert_eq!(written(Opcode::XRestore64), Written::One(Field::Answer),);
        assert_eq!(effect(Opcode::XStore64LeO64), None);
        assert_eq!(effect(Opcode::XLoad64LeO64), None);
    }

    #[test]
    fn a_slot_keeps_its_full_index_and_refuses_a_wider_identity() {
        for opcode in [Opcode::XSpill64, Opcode::XRestore64] {
            for index in [0_u32, 1, 255, 256, 0x8000, 0xffff] {
                let fields = Fields {
                    opcode,
                    registers: [
                        Some(Register::R31),
                        None,
                        None,
                        None,
                        None,
                        None,
                    ],
                    immediate: 0,
                    auxiliary: index,
                    step: 0,
                    mask: 0,
                    landing: None,
                    address: 0,
                    target_index: 0,
                    target_offset: 0,
                    arms: &[],
                    site: 0,
                };
                let slot = Slot {
                    index: u16::try_from(index).unwrap(),
                };
                let register = Banked {
                    register: Register::R31,
                    file: IntegerFile,
                };
                let expected = match opcode {
                    Opcode::XSpill64 => OpCode::XSpill64(XSpill64 {
                        slot,
                        value: register,
                    }),
                    Opcode::XRestore64 => OpCode::XRestore64(XRestore64 {
                        answer: register,
                        slot,
                    }),
                    _ => unreachable!(),
                };
                assert_eq!(decoded(&fields).unwrap(), expected);
                for invalid in [0x1_0000, u32::MAX] {
                    assert!(
                        decoded(&Fields {
                            auxiliary: invalid,
                            ..fields
                        })
                        .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn each_private_storage_operand_has_exactly_three_wire_bytes() {
        for opcode in [Opcode::XSpill64, Opcode::XRestore64] {
            assert_eq!(
                extent(opcode.operand_layout(), &[31, 0x34, 0x12]).unwrap(),
                3
            );
        }
    }
}
