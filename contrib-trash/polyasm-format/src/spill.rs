//! Invocation-private storage for complete integer register values.
//!
//! A slot is an identity that `XSpill64` and `XRestore64` alone name, apart
//! from guest addresses, registers and frame displacements. Each record
//! invocation owns fresh, initially undefined slots; a call keeps its
//! caller's slots intact and a return discards the returning invocation's
//! slots alone. Guest frame reservation and release leave this lifetime as
//! it is.
//!
//! A spill copies all 64 bits and their provenance. A restore copies that
//! same value and provenance and keeps the slot. This includes packet context
//! identity, original packet boundaries, and the exact boolean and
//! path-sensitive range fact produced by `PacketDataRange`, so an
//! implementation keeps the value whole, keeps each boundary as written, and
//! keeps the slot outside guest memory.
//!
//! A restore reads a slot that a spill on the executed path wrote, and a
//! native admission walk checks that before execution. A slot's value belongs
//! to that path; a merge carries the provenance its predecessors hold.
//! Implementations keep the normal calling convention as well as this
//! separate slot lifetime.

use crate::executable::Opcode;

/// One invocation-private, eight-byte integer value slot.
///
/// The index is encoded little-endian as two bytes. It is an identity rather
/// than a byte offset, and has zero conversions to a guest pointer. A machine
/// assigns physical storage and checks its actual stack limits before
/// execution.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    /// The slot's identity within one invocation.
    pub index: u16,
}

/// The private-storage effect fixed by one opcode, for analysis only.
///
/// This stays apart from emitter selectors and instruction operands.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Writes `slot` from `value`; every register keeps its value.
    Write,

    /// Reads `slot` into `answer`; the complete register is replaced.
    Read,
}

/// Answers the private-storage effect, separately from guest memory traffic.
///
/// Both rows are effectful even though `Opcode::touch` is absent. A liveness
/// walk must track the slot dependency, and reads the absence of a guest
/// memory access as silent on purity.
#[inline]
#[must_use]
pub const fn effect(opcode: Opcode) -> Option<Effect> {
    match opcode {
        Opcode::XSpill64 => Some(Effect::Write),
        Opcode::XRestore64 => Some(Effect::Read),
        _ => None,
    }
}
