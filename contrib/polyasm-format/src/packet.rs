//! Packet storage is an address space separate from guest linear memory.
//!
//! Each packet load has one fixed origin, byte order and width. These types
//! describe a row to analysis; none is an instruction operand or an emitter
//! selector. `Abs` carries an `i32` displacement. `Ind` reads one already
//! computed signed `i64` displacement from its `offset` register. Address
//! arithmetic does not wrap: underflow, overflow, missing MAC origin or a
//! range outside packet storage ends the current guest program with result
//! zero. It does not return to a guest caller and does not raise a refusal.
//!
//! A successful read zero-extends its answer through the complete integer
//! register. Sixteen- and thirty-two-bit reads interpret network byte order;
//! the bytecode's displacement and tag remain little-endian.
//!
//! `context` identifies the packet context, never a guest-linear-memory
//! offset. Origins and fragments belong to that context. Data start and end
//! expose the current contiguous readable window, including pointer
//! provenance and the complete address width, rather than packet length or
//! truncated host addresses. They do not promise that fragments are directly
//! addressable through that window.
//!
//! A Linux skb frontend must prove the original R6 is a live skb context for
//! legacy ABS/IND and invalidate original R1 through R5 after the source
//! instruction. The PolyASM row itself reads its explicit context and offset
//! and writes only `answer`. A load whose answer is unused still has its
//! program-termination effect, so linear-memory purity does not license
//! deleting or moving it. A frontend preserves the source verifier's
//! clobbers in its source-register state; a machine preserves PolyASM values
//! when its native skb instruction destroys physical registers. Original
//! `(src + imm)` arithmetic and Linux negative-offset base selection are
//! lowered before the fixed-role row, never selected inside its emitter.

//!
//! `PacketDataRange` is one predicate, not a packet load or a branch selector.
//! It reads the original `start` and matching exclusive `end`, plus an
//! unsigned u32 constant `length`, and writes exactly 0 or 1 to the complete
//! integer `answer` register. Both boundaries retain all 64 address bits and
//! the identity of one context's current contiguous data window. Missing or
//! mismatched provenance is an invalid packet environment, not a successful
//! proof. Reversed boundaries, addition overflow, or a prefix extending past
//! the end answer 0. A zero prefix in a valid empty window answers 1. No
//! signed displacement, network/MAC origin, or separately allocated fragment
//! participates in this predicate. The eighteen packet loads retain their
//! own signed offsets and whole-invocation zero-termination semantics.
//!
//! A true answer proves `[start, start + length)` readable using those exact
//! pointer values; a false answer grants no range. Neither answer terminates
//! the guest. Ordinary conditional rows select the user's success or failure
//! action afterwards. A machine must retain both the exact 0/1 answer and its
//! path-sensitive proof through moves, spills and calls. Reloading DataStart
//! after the check does not retain a Linux verifier proof. Neither does
//! replacing the predicate with an end-minus-start scalar length comparison.
//! This proof effect forbids treating the row as an ordinary pure integer
//! comparison, even when its answer is unused. Loading bytes on the false
//! path or speculating them across the predicate is invalid.

use crate::{
    executable::{Opcode, OperandLayout},
    written::Field,
};

/// The packet origin fixed by an opcode's name, for analysis only.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The current packet data offset within packet storage.
    Data,
    /// The optional link-layer header offset within packet storage.
    Mac,
    /// The network-layer header offset within packet storage.
    Network,
}

/// The byte interpretation fixed by a packet load's name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReadWidth {
    /// One byte, zero-extended to the complete integer register.
    Octet,
    /// Two bytes interpreted big-endian, then zero-extended.
    BigEndian16,
    /// Four bytes interpreted big-endian, then zero-extended.
    BigEndian32,
}

/// The register inputs whose values must remain live until the row executes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reads {
    /// The field named `context`.
    Context,
    /// The fields named `context` and `offset`.
    ContextAndOffset,
    /// The unchanged fields named `start` and `end`.
    StartAndEnd,
}

/// A packet row's effect on guest control flow.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Control {
    /// A valid packet context yields a boundary and execution continues.
    Continue,
    /// Continue with an exact boolean tied to the unchanged boundary pair.
    ContinueWithRangeProof,
    /// An invalid read range ends the current guest program with result zero.
    ExitProgramZeroOnInvalidRange,
}

/// A packet load's fixed storage interpretation, never emitter operands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Read {
    /// The origin this opcode adds its displacement to.
    pub origin: Origin,
    /// The bytes this opcode reads and their fixed order.
    pub width: ReadWidth,
}

/// What a packet row does in the packet address space.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Read one fixed-width value from the packet, including fragments.
    Read(Read),
    /// Return the first byte of the current contiguous readable data window.
    DataStart,
    /// Return the exclusive end of the current contiguous readable window.
    DataEnd,
    /// Test an unsigned constant prefix of the same contiguous data window.
    DataRange,
}

/// Complete packet-specific register, storage and control-flow effects.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Effects {
    /// Fixed packet-storage operation.
    pub action: Action,
    /// Whether this row can terminate the guest program successfully.
    pub control: Control,
    /// Named register fields read by the operation.
    pub reads: Reads,
    /// The named register field receiving the answer.
    pub writes: Field,
}

/// Answers packet effects without classifying packet storage as linear memory.
#[inline]
#[must_use]
pub const fn effects(opcode: Opcode) -> Option<Effects> {
    let action =
        match opcode {
            Opcode::PacketDataLoad8Abs | Opcode::PacketDataLoad8Ind => {
                Action::Read(Read {
                    origin: Origin::Data,
                    width: ReadWidth::Octet,
                })
            }
            Opcode::PacketDataLoad16BeAbs | Opcode::PacketDataLoad16BeInd => {
                Action::Read(Read {
                    origin: Origin::Data,
                    width: ReadWidth::BigEndian16,
                })
            }
            Opcode::PacketDataLoad32BeAbs | Opcode::PacketDataLoad32BeInd => {
                Action::Read(Read {
                    origin: Origin::Data,
                    width: ReadWidth::BigEndian32,
                })
            }
            Opcode::PacketMacLoad8Abs | Opcode::PacketMacLoad8Ind => {
                Action::Read(Read {
                    origin: Origin::Mac,
                    width: ReadWidth::Octet,
                })
            }
            Opcode::PacketMacLoad16BeAbs | Opcode::PacketMacLoad16BeInd => {
                Action::Read(Read {
                    origin: Origin::Mac,
                    width: ReadWidth::BigEndian16,
                })
            }
            Opcode::PacketMacLoad32BeAbs | Opcode::PacketMacLoad32BeInd => {
                Action::Read(Read {
                    origin: Origin::Mac,
                    width: ReadWidth::BigEndian32,
                })
            }
            Opcode::PacketNetworkLoad8Abs | Opcode::PacketNetworkLoad8Ind => {
                Action::Read(Read {
                    origin: Origin::Network,
                    width: ReadWidth::Octet,
                })
            }
            Opcode::PacketNetworkLoad16BeAbs
            | Opcode::PacketNetworkLoad16BeInd => Action::Read(Read {
                origin: Origin::Network,
                width: ReadWidth::BigEndian16,
            }),
            Opcode::PacketNetworkLoad32BeAbs
            | Opcode::PacketNetworkLoad32BeInd => Action::Read(Read {
                origin: Origin::Network,
                width: ReadWidth::BigEndian32,
            }),
            Opcode::PacketDataStart => Action::DataStart,
            Opcode::PacketDataEnd => Action::DataEnd,
            Opcode::PacketDataRange => Action::DataRange,
            _ => return None,
        };
    let reads = match opcode.operand_layout() {
        OperandLayout::PacketIndirect => Reads::ContextAndOffset,
        OperandLayout::PacketRange => Reads::StartAndEnd,
        _ => Reads::Context,
    };
    let control = match action {
        Action::Read(_) => Control::ExitProgramZeroOnInvalidRange,
        Action::DataStart | Action::DataEnd => Control::Continue,
        Action::DataRange => Control::ContinueWithRangeProof,
    };
    Some(Effects {
        action,
        control,
        reads,
        writes: Field::Answer,
    })
}
