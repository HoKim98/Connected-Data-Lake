//! Packet storage is an address space separate from guest linear memory.
//!
//! Each packet load has one fixed origin, byte order and width. These types
//! describe a row to analysis, apart from instruction operands and emitter
//! selectors. `Abs` carries an `i32` displacement. `Ind` reads one already
//! computed signed `i64` displacement from its `offset` register. Address
//! arithmetic stops short of wrapping: underflow, overflow, a missing MAC
//! origin or a range outside packet storage ends the current guest program
//! with result zero, ending the guest program instead of returning to a guest
//! caller.
//!
//! A successful read zero-extends its answer through the complete integer
//! register. Sixteen- and thirty-two-bit reads interpret network byte order;
//! the bytecode's displacement and tag remain little-endian.
//!
//! `context` identifies the packet context, apart from every guest
//! linear-memory offset. Origins and fragments belong to that context. Data
//! start and end expose the current contiguous readable window, including
//! pointer provenance and the complete address width, rather than packet
//! length or truncated host addresses. Fragments stay outside the promise of
//! that window.
//!
//! A Linux skb frontend establishes that the original R6 is a live skb
//! context for legacy ABS/IND and invalidates original R1 through R5 after the
//! source instruction. The PolyASM row itself reads its explicit context and
//! offset and writes `answer` alone. A load whose answer stays unused still
//! has its program-termination effect, so linear-memory purity leaves it in
//! place and in order. A frontend preserves the source checker's clobbers in
//! its source-register state; a machine preserves PolyASM values when its
//! native skb instruction destroys physical registers. Original `(src + imm)`
//! arithmetic and Linux negative-offset base selection are lowered before the
//! fixed-role row, outside its emitter.

//!
//! `PacketDataRange` is one predicate, apart from the packet loads and the
//! branch selectors. It reads the original `start` and matching exclusive
//! `end`, plus an unsigned u32 constant `length`, and writes exactly 0 or 1 to
//! the complete integer `answer` register. Both boundaries retain all 64
//! address bits and the identity of one context's current contiguous data
//! window. Missing or mismatched provenance is an invalid packet environment.
//! Reversed boundaries, addition overflow, or a prefix extending past the end
//! answer 0. A zero prefix in a valid empty window answers 1. The predicate
//! reads the two boundaries and the length alone, with zero signed
//! displacements, network or MAC origins, or separately allocated fragments.
//! The eighteen packet loads retain their own signed offsets and
//! whole-invocation zero-termination semantics.
//!
//! A true answer establishes `[start, start + length)` as readable using those
//! exact pointer values; a false answer grants an empty range. Both answers
//! continue the guest. Ordinary conditional rows select the user's success or
//! failure action afterwards. A machine retains both the exact 0/1 answer and
//! its path-sensitive guarantee through moves, spills and calls. Reloading
//! DataStart after the check drops the Linux kernel's range knowledge, and so
//! does replacing the predicate with an end-minus-start scalar length
//! comparison. This effect keeps the row apart from ordinary pure integer
//! comparisons, even when its answer stays unused. Loading bytes on the false
//! path or speculating them across the predicate is invalid.

pub use crate::consts::packet::{SYMBOL_PREFIX, SYMBOLS};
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
    ContinueWithRangeFact,
    /// An invalid read range ends the current guest program with result zero.
    ExitProgramZeroOnInvalidRange,
}

/// A packet load's fixed storage interpretation, apart from emitter operands.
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
    /// Check an unsigned constant prefix of the same contiguous data window.
    DataRange,
}

/// Complete packet-specific register, storage and control-flow effects.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Effects {
    /// Fixed packet-storage operation.
    pub action: Action,
    /// Whether this row terminates the guest program successfully.
    pub control: Control,
    /// Named register fields read by the operation.
    pub reads: Reads,
    /// The named register field receiving the answer.
    pub writes: Field,
}

/// Answers packet effects and keeps packet storage apart from linear memory.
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
        Action::DataRange => Control::ContinueWithRangeFact,
    };
    Some(Effects {
        action,
        control,
        reads,
        writes: Field::Answer,
    })
}

/// Answers the packet row one intrinsic symbol names.
#[inline]
#[must_use]
pub fn by_symbol(symbol: &str) -> Option<Opcode> {
    SYMBOLS
        .iter()
        .find(|(named, _)| *named == symbol)
        .map(|(_, opcode)| *opcode)
}
