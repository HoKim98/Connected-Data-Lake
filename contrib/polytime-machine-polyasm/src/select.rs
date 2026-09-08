//! What one PolyASM step is selected as, and how a selection becomes bytes.
//!
//! This machine's target is PolyASM itself, so the selection is nearly the
//! identity: a step arrives, an instruction of the same operation leaves. It is
//! not quite the identity, and the difference is the point of the method being
//! called `select`, a constant can be spelled several ways, and which one this
//! machine writes is its decision rather than the step's.
//!
//! [`Selected`] carries names and not positions. An operation, the guest
//! registers, the two immediates, the step a transfer names and the guest's
//! own program counter; no byte length, no offset, no host register. What an
//! instruction costs in bytes is not knowable while one step is being looked
//! at, so it is not written down here: [`crate::emit::PolyasmMachine::finish`]
//! walks the whole selection and computes it, and because the length of an
//! instruction is decided by its opcode and its operands alone, a second walk
//! reproduces the first walk's offsets exactly. That is what lets a transfer
//! be resolved without a map buffer beside the emits.

use ::core::num::NonZeroU32;

use ::polyasm_format::{
    access::{AddressFamily, GuardedRegisters, access},
    bank::IntegerFile,
    executable::{
        Opcode, OperandLayout, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
        PACKED_REGISTERS, PACKED_SHIFT_AMOUNT_MASK, TRANSFER_BYTES,
    },
    operands::{self, OpCode},
    register::{Banked, Register},
    spill,
    transfer::trailing_landing_bytes,
};
use ::polytime_core::machine::Emitter;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::Primitive,
};

use crate::{
    Result,
    consts::{SCRATCH, SIGN_EXTENSION_BYTE},
    rows::flattened_rows,
};

/// How many registers one instruction's schema can name.
///
/// Read off `polyasm-format`'s own bank width rather than restated, because
/// the widest register schema in the registry is the format's number and a
/// second spelling of it here would be a second thing to keep in agreement.
/// The format declares it, so it is taken by its name and never rebuilt out
/// of a value that happens to carry the width.
const SCHEMA_SLOTS: usize = ::polyasm_format::bank::SCHEMA_SLOTS;

/// One instruction this machine has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot and never an
/// instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Selected {
    /// The operation this instruction performs.
    pub operation: Opcode,

    /// The guest registers the step's schema named, in schema order.
    ///
    /// As wide as [`SCHEMA_SLOTS`], so a schema naming six is carried whole,
    /// and every slot a schema does not name answers nothing. A number stood
    /// here and left a schema's unnamed slots holding zero, which is the name
    /// of a register: a reader could not tell the register the row named from
    /// the slot the row left alone, and slot zero is `R0`.
    pub registers: [Option<Register>; SCHEMA_SLOTS],

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The invocation-private slot, separate from arithmetic immediates.
    pub spill_slot: Option<spill::Slot>,

    /// The amount a stepped transfer adds to the register it tests.
    ///
    /// Apart from [`Selected::immediate`] because a row carrying one carries
    /// an unsigned comparand beside it and a displacement besides: folding
    /// the three into two fields would make a reader guess which of them a
    /// schema meant. Absent where the row names no step, so a zero step
    /// stays distinguishable from a schema that has none.
    pub step: Option<i32>,

    /// The count a two-halved row names, absent where it names none.
    ///
    /// Carried under the format's own type, which already spells the absence,
    /// so nothing here re-decides what a missing count means.
    pub extent: Option<NonZeroU32>,

    /// The wide immediate a lane order is spelled as.
    ///
    /// Separate from [`Selected::immediate`] and [`Selected::auxiliary`]
    /// because it is wider than both and is carried by three rows only. The
    /// row that names one carries it in its own `mask` field, so
    /// [`crate::emit::PolyasmMachine`] reads it off the instruction it is
    /// handed and writes it here. Zero is a lane order and not an absence
    /// (every output lane takes the first source's first lane), which is why
    /// nothing reads this except a schema that names one.
    pub mask: u128,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection and not a byte offset, because what the
    /// instructions between here and there cost is not known until every one
    /// of them is laid out.
    pub target: Option<u32>,

    /// The image address a relocation resolved, absent where this step names
    /// none.
    ///
    /// Apart from [`Selected::target`], which is a step ordinal this
    /// selection resolves into a distance while it lays the instructions
    /// out. This is a number the linker already settled, so nothing here
    /// resolves it and [`encode`] writes no wire bytes from it: the row that
    /// names one reaches the wire through
    /// [`crate::emit::PolyasmMachine`]'s arena, where the relocation is
    /// recorded beside the instruction. Carried so a selection says what the
    /// row said rather than dropping the operand.
    pub address: Option<u32>,

    pub target_index: u32,

    pub target_offset: u32,

    /// The record a call enters, absent where this step is no call.
    ///
    /// Apart from [`Selected::target`] and never folded into it. A target is
    /// an index among the steps of the record making the transfer, and this
    /// is an ordinal in the whole program's record table: one number written
    /// into the other's field would be resolved as a distance to some step of
    /// this body, and the call would land inside its own caller.
    ///
    /// Nothing here writes it to the wire. A call's destination is a
    /// relocation, and [`crate::image`] resolves it against the record table
    /// the machine kept while it walked; this carries it so a selection says
    /// what the row said rather than dropping the one operand a call has.
    pub entered: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a refusal can name where in the guest's own body it
    /// happened rather than in this machine's numbering.
    pub pc: u32,
}

impl Selected {
    /// Answers the opcode this instruction is selected as.
    #[inline]
    pub const fn opcode(&self) -> Opcode {
        self.operation
    }
}

impl Default for Selected {
    #[inline]
    fn default() -> Self {
        Self {
            operation: Opcode::Nop,
            registers: [None; SCHEMA_SLOTS],
            immediate: 0,
            auxiliary: 0,
            spill_slot: None,
            step: None,
            extent: None,
            mask: 0,
            target: None,
            address: None,
            target_index: 0,
            target_offset: 0,
            entered: None,
            pc: 0,
        }
    }
}

::polyasm_format::opcode_registry!(flattened_rows);

/// Answers how many operand bytes one opcode's schema takes.
///
/// Read from the schema and never from the operands, which is what makes an
/// instruction's length decidable before the operands are encoded and a
/// second walk able to reproduce the first walk's offsets. A schema this
/// machine has no spelling for answers `None`, and the caller refuses.
pub fn operand_bytes(opcode: Opcode) -> Option<usize> {
    Some(match opcode.operand_layout() {
        OperandLayout::None => 0,
        OperandLayout::Site => 0,
        OperandLayout::SyscallId => 1,
        OperandLayout::EpipeRunHost => 4,
        OperandLayout::RuntimeWorkRead => 1,
        OperandLayout::RuntimeWorkAbort => 1,
        OperandLayout::RuntimeWorkWake => 1,
        OperandLayout::RuntimeWorkWakeCurrent => 0,
        OperandLayout::PacketAbsolute => 6,
        OperandLayout::PacketIndirect => 3,
        OperandLayout::PacketRange => 7,
        OperandLayout::PacketBoundary => 2,
        OperandLayout::IntegerSpill => 3,
        OperandLayout::IntegerRestore => 3,
        OperandLayout::Register => 1,
        OperandLayout::PackedU6 => 2,
        OperandLayout::PackedRegisters => 2,
        OperandLayout::RegisterI8 => 2,
        OperandLayout::TwoRegisters => 2,
        OperandLayout::RegisterI16 => 3,
        OperandLayout::ThreeRegisters => 3,
        OperandLayout::ThreeRegistersU8 => 4,
        OperandLayout::ThreeRegistersU128 => {
            3_usize.saturating_add(order_bytes())
        }
        OperandLayout::TwoRegistersI8 => 3,
        OperandLayout::TwoRegistersU8 => 3,
        OperandLayout::AccumulateRegisters => 4,
        OperandLayout::SelectRegisters => 4,
        OperandLayout::WideMultiply => 4,
        OperandLayout::CountedCompare => 4,
        OperandLayout::CountedCopy => 3,
        OperandLayout::CountedFill => 3,
        OperandLayout::RegisterIndirect => 1,
        OperandLayout::Target => 4,
        OperandLayout::Record => 4,
        OperandLayout::U32 => 4,
        OperandLayout::TwoU16 => 4,
        OperandLayout::RegisterI32 => 5,
        OperandLayout::RegisterTarget => 5,
        OperandLayout::RegisterDisplacement => 5,
        OperandLayout::RegisterRelocation => 9,
        OperandLayout::AccumulateU32 => 5,
        OperandLayout::RegisterU32 => 5,
        OperandLayout::AddressGuardedLoad => 5,
        OperandLayout::AddressGuardedStore => 5,
        OperandLayout::AddressOffsetLoad => 6,
        OperandLayout::AddressOffsetStore => 6,
        OperandLayout::AddressIndexedLoad => 8,
        OperandLayout::AddressIndexedStore => 8,
        OperandLayout::AtomicLoad => 6,
        OperandLayout::AtomicStore => 6,
        OperandLayout::Atomic => 7,
        OperandLayout::SixRegisters => 6,
        OperandLayout::TwoRegistersTarget => 6,
        OperandLayout::TwoRegistersU32 => 6,
        OperandLayout::RegisterImmediate8Target => 6,
        OperandLayout::RegisterImmediate32Target => 9,
        OperandLayout::SteppedTarget => 13,
        OperandLayout::RegisterI64 => 9,
        OperandLayout::RegisterF64 => 9,
        OperandLayout::RegisterU128 => {
            1_usize.saturating_add(size_of::<u128>())
        }
        OperandLayout::OneRegisterRecord => {
            1_usize.saturating_add(TRANSFER_BYTES)
        }
        OperandLayout::TwoRegistersRecord => {
            2_usize.saturating_add(TRANSFER_BYTES)
        }
        OperandLayout::ThreeRegistersRecord => {
            3_usize.saturating_add(TRANSFER_BYTES)
        }
        OperandLayout::FourRegistersRecord => {
            4_usize.saturating_add(TRANSFER_BYTES)
        }
        OperandLayout::JumpTable => return None,
    })
}

/// How many bytes one lane order occupies among an instruction's operands.
///
/// Read off the type the format spells the order in rather than written as a
/// figure, so the encoder here and the walk in
/// `polytime-backend-interpret` that reads the same field measure it once.
/// The order is a hundred and twenty-eight bits whatever register the step
/// names, which is why this takes no width.
#[inline]
const fn order_bytes() -> usize {
    size_of::<u128>()
}

/// Answers the word a schema whose operand is one `u32` writes.
///
/// For every opcode but the guarded accesses that word is the step's
/// unsigned immediate and nothing else. A guarded access packs three
/// registers into it beside a sixteen-bit half, and the decode lifts those
/// three into the step's own slots so that everything which walks registers
/// can see them; this is the other end of that lift, and without it a guarded
/// access would be written with its register fields zeroed and would address
/// somewhere nobody named.
///
/// Read from the access family rather than the schema, for the reason the
/// decode reads it there: `RegisterU32` is carried by a guarded float load
/// and by `FConst32` alike, and only one of the two packs registers.
fn word(opcode: Opcode, selected: &Selected) -> Result<u32> {
    let guarded = access(opcode)
        .is_some_and(|shape| matches!(shape.family, AddressFamily::Guarded));
    if !guarded {
        return Ok(selected.auxiliary);
    }
    let Ok(immediate) = u16::try_from(selected.auxiliary) else {
        bail!(
            InvalidInput,
            "{opcode:?} carries sixteen bits beside its registers and is \
             given {}",
            selected.auxiliary
        )
    };
    let (Some(Some(base)), Some(Some(bound)), Some(Some(address))) = (
        selected.registers.get(1).copied(),
        selected.registers.get(2).copied(),
        selected.registers.get(3).copied(),
    ) else {
        bail!(InvalidData, "{opcode:?} names a register a step lacks")
    };
    let named = GuardedRegisters {
        address,
        base,
        bound,
    };
    let Some(word) = named.into_word(immediate) else {
        bail!(
            InvalidInput,
            "{opcode:?} names a register the guarded word cannot hold"
        )
    };
    Ok(word)
}

/// Writes one instruction's operand bytes, and answers how many.
///
/// `distance` is what a transfer reaches, in bytes, relative to the first byte
/// of this instruction; it is `None` where the schema names no transfer. This
/// is where an operand that does not fit its schema is refused, `select` weighs
/// the opcode and this weighs the operands, because only here is it known what
/// the encoding has room for.
pub fn encode(
    selected: &Selected,
    distance: Option<i32>,
    into: &mut [u8; SCRATCH],
) -> Result<usize> {
    let opcode = selected.opcode();
    // Packet rows are reconstructed with their own named operand types and
    // pass through the required emitter dispatcher. The schema encoder below
    // never chooses a packet origin or spells packet operand bytes.
    let packet = match opcode {
        Opcode::PacketDataLoad8Abs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketDataLoad8Abs(operands::PacketDataLoad8Abs {
                answer,
                context,
                displacement,
            }))
        }
        Opcode::PacketDataLoad16BeAbs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketDataLoad16BeAbs(
                operands::PacketDataLoad16BeAbs {
                    answer,
                    context,
                    displacement,
                },
            ))
        }
        Opcode::PacketDataLoad32BeAbs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketDataLoad32BeAbs(
                operands::PacketDataLoad32BeAbs {
                    answer,
                    context,
                    displacement,
                },
            ))
        }
        Opcode::PacketDataLoad8Ind => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketDataLoad8Ind(operands::PacketDataLoad8Ind {
                answer,
                context,
                offset,
            }))
        }
        Opcode::PacketDataLoad16BeInd => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketDataLoad16BeInd(
                operands::PacketDataLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ))
        }
        Opcode::PacketDataLoad32BeInd => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketDataLoad32BeInd(
                operands::PacketDataLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ))
        }
        Opcode::PacketMacLoad8Abs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketMacLoad8Abs(operands::PacketMacLoad8Abs {
                answer,
                context,
                displacement,
            }))
        }
        Opcode::PacketMacLoad16BeAbs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketMacLoad16BeAbs(
                operands::PacketMacLoad16BeAbs {
                    answer,
                    context,
                    displacement,
                },
            ))
        }
        Opcode::PacketMacLoad32BeAbs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketMacLoad32BeAbs(
                operands::PacketMacLoad32BeAbs {
                    answer,
                    context,
                    displacement,
                },
            ))
        }
        Opcode::PacketMacLoad8Ind => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketMacLoad8Ind(operands::PacketMacLoad8Ind {
                answer,
                context,
                offset,
            }))
        }
        Opcode::PacketMacLoad16BeInd => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketMacLoad16BeInd(
                operands::PacketMacLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ))
        }
        Opcode::PacketMacLoad32BeInd => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketMacLoad32BeInd(
                operands::PacketMacLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ))
        }
        Opcode::PacketNetworkLoad8Abs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketNetworkLoad8Abs(
                operands::PacketNetworkLoad8Abs {
                    answer,
                    context,
                    displacement,
                },
            ))
        }
        Opcode::PacketNetworkLoad16BeAbs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketNetworkLoad16BeAbs(
                operands::PacketNetworkLoad16BeAbs {
                    answer,
                    context,
                    displacement,
                },
            ))
        }
        Opcode::PacketNetworkLoad32BeAbs => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let displacement =
                i32::try_from(selected.immediate).map_err(|_| {
                    error!(
                        InvalidInput,
                        "{opcode:?} displacement exceeds signed 32 bits"
                    )
                })?;
            Some(OpCode::PacketNetworkLoad32BeAbs(
                operands::PacketNetworkLoad32BeAbs {
                    answer,
                    context,
                    displacement,
                },
            ))
        }
        Opcode::PacketNetworkLoad8Ind => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketNetworkLoad8Ind(
                operands::PacketNetworkLoad8Ind {
                    answer,
                    context,
                    offset,
                },
            ))
        }
        Opcode::PacketNetworkLoad16BeInd => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketNetworkLoad16BeInd(
                operands::PacketNetworkLoad16BeInd {
                    answer,
                    context,
                    offset,
                },
            ))
        }
        Opcode::PacketNetworkLoad32BeInd => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            let offset = Banked {
                register: selected.registers[2].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no offset register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketNetworkLoad32BeInd(
                operands::PacketNetworkLoad32BeInd {
                    answer,
                    context,
                    offset,
                },
            ))
        }
        Opcode::PacketDataStart => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketDataStart(operands::PacketDataStart {
                answer,
                context,
            }))
        }
        Opcode::PacketDataEnd => {
            let answer = Banked {
                register: selected.registers[0].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no answer register")
                })?,
                file: IntegerFile,
            };
            let context = Banked {
                register: selected.registers[1].ok_or_else(|| {
                    error!(InvalidInput, "{opcode:?} has no context register")
                })?,
                file: IntegerFile,
            };
            Some(OpCode::PacketDataEnd(operands::PacketDataEnd {
                answer,
                context,
            }))
        }
        _ => None,
    };
    if let Some(packet) = packet {
        if distance.is_some() {
            bail!(InvalidInput, "a packet row carries no transfer distance")
        }
        let mut machine =
            crate::emit::PolyasmMachine::<32, SCRATCH, 1>::default();
        Emitter::open(&mut machine, 0)?;
        Emitter::emit(&mut machine, &packet)?;
        Emitter::close(&mut machine)?;
        let bytes = machine.bytes();
        let length = bytes.len();
        into.get_mut(..length)
            .ok_or_else(|| {
                error!(OutOfMemory, "packet operands exceed the output buffer")
            })?
            .copy_from_slice(bytes);
        return Ok(length);
    }
    let Some(length) = operand_bytes(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} carries a {:?} operand, which this machine does not \
             spell yet",
            opcode.operand_layout()
        )
    };
    let registers = selected.registers;
    let mut at = 0_usize;
    match opcode.operand_layout() {
        OperandLayout::None | OperandLayout::Site | OperandLayout::Target => {}
        OperandLayout::IntegerSpill => {
            let value = registers[0].ok_or_else(|| {
                error!(InvalidData, "XSpill64 has no value register")
            })?;
            let slot = selected.spill_slot.ok_or_else(|| {
                error!(InvalidData, "XSpill64 has no private slot")
            })?;
            let [low, high] = slot.index.to_le_bytes();
            into[..3].copy_from_slice(&[value.number(), low, high]);
            at = 3;
        }
        OperandLayout::IntegerRestore => {
            let answer = registers[0].ok_or_else(|| {
                error!(InvalidData, "XRestore64 has no answer register")
            })?;
            let slot = selected.spill_slot.ok_or_else(|| {
                error!(InvalidData, "XRestore64 has no private slot")
            })?;
            let [low, high] = slot.index.to_le_bytes();
            into[..3].copy_from_slice(&[answer.number(), low, high]);
            at = 3;
        }
        OperandLayout::SyscallId => {
            let Some(narrow) =
                u8::try_from_usize(selected.auxiliary.to_usize_or_max())
            else {
                bail!(
                    InvalidInput,
                    "{opcode:?} spells one byte and is given {}",
                    selected.auxiliary
                )
            };
            byte(narrow, &mut at, into)?;
        }
        OperandLayout::EpipeRunHost => {
            let (
                Some(Some(answer)),
                Some(Some(return_slot)),
                Some(Some(command_pointer)),
                Some(Some(command_length)),
            ) = (
                registers.first(),
                registers.get(1),
                registers.get(2),
                registers.get(3),
            )
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(answer.number(), &mut at, into)?;
            byte(return_slot.number(), &mut at, into)?;
            byte(command_pointer.number(), &mut at, into)?;
            byte(command_length.number(), &mut at, into)?;
        }
        OperandLayout::RuntimeWorkRead => {
            let Some(Some(answer)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(answer.number(), &mut at, into)?;
        }
        OperandLayout::RuntimeWorkAbort => {
            let Some(Some(target)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(target.number(), &mut at, into)?;
        }
        OperandLayout::RuntimeWorkWake => {
            let Some(Some(target)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(target.number(), &mut at, into)?;
        }
        OperandLayout::RuntimeWorkWakeCurrent => {}
        OperandLayout::Register
        | OperandLayout::TwoRegisters
        | OperandLayout::ThreeRegisters
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCompare
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::RegisterIndirect
        | OperandLayout::SixRegisters
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord => {
            let named = match trailing_landing_bytes(opcode) {
                Some(landing) => length.saturating_sub(landing),
                None => length,
            };
            for index in 0..named {
                let Some(Some(register)) = registers.get(index) else {
                    bail!(
                        InvalidData,
                        "{opcode:?} names register {index}, and a step \
                         carries fewer"
                    )
                };
                byte(register.number(), &mut at, into)?;
            }
        }
        OperandLayout::ThreeRegistersU128 => {
            let named = length.saturating_sub(order_bytes());
            for index in 0..named {
                let Some(Some(register)) = registers.get(index) else {
                    bail!(
                        InvalidData,
                        "{opcode:?} names register {index}, and a step \
                         carries fewer"
                    )
                };
                byte(register.number(), &mut at, into)?;
            }
            for value in selected.mask.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::AtomicLoad => {
            let displacement = displacement_of(opcode, selected)?;
            let (Some(Some(value)), Some(Some(base))) =
                (registers.first(), registers.get(1))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(value.number(), &mut at, into)?;
            byte(base.number(), &mut at, into)?;
            for spelled in displacement.to_le_bytes() {
                byte(spelled, &mut at, into)?;
            }
        }
        OperandLayout::AtomicStore => {
            let displacement = displacement_of(opcode, selected)?;
            let (Some(Some(base)), Some(Some(value))) =
                (registers.get(1), registers.get(2))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(base.number(), &mut at, into)?;
            for spelled in displacement.to_le_bytes() {
                byte(spelled, &mut at, into)?;
            }
            byte(value.number(), &mut at, into)?;
        }
        OperandLayout::Atomic => {
            let displacement = displacement_of(opcode, selected)?;
            let (
                Some(Some(into_register)),
                Some(Some(base)),
                Some(Some(value)),
            ) = (registers.first(), registers.get(1), registers.get(2))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(into_register.number(), &mut at, into)?;
            byte(base.number(), &mut at, into)?;
            for spelled in displacement.to_le_bytes() {
                byte(spelled, &mut at, into)?;
            }
            byte(value.number(), &mut at, into)?;
        }
        OperandLayout::AddressGuardedLoad => {
            let Some(Some(register)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(register.number(), &mut at, into)?;
            for value in word(opcode, selected)?.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::AddressGuardedStore => {
            let Some(Some(register)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            for value in word(opcode, selected)?.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
            byte(register.number(), &mut at, into)?;
        }
        OperandLayout::PackedU6 => {
            let (Some(Some(first)), Some(Some(second))) =
                (registers.first(), registers.get(1))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            let Some(by) =
                u16::try_from_usize(selected.auxiliary.to_usize_or_max())
            else {
                bail!(
                    InvalidInput,
                    "{opcode:?} shifts by {}, which its field cannot hold",
                    selected.auxiliary
                )
            };
            if u16::from(first.number()) > PACKED_REGISTER_MASK
                || u16::from(second.number()) > PACKED_REGISTER_MASK
            {
                bail!(
                    InvalidInput,
                    "{opcode:?} packs a register wider than its field"
                )
            }
            if by > PACKED_SHIFT_AMOUNT_MASK {
                bail!(
                    InvalidInput,
                    "{opcode:?} shifts by {by}, which its field cannot hold"
                )
            }
            let bits = u16::from(first.number())
                | (u16::from(second.number()) << PACKED_REGISTER_BITS)
                | (by << (2 * PACKED_REGISTER_BITS));
            for value in bits.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::PackedRegisters => {
            let mut bits = 0_u16;
            for index in 0..PACKED_REGISTERS {
                let Some(Some(register)) = registers.get(index) else {
                    bail!(InvalidData, "{opcode:?} names too many registers")
                };
                if u16::from(register.number()) > PACKED_REGISTER_MASK {
                    bail!(
                        InvalidInput,
                        "{opcode:?} packs register {register:?}, which is \
                         wider than the field"
                    )
                }
                let shift = PACKED_REGISTER_BITS
                    .saturating_mul(u16::try_from_usize(index).unwrap_or(0));
                bits |= u16::from(register.number()) << shift;
            }
            for value in bits.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => {
            let Some(Some(register)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(register.number(), &mut at, into)?;
            let carried = length.saturating_sub(size_of::<u8>());
            let width = match trailing_landing_bytes(opcode) {
                Some(landing) => carried.saturating_sub(landing),
                None => carried,
            };
            immediate(opcode, selected.immediate, width, &mut at, into)?;
        }
        OperandLayout::TwoRegistersI8 | OperandLayout::TwoRegistersU8 => {
            for index in 0..2 {
                let Some(Some(register)) = registers.get(index) else {
                    bail!(InvalidData, "{opcode:?} names too many registers")
                };
                byte(register.number(), &mut at, into)?;
            }
            let value = match opcode.operand_layout() {
                OperandLayout::TwoRegistersU8 => i64::from(selected.auxiliary),
                _ => selected.immediate,
            };
            immediate(opcode, value, 1, &mut at, into)?;
        }
        OperandLayout::SteppedTarget => {
            let Some(Some(register)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            let Some(by) = selected.step else {
                bail!(InvalidData, "{opcode:?} names a step a selection lacks")
            };
            byte(register.number(), &mut at, into)?;
            for value in by.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
            for value in selected.auxiliary.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::TwoRegistersU32 => {
            for index in 0..2 {
                let Some(Some(register)) = registers.get(index) else {
                    bail!(InvalidData, "{opcode:?} names too many registers")
                };
                byte(register.number(), &mut at, into)?;
            }
            for value in selected.auxiliary.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::U32 => {
            for value in selected.auxiliary.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::RegisterU32 => {
            let Some(Some(register)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(register.number(), &mut at, into)?;
            for value in word(opcode, selected)?.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::RegisterRelocation => {
            let Some(Some(register)) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(register.number(), &mut at, into)?;
            for value in selected.target_index.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
            for value in selected.target_offset.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::AddressOffsetLoad => {
            let displacement = displacement_of(opcode, selected)?;
            let (Some(Some(first)), Some(Some(second))) =
                (registers.first(), registers.get(1))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(first.number(), &mut at, into)?;
            byte(second.number(), &mut at, into)?;
            for value in displacement.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::AddressOffsetStore => {
            let displacement = displacement_of(opcode, selected)?;
            let (Some(Some(first)), Some(Some(second))) =
                (registers.first(), registers.get(1))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(second.number(), &mut at, into)?;
            for value in displacement.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
            byte(first.number(), &mut at, into)?;
        }
        OperandLayout::AddressIndexedLoad => {
            let displacement = displacement_of(opcode, selected)?;
            let Some(scale) =
                u8::try_from_usize(selected.auxiliary.to_usize_or_max())
            else {
                bail!(
                    InvalidInput,
                    "{opcode:?} scales by one byte and is given {}",
                    selected.auxiliary
                )
            };
            let (Some(Some(value)), Some(Some(base)), Some(Some(index))) =
                (registers.first(), registers.get(1), registers.get(2))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(value.number(), &mut at, into)?;
            byte(base.number(), &mut at, into)?;
            byte(index.number(), &mut at, into)?;
            byte(scale, &mut at, into)?;
            for byte_of in displacement.to_le_bytes() {
                byte(byte_of, &mut at, into)?;
            }
        }
        OperandLayout::AddressIndexedStore => {
            let displacement = displacement_of(opcode, selected)?;
            let Some(scale) =
                u8::try_from_usize(selected.auxiliary.to_usize_or_max())
            else {
                bail!(
                    InvalidInput,
                    "{opcode:?} scales by one byte and is given {}",
                    selected.auxiliary
                )
            };
            let (Some(Some(value)), Some(Some(base)), Some(Some(index))) =
                (registers.first(), registers.get(1), registers.get(2))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            byte(base.number(), &mut at, into)?;
            byte(index.number(), &mut at, into)?;
            byte(scale, &mut at, into)?;
            for byte_of in displacement.to_le_bytes() {
                byte(byte_of, &mut at, into)?;
            }
            byte(value.number(), &mut at, into)?;
        }
        layout => bail!(
            Unsupported,
            "{opcode:?} carries a {layout:?} operand, which this machine does \
             not spell yet"
        ),
    }
    if let Some(distance) = distance {
        for value in distance.to_le_bytes() {
            byte(value, &mut at, into)?;
        }
    }
    if at != length {
        bail!(
            InvalidData,
            "{opcode:?} spelled {at} operand bytes where its schema takes \
             {length}"
        )
    }
    Ok(length)
}

/// Reads the four-byte displacement a step carries beside its registers.
///
/// Reading a value and not choosing a role: every schema that names a
/// displacement names the same one, and the schemas differ in where the
/// registers sit around it rather than in what this answers.
fn displacement_of(opcode: Opcode, selected: &Selected) -> Result<i32> {
    let Ok(displacement) = i32::try_from(selected.immediate) else {
        bail!(
            InvalidInput,
            "{opcode:?} displaces by four bytes and is given {}",
            selected.immediate
        )
    };
    Ok(displacement)
}

/// Writes one operand byte and advances the cursor.
///
/// A function and not a closure, because the immediate writer below needs the
/// same cursor and a closure holding it would own it for the whole encoding.
fn byte(value: u8, at: &mut usize, into: &mut [u8; SCRATCH]) -> Result<()> {
    let Some(slot) = into.get_mut(*at) else {
        bail!(OutOfMemory, "an instruction spells more operands than fit")
    };
    *slot = value;
    *at = at.saturating_add(1);
    Ok(())
}

/// Writes one immediate of `width` bytes, refusing a value that does not fit.
fn immediate(
    opcode: Opcode,
    value: i64,
    width: usize,
    at: &mut usize,
    into: &mut [u8; SCRATCH],
) -> Result<()> {
    let bytes = value.to_le_bytes();
    let Some(carried) = bytes.get(..width) else {
        bail!(
            InvalidData,
            "{opcode:?} spells an immediate wider than eight"
        )
    };
    let Some(sign) = bytes.get(width..) else {
        bail!(
            InvalidData,
            "{opcode:?} spells an immediate wider than eight"
        )
    };
    let extended = if value < 0 { SIGN_EXTENSION_BYTE } else { 0 };
    if sign.iter().any(|byte| *byte != extended) {
        bail!(
            InvalidInput,
            "{opcode:?} spells {width} immediate bytes and is given {value}"
        )
    }
    let end = at.saturating_add(width);
    let Some(room) = into.get_mut(*at..end) else {
        bail!(OutOfMemory, "{opcode:?} spells more operands than fit")
    };
    room.copy_from_slice(carried);
    *at = end;
    Ok(())
}
