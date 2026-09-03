//! What one PolyASM step is selected as, and how a selection becomes bytes.
//!
//! This machine's target is PolyASM itself, so the selection is nearly the
//! identity: a step arrives, an instruction of the same operation leaves. It is
//! not quite the identity, and the difference is the point of the method being
//! called `select`, a constant can be spelled several ways, and which one this
//! machine writes is its decision rather than the step's.
//!
//! [`Selected`] carries names and not positions. An operation tag, the guest
//! registers, the two immediates, the step a transfer names and the guest's
//! own program counter; no byte length, no offset, no host register. What an
//! instruction costs in bytes is not knowable while one step is being looked
//! at, so it is not written down here: [`crate::emit::PolyasmMachine::finish`]
//! walks the whole selection and computes it, and because the length of an
//! instruction is decided by its opcode and its operands alone, a second walk
//! reproduces the first walk's offsets exactly. That is what lets a transfer
//! be resolved without a map buffer beside the emits.

use ::polyasm_format::{
    access::{AddressFamily, Direction, GuardedRegisters, access},
    executable::{
        Opcode, OperandLayout, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
        PACKED_REGISTERS, TRANSFER_BYTES,
    },
    ir::STEP_REGISTERS,
    register::Register,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    Result,
    consts::{SCRATCH, SIGN_EXTENSION_BYTE},
};

/// One instruction this machine has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot and never an
/// instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Selected {
    /// The operation this instruction performs, as the opcode tag it came
    /// from.
    ///
    /// The tag and not a decoded enum, so this crate never owns a second
    /// spelling of the instruction set: an opcode added to `polyasm-format`
    /// needs no change here.
    pub operation: u32,

    /// The guest registers the step's schema named, in schema order.
    ///
    /// As wide as [`STEP_REGISTERS`], so a schema naming six is carried
    /// whole. A schema naming fewer leaves the rest zero, and the opcode's
    /// own layout says how many are live.
    pub registers: [u8; STEP_REGISTERS],

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The wide immediate a lane order is spelled as.
    ///
    /// Separate from [`Selected::immediate`] and [`Selected::auxiliary`]
    /// because it is wider than both and is carried by three rows only. A
    /// [`Step`] does not hold one at all: the format keeps the wide half out
    /// of the step and answers it through [`::polyasm_format::ir::Program`],
    /// so [`crate::emit::PolyasmMachine`] reads it there while it walks a
    /// record and writes it here. Zero is a lane order and not an absence
    /// (every output lane takes the first source's first lane), which is why
    /// nothing reads this except a schema that names one.
    ///
    /// [`Step`]: ::polyasm_format::ir::Step
    pub mask: u128,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection and not a byte offset, because what the
    /// instructions between here and there cost is not known until every one
    /// of them is laid out.
    pub target: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a refusal can name where in the guest's own body it
    /// happened rather than in this machine's numbering.
    pub pc: u32,
}

impl Selected {
    /// Answers the opcode this instruction is selected as.
    ///
    /// A `Result` and not an `Option`, because a tag that names no opcode is
    /// a selection this machine cannot have made and the caller has to hear
    /// which one it is.
    #[inline]
    pub fn opcode(&self) -> Result<Opcode> {
        let Some(tag) = u16::try_from_usize(self.operation.to_usize()) else {
            bail!(
                InvalidData,
                "{} is wider than a PolyASM opcode tag",
                self.operation
            )
        };
        let Some(opcode) = Opcode::from_tag(tag) else {
            bail!(InvalidData, "{tag} names no PolyASM opcode")
        };
        Ok(opcode)
    }
}

/// Answers how many operand bytes one opcode's schema takes.
///
/// Read from the schema and never from the operands, which is what makes an
/// instruction's length decidable before the operands are encoded and a
/// second walk able to reproduce the first walk's offsets. A schema this
/// machine has no spelling for answers `None`, and the caller refuses.
pub fn operand_bytes(opcode: Opcode) -> Option<usize> {
    Some(match opcode.operand_layout() {
        OperandLayout::None => 0,
        OperandLayout::Byte => 1,
        OperandLayout::Register => 1,
        OperandLayout::PackedRegisters => 2,
        OperandLayout::RegisterI8 => 2,
        OperandLayout::TwoRegisters => 2,
        OperandLayout::RegisterI16 => 3,
        OperandLayout::ThreeRegisters => 3,
        OperandLayout::ThreeRegistersU128 => {
            3_usize.saturating_add(order_bytes())
        }
        OperandLayout::TwoRegistersI8 => 3,
        OperandLayout::TwoRegistersU8 => 3,
        OperandLayout::FourRegisters => 4,
        OperandLayout::Target => 4,
        OperandLayout::U32 => 4,
        OperandLayout::RegisterI32 => 5,
        OperandLayout::RegisterTarget => 5,
        OperandLayout::RegisterU32 => 5,
        OperandLayout::U32Register => 5,
        OperandLayout::AddressOffset => 6,
        OperandLayout::SixRegisters => 6,
        OperandLayout::TwoRegistersTarget => 6,
        OperandLayout::TwoRegistersU32 => 6,
        OperandLayout::RegisterImmediate8Target => 6,
        OperandLayout::RegisterImmediate32Target => 9,
        OperandLayout::RegisterI64 => 9,
        OperandLayout::RegistersTarget(registers) => {
            registers.to_usize().saturating_add(TRANSFER_BYTES)
        }
        _ => return None,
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
    let (Some(base), Some(bound), Some(address)) = (
        selected.registers.get(1).copied(),
        selected.registers.get(2).copied(),
        selected.registers.get(3).copied(),
    ) else {
        bail!(InvalidData, "{opcode:?} names a register a step lacks")
    };
    let named = GuardedRegisters {
        address: Register::new(address),
        base: Register::new(base),
        bound: Register::new(bound),
    };
    let Some(word) = named.into_word(immediate) else {
        bail!(
            InvalidInput,
            "{opcode:?} names a register the guarded word cannot hold"
        )
    };
    Ok(word)
}

/// Whether one displaced access reads memory rather than writing it.
///
/// The two spell their operands in different orders (a load names its
/// destination first, a store names it last), so the encoder has to know which
/// it is holding. Asked of `polyasm-format`, which owns the registry, rather
/// than answered from a table this crate would have to keep agreeing with it.
fn loads(opcode: Opcode) -> bool {
    access(opcode)
        .is_some_and(|access| matches!(access.direction, Direction::Read))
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
    let opcode = selected.opcode()?;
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
        OperandLayout::None | OperandLayout::Target => {}
        OperandLayout::Byte => {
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
        OperandLayout::Register
        | OperandLayout::TwoRegisters
        | OperandLayout::ThreeRegisters
        | OperandLayout::FourRegisters
        | OperandLayout::SixRegisters
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegistersTarget(_) => {
            let named = length.saturating_sub(match opcode.operand_layout() {
                OperandLayout::RegisterTarget
                | OperandLayout::TwoRegistersTarget
                | OperandLayout::RegistersTarget(_) => TRANSFER_BYTES,
                _ => 0,
            });
            for index in 0..named {
                let Some(register) = registers.get(index) else {
                    bail!(
                        InvalidData,
                        "{opcode:?} names register {index}, and a step \
                         carries fewer"
                    )
                };
                byte(*register, &mut at, into)?;
            }
        }
        OperandLayout::ThreeRegistersU128 => {
            let named = length.saturating_sub(order_bytes());
            for index in 0..named {
                let Some(register) = registers.get(index) else {
                    bail!(
                        InvalidData,
                        "{opcode:?} names register {index}, and a step \
                         carries fewer"
                    )
                };
                byte(*register, &mut at, into)?;
            }
            for value in selected.mask.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::PackedRegisters => {
            let mut bits = 0_u16;
            for index in 0..PACKED_REGISTERS {
                let Some(register) = registers.get(index) else {
                    bail!(InvalidData, "{opcode:?} names too many registers")
                };
                if u16::from(*register) > PACKED_REGISTER_MASK {
                    bail!(
                        InvalidInput,
                        "{opcode:?} packs register {register}, which is wider \
                         than the field"
                    )
                }
                let shift = PACKED_REGISTER_BITS
                    .saturating_mul(u16::try_from_usize(index).unwrap_or(0));
                bits |= u16::from(*register) << shift;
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
            let Some(register) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(*register, &mut at, into)?;
            let width = length.saturating_sub(1).saturating_sub(
                match opcode.operand_layout() {
                    OperandLayout::RegisterImmediate8Target
                    | OperandLayout::RegisterImmediate32Target => {
                        TRANSFER_BYTES
                    }
                    _ => 0,
                },
            );
            immediate(opcode, selected.immediate, width, &mut at, into)?;
        }
        OperandLayout::TwoRegistersI8 | OperandLayout::TwoRegistersU8 => {
            for index in 0..2 {
                let Some(register) = registers.get(index) else {
                    bail!(InvalidData, "{opcode:?} names too many registers")
                };
                byte(*register, &mut at, into)?;
            }
            let value = match opcode.operand_layout() {
                OperandLayout::TwoRegistersU8 => i64::from(selected.auxiliary),
                _ => selected.immediate,
            };
            immediate(opcode, value, 1, &mut at, into)?;
        }
        OperandLayout::TwoRegistersU32 => {
            for index in 0..2 {
                let Some(register) = registers.get(index) else {
                    bail!(InvalidData, "{opcode:?} names too many registers")
                };
                byte(*register, &mut at, into)?;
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
            let Some(register) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(*register, &mut at, into)?;
            for value in word(opcode, selected)?.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
        }
        OperandLayout::U32Register => {
            for value in word(opcode, selected)?.to_le_bytes() {
                byte(value, &mut at, into)?;
            }
            let Some(register) = registers.first() else {
                bail!(InvalidData, "{opcode:?} names a register a step lacks")
            };
            byte(*register, &mut at, into)?;
        }
        OperandLayout::AddressOffset => {
            let Some(displacement) = i32::try_from(selected.immediate).ok()
            else {
                bail!(
                    InvalidInput,
                    "{opcode:?} displaces by four bytes and is given {}",
                    selected.immediate
                )
            };
            let (Some(first), Some(second)) =
                (registers.first(), registers.get(1))
            else {
                bail!(InvalidData, "{opcode:?} names registers a step lacks")
            };
            if loads(opcode) {
                byte(*first, &mut at, into)?;
                byte(*second, &mut at, into)?;
                for value in displacement.to_le_bytes() {
                    byte(value, &mut at, into)?;
                }
            } else {
                byte(*second, &mut at, into)?;
                for value in displacement.to_le_bytes() {
                    byte(value, &mut at, into)?;
                }
                byte(*first, &mut at, into)?;
            }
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
