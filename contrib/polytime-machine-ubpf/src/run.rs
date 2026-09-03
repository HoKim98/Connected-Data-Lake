//! Reading one eBPF instruction word back out of its fields, and doing what
//! it says.
//!
//! This module is the whole of the userspace runtime's arithmetic and the
//! whole of its decoding, and it is deliberately separate from the machine
//! that drives it: nothing here reads a register file, a memory or a policy,
//! so every answer is a function of the word alone and can be checked as
//! one.
//!
//! Nothing here is written from a specification restated in this crate. The
//! encodings come from [`::polytime_machine_ebpf::consts`], because the words
//! this runtime reads are the words that crate writes, and a runtime that
//! carried its own copy of them would be a second specification waiting to
//! disagree with the first.

use ::polytime_core::Result;
use ::polytime_machine_ebpf::{
    Insn,
    consts::{
        ALU32, ALU64, ATOMIC_CMPXCHG, ATOMIC_FETCH, ATOMIC_XCHG, CALL_PSEUDO,
        JMP, JMP32, LD, LDX, MODE_ATOMIC, MODE_IMM, MODE_MEM, MODE_MEMSX,
        OP_ADD, OP_AND,
        OP_ARSH, OP_CALL, OP_DIV, OP_END, OP_EXIT, OP_JA, OP_JEQ, OP_JGE,
        OP_JGT, OP_JLE, OP_JLT, OP_JNE, OP_JSET, OP_JSGE, OP_JSGT, OP_JSLE,
        OP_JSLT, OP_LSH, OP_MOD, OP_MOV, OP_MUL, OP_NEG, OP_OR, OP_RSH, OP_SUB,
        OP_XOR, SIGNED, SIZE_B, SIZE_DW, SIZE_H, SIZE_W, SOURCE_REGISTER, ST,
        STX,
    },
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{SignedPrimitive, UnsignedPrimitive},
};

use crate::consts::{
    CLASS, DOUBLE_WORD_BITS, HALF_WORD_BITS, MODE, OPERATION, SIZE, SOURCE,
    WORD_BITS,
};

/// What one instruction word asks the runtime to do.
///
/// Named rather than left as an opcode byte, so the fetch-execute loop reads
/// a decision this module makes instead of masking the same byte four
/// times over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// A read-modify-write of `width` bytes of memory.
    ///
    /// A variant carrying no width, and nothing else about the word either,
    /// is one the runtime meets and refuses, which leaves the atomic family
    /// the one thing the emitter beside it writes and nothing runs. What that
    /// costs is written on [`Shape::Atomic::width`].
    Atomic {
        /// How many bytes the read-modify-write touches.
        ///
        /// Four or eight, and read off the word's own size field like every
        /// other access. It is spelled out because the emitter wrote
        /// `BPF_DW` into the size field of every atomic it emitted whatever
        /// width the guest named, and nothing here could disagree with it
        /// while nothing here ran one.
        width: u32,
    },

    /// A call of another record in the same program.
    Call,

    /// The upper half of a wide constant, which carries nothing of its own.
    Continuation,

    /// A read of memory of `width` bytes into the destination register.
    Load {
        /// Whether the bytes read fill the register by their own top bit.
        ///
        /// The addressing mode's, and not the size field's. eBPF spells one
        /// load two ways: `BPF_MEM` widens by zero and `BPF_MEMSX` widens by
        /// the value's own sign, and the two form the same address out of the
        /// same operands, so nothing but this tells them apart.
        ///
        /// It is carried here because a width alone cannot say it. A variant
        /// holding a width and nothing else refuses all three `ldsx` words
        /// for that reason alone: a runtime reading only the width widens
        /// every narrow load by zero and answers the wrong number for half of
        /// a program the instruction set allows, which is worse than refusing
        /// it.
        signed: bool,

        /// How many bytes the access moves.
        width: u32,
    },

    /// A call of the host by the helper number in the immediate.
    HostCall,

    /// An answer, and the end of this frame.
    Leave,

    /// An arithmetic or logical step.
    Operate {
        /// The operation, in the high nibble the word carried it in.
        operation: u8,
        /// Whether the right operand is a second register.
        register: bool,
        /// Whether the step is the signed one of its pair.
        signed: bool,
        /// Whether the step reads and writes the whole register.
        wide: bool,
    },

    /// A write of `width` bytes of the source register into memory.
    Store {
        /// How many bytes the access moves.
        width: u32,
    },

    /// A write of `width` bytes of the word's own immediate into memory.
    ///
    /// The one memory class the emitter beside this runtime writes no word
    /// of, because PolyASM's stores name a register. It is read here anyway:
    /// a program handed to this runtime does not have to have come from that
    /// emitter, and a store of a constant is an instruction the set holds, so
    /// refusing it would stop a program every other eBPF runs.
    StoreImmediate {
        /// How many bytes the access moves.
        width: u32,
    },

    /// A byte-order conversion of the low `bits` of a register.
    Swap {
        /// How many bits are converted.
        bits: u32,
        /// Whether the answer is big-endian rather than little-endian.
        big: bool,
    },

    /// A transfer, taken when the comparison holds.
    Transfer {
        /// The comparison, in the high nibble the word carried it in.
        operation: u8,
        /// Whether the right operand is a second register.
        register: bool,
        /// Whether the comparison reads the whole register.
        wide: bool,
    },

    /// A load of the whole constant this word and the next one carry.
    Wide,
}

/// Answers what one instruction word asks for.
///
/// Every refusal here is a word this runtime is handed and cannot run, which
/// for a program this tree emitted means the emitter and the runtime have
/// drifted, so it is refused loudly rather than skipped.
pub fn shape(insn: Insn) -> Result<Shape> {
    let class = insn.opcode & CLASS;
    let operation = insn.opcode & OPERATION;
    let register = insn.opcode & SOURCE == SOURCE_REGISTER;
    let wide = class == ALU64 || class == JMP;
    let size = insn.opcode & SIZE;
    let answer = match class {
        LD if insn.opcode & MODE == MODE_IMM && size == SIZE_DW => Shape::Wide,
        LD if insn.opcode & MODE == MODE_IMM && size == SIZE_W => {
            Shape::Continuation
        }
        LDX if insn.opcode & MODE == MODE_MEM => Shape::Load {
            signed: false,
            width: width(size)?,
        },
        LDX if insn.opcode & MODE == MODE_MEMSX && size == SIZE_DW => bail!(
            InvalidData,
            "eBPF widens one, two or four bytes by their own top bit, and \
             {:#04x} names eight, which fill the register and leave nothing \
             above them",
            insn.opcode
        ),
        LDX if insn.opcode & MODE == MODE_MEMSX => Shape::Load {
            signed: true,
            width: width(size)?,
        },
        ST if insn.opcode & MODE == MODE_MEM => Shape::StoreImmediate {
            width: width(size)?,
        },
        STX if insn.opcode & MODE == MODE_ATOMIC => {
            if !matches!(size, SIZE_W | SIZE_DW) {
                bail!(
                    InvalidData,
                    "eBPF reads and writes four or eight bytes indivisibly, \
                     and this word names {} of them",
                    width(size)?
                )
            }
            Shape::Atomic {
                width: width(size)?,
            }
        }
        STX if insn.opcode & MODE == MODE_MEM => Shape::Store {
            width: width(size)?,
        },
        ALU32 if operation == OP_END => Shape::Swap {
            bits: insn.immediate.to_unsigned(),
            big: register,
        },
        ALU64 if operation == OP_END && !register => Shape::Swap {
            bits: insn.immediate.to_unsigned(),
            big: false,
        },
        ALU32 | ALU64 if operation == OP_NEG && register => bail!(
            InvalidData,
            "eBPF negates one register in place and reads no second one, so \
             {:#04x} names a source it has no operand for",
            insn.opcode
        ),
        ALU32 | ALU64 => Shape::Operate {
            operation,
            register,
            signed: insn.offset == SIGNED,
            wide,
        },
        JMP32 if matches!(operation, OP_CALL | OP_EXIT) => bail!(
            InvalidData,
            "eBPF enters and leaves a body with a whole word, and {:#04x} \
             names the narrow comparison class for it",
            insn.opcode
        ),
        JMP | JMP32 if matches!(operation, OP_JA | OP_EXIT) && register => {
            bail!(
                InvalidData,
                "{:#04x} names a source register, and eBPF reads none in a \
                 transfer that always holds or in an answer",
                insn.opcode
            )
        }
        JMP | JMP32 => match operation {
            OP_EXIT => Shape::Leave,
            OP_CALL if insn.source() == CALL_PSEUDO => Shape::Call,
            OP_CALL => Shape::HostCall,
            _ => Shape::Transfer {
                operation,
                register,
                wide,
            },
        },
        _ => bail!(
            InvalidData,
            "no eBPF instruction is spelled {:#04x}",
            insn.opcode
        ),
    };
    Ok(answer)
}

/// Answers what one arithmetic step leaves in its destination.
///
/// A thirty-two-bit step answers into the whole register with its upper half
/// cleared, which is the eBPF rule and not a narrowing: it is why the
/// thirty-two-bit class is the right spelling for a PolyASM thirty-two-bit
/// family rather than merely a cheaper one.
///
/// Division by zero answers zero and a remainder by zero answers the
/// dividend, which is what the kernel's own interpreter does. A runtime that
/// refused instead would refuse a program the kernel runs, and the two
/// machines are here to be the same machine.
pub fn operate(
    operation: u8,
    wide: bool,
    signed: bool,
    left: u64,
    right: u64,
) -> Result<u64> {
    let bits = if wide { u64::BITS } else { u32::BITS };
    let (left, right) = (narrow(left, bits), narrow(right, bits));
    let mask = u64::from(bits - 1);
    let answer = match operation {
        OP_ADD => left.wrapping_add(right),
        OP_AND => left & right,
        OP_ARSH => (extend(left, bits) >> (right & mask)).to_unsigned(),
        OP_DIV if right == 0 => 0,
        OP_DIV if signed => extend(left, bits)
            .wrapping_div(extend(right, bits))
            .to_unsigned(),
        OP_DIV => left / right,
        OP_LSH => left.wrapping_shl(low(right & mask)),
        OP_MOD if right == 0 => left,
        OP_MOD if signed => extend(left, bits)
            .wrapping_rem(extend(right, bits))
            .to_unsigned(),
        OP_MOD => left % right,
        OP_MOV => right,
        OP_MUL => left.wrapping_mul(right),
        OP_NEG => left.wrapping_neg(),
        OP_OR => left | right,
        OP_RSH => left >> (right & mask),
        OP_SUB => left.wrapping_sub(right),
        OP_XOR => left ^ right,
        _ => bail!(
            InvalidData,
            "no eBPF arithmetic is spelled {operation:#04x}"
        ),
    };
    Ok(narrow(answer, bits))
}

/// Answers whether one transfer's comparison holds.
pub fn taken(operation: u8, wide: bool, left: u64, right: u64) -> Result<bool> {
    let bits = if wide { u64::BITS } else { u32::BITS };
    let (left, right) = (narrow(left, bits), narrow(right, bits));
    let answer = match operation {
        OP_JA => true,
        OP_JEQ => left == right,
        OP_JGE => left >= right,
        OP_JGT => left > right,
        OP_JLE => left <= right,
        OP_JLT => left < right,
        OP_JNE => left != right,
        OP_JSET => left & right != 0,
        OP_JSGE => extend(left, bits) >= extend(right, bits),
        OP_JSGT => extend(left, bits) > extend(right, bits),
        OP_JSLE => extend(left, bits) <= extend(right, bits),
        OP_JSLT => extend(left, bits) < extend(right, bits),
        _ => bail!(InvalidData, "no eBPF transfer is spelled {operation:#04x}"),
    };
    Ok(answer)
}

/// Answers what one byte-order conversion leaves in its register.
pub fn swapped(value: u64, bits: u32, big: bool) -> Result<u64> {
    let answer = match (bits, big) {
        (HALF_WORD_BITS, true) => u64::from(lowest_half_word(value).to_be()),
        (HALF_WORD_BITS, false) => u64::from(lowest_half_word(value).to_le()),
        (WORD_BITS, true) => u64::from(low(value).to_be()),
        (WORD_BITS, false) => u64::from(low(value).to_le()),
        (DOUBLE_WORD_BITS, true) => value.to_be(),
        (DOUBLE_WORD_BITS, false) => value.to_le(),
        (bits, _) => bail!(
            InvalidData,
            "eBPF converts sixteen, thirty-two or sixty-four bits, not {bits}"
        ),
    };
    Ok(answer)
}

/// What one atomic word's immediate asks of memory.
///
/// The operation an atomic performs is not in its opcode byte; eBPF puts it
/// in the immediate, beside a bit saying whether the value the cell held is
/// answered. Two of the six carry that bit inside their own number, so they are
/// named here rather than composed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Atomic {
    /// A store of the source where the cell still holds what `r0` holds.
    ///
    /// The old value is always answered, and always into `r0`, which is why
    /// this names no register of its own.
    CompareAndSwap,

    /// An unconditional swap of the cell and the source register.
    Exchange,

    /// A read, an arithmetic step and a write back.
    Operate {
        /// Whether the value the cell held is written back into the source
        /// register.
        fetch: bool,

        /// The arithmetic operation, in the high nibble that carries it.
        operation: u8,
    },
}

/// Answers what one atomic word's immediate names, or refuses it.
///
/// eBPF spells six and no more. A number naming none of them is a word this
/// runtime is handed and cannot run, which for a program this tree emitted
/// means the emitter and the runtime have drifted, so it is refused rather
/// than performed as whichever operation the nibble happens to collide with.
pub fn atomic(immediate: i32) -> Result<Atomic> {
    if immediate == ATOMIC_XCHG {
        return Ok(Atomic::Exchange);
    }
    if immediate == ATOMIC_CMPXCHG {
        return Ok(Atomic::CompareAndSwap);
    }
    let fetch = immediate & ATOMIC_FETCH == ATOMIC_FETCH;
    let named = immediate & !ATOMIC_FETCH;
    let Ok(operation) = u8::try_from(named) else {
        bail!(InvalidData, "no eBPF atomic is spelled {immediate:#04x}")
    };
    if !matches!(operation, OP_ADD | OP_AND | OP_OR | OP_XOR) {
        bail!(InvalidData, "no eBPF atomic is spelled {immediate:#04x}")
    }
    Ok(Atomic::Operate { fetch, operation })
}

/// Answers what one sign-extending load leaves in its destination.
///
/// The bytes a load moved are the low `width` of a register and the bits above
/// them are the value's own top bit repeated, which is the whole of what
/// `BPF_MEMSX` adds to `BPF_MEM`. A load that is not the signed one never
/// reaches here, so this widens rather than choosing whether to.
///
/// The width is turned into a bit count through [`u8::BITS`] rather than
/// through a number written here, and the three counts it reaches are the
/// three [`swapped`] names beside it. A width reaching any other
/// count is refused rather than widened by however many bits it asked for:
/// [`shape`] answers no such load, so reaching this is a word built by hand,
/// and a register has no room above its eighth byte for one to widen into.
pub fn widened(value: u64, width: u32) -> Result<u64> {
    let bits = match width.checked_mul(u8::BITS) {
        Some(bits @ (u8::BITS | HALF_WORD_BITS | WORD_BITS)) => bits,
        _ => bail!(
            InvalidData,
            "eBPF widens one, two or four bytes by their own top bit, and \
             this load moved {width}"
        ),
    };
    Ok(extend(value, bits).to_unsigned())
}

/// Answers how many bytes one access size names.
pub fn width(size: u8) -> Result<u32> {
    let answer = match size {
        SIZE_B => 1,
        SIZE_DW => 8,
        SIZE_H => 2,
        SIZE_W => 4,
        size => {
            bail!(InvalidData, "no eBPF access size is spelled {size:#04x}")
        }
    };
    Ok(answer)
}

/// Answers one value at the width a step reads it at.
///
/// The same narrowing [`operate`] applies to its operands, said where a
/// caller that compares two values rather than combining them can reach it: a
/// thirty-two-bit compare-and-swap compares the low half and leaves the
/// register's upper half out of the question entirely.
#[inline]
pub const fn narrowed(value: u64, wide: bool) -> u64 {
    narrow(value, if wide { DOUBLE_WORD_BITS } else { WORD_BITS })
}

/// Answers one value with every bit above `bits` dropped.
const fn narrow(value: u64, bits: u32) -> u64 {
    if bits >= u64::BITS {
        value
    } else {
        value & ((1 << bits) - 1)
    }
}

/// Answers one value widened by its own top bit.
fn extend(value: u64, bits: u32) -> i64 {
    let slack = u64::BITS - bits;
    (value << slack).to_signed() >> slack
}

/// The low half of a register, which is the operand a 32-bit step reads.
///
/// The narrowing is spelled through the bytes the value carries, so what
/// is kept and what is dropped is written down instead of implied.
#[inline]
const fn low(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

/// The lowest two bytes of a register.
#[inline]
const fn lowest_half_word(value: u64) -> u16 {
    let [first, second, ..] = value.to_le_bytes();
    u16::from_le_bytes([first, second])
}
