//! Reading one eBPF instruction word back out of its fields, and doing what
//! it says.
//!
//! This module is the whole of the userspace runtime's arithmetic and the
//! whole of its decoding, and it is deliberately separate from the machine
//! that drives it: nothing here reads a register file, a memory or a policy,
//! so every answer is a function of the word alone and is checked as one.
//!
//! Nothing here is written from a specification restated in this crate. The
//! encodings come from [`::polytime_machine_ebpf::consts`], because the words
//! this runtime reads are the words that crate writes, and a runtime that
//! carried its own copy of them would be a second specification waiting to
//! disagree with the first.

use ::core::num::NonZeroU32;

use ::polytime_core::Result;
use ::polytime_machine_ebpf::{
    Insn,
    consts::{
        ALU32, ALU64, ATOMIC_CMPXCHG, ATOMIC_FETCH, ATOMIC_XCHG, CALL_PSEUDO,
        JMP, JMP32, LD, LDX, MODE_ATOMIC, MODE_IMM, MODE_MEM, MODE_MEMSX,
        OP_ADD, OP_AND, OP_ARSH, OP_CALL, OP_DIV, OP_END, OP_EXIT, OP_JA,
        OP_JCOND, OP_JEQ, OP_JGE, OP_JGT, OP_JLE, OP_JLT, OP_JNE, OP_JSET,
        OP_JSGE, OP_JSGT, OP_JSLE, OP_JSLT, OP_LSH, OP_MOD, OP_MOV, OP_MUL,
        OP_NEG, OP_OR, OP_RSH, OP_SUB, OP_XOR, SIGNED, SIZE_B, SIZE_DW, SIZE_H,
        SIZE_W, SOURCE_REGISTER, ST, STX,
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

/// What one byte-order conversion leaves the bytes it converts in.
///
/// Three answers rather than a flag saying "big". `be` and `le` name the order
/// the bytes are to be left in, so each of them is no conversion at all on a
/// host that already reads a number that way, and `bswap` names the reversal
/// itself, which is a reversal on every host.
///
/// A flag spells `bswap` as the little-endian conversion, which on a
/// little-endian host is the register unchanged, and twelve of upstream's
/// cases then answer the number they were handed. The emitter beside this
/// runtime writes `be` for PolyASM's byte-swap rows, so the authoritative
/// corpus is the reader that exercises `bswap`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Order {
    /// The bytes are left in the order a big-endian reader takes them in.
    Big,

    /// The bytes are left in the order a little-endian reader takes them in.
    Little,

    /// The bytes are reversed, whichever order this host holds them in.
    ///
    /// The one of the three that names an action rather than a byte order: it
    /// names what is done rather than what the answer is to be read as, which
    /// is why the three stay three.
    Reversed,
}

/// Where an eBPF host-call word carries the helper ordinal it invokes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostCallSource {
    /// The signed immediate field carries the ordinal.
    Immediate,

    /// The operand register in the destination field carries the ordinal.
    ///
    /// `callx` is a userspace extension rather than the kernel's local-call
    /// spelling. Its register operand occupies the low register nibble, the
    /// same destination field upstream's assembler writes for `call %rN`.
    Register,
}

/// Which signed field carries a transfer's relative distance.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransferDistance {
    /// The ordinary signed sixteen-bit offset field.
    Offset,

    /// The signed immediate field used by the long `ja32` spelling.
    Immediate,
}

/// What one instruction word asks the runtime to do.
///
/// Named rather than left as an opcode byte, so the fetch-execute loop reads
/// a decision this module makes instead of masking the same byte four
/// times over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    IndirectTransfer,
    /// Native fixed `XLoad8U32O32` with 32-bit guest base and signed
    /// displacement.
    XLoad8U32O32,
    /// Native fixed `XLoad8S32O32` with 32-bit guest base and signed
    /// displacement.
    XLoad8S32O32,
    /// Native fixed `XLoad16LeU32O32` with 32-bit guest base and signed
    /// displacement.
    XLoad16LeU32O32,
    /// Native fixed `XLoad16LeS32O32` with 32-bit guest base and signed
    /// displacement.
    XLoad16LeS32O32,
    /// Native fixed `XLoad32LeO32` with 32-bit guest base and signed
    /// displacement.
    XLoad32LeO32,
    /// Native fixed `XLoad64LeO32` with 32-bit guest base and signed
    /// displacement.
    XLoad64LeO32,
    /// Native fixed `XStore8O32` with 32-bit guest base and signed
    /// displacement.
    XStore8O32,
    /// Native fixed `XStore16LeO32` with 32-bit guest base and signed
    /// displacement.
    XStore16LeO32,
    /// Native fixed `XStore32LeO32` with 32-bit guest base and signed
    /// displacement.
    XStore32LeO32,
    /// Native fixed `XStore64LeO32` with 32-bit guest base and signed
    /// displacement.
    XStore64LeO32,
    /// Independent native `Xadd32` with its exact canonical tag.
    Xadd32,
    /// Independent native `Xadd64U32` with its exact canonical tag.
    Xadd64U32,
    /// Independent native `Xmadd32` with its exact canonical tag.
    Xmadd32,
    /// Independent native `Xsub32` with its exact canonical tag.
    Xsub32,
    /// Independent native `Xsub64U32` with its exact canonical tag.
    Xsub64U32,
    /// Independent native `XMul32` with its exact canonical tag.
    XMul32,
    /// Independent native `XMul64` with its exact canonical tag.
    XMul64,
    /// Independent native `Xshl32` with its exact canonical tag.
    Xshl32,
    /// Independent native `Xshr32S` with its exact canonical tag.
    Xshr32S,
    /// Independent native `Xshr32U` with its exact canonical tag.
    Xshr32U,
    /// Independent native `Xshl64` with its exact canonical tag.
    Xshl64,
    /// Independent native `Xshr64S` with its exact canonical tag.
    Xshr64S,
    /// Independent native `Xshr64U` with its exact canonical tag.
    Xshr64U,
    /// Independent native `XDiv32S` with its exact canonical tag.
    XDiv32S,
    /// Independent native `XDiv64S` with its exact canonical tag.
    XDiv64S,
    /// Independent native `XDiv32U` with its exact canonical tag.
    XDiv32U,
    /// Independent native `XDiv64U` with its exact canonical tag.
    XDiv64U,
    /// Independent native `XRem32S` with its exact canonical tag.
    XRem32S,
    /// Independent native `XRem64S` with its exact canonical tag.
    XRem64S,
    /// Independent native `XRem32U` with its exact canonical tag.
    XRem32U,
    /// Independent native `XRem64U` with its exact canonical tag.
    XRem64U,
    /// Independent native `XBand32` with its exact canonical tag.
    XBand32,
    /// Independent native `XBand64` with its exact canonical tag.
    XBand64,
    /// Independent native `XBor32` with its exact canonical tag.
    XBor32,
    /// Independent native `XBor64` with its exact canonical tag.
    XBor64,
    /// Independent native `XBxor32` with its exact canonical tag.
    XBxor32,
    /// Independent native `XBxor64` with its exact canonical tag.
    XBxor64,
    /// Independent native `Xadd128` with its exact canonical tag.
    Xadd128,
    /// Independent native `Xsub128` with its exact canonical tag.
    Xsub128,
    /// Independent native `Xwidemul64S` with its exact canonical tag.
    Xwidemul64S,
    /// Independent native `Xwidemul64U` with its exact canonical tag.
    Xwidemul64U,
    /// Independent native `AtomicAddI32Little` with its exact canonical tag.
    AtomicAddI32Little,
    /// Independent native `AtomicAddI64Little` with its exact canonical tag.
    AtomicAddI64Little,
    /// Independent native `AtomicAndI32Little` with its exact canonical tag.
    AtomicAndI32Little,
    /// Independent native `AtomicAndI64Little` with its exact canonical tag.
    AtomicAndI64Little,
    /// Independent native `AtomicOrI32Little` with its exact canonical tag.
    AtomicOrI32Little,
    /// Independent native `AtomicOrI64Little` with its exact canonical tag.
    AtomicOrI64Little,
    /// Independent native `AtomicXorI32Little` with its exact canonical tag.
    AtomicXorI32Little,
    /// Independent native `AtomicXorI64Little` with its exact canonical tag.
    AtomicXorI64Little,
    /// Independent native `Xacc64U32` with its exact canonical tag.
    Xacc64U32,
    /// Independent native `Xand64U32` with its exact canonical tag.
    Xand64U32,
    /// One independent native TableLanding word.
    TableLanding,
    /// One independent native BrTable32 word.
    BrTable32,
    /// One independent native Xmadd64 word.
    Xmadd64,
    /// One independent native Xsub64 word.
    Xsub64,
    /// One independent native Xadd64 word.
    Xadd64,
    /// Full-width unsigned lhs compared against an exact zero-extended u32.
    BrIfXult64U32,
    /// Full-width unsigned lhs compared against an exact zero-extended u32.
    BrIfXulteq64U32,
    /// Full-width unsigned lhs compared against an exact zero-extended u32.
    BrIfXugt64U32,
    /// Full-width unsigned lhs compared against an exact zero-extended u32.
    BrIfXugteq64U32,
    /// A read-modify-write of `width` bytes of memory.
    ///
    /// A variant carrying no width, and nothing else about the word either,
    /// is one the runtime meets and stops with an error, which leaves the
    /// atomic family the one thing the emitter beside it writes and nothing
    /// runs. What that costs is written on [`Shape::Atomic::width`].
    Atomic {
        /// How many bytes the read-modify-write touches.
        ///
        /// Four or eight, and read off the word's own size field like every
        /// other access. It is spelled out because an emitter writing `BPF_DW`
        /// into the size field of every atomic whatever width the guest named
        /// shows up here alone, in the cell a run reads back.
        width: u32,
    },

    /// A call of another record in the same program.
    Call,

    /// The upper half of a wide constant, which carries nothing of its own.
    Continuation,

    /// A move that reads the low `bits` of its source and fills the register
    /// above them from their own top bit.
    ///
    /// A shape of its own rather than [`Shape::Operate`] carrying a flag,
    /// because it reads something other than what the move beside it reads: a
    /// plain move takes the whole operand and this one takes a stated part of
    /// it. Read as the plain move, every one of upstream's six `movsx` cases
    /// answers the source unchanged.
    Extend {
        /// How many of the source's low bits the answer is read out of.
        bits: u32,

        /// Whether the step writes the whole register.
        wide: bool,
    },

    /// A read of memory of `width` bytes into the destination register.
    Load {
        /// Whether the bytes read fill the register by their own top bit.
        ///
        /// The addressing mode's, rather than the size field's. eBPF spells
        /// one load two ways: `BPF_MEM` widens by zero and `BPF_MEMSX`
        /// widens by the value's own sign, and the two form the same
        /// address out of the same operands, so nothing but this tells
        /// them apart.
        ///
        /// It is carried here because a width alone leaves it unsaid. A
        /// variant holding a width and nothing else reads all three
        /// `ldsx` words wrong: a runtime reading only the width widens
        /// every narrow load by zero and answers the wrong number for
        /// half of a program the instruction set allows.
        signed: bool,

        /// How many bytes the access moves.
        width: u32,
    },

    /// An answer, and the end of this frame.
    Leave,

    /// A call through the host-operation boundary.
    HostCall {
        /// Which typed field carries the operation's ordinal.
        source: HostCallSource,
    },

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
    /// a program handed to this runtime comes from any emitter, and a store of
    /// a constant is an instruction the set holds, so running it keeps
    /// every program other eBPF runtimes run.
    StoreImmediate {
        /// How many bytes the access moves.
        width: u32,
    },

    /// A byte-order conversion of the low `bits` of a register.
    Swap {
        /// How many bits are converted.
        bits: u32,
        /// What the conversion leaves the bytes in.
        order: Order,
    },

    /// A transfer, taken when the comparison holds.
    Transfer {
        /// Which field carries the relative instruction displacement.
        distance: TransferDistance,

        /// The comparison, in the high nibble the word carried it in.
        operation: u8,
        /// Whether the right operand is a second register.
        register: bool,
        /// Whether the comparison reads the whole register.
        wide: bool,
    },

    /// The native `PacketDataLoad8Abs` instruction.
    PacketDataLoad8Abs,

    /// The native `PacketDataLoad16BeAbs` instruction.
    PacketDataLoad16BeAbs,

    /// The native `PacketDataLoad32BeAbs` instruction.
    PacketDataLoad32BeAbs,

    /// The native `PacketDataLoad8Ind` instruction.
    PacketDataLoad8Ind,

    /// The native `PacketDataLoad16BeInd` instruction.
    PacketDataLoad16BeInd,

    /// The native `PacketDataLoad32BeInd` instruction.
    PacketDataLoad32BeInd,

    /// The native `PacketMacLoad8Abs` instruction.
    PacketMacLoad8Abs,

    /// The native `PacketMacLoad16BeAbs` instruction.
    PacketMacLoad16BeAbs,

    /// The native `PacketMacLoad32BeAbs` instruction.
    PacketMacLoad32BeAbs,

    /// The native `PacketMacLoad8Ind` instruction.
    PacketMacLoad8Ind,

    /// The native `PacketMacLoad16BeInd` instruction.
    PacketMacLoad16BeInd,

    /// The native `PacketMacLoad32BeInd` instruction.
    PacketMacLoad32BeInd,

    /// The native `PacketNetworkLoad8Abs` instruction.
    PacketNetworkLoad8Abs,

    /// The native `PacketNetworkLoad16BeAbs` instruction.
    PacketNetworkLoad16BeAbs,

    /// The native `PacketNetworkLoad32BeAbs` instruction.
    PacketNetworkLoad32BeAbs,

    /// The native `PacketNetworkLoad8Ind` instruction.
    PacketNetworkLoad8Ind,

    /// The native `PacketNetworkLoad16BeInd` instruction.
    PacketNetworkLoad16BeInd,

    /// The native `PacketNetworkLoad32BeInd` instruction.
    PacketNetworkLoad32BeInd,

    /// The native `PacketDataStart` instruction.
    PacketDataStart,

    /// The native `PacketDataEnd` instruction.
    PacketDataEnd,

    /// The native unsigned prefix predicate, with its own userspace word.
    PacketDataRange,

    /// The adopted Linux `LinuxLoad8Abs` packet instruction.
    LinuxLoad8Abs,

    /// The adopted Linux `LinuxLoad16BeAbs` packet instruction.
    LinuxLoad16BeAbs,

    /// The adopted Linux `LinuxLoad32BeAbs` packet instruction.
    LinuxLoad32BeAbs,

    /// The adopted Linux `LinuxLoad8Ind` packet instruction.
    LinuxLoad8Ind,

    /// The adopted Linux `LinuxLoad16BeInd` packet instruction.
    LinuxLoad16BeInd,

    /// The adopted Linux `LinuxLoad32BeInd` packet instruction.
    LinuxLoad32BeInd,

    /// A complete register snapshot into invocation-private storage.
    XSpill64,

    /// A complete invocation-private snapshot into one register.
    XRestore64,

    /// A load of the whole constant this word and the next one carry.
    Wide,
}

/// Answers what one instruction word asks for.
///
/// Every error here is a word this runtime is handed and has no meaning for,
/// which for a program this tree emitted means the emitter and the runtime
/// have drifted, so the error names the word.
pub fn shape(insn: Insn) -> Result<Shape> {
    if insn.opcode == 0x11 {
        let named = match insn.immediate as u16 {
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicAddI32Little
                    .tag() =>
            {
                Shape::AtomicAddI32Little
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicAddI64Little
                    .tag() =>
            {
                Shape::AtomicAddI64Little
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicAndI32Little
                    .tag() =>
            {
                Shape::AtomicAndI32Little
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicAndI64Little
                    .tag() =>
            {
                Shape::AtomicAndI64Little
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicOrI32Little
                    .tag() =>
            {
                Shape::AtomicOrI32Little
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicOrI64Little
                    .tag() =>
            {
                Shape::AtomicOrI64Little
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicXorI32Little
                    .tag() =>
            {
                Shape::AtomicXorI32Little
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::AtomicXorI64Little
                    .tag() =>
            {
                Shape::AtomicXorI64Little
            }
            _ => {
                bail!(InvalidData, "unknown independent native instruction tag")
            }
        };
        defined(insn, named)?;
        return Ok(named);
    }
    if insn.opcode == 0x12 {
        let named = match insn.offset as u16 {
            tag if tag
                == ::polyasm_format::executable::Opcode::XLoad8U32O32.tag() =>
            {
                Shape::XLoad8U32O32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XLoad8S32O32.tag() =>
            {
                Shape::XLoad8S32O32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XLoad16LeU32O32
                    .tag() =>
            {
                Shape::XLoad16LeU32O32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XLoad16LeS32O32
                    .tag() =>
            {
                Shape::XLoad16LeS32O32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XLoad32LeO32.tag() =>
            {
                Shape::XLoad32LeO32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XLoad64LeO32.tag() =>
            {
                Shape::XLoad64LeO32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XStore8O32.tag() =>
            {
                Shape::XStore8O32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XStore16LeO32
                    .tag() =>
            {
                Shape::XStore16LeO32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XStore32LeO32
                    .tag() =>
            {
                Shape::XStore32LeO32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XStore64LeO32
                    .tag() =>
            {
                Shape::XStore64LeO32
            }
            _ => {
                bail!(InvalidData, "unknown independent memory instruction tag")
            }
        };
        defined(insn, named)?;
        return Ok(named);
    }
    if insn.opcode == 0x10 {
        let named = match insn.offset as u16 {
            tag if tag
                == ::polyasm_format::executable::Opcode::Xadd32.tag() =>
            {
                Shape::Xadd32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xadd64U32.tag() =>
            {
                Shape::Xadd64U32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xmadd32.tag() =>
            {
                Shape::Xmadd32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xsub32.tag() =>
            {
                Shape::Xsub32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xsub64U32.tag() =>
            {
                Shape::Xsub64U32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XMul32.tag() =>
            {
                Shape::XMul32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XMul64.tag() =>
            {
                Shape::XMul64
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xshl32.tag() =>
            {
                Shape::Xshl32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xshr32S.tag() =>
            {
                Shape::Xshr32S
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xshr32U.tag() =>
            {
                Shape::Xshr32U
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xshl64.tag() =>
            {
                Shape::Xshl64
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xshr64S.tag() =>
            {
                Shape::Xshr64S
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xshr64U.tag() =>
            {
                Shape::Xshr64U
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XDiv32S.tag() =>
            {
                Shape::XDiv32S
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XDiv64S.tag() =>
            {
                Shape::XDiv64S
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XDiv32U.tag() =>
            {
                Shape::XDiv32U
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XDiv64U.tag() =>
            {
                Shape::XDiv64U
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XRem32S.tag() =>
            {
                Shape::XRem32S
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XRem64S.tag() =>
            {
                Shape::XRem64S
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XRem32U.tag() =>
            {
                Shape::XRem32U
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XRem64U.tag() =>
            {
                Shape::XRem64U
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XBand32.tag() =>
            {
                Shape::XBand32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XBand64.tag() =>
            {
                Shape::XBand64
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XBor32.tag() =>
            {
                Shape::XBor32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XBor64.tag() =>
            {
                Shape::XBor64
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XBxor32.tag() =>
            {
                Shape::XBxor32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::XBxor64.tag() =>
            {
                Shape::XBxor64
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xadd128.tag() =>
            {
                Shape::Xadd128
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xsub128.tag() =>
            {
                Shape::Xsub128
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xwidemul64S.tag() =>
            {
                Shape::Xwidemul64S
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xwidemul64U.tag() =>
            {
                Shape::Xwidemul64U
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xacc64U32.tag() =>
            {
                Shape::Xacc64U32
            }
            tag if tag
                == ::polyasm_format::executable::Opcode::Xand64U32.tag() =>
            {
                Shape::Xand64U32
            }
            _ => {
                bail!(InvalidData, "unknown independent native instruction tag")
            }
        };
        defined(insn, named)?;
        return Ok(named);
    }
    if insn.opcode == 0x68 {
        defined(insn, Shape::TableLanding)?;
        return Ok(Shape::TableLanding);
    }
    if insn.opcode == 0x58 {
        defined(insn, Shape::BrTable32)?;
        return Ok(Shape::BrTable32);
    }
    if insn.opcode == 0xa8 {
        defined(insn, Shape::Xmadd64)?;
        return Ok(Shape::Xmadd64);
    }
    if insn.opcode == 0x98 {
        defined(insn, Shape::Xsub64)?;
        return Ok(Shape::Xsub64);
    }
    if insn.opcode == 0x88 {
        defined(insn, Shape::Xadd64)?;
        return Ok(Shape::Xadd64);
    }
    if insn.opcode == 0x08 {
        defined(insn, Shape::BrIfXult64U32)?;
        return Ok(Shape::BrIfXult64U32);
    }
    if insn.opcode == 0x38 {
        defined(insn, Shape::BrIfXulteq64U32)?;
        return Ok(Shape::BrIfXulteq64U32);
    }
    if insn.opcode == 0x78 {
        defined(insn, Shape::BrIfXugt64U32)?;
        return Ok(Shape::BrIfXugt64U32);
    }
    if insn.opcode == 0xb8 {
        defined(insn, Shape::BrIfXugteq64U32)?;
        return Ok(Shape::BrIfXugteq64U32);
    }
    if insn.opcode == crate::consts::SPILL {
        defined(insn, Shape::XSpill64)?;
        return Ok(Shape::XSpill64);
    }
    if insn.opcode == crate::consts::RESTORE {
        defined(insn, Shape::XRestore64)?;
        return Ok(Shape::XRestore64);
    }
    if insn.opcode == crate::consts::NATIVE_PACKET_RANGE {
        defined(insn, Shape::PacketDataRange)?;
        return Ok(Shape::PacketDataRange);
    }
    if insn.opcode == crate::consts::NATIVE_PACKET {
        let opcode = match insn.offset as u16 {
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataLoad8Abs.tag() => Shape::PacketDataLoad8Abs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataLoad16BeAbs.tag() => Shape::PacketDataLoad16BeAbs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataLoad32BeAbs.tag() => Shape::PacketDataLoad32BeAbs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataLoad8Ind.tag() => Shape::PacketDataLoad8Ind,
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataLoad16BeInd.tag() => Shape::PacketDataLoad16BeInd,
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataLoad32BeInd.tag() => Shape::PacketDataLoad32BeInd,
            tag if tag == ::polyasm_format::executable::Opcode::PacketMacLoad8Abs.tag() => Shape::PacketMacLoad8Abs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketMacLoad16BeAbs.tag() => Shape::PacketMacLoad16BeAbs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketMacLoad32BeAbs.tag() => Shape::PacketMacLoad32BeAbs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketMacLoad8Ind.tag() => Shape::PacketMacLoad8Ind,
            tag if tag == ::polyasm_format::executable::Opcode::PacketMacLoad16BeInd.tag() => Shape::PacketMacLoad16BeInd,
            tag if tag == ::polyasm_format::executable::Opcode::PacketMacLoad32BeInd.tag() => Shape::PacketMacLoad32BeInd,
            tag if tag == ::polyasm_format::executable::Opcode::PacketNetworkLoad8Abs.tag() => Shape::PacketNetworkLoad8Abs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketNetworkLoad16BeAbs.tag() => Shape::PacketNetworkLoad16BeAbs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketNetworkLoad32BeAbs.tag() => Shape::PacketNetworkLoad32BeAbs,
            tag if tag == ::polyasm_format::executable::Opcode::PacketNetworkLoad8Ind.tag() => Shape::PacketNetworkLoad8Ind,
            tag if tag == ::polyasm_format::executable::Opcode::PacketNetworkLoad16BeInd.tag() => Shape::PacketNetworkLoad16BeInd,
            tag if tag == ::polyasm_format::executable::Opcode::PacketNetworkLoad32BeInd.tag() => Shape::PacketNetworkLoad32BeInd,
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataStart.tag() => Shape::PacketDataStart,
            tag if tag == ::polyasm_format::executable::Opcode::PacketDataEnd.tag() => Shape::PacketDataEnd,
            _ => bail!(InvalidData, "unknown native packet opcode tag"),
        };
        defined(insn, opcode)?;
        return Ok(opcode);
    }
    match insn.opcode {
        48 => {
            defined(insn, Shape::LinuxLoad8Abs)?;
            return Ok(Shape::LinuxLoad8Abs);
        }
        40 => {
            defined(insn, Shape::LinuxLoad16BeAbs)?;
            return Ok(Shape::LinuxLoad16BeAbs);
        }
        32 => {
            defined(insn, Shape::LinuxLoad32BeAbs)?;
            return Ok(Shape::LinuxLoad32BeAbs);
        }
        80 => {
            defined(insn, Shape::LinuxLoad8Ind)?;
            return Ok(Shape::LinuxLoad8Ind);
        }
        72 => {
            defined(insn, Shape::LinuxLoad16BeInd)?;
            return Ok(Shape::LinuxLoad16BeInd);
        }
        64 => {
            defined(insn, Shape::LinuxLoad32BeInd)?;
            return Ok(Shape::LinuxLoad32BeInd);
        }
        _ => {}
    }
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
            if !matches!(size, SIZE_W | SIZE_DW)
                && !matches!(insn.immediate, 0x100 | 0x110)
            {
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
            order: if register { Order::Big } else { Order::Little },
        },
        ALU64 if operation == OP_END && !register => Shape::Swap {
            bits: insn.immediate.to_unsigned(),
            order: Order::Reversed,
        },
        ALU32 | ALU64 if operation == OP_MOV => moved(insn, register, wide)?,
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
        JMP if operation == OP_JA && register => Shape::IndirectTransfer,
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
            OP_CALL if register && insn.source() == CALL_PSEUDO => bail!(
                InvalidData,
                "{:#04x} reads its helper number out of a register and its \
                 source names a displacement call, and eBPF spells one call \
                 each way",
                insn.opcode
            ),
            OP_CALL if insn.source() == CALL_PSEUDO => Shape::Call,
            OP_CALL => Shape::HostCall {
                source: if register {
                    HostCallSource::Register
                } else {
                    HostCallSource::Immediate
                },
            },
            _ => Shape::Transfer {
                distance: if class == JMP32 && operation == OP_JA {
                    TransferDistance::Immediate
                } else {
                    TransferDistance::Offset
                },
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
    defined(insn, answer)?;
    Ok(answer)
}

/// Holds every field a shape leaves unread to the instruction set's value.
///
/// Opcode decoding alone is insufficient. An eBPF word always carries both
/// register nibbles, an offset and an immediate, but each opcode defines only
/// a subset of them; the rest must be zero. Running a word while ignoring a
/// nonzero undefined field accepts programs the Linux kernel checker and
/// upstream uBPF both reject, which makes this check part of decoding rather
/// than a kernel-only policy.
fn defined(insn: Insn, named: Shape) -> Result<()> {
    let destination = insn.destination();
    let source = insn.source();
    let valid = match named {
        Shape::IndirectTransfer => {
            destination <= 10
                && source == 0
                && insn.offset == 0
                && insn.immediate == 0
        }
        Shape::XLoad8U32O32 => destination < 10 && source < 10,
        Shape::XLoad8S32O32 => destination < 10 && source < 10,
        Shape::XLoad16LeU32O32 => destination < 10 && source < 10,
        Shape::XLoad16LeS32O32 => destination < 10 && source < 10,
        Shape::XLoad32LeO32 => destination < 10 && source < 10,
        Shape::XLoad64LeO32 => destination < 10 && source < 10,
        Shape::XStore8O32 => destination < 10 && source < 10,
        Shape::XStore16LeO32 => destination < 10 && source < 10,
        Shape::XStore32LeO32 => destination < 10 && source < 10,
        Shape::XStore64LeO32 => destination < 10 && source < 10,

        Shape::Xadd32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xadd64U32 => destination < 10 && source < 10,
        Shape::Xmadd32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 8 == 0
                && ((insn.immediate as u32) & 0xf) < 10
                && ((insn.immediate as u32 >> 4) & 0xf) < 10
        }
        Shape::Xsub32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xsub64U32 => destination < 10 && source < 10,
        Shape::XMul32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XMul64 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xshl32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xshr32S => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xshr32U => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xshl64 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xshr64S => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xshr64U => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XDiv32S => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XDiv64S => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XDiv32U => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XDiv64U => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XRem32S => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XRem64S => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XRem32U => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XRem64U => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XBand32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XBand64 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XBor32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XBor64 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XBxor32 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::XBxor64 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 4 == 0
                && ((insn.immediate as u32) & 0xf) < 10
        }
        Shape::Xadd128 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 16 == 0
                && ((insn.immediate as u32) & 0xf) < 10
                && ((insn.immediate as u32 >> 4) & 0xf) < 10
                && ((insn.immediate as u32 >> 8) & 0xf) < 10
                && ((insn.immediate as u32 >> 12) & 0xf) < 10
        }
        Shape::Xsub128 => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 16 == 0
                && ((insn.immediate as u32) & 0xf) < 10
                && ((insn.immediate as u32 >> 4) & 0xf) < 10
                && ((insn.immediate as u32 >> 8) & 0xf) < 10
                && ((insn.immediate as u32 >> 12) & 0xf) < 10
        }
        Shape::Xwidemul64S => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 8 == 0
                && ((insn.immediate as u32) & 0xf) < 10
                && ((insn.immediate as u32 >> 4) & 0xf) < 10
        }
        Shape::Xwidemul64U => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 8 == 0
                && ((insn.immediate as u32) & 0xf) < 10
                && ((insn.immediate as u32 >> 4) & 0xf) < 10
        }
        Shape::AtomicAddI32Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::AtomicAddI64Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::AtomicAndI32Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::AtomicAndI64Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::AtomicOrI32Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::AtomicOrI64Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::AtomicXorI32Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::AtomicXorI64Little => {
            destination < 10
                && source < 10
                && insn.immediate as u32 >> 20 == 0
                && ((insn.immediate as u32 >> 16) & 0xf) < 10
        }
        Shape::Xacc64U32 => {
            destination < 10 && source < 10 && destination == source
        }
        Shape::Xand64U32 => {
            destination < 10 && source < 10 && destination == source
        }
        Shape::TableLanding => {
            destination == 0 && source == 9 && insn.immediate == 0
        }
        Shape::BrTable32 => {
            destination < 10
                && source == 9
                && insn.offset == 0
                && insn.immediate > 0
        }
        Shape::Xmadd64 => {
            destination < 10
                && source < 10
                && insn.offset & !0xf == 0x1500
                && insn.offset & 0xf < 10
                && (0..10).contains(&insn.immediate)
        }
        Shape::Xsub64 => {
            destination < 10
                && source < 10
                && insn.offset & !0xf == 0x1500
                && insn.offset & 0xf < 10
                && insn.immediate == 0
        }
        Shape::Xadd64 => {
            destination < 10
                && source < 10
                && insn.offset & !0xf == 0x1500
                && insn.offset & 0xf < 10
                && insn.immediate == 0
        }
        Shape::BrIfXult64U32 => destination < 10 && source == 9,
        Shape::BrIfXulteq64U32 => destination < 10 && source == 9,
        Shape::BrIfXugt64U32 => destination < 10 && source == 9,
        Shape::BrIfXugteq64U32 => destination < 10 && source == 9,
        Shape::XSpill64 => {
            destination == 0
                && source < 10
                && insn.offset
                    == ::polyasm_format::executable::Opcode::XSpill64.tag()
                        as i16
                && u16::try_from(insn.immediate).is_ok()
        }
        Shape::XRestore64 => {
            destination < 10
                && source == 0
                && insn.offset
                    == ::polyasm_format::executable::Opcode::XRestore64.tag()
                        as i16
                && u16::try_from(insn.immediate).is_ok()
        }
        Shape::PacketDataRange => {
            destination < 10
                && source < 10
                && insn.offset & !0xf == crate::consts::PACKET_RANGE_MARKER
                && insn.offset & 0xf < 10
        }
        Shape::PacketDataLoad8Abs => destination < 10 && source <= 10,
        Shape::PacketDataLoad16BeAbs => destination < 10 && source <= 10,
        Shape::PacketDataLoad32BeAbs => destination < 10 && source <= 10,
        Shape::PacketDataLoad8Ind => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketDataLoad16BeInd => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketDataLoad32BeInd => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketMacLoad8Abs => destination < 10 && source <= 10,
        Shape::PacketMacLoad16BeAbs => destination < 10 && source <= 10,
        Shape::PacketMacLoad32BeAbs => destination < 10 && source <= 10,
        Shape::PacketMacLoad8Ind => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketMacLoad16BeInd => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketMacLoad32BeInd => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketNetworkLoad8Abs => destination < 10 && source <= 10,
        Shape::PacketNetworkLoad16BeAbs => destination < 10 && source <= 10,
        Shape::PacketNetworkLoad32BeAbs => destination < 10 && source <= 10,
        Shape::PacketNetworkLoad8Ind => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketNetworkLoad16BeInd => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketNetworkLoad32BeInd => {
            destination < 10
                && source <= 10
                && (0..=9).contains(&insn.immediate)
        }
        Shape::PacketDataStart => {
            destination < 10 && source <= 10 && insn.immediate == 0
        }
        Shape::PacketDataEnd => {
            destination < 10 && source <= 10 && insn.immediate == 0
        }
        Shape::LinuxLoad8Abs => {
            destination == 0 && insn.offset == 0 && source == 0
        }
        Shape::LinuxLoad16BeAbs => {
            destination == 0 && insn.offset == 0 && source == 0
        }
        Shape::LinuxLoad32BeAbs => {
            destination == 0 && insn.offset == 0 && source == 0
        }
        Shape::LinuxLoad8Ind => {
            destination == 0 && insn.offset == 0 && source <= 10
        }
        Shape::LinuxLoad16BeInd => {
            destination == 0 && insn.offset == 0 && source <= 10
        }
        Shape::LinuxLoad32BeInd => {
            destination == 0 && insn.offset == 0 && source <= 10
        }
        Shape::Atomic { .. } => match atomic(insn.immediate) {
            Ok(Atomic::LoadAcquire) => destination < 10,
            Ok(Atomic::StoreRelease | Atomic::CompareAndSwap) => true,
            Ok(Atomic::Exchange | Atomic::Operate { fetch: true, .. }) => {
                source < 10
            }
            Ok(Atomic::Operate { fetch: false, .. }) => true,
            Err(_) => false,
        },
        Shape::Call => {
            destination == 0 && source == CALL_PSEUDO && insn.offset == 0
        }
        Shape::Continuation => {
            insn.opcode == 0
                && destination == 0
                && source == 0
                && insn.offset == 0
        }
        Shape::Extend { .. } => insn.immediate == 0,
        Shape::HostCall {
            source: HostCallSource::Immediate,
        } => destination == 0 && source == 0 && insn.offset == 0,
        Shape::HostCall {
            source: HostCallSource::Register,
        } => source == 0 && insn.offset == 0 && insn.immediate == 0,
        Shape::Leave => {
            destination == 0
                && source == 0
                && insn.offset == 0
                && insn.immediate == 0
        }
        Shape::Load { .. } | Shape::Store { .. } => insn.immediate == 0,
        Shape::Operate {
            operation,
            register,
            ..
        } => {
            let source_is_defined = if register {
                insn.immediate == 0
            } else {
                source == 0
            };
            let offset_is_defined = if matches!(operation, OP_DIV | OP_MOD) {
                matches!(insn.offset, 0 | SIGNED)
            } else {
                insn.offset == 0
            };
            let unary_is_defined = operation != OP_NEG || insn.immediate == 0;
            source_is_defined && offset_is_defined && unary_is_defined
        }
        Shape::StoreImmediate { .. } => source == 0,
        Shape::Swap { .. } => source == 0 && insn.offset == 0,
        Shape::Transfer {
            operation: OP_JCOND,
            ..
        } => {
            insn.opcode == JMP | OP_JCOND
                && destination == 0
                && source == 0
                && insn.immediate == 0
        }
        Shape::Transfer {
            distance,
            operation,
            ..
        } if operation == OP_JA => {
            destination == 0
                && source == 0
                && match distance {
                    TransferDistance::Offset => insn.immediate == 0,
                    TransferDistance::Immediate => insn.offset == 0,
                }
        }
        Shape::Transfer { register, .. } => {
            if register {
                insn.immediate == 0
            } else {
                source == 0
            }
        }
        Shape::Wide => source == 0 && insn.offset == 0,
    };
    if !valid {
        bail!(
            InvalidData,
            "{:#04x} carries a value in an instruction field its operation \
             leaves undefined",
            insn.opcode
        )
    }
    Ok(())
}

/// Answers what one move asks for.
///
/// eBPF has two moves and nothing in the opcode byte separates them. The
/// plain one takes the whole of its operand; the other reads the low bits of
/// its source and fills the register above them from their own top bit, and
/// it is spelled by a bit count in the offset field — the way a signed divide
/// is spelled by [`SIGNED`] there. So a runtime reading the class and the
/// operation alone answers the plain move for both, which is what this one
/// answered for all six of upstream's `movsx` cases.
///
/// # Why an empty offset is the plain move and any other count ends with an error
///
/// The field is in every word, and a move that extends nothing carries no
/// count in it. That is the set's own spelling, so the absence is the field's
/// rather than a zero this runtime chose to read as one.
///
/// A count other than the three widths below the register being
/// written is neither move, and it ends with an error rather than running as
/// the plain one: the kernel rejects such a word, and answering the source
/// unchanged for it would be this runtime running a program no other eBPF runs.
fn moved(insn: Insn, register: bool, wide: bool) -> Result<Shape> {
    let holds = if wide { DOUBLE_WORD_BITS } else { WORD_BITS };
    let Some(count) = u32::try_from(insn.offset).ok().and_then(NonZeroU32::new)
    else {
        return Ok(Shape::Operate {
            operation: OP_MOV,
            register,
            signed: false,
            wide,
        });
    };
    let bits = count.get();
    if !extends(bits, holds) {
        bail!(
            InvalidData,
            "eBPF fills a register from the top bit of the low eight, \
             sixteen or thirty-two bits of a move's source, and this word \
             names {bits} of them into a register of {holds}"
        )
    }
    if !register {
        bail!(
            InvalidData,
            "eBPF reads the bits an extending move takes out of a second \
             register, and {:#04x} names its own immediate",
            insn.opcode
        )
    }
    Ok(Shape::Extend { bits, wide })
}

/// Answers whether one bit count is a width a move extends from, into a
/// register of `holds` bits.
///
/// The three counts are the three [`widened`] reaches and are named the same
/// way, because they are the same question asked of a register rather than of
/// memory. A count that fills the register leaves nothing above it for a top
/// bit to repeat into, so the set leaves out both a thirty-two-bit move
/// extending thirty-two bits and a whole-register one extending sixty-four.
const fn extends(bits: u32, holds: u32) -> bool {
    matches!(bits, u8::BITS | HALF_WORD_BITS | WORD_BITS) && bits < holds
}

/// Answers what one sign-extending move leaves in its destination.
///
/// The low `bits` of the source read as a signed number, filling the whole
/// register a wide step writes and the low half of a narrow one — which is
/// then cleared above, because that is what every thirty-two-bit step answers
/// and an extending move is no exception to it.
pub fn extended(value: u64, bits: u32, wide: bool) -> Result<u64> {
    let holds = if wide { DOUBLE_WORD_BITS } else { WORD_BITS };
    if !extends(bits, holds) {
        bail!(
            InvalidData,
            "eBPF extends eight, sixteen or thirty-two bits of a move's \
             source, and this step names {bits} of them into a register of \
             {holds}"
        )
    }
    Ok(narrow(extend(value, bits).to_unsigned(), holds))
}

/// Answers what one arithmetic step leaves in its destination.
///
/// A thirty-two-bit step answers into the whole register with its upper half
/// cleared, which is the eBPF rule rather than a narrowing: it is why the
/// thirty-two-bit class is the right spelling for a PolyASM thirty-two-bit
/// family rather than merely a cheaper one.
///
/// Division by zero answers zero and a remainder by zero answers the
/// dividend, which is what the kernel's own interpreter does. This runtime
/// runs every program the kernel runs, so the two machines stay one
/// machine.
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
///
/// The two orders are answered through `to_be` and `to_le`, which are the
/// host's own reading of what a big-endian and a little-endian number are, so
/// a conversion into the order this host already holds is the value
/// unchanged. The reversal is answered through `swap_bytes`, which is a
/// reversal on either host — and that is the whole difference [`Order`]
/// exists to carry.
pub fn swapped(value: u64, bits: u32, order: Order) -> Result<u64> {
    let answer = match (bits, order) {
        (HALF_WORD_BITS, Order::Big) => {
            u64::from(lowest_half_word(value).to_be())
        }
        (HALF_WORD_BITS, Order::Little) => {
            u64::from(lowest_half_word(value).to_le())
        }
        (HALF_WORD_BITS, Order::Reversed) => {
            u64::from(lowest_half_word(value).swap_bytes())
        }
        (WORD_BITS, Order::Big) => u64::from(low(value).to_be()),
        (WORD_BITS, Order::Little) => u64::from(low(value).to_le()),
        (WORD_BITS, Order::Reversed) => u64::from(low(value).swap_bytes()),
        (DOUBLE_WORD_BITS, Order::Big) => value.to_be(),
        (DOUBLE_WORD_BITS, Order::Little) => value.to_le(),
        (DOUBLE_WORD_BITS, Order::Reversed) => value.swap_bytes(),
        (bits, _) => bail!(
            InvalidData,
            "eBPF converts sixteen, thirty-two or sixty-four bits, and {bits} is none of them"
        ),
    };
    Ok(answer)
}

/// What one atomic word's immediate asks of memory.
///
/// The operation an atomic performs lives outside its opcode byte; eBPF puts it
/// in the immediate, beside a bit saying whether the value the cell held is
/// answered. Two of the six carry that bit inside their own number, so they are
/// named here rather than composed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Atomic {
    LoadAcquire,
    StoreRelease,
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

/// Answers what one atomic word's immediate names, or an error.
///
/// eBPF spells six and no more. A number naming none of them is a word this
/// runtime is handed and leaves unrun, which for a program this tree emitted
/// means the emitter and the runtime have drifted, so it ends with an error
/// rather than running as whichever operation the nibble collides with.
pub fn atomic(immediate: i32) -> Result<Atomic> {
    if immediate == 0x100 {
        return Ok(Atomic::LoadAcquire);
    }
    if immediate == 0x110 {
        return Ok(Atomic::StoreRelease);
    }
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
/// `BPF_MEMSX` adds to `BPF_MEM`. The signed load alone reaches here, so this
/// widens rather than choosing whether to.
///
/// The width is turned into a bit count through [`u8::BITS`] rather than
/// through a number written here, and the three counts it reaches are the
/// three [`swapped`] names beside it. A width reaching any other
/// count ends with an error rather than widened by however many bits it asked
/// for: [`shape`] answers no such load, so reaching this is a word built by
/// hand, and a register has no room above its eighth byte for one to widen
/// into.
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
/// caller that compares two values rather than combining them reaches it: a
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
