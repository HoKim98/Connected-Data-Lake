//! What a body becomes when something emits it for a data-path unit.
//!
//! One record becomes one AArch64 procedure, its guest registers become the
//! low nineteen general registers, and every directive becomes one to three
//! instructions. A table of every emitted record is written afterwards, which
//! is what an indirect call reads: a register holding a record ordinal is not
//! an address, and this is the machine that can make it one.
//!
//! Nothing here decides what an operand looks like; the shape of every step
//! is read off the tag the registry published.

use ::polyasm_format::executable::{AtomicOperation, Opcode, OperandLayout};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::SignedPrimitive,
};

use crate::{
    consts::{
        BASE, BODY, FRAME_POINTER, IMMEDIATE_CEILING, REGISTERS, SCRATCH,
        SECOND,
    },
    options::DpuMachineOptions,
    sink::Sink,
};

/// Answers the opcode one tag names.
fn named(operation: u32) -> Result<Opcode> {
    u16::try_from(operation)
        .ok()
        .and_then(Opcode::from_tag)
        .ok_or_else(|| error!(Unsupported, "no opcode is tagged {operation}"))
}

/// Refuses a register this convention has no room for.
pub fn admits(registers: u32, register: u8) -> Result<()> {
    if u32::from(register) >= registers {
        bail!(
            InvalidInput,
            "x{register} is past the {registers} registers this body holds"
        )
    }
    if register >= REGISTERS {
        bail!(
            InvalidInput,
            "x{register} is spoken for by the window, the scratch pair or \
             the frame pointer"
        )
    }
    Ok(())
}

/// What one arithmetic opcode becomes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    /// The condition a comparison sets, where this step is one.
    pub condition: Option<&'static str>,

    /// The AArch64 mnemonic.
    pub mnemonic: &'static str,

    /// Whether the step is a remainder, which is a divide and a subtract.
    pub remainder: bool,

    /// Whether the step reads and writes the whole register.
    pub wide: bool,
}

/// Answers what one arithmetic or comparison opcode becomes.
pub fn operation(operation: u32) -> Result<Operation> {
    let plain = |mnemonic, wide| Operation {
        condition: None,
        mnemonic,
        remainder: false,
        wide,
    };
    let rest = |mnemonic, wide| Operation {
        condition: None,
        mnemonic,
        remainder: true,
        wide,
    };
    let compare = |condition, wide| Operation {
        condition: Some(condition),
        mnemonic: "cmp",
        remainder: false,
        wide,
    };
    let answer = match named(operation)? {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
            plain("add", false)
        }
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
            plain("add", true)
        }
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
            plain("sub", false)
        }
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
            plain("sub", true)
        }
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
            plain("mul", false)
        }
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
            plain("mul", true)
        }
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
            plain("and", false)
        }
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
            plain("and", true)
        }
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
            plain("orr", false)
        }
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
            plain("orr", true)
        }
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
            plain("eor", false)
        }
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
            plain("eor", true)
        }
        Opcode::XDiv32S => plain("sdiv", false),
        Opcode::XDiv32U => plain("udiv", false),
        Opcode::XDiv64S => plain("sdiv", true),
        Opcode::XDiv64U => plain("udiv", true),
        Opcode::XRem32S => rest("sdiv", false),
        Opcode::XRem32U => rest("udiv", false),
        Opcode::XRem64S => rest("sdiv", true),
        Opcode::XRem64U => rest("udiv", true),
        Opcode::Xshl32 | Opcode::Xshl32U6 => plain("lsl", false),
        Opcode::Xshl64 | Opcode::Xshl64U6 => plain("lsl", true),
        Opcode::Xshr32S | Opcode::Xshr32SU6 => plain("asr", false),
        Opcode::Xshr32U | Opcode::Xshr32UU6 => plain("lsr", false),
        Opcode::Xshr64S | Opcode::Xshr64SU6 => plain("asr", true),
        Opcode::Xshr64U | Opcode::Xshr64UU6 => plain("lsr", true),
        Opcode::Xeq32 => compare("eq", false),
        Opcode::Xeq64 => compare("eq", true),
        Opcode::Xneq32 => compare("ne", false),
        Opcode::Xneq64 => compare("ne", true),
        Opcode::Xslt32 => compare("lt", false),
        Opcode::Xslt64 => compare("lt", true),
        Opcode::Xslteq32 => compare("le", false),
        Opcode::Xslteq64 => compare("le", true),
        Opcode::Xult32 => compare("lo", false),
        Opcode::Xult64 => compare("lo", true),
        Opcode::Xulteq32 => compare("ls", false),
        Opcode::Xulteq64 => compare("ls", true),
        opcode => bail!(Unsupported, "this unit spells no {opcode:?}"),
    };
    Ok(answer)
}

/// The comparison one branch tag carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// The condition the branch is taken on.
    pub condition: &'static str,

    /// Whether the right operand is the step's own immediate.
    pub immediate: bool,

    /// Whether the right operand is a second register.
    pub second: bool,

    /// Whether the comparison reads the whole register.
    pub wide: bool,
}

/// Answers the comparison one branch tag carries.
pub fn comparison(operation: u32) -> Result<Comparison> {
    let one = |condition, wide| Comparison {
        condition,
        immediate: false,
        second: false,
        wide,
    };
    let two = |condition, wide| Comparison {
        condition,
        immediate: false,
        second: true,
        wide,
    };
    let with = |condition, wide| Comparison {
        condition,
        immediate: true,
        second: false,
        wide,
    };
    let answer = match named(operation)? {
        Opcode::BrIf => one("ne", true),
        Opcode::BrIfNot => one("eq", true),
        Opcode::BrIfXeq32 => two("eq", false),
        Opcode::BrIfXneq32 => two("ne", false),
        Opcode::BrIfXslt32 => two("lt", false),
        Opcode::BrIfXslteq32 => two("le", false),
        Opcode::BrIfXult32 => two("lo", false),
        Opcode::BrIfXulteq32 => two("ls", false),
        Opcode::BrIfXeq64 => two("eq", true),
        Opcode::BrIfXneq64 => two("ne", true),
        Opcode::BrIfXslt64 => two("lt", true),
        Opcode::BrIfXslteq64 => two("le", true),
        Opcode::BrIfXult64 => two("lo", true),
        Opcode::BrIfXulteq64 => two("ls", true),
        Opcode::BrIfXeq32I8 | Opcode::BrIfXeq32I32 => with("eq", false),
        Opcode::BrIfXneq32I8 | Opcode::BrIfXneq32I32 => with("ne", false),
        Opcode::BrIfXslt32I8 | Opcode::BrIfXslt32I32 => with("lt", false),
        Opcode::BrIfXsgt32I8 | Opcode::BrIfXsgt32I32 => with("gt", false),
        Opcode::BrIfXslteq32I8 | Opcode::BrIfXslteq32I32 => with("le", false),
        Opcode::BrIfXsgteq32I8 | Opcode::BrIfXsgteq32I32 => with("ge", false),
        Opcode::BrIfXult32U8 | Opcode::BrIfXult32U32 => with("lo", false),
        Opcode::BrIfXugt32U8 | Opcode::BrIfXugt32U32 => with("hi", false),
        Opcode::BrIfXulteq32U8 | Opcode::BrIfXulteq32U32 => with("ls", false),
        Opcode::BrIfXugteq32U8 | Opcode::BrIfXugteq32U32 => with("hs", false),
        Opcode::BrIfXeq64I8 | Opcode::BrIfXeq64I32 => with("eq", true),
        Opcode::BrIfXneq64I8 | Opcode::BrIfXneq64I32 => with("ne", true),
        Opcode::BrIfXslt64I8 | Opcode::BrIfXslt64I32 => with("lt", true),
        Opcode::BrIfXsgt64I8 | Opcode::BrIfXsgt64I32 => with("gt", true),
        Opcode::BrIfXslteq64I8 | Opcode::BrIfXslteq64I32 => with("le", true),
        Opcode::BrIfXsgteq64I8 | Opcode::BrIfXsgteq64I32 => with("ge", true),
        Opcode::BrIfXult64U8 | Opcode::BrIfXult64U32 => with("lo", true),
        Opcode::BrIfXugt64U8 | Opcode::BrIfXugt64U32 => with("hi", true),
        Opcode::BrIfXulteq64U8 | Opcode::BrIfXulteq64U32 => with("ls", true),
        Opcode::BrIfXugteq64U8 | Opcode::BrIfXugteq64U32 => with("hs", true),
        opcode => {
            bail!(Unsupported, "{opcode:?} is not a transfer this unit takes")
        }
    };
    Ok(answer)
}

/// The access one memory opcode names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// Whether the step reads memory rather than writing it.
    pub load: bool,

    /// The AArch64 mnemonic, sign and width included.
    pub mnemonic: &'static str,

    /// Whether the destination is the narrow view of the register.
    pub narrow: bool,

    /// How many bytes the access moves.
    pub width: u32,
}

/// Answers the access one load or store tag names.
///
/// The two register-plus-offset families sit in one run of tags, ten wide
/// each, so the shape is read by position within that run rather than out of
/// a table this crate would have to keep agreeing with the registry.
pub fn access(operation: u32) -> Result<Access> {
    let opcode = named(operation)?;
    let tag = opcode.tag();
    let first = Opcode::XLoad8U32O32.tag();
    let last = Opcode::XLoad8U32G32.tag();
    if tag < first || tag >= last {
        bail!(
            Unsupported,
            "{opcode:?} is not an access this unit addresses: a guarded one \
             carries a bound this convention checks nowhere"
        )
    }
    let local = (tag - first) % 10;
    Ok(Access {
        load: local < 6,
        mnemonic: match local {
            0 => "ldrb",
            1 => "ldrsb",
            2 => "ldrh",
            3 => "ldrsh",
            4 => "ldr",
            5 => "ldr",
            6 => "strb",
            7 => "strh",
            _ => "str",
        },
        narrow: matches!(local, 0 | 1 | 2 | 3 | 4 | 6 | 7 | 8),
        width: match local {
            0 | 1 | 6 => 1,
            2 | 3 | 7 => 2,
            4 | 8 => 4,
            _ => 8,
        },
    })
}

/// Writes the head of the emitted image.
pub fn header(sink: &mut Sink<'_>) -> Result<()> {
    sink.text(".text\n.balign 4\n\n")
}

/// Writes the head of one record's procedure.
pub fn open(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(".globl ")?;
    name(sink, options, record)?;
    sink.newline()?;
    sink.text(".type ")?;
    name(sink, options, record)?;
    sink.text(", %function")?;
    sink.newline()?;
    name(sink, options, record)?;
    sink.text(":")?;
    sink.newline()?;
    instruction(sink, "stp x29, x30, [sp, #-16]!")?;
    instruction(sink, "mov x29, sp")
}

/// Writes everything after the last instruction of one record's procedure.
pub fn close(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(".size ")?;
    name(sink, options, record)?;
    sink.text(", . - ")?;
    name(sink, options, record)?;
    sink.newline()?;
    sink.newline()
}

/// Writes one whole instruction, indented and ended.
fn instruction(sink: &mut Sink<'_>, text: &str) -> Result<()> {
    sink.indent(BODY)?;
    sink.text(text)?;
    sink.newline()
}

/// Writes one constant into a register, in as many halfwords as it takes.
pub fn constant(sink: &mut Sink<'_>, into: u8, value: u64) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("movz ")?;
    sink.wide(into)?;
    sink.text(", #")?;
    sink.decimal(value & 0xffff)?;
    sink.newline()?;
    for half in 1..4 {
        let part = (value >> (half * 16)) & 0xffff;
        if part == 0 {
            continue;
        }
        sink.indent(BODY)?;
        sink.text("movk ")?;
        sink.wide(into)?;
        sink.text(", #")?;
        sink.decimal(part)?;
        sink.text(", lsl #")?;
        sink.decimal(half * 16)?;
        sink.newline()?;
    }
    Ok(())
}

/// Writes one register-to-register move.
pub fn moved(sink: &mut Sink<'_>, into: u8, from: u8) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov ")?;
    sink.wide(into)?;
    sink.text(", ")?;
    sink.wide(from)?;
    sink.newline()
}

/// Writes one register of the width the step reads.
fn operand(sink: &mut Sink<'_>, register: u8, wide: bool) -> Result<()> {
    if wide {
        sink.wide(register)
    } else {
        sink.narrow(register)
    }
}

/// Writes one arithmetic or comparison step over two registers.
pub fn binary(
    sink: &mut Sink<'_>,
    shape: Operation,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    if let Some(condition) = shape.condition {
        sink.indent(BODY)?;
        sink.text("cmp ")?;
        operand(sink, left, shape.wide)?;
        sink.text(", ")?;
        operand(sink, right, shape.wide)?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("cset ")?;
        sink.wide(into)?;
        sink.text(", ")?;
        sink.text(condition)?;
        return sink.newline();
    }
    if shape.remainder {
        sink.indent(BODY)?;
        sink.text(shape.mnemonic)?;
        sink.text(" ")?;
        operand(sink, SCRATCH, shape.wide)?;
        sink.text(", ")?;
        operand(sink, left, shape.wide)?;
        sink.text(", ")?;
        operand(sink, right, shape.wide)?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("msub ")?;
        operand(sink, into, shape.wide)?;
        sink.text(", ")?;
        operand(sink, SCRATCH, shape.wide)?;
        sink.text(", ")?;
        operand(sink, right, shape.wide)?;
        sink.text(", ")?;
        operand(sink, left, shape.wide)?;
        return sink.newline();
    }
    sink.indent(BODY)?;
    sink.text(shape.mnemonic)?;
    sink.text(" ")?;
    operand(sink, into, shape.wide)?;
    sink.text(", ")?;
    operand(sink, left, shape.wide)?;
    sink.text(", ")?;
    operand(sink, right, shape.wide)?;
    sink.newline()
}

/// Writes one arithmetic step whose right operand is a constant.
///
/// An `add` or a `sub` carries twelve unsigned bits and everything else
/// carries none at all, so a constant that does not fit the instruction is
/// materialised into the scratch register and the step is written over two
/// registers. That is an instruction rather than a refusal, which is why this
/// machine answers that it folds.
pub fn binary_constant(
    sink: &mut Sink<'_>,
    shape: Operation,
    into: u8,
    left: u8,
    immediate: i64,
) -> Result<()> {
    if shape.condition.is_some() {
        bail!(
            Unsupported,
            "a comparison carries no folded constant in this convention"
        )
    }
    let folds = matches!(shape.mnemonic, "add" | "sub")
        && (0..=IMMEDIATE_CEILING).contains(&immediate);
    if !folds {
        constant(sink, SCRATCH, immediate.to_unsigned())?;
        return binary(sink, shape, into, left, SCRATCH);
    }
    sink.indent(BODY)?;
    sink.text(shape.mnemonic)?;
    sink.text(" ")?;
    operand(sink, into, shape.wide)?;
    sink.text(", ")?;
    operand(sink, left, shape.wide)?;
    sink.text(", #")?;
    sink.decimal(immediate.to_unsigned())?;
    sink.newline()
}

/// Writes the address one access is driven with.
fn address(sink: &mut Sink<'_>, base: u8) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("add ")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.wide(BASE)?;
    sink.text(", ")?;
    sink.wide(base)?;
    sink.newline()
}

/// Writes one access of the window this unit was handed.
pub fn memory(
    sink: &mut Sink<'_>,
    shape: Access,
    register: u8,
    base: u8,
    offset: i64,
) -> Result<()> {
    address(sink, base)?;
    sink.indent(BODY)?;
    sink.text(shape.mnemonic)?;
    sink.text(" ")?;
    if shape.narrow && shape.load && shape.mnemonic == "ldr" {
        sink.narrow(register)?;
    } else if shape.narrow && !shape.load {
        sink.narrow(register)?;
    } else if shape.narrow && shape.load {
        sink.wide(register)?;
    } else {
        sink.wide(register)?;
    }
    sink.text(", [")?;
    sink.wide(SCRATCH)?;
    if offset != 0 {
        sink.text(", #")?;
        sink.signed(offset)?;
    }
    sink.text("]")?;
    sink.newline()
}

/// Writes one unconditional transfer.
pub fn jump(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    target: u32,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("b ")?;
    sink.label(&options.module_prefix, target)?;
    sink.newline()
}

/// Writes one conditional transfer, comparator and all.
pub fn branch(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    shape: Comparison,
    left: u8,
    right: u8,
    immediate: i64,
    target: u32,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("cmp ")?;
    operand(sink, left, shape.wide)?;
    sink.text(", ")?;
    if shape.second {
        operand(sink, right, shape.wide)?;
    } else if shape.immediate && (0..=IMMEDIATE_CEILING).contains(&immediate) {
        sink.text("#")?;
        sink.decimal(immediate.to_unsigned())?;
    } else if shape.immediate {
        sink.newline()?;
        constant(sink, SECOND, immediate.to_unsigned())?;
        sink.indent(BODY)?;
        sink.text("cmp ")?;
        operand(sink, left, shape.wide)?;
        sink.text(", ")?;
        operand(sink, SECOND, shape.wide)?;
    } else {
        sink.text("#0")?;
    }
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("b.")?;
    sink.text(shape.condition)?;
    sink.text(" ")?;
    sink.label(&options.module_prefix, target)?;
    sink.newline()
}

/// Writes the landing a transfer names.
pub fn landing(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    step: u32,
) -> Result<()> {
    sink.label(&options.module_prefix, step)?;
    sink.text(":")?;
    sink.newline()
}

/// Writes one read of the frame pointer.
pub fn frame_pointer(sink: &mut Sink<'_>, into: u8) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov ")?;
    sink.wide(into)?;
    sink.text(", ")?;
    sink.wide(FRAME_POINTER)?;
    sink.newline()
}

/// Writes one move of the stack pointer.
pub fn frame(sink: &mut Sink<'_>, bytes: u32, opening: bool) -> Result<()> {
    sink.indent(BODY)?;
    sink.text(if opening {
        "sub sp, sp, #"
    } else {
        "add sp, sp, #"
    })?;
    sink.decimal(u64::from(bytes))?;
    sink.newline()
}

/// Writes one call of another record.
pub fn call(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("bl ")?;
    name(sink, options, record)?;
    sink.newline()
}

/// Writes one call of whatever record a register names.
///
/// A register holds an ordinal and a branch needs an address, so the ordinal
/// indexes the table this crate writes after the last record. It is the one
/// thing this machine can do that neither the kernel program nor the design
/// can, and it is here because it is a real address space rather than a
/// verified one.
pub fn call_indirect(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    register: u8,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("adrp ")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("add ")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.wide(SCRATCH)?;
    sink.text(", :lo12:")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("ldr ")?;
    sink.wide(SECOND)?;
    sink.text(", [")?;
    sink.wide(SCRATCH)?;
    sink.text(", ")?;
    sink.wide(register)?;
    sink.text(", lsl #3]")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("blr ")?;
    sink.wide(SECOND)?;
    sink.newline()
}

/// Writes one atomic read-modify-write.
pub fn atomic(
    sink: &mut Sink<'_>,
    operation: u32,
    into: u8,
    base: u8,
    operand: u8,
) -> Result<()> {
    let opcode = named(operation)?;
    if !matches!(opcode.operand_layout(), OperandLayout::Atomic) {
        bail!(Unsupported, "{opcode:?} is not an atomic step")
    }
    if opcode == Opcode::AtomicFence {
        return instruction(sink, "dmb ish");
    }
    let Some(atomic) = AtomicOperation::from_opcode(opcode) else {
        bail!(Unsupported, "{opcode:?} names no atomic operation")
    };
    let mnemonic = match atomic {
        AtomicOperation::Add => "ldaddal",
        AtomicOperation::And => "ldclral",
        AtomicOperation::CompareAndSwap => "casal",
        AtomicOperation::Exchange => "swpal",
        AtomicOperation::Or => "ldsetal",
        AtomicOperation::Xor => "ldeoral",
        atomic => bail!(
            Unsupported,
            "this unit has no atomic {atomic:?}, and expanding one would not \
             be atomic"
        ),
    };
    address(sink, base)?;
    sink.indent(BODY)?;
    sink.text(mnemonic)?;
    sink.text(" ")?;
    sink.wide(operand)?;
    sink.text(", ")?;
    sink.wide(into)?;
    sink.text(", [")?;
    sink.wide(SCRATCH)?;
    sink.text("]")?;
    sink.newline()
}

/// Writes one refusal.
pub fn trap(sink: &mut Sink<'_>, kind: u32) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("brk #")?;
    sink.decimal(u64::from(kind & 0xffff))?;
    sink.newline()
}

/// Writes one unary step.
pub fn unary(
    sink: &mut Sink<'_>,
    operation: u32,
    into: u8,
    from: u8,
) -> Result<()> {
    let opcode = named(operation)?;
    let (mnemonic, wide, extra) = match opcode {
        Opcode::Xneg32 => ("neg", false, None),
        Opcode::Xneg64 => ("neg", true, None),
        Opcode::XBnot32 => ("mvn", false, None),
        Opcode::XBnot64 => ("mvn", true, None),
        Opcode::Sext8 => ("sxtb", true, None),
        Opcode::Sext16 => ("sxth", true, None),
        Opcode::Sext32 => ("sxtw", true, None),
        Opcode::Zext8 => ("and", true, Some("#255")),
        Opcode::Zext16 => ("and", true, Some("#65535")),
        Opcode::Zext32 => ("and", true, Some("#4294967295")),
        Opcode::Xclz32 => ("clz", false, None),
        Opcode::Xclz64 => ("clz", true, None),
        opcode => bail!(Unsupported, "this unit spells no {opcode:?}"),
    };
    sink.indent(BODY)?;
    sink.text(mnemonic)?;
    sink.text(" ")?;
    operand(sink, into, wide)?;
    sink.text(", ")?;
    if matches!(opcode, Opcode::Sext8 | Opcode::Sext16 | Opcode::Sext32) {
        sink.narrow(from)?;
    } else {
        operand(sink, from, wide)?;
    }
    if let Some(extra) = extra {
        sink.text(", ")?;
        sink.text(extra)?;
    }
    sink.newline()
}

/// Writes one answer out of a record's procedure.
pub fn ret(sink: &mut Sink<'_>) -> Result<()> {
    instruction(sink, "mov sp, x29")?;
    instruction(sink, "ldp x29, x30, [sp], #16")?;
    instruction(sink, "ret")
}

/// Writes the name one record's procedure carries.
fn name(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(&options.module_prefix)?;
    sink.text("_r")?;
    sink.decimal(u64::from(record))
}

/// Writes the table an indirect call reads, once every record is closed.
pub fn table(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    records: &[u32],
) -> Result<()> {
    if records.is_empty() {
        bail!(InvalidInput, "no record has been emitted")
    }
    sink.text(".section .rodata\n.balign 8\n.globl ")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records\n")?;
    sink.text(&options.module_prefix)?;
    sink.text("_records:\n")?;
    for record in records {
        sink.indent(BODY)?;
        sink.text(".quad ")?;
        name(sink, options, *record)?;
        sink.newline()?;
    }
    sink.text(".text\n")
}
