//! What a lowering directive becomes in Verilog.
//!
//! A record is one module: a register file, a program counter, a stack
//! pointer and one sequential always-block whose `case (pc)` carries one arm
//! per directive. The position of a directive in the record it is opened
//! for is its state, so a transfer names a position and the case selector is
//! the whole of the control flow.
//!
//! Nothing here walks PolyASM (a backend does that and directs each step), and
//! nothing here allocates: every arm is written straight into the buffer the
//! machine is lent, in one pass, which is why the memory port is registered
//! and read a cycle later rather than decoded by a second block that a single
//! pass could not reach back into.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::{
    consts::{ARM, PORTS, SELECTED},
    decode::{Relation, Right, access, comparison},
    options::VerilogMachineOptions,
    sink::Sink,
};

/// Refuses a register the emitted file has not.
fn admits(registers: u32, register: u8) -> Result<()> {
    if u32::from(register) >= registers {
        bail!(
            InvalidInput,
            "x{register} is past the {registers} registers this design has"
        )
    }
    Ok(())
}

/// Answers the Verilog operator one PolyASM step is spelled with.
///
/// The tag is read through the format that published it, so this names an
/// operator for an opcode and never an opcode of its own.
fn operator(operation: u32) -> Result<(&'static str, bool)> {
    Ok(match named(operation)? {
        Opcode::Xadd32 | Opcode::Xadd64 => (" + ", false),
        Opcode::Xsub32 | Opcode::Xsub64 => (" - ", false),
        Opcode::XMul32 | Opcode::XMul64 => (" * ", false),
        Opcode::XBand32 | Opcode::XBand64 => (" & ", false),
        Opcode::XBor32 | Opcode::XBor64 => (" | ", false),
        Opcode::XBxor32 | Opcode::XBxor64 => (" ^ ", false),
        Opcode::Xshl32 | Opcode::Xshl64 => (" << ", false),
        Opcode::Xshr32U | Opcode::Xshr64U => (" >> ", false),
        Opcode::XDiv32U | Opcode::XDiv64U => (" / ", false),
        Opcode::XRem32U | Opcode::XRem64U => (" % ", false),
        Opcode::Xeq32 | Opcode::Xeq64 => (" == ", true),
        Opcode::Xneq32 | Opcode::Xneq64 => (" != ", true),
        Opcode::Xult32 | Opcode::Xult64 => (" < ", true),
        Opcode::Xulteq32 | Opcode::Xulteq64 => (" <= ", true),
        Opcode::Xadd32U8
        | Opcode::Xadd32U32
        | Opcode::Xadd64U8
        | Opcode::Xadd64U32 => (" + ", false),
        Opcode::Xsub32U8
        | Opcode::Xsub32U32
        | Opcode::Xsub64U8
        | Opcode::Xsub64U32 => (" - ", false),
        Opcode::Xmul32S8
        | Opcode::Xmul32S32
        | Opcode::Xmul64S8
        | Opcode::Xmul64S32 => (" * ", false),
        Opcode::Xband32S8
        | Opcode::Xband32S32
        | Opcode::Xband64S8
        | Opcode::Xband64S32 => (" & ", false),
        Opcode::Xbor32S8
        | Opcode::Xbor32S32
        | Opcode::Xbor64S8
        | Opcode::Xbor64S32 => (" | ", false),
        Opcode::Xbxor32S8
        | Opcode::Xbxor32S32
        | Opcode::Xbxor64S8
        | Opcode::Xbxor64S32 => (" ^ ", false),
        opcode => bail!(Unsupported, "this design cannot spell {opcode:?}"),
    })
}

/// Answers the Verilog operator one relation is spelled with.
///
/// Signedness is not part of the operator in Verilog: it is a property of
/// the operands, so the comparator wraps them in `$signed` instead and the
/// operator stays the same either way.
const fn relational(relation: Relation) -> &'static str {
    match relation {
        Relation::Equal | Relation::Zero => " == ",
        Relation::Greater => " > ",
        Relation::GreaterOrEqual => " >= ",
        Relation::Less => " < ",
        Relation::LessOrEqual => " <= ",
        Relation::NotEqual | Relation::NotZero => " != ",
    }
}

/// Writes `pc <= <position>;`.
fn transfer(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    depth: u32,
    position: u32,
) -> Result<()> {
    sink.indent(depth)?;
    sink.text("pc <= ")?;
    sink.sized_decimal(options.address_bits, u64::from(position))?;
    sink.text(";")?;
    sink.newline()
}

/// Opens one case arm.
fn arm(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    sink.indent(ARM)?;
    sink.sized_decimal(options.address_bits, u64::from(position))?;
    sink.text(": begin")?;
    sink.newline()
}

/// Closes one case arm.
fn arm_end(sink: &mut Sink<'_>) -> Result<()> {
    sink.indent(ARM)?;
    sink.text("end")?;
    sink.newline()
}

/// Answers the opcode one tag names.
///
/// Reached from [`crate::machine`] as well, because the directive road
/// carries an operation tag and has to name the row before it can ask
/// [`crate::select::banked`] which register file the row is in.
pub(crate) fn named(operation: u32) -> Result<Opcode> {
    u16::try_from(operation)
        .ok()
        .and_then(Opcode::from_tag)
        .ok_or_else(|| error!(Unsupported, "no opcode is tagged {operation}"))
}

/// Writes one comparison operand, narrowed and signed the way its tag asks.
///
/// A thirty-two-bit comparison reads the low half of a wider file, and a
/// signed one reads both operands through `$signed`, which is where
/// signedness lives in Verilog: the operator is the same either way.
fn compared(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    register: u8,
    bits: u32,
    signed: bool,
) -> Result<()> {
    let width = bits.min(options.register_bits);
    if signed {
        sink.text("$signed(")?;
    }
    sink.register(register)?;
    if width < options.register_bits {
        sink.text("[")?;
        sink.decimal(u64::from(width) - 1)?;
        sink.text(":0]")?;
    }
    if signed {
        sink.text(")")?;
    }
    Ok(())
}

/// Writes one comparison's constant operand, masked to the width compared.
fn compared_constant(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    value: i64,
    bits: u32,
    signed: bool,
) -> Result<()> {
    let width = bits.min(options.register_bits);
    if signed {
        sink.text("$signed(")?;
    }
    sink.sized_hexadecimal(width, masked(value.cast_unsigned(), width))?;
    if signed {
        sink.text(")")?;
    }
    Ok(())
}

/// Answers a constant with every bit above `width` dropped.
const fn masked(value: u64, width: u32) -> u64 {
    if width >= u64::BITS {
        value
    } else {
        value & ((1 << width) - 1)
    }
}

/// Writes one narrow value widened into the whole register file word.
fn widened(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    source: &str,
    bits: u32,
    signed: bool,
) -> Result<()> {
    if bits >= options.register_bits {
        return sink.text(source);
    }
    sink.text("{{(XLEN-")?;
    sink.decimal(u64::from(bits))?;
    sink.text("){")?;
    if signed {
        sink.text(source)?;
        sink.text("[")?;
        sink.decimal(u64::from(bits) - 1)?;
        sink.text("]")?;
    } else {
        sink.text("1'b0")?;
    }
    sink.text("}}, ")?;
    sink.text(source)?;
    sink.text("[")?;
    sink.decimal(u64::from(bits) - 1)?;
    sink.text(":0]}")
}

/// Answers the byte enables one access of `width` bytes asserts.
fn strobe(width: u32) -> Result<u64> {
    match width {
        1 | 2 | 4 | 8 => Ok((1_u64 << width) - 1),
        width => bail!(Unsupported, "this design has no {width}-byte access"),
    }
}

/// Writes the header of one record's module, up to its first arm.
pub fn module_open(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    record: u32,
    registers: u32,
    stack_top: u64,
) -> Result<()> {
    sink.text("module ")?;
    name(sink, options, record)?;
    parameters(sink, options, registers, stack_top, 1)?;
    for port in PORTS {
        sink.indent(1)?;
        sink.text(port)?;
        sink.newline()?;
    }
    sink.text(");\n")?;
    for declaration in [
        "integer index;",
        "reg [XLEN-1:0] x [0:REGISTERS-1];",
        "reg [ALEN-1:0] pc;",
        "reg [ALEN-1:0] sp;",
        "reg phase;",
    ] {
        sink.indent(1)?;
        sink.text(declaration)?;
        sink.newline()?;
    }
    sink.newline()?;
    sink.indent(1)?;
    sink.text("always @(posedge clk) begin")?;
    sink.newline()?;
    sink.indent(2)?;
    sink.text(if options.reset_active_high {
        "if (rst) begin"
    } else {
        "if (!rst) begin"
    })?;
    sink.newline()?;
    for statement in [
        "done <= 1'b0;",
        "trapped <= 1'b0;",
        "trap_kind <= 8'h00;",
        "mem_read <= 1'b0;",
        "mem_write <= 1'b0;",
        "mem_strobe <= 8'h00;",
        "mem_address <= {ALEN{1'b0}};",
        "mem_wdata <= {XLEN{1'b0}};",
        "host_request <= 1'b0;",
        "host_ordinal <= 8'h00;",
        "phase <= 1'b0;",
        "pc <= {ALEN{1'b0}};",
        "sp <= STACK_TOP;",
        "status <= {XLEN{1'b0}};",
        "for (index = 0; index < REGISTERS; index = index + 1) begin",
    ] {
        sink.indent(3)?;
        sink.text(statement)?;
        sink.newline()?;
    }
    sink.indent(4)?;
    sink.text("x[index] <= {XLEN{1'b0}};")?;
    sink.newline()?;
    sink.indent(3)?;
    sink.text("end")?;
    sink.newline()?;
    sink.indent(2)?;
    sink.text("end else if (start && !done) begin")?;
    sink.newline()?;
    sink.indent(3)?;
    sink.text("case (pc)")?;
    sink.newline()
}

/// Writes everything after the last arm of one record's module.
pub fn module_close(sink: &mut Sink<'_>) -> Result<()> {
    sink.indent(ARM)?;
    sink.text("default: begin")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("done <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM)?;
    sink.text("end")?;
    sink.newline()?;
    sink.indent(3)?;
    sink.text("endcase")?;
    sink.newline()?;
    sink.indent(2)?;
    sink.text("end")?;
    sink.newline()?;
    sink.indent(1)?;
    sink.text("end")?;
    sink.newline()?;
    sink.text("endmodule\n\n")
}

/// Writes the arm one constant becomes.
pub fn constant(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    register: u8,
    value: u64,
) -> Result<()> {
    admits(registers, register)?;
    let width = options.register_bits;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(register)?;
    sink.text(" <= ")?;
    sink.sized_hexadecimal(width, masked(value, width))?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one register-to-register move becomes.
pub fn moved(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    into: u8,
    from: u8,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, from)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    sink.register(from)?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one arithmetic or logical step becomes.
pub fn binary(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, left)?;
    admits(registers, right)?;
    let (operator, comparison) = operator(operation)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    if comparison {
        sink.text("(")?;
    }
    sink.register(left)?;
    sink.text(operator)?;
    sink.register(right)?;
    if comparison {
        sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
    }
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one unary step becomes.
pub fn unary(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: u8,
    from: u8,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, from)?;
    let opcode = named(operation)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    match opcode {
        Opcode::Xneg32 | Opcode::Xneg64 => {
            sink.text("-")?;
            sink.register(from)?;
        }
        Opcode::XBnot32 | Opcode::XBnot64 => {
            sink.text("~")?;
            sink.register(from)?;
        }
        Opcode::Zext8 | Opcode::Zext16 | Opcode::Zext32 => {
            extended(sink, from, kept(opcode), false)?
        }
        Opcode::Sext8 | Opcode::Sext16 | Opcode::Sext32 => {
            extended(sink, from, kept(opcode), true)?
        }
        opcode => bail!(Unsupported, "this design cannot spell {opcode:?}"),
    }
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Answers how many bits one extension keeps.
fn kept(opcode: Opcode) -> u32 {
    match opcode {
        Opcode::Zext8 | Opcode::Sext8 => 8,
        Opcode::Zext16 | Opcode::Sext16 => 16,
        _ => 32,
    }
}

/// Writes one extension of the low `bits` of a register.
fn extended(
    sink: &mut Sink<'_>,
    from: u8,
    bits: u32,
    signed: bool,
) -> Result<()> {
    sink.text("{{(XLEN-")?;
    sink.decimal(u64::from(bits))?;
    sink.text("){")?;
    if signed {
        sink.register(from)?;
        sink.text("[")?;
        sink.decimal(u64::from(bits) - 1)?;
        sink.text("]")?;
    } else {
        sink.text("1'b0")?;
    }
    sink.text("}}, ")?;
    sink.register(from)?;
    sink.text("[")?;
    sink.decimal(u64::from(bits) - 1)?;
    sink.text(":0]}")
}

/// Writes the address the memory port is driven with.
fn address(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    base: u8,
    offset: i64,
) -> Result<()> {
    sink.indent(ARM + 2)?;
    sink.text("mem_address <= ")?;
    sink.register(base)?;
    sink.text("[ALEN-1:0]")?;
    if offset < 0 {
        sink.text(" - ")?;
        sink.sized_decimal(options.address_bits, offset.unsigned_abs())?;
    } else {
        sink.text(" + ")?;
        sink.sized_decimal(options.address_bits, offset.unsigned_abs())?;
    }
    sink.text(";")?;
    sink.newline()
}

/// Writes the arm one load becomes.
///
/// The tag names the width and the signedness together, so a signed narrow
/// load is one arm here, with no widening step after it.
/// The port is registered, so the address is driven in the first phase and
/// the answer is taken in the second. That is one arm and two clocks, which
/// is what a block RAM costs.
pub fn load(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: u8,
    base: u8,
    offset: i64,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = access(opcode).filter(|shape| shape.load) else {
        bail!(Unsupported, "{opcode:?} is not a load this design drives")
    };
    admits(registers, into)?;
    admits(registers, base)?;
    let enables = strobe(shape.width)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (!phase) begin")?;
    sink.newline()?;
    address(sink, options, base, offset)?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_strobe <= ")?;
    sink.sized_hexadecimal(8, enables)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    widened(sink, options, "mem_rdata", shape.width * 8, shape.signed)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_read <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 1'b0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one store becomes.
///
/// The width comes off the tag the same way a load's does, and a tag that
/// names a load is refused here rather than driven onto the write port.
pub fn store(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    from: u8,
    base: u8,
    offset: i64,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = access(opcode).filter(|shape| !shape.load) else {
        bail!(Unsupported, "{opcode:?} is not a store this design drives")
    };
    admits(registers, from)?;
    admits(registers, base)?;
    let enables = strobe(shape.width)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("if (!phase) begin")?;
    sink.newline()?;
    address(sink, options, base, offset)?;
    sink.indent(ARM + 2)?;
    sink.text("mem_wdata <= ")?;
    sink.register(from)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_strobe <= ")?;
    sink.sized_hexadecimal(8, enables)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("end else begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("mem_write <= 1'b0;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("phase <= 1'b0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one unconditional transfer becomes.
pub fn jump(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    target: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    transfer(sink, options, ARM + 1, target)?;
    arm_end(sink)
}

/// Writes the arm one conditional transfer becomes.
///
/// The comparator is part of the arm rather than something the design is
/// handed: silicon has no predicate register to consume, and a materialised
/// one would cost an arm to set it and another to test it. So the tag is
/// read for its relation, its width and its signedness, and what is written
/// is one `case` arm whose next program counter is a ternary over the
/// comparison itself.
pub fn branch(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    left: u8,
    right: u8,
    immediate: i64,
    target: u32,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = comparison(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} is not a transfer this design takes"
        )
    };
    admits(registers, left)?;
    if matches!(shape.right, Right::Second) {
        admits(registers, right)?;
    }
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("pc <= (")?;
    compared(sink, options, left, shape.bits, shape.signed)?;
    sink.text(relational(shape.relation))?;
    match shape.right {
        Right::Second => {
            compared(sink, options, right, shape.bits, shape.signed)?;
        }
        Right::Immediate => {
            compared_constant(
                sink,
                options,
                immediate,
                shape.bits,
                shape.signed,
            )?;
        }
        Right::Zero => {
            compared_constant(sink, options, 0, shape.bits, shape.signed)?;
        }
    }
    sink.text(") ? ")?;
    sink.sized_decimal(options.address_bits, u64::from(target))?;
    sink.text(" : ")?;
    sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
    sink.text(";")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one arithmetic step with a folded constant becomes.
///
/// A constant is a literal in the expression the arm assigns, so folding costs
/// this design nothing at all, which is why its capabilities answer that it
/// folds and this is not declinable.
pub fn binary_constant(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    operation: u32,
    into: u8,
    left: u8,
    immediate: i64,
) -> Result<()> {
    admits(registers, into)?;
    admits(registers, left)?;
    let (operator, comparison) = operator(operation)?;
    if comparison {
        bail!(
            Unsupported,
            "a comparison carries no folded constant in this design"
        )
    }
    let width = options.register_bits;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= ")?;
    sink.register(left)?;
    sink.text(operator)?;
    sink.sized_hexadecimal(width, masked(immediate.cast_unsigned(), width))?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one read of the frame pointer becomes.
///
/// The stack pointer is a register of the module rather than one of the
/// guest file, so a guest that takes the address of one of its own locals
/// reads it through here and nowhere else.
pub fn frame_pointer(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    into: u8,
) -> Result<()> {
    admits(registers, into)?;
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.register(into)?;
    sink.text(" <= sp;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one host call becomes.
pub fn host_call(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    ordinal: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("host_request <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("host_ordinal <= ")?;
    sink.sized_decimal(8, u64::from(ordinal))?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("if (host_ready) begin")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.register(0)?;
    sink.text(" <= host_answer;")?;
    sink.newline()?;
    sink.indent(ARM + 2)?;
    sink.text("host_request <= 1'b0;")?;
    sink.newline()?;
    transfer(sink, options, ARM + 2, position + 1)?;
    sink.indent(ARM + 1)?;
    sink.text("end")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one frame step becomes.
pub fn frame(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    bytes: u32,
    opening: bool,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("sp <= sp")?;
    sink.text(if opening { " - " } else { " + " })?;
    sink.sized_decimal(options.address_bits, u64::from(bytes))?;
    sink.text(";")?;
    sink.newline()?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one refusal becomes.
///
/// A guard is a signal here: the design raises `trapped` beside the kind
/// that decided it, and stops, with no transfer to a fault block.
pub fn trap(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    kind: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("trapped <= 1'b1;")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("trap_kind <= ")?;
    sink.sized_decimal(8, u64::from(kind))?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("status <= {XLEN{1'b1}};")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("done <= 1'b1;")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the arm one step that does nothing becomes.
///
/// An arm that only advances the program counter. The directive family names no
/// such directive (a backend walking PolyASM drops a `Nop` before it reaches a
/// machine), but a selection is one emit per step and the arm numbers are those
/// step indices, so a step written as nothing at all would leave a hole in the
/// `case` and every transfer past it would land on the default arm.
pub fn nop(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    transfer(sink, options, ARM + 1, position + 1)?;
    arm_end(sink)
}

/// Writes the arm one return becomes.
pub fn ret(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    arm(sink, options, position)?;
    sink.indent(ARM + 1)?;
    sink.text("status <= ")?;
    sink.register(0)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(ARM + 1)?;
    sink.text("done <= 1'b1;")?;
    sink.newline()?;
    arm_end(sink)
}

/// Writes the name one record's module carries.
fn name(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(&options.module_prefix)?;
    sink.text("_r")?;
    sink.decimal(u64::from(record))
}

/// Writes the parameter list every emitted module carries.
fn parameters(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    registers: u32,
    stack_top: u64,
    records: u32,
) -> Result<()> {
    sink.text(" #(\n")?;
    for (name, value) in [
        ("REGISTERS", u64::from(registers)),
        ("XLEN", u64::from(options.register_bits)),
        ("ALEN", u64::from(options.address_bits)),
        ("RECORDS", u64::from(records)),
    ] {
        sink.indent(1)?;
        sink.text("parameter integer ")?;
        sink.text(name)?;
        sink.text(" = ")?;
        sink.decimal(value)?;
        sink.text(",\n")?;
    }
    sink.indent(1)?;
    sink.text("parameter [ALEN-1:0] STACK_TOP = ")?;
    sink.sized_decimal(options.address_bits, stack_top)?;
    sink.text("\n) (\n")
}

/// Writes the module every emitted record is reached through.
pub fn top(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    records: u32,
    registers: u32,
    stack_top: u64,
) -> Result<()> {
    if records == 0 {
        bail!(InvalidInput, "no record is emitted")
    }
    sink.text("module ")?;
    sink.text(&options.module_prefix)?;
    sink.text("_top")?;
    parameters(sink, options, registers, stack_top, records)?;
    sink.indent(1)?;
    sink.text("input wire clk,")?;
    sink.newline()?;
    sink.indent(1)?;
    sink.text("input wire rst,")?;
    sink.newline()?;
    sink.indent(1)?;
    sink.text("input wire start,")?;
    sink.newline()?;
    sink.indent(1)?;
    sink.text("input wire [ALEN-1:0] record,")?;
    sink.newline()?;
    for (signal, width) in SELECTED {
        sink.indent(1)?;
        sink.text("output wire ")?;
        if !width.is_empty() {
            sink.text(width)?;
            sink.text(" ")?;
        }
        sink.text(signal)?;
        sink.text(",")?;
        sink.newline()?;
    }
    for port in [
        "input wire [XLEN-1:0] mem_rdata,",
        "input wire host_ready,",
        "input wire [XLEN-1:0] host_answer",
    ] {
        sink.indent(1)?;
        sink.text(port)?;
        sink.newline()?;
    }
    sink.text(");\n")?;
    for (signal, width) in SELECTED {
        sink.indent(1)?;
        sink.text("wire ")?;
        if width.is_empty() {
            sink.text("[RECORDS-1:0] record_")?;
            sink.text(signal)?;
            sink.text(";")?;
        } else {
            sink.text(width)?;
            sink.text(" record_")?;
            sink.text(signal)?;
            sink.text(" [0:RECORDS-1];")?;
        }
        sink.newline()?;
    }
    sink.newline()?;
    for record in 0..records {
        sink.indent(1)?;
        name(sink, options, record)?;
        sink.text(" u_record_")?;
        sink.decimal(u64::from(record))?;
        sink.text(" (")?;
        sink.newline()?;
        for (port, signal) in [
            ("clk", "clk"),
            ("rst", "rst"),
            ("mem_rdata", "mem_rdata"),
            ("host_ready", "host_ready"),
            ("host_answer", "host_answer"),
        ] {
            sink.indent(2)?;
            sink.text(".")?;
            sink.text(port)?;
            sink.text("(")?;
            sink.text(signal)?;
            sink.text("),")?;
            sink.newline()?;
        }
        sink.indent(2)?;
        sink.text(".start(start && (record == ")?;
        sink.sized_decimal(options.address_bits, u64::from(record))?;
        sink.text(")),")?;
        sink.newline()?;
        for (index, (signal, _)) in SELECTED.iter().enumerate() {
            sink.indent(2)?;
            sink.text(".")?;
            sink.text(signal)?;
            sink.text("(record_")?;
            sink.text(signal)?;
            sink.text("[")?;
            sink.decimal(u64::from(record))?;
            sink.text("])")?;
            if index + 1 < SELECTED.len() {
                sink.text(",")?;
            }
            sink.newline()?;
        }
        sink.indent(1)?;
        sink.text(");")?;
        sink.newline()?;
        sink.newline()?;
    }
    for (signal, _) in SELECTED {
        sink.indent(1)?;
        sink.text("assign ")?;
        sink.text(signal)?;
        sink.text(" = record_")?;
        sink.text(signal)?;
        sink.text("[record];")?;
        sink.newline()?;
    }
    sink.text("endmodule\n")
}
