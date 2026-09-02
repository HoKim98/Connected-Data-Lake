//! One record, stepped rather than compiled.
//!
//! This is the whole of the interpreter, and the whole of the claim it makes.
//! It takes an [`Environment`] and not a
//! [`::polytime_core::machine::Machine`]: the memory a guest addresses, the
//! registers it holds, and the host it reaches are all it needs, and the
//! `emit_*` family is not in scope here at all. An interpreter that needed a
//! machine would have to be handed one; this one cannot be, and the signature
//! is where that is stated.
//!
//! # What it does not do
//!
//! Two absences are the trait boundary showing through rather than work left
//! undone.
//!
//! There is no float bank. PolyASM names two register files and
//! [`Environment::registers`] answers one, so a float step has nowhere to
//! read its operands from and is refused by name.
//!
//! There is no vector step, for the same reason and one more: a vector
//! register is wider than the file's element.

extern crate alloc;

use core::ops::Range;

use alloc::vec::Vec;

use ::polyasm_format::{
    access::{Direction, Value},
    executable::{Opcode, OperandLayout},
};
use ::polytime_backend_jit::analysis::{
    Bodies, passes,
    steps::{Body, Step},
};
use ::polytime_core::{Result, environment::Environment};
use ::wasm_direct_core::{
    error::bail,
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
};

use crate::{
    consts::{
        BYTE_WIDTH, HALF_WORD_WIDTH, LOW_WORD_MASK, WIDEST_HOST_CALL,
        WORD_WIDTH,
    },
    options::InterpretOptions,
};

/// Where one run is when it entered a body.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Frame {
    /// The body it will come back to.
    record: u32,
    /// The step of that body it will come back to.
    index: u32,
    /// The stack pointer it will come back with.
    stack: u64,
}

/// What one run answered.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Ran {
    /// How many steps are taken.
    pub steps: u64,
    /// How deep the calls went.
    pub depth: u32,
}

/// Steps one program from `record` until it returns out of it.
///
/// The environment is a generic parameter and not a trait object, so the
/// whole of a step's work monomorphises into the caller's environment.
/// Naming the bound `?Sized` costs nothing and lets a caller that does hold
/// its environment behind a pointer pass exactly that.
#[::tracing::instrument(
    name = "interpret_run",
    level = tracing::Level::INFO,
    skip(bodies, environment, options),
    err(Display),
)]
pub fn run<E>(
    bodies: &Bodies,
    record: u32,
    environment: &mut E,
    options: &InterpretOptions,
) -> Result<Ran>
where
    E: Environment + ?Sized,
{
    let windows = environment.capabilities().windows;
    let mut stack = windows.stack_base.saturating_add(windows.stack_bytes);
    let mut frames: Vec<Frame> = Vec::new();
    let mut answer = Ran::default();
    let mut here = entered(bodies, record)?;
    let mut index = 0_u32;
    loop {
        if options.step_limit == Some(answer.steps) {
            bail!(
                Interrupted,
                "a run took {} steps without returning",
                answer.steps
            )
        }
        let Some(body) = bodies.bodies().get(here) else {
            bail!(InvalidData, "a run entered a body that is not here")
        };
        if index >= body.count {
            bail!(InvalidData, "a run walked off the end of a record")
        }
        let Some(step) = body
            .first
            .checked_add(index)
            .and_then(|at| at.try_to_usize())
            .and_then(|at| bodies.steps().get(at))
        else {
            bail!(InvalidData, "a run walked past the steps of a record")
        };
        answer.steps += 1;
        if !step.live {
            index += 1;
            continue;
        }
        match taken::<E>(bodies, step, environment, options, &mut stack)? {
            Next::Onward => index += 1,
            Next::At(target) => index = landing(bodies, body, target)?,
            Next::Enter(record) => {
                if options
                    .call_depth_limit
                    .is_some_and(|limit| frames.len() == limit.to_usize())
                {
                    bail!(
                        Interrupted,
                        "a run called deeper than {} frames",
                        frames.len()
                    )
                }
                frames.push(Frame {
                    record: body.record,
                    index: index + 1,
                    stack,
                });
                let reached = u32::from_usize_or_max(frames.len());
                if reached > answer.depth {
                    answer.depth = reached;
                }
                here = entered(bodies, record)?;
                index = 0;
            }
            Next::Leave => {
                let Some(frame) = frames.pop() else {
                    return Ok(answer);
                };
                here = entered(bodies, frame.record)?;
                index = frame.index;
                stack = frame.stack;
            }
        }
    }
}

/// Where one step leaves the run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Next {
    /// The step after this one.
    Onward,
    /// The step this index names, within the same body.
    At(u32),
    /// The first step of this record.
    Enter(u32),
    /// Wherever this body is entered from.
    Leave,
}

/// Answers the body one record ordinal names.
fn entered(bodies: &Bodies, record: u32) -> Result<usize> {
    let Some(at) = bodies
        .bodies()
        .iter()
        .position(|body| body.record == record)
    else {
        bail!(
            InvalidData,
            "a run entered record {record}, which is not here"
        )
    };
    Ok(at)
}

/// Answers the target one transferring step names, or refuses.
///
/// A step whose opcode transfers but whose target never resolved is a broken
/// program. It is refused here, and never read as a step that falls
/// through at index zero.
fn transfer(step: &Step) -> Result<u32> {
    let Some(target) = step.target else {
        bail!(InvalidData, "a transfer names no step at all")
    };
    Ok(target)
}

/// Answers the step index one transfer target names in this body.
fn landing(bodies: &Bodies, body: &Body, target: u32) -> Result<u32> {
    let Some(resolved) = bodies.live_at(Some(target)) else {
        bail!(InvalidData, "a transfer names a step nothing survived")
    };
    if resolved < body.first || resolved >= body.first + body.count {
        bail!(InvalidData, "a transfer reaches outside its own record")
    }
    Ok(resolved - body.first)
}

/// Performs one step and answers where the run goes next.
fn taken<E>(
    bodies: &Bodies,
    step: &Step,
    environment: &mut E,
    options: &InterpretOptions,
    stack: &mut u64,
) -> Result<Next>
where
    E: Environment + ?Sized,
{
    held(step, environment.registers().len())?;
    if let Some(access) = passes::access(step.opcode) {
        let width = u32::from(access.width);
        let base = read(environment, step.regs[1])?;
        let at = base.wrapping_add(unsigned(step.immediate));
        if matches!(access.direction, Direction::Read) {
            let value = load::<E>(environment, at, width)?;
            let value =
                if matches!(access.value, Value::Integer { signed: true }) {
                    sign_extended(value, width)
                } else {
                    value
                };
            write(environment, step.regs[0], value)?;
        } else {
            let value = read(environment, step.regs[0])?;
            store::<E>(environment, at, width, value)?;
        }
        return Ok(Next::Onward);
    }
    if let Some(answer) = branched::<E>(step, environment)? {
        return Ok(answer);
    }
    Ok(match step.opcode {
        Opcode::Nop => Next::Onward,
        Opcode::Ret => Next::Leave,
        Opcode::Jump => Next::At(transfer(step)?),
        Opcode::Call
        | Opcode::Call1
        | Opcode::Call2
        | Opcode::Call3
        | Opcode::Call4 => Next::Enter(record_of(bodies, step)?),
        Opcode::CallIndirect => {
            Next::Enter(low(read(environment, step.regs[0])?))
        }
        Opcode::CallIndirectHost => {
            host::<E>(environment, step.aux, options)?;
            Next::Onward
        }
        Opcode::Trap => bail!(
            PermissionDenied,
            "a run reached a refusal the guest placed at {}",
            step.pc
        ),
        Opcode::PushFrame | Opcode::PopFrame => Next::Onward,
        Opcode::StackAlloc32 => {
            *stack = stack.wrapping_sub(u64::from(step.aux));
            Next::Onward
        }
        Opcode::StackFree32 => {
            *stack = stack.wrapping_add(u64::from(step.aux));
            Next::Onward
        }
        Opcode::XmovFp => {
            write(environment, step.regs[0], *stack)?;
            Next::Onward
        }
        opcode => {
            performed::<E>(opcode, step, environment)?;
            Next::Onward
        }
    })
}

/// Answers the record one call enters.
fn record_of(bodies: &Bodies, step: &Step) -> Result<u32> {
    let Some(target) = bodies.live_at(step.target) else {
        bail!(InvalidData, "a call names nothing that survived")
    };
    let Some(body) = bodies
        .bodies()
        .iter()
        .find(|body| Bodies::range(body).contains(&target.to_usize()))
    else {
        bail!(InvalidData, "a call reaches outside every body")
    };
    Ok(body.record)
}

/// Answers where a branch goes, or `None` where this step is not one.
fn branched<E>(step: &Step, environment: &mut E) -> Result<Option<Next>>
where
    E: Environment + ?Sized,
{
    if !step.branches() {
        return Ok(None);
    }
    let left = read(environment, step.regs[0])?;
    let right = match step.opcode.operand_layout() {
        OperandLayout::TwoRegistersTarget => read(environment, step.regs[1])?,
        OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => unsigned(immediate(step)),
        _ => 0,
    };
    let taken = match step.opcode {
        Opcode::BrIf => left != 0,
        Opcode::BrIfNot => left == 0,
        _ => compared(step.opcode, left, right)?,
    };
    Ok(Some(if taken {
        Next::At(transfer(step)?)
    } else {
        Next::Onward
    }))
}

/// Answers whether one comparison holds.
fn compared(opcode: Opcode, left: u64, right: u64) -> Result<bool> {
    let narrow = narrow_branch(opcode);
    let (left, right) = if narrow {
        (left & LOW_WORD_MASK, right & LOW_WORD_MASK)
    } else {
        (left, right)
    };
    let read_signed = |value: u64| -> i64 {
        if narrow {
            signed_low(value).to_i64()
        } else {
            signed(value)
        }
    };
    Ok(match family(opcode) {
        Some(Family::Equal) => left == right,
        Some(Family::NotEqual) => left != right,
        Some(Family::LessSigned) => read_signed(left) < read_signed(right),
        Some(Family::LessOrEqualSigned) => {
            read_signed(left) <= read_signed(right)
        }
        Some(Family::GreaterSigned) => read_signed(left) > read_signed(right),
        Some(Family::GreaterOrEqualSigned) => {
            read_signed(left) >= read_signed(right)
        }
        Some(Family::LessUnsigned) => left < right,
        Some(Family::LessOrEqualUnsigned) => left <= right,
        Some(Family::GreaterUnsigned) => left > right,
        Some(Family::GreaterOrEqualUnsigned) => left >= right,
        None => bail!(
            Unsupported,
            "{opcode:?} is not a comparison this interpreter performs"
        ),
    })
}

/// Which comparison one branch tag names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Family {
    /// The operands are equal.
    Equal,
    /// The operands differ.
    NotEqual,
    /// The left is below the right, read as signed.
    LessSigned,
    /// The left is at most the right, read as signed.
    LessOrEqualSigned,
    /// The left is above the right, read as signed.
    GreaterSigned,
    /// The left is at least the right, read as signed.
    GreaterOrEqualSigned,
    /// The left is below the right, read as unsigned.
    LessUnsigned,
    /// The left is at most the right, read as unsigned.
    LessOrEqualUnsigned,
    /// The left is above the right, read as unsigned.
    GreaterUnsigned,
    /// The left is at least the right, read as unsigned.
    GreaterOrEqualUnsigned,
}

/// Answers the comparison one branch tag carries.
const fn family(opcode: Opcode) -> Option<Family> {
    Some(match opcode {
        Opcode::BrIfXeq32
        | Opcode::BrIfXeq64
        | Opcode::BrIfXeq32I8
        | Opcode::BrIfXeq32I32
        | Opcode::BrIfXeq64I8
        | Opcode::BrIfXeq64I32 => Family::Equal,
        Opcode::BrIfXneq32
        | Opcode::BrIfXneq64
        | Opcode::BrIfXneq32I8
        | Opcode::BrIfXneq32I32
        | Opcode::BrIfXneq64I8
        | Opcode::BrIfXneq64I32 => Family::NotEqual,
        Opcode::BrIfXslt32
        | Opcode::BrIfXslt64
        | Opcode::BrIfXslt32I8
        | Opcode::BrIfXslt32I32
        | Opcode::BrIfXslt64I8
        | Opcode::BrIfXslt64I32 => Family::LessSigned,
        Opcode::BrIfXslteq32
        | Opcode::BrIfXslteq64
        | Opcode::BrIfXslteq32I8
        | Opcode::BrIfXslteq32I32
        | Opcode::BrIfXslteq64I8
        | Opcode::BrIfXslteq64I32 => Family::LessOrEqualSigned,
        Opcode::BrIfXsgt32I8
        | Opcode::BrIfXsgt32I32
        | Opcode::BrIfXsgt64I8
        | Opcode::BrIfXsgt64I32 => Family::GreaterSigned,
        Opcode::BrIfXsgteq32I8
        | Opcode::BrIfXsgteq32I32
        | Opcode::BrIfXsgteq64I8
        | Opcode::BrIfXsgteq64I32 => Family::GreaterOrEqualSigned,
        Opcode::BrIfXult32
        | Opcode::BrIfXult64
        | Opcode::BrIfXult32U8
        | Opcode::BrIfXult32U32
        | Opcode::BrIfXult64U8
        | Opcode::BrIfXult64U32 => Family::LessUnsigned,
        Opcode::BrIfXulteq32
        | Opcode::BrIfXulteq64
        | Opcode::BrIfXulteq32U8
        | Opcode::BrIfXulteq32U32
        | Opcode::BrIfXulteq64U8
        | Opcode::BrIfXulteq64U32 => Family::LessOrEqualUnsigned,
        Opcode::BrIfXugt32U8
        | Opcode::BrIfXugt32U32
        | Opcode::BrIfXugt64U8
        | Opcode::BrIfXugt64U32 => Family::GreaterUnsigned,
        Opcode::BrIfXugteq32U8
        | Opcode::BrIfXugteq32U32
        | Opcode::BrIfXugteq64U8
        | Opcode::BrIfXugteq64U32 => Family::GreaterOrEqualUnsigned,
        _ => return None,
    })
}

/// Answers whether one branch compares the low half of its operands.
const fn narrow_branch(opcode: Opcode) -> bool {
    let tag = opcode.tag();
    tag <= Opcode::BrIfXulteq32.tag()
        || (tag >= Opcode::BrIfXeq32I8.tag()
            && tag <= Opcode::BrIfXugteq32U32.tag())
}

/// Answers the constant one branch or arithmetic step carries.
fn immediate(step: &Step) -> i64 {
    match step.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target
        | OperandLayout::TwoRegistersI8 => {
            lowest_byte_of_word(step.aux).to_signed().to_i64()
        }
        OperandLayout::RegisterImmediate32Target => {
            step.aux.to_signed().to_i64()
        }
        OperandLayout::TwoRegistersU8 | OperandLayout::TwoRegistersU32 => {
            step.aux.to_i64()
        }
        _ => step.immediate,
    }
}

/// Performs one arithmetic, logical or constant-placing step.
///
/// The right operand is a register for most shapes and a number for three of
/// them. Two spell that number in the step's own immediate; the third, a
/// `PackedU6` shift, spells it in the third register slot, which
/// [`::polyasm_format::bank::Banks`] declares to be no register at all.
/// Reading that slot as one made every constant shift the LLVM frontend emits
/// read whichever register the amount happened to number, so it is taken as
/// the amount it is.
fn performed<E>(opcode: Opcode, step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    if let Some(value) = placed(opcode, step) {
        write(environment, step.regs[0], value)?;
        return Ok(());
    }
    if opcode == Opcode::Xmov {
        let value = read(environment, step.regs[1])?;
        write(environment, step.regs[0], value)?;
        return Ok(());
    }
    let left = read(environment, step.regs[1])?;
    if let Some(answer) = single(opcode, left) {
        write(environment, step.regs[0], answer)?;
        return Ok(());
    }
    let right = match step.opcode.operand_layout() {
        OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::TwoRegistersI8 => unsigned(immediate(step)),
        OperandLayout::PackedU6 => u64::from(step.regs[2]),
        _ => read(environment, step.regs[2])?,
    };
    let Some(answer) = paired(opcode, left, right) else {
        bail!(
            Unsupported,
            "{opcode:?} is not a step this interpreter performs: it holds one \
             register file and PolyASM names two"
        )
    };
    write(environment, step.regs[0], answer)?;
    Ok(())
}

/// Answers the value one constant-placing step names.
fn placed(opcode: Opcode, step: &Step) -> Option<u64> {
    Some(match opcode {
        Opcode::Xzero => u64::ZERO,
        Opcode::Xone => u64::ONE,
        Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => unsigned(step.immediate),
        _ => return None,
    })
}

/// Answers what one single-operand step makes of its operand.
fn single(opcode: Opcode, value: u64) -> Option<u64> {
    Some(match opcode {
        Opcode::Zext8 => lowest_byte(value).to_u64(),
        Opcode::Zext16 => lowest_half_word(value).to_u64(),
        Opcode::Zext32 => low(value).to_u64(),
        Opcode::Sext8 => sign_extended(value, BYTE_WIDTH),
        Opcode::Sext16 => sign_extended(value, HALF_WORD_WIDTH),
        Opcode::Sext32 => sign_extended(value, WORD_WIDTH),
        Opcode::XBnot32 => wide(!low(value)),
        Opcode::XBnot64 => !value,
        Opcode::Xneg32 => wide(low(value).wrapping_neg()),
        Opcode::Xneg64 => value.wrapping_neg(),
        Opcode::XAbs32 => wide(signed_low(value).wrapping_abs().to_unsigned()),
        Opcode::XAbs64 => signed(value).wrapping_abs().to_unsigned(),
        Opcode::Xclz32 => low(value).leading_zeros().to_u64(),
        Opcode::Xclz64 => value.leading_zeros().to_u64(),
        Opcode::Xctz32 => low(value).trailing_zeros().to_u64(),
        Opcode::Xctz64 => value.trailing_zeros().to_u64(),
        Opcode::Xpopcnt32 => low(value).count_ones().to_u64(),
        Opcode::Xpopcnt64 => value.count_ones().to_u64(),
        Opcode::Bswap32 => wide(low(value).swap_bytes()),
        Opcode::Bswap64 => value.swap_bytes(),
        _ => return None,
    })
}

/// Answers what one two-operand step makes of its operands.
fn paired(opcode: Opcode, left: u64, right: u64) -> Option<u64> {
    let narrow = low(left);
    let other = low(right);
    Some(match opcode {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
            wide(narrow.wrapping_add(other))
        }
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
            left.wrapping_add(right)
        }
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
            wide(narrow.wrapping_sub(other))
        }
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
            left.wrapping_sub(right)
        }
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
            wide(narrow.wrapping_mul(other))
        }
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
            left.wrapping_mul(right)
        }
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
            wide(narrow & other)
        }
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
            left & right
        }
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
            wide(narrow | other)
        }
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => left | right,
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
            wide(narrow ^ other)
        }
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
            left ^ right
        }
        Opcode::Xshl32 | Opcode::Xshl32U6 => wide(narrow.wrapping_shl(other)),
        Opcode::Xshl64 | Opcode::Xshl64U6 => left.wrapping_shl(low(right)),
        Opcode::Xshr32U | Opcode::Xshr32UU6 => wide(narrow.wrapping_shr(other)),
        Opcode::Xshr64U | Opcode::Xshr64UU6 => left.wrapping_shr(low(right)),
        Opcode::Xshr32S | Opcode::Xshr32SU6 => {
            wide(narrow.to_signed().wrapping_shr(other).to_unsigned())
        }
        Opcode::Xshr64S | Opcode::Xshr64SU6 => {
            signed(left).wrapping_shr(low(right)).to_unsigned()
        }
        Opcode::Xrotl32 => wide(narrow.rotate_left(other % u32::BITS)),
        Opcode::Xrotl64 => left.rotate_left(low(right) % u64::BITS),
        Opcode::Xrotr32 => wide(narrow.rotate_right(other % u32::BITS)),
        Opcode::Xrotr64 => left.rotate_right(low(right) % u64::BITS),
        Opcode::XDiv32U => {
            if other == 0 {
                return None;
            } else {
                wide(narrow / other)
            }
        }
        Opcode::XDiv64U => {
            if right == 0 {
                return None;
            } else {
                left / right
            }
        }
        Opcode::XRem32U => {
            if other == 0 {
                return None;
            } else {
                wide(narrow % other)
            }
        }
        Opcode::XRem64U => {
            if right == 0 {
                return None;
            } else {
                left % right
            }
        }
        Opcode::XDiv32S => {
            if other == 0 {
                return None;
            } else {
                wide(
                    narrow
                        .to_signed()
                        .wrapping_div(other.to_signed())
                        .to_unsigned(),
                )
            }
        }
        Opcode::XDiv64S => {
            if right == 0 {
                return None;
            } else {
                signed(left).wrapping_div(signed(right)).to_unsigned()
            }
        }
        Opcode::XRem32S => {
            if other == 0 {
                return None;
            } else {
                wide(
                    narrow
                        .to_signed()
                        .wrapping_rem(other.to_signed())
                        .to_unsigned(),
                )
            }
        }
        Opcode::XRem64S => {
            if right == 0 {
                return None;
            } else {
                signed(left).wrapping_rem(signed(right)).to_unsigned()
            }
        }
        Opcode::Xmin32U => {
            if narrow < other {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmin64U => {
            if left < right {
                left
            } else {
                right
            }
        }
        Opcode::Xmax32U => {
            if narrow > other {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmax64U => {
            if left > right {
                left
            } else {
                right
            }
        }
        Opcode::Xmin32S => {
            if narrow.to_signed() < other.to_signed() {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmin64S => {
            if signed(left) < signed(right) {
                left
            } else {
                right
            }
        }
        Opcode::Xmax32S => {
            if narrow.to_signed() > other.to_signed() {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmax64S => {
            if signed(left) > signed(right) {
                left
            } else {
                right
            }
        }
        Opcode::Xeq32 => held_by(narrow == other),
        Opcode::Xeq64 => held_by(left == right),
        Opcode::Xneq32 => held_by(narrow != other),
        Opcode::Xneq64 => held_by(left != right),
        Opcode::Xult32 => held_by(narrow < other),
        Opcode::Xult64 => held_by(left < right),
        Opcode::Xulteq32 => held_by(narrow <= other),
        Opcode::Xulteq64 => held_by(left <= right),
        Opcode::Xslt32 => held_by(narrow.to_signed() < other.to_signed()),
        Opcode::Xslt64 => held_by(signed(left) < signed(right)),
        Opcode::Xslteq32 => held_by(narrow.to_signed() <= other.to_signed()),
        Opcode::Xslteq64 => held_by(signed(left) <= signed(right)),
        _ => return None,
    })
}

/// Hands one host call the registers the calling convention passes in.
fn host<E>(
    environment: &mut E,
    ordinal: u32,
    options: &InterpretOptions,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let registers = environment.registers().len();
    let held = options.host_arguments.to_usize().min(registers);
    let mut arguments = [u64::ZERO; WIDEST_HOST_CALL];
    let held = held.min(arguments.len());
    for (slot, value) in arguments
        .iter_mut()
        .zip(environment.registers().iter())
        .take(held)
    {
        *slot = *value;
    }
    let mut answers = [u64::ZERO; WIDEST_HOST_CALL];
    let Some(carried) = arguments.get(..held) else {
        bail!(
            InvalidInput,
            "a host call names more arguments than it holds"
        )
    };
    let written = environment.call(ordinal, carried, &mut answers)?;
    for (slot, value) in environment
        .registers()
        .iter_mut()
        .zip(answers.iter())
        .take(written.min(registers))
    {
        *slot = *value;
    }
    Ok(())
}

/// Reads one guest register.
///
/// Answers a `Result` because the file is a slice: [`held`] refuses a step
/// naming a register past its end before anything reads one, and this is what
/// says so at the point of the read rather than trusting that it ran.
fn read<E>(environment: &mut E, register: u8) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let Some(value) = environment.registers().get(usize::from(register)) else {
        bail!(
            InvalidInput,
            "a step reads register {register}, which is past the end of the \
             file this environment carries"
        )
    };
    Ok(*value)
}

/// Writes one guest register.
///
/// Answers a `Result` for the same reason [`read`] does: a slice has no
/// compile-time width, so the one register that is out of range is refused
/// rather than trapping the process.
fn write<E>(environment: &mut E, register: u8, value: u64) -> Result<()>
where
    E: Environment + ?Sized,
{
    let Some(slot) = environment.registers().get_mut(usize::from(register))
    else {
        bail!(
            InvalidInput,
            "a step writes register {register}, which is past the end of the \
             file this environment carries"
        )
    };
    *slot = value;
    Ok(())
}

/// Reads `width` bytes of linear memory, little end first.
fn load<E>(environment: &mut E, at: u64, width: u32) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let linear = environment.linear();
    let Some(cells) = reached(at, width).and_then(|span| linear.get(span))
    else {
        bail!(
            InvalidInput,
            "a load reaches {at}, which is outside the memory this \
             environment lent"
        )
    };
    let mut bytes = [u8::ZERO; size_of::<u64>()];
    for (slot, cell) in bytes.iter_mut().zip(cells.iter()) {
        *slot = *cell;
    }
    Ok(u64::from_le_bytes(bytes))
}

/// Writes `width` bytes of linear memory, little end first.
fn store<E>(environment: &mut E, at: u64, width: u32, value: u64) -> Result<()>
where
    E: Environment + ?Sized,
{
    let linear = environment.linear();
    let Some(cells) = reached(at, width).and_then(|span| linear.get_mut(span))
    else {
        bail!(
            InvalidInput,
            "a store reaches {at}, which is outside the memory this \
             environment lent"
        )
    };
    for (cell, byte) in cells.iter_mut().zip(value.to_le_bytes()) {
        *cell = byte;
    }
    Ok(())
}

/// Widens a value that is read narrow and signed.
fn sign_extended(value: u64, width: u32) -> u64 {
    match width {
        BYTE_WIDTH => lowest_byte(value).to_signed().to_i64().to_unsigned(),
        HALF_WORD_WIDTH => {
            lowest_half_word(value).to_signed().to_i64().to_unsigned()
        }
        WORD_WIDTH => signed_low(value).to_i64().to_unsigned(),
        _ => value,
    }
}

/// Answers the span of linear memory one access of `width` bytes at `at`
/// covers, or `None` where that span does not fit the host's own addressing.
///
/// A guest address is 64 bits wide whatever the host is, so the narrowing to
/// a slice index is a real one and is answered as absence rather than taken
/// on trust. The end is added before the narrowing so that an access whose
/// last byte wraps is refused rather than folded back to a low address.
fn reached(at: u64, width: u32) -> Option<Range<usize>> {
    let end = at.checked_add(width.to_u64())?;
    Some(at.try_to_usize()?..end.try_to_usize()?)
}

/// Answers one comparison's result in the width a register holds.
///
/// PolyASM's comparison steps write one or zero into a 64-bit register, so
/// the two values are the whole of the answer and naming them here keeps the
/// twelve comparisons that share this shape from spelling the widening
/// twelve times.
#[inline]
fn held_by(holds: bool) -> u64 {
    if holds { u64::ONE } else { u64::ZERO }
}

/// The lowest byte of a register.
///
/// The narrowing is spelled through the bytes the value already has rather
/// than through a truncating conversion, so what is kept and what is dropped
/// is written down instead of implied.
#[inline]
const fn lowest_byte(value: u64) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// The lowest byte of a 32-bit operand field.
///
/// The immediate a `TwoRegistersI8` step carries is stored in a 32-bit
/// auxiliary field and means only its lowest byte, so the other three are
/// dropped here where that is visible.
#[inline]
const fn lowest_byte_of_word(value: u32) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// The lowest two bytes of a register.
#[inline]
const fn lowest_half_word(value: u64) -> u16 {
    let [first, second, ..] = value.to_le_bytes();
    u16::from_le_bytes([first, second])
}

/// The low half of a register, which is the operand a 32-bit step reads.
///
/// A 32-bit step leaves the high half of its operand out of the operation
/// entirely, so dropping it is the operation itself, and this is where that
/// is said once for every step that does it.
#[inline]
const fn low(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

/// The low half of a register read as signed.
#[inline]
fn signed_low(value: u64) -> i32 {
    low(value).to_signed()
}

/// A register read as signed.
#[inline]
fn signed(value: u64) -> i64 {
    value.to_signed()
}

/// A signed answer placed back into a register.
#[inline]
fn unsigned(value: i64) -> u64 {
    value.to_unsigned()
}

/// A 32-bit answer placed back into a register, its high half cleared.
///
/// PolyASM's 32-bit steps define the high half of their result as zero, so
/// the widening is part of the step's meaning and not a convenience.
#[inline]
fn wide(value: u32) -> u64 {
    value.to_u64()
}

/// Refuses a step naming a register the file does not carry.
///
/// Only the slots [`::polyasm_format::bank::Banks`] declares to be registers
/// are checked, because the rest are not register numbers at all: a
/// `PackedU6` shift carries its amount in the third slot as a number, and a
/// step naming fewer registers than a slot array holds leaves the slots after
/// them empty. Reading those as registers refused every sixty-four-bit shift
/// by thirty-two or more, which is a legal amount and not a register.
fn held(step: &Step, registers: usize) -> Result<()> {
    if step.regs.iter().zip(step.opcode.banks().slots()).any(
        |(register, bank)| {
            bank.is_some() && usize::from(*register) >= registers
        },
    ) {
        bail!(
            InvalidInput,
            "a step names a register past the end of the file this \
             environment carries"
        )
    }
    Ok(())
}
