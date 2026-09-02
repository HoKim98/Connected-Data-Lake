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

use alloc::vec::Vec;

use ::polyasm_format::executable::{Opcode, OperandLayout};
use ::polytime_analysis::{
    Bodies, passes,
    steps::{Body, Step},
};
use ::polytime_core::{Result, environment::Environment};
use ::wasm_direct_core::error::bail;

use crate::options::InterpretOptions;

/// Where one run was when it entered a body.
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
    /// How many steps were taken.
    pub steps: u64,
    /// How deep the calls went.
    pub depth: u32,
}

/// Steps one program from `record` until it returns out of it.
///
/// The environment is a generic parameter and not a trait object because
/// `dyn Machine` is what a backend is handed, and one trait object does not
/// coerce into another. Naming the bound `?Sized` is what lets a caller pass
/// exactly that, and it costs nothing: what arrives is still whatever the
/// caller chose.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "interpret_run",
    level = tracing::Level::INFO,
    skip(bodies, environment, options),
    err(Display),
))]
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
        if answer.steps == options.step_limit {
            bail!(
                Interrupted,
                "a run took {} steps without returning",
                options.step_limit
            )
        }
        let body = &bodies.bodies()[here];
        if index >= body.count {
            bail!(InvalidData, "a run walked off the end of a record")
        }
        let step = &bodies.steps()[(body.first + index) as usize];
        answer.steps += 1;
        if !step.live {
            index += 1;
            continue;
        }
        match taken::<E>(
            bodies,
            step,
            environment,
            options,
            &mut stack,
        )? {
            Next::Onward => index += 1,
            Next::At(target) => index = landing(bodies, body, target)?,
            Next::Enter(record) => {
                if frames.len() as u32 == options.call_depth_limit {
                    bail!(
                        Interrupted,
                        "a run called deeper than {} frames",
                        options.call_depth_limit
                    )
                }
                frames.push(Frame {
                    record: body.record,
                    index: index + 1,
                    stack,
                });
                if frames.len() as u32 > answer.depth {
                    answer.depth = frames.len() as u32;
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
    /// Wherever this body was entered from.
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
/// program rather than a step that falls through, so it is refused here
/// instead of being read as index zero.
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
        let at = base.wrapping_add(step.immediate as u64);
        if access.load {
            let value = load::<E>(environment, at, width)?;
            let value = if access.signed {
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
            Next::Enter(read(environment, step.regs[0])? as u32)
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
        .find(|body| Bodies::range(body).contains(&(target as usize)))
    else {
        bail!(InvalidData, "a call reaches outside every body")
    };
    Ok(body.record)
}

/// Answers where a branch goes, or `None` where this step is not one.
fn branched<E>(
    step: &Step,
    environment: &mut E,
) -> Result<Option<Next>>
where
    E: Environment + ?Sized,
{
    if !step.branches() {
        return Ok(None);
    }
    let left = read(environment, step.regs[0])?;
    let right = match step.opcode.operand_layout() {
        OperandLayout::TwoRegistersTarget => {
            read(environment, step.regs[1])?
        }
        OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => immediate(step) as u64,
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
        (left & 0xffff_ffff, right & 0xffff_ffff)
    } else {
        (left, right)
    };
    let signed = |value: u64| -> i64 {
        if narrow {
            value as u32 as i32 as i64
        } else {
            value as i64
        }
    };
    Ok(match family(opcode) {
        Some(Family::Equal) => left == right,
        Some(Family::NotEqual) => left != right,
        Some(Family::LessSigned) => signed(left) < signed(right),
        Some(Family::LessOrEqualSigned) => signed(left) <= signed(right),
        Some(Family::GreaterSigned) => signed(left) > signed(right),
        Some(Family::GreaterOrEqualSigned) => signed(left) >= signed(right),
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
const fn immediate(step: &Step) -> i64 {
    match step.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => step.aux as u8 as i8 as i64,
        OperandLayout::RegisterImmediate32Target => step.aux as i32 as i64,
        OperandLayout::TwoRegistersU8 | OperandLayout::TwoRegistersU32 => {
            step.aux as i64
        }
        OperandLayout::TwoRegistersI8 => step.aux as u8 as i8 as i64,
        _ => step.immediate,
    }
}

/// Performs one arithmetic, logical or constant-placing step.
fn performed<E>(
    opcode: Opcode,
    step: &Step,
    environment: &mut E,
) -> Result<()>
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
    let folds = matches!(
        step.opcode.operand_layout(),
        OperandLayout::TwoRegistersU8
            | OperandLayout::TwoRegistersU32
            | OperandLayout::TwoRegistersI8
    );
    let right = if folds {
        immediate(step) as u64
    } else {
        read(environment, step.regs[2])?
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
const fn placed(opcode: Opcode, step: &Step) -> Option<u64> {
    Some(match opcode {
        Opcode::Xzero => 0,
        Opcode::Xone => 1,
        Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => step.immediate as u64,
        _ => return None,
    })
}

/// Answers what one single-operand step makes of its operand.
const fn single(opcode: Opcode, value: u64) -> Option<u64> {
    Some(match opcode {
        Opcode::Zext8 => value & 0xff,
        Opcode::Zext16 => value & 0xffff,
        Opcode::Zext32 => value & 0xffff_ffff,
        Opcode::Sext8 => value as u8 as i8 as i64 as u64,
        Opcode::Sext16 => value as u16 as i16 as i64 as u64,
        Opcode::Sext32 => value as u32 as i32 as i64 as u64,
        Opcode::XBnot32 => (!(value as u32)) as u64,
        Opcode::XBnot64 => !value,
        Opcode::Xneg32 => (value as u32).wrapping_neg() as u64,
        Opcode::Xneg64 => value.wrapping_neg(),
        Opcode::XAbs32 => (value as u32 as i32).wrapping_abs() as u32 as u64,
        Opcode::XAbs64 => (value as i64).wrapping_abs() as u64,
        Opcode::Xclz32 => (value as u32).leading_zeros() as u64,
        Opcode::Xclz64 => value.leading_zeros() as u64,
        Opcode::Xctz32 => (value as u32).trailing_zeros() as u64,
        Opcode::Xctz64 => value.trailing_zeros() as u64,
        Opcode::Xpopcnt32 => (value as u32).count_ones() as u64,
        Opcode::Xpopcnt64 => value.count_ones() as u64,
        Opcode::Bswap32 => (value as u32).swap_bytes() as u64,
        Opcode::Bswap64 => value.swap_bytes(),
        _ => return None,
    })
}

/// Answers what one two-operand step makes of its operands.
const fn paired(opcode: Opcode, left: u64, right: u64) -> Option<u64> {
    let narrow = left as u32;
    let other = right as u32;
    Some(match opcode {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
            narrow.wrapping_add(other) as u64
        }
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
            left.wrapping_add(right)
        }
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
            narrow.wrapping_sub(other) as u64
        }
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
            left.wrapping_sub(right)
        }
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
            narrow.wrapping_mul(other) as u64
        }
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
            left.wrapping_mul(right)
        }
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
            (narrow & other) as u64
        }
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
            left & right
        }
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
            (narrow | other) as u64
        }
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => left | right,
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
            (narrow ^ other) as u64
        }
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
            left ^ right
        }
        Opcode::Xshl32 => narrow.wrapping_shl(other) as u64,
        Opcode::Xshl64 => left.wrapping_shl(right as u32),
        Opcode::Xshr32U => narrow.wrapping_shr(other) as u64,
        Opcode::Xshr64U => left.wrapping_shr(right as u32),
        Opcode::Xshr32S => (narrow as i32).wrapping_shr(other) as u32 as u64,
        Opcode::Xshr64S => (left as i64).wrapping_shr(right as u32) as u64,
        Opcode::Xrotl32 => narrow.rotate_left(other % 32) as u64,
        Opcode::Xrotl64 => left.rotate_left((right % 64) as u32),
        Opcode::Xrotr32 => narrow.rotate_right(other % 32) as u64,
        Opcode::Xrotr64 => left.rotate_right((right % 64) as u32),
        Opcode::XDiv32U => {
            if other == 0 {
                return None;
            } else {
                (narrow / other) as u64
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
                (narrow % other) as u64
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
                (narrow as i32).wrapping_div(other as i32) as u32 as u64
            }
        }
        Opcode::XDiv64S => {
            if right == 0 {
                return None;
            } else {
                (left as i64).wrapping_div(right as i64) as u64
            }
        }
        Opcode::XRem32S => {
            if other == 0 {
                return None;
            } else {
                (narrow as i32).wrapping_rem(other as i32) as u32 as u64
            }
        }
        Opcode::XRem64S => {
            if right == 0 {
                return None;
            } else {
                (left as i64).wrapping_rem(right as i64) as u64
            }
        }
        Opcode::Xmin32U => {
            if narrow < other {
                narrow as u64
            } else {
                other as u64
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
                narrow as u64
            } else {
                other as u64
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
            if (narrow as i32) < other as i32 {
                narrow as u64
            } else {
                other as u64
            }
        }
        Opcode::Xmin64S => {
            if (left as i64) < right as i64 {
                left
            } else {
                right
            }
        }
        Opcode::Xmax32S => {
            if narrow as i32 > other as i32 {
                narrow as u64
            } else {
                other as u64
            }
        }
        Opcode::Xmax64S => {
            if left as i64 > right as i64 {
                left
            } else {
                right
            }
        }
        Opcode::Xeq32 => (narrow == other) as u64,
        Opcode::Xeq64 => (left == right) as u64,
        Opcode::Xneq32 => (narrow != other) as u64,
        Opcode::Xneq64 => (left != right) as u64,
        Opcode::Xult32 => (narrow < other) as u64,
        Opcode::Xult64 => (left < right) as u64,
        Opcode::Xulteq32 => (narrow <= other) as u64,
        Opcode::Xulteq64 => (left <= right) as u64,
        Opcode::Xslt32 => ((narrow as i32) < other as i32) as u64,
        Opcode::Xslt64 => ((left as i64) < right as i64) as u64,
        Opcode::Xslteq32 => (narrow as i32 <= other as i32) as u64,
        Opcode::Xslteq64 => (left as i64 <= right as i64) as u64,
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
    let held = (options.host_arguments as usize).min(registers);
    let mut arguments = [0_u64; 16];
    let held = held.min(arguments.len());
    for (slot, value) in
        arguments.iter_mut().zip(environment.registers().iter()).take(held)
    {
        *slot = *value;
    }
    let mut answers = [0_u64; 16];
    let written =
        environment.call(ordinal, &arguments[..held], &mut answers)?;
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
    let Some(value) = environment.registers().get(usize::from(register))
    else {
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
fn load<E>(
    environment: &mut E,
    at: u64,
    width: u32,
) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let linear = environment.linear();
    let at = at as usize;
    let Some(cells) = linear.get(at..at + width as usize) else {
        bail!(
            InvalidInput,
            "a load reaches {at}, which is outside the memory this \
             environment lent"
        )
    };
    let mut value = 0_u64;
    for (index, cell) in cells.iter().enumerate() {
        value |= u64::from(*cell) << (8 * index);
    }
    Ok(value)
}

/// Writes `width` bytes of linear memory, little end first.
fn store<E>(
    environment: &mut E,
    at: u64,
    width: u32,
    value: u64,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let linear = environment.linear();
    let at = at as usize;
    let Some(cells) = linear.get_mut(at..at + width as usize) else {
        bail!(
            InvalidInput,
            "a store reaches {at}, which is outside the memory this \
             environment lent"
        )
    };
    for (index, cell) in cells.iter_mut().enumerate() {
        *cell = (value >> (8 * index)) as u8;
    }
    Ok(())
}

/// Widens a value that was read narrow and signed.
const fn sign_extended(value: u64, width: u32) -> u64 {
    match width {
        1 => value as u8 as i8 as i64 as u64,
        2 => value as u16 as i16 as i64 as u64,
        4 => value as u32 as i32 as i64 as u64,
        _ => value,
    }
}

/// Refuses a step naming a register the file does not carry.
fn held(step: &Step, registers: usize) -> Result<()> {
    if step
        .regs
        .iter()
        .any(|register| usize::from(*register) >= registers)
    {
        bail!(
            InvalidInput,
            "a step names a register past the end of the file this \
             environment carries"
        )
    }
    Ok(())
}
