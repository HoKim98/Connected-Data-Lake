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
//! # Which file a step's operand comes from
//!
//! PolyASM names three register files and
//! [`::polyasm_format::executable::Opcode::banks`] declares, slot by slot,
//! which one each operand names. That declaration is the only thing consulted
//! here: [`read_slot`] and [`write_slot`] ask it for every operand, so
//! `Fadd64` reaches [`Environment::floats`] and `Feq64` writes the integer
//! file, and neither is settled by how the opcode is spelled.
//!
//! The access path reaches the same two, which is what a float load needs. It
//! read and wrote the integer file directly once, and every `Fload` then put
//! a whole word into the integer register numbered the same as the floating
//! one the guest named. A decode round trip cannot tell that apart, and
//! neither can a run whose fixture never loads a float.
//!
//! The vector file is reached through [`crate::vector`] and never through
//! [`read_slot`], because a vector register is wider than the word that
//! answers. A slot the registry names [`::polyasm_format::bank::Bank::Vector`]
//! is still refused by name here, and that refusal is now the one a step
//! outside the settled thirty-six meets rather than the one every vector step
//! met.

extern crate alloc;

use core::ops::Range;

use alloc::vec::Vec;

use ::polyasm_format::{
    access::{Direction, Value},
    bank::Bank,
    executable::{Opcode, OperandLayout, STACK_POINTER},
};
use ::polytime_backend_jit::analysis::{
    Bodies, passes,
    steps::{Body, Step},
};
use ::polytime_core::{
    Result,
    environment::Environment,
    plugin::{Guard, Refusal},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
};

use crate::{
    consts::{
        ADDRESS_SLOT, ARGUMENT_WINDOW, BYTE_WIDTH, HALF_WORD_WIDTH,
        LOW_WORD_MASK, VALUE_SLOT, WIDEST_HOST_CALL, WORD_WIDTH,
    },
    options::InterpretOptions,
    vector,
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
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "interpret_run",
    level = tracing::Level::INFO,
    skip(bodies, environment, options, plugin),
    err(Display),
))]
pub fn run<E, G>(
    bodies: &Bodies,
    record: u32,
    environment: &mut E,
    options: &InterpretOptions,
    plugin: &G,
) -> Result<Ran>
where
    E: Environment + ?Sized,
    G: Guard + ?Sized,
{
    let windows = environment.capabilities().windows;
    let pointer = stack_pointer()?;
    write(
        environment,
        pointer,
        windows.stack_base.saturating_add(windows.stack_bytes),
    )?;
    let mut frames: Vec<Frame> = Vec::new();
    let mut answer = Ran::default();
    let mut here = entered(bodies, record)?;
    let mut index = 0_u32;
    loop {
        let Some(body) = bodies.bodies().get(here) else {
            bail!(InvalidData, "a run entered a body that is not here")
        };
        if !plugin.admits_steps(answer.steps) {
            plugin.refuse(body.record, index, Refusal::Steps)?;
            bail!(
                Interrupted,
                "a run took {} steps without returning",
                answer.steps
            )
        }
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
        match taken::<E>(bodies, step, environment, options)? {
            Next::Onward => index += 1,
            Next::At(target) => index = landing(bodies, body, target)?,
            Next::Enter(record) => {
                frames.push(Frame {
                    record: body.record,
                    index: index + 1,
                    stack: read(environment, pointer)?,
                });
                let reached = u32::from_usize_or_max(frames.len());
                if !plugin.admits_depth(reached) {
                    plugin.refuse(body.record, index, Refusal::Depth)?;
                    bail!(
                        Interrupted,
                        "a run called deeper than {reached} frames"
                    )
                }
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
                write(environment, pointer, frame.stack)?;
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
) -> Result<Next>
where
    E: Environment + ?Sized,
{
    held(step, environment.registers().len())?;
    if let Some(shape) = vector::named(step.opcode) {
        vector::performed::<E>(shape, bodies, step, environment)?;
        return Ok(Next::Onward);
    }
    if let Some(access) = passes::access(step.opcode) {
        let width = u32::from(access.width);
        let base = read_slot::<E>(environment, step, ADDRESS_SLOT)?;
        let at = base.wrapping_add(unsigned(step.immediate));
        if matches!(access.direction, Direction::Read) {
            let value = load::<E>(environment, at, width)?;
            let value =
                if matches!(access.value, Value::Integer { signed: true }) {
                    sign_extended(value, width)
                } else {
                    value
                };
            write_slot::<E>(environment, step, VALUE_SLOT, value)?;
        } else {
            let value = read_slot::<E>(environment, step, VALUE_SLOT)?;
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
        | Opcode::Call4 => {
            placed_arguments::<E>(step, environment)?;
            Next::Enter(record_of(bodies, step)?)
        }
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
            let pointer = stack_pointer()?;
            let stack = read(environment, pointer)?;
            write(
                environment,
                pointer,
                stack.wrapping_sub(u64::from(step.aux)),
            )?;
            Next::Onward
        }
        Opcode::StackFree32 => {
            let pointer = stack_pointer()?;
            let stack = read(environment, pointer)?;
            write(
                environment,
                pointer,
                stack.wrapping_add(u64::from(step.aux)),
            )?;
            Next::Onward
        }
        Opcode::XmovFp => {
            let stack = read(environment, stack_pointer()?)?;
            write(environment, step.regs[0], stack)?;
            Next::Onward
        }
        opcode => {
            performed::<E>(opcode, step, environment)?;
            Next::Onward
        }
    })
}

/// Moves the registers one call names into the registers the ABI passes in.
///
/// `Call1` through `Call4` are a call *and* the moves before it: the format
/// spells `call2 arg1, arg2` for "the first argument is in `arg1`, the second
/// in `arg2`, now enter", and a reader that entered without moving them hands
/// the callee whatever the argument registers last held. Plain `Call` names
/// none and moves nothing, which is what a caller holding them in place
/// writes.
///
/// Every source is read before any destination is written, and that is not a
/// tidiness: the destinations are the first registers of the file, so a
/// source may *be* a destination of an earlier argument. `call2 x24, x0`
/// means the second argument is the value `x0` holds now, and writing
/// `x0 = x24` first would pass that value twice.
///
/// How many registers one of these names is the registry's answer, read off
/// the operand schema, so a fifth spelling is carried by this without a word.
fn placed_arguments<E>(step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    let OperandLayout::RegistersTarget(named) = step.opcode.operand_layout()
    else {
        return Ok(());
    };
    let mut held = [u64::ZERO; ARGUMENT_WINDOW];
    let Some(sources) = step.regs.get(..usize::from(named)) else {
        bail!(InvalidData, "a call names more registers than a step holds")
    };
    for (slot, source) in held.iter_mut().zip(sources) {
        *slot = read(environment, *source)?;
    }
    for (destination, value) in held.iter().enumerate().take(sources.len()) {
        let Some(register) = u8::try_from_usize(destination) else {
            bail!(InvalidData, "a call names more arguments than a register")
        };
        write(environment, register, *value)?;
    }
    Ok(())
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
///
/// The two branch shapes are answered here and nowhere else, because a branch
/// is the one thing that carries two numbers: the decoder puts the value
/// compared against in the auxiliary word and the step it reaches in the
/// immediate, so a reader that took the immediate would compare against the
/// destination.
///
/// Every other shape is [`::polytime_backend_jit::walk::immediate_of`]'s
/// answer and never a second reading of the same layouts. A copy of that
/// table stood here and disagreed with it at exactly the two shapes nothing
/// in this tree had ever run: a `U8` and an `I8` arithmetic step keep their
/// operand in the immediate and this looked in the auxiliary word, which no
/// decode ever writes for them, so `Xsub64U8` subtracted nothing and the
/// register it wrote never moved. A decode round trip cannot tell that apart,
/// because both fields survive it; only performing the step can.
fn immediate(step: &Step) -> i64 {
    match step.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            lowest_byte_of_word(step.aux).to_signed().to_i64()
        }
        OperandLayout::RegisterImmediate32Target => {
            step.aux.to_signed().to_i64()
        }
        _ => ::polytime_backend_jit::walk::immediate_of(step),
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
    if let Some(answer) = chosen(opcode, step, environment)? {
        write(environment, step.regs[0], answer)?;
        return Ok(());
    }
    if multiplied_wide::<E>(opcode, step, environment)? {
        return Ok(());
    }
    if floated::<E>(opcode, step, environment)? {
        return Ok(());
    }
    if wide_scalar::<E>(opcode, step, environment)? {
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

/// Performs one full-width multiplication, and says whether it is one.
///
/// PolyASM spells this `widemul low, high, left, right`: two destinations and
/// then the two operands, which is the one shape in the file where the first
/// two slots are both written. Both halves of a one-hundred-and-twenty-eight
/// bit product are named because that is what a caller asking whether a
/// sixty-four bit multiplication overflowed needs, and forming it as two
/// sixty-four bit steps is what this exists to avoid.
///
/// A step whose two destinations are the same register keeps the high half,
/// because the low one is written first and the high one after it, which is
/// the order every machine here emits.
fn multiplied_wide<E>(
    opcode: Opcode,
    step: &Step,
    environment: &mut E,
) -> Result<bool>
where
    E: Environment + ?Sized,
{
    let reads_signed = match opcode {
        Opcode::Xwidemul64S => true,
        Opcode::Xwidemul64U => false,
        _ => return Ok(false),
    };
    let left = read(environment, step.regs[2])?;
    let right = read(environment, step.regs[3])?;
    let product = if reads_signed {
        i128::from(signed(left)).wrapping_mul(i128::from(signed(right)))
    } else {
        u128::from(left)
            .wrapping_mul(u128::from(right))
            .cast_signed()
    };
    let [low, high] = halves(product);
    write(environment, step.regs[0], low)?;
    write(environment, step.regs[1], high)?;
    Ok(true)
}

/// Performs one step that works a value wider than a register, and says
/// whether it is one.
///
/// Four shapes, and what each one means is read off the machine that emits
/// it rather than off its spelling. `Xadd128` names six registers because a
/// hundred-and-twenty-eight bit sum takes two halves in and two halves out,
/// and the order is the one `emit_add_wide` declares: the two answers first,
/// then the left pair, then the right pair. `XMulHi64S` forms the same wide
/// product [`multiplied_wide`] does and keeps only its high half, which is
/// what makes it the one step that says whether a sixty-four bit
/// multiplication carried anything.
///
/// The LLVM lane emits three of these for every `i128` addition, subtraction
/// and multiplication a guest carries. Nothing walked any of them, which
/// leaves all three unjudged.
///
/// `Xbmask32`, `Xbmask64` and the two overflow-trapping additions are absent,
/// and stay absent: no machine in this tree emits one, so nothing here states
/// what they mean, and a reading invented at this end would be this judge
/// deciding the answer it exists to check.
fn wide_scalar<E>(
    opcode: Opcode,
    step: &Step,
    environment: &mut E,
) -> Result<bool>
where
    E: Environment + ?Sized,
{
    match opcode {
        Opcode::Xadd128 | Opcode::Xsub128 => {
            let left = joined(
                read(environment, step.regs[2])?,
                read(environment, step.regs[3])?,
            );
            let right = joined(
                read(environment, step.regs[4])?,
                read(environment, step.regs[5])?,
            );
            let answer = if opcode == Opcode::Xadd128 {
                left.wrapping_add(right)
            } else {
                left.wrapping_sub(right)
            };
            let [low, high] = halves(answer.cast_signed());
            write(environment, step.regs[0], low)?;
            write(environment, step.regs[1], high)?;
            Ok(true)
        }
        Opcode::XMulHi64S | Opcode::XMulHi64U => {
            let left = read(environment, step.regs[1])?;
            let right = read(environment, step.regs[2])?;
            let product = if opcode == Opcode::XMulHi64S {
                i128::from(signed(left)).wrapping_mul(i128::from(signed(right)))
            } else {
                u128::from(left)
                    .wrapping_mul(u128::from(right))
                    .cast_signed()
            };
            let [_, high] = halves(product);
            write(environment, step.regs[0], high)?;
            Ok(true)
        }
        Opcode::Xmadd32 | Opcode::Xmadd64 => {
            let left = read(environment, step.regs[1])?;
            let right = read(environment, step.regs[2])?;
            let addend = read(environment, step.regs[3])?;
            let answer = if opcode == Opcode::Xmadd32 {
                wide(
                    low(left)
                        .wrapping_mul(low(right))
                        .wrapping_add(low(addend)),
                )
            } else {
                left.wrapping_mul(right).wrapping_add(addend)
            };
            write(environment, step.regs[0], answer)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Answers one value wider than a register from its low and its high half.
///
/// The bytes are taken rather than shifted, for the reason [`halves`] takes
/// them: the amount that moves a high half into place is the one amount the
/// narrower type cannot name, and arithmetic written to avoid it is
/// arithmetic a reader has to check.
fn joined(low: u64, high: u64) -> u128 {
    let [a, b, c, d, e, f, g, h] = low.to_le_bytes();
    let [i, j, k, l, m, n, o, p] = high.to_le_bytes();
    u128::from_le_bytes([a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p])
}

/// Answers one wide product as its low and its high half.
///
/// The bytes are taken rather than shifted, because a shift of sixty-four is
/// the one amount a sixty-four bit shift cannot name and the arithmetic that
/// avoids it is arithmetic a reader has to check.
fn halves(product: i128) -> [u64; 2] {
    let bytes = product.to_le_bytes();
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = bytes;
    [
        u64::from_le_bytes([a, b, c, d, e, f, g, h]),
        u64::from_le_bytes([i, j, k, l, m, n, o, p]),
    ]
}

/// Performs one floating step, and says whether it is one.
///
/// The operands come through [`read_slot`] and the answer goes back through
/// [`write_slot`], so which file each one belongs to is the registry's answer
/// and never this function's: `Feq64` reads two floats and writes an integer,
/// and nothing here has to say so twice.
///
/// A narrow step is performed at thirty-two bits and widened back, because a
/// register is sixty-four bits wide and an `f32` occupies its low half; doing
/// it at sixty-four would answer a number no `f32` holds.
///
/// The comparisons answer `false` on a NaN operand and never a refusal, which
/// is what the ordered comparisons mean. PolyASM spells the four ordered ones
/// and leaves the unordered ones to be built out of them, so a lowering that
/// wants `UNO` writes the negation itself.
fn floated<E>(opcode: Opcode, step: &Step, environment: &mut E) -> Result<bool>
where
    E: Environment + ?Sized,
{
    if opcode == Opcode::Fmov {
        let source = read_slot(environment, step, 1)?;
        write_slot(environment, step, 0, source)?;
        return Ok(true);
    }
    if let Some(narrowing) = float_to_integer(opcode) {
        let source = read_slot(environment, step, 1)?;
        let held = truncated(match narrowing.source {
            Precision::Narrow => f64::from(f32::from_bits(low(source))),
            Precision::Wide => f64::from_bits(source),
        });
        let (low_end, high_end) = narrowing.range();
        let Some(whole) = (match narrowing.saturating {
            Saturation::Clamps => Some(saturated(held, low_end, high_end)),
            Saturation::Refuses => exact(held, low_end, high_end),
        }) else {
            bail!(
                InvalidInput,
                "{opcode:?} is handed a value its destination cannot hold, \
                 and this spelling refuses rather than saturates"
            )
        };
        write_slot(environment, step, 0, placed_whole(narrowing, whole)?)?;
        return Ok(true);
    }
    if let Some(precision) = bitcast_precision(opcode) {
        let source = read_slot(environment, step, 1)?;
        let answer = match precision {
            Precision::Narrow => wide(low(source)),
            Precision::Wide => source,
        };
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if let Some(kind) = unary_float(opcode) {
        let source = read_slot(environment, step, 1)?;
        let answer = performed_unary_float(kind, source);
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if let Some(kind) = binary_float(opcode) {
        let left = read_slot(environment, step, 1)?;
        let right = read_slot(environment, step, 2)?;
        let answer = performed_binary_float(kind, left, right);
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if matches!(opcode, Opcode::FSelect32 | Opcode::FSelect64) {
        let condition = read_slot(environment, step, 1)?;
        let when_true = read_slot(environment, step, 2)?;
        let when_false = read_slot(environment, step, 3)?;
        let held = if condition == u64::ZERO {
            when_false
        } else {
            when_true
        };
        let answer = if opcode == Opcode::FSelect32 {
            wide(low(held))
        } else {
            held
        };
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    Ok(false)
}

/// How wide the value one bitcast moves between the two files is, and nothing
/// where the step is no bitcast.
///
/// A bitcast changes which file a value is read out of and nothing about the
/// value, so the only thing the step has to say is how many of the register's
/// bits belong to it. The two narrow spellings name a value that fills half a
/// register, and the half above it belongs to no part of the move. A float
/// slot holds a single-precision value in its low half, which is where
/// everything else here reads one from, so the bits above it are handed back
/// as zeroes.
const fn bitcast_precision(opcode: Opcode) -> Option<Precision> {
    match opcode {
        Opcode::BitcastIntFromFloat32 | Opcode::BitcastFloatFromInt32 => {
            Some(Precision::Narrow)
        }
        Opcode::BitcastIntFromFloat64 | Opcode::BitcastFloatFromInt64 => {
            Some(Precision::Wide)
        }
        _ => None,
    }
}

/// Whether a value the destination cannot hold is clamped or refused.
///
/// PolyASM spells both, and the pair is WebAssembly's: `X32FromF64S` is
/// `i32.trunc_f64_s`, which traps, and `X32FromF64SSat` is
/// `i32.trunc_sat_f64_s`, which answers the nearest end. The two are read off
/// the opcode and never guessed, because a guest that relies on the trap and
/// one that relies on the clamp are both correct programs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Saturation {
    /// The nearest end of the destination, and zero for a value that is not a
    /// number.
    Clamps,
    /// A refusal, which is what the trapping spelling answers.
    Refuses,
}

/// Whether the destination of one narrowing reads as signed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Signedness {
    Signed,
    Unsigned,
}

/// One conversion out of the floating file into the integer one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Narrowing {
    /// How wide the float being read is.
    source: Precision,
    /// How wide the integer being written is.
    destination: Precision,
    /// How that integer reads.
    signedness: Signedness,
    /// What happens to a value it cannot hold.
    saturating: Saturation,
}

impl Narrowing {
    /// Answers the lowest and highest whole number the destination holds.
    ///
    /// The four bounds are the destination types' own, and they are named
    /// here rather than written out because that is what they are: the range
    /// of an `i32` is what `i32` says it is, and a second spelling of it here
    /// would be a second answer to the same question.
    fn range(self) -> (i128, i128) {
        match (self.destination, self.signedness) {
            (Precision::Narrow, Signedness::Signed) => {
                (i128::from(i32::MIN), i128::from(i32::MAX))
            }
            (Precision::Narrow, Signedness::Unsigned) => {
                (i128::from(u32::MIN), i128::from(u32::MAX))
            }
            (Precision::Wide, Signedness::Signed) => {
                (i128::from(i64::MIN), i128::from(i64::MAX))
            }
            (Precision::Wide, Signedness::Unsigned) => {
                (i128::from(u64::MIN), i128::from(u64::MAX))
            }
        }
    }
}

/// What one float truncates to, toward zero, before any range is applied.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Truncated {
    /// The value is not a number, which every destination answers zero for
    /// where it saturates and refuses where it does not.
    NotANumber,
    /// The value is below everything any destination holds.
    BelowEvery,
    /// The value is above everything any destination holds.
    AboveEvery,
    /// The value truncates to this, which a destination may still not hold.
    Whole(i128),
}

/// Answers which conversion out of the floating file one opcode names.
fn float_to_integer(opcode: Opcode) -> Option<Narrowing> {
    let held = |source, destination, signedness, saturating| Narrowing {
        source,
        destination,
        signedness,
        saturating,
    };
    Some(match opcode {
        Opcode::X32FromF32S => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Refuses,
        ),
        Opcode::X32FromF32U => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Refuses,
        ),
        Opcode::X32FromF64S => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Refuses,
        ),
        Opcode::X32FromF64U => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Refuses,
        ),
        Opcode::X64FromF32S => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Refuses,
        ),
        Opcode::X64FromF32U => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Refuses,
        ),
        Opcode::X64FromF64S => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Refuses,
        ),
        Opcode::X64FromF64U => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Refuses,
        ),
        Opcode::X32FromF32SSat => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X32FromF32USat => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        Opcode::X32FromF64SSat => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X32FromF64USat => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        Opcode::X64FromF32SSat => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X64FromF32USat => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        Opcode::X64FromF64SSat => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X64FromF64USat => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        _ => return None,
    })
}

/// Answers what one sixty-four bit float truncates to, toward zero.
///
/// A narrow float reaches here widened, which loses nothing: every `f32` is
/// an `f64`. So one routine answers both, and the destination's range is
/// applied after rather than woven through the decomposition.
///
/// The fields are read rather than converted, because `core` carries no
/// rounding for a float and this crate is `no_std`. Reading them is exact:
/// the significand is the mantissa with the implicit bit restored, and
/// truncation toward zero is that significand shifted by however far the
/// exponent sits from the mantissa's width.
fn truncated(held: f64) -> Truncated {
    let bits = held.to_bits();
    let exponent_field = (bits >> 52) & 0x7ff;
    let mantissa = bits & 0x000f_ffff_ffff_ffff;
    let negative = (bits & crate::consts::WIDE_FLOAT_SIGN) != 0;
    if exponent_field == 0x7ff {
        if mantissa != 0 {
            return Truncated::NotANumber;
        }
        return if negative {
            Truncated::BelowEvery
        } else {
            Truncated::AboveEvery
        };
    }
    let Ok(exponent) = i32::try_from(exponent_field) else {
        return Truncated::NotANumber;
    };
    let unbiased = exponent - 1023;
    if unbiased < 0 {
        return Truncated::Whole(0);
    }
    let significand = i128::from(mantissa | (1_u64 << 52));
    let whole = if unbiased <= 52 {
        let Ok(down) = u32::try_from(52 - unbiased) else {
            return Truncated::Whole(0);
        };
        significand >> down
    } else {
        let Ok(up) = u32::try_from(unbiased - 52) else {
            return Truncated::NotANumber;
        };
        if up > 74 {
            return if negative {
                Truncated::BelowEvery
            } else {
                Truncated::AboveEvery
            };
        }
        significand << up
    };
    Truncated::Whole(if negative { -whole } else { whole })
}

/// Answers the nearest whole number the destination holds.
///
/// A value that is not a number answers zero, which is what
/// `i32.trunc_sat_f32_s` answers and not a choice made here.
fn saturated(held: Truncated, low_end: i128, high_end: i128) -> i128 {
    match held {
        Truncated::NotANumber => i128::from(u8::MIN),
        Truncated::BelowEvery => low_end,
        Truncated::AboveEvery => high_end,
        Truncated::Whole(whole) => whole.clamp(low_end, high_end),
    }
}

/// Answers the whole number where the destination holds it, and nothing
/// where it does not.
fn exact(held: Truncated, low_end: i128, high_end: i128) -> Option<i128> {
    match held {
        Truncated::NotANumber
        | Truncated::BelowEvery
        | Truncated::AboveEvery => None,
        Truncated::Whole(whole) => {
            (whole >= low_end && whole <= high_end).then_some(whole)
        }
    }
}

/// Answers one whole number as the register that carries it.
///
/// A narrow destination answers its low half alone, the way every other
/// thirty-two bit step here answers one.
fn placed_whole(narrowing: Narrowing, whole: i128) -> Result<u64> {
    let held = match (narrowing.destination, narrowing.signedness) {
        (Precision::Narrow, Signedness::Signed) => i32::try_from(whole)
            .ok()
            .map(|held| wide(held.cast_unsigned())),
        (Precision::Narrow, Signedness::Unsigned) => {
            u32::try_from(whole).ok().map(wide)
        }
        (Precision::Wide, Signedness::Signed) => {
            i64::try_from(whole).ok().map(i64::cast_unsigned)
        }
        (Precision::Wide, Signedness::Unsigned) => u64::try_from(whole).ok(),
    };
    held.ok_or_else(|| {
        error!(
            InvalidInput,
            "a conversion answered a number its destination does not hold"
        )
    })
}

/// Which width one floating step works at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Precision {
    /// Thirty-two bits, held in the low half of a register.
    Narrow,
    /// Sixty-four bits, the whole of one.
    Wide,
}

/// What one single-operand floating step makes of its operand.
///
/// The rounding family is absent, and its absence is the point: `sqrt`,
/// `floor`, `ceil`, `trunc` and `nearest` are not operations `core` carries,
/// and this crate is `no_std`. Answering them from arithmetic written here
/// would be this tree deciding what a rounding means, which is the one thing
/// a judge may not do. They stay refused by name until something that owns
/// the answer is reachable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum UnaryFloat {
    /// The operand with its sign flipped.
    Negate,
    /// The operand with its sign cleared.
    Magnitude,
}

/// What one two-operand floating step makes of its operands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BinaryFloat {
    Add,
    Subtract,
    Multiply,
    Divide,
    /// The left operand carrying the right one's sign.
    CopySign,
    /// Whether the two are equal, which no NaN is to anything.
    Equal,
    /// Whether the two differ, which every NaN does from everything.
    NotEqual,
    /// Whether the left is below the right, ordered.
    Less,
    /// Whether the left is at or below the right, ordered.
    LessOrEqual,
}

/// Answers which single-operand floating step one opcode names.
fn unary_float(opcode: Opcode) -> Option<(UnaryFloat, Precision)> {
    Some(match opcode {
        Opcode::Fneg32 => (UnaryFloat::Negate, Precision::Narrow),
        Opcode::Fneg64 => (UnaryFloat::Negate, Precision::Wide),
        Opcode::Fabs32 => (UnaryFloat::Magnitude, Precision::Narrow),
        Opcode::Fabs64 => (UnaryFloat::Magnitude, Precision::Wide),
        _ => return None,
    })
}

/// Answers which two-operand floating step one opcode names.
fn binary_float(opcode: Opcode) -> Option<(BinaryFloat, Precision)> {
    Some(match opcode {
        Opcode::Fadd32 => (BinaryFloat::Add, Precision::Narrow),
        Opcode::Fadd64 => (BinaryFloat::Add, Precision::Wide),
        Opcode::Fsub32 => (BinaryFloat::Subtract, Precision::Narrow),
        Opcode::Fsub64 => (BinaryFloat::Subtract, Precision::Wide),
        Opcode::Fmul32 => (BinaryFloat::Multiply, Precision::Narrow),
        Opcode::Fmul64 => (BinaryFloat::Multiply, Precision::Wide),
        Opcode::Fdiv32 => (BinaryFloat::Divide, Precision::Narrow),
        Opcode::Fdiv64 => (BinaryFloat::Divide, Precision::Wide),
        Opcode::FCopySign32 => (BinaryFloat::CopySign, Precision::Narrow),
        Opcode::FCopySign64 => (BinaryFloat::CopySign, Precision::Wide),
        Opcode::Feq32 => (BinaryFloat::Equal, Precision::Narrow),
        Opcode::Feq64 => (BinaryFloat::Equal, Precision::Wide),
        Opcode::Fneq32 => (BinaryFloat::NotEqual, Precision::Narrow),
        Opcode::Fneq64 => (BinaryFloat::NotEqual, Precision::Wide),
        Opcode::Flt32 => (BinaryFloat::Less, Precision::Narrow),
        Opcode::Flt64 => (BinaryFloat::Less, Precision::Wide),
        Opcode::Flteq32 => (BinaryFloat::LessOrEqual, Precision::Narrow),
        Opcode::Flteq64 => (BinaryFloat::LessOrEqual, Precision::Wide),
        _ => return None,
    })
}

/// Performs one single-operand floating step.
///
/// Both are spelled as bit work, because that is what they are: a sign is one
/// bit, and flipping or clearing it is exact for every value including the
/// NaNs and the zeroes. A subtraction from zero answers something else at a
/// negative zero and at every NaN.
fn performed_unary_float(kind: (UnaryFloat, Precision), source: u64) -> u64 {
    let (operation, precision) = kind;
    let sign = match precision {
        Precision::Narrow => crate::consts::NARROW_FLOAT_SIGN,
        Precision::Wide => crate::consts::WIDE_FLOAT_SIGN,
    };
    let held = match precision {
        Precision::Narrow => wide(low(source)),
        Precision::Wide => source,
    };
    match operation {
        UnaryFloat::Negate => held ^ sign,
        UnaryFloat::Magnitude => held & !sign,
    }
}

/// Performs one two-operand floating step.
fn performed_binary_float(
    kind: (BinaryFloat, Precision),
    left: u64,
    right: u64,
) -> u64 {
    let (operation, precision) = kind;
    if operation == BinaryFloat::CopySign {
        let sign = match precision {
            Precision::Narrow => crate::consts::NARROW_FLOAT_SIGN,
            Precision::Wide => crate::consts::WIDE_FLOAT_SIGN,
        };
        let held = match precision {
            Precision::Narrow => wide(low(left)),
            Precision::Wide => left,
        };
        return (held & !sign) | (right & sign);
    }
    match precision {
        Precision::Narrow => {
            let first = f32::from_bits(low(left));
            let second = f32::from_bits(low(right));
            match operation {
                BinaryFloat::Add => wide((first + second).to_bits()),
                BinaryFloat::Subtract => wide((first - second).to_bits()),
                BinaryFloat::Multiply => wide((first * second).to_bits()),
                BinaryFloat::Divide => wide((first / second).to_bits()),
                BinaryFloat::Equal => held_by(first == second),
                BinaryFloat::NotEqual => held_by(first != second),
                BinaryFloat::Less => held_by(first < second),
                BinaryFloat::LessOrEqual => held_by(first <= second),
                BinaryFloat::CopySign => u64::ZERO,
            }
        }
        Precision::Wide => {
            let first = f64::from_bits(left);
            let second = f64::from_bits(right);
            match operation {
                BinaryFloat::Add => (first + second).to_bits(),
                BinaryFloat::Subtract => (first - second).to_bits(),
                BinaryFloat::Multiply => (first * second).to_bits(),
                BinaryFloat::Divide => (first / second).to_bits(),
                BinaryFloat::Equal => held_by(first == second),
                BinaryFloat::NotEqual => held_by(first != second),
                BinaryFloat::Less => held_by(first < second),
                BinaryFloat::LessOrEqual => held_by(first <= second),
                BinaryFloat::CopySign => u64::ZERO,
            }
        }
    }
}

/// Answers which of one choice step's two values it names, or nothing where
/// the step is no choice.
///
/// PolyASM spells a choice `select into, condition, when_true, when_false`.
/// The condition is the first source and not the last, which is what
/// [`::polyasm_format::executable::Opcode::banks`] states by declaring
/// `FSelect32` as an integer sitting between three floats, and what every
/// machine in this tree reads. A reader that took the last slot as the
/// condition still runs and still answers a number, and the number is one of
/// the two values wherever the condition happens to be zero or one, which is
/// most arguments; so the order is read from the same declaration the
/// machines read rather than from the shape of a call.
///
/// A narrow choice answers the low half alone, the way every other
/// thirty-two bit step here answers one, so that a value carried with
/// anything above it cannot reach a register through a choice.
///
/// The floating choices are absent for the reason this whole module states:
/// there is one register file here and PolyASM names two.
fn chosen<E>(
    opcode: Opcode,
    step: &Step,
    environment: &mut E,
) -> Result<Option<u64>>
where
    E: Environment + ?Sized,
{
    let narrow = match opcode {
        Opcode::XSelect32 => true,
        Opcode::XSelect64 => false,
        _ => return Ok(None),
    };
    let condition = read(environment, step.regs[1])?;
    let when_true = read(environment, step.regs[2])?;
    let when_false = read(environment, step.regs[3])?;
    let held = if condition == u64::ZERO {
        when_false
    } else {
        when_true
    };
    Ok(Some(if narrow { wide(low(held)) } else { held }))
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

/// Answers which register of the integer file the guest stack pointer is.
///
/// The number is the format's, because which register the stack lives in is
/// part of the PolyASM calling contract and no one machine's choice. It is
/// asked for rather than narrowed: a register number an operand byte cannot
/// carry names a file this interpreter cannot address, and that is a refusal
/// and not a value to truncate.
///
/// Nothing here keeps a stack pointer of its own beside the file. A body that
/// takes the address of one of its locals is lowered as this register plus an
/// offset, so an interpreter holding the pointer anywhere but the slot the
/// contract names would hand such a body whatever the slot happened to carry
/// while the run it was reading looked well.
#[inline]
fn stack_pointer() -> Result<u8> {
    match u8::try_from(STACK_POINTER) {
        Err(_) => bail!(
            InvalidInput,
            "the stack pointer is outside the register file a step can name"
        ),
        Ok(register) => Ok(register),
    }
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

/// Reads one operand out of the file the opcode declares for its slot.
///
/// PolyASM names two register files, and which one a slot belongs to is
/// [`::polyasm_format::executable::Opcode::banks`]'s answer and never
/// something read off the opcode's spelling: `Feq32` writes an integer and
/// `FSelect32` takes an integer condition between three floats. So the bank
/// is asked per slot, here, and a step that names a floating slot in an
/// environment carrying no floating file is refused by name rather than
/// served the integer register at the same number.
fn read_slot<E>(environment: &mut E, step: &Step, slot: usize) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let register = *step.regs.get(slot).ok_or_else(|| {
        error!(InvalidInput, "a step names no operand {slot}")
    })?;
    match named(step.opcode, slot) {
        Some(Bank::Vector) => bail!(
            Unsupported,
            "{:?} reads its operand {slot} from the vector file, whose \
             registers are wider than the word this answers",
            step.opcode
        ),
        Some(Bank::Float) => {
            let Some(file) = environment.floats() else {
                bail!(
                    Unsupported,
                    "{:?} reads its operand {slot} from the floating file, \
                     which this environment does not carry",
                    step.opcode
                )
            };
            let Some(value) = file.get(usize::from(register)) else {
                bail!(
                    InvalidInput,
                    "a step reads floating register {register}, which is \
                     past the end of the file this environment carries"
                )
            };
            Ok(*value)
        }
        Some(Bank::Integer) | None => read(environment, register),
    }
}

/// Writes one answer into the file the opcode declares for its slot.
///
/// The companion of [`read_slot`], and separate from [`write`] for the same
/// reason: slot zero is a floating register at `Fadd64` and an integer one at
/// `Feq64`, and only the registry says which.
fn write_slot<E>(
    environment: &mut E,
    step: &Step,
    slot: usize,
    value: u64,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let register = *step.regs.get(slot).ok_or_else(|| {
        error!(InvalidInput, "a step names no operand {slot}")
    })?;
    match named(step.opcode, slot) {
        Some(Bank::Vector) => bail!(
            Unsupported,
            "{:?} writes its operand {slot} into the vector file, whose \
             registers are wider than the word this carries",
            step.opcode
        ),
        Some(Bank::Float) => {
            let Some(file) = environment.floats() else {
                bail!(
                    Unsupported,
                    "{:?} writes its operand {slot} into the floating file, \
                     which this environment does not carry",
                    step.opcode
                )
            };
            let Some(cell) = file.get_mut(usize::from(register)) else {
                bail!(
                    InvalidInput,
                    "a step writes floating register {register}, which is \
                     past the end of the file this environment carries"
                )
            };
            *cell = value;
            Ok(())
        }
        Some(Bank::Integer) | None => write(environment, register, value),
    }
}

/// Answers which register file one slot of one opcode names.
///
/// A delegation to [`::polyasm_format::executable::Opcode::banks`], narrowed
/// to the one slot the caller holds. A slot past the width a step carries and
/// a slot the registry leaves unnamed both answer nothing, and a caller reads
/// that as the integer file: an unnamed slot carries a plain number, and
/// every number a step carries is a whole one.
fn named(opcode: Opcode, slot: usize) -> Option<Bank> {
    opcode.banks().slots().get(slot).copied().flatten()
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
/// The narrowing is spelled through the bytes the value holds, and never
/// through a truncating conversion, so what is kept and what is dropped is
/// written down instead of implied.
#[inline]
const fn lowest_byte(value: u64) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// The lowest byte of a 32-bit operand field.
///
/// The value a branch of the `RegisterImmediate8Target` shape compares
/// against is stored in a 32-bit auxiliary field and means only its lowest
/// byte, so the other three are dropped here where that is visible.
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

/// Refuses a step naming an integer register the file does not carry.
///
/// Only the slots [`::polyasm_format::bank::Banks`] declares to name the
/// integer file are checked, and for two separate reasons. The slots it
/// declares to be no register at all are not register numbers: a `PackedU6`
/// shift carries its amount in the third slot as a number, and reading it as
/// a register refused every sixty-four-bit shift by thirty-two or more, which
/// is a legal amount. The slots it declares to name the floating or vector
/// file are register numbers, but numbers in *those* files, and the width of
/// each is that file's own; holding a vector register number against the
/// integer file's length refuses a legal register whenever the two files
/// differ in width, and admits one whenever the integer file is the wider.
/// Each file refuses its own out-of-range register against its own length.
fn held(step: &Step, registers: usize) -> Result<()> {
    if step.regs.iter().zip(step.opcode.banks().slots()).any(
        |(register, bank)| {
            matches!(bank, Some(Bank::Integer))
                && usize::from(*register) >= registers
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
