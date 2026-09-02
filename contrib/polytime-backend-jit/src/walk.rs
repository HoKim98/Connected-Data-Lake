//! What one record's surviving steps are directed as.
//!
//! This is the whole of what a hardware-neutral backend does with a body: it
//! reads the steps [`::polytime_analysis`] left, asks the check what each
//! site may do, and issues one directive per step. It never spells an
//! instruction and never sees one.
//!
//! Counting and directing are the same walk. [`Counting`] is a machine that
//! writes nothing and adds one, so what [`crate::JitBackend::extent`] answers
//! is what [`crate::JitBackend::reach`] will do rather than a guess kept in
//! step with it by hand.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::{
    executable::{Opcode, OperandLayout, REGISTER_SET_WIDTH},
    ir::Attributes,
};
use ::polytime_analysis::{
    Bodies, passes,
    steps::{Body, Step},
};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::Machine,
    placement::{Demands, Placed},
    plugin::{Guard, Refusal},
};
use ::wasm_direct_core::error::bail;

use crate::options::JitOptions;

/// What one surviving step is directed as.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Nothing: the step was folded into the one beside it.
    Folded,
    /// The frame opens by this many bytes.
    FrameOpen(u32),
    /// The frame closes by this many bytes.
    FrameClose(u32),
    /// The frame pointer goes into a register.
    FramePointer,
    /// A constant goes into a register.
    Constant,
    /// A register goes into another.
    Move,
    /// One operand answers another register.
    Unary,
    /// Two operands answer a register.
    Binary,
    /// One operand and a constant answer a register, folded into one step.
    BinaryConstant,
    /// The constant is placed and then two operands answer a register.
    ///
    /// This is what a machine that folds no immediate gets. The constant goes
    /// into the register the step writes, which is the only one a walk may
    /// touch without a liveness of its own -- so a step that reads the
    /// register it writes cannot be spelled this way at all.
    BinaryMaterialised(Opcode),
    /// The linear memory is read.
    Load,
    /// The linear memory is written.
    Store,
    /// The next fetch is named unconditionally.
    Jump,
    /// A comparison names the next fetch.
    Branch,
    /// Another record is entered.
    Call,
    /// Whatever record a register names is entered.
    CallIndirect,
    /// A host operation is entered.
    HostCall,
    /// The body answers its caller.
    Return,
    /// The body refuses to go on.
    Trap,
    /// The check would not admit this site, so it becomes a refusal.
    Refused,
}

impl Shape {
    /// Answers how many directives this shape is.
    #[inline]
    pub const fn directives(&self) -> u32 {
        match self {
            Self::Folded => 0,
            Self::BinaryMaterialised(_) => 2,
            _ => 1,
        }
    }
}

/// Answers the register-operand form one immediate-carrying step has.
const fn widened(opcode: Opcode) -> Option<Opcode> {
    Some(match opcode {
        Opcode::Xadd32U8 | Opcode::Xadd32U32 => Opcode::Xadd32,
        Opcode::Xadd64U8 | Opcode::Xadd64U32 => Opcode::Xadd64,
        Opcode::Xsub32U8 | Opcode::Xsub32U32 => Opcode::Xsub32,
        Opcode::Xsub64U8 | Opcode::Xsub64U32 => Opcode::Xsub64,
        Opcode::Xband32S8 | Opcode::Xband32S32 => Opcode::XBand32,
        Opcode::Xband64S8 | Opcode::Xband64S32 => Opcode::XBand64,
        Opcode::Xbor32S8 | Opcode::Xbor32S32 => Opcode::XBor32,
        Opcode::Xbor64S8 | Opcode::Xbor64S32 => Opcode::XBor64,
        Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => Opcode::XBxor32,
        Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => Opcode::XBxor64,
        _ => return None,
    })
}

/// Answers whether one step combines its left operand with a constant.
const fn combines_constant(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xadd64U8
            | Opcode::Xadd64U32
            | Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32
            | Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xband64S8
            | Opcode::Xband64S32
            | Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::Xbor64S8
            | Opcode::Xbor64S32
            | Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::Xbxor64S8
            | Opcode::Xbxor64S32
    )
}

/// Answers the constant one immediate-carrying step combines.
///
/// The schema does not carry the signedness: `Xadd64U32` and `Xband64S32`
/// are both `TwoRegistersU32` and both decode into the same unsigned field,
/// and only the opcode says whether the thirty-two bits in it mean a number
/// up to four thousand million or one that may be negative. Reading the
/// field and not the opcode turns every negative mask into a positive one,
/// so the opcodes are named here one at a time rather than the layout.
const fn immediate_of(step: &Step) -> i64 {
    match step.opcode {
        Opcode::Xband32S32
        | Opcode::Xband64S32
        | Opcode::Xbor32S32
        | Opcode::Xbor64S32
        | Opcode::Xbxor32S32
        | Opcode::Xbxor64S32 => step.aux as i32 as i64,
        Opcode::Xadd32U32
        | Opcode::Xadd64U32
        | Opcode::Xsub32U32
        | Opcode::Xsub64U32 => step.aux as i64,
        _ => step.immediate,
    }
}

/// Answers whether one branch's constant may be negative.
///
/// The schema names the width and the opcode names the sign, so this is the
/// half the schema cannot answer. Every `I8` and `I32` form is here; every
/// `U8` and `U32` one is not.
const fn branch_signed(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::BrIfXeq32I8
            | Opcode::BrIfXeq32I32
            | Opcode::BrIfXneq32I8
            | Opcode::BrIfXneq32I32
            | Opcode::BrIfXslt32I8
            | Opcode::BrIfXslt32I32
            | Opcode::BrIfXsgt32I8
            | Opcode::BrIfXsgt32I32
            | Opcode::BrIfXslteq32I8
            | Opcode::BrIfXslteq32I32
            | Opcode::BrIfXsgteq32I8
            | Opcode::BrIfXsgteq32I32
            | Opcode::BrIfXeq64I8
            | Opcode::BrIfXeq64I32
            | Opcode::BrIfXneq64I8
            | Opcode::BrIfXneq64I32
            | Opcode::BrIfXslt64I8
            | Opcode::BrIfXslt64I32
            | Opcode::BrIfXsgt64I8
            | Opcode::BrIfXsgt64I32
            | Opcode::BrIfXslteq64I8
            | Opcode::BrIfXslteq64I32
            | Opcode::BrIfXsgteq64I8
            | Opcode::BrIfXsgteq64I32
    )
}

/// Answers the constant one branch compares against.
///
/// The schema answers the width and nothing else: `BrIfXslt64I32` and
/// `BrIfXult64U32` are both `RegisterImmediate32Target` and both decode into
/// the same unsigned field. Reading the field and not the opcode turns every
/// comparison against a negative number into one against four thousand
/// million. A branch whose schema carries no constant compares against none.
const fn branch_immediate_of(step: &Step) -> i64 {
    match step.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            if branch_signed(step.opcode) {
                step.aux as u8 as i8 as i64
            } else {
                step.aux as i64
            }
        }
        OperandLayout::RegisterImmediate32Target => {
            if branch_signed(step.opcode) {
                step.aux as i32 as i64
            } else {
                step.aux as i64
            }
        }
        _ => 0,
    }
}

/// Answers the value one constant-placing step names.
///
/// `Xzero` and `Xone` carry theirs in the opcode and nowhere else -- their
/// schema is one register and no immediate -- so reading the immediate field
/// answers zero for both and turns every `Xone` into an `Xzero`.
const fn constant_of(step: &Step) -> u64 {
    match step.opcode {
        Opcode::Xzero => 0,
        Opcode::Xone => 1,
        _ => step.immediate as u64,
    }
}

/// Answers whether one step reads one register and writes another.
///
/// Widened for the same reason [`combines`] is: a count of set bits, a byte
/// order reversal and a float root are one-operand steps whatever the target
/// makes of them, and which of them a machine has an instruction for is that
/// machine's answer to give.
const fn writes_first(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xmov
            | Opcode::Fmov
            | Opcode::Zext8
            | Opcode::Zext16
            | Opcode::Zext32
            | Opcode::Sext8
            | Opcode::Sext16
            | Opcode::Sext32
            | Opcode::XBnot32
            | Opcode::XBnot64
            | Opcode::Xneg32
            | Opcode::Xneg64
            | Opcode::XAbs32
            | Opcode::XAbs64
            | Opcode::Xclz32
            | Opcode::Xclz64
            | Opcode::Xctz32
            | Opcode::Xctz64
            | Opcode::Xpopcnt32
            | Opcode::Xpopcnt64
            | Opcode::Bswap32
            | Opcode::Bswap64
            | Opcode::Fabs32
            | Opcode::Fabs64
            | Opcode::Fneg32
            | Opcode::Fneg64
            | Opcode::Fceil32
            | Opcode::Fceil64
            | Opcode::Ffloor32
            | Opcode::Ffloor64
            | Opcode::Ftrunc32
            | Opcode::Ftrunc64
            | Opcode::Fnearest32
            | Opcode::Fnearest64
            | Opcode::Fsqrt32
            | Opcode::Fsqrt64
            | Opcode::F32FromF64
            | Opcode::F64FromF32
            | Opcode::F32FromX32S
            | Opcode::F32FromX32U
            | Opcode::F32FromX64S
            | Opcode::F32FromX64U
            | Opcode::F64FromX32S
            | Opcode::F64FromX32U
            | Opcode::F64FromX64S
            | Opcode::F64FromX64U
            | Opcode::X32FromF32S
            | Opcode::X32FromF32U
            | Opcode::X32FromF64S
            | Opcode::X32FromF64U
            | Opcode::X64FromF32S
            | Opcode::X64FromF32U
            | Opcode::X64FromF64S
            | Opcode::X64FromF64U
            | Opcode::X32FromF32SSat
            | Opcode::X32FromF32USat
            | Opcode::X32FromF64SSat
            | Opcode::X32FromF64USat
            | Opcode::X64FromF32SSat
            | Opcode::X64FromF32USat
            | Opcode::X64FromF64SSat
            | Opcode::X64FromF64USat
            | Opcode::BitcastIntFromFloat32
            | Opcode::BitcastIntFromFloat64
            | Opcode::BitcastFloatFromInt32
            | Opcode::BitcastFloatFromInt64
    )
}

/// Answers whether one step reads two registers and writes a third.
///
/// This is a decision about the *shape* of a step and not about whether any
/// machine has an instruction for it. A backend is hardware-neutral, so a
/// multiply, a divide, a rotation and a float sum are directed here exactly
/// as an add is, and the machine that cannot spell one refuses it by name.
/// Leaving them out of this list would have been a backend deciding what
/// silicon can do, which is the one thing it may not do.
const fn combines(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xadd32
            | Opcode::Xadd64
            | Opcode::Xsub32
            | Opcode::Xsub64
            | Opcode::XMul32
            | Opcode::XMul64
            | Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XDiv64S
            | Opcode::XDiv64U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::XRem64S
            | Opcode::XRem64U
            | Opcode::XBand32
            | Opcode::XBand64
            | Opcode::XBor32
            | Opcode::XBor64
            | Opcode::XBxor32
            | Opcode::XBxor64
            | Opcode::Xshl32
            | Opcode::Xshl64
            | Opcode::Xshr32S
            | Opcode::Xshr32U
            | Opcode::Xshr64S
            | Opcode::Xshr64U
            | Opcode::Xrotl32
            | Opcode::Xrotl64
            | Opcode::Xrotr32
            | Opcode::Xrotr64
            | Opcode::Xmin32S
            | Opcode::Xmin32U
            | Opcode::Xmin64S
            | Opcode::Xmin64U
            | Opcode::Xmax32S
            | Opcode::Xmax32U
            | Opcode::Xmax64S
            | Opcode::Xmax64U
            | Opcode::Xeq32
            | Opcode::Xeq64
            | Opcode::Xneq32
            | Opcode::Xneq64
            | Opcode::Xult32
            | Opcode::Xult64
            | Opcode::Xulteq32
            | Opcode::Xulteq64
            | Opcode::Xslt32
            | Opcode::Xslt64
            | Opcode::Xslteq32
            | Opcode::Xslteq64
            | Opcode::Fadd32
            | Opcode::Fadd64
            | Opcode::Fsub32
            | Opcode::Fsub64
            | Opcode::Fmul32
            | Opcode::Fmul64
            | Opcode::Fdiv32
            | Opcode::Fdiv64
            | Opcode::Fminimum32
            | Opcode::Fminimum64
            | Opcode::Fmaximum32
            | Opcode::Fmaximum64
            | Opcode::FCopySign32
            | Opcode::FCopySign64
            | Opcode::Feq32
            | Opcode::Feq64
            | Opcode::Fneq32
            | Opcode::Fneq64
            | Opcode::Flt32
            | Opcode::Flt64
            | Opcode::Flteq32
            | Opcode::Flteq64
    )
}

const fn constant(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xzero
            | Opcode::Xone
            | Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64
    )
}

/// Answers what every surviving step of one body is directed as.
///
/// Two frame steps beside one another are one directive: a push and the
/// reservation after it open the frame once, and a release and the pop after
/// it close it once. Folding them here is what keeps a machine from having to
/// guess whether a push it was given will be followed by a reservation.
pub fn plan<G>(
    bodies: &Bodies,
    body: &Body,
    options: &JitOptions,
    plugin: &G,
    capabilities: &Capabilities,
    plan: &mut Vec<(u32, Shape)>,
) -> Result<()>
where
    G: Guard + ?Sized,
{
    plan.clear();
    let live: Vec<u32> = bodies.steps()[Bodies::range(body)]
        .iter()
        .enumerate()
        .filter(|(_, step)| step.live)
        .map(|(offset, _)| body.first + offset as u32)
        .collect();
    for (position, index) in live.iter().enumerate() {
        let step = &bodies.steps()[*index as usize];
        let next = live
            .get(position + 1)
            .map(|index| &bodies.steps()[*index as usize]);
        let previous = position
            .checked_sub(1)
            .and_then(|at| live.get(at))
            .map(|index| &bodies.steps()[*index as usize]);
        let shape = shape_of::<G>(
            step,
            previous,
            next,
            options,
            plugin,
            capabilities,
            body.record,
        )?;
        plan.push((*index, shape));
    }
    Ok(())
}

fn shape_of<G>(
    step: &Step,
    previous: Option<&Step>,
    next: Option<&Step>,
    options: &JitOptions,
    plugin: &G,
    capabilities: &Capabilities,
    record: u32,
) -> Result<Shape>
where
    G: Guard + ?Sized,
{
    if !plugin.admits_opcode(u32::from(step.opcode.tag())) {
        plugin.refuse(record, step.pc, Refusal::Opcode)?;
        return Ok(Shape::Refused);
    }
    if let Some(access) = passes::access(step.opcode) {
        let width = u32::from(access.width);
        let admitted = if access.load {
            plugin.admits_access(step.immediate, width)
        } else {
            plugin.admits_write(step.immediate, width)
        };
        if !admitted {
            plugin.refuse(
                record,
                step.pc,
                if access.load {
                    Refusal::Access
                } else {
                    Refusal::Write
                },
            )?;
            return Ok(Shape::Refused);
        }
        return Ok(if access.load {
            Shape::Load
        } else {
            Shape::Store
        });
    }
    let _ = options;
    Ok(match step.opcode {
        Opcode::Nop => Shape::Folded,
        Opcode::PushFrame => {
            if next.is_some_and(|next| next.opcode == Opcode::StackAlloc32) {
                Shape::Folded
            } else {
                Shape::FrameOpen(0)
            }
        }
        Opcode::StackAlloc32 => Shape::FrameOpen(step.aux),
        Opcode::StackFree32 => Shape::FrameClose(step.aux),
        Opcode::PopFrame => {
            if previous
                .is_some_and(|previous| previous.opcode == Opcode::StackFree32)
            {
                Shape::Folded
            } else {
                Shape::FrameClose(0)
            }
        }
        Opcode::XmovFp => Shape::FramePointer,
        Opcode::Jump => Shape::Jump,
        Opcode::Call
        | Opcode::Call1
        | Opcode::Call2
        | Opcode::Call3
        | Opcode::Call4 => Shape::Call,
        Opcode::CallIndirect => Shape::CallIndirect,
        Opcode::CallIndirectHost => Shape::HostCall,
        Opcode::Ret => Shape::Return,
        Opcode::Trap => Shape::Trap,
        opcode if constant(opcode) => Shape::Constant,
        Opcode::Xmov => Shape::Move,
        opcode if writes_first(opcode) => Shape::Unary,
        opcode if combines(opcode) => Shape::Binary,
        opcode => {
            if combines_constant(opcode) {
                if capabilities.instructions.fold_immediate {
                    Shape::BinaryConstant
                } else if step.regs[0] == step.regs[1] {
                    bail!(
                        Unsupported,
                        "this machine folds no immediate, and a step that \
                         reads the register it writes leaves a walk nowhere \
                         to put one"
                    )
                } else {
                    let Some(widened) = widened(opcode) else {
                        bail!(
                            Unsupported,
                            "no register-operand form answers {}",
                            opcode.tag()
                        )
                    };
                    Shape::BinaryMaterialised(widened)
                }
            } else if step.branches() {
                Shape::Branch
            } else {
                bail!(
                    Unsupported,
                    "this backend directs no step spelled {}",
                    opcode.tag()
                )
            }
        }
    })
}

/// Directs one record's surviving steps into `machine`.
///
/// `placed` says where every record of the program went and `here` which
/// machine this one is being directed into, which together are the whole of
/// what a call needs: a callee on this machine is entered directly, and one
/// anywhere else -- another machine, or nowhere because it is interpreted --
/// becomes the seam directive instead. A caller with one machine hands an
/// empty `placed`, and every call is direct, which is what a program that was
/// never spread does.
///
/// It is read here rather than decided here on purpose. Which machine a body
/// belongs on is a [`::polytime_core::placement::Placement`]'s answer, and a
/// walk that chose for itself would be a backend naming targets.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "direct_record",
    level = tracing::Level::INFO,
    skip(bodies, body, options, plugin, machine, scratch),
    err(Display),
))]
pub fn direct<M, G>(
    bodies: &Bodies,
    body: &Body,
    options: &JitOptions,
    plugin: &G,
    machine: &mut M,
    scratch: &mut Vec<(u32, Shape)>,
    placed: &[Placed],
    here: usize,
) -> Result<u32>
where
    M: Machine + ?Sized,
    G: Guard + ?Sized,
{
    let capabilities = machine.capabilities();
    plan::<G>(bodies, body, options, plugin, &capabilities, scratch)?;
    let mut ordinals = Vec::new();
    let mut ordinal = 0_u32;
    for (index, shape) in scratch.iter() {
        ordinals.push((*index, ordinal));
        ordinal += shape.directives();
    }
    let named = |target: Option<u32>| -> Result<u32> {
        let resolved = bodies.live_at(target);
        let Some((_, ordinal)) = resolved.and_then(|resolved| {
            ordinals.iter().find(|(index, _)| *index == resolved)
        }) else {
            bail!(InvalidData, "a transfer names a step nothing survived")
        };
        Ok(*ordinal)
    };

    machine.open(body.record)?;
    let mut directives = 0_u32;
    for (position, (index, shape)) in scratch.iter().enumerate() {
        let step = &bodies.steps()[*index as usize];
        held(step, M::REGISTERS)?;
        if step.landed {
            machine.emit_label(ordinals[position].1)?;
            directives += 1;
        }
        let operation = u32::from(step.opcode.tag());
        match shape {
            Shape::Folded => {}
            Shape::FrameOpen(bytes) => machine.emit_frame_open(*bytes)?,
            Shape::FrameClose(bytes) => machine.emit_frame_close(*bytes)?,
            Shape::FramePointer => machine.emit_frame_pointer(step.regs[0])?,
            Shape::Constant => {
                machine.emit_const(step.regs[0], constant_of(step))?;
            }
            Shape::Move => machine.emit_move(step.regs[0], step.regs[1])?,
            Shape::Unary => {
                machine.emit_unary(operation, step.regs[0], step.regs[1])?;
            }
            Shape::Binary => machine.emit_binary(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
            )?,
            Shape::BinaryConstant => machine.emit_binary_constant(
                operation,
                step.regs[0],
                step.regs[1],
                immediate_of(step),
            )?,
            Shape::BinaryMaterialised(widened) => {
                machine.emit_const(step.regs[0], immediate_of(step) as u64)?;
                machine.emit_binary(
                    u32::from(widened.tag()),
                    step.regs[0],
                    step.regs[1],
                    step.regs[0],
                )?;
            }
            Shape::Load => machine.emit_load(
                operation,
                step.regs[0],
                step.regs[1],
                step.immediate,
            )?,
            Shape::Store => machine.emit_store(
                operation,
                step.regs[0],
                step.regs[1],
                step.immediate,
            )?,
            Shape::Jump => machine.emit_jump(named(step.target)?)?,
            Shape::Branch => machine.emit_branch(
                operation,
                step.regs[0],
                step.regs[1],
                branch_immediate_of(step),
                named(step.target)?,
            )?,
            Shape::Call => {
                let record = entered(bodies, step)?;
                match placed.get(record as usize) {
                    Some(&elsewhere @ Placed::Machine(there))
                        if there != here =>
                    {
                        machine.emit_call_foreign(record, elsewhere)?
                    }
                    Some(&Placed::Interpreted) => {
                        machine
                            .emit_call_foreign(record, Placed::Interpreted)?
                    }
                    _ => machine.emit_call(record)?,
                }
            }
            Shape::CallIndirect => {
                machine.emit_call_indirect(step.regs[0])?;
            }
            Shape::HostCall => machine.emit_host_call(step.aux)?,
            Shape::Return => machine.emit_return()?,
            Shape::Trap => machine.emit_trap(options.refusal, step.pc)?,
            Shape::Refused => {
                machine.emit_trap(options.refusal, step.pc)?;
            }
        }
        directives += shape.directives();
    }
    machine.close()?;
    Ok(directives)
}

/// Answers the record one call enters.
///
/// The body is found by the range the target sits inside, not by matching a
/// first step: an empty body's first live step is the next body's, so
/// matching on it answers whichever body the search reached first. Landing
/// anywhere but a body's own first step is refused rather than entered,
/// because a call is a transfer to a whole body and nothing else.
fn entered(bodies: &Bodies, step: &Step) -> Result<u32> {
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
    if bodies.live_at(Some(body.first)) != Some(target) {
        bail!(InvalidData, "a call reaches into the middle of a body")
    }
    Ok(body.record)
}

/// Answers what one record asks of whatever runs it.
///
/// Every field is read off the steps that survived the passes, so what comes
/// back describes the body a machine would actually be handed and not the one
/// the frontend wrote. This is the half of a placement that belongs to the
/// program; the other half is what each machine says of itself, and only a
/// [`::polytime_core::placement::Placement`] sees both.
///
/// Two of the fields are not read off the steps and they are the two that say
/// where an attribute came from. `requested` is what the image claimed, which
/// is worth nothing on its own -- an image is bytes and whoever holds the file
/// wrote them -- and `plugin` answers what something that walked the IR is
/// prepared to state. A build that assembled no plugin states nothing, so no
/// machine demanding a condition takes any record, which is why turning checks
/// off turns offloading off rather than turning verification off.
pub fn demands<G>(
    bodies: &Bodies,
    body: &Body,
    plugin: &G,
    requested: Attributes,
) -> Demands
where
    G: Guard + ?Sized,
{
    let mut answer = Demands {
        record: Some(body.record),
        requested,
        proven: plugin.proven(body.record),
        ..Demands::NONE
    };
    for step in &bodies.steps()[Bodies::range(body)] {
        if !step.live {
            continue;
        }
        answer.steps += 1;
        if let Some(access) = passes::access(step.opcode) {
            let width = u32::from(access.width);
            if width > answer.widest_access {
                answer.widest_access = width;
            }
        }
        if matches!(step.opcode.operand_layout(), OperandLayout::Unsupported) {
            answer.vector = true;
        } else if step.opcode.tag() >= Opcode::Fload32BeO32.tag() {
            answer.floating = true;
        }
        if matches!(
            step.opcode,
            Opcode::XDiv32S
                | Opcode::XDiv32U
                | Opcode::XDiv64S
                | Opcode::XDiv64U
                | Opcode::XRem32S
                | Opcode::XRem32U
                | Opcode::XRem64S
                | Opcode::XRem64U
        ) {
            answer.divide = true;
        }
        if matches!(step.opcode, Opcode::CallIndirectHost) {
            answer.host_call = true;
        }
        if matches!(step.opcode, Opcode::CallIndirect) {
            answer.indirect_call = true;
        }
    }
    answer
}

/// Refuses a step naming a register the machine's file does not carry.
///
/// PolyASM names thirty-two registers and a machine says how many it holds,
/// and nothing before this compared the two. A machine with a narrower file
/// handed a step that names past its end reaches off the end of an array
/// whose length is the whole point of `REGISTERS` being on the trait. The
/// unnamed slots of a schema decode as register zero, so this over-checks
/// that one register and nothing else.
fn held(step: &Step, registers: usize) -> Result<()> {
    if step
        .regs
        .iter()
        .any(|register| usize::from(*register) >= registers)
    {
        bail!(
            InvalidInput,
            "a step names a register past the end of the file this machine \
             carries"
        )
    }
    Ok(())
}

/// The machine that writes nothing down and counts what it was asked for.
///
/// [`crate::JitBackend::extent`] runs the very walk
/// [`crate::JitBackend::reach`] runs, against this, so the count it answers is
/// what the walk does rather than a second description of it kept in step by
/// hand.
#[derive(Copy, Clone, Debug)]
pub struct Counting {
    capabilities: Capabilities,
    directives: u32,
    linear: [u8; 0],
    registers: [u64; REGISTER_SET_WIDTH],
    widest: u32,
    records: u32,
    opened: u32,
}

impl Counting {
    /// Reads a counter that answers what `capabilities` says.
    #[inline]
    pub const fn new(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            directives: 0,
            linear: [],
            registers: [0; REGISTER_SET_WIDTH],
            widest: 0,
            records: 0,
            opened: 0,
        }
    }

    /// Answers how many records were opened.
    #[inline]
    pub const fn records(&self) -> u32 {
        self.records
    }

    /// Answers how many directives were issued.
    #[inline]
    pub const fn directives(&self) -> u32 {
        self.directives
    }

    /// Answers the most directives any one record took.
    #[inline]
    pub const fn widest(&self) -> u32 {
        self.widest
    }

    /// Counts one directive against the record that is open.
    #[inline]
    fn one(&mut self) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }
}

impl Environment for Counting {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(Unsupported, "a counter runs nothing")
    }

    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(Unsupported, "a counter runs nothing")
    }
}

impl Machine for Counting {
    /// The PolyASM register set, because a counter refuses nothing.
    ///
    /// The spec's own width, so counting a walk never declines a step a real
    /// machine would have taken; a narrower file here would make the count
    /// depend on this type rather than on the program being counted.
    const REGISTERS: usize = REGISTER_SET_WIDTH;

    #[inline]
    fn open(&mut self, _record: u32) -> Result<()> {
        self.opened = 0;
        self.records += 1;
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        if self.opened > self.widest {
            self.widest = self.opened;
        }
        Ok(self.opened as usize)
    }

    #[inline]
    fn emit_const(&mut self, _register: u8, _value: u64) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_move(&mut self, _into: u8, _from: u8) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_binary(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_binary_constant(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _immediate: i64,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_load(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_store(
        &mut self,
        _operation: u32,
        _from: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_jump(&mut self, _target: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_branch(
        &mut self,
        _operation: u32,
        _left: u8,
        _right: u8,
        _immediate: i64,
        _target: u32,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_frame_pointer(&mut self, _into: u8) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_call(&mut self, _record: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_host_call(&mut self, _ordinal: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_frame_open(&mut self, _bytes: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_frame_close(&mut self, _bytes: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_unary(
        &mut self,
        _operation: u32,
        _into: u8,
        _from: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        self.one()
    }

    /// Answers what any machine of this capability would answer.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        bytes: u64,
    ) -> Result<bool> {
        self.one()?;
        Ok(self.capabilities.expands_copy(bytes))
    }

    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _operand: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.one()
    }
}
