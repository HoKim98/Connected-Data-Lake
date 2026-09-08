//! What one PolyASM step is selected as, and how a selection becomes text.
//!
//! [`Selected`] carries names and not positions. An operation tag, the guest
//! registers, the two immediates, the step a transfer names and the guest's
//! own program counter; no offset, no length, no PTX register. What an
//! instruction costs in bytes is not knowable while one step is being looked
//! at, and on this target it never has to be: the PTX this machine writes
//! names its landings, so a transfer is resolved by the assembler that reads
//! the text rather than by a walk that measures it. That is what lets a
//! selection be written in one pass with no map buffer beside the emits.
//!
//! The lowering lives in [`crate::emit`] and both roads into this machine run
//! it. A directive writes into the machine's own object buffer and a
//! selection writes into the caller's bytes, and both are the same
//! [`crate::sink::Sink`] over somebody's slice, so a spelling this target
//! chose is chosen once. [`lower`] is the dispatch a directive stream does
//! above this machine, done here instead, because a selection is one step and
//! not one directive.
//!
//! Nothing here owns a second classification of the instruction set. Which
//! register file a slot names is [`Opcode::banks`], what an opcode does to
//! memory is [`::polyasm_format::access::access`], and whether it transfers is
//! [`::polyasm_format::transfer`]. This machine writes the general file and the
//! predicate file and no other, so [`banked`] is where a floating-point or
//! vector step is refused, and refusing it there is the difference between a
//! machine that cannot spell those steps and one that spells them as integer
//! steps and says nothing.

use polyasm_format::{
    SCHEMA_SLOTS,
    access::{Direction, access},
    bank::Bank,
    executable::{Opcode, OperandLayout},
    frame::frames_by_schema,
    immediate::Immediate,
    operands::OpCode,
    place::{Placement, placement},
    register::Register,
    saved,
    transfer::{branches, calls, calls_direct},
};
use polytime_core::Result;
use wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive, SignedPrimitive},
};

use crate::{
    consts::FLOAT_SLOTS, emit, float, options::GpuMachineOptions, sink::Sink,
};

/// One instruction this machine has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot and never an
/// instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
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
    /// As wide as [`SCHEMA_SLOTS`], so a schema naming six is carried
    /// whole. A schema naming fewer leaves the rest zero, and the opcode's
    /// own banks say which of them are live.
    pub registers: [Register; SCHEMA_SLOTS],

    /// An invocation-private slot identity, distinct from arithmetic operands.
    pub spill_slot: Option<::polyasm_format::spill::Slot>,

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection and not a byte offset, because the text
    /// this machine writes names its landings and the assembler measures
    /// them. A landing is written for exactly the indices some transfer
    /// names, which is what keeps the label set and the transfers in step.
    pub target: Option<u32>,

    /// The record a direct call enters, absent for every other row.
    pub callee: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a refusal can name where in the guest's own body it
    /// happened rather than in this machine's numbering.
    pub pc: u32,
}

impl Default for Selected {
    fn default() -> Self {
        Self {
            operation: 0,
            registers: [Register::R0; SCHEMA_SLOTS],
            spill_slot: None,
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        }
    }
}

/// Places one named operand into this GPU's flat selection.
macro_rules! carried {
    ($selected:ident, $value:expr, (spill_slot)) => {
        $selected.spill_slot = Some($value);
    };
    ($selected:ident, $value:expr, (register $slot:literal)) => {
        $selected.registers[$slot] = $value.register;
    };
    ($selected:ident, $value:expr, (signed)) => {
        $selected.immediate = i64::from($value);
    };
    ($selected:ident, $value:expr, (unsigned)) => {
        $selected.auxiliary = u32::from($value);
    };
    ($selected:ident, $value:expr, (wide)) => {
        let _ = $value;
    };
    ($selected:ident, $value:expr, (step)) => {
        $selected.immediate = i64::from($value);
    };
    ($selected:ident, $value:expr, (extent)) => {
        $selected.immediate =
            i64::from($value.map(::core::num::NonZeroU32::get).unwrap_or(0));
    };
    ($selected:ident, $value:expr, (target)) => {
        $selected.target = Some($value);
    };
    ($selected:ident, $value:expr, (record)) => {
        $selected.callee = Some($value);
    };
    ($selected:ident, $value:expr, (address)) => {
        $selected.auxiliary = $value;
    };
    ($selected:ident, $value:expr, (target_index)) => {
        let _ = $value;
    };
    ($selected:ident, $value:expr, (target_offset)) => {
        let _ = $value;
    };
    ($selected:ident, $value:expr, (pc)) => {
        $selected.pc = $value;
    };
    ($selected:ident, $value:expr, (arms)) => {
        let _ = $value;
    };
}

/// Flattens one row-specific operand structure into this GPU's selection.
macro_rules! flattened {
    ([$row:ident $layout:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*] []) => {{
        let ::polyasm_format::operands::$name { .. } = $row;
        Selected {
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        }
    }};

    ([$row:ident TwoU16] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let ::polyasm_format::operands::$name { extent, preserved } = $row;
        Selected {
            operation: u32::from(Opcode::$name.tag()),
            immediate: i64::from(
                extent.map(::core::num::NonZeroU32::get).unwrap_or(0),
            ),
            auxiliary: *preserved,
            ..Selected::default()
        }
    }};

    ([$row:ident $layout:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let mut selected = Selected {
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        };
        $(carried!(selected, $row.$parameter, $source);)*
        selected
    }};
}

/// Derives the exhaustive typed-operand distribution from the registry.
macro_rules! flattened_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => [$($banks:tt)*] => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        #[inline]
        pub(crate) fn flattened(opcode: &OpCode<'_>) -> Selected {
            match opcode {
                $(
                    OpCode::$name(row) => {
                        ::polyasm_format::operand_signature! {
                            [flattened] [row $layout] [] $name $layout $(($named))?
                            $([$family $($declared)*])?
                        }
                    }
                )+
            }
        }
    };
}

::polyasm_format::opcode_registry!(flattened_rows);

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

/// Refuses a step whose operands name a register file this machine writes
/// none of.
///
/// The one refusal that has to be made from the opcode alone, and the reason
/// [`::polytime_core::machine::Emitter::select`] weighs anything at all. Read
/// off [`Opcode::banks`], which is where the registry declares which file
/// each slot indexes: a machine reading the file off the opcode's *name* is
/// reading a name and not a declaration, and one that skipped the question
/// would write `FConst32` as `mov.u64` and answer that it had emitted the
/// step.
///
/// The two files are answered differently, and the difference is what this
/// crate's capabilities say. The floating-point file is written, so a float
/// row goes to [`crate::float`] and only a row that module has no spelling
/// for is refused; this machine declares
/// [`::polytime_core::capability::Instructions::FLOATING`] and the refusal
/// used to cover every row it claimed, which is a capability contradicting
/// the emission behind it. The vector file is written by nothing here, and
/// the capability agrees: `VECTOR128` is absent, because a PolyASM vector
/// step asks one lane to do four things at once and this machine is wide
/// across lanes rather than within one.
pub fn banked(opcode: Opcode) -> Result<()> {
    for bank in opcode.banks().slots().iter().flatten() {
        match bank {
            Bank::Float => {
                if !float::spells(opcode) {
                    float::refuse(opcode)?;
                }
            }
            Bank::Integer => {}
            Bank::Vector => bail!(
                Unsupported,
                "{opcode:?} names the vector file, and this machine writes \
                 none, which is why its capabilities answer that it has none"
            ),
        }
    }
    Ok(())
}

/// Refuses a step this device reaches through something other than an
/// instruction.
///
/// Every call is refused and each for its own reason. A host call cannot be
/// spelled at all while a kernel runs, so a record that must reach the host is
/// a work's `poll`. An indirect call needs a function address, and a PTX
/// function is not a value a register holds. And a direct call names the record
/// it enters through [`::polyasm_format::ir::Program::callee`] and never
/// through the step, so a selection (which sees one step and no program) has no
/// name to write after `call.uni`. The transfer that names a register as its
/// landing is refused for the third reason as well: the text reaches a landing
/// by name.
pub fn reached(opcode: Opcode) -> Result<()> {
    match opcode {
        Opcode::EpipeRunHost => bail!(
            Unsupported,
            "this GPU has no host-owned ePipe execution ABI"
        ),
        Opcode::RuntimeWorkRead => {
            bail!(Unsupported, "this GPU has no runtime work-read ABI")
        }
        Opcode::RuntimeWorkAbort => {
            bail!(Unsupported, "this GPU has no runtime work-abort ABI")
        }
        Opcode::RuntimeWorkWake => bail!(
            Unsupported,
            "this GPU has no targeted runtime work-wake ABI"
        ),
        Opcode::RuntimeWorkWakeCurrent => {
            bail!(Unsupported, "this GPU has no current runtime work-wake ABI")
        }
        _ => {}
    }
    if opcode == Opcode::CallIndirectHost {
        bail!(
            Unsupported,
            "a kernel cannot reach the host while it runs; a record that must \
             is a work's poll, which returns and is launched again"
        )
    }
    if opcode == Opcode::CallIndirect {
        bail!(
            Unsupported,
            "{opcode:?} enters whatever record a register names, and a PTX \
             function is not a value a register holds"
        )
    }
    if calls_direct(opcode) {
        bail!(
            Unsupported,
            "{opcode:?} enters the record `Program::callee` answers, which a \
             step does not carry; this machine spells a direct call from the \
             directive that names the record"
        )
    }
    Ok(())
}

/// Refuses a selection naming a register the emitted file has no room for.
///
/// Which slots name a register is [`Opcode::banks`]'s answer, so a schema
/// carrying a count where another carries a register (a packed shift is the one
/// that does) is not mistaken here for a register past the file.
fn admitted(registers: u32, selected: &Selected, opcode: Opcode) -> Result<()> {
    for (register, bank) in
        selected.registers.iter().zip(opcode.banks().slots())
    {
        if bank.is_some() {
            emit::admits(registers, *register)?;
        }
    }
    Ok(())
}

/// Answers the value one constant-placing step names.
///
/// Where the value is written down is [`placement`]'s answer and never this
/// module's, which is how `polytime-machine-wasm` and
/// `polytime-machine-ebpf` already ask it. This machine read three rows off
/// the opcode's *name* and answered the signed immediate field for every
/// other row: `Xzero` and `Xone` carry theirs in the opcode and have no field
/// at all, so reading the field answers zero for both and turns every `Xone`
/// into an `Xzero`, and `FConst32` carries a word-wide unsigned field, which
/// is the step's `auxiliary` and not its `immediate`.
///
/// Naming those three was a second reading of the registry, and the wildcard
/// under them is what made it silent. `Xpcadd` places the address a
/// relocation resolved and `Vconst128` places sixteen bytes, and each would
/// have been placed out of a field it does not carry rather than refused. The
/// field is chosen off the schema now, as the two machines above choose it,
/// so a constant row added to the registry reaches this call by the shape it
/// declares and not by whether somebody added its name here.
#[inline]
fn constant_of(selected: &Selected, opcode: Opcode) -> Result<u64> {
    let value = match placement(opcode) {
        Some(Placement::Opcode(named)) => {
            let Ok(narrow) = u64::try_from(named) else {
                bail!(
                    Unsupported,
                    "{opcode:?} names a constant wider than a register of \
                     this machine"
                )
            };
            narrow
        }
        Some(Placement::Immediate) => match opcode.operand_layout() {
            OperandLayout::RegisterU32 => u64::from(selected.auxiliary),
            OperandLayout::RegisterU128 => bail!(
                Unsupported,
                "{opcode:?} places a hundred-and-twenty-eight-bit constant \
                 and this machine writes no register that holds one"
            ),
            _ => selected.immediate.to_unsigned(),
        },
        Some(Placement::Relocation) => bail!(
            Unsupported,
            "{opcode:?} places the address a relocation resolved in the \
             linked image, and no register this machine writes names one"
        ),
        None => bail!(
            InvalidData,
            "{opcode:?} places no constant and this step is directed as one"
        ),
    };
    Ok(value)
}

/// Answers the constant one immediate-carrying step combines.
///
/// Read off the schema the way `polytime-machine-polyasm` writes it, so a
/// record this machine lowers and the same record encoded back into `.poly`
/// read the same field: a byte-wide signed operand is the step's `immediate`,
/// and every word-wide schema is its `auxiliary`.
///
/// How the word-wide field reaches sixty-four bits is the opcode's own
/// answer. `Xadd64U32` and `Xband64S32` are one schema, one field width and
/// two readings, and the registry declares which reading each row takes, so
/// this widens by the declaration and refuses nothing.
fn folded(selected: &Selected, opcode: Opcode) -> Result<i64> {
    let answer = match opcode.operand_layout() {
        OperandLayout::TwoRegistersI8 => selected.immediate,
        OperandLayout::TwoRegistersU8 => {
            i64::from(u8::try_from(selected.immediate).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "a byte immediate is outside its unsigned width"
                )
            })?)
        }
        OperandLayout::TwoRegistersU32 => match opcode.immediate() {
            Some(Immediate::Signed) => {
                i64::from(selected.auxiliary.cast_signed())
            }
            Some(Immediate::Unsigned) => i64::from(selected.auxiliary),
            None => bail!(
                InvalidData,
                "{opcode:?} folds a constant its row declares none of"
            ),
        },
        layout => bail!(
            InvalidData,
            "{opcode:?} carries a {layout:?} operand and folds no constant"
        ),
    };
    Ok(answer)
}

/// Answers the constant one branch compares against.
///
/// A branch whose schema carries no constant compares against none, which is
/// an ordinary zero and not an absence: the comparison against a register
/// reads no immediate at all.
#[inline]
fn compared(selected: &Selected, opcode: Opcode) -> i64 {
    match opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            let narrow = selected.auxiliary.to_le_bytes()[0];
            match opcode.immediate() {
                Some(Immediate::Signed) => i64::from(narrow.cast_signed()),
                Some(Immediate::Unsigned) | None => i64::from(narrow),
            }
        }
        OperandLayout::RegisterImmediate32Target => match opcode.immediate() {
            Some(Immediate::Signed) => {
                i64::from(selected.auxiliary.cast_signed())
            }
            Some(Immediate::Unsigned) | None => i64::from(selected.auxiliary),
        },
        _ => 0,
    }
}

/// The frame operands one frame step reserves or releases.
///
/// Which rows carry a frame extent and how a packed save word exposes that
/// extent are the operand signature's answers before this selection is built.
///
/// A thread here preserves its virtual register file across a call without a
/// spill, but the mask is still validated so a malformed promise is never
/// silently accepted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Framed {
    /// The frame extent in bytes.
    pub bytes: u32,

    /// The callee-saved bank the frame promises to preserve.
    pub preserved: u32,
}

pub(crate) fn framed(selected: &Selected, opcode: Opcode) -> Result<Framed> {
    if !frames_by_schema(opcode) {
        return Ok(Framed {
            bytes: 0,
            preserved: 0,
        });
    }
    if matches!(opcode.operand_layout(), OperandLayout::TwoU16) {
        let Ok(bytes) = u32::try_from(selected.immediate) else {
            bail!(
                InvalidData,
                "{opcode:?} names a frame extent of {}, which is no byte count",
                selected.immediate
            )
        };
        if saved::banked(selected.auxiliary).is_none() {
            bail!(
                InvalidInput,
                "{opcode:?} promises a register mask of {:#x}, which names \
                 no preservable bank",
                selected.auxiliary
            )
        }
        return Ok(Framed {
            bytes,
            preserved: selected.auxiliary,
        });
    }
    Ok(Framed {
        bytes: selected.auxiliary,
        preserved: 0,
    })
}

/// Answers whether some transfer in the selection lands on one index.
///
/// What decides where a label is written. Read off the targets the selection
/// already carries rather than out of a second list beside it, so a landing
/// exists exactly where a transfer names one and the assembler never sees a
/// label nothing reaches or a name nothing defines.
///
/// A target and a transfer are not the same fact, and reading the field alone
/// is the thing this guards against: `Xpcadd` carries `BrIf`'s own schema and
/// takes no branch, so the four bytes a branch spends on a landing hold an
/// address a relocation resolved. A walk that took every filled target for a
/// transfer would write a label wherever such an address happened to number
/// one of this record's own steps. The registry is asked which rows transfer,
/// and only their targets are read.
pub fn landed(emits: &[Selected], index: u32) -> bool {
    emits.iter().any(|emit| {
        emit.target == Some(index)
            && emit
                .opcode()
                .is_ok_and(|opcode| branches(opcode) || opcode == Opcode::Jump)
    })
}

/// Writes the instructions one selected step becomes.
///
/// The dispatch a directive stream does above this machine, done here instead,
/// because a selection is one step and not one directive: what kind of step an
/// opcode is is read off `polyasm-format`'s own registry (its bank table, its
/// access table, its transfer table and its operand schema), and never off a
/// second classification this crate would have to keep agreeing with it.
pub fn lower(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    registers: u32,
    selected: &Selected,
) -> Result<()> {
    let opcode = selected.opcode()?;
    let operation = selected.operation;
    banked(opcode)?;
    reached(opcode)?;
    admitted(registers, selected, opcode)?;
    if opcode == Opcode::AtomicFence {
        return emit::atomic_fence(sink, options);
    }
    let held = selected.registers;
    let (Some(first), Some(second), Some(third)) =
        (held.first(), held.get(1), held.get(2))
    else {
        bail!(
            InvalidData,
            "a selection carries fewer registers than a step names"
        )
    };
    if let Some(shape) = access(opcode) {
        let addressed = emit::Address::selected(
            shape.family,
            *second,
            *third,
            selected.auxiliary,
            selected.immediate,
        )?;
        if float::accessed(opcode).is_some() {
            let memory = emit::float_accessed(operation)?;
            return emit::float_transfer(sink, memory, *first, addressed);
        }
        return match shape.direction {
            Direction::ReadModifyWrite => emit::atomic(
                sink, options, operation, *first, addressed, *third,
            ),
            Direction::Read | Direction::Write if shape.atomic.is_some() => {
                let register = if matches!(shape.direction, Direction::Read) {
                    *first
                } else {
                    *third
                };
                emit::atomic_transfer(sink, operation, register, addressed)
            }
            Direction::Read => {
                let memory = emit::access(operation)?;
                emit::load(sink, memory, *first, addressed)
            }
            Direction::Write => {
                let memory = emit::access(operation)?;
                emit::store(sink, memory, *first, addressed)
            }
        };
    }
    if branches(opcode) {
        let Some(target) = selected.target else {
            bail!(
                InvalidData,
                "a branch at pc {} names no step to reach",
                selected.pc
            )
        };
        let shape = emit::comparison(operation)?;
        return emit::branch(
            sink,
            options,
            shape,
            *first,
            *second,
            compared(selected, opcode),
            target,
        );
    }
    if calls(opcode) {
        bail!(
            Unsupported,
            "{opcode:?} is a call, and `reached` names why this machine \
             spells none of them from a selection"
        )
    }
    if let Some(shape) = float::shape(opcode) {
        let Some(fourth) = held.get(3) else {
            bail!(
                InvalidData,
                "a selection carries fewer registers than a float step names"
            )
        };
        let slots: [Register; FLOAT_SLOTS] = [*first, *second, *third, *fourth];
        let placed = match placement(opcode) {
            Some(_) => Some(constant_of(selected, opcode)?),
            None => None,
        };
        return emit::floating(sink, shape, slots, placed);
    }
    match opcode {
        Opcode::Nop => Ok(()),
        Opcode::Jump => {
            let Some(target) = selected.target else {
                bail!(
                    InvalidData,
                    "a jump at pc {} names no step to reach",
                    selected.pc
                )
            };
            emit::jump(sink, target)
        }
        Opcode::Ret => emit::ret(sink),
        Opcode::Trap => emit::trap(sink),
        Opcode::XmovFp => emit::frame_pointer(sink, *first),
        Opcode::Xmov => emit::moved(sink, *first, *second),
        Opcode::PushFrame | Opcode::StackAlloc32 => {
            let framed = framed(selected, opcode)?;
            if framed.bytes > options.frame_bytes {
                bail!(
                    InvalidInput,
                    "{opcode:?} reserves {} bytes from a {} byte frame",
                    framed.bytes,
                    options.frame_bytes
                )
            }
            emit::frame(sink, framed.bytes, true)
        }
        Opcode::PushFrameSave => {
            let framed = framed(selected, opcode)?;
            if framed.bytes > options.frame_bytes {
                bail!(
                    InvalidInput,
                    "{opcode:?} reserves {} bytes from a {} byte frame",
                    framed.bytes,
                    options.frame_bytes
                )
            }
            for bit in 0..u32::BITS {
                if framed.preserved & (1_u32 << bit) == 0 {
                    continue;
                }
                let Some(register) = saved::named(bit) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} promises bit {bit}, which names no \
                         preservable register"
                    )
                };
                emit::admits(registers, register)?;
            }
            emit::frame(sink, framed.bytes, true)
        }
        Opcode::PopFrame | Opcode::StackFree32 => {
            let framed = framed(selected, opcode)?;
            if framed.bytes > options.frame_bytes {
                bail!(
                    InvalidInput,
                    "{opcode:?} releases {} bytes from a {} byte frame",
                    framed.bytes,
                    options.frame_bytes
                )
            }
            emit::frame(sink, framed.bytes, false)
        }
        Opcode::PopFrameRestore => {
            let framed = framed(selected, opcode)?;
            if framed.bytes > options.frame_bytes {
                bail!(
                    InvalidInput,
                    "{opcode:?} releases {} bytes from a {} byte frame",
                    framed.bytes,
                    options.frame_bytes
                )
            }
            for bit in 0..u32::BITS {
                if framed.preserved & (1_u32 << bit) == 0 {
                    continue;
                }
                let Some(register) = saved::named(bit) else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} restores bit {bit}, which names no \
                         preservable register"
                    )
                };
                emit::admits(registers, register)?;
            }
            emit::frame(sink, framed.bytes, false)
        }
        Opcode::Xzero
        | Opcode::Xone
        | Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => {
            emit::constant(sink, *first, constant_of(selected, opcode)?)
        }
        Opcode::Zext8
        | Opcode::Zext16
        | Opcode::Zext32
        | Opcode::Sext8
        | Opcode::Sext16
        | Opcode::Sext32
        | Opcode::Xneg32
        | Opcode::Xneg64
        | Opcode::XBnot32
        | Opcode::XBnot64
        | Opcode::Xpopcnt32
        | Opcode::Xpopcnt64
        | Opcode::Xclz32
        | Opcode::Xclz64 => emit::unary(sink, operation, *first, *second),
        _ if matches!(opcode.operand_layout(), OperandLayout::Atomic) => {
            emit::atomic(
                sink,
                options,
                operation,
                *first,
                emit::Address::selected(
                    ::polyasm_format::access::AddressFamily::Offset,
                    *second,
                    *third,
                    0,
                    selected.immediate,
                )?,
                *third,
            )
        }
        _ => {
            let shape = emit::operation(operation)?;
            match opcode.operand_layout() {
                OperandLayout::PackedRegisters
                | OperandLayout::ThreeRegisters => {
                    emit::binary(sink, shape, *first, *second, *third)
                }
                OperandLayout::TwoRegistersI8
                | OperandLayout::TwoRegistersU8
                | OperandLayout::TwoRegistersU32 => emit::binary_constant(
                    sink,
                    shape,
                    *first,
                    *second,
                    folded(selected, opcode)?,
                ),
                layout => bail!(
                    Unsupported,
                    "{opcode:?} carries a {layout:?} operand, which this \
                     machine does not spell yet"
                ),
            }
        }
    }
}
