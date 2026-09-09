//! What one PolyASM step is selected as, and how a selection becomes text.
//!
//! [`Selected`] carries names and not positions. An operation tag, the guest
//! registers, the two immediates, the step a transfer names and the guest's
//! own program counter; no offset, no length, no AArch64 register. What an
//! instruction costs in bytes is not knowable while one step is being looked
//! at, and on this target it never has to be: the assembly this machine
//! writes names its landings, so a transfer is resolved by the assembler that
//! reads the text rather than by a walk that measures it. That is what lets a
//! selection be written in one pass with no map buffer beside the emits.
//!
//! Dedicated native selections reconstruct their typed opcode and pass through
//! the default `Emitter::emit` dispatcher. A directive writes into the
//! machine's own object buffer and a selection writes into the caller's bytes,
//! and both are the same [`crate::sink::Sink`] over somebody's slice, so a
//! spelling this target chose is chosen once. [`lower`] is the dispatch a
//! directive stream does above this machine, done here instead, because a
//! selection is one step and not one directive.
//!
//! Nothing here owns a second classification of the instruction set. Which
//! register file a slot names is [`Opcode::banks`], what an opcode does to
//! memory is [`::polyasm_format::access::access`], and whether it transfers is
//! [`::polyasm_format::transfer`]. This unit has one integer file and no other,
//! so [`banked`] is where a floating-point or vector step is refused, and
//! refusing it there is the difference between a machine that cannot spell
//! those steps and one that spells them as integer steps and says nothing.

use polyasm_format::{
    SCHEMA_SLOTS,
    access::{Direction, access},
    bank::Bank,
    executable::{Opcode, OperandLayout},
    frame::frames_by_schema,
    immediate::Immediate,
    operands::{OpCode, carried as typed},
    place::{Placement, placement},
    register::Register,
    saved,
    spill::Slot,
    transfer::branches,
};
use polytime_core::Result;
use wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive, SignedPrimitive},
};

use crate::{
    consts::{FLOAT_SLOTS, REFUSED_STATUS},
    emit, float,
    options::DpuMachineOptions,
    sink::Sink,
    vector,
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
    /// As wide as [`SCHEMA_SLOTS`], so a schema naming six is carried whole.
    /// A schema naming fewer leaves the rest zero, and the opcode's own banks
    /// say which of them are live.
    pub registers: [Register; SCHEMA_SLOTS],

    /// Invocation-private storage identity, never a guest address.
    pub private_slot: Option<Slot>,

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

/// Places one named operand into this unit's flat selection.
macro_rules! carried {
    ($selected:ident, $value:expr, (register $slot:literal)) => {
        $selected.registers[$slot] = $value.register;
    };
    ($selected:ident, $value:expr, (spill_slot)) => {
        $selected.private_slot = Some($value);
    };
    ($selected:ident, $value:expr, (signed)) => {
        $selected.immediate = i64::from($value);
    };
    ($selected:ident, $value:expr, (unsigned)) => {
        $selected.auxiliary = u32::from($value);
        $selected.immediate = i64::from($value);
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

/// Flattens one row-specific operand structure into this unit's selection.
macro_rules! flattened {
    ([$row:ident $layout:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*] []) => {{
        let ::polyasm_format::operands::$name { .. } = $row;
        Selected {
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        }
    }};

    ([$row:ident TwoRegistersU8] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let ::polyasm_format::operands::$name { into, from, immediate } = $row;
        Selected {
            operation: u32::from(Opcode::$name.tag()),
            registers: [into.register, from.register, Register::R0, Register::R0, Register::R0, Register::R0],
            immediate: i64::from(*immediate),
            auxiliary: u32::from(*immediate),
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

impl Default for Selected {
    #[inline]
    fn default() -> Self {
        Self {
            operation: 0,
            registers: [Register::R0; SCHEMA_SLOTS],
            private_slot: None,
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        }
    }
}

/// Reconstructs the dedicated native rows without another instruction selector.
pub(crate) fn dedicated(
    selected: &Selected,
) -> Result<Option<OpCode<'static>>> {
    use polyasm_format::{bank::IntegerFile, register::Banked};
    let held = selected.registers.map(|register| Banked {
        register,
        file: IntegerFile,
    });
    Ok(Some(match selected.opcode()? {
        Opcode::XLoad64LeO64 => OpCode::XLoad64LeO64(typed::XLoad64LeO64 {
            value: held[0],
            base: held[1],
            displacement: i32::try_from(selected.immediate).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected O64 displacement is outside its signed word"
                )
            })?,
        }),
        Opcode::XStore64LeO64 => OpCode::XStore64LeO64(typed::XStore64LeO64 {
            value: held[0],
            base: held[1],
            displacement: i32::try_from(selected.immediate).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected O64 displacement is outside its signed word"
                )
            })?,
        }),
        Opcode::Bswap16 => OpCode::Bswap16(typed::Bswap16 {
            into: held[0],
            from: held[1],
        }),
        Opcode::Bswap32 => OpCode::Bswap32(typed::Bswap32 {
            into: held[0],
            from: held[1],
        }),
        Opcode::Bswap64 => OpCode::Bswap64(typed::Bswap64 {
            into: held[0],
            from: held[1],
        }),
        Opcode::XSpill64 => OpCode::XSpill64(typed::XSpill64 {
            slot: selected.private_slot.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected spill names no private slot"
                )
            })?,
            value: held[0],
        }),
        Opcode::XRestore64 => OpCode::XRestore64(typed::XRestore64 {
            answer: held[0],
            slot: selected.private_slot.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected restore names no private slot"
                )
            })?,
        }),
        Opcode::Xpcadd => OpCode::Xpcadd(typed::Xpcadd {
            into: held[0],
            address: selected.auxiliary,
        }),
        Opcode::Call => OpCode::Call(typed::Call {
            record: selected.callee.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected call names no record"
                )
            })?,
        }),
        Opcode::CallIndirect => {
            OpCode::CallIndirect(typed::CallIndirect { target: held[0] })
        }
        Opcode::Ret => OpCode::Ret(typed::Ret {}),
        Opcode::Call1 => OpCode::Call1(typed::Call1 {
            argument0: held[0],
            record: selected.callee.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected call names no record"
                )
            })?,
        }),
        Opcode::Call2 => OpCode::Call2(typed::Call2 {
            argument0: held[0],
            argument1: held[1],
            record: selected.callee.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected call names no record"
                )
            })?,
        }),
        Opcode::Call3 => OpCode::Call3(typed::Call3 {
            argument0: held[0],
            argument1: held[1],
            argument2: held[2],
            record: selected.callee.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected call names no record"
                )
            })?,
        }),
        Opcode::Call4 => OpCode::Call4(typed::Call4 {
            argument0: held[0],
            argument1: held[1],
            argument2: held[2],
            argument3: held[3],
            record: selected.callee.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "the selected call names no record"
                )
            })?,
        }),
        _ => return Ok(None),
    }))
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

/// Refuses a step whose operands name a register file this unit has none of.
///
/// The one refusal that has to be made from the opcode alone, and the reason
/// [`::polytime_core::machine::Emitter::select`] weighs anything at all. Read
/// off [`Opcode::banks`], which is where the registry declares which file
/// each slot indexes: a machine reading the file off the opcode's *name* is
/// reading a name and not a declaration, and one that skipped the question
/// would write `FConst32` as an integer constant and answer that it had
/// emitted the step.
///
/// # Why the packed file needs a division, and it is not that the part lacks
/// one
///
/// The part has NEON and NEON spells every packed row the registry carries.
/// What it does not have is a *second* register file. `v0` through `v31` are
/// the whole of it, and [`crate::float`] spells the floating bank as the `s`
/// and `d` views of exactly those registers. PolyASM declares
/// [`Bank::Float`] and [`Bank::Vector`] as two banks that a guest indexes
/// independently, so a machine writing both onto one physical file has to
/// partition thirty-two registers between them, and the partition has to be
/// stated: [`::polytime_core::capability::Capabilities::held_registers`]
/// counts the integer file and answers nothing about how wide either of these
/// two is.
///
/// [`::polytime_core::capability::Banks::vector_over_floating`] is where a
/// machine states the division,
/// [`crate::options::DpuMachineOptions::vector_registers`] is where a caller
/// decides it, and [`crate::vector::admits`] is where it reaches every packed
/// register written. What stands here is the refusal a caller who asks for no
/// packed bank receives, and it names the option and never the capability,
/// because the bank is a thing a caller can have.
pub fn banked(opcode: Opcode, options: &DpuMachineOptions) -> Result<()> {
    for bank in opcode.banks().slots().iter().flatten() {
        match bank {
            Bank::Float => {
                if !float::spells(opcode) {
                    float::refuse(opcode)?;
                }
            }
            Bank::Integer => {}
            Bank::Vector => {
                if vector::division(options)?.is_none() {
                    bail!(
                        Unsupported,
                        "{opcode:?} names the packed bank, and this machine \
                         holds none of it: `v0`-`v31` are the same registers \
                         its floating bank is the `s` and `d` views of, so a \
                         packed bank stands only where a caller says how \
                         many of them it takes"
                    )
                }
                if !vector::spells(opcode) {
                    vector::refuse(opcode)?;
                }
            }
        }
    }
    Ok(())
}

/// Refuses a selection naming a register this convention has no room for.
///
/// Which slots name a register is [`Opcode::banks`]'s answer, so a schema
/// carrying a count where another carries a register (a packed shift is the one
/// that does) is not mistaken here for a register past the file.
fn admitted(
    registers: u32,
    selected: &Selected,
    opcode: Opcode,
    options: &DpuMachineOptions,
) -> Result<()> {
    for (register, bank) in
        selected.registers.iter().zip(opcode.banks().slots())
    {
        match bank {
            Some(Bank::Float) => float::admits(
                register.number(),
                vector::floating_registers(options)?,
            )?,
            Some(Bank::Vector) => {
                vector::admits(register.number(), options)?;
            }
            Some(Bank::Integer) => {
                emit::admits(emit::Admission {
                    held_registers: registers,
                    register: *register,
                })?;
            }
            None => {}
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
        OperandLayout::TwoRegistersU8 => i64::from(selected.auxiliary),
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
            let [narrow, ..] = selected.immediate.to_unsigned().to_le_bytes();
            match opcode.immediate() {
                Some(Immediate::Signed) => i64::from(narrow.cast_signed()),
                Some(Immediate::Unsigned) | None => i64::from(narrow),
            }
        }
        OperandLayout::RegisterImmediate32Target => {
            let [a, b, c, d, ..] =
                selected.immediate.to_unsigned().to_le_bytes();
            let narrow = u32::from_le_bytes([a, b, c, d]);
            match opcode.immediate() {
                Some(Immediate::Signed) => i64::from(narrow.cast_signed()),
                Some(Immediate::Unsigned) | None => i64::from(narrow),
            }
        }
        _ => 0,
    }
}

/// The frame operands one frame step reserves or releases.
///
/// The word is not halved here. Which rows pack a callee-saved bank into
/// their one operand and where the extent sits inside it are the registry's
/// answers, [`::polyasm_format::saved::halves`] and
/// [`::polyasm_format::saved::extent`]; four machines each halved it
/// themselves and a fifth reader halved it the other way round, which is five
/// statements of the packing one function performs. A row whose schema
/// carries no word at all reserves nothing, and
/// [`::polyasm_format::frame::frames_by_schema`] is what separates those.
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
/// What decides where a label is written. Counted by reading the targets the
/// selection itself carries and never by keeping a second list beside it,
/// so a landing stands exactly where a transfer names one and the assembler
/// never sees a label nothing reaches or a name nothing defines.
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
pub(crate) fn lower(
    sink: &mut Sink<'_>,
    options: &DpuMachineOptions,
    registers: u32,
    selected: &Selected,
) -> Result<()> {
    let opcode = selected.opcode()?;
    let operation = selected.operation;
    match opcode {
        Opcode::Bswap16
        | Opcode::Bswap32
        | Opcode::Bswap64
        | Opcode::XSpill64
        | Opcode::XRestore64
        | Opcode::XLoad64LeO64
        | Opcode::XStore64LeO64
        | Opcode::Xpcadd
        | Opcode::Ret
        | Opcode::Call
        | Opcode::Call1
        | Opcode::Call2
        | Opcode::Call3
        | Opcode::Call4
        | Opcode::CallIndirect => bail!(
            InvalidData,
            "a dedicated native row must reach the typed emitter dispatcher"
        ),
        Opcode::EpipeRunHost => bail!(
            Unsupported,
            "this data-path unit has no host-owned ePipe execution ABI"
        ),
        Opcode::RuntimeWorkRead => bail!(
            Unsupported,
            "this data-path unit has no runtime work-read ABI"
        ),
        Opcode::RuntimeWorkAbort => bail!(
            Unsupported,
            "this data-path unit has no runtime work-abort ABI"
        ),
        Opcode::RuntimeWorkWake => bail!(
            Unsupported,
            "this data-path unit has no targeted runtime work-wake ABI"
        ),
        Opcode::RuntimeWorkWakeCurrent => bail!(
            Unsupported,
            "this data-path unit has no current runtime work-wake ABI"
        ),
        Opcode::CallIndirectHost => bail!(
            Unsupported,
            "this data-path unit has no generic indirect-host-call ABI"
        ),
        _ => {}
    }
    banked(opcode, options)?;
    admitted(registers, selected, opcode, options)?;
    if opcode == Opcode::AtomicFence {
        return emit::atomic_fence(sink);
    }
    let held = selected.registers.map(Register::number);
    let (Some(first), Some(second), Some(third)) =
        (held.first(), held.get(1), held.get(2))
    else {
        bail!(
            InvalidData,
            "a selection carries fewer registers than a step names"
        )
    };
    let (first, second, third) = (*first, *second, *third);
    if let Some(shape) = access(opcode) {
        let addressed = emit::Address::selected(
            shape.family,
            second,
            third,
            selected.auxiliary,
            selected.immediate,
        )?;
        if float::accessed(opcode).is_some() {
            let memory = emit::float_accessed(operation)?;
            return emit::float_transfer(sink, memory, first, addressed);
        }
        return match shape.direction {
            Direction::ReadModifyWrite => {
                emit::atomic(sink, operation, first, addressed, third)
            }
            Direction::Read | Direction::Write if shape.atomic.is_some() => {
                let register = if matches!(shape.direction, Direction::Read) {
                    first
                } else {
                    third
                };
                emit::atomic_transfer(sink, operation, register, addressed)
            }
            Direction::Read | Direction::Write => {
                let memory = emit::access(operation)?;
                emit::memory(sink, memory, first, addressed)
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
            first,
            second,
            compared(selected, opcode),
            target,
        );
    }
    if let Some(shape) = vector::shape(opcode) {
        return vector::lower(sink, shape, [first, second, third], options);
    }
    if let Some(shape) = float::shape(opcode) {
        let Some(fourth) = held.get(3) else {
            bail!(
                InvalidData,
                "a selection carries fewer registers than a float step names"
            )
        };
        let slots: [u8; FLOAT_SLOTS] = [first, second, third, *fourth];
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
            emit::jump(sink, options, target)
        }
        Opcode::Trap => emit::trap(sink, REFUSED_STATUS),
        Opcode::XmovFp => emit::frame_pointer(sink, first),
        Opcode::Xmov => emit::moved(sink, first, second),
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
            emit::push_frame_save(
                sink,
                emit::FrameSave {
                    registers,
                    bytes: framed.bytes,
                    preserved: framed.preserved,
                },
            )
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
            emit::pop_frame_restore(
                sink,
                emit::FrameSave {
                    registers,
                    bytes: framed.bytes,
                    preserved: framed.preserved,
                },
            )
        }
        Opcode::Xzero
        | Opcode::Xone
        | Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => {
            emit::constant(sink, first, constant_of(selected, opcode)?)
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
        | Opcode::Xclz32
        | Opcode::Xclz64 => emit::unary(sink, operation, first, second),
        _ if matches!(opcode.operand_layout(), OperandLayout::Atomic) => {
            emit::atomic(
                sink,
                operation,
                first,
                emit::Address::selected(
                    ::polyasm_format::access::AddressFamily::Offset,
                    second,
                    third,
                    0,
                    selected.immediate,
                )?,
                third,
            )
        }
        _ => {
            let shape = emit::operation(operation)?;
            match opcode.operand_layout() {
                OperandLayout::PackedRegisters
                | OperandLayout::ThreeRegisters => {
                    emit::binary(sink, shape, first, second, third)
                }
                OperandLayout::TwoRegistersI8
                | OperandLayout::TwoRegistersU8
                | OperandLayout::TwoRegistersU32 => emit::binary_constant(
                    sink,
                    shape,
                    first,
                    second,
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
