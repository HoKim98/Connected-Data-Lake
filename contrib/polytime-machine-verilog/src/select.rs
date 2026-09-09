//! What one PolyASM step is selected as, and how a selection becomes Verilog.
//!
//! [`Selected`] carries names and not positions. An operation tag, the guest
//! registers, the two immediates, the step a transfer names and the guest's
//! own program counter; no offset, no length, no arm number. It does not need
//! one: a record here becomes a `case (pc)` whose arm numbers *are* the step
//! indices, so the position of an emit in the selection is the state it is
//! written as, and a transfer naming step `n` is written as `pc <= n`
//! directly. There is nothing to measure and no map buffer to keep.
//!
//! The lowering lives in [`crate::emit`] and both roads into this machine run
//! it. A directive writes into the machine's own object buffer and a
//! selection writes into the caller's bytes, and both are the same
//! [`crate::sink::Sink`] over somebody's slice, so a spelling this design
//! chose is chosen once. [`lower`] is the dispatch a directive stream does
//! above this machine, done here instead, because a selection is one step and
//! not one directive.
//!
//! Nothing here owns a second classification of the instruction set. Which
//! register file a slot names is [`Opcode::banks`], what an opcode does to
//! memory is [`::polyasm_format::access::access`], and whether it transfers is
//! [`::polyasm_format::transfer`]. This design holds one integer file and no
//! other, so [`banked`] is where a floating-point or vector step is refused,
//! and refusing it there is the difference between a design that cannot spell
//! those steps and one that spells them as integer steps and says nothing.

use ::polyasm_format::{
    bank::{Bank, SCHEMA_SLOTS},
    executable::{Opcode, OperandLayout},
    frame::frames_by_schema,
    immediate::Immediate,
    operands::OpCode,
    place::{Placement, placement},
    register::Register,
    spill::Slot,
    transfer::branches,
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive, SignedPrimitive},
};

use crate::{
    consts::REFUSED_KIND, decode::access, emit, options::VerilogMachineOptions,
    sink::Sink,
};

/// One arm this design has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot and never an
/// instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Selected {
    /// The operation this arm performs, as the opcode tag it came from.
    ///
    /// The tag and not a decoded enum, so this crate never owns a second
    /// spelling of the instruction set: an opcode added to `polyasm-format`
    /// needs no change here.
    pub operation: u32,

    /// Invocation-private identity, separate from integer immediates.
    pub spill_slot: Slot,

    /// The guest registers the step's schema named, in schema order.
    ///
    /// As wide as [`SCHEMA_SLOTS`], so a schema naming six is carried
    /// whole. A schema naming fewer leaves the rest zero, and the opcode's
    /// own banks say which of them are live.
    pub registers: [Register; SCHEMA_SLOTS],

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection, which is exactly the arm number the
    /// emitted `case` uses, so a transfer is written as `pc <= target` with
    /// no arithmetic in between. That is the whole reason this machine needs
    /// no second walk over the selection.
    pub target: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a refusal can name where in the guest's own body it
    /// happened rather than in this design's numbering.
    pub pc: u32,
}

impl Default for Selected {
    fn default() -> Self {
        Self {
            operation: 0,
            spill_slot: Slot { index: 0 },
            registers: [Register::R0; SCHEMA_SLOTS],
            immediate: 0,
            auxiliary: 0,
            target: None,
            pc: 0,
        }
    }
}

impl Selected {
    /// Answers the opcode this arm is selected as.
    ///
    /// A `Result` and not an `Option`, because a tag that names no opcode is
    /// a selection this design cannot have made and the caller has to hear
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

/// Places one named operand into this design's flat selection.
///
/// This is the inverse of the format's operand signature: each source has one
/// destination, and the row-specific struct has already fixed which source is
/// present.  The selector therefore never receives a positional operand list.
macro_rules! carried {
    ($selected:ident, $value:expr, (register $slot:literal)) => {
        $selected.registers[$slot] = $value.register;
    };
    ($selected:ident, $value:expr, (signed)) => {
        $selected.immediate = i64::from($value);
    };
    ($selected:ident, $value:expr, (unsigned)) => {
        $selected.auxiliary = u32::from($value);
    };
    ($selected:ident, $value:expr, (spill_slot)) => {
        $selected.spill_slot = $value;
    };
    ($selected:ident, $value:expr, (wide)) => {
        let _ = $value;
    };
    ($selected:ident, $value:expr, (step)) => {
        $selected.immediate = i64::from($value);
    };
    ($selected:ident, $value:expr, (extent)) => {
        $selected.auxiliary =
            $value.map(::core::num::NonZeroU32::get).unwrap_or(0);
    };
    ($selected:ident, $value:expr, (target)) => {
        $selected.target = Some($value);
    };
    ($selected:ident, $value:expr, (record)) => {
        $selected.target = Some($value);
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

/// Flattens one row-specific operand structure into the value this design
/// selects before writing its `case` arm.
macro_rules! flattened {
    ([$row:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*] []) => {{
        let ::polyasm_format::operands::$name { .. } = $row;
        Selected {
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        }
    }};

    ([$row:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let mut selected = Selected {
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        };
        $(carried!(selected, $row.$parameter, $source);)*
        selected
    }};
}

/// Derives the exhaustive `OpCode` distribution from the registry that owns
/// every row and every named operand structure.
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
                            [flattened] [row] [] $name $layout $(($named))?
                            $([$family $($declared)*])?
                        }
                    }
                )+
            }
        }
    };
}

::polyasm_format::opcode_registry!(flattened_rows);

/// Refuses a step whose operands name a register file this design has none of.
///
/// The one refusal that has to be made from the opcode alone, and the reason
/// [`::polytime_core::machine::Emitter::select`] weighs anything at all. What
/// this design synthesises is one integer file of `REGISTERS` words and
/// nothing else. Read off [`Opcode::banks`], which is where the registry
/// declares it: a design reading the file off the opcode's *name* is reading a
/// name and not a declaration, and one that skipped the question would write
/// `FConst32` as an integer assignment and answer that it had emitted the
/// step.
///
/// # Why the two other files are absent, and it is not that gates cannot
///
/// This is the machine where "the hardware has no such unit" is never the
/// answer, because the hardware is whatever the design says. Both absences
/// are the same fact about the *parameters* instead.
///
/// The module is generated at one data width,
/// [`crate::options::VerilogMachineOptions::register_bits`], and every
/// declaration in it is `XLEN` wide: the file, the memory port's read and
/// write data, the status word. A packed step is a second width, and a
/// hundred-and-twenty-eight-bit lane layout driven onto a thirty-two-bit port
/// is not a narrower vector, it is four accesses and a shift network the
/// options do not describe. A floating step is a third: an adder that rounds
/// is a unit whose area and latency have no parameter here at all, and
/// [`crate::machine::VerilogMachine::cycles`] would charge it the scalar cost
/// and be wrong by an order of magnitude.
///
/// So each absence is a width the design is not parameterised over, and
/// adding either means adding the parameter first, not adding a case here.
/// Until then a record naming those files is refused rather than
/// synthesised at a width the timing does not describe.
pub fn banked(opcode: Opcode) -> Result<()> {
    for bank in opcode.banks().slots().iter().flatten() {
        match bank {
            Bank::Float => bail!(
                Unsupported,
                "{opcode:?} names the floating-point file. A design can hold \
                 one, but this module is generated at one data width and a \
                 rounding adder has no parameter here for its area or its \
                 latency, so the cycle counter would charge it the scalar \
                 cost and be wrong"
            ),
            Bank::Integer => {}
            Bank::Vector => bail!(
                Unsupported,
                "{opcode:?} names the vector file. Every declaration in this \
                 module is `XLEN` wide, and a packed lane layout driven onto \
                 that port is four accesses and a shift network the options \
                 do not describe, not a narrower vector"
            ),
        }
    }
    Ok(())
}

/// Refuses a step this design reaches through something it does not have.
///
/// Direct calls use the circuit's shared register file and bounded return
/// stack. An indirect call still requires a dynamic record-address contract
/// that this design does not expose.
pub fn reached(opcode: Opcode) -> Result<()> {
    match opcode {
        Opcode::PacketDataLoad8Abs
        | Opcode::PacketDataLoad16BeAbs
        | Opcode::PacketDataLoad32BeAbs
        | Opcode::PacketDataLoad8Ind
        | Opcode::PacketDataLoad16BeInd
        | Opcode::PacketDataLoad32BeInd
        | Opcode::PacketMacLoad8Abs
        | Opcode::PacketMacLoad16BeAbs
        | Opcode::PacketMacLoad32BeAbs
        | Opcode::PacketMacLoad8Ind
        | Opcode::PacketMacLoad16BeInd
        | Opcode::PacketMacLoad32BeInd
        | Opcode::PacketNetworkLoad8Abs
        | Opcode::PacketNetworkLoad16BeAbs
        | Opcode::PacketNetworkLoad32BeAbs
        | Opcode::PacketNetworkLoad8Ind
        | Opcode::PacketNetworkLoad16BeInd
        | Opcode::PacketNetworkLoad32BeInd
        | Opcode::PacketDataStart
        | Opcode::PacketDataEnd => {
            bail!(Unsupported, "this FPGA design has no packet context")
        }
        Opcode::EpipeRunHost => {
            bail!(
                Unsupported,
                "this design has no host-owned ePipe execution unit"
            )
        }
        Opcode::RuntimeWorkRead => {
            bail!(Unsupported, "this design has no runtime-work reader")
        }
        Opcode::RuntimeWorkAbort => {
            bail!(Unsupported, "this design has no runtime-work abort unit")
        }
        Opcode::RuntimeWorkWake => {
            bail!(Unsupported, "this design has no runtime-work wake unit")
        }
        Opcode::RuntimeWorkWakeCurrent => {
            bail!(Unsupported, "this design has no current-work wake unit")
        }
        _ => {}
    }
    if opcode == Opcode::CallIndirectHost {
        return Ok(());
    }
    if opcode == Opcode::CallIndirect {
        bail!(
            Unsupported,
            "{opcode:?} transfers to whatever a register holds, and an arm \
             number is a constant of the emitted case"
        )
    }
    Ok(())
}

/// Answers the value one constant-placing step names.
///
/// Where the value is written down is [`placement`]'s answer and never this
/// module's, which is how `polytime-machine-wasm` and
/// `polytime-machine-ebpf` already ask it. This design read two rows off the
/// opcode's *name* and answered the signed immediate field for every other
/// row: `Xzero` and `Xone` carry theirs in the opcode and have no field at
/// all, so reading the field answers zero for both and turns every `Xone`
/// into an `Xzero`.
///
/// Naming those two was a second reading of the registry, and the wildcard
/// under them is what made it silent. It was already one row shorter than the
/// same call in `polytime-machine-dpu` and `polytime-machine-gpu`, which name
/// `FConst32` as well because its constant is in the word-wide `auxiliary`
/// and not the `immediate`; nothing here noticed, because [`banked`] refuses
/// the floating file before a float row can reach this. The field is chosen
/// off the schema now, so this design and the two beside it read one
/// statement and the guard is what refuses the row rather than what hides a
/// wrong reading of it.
#[inline]
fn constant_of(selected: &Selected, opcode: Opcode) -> Result<u64> {
    let value = match placement(opcode) {
        Some(Placement::Opcode(named)) => {
            let Ok(narrow) = u64::try_from(named) else {
                bail!(
                    Unsupported,
                    "{opcode:?} names a constant wider than a register of \
                     this design"
                )
            };
            narrow
        }
        Some(Placement::Immediate) => match opcode.operand_layout() {
            OperandLayout::RegisterU32 => u64::from(selected.auxiliary),
            OperandLayout::RegisterU128 => bail!(
                Unsupported,
                "{opcode:?} places a hundred-and-twenty-eight-bit constant \
                 and this design declares no register that wide"
            ),
            _ => selected.immediate.to_unsigned(),
        },
        Some(Placement::Relocation) => bail!(
            Unsupported,
            "{opcode:?} places the address a relocation resolved in the \
             linked image, and a record here is a module of its own that \
             names no address in it"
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
/// record this design lowers and the same record encoded back into `.poly`
/// read the same field: a byte-wide signed operand is the step's `immediate`,
/// and every word-wide schema is its `auxiliary`.
///
/// How the word-wide field reaches sixty-four bits is the opcode's own
/// answer. `Xadd64U32` and `Xband64S32` are one schema, one field width and
/// two readings, and the registry declares which reading each row takes, so
/// this widens by the declaration and refuses nothing.
///
/// **Both roads call it.** It took the emitter's own [`Selected`] once, and
/// the software evaluation beside it read its `aux` field straight through as
/// an unsigned word instead, with no arm for [`Immediate::Signed`] at all.
/// That is one schema read two ways by the two halves of this crate: at
/// `Width::Whole` nothing narrows the operand afterwards, so `Xband64S32`
/// would fold a negative constant into the emitted module and the same
/// constant, four thousand million and something, into the evaluation the
/// crate reports its cycle counts from. Taking the two fields rather than the
/// emitter's own type is what lets the walk beside the design call the same
/// function, so there is one reading and not two.
///
/// **No fixture in this crate drove the difference.** The registry walk
/// carries a small positive word, at which the two readings agree, and the
/// simulation judge reaches these rows through the register form and never
/// the folded one. The disagreement is read off the two code paths and is not
/// a number this crate has measured, which is why it is written here rather
/// than asserted somewhere.
pub(crate) fn folded(
    immediate: i64,
    auxiliary: u32,
    opcode: Opcode,
) -> Result<i64> {
    let answer = match opcode.operand_layout() {
        OperandLayout::TwoRegistersI8 => immediate,
        OperandLayout::TwoRegistersU8 => i64::from(auxiliary),
        OperandLayout::TwoRegistersU32 => match opcode.immediate() {
            Some(Immediate::Signed) => i64::from(auxiliary.cast_signed()),
            Some(Immediate::Unsigned) => i64::from(auxiliary),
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
fn compared(selected: &Selected, opcode: Opcode) -> Result<i64> {
    let signed = opcode.immediate() == Some(Immediate::Signed);
    Ok(match opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            let byte = u8::try_from(selected.auxiliary).map_err(|_| {
                error!(InvalidData, "the branch immediate exceeds one byte")
            })?;
            if signed {
                i64::from(byte.cast_signed())
            } else {
                i64::from(byte)
            }
        }
        OperandLayout::RegisterImmediate32Target => {
            if signed {
                i64::from(selected.auxiliary.cast_signed())
            } else {
                i64::from(selected.auxiliary)
            }
        }
        _ => 0,
    })
}

/// The frame width one frame step reserves or releases.
///
/// The word is not halved here. Which rows pack a callee-saved bank into
/// their one operand and where the extent sits inside it are the registry's
/// answers, [`::polyasm_format::saved::halves`] and
/// [`::polyasm_format::saved::extent`]; four machines each halved it
/// themselves and a fifth reader halved it the other way round, which is five
/// statements of the packing one function performs. A row whose schema
/// carries no word at all reserves nothing, and
/// [`::polyasm_format::frame::frames_by_schema`] is what separates those.
///
/// This design preserves no bank (the register file is a module register
/// array that nothing else touches, and nothing here calls), so only the
/// width is read.
///
/// The word and not the whole selection, because both halves of this crate
/// ask. The emitted arm is `sp <= sp - bytes` and the software evaluation of
/// that arm moves the same pointer by the same number, so a design that
/// halved the word one way in its text and the other way in its walk would
/// answer two different stack pointers for one row. It reads the word once,
/// here.
pub(crate) fn framed(auxiliary: u32, opcode: Opcode) -> u32 {
    if !frames_by_schema(opcode) {
        return 0;
    }
    auxiliary
}

/// Writes the arm one selected step becomes.
///
/// The dispatch a directive stream does above this machine, done here instead,
/// because a selection is one step and not one directive: what kind of step an
/// opcode is is read off `polyasm-format`'s own registry (its bank table, its
/// access table, its transfer table and its operand schema), and never off a
/// second classification this crate would have to keep agreeing with it.
///
/// `position` is the arm this step is written as, which is its index in the
/// selection. A parameter, because the caller is what walks the selection
/// and keeps the count.
pub(crate) fn lower(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    registers: u32,
    selected: &Selected,
) -> Result<()> {
    let opcode = selected.opcode()?;
    let operation = selected.operation;
    banked(opcode)?;
    reached(opcode)?;
    let held = selected.registers;
    let (Some(first), Some(second), Some(third)) =
        (held.first(), held.get(1), held.get(2))
    else {
        bail!(
            InvalidData,
            "a selection carries fewer registers than a step names"
        )
    };
    if ::polyasm_format::access::access(opcode)
        .is_some_and(|shape| shape.atomic.is_some())
    {
        return match opcode.operand_layout() {
            OperandLayout::AtomicLoad => emit::atomic_load(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                selected.immediate,
            ),
            OperandLayout::AtomicStore => emit::atomic_store(
                sink,
                options,
                position,
                registers,
                operation,
                *second,
                selected.immediate,
                *third,
            ),
            OperandLayout::Atomic => emit::atomic(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                selected.immediate,
                *third,
            ),
            layout => bail!(
                InvalidData,
                "{opcode:?} names an atomic access with {layout:?} operands"
            ),
        };
    }
    if let Some(shape) = access(opcode) {
        return if shape.load {
            emit::load(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                selected.immediate,
            )
        } else {
            emit::store(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                selected.immediate,
            )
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
        return emit::branch(
            sink,
            options,
            position,
            registers,
            operation,
            *first,
            *second,
            compared(selected, opcode)?,
            target,
        );
    }
    if opcode == Opcode::CallIndirectHost {
        return emit::host_call(sink, options, position, selected.auxiliary);
    }
    match opcode {
        Opcode::Bswap16 => {
            (options.register_bits >= 16).then_some(()).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Bswap16 requires its complete register width"
                )
            })?;
            (u32::from(first.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            (u32::from(second.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                ")?;
            sink.register(*first)?;
            sink.text(" <= {48'd0, ")?;
            sink.register(*second)?;
            sink.text("[7:0], ")?;
            sink.register(*second)?;
            sink.text("[15:8]};\n                pc <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n            end\n")?;
            Ok(())
        }
        Opcode::Bswap32 => {
            (options.register_bits >= 32).then_some(()).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Bswap32 requires its complete register width"
                )
            })?;
            (u32::from(first.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            (u32::from(second.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                ")?;
            sink.register(*first)?;
            sink.text(" <= {32'd0, ")?;
            sink.register(*second)?;
            sink.text("[7:0], ")?;
            sink.register(*second)?;
            sink.text("[15:8], ")?;
            sink.register(*second)?;
            sink.text("[23:16], ")?;
            sink.register(*second)?;
            sink.text("[31:24]};\n                pc <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n            end\n")?;
            Ok(())
        }
        Opcode::Bswap64 => {
            (options.register_bits >= 64).then_some(()).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Bswap64 requires its complete register width"
                )
            })?;
            (u32::from(first.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            (u32::from(second.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                ")?;
            sink.register(*first)?;
            sink.text(" <= {")?;
            sink.register(*second)?;
            sink.text("[7:0], ")?;
            sink.register(*second)?;
            sink.text("[15:8], ")?;
            sink.register(*second)?;
            sink.text("[23:16], ")?;
            sink.register(*second)?;
            sink.text("[31:24], ")?;
            sink.register(*second)?;
            sink.text("[39:32], ")?;
            sink.register(*second)?;
            sink.text("[47:40], ")?;
            sink.register(*second)?;
            sink.text("[55:48], ")?;
            sink.register(*second)?;
            sink.text("[63:56]};\n                pc <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n            end\n")?;
            Ok(())
        }
        Opcode::XSpill64 => {
            (options.register_bits == 64).then_some(()).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XSpill64 requires its complete register width"
                )
            })?;
            (u32::from(first.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                private_values[call_depth * PRIVATE_SLOTS + PRIVATE_SLOT_")?;
            sink.decimal(u64::from(selected.spill_slot.index))?;
            sink.text("] <= ")?;
            sink.register(*first)?;
            sink.text(
                ";\n                private_valid[call_depth*PRIVATE_SLOTS + PRIVATE_SLOT_",
            )?;
            sink.decimal(u64::from(selected.spill_slot.index))?;
            sink.text("] <= 1'b1;\n                pc <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n            end\n")?;
            Ok(())
        }
        Opcode::XRestore64 => {
            (options.register_bits == 64).then_some(()).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRestore64 requires its complete register width"
                )
            })?;
            (u32::from(first.number()) < registers)
                .then_some(())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text(
                "                if (private_valid[call_depth*PRIVATE_SLOTS + PRIVATE_SLOT_",
            )?;
            sink.decimal(u64::from(selected.spill_slot.index))?;
            sink.text("]) begin\n                    ")?;
            sink.register(*first)?;
            sink.text(
                " <= private_values[call_depth * PRIVATE_SLOTS + PRIVATE_SLOT_",
            )?;
            sink.decimal(u64::from(selected.spill_slot.index))?;
            sink.text("];\n                    pc <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n                end else begin\n                    trapped <= 1'b1;\n                    trap_kind <= 8'd1;\n                    done <= 1'b1;\n                end\n            end\n")?;
            Ok(())
        }
        Opcode::Call => {
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
            sink.sized_decimal(
                options.address_bits,
                u64::from(selected.target.ok_or_else(|| {
                    error!(InvalidData, "a call names no record")
                })?),
            )?;
            sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
            sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
            Ok(())
        }
        Opcode::Call1 => {
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
            sink.sized_decimal(
                options.address_bits,
                u64::from(selected.target.ok_or_else(|| {
                    error!(InvalidData, "a call names no record")
                })?),
            )?;
            sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
            sink.text("                        x[0] <= x[")?;
            sink.decimal(u64::from(selected.registers[0].number()))?;
            sink.text("];\n")?;
            sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
            Ok(())
        }
        Opcode::Call2 => {
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
            sink.sized_decimal(
                options.address_bits,
                u64::from(selected.target.ok_or_else(|| {
                    error!(InvalidData, "a call names no record")
                })?),
            )?;
            sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
            sink.text("                        x[0] <= x[")?;
            sink.decimal(u64::from(selected.registers[0].number()))?;
            sink.text("];\n")?;
            sink.text("                        x[1] <= x[")?;
            sink.decimal(u64::from(selected.registers[1].number()))?;
            sink.text("];\n")?;
            sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
            Ok(())
        }
        Opcode::Call3 => {
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
            sink.sized_decimal(
                options.address_bits,
                u64::from(selected.target.ok_or_else(|| {
                    error!(InvalidData, "a call names no record")
                })?),
            )?;
            sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
            sink.text("                        x[0] <= x[")?;
            sink.decimal(u64::from(selected.registers[0].number()))?;
            sink.text("];\n")?;
            sink.text("                        x[1] <= x[")?;
            sink.decimal(u64::from(selected.registers[1].number()))?;
            sink.text("];\n")?;
            sink.text("                        x[2] <= x[")?;
            sink.decimal(u64::from(selected.registers[2].number()))?;
            sink.text("];\n")?;
            sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
            Ok(())
        }
        Opcode::Call4 => {
            sink.text("            ")?;
            sink.sized_decimal(options.address_bits, u64::from(position))?;
            sink.text(": begin\n")?;
            sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
            sink.sized_decimal(
                options.address_bits,
                u64::from(selected.target.ok_or_else(|| {
                    error!(InvalidData, "a call names no record")
                })?),
            )?;
            sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
            sink.text("                        x[0] <= x[")?;
            sink.decimal(u64::from(selected.registers[0].number()))?;
            sink.text("];\n")?;
            sink.text("                        x[1] <= x[")?;
            sink.decimal(u64::from(selected.registers[1].number()))?;
            sink.text("];\n")?;
            sink.text("                        x[2] <= x[")?;
            sink.decimal(u64::from(selected.registers[2].number()))?;
            sink.text("];\n")?;
            sink.text("                        x[3] <= x[")?;
            sink.decimal(u64::from(selected.registers[3].number()))?;
            sink.text("];\n")?;
            sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
            Ok(())
        }
        Opcode::Nop => emit::nop(sink, options, position),
        Opcode::AtomicFence => emit::atomic_fence(sink, options, position),
        Opcode::Jump => {
            let Some(target) = selected.target else {
                bail!(
                    InvalidData,
                    "a jump at pc {} names no step to reach",
                    selected.pc
                )
            };
            emit::jump(sink, options, position, target)
        }
        Opcode::Ret => emit::ret(sink, options, position),
        Opcode::Trap => emit::trap(sink, options, position, REFUSED_KIND),
        Opcode::XmovFp => {
            emit::frame_pointer(sink, options, position, registers, *first)
        }
        Opcode::Xmov => {
            emit::moved(sink, options, position, registers, *first, *second)
        }
        Opcode::PushFrame | Opcode::PushFrameSave | Opcode::StackAlloc32 => {
            emit::frame(
                sink,
                options,
                position,
                framed(selected.auxiliary, opcode),
                true,
            )
        }
        Opcode::PopFrame | Opcode::PopFrameRestore | Opcode::StackFree32 => {
            emit::frame(
                sink,
                options,
                position,
                framed(selected.auxiliary, opcode),
                false,
            )
        }
        Opcode::Xzero
        | Opcode::Xone
        | Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => emit::constant(
            sink,
            options,
            position,
            registers,
            *first,
            constant_of(selected, opcode)?,
        ),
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
        | Opcode::XAbs32
        | Opcode::XAbs64
        | Opcode::Xctz32
        | Opcode::Xctz64
        | Opcode::Xclz32
        | Opcode::Xclz64
        | Opcode::Xpopcnt32
        | Opcode::Xpopcnt64 => emit::unary(
            sink, options, position, registers, operation, *first, *second,
        ),
        Opcode::XSelect32 | Opcode::XSelect64 => emit::conditional_move(
            sink, options, position, registers, operation, *first, *second,
            *third, held[3],
        ),
        Opcode::Xmadd32 | Opcode::Xmadd64 => emit::multiply_add(
            sink, options, position, registers, operation, *first, *second,
            *third, held[3],
        ),
        Opcode::Xadd32UoverflowTrap | Opcode::Xadd64UoverflowTrap => {
            emit::overflowing_add(
                sink, options, position, registers, operation, *first, *second,
                *third,
            )
        }
        Opcode::XaddBrIfXneq32I32 | Opcode::XaddBrIfXneq64I32 => {
            let Some(target) = selected.target else {
                bail!(
                    InvalidData,
                    "a stepped branch at pc {} names no step to reach",
                    selected.pc
                )
            };
            emit::stepped_add(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                selected.immediate,
                selected.auxiliary,
                target,
            )
        }
        Opcode::Xacc32U32 | Opcode::Xacc64U32 => emit::accumulate_add(
            sink,
            options,
            position,
            registers,
            operation,
            *first,
            selected.auxiliary,
        ),
        Opcode::Xand32U32 | Opcode::Xand64U32 => emit::accumulate_and(
            sink,
            options,
            position,
            registers,
            operation,
            *first,
            selected.auxiliary,
        ),
        _ => match opcode.operand_layout() {
            OperandLayout::PackedRegisters | OperandLayout::ThreeRegisters => {
                emit::binary(
                    sink, options, position, registers, operation, *first,
                    *second, *third,
                )
            }
            OperandLayout::TwoRegistersI8
            | OperandLayout::TwoRegistersU8
            | OperandLayout::TwoRegistersU32 => emit::binary_constant(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                if opcode.operand_layout() == OperandLayout::TwoRegistersU8 {
                    // The carried signature places this byte in the signed
                    // field, while the wire decoder uses its auxiliary.
                    i64::from(u8::try_from(selected.immediate).map_err(|_| {
                        error!(InvalidData, "the folded constant exceeds one byte")
                    })?)
                } else {
                    folded(selected.immediate, selected.auxiliary, opcode)?
                },
            ),
            OperandLayout::PackedU6 => emit::binary_constant(
                sink,
                options,
                position,
                registers,
                operation,
                *first,
                *second,
                i64::from(selected.auxiliary),
            ),
            layout => bail!(
                Unsupported,
                "{opcode:?} carries a {layout:?} operand, which this design \
                 does not spell yet"
            ),
        },
    }
}
