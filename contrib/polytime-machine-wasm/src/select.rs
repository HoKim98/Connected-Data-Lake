//! What one PolyASM step is selected as, and how a selection becomes bytes.
//!
//! [`Selected`] carries names and not positions. An operation tag, the guest
//! registers, the two immediates, the step a transfer names and the guest's own
//! program counter; no offset, no length, no global index. What a step costs in
//! bytes is not knowable while it is being looked at on its own, and on this
//! target it never has to be: WebAssembly has no transfer that names a distance
//! at all. A transfer here writes a segment number into a local and re-enters
//! the dispatch, and the segment is patched once the record is whole, which is
//! what [`crate::emit::Assembler::close`] does for the directive road.
//!
//! The lowering lives on that assembler and nowhere else. Both roads into this
//! machine (the directive family a backend walks, and the selection the design
//! names) run the same bodies over the same instruction vocabulary, so a
//! spelling this target forced is chosen once. The two differ only in what they
//! write into: a directive writes into the machine's own arena, and a selection
//! writes into the caller's bytes.
//!
//! Nothing here owns a second classification of the instruction set. Which
//! register file a slot names is [`Opcode::banks`], what an opcode does to
//! memory is [`::polyasm_format::access::access`], whether it transfers is
//! [`::polyasm_format::transfer`], and what shape its operands have is
//! [`Opcode::operand_layout`].

use ::polyasm_format::{
    SCHEMA_SLOTS,
    access::{Direction, RunExtent, access, run},
    bank::Bank,
    executable::{Opcode, OperandLayout},
    frame::frames_by_schema,
    immediate::Immediate,
    operands::OpCode,
    place::{Placement, moves, placement, places_constant},
    register::Register,
    saved,
    transfer::{branches, calls_direct},
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive, SignedPrimitive},
};

use crate::{
    consts::{
        LOCAL_SCRATCH_LEFT, OP_I32_ADD, OP_I32_AND, OP_I32_NE, OP_I32_WRAP_I64,
        OP_I64_ADD, OP_I64_AND, OP_I64_EXTEND_I32_U, OP_I64_NE, OP_LOCAL_GET,
        OP_LOCAL_SET, REFUSED_KIND, SAVES_NOTHING,
    },
    emit::{Assembler, VectorReads, lane_of, shuffling, vector_reads},
};

/// One PolyASM step this machine has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot and never an
/// instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Selected {
    /// The operation this step performs, as the opcode tag it came from.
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

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The hundred-and-twenty-eight-bit immediate the step's schema named.
    ///
    /// [`Selected::immediate`] and [`Selected::auxiliary`] hold ninety-six
    /// bits between them, and three rows carry more: a vector constant is
    /// sixteen bytes and a byte shuffle names one source lane per output
    /// lane over the same sixteen. A selection with nowhere to hold them
    /// refuses all three, and that refusal states a fact about the step and
    /// never about WebAssembly, which spells `v128.const` and
    /// `i8x16.shuffle` for as long as the proposal stands.
    ///
    /// Spelled the way the directive road spells it, so the two roads into
    /// this machine hand [`crate::emit::Assembler::write_shuffle`] the same
    /// value under the same name.
    pub mask: u128,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection and not a byte offset, because a
    /// WebAssembly transfer names a segment of the dispatch, with no distance
    /// in it, and which segment that is is known only once every landing
    /// in the record is marked.
    pub target: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so a refusal can name where in the guest's own body it
    /// happened rather than in this machine's numbering, and so a trap can
    /// show the guest the site it refused at.
    pub pc: u32,
}

impl Default for Selected {
    #[inline]
    fn default() -> Self {
        Self {
            operation: 0,
            registers: [Register::R0; SCHEMA_SLOTS],
            immediate: 0,
            auxiliary: 0,
            mask: 0,
            target: None,
            pc: 0,
        }
    }
}

/// Places one named typed operand into this machine's flat selection.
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
    ($selected:ident, $value:expr, (wide)) => {
        $selected.mask = u128::from($value);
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
        let _ = $value;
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

/// Flattens one row-specific operand structure into this machine's selection.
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
        #[allow(unused_mut)]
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

impl Selected {
    /// Answers the opcode this step is selected as.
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

/// Refuses a step whose operands name a register file this module has none of.
///
/// One of the two refusals made from the opcode alone, and part of the reason
/// [`::polytime_core::machine::Emitter::select`] weighs anything at all. Two
/// of the three banks are always here, integer and float, and both are `i64`
/// globals. The third is the module's own decision: a `v128` global is refused
/// *whole* by an engine without the simd proposal, taking every record with it
/// and not only the vector steps, so a module written for such an engine
/// declares no vector file and every step naming one is refused here.
///
/// Read off [`Opcode::banks`], where the registry declares it, so a machine
/// never reads the file off the opcode's name. Every named slot is weighed
/// and not only the destination: `Vbitmask8x16` reads a vector and writes an
/// integer, and a check that looked at what a step writes would have admitted
/// it into a module holding no vector global at all.
///
/// # Every entry point asks, and none of them delegates the question
///
/// Two roads reach this machine's lowering. [`crate::lower`] is the selection
/// road and asks here at its head; the directive road hands each registry
/// row's own method on [`crate::emit::WasmMachine`] straight to
/// [`crate::emit::Assembler`] without passing through a selection, so every
/// one of the `write_*` entry points asks here too, before any table of this
/// crate's is consulted.
///
/// [`crate::emit::Assembler::global`] refusing to name a `v128` global is a
/// cover and not a check, so it stands beside this question and never in
/// place of it: it reads as true only for a lowering that touches a vector
/// global, and twenty-one rows touch none. `Vbitmask8x16`, `Valltrue32x4`,
/// `XExtractV8x16` and the eighteen beside them name the vector file in a
/// *source* slot and the integer file in their destination, so a constant
/// written for one of them lands in an integer global and answers a module
/// with no vector file in it. The module validates, an engine runs it, and
/// the answer is the immediate the directive carried.
///
/// The check narrows and never widens: a step naming no vector slot reaches
/// exactly the lowering it reaches without this, and under a module that
/// declares the vector bank nothing here refuses at all.
pub fn banked(opcode: Opcode, simd: bool) -> Result<()> {
    for bank in opcode.banks().slots().iter().flatten() {
        match bank {
            Bank::Float | Bank::Integer => {}
            Bank::Vector if simd => {}
            Bank::Vector => bail!(
                Unsupported,
                "{opcode:?} names the vector file, and this module declares \
                 none: an engine without the simd proposal refuses a module \
                 carrying a v128 global whole"
            ),
        }
    }
    Ok(())
}

/// Refuses a step this module reaches through something it has not got.
///
/// A direct call names the record it enters through
/// [`::polyasm_format::ir::Program::callee`] and never through the step, so a
/// selection (which sees one step and no program) has no function index to
/// write after `call`. The indirect call and the host call are both spelled,
/// because both name what they reach out of the step's own operands. And the
/// transfer that names a register as its landing has no spelling at all:
/// WebAssembly's branches leave structured blocks and reach nothing a value
/// chose.
pub fn reached(opcode: Opcode) -> Result<()> {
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

/// Answers the value one constant-placing step names.
///
/// Where the value is written down is [`placement`]'s answer and never this
/// module's. Three rows carry theirs somewhere other than an immediate field
/// and each of them is a place a lowering here went wrong: `Xzero` and `Xone`
/// name theirs in the opcode and have no immediate field at all, so reading
/// the field answered zero for both and turned every `Xone` into an `Xzero`;
/// `Xpcadd` carries the address a relocation resolved in the field a branch
/// spends on a landing, and this machine has no register that names an
/// address of the image, so it is refused rather than placed.
///
/// Which of the immediate fields the rest carry is the schema's answer. The
/// integer constants are signed schemas and are read out of
/// [`Selected::immediate`]; `FConst32` is a `RegisterU32` and carries the
/// thirty-two bits of a single-precision pattern in [`Selected::auxiliary`],
/// which is where `polytime-machine-polyasm` writes it and therefore where a
/// record encoded back into `.poly` reads it. A machine that read the signed
/// field for it would place zero into every float register a constant names.
///
/// `Vconst128` is the third field, because sixteen bytes fit in neither of the
/// other two. Its schema names the width, so this reads the schema for it the
/// way it reads the schema for the other two and never the opcode's name.
#[inline]
fn constant_of(selected: &Selected, opcode: Opcode) -> Result<u128> {
    let value = match placement(opcode) {
        Some(Placement::Opcode(named)) => named,
        Some(Placement::Immediate) => match opcode.operand_layout() {
            OperandLayout::RegisterU128 => selected.mask,
            OperandLayout::RegisterU32 => u128::from(selected.auxiliary),
            _ => u128::from(selected.immediate.to_unsigned()),
        },
        Some(Placement::Relocation) => bail!(
            Unsupported,
            "{opcode:?} places the address a relocation resolved in the \
             linked image, and no register of this module names one: a record \
             is reached by table index and memory is this module's own"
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
///
/// The `PackedU6` shift carries its amount as the schema's unsigned field,
/// never as a register: treating it as a register would keep an unrelated
/// value live and read its register number as the shift amount.
fn folded(selected: &Selected, opcode: Opcode) -> Result<i64> {
    let answer = match opcode.operand_layout() {
        OperandLayout::PackedU6 => i64::from(selected.auxiliary),
        OperandLayout::TwoRegistersI8 => selected.immediate,
        OperandLayout::TwoRegistersU8 => selected.immediate,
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
        OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => selected.immediate,
        _ => 0,
    }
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
/// A guest register here is a module global that no call disturbs, so there
/// is no bank to save and only the width is read.
fn framed(selected: &Selected, opcode: Opcode) -> u32 {
    if !frames_by_schema(opcode) {
        return 0;
    }
    if opcode.operand_layout() == OperandLayout::TwoU16 {
        return saved::extent(selected.auxiliary);
    }
    selected.auxiliary
}

/// Answers whether one lane row fills a lane rather than empties one.
///
/// Read off the registry's own bank declaration for the row's destination
/// slot, because that is the whole difference between the two shapes: a row
/// answering the vector file writes one lane of it out of a scalar register
/// and names that register, and a row answering a scalar file reads one lane
/// down and names no third register at all. A machine that read the row's
/// name for it would have to keep a list of fourteen spellings beside the
/// declaration that already separates them.
pub fn filling(opcode: Opcode) -> bool {
    matches!(
        opcode.banks().slots().first().copied().flatten(),
        Some(Bank::Vector)
    )
}

/// Answers whether some transfer in the selection lands on one index.
///
/// What decides where a landing is marked. Read off the targets the selection
/// carries rather than out of a second list beside it, so a segment
/// of the dispatch opens exactly where a transfer names one and the record
/// never holds a segment nothing reaches or a transfer to none.
///
/// A target and a transfer are not the same fact, and reading the field alone
/// is the thing this guards against: `Xpcadd` carries `BrIf`'s own schema and
/// takes no branch, so the four bytes a branch spends on a landing hold an
/// address a relocation resolved. A walk that took every filled target for a
/// transfer would open a segment of the dispatch wherever such an address
/// happened to number one of this record's own steps. The registry is asked
/// which rows transfer, and only their targets are read.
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
pub fn lower(assembler: &mut Assembler<'_>, selected: &Selected) -> Result<()> {
    let opcode = selected.opcode()?;
    banked(opcode, assembler.simd())?;
    reached(opcode)?;
    let held = selected.registers;
    let (
        Some(first),
        Some(second),
        Some(third),
        Some(fourth),
        Some(fifth),
        Some(sixth),
    ) = (
        held.first(),
        held.get(1),
        held.get(2),
        held.get(3),
        held.get(4),
        held.get(5),
    )
    else {
        bail!(
            InvalidData,
            "a selection carries fewer registers than a step names"
        )
    };
    if let Some(shape) = access(opcode) {
        return match shape.direction {
            Direction::Read => assembler.write_load(
                opcode,
                *first,
                *second,
                selected.immediate,
            ),
            Direction::Write => assembler.write_store(
                opcode,
                *first,
                *second,
                selected.immediate,
            ),
            Direction::ReadModifyWrite => bail!(
                Unsupported,
                "{opcode:?} reads and writes the same bytes indivisibly, and \
                 this machine writes no threads-proposal instruction"
            ),
        };
    }
    if let Some(shape) = run(opcode) {
        return match (opcode.operand_layout(), shape.extent, shape.disjoint) {
            (OperandLayout::CountedFill, RunExtent::Counted, None) => {
                assembler.write_memory_set(*first, *second, *third)
            }
            (OperandLayout::CountedCopy, RunExtent::Counted, Some(_)) => {
                assembler.write_memory_copy(*first, *second, *third)
            }
            (OperandLayout::TwoRegisters, RunExtent::Fixed(bytes), Some(_)) => {
                assembler.write_memory_copy_fixed(
                    *first,
                    *second,
                    u64::from(bytes.bytes()),
                )
            }
            (OperandLayout::CountedCompare, RunExtent::Counted, _) => bail!(
                Unsupported,
                "{opcode:?} compares two runs, and WebAssembly copies and \
                 fills memory in one instruction and compares it in none"
            ),
            (layout, extent, _) => bail!(
                InvalidData,
                "{opcode:?} moves a {extent:?} run and carries a {layout:?} \
                 operand, which names no supported run operation"
            ),
        };
    }
    match opcode {
        Opcode::Xlowbits32U6 => {
            let surviving = selected.auxiliary % u32::BITS;
            let mask = 1_u32.wrapping_shl(surviving).wrapping_sub(1);
            assembler.push(
                crate::emit::Bank::Integer,
                *second,
                crate::emit::Kind::I32,
            )?;
            assembler.constant(
                i64::from(mask.cast_signed()),
                crate::emit::Kind::I32,
            )?;
            assembler.put(OP_I32_AND)?;
            return assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I32,
            );
        }
        Opcode::Xlowbits64U6 => {
            let surviving = selected.auxiliary % u64::BITS;
            let mask = 1_u64.wrapping_shl(surviving).wrapping_sub(1);
            assembler.push(
                crate::emit::Bank::Integer,
                *second,
                crate::emit::Kind::I64,
            )?;
            assembler.constant(mask.cast_signed(), crate::emit::Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            return assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            );
        }
        Opcode::XaddBrIfXneq32I32 => {
            let Some(landing) = selected.target else {
                bail!(InvalidData, "XaddBrIfXneq32I32 names no landing")
            };
            assembler.push(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I32,
            )?;
            assembler.constant(selected.immediate, crate::emit::Kind::I32)?;
            assembler.put(OP_I32_ADD)?;
            assembler.put(OP_I64_EXTEND_I32_U)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            )?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I32_WRAP_I64)?;
            assembler.constant(
                i64::from(selected.auxiliary.cast_signed()),
                crate::emit::Kind::I32,
            )?;
            assembler.put(OP_I32_NE)?;
            return assembler.transfer(landing, true);
        }
        Opcode::XaddBrIfXneq64I32 => {
            let Some(landing) = selected.target else {
                bail!(InvalidData, "XaddBrIfXneq64I32 names no landing")
            };
            assembler.push(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            )?;
            assembler.constant(selected.immediate, crate::emit::Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            )?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(
                i64::from(selected.auxiliary.cast_signed()),
                crate::emit::Kind::I64,
            )?;
            assembler.put(OP_I64_NE)?;
            return assembler.transfer(landing, true);
        }
        Opcode::Xacc32U32 => {
            assembler.push(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I32,
            )?;
            assembler.constant(
                i64::from(selected.auxiliary.cast_signed()),
                crate::emit::Kind::I32,
            )?;
            assembler.put(OP_I32_ADD)?;
            return assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I32,
            );
        }
        Opcode::Xacc64U32 => {
            assembler.push(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            )?;
            assembler.constant(
                i64::from(selected.auxiliary),
                crate::emit::Kind::I64,
            )?;
            assembler.put(OP_I64_ADD)?;
            return assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            );
        }
        Opcode::Xand32U32 => {
            assembler.push(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I32,
            )?;
            assembler.constant(
                i64::from(selected.auxiliary.cast_signed()),
                crate::emit::Kind::I32,
            )?;
            assembler.put(OP_I32_AND)?;
            return assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I32,
            );
        }
        Opcode::Xand64U32 => {
            assembler.push(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            )?;
            assembler.constant(
                i64::from(selected.auxiliary),
                crate::emit::Kind::I64,
            )?;
            assembler.put(OP_I64_AND)?;
            return assembler.pop(
                crate::emit::Bank::Integer,
                *first,
                crate::emit::Kind::I64,
            );
        }
        _ => {}
    }
    if branches(opcode) {
        let Some(target) = selected.target else {
            bail!(
                InvalidData,
                "a branch at pc {} names no step to reach",
                selected.pc
            )
        };
        return assembler.write_branch(
            opcode,
            *first,
            Some(*second),
            Some(compared(selected, opcode)),
            target,
        );
    }
    if let Some(reads) = vector_reads(opcode) {
        return match reads {
            VectorReads::One => assembler.write_unary(opcode, *first, *second),
            VectorReads::Two => {
                assembler.write_binary(opcode, *first, *second, *third)
            }
        };
    }
    if lane_of(opcode).is_some() {
        let lane = match opcode.operand_layout() {
            OperandLayout::TwoRegistersU8 => {
                let Ok(lane) = u32::try_from(selected.immediate) else {
                    bail!(
                        InvalidData,
                        "{opcode:?} carries a lane outside the unsigned-byte range"
                    )
                };
                lane
            }
            OperandLayout::ThreeRegistersU8 => selected.auxiliary,
            layout => bail!(
                InvalidData,
                "{opcode:?} carries a {layout:?} operand, which names no lane"
            ),
        };
        return assembler.write_lane(
            opcode,
            *first,
            *second,
            filling(opcode).then_some(*third),
            lane,
        );
    }
    if shuffling(opcode) {
        return assembler.write_shuffle(
            opcode,
            *first,
            *second,
            *third,
            selected.mask,
        );
    }
    match opcode {
        Opcode::Nop => Ok(()),
        Opcode::CallIndirect => assembler.write_call_indirect(*first),
        Opcode::CallIndirectHost => {
            assembler.write_host_call(selected.auxiliary)
        }
        Opcode::EpipeRunHost => bail!(
            Unsupported,
            "EpipeRunHost requires the host ePipe ABI, which a standalone \
             WebAssembly module does not import"
        ),
        Opcode::RuntimeWorkRead => bail!(
            Unsupported,
            "RuntimeWorkRead requires the runtime work-result ABI, which a \
             standalone WebAssembly module does not import"
        ),
        Opcode::RuntimeWorkAbort => bail!(
            Unsupported,
            "RuntimeWorkAbort requires the runtime work-abort ABI, which a \
             standalone WebAssembly module does not import"
        ),
        Opcode::RuntimeWorkWake => bail!(
            Unsupported,
            "RuntimeWorkWake requires the runtime work-wake ABI, which a \
             standalone WebAssembly module does not import"
        ),
        Opcode::RuntimeWorkWakeCurrent => bail!(
            Unsupported,
            "RuntimeWorkWakeCurrent requires the current-work wake ABI, \
             which a standalone WebAssembly module does not import"
        ),
        Opcode::Jump => {
            let Some(target) = selected.target else {
                bail!(
                    InvalidData,
                    "a jump at pc {} names no step to reach",
                    selected.pc
                )
            };
            assembler.write_jump(target)
        }
        Opcode::Ret => assembler.write_return(),
        Opcode::Trap => assembler.write_trap(REFUSED_KIND, selected.pc),
        Opcode::XmovFp => assembler.write_frame_pointer(*first),
        Opcode::DataAddress => bail!(
            Unsupported,
            "DataAddress materializes a linked-image data address, which a \
             standalone WebAssembly module does not possess"
        ),
        Opcode::FunctionAddress => bail!(
            Unsupported,
            "FunctionAddress materializes a linked-image function address, \
             which a standalone WebAssembly module does not possess"
        ),
        _ if moves(opcode) => assembler.write_move(opcode, *first, *second),
        _ if places_constant(opcode) => assembler.write_constant(
            opcode,
            *first,
            constant_of(selected, opcode)?,
        ),
        Opcode::PushFrame | Opcode::PushFrameSave | Opcode::StackAlloc32 => {
            assembler.write_frame_open(framed(selected, opcode), SAVES_NOTHING)
        }
        Opcode::PopFrame | Opcode::PopFrameRestore | Opcode::StackFree32 => {
            assembler.write_frame_close(framed(selected, opcode), SAVES_NOTHING)
        }
        _ => match opcode.operand_layout() {
            OperandLayout::TwoRegisters => {
                assembler.write_unary(opcode, *first, *second)
            }
            OperandLayout::PackedRegisters | OperandLayout::ThreeRegisters => {
                assembler.write_binary(opcode, *first, *second, *third)
            }
            OperandLayout::Atomic => bail!(
                Unsupported,
                "{opcode:?} orders one access against the ones beside it, and \
                 this module orders everything singly"
            ),
            OperandLayout::PackedU6
            | OperandLayout::TwoRegistersI8
            | OperandLayout::TwoRegistersU8
            | OperandLayout::TwoRegistersU32 => assembler
                .write_binary_constant(
                    opcode,
                    *first,
                    *second,
                    folded(selected, opcode)?,
                ),
            OperandLayout::SelectRegisters => {
                assembler.write_select(opcode, *first, *second, *third, *fourth)
            }
            OperandLayout::AccumulateRegisters => assembler
                .write_multiply_add(opcode, *first, *second, *third, *fourth),
            OperandLayout::WideMultiply => assembler
                .write_multiply_wide(opcode, *first, *second, *third, *fourth),
            OperandLayout::SixRegisters => assembler.write_add_wide(
                opcode, *first, *second, *third, *fourth, *fifth, *sixth,
            ),
            OperandLayout::ThreeRegistersU128 => bail!(
                Unsupported,
                "{opcode:?} permutes a register wider than the one \
                 `simd128` has, and the sixteen lanes its constant names are \
                 not the lanes it would permute"
            ),
            layout => bail!(
                Unsupported,
                "{opcode:?} carries a {layout:?} operand, which this machine \
                 does not spell"
            ),
        },
    }
}
