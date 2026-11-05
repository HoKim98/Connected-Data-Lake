//! What one PolyASM step is selected as, and how a selection becomes bytes.
//!
//! [`Selected`] carries names rather than positions. An operation tag, the
//! guest registers, the two immediates, the step a transfer names and the
//! guest's own program counter; no slot, no displacement, no eBPF register.
//! What an instruction costs in slots stays unknown while one step is being
//! looked at, so it stays unwritten here: [`crate::emit::BpfMachine::finish`]
//! walks the whole selection and computes it, and because the run of
//! instructions one step becomes is decided by its opcode, its operands and
//! this machine's policy alone, a second walk repeats the first walk's
//! slots exactly. That is what lets a transfer be resolved without a map
//! buffer beside the emits.
//!
//! [`Insn`] is made here and stays out of the selection. Its four fields carry
//! a resolved displacement and a resolved register pair and name no target at
//! all, so it belongs after a `&self` selection has seen the whole record; it
//! is what an [`Assembler`] writes once the selection is whole.
//!
//! The lowering lives on that assembler and nowhere else. Both roads into this
//! machine (the directive family a backend walks, and the selection the design
//! names) run the same bodies over the same instruction vocabulary, so a
//! spelling this target chose is chosen once. The two differ only in what they
//! write into: a directive writes into the machine's own arena of [`Insn`], and
//! a selection writes into the caller's bytes.

use ::polyasm_format::{
    SCHEMA_SLOTS,
    access::{AddressFamily, Direction, Value, access},
    bank::Bank,
    executable::{AtomicOperation, ByteOrder, Opcode, OperandLayout},
    frame::frames_by_schema,
    place::{Placement, moves, placement, places_constant},
    transfer::{branches, calls, calls_direct},
    width::{Extension, extension},
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::bail,
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
};

use crate::{
    consts::{
        ADDRESS_BYTES, ALU32, ALU64, ATOMIC_CMPXCHG, ATOMIC_FETCH, ATOMIC_XCHG,
        CALL_PSEUDO, CARRY, ERROR_STATUS, FIRST_SCRATCH, FOURTH_SCRATCH,
        FRAME_POINTER, HALF_WORD_BITS, INSTRUCTION_BYTES, JMP, JMP32, LD, LDX,
        LOW_WORD_MASK, MODE_ATOMIC, MODE_IMM, MODE_MEM, MODE_MEMSX,
        NO_FRAME_BYTES, OP_ADD, OP_AND, OP_ARSH, OP_CALL, OP_DIV, OP_END,
        OP_EXIT, OP_JA, OP_JEQ, OP_JGE, OP_JGT, OP_JLE, OP_JLT, OP_JNE,
        OP_JSGE, OP_JSGT, OP_JSLE, OP_JSLT, OP_LSH, OP_MOD, OP_MOV, OP_MUL,
        OP_NEG, OP_OR, OP_RSH, OP_SUB, OP_XOR, SECOND_SCRATCH, SIGN_SHIFT,
        SIGNED, SIZE_B, SIZE_DW, SIZE_H, SIZE_W, SKIPS_ONE, SKIPS_TWO,
        SOURCE_IMMEDIATE, SOURCE_REGISTER, STX, THIRD_SCRATCH, WORD_BITS,
    },
    emit::Insn,
    options::BpfMachineOptions,
};

/// One instruction this machine has decided to write.
///
/// `Default` is required of every [`::polytime_core::machine::Machine::Emit`]
/// because the caller has to create the buffer it lends before anything is
/// selected into it. The default value is that empty buffer slot rather than
/// an instruction: every element up to the length `select` answers is written
/// before it is read.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Selected {
    /// The operation this instruction performs, as the opcode tag it came
    /// from.
    ///
    /// The tag rather than a decoded enum, so this crate owns zero second
    /// spellings of the instruction set: an opcode added to `polyasm-format`
    /// needs no change here.
    pub operation: u32,

    /// The guest registers the step's schema named, in schema order.
    ///
    /// As wide as [`SCHEMA_SLOTS`], so a schema naming six is carried
    /// whole. A schema naming fewer leaves the rest zero, and the opcode's
    /// own layout says how many are live.
    pub registers: [u8; SCHEMA_SLOTS],

    /// The signed immediate the step's schema named.
    pub immediate: i64,

    /// The unsigned immediate the step's schema named.
    pub auxiliary: u32,

    /// The step index a transfer reaches, absent where this is no transfer.
    ///
    /// An index into the selection rather than a slot, because how many
    /// instructions the steps between here and there become stays unknown
    /// until every one of them is lowered.
    pub target: Option<u32>,

    /// The record a direct call enters, absent where this is no direct call.
    ///
    /// A different thing from [`Selected::target`] and it has to be: a
    /// target indexes this selection, and a record is a body outside the
    /// selection. Nothing on this road turns it into a displacement, because
    /// the callee's first slot is a fact about every record rather than about
    /// this one; it is carried so the error in [`Assembler::lower`] says which
    /// record went unwritten instead of
    /// handing the caller back the step it holds.
    pub callee: Option<u32>,

    /// The program counter the guest's own image gave the step.
    ///
    /// Carried so an error names where in the guest's own body it
    /// happened rather than in this machine's numbering.
    pub pc: u32,

    /// Invocation-private storage identity, apart from every arithmetic
    /// immediate.
    pub private_slot: Option<::polyasm_format::spill::Slot>,
}

impl Selected {
    /// Answers the opcode this instruction is selected as.
    ///
    /// A `Result` rather than an `Option`, because a tag that names no opcode
    /// is a selection from outside this machine and the caller has to hear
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

/// Where an assembler puts the instructions it writes.
///
/// The one difference between the two roads into this machine. A directive
/// stream lands in the machine's own arena, a selection lands in the caller's
/// bytes, and a walk that only wants to know how many slots a lowering takes
/// lands nowhere; everything else about the lowering is the same code.
pub trait Sink {
    /// Writes one instruction at one slot.
    ///
    /// The slot is absolute rather than relative to whatever is written
    /// before it, because a directive stream opens a record part-way through
    /// an arena and a selection starts at the beginning of a buffer, and only
    /// the assembler's own cursor knows which.
    fn put(&mut self, slot: u32, insn: Insn) -> Result<()>;
}

/// The sink that writes into an arena of instructions.
///
/// What the directive family writes into: the machine holds its record as
/// [`Insn`] values so a caller asserts on the fields it chose rather than
/// on the bytes they pack into.
#[derive(Debug)]
pub struct Slots<'a> {
    /// The arena, whose length is the ceiling on what is written.
    into: &'a mut [Insn],
}

impl<'a> Slots<'a> {
    /// Reads a sink that fills `into`.
    #[inline]
    pub fn new(into: &'a mut [Insn]) -> Self {
        Self { into }
    }
}

impl Sink for Slots<'_> {
    /// Writes the instruction at its slot, stopping at an arena that is full.
    #[inline]
    fn put(&mut self, slot: u32, insn: Insn) -> Result<()> {
        let Some(room) = self.into.get_mut(slot.to_usize()) else {
            bail!(OutOfMemory, "this machine holds no further instruction")
        };
        *room = insn;
        Ok(())
    }
}

/// The sink that writes into the bytes a caller lent.
///
/// What a selection writes into. Every eBPF instruction is the same
/// sixty-four-bit word, so a slot is [`INSTRUCTION_BYTES`] and a slot index
/// is a byte offset divided by it.
#[derive(Debug)]
pub struct Bytes<'a> {
    /// The lent bytes, whose length is the ceiling on what is written.
    into: &'a mut [u8],
}

impl<'a> Bytes<'a> {
    /// Reads a sink that fills `into`.
    #[inline]
    pub fn new(into: &'a mut [u8]) -> Self {
        Self { into }
    }
}

impl Sink for Bytes<'_> {
    /// Writes the instruction's eight bytes, stopping at a buffer that is full.
    #[inline]
    fn put(&mut self, slot: u32, insn: Insn) -> Result<()> {
        let start = slot.to_usize().saturating_mul(INSTRUCTION_BYTES);
        let end = start.saturating_add(INSTRUCTION_BYTES);
        let Some(room) = self.into.get_mut(start..end) else {
            bail!(
                OutOfMemory,
                "a record needs more bytes than the {} it is lent",
                self.into.len()
            )
        };
        room.copy_from_slice(&insn.bytes());
        Ok(())
    }
}

/// The sink that writes nothing and only lets the cursor advance.
///
/// How a selection learns where a transfer's landing sits without keeping a map
/// beside the emits: the same lowering runs over the steps before the landing
/// and the cursor it leaves is the slot. It writes nothing, so it always
/// agrees with the walk that does: the instruction count is the same code
/// path in both.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Counted;

impl Sink for Counted {
    /// Accepts the instruction and writes it nowhere.
    #[inline]
    fn put(&mut self, _slot: u32, _insn: Insn) -> Result<()> {
        Ok(())
    }
}

/// Answers the jump class one conditional move checks its condition with.
///
/// `JMP` is a sixty-four-bit check and `JMP32` a thirty-two-bit one, and the
/// difference is substantive: `XSelect32` names a thirty-two-bit condition,
/// and checking the whole register would read a value whose upper half some
/// earlier step left behind. The float spellings have no answer here at all,
/// which [`integral`] answers with an error before this is asked.
const fn selecting(opcode: Opcode) -> Option<u8> {
    Some(match opcode {
        Opcode::XSelect32 => JMP32,
        Opcode::XSelect64 => JMP,
        _ => return None,
    })
}

/// Answers the arithmetic class one accumulating multiply is written in.
const fn accumulating(opcode: Opcode) -> Option<u8> {
    Some(match opcode {
        Opcode::Xmadd32 => ALU32,
        Opcode::Xmadd64 => ALU64,
        _ => return None,
    })
}

/// Answers whether one doubled-width step subtracts where its twin adds.
///
/// An `Option` of a `bool` rather than a `bool`: the absence says this is no
/// doubled-width step at all, which is a different answer from a step that
/// adds, and one flag carries one of the two alone.
const fn doubling(opcode: Opcode) -> Option<bool> {
    Some(match opcode {
        Opcode::Xadd128 => false,
        Opcode::Xsub128 => true,
        _ => return None,
    })
}

/// Answers whether one widening multiply reads its operands as signed.
const fn widening_product(opcode: Opcode) -> Option<bool> {
    Some(match opcode {
        Opcode::Xwidemul64U => false,
        Opcode::Xwidemul64S => true,
        _ => return None,
    })
}

/// Stops with an error at a step naming a register file this instruction set
/// lacks.
///
/// eBPF has one file. Every other machine in this tree has at least two, so a
/// directive arriving here names a float or a vector register at times and the
/// number it carries indexes nothing: `R3` of the float file and `R3` of the
/// integer file are the same three, and a machine that skips asking which file
/// it is handed writes the integer one.
///
/// That is a concrete case. `FConst64` reaches
/// [`::polytime_core::machine::Emitter::emit_const`] exactly as `Xconst64`
/// does (a walk classifies both as a constant), it carries the bit pattern of
/// a double, and a machine that read only the register number placed those
/// bits in an integer register and reported nothing. The word emitted is a
/// well-formed `mov`, the disassembler reads it, and the kernel checker
/// takes it, so nothing downstream of here catches it. The registry alone
/// does, and this is where it is asked.
///
/// Every named slot is checked, the destination and every source alike.
/// `X64FromF64SSat` writes the integer file and reads the float one, and a
/// check that looked at what a step writes would have admitted it.
///
/// # Every entry point asks, and none of them delegates the question
///
/// A lowering that skips this is covered only by the table it consults next
/// having no row for the opcode, and that cover is a coincidence rather than
/// a check: an error from [`Assembler::arithmetic`] at `VectorCompareEq8X128`
/// means
/// eBPF has no such arithmetic, which reads as true whether the step names
/// the vector file or the integer one. Adding the row to that table is then
/// enough to make this machine write an eBPF `add` for a packed compare, with
/// the registry's own bank declaration standing right there unread.
///
/// So the question is asked at each entry point of this assembler, before any
/// table is consulted. The check only narrows: an opcode naming
/// one file alone reaches exactly the lowering it reaches without this.
///
/// The entry points rather than [`Assembler::lower`], because two roads arrive
/// at them. `lower` is the selection road, and the directive road hands
/// [`crate::BpfMachine`]'s `emit_binary`, `emit_load` and their neighbours
/// straight to the same methods without passing through it. Every other
/// machine in this tree weighs its banks inside `select`, which is where its
/// two roads meet; this one carries a step through `select` untouched and
/// meets its roads here.
pub fn integral(opcode: Opcode) -> Result<()> {
    for (slot, bank) in opcode.banks().slots().iter().enumerate() {
        match bank {
            None | Some(Bank::Integer) => {}
            Some(named) => bail!(
                Unsupported,
                "{opcode:?} names the {named:?} file in operand slot {slot}, \
                 and eBPF holds one file of ten integer registers and no \
                 other"
            ),
        }
    }
    Ok(())
}

/// Answers the record one direct call enters.
///
/// Stops with an error at a direct call carrying none rather than reading an
/// absence as a record: record zero is a record like any other, and a call that
/// reached it because nothing filled the field in would be a call to whichever
/// body happened to be placed first.
fn entered(selected: &Selected) -> Result<u32> {
    let Some(record) = selected.callee else {
        bail!(
            InvalidData,
            "a direct call at pc {} carries no record to enter, and this \
             machine has no record it enters by default",
            selected.pc
        )
    };
    Ok(record)
}

/// Answers the record a selection asks this road to enter and leaves untold.
///
/// The reader beside the error. An error in this tree is a category and
/// holds no words: `Display` answers the kind alone, so the ordinal
/// [`crate::emit::BpfMachine::finish`] names when it stops with an error at
/// a direct call
/// reaches a log rather than the caller that has to act on it. This answers it
/// as a value, off the same selection and the same field
/// [`::polyasm_format::ir::Step::callee`] filled, so a caller holding an
/// `Unsupported` from `finish` learns which body went unwritten instead of
/// being handed back the steps it holds.
///
/// The absence says the selection holds no direct call at all, which is a
/// different answer from a direct call naming no record: that one ends with
/// an error here exactly as it does in `finish`.
pub fn unresolved(emits: &[Selected]) -> Result<Option<u32>> {
    for emit in emits {
        if calls_direct(emit.opcode()?) {
            return entered(emit).map(Some);
        }
    }
    Ok(None)
}

/// The frame one reservation leaves open, and the peak it sets.
///
/// eBPF has no movable stack pointer: the frame is a fixed window the kernel
/// checker sizes from the offsets the program actually names, so a
/// reservation is a fact to be checked against the ceiling, with no
/// instruction to write. Written once here because both roads into this
/// machine make the same check and a second spelling of it would be a second
/// ceiling.
pub fn reserved(
    held: u32,
    peak: u32,
    bytes: u32,
    ceiling: u32,
) -> Result<(u32, u32)> {
    let Some(reserved) =
        ::polyasm_format::frame::reserved(::polyasm_format::frame::Move {
            bytes,
            held,
        })
    else {
        bail!(InvalidInput, "a frame reservation outran its own counter")
    };
    if reserved > ceiling {
        bail!(
            Unsupported,
            "eBPF holds a frame of {ceiling} bytes and this record asked for \
             {reserved}"
        )
    }
    Ok((reserved, if reserved > peak { reserved } else { peak }))
}

/// The frame one release leaves open.
///
/// The count is [`::polyasm_format::frame::released`]'s rather than this
/// machine's. What a release standing on a body that reserved nothing means
/// is a question about the rows rather than about eBPF, and the format answers
/// it once for every machine that lowers them.
pub fn released(held: u32, bytes: u32) -> Result<u32> {
    let Some(reserved) =
        ::polyasm_format::frame::released(::polyasm_format::frame::Move {
            bytes,
            held,
        })
    else {
        bail!(
            InvalidInput,
            "a frame closed by {bytes} bytes, more than it had open"
        )
    };
    Ok(reserved)
}

/// Answers the opcode one operation tag names.
#[inline]
pub fn named(operation: u32) -> Result<Opcode> {
    let Some(tag) = u16::try_from_usize(operation.to_usize()) else {
        bail!(InvalidInput, "a directive names no PolyASM opcode")
    };
    let Some(opcode) = Opcode::from_tag(tag) else {
        bail!(
            InvalidInput,
            "a directive names opcode {tag}, which lies outside PolyASM"
        )
    };
    Ok(opcode)
}

/// Answers the byte-order word that leaves the bytes it reads reversed.
///
/// PolyASM's `Bswap32` and `Bswap64` reverse, and eBPF spells three words
/// where only one of them says that. `be` and `le` name the order the bytes
/// are to be **left in**, so each is a reversal on a kernel that reads
/// numbers the other way and the register unchanged on a kernel that reads
/// them that way already; `bswap` is the reversal itself and is a reversal
/// everywhere.
///
/// So this answers `bswap` where the caller has told the machine its kernel
/// carries the fourth instruction set revision, and otherwise the conversion
/// whose named order is the one opposite to how the target reads numbers. The
/// target's byte order is asked of the target rather than assumed, through
/// [`crate::consts::LITTLE_ENDIAN_TARGET`], because the program this machine
/// writes is loaded by the kernel of the machine it is emitted on.
///
/// `be` alone is the reversal on a little-endian host and the register handed
/// back unchanged on a big-endian kernel, and a byte swap that swaps nothing
/// stays invisible to every run on one host.
#[inline]
const fn reversing(byte_swap: bool) -> u8 {
    if byte_swap {
        return ALU64 | OP_END | SOURCE_IMMEDIATE;
    }
    if crate::consts::LITTLE_ENDIAN_TARGET {
        return ALU32 | OP_END | SOURCE_REGISTER;
    }
    ALU32 | OP_END | SOURCE_IMMEDIATE
}

/// Answers whether an arithmetic operation reads its operands either way
/// round.
#[inline]
const fn commutes(operation: u8) -> bool {
    matches!(operation, OP_ADD | OP_MUL | OP_AND | OP_OR | OP_XOR)
}

/// Answers the class and transfer one comparison opcode lands on.
///
/// `None` where the opcode is no comparison at all, which is the ordinary
/// answer for every arithmetic step and is why this is an `Option` rather
/// than an error.
pub fn comparison(opcode: Opcode) -> Option<(u8, u8)> {
    let answer = match opcode {
        Opcode::Xeq64 => (JMP, OP_JEQ),
        Opcode::Xneq64 => (JMP, OP_JNE),
        Opcode::Xslt64 => (JMP, OP_JSLT),
        Opcode::Xslteq64 => (JMP, OP_JSLE),
        Opcode::Xult64 => (JMP, OP_JLT),
        Opcode::Xulteq64 => (JMP, OP_JLE),
        Opcode::Xeq32 => (JMP32, OP_JEQ),
        Opcode::Xneq32 => (JMP32, OP_JNE),
        Opcode::Xslt32 => (JMP32, OP_JSLT),
        Opcode::Xslteq32 => (JMP32, OP_JSLE),
        Opcode::Xult32 => (JMP32, OP_JLT),
        Opcode::Xulteq32 => (JMP32, OP_JLE),
        _ => return None,
    };
    Some(answer)
}

/// Answers the class and transfer one branch opcode lands on.
///
/// The third field says whether the comparison reads the instruction's own
/// immediate, leaving a second register unread, which is what tells a caller
/// which of the two operands it holds is live.
pub fn transfer(opcode: Opcode) -> Result<(u8, u8, bool)> {
    let answer = match opcode {
        Opcode::BrIf => (JMP, OP_JNE, true),
        Opcode::BrIfNot => (JMP, OP_JEQ, true),
        Opcode::BrIfXeq32 => (JMP32, OP_JEQ, false),
        Opcode::BrIfXneq32 => (JMP32, OP_JNE, false),
        Opcode::BrIfXslt32 => (JMP32, OP_JSLT, false),
        Opcode::BrIfXslteq32 => (JMP32, OP_JSLE, false),
        Opcode::BrIfXult32 => (JMP32, OP_JLT, false),
        Opcode::BrIfXulteq32 => (JMP32, OP_JLE, false),
        Opcode::BrIfXeq64 => (JMP, OP_JEQ, false),
        Opcode::BrIfXneq64 => (JMP, OP_JNE, false),
        Opcode::BrIfXslt64 => (JMP, OP_JSLT, false),
        Opcode::BrIfXslteq64 => (JMP, OP_JSLE, false),
        Opcode::BrIfXult64 => (JMP, OP_JLT, false),
        Opcode::BrIfXulteq64 => (JMP, OP_JLE, false),
        Opcode::BrIfXugt64 => (JMP, OP_JGT, false),
        Opcode::BrIfXeq32I8 | Opcode::BrIfXeq32I32 => (JMP32, OP_JEQ, true),
        Opcode::BrIfXneq32I8 | Opcode::BrIfXneq32I32 => (JMP32, OP_JNE, true),
        Opcode::BrIfXslt32I8 | Opcode::BrIfXslt32I32 => (JMP32, OP_JSLT, true),
        Opcode::BrIfXsgt32I8 | Opcode::BrIfXsgt32I32 => (JMP32, OP_JSGT, true),
        Opcode::BrIfXslteq32I8 | Opcode::BrIfXslteq32I32 => {
            (JMP32, OP_JSLE, true)
        }
        Opcode::BrIfXsgteq32I8 | Opcode::BrIfXsgteq32I32 => {
            (JMP32, OP_JSGE, true)
        }
        Opcode::BrIfXult32U8 | Opcode::BrIfXult32U32 => (JMP32, OP_JLT, true),
        Opcode::BrIfXugt32U8 | Opcode::BrIfXugt32U32 => (JMP32, OP_JGT, true),
        Opcode::BrIfXulteq32U8 | Opcode::BrIfXulteq32U32 => {
            (JMP32, OP_JLE, true)
        }
        Opcode::BrIfXugteq32U8 | Opcode::BrIfXugteq32U32 => {
            (JMP32, OP_JGE, true)
        }
        Opcode::BrIfXeq64I8 | Opcode::BrIfXeq64I32 => (JMP, OP_JEQ, true),
        Opcode::BrIfXneq64I8 | Opcode::BrIfXneq64I32 => (JMP, OP_JNE, true),
        Opcode::BrIfXslt64I8 | Opcode::BrIfXslt64I32 => (JMP, OP_JSLT, true),
        Opcode::BrIfXsgt64I8 | Opcode::BrIfXsgt64I32 => (JMP, OP_JSGT, true),
        Opcode::BrIfXslteq64I8 | Opcode::BrIfXslteq64I32 => {
            (JMP, OP_JSLE, true)
        }
        Opcode::BrIfXsgteq64I8 | Opcode::BrIfXsgteq64I32 => {
            (JMP, OP_JSGE, true)
        }
        Opcode::BrIfXult64U8 | Opcode::BrIfXult64U32 => (JMP, OP_JLT, true),
        Opcode::BrIfXugt64U8 | Opcode::BrIfXugt64U32 => (JMP, OP_JGT, true),
        Opcode::BrIfXulteq64U8 | Opcode::BrIfXulteq64U32 => (JMP, OP_JLE, true),
        Opcode::BrIfXugteq64U8 | Opcode::BrIfXugteq64U32 => (JMP, OP_JGE, true),
        _ => bail!(
            Unsupported,
            "{opcode:?} lies outside the transfers eBPF spells"
        ),
    };
    Ok(answer)
}

/// Answers the access size and signedness one memory opcode names.
///
/// Read off `polyasm-format`'s own access table rather than off a list of
/// spellings this crate would have to keep agreeing with it: the width, the
/// sign, the addressing family and the address width are all facts about the
/// instruction set, and the registry is where they are stated.
///
/// Three of those five are errors here. eBPF forms an address one way (a
/// base register plus the instruction's own signed offset), so neither the
/// guarded family nor the one that names no register has a spelling. The base
/// register is read whole: there is no mode that narrows it first, so an
/// opcode forming a four-byte address ends with an error rather than emitted as
/// an eight-byte one that silently keeps the upper half the guest meant to
/// drop.
///
/// And the order is read here rather than left to the address width. eBPF's
/// memory word carries a size and a mode and no order at all, so a big-endian
/// access is the little-endian one and a byte swap, which is a second step.
/// Every big-endian row the registry holds forms a four-byte address as well,
/// so the width answers all nine of them with an error and this clause adds
/// the order on its own. A row carrying the order over an eight-byte address
/// passes the width check and reaches this clause, which keeps it from a plain
/// load that answers the guest's bytes reversed.
pub fn sized(opcode: Opcode) -> Result<(u8, bool)> {
    let Some(access) = access(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} names no access at all, so this machine has no \
             addressing mode to spell it with"
        )
    };
    if !matches!(access.family, AddressFamily::Offset) {
        bail!(
            Unsupported,
            "{opcode:?} forms its address as {:?}, and eBPF has one plain \
             addressing mode: a base register and a signed offset",
            access.family
        )
    }
    if access.address_bytes != ADDRESS_BYTES {
        bail!(
            Unsupported,
            "{opcode:?} forms a {}-byte address, and eBPF reads the whole \
             base register",
            access.address_bytes
        )
    }
    if matches!(access.order, Some(ByteOrder::Big)) {
        bail!(
            Unsupported,
            "{opcode:?} names a big-endian access, and eBPF's memory word \
             carries a size and a mode and no order: the big-endian access \
             is the little-endian one and a byte swap beside it"
        )
    }
    let size = match access.width.bytes() {
        1 => SIZE_B,
        2 => SIZE_H,
        4 => SIZE_W,
        8 => SIZE_DW,
        width => bail!(
            Unsupported,
            "eBPF spells no {width}-byte access, and {opcode:?} names one"
        ),
    };
    Ok((
        size,
        matches!(access.value, Value::Integer { signed: true }),
    ))
}

/// Answers the value one constant-placing step names.
///
/// Where the value is written down is [`placement`]'s answer rather than this
/// module's. Three rows carry theirs somewhere other than an immediate field
/// and each of them is a place a lowering went wrong: `Xzero` and `Xone` name
/// theirs in the opcode and have no immediate field at all, so reading the
/// field answered zero for both and turned every `Xone` into an `Xzero`;
/// `Xpcadd` carries the address a relocation resolved in the field a branch
/// spends on a landing, and an eBPF program names no address of the linked
/// image, so it ends with an error rather than placed.
#[inline]
fn constant_of(selected: &Selected, opcode: Opcode) -> Result<u64> {
    let value = match placement(opcode) {
        Some(Placement::Opcode(named)) => {
            let Ok(narrow) = u64::try_from(named) else {
                bail!(Unsupported, "no eBPF constant is that wide")
            };
            narrow
        }
        Some(Placement::Immediate) => selected.immediate.to_unsigned(),
        Some(Placement::Relocation) => bail!(
            Unsupported,
            "{opcode:?} places the address a relocation resolved in the \
             linked image, and an eBPF program names no such address: a call \
             is a displacement inside this program and every other pointer is \
             one the kernel checker accepted"
        ),
        None => bail!(
            InvalidData,
            "{opcode:?} places no constant and this step is directed as one"
        ),
    };
    Ok(value)
}

/// Answers whether one word-wide folded operand reads as signed.
///
/// The schema leaves the signedness out: `Xadd64U32` and `Xband64S32` are
/// both `TwoRegistersU32` and both spell the same unsigned field, and only
/// the opcode says whether the thirty-two bits in it mean a number up to four
/// thousand million or a signed one. Reading the field rather than the opcode
/// turns every negative mask into a positive one.
const fn folds_signed(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xband32S32
            | Opcode::Xband64S32
            | Opcode::Xbor32S32
            | Opcode::Xbor64S32
            | Opcode::Xbxor32S32
            | Opcode::Xbxor64S32
    )
}

/// Answers the constant one immediate-carrying step combines.
///
/// Read off the schema the way `polytime-machine-polyasm` writes it, so a
/// record this machine lowers and the same record encoded back into `.poly`
/// read the same field: a byte-wide signed operand is the step's
/// `immediate`, and every unsigned schema is its `auxiliary`.
///
/// The `PackedU6` shift is the one schema whose constant is in neither
/// immediate. It packs its amount into the third register slot, which
/// [`::polyasm_format::bank::Banks`] declares to be no register at all, and
/// reading that slot as a register is what makes a shift by three read
/// whatever register three happens to hold. It is taken here as the amount
/// it is.
fn folded(selected: &Selected, opcode: Opcode) -> Result<i64> {
    let answer = match opcode.operand_layout() {
        OperandLayout::PackedU6 => {
            let Some(amount) = selected.registers.get(2) else {
                bail!(
                    InvalidData,
                    "{opcode:?} packs its shift amount in the third slot and \
                     this selection carries fewer"
                )
            };
            i64::from(*amount)
        }
        OperandLayout::TwoRegistersI8 => selected.immediate,
        OperandLayout::TwoRegistersU8 => i64::from(selected.auxiliary),
        OperandLayout::TwoRegistersU32 => {
            if folds_signed(opcode) {
                selected.auxiliary.to_signed().to_i64()
            } else {
                i64::from(selected.auxiliary)
            }
        }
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
/// an ordinary zero rather than an absence: the comparison against a register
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
/// The word stays whole here. Which rows pack a callee-saved bank into
/// their one operand and where the extent sits inside it are the registry's
/// answers, [`::polyasm_format::saved::halves`] and
/// [`::polyasm_format::saved::extent`]; four machines each halved it
/// themselves and a fifth reader halved it the other way round, which is five
/// statements of the packing one function performs. A row whose schema
/// carries no word at all reserves nothing, and
/// [`::polyasm_format::frame::frames_by_schema`] is what separates those.
///
/// eBPF preserves no bank of its own (the kernel checker sizes the frame from
/// the offsets a program names), so only the width is read here.
fn framed(selected: &Selected, opcode: Opcode) -> u32 {
    if !frames_by_schema(opcode) {
        return NO_FRAME_BYTES;
    }
    selected.auxiliary
}

/// The lowering, over whatever a caller lends it.
///
/// Every instruction this machine writes is written by one of the methods
/// below, so a spelling eBPF forced (a comparison that is three instructions, a
/// sign extension that is two shifts, a wide constant that is two slots) is
/// chosen in exactly one place whichever road reached it.
///
/// It allocates nothing. A machine is often hardware and hardware has no heap,
/// so the sink is the caller's and the only state here is a cursor and the
/// frame arithmetic.
#[derive(Debug)]
pub struct Assembler<'a, S> {
    /// The policy this lowering spells by.
    options: &'a BpfMachineOptions,

    /// How wide the guest register file is.
    ///
    /// A value rather than a parameter, because one assembler serves a machine
    /// whose width is a const generic and a selection whose width is the
    /// trait's associated constant, and both are the same number.
    registers: usize,

    pub(crate) register_assignment: [::polyasm_format::register::Register; 10],

    /// Where the instructions go.
    sink: S,

    /// The next slot to be written.
    written: u32,

    /// How many bytes of frame stand open.
    pub(crate) frame_bytes: u32,

    /// The most bytes of frame that stood open at once.
    frame_peak: u32,
}

impl<'a, S: Sink> Assembler<'a, S> {
    /// Reads an assembler that writes into `sink` from `written` onward.
    #[inline]
    pub fn new(
        options: &'a BpfMachineOptions,
        registers: usize,
        sink: S,
        written: u32,
    ) -> Self {
        Self {
            options,
            registers,
            register_assignment: [
                ::polyasm_format::register::Register::R0,
                ::polyasm_format::register::Register::R1,
                ::polyasm_format::register::Register::R2,
                ::polyasm_format::register::Register::R3,
                ::polyasm_format::register::Register::R4,
                ::polyasm_format::register::Register::R5,
                ::polyasm_format::register::Register::R6,
                ::polyasm_format::register::Register::R7,
                ::polyasm_format::register::Register::R8,
                ::polyasm_format::register::Register::R9,
            ],
            sink,
            written,
            frame_bytes: NO_FRAME_BYTES,
            frame_peak: NO_FRAME_BYTES,
        }
    }

    /// Answers the slot this assembler would write next.
    #[inline]
    pub const fn written(&self) -> u32 {
        self.written
    }

    /// Answers the most bytes of frame that stood open at once.
    #[inline]
    pub const fn frame_peak(&self) -> u32 {
        self.frame_peak
    }

    /// Writes one instruction and answers the slot it took.
    pub fn put(&mut self, insn: Insn) -> Result<u32> {
        let at = self.written;
        self.sink.put(at, insn)?;
        let Some(next) = at.checked_add(1) else {
            bail!(OutOfMemory, "this machine wrote past what a step counts")
        };
        self.written = next;
        Ok(at)
    }

    /// The eBPF register a directive uses when it needs one of its own.
    ///
    /// eBPF arithmetic reads and writes one register, so a three-operand
    /// directive whose destination is also its right operand has nowhere to
    /// stage the left one. Every register between the guest file and the frame
    /// pointer is unclaimed, so `index` names which of them is wanted, counting
    /// down from the register below the frame pointer; where the file leaves
    /// fewer than that, there is no answer and the directive ends with an error
    /// rather than misspelled.
    ///
    /// A count rather than a single register, because the directives differ in
    /// how many they need and the difference is the whole of what a narrow
    /// file costs. A staged binary step needs one; a doubled-width sum
    /// needs two, because it holds both halves of its answer while it still
    /// has to read the operands one of them is free to be written over; a
    /// widening multiply needs four, because its upper half is built out of
    /// four partial products and the carries between them. Stating the
    /// number per directive is what lets a guest file of eight take the
    /// first two and leave the third to an error.
    #[inline]
    const fn scratch(&self, index: u8) -> Option<u8> {
        let Some(top) = FRAME_POINTER.checked_sub(1) else {
            return None;
        };
        let Some(register) = top.checked_sub(index) else {
            return None;
        };
        if self.registers <= register.to_usize() {
            Some(self.register_assignment[register.to_usize()].number())
        } else {
            None
        }
    }

    /// Stops with an error at a guest register eBPF has nowhere to put.
    fn holds(&self, register: u8) -> Result<u8> {
        if register.to_usize() >= self.registers {
            bail!(
                InvalidInput,
                "a directive names guest register {register}, past a file of \
                 {}",
                self.registers
            )
        }
        if register >= FRAME_POINTER {
            bail!(
                InvalidInput,
                "eBPF register {register} is the read-only frame pointer"
            )
        }
        Ok(self.register_assignment[register.to_usize()].number())
    }

    /// Narrows an access displacement to the signed halfword eBPF spells.
    fn displacement(&self, offset: i64) -> Result<i16> {
        let Ok(displacement) = i16::try_from(offset) else {
            bail!(
                InvalidInput,
                "eBPF displaces an access by a signed halfword and is given \
                 {offset}"
            )
        };
        Ok(displacement)
    }

    /// Narrows an immediate to the word eBPF carries, at the width the step
    /// reads it.
    ///
    /// `low` says the step uses that word at thirty-two bits and nothing
    /// above them. It is read off the class this assembler chooses for the
    /// step, so it is the same answer rather than a second one.
    ///
    /// The width is what separates the two ranges. A sixty-four-bit step
    /// sign-extends the word before it uses it, so an immediate above the
    /// signed word is a different number by the time the step reads it and
    /// there is no one instruction that carries it. A thirty-two-bit step
    /// wraps at the same place the word does, so the signed reading and the
    /// unsigned one land on the same four bytes and both are spellable.
    ///
    /// Upstream's own assembler agrees: `add32 %r9, 0xffffffff` and
    /// `add %r9, 0xffffffff` are one field value under two classes. PolyASM
    /// names the first of them, `Xadd32U32` carrying an unsigned four
    /// thousand million, and this spells it.
    fn narrow(&self, low: bool, immediate: i64) -> Result<i32> {
        if let Ok(narrow) = i32::try_from(immediate) {
            return Ok(narrow);
        }
        if low && let Ok(wide) = u32::try_from(immediate) {
            return Ok(wide.cast_signed());
        }
        bail!(
            InvalidInput,
            "eBPF carries a word immediate and is given {immediate}, which \
             no word this step reads holds"
        )
    }

    /// Answers the class, operation and modifier one arithmetic opcode lands
    /// on.
    ///
    /// The modifier is the instruction's own offset field, which every
    /// arithmetic step leaves at zero except the signed divide and the signed
    /// remainder: those are the unsigned opcodes with the offset set to one,
    /// which is how the newer instruction set spells them without spending a
    /// second opcode byte.
    fn arithmetic(&self, opcode: Opcode) -> Result<(u8, u8, i16)> {
        let answer = match opcode {
            Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
                (ALU32, OP_ADD, 0)
            }
            Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
                (ALU64, OP_ADD, 0)
            }
            Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
                (ALU32, OP_SUB, 0)
            }
            Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
                (ALU64, OP_SUB, 0)
            }
            Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
                (ALU32, OP_MUL, 0)
            }
            Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
                (ALU64, OP_MUL, 0)
            }
            Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
                (ALU32, OP_AND, 0)
            }
            Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
                (ALU64, OP_AND, 0)
            }
            Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
                (ALU32, OP_OR, 0)
            }
            Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
                (ALU64, OP_OR, 0)
            }
            Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
                (ALU32, OP_XOR, 0)
            }
            Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
                (ALU64, OP_XOR, 0)
            }
            Opcode::Xshl32 | Opcode::Xshl32U6 => (ALU32, OP_LSH, 0),
            Opcode::Xshl64 | Opcode::Xshl64U6 => (ALU64, OP_LSH, 0),
            Opcode::Xshr32U | Opcode::Xshr32UU6 => (ALU32, OP_RSH, 0),
            Opcode::Xshr64U | Opcode::Xshr64UU6 => (ALU64, OP_RSH, 0),
            Opcode::Xshr32S | Opcode::Xshr32SU6 => (ALU32, OP_ARSH, 0),
            Opcode::Xshr64S | Opcode::Xshr64SU6 => (ALU64, OP_ARSH, 0),
            Opcode::XDiv32U => (ALU32, OP_DIV, 0),
            Opcode::XDiv64U => (ALU64, OP_DIV, 0),
            Opcode::XRem32U => (ALU32, OP_MOD, 0),
            Opcode::XRem64U => (ALU64, OP_MOD, 0),
            Opcode::XDiv32S
            | Opcode::XDiv64S
            | Opcode::XRem32S
            | Opcode::XRem64S => {
                if !self.options.signed_division {
                    bail!(
                        Unsupported,
                        "eBPF has no signed divide, so {opcode:?} stays \
                         unspelled"
                    )
                }
                match opcode {
                    Opcode::XDiv32S => (ALU32, OP_DIV, SIGNED),
                    Opcode::XDiv64S => (ALU64, OP_DIV, SIGNED),
                    Opcode::XRem32S => (ALU32, OP_MOD, SIGNED),
                    Opcode::XRem64S => (ALU64, OP_MOD, SIGNED),
                    _ => bail!(
                        Unsupported,
                        "{opcode:?} reached the signed divide's arm and is \
                         none of the four rows it spells"
                    ),
                }
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} lies outside the arithmetic steps eBPF spells"
            ),
        };
        Ok(answer)
    }

    /// Moves one register into another, unless the two are the same.
    fn stage(&mut self, into: u8, from: u8) -> Result<()> {
        if into == from {
            return Ok(());
        }
        self.put(Insn::new(
            ALU64 | OP_MOV | SOURCE_REGISTER,
            into,
            from,
            0,
            0,
        ))?;
        Ok(())
    }

    /// Widens a narrow value in place by shifting it up and back down.
    ///
    /// eBPF has no sign-extending load and no sign-extending move below the
    /// newer instruction set, so the two shifts are what a sign extension
    /// costs here. It is written as its own step so that every site that
    /// needs one spells it the same way.
    fn sign_extend(&mut self, register: u8, bits: i32) -> Result<()> {
        let shift = WORD_BITS.saturating_sub(bits);
        self.put(Insn::new(
            ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            register,
            0,
            0,
            shift,
        ))?;
        self.put(Insn::new(
            ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            register,
            0,
            0,
            shift,
        ))?;
        Ok(())
    }

    /// Writes one extension as eBPF spells it.
    ///
    /// **How many low bits an extension reads and whether their highest fills
    /// the register above them are the registry's answers rather than this
    /// machine's.** Reading `0xff` against `0xffff` and `Sext8 => 8` off the
    /// opcode's spelling restates the registry, and six such restatements
    /// agree with nothing outside themselves; a spelling stays a spelling,
    /// and the registry is the statement.
    ///
    /// eBPF spells one of the six outright: an unsigned extension that keeps
    /// a whole subregister is the `ALU32` move, which is one instruction and
    /// leaves zeroes above what it kept. Every other unsigned extension is a
    /// mask, and every signed one is the pair of shifts [`Self::sign_extend`]
    /// writes, because eBPF below the newer instruction set has no sign
    /// extending move at all.
    fn extension(
        &mut self,
        reads: Extension,
        into: u8,
        from: u8,
    ) -> Result<()> {
        let Ok(bits) = i32::try_from(reads.bits()) else {
            bail!(
                Unsupported,
                "an extension reads more bits than an eBPF shift names"
            )
        };
        if reads.is_signed() {
            self.stage(into, from)?;
            return self.sign_extend(into, bits);
        }
        if bits == HALF_WORD_BITS {
            self.put(Insn::new(
                ALU32 | OP_MOV | SOURCE_REGISTER,
                into,
                from,
                0,
                0,
            ))?;
            return Ok(());
        }
        let Ok(mask) = i32::try_from(reads.mask()) else {
            bail!(
                Unsupported,
                "an extension keeps more bits than an eBPF immediate names"
            )
        };
        self.stage(into, from)?;
        self.put(Insn::new(
            ALU64 | OP_AND | SOURCE_IMMEDIATE,
            into,
            0,
            0,
            mask,
        ))?;
        Ok(())
    }

    /// Writes a constant as a move where it fits and as a wide load elsewhere.
    ///
    /// eBPF's immediate is a signed word, so any value that survives the
    /// round trip through `i32` is one instruction and everything else is the
    /// two-slot `lddw`. That is the whole of the choice, and it is made on
    /// the value rather than on a policy because there is no third spelling
    /// to prefer.
    pub fn constant(&mut self, register: u8, value: u64) -> Result<()> {
        let register = self.holds(register)?;
        let signed = value.to_i64();
        if let Ok(narrow) = i32::try_from(signed) {
            self.put(Insn::new(
                ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                register,
                0,
                0,
                narrow,
            ))?;
            return Ok(());
        }
        // SAFETY: masking a `u64` to the low `u32::BITS` bits, and
        // shifting one right by `u32::BITS`, each leave a value below
        // `2^32`, so each half is a `u32` exactly.
        let (low, high) = unsafe {
            (
                u32::from_usize_unchecked((value & LOW_WORD_MASK).to_usize())
                    .to_signed(),
                u32::from_usize_unchecked((value >> u32::BITS).to_usize())
                    .to_signed(),
            )
        };
        self.put(Insn::new(LD | MODE_IMM | SIZE_DW, register, 0, 0, low))?;
        self.put(Insn::new(0, 0, 0, 0, high))?;
        Ok(())
    }

    /// Moves one guest register into another.
    pub fn moved(&mut self, into: u8, from: u8) -> Result<()> {
        let into = self.holds(into)?;
        let from = self.holds(from)?;
        self.put(Insn::new(
            ALU64 | OP_MOV | SOURCE_REGISTER,
            into,
            from,
            0,
            0,
        ))?;
        Ok(())
    }

    /// Writes a three-operand step as the two-operand run eBPF has.
    ///
    /// `dst = dst op src` is the only arithmetic form, so a directive is one
    /// instruction where the destination is the left operand, two
    /// where it is neither operand, and either two or an error where it is
    /// the right one: a commuting operation reads them the other way round,
    /// and everything else needs a register to stage the left operand in.
    ///
    /// A comparison is a branch here rather than arithmetic. eBPF compares only
    /// inside a branch, so `Xeq64` and its kin become a conditional branch
    /// between moves of zero and one. Where the result is neither input, the
    /// first move precedes the comparison and the run is three instructions.
    /// Where it overlaps an input, the comparison must happen first and an
    /// unconditional branch makes the run four instructions without a
    /// scratch register.
    pub fn binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let into = self.holds(into)?;
        let left = self.holds(left)?;
        let right = self.holds(right)?;
        if matches!(opcode, Opcode::Xrotl32 | Opcode::Xrotl64 | Opcode::Xrotr32 | Opcode::Xrotr64) {
            let Some(scratch) = self.scratch(FIRST_SCRATCH) else {
                bail!(Unsupported, "a rotate requires one private register")
            };
            let bits = if matches!(opcode, Opcode::Xrotl32 | Opcode::Xrotr32) { 32 } else { 64 };
            let class = if bits == 32 { ALU32 } else { ALU64 };
            let (first, second) = if matches!(opcode, Opcode::Xrotl32 | Opcode::Xrotl64) {
                (OP_LSH, OP_RSH)
            } else {
                (OP_RSH, OP_LSH)
            };
            let base = self.reserve_temporaries(8)?;
            let offset = -i16::try_from(base + 8).map_err(|_| {
                ::wasm_direct_core::error::error!(InvalidInput, "rotate count stack offset")
            })?;
            self.put(Insn::new(STX | MODE_MEM | SIZE_DW, FRAME_POINTER, right, offset, 0))?;
            self.put(Insn::new(class | OP_MOV | SOURCE_REGISTER, into, left, 0, 0))?;
            let mut amount = 1;
            while amount < bits {
                self.put(Insn::new(LDX | MODE_MEM | SIZE_DW, scratch, FRAME_POINTER, offset, 0))?;
                self.put(Insn::new(ALU64 | OP_AND | SOURCE_IMMEDIATE, scratch, 0, 0, amount))?;
                self.put(Insn::new(JMP | OP_JEQ | SOURCE_IMMEDIATE, scratch, 0, 4, 0))?;
                self.put(Insn::new(class | OP_MOV | SOURCE_REGISTER, scratch, into, 0, 0))?;
                self.put(Insn::new(class | first | SOURCE_IMMEDIATE, into, 0, 0, amount))?;
                self.put(Insn::new(class | second | SOURCE_IMMEDIATE, scratch, 0, 0, bits - amount))?;
                self.put(Insn::new(class | OP_OR | SOURCE_REGISTER, into, scratch, 0, 0))?;
                amount *= 2;
            }
            return Ok(());
        }
        if let Some((class, transfer)) = comparison(opcode) {
            if !self.options.synthesise_compares {
                bail!(
                    Unsupported,
                    "eBPF compares only in a branch, so {opcode:?} has no \
                     instruction"
                )
            }
            if into == left || into == right {
                self.put(Insn::new(
                    class | transfer | SOURCE_REGISTER,
                    left,
                    right,
                    SKIPS_TWO,
                    0,
                ))?;
                self.put(Insn::new(
                    ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                    into,
                    0,
                    0,
                    0,
                ))?;
                self.put(Insn::new(JMP | OP_JA, 0, 0, SKIPS_ONE, 0))?;
                self.put(Insn::new(
                    ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                    into,
                    0,
                    0,
                    1,
                ))?;
                return Ok(());
            }
            self.put(Insn::new(
                ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                into,
                0,
                0,
                1,
            ))?;
            self.put(Insn::new(
                class | transfer | SOURCE_REGISTER,
                left,
                right,
                SKIPS_ONE,
                0,
            ))?;
            self.put(Insn::new(
                ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                into,
                0,
                0,
                0,
            ))?;
            return Ok(());
        }
        let (class, operation, modifier) = self.arithmetic(opcode)?;
        let source = if into == right && left != right {
            if commutes(operation) {
                left
            } else {
                let Some(scratch) = self.scratch(FIRST_SCRATCH) else {
                    bail!(
                        Unsupported,
                        "{opcode:?} writes its own right operand and eBPF \
                         reserves no register to stage the left one in"
                    )
                };
                self.stage(scratch, left)?;
                self.put(Insn::new(
                    class | operation | SOURCE_REGISTER,
                    scratch,
                    right,
                    modifier,
                    0,
                ))?;
                self.stage(into, scratch)?;
                return Ok(());
            }
        } else {
            self.stage(into, left)?;
            right
        };
        self.put(Insn::new(
            class | operation | SOURCE_REGISTER,
            into,
            source,
            modifier,
            0,
        ))?;
        Ok(())
    }

    /// Writes one two-operand arithmetic step between two registers.
    fn combined(
        &mut self,
        class: u8,
        operation: u8,
        into: u8,
        from: u8,
    ) -> Result<()> {
        self.put(Insn::new(
            class | operation | SOURCE_REGISTER,
            into,
            from,
            0,
            0,
        ))?;
        Ok(())
    }

    /// Writes one register shifted by a constant number of bits.
    fn shifted(
        &mut self,
        register: u8,
        operation: u8,
        bits: i32,
    ) -> Result<()> {
        self.put(Insn::new(
            ALU64 | operation | SOURCE_IMMEDIATE,
            register,
            0,
            0,
            bits,
        ))?;
        Ok(())
    }

    /// Places the lower half of one register into another.
    ///
    /// Two logical shifts rather than a mask. eBPF carries its immediate in a
    /// signed word, so the mask that keeps the low half is spelled minus one
    /// and is sign-extended over every bit, which masks nothing at all.
    /// Shifting up and back down says the same thing with no immediate wider
    /// than the field, which is why a widening multiply here is shifts rather
    /// than masks.
    fn lower_half(&mut self, into: u8, from: u8) -> Result<()> {
        self.stage(into, from)?;
        self.shifted(into, OP_LSH, HALF_WORD_BITS)?;
        self.shifted(into, OP_RSH, HALF_WORD_BITS)
    }

    /// Places the upper half of one register into another.
    fn upper_half(&mut self, into: u8, from: u8) -> Result<()> {
        self.stage(into, from)?;
        self.shifted(into, OP_RSH, HALF_WORD_BITS)
    }

    /// Writes a conditional move as the jump over the untaken answer.
    ///
    /// eBPF's baseline instruction set has no conditional move and does have a
    /// conditional jump, so the untaken side is the side that is jumped
    /// over. Three instructions and no arithmetic, against the eight a
    /// branchless mask would cost here (a negate, an or, a shift, a negate and
    /// three more to fold the two values through the result), and a jump of one
    /// is a shape the kernel checker walks without difficulty.
    ///
    /// Which side is written first is decided by where the answer lands, and it
    /// has to be. Writing the taken side first destroys the other side wherever
    /// the destination *is* the other side, and that is the ordinary shape:
    /// `r1 = c ? r2 : r1` is how a loop keeps a running minimum. So the untaken
    /// side is written first where the registers allow it, and the sense of
    /// the jump is turned over elsewhere.
    ///
    /// A step whose two sides are one register answers that register whatever
    /// the condition holds, and is written as the move it is.
    pub fn selected(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let Some(class) = selecting(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} lies outside the conditional moves eBPF spells"
            )
        };
        let into = self.holds(into)?;
        let condition = self.holds(condition)?;
        let when_true = self.holds(when_true)?;
        let when_false = self.holds(when_false)?;
        if when_true == when_false {
            return self.stage(into, when_true);
        }
        if into == condition {
            // Check the original condition before either answer overwrites it.
            // The two moves are on exclusive paths, so an answer also aliases
            // either source without requiring a scratch register.
            self.put(Insn::new(
                class | OP_JNE | SOURCE_IMMEDIATE,
                condition,
                0,
                2,
                0,
            ))?;
            self.put(Insn::new(
                ALU64 | OP_MOV | SOURCE_REGISTER,
                into,
                when_false,
                0,
                0,
            ))?;
            self.put(Insn::new(JMP | OP_JA, 0, 0, 1, 0))?;
            self.put(Insn::new(
                ALU64 | OP_MOV | SOURCE_REGISTER,
                into,
                when_true,
                0,
                0,
            ))?;
            return Ok(());
        }
        let (first, skipped, transfer) = if into == when_false {
            (when_false, when_true, OP_JEQ)
        } else {
            (when_true, when_false, OP_JNE)
        };
        self.stage(into, first)?;
        self.put(Insn::new(
            class | transfer | SOURCE_IMMEDIATE,
            condition,
            0,
            SKIPS_ONE,
            0,
        ))?;
        self.put(Insn::new(
            ALU64 | OP_MOV | SOURCE_REGISTER,
            into,
            skipped,
            0,
            0,
        ))?;
        Ok(())
    }

    /// Writes a multiply and the add that accumulates it.
    ///
    /// The directive exists because the register written is free to be the
    /// one accumulated into, and on a two-operand machine that is exactly
    /// what a multiply directive followed by an add directive gets wrong: the
    /// product would land on the addend before the add read it. So the product
    /// is built in a register of this machine's own and the addend is read
    /// afterwards, whichever of the four the step named twice.
    ///
    /// Where the destination is neither the addend nor the right operand,
    /// nothing has to be staged and the step is three instructions instead of
    /// four. That serves more than economy: it is the case a guest file wide
    /// enough to leave no scratch register still reaches, and a machine that
    /// always staged would end it with an error.
    pub fn multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let Some(class) = accumulating(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} lies outside the multiply-adds eBPF spells"
            )
        };
        let into = self.holds(into)?;
        let left = self.holds(left)?;
        let right = self.holds(right)?;
        let addend = self.holds(addend)?;
        if into != addend && into != right {
            self.stage(into, left)?;
            self.combined(class, OP_MUL, into, right)?;
            return self.combined(class, OP_ADD, into, addend);
        }
        let Some(product) = self.scratch(FIRST_SCRATCH) else {
            bail!(
                Unsupported,
                "{opcode:?} writes a register it also reads, and the guest \
                 file leaves eBPF no register to build the product in"
            )
        };
        self.stage(product, left)?;
        self.combined(class, OP_MUL, product, right)?;
        self.stage(into, addend)?;
        self.combined(class, OP_ADD, into, product)
    }

    /// Writes a sum or a difference twice as wide as a register.
    ///
    /// eBPF has no carry flag and no add-with-carry, so the carry is a jump: a
    /// sum wrapped exactly where it came out below the operand added to it,
    /// and a difference borrowed exactly where the left operand stood below the
    /// right. `JGE` over an increment of the high half is that, and the
    /// difference between the two is only *when* the comparison is made, before
    /// the subtraction and after the addition.
    ///
    /// Both halves are built in registers of this machine's own and written
    /// into the guest file last, by necessity. The step names six
    /// registers and any of the four it reads is free to be one of the two it
    /// writes, which is what a running hundred-and-twenty-eight-bit
    /// accumulator is, so a lowering that wrote either half before it had
    /// read every operand would build the other half out of a register it
    /// overwrote.
    ///
    /// `registers` names the answer's low and high halves, then the left
    /// operand's, then the right operand's, in the step's own order.
    pub fn add_wide(
        &mut self,
        operation: u32,
        registers: [u8; 6],
    ) -> Result<()> {
        let [low, high, left_low, left_high, right_low, right_high] = registers;
        let opcode = named(operation)?;
        integral(opcode)?;
        let Some(subtracts) = doubling(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} lies outside the doubled-width sums eBPF spells"
            )
        };
        let low = self.holds(low)?;
        let high = self.holds(high)?;
        let left_low = self.holds(left_low)?;
        let left_high = self.holds(left_high)?;
        let right_low = self.holds(right_low)?;
        let right_high = self.holds(right_high)?;
        if low == high {
            bail!(
                InvalidInput,
                "{opcode:?} answers in two registers and is directed at \
                 register {low} twice, which keeps half of the answer"
            )
        }
        let (Some(staged_low), Some(staged_high)) =
            (self.scratch(FIRST_SCRATCH), self.scratch(SECOND_SCRATCH))
        else {
            bail!(
                Unsupported,
                "{opcode:?} holds both halves of its answer while it still \
                 reads operands either half is free to be written over, and the guest \
                 file leaves eBPF fewer than two registers to hold them in"
            )
        };
        let operation = if subtracts { OP_SUB } else { OP_ADD };
        self.stage(staged_low, left_low)?;
        self.stage(staged_high, left_high)?;
        self.combined(ALU64, operation, staged_high, right_high)?;
        if !subtracts {
            self.combined(ALU64, OP_ADD, staged_low, right_low)?;
        }
        self.put(Insn::new(
            JMP | OP_JGE | SOURCE_REGISTER,
            staged_low,
            right_low,
            SKIPS_ONE,
            0,
        ))?;
        self.put(Insn::new(
            ALU64 | operation | SOURCE_IMMEDIATE,
            staged_high,
            0,
            0,
            CARRY,
        ))?;
        if subtracts {
            self.combined(ALU64, OP_SUB, staged_low, right_low)?;
        }
        self.stage(high, staged_high)?;
        self.stage(low, staged_low)
    }

    /// Writes a product twice as wide as either operand.
    ///
    /// eBPF multiplies sixty-four bits into sixty-four and has no high
    /// multiply, so the upper half is built out of the four partial products
    /// of the operands' halves. Each factor is below two to the thirty-second,
    /// so each partial product is exact in a register, and what is left is
    /// bookkeeping: the middle column is accumulated whole and what it carries
    /// past thirty-two bits is added to the top column at the end. That
    /// accumulation is the part a shorter spelling gets wrong, because two
    /// middle products carry together at times where neither carries alone.
    ///
    /// The signed product is the unsigned one corrected. An operand read as
    /// unsigned is two to the sixty-fourth too large exactly where it is
    /// negative, so the product is too large by that much times the other
    /// operand, which is what the two masked subtractions remove. One lowering
    /// rather than two, so the signed and the unsigned spelling always agree
    /// about the low half and about the carries.
    ///
    /// Six registers are live at once and four of them are this machine's own:
    /// the two operands, which are read four times each, and the two column
    /// accumulators. The other two are the step's own destinations, which are
    /// free the moment a copy of both operands stands and are used as
    /// temporaries until the halves are written into them at the end. Where
    /// the guest file leaves fewer than four spare, the step ends with an error
    /// and what is missing is said.
    pub fn multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let Some(signed) = widening_product(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} lies outside the widening multiplies eBPF spells"
            )
        };
        let low = self.holds(low)?;
        let high = self.holds(high)?;
        let left = self.holds(left)?;
        let right = self.holds(right)?;
        if low == high {
            bail!(
                InvalidInput,
                "{opcode:?} answers in two registers and is directed at \
                 register {low} twice, which keeps half of the answer"
            )
        }
        let (Some(held_left), Some(held_right), Some(middle), Some(upper)) = (
            self.scratch(FIRST_SCRATCH),
            self.scratch(SECOND_SCRATCH),
            self.scratch(THIRD_SCRATCH),
            self.scratch(FOURTH_SCRATCH),
        ) else {
            bail!(
                Unsupported,
                "{opcode:?} is built out of four partial products and the \
                 carries between them, and the guest file leaves eBPF fewer \
                 than four registers to build it in"
            )
        };
        self.stage(held_left, left)?;
        self.stage(held_right, right)?;

        self.lower_half(low, held_left)?;
        self.lower_half(high, held_right)?;
        self.combined(ALU64, OP_MUL, low, high)?;
        self.stage(middle, low)?;
        self.shifted(middle, OP_RSH, HALF_WORD_BITS)?;
        self.put(Insn::new(ALU64 | OP_MOV | SOURCE_IMMEDIATE, upper, 0, 0, 0))?;

        for upper_left in [true, false] {
            self.stage(low, held_left)?;
            if upper_left {
                self.shifted(low, OP_RSH, HALF_WORD_BITS)?;
                self.lower_half(high, held_right)?;
            } else {
                self.shifted(low, OP_LSH, HALF_WORD_BITS)?;
                self.shifted(low, OP_RSH, HALF_WORD_BITS)?;
                self.upper_half(high, held_right)?;
            }
            self.combined(ALU64, OP_MUL, low, high)?;
            self.lower_half(high, low)?;
            self.combined(ALU64, OP_ADD, middle, high)?;
            self.shifted(low, OP_RSH, HALF_WORD_BITS)?;
            self.combined(ALU64, OP_ADD, upper, low)?;
        }

        self.upper_half(low, held_left)?;
        self.upper_half(high, held_right)?;
        self.combined(ALU64, OP_MUL, low, high)?;
        self.combined(ALU64, OP_ADD, upper, low)?;
        self.shifted(middle, OP_RSH, HALF_WORD_BITS)?;
        self.combined(ALU64, OP_ADD, upper, middle)?;

        if signed {
            for (sign, other) in
                [(held_left, held_right), (held_right, held_left)]
            {
                self.stage(low, sign)?;
                self.shifted(low, OP_ARSH, SIGN_SHIFT)?;
                self.combined(ALU64, OP_AND, low, other)?;
                self.combined(ALU64, OP_SUB, upper, low)?;
            }
        }

        self.stage(low, held_left)?;
        self.combined(ALU64, OP_MUL, low, held_right)?;
        self.stage(high, upper)
    }

    pub fn binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let into = self.holds(into)?;
        let left = self.holds(left)?;
        let (class, operation, modifier) = self.arithmetic(opcode)?;
        let immediate = self.narrow(class == ALU32, immediate)?;
        self.stage(into, left)?;
        self.put(Insn::new(
            class | operation | SOURCE_IMMEDIATE,
            into,
            0,
            modifier,
            immediate,
        ))?;
        Ok(())
    }

    /// Writes a load, widening it afterwards where the tag asked for a sign.
    ///
    /// The plain eBPF load zero-extends, so a signed narrow load is the load
    /// and the two shifts that follow it. The tag says which, so the machine
    /// reads rather than guesses.
    ///
    /// The fourth revision spells the whole of that in one word, `BPF_MEMSX`,
    /// and [`crate::options::BpfMachineOptions::sign_extending_loads`] is
    /// where a caller says its kernel reads it. The two spellings leave the
    /// same sixty-four bits, so which one is written is a length rather than an
    /// answer, and nothing above has to be told which it got.
    ///
    /// Only one, two and four bytes take the short spelling. An eight-byte
    /// load fills the register and has nothing above it to widen, so the
    /// instruction set spells no such word and the registry declares no such
    /// access; the long path keeps that case exactly as it had it.
    pub fn load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let into = self.holds(into)?;
        let base = self.holds(base)?;
        let (size, signed) = sized(opcode)?;
        let displacement = self.displacement(offset)?;
        if signed && self.options.sign_extending_loads && size != SIZE_DW {
            self.put(Insn::new(
                LDX | MODE_MEMSX | size,
                into,
                base,
                displacement,
                0,
            ))?;
            return Ok(());
        }
        self.put(Insn::new(
            LDX | MODE_MEM | size,
            into,
            base,
            displacement,
            0,
        ))?;
        if signed {
            let bits = match size {
                SIZE_B => 8,
                SIZE_H => 16,
                SIZE_W => 32,
                _ => bail!(
                    InvalidInput,
                    "a load of eight bytes fills the register and leaves \
                     nothing above them, so there is no width to widen it \
                     from"
                ),
            };
            self.sign_extend(into, bits)?;
        }
        Ok(())
    }

    /// Writes a store of one register into memory.
    pub fn store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let from = self.holds(from)?;
        let base = self.holds(base)?;
        let (size, _) = sized(opcode)?;
        let displacement = self.displacement(offset)?;
        self.put(Insn::new(
            STX | MODE_MEM | size,
            base,
            from,
            displacement,
            0,
        ))?;
        Ok(())
    }

    /// Writes an unconditional transfer and answers the slot it took.
    ///
    /// `distance` is what the transfer reaches, in slots, relative to the
    /// slot after this one, which is what eBPF's own displacement means. A
    /// caller still waiting for it writes zero and patches the slot this
    /// answers.
    #[inline]
    pub fn jump(&mut self, distance: i16) -> Result<u32> {
        self.put(Insn::new(JMP | OP_JA, 0, 0, distance, 0))
    }

    /// Writes a fused compare and branch, which is what eBPF has.
    ///
    /// The tag carries the comparison and says whether the second operand is
    /// a register or the instruction's own immediate, so nothing is
    /// materialised first.
    pub fn branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        distance: i16,
    ) -> Result<u32> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let left = self.holds(left)?;
        let (class, transfer, folded) = transfer(opcode)?;
        let at = if folded {
            let immediate = self.narrow(class == JMP32, immediate)?;
            self.put(Insn::new(
                class | transfer | SOURCE_IMMEDIATE,
                left,
                0,
                distance,
                immediate,
            ))?
        } else {
            let right = self.holds(right)?;
            self.put(Insn::new(
                class | transfer | SOURCE_REGISTER,
                left,
                right,
                distance,
                0,
            ))?
        };
        Ok(at)
    }

    /// Reads the frame pointer, which eBPF holds in one fixed register.
    pub fn frame_pointer(&mut self, into: u8) -> Result<()> {
        let into = self.holds(into)?;
        self.put(Insn::new(
            ALU64 | OP_MOV | SOURCE_REGISTER,
            into,
            FRAME_POINTER,
            0,
            0,
        ))?;
        if self.register_assignment == crate::consts::GUEST_REGISTERS
            && self.frame_bytes != 0
        {
            self.put(Insn {
                opcode: ALU64 | OP_ADD | SOURCE_IMMEDIATE,
                registers: into,
                offset: 0,
                immediate: -self.frame_bytes.cast_signed(),
            })?;
        }
        Ok(())
    }

    /// Writes a call and answers the slot whose displacement a linker owes.
    ///
    /// The record a call enters stays out of the bytes this writes: eBPF spells
    /// a call to a body in the same program as a relative instruction
    /// displacement, and what lies between two records belongs to whatever
    /// holds them all. The slot is answered so that whatever holds the records
    /// notes it.
    #[inline]
    pub fn call(&mut self) -> Result<u32> {
        self.put(Insn::new(JMP | OP_CALL, 0, CALL_PSEUDO, 0, 0))
    }

    /// Writes a call of a kernel helper by ordinal.
    pub fn host_call(&mut self, ordinal: u32) -> Result<()> {
        let Ok(ordinal) = i32::try_from(ordinal) else {
            bail!(
                InvalidInput,
                "eBPF names a helper in a signed word and is given {ordinal}"
            )
        };
        self.put(Insn::new(JMP | OP_CALL, 0, 0, 0, ordinal))?;
        if self.register_assignment == crate::consts::GUEST_REGISTERS {
            self.put(Insn {
                opcode: 0xbf,
                registers: self.register_assignment[0].number(),
                offset: 0,
                immediate: 0,
            })?;
        }
        Ok(())
    }

    /// Accounts for a frame reservation without writing an instruction.
    ///
    /// A directive asking for more than the window holds ends with an error
    /// here, where the error says the number, rather than by a loader
    /// that would only say no.
    pub fn frame_open(&mut self, bytes: u32) -> Result<()> {
        let (held, peak) = reserved(
            self.frame_bytes,
            self.frame_peak,
            bytes,
            self.options.stack_bytes,
        )?;
        self.frame_bytes = held;
        self.frame_peak = peak;
        Ok(())
    }

    /// Accounts for a frame release without writing an instruction.
    pub fn frame_close(&mut self, bytes: u32) -> Result<()> {
        self.frame_bytes = released(self.frame_bytes, bytes)?;
        Ok(())
    }

    /// Reserves instruction-local scratch space below the open guest frame.
    /// The following instruction sees the same frame depth; the peak includes
    /// the temporary slots so they stay inside the stack budget.
    pub fn reserve_temporaries(&mut self, bytes: u32) -> Result<u32> {
        let (_, peak) = reserved(
            self.frame_bytes,
            self.frame_peak,
            bytes,
            self.options.stack_bytes,
        )?;
        self.frame_peak = peak;
        Ok(self.frame_bytes)
    }

    /// Writes a widening, a negation or a byte swap as eBPF spells it.
    pub fn unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        let into = self.holds(into)?;
        let from = self.holds(from)?;
        if let Some(reads) = extension(opcode) {
            return self.extension(reads, into, from);
        }
        match opcode {
            Opcode::Xneg32 | Opcode::Xneg64 => {
                let class = if opcode == Opcode::Xneg32 {
                    ALU32
                } else {
                    ALU64
                };
                self.stage(into, from)?;
                self.put(Insn::new(
                    class | OP_NEG | SOURCE_IMMEDIATE,
                    into,
                    0,
                    0,
                    0,
                ))?;
            }
            Opcode::XBnot32 | Opcode::XBnot64 => {
                let class = if opcode == Opcode::XBnot32 {
                    ALU32
                } else {
                    ALU64
                };
                self.stage(into, from)?;
                self.put(Insn::new(
                    class | OP_XOR | SOURCE_IMMEDIATE,
                    into,
                    0,
                    0,
                    -1,
                ))?;
            }
            Opcode::Bswap32 | Opcode::Bswap64 => {
                let bits = if opcode == Opcode::Bswap32 { 32 } else { 64 };
                self.stage(into, from)?;
                self.put(Insn::new(
                    self::reversing(self.options.byte_swap),
                    into,
                    0,
                    0,
                    bits,
                ))?;
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} lies outside the one-operand steps eBPF spells"
            ),
        }
        Ok(())
    }

    /// Writes an atomic as the one read-modify-write class eBPF has.
    ///
    /// Which atomic it is lives in the immediate rather than in the opcode, and
    /// whether the value the cell held is answered is one bit of that
    /// immediate. So a PolyASM atomic naming a destination carries the
    /// fetch bit and one naming none leaves it clear. The four operations eBPF
    /// spells are add, and, or and xor, plus exchange and compare-and-swap;
    /// the rest (subtract, nand, the minima and the maxima) have no
    /// instruction and end with an error rather than expanded, because
    /// expanding one without a lock would lose its atomicity.
    ///
    /// # The width is the opcode's rather than this word's default
    ///
    /// `BPF_ATOMIC` carries its size in the same field an ordinary store
    /// carries one, and eBPF fills only two of the four: a word and a double
    /// word. This read the width from neither. It wrote `BPF_DW` into every
    /// atomic it emitted, so `AtomicAddI32Little` added into eight bytes where
    /// the guest named four, and `AtomicAddI8` into eight where the guest
    /// named one.
    ///
    /// Nothing else notices it. The word decodes, `llvm-mc` names it
    /// `lock *(u64*)(r1 + 0) += r2`, and the kernel checker admits it,
    /// because a sixty-four-bit atomic against a frame slot is a perfectly
    /// good program. It is simply a different program from the one the guest
    /// asked for, and
    /// the four bytes above the ones it meant to touch belong to whatever the
    /// guest put there. The width comes off
    /// [`::polyasm_format::access::Access`] now, which is the registry's
    /// own declaration, and the two widths eBPF lacks end with an error
    /// where a machine reading the opcode alone widens them in silence.
    pub fn atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        let opcode = named(operation)?;
        integral(opcode)?;
        if !matches!(opcode.operand_layout(), OperandLayout::Atomic) {
            bail!(
                Unsupported,
                "{opcode:?} lies outside the atomic steps this machine writes"
            )
        }
        if opcode == Opcode::AtomicFence {
            bail!(
                Unsupported,
                "eBPF has no fence instruction: every atomic it spells \
                 carries its own order"
            )
        }
        let Some(shape) = access(opcode) else {
            bail!(
                InvalidData,
                "{opcode:?} carries the atomic schema and the registry says \
                 it touches no memory"
            )
        };
        let size = match (shape.width.bytes(), shape.order) {
            (4, Some(ByteOrder::Little)) => SIZE_W,
            (8, Some(ByteOrder::Little)) => SIZE_DW,
            (_, Some(ByteOrder::Big)) => bail!(
                Unsupported,
                "{opcode:?} is a big-endian atomic, and eBPF reads and writes \
                 an atomic in the running machine's own order; spelling it as \
                 the little-endian word would answer the bytes reversed"
            ),
            (width, _) => bail!(
                Unsupported,
                "eBPF spells an atomic of four or eight bytes and {opcode:?} \
                 names {width}"
            ),
        };
        let Some(atomic) = AtomicOperation::from_opcode(opcode) else {
            bail!(Unsupported, "{opcode:?} names no atomic operation")
        };
        let mut immediate = match atomic {
            AtomicOperation::Add => i32::from(OP_ADD),
            AtomicOperation::And => i32::from(OP_AND),
            AtomicOperation::Or => i32::from(OP_OR),
            AtomicOperation::Xor => i32::from(OP_XOR),
            AtomicOperation::Exchange => ATOMIC_XCHG,
            AtomicOperation::CompareAndSwap => ATOMIC_CMPXCHG,
            _ => bail!(
                Unsupported,
                "eBPF has no atomic {atomic:?}, and expanding one would lose \
                 its atomicity"
            ),
        };
        let base = self.holds(base)?;
        let operand = self.holds(operand)?;
        if !matches!(
            atomic,
            AtomicOperation::Exchange | AtomicOperation::CompareAndSwap
        ) {
            let into = self.holds(into)?;
            if into != operand {
                bail!(
                    InvalidInput,
                    "an eBPF fetching atomic answers into the register it \
                     is given, so its destination and its operand are one"
                )
            }
            immediate |= ATOMIC_FETCH;
        }
        let Ok(displacement) = i16::try_from(offset) else {
            bail!(
                InvalidInput,
                "an eBPF atomic carries a sixteen-bit displacement and is                  given {offset}"
            )
        };
        let answer = self.holds(into)?;
        if atomic == AtomicOperation::CompareAndSwap
            && self.register_assignment == crate::consts::GUEST_REGISTERS
        {
            self.put(Insn {
                opcode: 0xbf,
                registers: answer << 4,
                offset: 0,
                immediate: 0,
            })?;
        }
        self.put(Insn::new(
            STX | MODE_ATOMIC | size,
            base,
            operand,
            displacement,
            immediate,
        ))?;
        if atomic == AtomicOperation::CompareAndSwap
            && self.register_assignment == crate::consts::GUEST_REGISTERS
        {
            self.put(Insn {
                opcode: 0xbf,
                registers: answer,
                offset: 0,
                immediate: 0,
            })?;
        }
        Ok(())
    }

    /// Writes a trap the one way eBPF has: a status and an exit.
    ///
    /// There is no trap instruction. A program that has to stop answers
    /// and leaves, so the kind the guard decided on becomes the status the
    /// program answers. The program counter it stood at has nowhere to go and
    /// is dropped, which is a loss outside what the trait expresses.
    pub fn trap(&mut self, kind: u32) -> Result<()> {
        let Ok(kind) = i32::try_from(kind) else {
            bail!(
                InvalidInput,
                "eBPF answers a status in a signed word and is given {kind}"
            )
        };
        self.put(Insn::new(ALU64 | OP_MOV | SOURCE_IMMEDIATE, 0, 0, 0, kind))?;
        self.put(Insn::new(JMP | OP_EXIT, 0, 0, 0, 0))?;
        Ok(())
    }

    /// Writes a return, which eBPF spells as an exit.
    #[inline]
    pub fn returned(&mut self) -> Result<()> {
        let answer = self.register_assignment[0];
        if answer != ::polyasm_format::register::Register::R0 {
            self.put(Insn {
                opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
                registers: answer.number() << 4,
                offset: 0,
                immediate: 0,
            })?;
        }
        self.put(Insn::new(JMP | OP_EXIT, 0, 0, 0, 0))?;
        Ok(())
    }

    /// Writes the instructions one selected step becomes.
    ///
    /// The dispatch a directive stream does above this machine, done here
    /// instead, because a selection is one step rather than one directive: what
    /// kind of step an opcode is is read off `polyasm-format`'s own registry
    /// (its access table, its transfer table and its operand schema), rather
    /// than off a second classification this crate would have to keep in step
    /// with it.
    ///
    /// `distance` is what a transfer reaches, in slots relative to the slot
    /// after it; it is `None` where the step is no transfer.
    ///
    /// # The file is asked here rather than left to the arms below
    ///
    /// [`integral`] stands at the head, the way it stands at the head of
    /// every directive on the other road. Without it what answers for it is
    /// the shape of the arms: a constant arm and a move arm that name their
    /// opcodes one at a time let `FConst64` and `Vmov` fall past and end
    /// them further down for some other reason. That is a cover rather than a
    /// check, since it holds only while those lists carry no row of another
    /// file, and replacing either list with the registry's own answer writes
    /// three float rows and two vector rows as integer instructions, which is
    /// what the census hears.
    ///
    /// The check only narrows. eBPF holds one file, so a row this
    /// target spells names the integer file in every slot and reaches exactly
    /// the arm it reached without this.
    pub fn lower(
        &mut self,
        selected: &Selected,
        distance: Option<i16>,
    ) -> Result<()> {
        let opcode = selected.opcode()?;
        integral(opcode)?;
        let operation = selected.operation;
        let registers = selected.registers;
        let (
            Some(first),
            Some(second),
            Some(third),
            Some(fourth),
            Some(fifth),
            Some(sixth),
        ) = (
            registers.first(),
            registers.get(1),
            registers.get(2),
            registers.get(3),
            registers.get(4),
            registers.get(5),
        )
        else {
            bail!(
                InvalidData,
                "a selection carries fewer registers than a step names"
            )
        };
        if let Some(access) = access(opcode) {
            return match access.direction {
                Direction::Read => {
                    self.load(operation, *first, *second, selected.immediate)
                }
                Direction::Write => {
                    self.store(operation, *first, *second, selected.immediate)
                }
                Direction::ReadModifyWrite => self.atomic(
                    operation,
                    *first,
                    *second,
                    selected.immediate,
                    *third,
                ),
            };
        }
        match opcode {
            Opcode::BrIfXult64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let lhs = self.holds(*first)?;
                let distance = distance.ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidData,
                        "unsigned branch has no destination"
                    )
                })?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: u32::try_from(selected.immediate)
                        .map_err(|_| {
                            ::wasm_direct_core::error::error!(
                                InvalidInput,
                                "unsigned branch immediate exceeds u32"
                            )
                        })?
                        .cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0xad,
                    registers: lhs | (scratch.number() << 4),
                    offset: distance,
                    immediate: 0,
                })?;
                return Ok(());
            }
            Opcode::BrIfXulteq64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let lhs = self.holds(*first)?;
                let distance = distance.ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidData,
                        "unsigned branch has no destination"
                    )
                })?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: u32::try_from(selected.immediate)
                        .map_err(|_| {
                            ::wasm_direct_core::error::error!(
                                InvalidInput,
                                "unsigned branch immediate exceeds u32"
                            )
                        })?
                        .cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0xbd,
                    registers: lhs | (scratch.number() << 4),
                    offset: distance,
                    immediate: 0,
                })?;
                return Ok(());
            }
            Opcode::BrIfXugt64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let lhs = self.holds(*first)?;
                let distance = distance.ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidData,
                        "unsigned branch has no destination"
                    )
                })?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: u32::try_from(selected.immediate)
                        .map_err(|_| {
                            ::wasm_direct_core::error::error!(
                                InvalidInput,
                                "unsigned branch immediate exceeds u32"
                            )
                        })?
                        .cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0x2d,
                    registers: lhs | (scratch.number() << 4),
                    offset: distance,
                    immediate: 0,
                })?;
                return Ok(());
            }
            Opcode::BrIfXugteq64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let lhs = self.holds(*first)?;
                let distance = distance.ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidData,
                        "unsigned branch has no destination"
                    )
                })?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: u32::try_from(selected.immediate)
                        .map_err(|_| {
                            ::wasm_direct_core::error::error!(
                                InvalidInput,
                                "unsigned branch immediate exceeds u32"
                            )
                        })?
                        .cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0x3d,
                    registers: lhs | (scratch.number() << 4),
                    offset: distance,
                    immediate: 0,
                })?;
                return Ok(());
            }
            Opcode::Xadd64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let into = self.holds(*first)?;
                let from = self.holds(*second)?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: selected.auxiliary.cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0xbf,
                    registers: into | (from << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0x0f,
                    registers: into | (scratch.number() << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                return Ok(());
            }
            Opcode::Xsub64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let into = self.holds(*first)?;
                let from = self.holds(*second)?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: selected.auxiliary.cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0xbf,
                    registers: into | (from << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0x1f,
                    registers: into | (scratch.number() << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                return Ok(());
            }
            Opcode::Xacc64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let into = self.holds(*first)?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: selected.auxiliary.cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0x0f,
                    registers: into | (scratch.number() << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                return Ok(());
            }
            Opcode::Xand64U32 => {
                let scratch = self.register_assignment.get(self.registers).copied()
                    .filter(|register| *register < ::polyasm_format::register::Register::R10)
                    .ok_or_else(|| ::wasm_direct_core::error::error!(Unsupported, "unsigned immediate requires one private native register"))?;
                let into = self.holds(*first)?;
                self.put(Insn {
                    opcode: 0x18,
                    registers: scratch.number(),
                    offset: 0,
                    immediate: selected.auxiliary.cast_signed(),
                })?;
                self.put(Insn {
                    opcode: 0x00,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: 0x5f,
                    registers: into | (scratch.number() << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                return Ok(());
            }
            _ => {}
        }
        if branches(opcode) {
            let Some(distance) = distance else {
                bail!(
                    InvalidData,
                    "a branch at pc {} names no step to reach",
                    selected.pc
                )
            };
            self.branch(
                operation,
                *first,
                *second,
                compared(selected, opcode),
                distance,
            )?;
            return Ok(());
        }
        if calls(opcode) {
            return match opcode {
                Opcode::CallIndirect => bail!(
                    Unsupported,
                    "eBPF has no indirect call: a tail call replaces the \
                     caller for good"
                ),
                Opcode::CallIndirectHost => self.host_call(selected.auxiliary),
                _ => {
                    let record = entered(selected)?;
                    bail!(
                        Unsupported,
                        "a direct call at pc {} enters record {record}, and \
                         eBPF spells that as a displacement from this \
                         instruction to the record's first slot; where that \
                         slot lies is a fact about every record and this \
                         selection holds one, so the displacement stays \
                         uncomputed and a zero left in the word is a call to \
                         the instruction after it. The directive road writes \
                         the call and records a relocation naming the \
                         record; this road has nowhere to put one",
                        selected.pc
                    )
                }
            };
        }
        match opcode {
            Opcode::PacketDataLoad8Abs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketDataLoad8Ind => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketDataLoad16BeAbs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketDataLoad16BeInd => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketDataLoad32BeAbs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketDataLoad32BeInd => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketMacLoad8Abs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketMacLoad8Ind => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketMacLoad16BeAbs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketMacLoad16BeInd => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketMacLoad32BeAbs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketMacLoad32BeInd => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketNetworkLoad8Abs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketNetworkLoad8Ind => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketNetworkLoad16BeAbs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketNetworkLoad16BeInd => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketNetworkLoad32BeAbs => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketNetworkLoad32BeInd => {
                bail!(
                    Unsupported,
                    "packet loads require the complete record for register preservation"
                )
            }
            Opcode::PacketDataStart => {
                self.put(Insn {
                    opcode: 0x61,
                    registers: self.holds(*first)?
                        | (self.holds(*second)? << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                Ok(())
            }
            Opcode::PacketDataEnd => {
                self.put(Insn {
                    opcode: 0x61,
                    registers: self.holds(*first)?
                        | (self.holds(*second)? << 4),
                    offset: 4,
                    immediate: 0,
                })?;
                Ok(())
            }
            Opcode::PacketDataRange => {
                bail!(
                    Unsupported,
                    "packet range checks require the complete record to keep the kernel checker's range bounds"
                )
            }
            Opcode::XSpill64 => {
                bail!(
                    Unsupported,
                    "private spills require complete-record storage admission"
                )
            }
            Opcode::XRestore64 => {
                bail!(
                    Unsupported,
                    "private restores require complete-record storage admission"
                )
            }
            Opcode::Bswap16 => {
                let into = self
                    .register_assignment
                    .get(..self.registers)
                    .and_then(|registers| registers.get(usize::from(*first)))
                    .copied()
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "the byte reversal destination has no native register"
                        )
                    })?;
                let from = self
                    .register_assignment
                    .get(..self.registers)
                    .and_then(|registers| registers.get(usize::from(*second)))
                    .copied()
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "the byte reversal source has no native register"
                        )
                    })?;
                self.put(Insn {
                    opcode: 0xbf,
                    registers: into.number() | (from.number() << 4),
                    offset: 0,
                    immediate: 0,
                })?;
                self.put(Insn {
                    opcode: [
                        0xd4 | (u8::from(crate::consts::LITTLE_ENDIAN_TARGET)
                            << 3),
                        0xd7,
                    ][usize::from(self.options.byte_swap)],
                    registers: into.number(),
                    offset: 0,
                    immediate: 16,
                })?;
                Ok(())
            }
            Opcode::Nop => Ok(()),
            Opcode::Jump => {
                let Some(distance) = distance else {
                    bail!(
                        InvalidData,
                        "a jump at pc {} names no step to reach",
                        selected.pc
                    )
                };
                self.jump(distance)?;
                Ok(())
            }
            Opcode::Ret => self.returned(),
            Opcode::Trap => self.trap(ERROR_STATUS),
            Opcode::XmovFp => self.frame_pointer(*first),
            _ if moves(opcode) => self.moved(*first, *second),
            Opcode::PushFrame
            | Opcode::PushFrameSave
            | Opcode::StackAlloc32 => self.frame_open(framed(selected, opcode)),
            Opcode::PopFrame
            | Opcode::PopFrameRestore
            | Opcode::StackFree32 => self.frame_close(framed(selected, opcode)),
            _ if places_constant(opcode) => {
                self.constant(*first, constant_of(selected, opcode)?)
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
            | Opcode::Bswap32
            | Opcode::Bswap64 => self.unary(operation, *first, *second),
            _ if matches!(opcode.operand_layout(), OperandLayout::Atomic) => {
                self.atomic(
                    operation,
                    *first,
                    *second,
                    selected.immediate,
                    *third,
                )
            }
            _ => match opcode.operand_layout() {
                OperandLayout::PackedRegisters
                | OperandLayout::ThreeRegisters => {
                    self.binary(operation, *first, *second, *third)
                }
                OperandLayout::PackedU6
                | OperandLayout::TwoRegistersI8
                | OperandLayout::TwoRegistersU8
                | OperandLayout::TwoRegistersU32 => self.binary_constant(
                    operation,
                    *first,
                    *second,
                    folded(selected, opcode)?,
                ),
                OperandLayout::SelectRegisters
                | OperandLayout::AccumulateRegisters
                | OperandLayout::WideMultiply => match opcode {
                    Opcode::XSelect32 | Opcode::XSelect64 => self
                        .selected(operation, *first, *second, *third, *fourth),
                    Opcode::Xmadd32 | Opcode::Xmadd64 => self.multiply_add(
                        operation, *first, *second, *third, *fourth,
                    ),
                    Opcode::Xwidemul64S | Opcode::Xwidemul64U => self
                        .multiply_wide(
                            operation, *first, *second, *third, *fourth,
                        ),
                    _ => bail!(
                        Unsupported,
                        "{opcode:?} names four registers and is none of the \
                         four-register steps eBPF spells"
                    ),
                },
                OperandLayout::SixRegisters => self.add_wide(
                    operation,
                    [*first, *second, *third, *fourth, *fifth, *sixth],
                ),
                OperandLayout::EpipeRunHost => {
                    bail!(Unsupported, "eBPF has no ePipe host-run instruction")
                }
                OperandLayout::RuntimeWorkRead => bail!(
                    Unsupported,
                    "eBPF has no runtime work-read instruction"
                ),
                OperandLayout::RuntimeWorkAbort => bail!(
                    Unsupported,
                    "eBPF has no runtime work-abort instruction"
                ),
                OperandLayout::RuntimeWorkWake => bail!(
                    Unsupported,
                    "eBPF has no targeted runtime work-wake instruction"
                ),
                OperandLayout::RuntimeWorkWakeCurrent => bail!(
                    Unsupported,
                    "eBPF has no current runtime work-wake instruction"
                ),
                layout => bail!(
                    Unsupported,
                    "{opcode:?} carries a {layout:?} operand, which this \
                     machine leaves unspelled"
                ),
            },
        }
    }
}

/// Answers which slot one selected step's instructions begin at.
///
/// Counted by running the same lowering the emitting walk runs, over the
/// steps before it and into nothing, which is what lets a transfer be
/// resolved without a map buffer beside the emits: the count is the one
/// statement of what a step costs.
pub fn slot_of(
    options: &BpfMachineOptions,
    registers: usize,
    emits: &[Selected],
    upto: usize,
) -> Result<u32> {
    let Some(before) = emits.get(..upto) else {
        bail!(
            InvalidData,
            "a transfer reaches step {upto}, and the selection holds {}",
            emits.len()
        )
    };
    let mut counting = Assembler::new(options, registers, Counted, 0);
    for emit in before {
        match emit.opcode()?.operand_layout() {
            OperandLayout::PacketAbsolute | OperandLayout::PacketIndirect => {
                counting.written =
                    counting.written.checked_add(19).ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "packet instruction count overflow"
                        )
                    })?;
            }
            OperandLayout::IntegerSpill | OperandLayout::IntegerRestore => {
                counting.written =
                    counting.written.checked_add(1).ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "private storage instruction count overflow"
                        )
                    })?;
            }
            OperandLayout::PacketRange => {
                let slots = u32::try_from(crate::consts::RANGE_SLOTS).map_err(
                    |_| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "packet range instruction count exceeds u32"
                        )
                    },
                )?;
                counting.written =
                    counting.written.checked_add(slots).ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "packet range instruction count overflow"
                        )
                    })?;
            }
            _ => counting.lower(emit, Some(0))?,
        }
    }
    Ok(counting.written())
}

/// Answers how far one transfer reaches, in instruction slots.
///
/// Measured from the slot after the transfer to the slot the step it names
/// begins at, which is the displacement eBPF spells.
pub fn distance(
    options: &BpfMachineOptions,
    registers: usize,
    emits: &[Selected],
    from: usize,
    target: u32,
) -> Result<i16> {
    let here = slot_of(options, registers, emits, from)?;
    let there = slot_of(options, registers, emits, target.to_usize())?;
    let branch_slots = match emits
        .get(from)
        .ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "branch source exceeds the record"
            )
        })?
        .opcode()?
    {
        Opcode::BrIfXult64U32
        | Opcode::BrIfXulteq64U32
        | Opcode::BrIfXugt64U32
        | Opcode::BrIfXugteq64U32 => 3,
        _ => 1,
    };
    let reach = i64::from(there)
        .saturating_sub(i64::from(here))
        .saturating_sub(branch_slots);
    let Ok(distance) = i16::try_from(reach) else {
        bail!(
            InvalidData,
            "a transfer reaches further than eBPF's signed halfword \
             displacement spells"
        )
    };
    Ok(distance)
}

pub(crate) fn polyasm_slot_of(
    options: &BpfMachineOptions,
    registers: usize,
    emits: &[Selected],
    upto: usize,
) -> Result<u32> {
    let Some(before) = emits.get(..upto) else {
        bail!(
            InvalidData,
            "a transfer reaches step {upto}, and the selection holds {}",
            emits.len()
        )
    };
    let mut counting = Assembler::new(options, registers, Counted, 0);
    counting.register_assignment = crate::consts::GUEST_REGISTERS;
    for emit in before {
        match emit.opcode()?.operand_layout() {
            OperandLayout::PacketAbsolute | OperandLayout::PacketIndirect => {
                counting.written =
                    counting.written.checked_add(19).ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "packet instruction count overflow"
                        )
                    })?;
            }
            OperandLayout::IntegerSpill | OperandLayout::IntegerRestore => {
                counting.written =
                    counting.written.checked_add(1).ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "private storage instruction count overflow"
                        )
                    })?;
            }
            OperandLayout::PacketRange => {
                let slots = u32::try_from(crate::consts::RANGE_SLOTS).map_err(
                    |_| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "packet range instruction count exceeds u32"
                        )
                    },
                )?;
                counting.written =
                    counting.written.checked_add(slots).ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            OutOfMemory,
                            "packet range instruction count overflow"
                        )
                    })?;
            }
            _ => counting.lower(emit, Some(0))?,
        }
    }
    Ok(counting.written())
}

pub(crate) fn polyasm_distance(
    options: &BpfMachineOptions,
    registers: usize,
    emits: &[Selected],
    from: usize,
    target: u32,
) -> Result<i16> {
    let here = polyasm_slot_of(options, registers, emits, from)?;
    let there = polyasm_slot_of(options, registers, emits, target.to_usize())?;
    let branch_slots = match emits
        .get(from)
        .ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "branch source exceeds the record"
            )
        })?
        .opcode()?
    {
        Opcode::BrIfXult64U32
        | Opcode::BrIfXulteq64U32
        | Opcode::BrIfXugt64U32
        | Opcode::BrIfXugteq64U32 => 3,
        _ => 1,
    };
    let reach = i64::from(there)
        .saturating_sub(i64::from(here))
        .saturating_sub(branch_slots);
    let Ok(distance) = i16::try_from(reach) else {
        bail!(
            InvalidData,
            "a transfer reaches further than eBPF's signed halfword \
             displacement spells"
        )
    };
    Ok(distance)
}
