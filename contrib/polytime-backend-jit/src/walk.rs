//! What one record's surviving steps are directed as.
//!
//! This is the whole of what a hardware-neutral backend does with a body: it
//! reads the steps [`crate::analysis`] left, asks the check what each site
//! does, and issues one directive per step. The machine spells every
//! instruction.
//!
//! Counting and directing are the same walk. [`Counting`] is a machine that
//! writes nothing and adds one, so what [`crate::JitBackend::extent`] answers
//! is what [`crate::JitBackend::reach`] will do, with no guess kept in
//! step with it by hand.

extern crate alloc;

use alloc::vec::Vec;

use crate::analysis::{
    Bodies, passes,
    steps::{self, Body, Step, Window},
};
use ::polyasm_format::width::Width;
use ::polyasm_format::{
    access::{AddressFamily, Direction, RunExtent, Span},
    bank::{Bank, Banks, SCHEMA_SLOTS},
    compose::{self, Fused},
    executable::{Opcode, OperandLayout, REGISTER_SET_WIDTH, STACK_POINTER},
    fault::Fault,
    frame::{self, Frame},
    immediate::{self, Immediate},
    ir::{Attributes, Program},
    place::Placement,
    register::Register,
    saved,
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::Environment,
    machine::{
        Called, Emitter, Forwarded, Forwarding, Labeled, Machine, Promoted,
        Residence, Seat, Standing, Trapped,
    },
    placement::{Demands, Needs, Placed},
    plugin::{
        Admitting, Counted, Guard, Stop, Stopped, Stretch, Touched, admitted,
    },
    portable::site::Site,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
};

use crate::consts::walk::{EVERY_REGISTER, LIVENESS_ROUNDS};
/// The rows this walk directs that no step of a body spells.
///
/// Five, and they are the whole of what [`direct`] hands a machine beyond
/// the body's own steps: a constant it materialised, the two halves of a
/// frame it folded, and the comparison and the transfer a jump table
/// becomes. Re-exported here for a caller to read, because the choice is
/// this walk's and the module that owns a subject is where its constant is
/// read from.
pub use crate::consts::{
    FRAME_CLOSED, FRAME_OPENED, MATERIALISED_CONSTANT, TABLE_ARM_COMPARE,
    TABLE_DEFAULT,
};
use crate::{
    consts::{
        ARGUMENT_WINDOW, NO_FRAME_BYTES, RESIDENT_BANK, SAVES_NOTHING,
        VECTOR_OPERANDS,
    },
    rows::{self, Issue, counted_rows},
};

/// What one surviving step is directed as.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// A complete integer value is copied into invocation-private storage.
    IntegerSpill,
    /// A complete integer value is copied out of invocation-private storage.
    IntegerRestore,
    /// Nothing: the step is folded into the one beside it.
    Folded,
    /// The frame opens by this many bytes, preserving this register set.
    ///
    /// The second field is a bit set over PolyASM's callee-saved bank, bit `n`
    /// naming guest register `16 + n`. It is carried to the machine as the
    /// word: preserving a register means storing it in the frame, the machine
    /// alone knows where its frame is, and expanding it here would write
    /// registers the step leaves unnamed.
    FrameOpen(Framed),
    /// The frame closes by this many bytes, restoring this register set.
    FrameClose(Framed),
    /// The frame pointer goes into a register.
    FramePointer,
    /// The return address goes into a register.
    ///
    /// [`Shape::FramePointer`]'s twin. Both rows name **one** register and read
    /// a place the guest leaves unwritten (the frame pointer in one and the
    /// link register in the other), which is why
    /// [`::polyasm_format::place::moves`] excludes them both by name and admits
    /// exactly the three that carry one of the guest's own registers into
    /// another of the same file.
    ///
    /// Held as a move, the second slot of a one-register row decoded as zero
    /// and every reading of the shape read it. [`traffic`] survived it by
    /// accident: it asks [`::polyasm_format::bank::banks`] which slots hold a
    /// register at all and the unnamed slot answers none, so the read set came
    /// out empty. [`known`] asks nothing of the kind — it indexes the register
    /// array straight — so the shape answered that this row *carries* whatever
    /// register zero was holding. Where that was a stack offset, the walk
    /// believed the return address was one and would fold an addressing mode
    /// against it.
    ReturnAddress,
    /// A constant goes into a register.
    Constant,
    /// A register goes into another of the same file.
    ///
    /// [`::polyasm_format::place::moves`]'s three rows and no list here. The
    /// set this named by hand was neither a subset nor a superset of that one:
    /// it left `Fmov` out and took `XmovLr` in.
    Move,
    /// One of two registers goes into a third, chosen by a fourth.
    ///
    /// One directive in place of an expansion into a branch, because a branch
    /// needs a name for the join and [`Emitter::emit_label`] names a directed
    /// step: a point inside the run of instructions one step becomes stays
    /// unnamed. A machine without a conditional move stops it, which is the
    /// honest answer where the alternative is a transfer that is wrong about
    /// what the machine holds.
    Select,
    /// One operand answers another register.
    Unary,
    /// Two operands answer a register.
    Binary,
    /// One operand and a constant answer a register, folded into one step.
    BinaryConstant,
    /// A constant is added into the very cell it is read out of, as one row.
    ///
    /// [`Self::BinaryConstant`] where the register the step writes is the
    /// register it reads. The two are the same work, and they are separate
    /// shapes because the row handed over is a different one: the folded row
    /// names two registers and this names one, so a machine reading the second
    /// slot of the narrow row would be reading a slot the row leaves out.
    ///
    /// What it buys is at the machine. A guest cell that holds zero seats is
    /// memory, and a machine spelling the wide row against memory walks the
    /// cell out into a register, works on it and puts it straight back: a load,
    /// the work and a store, where the arithmetic against memory this row names
    /// is one instruction.
    ///
    /// The opcode is carried rather than derived at the emission, because
    /// which narrow row answers a wide one is
    /// [`::polyasm_format::compose::accumulate_form`]'s statement and asking
    /// it twice would let the shape and the row disagree.
    Accumulate(Opcode),
    /// The constant is placed and then two operands answer a register.
    ///
    /// This is what a machine that folds zero immediates gets. The constant
    /// goes into the register the step writes, which is the one a walk touches
    /// without a liveness of its own, so a step that reads the register it
    /// writes takes another shape.
    BinaryMaterialised(Opcode),
    /// Packet storage is observed with its distinct context and exit effects.
    Packet(::polyasm_format::packet::Effects),
    /// The linear memory is read.
    Load,
    /// The linear memory is written.
    Store,
    /// A counted run of the linear memory is moved, filled or compared.
    ///
    /// Named apart from [`Self::Load`] and [`Self::Store`] because the
    /// registry's memory column states an overlap promise for these rows that
    /// no single access carries, and because their length is a register rather
    /// than a width the row spells. Which of the four a step is stays the
    /// row's own answer: the shape says only that the step moves a run, and
    /// the row it is directed as says the rest.
    MemoryRun,
    /// The next fetch is named unconditionally.
    Jump,
    /// An index names which of a table's arms the next fetch is.
    ///
    /// The number is how many arms the table carries, which is also how many
    /// directives the table becomes: one equality branch per arm but the
    /// last, and an unconditional transfer to that last arm. The last arm is
    /// the default because that is what the format says an index outside the
    /// table reaches, so the arm that ends the chain takes an unconditional
    /// transfer.
    Table(u32),
    /// Two operands answer a product, and a third is added to it.
    ///
    /// The two opcodes are the register-operand multiply and add this widens
    /// into, because every machine answers that pair: what a walk hands over is
    /// the pair, and a machine that has a single instruction for both is free
    /// to fold them back.
    MultiplyAdd(Fused),
    /// Two operands answer a product, added into the register written.
    ///
    /// What [`Self::MultiplyAdd`] becomes where the step writes the very
    /// register it accumulates. The pair would misfire there: the multiply
    /// lands on the addend before the add reads it, and a walk holds zero spare
    /// guest registers to move the product through. The whole step goes to the
    /// machine as one directive, which answers it out of a register it reserved
    /// for itself.
    MultiplyAccumulate,
    /// Two operands answer a product that fills two registers.
    ///
    /// One directive in place of a multiply beside a high multiply, because the
    /// two halves are one instruction's answer wherever the silicon has one and
    /// the pair would compute the product twice.
    MultiplyWide,
    /// Two operands twice as wide as a register answer a third.
    ///
    /// One directive in place of a sum beside a carry step, because the carry
    /// out of the low half is a flag on most silicon and a register on the
    /// rest, and a walk spelling the pair would name a place to keep it that
    /// every format field leaves out. It is the shape [`Self::MultiplyWide`]
    /// is, read from the other end: there the answer fills two registers, here
    /// both operands do as well.
    AddWide,
    /// Every write before this one is finished before any write after it.
    ///
    /// Named apart from [`Self::Atomic`] because it is the one atomic step
    /// that reaches no memory: it carries no base, no displacement and no
    /// operand, so the three registers the directive takes are all zero and
    /// none of them is read.
    Fence,
    /// One indivisible access of the guest's memory.
    ///
    /// The address is a base register and a signed displacement, and both
    /// halves go to the machine, so a machine that leaves such a step unspelled
    /// stops it for its own reach, apart from the directive's.
    Atomic,
    /// Two whole vectors answer a third.
    ///
    /// Read off the registry: a step whose three named slots are all the vector
    /// file is a vector step whatever it computes, and which of them a machine
    /// has an instruction for is that machine's answer to give.
    Vector,
    /// Two whole vectors answer a third, lane by lane, as a constant names.
    ///
    /// Apart from [`Self::Vector`] because the constant is what the step does
    /// and vector directives carry zero constants. It is read out of the mask
    /// arena beside the step, the way a jump table's arms are, because a wide
    /// immediate is the one operand a step holds by reference.
    Shuffle,
    /// One lane of a vector register and one register of a scalar file, one
    /// way or the other.
    ///
    /// Apart from [`Self::Vector`] for the reason [`Self::Shuffle`] is: the
    /// lane index is half of what the step does and vector directives carry
    /// zero lane indices. Apart from [`Self::Shuffle`] because the index is one
    /// byte of the step's own immediate, apart from a wide constant beside it,
    /// and because the registers span more than one file.
    ///
    /// Which way it goes is the registry's to say. The registry says, slot by
    /// slot, which file each register belongs to, and a machine reads that name
    /// itself.
    Lane,
    /// A comparison names the next fetch.
    Branch,
    /// Another record is entered, after the registers it names are placed.
    ///
    /// The number is how many registers the call carries, which the operand
    /// schema answers: PolyASM's plain `Call` names none because its caller
    /// already placed them, and `Call1` through `Call4` name one to four and
    /// *are* the moves as well as the entry. Directing all five as one shape
    /// that dropped the registers entered every callee with whatever its
    /// argument registers last held.
    Call(usize),
    /// Whatever record a register names is entered.
    CallIndirect,
    /// A generic numeric host operation is entered.
    HostCall,
    /// A host-owned ePipe command is started and its work identifier answers
    /// the first register.
    EpipeRunHost,
    /// The current runtime work identifier answers the named register.
    RuntimeWorkRead,
    /// The runtime work named by the operand is aborted.
    RuntimeWorkAbort,
    /// The runtime work named by the operand is woken.
    RuntimeWorkWake,
    /// The runtime work currently executing is woken.
    RuntimeWorkWakeCurrent,
    /// The body answers its caller.
    Return,
    /// The body stops here.
    Trap,
    /// The check stops this site, so it becomes a stop.
    ///
    /// It carries zero reasons, because the reason has a reader: the guard is
    /// told which of its own questions stopped, through
    /// [`::polytime_core::plugin::Guard::stop`], at the site that stopped. What
    /// the *guest* is shown is a different question with a different
    /// vocabulary, and every one of these sites answers it the same way: this
    /// backend leaves the site unsupported.
    Stopped,
}

impl Shape {
    /// Answers how many directives this shape is.
    ///
    /// Every shape is named, with zero `_` arms. This is the number `extent`
    /// promises and `reach` produces, so a shape that expands into two
    /// directives while a catch-all answered one would make the counter and the
    /// walk disagree, and the disagreement would surface as a buffer one
    /// directive short, in whichever machine happened to be driven first. The
    /// judgement beside this crate holds the two counts equal over every body
    /// of a real guest; this is the same claim made where the compiler holds
    /// it.
    #[inline]
    pub const fn directives(&self) -> u32 {
        match self {
            Self::Folded => 0,
            Self::BinaryMaterialised(_) | Self::MultiplyAdd(_) => 2,
            Self::Table(arms) => *arms,
            Self::Accumulate(_)
            | Self::AddWide
            | Self::Atomic
            | Self::Binary
            | Self::BinaryConstant
            | Self::Branch
            | Self::Call(_)
            | Self::CallIndirect
            | Self::Constant
            | Self::Fence
            | Self::FrameClose(_)
            | Self::FrameOpen(_)
            | Self::FramePointer
            | Self::HostCall
            | Self::EpipeRunHost
            | Self::IntegerSpill
            | Self::IntegerRestore
            | Self::Packet(_)
            | Self::RuntimeWorkRead
            | Self::RuntimeWorkAbort
            | Self::RuntimeWorkWake
            | Self::RuntimeWorkWakeCurrent
            | Self::Jump
            | Self::Lane
            | Self::Load
            | Self::MemoryRun
            | Self::Move
            | Self::MultiplyAccumulate
            | Self::MultiplyWide
            | Self::Stopped
            | Self::ReturnAddress
            | Self::Return
            | Self::Select
            | Self::Shuffle
            | Self::Store
            | Self::Trap
            | Self::Unary
            | Self::Vector => 1,
        }
    }
}

/// How far one frame directive moves the frame, and what it preserves.
///
/// Named fields in place of a pair of `u32`. The extent is a count of bytes and
/// the bank is a bit set over the callee-saved registers, they are the same
/// type, and a site building the pair the other way round would reserve a
/// register mask's worth of frame and promise to preserve a byte count, which
/// is what [`::polyasm_format::saved::extent`] exists to rule out.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Framed {
    /// How many bytes the frame moves by.
    pub bytes: u32,
    /// The callee-saved bank this directive moves between file and frame, as
    /// the frame-save word the row carries it in.
    ///
    /// **The bits are bank-relative, apart from register numbers.** Bit zero
    /// of this word names the bank's first register and bit zero of a
    /// register file word names `R0`; the type is a
    /// [`::polyasm_format::register::RegisterSet`] because the extent beside
    /// it is a `u32` too and a bank written into a byte count would
    /// type-check, and every machine reading a frame row reads this word
    /// bit by bit through [`::polyasm_format::saved::named`], apart from
    /// reading it as a file word.
    ///
    /// **A reader wanting the registers themselves calls [`Framed::banked`],
    /// apart from [`::polyasm_format::register::RegisterSet::word`] on this.**
    /// The two are the same thirty-two bits meaning two different things, and
    /// asking this one which registers it holds would name fifteen wrong ones.
    pub preserved: ::polyasm_format::register::RegisterSet,
}

impl Framed {
    /// Answers which registers of the file this frame directive preserves, and
    /// `None` for a word naming a register outside the preservable bank.
    ///
    /// The one crossing between a bank-relative frame-save word and the
    /// register file, and it is the format's own
    /// [`::polyasm_format::saved::banked`] rather than a walk of this crate's.
    /// A stage that prices a frame, writes its accesses, or asks which
    /// registers the row reads and ends without naming one of them in an
    /// operand asks here.
    #[inline]
    #[must_use]
    pub fn banked(&self) -> Option<::polyasm_format::register::RegisterSet> {
        saved::banked(self.preserved.word())
    }
}

/// Answers whether one step combines its left operand with a constant.
///
/// Four schemas, and the same four [`immediate_of`] reads a constant out of:
/// two registers beside a byte, a signed byte or a word, and the packed form
/// whose third slot is a shift amount in place of a register. Every row of
/// those schemas lands here, and the lane extracts of those schemas are claimed
/// as lanes two arms above this.
const fn combines_constant(opcode: Opcode) -> bool {
    crate::schema::schema(opcode).combines_constant
}

/// Answers the narrow row one step that reads the cell it writes becomes.
///
/// Two questions and both have to answer. The registry says whether a row has
/// a twin that accumulates into its own operand, through
/// [`::polyasm_format::compose::accumulate_form`], and the *step* says whether
/// this occurrence writes the cell it reads. Neither is enough alone: a row
/// with a twin whose two slots name different cells would lose its
/// destination, and a step naming one cell twice at a row with no twin has no
/// narrow row to become.
///
/// The equality is asked of two named registers, apart from two slots. A slot
/// the operand schema leaves unnamed decodes as absent, and absent equals
/// absent, so a comparison of the raw slots would answer *equal* for every row
/// that names neither, which is every row this is asked about before the schema
/// question. Both halves are named here so the order of the two questions keeps
/// the answer right.
fn gathered(step: &Step) -> Option<Opcode> {
    let narrowed = compose::accumulate_form(step.opcode)?;
    let (Some(into), Some(from)) = (step.regs[0], step.regs[1]) else {
        return None;
    };
    (into == from).then_some(narrowed)
}

/// Answers the constant one immediate-carrying step combines.
///
/// Two registry columns, with zero opcode names. The schema leaves the
/// signedness out, and the registry states the signedness in a **column of its
/// own**, beside the schema: [`::polyasm_format::immediate::immediate`] is that
/// column. The two together answer every row.
///
/// * `PackedU6` carries zero immediate fields. Its shift amount is the third
///   six-bit slot of the packed operand word, which the decoder leaves in the
///   third register slot, and reading `immediate` for one of those would turn
///   every shift into a shift by zero. Six rows.
/// * `TwoRegistersU32` decodes into the unsigned word, and whether those
///   thirty-two bits mean a number up to four thousand million or a signed one
///   is the immediate column's answer. Reading the field alone would turn every
///   negative mask into a positive one. Twelve rows, eight of them signed.
/// * Every other schema answers the step's own immediate, which is where the
///   decoder puts an operand whether it is signed or unsigned.
///
/// Six and twelve are eighteen, every row of the two schemas, and the two
/// columns keep answering as rows join the registry.
///
/// **Which** of the three a schema is answering is [`crate::schema::Constant`],
/// placed in the one exhaustive match over the schema column, where a new
/// schema stops the build; a `match` here with a `_` arm would read the
/// immediate field for every unplaced schema, silently.
///
/// Public because this is the one statement of where an arithmetic step's
/// constant lives, and it is read twice: once here, on the way to a machine,
/// and once by `polytime-backend-interpret`, on the way to being performed, so
/// the two readers agree at every shape.
pub fn immediate_of(step: &Step) -> i64 {
    match crate::schema::schema(step.opcode).constant {
        crate::schema::Constant::Immediate => step.immediate,
        crate::schema::Constant::Packed => step.aux.to_i64(),
        crate::schema::Constant::Auxiliary => {
            match immediate::immediate(step.opcode) {
                Some(Immediate::Signed) => step.aux.to_signed().to_i64(),
                Some(Immediate::Unsigned) | None => step.aux.to_i64(),
            }
        }
    }
}

/// Answers the value one constant-placing step names, where this reads it.
///
/// [`::polyasm_format::place::placement`] says **where** the value is written
/// down, and this reads the field it names. Three places and three readings:
/// a value carried in the opcode is the number the registry states, a value a
/// relocation resolved is in the field a branch would spend on a landing, and
/// everything else is in the row's own immediate at the width its schema
/// declares.
///
/// This named `Xzero` and `Xone` and reported the registry as having no
/// column that answers them. It has one. It also had one for `Xpcadd`, whose
/// value is an address a relocation resolved and which this was reading out
/// of the immediate field — the exact mistake that column exists to stop.
///
/// The absence is the vector constant. Its value is a hundred and twenty-eight
/// bits and lives in the mask arena rather than in the step, so there is no
/// number to answer with here; a zero would say the guest named one.
fn constant_of(step: &Step) -> Option<u64> {
    match ::polyasm_format::place::placement(step.opcode)? {
        Placement::Opcode(value) => u64::try_from(value).ok(),
        Placement::Relocation => Some(u64::from(step.address)),
        Placement::Immediate => match step.opcode.operand_layout() {
            OperandLayout::RegisterU32 | OperandLayout::AccumulateU32 => {
                Some(u64::from(step.aux))
            }
            OperandLayout::RegisterI8
            | OperandLayout::RegisterI16
            | OperandLayout::RegisterI32
            | OperandLayout::RegisterI64
            | OperandLayout::RegisterF64 => Some(step.immediate.to_unsigned()),
            OperandLayout::RegisterU128
            | OperandLayout::None
            | OperandLayout::Site
            | OperandLayout::Target
            | OperandLayout::Record
            | OperandLayout::OneRegisterRecord
            | OperandLayout::TwoRegistersRecord
            | OperandLayout::ThreeRegistersRecord
            | OperandLayout::FourRegistersRecord
            | OperandLayout::Register
            | OperandLayout::RegisterTarget
            | OperandLayout::RegisterDisplacement
            | OperandLayout::RegisterRelocation
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target
            | OperandLayout::SteppedTarget
            | OperandLayout::JumpTable
            | OperandLayout::TwoRegisters
            | OperandLayout::PackedRegisters
            | OperandLayout::PackedU6
            | OperandLayout::TwoRegistersU8
            | OperandLayout::TwoRegistersI8
            | OperandLayout::TwoRegistersU32
            | OperandLayout::RegisterIndirect
            | OperandLayout::SelectRegisters
            | OperandLayout::AccumulateRegisters
            | OperandLayout::WideMultiply
            | OperandLayout::CountedCopy
            | OperandLayout::CountedFill
            | OperandLayout::CountedCompare
            | OperandLayout::AddressOffsetLoad
            | OperandLayout::AddressOffsetStore
            | OperandLayout::AddressGuardedLoad
            | OperandLayout::AddressGuardedStore
            | OperandLayout::AddressIndexedLoad
            | OperandLayout::AddressIndexedStore
            | OperandLayout::U32
            | OperandLayout::TwoU16
            | OperandLayout::SyscallId
            | OperandLayout::EpipeRunHost
            | OperandLayout::PacketAbsolute
            | OperandLayout::PacketIndirect
            | OperandLayout::IntegerSpill
            | OperandLayout::IntegerRestore
            | OperandLayout::PacketRange
            | OperandLayout::PacketBoundary
            | OperandLayout::RuntimeWorkRead
            | OperandLayout::RuntimeWorkAbort
            | OperandLayout::RuntimeWorkWake
            | OperandLayout::RuntimeWorkWakeCurrent
            | OperandLayout::ThreeRegisters
            | OperandLayout::ThreeRegistersU8
            | OperandLayout::ThreeRegistersU128
            | OperandLayout::SixRegisters
            | OperandLayout::AtomicLoad
            | OperandLayout::AtomicStore
            | OperandLayout::Atomic => None,
        },
    }
}

/// Answers whether one step reads one register and writes another.
///
/// The schema alone. Two register slots and zero immediates **is**
/// one-register-in-one-register-out, whatever the row computes with them: a
/// count of set bits, a byte order reversal, a float root and a bitcast are one
/// shape and four operations, and which of them a machine has an instruction
/// for is that machine's answer.
///
/// Every row of the `TwoRegisters` schema reaches here or a move above it:
/// `Vmov` is claimed as a move a few arms above, and `Xbmask32`, `Xbmask64`,
/// `VectorBitmask8X256` and `VectorBitmask8X512` reach this shape with the rest
/// of their family, so the schema answers for the whole family at once.
const fn writes_first(opcode: Opcode) -> bool {
    crate::schema::schema(opcode).unary
}

/// Answers whether one step carries one lane between a vector register and a
/// scalar file.
///
/// Read off the registry's own lane declaration. That declaration is the one
/// place a lane's count and width are stated, so a row that joins it is
/// directed here in full, and a row that leaves it is directed elsewhere for
/// the same reason.
///
/// A row that indexes a lane and one that indexes none are told apart by this
/// alone: `VInsertX8` and `VInsertX64` share an operand schema and a bank list,
/// and the one difference between them is the geometry this reads.
fn lane_indexing(opcode: Opcode) -> bool {
    ::polyasm_format::packed::packed(opcode).is_some()
}

/// Answers whether one step reads two whole vectors and writes a third.
///
/// The registry answers it. A step that writes the vector file out of a
/// vector is one of these, so `polyasm-format` keeps the one table.
///
/// The third slot's file stays out of this question by design. A packed shift
/// takes its amount from the integer file and is a vector step all the same,
/// and which file each slot names is read off the opcode by whatever answers
/// it: the tag says the bank, so a machine reads the count out of the bank the
/// registry names. This host's narrowest packed shift moves sixteen-bit lanes,
/// so the machine spells an eight-bit lane shift as that shift and the mask
/// that clears exactly the bits it carries into each neighbour.
///
/// The schema is asked as well as the files. This shape hands a machine three
/// registers alone, and a byte shuffle names three vectors *and* a
/// sixteen-byte mask, a value outside this directive's fields; that one is
/// [`Shape::Shuffle`], and it is told apart by its operand schema.
fn vectorial(opcode: Opcode) -> bool {
    let banks = opcode.banks();
    crate::schema::schema(opcode).three_registers
        && banks.named() == VECTOR_OPERANDS
        && banks
            .slots()
            .iter()
            .take(VECTOR_OPERANDS - 1)
            .all(|slot| matches!(slot, Some(Bank::Vector)))
}

/// Answers whether one step reads two registers and writes a third.
///
/// This is a decision about the *shape* of a step, apart from whether a machine
/// has an instruction for it. A backend is hardware-neutral, so a multiply, a
/// divide, a rotation and a float sum are directed here exactly as an add is,
/// and a machine that leaves one unspelled stops it by name. Leaving them out
/// of this list would be a backend deciding what silicon does, which belongs to
/// the machine.
///
/// Two schemas and one fault. The schemas are the two three-register forms, and
/// the fault is the one thing about a row the shape leaves unsaid:
/// `Xadd32UoverflowTrap` carries the schema, the banks, the immediate column
/// and the access column of `Xadd32` exactly, and differs in stopping on a
/// carry out of the top bit alone. A plain binary shape would drop that stop,
/// so it is asked of [`::polyasm_format::fault::fault`] and named as the kind
/// it is.
///
/// `Overflow` alone is turned away. The eight divides fault too, with `Zero`,
/// and they stay: a divide that stops on a zero divisor is what every target's
/// own divide instruction does, while an overflow-trapping add is a plain add
/// with a check written around it. The kinds are three because that is exactly
/// the difference a reader acts on.
const fn combines(opcode: Opcode) -> bool {
    crate::schema::schema(opcode).combines
        && !matches!(
            ::polyasm_format::fault::fault(opcode),
            Some(Fault::Overflow)
        )
}

/// Answers whether one step places a constant in a register.
///
/// `Xpcadd` is one of these, apart from a transfer. What it names is an address
/// in the linked image (a record's entry or a datum, and which of the two is
/// the reader's question), so the number is written down by the time a walk
/// sees it. Directing it as anything else would make a walk resolve a resolved
/// relocation.
///
/// The registry's own answer, which is nine names plus `Vconst128`, which
/// places a constant like the rest, so it reaches this shape with them.
const fn constant(opcode: Opcode) -> bool {
    ::polyasm_format::place::places_constant(opcode)
        || matches!(opcode.operand_layout(), OperandLayout::RegisterRelocation)
}

/// Answers what every surviving step of one body is directed as.
///
/// Two frame steps beside one another are one directive: a push and the
/// reservation after it open the frame once, and a release and the pop after
/// it close it once. Folding them here is what keeps a machine from having to
/// guess whether a push it is given will be followed by a reservation.
///
/// It names zero [`JitOptions`]. What a step is directed as is the step's, the
/// check's and the machine's answer; the one thing a policy decides here is the
/// code a stopped site is closed with, and that is read where the stop is
/// issued. Every parameter this takes is one the function reads.
pub fn plan<G>(named: Planning<'_, '_, G>) -> Result<()>
where
    G: Guard + ?Sized,
{
    let Planning {
        bodies,
        body,
        plugin,
        capabilities,
        plan,
        ending,
    } = named;
    plan.clear();
    let Some(window) = bodies.steps().get(Bodies::range(body)) else {
        bail!(InvalidData, "a body names steps outside the arena")
    };
    let mut live: Vec<u32> = Vec::with_capacity(window.len());
    for (offset, _) in window.iter().enumerate().filter(|(_, step)| step.live) {
        let Some(index) = u32::try_from_usize(offset)
            .and_then(|at| body.first.checked_add(at))
        else {
            bail!(InvalidData, "a body reaches past the step numbering")
        };
        live.push(index);
    }
    for (position, index) in live.iter().enumerate() {
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a live step names nothing in the arena")
        };
        let next = live
            .get(position + 1)
            .and_then(|index| bodies.steps().get(index.to_usize()));
        let previous = position
            .checked_sub(1)
            .and_then(|at| live.get(at))
            .and_then(|index| bodies.steps().get(index.to_usize()));
        let shape = shape_of::<G>(&Shaping {
            step,
            beside: Neighbours { previous, next },
            plugin,
            capabilities,
            record: body.record,
        })?;
        plan.push((*index, shape));
    }
    self::spread_again(Spreading {
        bodies,
        plan,
        ending,
    })?;
    Ok(())
}

/// The plan [`spread_again`] reads and rewrites.
struct Spreading<'a, 'p> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The planned steps of one body, which this rewrites in place.
    plan: &'p mut Vec<(u32, Shape)>,
    /// Whether the row that ends the body is read as a reader of the cell.
    ///
    /// Off, a scan that reaches the end of the body stops there and the
    /// narrow row stands. On, it is spread like any other hand-over, which is
    /// what this walk did before the two questions were separated.
    ending: bool,
}

/// Puts back the wide row wherever the narrow one would cost a reload.
///
/// **The measurement that made this necessary.** Directing a step that reads
/// the cell it writes as the narrow row took 4,160 instructions out of one
/// lowered image and made five of eight cases *slower* — `epipe-stage-1` and
/// `malloc-4-kib-uninit-1000-x` by 2.04%, `malloc-64-uninit-1000-x` by 1.30%,
/// two more by 0.56% and 0.75%, over three alternating rounds against a `noop`
/// control that moved 0.12%. The same image carried **663 more reads of the
/// register file** than the one that folded nothing.
///
/// That number is the whole of the reason. The wide row walks the cell out
/// into a host register, works on it there, and puts it back; the register is
/// left holding the value, and [`forwarding`] hands the next reader a
/// permission to read it there instead of out of the file. The narrow row
/// spells the work against memory and chooses **no host register at all**, so
/// there is nothing for a permission to name and the next reader loads the
/// cell back. One instruction saved, one load bought.
///
/// So the fold is right exactly where every later step leaves the cell unread
/// until something writes it, and this is that question asked of the plan. It
/// is asked here, apart from [`shape_of`], because it is a question about the
/// rest of the body, and a shape is chosen from one step and its neighbours.
///
/// The run stops at the first position that writes the cell, because past that
/// the value a later reader wants is the new one and the permission this
/// protects ends there. It stops at a position that hands the file over for
/// [`hands_over`]'s reason, and treats that as a read: what a callee does with
/// the file is the callee's.
fn spread_again(named: Spreading<'_, '_>) -> Result<()> {
    let Spreading {
        bodies,
        plan,
        ending,
    } = named;
    let mut spread: Vec<usize> = Vec::new();
    for position in 0..plan.len() {
        let Some((index, Shape::Accumulate(_))) = plan.get(position) else {
            continue;
        };
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(cell) = passes::writes_cell(step) else {
            continue;
        };
        let Some(after) = position.checked_add(1) else {
            continue;
        };
        for later in after..plan.len() {
            let Some((index, shape)) = plan.get(later) else {
                bail!(InvalidData, "a planned position holds no step")
            };
            if !ending && self::ends_a_body(shape) {
                break;
            }
            if self::hands_over(shape) {
                spread.push(position);
                break;
            }
            let Some(step) = bodies.steps().get(index.to_usize()) else {
                bail!(InvalidData, "a planned step names nothing in the arena")
            };
            if passes::reads_cell(step, cell) {
                spread.push(position);
                break;
            }
            if passes::writes_cell(step) == Some(cell) {
                break;
            }
        }
    }
    for position in spread {
        let Some(slot) = plan.get_mut(position) else {
            bail!(InvalidData, "a planned position holds no step")
        };
        slot.1 = Shape::BinaryConstant;
    }
    Ok(())
}

/// Everything [`plan`] reads, and the plan it fills.
///
/// One named field per thing the walk is handed, so the plan and the
/// capabilities each arrive at their own name.
pub struct Planning<'a, 'p, G>
where
    G: Guard + ?Sized,
{
    /// Every body of the program, and the arenas they name.
    pub bodies: &'a Bodies,
    /// The body whose surviving steps are being planned.
    pub body: &'a Body,
    /// What decides which of those steps are lowered.
    pub plugin: &'a G,
    /// What the machine taking this body states it spells.
    pub capabilities: &'a Capabilities,
    /// Where the planned steps are written, one entry per survivor.
    pub plan: &'p mut Vec<(u32, Shape)>,
    /// Whether the row that ends the body is read as a reader of a folded
    /// cell.
    ///
    /// On, this walk spreads a folded row wherever the scan for the next
    /// reader reaches a return, a trap or a stop. Off, such a scan stops
    /// without spreading, and the narrow row stands in every body that
    /// ends without handing the file to instructions outside this emitter.
    pub ending: bool,
}

/// Everything [`shape_of`] reads about one step.
///
/// The record is the *last* field and the step the first, because both halves
/// of a stop are numbers: a call spelling them the other way round named
/// the wrong body at the wrong counter and type-checked. Named fields are what
/// closes that, here as [`::polytime_core::plugin::Site`] closes it one call
/// further down.
struct Shaping<'a, G>
where
    G: Guard + ?Sized,
{
    /// The step being directed.
    step: &'a Step,
    /// The live steps either side of it in the same body.
    beside: Neighbours<'a>,
    /// What decides whether this step is lowered.
    plugin: &'a G,
    /// What the machine taking this body states it spells.
    capabilities: &'a Capabilities,
    /// The record the step belongs to, for a stop to name its site.
    record: u32,
}

/// Answers which way one step moves the frame, by how much, and what bank it
/// preserves; nothing for a step that moves no frame.
///
/// One reading for both roads that need it. The compiler's own direction
/// walks it through [`shape_of`] below, and the interpreter beside this crate
/// walks it to run the two rows nothing ran; before this they were two
/// readings, and one of them ran the rows and the other stopped them.
///
/// Which rows pack a bank into their word is the operand schema's own answer:
/// `TwoU16` is a word read as two halves and `U32` is a whole extent, and the
/// registry declares which each frame row carries. A row that halves arrives
/// already halved, the extent in the immediate and the bank in `aux`; every
/// other frame row carries an extent alone where its schema says and preserves
/// nothing.
pub fn framed(step: &Step) -> Result<Option<Moves>> {
    let Some(direction) = frame::frame(step.opcode) else {
        return Ok(None);
    };
    if !crate::schema::schema(step.opcode).halved_word {
        return Ok(Some(Moves {
            direction,
            framed: Framed {
                bytes: step.aux,
                preserved: SAVES_NOTHING,
            },
        }));
    }
    let Ok(bytes) = u32::try_from(step.immediate) else {
        bail!(
            InvalidData,
            "{:?} names a frame extent of {}, which is no count of bytes",
            step.opcode,
            step.immediate
        )
    };
    if saved::banked(step.aux).is_none() {
        bail!(
            InvalidData,
            "{:?} promises to preserve {:#x}, which names a register no body \
             may keep a value in across a call",
            step.opcode,
            step.aux
        )
    }
    Ok(Some(Moves {
        direction,
        framed: Framed {
            bytes,
            preserved: ::polyasm_format::register::RegisterSet::from_word(
                step.aux,
            ),
        },
    }))
}

/// Which way one frame row moves the frame, and by how much.
///
/// Three named values. The direction is its own type, `Frame`; the extent and
/// the bank are both `u32`, so each carries its name. The interpreter beside
/// this crate reads the same answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Moves {
    /// Whether the frame is reserved or released.
    pub direction: Frame,
    /// How far it moves and what it preserves.
    pub framed: Framed,
}

/// The two live steps standing either side of the one being shaped.
///
/// A pair with names because the two are the same type, and a function taking
/// them one after the other accepts them in the wrong order without a word.
/// Nothing about `Option<&Step>` says which end of a body it came from, so
/// the only thing between "the step before" and "the step after" was the
/// order somebody typed them in — and every folding decision below reads one
/// against the other, so a swap turns each of those decisions around and
/// compiles.
#[derive(Copy, Clone, Debug)]
struct Neighbours<'a> {
    /// The live step directly before this one, where the body has one.
    previous: Option<&'a Step>,
    /// The live step directly after this one, where the body has one.
    next: Option<&'a Step>,
}

/// Answers what one step is directed as.
///
/// Which way a frame row moves the frame, how far, and what it preserves is
/// [`framed`]'s answer, read there once.
///
/// An access is held to **every** permission its direction names, and the
/// registry names three directions. Which permissions those are is
/// [`::polytime_core::plugin::admitted`]'s answer: this walk hands over the
/// touch and the direction and receives the first stop, so a direction added to
/// the registry is a compile error in that one place. A counted run is the one
/// shape whose halves name **different** bytes, so it asks twice (the write
/// permission at the destination base and the read permission at the source
/// base), and each half hands over the one direction it is.
///
/// The permission and the directed memory shape are read from the registry's
/// **own** memory column, apart from [`passes::access`]. Those two answer
/// different questions. `passes::access` is an optimisation filter (it says
/// whether the cell model folds the row), and it leaves out every atomic, every
/// address that model leaves unformed, and every big-endian row. Asking either
/// the guard or the directing walk through it would make emission depend on
/// whether a constant-folding pass understood the row: an O64 load is a
/// complete linear access while the four-byte cell model leaves it alone by
/// design. The registry therefore bounds and directs every access here; the
/// optimisation passes alone use their narrower filter. Atomic accesses keep
/// their separate [`Shape::Atomic`] below.
///
/// The registry's memory column has two shapes and **both** are bounded here. A
/// fixed-width access states its own byte count; a counted run states none,
/// because its length arrives in a register. `::polytime_core::plugin::Stretch`
/// covers both, and a run is handed over as the two registers that are the
/// whole of what it states: the base its first byte is addressed through and
/// the count carrying how far it reaches, so a guard bounds where a `memcpy`
/// writes.
///
/// Which register is which is the row's own operand schema and is resolved
/// here, ahead of the guard. Both counted-run schemas name the written base at
/// slot zero and the count at slot two; slot one is a **source address** where
/// the row copies and a **fill value** where it fills, which `Run::fill` tells
/// apart. So a copy asks the write permission at its destination and the read
/// permission at its source, and a fill asks the write permission alone,
/// because a fill's slot one is a value, apart from an address.
fn shape_of<G>(named: &Shaping<'_, G>) -> Result<Shape>
where
    G: Guard + ?Sized,
{
    let &Shaping {
        step,
        beside: Neighbours { previous, next },
        plugin,
        capabilities,
        record,
    } = named;
    if !plugin.admits_opcode(step.opcode) {
        plugin.stopped(Stopped {
            site: Site {
                function: record,
                pc: step.pc,
            },
            stop: Stop::Opcode,
        })?;
        return Ok(Shape::Stopped);
    }
    if let Some(effects) = ::polyasm_format::packet::effects(step.opcode) {
        return Ok(Shape::Packet(effects));
    }
    if let Some(bounded) = ::polyasm_format::access::access(step.opcode) {
        if let Some(stop) = admitted(Admitting {
            guard: plugin,
            touched: Touched {
                offset: step.immediate,
                stretch: Stretch::Fixed(bounded.width),
                atomic: bounded.atomic,
            },
            direction: bounded.direction,
        }) {
            plugin.stopped(Stopped {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                stop,
            })?;
            return Ok(Shape::Stopped);
        }
        if bounded.atomic.is_none() {
            return Ok(match bounded.direction {
                Direction::Read => Shape::Load,
                Direction::Write | Direction::ReadModifyWrite => Shape::Store,
            });
        }
    }
    if let Some(run) = ::polyasm_format::access::run(step.opcode) {
        if let RunExtent::Fixed(width) = run.extent {
            let (Some(_), Some(_)) = (
                step.regs.first().copied().flatten(),
                step.regs.get(1).copied().flatten(),
            ) else {
                bail!(
                    InvalidData,
                    "a fixed copy carries fewer registers than the two its \
                     operand schema declares, so there is no destination and \
                     source to bound"
                )
            };
            if let Some(direction) = run.destination
                && let Some(stop) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(width),
                        atomic: None,
                    },
                    direction,
                })
            {
                plugin.stopped(Stopped {
                    site: Site {
                        function: record,
                        pc: step.pc,
                    },
                    stop,
                })?;
                return Ok(Shape::Stopped);
            }
            if let Some(direction) = run.source
                && let Some(stop) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(width),
                        atomic: None,
                    },
                    direction,
                })
            {
                plugin.stopped(Stopped {
                    site: Site {
                        function: record,
                        pc: step.pc,
                    },
                    stop,
                })?;
                return Ok(Shape::Stopped);
            }
            return Ok(Shape::MemoryRun);
        }
        let (Some(destination), Some(beside), Some(count)) = (
            step.regs.first().copied().flatten(),
            step.regs.get(1).copied().flatten(),
            step.regs.get(2).copied().flatten(),
        ) else {
            bail!(
                InvalidData,
                "a counted run carries fewer registers than the three its \
                 operand schema declares, so there is no base and no count to \
                 bound it by"
            )
        };
        if let Some(stop) = admitted(Admitting {
            guard: plugin,
            touched: Touched {
                offset: step.immediate,
                stretch: Stretch::Run(Counted {
                    base: destination,
                    count,
                }),
                atomic: None,
            },
            direction: Direction::Write,
        }) {
            plugin.stopped(Stopped {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                stop,
            })?;
            return Ok(Shape::Stopped);
        }
        let read = run.fill.is_none().then_some(Touched {
            offset: step.immediate,
            stretch: Stretch::Run(Counted {
                base: beside,
                count,
            }),
            atomic: None,
        });
        if let Some(stop) = read.and_then(|touched| {
            admitted(Admitting {
                guard: plugin,
                touched,
                direction: Direction::Read,
            })
        }) {
            plugin.stopped(Stopped {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                stop,
            })?;
            return Ok(Shape::Stopped);
        }
        return Ok(Shape::MemoryRun);
    }
    Ok(match step.opcode {
        Opcode::XSpill64 => Shape::IntegerSpill,
        Opcode::XRestore64 => Shape::IntegerRestore,
        Opcode::Nop => Shape::Folded,
        Opcode::PushFrame => {
            if next.is_some_and(|next| next.opcode == Opcode::StackAlloc32) {
                Shape::Folded
            } else {
                Shape::FrameOpen(Framed {
                    bytes: NO_FRAME_BYTES,
                    preserved: SAVES_NOTHING,
                })
            }
        }
        Opcode::PopFrame => {
            if previous
                .is_some_and(|previous| previous.opcode == Opcode::StackFree32)
            {
                Shape::Folded
            } else {
                Shape::FrameClose(Framed {
                    bytes: NO_FRAME_BYTES,
                    preserved: SAVES_NOTHING,
                })
            }
        }
        Opcode::StackAlloc32
        | Opcode::StackFree32
        | Opcode::PushFrameSave
        | Opcode::PopFrameRestore => {
            let Some(moves) = framed(step)? else {
                bail!(
                    InvalidData,
                    "{:?} is a frame row the registry does not call one",
                    step.opcode
                )
            };
            match moves.direction {
                Frame::Reserve => Shape::FrameOpen(moves.framed),
                Frame::Release => Shape::FrameClose(moves.framed),
            }
        }
        Opcode::XmovFp => Shape::FramePointer,
        Opcode::Jump => Shape::Jump,
        Opcode::BrTable32 => {
            if step.table_len == 0 {
                bail!(InvalidData, "a table names no arm to reach")
            }
            Shape::Table(step.table_len)
        }
        Opcode::AtomicFence => Shape::Fence,
        opcode
            if ::polyasm_format::access::access(opcode)
                .is_some_and(|shape| shape.atomic.is_some()) =>
        {
            Shape::Atomic
        }
        opcode if crate::schema::schema(opcode).wide_multiply => {
            Shape::MultiplyWide
        }
        Opcode::Xadd128 | Opcode::Xsub128 => Shape::AddWide,
        opcode if crate::schema::schema(opcode).accumulates => {
            if step.regs[0] == step.regs[3] {
                Shape::MultiplyAccumulate
            } else {
                let Some(pair) = compose::fused(opcode) else {
                    plugin.stopped(Stopped {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        stop: Stop::Shape,
                    })?;
                    bail!(
                        Unsupported,
                        "no multiply and add answer the accumulate spelled {}",
                        opcode.tag()
                    )
                };
                Shape::MultiplyAdd(pair)
            }
        }
        opcode if ::polyasm_format::transfer::calls_direct(opcode) => {
            match opcode.operand_layout() {
                OperandLayout::Record
                | OperandLayout::OneRegisterRecord
                | OperandLayout::TwoRegistersRecord
                | OperandLayout::ThreeRegistersRecord
                | OperandLayout::FourRegistersRecord => {
                    Shape::Call(step.call_arguments())
                }
                _ => {
                    plugin.stopped(Stopped {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        stop: Stop::Shape,
                    })?;
                    bail!(
                        Unsupported,
                        "a direct call is spelled {} and carries no schema a \
                         walk reads its arguments from",
                        opcode.tag()
                    )
                }
            }
        }
        Opcode::CallIndirect => Shape::CallIndirect,
        Opcode::CallIndirectHost => Shape::HostCall,
        Opcode::EpipeRunHost => Shape::EpipeRunHost,
        Opcode::RuntimeWorkRead => Shape::RuntimeWorkRead,
        Opcode::RuntimeWorkAbort => Shape::RuntimeWorkAbort,
        Opcode::RuntimeWorkWake => Shape::RuntimeWorkWake,
        Opcode::RuntimeWorkWakeCurrent => Shape::RuntimeWorkWakeCurrent,
        Opcode::Ret => Shape::Return,
        Opcode::Trap => Shape::Trap,
        opcode if constant(opcode) => Shape::Constant,
        Opcode::XmovLr => Shape::ReturnAddress,
        opcode if ::polyasm_format::place::moves(opcode) => Shape::Move,
        opcode if crate::schema::schema(opcode).selects => Shape::Select,
        opcode if crate::schema::schema(opcode).shuffle => Shape::Shuffle,
        opcode if lane_indexing(opcode) => Shape::Lane,
        opcode if vectorial(opcode) => Shape::Vector,
        opcode if writes_first(opcode) => Shape::Unary,
        opcode if combines(opcode) => Shape::Binary,
        opcode => {
            if combines_constant(opcode) {
                if capabilities
                    .instructions
                    .contains(Instructions::FOLD_IMMEDIATE)
                {
                    match gathered(step) {
                        Some(narrowed) => Shape::Accumulate(narrowed),
                        None => Shape::BinaryConstant,
                    }
                } else if step.regs[0] == step.regs[1] {
                    plugin.stopped(Stopped {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        stop: Stop::Shape,
                    })?;
                    bail!(
                        Unsupported,
                        "this machine folds no immediate, and a step that \
                         reads the register it writes leaves a walk nowhere \
                         to put one"
                    )
                } else {
                    let Some(widened) = compose::register_form(opcode) else {
                        plugin.stopped(Stopped {
                            site: Site {
                                function: record,
                                pc: step.pc,
                            },
                            stop: Stop::Shape,
                        })?;
                        bail!(
                            Unsupported,
                            "no register-operand form answers {}",
                            opcode.tag()
                        )
                    };
                    Shape::BinaryMaterialised(widened)
                }
            } else if ::polyasm_format::transfer::branches(step.opcode) {
                Shape::Branch
            } else {
                plugin.stopped(Stopped {
                    site: Site {
                        function: record,
                        pc: step.pc,
                    },
                    stop: Stop::Shape,
                })?;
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
/// anywhere else (another machine, or the interpreter) becomes the seam
/// directive. A caller with one machine hands an empty `placed`, and every call
/// is direct, which is what a program on one machine does.
///
/// It is read here rather than decided here on purpose. Which machine a body
/// belongs on is a [`::polytime_core::placement::Placement`]'s answer, and a
/// walk that chose for itself would be a backend naming targets.
#[::wasm_direct_core::tracing::instrument(
    name = "direct_record",
    level = Level::INFO,
    err(Display),
)]
pub fn direct<M, G>(named: Directing<'_, '_, M, G>) -> Result<u32>
where
    M: Emitter + ?Sized,
    G: Guard + ?Sized,
{
    let Directing {
        bodies,
        body,
        plugin,
        machine,
        scratch,
        placed,
        here,
        forwarding,
        widening,
        turning,
        ending,
    } = named;
    let capabilities = machine.capabilities();
    plan::<G>(Planning {
        bodies,
        body,
        plugin,
        capabilities: &capabilities,
        plan: scratch,
        ending,
    })?;
    let mut ordinals = Vec::new();
    let mut ordinal = 0_u32;
    for (index, shape) in scratch.iter() {
        ordinals.push((*index, ordinal));
        ordinal += shape.directives();
    }
    let named = |target: Option<u32>| -> Result<u32> {
        let resolved = bodies.live_within(target);
        let Some((_, ordinal)) = resolved.and_then(|resolved| {
            ordinals.iter().find(|(index, _)| *index == resolved)
        }) else {
            bail!(InvalidData, "a transfer names a step nothing survived")
        };
        Ok(*ordinal)
    };

    let walking = Walking {
        bodies,
        plan: scratch,
        width: M::REGISTERS,
    };
    let mut arriving = Vec::new();
    let mut leaving = Vec::new();
    self::liveness(Liveness {
        walking,
        arriving: &mut arriving,
        leaving: &mut leaving,
    })?;
    let mut joined = Vec::new();
    self::arrivals(Arrivals {
        bodies,
        plan: scratch,
        joined: &mut joined,
    })?;
    let mut narrow = Vec::new();
    self::narrowed(Narrowing {
        walking,
        narrow: &mut narrow,
    })?;
    let mut chained = Vec::new();
    self::chained(Chaining {
        walking,
        arriving: &arriving,
        chained: &mut chained,
    })?;
    let mut forwarded = Vec::new();
    self::forwarding(Permitting {
        walking,
        joined: &joined,
        naming: forwarding,
        widening,
        forwarded: &mut forwarded,
    })?;
    let mut turned = Vec::new();
    self::turning(Turning {
        walking,
        forwarded: &forwarded,
        naming: turning,
        turned: &mut turned,
    })?;

    let touched = self::touching(&walking)?;
    machine.pressure(touched);
    machine.open(body.record)?;
    let mut at_cell = Vec::new();
    let promoted = self::promotable(Promoting {
        walking,
        at_cell: &mut at_cell,
    })?;
    let mut loaded = Vec::new();
    let (resident, floating) = self::residents(Residing {
        walking,
        arriving: &arriving,
        loaded: &mut loaded,
    })?;
    if ::wasm_direct_core::tracing::enabled!(
        ::wasm_direct_core::tracing::Level::DEBUG
    ) {
        self::counted(&Censusing {
            bodies,
            body,
            plan: walking.plan,
            forwarded: &forwarded,
            resident: &resident,
            touched,
            promoted: promoted.is_some(),
        });
    }
    machine.promote(promoted);
    machine.private_storage(scratch.iter().any(|(_, shape)| {
        matches!(shape, Shape::IntegerSpill | Shape::IntegerRestore)
    }));
    machine.resident(Residence { seats: &resident })?;
    machine.floating_resident(Residence { seats: &floating })?;
    let mut directives = 0_u32;
    let mut paired = None;
    for (position, (index, shape)) in scratch.iter().enumerate() {
        if paired == Some(position) {
            // Keep original directive ordinals for every later landing.
            directives += shape.directives();
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        held::<G>(&Holding {
            step,
            registers: M::REGISTERS,
            record: body.record,
            plugin,
        })?;
        let Some(read) = Beside::at(&Parallel {
            arriving: &arriving,
            leaving: &leaving,
            joined: &joined,
            narrow: &narrow,
            at_cell: &at_cell,
            chained: &chained,
            loaded: &loaded,
            forwarded: &forwarded,
            turned: &turned,
            position,
        }) else {
            bail!(
                InvalidData,
                "a planned step at {position} is answered by no decision, so \
                 a pass filled its answers for fewer steps than the plan holds"
            )
        };
        machine.at_pc(step.pc);
        machine.forwarded(read.forwarded);
        if step.landed {
            let Some((_, ordinal)) = ordinals.get(position).copied() else {
                bail!(InvalidData, "a landing is planned with no ordinal")
            };
            machine.live(read.arriving);
            match read.joined {
                true => machine.joined(),
                false => machine.entered_once(),
            }
            machine.counted(read.narrow);
            machine.emit_label(Labeled { step: ordinal })?;
            directives += 1;
        }
        machine.live(read.leaving);
        machine.reaching(read.arriving);
        match read.at_cell {
            true => machine.at_cell(),
            false => machine.off_cell(),
        }
        match read.chained {
            true => machine.on_chain(),
            false => machine.off_chain(),
        }
        match read.loaded {
            true => machine.on_loaded_base(),
            false => machine.off_loaded_base(),
        }
        let (spelling, sourced) = match read.turned {
            None => (step.opcode, step.regs),
            Some(turned) => (
                turned.opcode,
                self::exchanged(&Exchanging { step, turned })?,
            ),
        };
        let spelled = Issue {
            opcode: spelling,
            registers: sourced,
            immediate: step.immediate,
            aux: step.aux,
            target_index: step.target_index,
            target_offset: step.target_offset,
            step: step.step,
            wide: bodies.mask_of(step),
            site: step.pc,
            target: if step.reads_target()
                && !::polyasm_format::transfer::calls(step.opcode)
            {
                Some(named(step.target)?)
            } else {
                None
            },
            record: None,
            address: step.address,
        };
        if let Some(load) =
            floating_indexed_pair(bodies, scratch, &leaving, position)
        {
            let next = &bodies.steps()[scratch[position + 1].0.to_usize()];
            held::<G>(&Holding {
                step: next,
                registers: M::REGISTERS,
                record: body.record,
                plugin,
            })?;
            machine.live(leaving[position + 1]);
            if machine.floating_indexed_load(load)? {
                paired = Some(position + 1);
                directives += shape.directives();
                continue;
            }
            machine.live(read.leaving);
        }
        match shape {
            Shape::Folded => {}
            Shape::FrameOpen(framed) => rows::issue(rows::Directing {
                machine,
                issued: &Issue {
                    opcode: FRAME_OPENED,
                    immediate: i64::from(framed.bytes),
                    aux: framed.preserved.word(),
                    wide: None,
                    target: None,
                    ..spelled
                },
            })?,
            Shape::FrameClose(framed) => rows::issue(rows::Directing {
                machine,
                issued: &Issue {
                    opcode: FRAME_CLOSED,
                    immediate: i64::from(framed.bytes),
                    aux: framed.preserved.word(),
                    wide: None,
                    target: None,
                    ..spelled
                },
            })?,
            Shape::Accumulate(narrowed) => rows::issue(rows::Directing {
                machine,
                issued: &Issue {
                    opcode: *narrowed,
                    wide: None,
                    target: None,
                    ..spelled
                },
            })?,
            Shape::BinaryMaterialised(widened) => {
                rows::issue(rows::Directing {
                    machine,
                    issued: &Issue {
                        opcode: MATERIALISED_CONSTANT,
                        immediate: immediate_of(step),
                        wide: None,
                        target: None,
                        ..spelled
                    },
                })?;
                let mut registers = spelled.registers;
                registers[2] = step.regs[0];
                rows::issue(rows::Directing {
                    machine,
                    issued: &Issue {
                        opcode: *widened,
                        registers,
                        wide: None,
                        target: None,
                        ..spelled
                    },
                })?;
            }
            Shape::MultiplyAdd(pair) => {
                rows::issue(rows::Directing {
                    machine,
                    issued: &Issue {
                        opcode: pair.computes,
                        wide: None,
                        target: None,
                        ..spelled
                    },
                })?;
                let mut registers = spelled.registers;
                registers[1] = step.regs[0];
                registers[2] = step.regs[3];
                rows::issue(rows::Directing {
                    machine,
                    issued: &Issue {
                        opcode: pair.accumulates,
                        registers,
                        wide: None,
                        target: None,
                        ..spelled
                    },
                })?;
            }
            Shape::Table(_) => {
                let held = Window {
                    first: body.first,
                    count: body.count,
                };
                let arms = bodies.table(step);
                let Some((last, rest)) = arms.split_last() else {
                    bail!(InvalidData, "a table names no arm to reach")
                };
                for (at, arm) in rest.iter().enumerate() {
                    let Some(value) = u32::try_from_usize(at) else {
                        bail!(
                            InvalidData,
                            "a table carries more arms than an index names"
                        )
                    };
                    rows::issue(rows::Directing {
                        machine,
                        issued: &Issue {
                            opcode: TABLE_ARM_COMPARE,
                            aux: value,
                            wide: None,
                            target: Some(named(steps::program_target(
                                steps::Rebasing {
                                    index: *arm,
                                    window: held,
                                },
                            ))?),
                            ..spelled
                        },
                    })?;
                }
                rows::issue(rows::Directing {
                    machine,
                    issued: &Issue {
                        opcode: TABLE_DEFAULT,
                        wide: None,
                        target: Some(named(steps::program_target(
                            steps::Rebasing {
                                index: *last,
                                window: held,
                            },
                        ))?),
                        ..spelled
                    },
                })?;
            }
            Shape::Call(_) => {
                let record = bodies.entered(step)?;
                match placed.get(record.to_usize()) {
                    Some(&elsewhere @ Placed::Machine(there))
                        if there != here =>
                    {
                        machine.emit_call_foreign(Called {
                            record,
                            machine: elsewhere,
                        })?
                    }
                    Some(&Placed::Interpreted) => {
                        machine.emit_call_foreign(Called {
                            record,
                            machine: Placed::Interpreted,
                        })?
                    }
                    None | Some(&Placed::Machine(_)) => {
                        rows::issue(rows::Directing {
                            machine,
                            issued: &Issue {
                                record: Some(record),
                                ..spelled
                            },
                        })?
                    }
                }
            }
            Shape::Stopped => machine.emit_trap(Trapped {
                reason: ::polyasm_format::fault::Reason::Unsupported,
                site: Site {
                    function: body.record,
                    pc: step.pc,
                },
            })?,
            Shape::EpipeRunHost => rows::issue(rows::Directing {
                machine,
                issued: &spelled,
            })?,
            Shape::IntegerSpill | Shape::IntegerRestore | Shape::Packet(_) => {
                rows::issue(rows::Directing {
                    machine,
                    issued: &spelled,
                })?
            }
            Shape::RuntimeWorkRead => rows::issue(rows::Directing {
                machine,
                issued: &spelled,
            })?,
            Shape::RuntimeWorkAbort => rows::issue(rows::Directing {
                machine,
                issued: &spelled,
            })?,
            Shape::RuntimeWorkWake => rows::issue(rows::Directing {
                machine,
                issued: &spelled,
            })?,
            Shape::RuntimeWorkWakeCurrent => rows::issue(rows::Directing {
                machine,
                issued: &spelled,
            })?,
            Shape::FramePointer
            | Shape::ReturnAddress
            | Shape::Constant
            | Shape::Move
            | Shape::Select
            | Shape::Unary
            | Shape::Vector
            | Shape::Shuffle
            | Shape::Lane
            | Shape::Binary
            | Shape::BinaryConstant
            | Shape::Load
            | Shape::Store
            | Shape::MemoryRun
            | Shape::Jump
            | Shape::Fence
            | Shape::Atomic
            | Shape::MultiplyWide
            | Shape::AddWide
            | Shape::MultiplyAccumulate
            | Shape::Branch
            | Shape::CallIndirect
            | Shape::HostCall
            | Shape::Return
            | Shape::Trap => rows::issue(rows::Directing {
                machine,
                issued: &spelled,
            })?,
        }
        directives += shape.directives();
    }
    machine.close()?;
    Ok(directives)
}

fn floating_indexed_pair(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    leaving: &[u32],
    position: usize,
) -> Option<::polytime_core::machine::FloatingIndexedLoad> {
    let load = floating_indexed_adjacent(bodies, plan, position)?;
    let through =
        bodies.steps().get(plan.get(position)?.0.to_usize())?.regs[0]?;
    (leaving.get(position + 1)? & (1_u32 << through.number()) == 0)
        .then_some(load)
}

fn floating_indexed_adjacent(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    position: usize,
) -> Option<::polytime_core::machine::FloatingIndexedLoad> {
    let &(index, shape) = plan.get(position)?;
    let &(next_index, next_shape) = plan.get(position + 1)?;
    if !matches!(shape, Shape::Load) || !matches!(next_shape, Shape::Unary) {
        return None;
    }
    let step = bodies.steps().get(index.to_usize())?;
    let next = bodies.steps().get(next_index.to_usize())?;
    let (address_width, value_width, bitcast) = match step.opcode {
        Opcode::XLoad32LeX32 => {
            (Width::Low, Width::Low, Opcode::BitcastFloatFromInt32)
        }
        Opcode::XLoad64LeX32 => {
            (Width::Low, Width::Whole, Opcode::BitcastFloatFromInt64)
        }
        Opcode::XLoad32LeX64 => {
            (Width::Whole, Width::Low, Opcode::BitcastFloatFromInt32)
        }
        Opcode::XLoad64LeX64 => {
            (Width::Whole, Width::Whole, Opcode::BitcastFloatFromInt64)
        }
        _ => return None,
    };
    let through = step.regs[0]?;
    if next.landed || next.opcode != bitcast || next.regs[1] != Some(through) {
        return None;
    }
    Some(::polytime_core::machine::FloatingIndexedLoad {
        into: next.regs[0]?,
        base: step.regs[1]?,
        index: step.regs[2]?,
        address_width,
        value_width,
        scale: u8::try_from(step.aux).ok()?,
        displacement: i32::try_from(step.immediate).ok()?,
    })
}

/// Everything [`direct`] is handed to walk one body into one machine.
///
/// Seven fields, and `here` is a bare `usize` that was the last of them: a
/// call that put a placement's own index where the count before it belonged
/// would have every direct call in the body decide "this record is elsewhere"
/// against the wrong machine, and the whole of what stops that now is the
/// field's name.
pub struct Directing<'a, 'p, M, G>
where
    M: Emitter + ?Sized,
    G: Guard + ?Sized,
{
    /// Every body of the program, and the arenas they name.
    pub bodies: &'a Bodies,
    /// The body being walked.
    pub body: &'a Body,
    /// What decides which of its steps are lowered.
    pub plugin: &'a G,
    /// The machine each surviving step is directed into.
    pub machine: &'p mut M,
    /// Where the plan is built, reused across bodies so nothing reallocates.
    pub scratch: &'p mut Vec<(u32, Shape)>,
    /// Where every record of the program was placed.
    pub placed: &'a [Placed],
    /// Which member of the placement this machine is.
    pub here: usize,
    /// Whether the walk names the cell each step reads out of a host register.
    ///
    /// Carried on the call, because the policy that decides this is the same
    /// one every pass is given, so the walk and the passes read one policy.
    /// Off, every step is still directed [`None`]: the directive is said at
    /// every step in both arms, and what it says alone differs.
    pub forwarding: bool,
    /// Whether a permission spans more than the one pair of steps.
    ///
    /// The narrow permission is the one this walk has always given: the step
    /// directed last wrote the cell and the step directed next reads it, with
    /// nothing at all in between. Widened, the walk also names the runs that
    /// carry one written cell across the steps behind it, and each of those
    /// owes what [`Emitter::forwarded`] asks of every step it spans.
    ///
    /// Off, every permission named is [`Standing::ThroughNextStep`], which is
    /// the arm a measurement of the widening is taken against.
    pub widening: bool,
    /// Whether a comparison whose forwarded cell is its second source is
    /// directed as the row that reads that source first.
    ///
    /// A second bool beside [`Self::forwarding`], because the two are
    /// separable and one of them changes the row: naming a cell leaves the
    /// directed row alone and a machine is free to decline it, while
    /// turning one changes which row the guest is written as. Off, every
    /// row stays as written, which is the arm a measurement of this is
    /// taken against.
    pub turning: bool,
    /// Whether the row that ends a body is read as a reader of a folded cell.
    ///
    /// Carried beside the three above for the reason they are carried: what a
    /// walk does is the policy's to decide. On, a folded row is spread
    /// wherever the scan for the next reader of its cell reaches the
    /// bottom of the body, which is the arm every measurement of the
    /// folded row is taken against.
    pub ending: bool,
}

/// Everything [`demands`] reads about one body.
pub struct Demanding<'a, G>
where
    G: Guard + ?Sized,
{
    /// Every body of the program, and the arenas they name.
    pub bodies: &'a Bodies,
    /// The body whose demands are being answered.
    pub body: &'a Body,
    /// What states what it has established about that body.
    pub plugin: &'a G,
    /// What the image itself asked for.
    pub requested: Attributes,
}

/// Whether one shape hands the register file to a reader outside this walk's
/// sight.
///
/// A shape named here is answered with every register read and none written,
/// so nothing before it is ever called dead. Over-approximating costs one
/// write-back the emission keeps and costs correctness nothing, which is why
/// the list is allowed to be longer than it has to be. What
/// each entry is waiting on, for whoever narrows it:
///
/// * [`Shape::Return`] and [`Shape::Trap`] hand the file to the caller. The
///   machine's own trap says the caller inspects the file afterwards to see
///   what the guest had reached, so both write every register back. Narrowing
///   these two is worth the most and needs the answer to one question: which
///   registers a stopped body's caller is entitled to read.
/// * [`Shape::Stopped`] ends a body the same way a trap does.
/// * [`Shape::Call`], [`Shape::CallIndirect`] and [`Shape::HostCall`] leave the
///   body. What the entered side reads is its own business, outside this plan,
///   so the file is current before every one of them. Narrowing the first of
///   the three to the registers `Call1` through `Call4` name took 2,826 file
///   stores out of the image and made `malloc-0-uninit-1000-x` 4.9% *slower*
///   against a band of 0.07%, with the two hot bodies the same size or smaller
///   and one of them byte for byte identical; image placement measured at 0.12%
///   and 0.37% on two arms carrying identical bodies, and the front-end and
///   translation miss rates stayed level across the arms. So the stores stay,
///   and the cost lies elsewhere.
/// * [`Shape::FrameOpen`] and [`Shape::FrameClose`] move the callee-saved bank
///   between the file and the frame. The set they move is carried as a bit set
///   the machine expands, so the machine states that layout once.
/// * [`Shape::Table`] transfers to arms this walk would resolve one by one.
///   Every other transfer is resolved below; a table stays whole because the
///   measured guests reach zero tables.
/// * [`Shape::Atomic`], [`Shape::Fence`], [`Shape::MultiplyWide`] and
///   [`Shape::AddWide`] name registers in slots whose direction this walk
///   states in one place alone. Each is one reading of `banks` away from being
///   named exactly.
///
/// The five dedicated host rows keep the rest of the file. Their named operand
/// structs state every guest register they read and write, so [`traffic`]
/// answers them exactly. They still answer `true` from [`hands_over`], because
/// the native call they become clobbers host registers that hold forwarded
/// cells.
const fn surrenders(shape: &Shape) -> bool {
    match shape {
        Shape::AddWide
        | Shape::Atomic
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Fence
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::HostCall
        | Shape::MultiplyWide
        | Shape::Stopped
        | Shape::Return
        | Shape::Table(_)
        | Shape::Trap => true,
        Shape::EpipeRunHost => false,
        Shape::IntegerSpill | Shape::IntegerRestore | Shape::Packet(_) => false,
        Shape::RuntimeWorkRead => false,
        Shape::RuntimeWorkAbort => false,
        Shape::RuntimeWorkWake => false,
        Shape::RuntimeWorkWakeCurrent => false,
        Shape::Accumulate(_)
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Branch
        | Shape::Constant
        | Shape::Folded
        | Shape::FramePointer
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Unary
        | Shape::Vector => false,
    }
}

/// Whether one shape puts a host register beyond what the machine reads back.
///
/// [`surrenders`]'s question asked for the **permission**, apart from the
/// liveness, and the two are separate questions. Liveness asks what a later
/// reader still names, and over-approximating there costs a write-back alone.
/// This asks whether a value standing in a host register still stands there
/// after the shape is emitted, and the answer is decided by *who wrote the
/// instructions in between*.
///
/// Every member here writes instructions outside this emitter: a call and a
/// computed call and a host operation enter a body whose registers are its own,
/// a return and a trap and a stop end the body, a table transfers to arms this
/// walk resolves one at a time, and the four wide and indivisible shapes name
/// slots whose direction this walk states in one place alone.
///
/// **The two frame shapes stand outside them, and that is the whole of what
/// this question exists to say.** A frame directive is spelled by this emitter,
/// in this emission, out of the same assembler: it moves the stack pointer and,
/// where its word names one, carries the callee-saved bank between the file and
/// the frame. Every instruction it becomes is a byte the machine wrote and
/// reads back, and the machine does read them: `Ending::Accumulator` where one
/// wrote the register the value stands in, `Ending::Stored` where one wrote
/// another cell of the file out of a register, `Ending::Cell` where the very
/// cell was written again. So a permission that spans a frame directive is a
/// permission the machine closes itself the moment the directive touches what
/// it stands on, and the walk naming it costs zero where it fails to hold.
///
/// What the walk still owes across one is the cell it writes, and that is
/// [`passes::writes_cell`]'s answer: the stack pointer, and only where the
/// row's word preserves no bank, because a row that also moves the bank
/// leaves values in registers no single cell names.
///
/// Nine and a half thousand living frame rows of one guest moved the cell
/// every one of them writes while this walk answered that they wrote nothing,
/// and every reader of that answer stopped the position before it asked.
const fn hands_over(shape: &Shape) -> bool {
    match shape {
        Shape::AddWide
        | Shape::Atomic
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Fence
        | Shape::HostCall
        | Shape::MultiplyWide
        | Shape::Stopped
        | Shape::Return
        | Shape::Table(_)
        | Shape::Trap => true,
        Shape::EpipeRunHost => true,
        Shape::IntegerSpill | Shape::IntegerRestore | Shape::Packet(_) => true,
        Shape::RuntimeWorkRead => true,
        Shape::RuntimeWorkAbort => true,
        Shape::RuntimeWorkWake => true,
        Shape::RuntimeWorkWakeCurrent => true,
        Shape::Accumulate(_)
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Branch
        | Shape::Constant
        | Shape::Folded
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::FramePointer
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Unary
        | Shape::Vector => false,
    }
}

/// Whether one shape is the last thing the body runs.
///
/// A subset of [`hands_over`] and asked apart from it, because the two say
/// different things to a walk deciding whether a value stays in a host
/// register. A call hands the file to instructions outside this emitter **and
/// then the body goes on**, so a cell it reads stays readable out of the file
/// *and* the register the body carries it in. A return, a trap and a stop end
/// the body: the body holds zero later readers to hand a permission to, and the
/// caller reads the file itself, which the narrow row wrote, because writing
/// memory is the whole of what it does.
///
/// So a scan looking for the next reader of a cell stops here and finds none,
/// where reading this as a hand-over would find one at the bottom of every body
/// and spread every folded row of a leaf. `Dlmalloc::malloc` calls zero bodies
/// and `Dlmalloc::free`'s one call is a division-by-zero panic that leaves for
/// good, so for the two bodies the allocating cases spend their time in, this
/// is the clause that fires.
const fn ends_a_body(shape: &Shape) -> bool {
    match shape {
        Shape::Stopped | Shape::Return | Shape::Trap => true,
        Shape::EpipeRunHost => false,
        Shape::IntegerSpill | Shape::IntegerRestore | Shape::Packet(_) => false,
        Shape::RuntimeWorkRead => false,
        Shape::RuntimeWorkAbort => false,
        Shape::RuntimeWorkWake => false,
        Shape::RuntimeWorkWakeCurrent => false,
        Shape::Accumulate(_)
        | Shape::AddWide
        | Shape::Atomic
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Branch
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Constant
        | Shape::Fence
        | Shape::Folded
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::FramePointer
        | Shape::HostCall
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::MultiplyWide
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Table(_)
        | Shape::Unary
        | Shape::Vector => false,
    }
}

/// Answers the bit one of a step's slots names, where that slot is an integer.
///
/// A slot naming another bank answers nothing, because the register cache this
/// feeds holds the integer file alone. A slot past the end of the step, or a
/// register past the end of the file, answers nothing as well: `held` stops
/// such a step, and answering zero here keeps the shift inside the width
/// whatever order the two run in.
///
/// Every bank is named, with zero `_` arms. [`Bank`] is the registry's enum,
/// and a file added to it would fall to a catch-all here answering "zero
/// integer bits", which is right for a fourth file and wrong the day the
/// registry splits the integer file in two. Named, that day is a compile error,
/// and the register cache holds every bit it should.
#[inline]
fn integer_bit(named: &Slot<'_>) -> u32 {
    let &Slot {
        naming: Naming { step, file },
        slot,
    } = named;
    let banks: Banks = step.opcode.banks();
    let named = banks.slots().get(slot).copied().flatten();
    let Some(Some(register)) = step.regs.get(slot).copied() else {
        return 0;
    };
    match named {
        Some(Bank::Integer) if usize::from(register.number()) < file => {
            1_u32 << u32::from(register.number())
        }
        Some(Bank::Integer) | Some(Bank::Float) | Some(Bank::Vector) | None => {
            0
        }
    }
}

/// Which integer registers one step reads and which it writes.
///
/// Named fields in place of a pair of `u32`. Both halves are bit sets over the
/// same file, so the names are what tell them apart: a caller taking the writes
/// for the reads would build a liveness set that says a register the step
/// overwrote still carries its old value, so each half is read by its name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Traffic {
    /// The registers the step reads.
    reads: u32,
    /// The registers the step writes.
    writes: u32,
}

/// One step held against the register file a machine answers.
///
/// The step and the file's width travel together because they are asked
/// together at every site and neither is a property of the other. It is a
/// pair with names for the reason [`Neighbours`] is: the width and the slot
/// index are both `usize`, they stood next to each other in this function's
/// parameter list, and a call handing them over the other way round asks for
/// the bit of slot sixty-four in a file two registers wide — and compiles.
#[derive(Copy, Clone, Debug)]
struct Naming<'a> {
    /// The step whose slots are being read.
    step: &'a Step,
    /// How many registers the machine's integer file holds.
    file: usize,
}

/// One slot of one step, held against the file it must name a register in.
///
/// [`integer_bit`] takes the naming and the slot as named fields, so a caller
/// hands the file width and the slot index each to its own field.
#[derive(Copy, Clone, Debug)]
struct Slot<'a> {
    /// The step and the width of the file its registers are held against.
    naming: Naming<'a>,
    /// Which operand slot of that step is being read.
    slot: usize,
}

/// One step of a plan, beside what the walk directs it as.
///
/// The pair every reading of a step's register traffic starts from. Both are
/// references and the compiler tells them apart, but they were spelled side by
/// side in five functions and a caller reading the shape of the *previous*
/// step out of one plan and the step out of another type-checks in every one.
#[derive(Copy, Clone, Debug)]
struct Directed<'a> {
    /// What the step is directed as.
    shape: &'a Shape,
    /// The step itself.
    step: &'a Step,
}

/// One directed step held against the register file a machine answers.
///
/// The width is a `usize` and the third bare parameter in a row through this
/// file, which is what [`Slot`] closes one call further in.
#[derive(Copy, Clone, Debug)]
struct Moving<'a> {
    /// The step and what it is directed as.
    directed: Directed<'a>,
    /// How many registers the machine's integer file holds.
    width: usize,
}

/// What one directed step carries forward, held against what it was handed.
#[derive(Copy, Clone, Debug)]
struct Carrying<'a> {
    /// The step and what it is directed as.
    directed: Directed<'a>,
    /// How far the frame this body opened reaches.
    frame_bytes: i64,
    /// What each register is known to hold where this step is arrived at.
    known: &'a [Known],
}

/// One plan, and the file width every answer over it is computed against.
///
/// The three things every pass over a directed plan reads, held by name,
/// because the width is a `usize` beside a slice whose length is also a count
/// of steps.
#[derive(Copy, Clone, Debug)]
struct Walking<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// How many registers the machine taking this body carries.
    width: usize,
}

/// The plan [`liveness`] runs over, and the two sets it fills.
///
/// `arriving` and `leaving` are both `&mut Vec<u32>`, so each is named: a call
/// with the two the other way round would hand every later reader the set live
/// *after* a step where the set live *before* it belongs, and a machine would
/// write back unread registers while dropping ones the next step needs. Named,
/// each set lands in its own field.
struct Liveness<'a, 'p> {
    /// The plan the sets are computed over.
    walking: Walking<'a>,
    /// Filled with what is live where each step is arrived at.
    arriving: &'p mut Vec<u32>,
    /// Filled with what is live after each step.
    leaving: &'p mut Vec<u32>,
}

/// The plan [`chained`] runs over, what it was told, and what it fills.
struct Chaining<'a, 'p> {
    /// The plan the answer is computed over.
    walking: Walking<'a>,
    /// What is live where each step is arrived at, as [`liveness`] answered.
    arriving: &'a [u32],
    /// Filled with whether each step sits on a chain a loop carries round.
    chained: &'p mut Vec<bool>,
}

/// The plan [`forwarding`] runs over, what it was told, and what it fills.
struct Permitting<'a, 'p> {
    /// The plan the answer is computed over.
    walking: Walking<'a>,
    /// Whether more than one edge arrives at each step, as [`arrivals`]
    /// answered. A cell travels into a step reached by one edge alone, because
    /// every other edge carries its own file.
    joined: &'a [bool],
    /// Whether any cell is named at all. Off, every position answers nothing,
    /// which is the arm a measurement against this walk is taken against.
    naming: bool,
    /// Whether a permission spans more than the one pair of steps.
    ///
    /// A second flag beside [`Self::naming`], because the two are separately
    /// measurable: the narrow arm is the base permission this walk gives, and
    /// this says whether the walk also names the runs
    /// [`Standing::UntilCarrierWritten`] spans. Off, every permission named is
    /// [`Standing::ThroughNextStep`], which is exactly what a machine reading
    /// the narrow permission alone is handed.
    widening: bool,
    /// Filled with the cell each step reads out of a host register, and how
    /// far the permission to read it reaches.
    forwarded: &'p mut Vec<Option<Forwarding>>,
}

/// One run of planned positions that one written cell reaches across.
///
/// `writer` is the position that put the cell in a host register and `reader`
/// the last position of the run that reads it back. Two indices of one
/// numbering with nothing but their types between them, so they are named:
/// a call with them the other way round names a run that goes backwards.
struct Spanning<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// Whether more than one edge arrives at each step, as [`arrivals`]
    /// answered.
    joined: &'a [bool],
    /// The position whose step writes the cell.
    writer: usize,
    /// The cell that position leaves in a host register.
    cell: Forwarded,
}

/// The plan [`turning`] runs over, what it was told, and what it fills.
struct Turning<'a, 'p> {
    /// The plan the answer is computed over.
    walking: Walking<'a>,
    /// The cell each step reads out of a host register, as [`forwarding`]
    /// answered. A position naming none is passed by: an exchange there moves
    /// zero permissions.
    forwarded: &'a [Option<Forwarding>],
    /// Whether any row is turned at all. Off, every position answers nothing,
    /// which is the arm a measurement against this walk is taken against.
    naming: bool,
    /// Filled with the row each step is directed as instead of its own, where
    /// exchanging its sources is what puts the forwarded cell where the
    /// permission reaches.
    turned: &'p mut Vec<Option<Turned>>,
}

/// One comparison directed with its two sources exchanged.
///
/// The slots travel with the row because the two shapes that answer here use
/// two different pairs: a comparison writes its answer into a register and
/// names its sources in the two slots behind it, and a branch writes zero
/// registers and names them in the first two. Deriving them at the site that
/// swaps would state that a second time, and a second statement falls short by
/// whichever layout the registry gains next.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Turned {
    /// The row that states the same comparison reading the other source first.
    ///
    /// [`::polyasm_format::compose::reversed_form`]'s answer, apart from a
    /// negation: the comparison stays and which source is read first alone
    /// changes, so the landing the step named is the landing this row
    /// takes.
    opcode: Opcode,
    /// The schema slot the row reads its first source out of.
    first: usize,
    /// The schema slot the row reads its second source out of.
    second: usize,
}

/// One step, and the exchange the row it is directed as was turned by.
///
/// The two are held together because neither answers alone: the slots are the
/// turned row's statement of where its sources stand, and the registers they
/// name are the step's.
struct Exchanging<'a> {
    /// The step whose registers are read.
    step: &'a Step,
    /// The turn those registers are read the other way round for.
    turned: Turned,
}

/// One step, one of its schema slots, and the cell that slot is asked about.
///
/// A slot number and a register would sit beside one another as two numbers
/// otherwise, and a call with them the other way round asks whether the
/// register numbered by the slot names the cell.
struct Sourced<'a> {
    /// The step whose slot is read.
    step: &'a Step,
    /// Which schema slot of it is read.
    slot: usize,
    /// The cell the slot is asked to name.
    cell: Forwarded,
}

/// The plan [`preceding`] runs over, and what it fills.
///
/// No width, for [`Arrivals`]' reason, and this is that same sweep keeping
/// each edge instead of counting it. [`arrivals`] answers *how many* edges
/// reach a position, which is all a write-back needs to know; naming a cell
/// at a landing needs to ask each of those edges a question, so it needs them
/// one by one.
struct Preceding<'a, 'p> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// Filled with the positions each position is reached from. The record's
    /// own entry stays out of them, and position zero is stopped outright,
    /// because a caller's edge arrives there carrying a file outside this
    /// walk's sight.
    reached: &'p mut Vec<Vec<usize>>,
}

/// One landing, the edges that arrive at it, and the cell they are asked to
/// agree about.
///
/// Held together because the question is about the relation between them:
/// `cell` is what the position *before* the landing left in a host register,
/// and the whole of what this asks is whether every other way in leaves the
/// same value in the same place.
struct Agreeing<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// The positions each position is reached from, as [`preceding`] answered.
    reached: &'a [Vec<usize>],
    /// The landing being asked about.
    position: usize,
    /// The cell the step spelled before the landing wrote.
    cell: Forwarded,
}

/// One back edge, as the stretch of positions it runs through.
///
/// `from` is the landing and `to` is the transfer that goes back to it, and
/// the positions between them are what the guest walks after the landing's
/// own step has written the cell and before control arrives at the landing
/// again. Two indices of one numbering with nothing but their types between
/// them, so they are named.
struct Running<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// The positions each position is reached from, as [`preceding`] answered.
    reached: &'a [Vec<usize>],
    /// The landing the edge returns to, whose own step writes the cell.
    from: usize,
    /// The position the edge leaves from.
    to: usize,
    /// The cell the stretch has to carry untouched.
    cell: Forwarded,
}

/// The plan [`arrivals`] runs over, and what it fills.
///
/// Width-free, because this reads zero widths: whether more than one edge
/// reaches a step is a fact about the plan's transfers, apart from the file a
/// machine carries.
struct Arrivals<'a, 'p> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// Filled with whether more than one edge arrives at each step.
    joined: &'p mut Vec<bool>,
}

/// The plan [`narrowed`] runs over, and what it fills.
struct Narrowing<'a, 'p> {
    /// The plan the answer is computed over.
    walking: Walking<'a>,
    /// Filled with the narrowed register set each landing is counted with.
    narrow: &'p mut Vec<u32>,
}

/// One walked record, and every answer the walk settled about it.
///
/// What a census of a walk needs and nothing else. It is built where the
/// answers are, which is the one place all of them stand at once: the
/// permissions are a vector as long as the plan, the resident offer is a
/// bitmask over guest registers, and the name is the image's own — so a
/// reader of the log names a body the way the guest names it rather than by
/// an ordinal that means nothing outside this crate.
struct Censusing<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The body that was walked.
    body: &'a Body,
    /// The plan the answers were computed over.
    plan: &'a [(u32, Shape)],
    /// The permission named at each planned position, where one was.
    forwarded: &'a [Option<Forwarding>],
    /// What this record offered a machine to keep resident, worth first.
    resident: &'a [Seat],
    /// How many host registers the record's steps demand at once.
    touched: u32,
    /// Whether one cell of this record's frame is held in a register.
    promoted: bool,
}

/// The step that wrote one register last, and the row it spells.
///
/// # Why the last writer
///
/// [`residents`] already carries the *first* writer of every register, and
/// that is the answer to a different question: whether a landing or a call
/// stands after a register is first written is what says whether a seat
/// crosses a road. Folding an address needs the other end of the same walk.
///
/// A machine folding the address arithmetic of a linear-memory access into one
/// instruction's index removes an addition and adds zero instructions, unless
/// the register it indexes by was itself read out of memory by the row just
/// before, in which case the fold puts that load in the address's dependency
/// chain and the fold that pays on a standing register loses on a freshly
/// loaded one. That is a fact about the row that last wrote its base, apart
/// from the access, its opcode or its width, and a walk that has passed that
/// row is the one that states it.
///
/// The position travels beside the opcode because the two answer different
/// halves. The opcode says whether the value was loaded; the position says
/// how far back, which is what a machine widening the fold from two rows to
/// all of them has to hold the count against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Written {
    /// Which position of the plan wrote it.
    position: usize,
    /// The row that position spells.
    opcode: Opcode,
}

/// One record's walk, and where the answer it fills per position goes.
///
/// The plan and the file width travel as [`Walking`] does everywhere else, and
/// the vector is the one thing [`residents`] fills apart from the seats:
/// whether each planned step forms its address out of a register a load wrote.
/// It is filled by the very walk that offers the seats, because the answer is a
/// reading of the writer the walk has passed, and a second walk would be a
/// second description of the same order.
struct Residing<'a, 'p> {
    /// The plan the seats are computed over, and the file they name.
    walking: Walking<'a>,
    /// Registers live before each planned step, including every back edge.
    arriving: &'a [u32],
    /// Filled with whether each step's base was last written by a load.
    loaded: &'p mut Vec<bool>,
}

/// The plan [`promotable`] runs over, and what it fills.
struct Promoting<'a, 'p> {
    /// The plan the answer is computed over.
    walking: Walking<'a>,
    /// Filled with whether each step addresses a cell the walk established.
    at_cell: &'p mut Vec<bool>,
}

/// One position of a plan, and where the positions it reaches are written.
///
/// `indices` and `position` are a slice and an index into the numbering that
/// slice spells, and they stood beside one another with nothing but their
/// types between them.
struct Successors<'a, 'p> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// The step index each planned position names, in ascending order.
    indices: &'a [u32],
    /// Which position of the plan is being left.
    position: usize,
    /// Filled with the positions that position reaches.
    into: &'p mut Vec<usize>,
}

/// The positions [`reaches`] starts from, and where what it reached is marked.
///
/// `indices` is a numbering of steps and `from` a set of positions in that
/// numbering. Both are slices of an unsigned integer, they stood side by side,
/// and a call with them the other way round walks the plan from whichever
/// positions the *step numbers* happened to name.
struct Reaching<'a, 'p> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The surviving steps of one body, in the order the record spells them.
    plan: &'a [(u32, Shape)],
    /// The step index each planned position names, in ascending order.
    indices: &'a [u32],
    /// The positions the walk starts from.
    from: &'a [usize],
    /// A position the walk stops at, where there is one.
    blocked: Option<usize>,
    /// Marked at every position the walk reached.
    seen: &'p mut Vec<bool>,
}

/// The plan [`settles`] runs the fixed point over, and the two it fills.
struct Settling<'a, 'p> {
    /// The plan the fixed point runs over.
    walking: Walking<'a>,
    /// The step index each planned position names, in ascending order.
    indices: &'a [u32],
    /// How far the frame this body opened reaches.
    frame_bytes: i64,
    /// Filled with what each register is known to hold at each position.
    states: &'p mut Vec<Vec<Known>>,
    /// Marked at every position the fixed point reached.
    visited: &'p mut Vec<bool>,
}

/// Answers the integer registers one step reads and the ones it writes.
///
/// The directions are the ones the emission below acts on, read off the same
/// shapes: whatever slot a shape hands a machine as the register it writes is
/// the slot named as written here. A shape [`surrenders`] answers for stays out
/// of this question.
///
/// Every shape is named and there is no `_` arm. A catch-all here answered
/// `(EVERY_REGISTER, 0)`, and the half of that which is safe is the reading
/// half: surrendering the reads costs an optimisation, while **claiming a
/// shape writes nothing costs correctness** — a shape added tomorrow that
/// writes a register would have every later reader believe the old value
/// survived it, and the catch-all would have said so without anybody writing
/// it down. Named, the shape that joins is a compile error here.
fn traffic(named: &Moving<'_>) -> Traffic {
    let &Moving {
        directed: Directed { shape, step },
        width,
    } = named;
    let bit = |slot: usize| {
        integer_bit(&Slot {
            naming: Naming { step, file: width },
            slot,
        })
    };
    match shape {
        Shape::Folded | Shape::Jump => Traffic {
            reads: 0,
            writes: 0,
        },
        Shape::Constant | Shape::FramePointer | Shape::ReturnAddress => {
            Traffic {
                reads: 0,
                writes: bit(0),
            }
        }
        Shape::Move
        | Shape::Unary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_) => Traffic {
            reads: bit(1),
            writes: bit(0),
        },
        Shape::Load => Traffic {
            // Indexed and guarded accesses name more than a base. Bank
            // metadata excludes floating/vector operands and absent slots.
            reads: (1..SCHEMA_SLOTS).fold(0, |reads, slot| reads | bit(slot)),
            writes: bit(0),
        },
        Shape::Binary | Shape::Vector | Shape::Shuffle | Shape::Lane => {
            Traffic {
                reads: bit(1) | bit(2),
                writes: bit(0),
            }
        }
        Shape::Select => Traffic {
            reads: bit(1) | bit(2) | bit(3),
            writes: bit(0),
        },
        Shape::MultiplyAdd(_) => Traffic {
            reads: bit(1) | bit(2) | bit(3),
            writes: bit(0),
        },
        Shape::MultiplyAccumulate => Traffic {
            reads: bit(0) | bit(1) | bit(2) | bit(3),
            writes: bit(0),
        },
        Shape::Accumulate(_) => Traffic {
            reads: bit(0),
            writes: bit(0),
        },
        Shape::Store => Traffic {
            reads: (0..SCHEMA_SLOTS).fold(0, |reads, slot| reads | bit(slot)),
            writes: 0,
        },
        Shape::EpipeRunHost => Traffic {
            reads: bit(1) | bit(2) | bit(3),
            writes: bit(0),
        },
        Shape::IntegerSpill => Traffic {
            reads: bit(0),
            writes: 0,
        },
        Shape::IntegerRestore => Traffic {
            reads: 0,
            writes: bit(0),
        },
        Shape::Packet(effects) => Traffic {
            reads: match effects.reads {
                ::polyasm_format::packet::Reads::Context => bit(1),
                ::polyasm_format::packet::Reads::ContextAndOffset => {
                    bit(1) | bit(2)
                }
                ::polyasm_format::packet::Reads::StartAndEnd => bit(1) | bit(2),
            },
            writes: bit(0),
        },
        Shape::RuntimeWorkRead => Traffic {
            reads: 0,
            writes: bit(0),
        },
        Shape::RuntimeWorkAbort => Traffic {
            reads: bit(0),
            writes: 0,
        },
        Shape::RuntimeWorkWake => Traffic {
            reads: bit(0),
            writes: 0,
        },
        Shape::RuntimeWorkWakeCurrent => Traffic {
            reads: 0,
            writes: 0,
        },
        Shape::Branch => Traffic {
            reads: bit(0) | bit(1),
            writes: 0,
        },
        Shape::MemoryRun => match step.opcode {
            Opcode::MemoryCopy | Opcode::MemoryMove | Opcode::MemorySet => {
                Traffic {
                    reads: bit(0) | bit(1) | bit(2),
                    writes: 0,
                }
            }
            Opcode::MemoryCompare => Traffic {
                reads: bit(1) | bit(2) | bit(3),
                writes: bit(0),
            },
            Opcode::MemoryCopy8 | Opcode::MemoryCopy64 => Traffic {
                reads: bit(0) | bit(1),
                writes: 0,
            },
            _ => Traffic {
                reads: EVERY_REGISTER,
                writes: EVERY_REGISTER,
            },
        },
        Shape::AddWide
        | Shape::Atomic
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Fence
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::HostCall
        | Shape::MultiplyWide
        | Shape::Stopped
        | Shape::Return
        | Shape::Table(_)
        | Shape::Trap => Traffic {
            reads: EVERY_REGISTER,
            writes: 0,
        },
    }
}

/// Answers which registers a later step still reads, position by position.
///
/// `into` answers what is live where a step is arrived at, which is what a
/// landing's write-back owes its predecessors. `out` answers what is live
/// after it, which is what a transfer's write-back owes the edge it leaves on.
///
/// The equations are the ordinary ones, `into = read | (out & !written)` and
/// `out = union of into over the successors`, run backwards until nothing
/// moves. A single sweep answers this wrongly wherever a register is written
/// and read inside one turn of a loop: the read is reached again through the
/// back edge, and only the write that kills it before that read says so.
fn liveness(named: Liveness<'_, '_>) -> Result<()> {
    let Liveness {
        walking:
            Walking {
                bodies,
                plan,
                width,
            },
        arriving: into,
        leaving: out,
    } = named;
    let steps = plan.len();
    into.clear();
    out.clear();
    into.resize(steps, EVERY_REGISTER);
    out.resize(steps, EVERY_REGISTER);
    if width > u32::BITS.to_usize() {
        return Ok(());
    }

    let mut indices = Vec::with_capacity(steps);
    let mut read = Vec::with_capacity(steps);
    let mut written = Vec::with_capacity(steps);
    for (index, shape) in plan {
        indices.push(*index);
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let moved = match shape {
            Shape::FrameClose(framed) => match framed.banked() {
                Some(restored) => {
                    let stack = 1_u32 << STACK_POINTER.number();
                    Traffic {
                        reads: stack,
                        writes: stack | restored.word(),
                    }
                }
                None => Traffic {
                    reads: EVERY_REGISTER,
                    writes: 0,
                },
            },
            _ if surrenders(shape) => Traffic {
                reads: EVERY_REGISTER,
                writes: 0,
            },
            _ => self::traffic(&Moving {
                directed: Directed { shape, step },
                width,
            }),
        };
        read.push(moved.reads);
        written.push(moved.writes);
    }

    let at = |target: Option<u32>| -> Option<usize> {
        let resolved = bodies.live_within(target)?;
        indices.binary_search(&resolved).ok()
    };

    for slot in into.iter_mut() {
        *slot = 0;
    }
    for slot in out.iter_mut() {
        *slot = 0;
    }
    for _round in 0..LIVENESS_ROUNDS {
        let mut moved = false;
        for position in (0..steps).rev() {
            let Some((index, shape)) = plan.get(position) else {
                bail!(InvalidData, "a planned position names no step")
            };
            let Some(step) = bodies.steps().get(index.to_usize()) else {
                bail!(InvalidData, "a planned step names nothing in the arena")
            };
            let leaving = match (surrenders(shape), shape) {
                (true, _) => EVERY_REGISTER,
                (false, Shape::Jump) => match at(step.target) {
                    Some(there) => {
                        let Some(landed) = into.get(there).copied() else {
                            bail!(
                                InvalidData,
                                "a jump lands where no arriving set is held"
                            )
                        };
                        landed
                    }
                    None => EVERY_REGISTER,
                },
                (false, Shape::Branch) => {
                    let taken = match at(step.target) {
                        Some(there) => {
                            let Some(landed) = into.get(there).copied() else {
                                bail!(
                                    InvalidData,
                                    "a branch lands where no arriving set is \
                                     held"
                                )
                            };
                            landed
                        }
                        None => EVERY_REGISTER,
                    };
                    let next = match into.get(position + 1) {
                        Some(next) => *next,
                        None => EVERY_REGISTER,
                    };
                    taken | next
                }
                (false, _) => match into.get(position + 1) {
                    Some(next) => *next,
                    None => EVERY_REGISTER,
                },
            };
            let Some(reads) = read.get(position).copied() else {
                bail!(InvalidData, "a planned position names no read set")
            };
            let Some(writes) = written.get(position).copied() else {
                bail!(InvalidData, "a planned position names no written set")
            };
            let arriving = reads | (leaving & !writes);
            let Some(before) = out.get_mut(position) else {
                bail!(InvalidData, "a planned position holds no leaving set")
            };
            moved |= *before != leaving;
            *before = leaving;
            let Some(after) = into.get_mut(position) else {
                bail!(InvalidData, "a planned position holds no arriving set")
            };
            moved |= *after != arriving;
            *after = arriving;
        }
        if !moved {
            return Ok(());
        }
    }
    for slot in into.iter_mut() {
        *slot = EVERY_REGISTER;
    }
    for slot in out.iter_mut() {
        *slot = EVERY_REGISTER;
    }
    Ok(())
}

/// Answers, for each planned position, the cell the step directed before it
/// wrote and this step reads.
///
/// The machine chose a host register for that write and stored it into the
/// file; the read that follows is a load of an address whose contents stand
/// in that register. Naming the cell is a permission to skip the load. The
/// store stays, which is [`Machine::live`]'s question.
///
/// # Every position is answered
///
/// The vector is filled to the plan's length and [`None`] is written as often
/// as a cell is, because a machine holds this in one field and reads it back
/// at the next step, clearing it by this answer alone. A pass that spoke only
/// where something forwards would leave the last cell standing over every
/// step after it, and the machine would answer a load out of a host register
/// three steps of arithmetic had since overwritten.
///
/// # What is asked before a cell is named
///
/// Six, and each stops separately in its own arm, so a reader wanting to know
/// why a position answers `None` reads the arm:
///
/// - **Both positions issue exactly one directive.** A folded position emits
///   zero, so the step the machine last saw is somewhere further back and the
///   two stand apart in the instructions. A position that emits two (a
///   materialised constant, a multiply-add) puts a directive between the write
///   and the read, and the first of the two writes the very register the step
///   is about to read.
/// - **The reading position is free of landings and joins, or every edge into
///   it agrees about the cell.** A landing is a point another edge arrives at
///   carrying its own register file, so a cell named there is a claim about
///   every one of those edges, beyond the step spelled before it.
///
///   **This is where the whole of a measured guest's time is.**
///   `wasm-direct-example-polyasm-bench-guest` spends 42.9% of
///   `malloc-0-uninit-1000-x` in one body of twenty-nine instructions whose
///   loop is five: the counter is loaded out of its cell, added to, stored
///   back, compared against its bound out of the same cell, and branched on.
///   The load is the loop's landing, and the value is in the same host
///   register on both edges into it, because the store that put it there is
///   two instructions above the branch on the back edge and directly above
///   the fall-through.
///
///   [`agreeing`] is the question that lets those two in and keeps the rest
///   out, and what it asks of every edge besides the fall-through is stated
///   there.
/// - **Both positions keep the file to this body.** [`surrenders`] names the
///   ones that hand it over, and the list is the same one the liveness walk
///   reads: a call, a computed call, a host operation, a return, a trap and a
///   stop all leave the body, and a stop and a trap leave the row their step
///   names unspelled. A cell named across one of those is a host register
///   somebody else's code has written since.
/// - **The writing step stays in line.** Where it transfers, the position after
///   it is reached by falling through and also by whatever the transfer names,
///   and the cell holds on one path alone.
/// - **The writing step names exactly one cell, of a scalar file.** Every call,
///   frame directive, counted run and atomic reaches cells outside their
///   operands, and those answer `None` in place of a guess; a vector cell is
///   stopped for a different reason, which [`passes::writes_cell`] states.
/// - **The reading step reads that cell.** Bank and number both, for the reason
///   [`Forwarded`] carries the bank: a comparison over numbers alone would
///   answer *equal* for a float cell named against an integer store.
fn forwarding(named: Permitting<'_, '_>) -> Result<()> {
    let Permitting {
        walking: Walking { bodies, plan, .. },
        joined,
        naming,
        widening,
        forwarded: into,
    } = named;
    into.clear();
    into.resize(plan.len(), None);
    if !naming {
        return Ok(());
    }
    let mut reached = Vec::new();
    self::preceding(Preceding {
        bodies,
        plan,
        reached: &mut reached,
    })?;
    for position in 1..plan.len() {
        let Some((index, shape)) = plan.get(position) else {
            bail!(InvalidData, "a planned position holds no step")
        };
        let Some((before, earlier)) = plan.get(position - 1) else {
            bail!(InvalidData, "a planned position holds no step")
        };
        if shape.directives() != 1 || earlier.directives() != 1 {
            continue;
        }
        if self::hands_over(shape) || self::hands_over(earlier) {
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(written) = bodies.steps().get(before.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if written.transfers() {
            continue;
        }
        let Some(cell) = passes::writes_cell(written) else {
            continue;
        };
        if !passes::reads_cell(step, cell) {
            continue;
        }
        let arrived = step.landed
            || joined.get(position).copied().unwrap_or(true)
            || position == 0;
        if arrived
            && !self::agreeing(Agreeing {
                bodies,
                plan,
                reached: &reached,
                position,
                cell,
            })?
        {
            continue;
        }
        let Some(slot) = into.get_mut(position) else {
            bail!(InvalidData, "a planned position holds no answer")
        };
        *slot = Some(Forwarding {
            cell,
            standing: Standing::ThroughNextStep,
        });
    }
    if !widening {
        return Ok(());
    }
    for writer in 0..plan.len() {
        let Some((index, shape)) = plan.get(writer) else {
            bail!(InvalidData, "a planned position holds no step")
        };
        if shape.directives() != 1 || self::hands_over(shape) {
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if step.transfers() {
            continue;
        }
        let Some(cell) = passes::writes_cell(step) else {
            continue;
        };
        let Some(reader) = self::spans(&Spanning {
            bodies,
            plan,
            joined,
            writer,
            cell,
        })?
        else {
            continue;
        };
        let Some(after) = writer.checked_add(1) else {
            continue;
        };
        for position in after..=reader {
            let Some(slot) = into.get_mut(position) else {
                bail!(InvalidData, "a planned position holds no answer")
            };
            if slot.is_some() {
                continue;
            }
            *slot = Some(Forwarding {
                cell,
                standing: Standing::UntilCarrierWritten,
            });
        }
    }
    let mut computed: Vec<Forwarded> = Vec::new();
    for (index, shape) in plan.iter() {
        if matches!(shape, Shape::FrameOpen(_) | Shape::FrameClose(_)) {
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(cell) = passes::writes_cell(step) else {
            continue;
        };
        if !computed.contains(&cell) {
            computed.push(cell);
        }
    }
    for position in 0..plan.len() {
        let Some(named) = into.get(position) else {
            bail!(InvalidData, "a planned position holds no answer")
        };
        if named.is_some() {
            continue;
        }
        let Some((index, shape)) = plan.get(position) else {
            bail!(InvalidData, "a planned position holds no step")
        };
        if shape.directives() != 1 || self::hands_over(shape) {
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if step.landed || joined.get(position).copied().unwrap_or(true) {
            continue;
        }
        let Some(cell) = self::arriving(&Arriving {
            step,
            computed: &computed,
        }) else {
            continue;
        };
        let Some(slot) = into.get_mut(position) else {
            bail!(InvalidData, "a planned position holds no answer")
        };
        *slot = Some(Forwarding {
            cell,
            standing: Standing::UntilCellWritten,
        });
    }
    Ok(())
}

/// Everything [`arriving`] reads about one step.
struct Arriving<'a> {
    /// The step whose operands are being read.
    step: &'a Step,
    /// The cells some step of this record leaves a value in.
    computed: &'a [Forwarded],
}

/// Answers the cell one step reads that every step of its record leaves
/// uncomputed.
///
/// **The value that arrives by being loaded.** Two arms of [`Standing`] name a
/// window a *write* opened: a step computed the value, the machine chose a host
/// register to write it out of, and the permission is to read that register
/// back. A cell the record leaves unwritten opens its window by the load, and
/// this arm names that permission: the guest's allocator reads its frame cell
/// nine hundred and seventeen times in `malloc` and two hundred and thirty-six
/// times in `free` under exactly that shape.
///
/// The frame directives are left out of the computed set on purpose, and they
/// are the reason this answers anything. They *do* write the cell —
/// [`passes::writes_cell`] says so, off
/// [`::polyasm_format::frame::frames_cell`] — but the machine writes it
/// straight into memory out of no host register, and it reports that write as
/// [`::polytime_core::machine::Overwritten::Cell`], which ends the window and
/// opens nothing. Counting them as computing the cell would say the record
/// produces a value it only ever moves.
///
/// # What the walk owes here
///
/// It owes that every step of the record leaves the cell unwritten out of the
/// register the permission is read against, which is the set above. The *run*
/// between the load and the read is the machine's: a call, a return, a stop and
/// a spelling the machine leaves unreadable all arrive as
/// [`::polytime_core::machine::Overwritten::Parted`], and `Forwarding::stands`
/// declines every one of them. That is the arm's own statement: a permission
/// named where the window has ended is stopped by the window rule at the step
/// that asks.
///
/// A landing is stopped all the same, and by the walk, ahead of the machine.
/// The machine ends a window at one too; the walk stops it because a cell named
/// at a landing is a different claim with a different count: it says the value
/// stands in a host register on **every** edge in, and the arm that makes that
/// claim is [`agreeing`], whose population is held to a bound beside this
/// crate. A permission named here at a landing would be counted against that
/// bound and move it without the claim being made.
///
/// The lowest slot answers, so the cell named is the same one whichever order a
/// row spells its operands in. The destination is skipped where the walk names
/// it, for [`passes::reads_cell`]'s reason: a row naming its own destination at
/// slot zero is writing that cell.
///
/// The integer file alone. A forwarded cell is a value one host register
/// holds, and the register cache that takes this permission reads the integer
/// file; a float or vector cell answered here would be a permission over a
/// file the machine keeps somewhere else.
fn arriving(named: &Arriving<'_>) -> Option<Forwarded> {
    let &Arriving { step, computed } = named;
    let skip = usize::from(passes::writes_cell(step).is_some());
    step.opcode
        .banks()
        .slots()
        .iter()
        .zip(step.regs.iter())
        .skip(skip)
        .filter_map(|(bank, register)| match (bank, register) {
            (Some(Bank::Integer), Some(register)) => Some(Forwarded {
                bank: Bank::Integer,
                register: *register,
            }),
            _ => None,
        })
        .find(|cell| !computed.contains(cell))
}

/// Answers the last position one written cell is still read out of a host
/// register at, where that is further along than the step directed next.
///
/// The run starts at the position after the writer and stops at the first
/// position that ends it. Every position of it owes what [`Emitter::forwarded`]
/// lists of a permission that spans more than one pair, and each is asked here:
///
/// - **It issues exactly one directive**, for [`forwarding`]'s reason: a
///   position that emits two puts a directive outside the walk's sight between
///   the steps the machine is being asked about.
/// - **It keeps the file to this body.** [`surrenders`] names the ones that
///   hand it over, and a run crossing one is a host register somebody else's
///   code has written since.
/// - **It is free of landings and joins.** Another edge arriving anywhere in
///   the run carries its own file, and what the machine holds on the way in
///   differs from what it holds on the way round.
/// - **The walk names what it writes.** A step whose write answers neither a
///   cell nor the empty set writes registers outside its operands, and a run
///   crossing one is a claim about a file the walk left unread.
///
/// The run also stops **after** the first position that writes the cell itself:
/// past that the value in the file is the new one and the host register holds
/// the old. That position still reads the cell at times (a step that adds to a
/// counter reads it and writes it), so it is the run's last position.
///
/// [`None`] where no position of the run reads the cell, and where the only
/// one that does is the step directed next: the first is a permission nothing
/// would take, and the second is what the narrow arm above already named, at
/// the [`Standing`] it has always been measured at.
fn spans(named: &Spanning<'_>) -> Result<Option<usize>> {
    let &Spanning {
        bodies,
        plan,
        joined,
        writer,
        cell,
    } = named;
    let Some(first) = writer.checked_add(1) else {
        return Ok(None);
    };
    let mut reader = None;
    for position in first..plan.len() {
        let Some((index, shape)) = plan.get(position) else {
            bail!(InvalidData, "a planned position holds no step")
        };
        if shape.directives() != 1 || self::hands_over(shape) {
            break;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if step.landed || joined.get(position).copied().unwrap_or(true) {
            break;
        }
        let names = passes::writes_cell(step);
        if names.is_none() && !passes::writes_no_cell(step) {
            break;
        }
        if passes::reads_cell(step, cell) {
            reader = Some(position);
        }
        if names == Some(cell) {
            break;
        }
    }
    Ok(match reader {
        Some(position) if position > first => Some(position),
        Some(_) | None => None,
    })
}

/// Answers whether one schema slot of a step names one cell.
///
/// Both halves of the name are compared, for the reason
/// [`passes::reads_cell`] compares both and [`Forwarded`] states: the same
/// register number names one cell of the integer file and a different one of
/// the floating file, so a comparison over numbers alone answers *equal* for
/// a floating operand named against an integer cell.
///
/// A slot past the end of the step's schema names nothing rather than
/// answering for whatever the array holds there.
#[inline]
fn sources(named: &Sourced<'_>) -> bool {
    let &Sourced { step, slot, cell } = named;
    let banks: Banks = step.opcode.banks();
    banks.slots().get(slot).copied().flatten() == Some(cell.bank)
        && step.regs.get(slot).copied().flatten() == Some(cell.register)
}

/// Answers, for every planned position, the row it is directed as instead of
/// its own.
///
/// # Why a comparison
///
/// The permission [`forwarding`] names reaches **one** operand. A machine holds
/// the host register the step before wrote the cell out of, and the place that
/// register is still the one it wrote is the first time this row reads the
/// file; every later read of the row has instructions of that same row standing
/// in front of it. So a comparison whose forwarded cell is its *second* source
/// pays the reload the permission exists to close, and the permission is spent
/// on a read past its reach.
///
/// The registry states the row that performs the same comparison reading the
/// other source first, and directing that row with the two sources exchanged
/// puts the cell where the permission reaches. Forty rows answer, of which the
/// eight equality spellings answer themselves (an equality read the other way
/// round is the same row), and that is exactly the set this turns.
///
/// # What is asked before a row is turned
///
/// * **A cell is named here**, because the exchange moves that cell and nothing
///   else.
/// * **The step is directed as its own row.** [`Shape::Binary`] and
///   [`Shape::Branch`] are the two shapes that hand a machine the step's own
///   opcode and the step's own registers; every other shape spells a row this
///   walk chose, and turning the step's opcode would leave the spelled row as
///   it is and the registers exchanged under it.
/// * **The registry names a reversal**, which is what stops the immediate forms
///   and the stepped branches: those read one source out of the file and one
///   out of their own bytes, so a single source comes from the file.
/// * **The cell stands outside the first source**, because the permission
///   reaches it where it stands and an exchange would carry it away.
/// * **The cell stands in the second source.** A cell read at neither is a
///   destination the step writes, and a turn there moves zero cells.
///
/// # How this differs from an inverse
///
/// It stands apart from [`::polyasm_format::transfer::inverse`]. That one
/// branches exactly where the row falls through; this one keeps the comparison
/// and changes which source is read first. `BrIfXslt32` negates to
/// `BrIfXsgteq32` and reverses to `BrIfXsgt32`, and a walk that reached for the
/// negation would direct a body that runs and takes the other way round.
fn turning(named: Turning<'_, '_>) -> Result<()> {
    let Turning {
        walking: Walking { bodies, plan, .. },
        forwarded,
        naming,
        turned: into,
    } = named;
    into.clear();
    into.resize(plan.len(), None);
    if !naming {
        return Ok(());
    }
    for (position, (index, shape)) in plan.iter().enumerate() {
        let Some(Forwarding { cell, .. }) =
            forwarded.get(position).copied().flatten()
        else {
            continue;
        };
        if !matches!(shape, Shape::Binary | Shape::Branch) {
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(exchanged) = compose::reversed_form(step.opcode) else {
            continue;
        };
        let first = usize::from(passes::writes_cell(step).is_some());
        let Some(second) = first.checked_add(1) else {
            continue;
        };
        if self::sources(&Sourced {
            step,
            slot: first,
            cell,
        }) {
            continue;
        }
        if !self::sources(&Sourced {
            step,
            slot: second,
            cell,
        }) {
            continue;
        }
        let Some(slot) = into.get_mut(position) else {
            bail!(InvalidData, "a planned position holds no answer")
        };
        *slot = Some(Turned {
            opcode: exchanged,
            first,
            second,
        });
    }
    Ok(())
}

/// Answers one step's registers with the two sources a turn names exchanged.
///
/// Every slot the turn leaves unnamed stays where it stands. A comparison
/// writes its answer into the slot in front of its two sources and a turn is
/// about the sources alone, so a destination carried across is the same
/// register the step named, and a walk that moved it would write the guest's
/// answer into whichever register the comparison happened to read.
fn exchanged(
    named: &Exchanging<'_>,
) -> Result<[Option<Register>; SCHEMA_SLOTS]> {
    let &Exchanging {
        step,
        turned: Turned { first, second, .. },
    } = named;
    let (Some(head), Some(tail)) = (
        step.regs.get(first).copied(),
        step.regs.get(second).copied(),
    ) else {
        bail!(
            InvalidData,
            "a turned row names a source its operand schema does not"
        )
    };
    let mut registers = step.regs;
    let Some(slot) = registers.get_mut(first) else {
        bail!(
            InvalidData,
            "a turned row names a source its operand schema does not"
        )
    };
    *slot = tail;
    let Some(slot) = registers.get_mut(second) else {
        bail!(
            InvalidData,
            "a turned row names a source its operand schema does not"
        )
    };
    *slot = head;
    Ok(registers)
}

/// Answers, for every planned position, which positions reach it.
///
/// One forward sweep over the plan, pushing the position being left onto every
/// position it reaches. [`arrivals`] is the same sweep counting in place of
/// keeping, and everything it says about the exactness of the count holds here
/// of the list: every transfer this backend plans names a step of the same
/// record, and a shape whose target stays unresolved belongs to a body this
/// backend stops at.
///
/// The record's own entry stays off every list. A caller's edge arrives at
/// position zero carrying a file outside this walk's sight, and the one reader
/// of this stops position zero outright, apart from reading an empty list as
/// "zero arrivals here".
fn preceding(named: Preceding<'_, '_>) -> Result<()> {
    let Preceding {
        bodies,
        plan,
        reached: into,
    } = named;
    into.clear();
    into.resize_with(plan.len(), Vec::new);
    let mut indices = Vec::with_capacity(plan.len());
    for (index, _) in plan {
        indices.push(*index);
    }
    let mut next = Vec::new();
    for position in 0..plan.len() {
        self::successors(Successors {
            bodies,
            plan,
            indices: &indices,
            position,
            into: &mut next,
        })?;
        for there in next.iter() {
            let Some(slot) = into.get_mut(*there) else {
                bail!(InvalidData, "a successor names no planned position")
            };
            slot.push(position);
        }
    }
    Ok(())
}

/// Answers whether every edge into one landing leaves the same cell in the
/// same host register.
///
/// The fall-through edge is the machine's own question. The machine wrote the
/// cell out of a host register one instruction ago and knows which register
/// that was, so this asks of it what [`forwarding`] asked of the step spelled
/// before the landing, and nothing more.
///
/// Every other edge is this walk's, and it is stopped unless all of the
/// following hold. Each closes a way the value would otherwise stand somewhere
/// else by the time control arrives:
///
/// - **The landing is past the record's first position.** A caller's edge
///   arrives at the first position carrying a file outside this walk's sight.
/// - **The cell is of the integer file.** It is the one bank a machine reads
///   this permission for, and the one whose host register this reasons about.
/// - **The landing's own step writes that same cell.** This is what makes the
///   landing the last writer of the cell on every way round: the stretch below
///   writes zero cells, so the value in the host register when control leaves
///   the back edge is the one the landing itself put there.
/// - **Every other edge comes from at or after the landing.** An edge from
///   earlier in the record is a path that bypassed the landing's own store, and
///   what it carries is whatever its own last step left.
/// - **The stretch that edge runs through carries the cell untouched**, which
///   is [`running`]'s question.
fn agreeing(named: Agreeing<'_>) -> Result<bool> {
    let Agreeing {
        bodies,
        plan,
        reached,
        position,
        cell,
    } = named;
    let Some(previous) = position.checked_sub(1) else {
        return Ok(false);
    };
    if cell.bank != Bank::Integer {
        return Ok(false);
    }
    let Some((index, _)) = plan.get(position) else {
        bail!(InvalidData, "a planned position holds no step")
    };
    let Some(step) = bodies.steps().get(index.to_usize()) else {
        bail!(InvalidData, "a planned step names nothing in the arena")
    };
    if passes::writes_cell(step) != Some(cell) {
        return Ok(false);
    }
    let Some(edges) = reached.get(position) else {
        bail!(InvalidData, "a planned position holds no arriving edges")
    };
    for edge in edges {
        if *edge == previous {
            continue;
        }
        if *edge < position {
            return Ok(false);
        }
        if !self::running(Running {
            bodies,
            plan,
            reached,
            from: position,
            to: *edge,
            cell,
        })? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Answers whether one back edge's stretch leaves the cell where the landing
/// put it.
///
/// The stretch is every position after the landing up to and including the
/// transfer that goes back to it. Control that arrives at the landing along
/// that edge walked the landing's own step (which wrote the cell) and then
/// exactly these, so what is asked of them is that each leaves the value in
/// place on its way past.
///
/// - **Each is reached from the position before it alone.** A position some
///   other edge also arrives at is a way into the stretch that bypassed the
///   landing's store, and a position the record's own entry reaches is another.
///   The list [`preceding`] answers is compared whole, so one reading stops
///   both.
/// - **Each writes zero cells.** [`passes::writes_no_cell`], apart from "writes
///   some cell besides this one": a machine forms every answer it writes into
///   the file in a host register first, and that register is the one this
///   permission is about.
/// - **Each keeps the file to this body**, which is the same [`surrenders`] the
///   rest of this walk reads.
/// - **Each is a jump naming zero registers, or a branch comparing this very
///   cell against an immediate that fits a doubleword.** This is the narrow
///   part, and it is narrow because the question underneath it is a machine's:
///   *does the instruction this becomes write the register the machine forms
///   its answers in?* A jump with zero operands spells one transfer. A branch
///   that compares a cell against a doubleword immediate spells the comparison
///   against the cell's own address in the file and reads zero values into a
///   register, which is what the five instructions this whole extension exists
///   for do, and it is why the counter's cell survives the comparison that
///   stands between its store and the branch. A branch naming a second
///   register, or one whose immediate is wider than the comparison spells, is a
///   value a machine forms somewhere first, and this stops both in place of
///   guessing where.
fn running(named: Running<'_>) -> Result<bool> {
    let Running {
        bodies,
        plan,
        reached,
        from,
        to,
        cell,
    } = named;
    for member in (from + 1)..=to {
        let Some(edges) = reached.get(member) else {
            bail!(InvalidData, "a planned position holds no arriving edges")
        };
        let Some(only) = member.checked_sub(1) else {
            return Ok(false);
        };
        if edges.as_slice() != [only] {
            return Ok(false);
        }
        let Some((index, shape)) = plan.get(member) else {
            bail!(InvalidData, "a planned position holds no step")
        };
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if step.landed {
            return Ok(false);
        }
        if !passes::writes_no_cell(step) {
            return Ok(false);
        }
        if self::hands_over(shape) {
            return Ok(false);
        }
        match shape {
            Shape::Jump => {
                if step.regs.iter().any(Option::is_some) {
                    return Ok(false);
                }
            }
            Shape::Branch => {
                if !crate::schema::schema(step.opcode).compares_immediate {
                    return Ok(false);
                }
                if i32::try_from(step.immediate).is_err() {
                    return Ok(false);
                }
                let banks = step.opcode.banks();
                let spared = banks.slots().iter().zip(step.regs.iter()).all(
                    |(bank, named)| match named {
                        None => true,
                        Some(register) => {
                            *bank == Some(cell.bank)
                                && *register == cell.register
                        }
                    },
                );
                if !spared {
                    return Ok(false);
                }
            }
            Shape::Accumulate(_)
            | Shape::AddWide
            | Shape::Atomic
            | Shape::Binary
            | Shape::BinaryConstant
            | Shape::BinaryMaterialised(_)
            | Shape::Call(_)
            | Shape::CallIndirect
            | Shape::Constant
            | Shape::Fence
            | Shape::Folded
            | Shape::FrameClose(_)
            | Shape::FrameOpen(_)
            | Shape::FramePointer
            | Shape::HostCall
            | Shape::EpipeRunHost
            | Shape::IntegerSpill
            | Shape::IntegerRestore
            | Shape::Packet(_)
            | Shape::RuntimeWorkRead
            | Shape::RuntimeWorkAbort
            | Shape::RuntimeWorkWake
            | Shape::RuntimeWorkWakeCurrent
            | Shape::Lane
            | Shape::Load
            | Shape::MemoryRun
            | Shape::Move
            | Shape::MultiplyAccumulate
            | Shape::MultiplyAdd(_)
            | Shape::MultiplyWide
            | Shape::Stopped
            | Shape::Return
            | Shape::ReturnAddress
            | Shape::Select
            | Shape::Shuffle
            | Shape::Store
            | Shape::Table(_)
            | Shape::Trap
            | Shape::Unary
            | Shape::Vector => return Ok(false),
        }
    }
    Ok(true)
}

/// Answers, position by position, whether a step sits on a chain some loop
/// carries around its own back edge.
///
/// Two additions that compute the same number are two different instructions
/// to this host. A three-operand form spells the sum with zero copies ahead of
/// it, where a two-operand one needs a copy, so it is one instruction where the
/// pair is two; it is also longer in latency and narrower in the ports it
/// issues on, while the copy it removes is the kind this host's renamer
/// answers at zero execution cost. Which of the two is cheaper is therefore a
/// property of what the addition's answer is waited on by, apart from the
/// addition itself: a sum whose own operand is the previous turn's sum is a
/// distance every turn of the loop pays, and a sum every turn leaves unwaited
/// is paid for in instructions alone.
///
/// So the question this answers is which sums the loop waits a turn for. A
/// register a loop *carries* is one that is live where the loop is arrived at
/// and written somewhere inside it: the turn reads what the previous turn
/// left, which is the definition of going round. A step whose written register
/// is carried and whose read registers include a carried one is a link of that
/// cycle. A step that reads a carried register and writes one the next turn
/// leaves unread hangs off the cycle, and a step that writes a carried
/// register out of uncarried values begins the value afresh every turn; the
/// cycle waits on neither.
///
/// A back edge is an edge to a position at or before the one it leaves, which
/// this plan's own numbering makes exact: [`plan`] holds the surviving steps
/// in the order the record spells them and [`successors`] answers a transfer
/// in that same numbering, so an edge that stays put or goes back is an edge
/// that goes round. The span between the two ends is taken as the loop, which
/// names more positions than the loop holds wherever a body sits between the
/// header and the back edge outside the loop's reach. Every such position
/// adds registers to the carried set alone, and a register carried in excess
/// moves a step onto a chain alone, which is the machine's default answer.
///
/// A width wider than one bit per register answers every position chained,
/// which leaves the machine at its default.
fn chained(named: Chaining<'_, '_>) -> Result<()> {
    let Chaining {
        walking:
            Walking {
                bodies,
                plan,
                width,
            },
        arriving,
        chained: into,
    } = named;
    let steps = plan.len();
    into.clear();
    into.resize(steps, true);
    if width > u32::BITS.to_usize() {
        return Ok(());
    }
    for slot in into.iter_mut() {
        *slot = false;
    }

    let mut indices = Vec::with_capacity(steps);
    let mut read = Vec::with_capacity(steps);
    let mut written = Vec::with_capacity(steps);
    for (index, shape) in plan {
        indices.push(*index);
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let moved = match surrenders(shape) {
            true => Traffic {
                reads: EVERY_REGISTER,
                writes: 0,
            },
            false => self::traffic(&Moving {
                directed: Directed { shape, step },
                width,
            }),
        };
        read.push(moved.reads);
        written.push(moved.writes);
    }

    let mut next = Vec::new();
    for tail in 0..steps {
        self::successors(Successors {
            bodies,
            plan,
            indices: &indices,
            position: tail,
            into: &mut next,
        })?;
        for head in next.iter() {
            if *head > tail {
                continue;
            }
            let Some(span) = written.get(*head..=tail) else {
                bail!(InvalidData, "a back edge spans no planned position")
            };
            let mut defined = 0_u32;
            for writes in span {
                defined |= *writes;
            }
            let Some(entering) = arriving.get(*head).copied() else {
                bail!(
                    InvalidData,
                    "a back edge names a head holding no arriving set"
                )
            };
            let carried = entering & defined;
            if carried == 0 {
                continue;
            }
            for position in *head..=tail {
                let Some(writes) = written.get(position).copied() else {
                    bail!(
                        InvalidData,
                        "a spanned position names no written set"
                    )
                };
                let Some(reads) = read.get(position).copied() else {
                    bail!(InvalidData, "a spanned position names no read set")
                };
                if writes & carried == 0 || reads & carried == 0 {
                    continue;
                }
                let Some(slot) = into.get_mut(position) else {
                    bail!(InvalidData, "a spanned position holds no answer")
                };
                *slot = true;
            }
        }
    }
    Ok(())
}

/// Answers what one record asks of whatever runs it.
///
/// Every field is read off the steps that survived the passes, so what comes
/// back describes the body a machine would actually be handed, apart from the
/// one the frontend wrote. This is the half of a placement that belongs to the
/// program; the other half is what each machine says of itself, and a
/// [`::polytime_core::placement::Placement`] alone sees both.
///
/// Two of the fields come from beside the steps, and they are the two that say
/// where an attribute came from. `requested` is what the image claimed, which
/// carries zero weight on its own (an image is bytes and whoever holds the file
/// wrote them), and `plugin` answers what something that walked the IR states.
/// A build that assembled zero plugins states the empty set, so every machine
/// demanding a condition declines every record, which is why turning checks off
/// turns offloading off along with them.
///
/// Every register file is named where the needs are read. This asked "is any
/// slot a vector" and then "is any slot a float", which is two answers for
/// three files: a fourth would have set neither need, and a record wanting a
/// unit no machine was told about goes to whichever machine takes it. Named,
/// a file added to the registry is a compile error here. The vector answer
/// still wins over the float one, which is what the two checks said in the
/// order they were written, so nothing about the answer moves.
///
/// The divide need is [`::polyasm_format::fault::fault`]'s answer and no
/// longer eight names written out here. Those eight were a second copy of the
/// registry's own `Fault::Zero` family, kept in step by hand: a ninth divide
/// added to the format would have carried its fault declaration and still gone
/// to a machine that spells no divide, because nothing held this list to that
/// one. The format's judge already states the family is exactly these eight,
/// so the read is the declaration and the copy is gone.
pub fn demands<G>(named: &Demanding<'_, G>) -> Demands
where
    G: Guard + ?Sized,
{
    let &Demanding {
        bodies,
        body,
        plugin,
        requested,
    } = named;
    let mut answer = Demands {
        record: Some(body.record),
        requested,
        proven: plugin.proven(body.record),
        ..Demands::NONE
    };
    for step in bodies.window(body) {
        if !step.live {
            continue;
        }
        answer.steps += 1;
        if let Some(access) = passes::access(step.opcode) {
            let width = u32::from(access.width.bytes());
            if width > answer.widest_access {
                answer.widest_access = width;
            }
        }
        let mut named = Needs::empty();
        for bank in step.opcode.banks().slots().iter().flatten() {
            named |= match bank {
                Bank::Vector => Needs::VECTOR,
                Bank::Float => Needs::FLOATING,
                Bank::Integer => Needs::empty(),
            };
        }
        answer.needs |= match named.contains(Needs::VECTOR) {
            true => Needs::VECTOR,
            false => named,
        };
        if matches!(
            ::polyasm_format::fault::fault(step.opcode),
            Some(Fault::Zero)
        ) {
            answer.needs |= Needs::DIVIDE;
        }
        if matches!(step.opcode, Opcode::CallIndirectHost) {
            answer.needs |= Needs::HOST_CALL;
        }
        if matches!(step.opcode, Opcode::EpipeRunHost) {
            answer.needs |= Needs::HOST_CALL;
        }
        if matches!(step.opcode, Opcode::RuntimeWorkRead) {
            answer.needs |= Needs::HOST_CALL;
        }
        if matches!(step.opcode, Opcode::RuntimeWorkAbort) {
            answer.needs |= Needs::HOST_CALL;
        }
        if matches!(step.opcode, Opcode::RuntimeWorkWake) {
            answer.needs |= Needs::HOST_CALL;
        }
        if matches!(step.opcode, Opcode::RuntimeWorkWakeCurrent) {
            answer.needs |= Needs::HOST_CALL;
        }
        if matches!(step.opcode, Opcode::CallIndirect) {
            answer.needs |= Needs::INDIRECT_CALL;
        }
        if step.opcode == Opcode::AtomicFence
            || ::polyasm_format::access::access(step.opcode)
                .is_some_and(|shape| shape.atomic.is_some())
        {
            answer.needs |= Needs::ATOMIC;
        }
    }
    answer
}

/// Stops a step naming a register outside the machine's file.
///
/// PolyASM names thirty-two registers and a machine says how many ordinary
/// cells it holds, and this compares the two. A machine with a narrower file
/// handed a step that names past its end would reach off the end of an array
/// whose length is the whole point of `REGISTERS` being on the trait. The
/// distinguished integer [`STACK_POINTER`] is apart from the ordinary cells: an
/// emitter maps it to its machine's frame state, so a narrow file still admits
/// it as an address base.
///
/// Which slots hold a register is [`Banks`]'s answer, apart from a count. A
/// `PackedU6` shift keeps its amount in the third slot as a number up to
/// sixty-three, and the registry says so by leaving that slot unnamed, so every
/// one of those shifts passes. An unnamed slot decodes as zero and is skipped
/// here, so the numbers this reaches are exactly the ones the format calls
/// registers.
fn held<G>(named: &Holding<'_, G>) -> Result<()>
where
    G: Guard + ?Sized,
{
    let &Holding {
        step,
        registers,
        record,
        plugin,
    } = named;
    let banks: &Banks = &step.opcode.banks();
    if banks
        .slots()
        .iter()
        .zip(step.regs.iter())
        .filter(|(bank, _)| bank.is_some())
        .any(|(bank, register)| {
            register.is_some_and(|register| {
                usize::from(register.number()) >= registers
                    && !(*bank == Some(Bank::Integer)
                        && register == STACK_POINTER)
            })
        })
    {
        plugin.stopped(Stopped {
            site: Site {
                function: record,
                pc: step.pc,
            },
            stop: Stop::File,
        })?;
        bail!(
            InvalidInput,
            "a step names a register past the end of the file this machine \
             carries"
        )
    }
    Ok(())
}

/// Everything [`held`] reads.
///
/// `registers` and `record` are both plain counts, so each is named: each
/// arrives in its own field, and the step's registers are held against the
/// file's width.
struct Holding<'a, G>
where
    G: Guard + ?Sized,
{
    /// The step whose register numbers are being held to the file.
    step: &'a Step,
    /// How many registers the machine taking this body carries.
    registers: usize,
    /// The record the step belongs to, for a stop to name its site.
    record: u32,
    /// What is told which step named a register outside the file.
    plugin: &'a G,
}

/// The per-step answers every pass over a plan wrote, read at one position.
///
/// Each of these is filled to `plan.len()` by the pass that answers it, so a
/// position the plan holds is a position every one of them holds. Each is read
/// by index, and a mismatch between a pass and the plan is a stop at this one
/// place, apart from a substituted default: a substituted `EVERY_REGISTER`, an
/// unwritten count of zero or a step off the chain would be six decisions
/// invented where the passes and the plan part.
struct Parallel<'a> {
    /// What is live where each step is arrived at.
    arriving: &'a [u32],
    /// What is live after each step.
    leaving: &'a [u32],
    /// Whether more than one edge arrives at each step.
    joined: &'a [bool],
    /// The narrowed register set each landing is counted with.
    narrow: &'a [u32],
    /// Whether each step addresses a cell the walk established.
    at_cell: &'a [bool],
    /// Whether each step sits on a chain a loop carries round.
    chained: &'a [bool],
    /// Whether each step's address is formed from a register a load wrote.
    loaded: &'a [bool],
    /// The cell each step reads out of a host register, where one forwards.
    forwarded: &'a [Option<Forwarding>],
    /// The row each step is directed as instead of its own, where one is.
    turned: &'a [Option<Turned>],
    /// The position in the plan all eight are read at.
    position: usize,
}

/// One position's worth of [`Parallel`], read as one answer or none.
///
/// Eight reads and one absence. A position missing from any one of them is
/// the passes and the plan having come apart, and there is nothing to direct
/// after that; answering `None` once is what lets the caller say so in one
/// stop instead of seven substitutions nobody sees.
#[derive(Copy, Clone, Debug)]
struct Beside {
    /// What is live where this step is arrived at.
    arriving: u32,
    /// What is live after this step.
    leaving: u32,
    /// Whether more than one edge arrives here.
    joined: bool,
    /// The narrowed register set this landing is counted with.
    narrow: u32,
    /// Whether this step addresses a cell the walk established.
    at_cell: bool,
    /// Whether this step sits on a chain a loop carries round.
    chained: bool,
    /// Whether this step's address is formed from a register a load wrote.
    loaded: bool,
    /// The cell this step reads out of a host register, where one forwards.
    forwarded: Option<Forwarding>,
    /// The row this step is directed as instead of its own, where one is.
    turned: Option<Turned>,
}

impl Beside {
    /// Reads one position out of every pass's answer, or none.
    #[inline]
    fn at(named: &Parallel<'_>) -> Option<Self> {
        let &Parallel {
            arriving,
            leaving,
            joined,
            narrow,
            at_cell,
            chained,
            loaded,
            forwarded,
            turned,
            position,
        } = named;
        Some(Self {
            arriving: arriving.get(position).copied()?,
            leaving: leaving.get(position).copied()?,
            joined: joined.get(position).copied()?,
            narrow: narrow.get(position).copied()?,
            at_cell: at_cell.get(position).copied()?,
            chained: chained.get(position).copied()?,
            loaded: loaded.get(position).copied()?,
            forwarded: *forwarded.get(position)?,
            turned: *turned.get(position)?,
        })
    }
}

/// The machine that writes nothing down and counts what it is asked for.
///
/// [`crate::JitBackend::extent`] runs the very walk
/// [`crate::JitBackend::reach`] runs, against this, so the count it answers is
/// what the walk does, with no second description of it kept in step by
/// hand.
#[derive(Copy, Clone, Debug)]
pub struct Counting {
    /// What the machine being counted for spells.
    pub capabilities: Capabilities,
    /// How many directives are counted so far.
    pub directives: u32,
    /// The guest memory a counter hands out, which is none.
    pub linear: [u8; 0],
    /// The register file a counter hands out, which nothing reads.
    pub registers: [u64; REGISTER_SET_WIDTH],
    /// The most directives any one record has taken.
    pub widest: u32,
    /// How many records are opened.
    pub records: u32,
    /// How many directives the record now open has taken.
    pub opened: u32,
}

impl Default for Counting {
    /// A counter that has counted nothing, for a machine that spells nothing.
    ///
    /// Written out by hand because the register file is wider than the array
    /// lengths `Default` is written for. Every field is named, which is why
    /// this stands in place of a `new`: a caller choosing what its counter
    /// spells writes that field alone, and every other field starts empty.
    #[inline]
    fn default() -> Self {
        Self {
            capabilities: Capabilities::default(),
            directives: 0,
            linear: [],
            registers: [0; REGISTER_SET_WIDTH],
            widest: 0,
            records: 0,
            opened: 0,
        }
    }
}

impl Counting {
    /// Answers how many records are opened.
    #[inline]
    pub const fn records(&self) -> u32 {
        self.records
    }

    /// Answers how many directives are issued.
    #[inline]
    pub const fn directives(&self) -> u32 {
        self.directives
    }

    /// Answers the most directives any one record took.
    #[inline]
    pub const fn widest(&self) -> u32 {
        self.widest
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
        _calling: ::polytime_core::environment::Calling<'_>,
    ) -> Result<usize> {
        bail!(Unsupported, "a counter runs nothing")
    }
}

/// Every row of the registry, counted as one directive.
///
/// The method names are the registry's own spelling behind `emit_`, outside
/// snake case by design: reading `emit_Xadd32` as the row `Xadd32` is the one
/// way to read it.
#[allow(non_snake_case)]
impl Emitter for Counting {
    /// The unit, because this machine holds its selection empty.
    ///
    /// The unit type is the truthful answer while [`Machine::select`] and
    /// [`Machine::finish`] are the stopping defaults: naming a real
    /// instruction here would say bytes come out of that pair, and none do.
    /// It becomes this target's own instruction when the lowering below moves
    /// into a selection.
    type Emit = ();

    /// The PolyASM register set, because a counter stops nothing.
    ///
    /// The spec's own width, so counting a walk admits every step a real
    /// machine takes; a narrower file here would make the count depend on this
    /// type in place of the program being counted.
    const REGISTERS: usize = REGISTER_SET_WIDTH;

    ::polyasm_format::opcode_registry!(counted_rows);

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
        Ok(self.opened.to_usize())
    }

    /// Stops, because a counter selects no instruction.
    ///
    /// The walk this counts issues directives alone, so a selection stops here;
    /// a counter answering one would say instructions come out of a machine
    /// that writes zero bytes.
    #[inline]
    fn select(
        &self,
        _selecting: ::polytime_core::machine::Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        bail!(Unsupported, "a counter selects no instruction")
    }

    /// Stops, for the reason [`Emitter::select`] does here.
    #[inline]
    fn finish(
        &self,
        _finishing: ::polytime_core::machine::Finishing<'_, Self::Emit>,
    ) -> Result<usize> {
        bail!(Unsupported, "a counter writes no byte")
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step: _ } = labeled;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, _called: Called) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }
}

/// What one guest register holds, wherever a walk names it.
///
/// Three answers, apart from a lattice: a walk needs to know which registers
/// form an address inside the record's own frame, and the one arithmetic that
/// forms one is the stack pointer plus a number. Anything else is
/// [`Known::Nothing`], which is the answer that promotes zero cells.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Known {
    /// A value outside this walk's naming.
    Nothing,
    /// This number, and no address.
    Number(i64),
    /// This many bytes above the stack pointer the frame was opened at.
    Stack(i64),
}

/// Answers whether one step hands the guest's memory to somebody else.
///
/// A call, a computed call, a generic host operation, an ePipe host run, an
/// indivisible access and a fence all reach memory outside this walk's naming,
/// so a cell a host register stands for is written back before one and read
/// again after it. The four runtime work-lifecycle rows reach runtime state
/// alone, leaving guest memory as it stands, so each is explicitly answered
/// `false`.
const fn foreign(shape: &Shape) -> bool {
    match shape {
        Shape::Atomic
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Fence
        | Shape::HostCall => true,
        Shape::EpipeRunHost => true,
        Shape::IntegerSpill | Shape::IntegerRestore | Shape::Packet(_) => false,
        Shape::RuntimeWorkRead => false,
        Shape::RuntimeWorkAbort => false,
        Shape::RuntimeWorkWake => false,
        Shape::RuntimeWorkWakeCurrent => false,
        Shape::Accumulate(_)
        | Shape::AddWide
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Branch
        | Shape::Constant
        | Shape::Folded
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::FramePointer
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::MultiplyWide
        | Shape::Stopped
        | Shape::Return
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Table(_)
        | Shape::Trap
        | Shape::Unary
        | Shape::Vector => false,
    }
}

/// One directed step of a plan, held against every body the program carries.
///
/// The two halves a divergence question needs, each underivable from the other:
/// the step names a record and the arena alone knows which body that record is
/// and which of its steps survived. They are a `&Bodies` and a [`Directed`],
/// two distinct types, and they stand named because the shape travels with the
/// step: the answer is about a *direct* call alone, and the walk's shape is
/// what says the step was directed as one.
#[derive(Copy, Clone, Debug)]
struct Entering<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The step and what it is directed as.
    directed: Directed<'a>,
}

/// Answers whether the body one step enters arrives back after it.
///
/// A call that leaves for good hands this record's frame address to zero later
/// steps of this record, because this record goes on to do nothing: every step
/// below the call is unreachable through it, and the cell a register stands for
/// is written back before the call is entered, so the callee reads what the
/// body last wrote and whatever it does with the address afterwards is written
/// into memory this record leaves unread. So a divergent call is apart from an
/// escape, and that keeps two thirds of the records this walk is asked about
/// open.
///
/// Divergence is read off the callee's own steps, apart from [`Body::answers`],
/// which is the count of registers a return occupies and is `None` wherever the
/// image declared none: a body that returns zero registers and a body that
/// leaves for good answer that field the same way. What tells them apart is
/// whether the body spells a return, and [`Opcode::Ret`] is the one row that
/// does: [`::polyasm_format::transfer::onward`] answers `Leaves` for it by
/// name, every other row that leaves reaches a target inside its own body, and
/// a body with zero returns in it holds zero roads back to its caller.
///
/// Every answer outside this reading is `true`, which is the reading that
/// escapes: a shape apart from a direct call, a call whose record every body
/// leaves unclaimed, and a body whose steps all died are all answered as coming
/// back. A body that stands there with steps in it and zero returns among them
/// alone is answered as leaving for good.
fn comes_back(named: &Entering<'_>) -> bool {
    let &Entering {
        bodies,
        directed: Directed { shape, step },
    } = named;
    if !matches!(shape, Shape::Call(_)) {
        return true;
    }
    let Ok(record) = bodies.entered(step) else {
        return true;
    };
    let Some(body) = bodies.bodies().iter().find(|body| body.record == record)
    else {
        return true;
    };
    let mut stands = false;
    for step in bodies.window(body) {
        if !step.live {
            continue;
        }
        stands = true;
        if matches!(step.opcode, Opcode::Ret) {
            return true;
        }
    }
    !stands
}

/// Answers the integer registers one step reads, for the escape question.
///
/// Apart from [`traffic`] because that answers `EVERY_REGISTER` wherever a
/// shape's operands stay unnamed, and a set that names every register would
/// call every frame address escaped. The shapes it leaves unnamed each read a
/// bounded list, and a frame opening or closing reads the stack pointer and
/// keeps it in, which is why those two answer the empty set.
fn escapes_through(named: &Moving<'_>) -> u32 {
    let &Moving {
        directed: Directed { shape, step },
        width,
    } = named;
    let bit = |slot: usize| {
        integer_bit(&Slot {
            naming: Naming { step, file: width },
            slot,
        })
    };
    match shape {
        Shape::FrameOpen(_)
        | Shape::FrameClose(_)
        | Shape::Fence
        | Shape::Stopped
        | Shape::Return
        | Shape::Trap => 0,
        Shape::Table(_) => bit(0),
        Shape::AddWide | Shape::MultiplyWide => {
            bit(0) | bit(1) | bit(2) | bit(3)
        }
        Shape::Call(carried) => {
            let mut named = 0_u32;
            for slot in 0..*carried {
                named |= bit(slot);
            }
            named
        }
        Shape::CallIndirect => bit(0),
        Shape::HostCall => {
            let mut named = 0_u32;
            for slot in 0..ARGUMENT_WINDOW {
                named |= match u32::try_from_usize(slot) {
                    Some(register) if slot < width => 1_u32 << register,
                    Some(_) | None => 0,
                };
            }
            named
        }
        Shape::EpipeRunHost => bit(1) | bit(2),
        Shape::IntegerSpill | Shape::IntegerRestore | Shape::Packet(_) => 0,
        Shape::RuntimeWorkRead => 0,
        Shape::RuntimeWorkAbort => 0,
        Shape::RuntimeWorkWake => 0,
        Shape::RuntimeWorkWakeCurrent => 0,
        Shape::Accumulate(_)
        | Shape::Atomic
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Branch
        | Shape::Constant
        | Shape::Folded
        | Shape::FramePointer
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Unary
        | Shape::Vector => {
            traffic(&Moving {
                directed: Directed { shape, step },
                width,
            })
            .reads
        }
    }
}

/// Answers the integer registers one step hands an address through.
///
/// [`escapes_through`] answers what a step *reads*, which is the question a
/// value leaking into arithmetic asks. This one asks something else: which
/// registers a body entered from here still sees. The two part company at every
/// call, because `Call1` through `Call4` are a call *and* the moves before it:
/// the registers they name are the **sources** of those moves, and what the
/// entered body reads are the destinations, which the convention fixes at the
/// first [`::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS`] of the
/// file. A plain `Call` names zero registers and moves zero values, which is
/// what a caller writes once it has placed its arguments in those same
/// registers. So the answer at a call is that window together with whatever the
/// step names beside it, a bounded part of the file.
///
/// [`INTEGER_ARGUMENT_REGISTERS`] is the bytecode specification's own number: a
/// caller and a callee compiled by different engines place the same argument in
/// the same register, so a body outside this walk still reads its arguments
/// there. An argument past the window arrives as an address in the last
/// register of it, which is inside the window and answered by it.
///
/// What this takes out is the stack pointer. It carries `Known::Stack(0)`
/// from the frame opening to the end of the body, so an answer that counted
/// every register holding a frame address counted the stack pointer at every
/// call in every record that opens a frame. An entered body moves the stack
/// pointer down before it touches anything and its own frame stands below
/// where this one ends, so the address it is handed there reaches nothing
/// this record owns.
///
/// [`Shape::Atomic`] and [`Shape::Fence`] enter zero bodies and hand nothing to
/// anybody, but each stands apart from the placed accesses and both reach
/// memory outside this walk's model, so every register they form an address out
/// of is answered as one they reach. Every shape that stays inside the body
/// hands nothing over, and the escape a value makes through one of those is
/// [`escapes_through`]'s answer.
fn hands_an_address(named: &Moving<'_>) -> u32 {
    let &Moving {
        directed: Directed { shape, step },
        width,
    } = named;
    let bit = |slot: usize| {
        integer_bit(&Slot {
            naming: Naming { step, file: width },
            slot,
        })
    };
    let mut window = 0_u32;
    for register in
        0..::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS.min(width)
    {
        window |= match u32::try_from_usize(register) {
            Some(slot) => 1_u32 << slot,
            None => 0,
        };
    }
    match shape {
        Shape::Call(carried) => {
            let mut handed = window;
            for slot in 0..*carried {
                handed |= bit(slot);
            }
            handed
        }
        Shape::CallIndirect => window | bit(0),
        Shape::HostCall => window,
        Shape::EpipeRunHost => bit(1) | bit(2),
        Shape::IntegerSpill | Shape::IntegerRestore | Shape::Packet(_) => 0,
        Shape::RuntimeWorkRead => 0,
        Shape::RuntimeWorkAbort => 0,
        Shape::RuntimeWorkWake => 0,
        Shape::RuntimeWorkWakeCurrent => 0,
        Shape::Atomic | Shape::Fence => EVERY_REGISTER,
        Shape::Accumulate(_)
        | Shape::AddWide
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Branch
        | Shape::Constant
        | Shape::Folded
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::FramePointer
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::MultiplyWide
        | Shape::Stopped
        | Shape::Return
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Table(_)
        | Shape::Trap
        | Shape::Unary
        | Shape::Vector => 0,
    }
}

/// Answers the integer registers one step writes, where the walk names them.
///
/// A shape [`foreign`] answers for is left out: what it writes is the callee's
/// answer, and every promoted access stays unreachable from one, so every
/// promotion rests on values it leaves alone.
fn writes_of(named: &Moving<'_>) -> u32 {
    let &Moving {
        directed: Directed { shape, step },
        width,
    } = named;
    let bit = |slot: usize| {
        integer_bit(&Slot {
            naming: Naming { step, file: width },
            slot,
        })
    };
    match shape {
        Shape::AddWide | Shape::MultiplyWide => bit(0) | bit(1),
        Shape::Fence
        | Shape::Stopped
        | Shape::Return
        | Shape::Table(_)
        | Shape::Trap => 0,
        Shape::Atomic
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::HostCall => 0,
        Shape::EpipeRunHost => bit(0),
        Shape::IntegerSpill => 0,
        Shape::IntegerRestore | Shape::Packet(_) => bit(0),
        Shape::RuntimeWorkRead => bit(0),
        Shape::RuntimeWorkAbort => 0,
        Shape::RuntimeWorkWake => 0,
        Shape::RuntimeWorkWakeCurrent => 0,
        Shape::FrameOpen(_) | Shape::FrameClose(_) => {
            let register = ::polyasm_format::executable::STACK_POINTER;
            if usize::from(register.number()) < width {
                1_u32 << u32::from(register.number())
            } else {
                0
            }
        }
        Shape::Accumulate(_)
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Branch
        | Shape::Constant
        | Shape::Folded
        | Shape::FramePointer
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Unary
        | Shape::Vector => {
            traffic(&Moving {
                directed: Directed { shape, step },
                width,
            })
            .writes
        }
    }
}

/// Answers which positions one step reaches.
///
/// The successors are the walk's own, apart from the guest's: a transfer names
/// a step index and this answers the position that index was planned at, so a
/// reachability question is asked in the same numbering everything else here
/// uses.
///
/// Every shape is named, with zero `_` arms, for the reason [`traffic`] names
/// every shape and a sharper one: a catch-all here says "reaches the next step
/// alone", which is the one answer a shape that *transfers* must keep away
/// from. A transferring shape added later would take that answer silently, and
/// every set built on top of it (reachability, liveness, the registers a
/// machine is told it uses) would be built on a graph missing an edge.
fn successors(named: Successors<'_, '_>) -> Result<()> {
    let Successors {
        bodies,
        plan,
        indices,
        position,
        into,
    } = named;
    into.clear();
    let Some((index, shape)) = plan.get(position) else {
        bail!(InvalidData, "a planned position names no step")
    };
    let Some(step) = bodies.steps().get(index.to_usize()) else {
        bail!(InvalidData, "a planned step names nothing in the arena")
    };
    let at = |target: Option<u32>| -> Option<usize> {
        let resolved = bodies.live_within(target)?;
        indices.binary_search(&resolved).ok()
    };
    match shape {
        Shape::Stopped | Shape::Return | Shape::Trap => {}
        Shape::Jump => {
            if let Some(there) = at(step.target) {
                into.push(there);
            }
        }
        Shape::Table(_) => {
            let held = bodies.owning(*index);
            for arm in bodies.table(step) {
                let flat = held.and_then(|held| {
                    steps::program_target(steps::Rebasing {
                        index: *arm,
                        window: held,
                    })
                });
                if let Some(there) = at(flat) {
                    into.push(there);
                }
            }
        }
        Shape::Branch => {
            if let Some(there) = at(step.target) {
                into.push(there);
            }
            if position + 1 < plan.len() {
                into.push(position + 1);
            }
        }
        Shape::Accumulate(_)
        | Shape::AddWide
        | Shape::Atomic
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Constant
        | Shape::Fence
        | Shape::Folded
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::FramePointer
        | Shape::HostCall
        | Shape::EpipeRunHost
        | Shape::IntegerSpill
        | Shape::IntegerRestore
        | Shape::Packet(_)
        | Shape::RuntimeWorkRead
        | Shape::RuntimeWorkAbort
        | Shape::RuntimeWorkWake
        | Shape::RuntimeWorkWakeCurrent
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyAdd(_)
        | Shape::MultiplyWide
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Unary
        | Shape::Vector => {
            if position + 1 < plan.len() {
                into.push(position + 1);
            }
        }
    }
    Ok(())
}

/// Answers, for every planned position, whether more than one edge arrives.
///
/// One forward sweep over the plan, adding one to every position each
/// position transfers to or falls into, with the record's own entry counted
/// against its first position. Nothing here is a fixpoint: an edge is a fact
/// about one step's shape and its target, and [`successors`] already answers
/// both.
///
/// A position zero edges reach is answered as reached by one. Zero edges means
/// the position is unreachable, and unreachable code is emitted whatever is
/// said about it; answering it as joined would cost a write-back in a body that
/// stays idle.
///
/// Every transfer this backend plans names a step of the same record, so the
/// count is exact. A shape whose target stays unresolved would contribute zero
/// edges and make a landing look less joined than it is, so an unresolved
/// target is stopped, apart from dropped: [`successors`] answers `Shape::Jump`
/// and `Shape::Branch` with zero targets only where the plan lacks such a step,
/// and that is a body this backend stops at.
fn arrivals(named: Arrivals<'_, '_>) -> Result<()> {
    let Arrivals {
        bodies,
        plan,
        joined: into,
    } = named;
    into.clear();
    into.resize(plan.len(), false);
    let mut indices = Vec::with_capacity(plan.len());
    for (index, _) in plan {
        indices.push(*index);
    }
    let mut counted = ::alloc::vec![0; plan.len()];
    if let Some(slot) = counted.first_mut() {
        *slot = slot.saturating_add(1);
    }
    let mut next = Vec::new();
    for position in 0..plan.len() {
        self::successors(Successors {
            bodies,
            plan,
            indices: &indices,
            position,
            into: &mut next,
        })?;
        for there in next.iter() {
            let Some(slot) = counted.get_mut(*there) else {
                bail!(InvalidData, "a successor names no planned position")
            };
            *slot = slot.saturating_add(1);
        }
    }
    for (position, slot) in into.iter_mut().enumerate() {
        *slot = match counted.get(position) {
            Some(edges) => *edges > 1,
            None => true,
        };
    }
    Ok(())
}

/// Whether this unary row guarantees a zero upper half.
///
/// The extension rows and the dedicated sixteen-bit byte reversal define a
/// complete zero-filled result, independently of the machine's encoding.
fn widening(named: &Directed<'_>) -> bool {
    let &Directed { shape, step } = named;
    matches!(shape, Shape::Unary)
        && matches!(
            step.opcode,
            Opcode::Bswap16 | Opcode::Zext8 | Opcode::Zext16 | Opcode::Zext32
        )
}

/// Answers, position by position, the guest registers every edge into that
/// position agrees are already counted narrow.
///
/// A machine that holds "this register's upper half is zero" holds it for as
/// long as it walked every instruction that writes the register. At a landing
/// another edge brings its own instructions, so the whole set is dropped there,
/// and a machine that has walked zero landings counts from what it walked.
///
/// This answers what the edges agree on, so the drop takes what they disagree
/// about alone. On `wasm-direct-example-polyasm-bench-guest` that is worth
/// **exactly zero bytes**: the image emitted with this answer read is
/// byte-identical to the one emitted without it, across 5,582 records. The
/// guest's 35,784 truncations whose operand and answer are one host register
/// are redundant because of the arithmetic *above* them, and the machine reads
/// that off its own operand size. The zero is kept because it is the
/// measurement: it says the run boundary is outside what this guest's
/// truncations wait on.
///
/// Each position carries the set every path into it
/// agrees on: an unreached position takes the first answer that arrives, and a
/// reached one keeps the intersection. Intersection is the only direction a set
/// moves after the first arrival, so a position changes at most thirty-two
/// times and the worklist empties. The record's own entry starts empty, because
/// a caller walked none of this body's steps.
///
/// A step [`widening`] names puts its written register in; every other write
/// takes its register out; and a step that [`surrenders`] the file empties the
/// set outright, because whoever the file is handed to writes any of it,
/// outside this walk's plan.
///
/// A width wider than one bit per register answers the empty set everywhere,
/// which leaves the machine at its default.
fn narrowed(named: Narrowing<'_, '_>) -> Result<()> {
    let Narrowing {
        walking:
            Walking {
                bodies,
                plan,
                width,
            },
        narrow: into,
    } = named;
    into.clear();
    into.resize(plan.len(), 0);
    if width > u32::BITS.to_usize() {
        return Ok(());
    }

    let mut indices = Vec::with_capacity(plan.len());
    for (index, _) in plan {
        indices.push(*index);
    }
    let mut visited = Vec::new();
    visited.resize(plan.len(), false);
    let Some(entry) = visited.first_mut() else {
        return Ok(());
    };
    *entry = true;

    let mut pending = alloc::vec![0_usize];
    let mut leaving = Vec::new();
    while let Some(position) = pending.pop() {
        let Some((index, shape)) = plan.get(position) else {
            bail!(InvalidData, "a planned position names no step")
        };
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(arriving) = into.get(position).copied() else {
            bail!(InvalidData, "a reached position carries no counted set")
        };
        let carried = match self::surrenders(shape) {
            true => 0,
            false => {
                let directed = Directed { shape, step };
                let writes = self::traffic(&Moving { directed, width }).writes;
                match self::widening(&directed) {
                    true => (arriving & !writes) | writes,
                    false => arriving & !writes,
                }
            }
        };
        self::successors(Successors {
            bodies,
            plan,
            indices: &indices,
            position,
            into: &mut leaving,
        })?;
        for there in leaving.iter() {
            let Some(seen) = visited.get_mut(*there) else {
                bail!(InvalidData, "a transfer names a position off the plan")
            };
            let Some(state) = into.get_mut(*there) else {
                bail!(InvalidData, "a reached position carries no counted set")
            };
            let agreed = match *seen {
                true => *state & carried,
                false => carried,
            };
            let moved = !*seen || agreed != *state;
            *state = agreed;
            *seen = true;
            if moved {
                pending.push(*there);
            }
        }
    }
    for (position, slot) in into.iter_mut().enumerate() {
        let Some(reached) = visited.get(position).copied() else {
            bail!(InvalidData, "a counted position carries no visit answer")
        };
        if !reached {
            *slot = 0;
        }
    }
    Ok(())
}

/// Answers which positions are reachable from a set of starting ones.
///
/// A plain worklist, because a record is a few hundred positions and the
/// question is asked three times. `blocked` is the position a path stops at,
/// which is what turns reachability into the domination question a promotion
/// rests on: a definition dominates every use exactly when every use reachable
/// from the record's first position passes it.
fn reaches(named: Reaching<'_, '_>) -> Result<()> {
    let Reaching {
        bodies,
        plan,
        indices,
        from,
        blocked,
        seen,
    } = named;
    seen.clear();
    seen.resize(plan.len(), false);
    let mut pending = Vec::new();
    let mut next = Vec::new();
    for start in from {
        if Some(*start) == blocked {
            continue;
        }
        let Some(already) = seen.get_mut(*start) else {
            bail!(InvalidData, "a starting position lies off the plan")
        };
        if *already {
            continue;
        }
        *already = true;
        pending.push(*start);
    }
    while let Some(position) = pending.pop() {
        self::successors(Successors {
            bodies,
            plan,
            indices,
            position,
            into: &mut next,
        })?;
        for there in next.iter() {
            if Some(*there) == blocked {
                continue;
            }
            let Some(already) = seen.get_mut(*there) else {
                bail!(InvalidData, "a transfer names a position off the plan")
            };
            if *already {
                continue;
            }
            *already = true;
            pending.push(*there);
        }
    }
    Ok(())
}

/// One access of the guest's memory the walk placed inside the frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Reached {
    /// Where the access sits in the plan.
    position: usize,
    /// The guest register that carries the address.
    ///
    /// A [`Register`]: a slot naming zero registers would decode as zero, and
    /// an access reached through no register would read as an access through
    /// `R0`.
    base: Register,
    /// The displacement the access carries.
    displacement: i64,
    /// How far above the record's own stack pointer the access begins.
    offset: i64,
    /// How many bytes it touches.
    bytes: u8,
    /// Whether it writes rather than reads.
    writes: bool,
    /// Whether the value it carries belongs to the integer file.
    integer: bool,
    /// Whether a load through it fills the register with the sign it read.
    signed: bool,
}

/// Answers the value one step leaves in every register it writes.
///
/// Read twice by the walk that promotes: once at every point of every path
/// while a fixed point is reached, and once more over the states that fixed
/// point settled on, while the accesses are read off them. One spelling
/// because the two readings have to agree; two would be two chances to
/// disagree.
///
/// **`known` is a file, apart from a register set.** It is indexed by integer
/// register, and the slot reading below asks [`::polyasm_format::bank::banks`]
/// which file each slot names before it indexes, exactly as [`integer_bit`]
/// does: a slot naming a vector register, a float register, or zero registers
/// decodes as a small number that is a perfectly good index into this array, so
/// the bank is what keeps a float move's second slot and a one-register row's
/// unnamed slot away from the integer values.
///
/// **Every shape is named, with zero catch-alls**, which is [`traffic`]'s rule
/// as well. The two answer the same question from two sides (what a step reads
/// and writes, and what it leaves behind), and both are arranged so that a
/// shape joining the enum is a compile error: `Shape::ReturnAddress` reached
/// this match by name and answers `Known::Nothing` by decision.
fn carries(named: &Carrying<'_>) -> Known {
    let &Carrying {
        directed: Directed { shape, step },
        frame_bytes,
        known,
    } = named;
    let carried = |slot: usize| -> Known {
        let banks: Banks = step.opcode.banks();
        let named = banks.slots().get(slot).copied().flatten();
        if !matches!(named, Some(Bank::Integer)) {
            return Known::Nothing;
        }
        step.regs
            .get(slot)
            .copied()
            .flatten()
            .map(|register| usize::from(register.number()))
            .and_then(|register| known.get(register).copied())
            .unwrap_or(Known::Nothing)
    };
    match shape {
        Shape::FrameOpen(_) => Known::Stack(0),
        Shape::FrameClose(_) => Known::Nothing,
        Shape::FramePointer => Known::Stack(frame_bytes),
        Shape::ReturnAddress => Known::Nothing,
        Shape::Constant => {
            match self::constant_of(step)
                .and_then(|value| i64::try_from(value).ok())
            {
                Some(value) => Known::Number(value),
                None => Known::Nothing,
            }
        }
        Shape::Move => carried(1),
        Shape::Unary => match step.opcode {
            Opcode::Zext32 => match carried(1) {
                Known::Stack(offset) => Known::Stack(offset),
                _ => Known::Nothing,
            },
            _ => Known::Nothing,
        },
        Shape::Binary => match (step.opcode, carried(1), carried(2)) {
            (
                Opcode::Xadd32 | Opcode::Xadd64,
                Known::Stack(offset),
                Known::Number(value),
            )
            | (
                Opcode::Xadd32 | Opcode::Xadd64,
                Known::Number(value),
                Known::Stack(offset),
            ) => match offset.checked_add(value) {
                Some(sum) => Known::Stack(sum),
                None => Known::Nothing,
            },
            _ => Known::Nothing,
        },
        Shape::BinaryConstant => match (step.opcode, carried(1)) {
            (
                Opcode::Xadd32U8
                | Opcode::Xadd32U32
                | Opcode::Xadd64U8
                | Opcode::Xadd64U32,
                Known::Stack(offset),
            ) => match offset.checked_add(immediate_of(step)) {
                Some(sum) => Known::Stack(sum),
                None => Known::Nothing,
            },
            (
                Opcode::Xsub32U8
                | Opcode::Xsub32U32
                | Opcode::Xsub64U8
                | Opcode::Xsub64U32,
                Known::Stack(offset),
            ) => match offset.checked_sub(immediate_of(step)) {
                Some(difference) => Known::Stack(difference),
                None => Known::Nothing,
            },
            _ => Known::Nothing,
        },
        Shape::Accumulate(_) => match carried(0) {
            Known::Stack(offset) => {
                match offset.checked_add(immediate_of(step)) {
                    Some(sum) => Known::Stack(sum),
                    None => Known::Nothing,
                }
            }
            Known::Number(_) | Known::Nothing => Known::Nothing,
        },
        Shape::Folded
        | Shape::Select
        | Shape::BinaryMaterialised(_)
        | Shape::Load
        | Shape::Store
        | Shape::MemoryRun
        | Shape::Jump
        | Shape::Table(_)
        | Shape::MultiplyAdd(_)
        | Shape::MultiplyAccumulate
        | Shape::MultiplyWide
        | Shape::AddWide
        | Shape::Fence
        | Shape::Atomic
        | Shape::Vector
        | Shape::Shuffle
        | Shape::Lane
        | Shape::Branch
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::HostCall
        | Shape::EpipeRunHost
        | Shape::IntegerSpill
        | Shape::IntegerRestore
        | Shape::Packet(_)
        | Shape::RuntimeWorkRead
        | Shape::RuntimeWorkAbort
        | Shape::RuntimeWorkWake
        | Shape::RuntimeWorkWakeCurrent
        | Shape::Return
        | Shape::Trap
        | Shape::Stopped => Known::Nothing,
    }
}

/// Answers what every register holds at every point a record reaches.
///
/// A single sweep down the plan would answer it where a register is written
/// once alone, because a second write it has yet to read would make the first
/// answer wrong further down. The guest writes the address of its own local
/// into whichever register is free, over and over, so that restriction would
/// throw away almost every address there is.
///
/// A fixed point asks in its place. Each position carries the answer every path
/// into it agrees on: an unreached position takes the first answer that
/// arrives, and a reached one keeps a register's value where the arriving path
/// agrees and forgets it where it disagrees. Forgetting is the one direction a
/// value moves after the first arrival, so a register changes at most once per
/// position and the worklist empties.
///
/// `visited` answers which positions a path reaches. A position every path
/// leaves unreached stays idle, and reading an access off one would promote on
/// the strength of an idle step.
fn settles(named: Settling<'_, '_>) -> Result<()> {
    let Settling {
        walking:
            Walking {
                bodies,
                plan,
                width,
            },
        indices,
        frame_bytes,
        states,
        visited,
    } = named;
    states.clear();
    visited.clear();
    for _ in plan.iter() {
        states.push(alloc::vec![Known::Nothing; width]);
        visited.push(false);
    }
    let Some(entry) = visited.first_mut() else {
        return Ok(());
    };
    *entry = true;

    let mut pending = alloc::vec![0_usize];
    let mut leaving = Vec::new();
    let mut carried = alloc::vec![Known::Nothing; width];
    while let Some(position) = pending.pop() {
        let Some((index, shape)) = plan.get(position) else {
            bail!(InvalidData, "a planned position names no step")
        };
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(state) = states.get(position) else {
            bail!(InvalidData, "a reached position carries no state")
        };
        carried.clear();
        carried.extend_from_slice(state);
        let directed = Directed { shape, step };
        let answer = self::carries(&Carrying {
            directed,
            frame_bytes,
            known: &carried,
        });
        let written = self::writes_of(&Moving { directed, width });
        for register in 0..width {
            let named = u32::try_from_usize(register)
                .is_some_and(|slot| written & (1_u32 << slot) != 0);
            if !named {
                continue;
            }
            if let Some(slot) = carried.get_mut(register) {
                *slot = answer;
            }
        }
        self::successors(Successors {
            bodies,
            plan,
            indices,
            position,
            into: &mut leaving,
        })?;
        for there in leaving.iter() {
            let Some(seen) = visited.get(*there).copied() else {
                bail!(InvalidData, "a transfer names a position off the plan")
            };
            let Some(state) = states.get_mut(*there) else {
                bail!(InvalidData, "a reached position carries no state")
            };
            let mut moved = !seen;
            for register in 0..width {
                let (Some(before), Some(after)) = (
                    state.get(register).copied(),
                    carried.get(register).copied(),
                ) else {
                    continue;
                };
                let merged = match seen && before != after {
                    true => Known::Nothing,
                    false => after,
                };
                if merged != before {
                    moved = true;
                }
                if let Some(slot) = state.get_mut(register) {
                    *slot = merged;
                }
            }
            if let Some(slot) = visited.get_mut(*there) {
                *slot = true;
            }
            if moved {
                pending.push(*there);
            }
        }
    }
    Ok(())
}

/// Answers how many distinct guest registers one record names.
///
/// The union of what [`traffic`] says every step reads and writes, counted
/// once. It bounds how many host registers a record usefully holds guest ones
/// in: a slot standing for a register the record leaves unnamed holds an idle
/// value, and a machine that buys its widest slots with a save at the head of a
/// record and a restore at each of its exits pays for those slots whatever
/// fills them.
///
/// A step that surrenders the file is left out, exactly as [`residents`] leaves
/// it out and for the same reason: the set it is answered with is every
/// register, which is a statement about what a caller reads, apart from what
/// this record names. Leaving it out keeps the answer small, and a smaller
/// answer buys a narrower bank, the base bank every record holds.
fn touching(named: &Walking<'_>) -> Result<u32> {
    let &Walking {
        bodies,
        plan,
        width,
    } = named;
    if width == 0 || width > u32::BITS.to_usize() {
        return Ok(u32::BITS);
    }
    let mut named = 0_u32;
    for (index, shape) in plan.iter() {
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if self::foreign(shape) || self::surrenders(shape) {
            continue;
        }
        let moved = self::traffic(&Moving {
            directed: Directed { shape, step },
            width,
        });
        named |= moved.reads | moved.writes;
    }
    Ok(named.count_ones())
}

/// Says what one record's walk settled, once per record.
///
/// A census, apart from a decision: everything the walk emits reads past it,
/// and the whole of it stands behind the `tracing` feature, which every
/// measured build leaves off.
///
/// What it names is the denominator every later claim about this record is held
/// against: how many positions were planned, how many of them were handed a
/// permission and at which standing, how many were handed none, what the record
/// offered a machine to keep resident, and whether one cell of its frame is
/// held. A count is read against its denominator, and the record's own name
/// travels with it so a reader names the body the way the guest names it.
fn counted(named: &Censusing<'_>) {
    let &Censusing {
        bodies,
        body,
        plan,
        forwarded,
        resident,
        touched,
        promoted,
    } = named;
    let mut landings = 0_usize;
    let mut through = 0_usize;
    let mut carrier = 0_usize;
    let mut arrived = 0_usize;
    let mut bare = 0_usize;
    for (position, (index, _)) in plan.iter().enumerate() {
        let landed = bodies
            .steps()
            .get(index.to_usize())
            .is_some_and(|step| step.landed);
        if landed {
            landings += 1;
        }
        match forwarded
            .get(position)
            .copied()
            .flatten()
            .map(|named| named.standing)
        {
            Some(Standing::ThroughNextStep) => through += 1,
            Some(Standing::UntilCarrierWritten) => carrier += 1,
            Some(Standing::UntilCellWritten) => arrived += 1,
            None => bare += 1,
        }
    }
    ::wasm_direct_core::tracing::debug!(
        record = body.record,
        name = ::core::str::from_utf8(bodies.name(body)).unwrap_or(""),
        positions = plan.len(),
        landings,
        through,
        carrier,
        arrived,
        bare,
        resident = resident.len(),
        offered = ?resident,
        touched,
        promoted,
        "walked one record",
    );
}

/// Answers whether one row writes an integer register at less than a word of
/// the low half.
///
/// # Why the line is drawn under thirty-two
///
/// A cell of the file is eight bytes and a host register is eight bytes, and
/// the two disagree about what a *partial* write leaves above it. A cell
/// written at four bytes keeps whatever the earlier write put in the four
/// above; a host register written at four bytes has them cleared. That
/// difference is harmless here, because [`::polyasm_format::width::Width::Low`]
/// states that a low row's answer is **filled from a zero above bit
/// thirty-one**: the guest's own meaning of a thirty-two bit write is that the
/// half above becomes zero, which is exactly what the register does. A machine
/// spelling such a row against a seated register spells the guest's meaning.
///
/// Below thirty-two the two part company for real. A row that defines eight
/// or sixteen bits leaves the rest of the cell holding what was there, and a
/// register clears it, so a cell any row writes at those widths stays out of
/// every seat. This is the whole of the disqualification, and the cells
/// `0x10`, `0x18`, `0x20`, `0x28`, `0x30`, `0x38` and `0xe8`, together a third
/// of the two hot bodies' instructions, are written at thirty-two and open.
///
/// [`::polyasm_format::width::seated`] states how many bits a row defines,
/// folding an extension row, a narrow load, a narrow constant and a low row
/// of the scalar table into one answer, and the width it carries is compared
/// against the low half's own, so the count of bits is the format's.
///
/// # How a row seats its value
///
/// [`::polyasm_format::width::seated`] says how a row **seats the value** it
/// leaves in a register (the fill it lays above the bits it read), and every
/// [`::polyasm_format::width::Extension`] it answers carries a fill, zero or
/// sign, because `Extension::narrower` is the one constructor and it takes the
/// signedness as a parameter. So the fill is always stated, and the width
/// alone decides a seat.
///
/// `Dlmalloc::malloc` is where the difference is worth counting. Its narrowed
/// census names R3, R4 and R5, and the four steps behind it are `328804`,
/// `328808`, `328812` and `329376`, every one of them `XLoad8U32O32`: a byte
/// read from memory, zero filled into a thirty-two bit answer, which on this
/// host is `movzbl` and clears every bit above the byte including the half
/// above thirty-two. R4 and R5 are written at thirty-two bits or more
/// throughout that body; R4 is touched 762 times and R5 680, the second and
/// third hottest registers the record has, and both take seats.
///
/// The census stays: the mask it builds is carried to the trace beside the
/// steps that built it, so a row that writes a strict sub-register shows in
/// the number before anything reads it as a permission.
fn writes_narrowly(opcode: Opcode) -> bool {
    ::polyasm_format::width::seated(opcode)
        .is_some_and(|carried| carried.bits() < Width::Low.bits())
}

/// Answers whether any row one directed step issues writes narrowly.
///
/// The step's own opcode differs at times from the row the machine is handed.
/// Four shapes carry a *different* row in the shape itself (the narrow form an
/// accumulate is spelled as, the widened form a materialised constant is
/// spelled as, and the two halves a fused multiply-add becomes), and the
/// carried row is the one emitted. Asking the step's opcode alone would
/// therefore answer about an unwritten row: an accumulate spelled wide in the
/// guest and issued as its thirty-two bit narrow form reads whole here and
/// clears the half above the cell there. Every row the shape issues is asked,
/// and one narrow row among them is enough.
fn issues_a_narrow_write(named: &Directed<'_>) -> bool {
    let &Directed { shape, step } = named;
    if self::writes_narrowly(step.opcode) {
        return true;
    }
    match shape {
        Shape::Accumulate(issued) | Shape::BinaryMaterialised(issued) => {
            self::writes_narrowly(*issued)
        }
        Shape::MultiplyAdd(pair) => {
            self::writes_narrowly(pair.computes)
                || self::writes_narrowly(pair.accumulates)
        }
        Shape::AddWide
        | Shape::Atomic
        | Shape::Binary
        | Shape::BinaryConstant
        | Shape::Branch
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Constant
        | Shape::Fence
        | Shape::Folded
        | Shape::FrameClose(_)
        | Shape::FrameOpen(_)
        | Shape::FramePointer
        | Shape::HostCall
        | Shape::EpipeRunHost
        | Shape::IntegerSpill
        | Shape::IntegerRestore
        | Shape::Packet(_)
        | Shape::RuntimeWorkRead
        | Shape::RuntimeWorkAbort
        | Shape::RuntimeWorkWake
        | Shape::RuntimeWorkWakeCurrent
        | Shape::Jump
        | Shape::Lane
        | Shape::Load
        | Shape::MemoryRun
        | Shape::Move
        | Shape::MultiplyAccumulate
        | Shape::MultiplyWide
        | Shape::Stopped
        | Shape::Return
        | Shape::ReturnAddress
        | Shape::Select
        | Shape::Shuffle
        | Shape::Store
        | Shape::Table(_)
        | Shape::Trap
        | Shape::Unary
        | Shape::Vector => false,
    }
}

/// Answers whether one shape is the record's own opening or its own ending.
///
/// The two rows that take the frame and give it back, and they are the whole of
/// the exception a residence makes. Every other write of a cell stands
/// somewhere a road arrives at, so a seat is dropped at it and read back after
/// it. These two stand at the edges: the opening is the first thing the record
/// does and the ending the last, so a write at either lies outside every
/// landing and every call the body carries between them. A machine that reads
/// its seats where the record opens and writes them back where it ends spells
/// both of these against the register it holds, and every road through the body
/// sees the fresh copy, because every road lies between the first row and the
/// last.
///
/// This carries real weight. `Dlmalloc::free` writes cell `0xf0` exactly twice
/// and both writes are these two rows, so counting them would make the one cell
/// that body reads two hundred and thirty-four times look like a cell that
/// changes, and the body would take zero seats.
const fn opens_or_ends_the_record(shape: &Shape) -> bool {
    matches!(shape, Shape::FrameOpen(_) | Shape::FrameClose(_))
}

/// Answers the register one step forms the address of its access from.
///
/// `None` for every step apart from an access, and `None` for an access whose
/// address is a constant: [`passes::access`] directs an offset access and a
/// zero-based one as the same shape, so the family is asked of the registry,
/// and a zero-based access holds zero registers for anything here to be a
/// statement about.
///
/// The slot is the one [`promotable`] reads for the same purpose, and the
/// registry's own [`::polyasm_format::cell::touching`] reads the same pair in
/// the same order for both directions of the offset schemas.
#[inline]
fn addressed(named: &Directed<'_>) -> Option<Register> {
    let &Directed { shape, step } = named;
    matches!(shape, Shape::Load | Shape::Store).then_some(())?;
    let AddressFamily::Offset =
        ::polyasm_format::access::access(step.opcode)?.family
    else {
        return None;
    };
    step.regs.get(1).copied().flatten()
}

/// Answers whether one row's answer came out of the guest's linear memory.
///
/// The registry's own reading: a row that carries an access reading memory is a
/// load whatever it is spelled, and a row that carries none stays apart from
/// the loads whatever its name.
#[inline]
fn reads_memory(opcode: Opcode) -> bool {
    ::polyasm_format::access::access(opcode)
        .is_some_and(|access| matches!(access.direction, Direction::Read))
}

/// Answers the guest registers a machine keeps in host ones for the whole of
/// this record.
///
/// The write-back a landing costs is the largest single thing in what this
/// crate emits, and it is there for one reason: a host register standing for
/// a guest one stands for it at a *point*, so an edge arriving from
/// somewhere else finds the host register holding whatever its own path left.
/// A landing therefore writes the file and empties the cache, and the loop
/// behind it reads every value it carries back out of memory once a turn.
///
/// A register held for the whole record keeps one placement at every point. The
/// assignment is the record's, so every edge into every landing agrees about it
/// by construction, and that is the fixpoint: one made true by holding the
/// placement fixed, apart from one computed over the edges. What it costs is a
/// load where the record begins and a write-back wherever the file is handed to
/// somebody else, which is a call, a host operation, a return and a trap, and
/// the machine stands at every one of those already.
///
/// So the one question left is *which* registers pay for that, and the answer
/// is the ones a record touches most. A count over the plan answers it:
/// [`traffic`] names the integer registers each step reads and writes, and the
/// steps it leaves unnamed are left out of the count in place of being answered
/// as every register, because a step that surrenders the file is one of the
/// points a resident register is written back at, apart from a reason to hold
/// one.
///
/// Two things disqualify a record outright. One with zero landings carries
/// nothing around a loop, so residency would buy a write-back alone. And an
/// entry is what residency is *paid* for: every one of them writes the whole
/// bank back and reads it again, which is two instructions per resident
/// register per entry, so a register is touched more than four times an entry
/// before holding it is cheaper than leaving it. Measuring the weaker answer,
/// twice an entry, put 25,615 more file reads into the emitted image than it
/// took out, against 40,831 fewer writes, and grew it by 191,666 bytes: the
/// reads a bank owes at an entry are the whole cost and the count clears them.
///
/// # A register written narrowly stays out of every offer
///
/// A cell of the file is one machine word and a register is one machine
/// register, and the two disagree about exactly one thing: a write of fewer
/// than sixty-four bits leaves the bits above it holding whatever an earlier
/// write put in the cell, while the same write into a host register clears
/// them. So a machine that holds the register authoritative would misspell a
/// narrow write of a seated cell, and a machine that holds the *cell*
/// authoritative and the register a copy still spells every read against the
/// cell, so the residence buys zero. Offering such a register would offer a
/// machine a choice between stopping the bake and paying for an idle copy, so
/// this crate withholds the offer.
///
/// Which rows those are is [`::polyasm_format::width::seated`]'s answer,
/// apart from any reading of an opcode's name here. That call is the format's
/// one statement of four row kinds (an extension row, a narrow load, a low row
/// of the scalar table and a narrow constant), and it answers `Some` for every
/// row that leaves fewer than sixty-four defined bits in an integer register
/// and `None` for every row that defines the whole of one, so the registry
/// carries the one spelling of the notion.
fn residents(named: Residing<'_, '_>) -> Result<(Vec<Seat>, Vec<Seat>)> {
    let Residing {
        walking:
            Walking {
                bodies,
                plan,
                width,
            },
        arriving,
        loaded,
    } = named;
    loaded.clear();
    loaded.resize(plan.len(), false);
    if width == 0 || width > u32::BITS.to_usize() {
        return Ok((Vec::new(), Vec::new()));
    }
    // A static census otherwise spends the bank on entrance constants and
    // short-lived temporaries while a loop's counter, accumulator and base
    // addresses are reloaded on every turn. Rank the values that actually
    // cross a back edge with a modest bonus. Short-lived values can still
    // cost more when they are used repeatedly along a dependency chain.
    // The liveness sets include alternate entries
    // and exits; the span is only a frequency estimate, never a permission
    // to omit a load or a store.
    let indices: Vec<u32> = plan.iter().map(|(index, _)| *index).collect();
    let mut loop_live = ::alloc::vec![0_u32; plan.len()];
    let mut repeated = ::alloc::vec![false; plan.len()];
    let mut next = Vec::new();
    for tail in 0..plan.len() {
        self::successors(Successors {
            bodies,
            plan,
            indices: &indices,
            position: tail,
            into: &mut next,
        })?;
        for &head in next.iter().filter(|&&head| head <= tail) {
            let Some(live) = arriving.get(head).copied() else {
                bail!(InvalidData, "a loop header holds no arriving set")
            };
            for position in head..=tail {
                loop_live[position] |= live;
                repeated[position] = true;
            }
        }
    }
    let mut carried_counts = ::alloc::vec![0_usize; width];
    let looping = repeated.iter().any(|&position| position);
    let mut float_counts = ::alloc::vec![0_usize; width];
    let mut float_writes = ::alloc::vec![0_u32; width];
    let mut landings = 0_usize;
    let mut entries = 0_usize;
    let census = ::wasm_direct_core::tracing::enabled!(
        ::wasm_direct_core::tracing::Level::DEBUG
    );
    let mut narrowed = 0_u32;
    let mut written = 0_u32;
    let mut framed = 0_u32;
    let mut broken: Option<usize> = None;
    let mut counts = Vec::new();
    let mut changes = Vec::new();
    let mut opening: Vec<Option<usize>> = Vec::new();
    let mut latest: Vec<Option<Written>> = Vec::new();
    let mut word = 0_usize;
    let mut standing = 0_usize;
    let mut plainly = 0_usize;
    let mut chased = 0_usize;
    let mut adjacent = 0_usize;
    let mut writers: Vec<(u32, Opcode)> = Vec::new();
    let mut narrowers: Vec<(u32, Opcode, u32)> = Vec::new();
    counts.resize(width, 0_usize);
    changes.resize(width, 0_usize);
    opening.resize(width, None);
    latest.resize(width, None);
    for (position, (index, shape)) in plan.iter().enumerate() {
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if step.landed {
            landings += 1;
        }
        if census && self::writes_narrowly(step.opcode) {
            let named = integer_bit(&Slot {
                naming: Naming { step, file: width },
                slot: 0,
            });
            narrowed |= named;
            narrowers.push((*index, step.opcode, named));
        }
        if self::surrenders(shape) {
            continue;
        }
        let float_writer =
            passes::writes_cell(step).filter(|cell| cell.bank == Bank::Float);
        for (slot, &register) in Register::EVERY.iter().take(width).enumerate()
        {
            let wrote =
                float_writer.is_some_and(|cell| cell.register == register);
            let read = passes::reads_cell(
                step,
                Forwarded {
                    bank: Bank::Float,
                    register,
                },
            );
            if read || wrote {
                float_counts[slot] += if repeated[position] { 8 } else { 1 };
            }
            float_writes[slot] += u32::from(wrote);
        }
        let moved = self::traffic(&Moving {
            directed: Directed { shape, step },
            width,
        });
        // An immediately bitcast load result does not deserve a fixed
        // integer seat: the pair can read directly into the floating bank,
        // or forward its short-lived integer temporary through scratch.
        // Retain all real address reads, including destination/index aliases.
        let transient_write = floating_indexed_adjacent(bodies, plan, position)
            .and_then(|_| step.regs[0])
            .map_or(0, |register| 1_u32 << register.number());
        let transient_read = position
            .checked_sub(1)
            .and_then(|previous| {
                floating_indexed_adjacent(bodies, plan, previous)
            })
            .and_then(|_| step.regs[1])
            .map_or(0, |register| 1_u32 << register.number());
        let valued = Traffic {
            reads: moved.reads & !transient_read,
            writes: moved.writes & !transient_write,
        };
        let base = self::addressed(&Directed { shape, step });
        let wrote = base.and_then(|base| {
            latest.get(usize::from(base.number())).copied().flatten()
        });
        if let Some(slot) = loaded.get_mut(position) {
            *slot = wrote.is_some_and(|last| self::reads_memory(last.opcode));
        }
        if census {
            let four = ::polyasm_format::access::access(step.opcode)
                .is_some_and(|access| matches!(access.width, Span::Four));
            let counted = base.is_some() && four;
            let carried =
                wrote.is_some_and(|last| self::reads_memory(last.opcode));
            word += usize::from(counted);
            standing += usize::from(counted && wrote.is_none());
            plainly += usize::from(counted && wrote.is_some() && !carried);
            chased += usize::from(counted && carried);
            adjacent += usize::from(
                counted
                    && carried
                    && wrote.is_some_and(|last| {
                        last.position.checked_add(1) == Some(position)
                    }),
            );
        }
        if census && self::issues_a_narrow_write(&Directed { shape, step }) {
            narrowed |= moved.writes;
            narrowers.push((*index, step.opcode, moved.writes));
        }
        if census
            && moved.writes
                & (1_u32
                    << u32::from(
                        ::polyasm_format::executable::STACK_POINTER.number(),
                    ))
                != 0
        {
            writers.push((*index, step.opcode));
        }
        if self::opens_or_ends_the_record(shape) {
            framed |= moved.writes;
        } else {
            written |= moved.writes;
            for register in 0..width {
                let names = u32::try_from_usize(register)
                    .is_some_and(|slot| moved.writes & (1_u32 << slot) != 0);
                if let (true, Some(seen)) = (names, opening.get_mut(register)) {
                    *seen = seen.or(Some(position));
                }
                if let (true, Some(count)) = (names, changes.get_mut(register))
                {
                    *count += 1;
                }
                if let (true, Some(last)) = (names, latest.get_mut(register)) {
                    *last = Some(Written {
                        position,
                        opcode: step.opcode,
                    });
                }
            }
        }
        if step.landed || self::foreign(shape) {
            broken = Some(position);
        }
        if self::foreign(shape) {
            entries += if repeated[position] { 8 } else { 1 };
            continue;
        }
        for register in 0..width {
            let named = u32::try_from_usize(register).is_some_and(|slot| {
                (valued.reads | valued.writes) & (1_u32 << slot) != 0
            });
            if let (true, Some(count)) = (named, counts.get_mut(register)) {
                *count += if repeated[position] { 8 } else { 1 };
            }
            if u32::try_from_usize(register).is_some_and(|slot| {
                valued.reads & loop_live[position] & (1_u32 << slot) != 0
            }) && let Some(carried) = carried_counts.get_mut(register)
            {
                *carried += 1;
            }
        }
    }
    if landings == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let Some(floor) =
        entries.checked_mul(4).and_then(|paid| paid.checked_add(2))
    else {
        return Ok((Vec::new(), Vec::new()));
    };

    let mut seats = Vec::new();
    let mut offered = 0_u32;
    for _ in 0..RESIDENT_BANK {
        let best = counts
            .iter()
            .enumerate()
            .filter(|(register, count)| {
                **count > floor
                    && u32::try_from_usize(*register)
                        .is_some_and(|slot| offered & (1_u32 << slot) == 0)
            })
            .max_by_key(|(register, count)| {
                let unwritten = u32::try_from_usize(*register)
                    .is_some_and(|slot| written & (1_u32 << slot) == 0);
                (
                    if looping {
                        **count + carried_counts[*register] * 2
                    } else {
                        0
                    },
                    unwritten,
                    **count,
                )
            })
            .map(|(register, _)| register);
        let Some(slot) = best else {
            break;
        };
        let Some(register) = u32::try_from_usize(slot) else {
            break;
        };
        let Some(named) = Register::EVERY.get(slot).copied() else {
            break;
        };
        let Some(touches) =
            counts.get(slot).copied().and_then(u32::try_from_usize)
        else {
            break;
        };
        let Some(writes) =
            changes.get(slot).copied().and_then(u32::try_from_usize)
        else {
            break;
        };
        seats.push(Seat {
            register: named,
            touches,
            writes,
            unwritten: written & (1_u32 << register) == 0,
            crosses: opening
                .get(slot)
                .copied()
                .flatten()
                .is_some_and(|first| broken.is_some_and(|last| first < last)),
        });
        offered |= 1_u32 << register;
    }
    ::wasm_direct_core::tracing::debug!(
        positions = plan.len(),
        landings,
        entries,
        floor,
        offered,
        narrowed,
        written,
        framed,
        broken = ?broken,
        writers = ?writers,
        narrowers = ?narrowers,
        seats = ?seats,
        changes = ?changes,
        counts = ?counts,
        word,
        standing,
        plainly,
        chased,
        adjacent,
        "offered a machine what to seat",
    );
    let mut floating = Vec::new();
    for (slot, &register) in Register::EVERY.iter().take(width).enumerate() {
        if !looping || float_counts[slot] <= floor {
            continue;
        }
        let Some(touches) = u32::try_from_usize(float_counts[slot]) else {
            continue;
        };
        floating.push(Seat {
            register,
            touches,
            writes: float_writes[slot],
            unwritten: float_writes[slot] == 0 && entries == 0,
            crosses: true,
        });
    }
    floating.sort_unstable_by_key(|seat| ::core::cmp::Reverse(seat.touches));
    Ok((seats, floating))
}

/// Answers the one cell of this record's frame a host register stands for.
///
/// The whole of the reasoning is here, ahead of the machine, because a machine
/// emits one step at a time and moves forward alone: whether a cell is held is
/// a fact about the record as a whole, and it is settled before the first
/// instruction of the body is written.
///
/// Four things are asked, and every one of them has to answer yes.
///
/// The address has to be one this walk formed. A frame is opened once, the
/// stack pointer is the one register the opening writes, and an address
/// formed from it and a number is the only way into the frame. [`settles`]
/// answers what that arithmetic leaves in every register at every point every
/// path agrees on, so an access reads the cell exactly where the answer at
/// its own point says so, whatever the register holds elsewhere.
///
/// Which points those are is what `at_cell` carries out, because the point is
/// what the machine recognises: the same register addresses the cell here and
/// something else three steps down.
///
/// Every value derived from the stack pointer stays inside. A frame address
/// that reaches a store's value or any arithmetic beyond the addition that
/// formed it is an address somebody else holds, and a cell somebody else
/// reaches stays out of every register. Where every such value stays inside,
/// the frame this record opened is younger than every pointer that arrived in
/// it, so every access that reaches it is one this walk names.
///
/// A call counts the frame addresses the body it enters still sees, which is
/// [`hands_an_address`]'s answer, a bounded part of the file. Counting every
/// register that held one would cost the stack pointer at every call: it
/// carries `Known::Stack(0)` from the frame opening onward, so every record
/// that opened a frame and called anything would answer that its frame had
/// escaped. So the count reads one number the bytecode specification states,
/// [`::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS`], which a caller
/// and a callee compiled by different engines both place arguments by, so a
/// call that spells zero registers still answers the window those arguments
/// stand in, and the registers a step names beside it are added to that window.
///
/// Whether a promoted access is reachable from a call stays out of this
/// question. The machine writes the cell back before entering one and reads it
/// again after, so a callee that reads the cell reads what the body last wrote
/// and one that writes it is seen; the value crosses a call intact. What a call
/// still does is keep the address, and that is the escape above. A frame
/// *close* is a different matter and stays: it gives the window back to the
/// guest stack, so a cell reached after one is a cell outside the record's
/// ownership.
///
/// What a frame preserves stays out of this question. A frame that saves
/// registers writes them into a window of its own storage, and where that
/// window sits is the machine's layout: this walk knows the frame's width and
/// the cell's place in it, and the machine knows which end the preserved bank
/// grows from. So the width and the saved set travel down in [`Promoted`] and
/// the machine answers, which is the same division `at_cell` draws between what
/// the walk establishes and what the machine recognises.
fn promotable(named: Promoting<'_, '_>) -> Result<Option<Promoted>> {
    let Promoting { walking, at_cell } = named;
    let Walking {
        bodies,
        plan,
        width,
    } = walking;
    at_cell.clear();
    at_cell.resize(plan.len(), false);
    if width == 0 || width > u32::BITS.to_usize() {
        return Ok(None);
    }

    let mut indices = Vec::with_capacity(plan.len());
    for (index, _) in plan {
        indices.push(*index);
    }

    let mut opened = 0_u32;
    let mut frame_width = NO_FRAME_BYTES;
    let mut frame_bytes = 0_i64;
    let mut preserved = SAVES_NOTHING;
    for (index, shape) in plan.iter() {
        if bodies.steps().get(index.to_usize()).is_none() {
            bail!(InvalidData, "a planned step names nothing in the arena")
        }
        if let Shape::FrameOpen(framed) = shape {
            opened += 1;
            frame_width = framed.bytes;
            frame_bytes = i64::from(framed.bytes);
            preserved = framed.preserved;
        }
    }
    if opened != 1 || frame_bytes <= 0 {
        ::wasm_direct_core::tracing::debug!(
            opened,
            frame_bytes,
            "no cell promoted: the record opens other than one frame",
        );
        return Ok(None);
    }

    let mut states = Vec::new();
    let mut visited = Vec::new();
    self::settles(Settling {
        walking,
        indices: &indices,
        frame_bytes,
        states: &mut states,
        visited: &mut visited,
    })?;

    let mut escaped = false;
    let mut reached: Vec<Reached> = Vec::new();
    let mut alien = false;
    let mut called = 0_usize;
    let mut computed = 0_usize;
    let mut hosted = 0_usize;
    let mut epipe_hosted = 0_usize;
    let mut indivisible = 0_usize;
    let mut fenced = 0_usize;
    let mut valued = 0_usize;
    let mut kept = 0_usize;
    let mut diverged = 0_usize;
    for (position, (index, shape)) in plan.iter().enumerate() {
        let Some(was_visited) = visited.get(position).copied() else {
            bail!(InvalidData, "a planned position carries no visit answer")
        };
        if !was_visited {
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(known) = states.get(position) else {
            bail!(InvalidData, "a reached position carries no state")
        };
        let directed = Directed { shape, step };
        let read = self::escapes_through(&Moving { directed, width });
        let answer = self::carries(&Carrying {
            directed,
            frame_bytes,
            known,
        });

        if matches!(shape, Shape::Load | Shape::Store) {
            let base = step.regs.get(1).copied().flatten();
            let inside = base
                .and_then(|base| known.get(usize::from(base.number())).copied())
                .unwrap_or(Known::Nothing);
            let placed = base
                .zip(::polyasm_format::access::access(step.opcode))
                .zip(match inside {
                    Known::Stack(offset) => offset.checked_add(step.immediate),
                    _ => None,
                })
                .map(|((base, access), begins)| (base, access, begins));
            match placed {
                Some((base, access, begins)) => reached.push(Reached {
                    position,
                    base,
                    displacement: step.immediate,
                    offset: begins,
                    bytes: access.width.bytes(),
                    writes: !matches!(access.direction, Direction::Read),
                    integer: matches!(
                        access.value,
                        ::polyasm_format::access::Value::Integer { .. }
                    ),
                    signed: matches!(
                        access.value,
                        ::polyasm_format::access::Value::Integer {
                            signed: true
                        }
                    ),
                }),
                None => alien = true,
            }
        }

        let hands_it_over = self::foreign(shape)
            && self::comes_back(&Entering { bodies, directed });
        let handed = self::hands_an_address(&Moving { directed, width });
        for register in 0..width {
            if !matches!(known.get(register), Some(Known::Stack(_))) {
                continue;
            }
            if self::foreign(shape) {
                let seen = u32::try_from_usize(register)
                    .is_some_and(|slot| handed & (1_u32 << slot) != 0);
                escaped |= hands_it_over && seen;
                {
                    called += usize::from(
                        hands_it_over
                            && seen
                            && matches!(shape, Shape::Call(_)),
                    );
                    computed += usize::from(
                        hands_it_over
                            && seen
                            && matches!(shape, Shape::CallIndirect),
                    );
                    hosted += usize::from(
                        hands_it_over
                            && seen
                            && matches!(shape, Shape::HostCall),
                    );
                    epipe_hosted += usize::from(
                        hands_it_over
                            && seen
                            && matches!(shape, Shape::EpipeRunHost),
                    );
                    indivisible += usize::from(
                        hands_it_over && seen && matches!(shape, Shape::Atomic),
                    );
                    fenced += usize::from(
                        hands_it_over && seen && matches!(shape, Shape::Fence),
                    );
                    kept += usize::from(hands_it_over && !seen);
                    diverged += usize::from(!hands_it_over);
                }
                continue;
            }
            let named = u32::try_from_usize(register)
                .is_some_and(|slot| read & (1_u32 << slot) != 0);
            if !named {
                continue;
            }
            let base =
                matches!(shape, Shape::Load | Shape::Store)
                    && step.regs.get(1).copied().flatten().is_some_and(
                        |slot| usize::from(slot.number()) == register,
                    );
            if !base && !matches!(answer, Known::Stack(_)) {
                escaped = true;
                valued += 1;
            }
        }
    }
    if escaped && alien {
        ::wasm_direct_core::tracing::debug!(
            reached = reached.len(),
            called,
            computed,
            hosted,
            epipe_hosted,
            indivisible,
            fenced,
            valued,
            kept,
            diverged,
            "no cell promoted: a frame address escaped and an access could \
             not be placed",
        );
        return Ok(None);
    }

    let Some(candidate) = reached
        .iter()
        .filter(|access| {
            let inside = access.offset >= 0
                && access
                    .offset
                    .checked_add(i64::from(access.bytes))
                    .is_some_and(|ends| ends <= frame_bytes);
            access.integer
                && access.writes
                && inside
                && matches!(access.bytes, 4 | 8)
        })
        .max_by_key(|access| {
            reached
                .iter()
                .filter(|other| other.offset == access.offset)
                .count()
        })
        .copied()
    else {
        ::wasm_direct_core::tracing::debug!(
            reached = reached.len(),
            frame_bytes,
            escaped,
            alien,
            diverged,
            writing = reached.iter().filter(|access| access.writes).count(),
            integral = reached.iter().filter(|access| access.integer).count(),
            housed = reached
                .iter()
                .filter(|access| access.offset >= 0
                    && access
                        .offset
                        .checked_add(i64::from(access.bytes))
                        .is_some_and(|ends| ends <= frame_bytes))
                .count(),
            whole = reached
                .iter()
                .filter(|access| matches!(access.bytes, 4 | 8))
                .count(),
            "no cell promoted: no whole integer write stands inside the frame",
        );
        return Ok(None);
    };

    let mut bases = ::polyasm_format::register::RegisterSet::EMPTY;
    let mut touches = 0_usize;
    let mut writes = 0_usize;
    let mut positions = Vec::new();
    for access in reached.iter() {
        let overlaps = access.offset
            < candidate.offset + i64::from(candidate.bytes)
            && candidate.offset < access.offset + i64::from(access.bytes);
        if !overlaps {
            continue;
        }
        if access.offset != candidate.offset
            || access.bytes != candidate.bytes
            || access.displacement != candidate.displacement
            || !access.integer
        {
            ::wasm_direct_core::tracing::debug!(
                offset = access.offset,
                bytes = access.bytes,
                "no cell promoted: an overlapping access reads the cell \
                 another way",
            );
            return Ok(None);
        }
        if access.signed && !access.writes && access.bytes != 8 {
            ::wasm_direct_core::tracing::debug!(
                bytes = access.bytes,
                "no cell promoted: the cell is read back signed and narrow",
            );
            return Ok(None);
        }
        if usize::from(access.base.number()) >= width {
            return Ok(None);
        }
        bases = bases.with(access.base);
        touches += 1;
        if access.writes {
            writes += 1;
        }
        positions.push(access.position);
    }
    if touches < 2 || writes == 0 {
        ::wasm_direct_core::tracing::debug!(
            touches,
            writes,
            "no cell promoted: the cell is touched fewer than twice",
        );
        return Ok(None);
    }

    let mut seen = Vec::new();
    let mut sources = Vec::new();
    for (position, (_, shape)) in plan.iter().enumerate() {
        if matches!(shape, Shape::FrameClose(_)) {
            sources.push(position);
        }
    }
    if !sources.is_empty() {
        let mut leaving = Vec::new();
        let mut starts = Vec::new();
        for position in sources.iter() {
            self::successors(Successors {
                bodies,
                plan,
                indices: &indices,
                position: *position,
                into: &mut leaving,
            })?;
            for there in leaving.iter() {
                starts.push(*there);
            }
        }
        self::reaches(Reaching {
            bodies,
            plan,
            indices: &indices,
            from: &starts,
            blocked: None,
            seen: &mut seen,
        })?;
        for position in positions.iter() {
            let Some(reachable) = seen.get(*position).copied() else {
                bail!(
                    InvalidData,
                    "an access lies off the plan it was read \
                                    from"
                )
            };
            if reachable {
                ::wasm_direct_core::tracing::debug!(
                    position = *position,
                    "no cell promoted: the cell is reached after the frame \
                     is closed",
                );
                return Ok(None);
            }
        }
    }

    for position in positions.iter() {
        let Some(slot) = at_cell.get_mut(*position) else {
            bail!(InvalidData, "a promoted access lies off the plan")
        };
        *slot = true;
    }
    Ok(Some(Promoted {
        bases,
        displacement: candidate.displacement,
        offset: candidate.offset,
        bytes: candidate.bytes,
        frame: frame_width,
        saved: preserved,
    }))
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized> Machine<P> for Counting {
    /// No emits, which is what a machine that selects nothing produces.
    ///
    /// A caller sizing a buffer from this lends nothing, which is exactly
    /// right until [`Machine::select`] answers instructions rather than
    /// stopping.
    #[inline]
    fn upper_bound(
        &self,
        _bounding: ::polytime_core::machine::Bounding<'_, P>,
    ) -> usize {
        0
    }
}
