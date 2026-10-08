//! What one record's surviving steps are directed as.
//!
//! This is the whole of what a hardware-neutral backend does with a body: it
//! reads the steps [`crate::analysis`] left, asks the check what each
//! site may do, and issues one directive per step. It never spells an
//! instruction and never sees one.
//!
//! Counting and directing are the same walk. [`Counting`] is a machine that
//! writes nothing and adds one, so what [`crate::JitBackend::extent`] answers
//! is what [`crate::JitBackend::reach`] will do, with no guess kept in
//! step with it by hand.

extern crate alloc;

#[cfg(test)]
#[path = "walk/indexed_float_tests.rs"]
mod indexed_float_tests;

use alloc::vec::Vec;

use crate::analysis::{
    Bodies, passes,
    steps::{self, Body, Step, Window},
};
/// How many bytes an access moves, read only where a census reads it.
///
/// The census that names it is compiled under `tracing` alone, so the
/// import is too: what the walk *decides* holds for an access of any
/// width, and only the count held against the two hot bodies' word-wide
/// rows names this.
#[cfg(feature = "tracing")]
use ::polyasm_format::access::Span;
/// The width a whole low half of a cell is, read only where a census reads
/// it.
///
/// The census that names it is compiled under `tracing` alone, so the
/// import is too. Standing in the block above it is an unused name in
/// every build that does not trace, which is the build this backend ships.
use ::polyasm_format::width::Width;
use ::polyasm_format::{
    access::{AddressFamily, Direction, RunExtent},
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
        Admitting, Counted, Guard, Refusal, Refused, Stretch, Touched, admitted,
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

/// The rows this walk directs that no step of a body spells.
///
/// Five, and they are the whole of what [`direct`] may hand a machine
/// beyond the body's own steps: a constant it materialised, the two halves
/// of a frame it folded, and the test and the transfer a jump table
/// becomes. Re-exported here rather than read out of `crate::consts` by a
/// caller, because the choice is this walk's and the module that owns a
/// subject is where its constant is read from.
pub use crate::consts::{
    FRAME_CLOSED, FRAME_OPENED, MATERIALISED_CONSTANT, TABLE_ARM_TEST,
    TABLE_DEFAULT,
};
use crate::{
    consts::{
        ARGUMENT_WINDOW, NO_FRAME_BYTES, RESIDENT_BANK, SAVES_NOTHING,
        VECTOR_OPERANDS,
    },
    rows::{self, Issue},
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
    /// The second field is a bit set over PolyASM's callee-saved bank, bit
    /// `n` naming guest register `16 + n`. It is carried to the machine
    /// rather than expanded here: preserving a register means storing it in
    /// the frame, only the machine knows where its frame is, and a walk that
    /// expanded it would have to write a register the step never names.
    FrameOpen(Framed),
    /// The frame closes by this many bytes, restoring this register set.
    FrameClose(Framed),
    /// The frame pointer goes into a register.
    FramePointer,
    /// The return address goes into a register.
    ///
    /// [`Shape::FramePointer`]'s twin, and it stood inside [`Shape::Move`]
    /// until this. Both rows name **one** register and read a place the guest
    /// never wrote — the frame pointer in one and the link register in the
    /// other — which is why
    /// [`::polyasm_format::place::moves`] excludes them both by name and
    /// admits exactly the three that carry one of the guest's own registers
    /// into another of the same file.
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
    /// One directive and not an expansion into a branch, because a branch
    /// needs a name for the join and [`Emitter::emit_label`] names a directed
    /// step: there is no way to name a point inside the run of instructions
    /// one step becomes. A machine with no conditional move refuses it, which
    /// is the honest answer where the alternative is a transfer that is wrong
    /// about what the machine holds.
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
    /// names two registers and this names one, so a machine reading the
    /// second slot of the narrow row would be reading a slot it does not
    /// carry.
    ///
    /// What it buys is at the machine and not here. A guest cell that holds
    /// no seat is memory, and a machine spelling the wide row against memory
    /// walks the cell out into a register, works on it and puts it straight
    /// back — a load, the work and a store, where the arithmetic against
    /// memory this row names is one instruction.
    ///
    /// The opcode is carried rather than derived at the emission, because
    /// which narrow row answers a wide one is
    /// [`::polyasm_format::compose::accumulate_form`]'s statement and asking
    /// it twice would let the shape and the row disagree.
    Accumulate(Opcode),
    /// The constant is placed and then two operands answer a register.
    ///
    /// This is what a machine that folds no immediate gets. The constant goes
    /// into the register the step writes, which is the only one a walk may
    /// touch without a liveness of its own, so a step that reads the register
    /// it writes cannot be spelled this way at all.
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
    /// table reaches, so the arm that ends the chain needs no test.
    Table(u32),
    /// Two operands answer a product, and a third is added to it.
    ///
    /// The two opcodes are the register-operand multiply and add this widens
    /// into, because no machine is asked for a fused step it may not have:
    /// what a walk hands over is the pair every machine answers, and
    /// one that has a single instruction for both is free to fold them back.
    MultiplyAdd(Fused),
    /// Two operands answer a product, added into the register written.
    ///
    /// What [`Self::MultiplyAdd`] becomes where the step writes the very
    /// register it accumulates. The pair cannot be spelled there: the
    /// multiply lands on the addend before the add reads it, and a walk has
    /// no spare guest register to move the product through. The whole step
    /// goes to the machine as one directive, which answers it out of a
    /// register it reserved for itself.
    MultiplyAccumulate,
    /// Two operands answer a product that fills two registers.
    ///
    /// One directive and not a multiply beside a high multiply, because the
    /// two halves are one instruction's answer wherever the silicon has one
    /// and the pair would compute the product twice.
    MultiplyWide,
    /// Two operands twice as wide as a register answer a third.
    ///
    /// One directive and not a sum beside a carry step, because the carry out
    /// of the low half is a flag on most silicon and a register on the rest,
    /// and a walk spelling the pair would have to name somewhere to keep it
    /// that no format field holds. It is the shape [`Self::MultiplyWide`] is,
    /// read from the other end: there the answer fills two registers, here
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
    /// halves go to the machine, so a machine that spells no such step
    /// refuses it for its own reach and not for the directive's.
    Atomic,
    /// Two whole vectors answer a third.
    ///
    /// Read off the registry and not off a list here: a step whose three
    /// named slots are all the vector file is a vector step whatever it
    /// computes, and which of them a machine has an instruction for is that
    /// machine's answer to give.
    Vector,
    /// Two whole vectors answer a third, lane by lane, as a constant names.
    ///
    /// Apart from [`Self::Vector`] because the constant is what the step does
    /// and no vector directive carries one. It is read out of the mask arena
    /// beside the step, the way a jump table's arms are, because a wide
    /// immediate is the one operand a step cannot hold by value.
    Shuffle,
    /// One lane of a vector register and one register of a scalar file, one
    /// way or the other.
    ///
    /// Apart from [`Self::Vector`] for the reason [`Self::Shuffle`] is: the
    /// lane index is half of what the step does and no vector directive
    /// carries one. Apart from [`Self::Shuffle`] because the index is one
    /// byte of the step's own immediate rather than a wide constant beside
    /// it, and because the registers are not three vectors.
    ///
    /// Which way it goes is not carried here. The registry says, slot by
    /// slot, which file each register belongs to, and a machine that had to
    /// be told would be reading a name this walk had read for it.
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
    /// The body refuses to go on.
    Trap,
    /// The check would not admit this site, so it becomes a refusal.
    ///
    /// It carries no reason, because the reason has a reader already: the
    /// guard is told which of its own tests declined, through
    /// [`::polytime_core::plugin::Guard::refuse`], at the site that declined.
    /// What the *guest* is shown is a different question with a different
    /// vocabulary, and every one of these sites answers it the same way —
    /// this backend does not support the site. That answer used to be written
    /// as the number one.
    Refused,
}

impl Shape {
    /// Answers how many directives this shape is.
    ///
    /// Every shape is named and there is no `_` arm. This is the number
    /// `extent` promises and `reach` produces, so a shape that expands into
    /// two directives while a catch-all answered one would make the counter
    /// and the walk disagree — and the disagreement would surface as a buffer
    /// one directive short, in whichever machine happened to be driven first.
    /// The judgement beside this crate holds the two counts equal over every
    /// body of a real guest; this is the same claim made where the compiler
    /// can hold it.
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
            | Self::Refused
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
/// Named fields and not a pair of `u32`. The extent is a count of bytes and
/// the bank is a bit set over the callee-saved registers, they are the same
/// type, and a site building the pair the other way round reserves a register
/// mask's worth of frame and promises to preserve a byte count — which is
/// what [`::polyasm_format::saved::extent`] exists because somebody did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Framed {
    /// How many bytes the frame moves by.
    pub bytes: u32,
    /// The callee-saved bank this directive moves between file and frame, as
    /// the frame-save word the row carries it in.
    ///
    /// **The bits are bank-relative and not register numbers.** Bit zero of
    /// this word names the bank's first register and bit zero of a register
    /// file word names `R0`; the type is a
    /// [`::polyasm_format::register::RegisterSet`] because the extent beside
    /// it is a `u32` too and a bank written into a byte count type-checks,
    /// and every machine reading a frame row reads this word bit by bit
    /// through [`::polyasm_format::saved::named`] rather than as a file word.
    ///
    /// **A reader wanting the registers themselves calls [`Framed::banked`]
    /// and never [`::polyasm_format::register::RegisterSet::word`] on this.**
    /// The two are the same thirty-two bits meaning two different things, and
    /// asking this one which registers it holds names fifteen it did not mean.
    pub preserved: ::polyasm_format::register::RegisterSet,
}

impl Framed {
    /// Answers which registers of the file this frame directive preserves,
    /// and nothing for a word naming a register no body may preserve.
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
/// whose third slot is a shift amount rather than a register. This stood as
/// thirty names and all thirty carry one of the four; the six rows of those
/// schemas the list did not name are the lane extracts, and every one of them
/// is claimed as a lane two arms above this is reached.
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
/// The equality is asked of two named registers and never of two slots. A slot
/// the operand schema leaves unnamed decodes as absent, and absent equals
/// absent, so a comparison of the raw slots answers *equal* for every row that
/// names neither — which is every row this is asked about before the schema
/// question has been asked. Both halves are named here so the order of the two
/// questions cannot make the answer wrong.
fn gathered(step: &Step) -> Option<Opcode> {
    let narrowed = compose::accumulate_form(step.opcode)?;
    let (Some(into), Some(from)) = (step.regs[0], step.regs[1]) else {
        return None;
    };
    (into == from).then_some(narrowed)
}

/// Answers the constant one immediate-carrying step combines.
///
/// Two registry columns and no opcode name. This named eighteen opcodes one
/// at a time on the ground that the schema does not carry the signedness,
/// which is true and is not the whole of it: the registry states the
/// signedness in a **column of its own**, beside the schema, and
/// [`::polyasm_format::immediate::immediate`] is that column. The two
/// together answer every row.
///
/// * `PackedU6` carries no immediate field at all. Its shift amount is the
///   third six-bit slot of the packed operand word, which the decoder leaves in
///   the third register slot, and reading `immediate` for one of those turns
///   every shift into a shift by nothing. Six rows.
/// * `TwoRegistersU32` decodes into the unsigned word, and whether those
///   thirty-two bits mean a number up to four thousand million or one that can
///   be negative is the immediate column's answer. Reading the field and not
///   the column turns every negative mask into a positive one. Twelve rows,
///   eight of them signed.
/// * Every other schema answers the step's own immediate, which is where the
///   decoder puts an operand whether it is signed or not.
///
/// Six and twelve are eighteen, which is exactly the count that stood here as
/// names, with no row over and none short — and unlike the names, the two
/// columns are what the registry will still be saying after the next row
/// joins it.
///
/// **Which** of the three a schema is answering is
/// [`crate::schema::Constant`] and no longer a `match` here with a `_` arm.
/// That arm read the immediate field for every schema nobody had placed,
/// which is a silent answer and not a refusal: a schema added afterwards that
/// puts its constant in the auxiliary word would have been read as whatever
/// the immediate field happened to hold, at every row of it, with nothing
/// saying so. The placement now happens in the one exhaustive match over the
/// schema column, where a new schema stops the build.
///
/// Public because this is the one statement of where an arithmetic step's
/// constant lives, and it is read twice: once here, on the way to a machine,
/// and once by `polytime-backend-interpret`, on the way to being performed. A
/// second copy of it stood in the interpreter and disagreed with this one at
/// two shapes, which no round trip through the decoder could tell apart.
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

/// Answers the value one constant-placing step names, where this can name it.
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
/// The schema and nothing else. Two register slots and no immediate **is**
/// one-register-in-one-register-out, whatever the row computes with them: a
/// count of set bits, a byte order reversal, a float root and a bitcast are
/// one shape and four operations, and which of them a machine has an
/// instruction for is that machine's answer and not this one's.
///
/// This stood as seventy opcode names, and every one of them carries
/// `TwoRegisters` — nothing in the list said anything the schema did not.
/// What the list did say was who it had forgotten: the registry carries
/// seventy-five rows of that schema, and of the five unnamed, one (`Vmov`) is
/// claimed as a move a few arms above and **four were reaching the refusal at
/// the end of this walk** — `Xbmask32`, `Xbmask64`, `VectorBitmask8X256` and
/// `VectorBitmask8X512`. The last two are the siblings of a row the list does
/// name, which is what a list written from one example looks like from the
/// outside: the family is there, one member of it is remembered, and the
/// backend refuses the record on the others while its message reads as though
/// somebody decided to.
const fn writes_first(opcode: Opcode) -> bool {
    crate::schema::schema(opcode).unary
}

/// Answers whether one step reads two whole vectors and writes a third.
///
/// The registry answers it. A step that writes the vector file out of a vector
/// is one of these, and listing the opcodes here would be this crate's second
/// copy of a table `polyasm-format` keeps.
///
/// The third slot's file is deliberately not asked about. A packed shift
/// takes its amount from the integer file and is a vector step all the same,
/// and which file each slot names is read off the opcode by whatever answers
/// it: the tag is what says the bank, so a machine that read the count out of
/// the vector bank would be ignoring the registry rather than being misled by
/// this.
///
/// Refusing them stood here once, with the reason written down: this host's
/// narrowest packed shift moves sixteen-bit lanes, so spelling an eight-bit
/// lane shift with it carries each lane's bits into its neighbour. That is
/// still true of the shift *alone*, and it is why the machine spells the mask
/// that clears exactly those bits rather than the bare shift.
///
/// The schema is asked as well as the files. This shape hands a machine three
/// registers and nothing else, and a byte shuffle names three vectors *and* a
/// sixteen-byte mask, which is a value this directive has nowhere to carry;
/// that one is [`Shape::Shuffle`], and it is told apart by its operand schema
/// and never by its files.
/// Answers whether one step carries one lane between a vector register and a
/// scalar file.
///
/// Read off the registry's own lane declaration and never off a list beside
/// it. That declaration is the only place a lane's count and width are
/// stated, so a row that joins it is directed here without anything going
/// short, and a row that leaves it stops being directed here for the same
/// reason.
///
/// A row that indexes a lane and one that does not are told apart by nothing
/// else at all: `VInsertX8` and `VInsertX64` share an operand schema and a
/// bank list, and the only difference between them is the geometry this
/// reads.
fn lane_indexing(opcode: Opcode) -> bool {
    ::polyasm_format::packed::packed(opcode).is_some()
}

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
/// This is a decision about the *shape* of a step and not about whether any
/// machine has an instruction for it. A backend is hardware-neutral, so a
/// multiply, a divide, a rotation and a float sum are directed here exactly
/// as an add is, and the machine that cannot spell one refuses it by name.
/// Leaving them out of this list would be a backend deciding what
/// silicon can do, which is the one thing it may not do.
///
/// Two schemas and one fault, where seventy-four names stood. The schemas are
/// the two three-register forms, and the fault is the one thing about a row
/// that the shape cannot say: `Xadd32UoverflowTrap` carries the schema, the
/// banks, the immediate column and the access column of `Xadd32` exactly, and
/// differs only in refusing on a carry out of the top bit. A plain binary
/// shape would drop that refusal, so it is asked of
/// [`::polyasm_format::fault::fault`] and named as the kind it is.
///
/// Only `Overflow` is turned away. The eight divides fault too, with `Zero`,
/// and they stay — a divide that refuses on a zero divisor is what every
/// target's own divide instruction already does, while an overflow-trapping
/// add is a plain add with a check somebody has to write around it. The kinds
/// are three and not a flag because that is exactly the difference a reader
/// has to act on.
const fn combines(opcode: Opcode) -> bool {
    crate::schema::schema(opcode).combines
        && !matches!(
            ::polyasm_format::fault::fault(opcode),
            Some(Fault::Overflow)
        )
}

/// Answers whether one step places a constant in a register.
///
/// `Xpcadd` is one of these and not a transfer. What it names is an address in
/// the linked image (a record's entry or a datum, and which of the two is the
/// reader's question and not the decoder's), so the number is written down by
/// the time a walk sees it. Directing it as anything else
/// would make a walk resolve a relocation that is resolved.
///
/// The registry's own answer, which is nine names plus the one this stood
/// nine names to leave out. `Vconst128` places a constant, this did not say
/// so, and the row reached the refusal at the end of the walk with a message
/// that reads as a decision — the same shape as the four bitmasks, found the
/// same way.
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
/// It names no [`JitOptions`]. What a step is directed as is the step's, the
/// check's and the machine's answer; the one thing a policy decides here is
/// the code a refused site is closed with, and that is read where the refusal
/// is issued rather than where the shape is chosen. A parameter nothing reads
/// is a parameter that states a dependency the function does not have.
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
/// So the fold is right exactly where nothing reads the cell again before
/// something writes it, and this is that question asked of the plan. It is
/// asked here and not at [`shape_of`] because it is a question about the rest
/// of the body, and a shape is chosen from one step and its neighbours.
///
/// The run stops at the first position that writes the cell, because past that
/// the value a later reader wants is the new one and the permission this is
/// protecting could never have reached it. It stops at a position that hands
/// the file over for [`hands_over`]'s reason, and treats that as a read: what
/// a callee does with the file is not this walk's to know.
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
/// One named field per thing the walk was handed. It stood as five parameters,
/// four of which are references the caller holds anyway; the fifth is where
/// the answer goes, and a call that put the plan where the capabilities belong
/// was a call nothing here could refuse.
pub struct Planning<'a, 'p, G>
where
    G: Guard + ?Sized,
{
    /// Every body of the program, and the arenas they name.
    pub bodies: &'a Bodies,
    /// The body whose surviving steps are being planned.
    pub body: &'a Body,
    /// What decides which of those steps may be lowered at all.
    pub plugin: &'a G,
    /// What the machine taking this body states it can do.
    pub capabilities: &'a Capabilities,
    /// Where the planned steps are written, one entry per survivor.
    pub plan: &'p mut Vec<(u32, Shape)>,
    /// Whether the row that ends the body is read as a reader of a folded
    /// cell.
    ///
    /// On, this walk spreads a folded row wherever the scan for the next
    /// reader reaches a return, a trap or a refusal, which is what it did
    /// before [`ends_a_body`] was asked apart from [`hands_over`]. Off, such
    /// a scan stops without spreading, and the narrow row stands in every
    /// body that ends without handing the file to instructions this emitter
    /// did not write.
    pub ending: bool,
}

/// Everything [`shape_of`] reads about one step.
///
/// The record is the *last* field and the step the first, because both halves
/// of a refusal are numbers: a call spelling them the other way round named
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
    /// What decides whether this step may be lowered.
    plugin: &'a G,
    /// What the machine taking this body states it can do.
    capabilities: &'a Capabilities,
    /// The record the step belongs to, for a refusal to name its site.
    record: u32,
}

/// Answers which way one step moves the frame, by how much, and what bank it
/// preserves; nothing for a step that moves no frame.
///
/// One reading for both roads that need it. The compiler's own direction
/// walks it through [`shape_of`] below, and the interpreter beside this crate
/// walks it to run the two rows nothing ran; before this they were two
/// readings, and one of them ran the rows and the other refused them.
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
/// Three values where a tuple stood, two of them `u32`. The direction was
/// safe because `Frame` is its own type; the extent and the bank were not,
/// and the caller read them by position out of a triple built two hundred
/// lines away. The interpreter beside this crate reads the same answer.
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
/// [`framed`]'s answer and is not read again here.
///
/// An access is held to **every** permission its direction names, and the
/// registry names three directions. Which permissions those are is
/// [`::polytime_core::plugin::admitted`]'s answer and is not read again here:
/// this walk hands over the touch and the direction and receives the first
/// refusal, so a direction added to the registry is a compile error in that
/// one place rather than a pair of `bool`s here that silently answers two of
/// three. A counted run is the one shape whose halves name **different**
/// bytes, so it asks twice — the write permission at the destination base and
/// the read permission at the source base — and each half hands over the one
/// direction it is.
///
/// The permission and the directed memory shape are read from the registry's
/// **own** memory column and not from [`passes::access`]. Those two answers are
/// not the same question. `passes::access` is an optimisation filter — it says
/// whether the cell model can fold the row — and it drops every atomic, every
/// address that model cannot form, and every big-endian row. Asking either the
/// guard or the directing walk through it makes emission depend on whether a
/// constant-folding pass understood the row: an O64 load is a complete linear
/// access even though the four-byte cell model deliberately leaves it alone.
/// The registry therefore bounds and directs every access here; only the
/// optimisation passes use their narrower filter. Atomic accesses retain their
/// separate [`Shape::Atomic`] below.
///
/// The registry's memory column has two shapes and **both** are bounded here.
/// A fixed-width access states its own byte count; a counted run states none,
/// because its length arrives in a register. That second shape used to pass
/// through with `admits_opcode` asked and neither range permission asked at
/// all, so no guard in this tree could bound where a `memcpy` wrote — the
/// permission took a byte count and a run had none to give.
/// `::polytime_core::plugin::Stretch` is that pair closed, and a run is now
/// handed over as the two registers that are the whole of what it states: the
/// base its first byte is addressed through and the count carrying how far it
/// reaches.
///
/// Which register is which is the row's own operand schema and is resolved
/// here rather than by the guard. Both counted-run schemas name the written
/// base at slot zero and the count at slot two; slot one is a **source
/// address** where the row copies and a **fill value** where it fills, which
/// `Run::fill` is what tells apart. So a copy asks the write permission at its
/// destination and the read permission at its source, and a fill asks the
/// write permission alone — asking a read at a fill's slot one would be
/// bounding an address the row does not have.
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
        plugin.refuse(Refused {
            site: Site {
                function: record,
                pc: step.pc,
            },
            refusal: Refusal::Opcode,
        })?;
        return Ok(Shape::Refused);
    }
    if let Some(effects) = ::polyasm_format::packet::effects(step.opcode) {
        return Ok(Shape::Packet(effects));
    }
    if let Some(bounded) = ::polyasm_format::access::access(step.opcode) {
        if let Some(refusal) = admitted(Admitting {
            guard: plugin,
            touched: Touched {
                offset: step.immediate,
                stretch: Stretch::Fixed(bounded.width),
                atomic: bounded.atomic,
            },
            direction: bounded.direction,
        }) {
            plugin.refuse(Refused {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                refusal,
            })?;
            return Ok(Shape::Refused);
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
                && let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(width),
                        atomic: None,
                    },
                    direction,
                })
            {
                plugin.refuse(Refused {
                    site: Site {
                        function: record,
                        pc: step.pc,
                    },
                    refusal,
                })?;
                return Ok(Shape::Refused);
            }
            if let Some(direction) = run.source
                && let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(width),
                        atomic: None,
                    },
                    direction,
                })
            {
                plugin.refuse(Refused {
                    site: Site {
                        function: record,
                        pc: step.pc,
                    },
                    refusal,
                })?;
                return Ok(Shape::Refused);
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
        if let Some(refusal) = admitted(Admitting {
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
            plugin.refuse(Refused {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                refusal,
            })?;
            return Ok(Shape::Refused);
        }
        let read = run.fill.is_none().then_some(Touched {
            offset: step.immediate,
            stretch: Stretch::Run(Counted {
                base: beside,
                count,
            }),
            atomic: None,
        });
        if let Some(refusal) = read.and_then(|touched| {
            admitted(Admitting {
                guard: plugin,
                touched,
                direction: Direction::Read,
            })
        }) {
            plugin.refuse(Refused {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                refusal,
            })?;
            return Ok(Shape::Refused);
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
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal: Refusal::Shape,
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
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal: Refusal::Shape,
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
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal: Refusal::Shape,
                    })?;
                    bail!(
                        Unsupported,
                        "this machine folds no immediate, and a step that \
                         reads the register it writes leaves a walk nowhere \
                         to put one"
                    )
                } else {
                    let Some(widened) = compose::register_form(opcode) else {
                        plugin.refuse(Refused {
                            site: Site {
                                function: record,
                                pc: step.pc,
                            },
                            refusal: Refusal::Shape,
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
                plugin.refuse(Refused {
                    site: Site {
                        function: record,
                        pc: step.pc,
                    },
                    refusal: Refusal::Shape,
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
/// anywhere else (another machine, or nowhere because it is interpreted)
/// becomes the seam directive instead. A caller with one machine hands an empty
/// `placed`, and every call is direct, which is what a program that is never
/// spread does.
///
/// It is read here rather than decided here on purpose. Which machine a body
/// belongs on is a [`::polytime_core::placement::Placement`]'s answer, and a
/// walk that chose for itself would be a backend naming targets.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "direct_record",
    level = tracing::Level::INFO,
    skip(named),
    err(Display),
))]
pub fn direct<M, G>(named: Directing<'_, '_, M, G>) -> Result<u32>
where
    M: Machine + ?Sized,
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
    #[cfg(feature = "tracing")]
    self::counted(&Censusing {
        bodies,
        body,
        plan: walking.plan,
        forwarded: &forwarded,
        resident: &resident,
        touched,
        promoted: promoted.is_some(),
    });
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
                            opcode: TABLE_ARM_TEST,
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
            Shape::Refused => machine.emit_trap(Trapped {
                refusal: ::polyasm_format::fault::Refusal::Unsupported,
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
/// against the wrong machine, and the whole of what refuses that now is the
/// field's name.
pub struct Directing<'a, 'p, M, G>
where
    M: Machine + ?Sized,
    G: Guard + ?Sized,
{
    /// Every body of the program, and the arenas they name.
    pub bodies: &'a Bodies,
    /// The body being walked.
    pub body: &'a Body,
    /// What decides which of its steps may be lowered at all.
    pub plugin: &'a G,
    /// The machine each surviving step is directed into.
    pub machine: &'p mut M,
    /// Where the plan is built, reused across bodies so nothing reallocates.
    pub scratch: &'p mut Vec<(u32, Shape)>,
    /// Where every record of the program was placed.
    pub placed: &'a [Placed],
    /// Which member of the placement this machine is.
    pub here: usize,
    /// Whether the walk names the cell each step may read out of a host
    /// register.
    ///
    /// Carried on the call and not read from the environment here, because
    /// the policy that decides this is the same one every pass was given and
    /// a walk reading its own would be a second policy to keep in step. Off,
    /// every step is still directed [`None`] — the directive is said at every
    /// step in both arms, and only what it says differs.
    pub forwarding: bool,
    /// Whether a permission may span more than the one pair of steps.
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
    /// A second bool beside [`Self::forwarding`] and not folded into it,
    /// because the two are separable and one of them is not a permission:
    /// naming a cell leaves the directed row alone and a machine may decline
    /// it, while turning one changes which row the guest is written as. Off,
    /// no row is turned, which is the arm a measurement of this is taken
    /// against.
    pub turning: bool,
    /// Whether the row that ends a body is read as a reader of a folded cell.
    ///
    /// Carried beside the three above for the reason they are carried: what a
    /// walk does is the policy's to decide and not the walk's to read out of
    /// the environment. On, a folded row is spread wherever the scan for the
    /// next reader of its cell reaches the bottom of the body, which is the
    /// arm every earlier measurement of the folded row was taken against.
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

/// Every guest register at once, which is what this walk answers where it
/// surrenders.
const EVERY_REGISTER: u32 = u32::MAX;

/// How many rounds the liveness fixpoint is given before it surrenders.
///
/// The equations are monotone over a lattice of one bit per guest register, so
/// a walk backwards over the plan settles in a handful of rounds for every
/// body a compiler emits. A body that has not settled by here is answered with
/// every register live rather than with whatever the last round held: a set
/// that is still growing is a set that is too small, and too small is the one
/// direction this analysis may never err in.
const LIVENESS_ROUNDS: usize = 64;

/// Whether one shape hands the register file to a reader this walk cannot see.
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
/// * [`Shape::Refused`] ends a body the same way a trap does.
/// * [`Shape::Call`], [`Shape::CallIndirect`] and [`Shape::HostCall`] leave the
///   body. What the entered side reads is its own business and no part of this
///   plan, so the file is current before every one of them. Narrowing the first
///   of the three is measured and reverted: `Call1` through `Call4` name the
///   registers the entered side is handed, and answering a call with those
///   alone took 2,826 file stores out of the image, took the write-back of
///   guest register 2 out of the filling loop of `.guest.record.4912`, and made
///   `malloc-0-uninit-1000-x` 4.9% *slower* against a band of 0.07%. The two
///   hot bodies of that work were the same or smaller and one of them byte for
///   byte identical, absolute image placement was measured at 0.12% and 0.37%
///   on two arms carrying identical bodies, and the front-end and translation
///   miss rates did not separate the arms. So the stores are not the cost and
///   removing them is not the win; whatever pays for them is not named yet.
/// * [`Shape::FrameOpen`] and [`Shape::FrameClose`] move the callee-saved bank
///   between the file and the frame. The set they move is carried as a bit set
///   the machine expands, so naming it here would be a second statement of a
///   layout only the machine holds.
/// * [`Shape::Table`] transfers to arms this walk would have to resolve one by
///   one. Every other transfer is resolved below; a table is left out because
///   nothing measured yet reaches one.
/// * [`Shape::Atomic`], [`Shape::Fence`], [`Shape::MultiplyWide`] and
///   [`Shape::AddWide`] name registers in slots whose direction this walk has
///   no separate statement of. Each is one reading of `banks` away from being
///   named exactly.
///
/// The five dedicated host rows do not surrender the whole file. Their named
/// operand structs state every guest register they read and write, so
/// [`traffic`] can answer them exactly. They still answer `true` from
/// [`hands_over`], because the native call they become may clobber a host
/// register holding a forwarded cell.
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
        | Shape::Refused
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

/// Whether one shape puts a host register beyond what the machine can read
/// back.
///
/// [`surrenders`]'s question asked for the **permission** and not for the
/// liveness, and the two are not one question. Liveness asks what a later
/// reader may still name, and over-approximating there costs a write-back and
/// nothing else. This asks whether a value standing in a host register can
/// still be standing there after the shape has been emitted, and the answer
/// is decided by *who wrote the instructions in between*.
///
/// Every member here writes instructions this emitter did not: a call and a
/// computed call and a host operation enter a body whose registers are its
/// own, a return and a trap and a refusal end the body, a table transfers to
/// arms this walk resolves one at a time, and the four wide and indivisible
/// shapes name slots whose direction this walk has no statement of.
///
/// **The two frame shapes are not among them, and that is the whole of what
/// this question exists to say.** A frame directive is spelled by this
/// emitter, in this emission, out of the same assembler: it moves the stack
/// pointer and, where its word names one, carries the callee-saved bank
/// between the file and the frame. Every instruction it becomes is a byte the
/// machine wrote and can read back, and the machine does read them —
/// `Ending::Accumulator` where one wrote the register the value stands in,
/// `Ending::Stored` where one wrote another cell of the file out of a
/// register, `Ending::Cell` where the very cell was written again. So a
/// permission that spans a frame directive is a permission the machine closes
/// itself the moment the directive touches what it stands on, and the walk
/// naming it costs nothing where it does not hold.
///
/// What the walk still owes across one is the cell it writes, and that is
/// [`passes::writes_cell`]'s answer: the stack pointer, and only where the
/// row's word preserves no bank, because a row that also moves the bank
/// leaves values in registers no single cell names.
///
/// Nine and a half thousand living frame rows of one guest moved the cell
/// every one of them writes while this walk answered that they wrote nothing,
/// and every reader of that answer refused the position before it asked.
const fn hands_over(shape: &Shape) -> bool {
    match shape {
        Shape::AddWide
        | Shape::Atomic
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::Fence
        | Shape::HostCall
        | Shape::MultiplyWide
        | Shape::Refused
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
/// different things to a walk deciding whether a value has to stay in a host
/// register. A call hands the file to instructions this emitter did not write
/// **and then the body goes on**, so a cell it may have read has to be
/// readable out of the file *and* the register the body carries it in. A
/// return, a trap and a refusal end the body: there is no later reader in it
/// to hand a permission to, and the caller reads the file itself — which the
/// narrow row wrote, because writing memory is the whole of what it does.
///
/// So a scan looking for the next reader of a cell stops here and finds none,
/// where reading this as a hand-over found one at the bottom of every body
/// and spread every folded row of a leaf. `Dlmalloc::malloc` calls nothing at
/// all and `Dlmalloc::free`'s one call is a division-by-zero panic that does
/// not return, so for the two bodies the allocating cases spend their time in
/// this is the only clause that ever fired.
const fn ends_a_body(shape: &Shape) -> bool {
    match shape {
        Shape::Refused | Shape::Return | Shape::Trap => true,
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
/// register past the end of the file, answers nothing as well: `held` refuses
/// such a step, and answering zero here keeps the shift inside the width
/// whatever order the two run in.
///
/// Every bank is named and there is no `_` arm. [`Bank`] is the registry's
/// enum, not this crate's, and a file added to it would fall to a catch-all
/// here answering "no integer bit" — which is the right answer for a fourth
/// file and the wrong one the day the registry splits the integer file in
/// two. Named, that day is a compile error rather than a register cache
/// quietly holding half of what it should.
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
/// Named fields and not a pair of `u32`. Both halves are bit sets over the
/// same file, so nothing about the types tells them apart, and every caller
/// read them by position — two of them as `.0` and `.1`, which is the
/// positional read at its plainest. A caller taking the writes for the reads
/// builds a liveness set that says a register the step overwrote is still
/// carrying its old value, and no compiler anywhere says a word.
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
/// [`integer_bit`] took the naming and the slot side by side, and the slot is
/// the third `usize` in a row through this file. Named, a caller cannot hand
/// the file width where the slot index belongs.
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
/// The three things every pass over a directed plan reads. They stood as three
/// bare parameters in nine functions here, and the width is a `usize` beside a
/// slice whose length is also a count of steps.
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
/// `arriving` and `leaving` are both `&mut Vec<u32>` and stood adjacent in the
/// parameter list, which is the one shape in this crate that no compiler
/// anywhere refuses: a call with the two the other way round hands every later
/// reader the set live *after* a step where the set live *before* it belongs,
/// and a machine writes back registers nothing reads while dropping ones the
/// next step needs. Named, that call cannot be written.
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
    /// answered. A cell cannot travel into a step another edge also reaches,
    /// because that edge carries its own file.
    joined: &'a [bool],
    /// Whether any cell is named at all. Off, every position answers nothing,
    /// which is the arm a measurement against this walk is taken against.
    naming: bool,
    /// Whether a permission may span more than the one pair of steps.
    ///
    /// A second flag beside [`Self::naming`] and not a widening of it, because
    /// the two are separately measurable: the narrow arm is the permission
    /// this walk has always given, and this says whether the walk also names
    /// the runs [`Standing::UntilCarrierWritten`] spans. Off, every
    /// permission named is [`Standing::ThroughNextStep`], which is exactly
    /// what a machine standing where it stood before the lifetime was carried
    /// is handed.
    widening: bool,
    /// Filled with the cell each step may read out of a host register, and how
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
    /// The cell each step may read out of a host register, as [`forwarding`]
    /// answered. A position naming none is asked nothing: there is no
    /// permission there for an exchange to move.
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
/// The slots travel with the row because they are not the same two for the
/// two shapes that answer here: a comparison writes its answer into a
/// register and names its sources in the two slots behind it, and a branch
/// writes nothing and names them in the first two. Deriving them at the site
/// that swaps would be that statement written a second time, and the second
/// statement is the one that is short by whichever layout the registry gains
/// next.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Turned {
    /// The row that states the same test reading the other source first.
    ///
    /// [`::polyasm_format::compose::reversed_form`]'s answer and never a
    /// negation: the test is unmoved and only which source is read first
    /// changes, so the landing the step named is the landing this row takes.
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
    /// own entry is not among them, and position zero is refused outright
    /// rather than carrying a caller's edge nothing here can read.
    reached: &'p mut Vec<Vec<usize>>,
}

/// One landing, the edges that arrive at it, and the cell they are asked to
/// agree about.
///
/// Held together because the question is about the relation between them and
/// not about any one: `cell` is what the position *before* the landing left
/// in a host register, and the whole of what this asks is whether every other
/// way in leaves the same value in the same place.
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
/// No width, because nothing here reads one: whether more than one edge
/// reaches a step is a fact about the plan's transfers and not about the file
/// a machine carries.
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
#[cfg(feature = "tracing")]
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
    /// Whether one cell of this record's frame may be held in a register.
    promoted: bool,
}

/// The step that wrote one register last, and the row it spells.
///
/// # Why the last writer and not the first
///
/// [`residents`] already carries the *first* writer of every register, and
/// that is the answer to a different question: whether a landing or a call
/// stands after a register is first written is what says whether a seat
/// crosses a road. Folding an address needs the other end of the same walk.
///
/// A machine folding the address arithmetic of a linear-memory access into
/// one instruction's index removes an addition and adds nothing — unless the
/// register it indexes by was itself read out of memory by the row just
/// before, in which case the fold puts that load in the address's dependency
/// chain and the fold that pays on a standing register loses on a freshly
/// loaded one. That is not a fact about the access, about its opcode or
/// about its width; it is a fact about the row that last wrote its base, and
/// only a walk that has passed that row can state it.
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
/// The plan and the file width travel as [`Walking`] does everywhere else,
/// and the vector is the one thing [`residents`] fills that is not a seat:
/// whether each planned step forms its address out of a register a load
/// wrote. It is filled by the very walk that offers the seats rather than by
/// a pass of its own, because the answer is a reading of the writer the walk
/// has already passed, and a second walk would be a second description of the
/// same order.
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
    /// Filled with whether each step addresses a cell the walk proved.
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
    /// A position the walk may not pass through, where there is one.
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
/// the slot named as written here. A shape [`surrenders`] answers for is never
/// asked.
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
        | Shape::Refused
        | Shape::Return
        | Shape::Table(_)
        | Shape::Trap => Traffic {
            reads: EVERY_REGISTER,
            writes: 0,
        },
    }
}

/// Answers which registers a later step may still read, position by position.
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

/// Answers, position by position, whether a step sits on a chain some loop
/// carries around its own back edge.
///
/// Two additions that compute the same number are not the same instruction to
/// this host. A three-operand form spells the sum without the copy that a
/// two-operand one needs ahead of it, so it is one instruction where the pair
/// was two; it is also longer in latency and narrower in the ports it issues
/// on, while the copy it removes is the kind this host's renamer answers
/// without executing. Which of the two is cheaper is therefore not a property
/// of the addition at all. It is a property of what the addition's answer is
/// waited on by: a sum whose own operand is the previous turn's sum is a
/// distance every turn of the loop pays, and a sum nothing waits a turn for is
/// paid for in instructions alone.
///
/// So the question this answers is which sums the loop waits a turn for. A
/// register a loop *carries* is one that is live where the loop is arrived at
/// and written somewhere inside it: the turn reads what the previous turn
/// left, which is the definition of going round. A step whose written register
/// is carried and whose read registers include a carried one is a link of that
/// cycle. A step that reads a carried register and writes one nothing reads
/// next turn hangs off the cycle rather than sitting on it, and a step that
/// writes a carried register out of nothing carried begins the value afresh
/// every turn; neither is waited on.
///
/// A back edge is an edge to a position at or before the one it leaves, which
/// this plan's own numbering makes exact: [`plan`] holds the surviving steps
/// in the order the record spells them and [`successors`] answers a transfer
/// in that same numbering, so an edge that does not go forward is an edge that
/// goes round. The span between the two ends is taken as the loop, which names
/// more positions than the loop holds wherever a body sits between the header
/// and the back edge without being reached from it. Every such position only
/// adds registers to the carried set, and a register wrongly carried only
/// moves a step onto a chain, which is the answer the machine had before this
/// walk existed.
///
/// A width this walk cannot spell one bit per register for answers every
/// position chained, which leaves the machine exactly where it was.
/// Answers, for each planned position, the cell the step directed before it
/// wrote and this step reads.
///
/// The machine chose a host register for that write and stored it into the
/// file; the read that follows is a load of an address whose contents are
/// already in that register. Naming the cell is a permission to skip the
/// load. It is never an instruction to skip the store, which is
/// [`Machine::live`]'s question and not this one.
///
/// # Every position is answered
///
/// The vector is filled to the plan's length and [`None`] is written as often
/// as a cell is, because a machine may hold this in one field and read it
/// back at the next step with no clearing of its own. A pass that spoke only
/// where something forwards would leave the last cell standing over every
/// step after it, and the machine would answer a load out of a host register
/// three steps of arithmetic had since overwritten.
///
/// # What is asked before a cell is named
///
/// Six, and each is refused separately rather than folded into one condition,
/// because a reader wanting to know why a position answers nothing reads the
/// arm and not a conjunction:
///
/// - **Both positions issue exactly one directive.** A folded position emits
///   nothing, so the step the machine last saw is somewhere further back and
///   the two are not adjacent in the instructions at all. A position that emits
///   two — a materialised constant, a multiply-add — puts a directive between
///   the write and the read, and the first of the two writes the very register
///   the step is about to read.
/// - **The reading position is not landed and not joined, or every edge into it
///   agrees about the cell.** A landing is a point another edge arrives at
///   carrying its own register file, so a cell named there is a claim about
///   every one of those edges and not only about the step spelled before it.
///
///   **This is where the whole of a measured guest's time is.**
///   `polyasm-bench-guest` spends 42.9% of `malloc-0-uninit-1000-x` in one body
///   of twenty-nine instructions whose loop is five: the counter is loaded
///   out of its cell, added to, stored back, compared against its bound out
///   of the same cell, and branched on. The load is the loop's landing, and
///   the value is in the same host register on both edges into it, because
///   the store that put it there is two instructions above the branch on the
///   back edge and directly above the fall-through.
///
///   [`agreeing`] is the question that lets those two in and keeps the rest
///   out, and what it asks of every edge that is not the fall-through is
///   stated there.
/// - **Neither position hands the file to somebody else.** [`surrenders`] names
///   those, and the list is the same one the liveness walk reads: a call, a
///   computed call, a host operation, a return, a trap and a refusal all leave
///   the body, and a refusal and a trap do not even spell the row their step
///   names. A cell named across one of those is a host register somebody else's
///   code has written since.
/// - **The writing step does not transfer.** Where it does, the position after
///   it is reached by falling through and also by whatever the transfer names,
///   and the cell holds on one path only.
/// - **The writing step names exactly one cell, and not a vector one.** Every
///   call, frame directive, counted run and atomic reaches cells no operand of
///   theirs names, and those answer nothing rather than a guess; a vector cell
///   is refused for a different reason, which [`passes::writes_cell`] states.
/// - **The reading step reads that cell.** Bank and number both, for the reason
///   [`Forwarded`] carries the bank: a comparison over numbers alone answers
///   *equal* for a float cell named against an integer store.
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

/// Answers the cell one step reads that no step of its record computes.
///
/// **The value that arrives by being loaded.** Both older arms of
/// [`Standing`] name a window a *write* opened: a step computed the value,
/// the machine chose a host register to write it out of, and the permission
/// is to read that register back. A cell nothing in the record writes has no
/// such window and never had one, so a walk holding only those two arms named
/// no permission over it at all — and the guest's allocator reads its frame
/// cell nine hundred and seventeen times in `malloc` and two hundred and
/// thirty-six times in `free` under exactly that shape.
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
/// # What the walk owes here, and what it does not
///
/// It owes that no step of the record writes the cell out of a register the
/// permission would then be read against, which is the set above. It does
/// **not** owe the *run* between the load and the read: a call, a return, a
/// stop and a spelling the machine cannot read back all arrive as
/// [`::polytime_core::machine::Overwritten::Parted`], and `Forwarding::stands`
/// declines every one of them. That is the arm's own statement and not a
/// leniency taken here: a permission named where the window has ended is
/// refused by the contract at the step that asks.
///
/// A landing is refused all the same, and by the walk rather than by the
/// machine. Not for safety — the machine ends a window at one too — but
/// because a cell named at a landing is a different claim with a different
/// count: it says the value stands in a host register on **every** edge in,
/// and the arm that makes that claim is [`agreeing`], whose population is
/// held to a bound beside this crate. A permission named here at a landing
/// would be counted against that bound and would move it without the claim
/// having been made.
///
/// The lowest slot answers, so the cell named is the same one whichever order
/// a row spells its operands in. The destination is skipped where the walk can
/// name it, for [`passes::reads_cell`]'s reason: a row naming its own
/// destination at slot zero is writing that cell and not reading it.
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

/// Answers the last position one written cell may still be read out of a host
/// register at, where that is further along than the step directed next.
///
/// The run starts at the position after the writer and stops at the first
/// position that cannot be crossed. Every position of it owes what
/// [`Emitter::forwarded`] lists of a permission that spans more than one
/// pair, and each is asked here:
///
/// - **It issues exactly one directive**, for [`forwarding`]'s reason: a
///   position that emits two puts a directive the walk cannot see between the
///   steps the machine is being asked about.
/// - **It hands the file to nobody else.** [`surrenders`] names those, and a
///   run crossing one is a host register somebody else's code has written
///   since.
/// - **It is not landed and not joined.** Another edge arriving anywhere in the
///   run carries its own file, and what the machine holds on the way in is not
///   what it holds on the way round.
/// - **The walk can name what it writes.** A step whose write answers neither a
///   cell nor nothing writes registers no operand of it names, and a run
///   crossing one is a claim about a file the walk did not read.
///
/// The run also stops **after** the first position that writes the cell
/// itself: past that the value in the file is the new one and the host
/// register holds the old. That position may still read the cell — a step
/// that adds to a counter reads it and writes it — so it is the run's last
/// position rather than the one before it.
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
/// # Why a comparison and not every row
///
/// The permission [`forwarding`] names reaches **one** operand. A machine
/// holds the host register the step before wrote the cell out of and the
/// place that register is still the one it wrote is the first time this row
/// reads the file; every later read of the row has instructions of that same
/// row standing in front of it. So a comparison whose forwarded cell is its
/// *second* source pays the reload the permission exists to close, and the
/// permission is spent on a read that cannot take it.
///
/// The registry states the row that performs the same test reading the other
/// source first, and directing that row with the two sources exchanged puts
/// the cell where the permission reaches. Forty rows answer, of which the
/// eight equality spellings answer themselves — an equality read the other
/// way round is the same row — and that is exactly the set this may turn.
///
/// # What is asked before a row is turned
///
/// * **A cell is named here at all**, because there is otherwise nothing for
///   the exchange to move.
/// * **The step is directed as its own row.** [`Shape::Binary`] and
///   [`Shape::Branch`] are the two shapes that hand a machine the step's own
///   opcode and the step's own registers; every other shape spells a row this
///   walk chose, and turning the step's opcode would leave the spelled row
///   untouched and the registers exchanged under it.
/// * **The registry names a reversal**, which is what refuses the immediate
///   forms and the stepped branches: those read one source out of the file and
///   one out of their own bytes, and there is no second source to bring
///   forward.
/// * **The cell does not already stand in the first source**, because the
///   permission reaches it where it stands and an exchange would carry it away.
/// * **The cell stands in the second source.** A cell read at neither is a
///   destination the step writes, and a turn there moves nothing.
///
/// # What this is not
///
/// It is not [`::polyasm_format::transfer::inverse`]. That one branches
/// exactly where the row does not; this one keeps the test and changes which
/// source is read first. `BrIfXslt32` negates to `BrIfXsgteq32` and reverses
/// to `BrIfXsgt32`, and a walk that reached for the negation would direct a
/// body that runs and takes the other way round.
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
/// Every slot the turn does not name is left where it stands. A comparison
/// writes its answer into the slot in front of its two sources and a turn is
/// about the sources alone, so a destination carried across is the same
/// register the step named — and a walk that moved it would write the guest's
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
/// One forward sweep over the plan, pushing the position being left onto
/// every position it reaches. [`arrivals`] is the same sweep counting instead
/// of keeping, and everything it says about the exactness of the count holds
/// here of the list: every transfer this backend plans names a step of the
/// same record, and a shape whose target could not be resolved belongs to a
/// body this backend already refuses to emit.
///
/// The record's own entry is not pushed anywhere. A caller's edge arrives at
/// position zero carrying a file this walk never saw, and the one reader of
/// this refuses position zero outright rather than reading an empty list as
/// "nothing arrives here".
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
/// The fall-through edge is the machine's own question and not this one. It
/// wrote the cell out of a host register one instruction ago and it knows
/// which register that was, so it is asked nothing here beyond what
/// [`forwarding`] already asked of the step spelled before the landing.
///
/// Every other edge is this walk's, and it is refused unless all of the
/// following hold. Each closes a way the value could be somewhere else by the
/// time control arrives:
///
/// - **The landing is not the record's first position.** A caller's edge
///   arrives there carrying a file this walk never saw.
/// - **The cell is of the integer file.** It is the only bank a machine reads
///   this permission for, and it is the only one whose host register this can
///   reason about at all.
/// - **The landing's own step writes that same cell.** This is what makes the
///   landing the last writer of the cell on every way round: the stretch below
///   writes nothing, so the value in the host register when control leaves the
///   back edge is the one the landing itself put there.
/// - **Every other edge comes from at or after the landing.** An edge from
///   earlier in the record is a path that never passed the landing's own store,
///   and what it carries is whatever its own last step left.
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
/// that edge walked the landing's own step — which wrote the cell — and then
/// exactly these, so what is asked of them is that none of them can have
/// written over the value on its way past.
///
/// - **Each is reached from the position before it and from nowhere else.** A
///   position some other edge also arrives at is a way into the stretch that
///   never passed the landing's store, and a position the record's own entry
///   reaches is another. The list [`preceding`] answers is compared whole
///   rather than counted, so both are refused by one reading.
/// - **None of them writes any cell.** [`passes::writes_no_cell`] and not
///   "writes some cell other than this one": a machine forms every answer it
///   writes into the file in a host register first, and that register is the
///   one this permission is about.
/// - **None of them hands the file to somebody else**, which is the same
///   [`surrenders`] the rest of this walk reads.
/// - **Each is a jump naming no register, or a branch comparing this very cell
///   against an immediate that fits a doubleword.** This is the narrow part,
///   and it is narrow because the question underneath it is a machine's: *does
///   the instruction this becomes write the register the machine forms its
///   answers in?* A jump with no operands spells one transfer. A branch that
///   compares a cell against a doubleword immediate spells the comparison
///   against the cell's own address in the file and reads no value into a
///   register at all — which is what the five instructions this whole extension
///   exists for do, and it is why the counter's cell survives the comparison
///   that stands between its store and the branch. A branch naming a second
///   register, or one whose immediate is wider than the comparison can spell,
///   is a value a machine has to form somewhere first, and this refuses both
///   rather than guessing where.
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
            | Shape::Refused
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
/// back describes the body a machine would actually be handed and not the one
/// the frontend wrote. This is the half of a placement that belongs to the
/// program; the other half is what each machine says of itself, and only a
/// [`::polytime_core::placement::Placement`] sees both.
///
/// Two of the fields are not read off the steps and they are the two that say
/// where an attribute came from. `requested` is what the image claimed, which
/// is worth nothing on its own (an image is bytes and whoever holds the file
/// wrote them), and `plugin` answers what something that walked the IR is
/// prepared to state. A build that assembled no plugin states nothing, so no
/// machine demanding a condition takes any record, which is why turning checks
/// off turns offloading off rather than turning verification off.
///
/// Every register file is named where the needs are read. This asked "is any
/// slot a vector" and then "is any slot a float", which is two answers for
/// three files: a fourth would have set neither need, and a record wanting a
/// unit no machine was told about goes to whichever machine takes it. Named,
/// a file added to the registry is a compile error here. The vector answer
/// still wins over the float one, which is what the two tests said in the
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

/// Refuses a step naming a register the machine's file does not carry.
///
/// PolyASM names thirty-two registers and a machine says how many ordinary
/// cells it holds, and nothing before this compared the two. A machine with a
/// narrower file handed a step that names past its end reaches off the end of
/// an array whose length is the whole point of `REGISTERS` being on the trait.
/// The distinguished integer [`STACK_POINTER`] is not an ordinary cell: an
/// emitter maps it to its machine's frame state, so a narrow file must still
/// admit it as an address base.
///
/// Which slots hold a register is [`Banks`]'s answer and not a count. A
/// `PackedU6` shift keeps its amount in the third slot as a number up to
/// sixty-three, and the registry says so by leaving that slot unnamed; a check
/// that read all six slots as registers refused every one of those shifts for
/// naming register sixty-three, which no step of them does. An unnamed slot
/// decodes as zero and is skipped here rather than compared, so the only
/// numbers this reaches are the ones the format calls registers.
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
        plugin.refuse(Refused {
            site: Site {
                function: record,
                pc: step.pc,
            },
            refusal: Refusal::File,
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
/// `registers` and `record` are both plain counts and stood beside one another
/// as bare parameters, so a call with the two the other way round held the
/// step's registers against a record number and refused, or admitted, whatever
/// that comparison happened to say. Named, neither can arrive where the other
/// belongs.
struct Holding<'a, G>
where
    G: Guard + ?Sized,
{
    /// The step whose register numbers are being held to the file.
    step: &'a Step,
    /// How many registers the machine taking this body carries.
    registers: usize,
    /// The record the step belongs to, for a refusal to name its site.
    record: u32,
    /// What is told which step named a register the file has not got.
    plugin: &'a G,
}

/// The per-step answers every pass over a plan wrote, read at one position.
///
/// Each of these is filled to `plan.len()` by the pass that answers it, so a
/// position the plan holds is a position every one of them holds. Reading them
/// through `get` and substituting a value where the answer is missing said the
/// opposite: it turned a pass that had answered for fewer steps than the plan
/// carries into a machine directed with `EVERY_REGISTER` live, an unwritten
/// count of zero, and a step off the chain — six decisions invented at the one
/// place that could have said the passes and the plan had come apart.
struct Parallel<'a> {
    /// What is live where each step is arrived at.
    arriving: &'a [u32],
    /// What is live after each step.
    leaving: &'a [u32],
    /// Whether more than one edge arrives at each step.
    joined: &'a [bool],
    /// The narrowed register set each landing is counted with.
    narrow: &'a [u32],
    /// Whether each step addresses a cell the walk proved.
    at_cell: &'a [bool],
    /// Whether each step sits on a chain a loop carries round.
    chained: &'a [bool],
    /// Whether each step's address is formed from a register a load wrote.
    loaded: &'a [bool],
    /// The cell each step may read out of a host register, where one forwards.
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
/// refusal instead of seven substitutions nobody sees.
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
    /// Whether this step addresses a cell the walk proved.
    at_cell: bool,
    /// Whether this step sits on a chain a loop carries round.
    chained: bool,
    /// Whether this step's address is formed from a register a load wrote.
    loaded: bool,
    /// The cell this step may read out of a host register, where one forwards.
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
    /// What the machine being counted for can spell.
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
    /// Written out rather than derived because the register file is wider
    /// than the array lengths `Default` is written for. Every field is named,
    /// which is the whole of why this stands where a `new` did: a caller
    /// choosing what its counter can spell writes that field and nothing
    /// else, and the fields it does not write are the ones a counter starts
    /// empty of.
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
/// The method names are the registry's own spelling behind `emit_`, which is
/// not snake case and is not meant to be: reading `emit_Xadd32` as the row
/// `Xadd32` is the one way to read it.
#[allow(non_snake_case)]
impl Emitter for Counting {
    /// Nothing, because this machine has not been given a selection yet.
    ///
    /// The unit type is the truthful answer while [`Machine::select`] and
    /// [`Machine::finish`] are the refusing defaults: naming a real
    /// instruction here would say bytes come out of that pair, and none do.
    /// It becomes this target's own instruction when the lowering below moves
    /// into a selection.
    type Emit = ();

    /// The PolyASM register set, because a counter refuses nothing.
    ///
    /// The spec's own width, so counting a walk never declines a step a real
    /// machine would have taken; a narrower file here would make the count
    /// depend on this type rather than on the program being counted.
    const REGISTERS: usize = REGISTER_SET_WIDTH;

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    /// Adds an unsigned constant into the cell it reads it out of.
    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    /// Adds an unsigned constant into the whole cell it reads it out of.
    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    /// Masks the cell it reads it out of with an unsigned constant.
    #[inline]
    fn emit_Xand32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    /// Masks the whole cell it reads it out of with an unsigned constant.
    #[inline]
    fn emit_Xand64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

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

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }

    /// Refuses, because a counter selects no instruction.
    ///
    /// The walk this counts issues directives and never asks for a selection,
    /// so nothing reaches here; a body answering a count would say
    /// instructions come out of a machine that writes none.
    #[inline]
    fn select(
        &self,
        _selecting: ::polytime_core::machine::Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        bail!(Unsupported, "a counter selects no instruction")
    }

    /// Refuses, for the reason [`Emitter::select`] does here.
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

/// What one guest register holds, wherever a walk can name it.
///
/// Three answers and not a lattice: a walk needs to know which registers form
/// an address inside the record's own frame, and the only arithmetic that
/// forms one is the stack pointer plus a number. Anything else is
/// [`Known::Nothing`], which is the answer that promotes nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Known {
    /// Nothing this walk can name.
    Nothing,
    /// This number, and no address.
    Number(i64),
    /// This many bytes above the stack pointer the frame was opened at.
    Stack(i64),
}

/// Answers whether one step hands the guest's memory to somebody else.
///
/// A call, a computed call, a generic host operation, an ePipe host run, an
/// indivisible access and a fence all reach memory this walk cannot name, so a
/// cell a host register stands for is written back before one and read again
/// after it. The four runtime work-lifecycle rows reach runtime state but no
/// guest memory, so each is explicitly answered `false`.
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
        | Shape::Refused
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
/// The two halves a divergence question needs, and neither is derivable from
/// the other: the step names a record and only the arena knows which body
/// that record is and which of its steps survived. They are a `&Bodies` and a
/// [`Directed`] and so cannot be handed over the wrong way round, and they
/// stand named because the shape has to travel with the step — the answer is
/// about a *direct* call and nothing else, and a step alone does not say what
/// the walk directed it as.
#[derive(Copy, Clone, Debug)]
struct Entering<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The step and what it is directed as.
    directed: Directed<'a>,
}

/// Answers whether the body one step enters can arrive back after it.
///
/// A call that never comes back cannot hand this record's frame address to
/// anything this record goes on to do, because this record goes on to do
/// nothing: every step below the call is unreachable through it, and the cell
/// a register stands for is written back before the call is entered, so the
/// callee reads what the body last wrote and whatever it does with the
/// address afterwards is written into memory nobody here reads again. So a
/// divergent call is not an escape, and counting it as one is what refused
/// two thirds of every record this walk was asked about.
///
/// Divergence is read off the callee's own steps and **not** off
/// [`Body::answers`], which is the count of registers a return occupies and
/// is `None` wherever the image declared none — a body that returns nothing
/// and a body that never returns answer that field the same way. What tells
/// them apart is whether the body spells a return at all, and
/// [`Opcode::Ret`] is the one row that does:
/// [`::polyasm_format::transfer::onward`] answers `Leaves` for it by name,
/// every other row that leaves reaches a target inside its own body, and a body
/// with no return in it therefore has no road back to its caller.
///
/// Every answer this cannot reach is `true`, which is the reading that
/// escapes: a shape that is not a direct call, a call whose record no body
/// claims, and a body that kept no live step at all are all answered as
/// coming back. Only a body that stands there with steps in it and no return
/// among them is answered as leaving for good.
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
/// Apart from [`traffic`] because that answers `EVERY_REGISTER` wherever it
/// cannot name a shape's operands, and a set that names every register would
/// call every frame address escaped. The shapes it cannot name each read a
/// bounded list, and a frame opening or closing reads the stack pointer
/// without letting it out, which is why those two answer nothing at all.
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
        | Shape::Refused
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

/// Answers the integer registers one step can hand an address through.
///
/// [`escapes_through`] answers what a step *reads*, which is the question a
/// value leaking into arithmetic asks. This one asks something else: which
/// registers a body entered from here can still see. The two part company at
/// every call, because `Call1` through `Call4` are a call *and* the moves
/// before it — the registers they name are the **sources** of those moves,
/// and what the entered body reads are the destinations, which the
/// convention fixes at the first
/// [`::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS`] of the file.
/// A plain `Call` names no register and moves nothing, which is what a caller
/// that already placed its arguments in those same registers writes. So the
/// answer at a call is that window together with whatever the step names
/// beside it, and it is never the whole file.
///
/// [`INTEGER_ARGUMENT_REGISTERS`] is the bytecode specification's own number
/// and not this crate's reading of one: a caller and a callee compiled by
/// different engines place the same argument in the same register, so a body
/// this walk never sees still reads its arguments there. An argument past the
/// window arrives as an address in the last register of it, which is inside
/// the window and answered by it.
///
/// What this takes out is the stack pointer. It carries `Known::Stack(0)`
/// from the frame opening to the end of the body, so an answer that counted
/// every register holding a frame address counted the stack pointer at every
/// call in every record that opens a frame. An entered body moves the stack
/// pointer down before it touches anything and its own frame stands below
/// where this one ends, so the address it is handed there reaches nothing
/// this record owns.
///
/// [`Shape::Atomic`] and [`Shape::Fence`] enter no body and hand nothing to
/// anybody, but neither is placed as an access and both reach memory this
/// walk has no model of, so every register they could form an address out of
/// is answered as one they may reach. Every shape that stays inside the body
/// hands nothing over at all, and the escape a value makes through one of
/// those is [`escapes_through`]'s answer and not this one's.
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
        | Shape::Refused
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

/// Answers the integer registers one step writes, where the walk can name
/// them.
///
/// A shape [`foreign`] answers for is left out: what it writes is the
/// callee's answer, and no promoted access is reachable from one, so nothing
/// a promotion rests on can read what it left.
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
        | Shape::Refused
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

/// Answers which positions one step can reach.
///
/// The successors are the walk's own, not the guest's: a transfer names a
/// step index and this answers the position that index was planned at, so a
/// reachability question is asked in the same numbering everything else here
/// uses.
///
/// Every shape is named and there is no `_` arm, for the reason [`traffic`]
/// has none and a sharper one: a catch-all here says "reaches the next step
/// and nowhere else", which is the one answer a shape that *transfers* must
/// not be given. A transferring shape added tomorrow would take that answer
/// silently, and every set built on top of it — reachability, liveness, the
/// registers a machine is told it may use — would be built on a graph missing
/// an edge.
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
        Shape::Refused | Shape::Return | Shape::Trap => {}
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
/// A position no edge reaches is answered as reached by one. Zero edges means
/// the position is unreachable, and code nothing reaches is emitted whatever
/// is said about it; answering it as joined would cost a write-back in a body
/// that never runs.
///
/// Every transfer this backend plans names a step of the same record, so the
/// count is exact rather than a lower bound. A shape whose target this walk
/// could not resolve contributes no edge, which would make a landing look
/// less joined than it is, so an unresolved target is refused rather than
/// dropped: [`successors`] answers `Shape::Jump` and `Shape::Branch` with no
/// target only where the plan holds no such step, and that is a body this
/// backend already refuses to emit.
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
    let mut counted = Vec::new();
    counted.resize(plan.len(), 0_u32);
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
/// long as it walked every instruction that could have written the register.
/// At a landing it did not, so the whole set is dropped there, and a machine
/// that walked no landing yet has counted nothing.
///
/// This answers what the edges agree on, so the drop takes only what they
/// disagree about. On `polyasm-bench-guest` that is worth **exactly zero
/// bytes**: the image emitted with this answer read is byte-identical to the
/// one emitted without it, across 5,582 records. The guest's 35,784 truncations
/// whose operand and answer are one host register are redundant because of the
/// arithmetic *above* them, not because of anything on the other side of a
/// landing, and the machine reads that off its own operand size. The zero is
/// kept and not deleted because it is the measurement: it says the run
/// boundary is not what this guest's truncations are waiting on.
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
/// set outright, because whoever the file is handed to may write any of it and
/// this walk has no plan of what they do.
///
/// A width this walk cannot spell one bit per register for answers the empty
/// set everywhere, which leaves the machine exactly where it was.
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
/// question is asked three times. `blocked` is the position a path may not
/// pass through, which is what turns reachability into the domination
/// question a promotion rests on: a definition dominates every use exactly
/// when no use is reachable from the record's first position without passing
/// it.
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
    /// A [`Register`] and not a number: a slot naming no register decoded as
    /// zero, and an access reached through nothing was answered as an access
    /// through `R0`.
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
/// **`known` is a file and not a register set.** It is indexed by integer
/// register, and the slot reading below asks
/// [`::polyasm_format::bank::banks`] which file each slot names before it
/// indexes — exactly as [`integer_bit`] does, and for the reason that reading
/// was the one that survived: a slot naming a vector register, a float
/// register, or no register at all decodes as a small number that is a
/// perfectly good index into this array. Without the question, a float move's
/// second slot answered whatever the *integer* register of that number was
/// holding, and a one-register row answered integer register zero's value for
/// a slot it never named.
///
/// **Every shape is named and there is no catch-all**, which is
/// [`traffic`]'s rule and was not this one's. The two answer the same
/// question from two sides — what a step reads and writes, and what it leaves
/// behind — and only one of them was arranged so that a shape joining the
/// enum is a compile error. `Shape::ReturnAddress` is the proof it mattered: a
/// catch-all here would have taken it silently and answered `Known::Nothing`,
/// which is the right answer, and nobody would have been asked. The next
/// shape's right answer will not be the one nothing chose.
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
        | Shape::Refused => Known::Nothing,
    }
}

/// Answers what every register holds at every point a record can reach.
///
/// A single sweep down the plan would answer it only where a register is
/// written once, because a second write it has not read yet would make the
/// first answer a lie further down. The guest writes the address of its own
/// local into whichever register was free, over and over, so that restriction
/// throws away almost every address there is.
///
/// A fixed point asks instead. Each position carries the answer every path
/// into it agrees on: an unreached position takes the first answer that
/// arrives, and a reached one keeps a register's value where the arriving
/// path agrees and forgets it where it does not. Forgetting is the only
/// direction a value moves after the first arrival, so a register changes at
/// most once per position and the worklist empties.
///
/// `visited` answers which positions a path reaches at all. A position no
/// path reaches executes never, and reading an access off one would promote
/// on the strength of a step nothing runs.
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
/// once. It bounds how many host registers a record can usefully hold guest
/// ones in: a slot standing for a register the record never names holds
/// nothing, and a machine that buys its widest slots with a save at the head
/// of a record and a restore at each of its exits pays for those slots
/// whether or not anything fills them.
///
/// A step that surrenders the file is left out, exactly as [`residents`]
/// leaves it out and for the same reason: the set it is answered with is
/// every register, which is a statement about what a caller may read and not
/// about what this record names. Leaving it out can only make the answer
/// smaller, and a smaller answer buys a narrower bank, which is the bank
/// every record had before there was a wider one to buy.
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
/// A census and not a decision: nothing here is read back by anything the
/// walk emits, and the whole of it stands behind the `tracing` feature, which
/// no measured build carries.
///
/// What it names is the denominator every later claim about this record has
/// to be held against — how many positions were planned, how many of them
/// were handed a permission and at which standing, how many were handed none,
/// what the record offered a machine to keep resident, and whether one cell
/// of its frame may be held. A count without its denominator has caught this
/// seat out more than twenty times, and the record's own name travels with it
/// so a reader names the body the way the guest names it.
#[cfg(feature = "tracing")]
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
    ::tracing::debug!(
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
/// # Why the line is drawn under thirty-two and not under sixty-four
///
/// A cell of the file is eight bytes and a host register is eight bytes, and
/// the two disagree about what a *partial* write leaves above it. A cell
/// written at four bytes keeps whatever the earlier write put in the four
/// above; a host register written at four bytes has them cleared. That
/// difference is not a fault here, because
/// [`::polyasm_format::width::Width::Low`] states that a low row's answer is
/// **filled from a zero above bit thirty-one** — the guest's own meaning of a
/// thirty-two bit write is that the half above becomes zero, which is exactly
/// what the register does. A machine spelling such a row against a seated
/// register is spelling the guest's meaning, not losing it.
///
/// Below thirty-two the two part company for real. A row that defines eight
/// or sixteen bits leaves the rest of the cell holding what was there, and no
/// register can hold that, so a cell any row writes at those widths is a cell
/// no register may stand for. This is the whole of the disqualification, and
/// the seven cells this used to close over — `0x10`, `0x18`, `0x20`, `0x28`,
/// `0x30`, `0x38` and `0xe8`, together a third of the two hot bodies'
/// instructions — are written at thirty-two and open.
///
/// [`::polyasm_format::width::seated`] states how many bits a row defines,
/// folding an extension row, a narrow load, a narrow constant and a low row
/// of the scalar table into one answer, and the width it carries is compared
/// against the low half's own. No count of bits is written here.
/// # What this asked and could not answer
///
/// It stood in front of the seat filter and no longer does, because the
/// question it asks is not the question a seat needs answered.
/// [`::polyasm_format::width::seated`] says how a row **seats the value** it
/// leaves in a register — the fill it lays above the bits it read — and every
/// [`::polyasm_format::width::Extension`] it can answer carries a fill, zero
/// or sign, because `Extension::narrower` is the only constructor and it
/// takes the signedness as a parameter. There is no reading of that type
/// meaning *"the bits above hold what was there"*, which is the only thing
/// that ever disqualified a seat.
///
/// `Dlmalloc::malloc` is where the difference is worth counting. Its
/// `narrowed` was `56` — R3, R4 and R5 — and the four steps behind it are
/// `328804`, `328808`, `328812` and `329376`, every one of them
/// `XLoad8U32O32`: a byte read from memory, zero filled into a thirty-two bit
/// answer, which on this host is `movzbl` and clears every bit above the byte
/// including the half above thirty-two. Not one eight or sixteen bit write
/// into R4 or R5 stands anywhere in that body. R4 is touched 762 times and R5
/// 680, the second and third hottest registers the record has, and they were
/// held out of the seats by a row that defines them completely.
///
/// It stays, and it stays a census: the mask it builds is carried to the
/// trace beside the steps that built it, so the day a row does write a strict
/// sub-register the number says so before anything reads it as a permission.
#[cfg(feature = "tracing")]
fn writes_narrowly(opcode: Opcode) -> bool {
    ::polyasm_format::width::seated(opcode)
        .is_some_and(|carried| carried.bits() < Width::Low.bits())
}

/// Answers whether any row one directed step issues writes narrowly.
///
/// The step's own opcode is not always the row the machine is handed. Four
/// shapes carry a *different* row in the shape itself — the narrow form an
/// accumulate is spelled as, the widened form a materialised constant is
/// spelled as, and the two halves a fused multiply-add becomes — and the
/// carried row is the one emitted. Asking the step's opcode alone therefore
/// answers about a row nobody writes: an accumulate spelled wide in the
/// guest and issued as its thirty-two bit narrow form reads whole here and
/// clears the half above the cell there. Every row the shape can issue is
/// asked, and one narrow row among them is enough.
#[cfg(feature = "tracing")]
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
        | Shape::Refused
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
/// The two rows that take the frame and give it back, and they are the whole
/// of the exception a residence makes. Every other write of a cell stands
/// somewhere a road can arrive at, so a seat has to be dropped at it and read
/// back after it. These two do not: the opening is the first thing the record
/// does and the ending the last, so a write at either lies outside every
/// landing and every call the body carries between them. A machine that reads
/// its seats where the record opens and writes them back where it ends spells
/// both of these against the register it already holds, and no road through
/// the body can see a stale copy — there is no road before the first row or
/// after the last one.
///
/// It is not a nicety. `Dlmalloc::free` writes cell `0xf0` exactly twice and
/// both writes are these two rows, so counting them made the one cell that
/// body reads two hundred and thirty-four times look like a cell that
/// changes, and the body took no seat at all.
const fn opens_or_ends_the_record(shape: &Shape) -> bool {
    matches!(shape, Shape::FrameOpen(_) | Shape::FrameClose(_))
}

/// Answers the register one step forms the address of its access from.
///
/// Nothing for every step that is not an access, and nothing for an access
/// whose address is a constant: [`passes::access`] directs an offset access
/// and a zero-based one as the same shape, so the family has to be asked
/// rather than read off the shape, and a zero-based access has no register
/// for anything here to be a statement about.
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
/// The registry's own reading and no list of opcodes: a row that carries an
/// access reading memory is a load whatever it is spelled, and a row that
/// carries none is not one however much its name looks like one.
#[inline]
fn reads_memory(opcode: Opcode) -> bool {
    ::polyasm_format::access::access(opcode)
        .is_some_and(|access| matches!(access.direction, Direction::Read))
}

/// Answers the guest registers a machine may keep in host ones for the whole
/// of this record.
///
/// The write-back a landing costs is the largest single thing in what this
/// crate emits, and it is there for one reason: a host register standing for
/// a guest one stands for it at a *point*, so an edge arriving from
/// somewhere else finds the host register holding whatever its own path left.
/// A landing therefore writes the file and empties the cache, and the loop
/// behind it reads every value it carries back out of memory once a turn.
///
/// A register held for the whole record has no such point. The assignment is
/// the record's, so every edge into every landing agrees about it by
/// construction, and that is the fixpoint: not one computed over the edges,
/// but one made true by refusing to let the placement vary. What it costs is
/// a load where the record begins and a write-back wherever the file is
/// handed to somebody else, which is a call, a host operation, a return and a
/// trap, and the machine already stands at every one of those.
///
/// So the only question left is *which* registers pay for that, and the
/// answer is the ones a record touches most. A count over the plan answers
/// it: [`traffic`] names the integer registers each step reads and writes,
/// and the steps it cannot name are left out of the count rather than
/// answered as every register, because a step that surrenders the file is one
/// of the points a resident register is written back at and never a reason to
/// hold one.
///
/// Two things disqualify a record outright. One with no landing carries
/// nothing around a loop, so residency would buy a write-back it never had.
/// And an entry is what residency is *paid* for: every one of them writes the
/// whole bank back and reads it again, which is two instructions per resident
/// register per entry, so a register has to be touched more than four times
/// an entry before holding it is cheaper than not. Measuring the weaker
/// answer, twice an entry, put 25,615 more file reads into the emitted image
/// than it took out, against 40,831 fewer writes, and grew it by 191,666
/// bytes: the reads a bank owes at an entry are the whole cost and the count
/// has to clear them.
///
/// # A register written narrowly is never offered
///
/// A cell of the file is one machine word and a register is one machine
/// register, and the two disagree about exactly one thing: a write of fewer
/// than sixty-four bits leaves the bits above it holding whatever an earlier
/// write put in the cell, while the same write into a host register clears
/// them. So a machine that holds the register authoritative cannot spell a
/// narrow write of a seated cell at all, and a machine that holds the *cell*
/// authoritative and the register a copy can — but then every read still
/// spells the cell and the residence buys nothing. Offering such a register
/// is therefore offering a machine a choice between refusing the bake and
/// paying for a copy it cannot use, and this crate is where that offer is
/// withdrawn.
///
/// Which rows those are is [`::polyasm_format::width::seated`]'s answer and
/// no reading of an opcode's name here. That call is the format's one
/// statement of the four it used to spell separately — an extension row, a
/// narrow load, a low row of the scalar table and a narrow constant — and it
/// answers `Some` for every row that leaves fewer than sixty-four defined
/// bits in an integer register and `None` for every row that defines the
/// whole of one. A judgement written here instead would be a fifth spelling
/// of a notion the registry already carries, and it would be the spelling
/// that goes stale.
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
    #[cfg(feature = "tracing")]
    let mut narrowed = 0_u32;
    let mut written = 0_u32;
    #[cfg(feature = "tracing")]
    let mut framed = 0_u32;
    let mut broken: Option<usize> = None;
    let mut counts = Vec::new();
    let mut changes = Vec::new();
    let mut opening: Vec<Option<usize>> = Vec::new();
    let mut latest: Vec<Option<Written>> = Vec::new();
    #[cfg(feature = "tracing")]
    let mut word = 0_usize;
    #[cfg(feature = "tracing")]
    let mut standing = 0_usize;
    #[cfg(feature = "tracing")]
    let mut plainly = 0_usize;
    #[cfg(feature = "tracing")]
    let mut chased = 0_usize;
    #[cfg(feature = "tracing")]
    let mut adjacent = 0_usize;
    #[cfg(feature = "tracing")]
    let mut writers: Vec<(u32, Opcode)> = Vec::new();
    #[cfg(feature = "tracing")]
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
        #[cfg(feature = "tracing")]
        if self::writes_narrowly(step.opcode) {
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
        #[cfg(feature = "tracing")]
        {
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
        #[cfg(feature = "tracing")]
        if self::issues_a_narrow_write(&Directed { shape, step }) {
            narrowed |= moved.writes;
            narrowers.push((*index, step.opcode, moved.writes));
        }
        #[cfg(feature = "tracing")]
        if moved.writes
            & (1_u32
                << u32::from(
                    ::polyasm_format::executable::STACK_POINTER.number(),
                ))
            != 0
        {
            writers.push((*index, step.opcode));
        }
        if self::opens_or_ends_the_record(shape) {
            #[cfg(feature = "tracing")]
            {
                framed |= moved.writes;
            }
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
            }) {
                carried_counts[register] += 1;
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
    #[cfg(feature = "tracing")]
    ::tracing::debug!(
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
    floating.sort_unstable_by(|left, right| right.touches.cmp(&left.touches));
    Ok((seats, floating))
}

/// Answers the one cell of this record's frame a host register may stand for.
///
/// The whole of the reasoning is here rather than in the machine, because a
/// machine emits one step at a time and cannot rewind: whether a cell may be
/// held is a fact about the record as a whole, and it has to be settled
/// before the first instruction of the body is written.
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
/// Which points those are is what `at_cell` carries out, because the point
/// and not the register is what the machine has to recognise: the same
/// register addresses the cell here and something else three steps down.
///
/// Nothing derived from the stack pointer may leave. A frame address that
/// reaches a store's value or any arithmetic beyond the addition that formed
/// it is an address somebody else may hold, and a cell somebody else may
/// reach is a cell a register cannot stand for. Where nothing leaves, the
/// frame this record opened is younger than every pointer that arrived in it,
/// so no access this walk cannot name can reach it.
///
/// A call counts the frame addresses the body it enters can still see, which
/// is [`hands_an_address`]'s answer and not the whole file. Counting every
/// register that held one was right without reading a convention and cost
/// the stack pointer at every call: it carries `Known::Stack(0)` from the
/// frame opening onward, so every record that opened a frame and called
/// anything at all answered that its frame had escaped. What replaces it
/// reads one number the bytecode specification states —
/// [`::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS`], which a
/// caller and a callee compiled by different engines both have to place
/// arguments by — so a call that spells no register at all still answers the
/// window those arguments stand in, and the registers a step names beside it
/// are added rather than substituted.
///
/// What is *not* asked is whether a promoted access is reachable from a call.
/// The machine writes the cell back before entering one and reads it again
/// after, so a callee that reads the cell reads what the body last wrote and
/// one that writes it is seen; the value crosses a call already. What a call
/// can still do is keep the address, and that is the escape above, not a
/// reachability question. A frame *close* is a different matter and stays: it
/// gives the window back to the guest stack, so a cell reached after one is a
/// cell the record no longer owns.
///
/// What a frame preserves is *not* asked here. A frame that saves registers
/// writes them into a window of its own storage, and where that window sits
/// is the machine's layout and nothing a walk can compute: this one knows the
/// frame's width and the cell's place in it, and neither says which end the
/// preserved bank grows from. So the width and the saved set travel down in
/// [`Promoted`] and the machine answers, which is the same division
/// `at_cell` already draws between what the walk proves and what the machine
/// recognises.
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
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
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
    #[cfg(feature = "tracing")]
    let mut called = 0_usize;
    #[cfg(feature = "tracing")]
    let mut computed = 0_usize;
    #[cfg(feature = "tracing")]
    let mut hosted = 0_usize;
    #[cfg(feature = "tracing")]
    let mut epipe_hosted = 0_usize;
    #[cfg(feature = "tracing")]
    let mut indivisible = 0_usize;
    #[cfg(feature = "tracing")]
    let mut fenced = 0_usize;
    #[cfg(feature = "tracing")]
    let mut valued = 0_usize;
    #[cfg(feature = "tracing")]
    let mut kept = 0_usize;
    #[cfg(feature = "tracing")]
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
                #[cfg(feature = "tracing")]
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
                #[cfg(feature = "tracing")]
                {
                    valued += 1;
                }
            }
        }
    }
    if escaped && alien {
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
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
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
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
            #[cfg(feature = "tracing")]
            ::tracing::debug!(
                offset = access.offset,
                bytes = access.bytes,
                "no cell promoted: an overlapping access reads the cell \
                 another way",
            );
            return Ok(None);
        }
        if access.signed && !access.writes && access.bytes != 8 {
            #[cfg(feature = "tracing")]
            ::tracing::debug!(
                bytes = access.bytes,
                "no cell promoted: the cell is read back signed and narrow",
            );
            return Ok(None);
        }
        let Some(_within) = u32::try_from(access.base.number())
            .ok()
            .filter(|register| register.to_usize() < width)
        else {
            return Ok(None);
        };
        bases = bases.with(access.base);
        touches += 1;
        if access.writes {
            writes += 1;
        }
        positions.push(access.position);
    }
    if touches < 2 || writes == 0 {
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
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
                #[cfg(feature = "tracing")]
                ::tracing::debug!(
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
    /// refusing.
    #[inline]
    fn upper_bound(
        &self,
        _bounding: ::polytime_core::machine::Bounding<'_, P>,
    ) -> usize {
        0
    }
}

#[cfg(test)]
#[path = "walk/packet.rs"]
mod packet_tests;

#[cfg(test)]
#[path = "walk/bswap.rs"]
mod bswap_tests;

#[cfg(test)]
mod demand_tests {
    use ::polyasm_format::{
        bank::IntegerFile,
        ir::{Record, Site as Place},
        operands::{OpCode, carried},
        plugin::Role,
        register::{Banked, Register},
    };

    use ::polytime_core::placement::{
        Decision, Inspected, Journal, Requested,
    };

    use super::*;
    use crate::analysis::Bodies;

    /// A program of one record whose steps are fixed and whose claim is
    /// whatever a test wrote.
    ///
    /// The steps are an add and a return, which ask nothing of any machine,
    /// so every difference an answer below shows is the claim's or the
    /// guard's and never the body's.
    struct Claiming(Attributes);

    impl Program for Claiming {
        fn entry(&self) -> Option<u32> {
            Some(0)
        }

        fn records(&self) -> u32 {
            1
        }

        fn record(&self, ordinal: u32) -> Option<Record> {
            (ordinal == 0).then_some(Record {
                ordinal,
                steps: 2,
                pc: 0,
                code_size: 8,
                answers: Some(0),
            })
        }

        fn record_name(&self, ordinal: u32) -> &str {
            if ordinal == 0 { "claiming" } else { "" }
        }

        fn attributes(&self, record: u32) -> Attributes {
            if record == 0 { self.0 } else { Attributes::NONE }
        }

        fn length(&self, record: u32) -> u32 {
            if record == 0 { 2 } else { 0 }
        }

        fn at(&self, site: Place) -> Option<OpCode<'_>> {
            if site.record != 0 {
                return None;
            }
            let integer = |register| Banked {
                register,
                file: IntegerFile,
            };
            match site.index {
                0 => Some(OpCode::Xadd32(carried::Xadd32 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R1),
                    rhs: integer(Register::R2),
                })),
                1 => Some(OpCode::Ret(carried::Ret {})),
                _ => None,
            }
        }

        fn callee(&self, _site: Place) -> Option<u32> {
            None
        }

        fn counter(&self, site: Place) -> Option<u32> {
            (site.record == 0 && site.index < 2).then_some(site.index)
        }

        fn replace(
            &mut self,
            _site: Place,
            _opcode: &OpCode<'_>,
        ) -> ::polyasm_format::result::Result<()> {
            Err(::polyasm_format::error::Error::module(
                ::polyasm_format::error::ErrorKind::InvalidSection,
            ))
        }

        fn stage(
            &mut self,
            _site: Place,
            _opcode: &OpCode<'_>,
        ) -> ::polyasm_format::result::Result<()> {
            Err(::polyasm_format::error::Error::module(
                ::polyasm_format::error::ErrorKind::InvalidSection,
            ))
        }

        fn commit(&mut self) -> ::polyasm_format::result::Result<()> {
            Ok(())
        }

        fn constants(&self) -> &[u8] {
            &[]
        }
    }

    /// A guard that states one thing about the first record and nothing about
    /// any other.
    ///
    /// It reads no step, which is what makes it a fixture and not a prover:
    /// what these tests are about is where a verdict enters the demands, and
    /// a real walk would put the verdict and the body's own fields in the
    /// same answer.
    struct Stating(Attributes);

    impl Guard for Stating {
        fn name(&self) -> Role {
            Role::Bounds
        }

        fn proven(&self, record: u32) -> Attributes {
            if record == 0 { self.0 } else { Attributes::NONE }
        }
    }

    /// A machine that takes a body only where a walk proved its memory is
    /// fixed before it runs.
    fn lane() -> Capabilities {
        Capabilities {
            demands: Attributes::STATIC_MEMORY,
            ..Capabilities::NATIVE
        }
    }

    /// Answers the demands of the one record, as a backend assembles them.
    fn demanded<G: Guard + ?Sized>(program: &Claiming, plugin: &G) -> Demands {
        let bodies =
            Bodies::from_ir(program).expect("this fixture opens as one body");
        let body = &bodies.bodies()[0];
        demands(&Demanding {
            bodies: &bodies,
            body,
            plugin,
            requested: program.attributes(0),
        })
    }

    /// The image's claim arrives whole and reaches nothing but its own field.
    ///
    /// Every claim the format declares is written into the image in turn and
    /// the record is walked again for each. The claim comes back exactly as
    /// it was written, which is what carrying it means, and the verdict stays
    /// empty every time, which is what zero trust means: the guard here is
    /// `()`, the guard a build with no plugins has, and it read no step and
    /// states nothing.
    ///
    /// The machine is asked as well as the field, because a claim that
    /// reached `proven` would show up as a placement and not only as a value.
    #[test]
    fn the_image_s_claim_arrives_whole_and_proves_nothing() {
        for bits in 0..=Attributes::DECLARED.bits() {
            let claimed = Attributes::from_bits_truncate(bits);
            let answer = demanded(&Claiming(claimed), &());

            assert_eq!(answer.record, Some(0));
            assert_eq!(answer.steps, 2, "the fixture walked another body");
            assert_eq!(
                answer.requested, claimed,
                "the walk lost or invented a bit of the image's claim",
            );
            assert_eq!(
                answer.proven,
                Attributes::NONE,
                "claiming {bits:#010b} proved something to a build whose \
                 guard read no step",
            );
            assert!(
                !answer.met_by(&lane()),
                "claiming {bits:#010b} met a machine that demands a proof",
            );
        }
    }

    /// The guard's verdict is the only road into `proven`.
    ///
    /// The same body twice. The first claims everything and is walked with
    /// the guard a build with no plugins has; the second claims nothing and
    /// is walked with a guard that states what the machine demands. The
    /// machine takes the second and refuses the first, so what carried the
    /// record is the verdict and the claim moved nothing in either
    /// direction.
    #[test]
    fn the_guard_s_verdict_is_the_only_road_into_proven() {
        let loud = demanded(&Claiming(Attributes::DECLARED), &());
        let silent = demanded(
            &Claiming(Attributes::NONE),
            &Stating(Attributes::STATIC_MEMORY),
        );

        assert_eq!(loud.requested, Attributes::DECLARED);
        assert_eq!(loud.proven, Attributes::NONE);
        assert_eq!(silent.requested, Attributes::NONE);
        assert_eq!(silent.proven, Attributes::STATIC_MEMORY);
        assert!(
            !loud.met_by(&lane()),
            "a record that asked for everything and proved nothing met the \
             machine",
        );
        assert!(
            silent.met_by(&lane()),
            "a record that proved what the machine demands was refused, so \
             the refusal above is not the verdict",
        );
    }
    /// A settlement writes one decision per record, and a reader reads it.
    ///
    /// The real `settle`, not a policy asked by hand: the journal is wrapped
    /// around the policy a build would use and handed over as the placement,
    /// which `settle` takes as `&L` and asks once per record. What comes back
    /// is the record, what the image asked for, what the walk established and
    /// where the record went, on one line.
    ///
    /// The set of machines is empty, so the answer is the interpreter, and
    /// the verdict is empty because `demands_of` hands the walk `&()` for a
    /// guard. Both of those are today's operational path stated as a value: a
    /// build that offers machines and assembles no prover places nothing, and
    /// this is where a reader sees that rather than inferring it.
    #[test]
    fn a_settlement_writes_one_decision_per_record_a_reader_can_read() {
        let program = Claiming(Attributes::ACCELERATOR);
        let journal = Journal::new();
        let inspected = Inspected::over(Requested, &journal);
        let mut into = [Placed::Machine(0)];

        crate::settle(crate::Settled {
            shape: &crate::analysis::ShapeOptions::default(),
            program: &program,
            machines: &(),
            placement: &inspected,
            into: &mut into,
        })
        .expect("one record settles against a set of no machines");

        assert_eq!(into, [Placed::Interpreted]);
        assert_eq!(journal.missed(), 0);
        assert_eq!(
            journal.read(),
            Some(::alloc::vec![Decision {
                record: Some(0),
                requested: Attributes::ACCELERATOR,
                proven: Attributes::NONE,
                placed: Placed::Interpreted,
            }]),
            "the settlement did not write the decision it took",
        );

        let decision = journal
            .about(0)
            .expect("the journal was written for the settled record");

        assert!(!decision.honoured());
        assert_eq!(
            ::alloc::format!("{decision}"),
            "record 0 requested ACCELERATOR proven none placed none",
        );
    }
}
