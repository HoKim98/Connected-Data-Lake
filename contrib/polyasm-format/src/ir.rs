//! The one interface every stage after a frontend is written against.
//!
//! `.poly -> Frontend -> Plugins -> Backend -> Machine -> emit`. Only the
//! first arrow knows a concrete type. A frontend brings whatever
//! representation suits the language it reads -- Rust, C, C++ or PolyASM --
//! and the only thing asked of that representation is that it implements
//! [`Program`]. Everything downstream reads this trait and never a struct,
//! which is what makes every frontend and machine pairing compile: a
//! `.poly` frontend against a wasm machine, a Rust frontend against an eBPF
//! machine, and the ones not written yet.
//!
//! It lives here because the shape of a PolyASM program is part of the PolyASM
//! specification, and the specification is defined in this crate and nowhere
//! else.
//!
//! # What each stage needs, and the method that serves it
//!
//! * A **plugin** walks records and steps and rewrites them, and may not
//!   allocate. [`Program::step`] answers a `Copy` value and
//!   [`Program::replace_step`] takes one back, so a rewrite is a read, an edit
//!   of a value on the stack, and a write. Nothing is handed out by reference
//!   and nothing is collected into a buffer.
//! * A **backend** walks the whole program to lower it. [`Program::records`],
//!   [`Program::record`] and [`Program::steps`] are the walk, and
//!   [`Program::entry`] is where a run begins.
//! * A **machine** answers the assembly for one instruction. [`Program::step`]
//!   alone is enough: a [`Step`] carries its opcode, its registers, both
//!   immediates and its transfer target, so nothing has to be reconstructed
//!   around it to spell it.
//! * A **frontend** builds one cheaply from its own representation. Every
//!   method is an indexed accessor over whatever the implementor already holds;
//!   none of them dictates a layout, an ordering in memory, or an owner.
//!
//! # Why a value and not a `&mut Step`
//!
//! Handing out `&mut Step` would be the shorter spelling and it is the wrong
//! one. A reference to the specification's own struct can only be answered by
//! an implementor that stores exactly that struct, which would make the trait
//! a claim about memory layout and would forbid the one thing it exists to
//! allow -- a frontend keeping its own representation. Read-out and write-back
//! over a `Copy` value costs the same (a [`Step`] is a handful of machine
//! words, no heap, no drop) and can be served by an implementor that stores
//! its instructions packed, columnar, or still encoded.
//!
//! # Why [`Program::encoded`] exists
//!
//! The identity path is the test of whether this trait carries the right
//! information: a PolyASM frontend reading `.poly` and a PolyASM machine
//! writing `.poly` sit at the two ends of one pipeline, and if the trait
//! forced that pair to destructure every instruction and rebuild it, the
//! trait would be losing something it was handed. [`Program::encoded`]
//! answers the canonical container bytes when the implementor still has them,
//! so the identity pairing is a copy rather than a decode-and-re-encode, and
//! any machine that can consume `.poly` directly may take that road. An
//! implementor that has no bytes -- a frontend that built its IR from an AST,
//! or any IR a plugin has since rewritten -- answers `None`, and the machine
//! spells it step by step. The method is the whole of the escape hatch, and it
//! is an `Option` rather than a `Result` because having no bytes is an
//! ordinary state and not a failure.

pub use crate::consts::STEP_REGISTERS;
use crate::{
    error::{Error, ErrorKind},
    executable::Opcode,
    result::Result,
};

/// What one record claims of itself, as a set of bits.
///
/// One bit per `Always<T>` condition a frontend may have proved on the source
/// it read, carried into the image so the condition survives compilation. It
/// is a `u32` newtype rather than an enum because a record satisfies several
/// conditions at once and a set is what a reader has to be able to intersect.
///
/// **Nothing here is trusted.** The bits were written by whoever produced the
/// image, and once the image is a file they are bytes anyone may forge, so
/// this value is an *offload request* and never a proof. What decides whether
/// a record really satisfies a condition is a walk over the record's own
/// steps, and where the walk disagrees with the request the request loses.
/// The empty set is what a frontend that proved nothing answers, which is why
/// "not proved" and "cannot" have one spelling here: a reader that treats the
/// empty set as a refusal is right in both cases.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Attributes(u32);

impl Attributes {
    /// Every loop in the record is claimed to have a bound a walk can find.
    ///
    /// The counterpart of a machine that will not take a body whose run it
    /// cannot show ends -- kernel eBPF is that machine. It is a claim about
    /// the shape of the control flow rather than about one step, which is why
    /// no opcode implies it and why only something that has seen the whole
    /// record can answer it.
    pub const BOUNDED_LOOPS: Self = Self(1 << 0);
    /// The record is claimed to be spellable in the eBPF instruction set.
    pub const EBPF: Self = Self(1 << 1);
    /// The record is claimed to be safe to run in Linux kernel space.
    pub const LINUX_SAFE: Self = Self(1 << 2);
    /// The record claims nothing.
    ///
    /// What a frontend that proved nothing answers, and what a reader gets
    /// where an image carries no claims at all. Placing on it is placing on
    /// no claim, so a machine that requires any condition declines.
    pub const NONE: Self = Self(0);
    /// The record's timing is claimed to be fixed at compile time.
    pub const STATIC_CLOCK: Self = Self(1 << 3);
    /// The record is claimed to address only memory fixed before it runs.
    pub const STATIC_MEMORY: Self = Self(1 << 4);
    /// The record is claimed to address only memory below a fixed bound.
    pub const STATIC_MEMORY_UPPER: Self = Self(1 << 5);
    /// Every branch in the record is claimed to be taken alike by every lane.
    ///
    /// What a wide machine reads before it puts a body on lanes that step
    /// together, since a branch the lanes disagree on costs both sides.
    pub const UNIFORM_BRANCH: Self = Self(1 << 6);

    /// Reads a set out of the bits an image carried.
    ///
    /// Total rather than checked: a bit this build does not name is a claim
    /// from a newer producer, and dropping it would turn an unknown claim into
    /// a different one. It is kept and never read, which is safe precisely
    /// because a claim is not a proof.
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Answers the bits this set is, for an image to carry.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every bit of `other` is in this set.
    ///
    /// The one question a reader asks. `Self::NONE` is contained in every
    /// set, so a machine that requires nothing takes everything.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The set holding only what both hold.
    ///
    /// This is how a claim and a verdict are reconciled: intersecting them
    /// keeps exactly the conditions that were both asked for and proved, so
    /// the request can only ever narrow what the proof already allows.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether this set claims nothing at all.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The set holding what either holds.
    ///
    /// Union rather than intersection is right for joining two verdicts,
    /// because a condition one walk proved stays proved when a second walk
    /// that does not look for it runs beside it.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The set holding what this one holds and `other` does not.
    #[inline]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// One decoded PolyASM instruction, in the form every stage reads and a
/// plugin rewrites.
///
/// `Copy` and heap-free by construction, because it crosses the trait
/// boundary by value in both directions and a stage that may not allocate has
/// to be able to hold one on its stack.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// The named instruction this step performs.
    pub opcode: Opcode,

    /// The registers this step's operand schema named, in schema order.
    ///
    /// Fixed at [`STEP_REGISTERS`] because that is the widest register schema
    /// the registry carries. A schema naming fewer leaves the rest zero,
    /// which is a register a spelling may name and never a register this step
    /// reads -- the opcode's schema, not this array's length, says how many
    /// are live.
    pub registers: [u8; STEP_REGISTERS],

    /// The signed immediate this step's operand schema named.
    ///
    /// Widened to `i64` for every schema, so a displacement, a small signed
    /// operand and a full-width constant have one spelling rather than three
    /// a reader would have to match on.
    pub immediate: i64,

    /// The unsigned immediate this step's operand schema named.
    ///
    /// Separate from [`Step::immediate`] because several schemas carry both
    /// at once -- a register, a signed displacement and an unsigned width or
    /// count -- and folding them would make those schemas unspellable.
    pub auxiliary: u32,

    /// The index of the step this transfer names, absent where this step
    /// names no transfer.
    ///
    /// An index into the record rather than a byte address, so a plugin that
    /// rewrites the steps around a branch does not have to re-derive what the
    /// branch reaches. An `Option` rather than a reserved index because this
    /// value is never encoded -- the wire spells a transfer as a signed
    /// displacement in the immediate -- so nothing on disk needs the absent
    /// case to occupy four bytes, and a pass that adds one to a target must
    /// not be able to turn "no transfer" into step zero.
    pub target: Option<u32>,

    /// The program counter the guest's own image gave this step.
    ///
    /// Carried so a refusal can name a site the guest can be shown. It is not
    /// an identity and not an index: a plugin that drops the steps around this
    /// one does not move it.
    pub pc: u32,
}

impl Step {
    /// Answers whether this step names a transfer at all.
    #[inline]
    pub const fn transfers(&self) -> bool {
        self.target.is_some()
    }
}

/// What one record is, apart from the steps in it.
///
/// Answered by value for the same reason a [`Step`] is: it says what a record
/// is without saying how the implementor stores one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record number the image gave this body.
    pub ordinal: u32,

    /// How many steps this record carries.
    pub steps: u32,

    /// The program counter the linked image gave this record's first step.
    pub pc: u32,

    /// How far one fetch of the whole record advances the program counter.
    ///
    /// A machine that lays records out itself needs this before it emits the
    /// first of them, which is why it is part of the record rather than
    /// something summed from the steps.
    pub code_size: u32,
}

/// One PolyASM program, in whatever shape the stage that made it holds it.
///
/// Dyn-compatible throughout: no generic method, no associated type, no
/// associated const, no `Self: Sized`. A stage holds one `&dyn Program` for
/// a whole program, so an implementation a frontend chose collapses to a
/// single object at every boundary below it.
pub trait Program {
    /// Answers the record a run of this program begins at, or `None` where
    /// this program names no entry.
    ///
    /// An `Option` because a program without an entry is an ordinary state --
    /// a library of records nothing runs, an image still being built -- and
    /// not a failure. It used to be a reserved ordinal, which meant every
    /// caller that forgot the comparison would go on to look up record four
    /// thousand million.
    fn entry(&self) -> Option<u32>;

    /// Answers how many records this program carries.
    fn records(&self) -> u32;

    /// Answers what one record is, or `None` where the ordinal names none.
    fn record(&self, ordinal: u32) -> Option<Record>;

    /// Answers the name the image gave one record.
    ///
    /// Borrowed rather than owned, so naming a record costs nothing. An
    /// implementor that kept no names answers the empty string, which is a
    /// name no image gives.
    fn record_name(&self, ordinal: u32) -> &str;

    /// Answers what one record claims of itself.
    ///
    /// The claims the frontend that produced this program wrote down, and
    /// nothing more. They are an offload *request*: whoever holds the image
    /// wrote them and whoever holds the file can change them, so a stage that
    /// decides where a record runs may use this to narrow which machines are
    /// worth considering and may never use it as evidence that the record
    /// satisfies anything.
    ///
    /// The default answers [`Attributes::NONE`], which is the whole reason a
    /// frontend that proves nothing still works: not proved and cannot are one
    /// answer, and the record stays where it was.
    #[inline]
    fn attributes(&self, _record: u32) -> Attributes {
        Attributes::NONE
    }

    /// Answers how many steps one record carries.
    ///
    /// The same figure as [`Record::steps`], asked without the rest of the
    /// record, because a walk asks it once per record and per step.
    fn steps(&self, record: u32) -> u32;

    /// Answers one step by its index in one record.
    ///
    /// This is the whole of what a machine needs to spell one instruction,
    /// and half of what a plugin needs to rewrite one.
    fn step(&self, record: u32, index: u32) -> Option<Step>;

    /// Answers the record one call step enters, by ordinal.
    ///
    /// A call is the one transfer whose destination is not in the record that
    /// makes it, and [`Step::target`] cannot carry it: a target is an index
    /// **within** the record, which is what lets [`Program::commit`] repair
    /// every target it holds when steps move. Narrowing a program-wide
    /// destination into that field would either name a step of some other
    /// body -- which `commit` would then repair as though it were local -- or
    /// be dropped. It is dropped, so the callee has to be asked for
    /// separately.
    ///
    /// Not the immediate either. Several opcodes already give that field
    /// different meanings, and a repair that rewrote one of them would
    /// silently corrupt a callee sharing the same storage. A separate
    /// accessor cannot be reached by any of that.
    ///
    /// `None` where the step is not a call. An implementor that carries calls
    /// answers every one of them: a machine has no other way to learn what a
    /// call enters, so an implementor that answered `None` for a real call
    /// would produce code whose calls reach nothing.
    fn callee(&self, record: u32, index: u32) -> Option<u32>;

    /// Writes one step back over the one at that index.
    ///
    /// The other half of a rewrite, and the only method that changes the
    /// program. It replaces rather than inserts or removes: a step count that
    /// could change under a walk would make every index a plugin already holds
    /// -- and every [`Step::target`] in the record -- wrong at once. A plugin
    /// that means to delete a step writes [`Opcode::Nop`] over it, which is
    /// the spelling the registry already has for a step that does nothing.
    ///
    /// Answers an error where the index names no step, or where the
    /// implementor cannot hold what it was handed.
    fn replace_step(
        &mut self,
        record: u32,
        index: u32,
        step: Step,
    ) -> Result<()>;

    /// Writes one step's jump-table arms into `arms` and answers how many
    /// were written.
    ///
    /// A table is the one operand a [`Step`] cannot carry by value, because
    /// its length is the program's to decide. The caller owns the buffer and
    /// its length is the bound on the answer, so reading a table allocates
    /// nothing. A step with no table answers zero.
    ///
    /// An arm is an `Option` for the same reason [`Step::target`] is: an arm
    /// that reaches nothing -- a switch slot no case claimed and no default
    /// covers, or one whose destination left the record -- has to be told
    /// apart from an arm that reaches step zero, and a reserved index in a
    /// plain `u32` buffer cannot do that.
    fn table(&self, record: u32, index: u32, arms: &mut [Option<u32>])
    -> usize;

    /// Answers the linked read-only data this program addresses.
    ///
    /// Borrowed, because it is bytes the implementor already holds and no
    /// stage below rewrites them.
    fn constants(&self) -> &[u8];

    /// Stages one step to be inserted before the step at `index`.
    ///
    /// A plugin that only replaces cannot express what fuel and cost are for:
    /// charging a body costs instructions the body did not have. Insertion is
    /// staged rather than applied so that a walk in progress stays valid --
    /// every index the plugin holds, and every [`Step::target`] in the
    /// program, still names what it named when the walk began.
    ///
    /// Nothing moves until [`Program::commit`]. An implementor that cannot
    /// grow -- one backed by a fixed arena rather than a heap -- answers an
    /// error here, at the site that asked, rather than failing later with
    /// half a rewrite applied.
    ///
    /// The caller allocates nothing: the step arrives by value.
    fn stage(&mut self, record: u32, index: u32, step: Step) -> Result<()>;

    /// Applies every staged insertion and repairs the program around them.
    ///
    /// Record lengths, step indices and every [`Step::target`] are the
    /// implementor's to fix, because only the implementor knows how it spells
    /// a target. This is why insertion is a method here rather than surgery a
    /// plugin performs: a plugin that rewrote targets itself would have to
    /// know an encoding the trait exists to hide.
    ///
    /// After this answers, every index a caller held is stale and
    /// [`Program::steps`] must be asked again. Answering `Ok` with nothing
    /// staged is the whole of what a program with no insertions does, and
    /// costs nothing.
    fn commit(&mut self) -> Result<()>;

    /// Answers the canonical `.poly` container bytes, where they still exist.
    ///
    /// `Some` means this program is byte-for-byte what a `.poly` file holds
    /// and a stage that speaks `.poly` may copy it through rather than walk
    /// it. `None` means it was built or rewritten and has no canonical form
    /// until something encodes one. An implementor that answers `Some` is
    /// promising the bytes agree with every other method here; one that has
    /// rewritten a step and not re-encoded must answer `None`.
    #[inline]
    fn encoded(&self) -> Option<&[u8]> {
        None
    }
}

/// The program that carries nothing.
///
/// Every record count is zero and every lookup answers `None`, so a stage
/// under construction has something to stand a pipeline up against without a
/// frontend behind it, and a test can name an empty program without building
/// one.
///
/// The unit type is that program. Naming a separate `EmptyProgram` would
/// invent a name for something the language already spells, and `()` carries
/// the same meaning everywhere else it appears in this pipeline: it is the
/// identity of plugin chaining, the placement that moves nothing, and the
/// machine an interpreter does not have.
impl Program for () {
    #[inline]
    fn entry(&self) -> Option<u32> {
        None
    }

    #[inline]
    fn records(&self) -> u32 {
        0
    }

    #[inline]
    fn record(&self, _ordinal: u32) -> Option<Record> {
        None
    }

    #[inline]
    fn record_name(&self, _ordinal: u32) -> &str {
        ""
    }

    #[inline]
    fn steps(&self, _record: u32) -> u32 {
        0
    }

    #[inline]
    fn step(&self, _record: u32, _index: u32) -> Option<Step> {
        None
    }

    #[inline]
    fn callee(&self, _record: u32, _index: u32) -> Option<u32> {
        None
    }

    #[inline]
    fn replace_step(
        &mut self,
        _record: u32,
        _index: u32,
        _step: Step,
    ) -> Result<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    #[inline]
    fn stage(&mut self, _record: u32, _index: u32, _step: Step) -> Result<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    #[inline]
    fn commit(&mut self) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn table(
        &self,
        _record: u32,
        _index: u32,
        _arms: &mut [Option<u32>],
    ) -> usize {
        0
    }

    #[inline]
    fn constants(&self) -> &[u8] {
        &[]
    }
}
