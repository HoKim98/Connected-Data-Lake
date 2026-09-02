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
//!   [`Program::replace_step`] takes one back, so a rewrite is a read, an
//!   edit of a value on the stack, and a write. Nothing is handed out by
//!   reference and nothing is collected into a buffer.
//! * A **backend** walks the whole program to lower it.
//!   [`Program::records`], [`Program::record`] and [`Program::steps`]
//!   are the walk, and [`Program::entry`] is where a run begins.
//! * A **machine** answers the assembly for one instruction.
//!   [`Program::step`] alone is enough: a [`Step`] carries its opcode, its
//!   registers, both immediates and its transfer target, so nothing has to be
//!   reconstructed around it to spell it.
//! * A **frontend** builds one cheaply from its own representation. Every
//!   method is an indexed accessor over whatever the implementor already
//!   holds; none of them dictates a layout, an ordering in memory, or an
//!   owner.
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

use crate::{
    error::{Error, ErrorKind},
    executable::Opcode,
    result::Result,
};

pub use crate::consts::{NO_STEP, STEP_REGISTERS};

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

    /// The index of the step this transfer names, or [`NO_STEP`].
    ///
    /// An index into the record rather than a byte address, so a plugin that
    /// rewrites the steps around a branch does not have to re-derive what the
    /// branch reaches.
    pub target: u32,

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
        self.target != NO_STEP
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
    /// Answers the record a run of this program begins at.
    fn entry(&self) -> u32;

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
    fn table(&self, record: u32, index: u32, arms: &mut [u32]) -> usize;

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
    fn entry(&self) -> u32 {
        NO_STEP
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
    fn table(&self, _record: u32, _index: u32, _arms: &mut [u32]) -> usize {
        0
    }

    #[inline]
    fn constants(&self) -> &[u8] {
        &[]
    }
}
