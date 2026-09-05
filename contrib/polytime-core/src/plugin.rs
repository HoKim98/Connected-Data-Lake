//! What a compilation asks of the stage between a frontend and a backend.
//!
//! `.poly -> Frontend -> Plugins -> Backend -> Machine -> emit`. This stage
//! owns exactly one arrow of that pipeline: it reads the PolyASM IR a frontend
//! produced, decides whether it is admitted, and may rewrite it before a
//! backend ever sees it. It is the only stage permitted to change the IR in
//! flight.
//!
//! # Why there are two traits and not one
//!
//! Verifying and rewriting are different jobs, and the signatures say so.
//! [`Plugin::transform`] edits the IR, so it has to name it. Every `admits_*`
//! answer, [`Guard::refuse`], [`Guard::settled`] and [`Guard::proven`] name no
//! IR at all: they are questions about one site or one record, answered out of
//! what the asking site holds.
//!
//! **No backend calls [`Plugin::transform`].** A backend consults the read half
//! at every site it lowers and never rewrites anything, rewriting happens
//! before the backend is handed the program. Holding both jobs in one trait
//! therefore forced every backend to carry an IR type parameter it never used,
//! and a parameter nothing constrains gets filled with whatever compiles:
//! `polytime-jit` spells it `Plugin<()>`, naming the empty program as the IR
//! of a lowering that walks a real one.
//!
//! So [`Guard`] is the read half and names no IR, and `Plugin<Ir>: Guard`
//! adds the write half on top of it. A backend takes `impl Guard`; only the
//! code that assembles plugins knows the IR type. `guard-cost` and
//! `guard-bounds` are what this project calls the tests a lowering
//! plants, so the name is the one in use.
//!
//! # What the read half is
//!
//! A compile-time predicate about one site, asked while a body is being
//! lowered, whose answer decides whether a test is emitted into the body, not
//! what the test finds.
//!
//! A question belongs in the read half only when a lowering can answer it
//! truthfully out of what it holds at the site that asks. A question
//! whose arguments a lowering could only fill with a placeholder is a question
//! this trait should not carry: the placeholder would read as an answer.
//!
//! # Why the IR is a type parameter of the write half
//!
//! `Ir` is the PolyASM IR a frontend produced, named through [`Program`] (the
//! interface `polyasm-format` defines and every frontend's own representation
//! is required to implement) rather than through any frontend's concrete type.
//! It is a parameter of the trait and not of a method so that the trait stays
//! dyn-compatible, which is what lets a runtime that must hold several unlike
//! rewrites together store them. Passing one is a different matter: every stage
//! takes its plugin by type parameter, so the chain a runtime assembled
//! monomorphises into the walk and the boundary costs no vtable. Spelling it
//! `fn transform(&self, ir: &mut impl Ir)` instead would make the method
//! generic and storing one impossible.
//!
//! The same rule bars the rest of it: no associated const, no associated type,
//! no generic method can be added here, which is also why a plugin cannot
//! declare the bytes it needs in the guest register file, and why that layout
//! is still decided where the file is declared.
//!
//! # What these traits are not
//!
//! Neither is an accumulator. Every method takes `&self`, because one plugin
//! is shared by the whole of one lowering and by both halves of a
//! [`ChainPlugin`]. A plugin that adds something up therefore holds its total
//! behind interior mutability, and an atomic where it
//! must stay `Sync`. That is not a defect: a total is a number, and these
//! traits answer decisions. Such a plugin is told about the sites the body
//! actually reaches and no more, because a refusal ends the chain and ends the
//! run, so a figure it reaches is a figure for what would have run.
//!
//! Neither is a window on the machine. Nothing here may name
//! [`crate::machine::Machine`]; [`Capabilities`] is the whole of what is told
//! about the target, and it is told only where a rewrite happens, because a
//! rewrite is the one decision that can depend on what the silicon has.
//!
//! # What a lowering promises
//!
//! * [`Plugin::transform`] is asked once, before anything else, with the IR
//!   held mutably. Nothing downstream sees the IR the frontend produced; every
//!   later stage sees what this answered.
//! * [`Guard::admits_record`] is asked once, before the first instruction of a
//!   body is lowered, and [`Guard::settled`] once after the last, whether or
//!   not anything is refused. Those two bracket a body.
//! * A load asks [`Guard::admits_access`] alone. A store asks both:
//!   `admits_access` decides its window test and [`Guard::admits_write`]
//!   decides whether the cell it names can be written. They are two questions
//!   about one instruction rather than one question asked twice.
//! * Where a site cannot describe what it is asking about, it names the widest
//!   thing it could be: an access at offset `0` of width [`u32::MAX`], a call
//!   at depth `u32::MAX`, an opcode of `u32::MAX`. A guard that admits one of
//!   those is admitting every one of them. `u32` is deliberately wider than the
//!   tag the PolyASM spec gives an opcode, so that "an opcode nothing names"
//!   has a spelling that is not also a real opcode.
//! * [`Guard::refuse`] is answered with the [`Refusal`] naming the question
//!   that is not admitted, and with the record and program counter of the site
//!   that asked it.
//! * [`Guard::proven`] is asked where a record is placed rather than where it
//!   is lowered, and answers only what this stage has itself established by
//!   reading the record. It is the counterweight to [`Program::attributes`],
//!   which is what the image *claimed*.

use ::alloc::boxed::Box;
use ::polyasm_format::access::{Direction, Span};
use ::polyasm_format::executable::{AtomicOperation, Opcode};
use ::polyasm_format::ir::{Attributes, Program};
use ::polyasm_format::register::Register;

use ::polyasm_format::plugin::Role;

use crate::{Result, capability::Capabilities, portable::site::Site};

/// The question one refusal answers.
///
/// A guard that refuses is told which of its own answers the lowering acted
/// on, so a refusal can say what is refused rather than only where.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// [`Guard::admits_record`] refused the body.
    Record,
    /// [`Guard::admits_opcode`] refused an opcode in it.
    Opcode,
    /// [`Guard::admits_access`] refused an unguarded access.
    Access,
    /// [`Guard::admits_unmetered`] refused an uncharged turn.
    Unmetered,
    /// [`Guard::admits_depth`] refused an unguarded call.
    Depth,
    /// [`Guard::admits_steps`] refused another step of a run.
    Steps,
    /// [`Guard::admits_write`] refused an unguarded store.
    Write,
    /// [`Guard::admits_division`] refused an untested division.
    Division,
    /// [`Guard::settled`] refuses the body once it is lowered.
    Settled,
    /// The walk directs no step spelled the way this one is.
    ///
    /// Not a guard's answer but the walk's own, and it is here because this
    /// is the channel that names a site. A report built from the
    /// opcodes a refused record *contains* names every one of them and says
    /// which is the cause of none: a record refused for one opcode carries
    /// all its neighbours into the tally, and the loudest entry in such a
    /// list is the wrong one every time it is read. A refusal that
    /// names the step it happened at cannot be read that way.
    Shape,
    /// The step names a register past the end of the machine's file.
    File,
}

/// One refusal, whole: which answer refused, and the place that asked.
///
/// One argument and not two. The place stood beside the reason as
/// `record: u32, pc: u32, refusal: Refusal`, which [`Site`] narrowed to
/// `site: Site, refusal: Refusal` — and a list of two is a list an argument
/// can still be written into out of order the moment either type is reachable
/// from the other. Bound into one value, the order is the type's and a call
/// site spells `site:` and `refusal:` or does not compile.
///
/// # Why this is not [`crate::machine::Trapped`]
///
/// The two look alike and carry different halves. `Trapped` says why the
/// **guest** stopped, in [`::polyasm_format::fault::Refusal`], which is a
/// spec-numbered code the guest reads and has four values. This says which of
/// a guard's **own questions** was answered no, in [`Refusal`], which has
/// eleven and is never shown to a guest: `Access` and `Write` and `Depth` name
/// the check that objected, and no guest trap code tells those apart. Folding
/// this onto that would put eleven answers through four names and report
/// `Unsupported` for all of them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The place in the guest program the refused question was asked at.
    pub site: Site,

    /// Which of this guard's answers the lowering acted on.
    pub refusal: Refusal,
}

/// A run of guest bytes whose length arrives in a register.
///
/// The other thing a row may say about memory, and the one a [`Span`] cannot
/// state. A `memcpy` row names no width at all, because the byte count is a
/// value the guest computes and hands over; the instruction says only which
/// register carries it and which register the run begins at.
///
/// Both registers are named because a guard bounding a run needs both and
/// neither on its own says anything. The count alone says how far without
/// saying from where; the base alone says from where without saying how far.
/// Which slot of a row is which is the row's own operand schema and is
/// resolved by the walk that asks, so what arrives here is already named.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Counted {
    /// The register the run's first byte is addressed through.
    pub base: Register,

    /// The register carrying how many bytes the run covers.
    pub count: Register,
}

/// How far one touch of guest memory reaches.
///
/// Two shapes and not one, for the reason
/// [`::polyasm_format::access::Touch`] is two: a fixed-width access answers a
/// byte count the instruction itself states, and a counted run has none to
/// give. The width stood here as a bare [`Span`], which is the whole of why no
/// guard in this tree could bound a `memcpy`: the four counted-run rows have
/// no `Span` to hand over, so they were never asked, and an access nobody asks
/// about is an access every guard admits.
///
/// Naming the widest [`Span`] for them would have been worse than silence. A
/// counted run reaches as far as a register says, and sixty-four bytes is not
/// a bound on that, it is a smaller number wearing the shape of one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Stretch {
    /// The row states the byte count itself, as one of the seven widths
    /// [`Span`] names.
    Fixed(Span),

    /// The row states none, and the count arrives at run time.
    ///
    /// A guard that admits this is admitting a run of **every** length. There
    /// is no length here to compare against a window, so a guard holding a
    /// window answers `false` and the bound is planted into the body instead,
    /// which is the one answer that is true whatever the register holds.
    Run(Counted),
}

/// One touch of guest memory, whole.
///
/// The offset and the width stood side by side as `offset: i64, width: Span`
/// at eight frames of this file, and the pair could say only one of the two
/// things the registry's memory column says. This is that pair closed, and it
/// carries the third fact the pair had nowhere to put.
///
/// # Why the indivisible operation is here
///
/// An atomic read-modify-write is a load and a store at one cell that nothing
/// observes the middle of, and to a guard reading an offset and a width it
/// looked exactly like a plain access of the same width at the same place.
/// So a guard that must refuse an indivisible touch of a cell it otherwise
/// admits reading and writing had no way to say so, and every atomic row went
/// through the same two answers as its plain twin. Naming the operation makes
/// the difference one a guard can act on, and `None` is the ordinary load or
/// store.
///
/// A read-modify-write is still held to **both** permissions: the direction is
/// the walk's to read and both questions are asked, because a touch that reads
/// and writes the same bytes is not admitted by either answer alone.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Touched {
    /// The row's own displacement from whatever base it addresses through.
    pub offset: i64,

    /// How far the touch reaches from there.
    pub stretch: Stretch,

    /// The indivisible operation this touch performs, absent where it
    /// performs none.
    pub atomic: Option<AtomicOperation>,
}

/// One IR, handed to the one stage permitted to rewrite it.
///
/// Two borrows side by side, and a rewrite is the one decision that may depend
/// on what the silicon has, so both are always present and nothing but their
/// order said which was which.
pub struct Transforming<'a, Ir: Program + ?Sized> {
    /// The IR the frontend produced, held mutably because a rewrite is an edit
    /// of what stands there and costs no second copy.
    pub ir: &'a mut Ir,

    /// The only thing a plugin is ever told about the target.
    pub capabilities: &'a Capabilities,
}

/// A decision about what one guest body may do.
///
/// The read half of the stage between a frontend and a backend, and the whole
/// of what a backend is handed. It names no IR, because none of these
/// questions depends on how a program is represented: a site asks about an
/// offset, a width, a depth, an opcode tag or a record ordinal, and every one
/// of those is a number the site holds.
///
/// Dyn-compatible, so a runtime that must hold several unlike guards together
/// stores them as trait objects while every stage still takes one by generic
/// parameter.
pub trait Guard {
    /// Names this guard, for a refusal to say which one refused.
    fn name(&self) -> Role;

    /// Visits the name of every plugin in this chain, in chain order.
    ///
    /// A chain is nested pairs, and no list, so the names cannot be read
    /// off it by index; a visitor walks the nesting without allocating and
    /// without the caller knowing how deep it goes. The default visits this
    /// one name, which is right for every leaf.
    ///
    /// This is what [`crate::capability::Capabilities::requires`] is checked
    /// against.
    #[inline]
    fn names(&self, visit: &mut dyn FnMut(Role)) {
        visit(self.name());
    }

    /// Answers what this guard has itself established about one record.
    ///
    /// A verdict and not a claim. [`Program::attributes`] is what the image
    /// asked for, and it carries nothing on its own: whoever wrote the image
    /// wrote those bits and whoever holds the file may rewrite them. This is
    /// the other side (what something that read the record's own steps is
    /// prepared to state), and it is what a placement is allowed to rely on.
    ///
    /// The default answers [`Attributes::NONE`], which is the whole of why a
    /// build with no plugins offloads nothing: nothing walked the IR, so
    /// nothing is established, so every machine that requires a condition
    /// declines every record. A benchmark turns plugins off, and this is the
    /// method that makes "off" mean "no accelerator is reached" rather than
    /// "the accelerator is reached on the guest's own word".
    #[inline]
    fn proven(&self, _record: u32) -> Attributes {
        Attributes::NONE
    }

    /// Whether one body can be entered at all.
    ///
    /// Asked once, before the body's first instruction is lowered. This is
    /// where a body begins, for a guard that watches one.
    #[inline]
    fn admits_record(&self, _record: u32) -> bool {
        true
    }

    /// Whether one opcode may appear in a body.
    ///
    /// The row itself and never its tag. A guard handed a `u32` is handed the
    /// widest type there is: nothing tells it the set is the registry's, so a
    /// number naming no row at all is a question it still has to answer, and
    /// every caller widened an [`Opcode`] it already held to ask.
    #[inline]
    fn admits_opcode(&self, _opcode: Opcode) -> bool {
        true
    }

    /// Whether one memory access can be lowered without a bound test.
    ///
    /// The whole touch arrives as one value. The width inside it is a
    /// [`Span`] where the row states one, which is the closed name
    /// `polyasm-format` gives the seven widths a row can spell: a byte count
    /// is the same widening [`Self::admits_opcode`] refuses, and a guard asked
    /// about three bytes has to invent an answer for a width no instruction of
    /// the ISA names. Where the row states none, [`Stretch::Run`] says so
    /// rather than naming a width that is not the run's.
    ///
    /// Asked of every touch whose direction reads, which is a plain load, a
    /// counted run that is read from, and an atomic read-modify-write. The
    /// last of those is asked [`Self::admits_write`] as well.
    #[inline]
    fn admits_access(&self, _touched: Touched) -> bool {
        true
    }

    /// Whether one body may run without being charged for its turn.
    ///
    /// The record is named so that metering is decided per body rather than
    /// for a whole image at once.
    #[inline]
    fn admits_unmetered(&self, _record: u32) -> bool {
        true
    }

    /// Whether one call can be entered at the depth it would reach.
    #[inline]
    fn admits_depth(&self, _depth: u32) -> bool {
        true
    }

    /// Whether a run that has taken `taken` steps may take another.
    ///
    /// A ceiling on a run belongs here and nowhere else. A machine states what
    /// it can do and a backend states how it does it; how long a run is
    /// allowed to be is a policy about this run, so a build that assembles no
    /// check has no ceiling and pays no comparison. That is why the default
    /// admits everything: a measurement assembles nothing and the branch
    /// folds away.
    #[inline]
    fn admits_steps(&self, _taken: u64) -> bool {
        true
    }

    /// Whether one store may write the cells it names.
    ///
    /// The touch arrives whole, for the reason [`Self::admits_access`] states.
    ///
    /// Asked of every touch whose direction writes, which is a plain store, a
    /// counted run that is written to, and an atomic read-modify-write. This
    /// is the question a `memcpy` was never asked: its destination is a
    /// [`Stretch::Run`] and there was no shape here to carry one.
    #[inline]
    fn admits_write(&self, _touched: Touched) -> bool {
        true
    }

    /// Whether one division may run without a zero test.
    #[inline]
    fn admits_division(&self) -> bool {
        true
    }

    /// Answers whether one body is admitted once it is lowered.
    ///
    /// Asked once, after the body's last instruction, whether or not anything
    /// in it is refused. This is where a body ends, and where a guard that
    /// added something up over the body acts on the figure it reached.
    #[inline]
    fn settled(&self, _record: u32) -> Result<()> {
        Ok(())
    }

    /// Answers a refusal for the body this guard rejected.
    ///
    /// The whole refusal arrives as one value. It stood here as
    /// `record: u32, pc: u32` side by side, which [`Site`] closed, and then as
    /// `site: Site, refusal: Refusal` side by side, which nothing closed: a
    /// second argument is a second chance to write the list in an order that
    /// still type-checks somewhere, and it is the same hole one width up.
    /// [`Refused`] names both halves, so what a guard reads it reads by name.
    #[inline]
    fn refuse(&self, _refused: Refused) -> Result<()> {
        Ok(())
    }
}

/// A rewrite of one guest program, and the decisions that go with it.
///
/// `Ir` is the PolyASM IR the frontend produced, met through [`Program`] and
/// never as a concrete type. A plugin never names the frontend that produced
/// it and never names the backend that will consume it: it meets both through
/// this one interface.
///
/// [`Guard`] is the supertrait, because the two
/// halves are answered from the same knowledge: a walk that rewrote a body is
/// the walk that knows what the body then admits, and splitting the state
/// between two values would let the halves disagree.
pub trait Plugin<Ir: Program + ?Sized>: Guard {
    /// Rewrites the IR in place, before any of it is lowered.
    ///
    /// This is the whole of what a plugin may change, and the whole of when
    /// it may change it. The IR is held mutably rather than returned, so a
    /// rewrite is an edit of what stands there and costs no allocation
    /// and no second copy; a plugin that has nothing to rewrite leaves this
    /// as the default and costs nothing at all.
    ///
    /// It is also where a verdict is reached. A plugin that answers
    /// [`Guard::proven`] with anything but [`Attributes::NONE`] establishes it
    /// here, by reading the records this method is handed, and remembers it
    /// behind interior mutability, because this is the one method that sees the
    /// whole program rather than one site of it.
    ///
    /// `capabilities` is the only thing a plugin is ever told about the
    /// target. A rewrite that would spell an instruction the machine does not
    /// have is the one refusal that could not be made without it, so it is
    /// passed here and nowhere else. A plugin may not reach further: naming
    /// [`crate::machine::Machine`] from a plugin is forbidden, because a
    /// plugin that could emit would be a backend.
    ///
    /// A plugin that must *add* work (which is the whole of what accounting
    /// are for, since charging a body costs instructions the body did not have)
    /// stages its insertions through [`Program::stage`] and applies them with
    /// [`Program::commit`]. Staging rather than inserting is what keeps a walk
    /// in progress valid: every index the plugin holds, and every transfer
    /// target in the program, still names what it named when the walk began.
    /// Repairing them afterwards is the implementor's, because only the
    /// implementor knows how it spells a target.
    ///
    /// An `Err` here refuses the whole compilation. It is not a
    /// [`Refusal`]: a refusal names a site inside a body that is lowered,
    /// and nothing is lowered yet.
    #[inline]
    fn transform(&self, _transforming: Transforming<'_, Ir>) -> Result<()> {
        Ok(())
    }
}

/// The guard that decides nothing and proves nothing.
///
/// Every method is the trait's own default and every one is inline, so a
/// runtime that has not turned a check on carries no code for it. This is
/// what stands where a feature is off, so nothing above needs a `cfg` to ask
/// whether a check exists.
///
/// The unit type is that guard. It is also the identity of [`ChainPlugin`]:
/// chaining it with anything answers what the other one answers, so a chain
/// has an identity and an associative composition and the code that assembles
/// one never special-cases the empty case.
impl Guard for () {
    /// Names itself `"noop"` rather than the empty string, so a chain that
    /// prints its name shows that a link is the identity instead of showing
    /// a gap.
    #[inline]
    fn name(&self) -> Role {
        Role::Noop
    }

    /// Visits nothing, because the identity of a chain adds no link to it.
    ///
    /// A chain assembled from nothing has no plugin in it, so a target that
    /// requires one is refused there rather than satisfied by the name this
    /// answers to [`Guard::name`].
    #[inline]
    fn names(&self, _visit: &mut dyn FnMut(Role)) {}
}

/// The plugin that rewrites nothing.
///
/// The write half of the same absence, and the reason a build assembled with
/// no checks still type-checks: `()` is a `Plugin` over every IR, so the type
/// a runtime names when nothing is turned on is spelled without a `cfg`.
impl<Ir: Program + ?Sized> Plugin<Ir> for () {}

/// Two stages read as one, in the order they are named.
///
/// **This is not commutative, and it is where [`ChainPlugin`] parts company
/// with a chain of predicates.** `first` runs, and `second` is handed what
/// `first` produces: [`Plugin::transform`] rewrites the IR in place, so by the
/// time `second` sees it the IR differs from the one the frontend emits. A
/// reader who assumes the pair can be swapped will write a chain that silently
/// means something else, a plugin that folds constants ahead of one that prices
/// instructions prices the folded body, and the same pair reversed prices the
/// unfolded one.
///
/// The read half composes as conjunction: a body is admitted when both admit
/// it, and the refusal is the first one's. Chaining is how the runtime turns
/// checks on: it names the pair it wants and every other crate still sees a
/// single [`Guard`].
///
/// **The first refusal ends it.** `second.transform` is not reached when
/// `first.transform` failed, and `second` is not consulted about a site `first`
/// refused, because a site a guard refuses is a site the body does not reach,
/// asking the rest of the chain about it would be asking what a run that never
/// happens would have done.
#[derive(Copy, Clone, Debug, Default)]
/// Assembled by naming both fields and never through a positional
/// constructor. Which stage runs first is the whole of what a chain says, and
/// a chain of two guards of the one type is `ChainPlugin<G, G>`, where
/// `ChainPlugin::new(wide, narrow)` and `ChainPlugin::new(narrow, wide)` are
/// both well-typed and mean opposite things. Naming `first:` and `second:`
/// leaves the order on the page at every site that builds one.
pub struct ChainPlugin<T1, T2> {
    /// The stage run first, whose rewrite the second one receives, and whose
    /// refusal is answered.
    pub first: T1,
    /// The stage run second, over what the first one produced.
    pub second: T2,
}

impl<T1: Guard, T2: Guard> Guard for ChainPlugin<T1, T2> {
    /// Answers the first stage's name, not a joined pair.
    ///
    /// A chain is assembled to make several checks look like one, and a name
    /// that grew with every link would leak the assembly into whatever prints
    /// it. Naming the first is a choice, not a fact about the chain, to see
    /// every link, walk the pair.
    #[inline]
    fn name(&self) -> Role {
        self.first.name()
    }

    /// Visits both links, first stage before second.
    ///
    /// Where [`Guard::name`] answers one name by choice, this answers every
    /// one by walking the nesting, which is what a requirement check needs and
    /// what a single name cannot give.
    #[inline]
    fn names(&self, visit: &mut dyn FnMut(Role)) {
        self.first.names(visit);
        self.second.names(visit);
    }

    /// Answers everything either link established.
    ///
    /// Union, where every `admits_*` below is conjunction, and the asymmetry
    /// is the difference between a permission and a proof. A permission has to
    /// survive every link, because a chain must be at least as strict as its
    /// strictest member. A proof does not weaken by standing next to a link
    /// that did not look for it: a walk that showed a record's loops are
    /// bounded showed it whether or not the walk beside it is counting
    /// something else.
    #[inline]
    fn proven(&self, record: u32) -> Attributes {
        self.first.proven(record).union(self.second.proven(record))
    }

    /// Both must admit the record. Conjunction is the only composition that
    /// keeps a chain at least as strict as either link; the same holds for
    /// every `admits_*` below.
    #[inline]
    fn admits_record(&self, record: u32) -> bool {
        self.first.admits_record(record) && self.second.admits_record(record)
    }

    /// Both must admit the opcode, so adding a link to a chain can only narrow
    /// what the guest may spell.
    #[inline]
    fn admits_opcode(&self, opcode: Opcode) -> bool {
        self.first.admits_opcode(opcode) && self.second.admits_opcode(opcode)
    }

    /// Both must admit the read. `&&` short-circuits, so a guard that counts
    /// what it is asked about will not see the accesses the first one
    /// refuses, which is the same rule the refusal path states.
    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        self.first.admits_access(touched) && self.second.admits_access(touched)
    }

    /// Both must agree a record may go unmetered, so a chain containing any
    /// guard that meters meters.
    #[inline]
    fn admits_unmetered(&self, record: u32) -> bool {
        self.first.admits_unmetered(record)
            && self.second.admits_unmetered(record)
    }

    /// Both must admit the call depth, which makes the chain's effective limit
    /// the smaller of the two without either link knowing about the other.
    #[inline]
    fn admits_depth(&self, depth: u32) -> bool {
        self.first.admits_depth(depth) && self.second.admits_depth(depth)
    }

    /// Both must admit the step, as with every other question a chain asks.
    #[inline]
    fn admits_steps(&self, taken: u64) -> bool {
        self.first.admits_steps(taken) && self.second.admits_steps(taken)
    }

    /// Both must admit the write. Kept separate from
    /// [`Self::admits_access`] so a guard can be read-permissive and
    /// write-restrictive, which a single predicate could not express.
    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        self.first.admits_write(touched) && self.second.admits_write(touched)
    }

    /// Both must admit division, so a chain containing a guard that guards it
    /// guards it.
    #[inline]
    fn admits_division(&self) -> bool {
        self.first.admits_division() && self.second.admits_division()
    }

    /// Both are told the record is settled, in chain order, and the first
    /// refusal ends it.
    ///
    /// Unlike the `admits_*` reads this is a notification, so `?` rather than
    /// `&&`: a guard that fails to settle has a reason the caller needs, and a
    /// `bool` would discard it.
    #[inline]
    fn settled(&self, record: u32) -> Result<()> {
        self.first.settled(record)?;
        self.second.settled(record)
    }

    /// Both are told about the refusal, in chain order, and the first one that
    /// objects ends it.
    ///
    /// Both links are told, unlike the `admits_*` reads above where the second
    /// is skipped once the first has refused. The reason for that asymmetry is
    /// not recorded here.
    #[inline]
    fn refuse(&self, refused: Refused) -> Result<()> {
        self.first.refuse(refused)?;
        self.second.refuse(refused)
    }
}

impl<Ir, T1, T2> Plugin<Ir> for ChainPlugin<T1, T2>
where
    Ir: Program + ?Sized,
    T1: Plugin<Ir>,
    T2: Plugin<Ir>,
{
    /// Rewrites in order, the second plugin over the first one's answer.
    ///
    /// A refusal by `first` ends the chain and `second` never runs, so the IR
    /// a failed chain leaves behind is whatever `first` had written when it
    /// gave up. Nothing downstream reads it, because the failure is answered
    /// to the caller.
    #[inline]
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        let Transforming { ir, capabilities } = transforming;
        self.first.transform(Transforming { ir, capabilities })?;
        self.second.transform(Transforming { ir, capabilities })
    }
}

/// An exclusive borrow is the guard it borrows.
///
/// This and the boxed implementation below are what keep `dyn` a means of
/// storage rather than one of passing. A runtime that must hold several unlike
/// checks together stores them as trait objects (which the trait stays
/// dyn-compatible for), and every stage still takes its guard by generic
/// parameter, so the chain monomorphises into the walk and the boundary costs
/// no vtable.
///
/// Every method is forwarded, including the ten the trait gives defaults for.
/// A borrow that inherited a default would answer differently from the guard
/// it borrows: a guard that refuses a division would admit one through the
/// borrow, which is the failure these traits exist to prevent.
impl<T: Guard + ?Sized> Guard for &mut T {
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn name(&self) -> Role {
        (**self).name()
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would visit the
    /// one name the default visits while the value it wraps walks its own
    /// chain, and a chain behind a borrow would look like a single link.
    #[inline]
    fn names(&self, visit: &mut dyn FnMut(Role)) {
        (**self).names(visit);
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn proven(&self, record: u32) -> Attributes {
        (**self).proven(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_record(&self, record: u32) -> bool {
        (**self).admits_record(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_opcode(&self, opcode: Opcode) -> bool {
        (**self).admits_opcode(opcode)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        (**self).admits_access(touched)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_unmetered(&self, record: u32) -> bool {
        (**self).admits_unmetered(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_depth(&self, depth: u32) -> bool {
        (**self).admits_depth(depth)
    }

    /// Forwarded rather than inherited, for the reason above.
    #[inline]
    fn admits_steps(&self, taken: u64) -> bool {
        (**self).admits_steps(taken)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        (**self).admits_write(touched)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_division(&self) -> bool {
        (**self).admits_division()
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn settled(&self, record: u32) -> Result<()> {
        (**self).settled(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn refuse(&self, refused: Refused) -> Result<()> {
        (**self).refuse(refused)
    }
}

/// An exclusive borrow is the plugin it borrows.
///
/// The write half of the same forwarding, and forwarded for the same reason:
/// a borrow that inherited the empty rewrite would leave the IR alone while
/// the value it wraps rewrote it.
impl<Ir: Program + ?Sized, T: Plugin<Ir> + ?Sized> Plugin<Ir> for &mut T {
    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        (**self).transform(transforming)
    }
}

/// An owned box is the guard it holds.
///
/// The other half of keeping `dyn` to storage: a check selected at run time is
/// held as `Box<dyn Guard>` and still passed on by generic parameter.
/// Forwarding is total for the same reason as the borrow above.
impl<T: Guard + ?Sized> Guard for Box<T> {
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn name(&self) -> Role {
        (**self).name()
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would visit the
    /// one name the default visits while the value it wraps walks its own
    /// chain, and a chain behind a borrow would look like a single link.
    #[inline]
    fn names(&self, visit: &mut dyn FnMut(Role)) {
        (**self).names(visit);
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn proven(&self, record: u32) -> Attributes {
        (**self).proven(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_record(&self, record: u32) -> bool {
        (**self).admits_record(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_opcode(&self, opcode: Opcode) -> bool {
        (**self).admits_opcode(opcode)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        (**self).admits_access(touched)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_unmetered(&self, record: u32) -> bool {
        (**self).admits_unmetered(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_depth(&self, depth: u32) -> bool {
        (**self).admits_depth(depth)
    }

    /// Forwarded rather than inherited, for the reason above.
    #[inline]
    fn admits_steps(&self, taken: u64) -> bool {
        (**self).admits_steps(taken)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        (**self).admits_write(touched)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn admits_division(&self) -> bool {
        (**self).admits_division()
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn settled(&self, record: u32) -> Result<()> {
        (**self).settled(record)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn refuse(&self, refused: Refused) -> Result<()> {
        (**self).refuse(refused)
    }
}

/// An owned box is the plugin it holds.
///
/// The write half of the same forwarding, total for the same reason as the
/// borrow above.
impl<Ir: Program + ?Sized, T: Plugin<Ir> + ?Sized> Plugin<Ir> for Box<T> {
    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        (**self).transform(transforming)
    }
}

/// Answers the first plugin a machine requires that this chain lacks.
///
/// The whole of what [`Capabilities::requires`] is for. A machine states the
/// plugins its emission stands on and carries none of their reasoning; this is
/// where the two halves are put together, once, before a record is walked.
///
/// It answers the missing name, and no boolean, so a refusal can say
/// which plugin to add. `None` means every required name is in the chain.
///
/// The chain is walked once per required name rather than gathered into a set
/// first, because a machine requires one or two plugins and a chain holds one
/// or two links, so a set would cost an allocation to save nothing.
#[inline]
pub fn missing_plugin<G: Guard + ?Sized>(
    demanded: Demanded<'_, G>,
) -> Option<Role> {
    let Demanded {
        capabilities,
        guard,
    } = demanded;
    capabilities.requires.iter().copied().find(|required| {
        let mut present = false;
        guard.names(&mut |name| present |= name == *required);
        !present
    })
}

/// One touch, offered to a guard for every permission its direction names.
///
/// The direction stands beside the touch and not inside it, because it is not
/// a fact about the bytes: [`Touched`] says where the touch lands and how far
/// it reaches, and this says what is done to what lands there. A row's own
/// [`::polyasm_format::access::Access::direction`] is what fills it.
pub struct Admitting<'a, G: Guard + ?Sized> {
    /// The guard being asked.
    pub guard: &'a G,

    /// The touch being offered.
    pub touched: Touched,

    /// What the touch does to the bytes it names.
    pub direction: Direction,
}

/// Asks one guard every range permission one touch's direction names, and
/// answers the first one refused.
///
/// **The one statement of which questions a touch is held to.** It stood
/// nowhere and was written by hand at every walk instead, as a pair of
/// `bool`s read off the direction — and written differently in each, which is
/// how the hole below survived being looked at three times.
///
/// # What the indivisible rows were never asked
///
/// The registry names three directions and the walks answered two. An access
/// was held to the read permission where its direction was `Read` and to the
/// write permission everywhere else, so
/// [`::polyasm_format::access::Direction::ReadModifyWrite`] — which touches
/// the cell **both** ways — was never held to the read permission at all. A
/// guard that admitted writes inside a window and refused reads outside it
/// therefore let every atomic accumulate read wherever it liked, and the same
/// rows were dropped from the walks' own access filters besides, so in
/// practice neither permission was asked of them.
///
/// Named here and exhaustive over [`Direction`], the read-modify-write arm
/// asks both, a direction added to the registry is a compile error in this
/// one place, and no walk decides for itself which half of a touch it will
/// bound. `None` is every permission the direction names being admitted.
#[inline]
pub fn admitted<G: Guard + ?Sized>(
    admitting: Admitting<'_, G>,
) -> Option<Refusal> {
    let Admitting {
        guard,
        touched,
        direction,
    } = admitting;
    match direction {
        Direction::Read => {
            if guard.admits_access(touched) {
                None
            } else {
                Some(Refusal::Access)
            }
        }
        Direction::Write => {
            if guard.admits_write(touched) {
                None
            } else {
                Some(Refusal::Write)
            }
        }
        Direction::ReadModifyWrite => {
            if !guard.admits_access(touched) {
                Some(Refusal::Access)
            } else if !guard.admits_write(touched) {
                Some(Refusal::Write)
            } else {
                None
            }
        }
    }
}

/// What one image asks for, beside the guard that would answer it.
///
/// The two stood as neighbouring borrows. Nothing but their position said
/// which was the demand and which the answer, and the question this asks is
/// exactly the difference between them.
pub struct Demanded<'a, G: Guard + ?Sized> {
    /// What the image requires.
    pub capabilities: &'a Capabilities,

    /// The guard offered to meet it.
    pub guard: &'a G,
}

#[cfg(test)]
mod tests {
    use ::core::cell::Cell;
    use ::polyasm_format::access::{RunExtent, access, run};
    use ::polyasm_format::executable::AtomicOperation;
    use ::polyasm_format::register::Register;

    use super::*;

    /// How many times each range permission was asked.
    ///
    /// Counted and not merely answered, because the failure these judges are
    /// written for is a permission that is never **asked**, and a guard that
    /// only answers cannot tell "admitted" from "not consulted". Every judge
    /// below asserts the count as well as the verdict.
    #[derive(Default)]
    struct Asked {
        /// How many times [`Guard::admits_access`] was reached.
        reads: Cell<u32>,

        /// How many times [`Guard::admits_write`] was reached.
        writes: Cell<u32>,
    }

    /// A guard that admits every read and refuses every write.
    #[derive(Default)]
    struct RefusingWrites {
        /// What this guard was asked.
        asked: Asked,
    }

    impl Guard for RefusingWrites {
        fn name(&self) -> Role {
            Role::Noop
        }

        fn admits_access(&self, _touched: Touched) -> bool {
            self.asked.reads.set(self.asked.reads.get() + 1);
            true
        }

        fn admits_write(&self, _touched: Touched) -> bool {
            self.asked.writes.set(self.asked.writes.get() + 1);
            false
        }
    }

    /// A guard that admits every write and refuses every read.
    #[derive(Default)]
    struct RefusingReads {
        /// What this guard was asked.
        asked: Asked,
    }

    impl Guard for RefusingReads {
        fn name(&self) -> Role {
            Role::Noop
        }

        fn admits_access(&self, _touched: Touched) -> bool {
            self.asked.reads.set(self.asked.reads.get() + 1);
            false
        }

        fn admits_write(&self, _touched: Touched) -> bool {
            self.asked.writes.set(self.asked.writes.get() + 1);
            true
        }
    }

    /// A guard that admits a width the row states and refuses one it does not.
    ///
    /// What a guard holding a window actually answers: a fixed access it can
    /// compare against the window is let through, and a run whose length
    /// arrives in a register is not, because there is no length here to
    /// compare and the bound has to be planted into the body instead.
    #[derive(Default)]
    struct RefusingRuns {
        /// What this guard was asked.
        asked: Asked,
    }

    impl Guard for RefusingRuns {
        fn name(&self) -> Role {
            Role::Noop
        }

        fn admits_access(&self, touched: Touched) -> bool {
            self.asked.reads.set(self.asked.reads.get() + 1);
            match touched.stretch {
                Stretch::Fixed(_) => true,
                Stretch::Run(_) => false,
            }
        }

        fn admits_write(&self, touched: Touched) -> bool {
            self.asked.writes.set(self.asked.writes.get() + 1);
            match touched.stretch {
                Stretch::Fixed(_) => true,
                Stretch::Run(_) => false,
            }
        }
    }

    /// A guard that admits a plain touch and refuses an indivisible one.
    #[derive(Default)]
    struct RefusingAtomics {
        /// What this guard was asked.
        asked: Asked,
    }

    impl Guard for RefusingAtomics {
        fn name(&self) -> Role {
            Role::Noop
        }

        fn admits_access(&self, touched: Touched) -> bool {
            self.asked.reads.set(self.asked.reads.get() + 1);
            touched.atomic.is_none()
        }

        fn admits_write(&self, touched: Touched) -> bool {
            self.asked.writes.set(self.asked.writes.get() + 1);
            touched.atomic.is_none()
        }
    }

    /// A guard that admits every touch, and counts what it was asked.
    ///
    /// Every other guard here holds a refusal apart from an admission. This
    /// one refuses nothing on purpose: a walk over the whole registry has to
    /// read how many questions each direction produced, and a refusal cuts
    /// [`admitted`] short at the first one, so a refusing guard can never show
    /// that the second question was reached.
    #[derive(Default)]
    struct RefusingNothing {
        /// What this guard was asked.
        asked: Asked,
    }

    impl Guard for RefusingNothing {
        fn name(&self) -> Role {
            Role::Noop
        }

        fn admits_access(&self, _touched: Touched) -> bool {
            self.asked.reads.set(self.asked.reads.get() + 1);
            true
        }

        fn admits_write(&self, _touched: Touched) -> bool {
            self.asked.writes.set(self.asked.writes.get() + 1);
            true
        }
    }

    /// How many of each range permission one direction names.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct Questions {
        /// How many times [`Guard::admits_access`] must be reached.
        reads: u32,

        /// How many times [`Guard::admits_write`] must be reached.
        writes: u32,
    }

    /// Names the permissions one direction is held to.
    ///
    /// The compile-time half of the judge below, and the reason that judge is
    /// a statement about **every** direction rather than about the three
    /// somebody remembered to write down. [`admitted`] reads a direction and
    /// asks; this reads the same direction and says what asking it means, and
    /// neither is written out of the other. A direction added to
    /// `polyasm-format` stops the build in both places, so no registry row can
    /// arrive carrying a direction whose permissions nothing states.
    const fn questions(direction: Direction) -> Questions {
        match direction {
            Direction::Read => Questions {
                reads: 1,
                writes: 0,
            },
            Direction::Write => Questions {
                reads: 0,
                writes: 1,
            },
            Direction::ReadModifyWrite => Questions {
                reads: 1,
                writes: 1,
            },
        }
    }

    /// How many rows of the registry each direction claims.
    ///
    /// Counted per name and not as one total, because the failure being
    /// judged is a direction the walk never reaches: a total says the walk
    /// ran and says nothing about which arm it ran through, and the arm that
    /// was never reached is exactly the one the hole lived in.
    #[derive(Debug, Default)]
    struct Declared {
        /// Rows whose access only reads.
        reads: usize,

        /// Rows whose access only writes.
        writes: usize,

        /// Rows whose access reads and writes the same bytes indivisibly.
        read_modify_writes: usize,
    }

    /// One eight-byte touch of the cell at offset zero, performing no
    /// indivisible operation.
    fn plainly() -> Touched {
        Touched {
            offset: 0,
            stretch: Stretch::Fixed(Span::Eight),
            atomic: None,
        }
    }

    /// The same cell and the same width, touched indivisibly.
    fn indivisibly() -> Touched {
        Touched {
            atomic: Some(AtomicOperation::Add),
            ..plainly()
        }
    }

    /// A run of the length one register carries, beginning at another.
    fn counted() -> Touched {
        Touched {
            stretch: Stretch::Run(Counted {
                base: Register::R1,
                count: Register::R2,
            }),
            ..plainly()
        }
    }

    /// An indivisible touch is held to the write permission a load is not.
    ///
    /// Both halves are asserted. A judge that showed only the refusal would
    /// pass against a guard that refuses everything, and it is the difference
    /// between the two answers that is the gate.
    #[test]
    fn an_indivisible_touch_is_held_to_the_write_permission_a_load_is_not() {
        let guard = RefusingWrites::default();

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: plainly(),
                direction: Direction::Read,
            }),
            None,
            "a plain load was refused by a guard that admits every read",
        );
        assert_eq!(
            guard.asked.writes.get(),
            0,
            "a plain load was asked the write permission",
        );

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: indivisibly(),
                direction: Direction::ReadModifyWrite,
            }),
            Some(Refusal::Write),
            "a read-modify-write was admitted by a guard that refuses every \
             write",
        );
        assert_eq!(
            guard.asked.writes.get(),
            1,
            "a read-modify-write never reached the write permission",
        );
    }

    /// An indivisible touch is held to the read permission a store is not.
    ///
    /// **The hole this call was written to close.** A store was held to the
    /// write permission alone, and a read-modify-write was read as a store,
    /// so a guard that refuses reads outside its window admitted every atomic
    /// accumulate anywhere the guest liked. The plain store still passes,
    /// which is what says this judge is not simply refusing everything.
    #[test]
    fn an_indivisible_touch_is_held_to_the_read_permission_a_store_is_not() {
        let guard = RefusingReads::default();

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: plainly(),
                direction: Direction::Write,
            }),
            None,
            "a plain store was refused by a guard that admits every write",
        );
        assert_eq!(
            guard.asked.reads.get(),
            0,
            "a plain store was asked the read permission",
        );

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: indivisibly(),
                direction: Direction::ReadModifyWrite,
            }),
            Some(Refusal::Access),
            "a read-modify-write was admitted by a guard that refuses every \
             read",
        );
        assert_eq!(
            guard.asked.reads.get(),
            1,
            "a read-modify-write never reached the read permission",
        );
    }

    /// A guard tells an indivisible touch from the plain one at the same cell.
    ///
    /// The same offset and the same width answer differently, so what decides
    /// is the operation the touch carries and not the place it lands. Before
    /// that fact travelled, these two were one question with one answer.
    #[test]
    fn an_indivisible_touch_is_told_apart_from_a_plain_one_at_one_cell() {
        let guard = RefusingAtomics::default();

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: plainly(),
                direction: Direction::Write,
            }),
            None,
            "a plain store was refused where nothing indivisible happened",
        );
        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: indivisibly(),
                direction: Direction::Write,
            }),
            Some(Refusal::Write),
            "one cell answered the same for a plain touch and an indivisible \
             one, so the operation never reached the guard",
        );
    }

    /// A counted run reaches a permission no [`Span`] could have carried.
    ///
    /// The owner's `memcpy` is here. A run names no width, so it had nothing
    /// to hand a guard declared to take one, and every counted row went
    /// through the walk with neither range permission asked. Both answers are
    /// taken from one guard so the difference is the run and not the guard.
    #[test]
    fn a_counted_run_reaches_a_permission_a_span_could_not_carry() {
        let guard = RefusingRuns::default();

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: plainly(),
                direction: Direction::Write,
            }),
            None,
            "a fixed-width store was refused by a guard that admits one",
        );
        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: counted(),
                direction: Direction::Write,
            }),
            Some(Refusal::Write),
            "a counted run was admitted by a guard that can bound no run, so \
             nothing bounds where a memcpy writes",
        );
        assert_eq!(
            guard.asked.writes.get(),
            2,
            "a counted run never reached the write permission at all",
        );
    }

    /// A counted run that is read from is held to the read permission.
    ///
    /// A `memcpy` names two runs and a `memcmp` reads both, so the run shape
    /// has to reach the read side as well; a surface that carried it to one
    /// question only would bound a copy's destination and leave its source
    /// unbounded.
    #[test]
    fn a_counted_run_that_is_read_from_reaches_the_read_permission() {
        let guard = RefusingRuns::default();

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: counted(),
                direction: Direction::Read,
            }),
            Some(Refusal::Access),
            "a counted run that is read from was never bounded",
        );
        assert_eq!(
            guard.asked.reads.get(),
            1,
            "a counted run never reached the read permission",
        );
        assert_eq!(
            guard.asked.writes.get(),
            0,
            "a run that only reads was asked the write permission",
        );
    }

    /// A chain refuses what either link refuses, through the whole touch.
    ///
    /// Conjunction is what keeps a chain at least as strict as its strictest
    /// member, and it is asserted over the folded record rather than over the
    /// pair of numbers that stood there, because a field added to the record
    /// reaches both links or neither.
    #[test]
    fn a_chain_refuses_a_run_either_link_refuses() {
        let chain = ChainPlugin {
            first: (),
            second: RefusingRuns::default(),
        };

        assert_eq!(
            admitted(Admitting {
                guard: &chain,
                touched: plainly(),
                direction: Direction::Write,
            }),
            None,
            "a chain refused what both of its links admit",
        );
        assert_eq!(
            admitted(Admitting {
                guard: &chain,
                touched: counted(),
                direction: Direction::Write,
            }),
            Some(Refusal::Write),
            "a chain admitted a run its second link refuses",
        );
    }

    /// Every direction the registry declares asks the permissions it names.
    ///
    /// **The judge the four above could not be.** Each of those offers one
    /// touch somebody wrote by hand, so together they say that three
    /// directions behave; none of them says those three are all the
    /// directions there are, and none of them says a real registry row ever
    /// carries the third. The hole [`admitted`] closed survived being looked
    /// at three times precisely because nothing walked the set.
    ///
    /// The denominator is the whole instruction set, recovered from the tag
    /// space through the registry's own [`Opcode::from_tag`]. No list of rows
    /// is written here, so a row added to `polyasm-format` is walked by this
    /// in the same edit, and a row whose direction nothing states cannot be
    /// added at all: [`questions`] is exhaustive over [`Direction`] and stops
    /// the build first.
    ///
    /// Three counts are held besides the verdict. Every direction must claim
    /// at least one row, or the arm that was never asked is still never
    /// asked; the three counts must sum to the rows that access memory, or a
    /// direction was counted under no name; and the accessing rows must be
    /// fewer than the registry, or the filter let everything through and the
    /// walk proves nothing about which rows touch memory.
    #[test]
    fn every_direction_the_registry_declares_asks_the_permissions_it_names() {
        let guard = RefusingNothing::default();
        let mut rows = 0_usize;
        let mut accessing = 0_usize;
        let mut declared = Declared::default();

        for tag in 0..=u16::MAX {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            rows += 1;
            let Some(shape) = access(opcode) else {
                continue;
            };
            accessing += 1;
            match shape.direction {
                Direction::Read => declared.reads += 1,
                Direction::Write => declared.writes += 1,
                Direction::ReadModifyWrite => declared.read_modify_writes += 1,
            }

            let asked_before =
                (guard.asked.reads.get(), guard.asked.writes.get());
            assert_eq!(
                admitted(Admitting {
                    guard: &guard,
                    touched: Touched {
                        offset: 0,
                        stretch: Stretch::Fixed(shape.width),
                        atomic: shape.atomic,
                    },
                    direction: shape.direction,
                }),
                None,
                "a guard that admits every touch refused {opcode:?}",
            );
            let asked_after =
                (guard.asked.reads.get(), guard.asked.writes.get());
            let named = questions(shape.direction);
            assert_eq!(
                (
                    asked_after.0 - asked_before.0,
                    asked_after.1 - asked_before.1,
                ),
                (named.reads, named.writes),
                "{opcode:?} was not held to the permissions its direction \
                 names",
            );
        }

        assert_eq!(
            declared.reads + declared.writes + declared.read_modify_writes,
            accessing,
            "a row that accesses memory was counted under no direction",
        );
        assert!(
            declared.reads > 0
                && declared.writes > 0
                && declared.read_modify_writes > 0,
            "the registry walk never reached one of the directions, so the \
             permission that was never asked is still never asked: {declared:?}",
        );
        assert!(
            accessing < rows,
            "every row of the registry answers an access, so the walk \
             filtered nothing and holds no row apart from any other",
        );
    }

    /// Every counted run the registry declares reaches both permissions.
    ///
    /// **The owner's `memcpy` family, walked rather than sampled.** The judge
    /// above it offers one run written by hand, which says the surface can
    /// carry a run and says nothing about how many rows are runs or whether
    /// the rows that are ever reach a guard. This walks the registry and
    /// holds every counted run to both range permissions through
    /// [`admitted`], against a guard that admits a width it can compare and
    /// refuses a length that arrives in a register.
    ///
    /// The fixed touch beside them is the canary: the same guard admits it,
    /// so the refusals below are the run's doing and not a guard that refuses
    /// everything.
    ///
    /// It also holds the memory column's own claim, which no reader of one
    /// row could check: a row answers an access **or** a run and never both,
    /// so "does this row touch memory" stays one question with one answer.
    #[test]
    fn every_counted_run_the_registry_declares_reaches_both_permissions() {
        let guard = RefusingRuns::default();
        let mut rows = 0_usize;
        let mut runs = 0_usize;
        let mut fixed = 0_usize;
        let mut copying = 0_usize;
        let mut filling = 0_usize;

        assert_eq!(
            admitted(Admitting {
                guard: &guard,
                touched: plainly(),
                direction: Direction::ReadModifyWrite,
            }),
            None,
            "the guard this walk uses refuses a width it can compare, so \
             every refusal below would be the guard and not the run",
        );

        for tag in 0..=u16::MAX {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            rows += 1;
            let Some(moved) = run(opcode) else {
                continue;
            };
            match moved.extent {
                RunExtent::Counted => {}
                RunExtent::Fixed(_) => {
                    fixed += 1;
                    continue;
                }
            }
            runs += 1;
            match moved.fill {
                None => copying += 1,
                Some(_) => filling += 1,
            }
            assert!(
                access(opcode).is_none(),
                "{opcode:?} answers a fixed access and a counted run at once, \
                 so what it does to memory has two answers",
            );

            assert_eq!(
                admitted(Admitting {
                    guard: &guard,
                    touched: counted(),
                    direction: Direction::Read,
                }),
                Some(Refusal::Access),
                "{opcode:?} reads a run of the length a register carries and \
                 a guard that can bound no run admitted it",
            );
            assert_eq!(
                admitted(Admitting {
                    guard: &guard,
                    touched: counted(),
                    direction: Direction::Write,
                }),
                Some(Refusal::Write),
                "{opcode:?} writes a run of the length a register carries and \
                 a guard that can bound no run admitted it, so nothing bounds \
                 where it writes",
            );
        }

        assert_eq!(
            copying + filling,
            runs,
            "a counted run was counted as neither a copy nor a fill",
        );
        assert!(
            copying > 0 && filling > 0,
            "the registry declares only one shape of counted run, so a walk \
             over it holds a copy and a fill to the same answer",
        );
        assert!(
            runs > 0 && runs < rows,
            "the registry declares no counted run, or declares nothing else, \
             so this walk says nothing about the rows a memcpy is",
        );
        assert_eq!(fixed, 2, "the fixed run rows are not the two copy rows");
    }
}
