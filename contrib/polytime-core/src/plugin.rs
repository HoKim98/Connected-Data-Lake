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
use ::polyasm_format::access::Span;
use ::polyasm_format::executable::Opcode;
use ::polyasm_format::ir::{Attributes, Program};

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
    /// The width is a [`Span`], which is the closed name `polyasm-format`
    /// gives the seven widths a row can spell. A byte count is the same
    /// widening [`Self::admits_opcode`] refuses: a guard asked about three
    /// bytes, or about `u32::MAX`, has to invent an answer for a width no
    /// instruction of the ISA names.
    #[inline]
    fn admits_access(&self, _offset: i64, _width: Span) -> bool {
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

    /// Whether one store may write the cell it names.
    ///
    /// The width is a [`Span`], for the reason [`Self::admits_access`] states.
    #[inline]
    fn admits_write(&self, _offset: i64, _width: Span) -> bool {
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
    fn transform(
        &self,
        _ir: &mut Ir,
        _capabilities: &Capabilities,
    ) -> Result<()> {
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
    fn admits_access(&self, offset: i64, width: Span) -> bool {
        self.first.admits_access(offset, width)
            && self.second.admits_access(offset, width)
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
    fn admits_write(&self, offset: i64, width: Span) -> bool {
        self.first.admits_write(offset, width)
            && self.second.admits_write(offset, width)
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
    fn transform(
        &self,
        ir: &mut Ir,
        capabilities: &Capabilities,
    ) -> Result<()> {
        self.first.transform(ir, capabilities)?;
        self.second.transform(ir, capabilities)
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
    fn admits_access(&self, offset: i64, width: Span) -> bool {
        (**self).admits_access(offset, width)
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
    fn admits_write(&self, offset: i64, width: Span) -> bool {
        (**self).admits_write(offset, width)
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
    fn transform(
        &self,
        ir: &mut Ir,
        capabilities: &Capabilities,
    ) -> Result<()> {
        (**self).transform(ir, capabilities)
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
    fn admits_access(&self, offset: i64, width: Span) -> bool {
        (**self).admits_access(offset, width)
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
    fn admits_write(&self, offset: i64, width: Span) -> bool {
        (**self).admits_write(offset, width)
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
    fn transform(
        &self,
        ir: &mut Ir,
        capabilities: &Capabilities,
    ) -> Result<()> {
        (**self).transform(ir, capabilities)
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
