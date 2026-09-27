//! Which machine one record runs on.
//!
//! A program is not placed; a record is. One `.poly` image is meant to reach
//! whatever is present (a kernel program, a synthesised design, a WebAssembly
//! module, a host body), and the unit of that choice is a body, because a body
//! is the smallest thing that can be entered from elsewhere. So a backend does
//! not take a machine. It takes the machines that are available and a policy,
//! and asks the policy once per record.
//!
//! # Why the policy is handed to the backend and not annotated onto the IR
//!
//! The other place this decision could live is the IR: a
//! [`crate::plugin::Plugin`] walks every step, and could mark each
//! record with the machine it belongs on. It is the wrong home, for two
//! reasons that are both about what each stage may know.
//!
//! A plugin may not name a [`crate::machine::Machine`] (that is the rule that
//! keeps a check from being written against a code generator), so a plugin
//! cannot choose between machines it is not allowed to see. And
//! [`::polyasm_format::ir::Program`] has nowhere to write the answer: a `Step`
//! carries an opcode, registers, immediates and a target, and adding a machine
//! to it would put a target's name inside the one representation that exists to
//! be target-neutral.
//!
//! What a plugin *can* do is prove things, and it does: whether a
//! record's memory is static, whether it touches a float, whether it is safe
//! under a kernel verifier. Those proofs are what [`Demands`] carries, and
//! they are read off the steps rather than declared. The split is that the
//! plugin proves and the policy places.
//!
//! # A request is not a proof
//!
//! An image may say which conditions each of its records satisfies, and which
//! machine it would rather they ran on. That value has no trust at all:
//! whoever produced the image wrote it, and once the image is a file it is
//! bytes anyone may forge. A record spells it in two bytes, the claims and the
//! architecture, and it is one [`::polyasm_format::ir::Request`]: the claims
//! arrive here as [`Demands::requested`], and the architecture is read from
//! [`::polyasm_format::ir::Program::request`] by whoever assembles the machine
//! list. Both halves are an *offload request* (something a policy may weigh
//! when deciding which machine is worth trying), and never evidence. What a
//! machine is allowed to be chosen on is [`Demands::proven`], which is what
//! something that read the record's own steps is prepared to state.
//! [`Demands::met_by`] reads the proof and not the request, and where the two
//! disagree the request loses.
//!
//! [`Requested`] is the policy that reads the request, and it reads it for
//! exactly one thing: which of the offered machines is asked *first*. What
//! says yes is still [`Demands::met_by`], so a forged claim buys a machine a
//! question and never an answer, and every machine the claim did not name is
//! asked afterwards all the same. A claim reorders the search and never
//! shortens it, which is the whole of what a request is allowed to do: the
//! machines that will take a record are the proof's to name, and a record
//! whose claim points at a machine that refuses it lands exactly where a
//! build that read no claim at all would have put it. That is what makes a
//! lie cost speed and never correctness.
//!
//! # What the decision leaves behind
//!
//! [`Decision`] is one record's placement beside the two attribute sets that
//! produced it, and [`Inspected`] is the policy wrapper that writes one per
//! record into a [`Journal`] while the ordinary placement runs. A reader
//! asking why a body is where it is reads the request, the proof and the
//! answer on one line, which is the difference between a placement that can
//! be checked and a placement that has to be believed.
//!
//! # Nothing accepting a record is not a failure
//!
//! [`Placed::Interpreted`] is an ordinary answer. A record no machine will take
//! is still a record the program has to be able to run, and an interpreter
//! needs no machine at all. It issues no directive, so there is nothing for a
//! target to refuse. That is what makes a placement total: every record has
//! somewhere to go, and the policy never has to answer that a program cannot
//! run.

use ::alloc::boxed::Box;
use ::polyasm_format::ir::{Attributes, Program};
use ::wasm_direct_core::primitive::ShortPrimitive;

use crate::capability::{Capabilities, Instructions};

::bitflags::bitflags! {
    /// What one record's own steps ask for.
    ///
    /// A set, because a record asks for all of these at once and not one of
    /// them: a body that divides and reaches the host names both, and seven
    /// `bool`s beside each other made every reader spell the overlap out by
    /// hand. Read off the steps, so every member is a fact about the body and
    /// never a wish.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
    pub struct Needs: u8 {
        /// Some step is a floating one.
        const FLOATING = 1 << 0;

        /// Some step is a vector one.
        const VECTOR = 1 << 1;

        /// Some step is an atomic one.
        ///
        /// Raised off the registry's own memory column: an opcode whose
        /// [`::polyasm_format::access::Access::atomic`] names an operation is
        /// indivisible, and the fence is here too although it addresses
        /// nothing, because a machine with no atomic lane has nothing to
        /// order with it either.
        ///
        /// Nothing set this and nothing read it once, and the walk and the
        /// test were both absent, so a record of nothing but atomics was
        /// placed on a machine that refuses every one of them and the refusal
        /// arrived one directive later. What it is tested against is
        /// [`crate::capability::Instructions::ATOMIC`], which had to be named
        /// before this could be read at all.
        const ATOMIC = 1 << 2;

        /// Some step divides.
        const DIVIDE = 1 << 3;

        /// Some step reaches the host.
        const HOST_CALL = 1 << 4;

        /// Some step enters a record a register named.
        const INDIRECT_CALL = 1 << 5;
    }
}

/// What one record needs of whatever runs it.
///
/// Read off the record's own steps, so every field is a fact about the body
/// and no wish. A member absent from [`Demands::needs`] means the record is
/// walked and nothing in it asked for that.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Demands {
    /// The record these demands are read from, and `None` where nothing is
    /// read: the empty set of demands names no record, because a record
    /// ordinal that stood for "no record" would be a sentinel.
    pub record: Option<u32>,
    /// What the record's own steps ask for.
    pub needs: Needs,
    /// The widest single access the record makes, in bytes.
    pub widest_access: u32,
    /// How many steps the record carries once the passes are done.
    pub steps: u32,
    /// What the image *claimed* this record satisfies.
    ///
    /// Zero trust. Whoever produced the image wrote these bits and whoever
    /// holds the file may rewrite them, so a policy may read them to decide
    /// which machines are worth weighing and may never read them to decide
    /// that a machine will accept the record. [`Demands::met_by`] does not
    /// look at this field at all, which is the enforcement rather than the
    /// convention.
    ///
    /// # The road it arrives by
    ///
    /// A guest names a property and an architecture at a value it holds,
    /// `offload::<Accelerator, arch::Npu, _>(body)`, and both halves travel:
    /// `polyasm`'s `Property::REQUEST` and `Architecture::REQUEST` are the
    /// two bridges from types the compiler checks to bytes a file carries,
    /// and `Accelerator::REQUEST` is [`Attributes::ACCELERATOR`]. The pair is
    /// written onto the record the linker gave that body's name
    /// (`Image::request_offload`) as one [`::polyasm_format::ir::Request`],
    /// encoded as the two requested bytes of a function record — the claims
    /// at offset 5 and the architecture at offset 6 — decoded back by
    /// [`crate::portable::decode`], and read as
    /// [`::polyasm_format::ir::Program::request`], which is the one place a
    /// whole request enters a walk.
    ///
    /// **This field is the claims half alone.** The claims are what a
    /// condition is spelled as, and a condition is the only thing anything
    /// here weighs: [`Requested`] compares this against
    /// [`Capabilities::demanded`], which is an [`Attributes`] set too, and
    /// [`Demands::met_by`] compares the proof against the same. So
    /// `arch::Npu` and `arch::Gpu` reach this field as the one
    /// [`Attributes::ACCELERATOR`] they both claim, and the target they
    /// differ by is read from [`::polyasm_format::ir::Program::request`] by
    /// whatever assembles the machine list, which is the host's own. A
    /// request read here therefore names a *kind* of target and never a
    /// device, and that costs nothing: the device is chosen by the proof and
    /// by what the caller offered.
    pub requested: Attributes,
    /// What a walk over this record's own steps established about it.
    ///
    /// The verdict, and the only attribute set anything is allowed to rely on.
    /// It is empty unless something read the record and said otherwise, so a
    /// build with no plugins proves nothing, and every machine that demands a
    /// condition declines every record.
    pub proven: Attributes,
}

impl Demands {
    /// The demands of a record that asks for nothing beyond arithmetic.
    pub const NONE: Self = Self {
        record: None,
        needs: Needs::empty(),
        widest_access: 0,
        steps: 0,
        requested: Attributes::NONE,
        proven: Attributes::NONE,
    };

    /// Whether one machine can spell everything this record asks for.
    ///
    /// Every demand is read, and that is not a matter of thoroughness. A
    /// placement is only total if the machine it answers actually receives the
    /// record, so a demand left unread here becomes a body placed on a device
    /// that refuses it one directive later, which turns a placement from a
    /// proof into an attempt.
    ///
    /// [`Demands::requested`] is not read here and must not become read here.
    /// It is what the image asked for, and an image is bytes: a machine chosen
    /// because the bytes said so is a machine chosen by whoever last edited
    /// the file. What is read instead is [`Demands::proven`], which is what a
    /// walk over the record's own steps established, and it is read against
    /// [`Capabilities::demanded`], which is every condition the machine and
    /// the plugins it stands on ask for together.
    #[inline]
    pub const fn met_by(&self, capabilities: &Capabilities) -> bool {
        if self.needs.contains(Needs::FLOATING)
            && !capabilities.instructions.contains(Instructions::FLOATING)
        {
            return false;
        }
        if self.needs.contains(Needs::VECTOR)
            && !capabilities.instructions.contains(Instructions::VECTOR128)
        {
            return false;
        }
        if self.needs.contains(Needs::DIVIDE)
            && !capabilities
                .instructions
                .contains(Instructions::INTEGER_DIVIDE)
        {
            return false;
        }
        if self.needs.contains(Needs::ATOMIC)
            && !capabilities.instructions.contains(Instructions::ATOMIC)
        {
            return false;
        }
        if self.needs.contains(Needs::HOST_CALL) && capabilities.bare() {
            return false;
        }
        if let Some(design) = capabilities.design {
            if self.needs.contains(Needs::INDIRECT_CALL) && design.synthesised {
                return false;
            }
        }
        if self.widest_access > capabilities.windows.max_access_bytes
            && capabilities.windows.max_access_bytes != 0
        {
            return false;
        }
        if !self.proven.contains(capabilities.demanded()) {
            return false;
        }
        true
    }
}

/// Where one record is placed.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Placed {
    /// On no machine: it is stepped rather than compiled.
    #[default]
    Interpreted,
    /// On the machine at this index of the ones that are offered.
    Machine(usize),
}

impl Placed {
    /// Answers the machine this names, where it names one.
    #[inline]
    pub const fn machine(&self) -> Option<usize> {
        match self {
            Self::Interpreted => None,
            Self::Machine(index) => Some(*index),
        }
    }
}

/// One record, asked about once.
///
/// One argument and not five. Two of the five were plain integers of different
/// widths, so a call that handed a literal record where the caller's machine
/// belongs type-checked and asked about the wrong body from the wrong place;
/// and the five were re-typed at every forwarding implementation and every
/// test that asks a policy directly. Named fields cannot be handed over in the
/// other order, and a field added here reaches every policy without a single
/// signature being re-typed.
pub struct Asked<'a, P: Program + ?Sized> {
    /// The program the record belongs to.
    ///
    /// A cost model has to read what it is moving: how long the body is, what
    /// it reaches, what the image claims of it.
    pub program: &'a P,

    /// The record being placed, in the program's own numbering.
    pub record: u32,

    /// What a walk over that body established.
    ///
    /// Including the verdict a plugin reaches, which is the only attribute set
    /// anything may rely on, so a policy neither repeats the walk nor has to
    /// trust the image's own word.
    pub demands: &'a Demands,

    /// What each machine says of itself, in the order the caller holds them.
    ///
    /// An answer of [`Placed::Machine`] indexes this slice.
    pub offers: &'a [Capabilities],

    /// Where the caller of this record landed.
    ///
    /// A cost model reads the boundary it would be paying for. Without it a
    /// policy could weigh what a device does with a body and never what
    /// crossing to it costs, and a placement that omits the boundary is the
    /// one that moves work it should have left at home. A record nothing
    /// calls (the entry) is asked with [`crate::consts::DEFAULT_MACHINE`],
    /// because that is where a program begins.
    pub from: usize,
}

/// How one program's records are spread over the machines that are present.
///
/// The IR is a parameter of the trait and not of the method, so a policy that
/// weighs one is written against the program type it weighs and every other
/// policy ignores it at no cost.
pub trait Placement<P: Program + ?Sized = ()> {
    /// Names this policy.
    fn name(&self) -> &str;

    /// Answers where one record runs.
    ///
    /// The answer is total: a record nothing will take is
    /// [`Placed::Interpreted`], which is where a body goes when no accelerator
    /// present can spell it.
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed;
}

/// The policy that moves nothing.
///
/// Every record answers [`crate::consts::DEFAULT_MACHINE`], which is the
/// behaviour of a compilation offering exactly one target, and the behaviour
/// every other policy must beat to justify itself. The unit type is that
/// policy, as it is the empty program, the identity of plugin chaining, and
/// the machine an interpreter does not have.
impl<P: Program + ?Sized> Placement<P> for () {
    /// Names itself `"()"`, the type's own spelling, so a report that lists the
    /// policy in force shows the baseline by the same name the source uses.
    #[inline]
    fn name(&self) -> &str {
        "()"
    }

    /// Answers [`crate::consts::DEFAULT_MACHINE`] for every record, ignoring
    /// both the demands and the offers.
    ///
    /// Answering `Placed::Interpreted` instead would make the baseline slower
    /// than any compilation, and a policy has to be compared against the best
    /// that moving nothing can do, not against the worst.
    #[inline]
    fn machine_for(&self, _asked: Asked<'_, P>) -> Placed {
        Placed::Machine(crate::consts::DEFAULT_MACHINE.to_usize())
    }
}

/// The policy that takes the first machine that can spell a record.
///
/// The order of the machines is the whole of the preference, which makes it the
/// caller's to state: a caller that wants a kernel program tried before a
/// module offers them in that order. What it is not is a cost model (it weighs
/// nothing), and that is why it is the default rather than the recommendation.
#[derive(Copy, Clone, Debug, Default)]
pub struct FirstFit;

impl<P: Program + ?Sized> Placement<P> for FirstFit {
    /// Names itself `"first-fit"`, which is the whole of the policy: a reader
    /// who sees this name knows the machine order is the decision.
    #[inline]
    fn name(&self) -> &str {
        "first-fit"
    }

    /// Takes the first machine whose capabilities meet the record's demands.
    ///
    /// Scanning in the caller's order and stopping at the first fit is what
    /// makes the machine order the preference: nothing here weighs one
    /// machine against another, so a caller that wants a different answer
    /// supplies a different order, with the policy unchanged.
    ///
    /// A record no machine can spell answers `Placed::Interpreted` rather than
    /// falling back to the default machine, because the default is a machine
    /// like any other and it stands offered and declined.
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        for (index, capabilities) in asked.offers.iter().enumerate() {
            if asked.demands.met_by(capabilities) {
                return Placed::Machine(index);
            }
        }
        Placed::Interpreted
    }
}

/// The policy that puts every record on one machine.
///
/// What every backend did before there is a choice, kept so that a caller
/// with one machine states that rather than being given a search over a slice
/// of one. Its default is [`crate::consts::DEFAULT_MACHINE`], which is the
/// machine every caller offers.
#[derive(Copy, Clone, Debug)]
pub struct Everything {
    /// The machine every record goes to.
    pub machine: usize,
}

impl Default for Everything {
    /// Targets [`crate::consts::DEFAULT_MACHINE`], the one index every caller
    /// is required to supply, so the default is always in range.
    #[inline]
    fn default() -> Self {
        Self {
            machine: crate::consts::DEFAULT_MACHINE.to_usize(),
        }
    }
}

impl<P: Program + ?Sized> Placement<P> for Everything {
    /// Names itself `"everything"` without naming the machine, so the name
    /// stays stable while the target is configured.
    #[inline]
    fn name(&self) -> &str {
        "everything"
    }

    /// Answers the configured machine, or `Placed::Interpreted` when the caller
    /// offered fewer machines than that index.
    ///
    /// The bounds check is here, well after construction, because the offers
    /// arrive per call: the same policy value is valid against one caller's
    /// machine list and out of range against another's, and refusing at
    /// construction could not have known that.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        if self.machine < asked.offers.len() {
            Placed::Machine(self.machine)
        } else {
            Placed::Interpreted
        }
    }
}

/// The policy that lets an image's request order the search and never decide
/// it.
///
/// A guest that wants a body offloaded writes the conditions it believes that
/// body satisfies, and the image carries them to [`Demands::requested`].
/// **Every one of those bits is assumed to be a lie.** They are read here for
/// exactly one thing: which of the offered machines is asked first. What
/// decides whether a machine takes the record is [`Demands::met_by`], which
/// reads [`Demands::proven`] and never the request, so a forged claim buys a
/// machine a question and never an answer.
///
/// # The two passes
///
/// A machine states what it needs shown about a body before it will take one,
/// as [`Capabilities::demanded`]. The request names the conditions the guest
/// says its body meets, so the machines the request is about are the ones
/// whose demands the request covers, and they are asked first:
///
/// 1. Every machine that demands something the claim names, in the caller's
///    order. A record that claims nothing is about no machine, so this pass
///    asks none and an image with no hint in it goes straight to the second.
/// 2. Every machine offered, in the caller's order. This is exactly
///    [`FirstFit`], and it is what the record would have got from a build that
///    read no claim at all.
///
/// Both passes ask [`Demands::met_by`] and nothing else, so the claim moves a
/// record only among the machines the proof already admits. A record no
/// machine will take answers [`Placed::Interpreted`], the ordinary answer for
/// a record nothing took, and the same image places a body on an accelerator
/// where one is offered and steps it where none is, with nothing in the image
/// changing between the two.
///
/// # Why the second pass is not optional
///
/// Without it the claim decides something after all: a record whose claim
/// points at a machine that refuses it would be stepped although a machine
/// standing right there would have compiled it, so writing one bit would cost
/// a body its compilation. The guest would then hold a lever over the
/// placement of every record it is willing to lie about, which is the
/// authority this whole module exists to deny it. With it, a lie costs the
/// accelerator it asked for and nothing else: the answer falls back to the
/// one the proof alone gives.
///
/// # Why this cannot be made to trust the request
///
/// Both halves are needed and neither is sufficient. Dropping the ordering
/// gives [`FirstFit`], which sends every body to the first machine that can
/// spell it and never honours a request at all. Dropping [`Demands::met_by`]
/// gives a machine chosen by whoever last edited the file. The order runs
/// first and the proof runs second, and the second is the only one that can
/// say yes.
#[derive(Copy, Clone, Debug, Default)]
pub struct Requested;

impl<P: Program + ?Sized> Placement<P> for Requested {
    /// Names itself `"requested"`, after the field it reads and the only use
    /// it makes of it.
    #[inline]
    fn name(&self) -> &str {
        "requested"
    }

    /// Asks the machines the request is about, then asks them all.
    ///
    /// The same test ends both passes, so the second can only answer a
    /// machine the first would have answered had the claim named it. Nothing
    /// here reads [`Demands::requested`] after the first pass, and nothing in
    /// either pass reads it for anything but the order.
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        let claimed = asked.demands.requested;
        for (index, capabilities) in asked.offers.iter().enumerate() {
            let asks_for = capabilities.demanded();
            if asks_for.is_empty() || !claimed.contains(asks_for) {
                continue;
            }
            if asked.demands.met_by(capabilities) {
                return Placed::Machine(index);
            }
        }
        for (index, capabilities) in asked.offers.iter().enumerate() {
            if asked.demands.met_by(capabilities) {
                return Placed::Machine(index);
            }
        }
        Placed::Interpreted
    }
}

/// One record's placement beside the two attribute sets that produced it.
///
/// A placement is a decision taken per record out of three values, and two of
/// them disappear the moment the answer is written into a slice of
/// [`Placed`]. That is enough to run a program and not enough to check one: a
/// reader asking why a body is on the host cannot tell a body that asked for
/// nothing from a body that asked for an accelerator and failed to prove it,
/// although those are opposite states of the same system. This carries all
/// three together, so the question has an answer that does not require
/// re-running the walk.
///
/// It is a statement of what happened and never an input: nothing reads a
/// `Decision` to place anything, and [`Demands::met_by`] cannot see one.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Decision {
    /// The record placed, in the program's own numbering, and `None` where
    /// the demands named no record.
    pub record: Option<u32>,
    /// What the image claimed, copied from [`Demands::requested`].
    pub requested: Attributes,
    /// What the walk established, copied from [`Demands::proven`].
    pub proven: Attributes,
    /// Where the policy put the record.
    pub placed: Placed,
}

impl Decision {
    /// Answers the decision one policy's answer and one record's demands make
    /// together.
    #[inline]
    pub const fn of(demands: &Demands, placed: Placed) -> Self {
        Self {
            record: demands.record,
            requested: demands.requested,
            proven: demands.proven,
            placed,
        }
    }

    /// Whether the request was honoured: a machine was asked for and a
    /// machine was given.
    ///
    /// Not a judgement of the placement. A record that asked for nothing and
    /// was compiled answers `false` here, and so does a record that asked for
    /// an accelerator and proved nothing, which is why the two attribute sets
    /// stand beside this rather than behind it.
    #[inline]
    pub const fn honoured(&self) -> bool {
        !self.requested.is_empty() && self.placed.machine().is_some()
    }
}

/// Writes one decision the way a reader reads it: one line, three answers.
///
/// `record 3 requested ACCELERATOR proven STATIC_MEMORY placed machine 1`, and
/// `none` for an attribute set that is empty, a record that names nothing and
/// a body that took no machine. The flag names are the format's own spelling,
/// so the line says the same words the guest's source and the machine's
/// demands do.
impl ::core::fmt::Display for Decision {
    fn fmt(
        &self,
        into: &mut ::core::fmt::Formatter<'_>,
    ) -> ::core::fmt::Result {
        match self.record {
            Some(record) => write!(into, "record {record}")?,
            None => write!(into, "record none")?,
        }
        write!(into, " requested ")?;
        spell(self.requested, into)?;
        write!(into, " proven ")?;
        spell(self.proven, into)?;
        match self.placed {
            Placed::Interpreted => write!(into, " placed none"),
            Placed::Machine(index) => write!(into, " placed machine {index}"),
        }
    }
}

/// Writes one attribute set by the names the format declares.
///
/// The names come from the format's own flag declarations rather than from a
/// table here, so a claim this build gives a meaning cannot be printed under
/// a name that is out of step with the bit.
fn spell(
    set: Attributes,
    into: &mut ::core::fmt::Formatter<'_>,
) -> ::core::fmt::Result {
    if set.is_empty() {
        return write!(into, "none");
    }
    let mut first = true;
    for (name, _) in set.iter_names() {
        if !first {
            write!(into, "|")?;
        }
        first = false;
        write!(into, "{name}")?;
    }
    Ok(())
}

/// Where the decisions are written down.
///
/// A policy is asked through `&self`, so a policy that records anything needs
/// somewhere outside itself to record it, and this is that place. It is the
/// caller's: a build that wants no record offers none, and one that does
/// holds this across a settlement and reads it afterwards.
///
/// A write that cannot take the borrow is counted rather than dropped in
/// silence and never panics, because a journal that quietly loses entries
/// would make a placement look inspected while it is not. Nothing in this
/// module holds the borrow across a call into a policy, so the count is zero
/// for every caller that does not hand the same journal to a policy that
/// reads it while it is being written.
#[derive(Debug, Default)]
pub struct Journal {
    /// The decisions, in the order the policy answered them.
    entries: ::core::cell::RefCell<::alloc::vec::Vec<Decision>>,
    /// How many writes found the borrow held.
    missed: ::core::cell::Cell<u32>,
}

impl Journal {
    /// A journal that has been told nothing.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: ::core::cell::RefCell::new(::alloc::vec::Vec::new()),
            missed: ::core::cell::Cell::new(0),
        }
    }

    /// Writes one decision down.
    #[inline]
    pub fn write(&self, decision: Decision) {
        match self.entries.try_borrow_mut() {
            Ok(mut entries) => entries.push(decision),
            Err(_) => self.missed.set(self.missed.get().saturating_add(1)),
        }
    }

    /// Answers every decision written so far.
    ///
    /// `None` while the journal is being written, which a reader outside a
    /// policy never sees, because a decision is written and the borrow
    /// released before the policy answers its caller.
    #[inline]
    #[must_use]
    pub fn read(&self) -> Option<::alloc::vec::Vec<Decision>> {
        self.entries
            .try_borrow()
            .ok()
            .map(|entries| entries.clone())
    }

    /// Answers one record's decision, the last one written for it.
    ///
    /// A settlement asks about a record once, so the last is the only one;
    /// a caller that re-settles a program into the same journal reads the
    /// answer its latest settlement gave.
    #[inline]
    #[must_use]
    pub fn about(&self, record: u32) -> Option<Decision> {
        let entries = self.entries.try_borrow().ok()?;
        entries
            .iter()
            .rev()
            .find(|decision| decision.record == Some(record))
            .copied()
    }

    /// How many writes found the borrow held and were counted instead.
    ///
    /// A journal with a count above zero is a journal missing that many
    /// decisions, and a reader checking a placement has to know that before
    /// it reads what is there.
    #[inline]
    #[must_use]
    pub fn missed(&self) -> u32 {
        self.missed.get()
    }
}

/// The policy that answers what another policy answers and writes it down.
///
/// The placement is the one being inspected and not one of this wrapper's
/// making: it forwards the question, forwards the answer, and writes the
/// request, the proof and the answer into a [`Journal`] on the way past. So a
/// build gets a record of its decisions by wrapping the policy it already
/// uses, with nothing in the backend, the walk or [`Demands::met_by`]
/// changing to allow it.
pub struct Inspected<'a, L> {
    /// The policy that decides.
    pub policy: L,
    /// Where the decisions are written.
    pub journal: &'a Journal,
}

impl<'a, L> Inspected<'a, L> {
    /// Wraps one policy over one journal.
    #[inline]
    pub const fn over(policy: L, journal: &'a Journal) -> Self {
        Self { policy, journal }
    }
}

impl<P: Program + ?Sized, L: Placement<P>> Placement<P> for Inspected<'_, L> {
    /// Names the policy being inspected, because that is what decided.
    #[inline]
    fn name(&self) -> &str {
        self.policy.name()
    }

    /// Asks the policy, writes the answer down, and answers the same.
    ///
    /// The demands are read for the record after the answer is taken, so
    /// what is written is the values the policy was actually asked with.
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        let Asked {
            program,
            record,
            demands,
            offers,
            from,
        } = asked;
        let placed = self.policy.machine_for(Asked {
            program,
            record,
            demands,
            offers,
            from,
        });
        self.journal.write(Decision {
            record: Some(record),
            ..Decision::of(demands, placed)
        });
        placed
    }
}

/// An exclusive borrow is the policy it borrows.
///
/// A policy is asked once per record, so the cost of the boundary is the whole
/// question: taking it by generic parameter keeps the answer monomorphised
/// while `dyn` stays available for a runtime that has to store several unlike
/// policies together.
impl<P: Program + ?Sized, T: Placement<P> + ?Sized> Placement<P> for &mut T {
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        (**self).machine_for(asked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers the demands of a record that asks for one thing.
    fn asking(needs: Needs) -> Demands {
        Demands {
            needs,
            ..Demands::NONE
        }
    }

    /// Answers a machine that spells everything but what `without` names.
    fn spelling(without: Instructions) -> Capabilities {
        Capabilities {
            instructions: Capabilities::NATIVE.instructions.difference(without),
            ..Capabilities::NATIVE
        }
    }

    /// A record of indivisible steps does not reach a machine with no atomic.
    ///
    /// The gate this demand had none of. Both halves are asserted, because a
    /// test that only showed the refusal would pass against a reader that
    /// refuses every record, and it is the difference between the two answers
    /// that is the gate.
    #[test]
    fn a_record_of_atomics_is_refused_by_a_machine_that_spells_none() {
        let record = asking(Needs::ATOMIC);

        assert!(
            !record.met_by(&spelling(Instructions::ATOMIC)),
            "a record of indivisible steps reached a machine with no atomic",
        );
        assert!(
            record.met_by(&spelling(Instructions::empty())),
            "a record of indivisible steps was kept from a machine that \
             spells them",
        );
    }

    /// A record that asks for nothing reaches every machine.
    #[test]
    fn a_record_that_asks_for_nothing_reaches_a_machine_that_spells_little() {
        assert!(Demands::NONE.met_by(&spelling(Instructions::all())));
    }
}

/// An owned box is the policy it holds.
///
/// The other half of keeping `dyn` to storage: a policy chosen at run time is
/// held as `Box<dyn Placement>` and still passed on by generic parameter.
impl<P: Program + ?Sized, T: Placement<P> + ?Sized> Placement<P> for Box<T> {
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        (**self).machine_for(asked)
    }
}
