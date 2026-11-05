//! Which machine one record runs on.
//!
//! A record is placed, and the program follows its records. One `.poly` image
//! is meant to reach whatever is present (a kernel program, a synthesised
//! design, a WebAssembly module, a host body), and the unit of that choice is
//! a body, because a body is the smallest thing entered from elsewhere. So a
//! backend takes the machines that are available and a policy in place of one
//! machine, and asks the policy once per record.
//!
//! # Why the policy is handed to the backend and kept off the IR
//!
//! The other home for this decision is the IR: a [`crate::plugin::Plugin`]
//! walks every step, and marking each record with the machine it belongs on
//! would be one more step of that walk. It is the wrong home, for two reasons
//! that are both about what each stage knows.
//!
//! A plugin names no [`crate::machine::Machine`] (that is the rule that keeps
//! a check apart from every code generator), so a plugin chooses between no
//! machines at all, having seen none. And [`::polyasm_format::ir::Program`]
//! has nowhere to write the answer: a `Step` carries an opcode, registers,
//! immediates and a target, and adding a machine to it would put a target's
//! name inside the one representation that exists to be target-neutral.
//!
//! What a plugin *does* is establish facts: whether a record's memory is
//! static, whether it touches a float, whether it is safe under a kernel's
//! program checker. Those facts are what [`Demands`] carries, and they are
//! read off the steps rather than declared. The split is that the plugin
//! establishes and the policy places.
//!
//! # A request orders and an established fact decides
//!
//! An image says which conditions each of its records satisfies, and which
//! machine it would rather they ran on. That value carries zero trust:
//! whoever produced the image wrote it, and once the image is a file it is
//! bytes anyone forges at will. A record spells it in two bytes, the claims
//! and the architecture, and it is one [`::polyasm_format::ir::Request`]: the
//! claims arrive here as [`Demands::requested`], and the architecture is read
//! from [`::polyasm_format::ir::Program::request`] by whoever assembles the
//! machine list. Both halves are an *offload request* (something a policy
//! weighs when deciding which machine is worth trying), and a request stays a
//! wish. What a machine is chosen on is [`Demands::proven`], which is what
//! something that read the record's own steps is prepared to state.
//! [`Demands::met_by`] reads that set alone, and where the two disagree the
//! request loses.
//!
//! `polylogy_graph::placement::Requested` is the policy that reads the
//! request, and it reads it for exactly one thing: which of the offered
//! machines is asked *first*. What says yes is still [`Demands::met_by`], so
//! a forged claim buys a machine a question and leaves the answer to the
//! walk. A claim reorders the search and keeps its length, which is what
//! makes a lie cost speed while correctness holds.
//!
//! # Where the policies live
//!
//! This module holds the boundary: the [`Placement`] trait, the question it
//! is asked as [`Asked`], what a record needs as [`Demands`], the answer as
//! [`Placed`], the `()` baseline and the `&mut T` and `Box<T>` forwarding
//! implementations. Every concrete policy (first fit, one machine for
//! everything, the requested order, the inspected decision journal, the
//! stepping lane, the per-call offload score and the device pool) lives in
//! `polylogy_graph::placement`, the placement crate, so a runtime composes
//! one from there.
//!
//! # A record nothing accepts runs all the same
//!
//! [`Placed::Interpreted`] is an ordinary answer. A record no machine takes
//! is still a record the program runs, and an interpreter needs no machine at
//! all. It issues no directive, so a target has nothing to stop. That is what
//! makes a placement total: every record has somewhere to go, and every
//! program the policy answers for runs.

use ::alloc::boxed::Box;
use ::polyasm_format::ir::{Attributes, Program};
use ::wasm_direct_core::primitive::ShortPrimitive;

use crate::capability::{Capabilities, Instructions};

::bitflags::bitflags! {
    /// What one record's own steps ask for.
    ///
    /// A set, because a record asks for all of these at once: a body that
    /// divides and reaches the host names both, and seven `bool`s beside each
    /// other made every reader spell the overlap out by hand. Read off the
    /// steps, so every member is a fact about the body and each one is
    /// established rather than wished.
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
        /// The walk raises it and [`Demands::met_by`] reads it against
        /// [`crate::capability::Instructions::ATOMIC`], so a record of
        /// atomics lands on a machine with an atomic lane, and a machine
        /// lacking one is passed over at placement rather than stopping the
        /// record one directive later.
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
    /// holds the file rewrites them at will, so a policy reads them to decide
    /// which machines are worth weighing and decides acceptance from
    /// [`Demands::proven`] alone. [`Demands::met_by`] leaves this field
    /// unread, which is the enforcement rather than the convention.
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
    /// here weighs: `polylogy_graph::placement::Requested` compares this
    /// against [`Capabilities::demanded`], which is an [`Attributes`] set
    /// too, and [`Demands::met_by`] compares the established set against it.
    /// So `arch::Npu` and `arch::Gpu` reach this field as the one
    /// [`Attributes::ACCELERATOR`] they both claim, and the target they
    /// differ by is read from [`::polyasm_format::ir::Program::request`] by
    /// whatever assembles the machine list, which is the host's own. A
    /// request read here therefore names a *kind* of target and leaves the
    /// device open, and that costs nothing: the device is chosen by the
    /// established set and by what the caller offered.
    pub requested: Attributes,
    /// What a walk over this record's own steps established about it.
    ///
    /// The verdict, and the only attribute set anything is allowed to rely on.
    /// It is empty unless something read the record and said otherwise, so a
    /// build with no plugins establishes nothing, and every machine that
    /// demands a condition declines every record.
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

    /// Whether one machine spells everything this record asks for.
    ///
    /// Every demand is read, and that is a matter of totality rather than
    /// thoroughness. A placement is total when the machine it answers
    /// actually receives the record, so a demand left unread here becomes a
    /// body placed on a device that stops it one directive later, which turns
    /// a placement from a certainty into an attempt.
    ///
    /// [`Demands::requested`] stays unread here, by design. It is what the
    /// image asked for, and an image is bytes: a machine chosen because the
    /// bytes said so is a machine chosen by whoever last edited the file.
    /// What is read instead is [`Demands::proven`], which is what a walk over
    /// the record's own steps established, and it is read against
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
        if let Some(design) = capabilities.design
            && self.needs.contains(Needs::INDIRECT_CALL)
            && design.synthesised
        {
            return false;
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
/// One argument in place of five. Named fields keep their order by name, so a
/// literal record handed where the caller's machine belongs fails to compile,
/// and a field added here reaches every forwarding implementation, every
/// policy and every caller that asks a policy directly without a single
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
    /// anything relies on, so a policy skips the walk and reads past the
    /// image's own word.
    pub demands: &'a Demands,

    /// What each machine says of itself, in the order the caller holds them.
    ///
    /// An answer of [`Placed::Machine`] indexes this slice.
    pub offers: &'a [Capabilities],

    /// Where the caller of this record landed.
    ///
    /// A cost model reads the boundary it would be paying for. Without it a
    /// policy weighs what a device does with a body and leaves out what
    /// crossing to it costs, and a placement that omits the boundary is the
    /// one that moves work it should have left at home. A record nothing
    /// calls (the entry) is asked with [`crate::consts::DEFAULT_MACHINE`],
    /// because that is where a program begins.
    pub from: usize,
}

/// How one program's records are spread over the machines that are present.
///
/// The IR is a parameter of the trait rather than of the method, so a policy
/// that weighs one is written against the program type it weighs and every
/// other policy ignores it at no cost.
pub trait Placement<P: Program + ?Sized = ()> {
    /// Names this policy.
    fn name(&self) -> &str;

    /// Answers where one record runs.
    ///
    /// The answer is total: a record nothing takes is
    /// [`Placed::Interpreted`], which is where a body goes when every
    /// accelerator present lacks a spelling for it.
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed;
}

/// The policy that moves nothing.
///
/// Every record answers [`crate::consts::DEFAULT_MACHINE`], which is the
/// behaviour of a compilation offering exactly one target, and the behaviour
/// every other policy must beat to justify itself. The unit type is that
/// policy, as it is the empty program, the identity of plugin chaining, and
/// the machine an interpreter goes without.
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
    /// than any compilation, and a policy is compared against the best that
    /// moving nothing does, rather than against the worst.
    #[inline]
    fn machine_for(&self, _asked: Asked<'_, P>) -> Placed {
        Placed::Machine(crate::consts::DEFAULT_MACHINE.to_usize())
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
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        (**self).machine_for(asked)
    }
}

/// An owned box is the policy it holds.
///
/// The other half of keeping `dyn` to storage: a policy chosen at run time is
/// held as `Box<dyn Placement>` and still passed on by generic parameter.
impl<P: Program + ?Sized, T: Placement<P> + ?Sized> Placement<P> for Box<T> {
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        (**self).machine_for(asked)
    }
}
