//! Which machine one record runs on.
//!
//! A program is not placed; a record is. One `.poly` image is meant to reach
//! whatever is present -- a kernel program, a synthesised design, a
//! WebAssembly module, a host body -- and the unit of that choice is a body,
//! because a body is the smallest thing that can be entered from elsewhere.
//! So a backend does not take a machine. It takes the machines that are
//! available and a policy, and asks the policy once per record.
//!
//! # Why the policy is handed to the backend and not annotated onto the IR
//!
//! The other place this decision could live is the IR: a
//! [`crate::plugin::Plugin`] walks every step already, and could mark each
//! record with the machine it belongs on. It is the wrong home, for two
//! reasons that are both about what each stage may know.
//!
//! A plugin may not name a [`crate::machine::Machine`] -- that is the rule
//! that keeps a check from being written against a code generator -- so a
//! plugin cannot choose between machines it is not allowed to see. And
//! [`::polyasm_format::ir::Program`] has nowhere to write the answer: a
//! `Step` carries an opcode, registers, immediates and a target, and adding a
//! machine to it would put a target's name inside the one representation that
//! exists to be target-neutral.
//!
//! What a plugin *can* do is prove things, and it already does: whether a
//! record's memory is static, whether it touches a float, whether it is safe
//! under a kernel verifier. Those proofs are what [`Demands`] carries, and
//! they are read off the steps rather than declared. The split is that the
//! plugin proves and the policy places.
//!
//! # A request is not a proof
//!
//! An image may say which conditions each of its records satisfies. That value
//! has no trust at all: whoever produced the image wrote it, and once the
//! image is a file it is bytes anyone may forge. It arrives here as
//! [`Demands::requested`] and it is an *offload request* -- something a policy
//! may weigh when deciding which machine is worth trying -- and never
//! evidence. What a machine is allowed to be chosen on is
//! [`Demands::proven`], which is what something that read the record's own
//! steps was prepared to state. [`Demands::met_by`] reads the second and not
//! the first, and where the two disagree the request loses.
//!
//! # Nothing accepting a record is not a failure
//!
//! [`Placed::Interpreted`] is an ordinary answer. A record no machine will
//! take is still a record the program has to be able to run, and an
//! interpreter needs no machine at all -- it issues no directive, so there is
//! nothing for a target to refuse. That is what makes a placement total: every
//! record has somewhere to go, and the policy never has to answer that a
//! program cannot run.

use ::alloc::boxed::Box;
use ::polyasm_format::ir::Attributes;

use crate::capability::{Capabilities, Ground};

/// What one record needs of whatever runs it.
///
/// Read off the record's own steps, so every field is a fact about the body
/// rather than a wish. A field that is `false` means the record was walked and
/// nothing in it asked for that.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Demands {
    /// The record these demands were read from, and `None` where nothing was
    /// read: the empty set of demands names no record, because a record
    /// ordinal that stood for "no record" would be a sentinel.
    pub record: Option<u32>,
    /// Whether any step is a floating one.
    pub floating: bool,
    /// Whether any step is a vector one.
    pub vector: bool,
    /// Whether any step is an atomic one.
    pub atomic: bool,
    /// Whether any step is a bulk memory one.
    pub bulk_memory: bool,
    /// Whether any step divides.
    pub divide: bool,
    /// Whether any step reaches the host.
    pub host_call: bool,
    /// Whether any step enters a record a register named.
    pub indirect_call: bool,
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
    pub requested: Attributes,
    /// What a walk over this record's own steps established about it.
    ///
    /// The verdict, and the only attribute set anything is allowed to rely
    /// on. It is empty unless something read the record and said otherwise --
    /// so a build with no plugins proves nothing, and every machine that
    /// demands a condition declines every record.
    pub proven: Attributes,
}

impl Demands {
    /// The demands of a record that asks for nothing beyond arithmetic.
    pub const NONE: Self = Self {
        record: None,
        floating: false,
        vector: false,
        atomic: false,
        bulk_memory: false,
        divide: false,
        host_call: false,
        indirect_call: false,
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
    /// that refuses it one directive later -- which turns a placement from a
    /// proof into an attempt.
    ///
    /// A bulk memory step is the one demand with no test, and deliberately: a
    /// machine without a bulk instruction still runs the record, as the loop
    /// the backend expands it into. Every other field names something that has
    /// no expansion at all.
    ///
    /// [`Demands::requested`] is not read here and must not become read here.
    /// It is what the image asked for, and an image is bytes: a machine chosen
    /// because the bytes said so is a machine chosen by whoever last edited
    /// the file. What is read instead is [`Demands::proven`], which is what a
    /// walk over the record's own steps established.
    #[inline]
    pub const fn met_by(&self, capabilities: &Capabilities) -> bool {
        if self.floating && !capabilities.instructions.floating {
            return false;
        }
        if self.vector && !capabilities.instructions.vector128 {
            return false;
        }
        if self.divide && !capabilities.instructions.integer_divide {
            return false;
        }
        if self.host_call && matches!(capabilities.ground, Ground::Bare) {
            return false;
        }
        if let Some(design) = capabilities.design {
            if self.indirect_call && design.synthesised {
                return false;
            }
        }
        if self.widest_access > capabilities.windows.max_access_bytes
            && capabilities.windows.max_access_bytes != 0
        {
            return false;
        }
        if let Some(limit) = capabilities.instruction_limit {
            if self.steps > limit {
                return false;
            }
        }
        if capabilities.bounded_loops
            && !self.proven.contains(Attributes::BOUNDED_LOOPS)
        {
            return false;
        }
        true
    }
}

/// Where one record was placed.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Placed {
    /// On no machine: it is stepped rather than compiled.
    #[default]
    Interpreted,
    /// On the machine at this index of the ones that were offered.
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

/// How one program's records are spread over the machines that are present.
pub trait Placement {
    /// Names this policy.
    fn name(&self) -> &str;

    /// Answers where one record runs.
    ///
    /// `offers` is what each machine said of itself, in the order the caller
    /// holds them, so an answer of [`Placed::Machine`] indexes that slice.
    /// [`crate::consts::DEFAULT_MACHINE`] is the one a caller always supplies,
    /// so a policy that declines to move a record answers that rather than
    /// answering nothing.
    fn machine_for(&self, demands: &Demands, offers: &[Capabilities])
    -> Placed;
}

/// The policy that moves nothing.
///
/// Every record answers [`crate::consts::DEFAULT_MACHINE`], which is the
/// behaviour of a compilation offering exactly one target, and the behaviour
/// every other policy must beat to justify itself. The unit type is that
/// policy, as it is the empty program, the identity of plugin chaining, and
/// the machine an interpreter does not have.
impl Placement for () {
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
    /// than any compilation, and a policy has to be compared against the
    /// best that moving nothing can do -- not against the worst.
    #[inline]
    fn machine_for(
        &self,
        _demands: &Demands,
        _offers: &[Capabilities],
    ) -> Placed {
        Placed::Machine(crate::consts::DEFAULT_MACHINE as usize)
    }
}

/// The policy that takes the first machine that can spell a record.
///
/// The order of the machines is the whole of the preference, which makes it
/// the caller's to state: a caller that wants a kernel program tried before a
/// module offers them in that order. What it is not is a cost model -- it
/// weighs nothing -- and that is why it is the default rather than the
/// recommendation.
#[derive(Copy, Clone, Debug, Default)]
pub struct FirstFit;

impl Placement for FirstFit {
    /// Names itself `"first-fit"`, which is the whole of the policy: a reader
    /// who sees this name knows the machine order was the decision.
    #[inline]
    fn name(&self) -> &str {
        "first-fit"
    }

    /// Takes the first machine whose capabilities meet the record's demands.
    ///
    /// Scanning in the caller's order and stopping at the first fit is what
    /// makes the machine order the preference: nothing here weighs one
    /// machine against another, so a caller that wants a different answer
    /// supplies a different order rather than a different policy.
    ///
    /// A record no machine can spell answers `Placed::Interpreted` rather than
    /// falling back to the default machine, because the default is a machine
    /// like any other and it has already been offered and declined.
    fn machine_for(
        &self,
        demands: &Demands,
        offers: &[Capabilities],
    ) -> Placed {
        for (index, capabilities) in offers.iter().enumerate() {
            if demands.met_by(capabilities) {
                return Placed::Machine(index);
            }
        }
        Placed::Interpreted
    }
}

/// The policy that puts every record on one machine.
///
/// What every backend did before there was a choice, kept so that a caller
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
            machine: crate::consts::DEFAULT_MACHINE as usize,
        }
    }
}

impl Placement for Everything {
    /// Names itself `"everything"` without naming the machine, so the name
    /// stays stable while the target is configured.
    #[inline]
    fn name(&self) -> &str {
        "everything"
    }

    /// Answers the configured machine, or `Placed::Interpreted` when the caller
    /// offered fewer machines than that index.
    ///
    /// The bounds check is here rather than at construction because the offers
    /// arrive per call: the same policy value is valid against one caller's
    /// machine list and out of range against another's, and refusing at
    /// construction could not have known that.
    #[inline]
    fn machine_for(
        &self,
        _demands: &Demands,
        offers: &[Capabilities],
    ) -> Placed {
        if self.machine < offers.len() {
            Placed::Machine(self.machine)
        } else {
            Placed::Interpreted
        }
    }
}

/// An exclusive borrow is the policy it borrows.
///
/// A policy is asked once per record, so the cost of the boundary is the whole
/// question: taking it by generic parameter keeps the answer monomorphised
/// while `dyn` stays available for a runtime that has to store several unlike
/// policies together.
impl<T: Placement + ?Sized> Placement for &mut T {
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
    fn machine_for(
        &self,
        demands: &Demands,
        offers: &[Capabilities],
    ) -> Placed {
        (**self).machine_for(demands, offers)
    }
}

/// An owned box is the policy it holds.
///
/// The other half of keeping `dyn` to storage: a policy chosen at run time is
/// held as `Box<dyn Placement>` and still passed on by generic parameter.
impl<T: Placement + ?Sized> Placement for Box<T> {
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
    fn machine_for(
        &self,
        demands: &Demands,
        offers: &[Capabilities],
    ) -> Placed {
        (**self).machine_for(demands, offers)
    }
}
