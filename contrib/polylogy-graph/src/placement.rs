//! Placement: chooses the Machine for each record, under the Placement impls
//! of [`FirstFit`], [`Everything`], [`Requested`], [`Inspected`],
//! [`Stepping`], [`Instance`], [`PerCall`], [`Pool`] and [`Rent`].
//!
//! The placement policies: which machine one record runs on, and which
//! device of that machine serves one call.
//!
//! `polytime_core::placement` holds the boundary, the `Placement` trait, and
//! this module holds the policies that answer it. Every policy here
//! implements [`Placement`], so a runtime composes one as the `L` of
//! `polytime::Runtime` and hands it to the backend that asks it once per
//! record.
//!
//! # The body orders the search and the capabilities decide it
//!
//! A machine takes a record where it spells every family of instructions the
//! record's body uses and the attributes the guard established cover what the
//! machine demands. A runtime heterogeneous offload hint on a call asks for
//! the machine of one architecture, the record of an extension function asks
//! for a machine that accelerates its set, and a bulk move of linear memory
//! names an operation a machine accelerates with engines of its own, so a
//! body that uses one asks for such a machine. [`Requested`] reads the hints,
//! the sets and those families for exactly one thing: which of the offered
//! machines is asked *first*, so the order moves a record only among the
//! machines that take it.
//!
//! # The instances and the users
//!
//! [`Fleet`] holds the records every instance of every user seats over one
//! topology graph and the seconds their calls measure, and [`Instance`]
//! places one instance over it stage by stage ([`Stage`]): by the load and
//! the distance of the devices, then by the measured seconds of each call.
//!
//! # What the decision leaves behind
//!
//! [`Decision`] is one record's placement beside the families and the
//! attributes that produced it, and [`Inspected`] is the policy wrapper that
//! writes one per record into a [`Journal`] while the ordinary placement
//! runs. A reader asking why a body is where it is reads the families, the
//! established attributes and the answer on one line, so a placement is read
//! and checked rather than believed.
//!
//! # The lanes and the devices
//!
//! [`Stepping`] places for a lane that steps every record: each record
//! answers `None`, the stepping form.
//! [`PerCall`] places a record the way [`Requested`] does and then refines
//! each call of a placed callee between its lane body, the host kernel that
//! agrees with it and the device, by the offload efficiency
//! `E = host / (device + transfer + launch)` scored over the polylogy graph
//! ([`OffloadRoute`]). [`Pool`] is the device pool a caller names, chosen
//! over a [`View`] of the graph before polylogy claims it: the devices it
//! holds and the devices a deployment leaves out.
//!
//! # The replicas
//!
//! [`Rent`] places one query over a replicated relation: at the data, which
//! returns the result bytes, or at a replica, which first receives the bytes
//! that bring it to the committed state ([`Site`]). It decides from the
//! byte prices of earlier queries and committed metadata alone.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    cmp::Ordering,
    fmt,
};

use polytime_core::{
    ir::{Architecture, Attributes, Families, Hint, Instruction, Program},
    machine::Capabilities,
    placement::Placement,
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    error::bail, primitive::ShortPrimitive, result::Result,
};

use crate::{
    consts::placement::{REPORT_EVERY, REUSE_DECAY, SMOOTHING},
    graph::{Graph, View},
    model::{
        Calibration, Offload, OffloadEstimate, from_f64, offload_efficiency,
        to_f64,
    },
};

/// The policy that takes the first machine that spells a record.
///
/// The order of the machines is the whole of the preference, which makes it the
/// caller's to state: a caller that wants a kernel program tried before a
/// module offers them in that order. It weighs nothing and so stays outside
/// every cost model, which is why it is the default rather than the advice.
#[derive(Copy, Clone, Debug, Default)]
pub struct FirstFit;

/// Places the program entry on its first capable machine.
/// Whole-region machines retain the entry's complete callee graph.
#[derive(Copy, Clone, Debug, Default)]
pub struct Entered;

impl Placement for Entered {
    fn name(&self) -> &str {
        "entered"
    }

    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        if program.entry == Some(record) {
            FirstFit.machine_for(program, record, established, offers)
        } else {
            None
        }
    }
}

impl Placement for FirstFit {
    /// Names itself `"first-fit"`, which is the whole of the policy: a reader
    /// who sees this name knows the machine order is the decision.
    #[inline]
    fn name(&self) -> &str {
        "first-fit"
    }

    /// Takes the first machine that spells every family of the record's body
    /// and whose demands the established attributes cover.
    ///
    /// Scanning in the caller's order and stopping at the first fit is what
    /// makes the machine order the preference: nothing here weighs one
    /// machine against another, so a caller that wants a different answer
    /// supplies a different order, with the policy unchanged.
    ///
    /// A record no machine spells answers `None`, the stepping form, rather
    /// than falling back to the first machine, because the first machine is a
    /// machine like any other and it stands offered and declined.
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        let families = self::families(program, record);
        offers
            .iter()
            .position(|offer| self::meets(offer, families, established))
    }
}

/// The policy that puts every record on one machine.
///
/// What every backend did before there is a choice, kept so that a caller
/// with one machine states that rather than being given a search over a slice
/// of one. Its default is the first machine, where the identity placement of
/// `polytime_core` keeps every record.
#[derive(Copy, Clone, Debug)]
pub struct Everything {
    /// The machine every record goes to.
    pub machine: usize,
}

impl Default for Everything {
    /// Targets the first machine, which every caller that offers a machine
    /// supplies.
    #[inline]
    fn default() -> Self {
        Self { machine: 0 }
    }
}

impl Placement for Everything {
    /// Names itself `"everything"` without naming the machine, so the name
    /// stays stable while the target is configured.
    #[inline]
    fn name(&self) -> &str {
        "everything"
    }

    /// Answers the configured machine, or `None` when the caller offered
    /// fewer machines than that index.
    ///
    /// The bounds check is here, well after construction, because the offers
    /// arrive per call: the same policy value is valid against one caller's
    /// machine list and out of range against another's, and only the call
    /// knows which list it holds.
    #[inline]
    fn machine_for(
        &self,
        _program: &Program,
        _record: u32,
        _established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        (self.machine < offers.len()).then_some(self.machine)
    }
}

/// The policy that lets the hints of the calls of a record and its body
/// order the search while the capabilities decide it.
///
/// A hint on a call that enters the record names an architecture and the
/// attributes the record holds, and a bulk move of linear memory names an
/// operation a machine accelerates with engines of its own, so the families a
/// body uses are its request. They are read here for exactly one thing: which
/// of the offered machines is asked first.
///
/// # The four passes
///
/// 1. Every machine of the architecture a hint names, in the caller's order,
///    `Current` naming the first machine offered, where the established
///    attributes cover the attributes of the hint. A record no hinted call
///    enters skips this pass.
/// 2. Every machine that accelerates the extension set of the function the
///    record holds, in the caller's order. A record of zero extension functions
///    skips this pass.
/// 3. Every machine that accelerates a family the body uses, in the caller's
///    order. A body of the integer base alone skips this pass.
/// 4. Every machine offered, in the caller's order. This is exactly
///    [`FirstFit`].
///
/// Every pass takes a machine only where it spells every family of the body
/// and the established attributes cover its demands, so the order moves a
/// record only among the machines that take it, and a record every machine
/// declines answers `None`, the stepping form.
#[derive(Copy, Clone, Debug, Default)]
pub struct Requested;

impl Placement for Requested {
    /// Names itself `"requested"`, after the families it reads and the only
    /// use it makes of them.
    #[inline]
    fn name(&self) -> &str {
        "requested"
    }

    /// Asks the machines the hints name, then the machines that accelerate
    /// the extension set, then the body, then them all.
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        let families = self::families(program, record);
        let meets =
            |offer: &Capabilities| self::meets(offer, families, established);
        let hint = self::hint(program, record)
            .filter(|hint| established.contains(hint.attributes));
        let asked = |(k, offer): &(usize, &Capabilities)| {
            hint.is_some_and(|hint| match hint.architecture {
                Architecture::Current => *k == 0,
                architecture => offer.architecture == architecture,
            }) && meets(offer)
        };
        let source = program.records.get(record.to_usize());
        let set = source.and_then(|each| each.extension.as_ref());
        let extends = |offer: &Capabilities| {
            set.is_some_and(|set| {
                offer.extensions.contains(&set.namespace.as_str())
            }) && meets(offer)
        };
        (offers.iter().enumerate().find(asked).map(|(k, _)| k))
            .or_else(|| offers.iter().position(extends))
            .or_else(|| {
                offers.iter().position(|offer| {
                    offer.accelerates.intersects(families) && meets(offer)
                })
            })
            .or_else(|| offers.iter().position(meets))
    }
}

/// One record's placement beside the families and the attributes that
/// produced it.
///
/// A placement is a decision taken per record out of three values, and two of
/// them disappear the moment the answer is written into a slice of machine
/// indices. That runs a program and leaves too little to check it: a reader
/// asking why a body runs on its steps sees one answer for a body whose
/// families every machine lacks and for a body whose attributes miss a
/// demand, although those are opposite states of the same system. This
/// carries all three together, so the question has an answer without
/// re-running the guard.
///
/// It is a statement of what happened and stays an output: nothing reads a
/// `Decision` to place anything.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The record placed, in the program's own numbering.
    pub record: u32,
    /// The families of instructions the record's body uses.
    pub requested: Families,
    /// What the guard established of the record.
    pub proven: Attributes,
    /// Where the policy put the record, `None` for the stepping form.
    pub placed: Option<usize>,
}

/// Writes one decision the way a reader reads it: one line, three answers.
///
/// `record 3 requested FLOAT|MATRIX proven BOUNDED_MEMORY placed machine 1`,
/// and `none` for an empty flag set and for a body on the stepping form.
/// The flag names are the IR's own spelling, so the line says the same words
/// the machine's capabilities do.
impl fmt::Display for Decision {
    fn fmt(&self, into: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(into, "record {}", self.record)?;
        write!(into, " requested ")?;
        spell(self.requested.iter_names(), into)?;
        write!(into, " proven ")?;
        spell(self.proven.iter_names(), into)?;
        match self.placed {
            None => write!(into, " placed none"),
            Some(index) => write!(into, " placed machine {index}"),
        }
    }
}

/// Writes one flag set by the names the IR declares, `none` for the empty
/// set.
///
/// The names come from the IR's own flag declarations rather than from a
/// table here, so a flag prints under the name the bit carries.
fn spell<'a, F>(
    names: impl Iterator<Item = (&'a str, F)>,
    into: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    let mut first = true;
    for (name, _) in names {
        if !first {
            write!(into, "|")?;
        }
        first = false;
        write!(into, "{name}")?;
    }
    if first {
        write!(into, "none")?;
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
/// A write that finds the borrow held is counted rather than dropped in
/// silence, and it returns without a panic, because a journal that quietly
/// loses entries would make a placement look inspected while entries are
/// missing. Nothing in this module holds the borrow across a call into a
/// policy, so the count is zero for every caller that keeps the journal it
/// hands a policy apart from the policy's own reads while it is written.
#[derive(Debug, Default)]
pub struct Journal {
    /// The decisions, in the order the policy answered them.
    entries: RefCell<Vec<Decision>>,
    /// How many writes found the borrow held.
    missed: Cell<u32>,
}

impl Journal {
    /// A journal that has been told nothing.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: RefCell::new(Vec::new()),
            missed: Cell::new(0),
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
    /// policy misses every time, because a decision is written and the
    /// borrow released before the policy answers its caller.
    #[inline]
    #[must_use]
    pub fn read(&self) -> Option<Vec<Decision>> {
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
            .find(|decision| decision.record == record)
            .copied()
    }
}

/// The policy that answers what another policy answers and writes it down.
///
/// The placement is the one being inspected and stays the wrapped policy's
/// own: this forwards the question, forwards the answer, and writes the
/// families, the established attributes and the placement into a [`Journal`]
/// on the way past. So a build gets a record of its decisions by wrapping the
/// policy it already uses, with the backend and the guard unchanged.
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

impl<L: Placement> Placement for Inspected<'_, L> {
    /// Names the policy being inspected, because that is what decided.
    #[inline]
    fn name(&self) -> &str {
        self.policy.name()
    }

    /// Asks the policy, writes the answer down, and answers the same.
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        let placed =
            self.policy
                .machine_for(program, record, established, offers);
        self.journal.write(Decision {
            record,
            requested: self::families(program, record),
            proven: established,
            placed,
        });
        placed
    }
}

/// The policy of a lane that steps every record.
///
/// Every record answers `None`, the stepping form, so the backend of the lane
/// runs the whole program on its own steps and lowers zero records into a
/// machine.
#[derive(Copy, Clone, Debug, Default)]
pub struct Stepping;

impl Placement for Stepping {
    /// Names itself `"stepping"`, after the lane it places for.
    #[inline]
    fn name(&self) -> &str {
        "stepping"
    }

    /// Answers `None`, the stepping form, for every record.
    #[inline]
    fn machine_for(
        &self,
        _program: &Program,
        _record: u32,
        _established: Attributes,
        _offers: &[Capabilities],
    ) -> Option<usize> {
        None
    }
}

/// The stage of the placement that seats one record of one instance.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The machine of the capabilities [`Requested`] answers whose device
    /// the fewest records of other instances hold, the nearest of those
    /// first.
    Topology,
    /// A machine of capabilities the record has yet to run on, so its next
    /// call measures them.
    Explored,
    /// The machine where the measured seconds of a call, times the instances
    /// sharing its device, plus the route to it come lowest.
    Measured,
}

/// One record of one instance of one user on the machine its placement
/// seats it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seated {
    pub user: u32,
    pub instance: u32,
    /// The name of the record.
    pub record: String,
    /// The machine, by its index into the offers of the instance.
    pub machine: usize,
    /// The capabilities of the machine.
    pub offer: Capabilities,
    /// The device vertex the machine stands on.
    pub seat: String,
    pub stage: Stage,
}

/// The records every instance of every user seats over one topology, and the
/// seconds their calls measure.
///
/// Each instance places through its own [`Instance`] over the one fleet, so
/// the load of a device counts the records every other instance seats there.
#[derive(Debug, Default)]
pub struct Fleet {
    graph: Graph,
    calibration: Calibration,
    /// The seated records, in the order the placement seats them.
    seated: RefCell<Vec<Seated>>,
    /// The seconds of one call of each record, by name, on the machines of
    /// one set of capabilities alone on their device.
    measured: RefCell<Vec<(String, Capabilities, Rate)>>,
}

impl Fleet {
    /// A fleet over `graph`, whose routes take what `calibration` measured.
    pub fn new(graph: Graph, calibration: Calibration) -> Self {
        Self {
            graph,
            calibration,
            ..Self::default()
        }
    }

    /// The placement of the instance `instance` of `user`, which runs at the
    /// vertex `home` and offers each machine on the device vertex of `seats`
    /// at its index.
    pub fn instance(
        &self,
        user: u32,
        instance: u32,
        home: &str,
        seats: Vec<String>,
    ) -> Instance<'_> {
        let view = View::new(&self.graph);
        let link = |seat: &String| {
            view.route(home, seat, false).map_or(0.0, |route| {
                view.link(&route, &self.calibration).latency_seconds
            })
        };
        let links = seats.iter().map(link).collect();
        Instance {
            fleet: self,
            user,
            instance,
            seats,
            links,
        }
    }

    /// Answers every seated record.
    pub fn seated(&self) -> Vec<Seated> {
        self.seated.borrow().clone()
    }

    /// Releases every record the instance `instance` of `user` holds.
    pub fn release(&self, user: u32, instance: u32) {
        let holds =
            |each: &Seated| (each.user, each.instance) == (user, instance);
        self.seated.borrow_mut().retain(|each| !holds(each));
    }
}

/// The placement of one instance of one user over a [`Fleet`].
///
/// [`Requested`] answers each record, and the record a hinted call enters and
/// the record of an extension function take their seat stage by stage: the
/// machine of the requested capabilities by the load and the distance of its
/// device ([`Stage::Topology`]); for a record a call measured, each set of
/// capabilities it has yet to run on ([`Stage::Explored`]); and the machine of
/// the fewest seconds ([`Stage::Measured`]).
#[derive(Debug)]
pub struct Instance<'a> {
    fleet: &'a Fleet,
    user: u32,
    instance: u32,
    /// The device vertex of each offered machine, by offer index.
    seats: Vec<String>,
    /// The route latency from the instance to each seat, in seconds.
    links: Vec<f64>,
}

impl Instance<'_> {
    /// One call of the record named `record` took `seconds` on its seat.
    pub fn observe(&self, record: &str, seconds: f64) {
        let seated = self.fleet.seated.borrow();
        let Some(at) = seated.iter().find(|each| self.holds(each, record))
        else {
            return;
        };
        let sample = seconds / (1.0 + self.load(&seated, &at.seat));
        let mut measured = self.fleet.measured.borrow_mut();
        let known = |(name, offer, _): &&mut (String, Capabilities, Rate)| {
            name == record && *offer == at.offer
        };
        match measured.iter_mut().find(known) {
            Some((.., rate)) => rate.add(sample),
            None => {
                let mut rate = Rate::default();
                rate.add(sample);
                measured.push((String::from(record), at.offer, rate));
            }
        }
    }

    /// Whether `seated` is the record named `record` of this instance.
    fn holds(&self, seated: &Seated, record: &str) -> bool {
        (seated.user, seated.instance) == (self.user, self.instance)
            && seated.record == record
    }

    /// Answers the records of the other instances seated on `seat`.
    fn load(&self, seated: &[Seated], seat: &str) -> f64 {
        let other = |each: &&Seated| {
            each.seat == seat
                && (each.user, each.instance) != (self.user, self.instance)
        };
        seated.iter().filter(other).map(|_| 1.0).sum()
    }
}

impl Placement for Instance<'_> {
    /// Names itself `"fleet"`, after the instances it seats together.
    #[inline]
    fn name(&self) -> &str {
        "fleet"
    }

    /// Answers what [`Requested`] answers, and seats the record a hinted call
    /// enters and the record of an extension function by their stage.
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        let requested =
            Requested.machine_for(program, record, established, offers)?;
        let source = program.records.get(record.to_usize())?;
        let hinted = self::hint(program, record).is_some();
        if !(hinted || source.extension.is_some())
            || requested >= self.seats.len()
        {
            return Some(requested);
        }
        let mut seated = self.fleet.seated.borrow_mut();
        seated.retain(|each| !self.holds(each, &source.name));
        let measured = self.fleet.measured.borrow();
        let rate = |k: usize| {
            let known = |(name, offer, _): &&(String, Capabilities, Rate)| {
                *name == source.name && *offer == offers[k]
            };
            measured
                .iter()
                .find(known)
                .and_then(|(.., rate)| rate.known())
        };
        let cost = |k: usize| {
            let (load, link) =
                (self.load(&seated, &self.seats[k]), self.links[k]);
            [
                rate(k).map_or(0.0, |rate| rate * (1.0 + load) + link),
                load,
                link,
            ]
        };
        let families = self::families(program, record);
        let taking = (0..offers.len().min(self.seats.len()))
            .filter(|&k| self::meets(&offers[k], families, established));
        let ran = measured.iter().any(|(name, ..)| *name == source.name);
        let (stage, alike) = match taking.clone().find(|&k| rate(k).is_none()) {
            Some(_) if !ran => (Stage::Topology, Some(requested)),
            Some(fresh) => (Stage::Explored, Some(fresh)),
            None => (Stage::Measured, None),
        };
        let machine = taking
            .filter(|&k| alike.is_none_or(|like| offers[k] == offers[like]))
            .min_by(|&a, &b| {
                cost(a).partial_cmp(&cost(b)).unwrap_or(Ordering::Equal)
            })?;
        seated.push(Seated {
            user: self.user,
            instance: self.instance,
            record: source.name.clone(),
            machine,
            offer: offers[machine],
            seat: self.seats[machine].clone(),
            stage,
        });
        Some(machine)
    }
}

/// Answers the families of instructions the body of `record` uses.
fn families(program: &Program, record: u32) -> Families {
    let source = program.records.get(record.to_usize());
    let body = source.into_iter().flat_map(|source| &source.body);
    body.fold(Families::empty(), |all, each| all | each.families())
}

/// Answers the hint of the first hinted call that enters `record`.
fn hint(program: &Program, record: u32) -> Option<Hint> {
    program.hints.iter().copied().find(|hint| {
        let caller = program.records.get(hint.record.to_usize());
        let calls = caller.into_iter().flat_map(|each| &each.body);
        let mut calls = calls.filter_map(|each| match each {
            Instruction::Call { record, .. } => Some(*record),
            _ => None,
        });
        calls.nth(hint.call.to_usize()) == Some(record)
    })
}

/// Whether `offer` takes a record whose body uses `families` and which holds
/// the `established` attributes: the machine spells every family, and the
/// attributes cover what the machine demands.
const fn meets(
    offer: &Capabilities,
    families: Families,
    established: Attributes,
) -> bool {
    offer.spells.contains(families) && established.contains(offer.demands)
}

/// The route from the host to one leased card and what it measured.
///
/// The graph half of a deployment's offload score: the host vertex beside
/// the caller's NUMA node, the card vertex, and the calibration class of the
/// route between them. Each call scores
/// `E = host / (device + transfer + launch)` through [`offload_efficiency`]:
/// the transfer term moves the call's bytes over the route at the rate its
/// links offer, capped by what the route's calibration class measured, and
/// [`OffloadRoute::observe`] folds every timed transfer into that class.
#[derive(Clone, Debug)]
pub struct OffloadRoute {
    /// The graph the route runs over.
    graph: Graph,
    /// The card vertex.
    device: String,
    /// The host vertex beside the caller's NUMA node.
    host: String,
    /// The NUMA node the caller runs on, where the caller knows it.
    host_numa: Option<u32>,
    /// `host_<turn class>`: the calibration class of the route.
    class: String,
    /// What the route's classes measured.
    calibration: Calibration,
}

impl OffloadRoute {
    /// The route to the card at graph vertex `device` from the host vertex
    /// beside NUMA node `host_numa`, over a view of the namespace and its
    /// calibration.
    pub fn over(
        graph: Graph,
        calibration: Calibration,
        device: &str,
        host_numa: Option<u32>,
    ) -> Result<Self> {
        let view = View::new(&graph);
        let Some(host) = view.host_vertex(device, host_numa) else {
            bail!(NotFound, "polylogy graph: host vertex of {device}")
        };
        let Some(route) = view.route(host, device, false) else {
            bail!(NotFound, "polylogy graph: route {host} -> {device}")
        };
        let (host, class) =
            (String::from(host), format!("host_{}", route.class));
        drop(view);
        Ok(Self {
            graph,
            device: String::from(device),
            host,
            host_numa,
            class,
            calibration,
        })
    }

    /// The host vertex, the card vertex and the calibration class.
    pub fn describe(&self) -> String {
        format!("{} -> {} ({})", self.host, self.device, self.class)
    }

    /// One timed transfer of `bytes` over the route.
    pub fn observe(&mut self, bytes: u64, seconds: f64) {
        if bytes > 0 {
            self.calibration.observe(&self.class, bytes, seconds, None);
        }
    }

    /// The efficiency of one call.
    pub fn estimate(&self, offload: &Offload) -> Option<OffloadEstimate> {
        offload_efficiency(
            &View::new(&self.graph),
            &self.calibration,
            &self.device,
            self.host_numa,
            offload,
        )
    }
}

/// What the next device call of a callee uploads: the bytes the card lacks,
/// the calls expected to share that upload, and the host seconds of the
/// write faults the uploaded pages cost when the host refills them.
#[derive(Copy, Clone, Debug, Default)]
pub struct Pending {
    /// The bytes the card lacks.
    pub bytes: u64,
    /// The calls expected to share the upload.
    pub reuse: f64,
    /// The host seconds of the write faults the uploaded pages cost.
    pub refill_seconds: f64,
}

/// Reads per generation of the objects a leaf callee reads: a generation
/// runs from a change of an object's bytes to the next, and each completed
/// one weighs its object's pages.
#[derive(Clone, Debug, Default)]
pub struct Reuse {
    lengths: BTreeMap<u64, f64>,
}

impl Reuse {
    /// A generation of `reads` reads of an object of `pages` pages ended.
    pub fn completed(&mut self, reads: u64, pages: u64) {
        if reads == 0 || pages == 0 {
            return;
        }
        for weight in self.lengths.values_mut() {
            *weight *= 1.0 - REUSE_DECAY;
        }
        self.lengths.retain(|_, weight| *weight > 1e-9);
        *self.lengths.entry(reads).or_default() += to_f64(pages);
    }

    /// The reads an object `seen` reads into its generation expects from its
    /// next read on: the mean remaining length of the completed generations
    /// longer than `seen`, else `seen` itself (at least one).
    pub fn remaining(&self, seen: u64) -> f64 {
        let (weight, sum) = self.lengths.range(seen + 1..).fold(
            (0.0, 0.0),
            |(weight, sum), (&length, &held)| {
                (weight + held, sum + held * to_f64(length - seen))
            },
        );
        if weight > 0.0 {
            sum / weight
        } else {
            to_f64(seen).max(1.0)
        }
    }
}

/// Where one call of a placed callee runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The callee's own lane body.
    Lane,
    /// The host kernel that agrees with the callee.
    Host,
    /// The device.
    Npu,
}

impl Choice {
    /// The slot this choice counts in.
    #[inline]
    const fn slot(self) -> usize {
        match self {
            Self::Lane => 0,
            Self::Host => 1,
            Self::Npu => 2,
        }
    }
}

/// A smoothed quantity: seconds per operand byte, or seconds per call.
#[derive(Copy, Clone, Debug, Default)]
struct Rate {
    value: f64,
    samples: u64,
}

impl Rate {
    fn add(&mut self, sample: f64) {
        if !sample.is_finite() || sample < 0.0 {
            return;
        }
        self.value = if self.samples == 0 {
            sample
        } else {
            self.value + SMOOTHING * (sample - self.value)
        };
        self.samples += 1;
    }

    fn known(&self) -> Option<f64> {
        (self.samples > 0).then_some(self.value)
    }
}

/// What one device call cost, side by side.
#[derive(Copy, Clone, Debug, Default)]
pub struct DeviceCall {
    /// The launcher's run: the body and the launch around it.
    pub run_seconds: f64,
    /// Bytes the sync moved to the card and its time.
    pub uploaded: u64,
    pub upload_seconds: f64,
    /// Bytes the call brought back.
    pub downloaded: u64,
    /// Everything else the call took: the write scan, the downloads, the
    /// merge into the guest.
    pub rest_seconds: f64,
    /// The call also ran the admission's interpreter reference.
    pub admission: bool,
}

/// What the calls of one callee measured on each side.
#[derive(Clone, Debug, Default)]
struct Callee {
    host: Rate,
    device: Rate,
    /// Bytes one device call brings back.
    downloaded: Rate,
}

/// The policy that places a record the way [`Requested`] does and each call
/// of a placed callee by its offload efficiency.
///
/// Each call scores `E = host / (device + transfer + launch)` on the polylogy
/// graph of this machine ([`OffloadRoute`]): the host and device seconds are
/// the call's operand bytes at the rates the callee's earlier calls measured
/// on each side, the transfer moves the bytes the card lacks over the route
/// from the host to the leased card, and the launch is the measured fixed
/// cost of one device call. The upload and the write faults its protected
/// pages cost when the host refills them form one charge, divided over the
/// calls expected to read the uploaded objects ([`Pending::reuse`]); data
/// read once carries the whole charge on its one call. The device serves the
/// call when polylogy admits it (`E > 1`), the agreeing host kernel serves
/// the other calls, and the lane body serves every other callee. A callee
/// whose host or device rate is still unmeasured runs once on that side
/// first.
#[derive(Clone, Debug, Default)]
pub struct PerCall {
    route: Option<OffloadRoute>,
    callees: BTreeMap<u32, Callee>,
    launch: Rate,
    counts: [u64; 3],
    last: Option<(f64, u64)>,
}

impl PerCall {
    /// A policy with empty measurements, scoring off the graph.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// The route to the leased card, once the deployment holds one.
    pub fn attach(&mut self, route: OffloadRoute) {
        ::wasm_direct_core::tracing::info!(
            "Polytime placement over {}, offload where polylogy admits E > 1",
            route.describe()
        );
        self.route = Some(route);
    }

    /// Place one call of `callee` reading `operand` bytes: `host` names
    /// whether a kernel agrees with the callee, `npu` whether the device
    /// serves it, and `pending` answers what the next device call uploads.
    pub fn choose(
        &mut self,
        callee: u32,
        operand: Option<u64>,
        host: bool,
        npu: bool,
        pending: impl FnOnce() -> Option<Pending>,
    ) -> Choice {
        let fallback = if host { Choice::Host } else { Choice::Lane };
        let choice = if npu {
            let held = self.callees.entry(callee).or_default();
            match (held.host.known(), held.device.known(), operand) {
                (_, None, _) => Choice::Npu,
                (None, _, _) if host => Choice::Host,
                (Some(host_rate), Some(device_rate), Some(bytes)) if host => {
                    let bytes_out =
                        from_f64(held.downloaded.known().unwrap_or(0.0));
                    let upload = pending().unwrap_or_default();
                    let offload = Offload {
                        host_seconds: host_rate * to_f64(bytes),
                        device_seconds: device_rate * to_f64(bytes),
                        bytes_in: upload.bytes,
                        bytes_out,
                        launch_seconds: self.launch.known().unwrap_or(0.0),
                        reuse: upload.reuse,
                        refill_seconds: upload.refill_seconds,
                    };
                    // A deployment off the graph scores the device and
                    // launch seconds alone.
                    let (efficiency, admit) = match self
                        .route
                        .as_ref()
                        .and_then(|route| route.estimate(&offload))
                    {
                        Some(estimate) => (estimate.efficiency, estimate.admit),
                        None => {
                            let efficiency = offload.host_seconds
                                / (offload.device_seconds
                                    + offload.launch_seconds);
                            (efficiency, efficiency > 1.0)
                        }
                    };
                    self.last = Some((efficiency, offload.bytes_in));
                    if admit { Choice::Npu } else { Choice::Host }
                }
                _ => {
                    if host {
                        Choice::Host
                    } else {
                        Choice::Npu
                    }
                }
            }
        } else {
            fallback
        };
        let total = self.counts.iter().sum::<u64>() + 1;
        self.counts[choice.slot()] += 1;
        if total.is_power_of_two() || total.is_multiple_of(REPORT_EVERY) {
            let held = self.callees.get(&callee);
            let at = |rate: Option<f64>| {
                rate.zip(operand).map_or_else(
                    || String::from("-"),
                    |(rate, bytes)| {
                        format!("{:.3}", rate * to_f64(bytes) * 1e3)
                    },
                )
            };
            ::wasm_direct_core::tracing::info!(
                "Polytime placement after {total} calls: lane {}, host {}, NPU \
                 {}; per call of {} operand bytes host {} ms, device {} ms, \
                 launch {} ms{}",
                self.counts[0],
                self.counts[1],
                self.counts[2],
                operand.unwrap_or(0),
                at(held.and_then(|held| held.host.known())),
                at(held.and_then(|held| held.device.known())),
                self.launch.known().map_or_else(
                    || String::from("-"),
                    |seconds| format!("{:.3}", seconds * 1e3)
                ),
                self.last.map_or_else(
                    String::new,
                    |(efficiency, bytes)| format!(
                        ", last E {efficiency:.3} over {bytes} pending bytes"
                    )
                )
            );
        }
        choice
    }

    /// The host kernel served `operand` bytes in `seconds`.
    pub fn host_ran(
        &mut self,
        callee: u32,
        operand: Option<u64>,
        seconds: f64,
    ) {
        let Some(bytes) = operand.filter(|&bytes| bytes > 0) else {
            return;
        };
        self.callees
            .entry(callee)
            .or_default()
            .host
            .add(seconds / to_f64(bytes));
    }

    /// The device served `operand` bytes.
    pub fn device_ran(
        &mut self,
        callee: u32,
        operand: Option<u64>,
        call: DeviceCall,
    ) {
        if let Some(route) = self.route.as_mut() {
            route.observe(call.uploaded, call.upload_seconds);
        }
        // An admission's interpreter reference stands outside the rates.
        if call.admission {
            return;
        }
        let held = self.callees.entry(callee).or_default();
        if let Some(bytes) = operand.filter(|&bytes| bytes > 0) {
            held.device.add(call.run_seconds / to_f64(bytes));
        }
        held.downloaded.add(to_f64(call.downloaded));
        self.launch.add(call.rest_seconds);
    }
}

impl Placement for PerCall {
    /// Names itself `"per-call"`: the record goes where [`Requested`] puts
    /// it, and [`PerCall::choose`] refines every call of it.
    #[inline]
    fn name(&self) -> &str {
        "per-call"
    }

    /// Answers what [`Requested`] answers for the record.
    #[inline]
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        Requested.machine_for(program, record, established, offers)
    }
}

/// The device pool a caller names, chosen over the graph before polylogy
/// claims it.
///
/// A record goes where [`Requested`] puts it. The pool decides which cards of
/// the placed machine a deployment leases: [`Pool::devices`] are the cards
/// the caller runs on, and [`Pool::excluded`] are the card vertices every
/// deployment of the caller leaves to others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pool {
    /// The PCI addresses of the cards the pool holds, in graph order.
    pub devices: Vec<String>,
    /// The vertex ids of every card of the class the pool leaves out.
    pub excluded: Vec<String>,
}

impl Placement for Pool {
    /// Names itself `"pool"`: the record goes where [`Requested`] puts it,
    /// and the pool names the cards that serve it.
    #[inline]
    fn name(&self) -> &str {
        "pool"
    }

    /// Answers what [`Requested`] answers for the record.
    #[inline]
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        Requested.machine_for(program, record, established, offers)
    }
}

/// Where one query over a replicated relation runs.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Site {
    /// Next to the data: the source runs the query and returns its result.
    #[default]
    Remote,
    /// At the replica, once it receives the committed state.
    Replica,
}

/// How far back [`Rent`] weighs the queries it answered remotely.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Horizon {
    /// This query alone: the replica serves once this result costs as much
    /// as the refresh.
    Myopic,
    /// Every remote answer since the last refresh: an empty replica is also
    /// bought once the rent those answers paid covers its refresh.
    #[default]
    Credit,
}

/// The policy that rents remote answers and buys a replica refresh once it
/// pays, the break-even rule of rent or buy.
///
/// A query runs at the data and returns `remote` result bytes, or runs at a
/// replica after `refresh` bytes bring it to the committed state: the deltas
/// after its cursor while the source journal retains them, the snapshot
/// otherwise. [`Rent::choose`] answers [`Site::Replica`] once `remote`
/// reaches `refresh`. Under [`Horizon::Credit`] the rent saved since the last
/// refresh also counts for an empty replica: each remote answer adds its
/// result bytes past the `current` bytes one delta costs a replica kept
/// current ([`Rent::observe`]), and the replica is bought once that rent
/// reaches the refresh.
///
/// The rent lives in a [`Cell`], so the policy answers and learns from a
/// shared borrow, the way a `polytime::Runtime` hands its placement out.
#[derive(Clone, Debug, Default)]
pub struct Rent {
    /// How far back the policy weighs remote answers.
    horizon: Horizon,
    /// Result bytes past the current-replica bytes since the last refresh.
    saved: Cell<u64>,
}

impl Rent {
    /// A policy with zero rent saved, weighing remote answers over `horizon`.
    #[inline]
    pub const fn new(horizon: Horizon) -> Self {
        Self {
            horizon,
            saved: Cell::new(0),
        }
    }

    /// Answers the rent saved since the last refresh.
    #[inline]
    pub fn saved(&self) -> u64 {
        self.saved.get()
    }

    /// Answers where the next query runs: `remote` predicts its result
    /// bytes, `refresh` the bytes that bring the replica to the committed
    /// state, and `cached` names a replica that holds state.
    #[inline]
    pub fn choose(&self, remote: u64, refresh: u64, cached: bool) -> Site {
        let credit = matches!(self.horizon, Horizon::Credit)
            && !cached
            && self.saved.get() >= refresh;
        if remote >= refresh || credit {
            Site::Replica
        } else {
            Site::Remote
        }
    }

    /// Folds one answered query: `remote` is its result bytes and `current`
    /// the bytes its delta costs a replica kept current.
    #[inline]
    pub fn observe(&self, site: Site, remote: u64, current: u64) {
        self.saved.set(match site {
            Site::Remote => self
                .saved
                .get()
                .saturating_add(remote.saturating_sub(current)),
            Site::Replica => 0,
        });
    }
}

impl Placement for Rent {
    /// Names itself after its horizon: `"rent-myopic"` or `"rent-credit"`.
    #[inline]
    fn name(&self) -> &str {
        match self.horizon {
            Horizon::Myopic => "rent-myopic",
            Horizon::Credit => "rent-credit",
        }
    }

    /// Answers what [`Requested`] answers for the record.
    #[inline]
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        Requested.machine_for(program, record, established, offers)
    }
}
