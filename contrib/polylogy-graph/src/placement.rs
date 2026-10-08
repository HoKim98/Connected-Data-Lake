//! The placement policies: which machine one record runs on, and which
//! device of that machine serves one call.
//!
//! `polytime_core::placement` holds the boundary (the `Placement` trait, the
//! question it is asked as [`Asked`], what a record needs as [`Demands`] and
//! the answer as [`Placed`]), and this module holds the policies that answer
//! it. Every policy here implements [`Placement`], so a runtime composes one
//! as the `L` of `polytime::Runtime` and hands it to the backend that asks it
//! once per record.
//!
//! # A request orders the search and the walk decides it
//!
//! An image says which conditions each of its records satisfies, and which
//! machine it would rather they ran on. Both halves are an offload request:
//! whoever produced the image wrote them, and a policy weighs them to decide
//! which machine to ask first. [`Demands::met_by`] reads what a walk over the
//! record's own steps established ([`Demands::proven`]), and that is what
//! says yes.
//!
//! [`Requested`] is the policy that reads the request, and it reads it for
//! exactly one thing: which of the offered machines is asked *first*.
//! [`Demands::met_by`] still says yes, so a forged claim buys a machine a
//! question alone, and every machine outside the claim is asked afterwards
//! all the same. A claim reorders the search and keeps its length, which is
//! the whole of what a request does: the walk names the machines that take a
//! record, and a record whose claim points at a machine that stops it lands
//! exactly where a build that skips the claim puts it. So a lie costs speed
//! and keeps correctness.
//!
//! # What the decision leaves behind
//!
//! [`Decision`] is one record's placement beside the two attribute sets that
//! produced it, and [`Inspected`] is the policy wrapper that writes one per
//! record into a [`Journal`] while the ordinary placement runs. A reader
//! asking why a body is where it is reads the request, what the walk
//! established and the answer on one line, so a placement is read and checked
//! rather than believed.
//!
//! # The lanes and the devices
//!
//! [`Stepping`] places for a lane that steps every record on the default
//! machine and keeps a record whose requested target the lane lacks off it.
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
    fmt,
};

use polyasm_format::ir::{Architecture, Attributes, Program};
use polytime_core::{
    capability::{Arch, Capabilities},
    consts::DEFAULT_MACHINE,
    placement::{Asked, Demands, Placed, Placement},
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    error::bail, primitive::ShortPrimitive, result::Result,
};

use crate::{
    class::AcceleratorClass,
    consts::placement::{REPORT_EVERY, REUSE_DECAY, SMOOTHING},
    graph::{Graph, View},
    model::{
        Calibration, Offload, OffloadEstimate, from_f64, offload_efficiency,
        to_f64,
    },
    vertex::Body,
};

/// The policy that takes the first machine that spells a record.
///
/// The order of the machines is the whole of the preference, which makes it the
/// caller's to state: a caller that wants a kernel program tried before a
/// module offers them in that order. It weighs nothing and so stays outside
/// every cost model, which is why it is the default rather than the advice.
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
    /// A record no machine spells answers `Placed::Interpreted` rather than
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
/// of one. Its default is [`DEFAULT_MACHINE`], which is the
/// machine every caller offers.
#[derive(Copy, Clone, Debug)]
pub struct Everything {
    /// The machine every record goes to.
    pub machine: usize,
}

impl Default for Everything {
    /// Targets [`DEFAULT_MACHINE`], the one index every caller
    /// is required to supply, so the default is always in range.
    #[inline]
    fn default() -> Self {
        Self {
            machine: DEFAULT_MACHINE.to_usize(),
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
    /// machine list and out of range against another's, and only the call
    /// knows which list it holds.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        if self.machine < asked.offers.len() {
            Placed::Machine(self.machine)
        } else {
            Placed::Interpreted
        }
    }
}

/// The policy that lets an image's request order the search while the walk
/// decides it.
///
/// A guest that wants a body offloaded writes the conditions it believes that
/// body satisfies, and the image carries them to [`Demands::requested`].
/// **Every one of those bits is assumed to be a lie.** They are read here for
/// exactly one thing: which of the offered machines is asked first. What
/// decides whether a machine takes the record is [`Demands::met_by`], which
/// reads [`Demands::proven`] alone, so a forged claim buys a machine a
/// question and leaves the answer to the walk.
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
/// # Why the second pass always runs
///
/// Without it the claim decides something after all: a record whose claim
/// points at a machine that stops it would be stepped although a machine
/// standing right there would have compiled it, so writing one bit would cost
/// a body its compilation. The guest would then hold a lever over the
/// placement of every record it is willing to lie about, which is the
/// authority this whole module exists to deny it. With it, a lie costs the
/// accelerator it asked for and nothing else: the answer falls back to the
/// one the proof alone gives.
///
/// # Why the request stays an order
///
/// Both halves are needed and each alone falls short. Dropping the ordering
/// gives [`FirstFit`], which sends every body to the first machine that
/// spells it and leaves every request unread. Dropping [`Demands::met_by`]
/// gives a machine chosen by whoever last edited the file. The order runs
/// first and the walk's answer runs second, and the second alone says yes.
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
    /// The same test ends both passes, so the second answers only a machine
    /// the first would have answered had the claim named it. Each pass reads
    /// [`Demands::requested`] for the order alone, and the first pass is the
    /// last to read it.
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
/// [`Placed`]. That runs a program and leaves too little to check it: a
/// reader asking why a body is on the host sees one answer for a body that
/// asked for nothing and for a body that asked for an accelerator and failed
/// to prove it, although those are opposite states of the same system. This
/// carries all three together, so the question has an answer without
/// re-running the walk.
///
/// It is a statement of what happened and stays an output: nothing reads a
/// `Decision` to place anything, and [`Demands::met_by`] reads the demands
/// alone.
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
    /// A statement about the request alone, and the placement keeps its own
    /// answer. A record that asked for nothing and was compiled answers
    /// `false` here, and so does a record that asked for an accelerator and
    /// proved nothing, which is why the two attribute sets stand beside this
    /// rather than behind it.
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
impl fmt::Display for Decision {
    fn fmt(&self, into: &mut fmt::Formatter<'_>) -> fmt::Result {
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
/// table here, so a claim this build gives a meaning prints under the name
/// the bit carries.
fn spell(set: Attributes, into: &mut fmt::Formatter<'_>) -> fmt::Result {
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
/// The placement is the one being inspected and stays the wrapped policy's
/// own: this forwards the question, forwards the answer, and writes the
/// request, the walk's answer and the placement into a [`Journal`] on the way
/// past. So a build gets a record of its decisions by wrapping the policy it
/// already uses, with the backend, the walk and [`Demands::met_by`] all
/// unchanged.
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

/// The policy of a lane that steps every record on the default machine.
///
/// A stepping lane runs where a program begins and reaches the machines it
/// offers. A record whose request ([`Program::request`]) names a target that
/// one of those machines is runs on the default machine, and so does every
/// record that names none. A record whose request names a target the offers
/// lack answers [`Placed::Interpreted`]: its producer meant it for that
/// target, so the lane that asked answers the record unavailable and keeps
/// the request intact for a lane that holds the target.
#[derive(Copy, Clone, Debug, Default)]
pub struct Stepping;

impl<P: Program + ?Sized> Placement<P> for Stepping {
    /// Names itself `"stepping"`, after the lane it places for.
    #[inline]
    fn name(&self) -> &str {
        "stepping"
    }

    /// Answers [`DEFAULT_MACHINE`], and [`Placed::Interpreted`] for a record
    /// whose requested target the offers lack.
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        match asked.program.request(asked.record).architecture() {
            Some(architecture)
                if !asked
                    .offers
                    .iter()
                    .any(|offer| self::serves(offer, architecture)) =>
            {
                Placed::Interpreted
            }
            _ => Placed::Machine(DEFAULT_MACHINE.to_usize()),
        }
    }
}

/// Whether one offered machine is the target a request names.
///
/// A machine states its instruction set as [`Arch`] and a request names its
/// target as [`Architecture`], and the two meet at the instruction set. A
/// request naming a device class (an NPU, a CXL device, a DPU, the host)
/// meets the machine of that class through the lane that holds it, so every
/// offer here answers `false` for it.
const fn serves(offer: &Capabilities, architecture: Architecture) -> bool {
    match architecture {
        Architecture::Aarch64 => matches!(offer.arch, Arch::Aarch64),
        Architecture::Cxl
        | Architecture::Dpu
        | Architecture::Host
        | Architecture::Npu => false,
        Architecture::Ebpf | Architecture::Xdp => {
            matches!(offer.arch, Arch::Bpf)
        }
        Architecture::Fpga
        | Architecture::IntelAgilexAt300Mhz
        | Architecture::XilinxAlveoU250At250Mhz
        | Architecture::XilinxZynq7000At100Mhz => {
            matches!(offer.arch, Arch::Verilog)
        }
        Architecture::Gpu => {
            matches!(offer.arch, Arch::Amdgcn | Arch::Nvptx64 | Arch::Spirv)
        }
        Architecture::Polyasm => matches!(
            offer.arch,
            Arch::Polyasm | Arch::Polyasm32 | Arch::Polyasm64
        ),
        Architecture::Riscv64 => matches!(offer.arch, Arch::Riscv64),
        Architecture::Wasm32 => matches!(offer.arch, Arch::Wasm32),
        Architecture::X86_64 => matches!(offer.arch, Arch::X86_64),
    }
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

impl<P: Program + ?Sized> Placement<P> for PerCall {
    /// Names itself `"per-call"`: the record goes where [`Requested`] puts
    /// it, and [`PerCall::choose`] refines every call of it.
    #[inline]
    fn name(&self) -> &str {
        "per-call"
    }

    /// Answers what [`Requested`] answers for the record.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        Requested.machine_for(asked)
    }
}

/// The device selectors a caller names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selectors {
    /// PCI addresses the caller names by address; empty names every one.
    pub named: Vec<String>,
    /// PCI addresses of the device indices the caller names; empty names
    /// every one.
    pub indexed: Vec<String>,
    /// How many devices the pool holds; `None` holds every eligible one.
    pub count: Option<u32>,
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

impl Pool {
    /// Chooses the pool of `class` the selectors name over `view`.
    ///
    /// The named and the indexed addresses intersect where the caller names
    /// both. The free cards they name, sorted by vertex id, form the pool,
    /// cut to [`Selectors::count`] where the caller names a count.
    pub fn select(
        view: &View<'_>,
        class: &AcceleratorClass,
        selectors: Selectors,
    ) -> Result<Self> {
        let Selectors {
            mut named,
            indexed,
            count,
        } = selectors;
        if named.is_empty() {
            named = indexed;
        } else if !indexed.is_empty() {
            named.retain(|bdf| indexed.contains(bdf));
            if named.is_empty() {
                bail!(
                    Other,
                    "the explicit device selectors have an empty intersection"
                )
            }
        }
        let all = view.accelerators(class);
        let mut chosen = all
            .iter()
            .filter(|(vertex, free)| {
                *free
                    && match &vertex.body {
                        Body::PciFunction(function) => {
                            named.is_empty()
                                || named.contains(&function.pci.bdf)
                        }
                        _ => false,
                    }
            })
            .map(|(vertex, _)| vertex.id.clone())
            .collect::<Vec<_>>();
        chosen.sort();
        if let Some(count) = count.map(u32::to_usize) {
            if chosen.len() < count {
                bail!(
                    Other,
                    "eligible device pool is smaller than the requested \
                     quantity"
                )
            }
            chosen.truncate(count);
        }
        if chosen.is_empty() {
            bail!(Other, "eligible device pool holds zero available devices")
        }
        let devices = all
            .iter()
            .filter(|(vertex, _)| chosen.contains(&vertex.id))
            .filter_map(|(vertex, _)| match &vertex.body {
                Body::PciFunction(function) => Some(function.pci.bdf.clone()),
                _ => None,
            })
            .collect();
        let excluded = all
            .iter()
            .filter(|(vertex, _)| !chosen.contains(&vertex.id))
            .map(|(vertex, _)| vertex.id.clone())
            .collect();
        Ok(Self { devices, excluded })
    }
}

impl<P: Program + ?Sized> Placement<P> for Pool {
    /// Names itself `"pool"`: the record goes where [`Requested`] puts it,
    /// and the pool names the cards that serve it.
    #[inline]
    fn name(&self) -> &str {
        "pool"
    }

    /// Answers what [`Requested`] answers for the record.
    #[inline]
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        Requested.machine_for(asked)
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

    /// Answers how far back this policy weighs remote answers.
    #[inline]
    pub const fn horizon(&self) -> Horizon {
        self.horizon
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

impl<P: Program + ?Sized> Placement<P> for Rent {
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
    fn machine_for(&self, asked: Asked<'_, P>) -> Placed {
        Requested.machine_for(asked)
    }
}
