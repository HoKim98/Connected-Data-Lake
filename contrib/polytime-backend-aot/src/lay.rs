//! Every record of one shaped program, laid into one machine.
//!
//! A lay is the walk an ahead-of-time compilation is made of: one shape, then
//! every record it names directed into the machine in turn, under the
//! backend's [`Stopping`] policy. It is what every caller that compiles a
//! whole program reaches, whatever it does with the bytes afterwards: a shared
//! object, a standalone executable, a module, or a device image.
//!
//! What a caller adds around it is stated as exactly two traits. [`Trial`]
//! lends a throwaway machine a record is tried against before the kept
//! machine sees it, and [`Keeping`] is asked whether the caller lays a record
//! itself, and told right before and right after a record is directed into
//! the kept machine, which is where a caller reads where the machine put it.
//!
//! [`AotBackend::measure`] is the same walk asked what it would cost, so a
//! caller sizes a throwaway machine from the very records a lay keeps.

use ::alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use ::core::cell::Cell;

use ::polyasm_format::{
    executable::Opcode,
    ir::{Attributes, Program as _, Site as IrSite},
    operands::OpCode,
    plugin::Role,
};
use ::polytime_backend_jit::{
    Counting, JitBackend, Opening,
    analysis::{Bodies, steps::Body},
    walk::Shape,
};
use ::polytime_core::{
    Result,
    backend::Extent,
    capability::Capabilities,
    machine::Emitter,
    placement::Placed,
    plugin::{Guard, Stop, Stopped, Touched},
    portable::site::Site,
};
use ::wasm_direct_core::{
    error::{ErrorKind, bail, error},
    primitive::ShortPrimitive,
};

use crate::{AotBackend, consts::PROGRESS_EVERY, options::Stopping};

/// A throwaway machine a record is tried against before it is kept.
///
/// A directive a machine stops leaves the record it is writing half written
/// and open, so every record is tried first against a machine whose bytes are
/// thrown away, and the kept machine receives a record once it walks there. The
/// machine is fresh for every record: each trial starts from an empty machine.
pub trait Trial {
    /// The machine one trial directs into.
    type Machine<'t>: Emitter
    where
        Self: 't;

    /// Answers an empty machine, or `None` where records go straight to the
    /// kept machine.
    fn fresh(&mut self) -> Result<Option<Self::Machine<'_>>>;
}

/// The empty trial: every record that passes the counter goes to the kept
/// machine.
impl Trial for () {
    /// The counter, named for the type and left unlent.
    type Machine<'t> = Counting;

    /// Answers `None`, so every record goes straight to the kept machine.
    #[inline]
    fn fresh(&mut self) -> Result<Option<Self::Machine<'_>>> {
        Ok(None)
    }
}

/// What a caller does around each record the kept machine is handed.
pub trait Keeping<D: ?Sized> {
    /// Called before a record is walked at all, and answers whether the
    /// caller lays it itself.
    ///
    /// A caller that writes its own bytes for a record in place of a body
    /// writes them into the kept machine here and answers `true`, and the lay
    /// passes the record by, leaving it out of both the walk and the tally.
    #[inline]
    fn replaced(&mut self, _record: u32, _machine: &mut D) -> Result<bool> {
        Ok(false)
    }

    /// Called right before a record is directed into the kept machine.
    #[inline]
    fn opening(&mut self, _record: u32, _machine: &mut D) -> Result<()> {
        Ok(())
    }

    /// Called right after a record is directed into the kept machine and
    /// closed there.
    #[inline]
    fn closed(&mut self, _record: u32, _machine: &mut D) -> Result<()> {
        Ok(())
    }
}

/// Nothing around any record.
impl<D: ?Sized> Keeping<D> for () {}

/// Which records of a shaped program a lay walks, and in what order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Records<'a> {
    /// Every body the shape holds, in the order it holds them.
    Every,
    /// The records named, in the order named.
    Listed(&'a [u32]),
}

/// Everything one lay is handed.
pub struct Laying<'a, 'p, D, G, T, K>
where
    D: Emitter + ?Sized,
    G: Guard + ?Sized,
{
    /// The shaped program every record is read out of.
    pub bodies: &'a Bodies,
    /// Which records are laid, and in what order.
    pub records: Records<'a>,
    /// The composed plugin, consulted at every record and every site.
    pub plugin: &'a G,
    /// The machine every kept record is directed into.
    pub machine: &'p mut D,
    /// The throwaway machine a record is tried against first.
    pub trial: &'p mut T,
    /// What the caller does around each kept record.
    pub keeping: &'p mut K,
    /// Where every record of the program stands, empty for one machine.
    pub placed: &'a [Placed],
    /// Which member of the placement the kept machine is.
    pub here: usize,
}

/// What one lay answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Laid {
    /// Every record directed into the kept machine, in the order directed,
    /// beside how many directives it took.
    pub kept: Vec<(u32, u32)>,
    /// Every cause a record is left out for, and how many records each one
    /// costs, the costliest first.
    pub stopped: Vec<(String, usize)>,
}

impl Laid {
    /// Counts one record left out for `cause`.
    pub(crate) fn tally(&mut self, cause: String) {
        match self.stopped.iter_mut().find(|(held, _)| *held == cause) {
            Some((_, records)) => *records += 1,
            None => self.stopped.push((cause, 1)),
        }
    }

    /// Orders the causes by how many records each cost, costliest first.
    pub(crate) fn settle(&mut self) {
        self.stopped.sort_unstable_by_key(|&(_, records)| {
            ::core::cmp::Reverse(records)
        });
    }
}

/// One record, laid into one machine under one policy.
pub(crate) struct Keep<'a, 'p, D, G, T, K>
where
    D: Emitter + ?Sized,
    G: Guard + ?Sized,
{
    /// The shaped program the record is read out of.
    pub(crate) bodies: &'a Bodies,
    /// The record being laid.
    pub(crate) body: &'a Body,
    /// The composed plugin.
    pub(crate) plugin: &'a G,
    /// The kept machine.
    pub(crate) machine: &'p mut D,
    /// The throwaway machine.
    pub(crate) trial: &'p mut T,
    /// What the caller does around the record.
    pub(crate) keeping: &'p mut K,
    /// Where the plan is built.
    pub(crate) scratch: &'p mut Vec<(u32, Shape)>,
    /// Where every record of the program stands.
    pub(crate) placed: &'a [Placed],
    /// Which member of the placement the kept machine is.
    pub(crate) here: usize,
    /// Where a record left out is counted.
    pub(crate) laid: &'p mut Laid,
}

/// The composed plugin, watched for the first stop a walk reports.
///
/// Every question is the plugin's own and is answered by it. What this adds is
/// the walk's own first stop of one record, which is that record's cause, and
/// under [`Stopping::Strict`] the end of the compilation at that stop.
struct Watched<'a, G: ?Sized> {
    /// The plugin every question goes to.
    plugin: &'a G,
    /// The shaped program, read for the step a stop stands at.
    bodies: &'a Bodies,
    /// The record being walked.
    record: u32,
    /// Whether a stop ends the compilation.
    strict: bool,
    /// The first stop the walk reported at this record.
    first: Cell<Option<Stopped>>,
}

impl<G: Guard + ?Sized> Guard for Watched<'_, G> {
    #[inline]
    fn name(&self) -> Role {
        self.plugin.name()
    }

    #[inline]
    fn names(&self, visit: &mut dyn FnMut(Role)) {
        self.plugin.names(visit);
    }

    #[inline]
    fn proven(&self, record: u32) -> Attributes {
        self.plugin.proven(record)
    }

    #[inline]
    fn admits_record(&self, record: u32) -> bool {
        self.plugin.admits_record(record)
    }

    #[inline]
    fn admits_opcode(&self, opcode: Opcode) -> bool {
        self.plugin.admits_opcode(opcode)
    }

    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        self.plugin.admits_access(touched)
    }

    #[inline]
    fn admits_unmetered(&self, record: u32) -> bool {
        self.plugin.admits_unmetered(record)
    }

    #[inline]
    fn admits_depth(&self, depth: u32) -> bool {
        self.plugin.admits_depth(depth)
    }

    #[inline]
    fn admits_steps(&self, taken: u64) -> bool {
        self.plugin.admits_steps(taken)
    }

    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        self.plugin.admits_write(touched)
    }

    #[inline]
    fn admits_division(&self) -> bool {
        self.plugin.admits_division()
    }

    #[inline]
    fn settled(&self, record: u32) -> Result<()> {
        self.plugin.settled(record)
    }

    /// Keeps the first stop of the record being walked, tells the plugin,
    /// and under [`Stopping::Strict`] ends the compilation there.
    ///
    /// The first, because a walk stops at the first step it fails to direct
    /// and ends there.
    fn stopped(&self, stopped: Stopped) -> Result<()> {
        if self.first.get().is_none() && stopped.site.function == self.record {
            self.first.set(Some(stopped));
        }
        self.plugin.stopped(stopped)?;
        if !self.strict {
            return Ok(());
        }
        let Stopped { site, stop } = stopped;
        let opcode = self
            .bodies
            .steps()
            .iter()
            .find(|step| step.pc == site.pc)
            .map(|step| step.opcode);
        bail!(
            Unsupported,
            "machine stopped at record {} at PC {} ({opcode:?}): {stop:?}",
            site.function,
            site.pc
        )
    }
}

/// Answers the words one record's cause is tallied under.
///
/// The opcode itself where a step stopped the walk, because a person reads a
/// tally for which spelling to answer next and the opcode name says it
/// directly.
fn cause(
    bodies: &Bodies,
    body: &Body,
    first: Option<Stopped>,
    kind: &ErrorKind,
) -> String {
    match first {
        Some(Stopped {
            site,
            stop: Stop::Shape,
        }) => match bodies
            .window(body)
            .iter()
            .find(|step| step.pc == site.pc)
            .map(|step| step.opcode)
        {
            Some(tag) => format!("the walk directs no step spelled {tag:?}"),
            None => String::from("the walk directs no step of this body"),
        },
        Some(Stopped {
            stop: Stop::File, ..
        }) => String::from("a step names a register past this machine's file"),
        Some(Stopped { stop, .. }) => {
            format!("a check stopped the body: {stop:?}")
        }
        None => format!("the machine stops {kind} while spelling this body"),
    }
}

/// Answers the body index each record ordinal stands at, read once.
fn located(bodies: &Bodies) -> Vec<Option<usize>> {
    let mut at: Vec<Option<usize>> = Vec::new();
    for (index, body) in bodies.bodies().iter().enumerate() {
        let ordinal = body.record.to_usize();
        if at.len() <= ordinal {
            at.resize(ordinal.saturating_add(1), None);
        }
        if let Some(cell) = at.get_mut(ordinal) {
            *cell = Some(index);
        }
    }
    at
}

/// One record, looked up in a shape whose bodies are located.
struct Locating<'a> {
    /// The shaped program.
    bodies: &'a Bodies,
    /// The body index each record ordinal stands at.
    at: &'a [Option<usize>],
    /// The record looked up.
    record: u32,
}

/// Answers the body one record stands at.
fn body_of<'a>(locating: &Locating<'a>) -> Result<&'a Body> {
    let &Locating { bodies, at, record } = locating;
    at.get(record.to_usize())
        .copied()
        .flatten()
        .and_then(|index| bodies.bodies().get(index))
        .ok_or_else(|| unhosted(record))
}

/// Answers the stop for a record the shape holds as an import.
fn unhosted(record: u32) -> ::wasm_direct_core::error::Error {
    error!(
        Unsupported,
        "record {record} has no body here, so it enters an imported host \
         service"
    )
}

/// Answers whether one record stands on the machine being laid into.
///
/// An empty placement puts every record on the one machine there is. A settled
/// one puts a record here only where it named this machine.
#[inline]
fn stands(placed: &[Placed], record: u32, here: usize) -> bool {
    placed.is_empty()
        || placed
            .get(record.to_usize())
            .and_then(Placed::machine)
            .is_some_and(|machine| machine == here)
}

impl<M, L> AotBackend<JitBackend<M, L>> {
    /// Lays every record `laying` names into one machine.
    ///
    /// The program is shaped once by the caller and every record is walked
    /// over that shape. A record a settled placement puts on another machine
    /// belongs to that machine and is passed by. A record the plugin stops is
    /// a stop like any other.
    pub fn lay<D, G, T, K>(
        &self,
        laying: Laying<'_, '_, D, G, T, K>,
    ) -> Result<Laid>
    where
        D: Emitter + ?Sized,
        G: Guard + ?Sized,
        T: Trial,
        K: Keeping<D>,
    {
        let Laying {
            bodies,
            records,
            plugin,
            machine,
            trial,
            keeping,
            placed,
            here,
        } = laying;
        let count = bodies.bodies().len();
        if count > self.options.record_capacity.to_usize() {
            bail!(
                StorageFull,
                "the program names {count} records and {} are allowed",
                self.options.record_capacity
            );
        }
        let progress = self.options.progress;
        if progress {
            ::wasm_direct_core::tracing::info!(
                "Polytime AOT shaped records={count}"
            );
        }
        let chosen = self.chosen(bodies, records)?;
        let mut scratch = Vec::new();
        let mut laid = Laid::default();
        for (ordinal, &at) in chosen.iter().enumerate() {
            if progress && ordinal % PROGRESS_EVERY == 0 {
                ::wasm_direct_core::tracing::info!(
                    "Polytime AOT emitted {ordinal}/{count} records"
                );
            }
            let Some(body) = bodies.bodies().get(at) else {
                bail!(InvalidData, "a record names a body this shape lacks")
            };
            if !stands(placed, body.record, here) {
                continue;
            }
            self.keep(Keep {
                bodies,
                body,
                plugin,
                machine: &mut *machine,
                trial: &mut *trial,
                keeping: &mut *keeping,
                scratch: &mut scratch,
                placed,
                here,
                laid: &mut laid,
            })?;
        }
        laid.settle();
        Ok(laid)
    }

    /// Answers exactly what a lay of every record would ask of a machine that
    /// says `capabilities` of itself.
    ///
    /// Each record is walked once, against a counter of its own, which is the
    /// walk [`Self::keep`] tries a record against first: a record that walk
    /// stops is left out of the count the way a lay leaves it out of the
    /// machine, and under [`Stopping::Strict`] the stop ends the count as it
    /// ends the lay. So [`Extent::widest`] is the widest record
    /// the kept machine is handed, and a caller sizing a throwaway machine for
    /// a [`Trial`] reads it here, over the shape it lays.
    pub(crate) fn measure<G>(
        &self,
        measuring: Measuring<'_, G>,
    ) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let Measuring {
            bodies,
            plugin,
            capabilities,
        } = measuring;
        let placed = self.jit().placed()?;
        let here = ::polytime_core::consts::DEFAULT_MACHINE.to_usize();
        let strict = matches!(self.options.stopping, Stopping::Strict);
        let mut scratch = Vec::new();
        let mut extent = Extent::default();
        for body in bodies.bodies() {
            let record = body.record;
            if !stands(&placed, record, here) {
                continue;
            }
            let watched = Watched {
                plugin,
                bodies,
                record,
                strict,
                first: Cell::new(None),
            };
            if !plugin.admits_record(record) {
                watched.stopped(Stopped {
                    site: Site {
                        function: record,
                        pc: 0,
                    },
                    stop: Stop::Record,
                })?;
                continue;
            }
            let mut counting = Counting {
                capabilities: *capabilities,
                ..Counting::default()
            };
            match self.jit().open(Opening {
                bodies,
                body,
                plugin: &watched,
                machine: &mut counting,
                scratch: &mut scratch,
                placed: &placed,
                here,
            }) {
                Err(fault) if strict => return Err(fault),
                Err(_) => continue,
                Ok(_) => {
                    extent.records =
                        extent.records.saturating_add(counting.records());
                    extent.directives =
                        extent.directives.saturating_add(counting.directives());
                    extent.widest = extent.widest.max(counting.widest());
                }
            }
        }
        Ok(extent)
    }

    /// Answers every record a run entered at `entry` reaches, breadth first.
    ///
    /// A direct call reaches its callee. Where `addressed` is set, a record
    /// whose entry another record takes as an address is reached as well,
    /// through `FunctionAddress` and through `Xpcadd`, because a machine that
    /// lays down what a run reaches also lays down every record an indirect
    /// call enters.
    pub fn reachable(&self, reaching: Reaching<'_>) -> Result<Vec<u32>> {
        let Reaching {
            bodies,
            entry,
            addressed,
        } = reaching;
        let at = located(bodies);
        let mut counters = BTreeMap::new();
        if addressed {
            for body in bodies.bodies() {
                counters.entry(body.pc).or_insert(body.record);
            }
        }
        let mut records = vec![entry];
        let mut next = 0;
        while let Some(&record) = records.get(next) {
            next += 1;
            let body = body_of(&Locating {
                bodies,
                at: &at,
                record,
            })?;
            for index in 0..body.count {
                let site = IrSite { record, index };
                let callee = match bodies.at(site) {
                    Some(OpCode::FunctionAddress(address)) if addressed => {
                        if address.target_offset != 0 {
                            bail!(
                                Unsupported,
                                "a function address names the middle of \
                                 record {}, and a record is entered at its \
                                 start",
                                address.target_index
                            )
                        }
                        Some(address.target_index)
                    }
                    Some(OpCode::Xpcadd(address)) if addressed => {
                        counters.get(&address.address).copied()
                    }
                    _ => bodies.callee(site),
                };
                if let Some(callee) = callee
                    && !records.contains(&callee)
                {
                    records.push(callee);
                }
            }
        }
        Ok(records)
    }

    /// Answers the body index of every record a lay walks, in order.
    fn chosen(
        &self,
        bodies: &Bodies,
        records: Records<'_>,
    ) -> Result<Vec<usize>> {
        let listed = match records {
            Records::Every => return Ok((0..bodies.bodies().len()).collect()),
            Records::Listed(listed) => listed,
        };
        let at = located(bodies);
        listed
            .iter()
            .map(|&record| {
                at.get(record.to_usize())
                    .copied()
                    .flatten()
                    .ok_or_else(|| unhosted(record))
            })
            .collect()
    }

    /// Lays one record under this backend's [`Stopping`] policy.
    ///
    /// A record the kept machine takes is written down beside how many
    /// directives it took, and the plugin is told the record is settled, as
    /// the lazy backend tells it after every record it opens. A record left
    /// out is tallied under its cause.
    pub(crate) fn keep<D, G, T, K>(
        &self,
        keep: Keep<'_, '_, D, G, T, K>,
    ) -> Result<()>
    where
        D: Emitter + ?Sized,
        G: Guard + ?Sized,
        T: Trial,
        K: Keeping<D>,
    {
        let Keep {
            bodies,
            body,
            plugin,
            machine,
            trial,
            keeping,
            scratch,
            placed,
            here,
            laid,
        } = keep;
        let record = body.record;
        if keeping.replaced(record, machine)? {
            return Ok(());
        }
        let watched = Watched {
            plugin,
            bodies,
            record,
            strict: matches!(self.options.stopping, Stopping::Strict),
            first: Cell::new(None),
        };
        if !plugin.admits_record(record) {
            watched.stopped(Stopped {
                site: Site {
                    function: record,
                    pc: 0,
                },
                stop: Stop::Record,
            })?;
            laid.tally(cause(
                bodies,
                body,
                watched.first.get(),
                &ErrorKind::PermissionDenied,
            ));
            return Ok(());
        }
        if watched.strict {
            keeping.opening(record, machine)?;
            let directives = self.jit().open(Opening {
                bodies,
                body,
                plugin: &watched,
                machine: &mut *machine,
                scratch,
                placed,
                here,
            })?;
            keeping.closed(record, machine)?;
            plugin.settled(record)?;
            laid.kept.push((record, directives));
            return Ok(());
        }
        let mut counting = Counting {
            capabilities: machine.capabilities(),
            ..Counting::default()
        };
        let mut spelled = self.jit().open(Opening {
            bodies,
            body,
            plugin: &watched,
            machine: &mut counting,
            scratch: &mut *scratch,
            placed,
            here,
        });
        if spelled.is_ok()
            && let Some(mut attempt) = trial.fresh()?
        {
            spelled = self.jit().open(Opening {
                bodies,
                body,
                plugin: &watched,
                machine: &mut attempt,
                scratch: &mut *scratch,
                placed,
                here,
            });
        }
        if let Err(fault) = spelled {
            laid.tally(cause(bodies, body, watched.first.get(), fault.kind()));
            return Ok(());
        }
        keeping.opening(record, machine)?;
        let directives = self.jit().open(Opening {
            bodies,
            body,
            plugin,
            machine: &mut *machine,
            scratch,
            placed,
            here,
        })?;
        keeping.closed(record, machine)?;
        plugin.settled(record)?;
        laid.kept.push((record, directives));
        Ok(())
    }
}

/// One shaped program, asked what laying it would cost.
pub(crate) struct Measuring<'a, G: ?Sized> {
    /// The program, shaped once.
    pub bodies: &'a Bodies,
    /// The composed plugin.
    pub plugin: &'a G,
    /// What the machine being measured for says of itself.
    pub capabilities: &'a Capabilities,
}

/// One shaped program, asked what a run entered at one record reaches.
#[derive(Copy, Clone, Debug)]
pub struct Reaching<'a> {
    /// The shaped program.
    pub bodies: &'a Bodies,
    /// The record a run is entered at.
    pub entry: u32,
    /// Whether a record whose entry is taken as an address is reached.
    pub addressed: bool,
}
