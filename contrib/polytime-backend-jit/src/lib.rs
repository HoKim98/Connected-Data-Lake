//! The backend that reaches a body when something first enters it.
//!
//! Reached through [`::polytime_core::backend::Backend`] and never by name.
//!
//! A backend abstracts *how* a body is reached; this one reaches it late. At
//! load it opens nothing, and when a record is entered that no machine has a
//! body for, it opens that one and no other. That is the whole of what makes
//! this backend the one it is: everything else (what the passes decided, and
//! what each surviving step is directed as) it shares with every other
//! compiling backend.
//!
//! It is **hardware-neutral**. What a directive becomes is the machine's, and
//! nothing here spells an instruction or sees one. The x86-64 encoder, the
//! register cache and the entry contract now live in
//! `contrib/polytime-machine-host`.
//!
//! What a pass decides is [`self::analysis`]'s, so the frame elision,
//! the jump threading, the loop rotation and the store-to-load forwarding
//! this backend relies on are the same decisions every other backend gets.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![no_std]

extern crate alloc;
#[cfg(feature = "clap")]
extern crate std;

pub mod allocation;
pub mod analysis;
mod consts;
mod global;
pub mod options;
pub mod rows;
pub mod schema;
pub mod walk;

use alloc::vec::Vec;
use core::marker::PhantomData;

pub use self::analysis::Metrics;
use self::analysis::{Bodies, shape, shape_ir};
use ::polyasm_format::{ir::{Program, Site}, operands::OpCode};
pub use ::polytime_core::{
    Result,
    backend::{
        Backend, Compiling, Directing, Extending, Extent, Reach, Reacher,
    },
    capability::Capabilities,
    machine::{Emitter, Machine, Machines},
    placement::{Asked, Demands, Placed, Placement},
    plugin::{Guard, Refusal, Refused},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

pub use self::{options::JitOptions, walk::Counting};

/// The backend that opens a record when something first enters it.
///
/// `M` is the set of machines this backend drives and `L` the policy that says
/// which member each record goes to. Both are parameters and not method
/// arguments, because [`Backend::compile`] takes `&Self::Machines`: a backend
/// that could not name its own set could not be handed one. Both default to
/// `()` (the empty set and the policy that moves nothing), so a caller that
/// drives one machine through the directive road still spells `JitBackend`.
#[derive(Clone, Debug)]
pub struct JitBackend<M = (), L = ()> {
    /// How this backend reaches.
    pub options: JitOptions,
    /// The set of machines this backend is built to drive.
    pub machines: PhantomData<M>,
    /// The placement that decides which machine takes which record.
    pub placement: PhantomData<L>,
}

impl<M, L> Default for JitBackend<M, L> {
    /// Reads the policy from the environment and names no machine.
    ///
    /// Written out rather than derived, because a derived one would demand that
    /// the machines and the policy be `Default` too. Neither is stored here
    /// (both are types this backend is written against and not values it
    /// holds), so a bound on them would be a requirement nothing needs.
    #[inline]
    fn default() -> Self {
        Self {
            options: JitOptions::default(),
            machines: PhantomData,
            placement: PhantomData,
        }
    }
}

impl<M, L> JitBackend<M, L> {
    /// Answers the policy this backend reaches with.
    #[inline]
    pub const fn options(&self) -> &JitOptions {
        &self.options
    }

    /// Answers whether one record is opened at `reach`.
    #[inline]
    fn wants(&self, named: &Wanting) -> bool {
        let &Wanting {
            reach,
            record,
            entry,
        } = named;
        match reach {
            Reach::Loaded => {
                self.options.open_entry_at_load && entry == Some(record)
            }
            Reach::Entered(wanted) => wanted == record,
        }
    }

    /// Settles where every record of one program goes, in call order.
    ///
    /// The backend's own way of asking [`settle`], with the shaping policy it
    /// is built with. A caller holding no backend calls that function
    /// directly.
    #[inline]
    pub fn settle<P>(&self, named: Settling<'_, P, M, L>) -> Result<()>
    where
        P: Program + ?Sized,
        M: Machines<P>,
        L: Placement<P>,
    {
        let Settling {
            program,
            machines,
            placement,
            into,
        } = named;
        settle(Settled {
            shape: &self.options.shape,
            program,
            machines,
            placement,
            into,
        })
    }

    /// Opens every record `reach` names, and answers how many that is.
    fn walk<D, G>(&self, named: Walking<'_, D, G>) -> Result<usize>
    where
        D: Machine + ?Sized,
        G: Guard + ?Sized,
    {
        let Walking {
            bodies,
            reach,
            plugin,
            machine,
        } = named;
        let entry = bodies.entry();
        let mut scratch = Vec::new();
        let mut opened = 0;
        for body in bodies.bodies() {
            if !self.wants(&Wanting {
                reach,
                record: body.record,
                entry,
            }) {
                continue;
            }
            if !plugin.admits_record(body.record) {
                plugin.refuse(Refused {
                    site: ::polytime_core::portable::site::Site {
                        function: body.record,
                        pc: 0,
                    },
                    refusal: Refusal::Record,
                })?;
                continue;
            }
            walk::direct(walk::Directing {
                bodies,
                body,
                plugin,
                machine,
                scratch: &mut scratch,
                placed: &[],
                here: ::polytime_core::consts::DEFAULT_MACHINE.to_usize(),
                forwarding: self.options.shape.forward_register_cells,
                widening: self.options.shape.widen_forwarded_cells,
                turning: self.options.shape.turn_forwarded_comparisons,
                ending: self.options.shape.spread_at_an_ending,
            })?;
            plugin.settled(body.record)?;
            opened += 1;
        }
        Ok(opened)
    }
}

/// Which record is being asked about, and where the run is.
///
/// `record` and the ordinal inside `entry` are both `u32` and stood beside one
/// another, so a call with them the other way round asks whether the *entry*
/// is the record being opened — which is true exactly when it should be false.
#[derive(Copy, Clone, Debug)]
struct Wanting {
    /// Where the run currently is.
    reach: Reach,
    /// The record being asked about.
    record: u32,
    /// The record the program declares as its entry, where it declares one.
    entry: Option<u32>,
}

/// Everything [`JitBackend::walk`] is handed.
struct Walking<'a, D, G>
where
    D: Machine + ?Sized,
    G: Guard + ?Sized,
{
    /// The shaped program every record is read out of.
    bodies: &'a Bodies,
    /// Where the run is, which decides which records are opened.
    reach: Reach,
    /// What decides which bodies and which steps may be lowered.
    plugin: &'a G,
    /// The machine every opened record is directed into.
    machine: &'a mut D,
}

/// Everything [`JitBackend::settle`] is handed.
pub struct Settling<'a, P, M, L>
where
    P: Program + ?Sized,
{
    /// The program whose records are being placed.
    pub program: &'a P,
    /// The set of machines the records may go to.
    pub machines: &'a M,
    /// The policy that decides which machine each record goes to.
    pub placement: &'a L,
    /// Where the answer is written, one entry per record.
    pub into: &'a mut [Placed],
}

/// Everything the free [`settle`] is handed.
///
/// [`Settling`] with the shaping policy the backend would have supplied. The
/// two are apart because a caller holding a backend has the policy already and
/// a caller holding none has to state it.
///
/// The plain form supplies an empty proof. A caller holding a guard uses
/// [`settle_proving`] with [`Proving`].
pub struct Settled<'a, P, M, L>
where
    P: Program + ?Sized,
{
    /// How the program is shaped before anything is weighed.
    pub shape: &'a analysis::ShapeOptions,
    /// The program whose records are being placed.
    pub program: &'a P,
    /// The set of machines the records may go to.
    pub machines: &'a M,
    /// The policy that decides which machine each record goes to.
    pub placement: &'a L,
    /// Where the answer is written, one entry per record.
    pub into: &'a mut [Placed],
}

/// Everything [`settle_proving`] is handed.
///
/// [`Settled`] with one field more, and it is the field C4 named: what proves
/// a record. It stands beside the program rather than inside the function so
/// that a build which assembled a prover settles against that prover's
/// verdict, and so that the guard a settlement used is a value a caller can
/// point at.
pub struct Proving<'a, P, M, L, G>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    /// How the program is shaped before anything is weighed.
    pub shape: &'a analysis::ShapeOptions,
    /// The program whose records are being placed.
    pub program: &'a P,
    /// The set of machines the records may go to.
    pub machines: &'a M,
    /// The policy that decides which machine each record goes to.
    pub placement: &'a L,
    /// What states what it has established about each record.
    ///
    /// Read for [`Guard::proven`] and nothing else, and that verdict is the
    /// only attribute set [`Demands::met_by`] weighs.
    pub plugin: &'a G,
    /// Where the answer is written, one entry per record.
    pub into: &'a mut [Placed],
}

/// One record, the policy the body behind it is shaped with, and what states
/// a verdict about it.
struct Weighing<'a, P, G>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    /// How the program is shaped before the body is read.
    shape: &'a analysis::ShapeOptions,
    /// The program the record belongs to.
    program: &'a P,
    /// The record being weighed.
    record: u32,
    /// What states what it has itself established about that record.
    ///
    /// Supplied by the caller. The plain [`settle`] route supplies `()`.
    plugin: &'a G,
}

/// One record, and the program whose constants may name its entry.
struct Addressing<'a, P>
where
    P: Program + ?Sized,
{
    /// The program being read for addresses.
    program: &'a P,
    /// The record whose callers by address are being found.
    record: u32,
}

impl<M, L> Reacher for JitBackend<M, L> {
    /// Where a run begins, which is all a lazy compilation has to answer.
    ///
    /// An `Option` because a program may declare no entry, and an absent
    /// entry is not record zero: a library of records nothing enters is a
    /// legitimate program and a reserved ordinal would name a body in it.
    type Artifact = Option<u32>;

    /// Names how this backend reaches a body, not what it reaches it on.
    #[inline]
    fn name(&self) -> &str {
        &self.options.name
    }

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// The count is what the walk does, not a description of it: this runs
    /// the same walk against [`Counting`], which writes nothing down and adds
    /// one. A caller sizing a machine that has no heap may assert on it.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_extent",
        level = tracing::Level::INFO,
        skip(self, extending),
        err(Display),
    ))]
    fn extent<G>(&self, extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let Extending {
            program,
            reach,
            plugin,
            capabilities,
        } = extending;
        let mut metrics = Metrics::default();
        let bodies = shape(program, &self.options.shape, &mut metrics)?;
        let mut counting = Counting {
            capabilities: *capabilities,
            ..Default::default()
        };
        self.walk(Walking {
            bodies: &bodies,
            reach,
            plugin,
            machine: &mut counting,
        })?;
        Ok(Extent {
            records: counting.records(),
            directives: counting.directives(),
            widest: counting.widest(),
        })
    }

    /// Makes whatever `reach` names runnable, and answers how many records
    /// are opened.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_reach",
        level = tracing::Level::INFO,
        skip(self, directing),
        err(Display),
    ))]
    fn reach<G, D>(&self, directing: Directing<'_, [u8], G, D>) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let Directing {
            program,
            reach,
            plugin,
            machine,
        } = directing;
        let mut metrics = Metrics::default();
        let bodies = shape(program, &self.options.shape, &mut metrics)?;
        let opened = self.walk(Walking {
            bodies: &bodies,
            reach,
            plugin,
            machine,
        })?;
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            records = metrics.records,
            opened,
            "reached what is entered",
        );
        Ok(opened)
    }
}

/// This backend compiles the program it is handed onto the set it is
/// told to drive.
impl<P, M, L> Backend<P> for JitBackend<M, L>
where
    P: Program + ?Sized,
    M: Machines<P>,
    L: Placement<P>,
{
    /// The set this backend is told to drive.
    type Machines = M;
    /// The policy this backend is told to place by.
    type Placement = L;

    /// Settles where every record goes and answers where a run begins.
    ///
    /// A lazy backend writes no body here, and that is the definition of lazy
    /// itself: what it compiles is decided by what is entered,
    /// and nothing is entered yet. What it does do is settle the
    /// placement, because where a record goes has to be known before any record
    /// is directed, a call becomes one thing where the callee is on this
    /// machine and another where it is not, and the first record directed may
    /// call the last.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_compile",
        level = tracing::Level::INFO,
        skip(self, compiling),
        err(Display),
    ))]
    fn compile(
        &self,
        compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact> {
        let Compiling {
            program,
            machines,
            placement,
        } = compiling;
        let mut placed = ::alloc::vec![
            Placed::Interpreted;
            program.records().to_usize()
        ];
        self.settle(Settling {
            program,
            machines,
            placement,
            into: &mut placed,
        })?;
        Ok(program.entry())
    }

    /// Answers what [`Self::reach_ir`] would ask of a machine.
    fn extent_ir<G>(&self, extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let Extending {
            program,
            reach,
            plugin,
            capabilities,
        } = extending;
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        let mut counting = Counting {
            capabilities: *capabilities,
            ..Default::default()
        };
        self.walk(Walking {
            bodies: &bodies,
            reach,
            plugin,
            machine: &mut counting,
        })?;
        Ok(Extent {
            records: counting.records(),
            directives: counting.directives(),
            widest: counting.widest(),
        })
    }

    /// Makes whatever `reach` names runnable, from the IR rather than bytes.
    ///
    /// The same walk as [`Self::reach`], reading the program through the trait
    /// instead of decoding a container first. That is what makes
    /// `.rs -> JIT` and `.poly -> JIT` one path: a Rust frontend answers an
    /// [`Program`] and never encodes anything, a PolyASM frontend answers one
    /// that still has its bytes, and this walk cannot tell them apart.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_reach_ir",
        level = tracing::Level::INFO,
        skip(self, directing),
        err(Display),
    ))]
    #[inline]
    fn reach_ir<G, D>(&self, directing: Directing<'_, P, G, D>) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let Directing {
            program,
            reach,
            plugin,
            machine,
        } = directing;
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        self.walk(Walking {
            bodies: &bodies,
            reach,
            plugin,
            machine,
        })
    }
}

/// Settles where every record of one program goes with an empty proof.
///
/// A caller with a guard supplies it through [`settle_proving`].
///
/// It is a free function and not only a method because the ahead-of-time
/// backend settles a placement too and holds the lazy backend behind a
/// boundary, so it has a shaping policy of its own and no `JitBackend` to ask.
pub fn settle<P, M, L>(named: Settled<'_, P, M, L>) -> Result<()>
where
    P: Program + ?Sized,
    M: Machines<P>,
    L: Placement<P>,
{
    let Settled {
        shape,
        program,
        machines,
        placement,
        into,
    } = named;
    settle_proving(Proving {
        shape,
        program,
        machines,
        placement,
        plugin: &(),
        into,
    })
}

/// Settles where every record goes, proving with the guard it is handed.
///
/// [`settle`] with the guard stated rather than filled in. What the two share
/// is the whole of the walk; what parts them is where the verdict in
/// [`Demands::proven`] comes from, and that is the one thing a placement is
/// allowed to rely on.
///
/// A caller that has assembled a guard hands it here, and its verdicts shape
/// placement. The plain [`settle`] form supplies an empty proof.
///
/// The guard is read for [`Guard::proven`] alone. Nothing here asks it to
/// admit a record or a step, because nothing here lowers one: this settles a
/// placement, and what a guard refuses at a site is asked where the site is
/// walked.
///
/// # Why this is a walk and not a loop over ordinals
///
/// [`Placement::machine_for`] is asked where the *caller* landed, so a cost
/// model reads the boundary it would be paying for; a record whose caller has
/// not been placed yet could only be told a machine chosen at random. And the
/// answer is the same for a program whatever order its records happen to be
/// numbered in, which is what makes a placement a property of the program
/// rather than of the file.
///
/// So the records are walked breadth-first from the entry, through
/// [`Program::callee`], and each is asked with the machine its first caller
/// took. A record the walk never reaches (one nothing calls and the entry is
/// not) is asked afterwards, from [`::polytime_core::consts::DEFAULT_MACHINE`],
/// because a body nothing enters is entered from wherever the host is.
pub fn settle_proving<P, M, L, G>(named: Proving<'_, P, M, L, G>) -> Result<()>
where
    P: Program + ?Sized,
    M: Machines<P>,
    L: Placement<P>,
    G: Guard + ?Sized,
{
    let Proving {
        shape,
        program,
        machines,
        placement,
        plugin,
        into,
    } = named;
    let records = program.records().to_usize();
    let Some(into) = into.get_mut(..records) else {
        bail!(
            InvalidInput,
            "a placement is given room for fewer records than this program \
             carries"
        )
    };
    let mut offers: Vec<Capabilities> = Vec::new();
    for index in 0..M::COUNT {
        let Some(offer) = machines.capabilities(index) else {
            bail!(
                InvalidInput,
                "a set of {} machines names none at {index}, so a placement \
                 would be offered a machine that answers nothing",
                M::COUNT
            )
        };
        offers.push(offer);
    }
    let home = ::polytime_core::consts::DEFAULT_MACHINE.to_usize();
    let mut settled = ::alloc::vec![false; records];
    let mut queue: Vec<(u32, usize)> = Vec::new();
    if let Some(entry) = program.entry() {
        queue.push((entry, home));
    }
    let mut at = 0_usize;
    loop {
        let Some((record, from)) = queue.get(at).copied() else {
            break;
        };
        at = at.saturating_add(1);
        let ordinal = record.to_usize();
        let (Some(seen), Some(cell)) =
            (settled.get_mut(ordinal), into.get_mut(ordinal))
        else {
            bail!(
                InvalidData,
                "a call reaches record {record}, which this program does not \
                 define"
            )
        };
        if *seen {
            continue;
        }
        *seen = true;
        let placed = placement.machine_for(Asked {
            program,
            record,
            demands: &demands_of(&Weighing {
                shape,
                program,
                record,
                plugin,
            }),
            offers: &offers,
            from,
        });
        *cell = placed;
        let here = placed.machine().unwrap_or(home);
        for index in 0..program.length(record) {
            if let Some(callee) = program.callee(Site { record, index }) {
                queue.push((callee, here));
            }
        }
        for addressed in addressed_by(&Addressing { program, record }) {
            queue.push((addressed, here));
        }
    }
    for ordinal in 0..records {
        let (Some(seen), Some(cell)) =
            (settled.get(ordinal), into.get_mut(ordinal))
        else {
            bail!(InvalidData, "a record ordinal left its own arena")
        };
        if *seen {
            continue;
        }
        let Some(record) = u32::try_from_usize(ordinal) else {
            bail!(
                StorageFull,
                "this program names more records than an ordinal counts"
            )
        };
        *cell = placement.machine_for(Asked {
            program,
            record,
            demands: &demands_of(&Weighing {
                shape,
                program,
                record,
                plugin,
            }),
            offers: &offers,
            from: home,
        });
    }
    Ok(())
}

/// Answers every record whose entry one record puts in a register.
///
/// `Xpcadd` is the only way a record's entry reaches a register, so it is the
/// only place an indirect call's possible callees can be enumerated. Without
/// it a record nothing calls directly is placed from the default machine
/// rather than from the machine of the record that took its address, and the
/// boundary the placement is asked to weigh is the wrong one: a record whose
/// address is taken on a device and called there is costed as though it are
/// entered from home.
///
/// The address may name a datum. A datum that happens to
/// equal a record's program counter only adds a record to the walk, which
/// places it from a machine it may never be entered from; that is a looser
/// cost than the truth and never a missing one, and it is the price of
/// reading an address whose kind the image does not record.
///
/// [`::polyasm_format::ir::Record::pc`] is the linked program counter, so the
/// comparison is against the same number the linker wrote into the immediate.
fn addressed_by<P>(named: &Addressing<'_, P>) -> Vec<u32>
where
    P: Program + ?Sized,
{
    let &Addressing { program, record } = named;
    let mut addressed = Vec::new();
    for index in 0..program.length(record) {
        let Some(OpCode::FunctionAddress(taken)) =
            program.at(Site { record, index })
        else {
            continue;
        };
        for ordinal in 0..program.records() {
            let Some(entry) = program.record(ordinal) else {
                continue;
            };
            if entry.ordinal == taken.target_index
                && !addressed.contains(&entry.ordinal)
            {
                addressed.push(entry.ordinal);
            }
        }
    }
    addressed
}

/// Answers what one record asks of whatever runs it.
///
/// Read off the shaped body rather than off the image, so what a policy
/// weighs is the body a machine would actually be handed. The claim the image
/// made about itself travels beside the walk's own findings and never in
/// place of them, which is what leaves a policy able to tell a request from
/// evidence. A program that will not shape demands nothing, because a body
/// nothing could read is a body no machine can be offered.
fn demands_of<P, G>(named: &Weighing<'_, P, G>) -> Demands
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    let &Weighing {
        shape,
        program,
        record,
        plugin,
    } = named;
    let mut metrics = Metrics::default();
    let Ok(bodies) = shape_ir(program, shape, &mut metrics) else {
        return Demands::default();
    };
    let Some(body) = bodies.bodies().iter().find(|body| body.record == record)
    else {
        return Demands::default();
    };
    walk::demands(&walk::Demanding {
        bodies: &bodies,
        body,
        plugin,
        requested: program.attributes(record),
    })
}

