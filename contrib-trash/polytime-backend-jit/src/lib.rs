//! JIT backend: defines the form the target takes, just in time, under the
//! Backend impl of [`JitBackend`].
//!
//! The backend that reaches a body when something first enters it.
//!
//! Reached through [`::polytime_core::backend::Backend`], as every backend is.
//!
//! A backend abstracts *how* a body is reached; this one reaches it late. At
//! load it opens zero records, and when a record is entered that every machine
//! holds empty, it opens that one alone. That is the whole of what makes this
//! backend the one it is: everything else (what the passes decided, and what
//! each surviving step is directed as) it shares with every other compiling
//! backend.
//!
//! It is **hardware-neutral**. What a directive becomes is the machine's, and
//! the machine spells every instruction. The x86-64 encoder, the register cache
//! and the entry convention live in `contrib/polytime-machine-host`.
//!
//! What a pass decides is [`self::analysis`]'s, so the frame elision,
//! the jump threading, the loop rotation and the store-to-load forwarding
//! this backend relies on are the same decisions every other backend gets.
//!
//! # One shape per call
//!
//! A program is shaped once per call and every record that call reaches is
//! walked over that one shape, so a call costs one pass over the program in
//! total. [`JitBackend::shape`] and [`JitBackend::shape_ir`] are that shape,
//! and [`JitBackend::open`] walks one record of it, so a backend built on this
//! one (the ahead-of-time one) shapes once and opens every record over the same
//! bodies.
//!
//! # A program the frontend carried on into a machine's code
//!
//! A frontend that translates PolyASM on into target code writes each part of
//! that code as one target section of the container. Where the program
//! carries such parts for a machine of the set, [`Backend::compile`] loads
//! them into the process that reaches them, with zero files and zero linker
//! runs, and answers every symbol of the image at its address beside the
//! image that keeps them standing.
//!
//! # Where a record goes
//!
//! [`Backend::compile`] settles where every record goes and keeps the answer.
//! Every later [`Reacher::reach`] and [`Backend::reach_ir`] reads it: the
//! machine a reach is handed is the default machine, a record placed there is
//! opened, a record placed anywhere else is left to its own machine, and a call
//! into one is the seam directive.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every message goes through `::wasm_direct_core::tracing`.

#![feature(decl_macro)]
#![feature(macro_attr)]
#![feature(macro_metavar_expr_concat)]
#![no_std]
#![recursion_limit = "512"]

extern crate alloc;
#[cfg(any(feature = "clap", feature = "std"))]
extern crate std;

pub mod allocation;
pub mod analysis;
mod consts;
mod global;
mod rows;
mod schema;
#[cfg(all(feature = "std", target_arch = "x86_64", target_os = "linux"))]
mod target;
pub mod walk;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{any::Any, marker::PhantomData};

use self::analysis::{Bodies, Metrics, ShapeOptions, steps::Body};
use ::polyasm_format::{
    ir::{Program, Site},
    operands::OpCode,
};
use ::polytime_core::{
    Result,
    backend::{
        Backend, Compiling, Directing, Extending, Extent, Reach, Reacher,
    },
    capability::Capabilities,
    machine::{Emitter, Machine, Machines, Member},
    placement::{Asked, Demands, Placed, Placement},
    plugin::{Guard, Stop, Stopped},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use self::consts::NAME;
pub use self::walk::Counting;

/// The backend that opens a record when something first enters it.
///
/// `M` is the set of machines this backend drives and `L` the policy that says
/// which member each record goes to. Both are type parameters, because
/// [`Backend::compile`] takes `&mut Self::Machines`: a backend names its own
/// set to be handed one. Both default to `()` (the empty set and the policy
/// that keeps every record where it stands), so a caller that drives one
/// machine through the directive road still spells `JitBackend`.
///
/// What a pass does to a body is [`ShapeOptions`]' to decide and is flattened
/// in here rather than restated, so two backends in one binary name the same
/// flag for the same decision. What is left is this backend's alone: when it
/// reaches a body, and the few things a walk needs that PolyASM leaves to the
/// compiler.
#[derive(Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Args))]
pub struct JitBackend<M = (), L = ()> {
    /// What the passes are asked to decide before anything is directed.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub shape: ShapeOptions,

    /// Names how this backend reaches a body.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-jit-name",
            env = "POLYTIME_JIT_NAME",
            default_value = NAME
        )
    )]
    pub name: String,

    /// Whether the record a program names its entry is opened at load.
    ///
    /// Opening it costs one compilation that nothing has asked for yet, and
    /// saves the first entry the wait. Everything past it is still opened
    /// only when something enters it.
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-jit-open-entry-at-load",
        env = "POLYTIME_JIT_OPEN_ENTRY_AT_LOAD",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    ))]
    pub open_entry_at_load: bool,

    /// The set of machines this backend is built to drive.
    #[cfg_attr(feature = "clap", arg(skip))]
    pub machines: PhantomData<M>,
    /// The placement that decides which machine takes which record.
    #[cfg_attr(feature = "clap", arg(skip))]
    pub placement: PhantomData<L>,
    /// Where every record of the program last compiled goes.
    ///
    /// Empty until [`Backend::compile`] settles a placement, and empty means
    /// every record stands on the default machine, which is what a backend
    /// reaches before any placement is settled. Held behind a lock, so one
    /// backend serves reaches on many threads at once.
    #[cfg_attr(feature = "clap", arg(skip))]
    pub settled: ::spin::RwLock<Vec<Placed>>,
}

impl<M, L> Clone for JitBackend<M, L> {
    /// Copies the policy and the placement last settled.
    ///
    /// Written out by hand, because the machines and the policy are type
    /// parameters held as markers, and a derived bound on them would ask for a
    /// requirement the copy leaves unused.
    #[inline]
    fn clone(&self) -> Self {
        Self {
            shape: self.shape,
            name: self.name.clone(),
            open_entry_at_load: self.open_entry_at_load,
            machines: PhantomData,
            placement: PhantomData,
            settled: ::spin::RwLock::new(self.settled.read().clone()),
        }
    }
}

impl Default for JitBackend {
    /// Builds the policy from its declared defaults over the empty set and
    /// the placement that keeps every record where it stands.
    ///
    /// Written for the default parameters alone, so `JitBackend::default()`
    /// names its type by itself; [`JitBackend::composed`] then names the set
    /// and the policy a compilation drives.
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl JitBackend {
    /// Opens a backend that reaches under the declared defaults, over the
    /// empty set and the placement that keeps every record where it stands.
    #[inline]
    fn new() -> Self {
        Self {
            shape: ShapeOptions::default(),
            name: NAME.to_string(),
            open_entry_at_load: false,
            machines: PhantomData,
            placement: PhantomData,
            settled: ::spin::RwLock::new(Vec::new()),
        }
    }
}

impl<M, L> JitBackend<M, L> {
    /// Answers the same backend driving the set `N` under the policy `K`.
    ///
    /// The set and the policy are type parameters held as markers, so this
    /// keeps the options and the placement last settled and names the new
    /// pair.
    #[inline]
    pub fn composed<N, K>(self) -> JitBackend<N, K> {
        let Self {
            shape,
            name,
            open_entry_at_load,
            machines: _,
            placement: _,
            settled,
        } = self;
        JitBackend {
            shape,
            name,
            open_entry_at_load,
            machines: PhantomData,
            placement: PhantomData,
            settled,
        }
    }

    /// Answers where every record of the program last compiled goes.
    ///
    /// A copy, so a caller holding it holds no borrow of this backend across
    /// the next compilation.
    #[inline]
    pub fn placed(&self) -> Result<Vec<Placed>> {
        match self.settled.try_read() {
            Some(settled) => Ok(settled.clone()),
            None => bail!(
                ResourceBusy,
                "a placement is read while a compilation settles it"
            ),
        }
    }

    /// Shapes one container's bytes under this backend's policy.
    #[inline]
    pub fn shape(&self, program: &[u8]) -> Result<Bodies> {
        analysis::shape(program, &self.shape, &mut Metrics::default())
    }

    /// Shapes one decoded program under this backend's policy.
    #[inline]
    pub fn shape_ir<P>(&self, program: &P) -> Result<Bodies>
    where
        P: Program + ?Sized,
    {
        analysis::shape_ir(program, &self.shape, &mut Metrics::default())
    }

    /// Directs one record of a shaped program into one machine.
    ///
    /// The one place this backend's policy meets [`walk::direct`]: the four
    /// walk choices are read off [`JitBackend::shape`] here and here alone, so
    /// every caller that opens a record (this backend, the ahead-of-time one,
    /// and a trial against a throwaway machine) opens it the same way. Answers
    /// how many directives the record took.
    #[inline]
    pub fn open<D, G>(&self, opening: Opening<'_, '_, D, G>) -> Result<u32>
    where
        D: Emitter + ?Sized,
        G: Guard + ?Sized,
    {
        let Opening {
            bodies,
            body,
            plugin,
            machine,
            scratch,
            placed,
            here,
        } = opening;
        let shape = &self.shape;
        walk::direct(walk::Directing {
            bodies,
            body,
            plugin,
            machine,
            scratch,
            placed,
            here,
            forwarding: shape.forward_register_cells,
            widening: shape.widen_forwarded_cells,
            turning: shape.turn_forwarded_comparisons,
            ending: shape.spread_at_an_ending,
        })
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
            Reach::Loaded => self.open_entry_at_load && entry == Some(record),
            Reach::Entered(wanted) => wanted == record,
        }
    }

    /// Opens every record `reach` names on the default machine, and answers
    /// how many that is.
    fn walk<D, G>(&self, named: Walking<'_, D, G>) -> Result<usize>
    where
        D: Emitter + ?Sized,
        G: Guard + ?Sized,
    {
        let Walking {
            bodies,
            reach,
            plugin,
            machine,
        } = named;
        let Some(placed) = self.settled.try_read() else {
            bail!(
                ResourceBusy,
                "a record is reached while a compilation settles where it goes"
            )
        };
        let here = ::polytime_core::consts::DEFAULT_MACHINE.to_usize();
        let entry = bodies.entry();
        let mut scratch = Vec::new();
        let mut opened = 0;
        for body in bodies.bodies() {
            if !self.wants(&Wanting {
                reach,
                record: body.record,
                entry,
            }) || !stands(&Standing {
                placed: &placed,
                record: body.record,
                here,
            }) {
                continue;
            }
            if !admitted(&Admitting {
                plugin,
                record: body.record,
            })? {
                continue;
            }
            self.open(Opening {
                bodies,
                body,
                plugin,
                machine: &mut *machine,
                scratch: &mut scratch,
                placed: &placed,
                here,
            })?;
            plugin.settled(body.record)?;
            opened += 1;
        }
        Ok(opened)
    }

    /// Answers exactly what one walk over a shaped program would ask of a
    /// machine that says `capabilities` of itself.
    fn count<G>(&self, counted: Counted<'_, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let Counted {
            bodies,
            reach,
            plugin,
            capabilities,
        } = counted;
        let mut counting = Counting {
            capabilities: *capabilities,
            ..Default::default()
        };
        self.walk(Walking {
            bodies,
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
}

/// Everything [`JitBackend::open`] is handed to walk one record.
pub struct Opening<'a, 'p, D, G>
where
    D: Emitter + ?Sized,
    G: Guard + ?Sized,
{
    /// The shaped program the record is read out of.
    pub bodies: &'a Bodies,
    /// The record being opened.
    pub body: &'a Body,
    /// What decides which of its steps are lowered.
    pub plugin: &'a G,
    /// The machine each surviving step is directed into.
    pub machine: &'p mut D,
    /// Where the plan is built, reused across records so nothing reallocates.
    pub scratch: &'p mut Vec<(u32, walk::Shape)>,
    /// Where every record of the program was placed, empty for one machine.
    pub placed: &'a [Placed],
    /// Which member of the placement this machine is.
    pub here: usize,
}

/// Which record is being asked about, and where the run is.
///
/// `record` and the ordinal inside `entry` are both `u32`, so each carries its
/// name, and a call that swapped them would ask whether the *entry* is the
/// record being opened, which answers the opposite of the question meant.
#[derive(Copy, Clone, Debug)]
struct Wanting {
    /// Where the run currently is.
    reach: Reach,
    /// The record being asked about.
    record: u32,
    /// The record the program declares as its entry, where it declares one.
    entry: Option<u32>,
}

/// One record, asked whether it stands on the machine being directed.
struct Standing<'a> {
    /// Where every record was placed, empty where nothing was settled.
    placed: &'a [Placed],
    /// The record being asked about.
    record: u32,
    /// The machine being directed.
    here: usize,
}

/// Answers whether one record stands on the machine being directed.
///
/// An empty placement puts every record on the one machine there is. A settled
/// one puts a record here where it named this machine: a record on another
/// machine belongs to that machine to open, and an interpreted one stays
/// unopened.
#[inline]
fn stands(named: &Standing<'_>) -> bool {
    let &Standing {
        placed,
        record,
        here,
    } = named;
    placed.is_empty()
        || placed
            .get(record.to_usize())
            .and_then(Placed::machine)
            .is_some_and(|machine| machine == here)
}

/// One record put to the plugin before it is opened.
struct Admitting<'a, G: ?Sized> {
    /// What decides whether the record is opened.
    plugin: &'a G,
    /// The record being asked about.
    record: u32,
}

/// Answers whether the plugin admits one record, telling it of a stop.
#[inline]
fn admitted<G>(named: &Admitting<'_, G>) -> Result<bool>
where
    G: Guard + ?Sized,
{
    let &Admitting { plugin, record } = named;
    if plugin.admits_record(record) {
        return Ok(true);
    }
    plugin.stopped(Stopped {
        site: ::polytime_core::portable::site::Site {
            function: record,
            pc: 0,
        },
        stop: Stop::Record,
    })?;
    Ok(false)
}

/// Everything [`JitBackend::walk`] is handed.
struct Walking<'a, D, G>
where
    D: Emitter + ?Sized,
    G: Guard + ?Sized,
{
    /// The shaped program every record is read out of.
    bodies: &'a Bodies,
    /// Where the run is, which decides which records are opened.
    reach: Reach,
    /// What decides which bodies and which steps are lowered.
    plugin: &'a G,
    /// The machine every opened record is directed into.
    machine: &'a mut D,
}

/// Everything [`JitBackend::count`] is handed.
struct Counted<'a, G>
where
    G: Guard + ?Sized,
{
    /// The shaped program every record is read out of.
    bodies: &'a Bodies,
    /// Where the run is, which decides which records are counted.
    reach: Reach,
    /// What decides which bodies and which steps are lowered.
    plugin: &'a G,
    /// What the machine being counted for says of itself.
    capabilities: &'a Capabilities,
}

/// One record opened on the member a placement chose for it.
struct Opened<'a, 'p, M, L, G>
where
    G: Guard + ?Sized,
{
    /// The backend whose policy opens the record.
    backend: &'a JitBackend<M, L>,
    /// The shaped program the record is read out of.
    bodies: &'a Bodies,
    /// The record being opened.
    body: &'a Body,
    /// What decides which of its steps are lowered.
    plugin: &'a G,
    /// Where the plan is built.
    scratch: &'p mut Vec<(u32, walk::Shape)>,
    /// Where every record of the program was placed.
    placed: &'a [Placed],
    /// Which member of the placement the record is opened on.
    here: usize,
}

impl<P, M, L, G> Member<P> for Opened<'_, '_, M, L, G>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    /// How many directives the record took.
    type Answer = u32;

    /// Opens the record on the member the set lends.
    #[inline]
    fn with<D>(self, machine: &mut D) -> Result<Self::Answer>
    where
        D: Machine<P>,
    {
        let Self {
            backend,
            bodies,
            body,
            plugin,
            scratch,
            placed,
            here,
        } = self;
        backend.open(Opening {
            bodies,
            body,
            plugin,
            machine,
            scratch,
            placed,
            here,
        })
    }
}

/// Everything the free [`settle`] is handed.
///
/// The program arrives twice, once as it was handed over and once shaped, so
/// what a placement weighs is the body a machine would actually be handed and
/// the shape is taken once for every record.
pub struct Settling<'a, P, M, L, G>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    /// The program, shaped under the policy of the backend that settles it.
    pub bodies: &'a Bodies,
    /// The program whose records are being placed.
    pub program: &'a P,
    /// The set of machines the records go to.
    pub machines: &'a M,
    /// The policy that decides which machine each record goes to.
    pub placement: &'a L,
    /// The composed plugin, read for what it has established about each
    /// record.
    ///
    /// Read for [`Guard::proven`] alone, and that verdict is the one attribute
    /// set [`Demands::met_by`] weighs.
    pub plugin: &'a G,
    /// Where the answer is written, one entry per record.
    pub into: &'a mut [Placed],
}

/// Everything the free [`settle_offered`] is handed: [`Settling`] with the
/// offers in place of the set they are read from.
pub struct Offering<'a, P, L, G>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    /// The program, shaped under the policy of the backend that settles it.
    pub bodies: &'a Bodies,
    /// The program whose records are being placed.
    pub program: &'a P,
    /// What each offered machine says of itself, in the order an answer of
    /// [`Placed::Machine`] indexes.
    pub offers: &'a [Capabilities],
    /// The policy that decides which machine each record goes to.
    pub placement: &'a L,
    /// The composed plugin, read for what it has established about each
    /// record.
    pub plugin: &'a G,
    /// Where the answer is written, one entry per record.
    pub into: &'a mut [Placed],
}

/// One record, the shape the body behind it is read from, and what states a
/// verdict about it.
struct Weighing<'a, P, G>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    /// The program, shaped once.
    bodies: &'a Bodies,
    /// The body standing for each record ordinal, where one stands.
    at: &'a [Option<usize>],
    /// The program the record belongs to.
    program: &'a P,
    /// The record being weighed.
    record: u32,
    /// What states what it has itself established about that record.
    plugin: &'a G,
}

/// One record, and the program whose constants name its entry.
struct Addressing<'a, P>
where
    P: Program + ?Sized,
{
    /// The program being read for addresses.
    program: &'a P,
    /// Every record ordinal the program defines, read once per settle.
    defined: &'a BTreeSet<u32>,
    /// The record whose callers by address are being found.
    record: u32,
}

impl<M, L> Reacher for JitBackend<M, L> {
    /// Where a run begins, every symbol of the image this process loaded by
    /// its address, and the image itself, kept standing.
    ///
    /// The entry is an `Option` because a program declares its entry where it
    /// has one, and an absent entry differs from record zero: a library of
    /// records entered from outside is a legitimate program, and a reserved
    /// ordinal would name a body in it. The symbols and the image stand where
    /// the frontend carried the program on into the code of a machine of the
    /// set: that code is loaded into this process when it is compiled, so the
    /// caller enters a symbol at its address for as long as it holds the
    /// image. A program of PolyASM alone answers no symbol and no image.
    type Artifact = (
        Option<u32>,
        BTreeMap<String, usize>,
        Option<Arc<dyn Any + Send + Sync>>,
    );

    /// Names how this backend reaches a body.
    #[inline]
    fn name(&self) -> &str {
        &self.name
    }

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// The count is what the walk does: this runs the same walk against
    /// [`Counting`], which writes zero bytes and adds one per directive. A
    /// caller sizing a machine that runs without a heap asserts on it.
    #[::wasm_direct_core::tracing::instrument(
        name = "jit_extent",
        level = Level::INFO,
        err(Display),
    )]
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
        self.count(Counted {
            bodies: &self.shape(program)?,
            reach,
            plugin,
            capabilities,
        })
    }

    /// Makes whatever `reach` names runnable, and answers how many records
    /// are opened.
    #[::wasm_direct_core::tracing::instrument(
        name = "jit_reach",
        level = Level::INFO,
        err(Display),
    )]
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
        let bodies = self.shape(program)?;
        let opened = self.walk(Walking {
            bodies: &bodies,
            reach,
            plugin,
            machine,
        })?;
        ::wasm_direct_core::tracing::debug!(
            records = bodies.bodies().len(),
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

    /// Settles where every record goes, keeps it, opens what a load opens on
    /// the member the placement chose, and answers where a run begins.
    ///
    /// A record placed on a machine outside the set stands on the machine a
    /// later reach hands over, and that reach opens it.
    ///
    /// A lazy backend writes the bodies a load asks for, and that is the
    /// definition of lazy itself: what it compiles is decided by what is
    /// entered, and a load enters zero records. What it does do is settle the
    /// placement, because where a record goes is known before any record is
    /// directed: a call becomes one thing where the callee is on this machine
    /// and another where the callee stands elsewhere, and the first record
    /// directed calls the last as readily as the next.
    #[::wasm_direct_core::tracing::instrument(
        name = "jit_compile",
        level = Level::INFO,
        err(Display),
    )]
    fn compile<G>(
        &self,
        compiling: Compiling<'_, P, G, Self>,
    ) -> Result<Self::Artifact>
    where
        G: Guard + ?Sized,
    {
        let Compiling {
            program,
            plugin,
            machines,
            placement,
        } = compiling;
        cfg_select! {
            all(feature = "std", target_arch = "x86_64", target_os = "linux") => {
                if let Some((symbols, image)) =
                    target::loaded(program, &*machines)?
                {
                    return Ok((program.entry(), symbols, Some(image)));
                }
            }
            _ => {}
        }
        let bodies = self.shape_ir(program)?;
        let mut placed = ::alloc::vec![
            Placed::Interpreted;
            program.records().to_usize()
        ];
        settle(Settling {
            bodies: &bodies,
            program,
            machines: &*machines,
            placement,
            plugin,
            into: &mut placed,
        })?;
        let entry = bodies.entry();
        let mut scratch = Vec::new();
        for body in bodies.bodies() {
            if !self.wants(&Wanting {
                reach: Reach::Loaded,
                record: body.record,
                entry,
            }) {
                continue;
            }
            let Some(here) =
                placed.get(body.record.to_usize()).and_then(Placed::machine)
            else {
                continue;
            };
            let Some(index) = u16::try_from_usize(here) else {
                bail!(
                    InvalidData,
                    "a placement named machine {here}, which is wider than a \
                     machine index"
                )
            };
            if index >= M::COUNT {
                continue;
            }
            if !admitted(&Admitting {
                plugin,
                record: body.record,
            })? {
                continue;
            }
            machines.direct(
                index,
                Opened {
                    backend: self,
                    bodies: &bodies,
                    body,
                    plugin,
                    scratch: &mut scratch,
                    placed: &placed,
                    here,
                },
            )?;
            plugin.settled(body.record)?;
        }
        let Some(mut settled) = self.settled.try_write() else {
            bail!(
                ResourceBusy,
                "a placement is settled while a reach reads the last one"
            )
        };
        *settled = placed;
        Ok((program.entry(), BTreeMap::new(), None))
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
        self.count(Counted {
            bodies: &self.shape_ir(program)?,
            reach,
            plugin,
            capabilities,
        })
    }

    /// Makes whatever `reach` names runnable, from the PolyASM IR rather than
    /// bytes.
    ///
    /// The same walk as [`Self::reach`], reading the program through the trait
    /// in place of decoding a container first. So every frontend a Runtime
    /// binds to this backend reaches it alike: a frontend that keeps its
    /// PolyASM IR answers a [`Program`] built from that IR alone, the PolyASM
    /// frontend answers one that carries its bytes, and this walk walks both
    /// the same way.
    #[::wasm_direct_core::tracing::instrument(
        name = "jit_reach_ir",
        level = Level::INFO,
        err(Display),
    )]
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
        self.walk(Walking {
            bodies: &self.shape_ir(program)?,
            reach,
            plugin,
            machine,
        })
    }
}

/// Settles where every record of one shaped program goes.
///
/// It is a free function as well as a method because the interpreting backend
/// settles a placement too, over the shape it steps, and holds a different
/// backend to ask.
///
/// The guard is read for [`Guard::proven`] alone. Admitting a record or a step
/// belongs to the walk that lowers it: this settles a placement, and what a
/// guard stops at a site is asked where the site is walked.
///
/// # Why this is a walk over calls
///
/// [`Placement::machine_for`] is asked where the *caller* landed, so a cost
/// model reads the boundary it would be paying for; a record asked before its
/// caller is placed would be told a machine chosen at random. And the answer is
/// the same for a program whatever order its records happen to be numbered in,
/// which is what makes a placement a property of the program apart from the
/// file.
///
/// So the records are walked breadth-first from the entry, through
/// [`Program::callee`], and each is asked with the machine its first caller
/// took. A record outside the walk's reach (one that the entry and every call
/// leave unreached) is asked afterwards, from
/// [`::polytime_core::consts::DEFAULT_MACHINE`], because a body entered from
/// outside is entered from wherever the host is.
pub fn settle<P, M, L, G>(named: Settling<'_, P, M, L, G>) -> Result<()>
where
    P: Program + ?Sized,
    M: Machines<P>,
    L: Placement<P>,
    G: Guard + ?Sized,
{
    let Settling {
        bodies,
        program,
        machines,
        placement,
        plugin,
        into,
    } = named;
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
    settle_offered(Offering {
        bodies,
        program,
        offers: &offers,
        placement,
        plugin,
        into,
    })
}

/// Settles where every record of one shaped program goes among offers that
/// arrive as capabilities.
///
/// The walk [`settle`] runs once it has asked its set of machines what each
/// says of itself. A caller that holds the offers before any machine is built
/// (a runner offering the machines a deployment makes available) settles the
/// same placement through here.
pub fn settle_offered<P, L, G>(named: Offering<'_, P, L, G>) -> Result<()>
where
    P: Program + ?Sized,
    L: Placement<P>,
    G: Guard + ?Sized,
{
    let Offering {
        bodies,
        program,
        offers,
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
    let mut at = ::alloc::vec![None; records];
    for (index, body) in bodies.bodies().iter().enumerate() {
        if let Some(cell) = at.get_mut(body.record.to_usize()) {
            *cell = Some(index);
        }
    }
    let home = ::polytime_core::consts::DEFAULT_MACHINE.to_usize();
    let mut defined = BTreeSet::new();
    for ordinal in 0..program.records() {
        if let Some(entry) = program.record(ordinal) {
            defined.insert(entry.ordinal);
        }
    }
    let mut settled = ::alloc::vec![false; records];
    let mut queue: Vec<(u32, usize)> = Vec::new();
    if let Some(entry) = program.entry() {
        queue.push((entry, home));
    }
    let mut next = 0_usize;
    while let Some((record, from)) = queue.get(next).copied() {
        next = next.saturating_add(1);
        let ordinal = record.to_usize();
        let (Some(seen), Some(cell)) =
            (settled.get_mut(ordinal), into.get_mut(ordinal))
        else {
            bail!(
                InvalidData,
                "a call reaches record {record}, outside what this program \
                 defines"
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
                bodies,
                at: &at,
                program,
                record,
                plugin,
            }),
            offers,
            from,
        });
        *cell = placed;
        let here = placed.machine().unwrap_or(home);
        for index in 0..program.length(record) {
            if let Some(callee) = program.callee(Site { record, index }) {
                queue.push((callee, here));
            }
        }
        for addressed in addressed_by(&Addressing {
            program,
            defined: &defined,
            record,
        }) {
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
                bodies,
                at: &at,
                program,
                record,
                plugin,
            }),
            offers,
            from: home,
        });
    }
    Ok(())
}

/// Answers every record whose entry one record puts in a register.
///
/// `FunctionAddress` is the one way a record's entry reaches a register, so it
/// is the one place an indirect call's possible callees are enumerated. With
/// it, a record called through an address is placed from the machine of the
/// record that took its address, so the boundary the placement weighs is the
/// right one: a record whose address is taken on a device and called there is
/// costed from that device.
fn addressed_by<P>(named: &Addressing<'_, P>) -> Vec<u32>
where
    P: Program + ?Sized,
{
    let &Addressing {
        program,
        defined,
        record,
    } = named;
    let mut addressed = Vec::new();
    for index in 0..program.length(record) {
        let Some(OpCode::FunctionAddress(taken)) =
            program.at(Site { record, index })
        else {
            continue;
        };
        if defined.contains(&taken.target_index)
            && !addressed.contains(&taken.target_index)
        {
            addressed.push(taken.target_index);
        }
    }
    addressed
}

/// Answers what one record asks of whatever runs it.
///
/// Read off the shaped body, so what a policy weighs is the body a machine
/// would actually be handed. The claim the image made about itself travels
/// beside the walk's own findings, which is what leaves a policy able to tell a
/// request from what a guard established. A record the shape holds as an import
/// demands the empty set, because an import carries zero steps for any machine
/// to be offered.
fn demands_of<P, G>(named: &Weighing<'_, P, G>) -> Demands
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    let &Weighing {
        bodies,
        at,
        program,
        record,
        plugin,
    } = named;
    let Some(body) = at
        .get(record.to_usize())
        .copied()
        .flatten()
        .and_then(|index| bodies.bodies().get(index))
    else {
        return Demands::default();
    };
    walk::demands(&walk::Demanding {
        bodies,
        body,
        plugin,
        requested: program.attributes(record),
    })
}
