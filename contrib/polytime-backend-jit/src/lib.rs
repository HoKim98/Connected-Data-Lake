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

//! `macro_metavar_expr_concat` is what joins `emit_` to a registry row's own
//! spelling, which is how one row becomes one method name here as it does in
//! `polytime-core`. Without it this crate would hold a second spelling of the
//! instruction set beside the registry's.
#![feature(macro_metavar_expr_concat)]

extern crate alloc;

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
use ::polyasm_format::{
    ir::{Program, Site},
    operands::OpCode,
};
pub use ::polytime_core::{
    Result,
    backend::{Backend, Extent, Reach, Reacher},
    capability::Capabilities,
    machine::{Emitter, Machine, Machines},
    placement::{Demands, Placed, Placement},
    plugin::{Guard, Refusal},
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
    fn wants(&self, reach: Reach, record: u32, entry: Option<u32>) -> bool {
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
    pub fn settle<P>(
        &self,
        program: &P,
        machines: &M,
        placement: &L,
        into: &mut [Placed],
    ) -> Result<()>
    where
        P: Program + ?Sized,
        M: Machines<P>,
        L: Placement<P>,
    {
        settle(&self.options.shape, program, machines, placement, into)
    }

    /// Opens every record `reach` names, and answers how many that is.
    fn walk<D, G>(
        &self,
        bodies: &Bodies,
        reach: Reach,
        plugin: &G,
        machine: &mut D,
    ) -> Result<usize>
    where
        D: Machine + ?Sized,
        G: Guard + ?Sized,
    {
        let entry = bodies.entry();
        let mut scratch = Vec::new();
        let mut opened = 0;
        for body in bodies.bodies() {
            if !self.wants(reach, body.record, entry) {
                continue;
            }
            if !plugin.admits_record(body.record) {
                plugin.refuse(
                    ::polytime_core::portable::site::Site {
                        function: body.record,
                        pc: 0,
                    },
                    Refusal::Record,
                )?;
                continue;
            }
            walk::direct(
                bodies,
                body,
                plugin,
                machine,
                &mut scratch,
                &[],
                ::polytime_core::consts::DEFAULT_MACHINE.to_usize(),
            )?;
            plugin.settled(body.record)?;
            opened += 1;
        }
        Ok(opened)
    }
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
        skip(self, program, plugin, capabilities),
        err(Display),
    ))]
    fn extent<G>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape(program, &self.options.shape, &mut metrics)?;
        let mut counting = Counting {
            capabilities: *capabilities,
            ..Default::default()
        };
        self.walk(&bodies, reach, plugin, &mut counting)?;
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
        skip(self, program, plugin, machine),
        err(Display),
    ))]
    fn reach<G, D>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        machine: &mut D,
    ) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape(program, &self.options.shape, &mut metrics)?;
        let opened = self.walk(&bodies, reach, plugin, machine)?;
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
        skip(self, program, machines, placement),
        err(Display),
    ))]
    fn compile(
        &self,
        program: &P,
        machines: &Self::Machines,
        placement: &Self::Placement,
    ) -> Result<Self::Artifact> {
        let mut placed = ::alloc::vec![
            Placed::Interpreted;
            program.records().to_usize()
        ];
        self.settle(program, machines, placement, &mut placed)?;
        Ok(program.entry())
    }

    /// Answers what [`Self::reach_ir`] would ask of a machine.
    fn extent_ir<G>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        let mut counting = Counting {
            capabilities: *capabilities,
            ..Default::default()
        };
        self.walk(&bodies, reach, plugin, &mut counting)?;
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
        skip(self, program, plugin, machine),
        err(Display),
    ))]
    #[inline]
    fn reach_ir<G, D>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        machine: &mut D,
    ) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        self.walk(&bodies, reach, plugin, machine)
    }
}

/// Settles where every record of one program goes, in call order.
///
/// Two things make this a walk and not a loop over ordinals. The first is
/// that [`Placement::machine_for`] is asked where the *caller* landed, so a
/// cost model reads the boundary it would be paying for; a record whose
/// caller has not been placed yet could only be told a machine chosen at
/// random. The second is that the answer is the same for a program whatever
/// order its records happen to be numbered in, which is what makes a
/// placement a property of the program rather than of the file.
///
/// So the records are walked breadth-first from the entry, through
/// [`Program::callee`], and each is asked with the machine its first caller
/// took. A record the walk never reaches (one nothing calls and the entry is
/// not) is asked afterwards, from [`::polytime_core::consts::DEFAULT_MACHINE`],
/// because a body nothing enters is entered from wherever the host is.
///
/// It is a free function and not only a method because the ahead-of-time
/// backend settles a placement too and holds the lazy backend behind a
/// boundary, so it has a shaping policy of its own and no `JitBackend` to ask.
pub fn settle<P, M, L>(
    shape: &analysis::ShapeOptions,
    program: &P,
    machines: &M,
    placement: &L,
    into: &mut [Placed],
) -> Result<()>
where
    P: Program + ?Sized,
    M: Machines<P>,
    L: Placement<P>,
{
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
        let placed = placement.machine_for(
            program,
            record,
            &demands_of(shape, program, record),
            &offers,
            from,
        );
        *cell = placed;
        let here = placed.machine().unwrap_or(home);
        for index in 0..program.length(record) {
            if let Some(callee) = program.callee(Site { record, index }) {
                queue.push((callee, here));
            }
        }
        for addressed in addressed_by(program, record) {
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
        *cell = placement.machine_for(
            program,
            record,
            &demands_of(shape, program, record),
            &offers,
            home,
        );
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
fn addressed_by<P>(program: &P, record: u32) -> Vec<u32>
where
    P: Program + ?Sized,
{
    let mut addressed = Vec::new();
    for index in 0..program.length(record) {
        let Some(OpCode::Xpcadd(taken)) = program.at(Site { record, index })
        else {
            continue;
        };
        let address = taken.address;
        for ordinal in 0..program.records() {
            let Some(entry) = program.record(ordinal) else {
                continue;
            };
            if entry.pc == address && !addressed.contains(&entry.ordinal) {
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
fn demands_of<P>(
    shape: &analysis::ShapeOptions,
    program: &P,
    record: u32,
) -> Demands
where
    P: Program + ?Sized,
{
    let mut metrics = Metrics::default();
    let Ok(bodies) = shape_ir(program, shape, &mut metrics) else {
        return Demands::default();
    };
    let Some(body) = bodies.bodies().iter().find(|body| body.record == record)
    else {
        return Demands::default();
    };
    walk::demands(&bodies, body, &(), program.attributes(record))
}
