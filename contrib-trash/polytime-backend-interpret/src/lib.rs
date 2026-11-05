//! Interpret backend: defines the form the target takes, interpreted, under
//! the Backend impl of [`InterpretBackend`].
//!
//! The backend that performs a body in place of compiling one.
//!
//! Reached through [`::polytime_core::backend::Backend`], as every backend is.
//!
//! # It steps through an environment, and that is a fact about the trait
//! boundary
//!
//! Every other backend in this tree exists to direct a
//! [`::polytime_core::machine::Machine`]: it walks PolyASM and issues one
//! `emit_*` per surviving step. This one issues zero. It reads a step and
//! performs it, so every instruction stays unspelled and every target stays out
//! of the run, which is why [`step::run`] takes an
//! [`::polytime_core::environment::Environment`].
//!
//! The claim is checkable, in two places. [`step::run`] holds zero `emit_*`
//! calls in scope, because `Environment` carries none. And
//! [`InterpretBackend::extent`] answers zero records and zero directives for
//! every program: a caller sizing an arena for this backend is told, exactly,
//! that it needs zero bytes.
//!
//! What it does need is the *other* half of what a machine is, the memory a
//! guest addresses, the registers it holds, and the host it reaches. Those are
//! a running guest's state, apart from emission, and they are what
//! `Environment` names.
//!
//! # It is what makes a placement total
//!
//! A record every machine leaves unspelled is still a program that runs.
//! Because this backend asks zero work of a target,
//! [`::polytime_core::placement::Placed::Interpreted`] is an answer a placement
//! always gives. Whether the environment then carries the role a particular
//! instruction requires remains an execution-time fact.
//!
//! # What it stops by name
//!
//! A vector step, and for a reason worth stating: a vector register is wider
//! than the word `Environment::registers` and `Environment::floats` are sliced
//! into, so a vector operand is wider than one word to read from. That is the
//! trait boundary showing through, and the step is stopped by name, apart from
//! being misperformed. A float step is performed, out of the file
//! `Environment::floats` lends.
//!
//! The role-specific `EpipeRunHost` step is stopped by name as well, and the
//! four runtime-work steps reach [`Environment::runtime_work`] by their own
//! opcode. [`Environment`] carries the numeric [`Calling`] form for the
//! unrelated `CallIndirectHost` instruction alone, so each role keeps the
//! opcode boundary that names it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every message goes through `::wasm_direct_core::tracing`.

#![feature(core_float_math)]
#![feature(macro_attr)]
#![no_std]
#![recursion_limit = "512"]

extern crate alloc;
#[cfg(any(feature = "clap", feature = "std"))]
extern crate std;

mod address;
mod consts;
mod global;
mod options;
mod packet;
mod prepared;
mod step;
mod vector;

use ::alloc::{
    string::{String, ToString},
    vec,
};
use ::core::marker::PhantomData;

use ::polyasm_format::ir::Program;
use ::polytime_backend_jit::{Settling, analysis::ShapeOptions, settle};
use ::polytime_core::{
    backend::{Backend, Compiling, Directing, Extending, Extent, Reacher},
    machine::Machine,
    placement::{Placed, Placement},
};
use ::wasm_direct_core::{error::bail, primitive::ShortPrimitive};

use self::consts::{HOST_ARGUMENTS, NAME};

// `polytime-machine-npu` steps a reference call through `Prepared` over these
// `polytime-core` names: it reads them here.
pub use ::polytime_core::{
    Result,
    backend::Reach,
    capability::Capabilities,
    environment::{Calling, Environment, Ranged, VectorFile, Vectors},
    plugin::Guard,
};

use self::options::InterpretOptions;
pub use self::prepared::Prepared;

/// The backend that steps a record where it stands.
///
/// `L` is the policy that says where each record goes. A record it places on
/// the default machine, or leaves to the interpreter, is stepped here; a record
/// it places on any other machine belongs to that machine, and entering one
/// stops the run. `L` defaults to `()`, which places every record on the
/// default machine, so a backend with the default placement steps every record.
///
/// The fields a caller reads and sets are the policy one interpreted run is
/// asked for. [`Default`] reads the backend under the default policy placing
/// every record on the default machine, and [`From`] a placement reads the
/// backend under the default policy placed by it.
#[derive(Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Args))]
pub struct InterpretBackend<L = ()> {
    /// What the passes are asked to decide before anything is stepped.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub shape: ShapeOptions,

    /// Names how this backend reaches a body.
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-interpret-name",
        env = "POLYTIME_INTERPRET_NAME",
        default_value = NAME
    ))]
    pub name: String,

    /// How many registers one host call is handed.
    ///
    /// The PolyASM calling convention passes integer arguments in the lowest
    /// registers, so a host call reads this many of them and writes its
    /// answers back over the same ones.
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-interpret-host-arguments",
        env = "POLYTIME_INTERPRET_HOST_ARGUMENTS",
        default_value_t = HOST_ARGUMENTS
    ))]
    pub host_arguments: u32,

    #[cfg_attr(feature = "clap", arg(skip))]
    placement: PhantomData<L>,
    /// The program [`Backend::compile`] last prepared, with where each of its
    /// records goes.
    ///
    /// Held behind a lock, so one backend steps runs on many threads at once.
    #[cfg_attr(feature = "clap", arg(skip))]
    prepared: ::spin::RwLock<Option<Prepared>>,
}

impl<L> Clone for InterpretBackend<L> {
    /// Copies the policy and the program last prepared.
    ///
    /// Written out by hand, because the policy is a type parameter held as a
    /// marker, and a derived bound on it would ask for a requirement the copy
    /// leaves unused.
    #[inline]
    fn clone(&self) -> Self {
        Self {
            shape: self.shape,
            name: self.name.clone(),
            host_arguments: self.host_arguments,
            placement: PhantomData,
            prepared: ::spin::RwLock::new(self.prepared.read().clone()),
        }
    }
}

impl Default for InterpretBackend {
    /// Reads the policy from its defaults and places every record on the
    /// default machine.
    #[inline]
    fn default() -> Self {
        Self {
            shape: ShapeOptions::default(),
            name: NAME.to_string(),
            host_arguments: HOST_ARGUMENTS,
            placement: PhantomData,
            prepared: ::spin::RwLock::new(None),
        }
    }
}

impl<L> From<L> for InterpretBackend<L> {
    /// Reads the policy from its defaults and places every record by
    /// `placement`'s policy.
    #[inline]
    fn from(_placement: L) -> Self {
        let InterpretBackend {
            shape,
            name,
            host_arguments,
            ..
        } = InterpretBackend::default();
        Self {
            shape,
            name,
            host_arguments,
            placement: PhantomData,
            prepared: ::spin::RwLock::new(None),
        }
    }
}

impl<L> InterpretBackend<L> {
    /// Shapes an immutable program once for repeated record invocations.
    pub fn prepare(
        &self,
        program: &(impl Program + ?Sized),
    ) -> Result<Prepared> {
        Prepared::new(program, self.options())
    }

    /// Answers the policy a prepared program keeps from these fields.
    #[inline]
    fn options(&self) -> InterpretOptions {
        InterpretOptions {
            shape: self.shape,
            host_arguments: self.host_arguments,
        }
    }

    /// Steps `reach` through the program [`Backend::compile`] prepared, or
    /// through `prepared` where the program stands uncompiled, and answers how
    /// many records it stepped.
    fn stepped<G, D>(&self, stepping: Stepping<'_, G, D>) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let Stepping {
            prepared,
            reach,
            plugin,
            machine,
        } = stepping;
        let Some(kept) = self.prepared.try_read() else {
            bail!(
                ResourceBusy,
                "a record is stepped while a compilation prepares the program"
            )
        };
        let ran = match kept.as_ref() {
            Some(kept) => kept.perform_under(reach, machine, plugin)?,
            None => prepared()?.perform_under(reach, machine, plugin)?,
        };
        if ran.steps == 0 {
            bail!(InvalidData, "a run took no step at all")
        }
        Ok(ran.entered.to_usize())
    }
}

/// Everything [`InterpretBackend::stepped`] is handed.
struct Stepping<'a, G: ?Sized, D: ?Sized> {
    /// Shapes the program where it stands unprepared.
    prepared: &'a dyn Fn() -> Result<Prepared>,
    /// Where the run begins.
    reach: Reach,
    /// The composed plugin.
    plugin: &'a G,
    /// The machine whose state the run steps over.
    machine: &'a mut D,
}

impl<L> Reacher for InterpretBackend<L> {
    /// The unit, because an interpreter writes zero bytes.
    type Artifact = ();

    /// Names how this backend reaches a body.
    #[inline]
    fn name(&self) -> &str {
        &self.name
    }

    /// Answers zero, because a run opens zero records and directs zero steps.
    ///
    /// This is the whole asymmetry, written down. An extent is what a caller
    /// sizes a machine's arena by, and a caller sizing one for this backend is
    /// told it needs zero bytes of arena. Every other backend answers a count
    /// it keeps in step with its own walk; this one steps, so its count stays
    /// zero.
    #[inline]
    fn extent<G>(&self, _extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Steps whatever `reach` names, through the machine's state alone.
    ///
    /// The machine arrives because the trait hands one to every backend, and it
    /// is narrowed to an [`Environment`] on the way in: `M` is a [`Machine`]
    /// here and [`step::run`] takes it as an `Environment`, which every machine
    /// is. Zero `emit_*` calls are made, and the bound on what it is handed to
    /// is where that is stated.
    ///
    /// The program [`Backend::compile`] prepared is stepped as it was prepared,
    /// so a run shapes the program zero times.
    #[::wasm_direct_core::tracing::instrument(
        name = "interpret_reach",
        level = Level::INFO,
        fields(reach = ?directing.reach),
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
        self.stepped(Stepping {
            prepared: &|| Prepared::encoded(program, self.options()),
            reach,
            plugin,
            machine,
        })
    }
}

/// This backend prepares the program it is handed and settles where each of
/// its records goes.
impl<P, L> Backend<P> for InterpretBackend<L>
where
    P: Program + ?Sized,
    L: Placement<P>,
{
    /// The empty set, because an interpreter drives zero machines.
    ///
    /// This is the type saying what the prose says: an interpreter lives on
    /// [`Environment`] alone, and every machine stays outside its work.
    type Machines = ();
    /// The policy that says which records are stepped here.
    type Placement = L;

    /// Shapes the program once, settles where each record goes, and keeps
    /// both for every later reach.
    ///
    /// A preparation, apart from a compilation: an interpreter reaches every
    /// body a program has by stepping, and what it keeps is what every run
    /// reads and none writes.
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
        let mut prepared = self.prepare(program)?;
        let mut placed =
            vec![Placed::Interpreted; program.records().to_usize()];
        settle(Settling {
            bodies: prepared.bodies(),
            program,
            machines: &*machines,
            placement,
            plugin,
            into: &mut placed,
        })?;
        prepared.place(placed);
        let Some(mut kept) = self.prepared.try_write() else {
            bail!(
                ResourceBusy,
                "a program is prepared while a run steps the last one"
            )
        };
        *kept = Some(prepared);
        Ok(())
    }

    /// Steps whatever `reach` names, from the IR.
    ///
    /// The program [`Self::compile`] prepared is stepped as it was prepared,
    /// and an uncompiled program is shaped once for this call.
    #[::wasm_direct_core::tracing::instrument(
        name = "interpret_reach_ir",
        level = Level::INFO,
        fields(reach = ?directing.reach),
        err(Display),
    )]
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
        self.stepped(Stepping {
            prepared: &|| self.prepare(program),
            reach,
            plugin,
            machine,
        })
    }

    /// Answers zero, for the reason [`Reacher::extent`] does.
    #[inline]
    fn extent_ir<G>(&self, _extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }
}
