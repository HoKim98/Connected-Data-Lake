//! The backend that performs a body instead of compiling one.
//!
//! Reached through [`::polytime_core::backend::Backend`] and never by name.
//!
//! # It needs no machine, and that is a fact about the trait boundary
//!
//! Every other backend in this tree exists to direct a
//! [`::polytime_core::machine::Machine`]: it walks PolyASM and issues one
//! `emit_*` per surviving step. This one issues none. It reads a step and
//! performs it, so there is nothing for a target to spell and no target to
//! spell it, which is why [`step::run`] takes an
//! [`::polytime_core::environment::Environment`] and not a machine.
//!
//! The claim is checkable, in two places. [`step::run`]
//! has no `emit_*` in scope, because `Environment` carries none. And
//! [`InterpretBackend::extent`] answers zero records and zero directives for
//! every program: a caller sizing an arena for this backend is told, exactly,
//! that it needs none.
//!
//! What it does need is the *other* half of what a machine is, the memory a
//! guest addresses, the registers it holds, and the host it reaches. Those are
//! not emission and never are; they are a running guest's state, and they are
//! what `Environment` names.
//!
//! # It is what makes a placement total
//!
//! A record no machine will accept is not thereby a program that cannot run.
//! Because this backend asks nothing of a target,
//! [`::polytime_core::placement::Placed::Interpreted`] is an answer a
//! placement may always give. Whether the environment then carries the role a
//! particular instruction requires remains an execution-time fact.
//!
//! # What it does not perform
//!
//! A vector step, and for a reason worth stating: a vector register is wider
//! than the word `Environment::registers` and `Environment::floats` are sliced
//! into, so a vector operand has nowhere to be read from as one word. That is
//! the trait boundary showing through and not work left undone, and it is
//! refused by name rather than misperformed. A float step is performed, out
//! of the file `Environment::floats` lends.
//!
//! The role-specific `EpipeRunHost`, `RuntimeWorkRead`, `RuntimeWorkAbort`,
//! `RuntimeWorkWake` and `RuntimeWorkWakeCurrent` steps are refused by name as
//! well. [`Environment`] carries the numeric [`Calling`] contract used by the
//! unrelated `CallIndirectHost` instruction, but no contract for any of those
//! five roles. Recasting one as a numeric call would erase the opcode boundary
//! and is therefore not an interpretation this backend offers.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![no_std]

extern crate alloc;
#[cfg(any(feature = "clap", feature = "std"))]
extern crate std;

mod address;
pub mod consts;
pub mod global;
pub mod options;
mod packet;
pub mod step;
pub mod vector;

use ::polyasm_format::ir::Program;
pub use ::polytime_backend_jit::analysis::{self, Metrics};
use ::polytime_backend_jit::analysis::{shape, shape_ir};
pub use ::polytime_core::{
    Result,
    backend::{
        Backend, Compiling, Directing, Extending, Extent, Reach, Reacher,
    },
    capability::Capabilities,
    environment::{Calling, Environment, Ranged, VectorFile, Vectors},
    machine::{Emitter, Machine},
    plugin::Guard,
};
use ::wasm_direct_core::error::bail;

pub use self::{
    options::InterpretOptions,
    step::{Ran, run},
};

/// The backend that steps a record where it stands.
#[derive(Clone, Debug, Default)]
pub struct InterpretBackend {
    options: InterpretOptions,
}

impl InterpretBackend {
    /// Reads a backend that steps the way `options` asks.
    #[inline]
    pub const fn new(options: InterpretOptions) -> Self {
        Self { options }
    }

    /// Answers the policy this backend steps with.
    #[inline]
    pub const fn options(&self) -> &InterpretOptions {
        &self.options
    }

    /// Steps whatever `reach` names, and answers what the run did.
    ///
    /// Named rather than reached through the trait, because what a run
    /// answers is more than the count [`Backend::reach`] has room for, and a
    /// caller that wants to know how far a body got should not have to
    /// re-derive it.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "interpret_perform",
        level = tracing::Level::INFO,
        skip(self, program, environment),
        err(Display),
    ))]
    pub fn perform<E>(
        &self,
        program: &(impl Program + ?Sized),
        reach: Reach,
        environment: &mut E,
    ) -> Result<Ran>
    where
        E: Environment + ?Sized,
    {
        self.perform_under(program, reach, environment, &())
    }

    /// Steps the same program under the chain a build assembled.
    ///
    /// Every ceiling a run can meet is a [`Guard`]'s: how many steps it may
    /// take and how deep it may call are asked here and answered nowhere in
    /// this crate. A build that assembles no check passes the identity, which
    /// admits everything and folds its comparison away, so [`Self::perform`]
    /// is this method under `()` and a measurement pays nothing for the
    /// question.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "interpret_perform_under",
        level = tracing::Level::INFO,
        skip(self, program, environment, plugin),
        err(Display),
    ))]
    pub fn perform_under<E, G>(
        &self,
        program: &(impl Program + ?Sized),
        reach: Reach,
        environment: &mut E,
        plugin: &G,
    ) -> Result<Ran>
    where
        E: Environment + ?Sized,
        G: Guard + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        let record = match reach {
            Reach::Loaded => match bodies.entry() {
                Some(entry) => entry,
                None => bail!(
                    InvalidData,
                    "a run is asked to begin at an entry this image does \
                     not name"
                ),
            },
            Reach::Entered(record) => record,
        };
        run::<E, G>(&bodies, record, environment, &self.options, plugin)
    }
}

impl Reacher for InterpretBackend {
    /// Nothing, because an interpreter compiles nothing.
    type Artifact = ();

    /// Names how this backend reaches a body, not what it reaches it on.
    #[inline]
    fn name(&self) -> &str {
        &self.options.name
    }

    /// Answers nothing, because nothing is opened and nothing is directed.
    ///
    /// This is the whole asymmetry, written down. An extent is what a caller
    /// sizes a machine's arena by, and a caller sizing one for this backend is
    /// told it needs no arena at all, not a small one, none. Every other
    /// backend answers a count it has to keep in step with its own walk; this
    /// one has no walk to keep in step with.
    #[inline]
    fn extent<G>(&self, _extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Steps whatever `reach` names, through the machine's state alone.
    ///
    /// The machine arrives because the trait hands one to every backend, and
    /// it is narrowed to an [`Environment`] on the way in: `M` is a
    /// [`Machine`] here and [`step::run`] takes it as an `Environment`, which
    /// every machine is. Not one `emit_*` is called, and the bound on
    /// what it is handed to is where that is stated rather than promised.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "interpret_reach",
        level = tracing::Level::INFO,
        skip(self, directing),
        fields(reach = ?directing.reach),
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
        let record = match reach {
            Reach::Loaded => match bodies.entry() {
                Some(entry) => entry,
                None => bail!(
                    InvalidData,
                    "a run is asked to begin at an entry this image does \
                     not name"
                ),
            },
            Reach::Entered(record) => record,
        };
        let ran = run::<D, G>(&bodies, record, machine, &self.options, plugin)?;
        if ran.steps == 0 {
            bail!(InvalidData, "a run took no step at all")
        }
        Ok(0)
    }
}

/// This backend compiles nothing, for the program it is handed.
impl<P: Program + ?Sized> Backend<P> for InterpretBackend {
    /// No machines, because an interpreter drives none.
    ///
    /// This is the type saying what the prose says: an interpreter lives on
    /// [`Environment`] alone, and a set of machines it could emit into would
    /// be a set it never asks anything of.
    type Machines = ();
    /// The policy that moves nothing, which is the only one an empty set can
    /// be asked for.
    type Placement = ();

    /// Compiles nothing and answers nothing.
    ///
    /// Not a refusal: an interpreter reaches every body a program has, and it
    /// reaches them by stepping rather than by writing. Refusing here would
    /// say a program cannot be run this way, and it can.
    #[inline]
    fn compile(
        &self,
        _compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact> {
        Ok(())
    }
}
