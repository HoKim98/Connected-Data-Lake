//! The whole machine whose executable an engine runs.
//!
//! The machine that owns the executable's instruction set writes it, and
//! [`Launched`] runs it through an engine. [`QemuMachine`] holds the two
//! together and is one [`Machine`]: through `polytime-core`'s
//! [`Composition`], every directive and every selection reaches the inner
//! machine and every question about the running guest reaches the launched
//! process, so the capabilities a placement weighs are the hosted process of
//! the executable's instruction set.

use ::polyasm_format::ir::Program;
use ::polytime_core::{
    environment::Environment,
    machine::{
        Bounding, Composition, Emitter, Machine, Regioning, composed_emitter,
        composed_environment,
    },
};
use ::wasm_direct_core::result::Result;

use crate::{Engine, Launched, Output};

/// The machine `M` and the engine that runs what it writes, as one machine.
pub struct QemuMachine<'a, M, E, R: ?Sized> {
    /// The launched executable the engine runs.
    environment: Launched<'a, E, R>,

    /// The machine that writes the executable.
    machine: M,
}

impl<'a, M, E, R: ?Sized> QemuMachine<'a, M, E, R> {
    /// Holds one machine beside the launched executable it writes for.
    #[inline]
    pub const fn new(machine: M, environment: Launched<'a, E, R>) -> Self {
        Self {
            environment,
            machine,
        }
    }

    /// Answers the launched executable the engine runs.
    #[inline]
    pub const fn environment(&self) -> &Launched<'a, E, R> {
        &self.environment
    }

    /// Answers the machine that writes the executable.
    #[inline]
    pub const fn machine(&self) -> &M {
        &self.machine
    }
}

impl<'a, M, E, R> Composition for QemuMachine<'a, M, E, R>
where
    M: Emitter,
    E: Engine<R, Output = Output>,
    R: ?Sized,
{
    type Emitting = M;
    type Running = Launched<'a, E, R>;

    #[inline]
    fn emitting(&self) -> &Self::Emitting {
        &self.machine
    }

    #[inline]
    fn emitting_mut(&mut self) -> &mut Self::Emitting {
        &mut self.machine
    }

    #[inline]
    fn running(&self) -> &Self::Running {
        &self.environment
    }

    #[inline]
    fn running_mut(&mut self) -> &mut Self::Running {
        &mut self.environment
    }
}

impl<M, E, R> Environment for QemuMachine<'_, M, E, R>
where
    M: Emitter,
    E: Engine<R, Output = Output>,
    R: ?Sized,
{
    composed_environment!();
}

impl<M, E, R> Emitter for QemuMachine<'_, M, E, R>
where
    M: Emitter,
    E: Engine<R, Output = Output>,
    R: ?Sized,
{
    /// The inner machine's own instruction.
    type Emit = <M as Emitter>::Emit;

    /// The inner machine's own width.
    const REGISTERS: usize = <M as Emitter>::REGISTERS;

    composed_emitter!();
}

impl<P, M, E, R> Machine<P> for QemuMachine<'_, M, E, R>
where
    P: Program + ?Sized,
    M: Machine<P>,
    E: Engine<R, Output = Output>,
    R: ?Sized,
{
    /// The inner machine's own answer, so the composition is taken whole
    /// exactly when its machine is.
    const WHOLE: bool = M::WHOLE;

    /// Forwards to the inner machine's own walk of one record.
    #[inline]
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        self.machine.region(regioning)
    }

    /// Forwards to the inner machine's own bound.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        self.machine.upper_bound(bounding)
    }

    /// Forwards a warm-up entry to the inner machine.
    #[inline]
    fn warmed(
        &mut self,
        warmed: ::polytime_core::warm::Warmed<'_, P>,
    ) -> Result<()> {
        self.machine.warmed(warmed)
    }
}
