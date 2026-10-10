//! The whole eBPF machine whose loaded program the kernel steps.
//!
//! `polytime-machine-ebpf` writes the instruction words and
//! [`LinuxEnvironment`] runs them in the kernel. [`LinuxMachine`] holds the
//! two together and is one [`Machine`]: through `polytime-core`'s
//! [`Composition`], every directive and every selection reaches the eBPF
//! emitter and every question about the running guest reaches the loaded
//! program, so the capabilities a placement weighs are the kernel's profile.

use ::polyasm_format::ir::Program;
use ::polytime_core::{
    environment::Environment,
    machine::{
        Bounding, Composition, Emitter, Machine, Regioning, composed_emitter,
        composed_environment,
    },
};
use ::polytime_machine_ebpf::BpfMachine;
use ::wasm_direct_core::result::Result;

use super::LinuxEnvironment;

/// The eBPF emitter and the loaded program the kernel steps, as one machine.
pub struct LinuxMachine<'a, const WIDTH: usize, const STEPS: usize> {
    /// The loaded program the kernel steps.
    environment: LinuxEnvironment<'a>,

    /// The emitter that writes the instruction words.
    machine: BpfMachine<WIDTH, STEPS>,
}

impl<'a, const WIDTH: usize, const STEPS: usize>
    LinuxMachine<'a, WIDTH, STEPS>
{
    /// Holds one eBPF emitter beside the loaded program it writes for.
    #[inline]
    pub const fn new(
        machine: BpfMachine<WIDTH, STEPS>,
        environment: LinuxEnvironment<'a>,
    ) -> Self {
        Self {
            environment,
            machine,
        }
    }

    /// Answers the loaded program the kernel steps.
    #[inline]
    pub const fn environment(&self) -> &LinuxEnvironment<'a> {
        &self.environment
    }

    /// Answers the emitter that writes the instruction words.
    #[inline]
    pub const fn machine(&self) -> &BpfMachine<WIDTH, STEPS> {
        &self.machine
    }
}

impl<'a, const WIDTH: usize, const STEPS: usize> Composition
    for LinuxMachine<'a, WIDTH, STEPS>
{
    type Emitting = BpfMachine<WIDTH, STEPS>;
    type Running = LinuxEnvironment<'a>;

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

impl<const WIDTH: usize, const STEPS: usize> Environment
    for LinuxMachine<'_, WIDTH, STEPS>
{
    composed_environment!();
}

impl<const WIDTH: usize, const STEPS: usize> Emitter
    for LinuxMachine<'_, WIDTH, STEPS>
{
    /// The inner machine's own instruction.
    type Emit = <BpfMachine<WIDTH, STEPS> as Emitter>::Emit;

    /// The inner machine's own width.
    const REGISTERS: usize = <BpfMachine<WIDTH, STEPS> as Emitter>::REGISTERS;

    composed_emitter!();
}

impl<P: Program + ?Sized, const WIDTH: usize, const STEPS: usize> Machine<P>
    for LinuxMachine<'_, WIDTH, STEPS>
{
    /// The eBPF emitter's own answer: it writes a record step by step.
    const WHOLE: bool = <BpfMachine<WIDTH, STEPS> as Machine<P>>::WHOLE;

    /// Forwards to the eBPF emitter's own walk of one record.
    #[inline]
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        self.machine.region(regioning)
    }

    /// Forwards to the eBPF emitter's own bound.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        self.machine.upper_bound(bounding)
    }

    /// Forwards a warm-up entry to the eBPF emitter.
    #[inline]
    fn warmed(
        &mut self,
        warmed: ::polytime_core::warm::Warmed<'_, P>,
    ) -> Result<()> {
        self.machine.warmed(warmed)
    }
}
