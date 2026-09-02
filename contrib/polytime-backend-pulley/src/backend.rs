//! The execution environment that reaches a body by stepping it.
//!
//! [`::polytime_core::backend::Backend`] asks two things of an environment:
//! what it would ask of a machine, and that it go and ask it. This
//! environment answers nothing to both, and that is the correct answer rather
//! than an unfinished one. It opens no record, issues no directive and never
//! touches the machine it is handed, because it does not lower a body -- it
//! steps one, and stepping reaches no machine at all.
//!
//! What is left for the trait to carry, then, is the one decision an
//! interpreter still shares with every compiler: whether the body is admitted
//! at all. [`PulleyBackend::reach`] walks the shaped program and puts every
//! question a [`Plugin`] answers to it, refuses what the check refuses, and
//! answers that it opened no record. A caller that wants the body *run* asks
//! [`crate::interpret::Interpreter`] for it, which is outside this trait
//! because the trait has no method that would carry it.

extern crate alloc;

use ::polyasm_format::ir::Program;
use ::polytime_analysis::{
    Metrics,
    steps::{Bodies, Step},
};
use ::polytime_core::{
    Result,
    backend::{Backend, Extent, Reach},
    capability::Capabilities,
    machine::Machine,
    plugin::{Plugin, Refusal},
};
use ::wasm_direct_core::error::bail;

use crate::options::PulleyOptions;

/// The interpreting execution environment.
#[derive(Clone, Debug, Default)]
pub struct PulleyBackend {
    options: PulleyOptions,
}

impl PulleyBackend {
    /// Reads an environment that steps what `options` asks for.
    #[inline]
    pub const fn new(options: PulleyOptions) -> Self {
        Self { options }
    }

    /// Answers the policy this environment steps by.
    #[inline]
    pub const fn options(&self) -> &PulleyOptions {
        &self.options
    }

    /// Opens one program into the form this environment steps.
    ///
    /// The passes are `polytime-analysis`'s and so is the step form: what a
    /// body is shaped into names no machine, so it is no more this crate's
    /// than it is any other backend's. What comes back is what
    /// [`crate::interpret::Interpreter`] steps, and what the passes did on
    /// the way.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "pulley_backend_open",
        level = tracing::Level::INFO,
        skip(self, program),
        err(Display),
    ))]
    #[inline]
    pub fn open(&self, program: &[u8]) -> Result<(Bodies, Metrics)> {
        let mut metrics = Metrics::default();
        let bodies = ::polytime_analysis::shape(
            program,
            &self.options.shape,
            &mut metrics,
        )?;
        Ok((bodies, metrics))
    }

    /// Puts every question a check answers to one shaped body.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "pulley_admit",
        level = tracing::Level::INFO,
        skip(self, bodies, plugin),
        err(Display),
    ))]
    fn admit<P, G>(&self, bodies: &Bodies, plugin: &G) -> Result<()>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        for body in bodies.bodies() {
            if !plugin.admits_record(body.record) {
                plugin.refuse(body.record, 0, Refusal::Record)?;
                bail!(
                    PermissionDenied,
                    "a check refused record {}",
                    body.record
                )
            }
            for index in Bodies::range(body) {
                let step = &bodies.steps()[index];
                if !step.live {
                    continue;
                }
                self.admit_step::<P, G>(body.record, step, plugin)?;
            }
            plugin.settled(body.record)?;
        }
        Ok(())
    }

    fn admit_step<P, G>(
        &self,
        record: u32,
        step: &Step,
        plugin: &G,
    ) -> Result<()>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        let tag = u32::from(step.opcode.tag());
        if !plugin.admits_opcode(tag) {
            plugin.refuse(record, step.pc, Refusal::Opcode)?;
            bail!(PermissionDenied, "a check refused {:?}", step.opcode)
        }
        if let Some(access) = ::polytime_analysis::passes::access(step.opcode) {
            let width = u32::from(access.width);
            if !plugin.admits_access(step.immediate, width) {
                plugin.refuse(record, step.pc, Refusal::Access)?;
                bail!(PermissionDenied, "a check refused an access")
            }
            if !access.load && !plugin.admits_write(step.immediate, width) {
                plugin.refuse(record, step.pc, Refusal::Write)?;
                bail!(PermissionDenied, "a check refused a store")
            }
        }
        if divides(step) && !plugin.admits_division() {
            plugin.refuse(record, step.pc, Refusal::Division)?;
            bail!(PermissionDenied, "a check refused an untested division")
        }
        Ok(())
    }
}

/// Answers whether one step divides, which is the one arithmetic a check asks
/// about.
fn divides(step: &Step) -> bool {
    use ::polyasm_format::executable::Opcode;
    matches!(
        step.opcode,
        Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XDiv64S
            | Opcode::XDiv64U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::XRem64S
            | Opcode::XRem64U
    )
}

impl<const REGISTERS: usize> Backend<REGISTERS> for PulleyBackend {
    /// Names how a body is reached here, which is by stepping it.
    #[inline]
    fn name(&self) -> &str {
        "stepping"
    }

    /// Answers that nothing would be asked of any machine.
    ///
    /// This is exact and not a placeholder. An interpreter opens no record
    /// and issues no directive whatever the moment, whatever the check and
    /// whatever the machine can do, so every field is zero and stays zero.
    /// A caller sizing a heapless machine against this environment learns
    /// that it needs no room, which is the truth.
    #[inline]
    fn extent<P, G>(
        &self,
        _program: &[u8],
        _reach: Reach,
        _plugin: &G,
        _capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Admits the body and answers that no record was opened.
    ///
    /// The machine is not touched, not once and not conditionally. That is
    /// the whole difference between this environment and the three that
    /// compile, and it is visible here as an argument that goes unread.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "pulley_reach",
        level = tracing::Level::INFO,
        skip(self, program, plugin, _machine),
        err(Display),
    ))]
    #[inline]
    fn reach<P, G, M>(
        &self,
        program: &[u8],
        _reach: Reach,
        plugin: &G,
        _machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        let (bodies, _metrics) = self.open(program)?;
        self.admit::<P, G>(&bodies, plugin)?;
        Ok(0)
    }
}
