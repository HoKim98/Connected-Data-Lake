//! The execution environment that reaches a body by stepping it.
//!
//! [`::polytime_core::backend::Backend`] asks two things of an environment:
//! what it would ask of a machine, and that it go and ask it. This environment
//! answers nothing to both, and that is the correct and finished answer.
//! It opens no record, issues no directive and never touches
//! the machine it is handed, because it does not lower a body. It steps one,
//! and stepping reaches no machine at all.
//!
//! What is left for the trait to carry, then, is the one decision an
//! interpreter still shares with every compiler: whether the body is admitted
//! at all. [`PulleyBackend::reach`] walks the shaped program and puts every
//! question a [`Guard`] answers to it, refuses what the check refuses, and
//! answers that it opened no record. A caller that wants the body *run* asks
//! [`crate::interpret::Interpreter`] for it, which is outside this trait
//! because the trait has no method that would carry it.

extern crate alloc;

use ::polyasm_format::{
    access::{Direction, access},
    ir::Program,
};
use ::polytime_backend_jit::analysis::{
    Metrics,
    steps::{Bodies, Step},
};
use ::polytime_core::{
    Result,
    backend::{Backend, Extent, Reach, Reacher},
    capability::Capabilities,
    machine::Machine,
    plugin::{Guard, Refusal},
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
        let bodies = ::polytime_backend_jit::analysis::shape(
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
    fn admit<G>(&self, bodies: &Bodies, plugin: &G) -> Result<()>
    where
        G: Guard + ?Sized,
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
            for step in bodies.window(body) {
                if !step.live {
                    continue;
                }
                self.admit_step::<G>(body.record, step, plugin)?;
            }
            plugin.settled(body.record)?;
        }
        Ok(())
    }

    /// Puts an access question for every step that touches memory.
    ///
    /// The shape is read from [`::polyasm_format::access`] and not from the
    /// lowering filter a compiling backend uses. That filter answers whether
    /// a step can be *lowered* here, so it drops the atomic, the big-endian
    /// and the guarded families a native lane cannot spell; reading it as the
    /// access question let an atomic store past every bounds check, because
    /// an access the filter declined to describe is an access nobody asked
    /// about. An atomic touches the same bytes a plain store touches, and a
    /// check that refuses one owes the same answer for the other.
    ///
    /// [`Direction::ReadModifyWrite`] is not a read, so an atomic reaches
    /// [`Guard::admits_write`] as well.
    fn admit_step<G>(&self, record: u32, step: &Step, plugin: &G) -> Result<()>
    where
        G: Guard + ?Sized,
    {
        let tag = u32::from(step.opcode.tag());
        if !plugin.admits_opcode(tag) {
            plugin.refuse(record, step.pc, Refusal::Opcode)?;
            bail!(PermissionDenied, "a check refused {:?}", step.opcode)
        }
        if let Some(shape) = access(step.opcode) {
            let width = u32::from(shape.width);
            if !plugin.admits_access(step.immediate, width) {
                plugin.refuse(record, step.pc, Refusal::Access)?;
                bail!(PermissionDenied, "a check refused an access")
            }
            if !matches!(shape.direction, Direction::Read)
                && !plugin.admits_write(step.immediate, width)
            {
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

impl Reacher for PulleyBackend {
    /// Nothing, because nothing is compiled.
    type Artifact = ();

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
    fn extent<G>(
        &self,
        _program: &[u8],
        _reach: Reach,
        _plugin: &G,
        _capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Admits the body and answers that no record is opened.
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
    fn reach<G, D>(
        &self,
        program: &[u8],
        _reach: Reach,
        plugin: &G,
        _machine: &mut D,
    ) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let (bodies, _metrics) = self.open(program)?;
        self.admit::<G>(&bodies, plugin)?;
        Ok(0)
    }
}

/// This backend compiles nothing, for the program it is handed.
impl<P: Program + ?Sized> Backend<P> for PulleyBackend {
    /// No machines, because stepping a body asks nothing of one.
    type Machines = ();
    /// The policy that moves nothing, which is the only one an empty set can
    /// be asked for.
    type Placement = ();

    /// Compiles nothing and answers nothing.
    ///
    /// An environment that steps has no artifact to lay down, and answering
    /// an empty one of some other shape would claim it had.
    #[inline]
    fn compile(
        &self,
        _program: &P,
        _machines: &Self::Machines,
        _placement: &Self::Placement,
    ) -> Result<Self::Artifact> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ::core::cell::Cell;

    use ::polyasm_format::executable::Opcode;

    use super::*;

    /// A check that writes down which questions it is put.
    #[derive(Debug, Default)]
    struct Heard {
        access: Cell<usize>,
        write: Cell<usize>,
    }

    impl Guard for Heard {
        fn name(&self) -> ::polyasm_format::plugin::Role {
            ::polyasm_format::plugin::Role::Bounds
        }

        fn admits_access(&self, _offset: i64, _width: u32) -> bool {
            self.access.set(self.access.get() + 1);
            true
        }

        fn admits_write(&self, _offset: i64, _width: u32) -> bool {
            self.write.set(self.write.get() + 1);
            true
        }
    }

    /// Answers one step naming an opcode and nothing else.
    fn step(opcode: Opcode) -> Step {
        Step {
            opcode,
            regs: [0; 6],
            immediate: 0,
            aux: 0,
            target: None,
            table: 0,
            table_len: 0,
            mask: 0,
            live: true,
            landed: false,
            pc: 0,
        }
    }

    /// The lowering filter is the reason the question stayed unasked.
    #[test]
    fn the_lowering_filter_describes_no_atomic() {
        for opcode in [
            Opcode::AtomicLoadI8,
            Opcode::AtomicStoreI8,
            Opcode::AtomicAddI8,
        ] {
            assert!(
                ::polytime_backend_jit::analysis::passes::access(opcode)
                    .is_none()
            );
            assert!(access(opcode).is_some());
        }
    }

    #[test]
    fn an_atomic_load_reaches_the_access_question() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::AtomicLoadI8), &heard)
            .expect("the check admitted the step");
        assert_eq!(heard.access.get(), 1);
        assert_eq!(heard.write.get(), 0);
    }

    #[test]
    fn an_atomic_store_reaches_the_write_question() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::AtomicStoreI8), &heard)
            .expect("the check admitted the step");
        assert_eq!(heard.access.get(), 1);
        assert_eq!(heard.write.get(), 1);
    }

    #[test]
    fn a_read_modify_write_reaches_the_write_question() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::AtomicAddI8), &heard)
            .expect("the check admitted the step");
        assert_eq!(heard.access.get(), 1);
        assert_eq!(heard.write.get(), 1);
    }

    #[test]
    fn a_step_that_touches_no_memory_asks_nothing() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::Xadd64), &heard)
            .expect("the check admitted the step");
        assert_eq!(heard.access.get(), 0);
        assert_eq!(heard.write.get(), 0);
    }
}
