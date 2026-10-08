//! Reaching a body by stepping it.
//!
//! The stepping itself is `polytime-backend-interpret`'s, which is the one
//! stepper every interpreting backend of this tree runs: a program is shaped
//! once, and each step is read and performed in turn by
//! [`::polytime_backend_interpret::run`]. A run emits zero instructions and
//! reaches the guest's state alone.
//!
//! What is this crate's is the state a run steps over. [`Interpreter`] holds a
//! register file of a fixed width and borrows the linear memory a caller lends
//! it, and reaches its host through [`Environment`]: a host is whatever
//! answers [`Environment::call`], and `()` is the empty host that answers
//! each call with zero results.
//! The deepest call a run reaches is the interpreter's own width, asked of
//! [`FuelPlugin`] as every depth ceiling is.

use ::polyasm_format::executable::{Opcode, STACK_POINTER};
use ::polytime_backend_interpret::{InterpretOptions, Prepared};
use ::polytime_backend_jit::analysis::steps::Bodies;
use ::polytime_core::{
    Result,
    backend::Reach,
    capability::{Capabilities, Windows},
    environment::{Calling, Environment},
};
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::{
    error::ErrorKind,
    primitive::{BigPrimitive, Primitive, ShortPrimitive},
};

/// How one run ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// The body it is entered at returned.
    Returned,
    /// A stop the guest placed is reached, at the step named.
    Trapped {
        /// The step the stop stood at.
        step: u32,
    },
}

/// Everything [`Interpreter::new`] is handed.
pub struct InterpreterConfiguration<'a, 'o> {
    /// The shaped program every run steps.
    pub bodies: &'a Bodies,
    /// The linear memory the guest addresses.
    pub linear: &'a mut [u8],
    /// The policy the runs step with.
    pub options: &'o crate::options::PulleyOptions,
}

/// The environment that reaches a body by stepping it.
///
/// `REGISTERS` is the width of the register file a run steps over and `DEPTH`
/// the deepest call a run reaches.
#[derive(Debug)]
pub struct Interpreter<'a, const REGISTERS: usize, const DEPTH: usize> {
    /// The shaped program and the maps every run reads.
    prepared: Prepared,
    /// The linear memory the guest addresses.
    linear: &'a mut [u8],
    /// The guest register file.
    registers: [u64; REGISTERS],
    /// The address the guest stack begins below.
    top: u64,
    /// How many steps the last run took.
    taken: u64,
    /// How deep the last run called.
    depth: usize,
}

impl<'a, const REGISTERS: usize, const DEPTH: usize>
    Interpreter<'a, REGISTERS, DEPTH>
{
    /// Reads an environment that will step `bodies` over `linear`.
    #[inline]
    pub fn new(configuration: InterpreterConfiguration<'a, '_>) -> Self {
        let InterpreterConfiguration {
            bodies,
            linear,
            options,
        } = configuration;
        let top = options
            .stack_top
            .unwrap_or_else(|| u64::from_usize(linear.len()));
        Self {
            prepared: Prepared::shaped(
                bodies.clone(),
                InterpretOptions::default(),
            ),
            linear,
            registers: [0; REGISTERS],
            top,
            taken: 0,
            depth: 0,
        }
    }

    /// Answers the guest register file.
    #[inline]
    pub fn registers(&mut self) -> &mut [u64; REGISTERS] {
        &mut self.registers
    }

    /// Answers the linear memory the guest addresses.
    #[inline]
    pub fn linear(&self) -> &[u8] {
        self.linear
    }

    /// Answers how many steps the last run took.
    #[inline]
    pub const fn taken(&self) -> u64 {
        self.taken
    }

    /// Answers how deep the last run called.
    #[inline]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// Answers the guest stack pointer.
    ///
    /// This is also the frame pointer a body reads through `XmovFp`.
    #[inline]
    pub fn stack(&self) -> u64 {
        self.registers
            .get(usize::from(STACK_POINTER.number()))
            .copied()
            .unwrap_or(self.top)
    }

    /// Steps one record until it returns or reaches a stop the guest placed.
    ///
    /// `host` answers every host call the record makes, and `()` answers
    /// each one with zero results.
    #[::wasm_direct_core::tracing::instrument(
        name = "pulley_enter",
        level = Level::INFO,
        err(Display),
    )]
    pub fn enter<H>(&mut self, record: u32, host: &mut H) -> Result<Status>
    where
        H: Environment + ?Sized,
    {
        let mut lent = Lent {
            linear: &mut *self.linear,
            registers: &mut self.registers,
            top: self.top,
            host,
            retired: None,
        };
        let ran = self.prepared.perform_under(
            Reach::Entered(record),
            &mut lent,
            &FuelPlugin {
                turn_depth_limit: u32::try_from_usize(DEPTH.saturating_add(1)),
                ..FuelPlugin::default()
            },
        );
        let retired = lent.retired;
        match ran {
            Ok(ran) => {
                self.taken = ran.steps;
                self.depth = ran.depth.to_usize();
                Ok(Status::Returned)
            }
            Err(stopped) => match self.trapped(retired) {
                Some(step)
                    if *stopped.kind() == ErrorKind::PermissionDenied =>
                {
                    Ok(Status::Trapped { step })
                }
                _ => Err(stopped),
            },
        }
    }

    /// Answers the step a run last retired, where that step is a stop the
    /// guest placed.
    fn trapped(&self, retired: Option<(u32, u32)>) -> Option<u32> {
        let (record, index) = retired?;
        let bodies = self.prepared.bodies();
        let body = bodies.bodies().iter().find(|body| body.record == record)?;
        let step = body.first.checked_add(index)?;
        let opcode = bodies.steps().get(step.to_usize())?.opcode;
        (opcode == Opcode::Trap).then_some(step)
    }
}

/// The interpreter's own state, lent to one run beside its host.
struct Lent<'a, H: ?Sized> {
    /// The linear memory the guest addresses.
    linear: &'a mut [u8],
    /// The guest register file.
    registers: &'a mut [u64],
    /// The address the guest stack begins below.
    top: u64,
    /// What answers every host call.
    host: &'a mut H,
    /// The record and step the run last retired.
    retired: Option<(u32, u32)>,
}

impl<H: Environment + ?Sized> Environment for Lent<'_, H> {
    /// Says where the guest stack begins, and leaves every other capability
    /// at its default.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                stack_base: self.top,
                ..Windows::EMPTY
            },
            ..Capabilities::default()
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        self.registers
    }

    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        self.host.enter(record)
    }

    #[inline]
    fn runtime_work(&mut self, opcode: Opcode, operand: u64) -> Result<u64> {
        self.host.runtime_work(opcode, operand)
    }

    /// Writes down the step being retired, so a stop names it.
    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        self.retired = Some((record, index));
    }

    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        self.host.call(calling)
    }
}
