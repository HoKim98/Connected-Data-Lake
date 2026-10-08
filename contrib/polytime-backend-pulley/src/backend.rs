//! The execution environment that reaches a body by stepping it.
//!
//! [`::polytime_core::backend::Backend`] asks two things of an environment:
//! what it would ask of a machine, and that it go and ask it. This
//! environment answers zero to both, and that is the correct and finished
//! answer. It opens zero records, issues zero directives and leaves the
//! machine it is handed untouched, because it steps a body in place of
//! lowering one, and stepping reaches the guest's state alone.
//!
//! What the trait carries, then, is the one decision an interpreter shares
//! with every compiler: whether the body is admitted at all.
//! [`PulleyBackend::reach`] walks the shaped program and puts every question
//! a [`Guard`] answers to it, stops what the check stops, and answers that it
//! opened zero records. A caller that wants the body *run* asks
//! [`crate::interpret::Interpreter`] for it, beside this trait, because a run
//! answers more than the trait carries.

use ::polyasm_format::{
    access::{Direction, Span, access},
    executable::Opcode,
    ir::Program,
};
use ::polytime_backend_jit::analysis::{
    Metrics,
    steps::{Bodies, Step},
};
use ::polytime_core::{
    Result,
    backend::{Backend, Compiling, Directing, Extending, Extent, Reacher},
    machine::Machine,
    plugin::{
        Admitting, Counted, Guard, Stop, Stopped, Stretch, Touched, admitted,
    },
    portable::site::Site,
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
    /// body is shaped into is machine-neutral, so every backend shares it.
    /// What comes back is what [`crate::interpret::Interpreter`] steps, and
    /// what the passes did on the way.
    #[::wasm_direct_core::tracing::instrument(
        name = "pulley_backend_open",
        level = Level::INFO,
        err(Display),
    )]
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

    /// Opens one program handed over as an IR into the form this environment
    /// steps.
    ///
    /// The same passes [`Self::open`] runs, read through the [`Program`]
    /// trait, so a frontend that keeps its IR reaches this environment
    /// directly.
    #[::wasm_direct_core::tracing::instrument(
        name = "pulley_backend_open_ir",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
    pub fn open_ir<P>(&self, program: &P) -> Result<(Bodies, Metrics)>
    where
        P: Program + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = ::polytime_backend_jit::analysis::shape_ir(
            program,
            &self.options.shape,
            &mut metrics,
        )?;
        Ok((bodies, metrics))
    }

    /// Puts every question a check answers to one shaped body.
    #[::wasm_direct_core::tracing::instrument(
        name = "pulley_admit",
        level = Level::INFO,
        err(Display),
    )]
    fn admit<G>(&self, bodies: &Bodies, plugin: &G) -> Result<()>
    where
        G: Guard + ?Sized,
    {
        for body in bodies.bodies() {
            if !plugin.admits_record(body.record) {
                return halt(
                    plugin,
                    Stopped {
                        site: Site {
                            function: body.record,
                            pc: 0,
                        },
                        stop: Stop::Record,
                    },
                );
            }
            for step in bodies.window(body) {
                if step.live {
                    self.admit_step::<G>(body.record, step, plugin)?;
                }
            }
            plugin.settled(body.record)?;
        }
        Ok(())
    }

    /// Puts an access question for every step that touches memory.
    ///
    /// The shape is read from [`::polyasm_format::access`], which describes
    /// every access, the atomic, the big-endian and the guarded families
    /// included. The lowering filter a compiling backend uses answers whether
    /// a step is *lowered* on a native lane, and it leaves those families
    /// out, so the access question reads the access table. An atomic touches
    /// the same bytes a plain store touches, and a check that stops one owes
    /// the same answer for the other.
    ///
    /// [`Direction::ReadModifyWrite`] writes as well as reads, so an atomic
    /// reaches [`Guard::admits_write`] as well. Each run of bytes a memory-run
    /// step names, read off [`runs`], meets the same question.
    fn admit_step<G>(&self, record: u32, step: &Step, plugin: &G) -> Result<()>
    where
        G: Guard + ?Sized,
    {
        let site = Site {
            function: record,
            pc: step.pc,
        };
        if !plugin.admits_opcode(step.opcode) {
            return halt(
                plugin,
                Stopped {
                    site,
                    stop: Stop::Opcode,
                },
            );
        }
        let accessed = access(step.opcode).map(|shape| {
            (
                Touched {
                    offset: step.immediate,
                    stretch: Stretch::Fixed(shape.width),
                    atomic: shape.atomic,
                },
                shape.direction,
            )
        });
        let ran = runs(step)?;
        for (touched, direction) in
            accessed.into_iter().chain(ran.into_iter().flatten())
        {
            if let Some(stop) = admitted(Admitting {
                guard: plugin,
                touched,
                direction,
            }) {
                return halt(plugin, Stopped { site, stop });
            }
        }
        if divides(step) && !plugin.admits_division() {
            return halt(
                plugin,
                Stopped {
                    site,
                    stop: Stop::Division,
                },
            );
        }
        Ok(())
    }
}

/// Tells the check which of its answers stopped the body at the site named,
/// and answers that stop as the error the walk raises.
fn halt<G>(plugin: &G, stopped: Stopped) -> Result<()>
where
    G: Guard + ?Sized,
{
    plugin.stopped(stopped)?;
    let Stopped { site, stop } = stopped;
    bail!(PermissionDenied, "a check stopped {stop:?} at {site:?}")
}

/// Answers every run of guest bytes one memory-run step names, each beside
/// what the step does to it.
///
/// A counted row reads its base and count registers out of the step in the
/// order its operand schema names them, and a fixed copy reaches the width
/// its opcode states from both of its registers.
fn runs(step: &Step) -> Result<[Option<(Touched, Direction)>; 2]> {
    let touched = |stretch| Touched {
        offset: step.immediate,
        stretch,
        atomic: None,
    };
    let counted = |base, count| touched(Stretch::Run(Counted { base, count }));
    let fixed = |width| {
        [
            Some((touched(Stretch::Fixed(width)), Direction::Write)),
            Some((touched(Stretch::Fixed(width)), Direction::Read)),
        ]
    };
    Ok(match (step.opcode, step.regs) {
        (
            Opcode::MemoryCopy | Opcode::MemoryMove,
            [Some(destination), Some(source), Some(count), ..],
        ) => [
            Some((counted(destination, count), Direction::Write)),
            Some((counted(source, count), Direction::Read)),
        ],
        (Opcode::MemorySet, [Some(destination), _, Some(count), ..]) => {
            [Some((counted(destination, count), Direction::Write)), None]
        }
        (Opcode::MemoryCompare, [_, Some(lhs), Some(rhs), Some(count), ..]) => {
            [
                Some((counted(lhs, count), Direction::Read)),
                Some((counted(rhs, count), Direction::Read)),
            ]
        }
        (Opcode::MemoryCopy8, [Some(_), Some(_), ..]) => fixed(Span::Eight),
        (Opcode::MemoryCopy64, [Some(_), Some(_), ..]) => {
            fixed(Span::SixtyFour)
        }
        (
            Opcode::MemoryCopy
            | Opcode::MemoryMove
            | Opcode::MemorySet
            | Opcode::MemoryCompare
            | Opcode::MemoryCopy8
            | Opcode::MemoryCopy64,
            _,
        ) => bail!(
            InvalidData,
            "{:?} carries fewer registers than its schema",
            step.opcode
        ),
        _ => [None, None],
    })
}

/// Answers whether one step divides, which is the one arithmetic a check asks
/// about.
fn divides(step: &Step) -> bool {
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
    /// The unit, because stepping writes zero bytes.
    type Artifact = ();

    /// Names how a body is reached here, which is by stepping it.
    #[inline]
    fn name(&self) -> &str {
        "stepping"
    }

    /// Answers that zero is asked of every machine.
    ///
    /// This is exact. An interpreter opens zero records and issues zero
    /// directives whatever the moment, whatever the check and whatever the
    /// machine spells, so every field is zero and stays zero. A caller sizing
    /// a heapless machine against this environment learns that it needs zero
    /// room.
    #[inline]
    fn extent<G>(&self, _extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Admits the body and answers that zero records are opened.
    ///
    /// The machine stays untouched on every path. That is the whole
    /// difference between this environment and the three that compile, and
    /// it is visible here as an argument that goes unread.
    #[::wasm_direct_core::tracing::instrument(
        name = "pulley_reach",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
    fn reach<G, D>(&self, directing: Directing<'_, [u8], G, D>) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let Directing {
            program,
            plugin,
            reach: _,
            machine: _,
        } = directing;
        let (bodies, _metrics) = self.open(program)?;
        self.admit::<G>(&bodies, plugin)?;
        Ok(0)
    }
}

/// This backend steps the program it is handed, and compiles zero records.
impl<P: Program + ?Sized> Backend<P> for PulleyBackend {
    /// The empty set, because stepping a body asks zero machines for work.
    type Machines = ();
    /// The policy that keeps every record where it stands, which is the one
    /// an empty set takes.
    type Placement = ();

    /// Compiles zero records and answers the unit.
    ///
    /// An environment that steps lays down zero bytes, and the unit says
    /// exactly that.
    #[inline]
    fn compile<G>(
        &self,
        _compiling: Compiling<'_, P, G, Self>,
    ) -> Result<Self::Artifact>
    where
        G: Guard + ?Sized,
    {
        Ok(())
    }

    /// Answers the zero extent [`Reacher::extent`] answers, for a program
    /// handed over as an IR.
    #[inline]
    fn extent_ir<G>(&self, _extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Admits a program handed over as an IR and answers that zero records
    /// are opened.
    ///
    /// The walk [`Reacher::reach`] runs over bytes, run over the IR, so a
    /// program built without an encoding reaches the same admission.
    #[::wasm_direct_core::tracing::instrument(
        name = "pulley_reach_ir",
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
            plugin,
            reach: _,
            machine: _,
        } = directing;
        let (bodies, _metrics) = self.open_ir(program)?;
        self.admit::<G>(&bodies, plugin)?;
        Ok(0)
    }
}
