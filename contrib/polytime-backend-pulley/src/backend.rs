//! The execution environment that reaches a body by stepping it.
//!
//! [`::polytime_core::backend::Backend`] asks two things of an environment:
//! what it would ask of a machine, and that it go and ask it. This
//! environment answers zero to both, and that is the correct and finished
//! answer. It opens zero records and issues zero directives, because it
//! steps a body in place of lowering one, and stepping reaches the guest's
//! state alone.
//!
//! What the trait carries beside that is the one decision an interpreter
//! shares with every compiler: whether the body is admitted at all.
//! [`PulleyBackend::reach`] walks the shaped program and puts every question
//! a [`Guard`] answers to it, stops what the check stops, and answers that it
//! opened zero records. Where the container carries Pulley bytecode, a reach
//! that enters a record then steps that record's bytecode over the
//! environment of the machine it is handed: the guest state the record
//! leaves is the run's answer, and the machine spells zero instructions.

use ::polyasm_format::{
    access::{Direction, Run, RunExtent, access, run},
    executable::OperandLayout,
    fault::{Fault, fault},
    ir::Program,
};
use ::polytime_backend_jit::analysis::{
    Metrics,
    options::ShapeOptions,
    steps::{Bodies, Step},
};
use ::polytime_core::{
    Result,
    backend::{
        Backend, Compiling, Directing, Extending, Extent, Reach, Reacher,
    },
    machine::Machine,
    plugin::{
        Admitting, Counted, Guard, Stop, Stopped, Stretch, Touched, admitted,
    },
    portable::site::Site,
};
use ::wasm_direct_core::error::bail;

/// The interpreting execution environment.
///
/// The one choice a caller makes is what every pass is asked to do to a body
/// before it is admitted; the passes and their flags are
/// [`::polytime_backend_jit::analysis`]'s, flattened in so one flag names one
/// decision. The options name zero triples: a backend is hardware-neutral,
/// so the target stays with the machine.
#[derive(Clone, Debug, Default, ::clap::Args)]
pub struct PulleyBackend {
    /// What every pass is asked to do to a body before it is admitted.
    #[command(flatten)]
    shape: ShapeOptions,

    /// Where the guest's stack pointer stands when a run begins.
    ///
    /// The stack grows down from here, so this is an offset into the linear
    /// memory the machine holds. A caller that leaves it unset puts the stack
    /// at the end of that memory; `None` spells the unset case, because zero
    /// is itself an offset a caller names.
    #[arg(
        long = "polytime-pulley-stack-top",
        env = "POLYTIME_PULLEY_STACK_TOP"
    )]
    pub stack_top: Option<u64>,
}

impl PulleyBackend {
    /// Opens one program into the form this environment admits.
    ///
    /// The passes are `polytime-analysis`'s and so is the step form: what a
    /// body is shaped into is machine-neutral, so every backend shares it.
    /// What comes back is the shaped program and what the passes did on the
    /// way.
    #[::wasm_direct_core::tracing::instrument(
        name = "pulley_backend_open",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
    fn open(&self, program: &[u8]) -> Result<(Bodies, Metrics)> {
        let mut metrics = Metrics::default();
        let bodies = ::polytime_backend_jit::analysis::shape(
            program,
            &self.shape,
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
    fn open_ir<P>(&self, program: &P) -> Result<(Bodies, Metrics)>
    where
        P: Program + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = ::polytime_backend_jit::analysis::shape_ir(
            program,
            &self.shape,
            &mut metrics,
        )?;
        Ok((bodies, metrics))
    }

    /// Steps the record `reach` enters on the container's Pulley bytecode,
    /// over the machine's environment, where the container carries one.
    ///
    /// A container free of a Pulley section is admitted alone, the answer a
    /// loaded reach gives as well.
    fn stepped<D>(&self, stepped: Stepped<'_, D>) -> Result<()>
    where
        D: Machine + ?Sized,
    {
        let Stepped {
            program,
            reach,
            machine,
        } = stepped;
        let Reach::Entered(record) = reach else {
            return Ok(());
        };
        let sections =
            match ::polytime_core::portable::container::decode(program) {
                Err(error) => {
                    bail!(InvalidData, "the bytes hold no container: {error}")
                }
                Ok(container) => container.sections,
            };
        let image = match ::polyasm_format::pulley::decode_for_module(&sections)
        {
            Err(error) => {
                bail!(InvalidData, "the Pulley section stops decoding: {error}")
            }
            Ok(None) => return Ok(()),
            Ok(Some(image)) => image,
        };
        crate::step::step(crate::step::Stepping {
            image: &image,
            record,
            stack_top: self.stack_top,
            environment: machine,
        })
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
                    self.admit_step(body.record, step, plugin)?;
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
        let divides = fault(step.opcode) == Some(Fault::Zero);
        if divides && !plugin.admits_division() {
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

/// One program and the record a reach enters, and the machine it runs over.
struct Stepped<'a, D: ?Sized> {
    /// The program, spelled as its container's bytes.
    program: &'a [u8],
    /// What the reach names.
    reach: Reach,
    /// The machine whose environment the record runs over.
    machine: &'a mut D,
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
/// What a row moves is the registry's [`run`]: its extent and what it does at
/// its destination and at its source. Which register holds each base and the
/// count is the row's operand schema: a copy and a fill name the destination
/// at slot zero, the source or the fill value at slot one and the count at
/// slot two, and a comparison answers at slot zero and reads its two runs at
/// slots one and two over the count at slot three.
fn runs(step: &Step) -> Result<[Option<(Touched, Direction)>; 2]> {
    let Some(Run {
        extent,
        destination,
        source,
        ..
    }) = run(step.opcode)
    else {
        return Ok([None, None]);
    };
    let touched = |direction: Option<Direction>, stretch| {
        direction.map(|direction| {
            (
                Touched {
                    offset: step.immediate,
                    stretch,
                    atomic: None,
                },
                direction,
            )
        })
    };
    let counted = |base, count| Stretch::Run(Counted { base, count });
    Ok(match (extent, step.opcode.operand_layout(), step.regs) {
        (RunExtent::Fixed(width), _, [Some(_), Some(_), ..]) => [
            touched(destination, Stretch::Fixed(width)),
            touched(source, Stretch::Fixed(width)),
        ],
        (
            RunExtent::Counted,
            OperandLayout::CountedCompare,
            [_, Some(lhs), Some(rhs), Some(count), ..],
        ) => [
            touched(Some(Direction::Read), counted(lhs, count)),
            touched(Some(Direction::Read), counted(rhs, count)),
        ],
        (
            RunExtent::Counted,
            OperandLayout::CountedFill,
            [Some(base), _, Some(count), ..],
        ) => [touched(destination, counted(base, count)), None],
        (
            RunExtent::Counted,
            OperandLayout::CountedCopy,
            [Some(base), Some(beside), Some(count), ..],
        ) => [
            touched(destination, counted(base, count)),
            touched(source, counted(beside, count)),
        ],
        _ => bail!(
            InvalidData,
            "{:?} carries fewer registers than its schema",
            step.opcode
        ),
    })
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

    /// Admits the body, steps the record an entered reach names on the
    /// container's Pulley bytecode, and answers that zero records are opened.
    ///
    /// The machine spells zero instructions on every path. That is the whole
    /// difference between this environment and the three that compile: a
    /// step reads and writes the guest state the machine's environment holds,
    /// and a container free of Pulley bytecode is admitted alone.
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
            reach,
            machine,
        } = directing;
        let (bodies, _metrics) = self.open(program)?;
        self.admit(&bodies, plugin)?;
        self.stepped(Stepped {
            program,
            reach,
            machine,
        })?;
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

    /// Admits a program handed over as an IR, steps the record an entered
    /// reach names on its Pulley bytecode, and answers that zero records are
    /// opened.
    ///
    /// The walk [`Reacher::reach`] runs over bytes, run over the IR, so a
    /// program held as an IR alone reaches the same admission, and a program
    /// that carries its container steps the same bytecode.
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
            reach,
            machine,
        } = directing;
        let (bodies, _metrics) = self.open_ir(program)?;
        self.admit(&bodies, plugin)?;
        if let Some(encoded) = program.encoded() {
            self.stepped(Stepped {
                program: encoded,
                reach,
                machine,
            })?;
        }
        Ok(0)
    }
}
