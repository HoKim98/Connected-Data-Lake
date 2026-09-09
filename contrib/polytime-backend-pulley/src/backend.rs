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
        Admitting, Counted, Guard, Refusal, Refused, Stretch, Touched, admitted,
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
                plugin.refuse(Refused {
                    site: Site {
                        function: body.record,
                        pc: 0,
                    },
                    refusal: Refusal::Record,
                })?;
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
        if !plugin.admits_opcode(step.opcode) {
            plugin.refuse(Refused {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                refusal: Refusal::Opcode,
            })?;
            bail!(PermissionDenied, "a check refused {:?}", step.opcode)
        }
        if let Some(shape) = access(step.opcode) {
            if let Some(refusal) = admitted(Admitting {
                guard: plugin,
                touched: Touched {
                    offset: step.immediate,
                    stretch: Stretch::Fixed(shape.width),
                    atomic: shape.atomic,
                },
                direction: shape.direction,
            }) {
                plugin.refuse(Refused {
                    site: Site {
                        function: record,
                        pc: step.pc,
                    },
                    refusal,
                })?;
                bail!(PermissionDenied, "a check refused a memory access")
            }
        }
        match step.opcode {
            Opcode::MemoryCopy => {
                let [Some(destination), Some(source), Some(count), ..] =
                    step.regs
                else {
                    bail!(
                        InvalidData,
                        "MemoryCopy carries fewer registers than its schema"
                    )
                };
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Run(Counted {
                            base: destination,
                            count,
                        }),
                        atomic: None,
                    },
                    direction: Direction::Write,
                }) {
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemoryCopy output")
                }
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Run(Counted {
                            base: source,
                            count,
                        }),
                        atomic: None,
                    },
                    direction: Direction::Read,
                }) {
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemoryCopy input")
                }
            }
            Opcode::MemoryMove => {
                let [Some(destination), Some(source), Some(count), ..] =
                    step.regs
                else {
                    bail!(
                        InvalidData,
                        "MemoryMove carries fewer registers than its schema"
                    )
                };
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Run(Counted {
                            base: destination,
                            count,
                        }),
                        atomic: None,
                    },
                    direction: Direction::Write,
                }) {
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemoryMove output")
                }
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Run(Counted {
                            base: source,
                            count,
                        }),
                        atomic: None,
                    },
                    direction: Direction::Read,
                }) {
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemoryMove input")
                }
            }
            Opcode::MemorySet => {
                let [Some(destination), _, Some(count), ..] = step.regs else {
                    bail!(
                        InvalidData,
                        "MemorySet carries fewer registers than its schema"
                    )
                };
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Run(Counted {
                            base: destination,
                            count,
                        }),
                        atomic: None,
                    },
                    direction: Direction::Write,
                }) {
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemorySet output")
                }
            }
            Opcode::MemoryCompare => {
                let [_, Some(lhs), Some(rhs), Some(count), ..] = step.regs
                else {
                    bail!(
                        InvalidData,
                        "MemoryCompare carries fewer registers than its schema"
                    )
                };
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Run(Counted { base: lhs, count }),
                        atomic: None,
                    },
                    direction: Direction::Read,
                }) {
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemoryCompare lhs")
                }
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Run(Counted { base: rhs, count }),
                        atomic: None,
                    },
                    direction: Direction::Read,
                }) {
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemoryCompare rhs")
                }
            }
            Opcode::MemoryCopy8 => {
                let [Some(destination), Some(source), ..] = step.regs else {
                    bail!(
                        InvalidData,
                        "MemoryCopy8 carries fewer registers than its schema"
                    )
                };
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(Span::Eight),
                        atomic: None,
                    },
                    direction: Direction::Write,
                }) {
                    let _ = destination;
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(
                        PermissionDenied,
                        "a check refused MemoryCopy8 output"
                    )
                }
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(Span::Eight),
                        atomic: None,
                    },
                    direction: Direction::Read,
                }) {
                    let _ = source;
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(PermissionDenied, "a check refused MemoryCopy8 input")
                }
            }
            Opcode::MemoryCopy64 => {
                let [Some(destination), Some(source), ..] = step.regs else {
                    bail!(
                        InvalidData,
                        "MemoryCopy64 carries fewer registers than its schema"
                    )
                };
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(Span::SixtyFour),
                        atomic: None,
                    },
                    direction: Direction::Write,
                }) {
                    let _ = destination;
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(
                        PermissionDenied,
                        "a check refused MemoryCopy64 output"
                    )
                }
                if let Some(refusal) = admitted(Admitting {
                    guard: plugin,
                    touched: Touched {
                        offset: step.immediate,
                        stretch: Stretch::Fixed(Span::SixtyFour),
                        atomic: None,
                    },
                    direction: Direction::Read,
                }) {
                    let _ = source;
                    plugin.refuse(Refused {
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                        refusal,
                    })?;
                    bail!(
                        PermissionDenied,
                        "a check refused MemoryCopy64 input"
                    )
                }
            }
            Opcode::EpipeRunHost => {}
            Opcode::RuntimeWorkRead => {}
            Opcode::RuntimeWorkAbort => {}
            Opcode::RuntimeWorkWake => {}
            Opcode::RuntimeWorkWakeCurrent => {}
            _ => {}
        }
        if divides(step) && !plugin.admits_division() {
            plugin.refuse(Refused {
                site: Site {
                    function: record,
                    pc: step.pc,
                },
                refusal: Refusal::Division,
            })?;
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
    fn extent<G>(&self, _extending: Extending<'_, [u8], G>) -> Result<Extent>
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
        skip(self, directing),
        err(Display),
    ))]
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
        _compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ::core::cell::Cell;

    use ::polyasm_format::executable::Opcode;
    use ::polyasm_format::register::Register;

    use super::*;

    /// A check that writes down which questions it is put.
    #[derive(Debug, Default)]
    struct Heard {
        access: Cell<usize>,
        write: Cell<usize>,
    }

    #[derive(Debug)]
    struct MemoryPermission {
        access: bool,
        write: bool,
        refused: Cell<Option<Refused>>,
    }

    impl Guard for MemoryPermission {
        fn name(&self) -> ::polyasm_format::plugin::Role {
            ::polyasm_format::plugin::Role::Bounds
        }

        fn admits_access(&self, _touched: Touched) -> bool {
            self.access
        }

        fn admits_write(&self, _touched: Touched) -> bool {
            self.write
        }

        fn refuse(&self, refused: Refused) -> Result<()> {
            self.refused.set(Some(refused));
            Ok(())
        }
    }

    impl Guard for Heard {
        fn name(&self) -> ::polyasm_format::plugin::Role {
            ::polyasm_format::plugin::Role::Bounds
        }

        fn admits_access(&self, _touched: Touched) -> bool {
            self.access.set(self.access.get() + 1);
            true
        }

        fn admits_write(&self, _touched: Touched) -> bool {
            self.write.set(self.write.get() + 1);
            true
        }
    }

    /// Answers one step naming an opcode and nothing else.
    fn step(opcode: Opcode) -> Step {
        Step {
            opcode,
            regs: [None; 6],
            immediate: 0,
            aux: 0,
            target_index: 0,
            target_offset: 0,
            step: 0,
            target: None,
            address: 0,
            address_resolved: false,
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
        assert_eq!(heard.access.get(), 0);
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

    #[test]
    fn epipe_run_host_touches_no_memory_in_permission_analysis() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::EpipeRunHost), &heard)
            .expect("the check admitted the ePipe host run");
        assert_eq!(heard.access.get(), 0);
        assert_eq!(heard.write.get(), 0);
    }

    #[test]
    fn runtime_work_read_touches_no_memory_in_permission_analysis() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::RuntimeWorkRead), &heard)
            .expect("the check admitted the runtime-work read");
        assert_eq!(heard.access.get(), 0);
        assert_eq!(heard.write.get(), 0);
    }

    #[test]
    fn runtime_work_abort_touches_no_memory_in_permission_analysis() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::RuntimeWorkAbort), &heard)
            .expect("the check admitted the runtime-work abort");
        assert_eq!(heard.access.get(), 0);
        assert_eq!(heard.write.get(), 0);
    }

    #[test]
    fn runtime_work_wake_touches_no_memory_in_permission_analysis() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(0, &step(Opcode::RuntimeWorkWake), &heard)
            .expect("the check admitted the runtime-work wake");
        assert_eq!(heard.access.get(), 0);
        assert_eq!(heard.write.get(), 0);
    }

    #[test]
    fn runtime_work_wake_current_touches_no_memory_in_permission_analysis() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        backend
            .admit_step::<Heard>(
                0,
                &step(Opcode::RuntimeWorkWakeCurrent),
                &heard,
            )
            .expect("the check admitted the current runtime-work wake");
        assert_eq!(heard.access.get(), 0);
        assert_eq!(heard.write.get(), 0);
    }

    #[test]
    fn a_counted_copy_reaches_its_source_and_destination_permissions() {
        let backend = PulleyBackend::default();
        let heard = Heard::default();
        let mut memory_copy = step(Opcode::MemoryCopy);
        memory_copy.regs = [
            Some(Register::R0),
            Some(Register::R1),
            Some(Register::R2),
            None,
            None,
            None,
        ];
        backend
            .admit_step::<Heard>(7, &memory_copy, &heard)
            .expect("the check admitted the counted copy");
        assert_eq!(heard.access.get(), 1);
        assert_eq!(heard.write.get(), 1);
    }

    #[test]
    fn fixed_copies_reach_their_source_and_destination_permissions() {
        for opcode in [Opcode::MemoryCopy8, Opcode::MemoryCopy64] {
            let backend = PulleyBackend::default();
            let heard = Heard::default();
            let mut memory_copy = step(opcode);
            memory_copy.regs = [
                Some(Register::R0),
                Some(Register::R1),
                None,
                None,
                None,
                None,
            ];
            backend
                .admit_step::<Heard>(7, &memory_copy, &heard)
                .expect("the check admitted the fixed copy");
            assert_eq!(heard.access.get(), 1);
            assert_eq!(heard.write.get(), 1);
        }
    }

    #[test]
    fn a_counted_copy_is_refused_when_its_source_is_not_admitted() {
        let backend = PulleyBackend::default();
        let permission = MemoryPermission {
            access: false,
            write: true,
            refused: Cell::new(None),
        };
        let mut memory_copy = step(Opcode::MemoryCopy);
        memory_copy.pc = 11;
        memory_copy.regs = [
            Some(Register::R0),
            Some(Register::R1),
            Some(Register::R2),
            None,
            None,
            None,
        ];
        assert!(
            backend
                .admit_step::<MemoryPermission>(7, &memory_copy, &permission)
                .is_err()
        );
        assert_eq!(
            permission.refused.get(),
            Some(Refused {
                site: Site {
                    function: 7,
                    pc: 11,
                },
                refusal: Refusal::Access,
            })
        );
    }

    #[test]
    fn a_counted_copy_is_refused_when_its_destination_is_not_admitted() {
        let backend = PulleyBackend::default();
        let permission = MemoryPermission {
            access: true,
            write: false,
            refused: Cell::new(None),
        };
        let mut memory_copy = step(Opcode::MemoryCopy);
        memory_copy.pc = 13;
        memory_copy.regs = [
            Some(Register::R0),
            Some(Register::R1),
            Some(Register::R2),
            None,
            None,
            None,
        ];
        assert!(
            backend
                .admit_step::<MemoryPermission>(7, &memory_copy, &permission)
                .is_err()
        );
        assert_eq!(
            permission.refused.get(),
            Some(Refused {
                site: Site {
                    function: 7,
                    pc: 13,
                },
                refusal: Refusal::Write,
            })
        );
    }
}
