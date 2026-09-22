#![cfg(feature = "polyasm")]
use polyasm_format::{
    bank::IntegerFile,
    ir::{Program, Record, Site},
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use polytime_core::{
    environment::Environment,
    machine::{Bounding, Emitter, Finishing, Machine, Regioning},
};
use polytime_machine_npu::arch::furiosa::rngd::{
    arithmetic::IntegerScalar,
    machine::{Bindings, NpuMachine, Selected, TensorWindow},
    pipeline,
};

struct TensorRecord {
    steps: Vec<OpCode<'static>>,
    answers: Option<u32>,
}
impl Program for TensorRecord {
    fn entry(&self) -> Option<u32> {
        Some(0)
    }

    fn records(&self) -> u32 {
        1
    }

    fn record(&self, ordinal: u32) -> Option<Record> {
        (ordinal == 0).then_some(Record {
            ordinal,
            steps: u32::try_from(self.steps.len()).unwrap(),
            pc: 0,
            code_size: 0,
            answers: self.answers,
        })
    }

    fn record_name(&self, _ordinal: u32) -> &str {
        "affine"
    }

    fn length(&self, record: u32) -> u32 {
        if record == 0 {
            u32::try_from(self.steps.len()).unwrap()
        } else {
            0
        }
    }

    fn at(&self, site: Site) -> Option<OpCode<'_>> {
        if site.record == 0 {
            self.steps.get(usize::try_from(site.index).ok()?).copied()
        } else {
            None
        }
    }

    fn callee(&self, _site: Site) -> Option<u32> {
        None
    }

    fn counter(&self, site: Site) -> Option<u32> {
        Some(site.index)
    }

    fn constants(&self) -> &[u8] {
        &[]
    }

    fn replace(
        &mut self,
        site: Site,
        opcode: &OpCode<'_>,
    ) -> polyasm_format::result::Result<()> {
        ().replace(site, opcode)
    }

    fn stage(
        &mut self,
        site: Site,
        opcode: &OpCode<'_>,
    ) -> polyasm_format::result::Result<()> {
        ().stage(site, opcode)
    }

    fn commit(&mut self) -> polyasm_format::result::Result<()> {
        Ok(())
    }
}

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}
fn bindings() -> Bindings {
    Bindings {
        input: TensorWindow {
            guest: 0,
            device: 0xc010300000,
        },
        output: TensorWindow {
            guest: 32,
            device: 0xc010400000,
        },
        scratch: TensorWindow {
            guest: 64,
            device: 0xc010500000,
        },
    }
}
fn record(layers: usize) -> TensorRecord {
    let mut steps = Vec::new();
    for layer in 0..layers {
        let source = integer(if layer == 0 {
            Register::R0
        } else {
            Register::R2
        });
        let destination = integer(if layer + 1 == layers {
            Register::R1
        } else {
            Register::R2
        });
        let value = integer(Register::R3);
        for lane in 0..8 {
            steps.extend([
                OpCode::XLoad32LeO32(carried::XLoad32LeO32 {
                    value,
                    base: source,
                    displacement: lane * 4,
                }),
                OpCode::Xmul32S32(carried::Xmul32S32 {
                    into: value,
                    from: value,
                    immediate: 2,
                }),
                OpCode::Xadd32U32(carried::Xadd32U32 {
                    into: value,
                    from: value,
                    immediate: 2,
                }),
                OpCode::XStore32LeO32(carried::XStore32LeO32 {
                    value,
                    base: destination,
                    displacement: lane * 4,
                }),
            ]);
        }
    }
    steps.push(OpCode::Ret(carried::Ret {}));
    TensorRecord {
        steps,
        answers: Some(0),
    }
}

#[test]
fn record_and_typed_emission_match_the_native_pipeline() {
    for layers in [1, 2, 3] {
        let program = record(layers);
        let mut object = vec![0; layers * pipeline::INTEGER_LAYER_BYTES];
        let mut pending = vec![Selected::Empty; program.steps.len()];
        let mut machine =
            NpuMachine::new(bindings(), &mut object, &mut pending).unwrap();
        machine.registers()[..3].copy_from_slice(&[0, 32, 64]);
        let bound = machine.upper_bound(Bounding {
            program: &program,
            record: 0,
        });
        let mut selection = vec![Selected::Empty; bound];
        let count = machine
            .region(Regioning {
                program: &program,
                record: 0,
                into: &mut selection,
            })
            .unwrap();
        let mut selected_bytes =
            vec![0; layers * pipeline::INTEGER_LAYER_BYTES];
        let size = machine
            .finish(Finishing {
                emits: &selection[..count],
                into: &mut selected_bytes,
            })
            .unwrap();
        let mut expected = vec![0; size];
        pipeline::integer_8(
            0xc010300000,
            0xc010400000,
            0xc010500000,
            &vec![
                IntegerScalar::Affine {
                    multiplier: 2,
                    bias: 2
                };
                layers
            ],
            &mut expected,
        )
        .unwrap();
        assert_eq!(selected_bytes, expected);
        machine.open(0).unwrap();
        for opcode in &program.steps {
            machine.emit(opcode).unwrap();
        }
        assert_eq!(machine.close().unwrap(), size);
        assert_eq!(machine.emitted(), expected);
        assert!(machine.enter(0).is_err());
    }
}

#[test]
fn invalid_tensor_semantics_are_rejected_before_writing_code() {
    let mut object = [0; 2816];
    let mut pending = [Selected::Empty; 40];
    let mut machine =
        NpuMachine::new(bindings(), &mut object, &mut pending).unwrap();
    machine.registers()[..3].copy_from_slice(&[0, 32, 64]);
    let mut program = record(1);
    let mut selection = [Selected::Empty; 40];
    for answer in [None, Some(1)] {
        program.answers = answer;
        assert!(
            machine
                .region(Regioning {
                    program: &program,
                    record: 0,
                    into: &mut selection
                })
                .is_err()
        );
    }
    program.answers = Some(0);
    let count = machine
        .region(Regioning {
            program: &program,
            record: 0,
            into: &mut selection,
        })
        .unwrap();
    let original = selection;
    for (index, replacement) in [
        (
            0,
            Selected::Load {
                value: 0,
                base: 0,
                displacement: 0,
            },
        ), // clobbered address
        (
            0,
            Selected::Load {
                value: 3,
                base: 0,
                displacement: 32,
            },
        ), // outside input
        (
            1,
            Selected::Multiply {
                into: 3,
                from: 31,
                immediate: 2,
            },
        ), // uninitialized
        (
            5,
            Selected::Multiply {
                into: 3,
                from: 3,
                immediate: 3,
            },
        ), // different lane arithmetic
        (
            7,
            Selected::Store {
                value: 3,
                base: 1,
                displacement: 0,
            },
        ), // duplicate output lane
        (32, Selected::Empty), // missing return
    ] {
        selection = original;
        selection[index] = replacement;
        let mut output = [0xa5; 2816];
        assert!(
            machine
                .finish(Finishing {
                    emits: &selection[..count],
                    into: &mut output
                })
                .is_err()
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
    }
    machine.open(0).unwrap();
    assert!(machine.emit_Nop(&carried::Nop {}).is_err());
}
