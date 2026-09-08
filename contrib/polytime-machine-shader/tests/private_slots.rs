//! Full-width shader registers and record-local private storage.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_core::machine::Emitter;
use polytime_machine_shader::{Compute, NativeMachine};

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn every_bswap16_register_pair_has_valid_direct_wgsl() {
    for into in Register::EVERY {
        for from in Register::EVERY {
            let mut machine = NativeMachine::default();
            machine.open(0).unwrap();
            machine
                .emit(&OpCode::Bswap16(operands::Bswap16 {
                    into: integer(into),
                    from: integer(from),
                }))
                .unwrap();
            machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
            machine.close().unwrap();
            let shader = machine
                .compute(Compute {
                    record: 0,
                    workgroup_size: 1.try_into().unwrap(),
                })
                .unwrap();
            let module = naga::front::wgsl::parse_str(&shader.wgsl).unwrap();
            naga::valid::Validator::new(
                naga::valid::ValidationFlags::all(),
                naga::valid::Capabilities::empty(),
            )
            .validate(&module)
            .unwrap();
            assert!(!shader.wgsl.contains("switch"));
            assert!(
                shader
                    .wgsl
                    .contains(&format!("x{}_upper = 0u;", into.number()))
            );
        }
    }
}

#[test]
fn sparse_slot_identities_are_local_to_each_record() {
    let mut machine = NativeMachine::default();
    for record in [1, 0] {
        machine.open(record).unwrap();
        for index in [0, 1, 255, 256, 32768, 65535] {
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index },
                    value: integer(Register::R31),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    slot: Slot { index },
                    answer: integer(Register::R0),
                }))
                .unwrap();
        }
        if record == 0 {
            machine
                .emit(&OpCode::Call(operands::Call { record: 1 }))
                .unwrap();
        }
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
    }
    let shader = machine
        .compute(Compute {
            record: 0,
            workgroup_size: 1.try_into().unwrap(),
        })
        .unwrap();
    let module = naga::front::wgsl::parse_str(&shader.wgsl).unwrap();
    naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::empty(),
    )
    .validate(&module)
    .unwrap();
    assert_eq!(shader.wgsl.matches("var slot_65535: Integer;").count(), 2);
    assert!(!shader.wgsl.contains("var<private> slot_"));
    assert!(!shader.wgsl.contains("array<Integer, 65536>"));
}

#[cfg(all(feature = "engine", not(target_arch = "wasm32")))]
mod execution {
    use super::*;
    use polytime_machine_shader::{
        ExecutionStatus, Invocation, LinearMemory,
        engine::{Dispatch, Download, Engine, Upload},
    };

    fn engine() -> Engine {
        pollster::block_on(async {
            let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
                backends: wgpu::Backends::VULKAN,
                ..wgpu::InstanceDescriptor::new_without_display_handle()
            });
            let adapter = instance
                .request_adapter(&wgpu::RequestAdapterOptions {
                    force_fallback_adapter: true,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(adapter.get_info().device_type, wgpu::DeviceType::Cpu);
            let (device, queue) = adapter
                .request_device(&wgpu::DeviceDescriptor::default())
                .await
                .unwrap();
            Engine { device, queue }
        })
    }

    struct Execution<'a> {
        engine: &'a Engine,
        machine: &'a NativeMachine,
        inputs: &'a [Invocation],
    }

    fn execute(execution: Execution<'_>) -> Vec<Invocation> {
        let shader = execution
            .machine
            .compute(Compute {
                record: 0,
                workgroup_size: 64.try_into().unwrap(),
            })
            .unwrap();
        let kernel =
            pollster::block_on(execution.engine.kernel(&shader)).unwrap();
        let partition = execution
            .engine
            .upload(Upload {
                invocations: execution.inputs,
            })
            .unwrap();
        let mut encoder = execution
            .engine
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
        execution
            .engine
            .dispatch(Dispatch {
                encoder: &mut encoder,
                kernel: &kernel,
                partition: &partition,
            })
            .unwrap();
        execution.engine.queue.submit([encoder.finish()]);
        let (sender, receiver) = std::sync::mpsc::channel();
        execution.engine.download(Download {
            partition: &partition,
            completed: move |result| {
                sender.send(result).unwrap();
            },
        });
        execution
            .engine
            .device
            .poll(wgpu::PollType::Wait {
                submission_index: None,
                timeout: Some(std::time::Duration::from_secs(30)),
            })
            .unwrap();
        receiver.recv().unwrap().unwrap()
    }

    #[test]
    fn all_low16_values_preserve_width_aliasing_and_full_transport() {
        let engine = engine();
        let mut machine = NativeMachine::default();
        machine.open(0).unwrap();
        for opcode in [
            OpCode::Xmov(operands::Xmov {
                into: integer(Register::R4),
                from: integer(Register::R0),
            }),
            OpCode::Xmov(operands::Xmov {
                into: integer(Register::R7),
                from: integer(Register::R0),
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R3),
                from: integer(Register::R0),
            }),
            OpCode::Bswap16(operands::Bswap16 {
                into: integer(Register::R4),
                from: integer(Register::R4),
            }),
            OpCode::Bswap32(operands::Bswap32 {
                into: integer(Register::R5),
                from: integer(Register::R0),
            }),
            OpCode::Bswap64(operands::Bswap64 {
                into: integer(Register::R6),
                from: integer(Register::R0),
            }),
            OpCode::Bswap64(operands::Bswap64 {
                into: integer(Register::R7),
                from: integer(Register::R7),
            }),
            OpCode::XSpill64(operands::XSpill64 {
                slot: Slot { index: 65535 },
                value: integer(Register::R0),
            }),
            OpCode::XRestore64(operands::XRestore64 {
                slot: Slot { index: 65535 },
                answer: integer(Register::R8),
            }),
            OpCode::XRestore64(operands::XRestore64 {
                slot: Slot { index: 65535 },
                answer: integer(Register::R9),
            }),
            OpCode::Ret(operands::Ret {}),
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.close().unwrap();
        for upper in [
            0,
            0xffff_ffff_ffff_0000,
            0x8000_0000_0000_0000,
            0x1234_5678_9abc_0000,
        ] {
            let inputs: Vec<_> = (0..=u16::MAX)
                .map(|lower| {
                    let mut input = Invocation::default();
                    for register in Register::EVERY {
                        input.integer[register] = 0xa5a5_fefe_ffff_1234
                            ^ u64::from(register.number());
                    }
                    input.integer[Register::R0] = upper | u64::from(lower);
                    input
                })
                .collect();
            let results = execute(Execution {
                engine: &engine,
                machine: &machine,
                inputs: &inputs,
            });
            for (input, actual) in inputs.iter().zip(results) {
                let original = input.integer[Register::R0];
                let mut expected = input.clone();
                expected.integer[Register::R3] =
                    u64::from((original as u16).swap_bytes());
                expected.integer[Register::R4] =
                    u64::from((original as u16).swap_bytes());
                expected.integer[Register::R5] =
                    u64::from((original as u32).swap_bytes());
                expected.integer[Register::R6] = original.swap_bytes();
                expected.integer[Register::R7] = original.swap_bytes();
                expected.integer[Register::R8] = original;
                expected.integer[Register::R9] = original;
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn nested_calls_keep_each_full_width_slot_separate_from_guest_memory() {
        let engine = engine();
        let mut machine = NativeMachine::default();
        machine
            .memory(LinearMemory {
                bytes: 16,
                initial: &[0x5a; 16],
            })
            .unwrap();
        for record in [2, 1, 0] {
            machine.open(record).unwrap();
            let value =
                [Register::R0, Register::R1, Register::R2][record as usize];
            let answer =
                [Register::R10, Register::R11, Register::R12][record as usize];
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 256 },
                    value: integer(value),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XSpill64(operands::XSpill64 {
                    slot: Slot { index: 65535 },
                    value: integer(value),
                }))
                .unwrap();
            machine
                .emit(&OpCode::Xzero(operands::Xzero {
                    into: integer(Register::R30),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XStore32LeO32(operands::XStore32LeO32 {
                    base: integer(Register::R30),
                    displacement: 0,
                    value: integer(value),
                }))
                .unwrap();
            if record != 2 {
                machine
                    .emit(&OpCode::Call(operands::Call { record: record + 1 }))
                    .unwrap();
                machine
                    .emit(&OpCode::Call(operands::Call { record: record + 1 }))
                    .unwrap();
            }
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    slot: Slot { index: 256 },
                    answer: integer(answer),
                }))
                .unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    slot: Slot { index: 65535 },
                    answer: integer(Register::R13),
                }))
                .unwrap();
            machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
            machine.close().unwrap();
        }
        let inputs: Vec<_> = (0..257u64)
            .map(|lane| {
                let mut input = Invocation::default();
                input.integer[Register::R0] = 0xdead_beef_1122_3344 ^ lane;
                input.integer[Register::R1] = 0xaabb_ccdd_ffe0_1200 ^ lane;
                input.integer[Register::R2] = 0xffff_ffff_ffff_0000 | lane;
                input
            })
            .collect();
        for _dispatch in 0..2 {
            let outputs = execute(Execution {
                engine: &engine,
                machine: &machine,
                inputs: &inputs,
            });
            for (input, output) in inputs.iter().zip(outputs) {
                let mut expected = input.clone();
                expected.integer[Register::R10] = input.integer[Register::R0];
                expected.integer[Register::R11] = input.integer[Register::R1];
                expected.integer[Register::R12] = input.integer[Register::R2];
                expected.integer[Register::R13] = input.integer[Register::R0];
                assert_eq!(output, expected);
            }
        }
    }

    #[test]
    fn undefined_restore_cannot_inherit_a_callers_slot_or_commit_partial_results()
     {
        let engine = engine();
        for called in [false, true] {
            let mut machine = NativeMachine::default();
            machine.open(1).unwrap();
            machine
                .emit(&OpCode::XRestore64(operands::XRestore64 {
                    slot: Slot { index: 0 },
                    answer: integer(Register::R0),
                }))
                .unwrap();
            machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
            machine.close().unwrap();
            machine.open(0).unwrap();
            if called {
                machine
                    .emit(&OpCode::XSpill64(operands::XSpill64 {
                        slot: Slot { index: 0 },
                        value: integer(Register::R0),
                    }))
                    .unwrap();
            }
            machine
                .emit(&OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R1),
                    immediate: -123,
                }))
                .unwrap();
            if called {
                machine
                    .emit(&OpCode::Call(operands::Call { record: 1 }))
                    .unwrap();
            } else {
                machine
                    .emit(&OpCode::XRestore64(operands::XRestore64 {
                        slot: Slot { index: 0 },
                        answer: integer(Register::R0),
                    }))
                    .unwrap();
            }
            machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
            machine.close().unwrap();
            let inputs: Vec<_> = (0..65u64)
                .map(|lane| {
                    let mut input = Invocation::default();
                    input.integer[Register::R0] = u64::MAX - lane;
                    input
                })
                .collect();
            for _dispatch in 0..2 {
                let outputs = execute(Execution {
                    engine: &engine,
                    machine: &machine,
                    inputs: &inputs,
                });
                for (input, actual) in inputs.iter().zip(outputs) {
                    let mut expected = input.clone();
                    expected.status = ExecutionStatus::UndefinedPrivateSlot;
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn supported_narrow_writes_replace_poisoned_high_halves() {
        let engine = engine();
        let mut machine = NativeMachine::default();
        machine.open(0).unwrap();
        for opcode in [
            OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R0),
                immediate: 0x1234_5678_9abc_def0,
            }),
            OpCode::Xconst8(operands::Xconst8 {
                into: integer(Register::R1),
                immediate: -2,
            }),
            OpCode::Xconst16(operands::Xconst16 {
                into: integer(Register::R2),
                immediate: -1234,
            }),
            OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R3),
                immediate: i32::MIN,
            }),
            OpCode::Xadd32(operands::Xadd32 {
                into: integer(Register::R4),
                lhs: integer(Register::R0),
                rhs: integer(Register::R1),
            }),
            OpCode::Zext32(operands::Zext32 {
                into: integer(Register::R5),
                from: integer(Register::R0),
            }),
            OpCode::Xzero(operands::Xzero {
                into: integer(Register::R6),
            }),
            OpCode::Xone(operands::Xone {
                into: integer(Register::R7),
            }),
            OpCode::Ret(operands::Ret {}),
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.close().unwrap();
        let mut input = Invocation::default();
        for register in Register::EVERY {
            input.integer[register] = u64::MAX;
        }
        let mut expected = input.clone();
        for (register, value) in [
            (Register::R0, 0x1234_5678_9abc_def0),
            (Register::R1, (-2i64).cast_unsigned()),
            (Register::R2, (-1234i64).cast_unsigned()),
            (Register::R3, i64::from(i32::MIN).cast_unsigned()),
            (Register::R4, 0x9abc_deee),
            (Register::R5, 0x9abc_def0),
            (Register::R6, 0),
            (Register::R7, 1),
        ] {
            expected.integer[register] = value;
        }
        assert_eq!(
            execute(Execution {
                engine: &engine,
                machine: &machine,
                inputs: &[input]
            }),
            vec![expected]
        );
    }
}
