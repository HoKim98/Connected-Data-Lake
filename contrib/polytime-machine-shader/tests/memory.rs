//! Real wgpu execution of private byte memory and Rust structure returns.

#![cfg(feature = "engine")]

use polyasm_format::{
    bank::{FloatFile, IntegerFile},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::Emitter;
use polytime_machine_shader::{
    Compute, ExecutionStatus, Fragment, FragmentColor, Invocation,
    LinearMemory, NativeMachine, RgbaReturn,
    engine::{Dispatch, Download, Engine, Render, Request, Upload},
};

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn floating(register: Register) -> Banked<FloatFile> {
    Banked {
        register,
        file: FloatFile,
    }
}

struct Execution<'a> {
    engine: &'a Engine,
    invocations: &'a [Invocation],
    machine: &'a NativeMachine,
}

fn execute(execution: Execution<'_>) -> Vec<Invocation> {
    let shader = execution
        .machine
        .compute(Compute {
            record: 0,
            workgroup_size: 64.try_into().unwrap(),
        })
        .unwrap();
    let kernel = pollster::block_on(execution.engine.kernel(&shader)).unwrap();
    let partition = execution
        .engine
        .upload(Upload {
            invocations: execution.invocations,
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
fn private_memory_is_initialized_unaligned_endian_explicit_and_lane_local() {
    let engine = pollster::block_on(Engine::request(Request {
        fallback_adapter: true,
    }))
    .unwrap();
    let mut machine = NativeMachine::default();
    machine
        .memory(LinearMemory {
            bytes: 17,
            initial: &[0x81, 0xfe, 0xab, 0x12, 0x34, 0x56, 0x78],
        })
        .unwrap();
    machine.open(0).unwrap();
    for opcode in [
        OpCode::XLoad8U32O32(operands::XLoad8U32O32 {
            value: integer(Register::R3),
            base: integer(Register::R0),
            displacement: 0,
        }),
        OpCode::XLoad8S32O32(operands::XLoad8S32O32 {
            value: integer(Register::R4),
            base: integer(Register::R0),
            displacement: 0,
        }),
        OpCode::XLoad16LeU32O32(operands::XLoad16LeU32O32 {
            value: integer(Register::R5),
            base: integer(Register::R0),
            displacement: 1,
        }),
        OpCode::XLoad16BeS32O32(operands::XLoad16BeS32O32 {
            value: integer(Register::R6),
            base: integer(Register::R0),
            displacement: 1,
        }),
        OpCode::XLoad32LeO32(operands::XLoad32LeO32 {
            value: integer(Register::R7),
            base: integer(Register::R0),
            displacement: 3,
        }),
        OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
            value: floating(Register::R0),
            base: integer(Register::R0),
            displacement: 1,
        }),
        OpCode::Fload32LeO32(operands::Fload32LeO32 {
            value: floating(Register::R2),
            base: integer(Register::R0),
            displacement: 1,
        }),
        OpCode::XLoad32BeO32(operands::XLoad32BeO32 {
            value: integer(Register::R8),
            base: integer(Register::R0),
            displacement: 1,
        }),
        OpCode::Fstore32BeO32(operands::Fstore32BeO32 {
            value: floating(Register::R1),
            base: integer(Register::R0),
            displacement: 7,
        }),
        OpCode::Fload32BeO32(operands::Fload32BeO32 {
            value: floating(Register::R3),
            base: integer(Register::R0),
            displacement: 7,
        }),
        OpCode::XLoad32LeO32(operands::XLoad32LeO32 {
            value: integer(Register::R9),
            base: integer(Register::R0),
            displacement: 7,
        }),
        OpCode::XStore16BeO32(operands::XStore16BeO32 {
            value: integer(Register::R2),
            base: integer(Register::R0),
            displacement: 11,
        }),
        OpCode::XLoad16BeU32O32(operands::XLoad16BeU32O32 {
            value: integer(Register::R10),
            base: integer(Register::R0),
            displacement: 11,
        }),
        OpCode::XLoad16LeS32O32(operands::XLoad16LeS32O32 {
            value: integer(Register::R11),
            base: integer(Register::R0),
            displacement: 11,
        }),
        OpCode::XStore8O32(operands::XStore8O32 {
            value: integer(Register::R2),
            base: integer(Register::R0),
            displacement: 13,
        }),
        OpCode::XLoad8S32O32(operands::XLoad8S32O32 {
            value: integer(Register::R12),
            base: integer(Register::R0),
            displacement: 13,
        }),
        OpCode::XLoad8U32O32(operands::XLoad8U32O32 {
            value: integer(Register::R13),
            base: integer(Register::R0),
            displacement: 16,
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    let inputs: Vec<_> = (0..257u32)
        .map(|lane| {
            let mut invocation = Invocation::default();
            invocation.integer[Register::R2] = 0x80ff;
            invocation.floating[Register::R0] = lane as f32 * 0.25;
            invocation.floating[Register::R1] = -13.5;
            invocation
        })
        .collect();
    let outputs = execute(Execution {
        engine: &engine,
        invocations: &inputs,
        machine: &machine,
    });
    assert_eq!(outputs.len(), 257);
    for (input, output) in inputs.iter().zip(outputs) {
        assert_eq!(output.status, ExecutionStatus::Returned);
        assert_eq!(output.integer[Register::R3], 0x81);
        assert_eq!(
            output.integer[Register::R4],
            (-127i32).cast_unsigned() as u64
        );
        assert_eq!(output.integer[Register::R5], 0xabfe);
        assert_eq!(
            output.integer[Register::R6],
            (-341i32).cast_unsigned() as u64
        );
        assert_eq!(output.integer[Register::R7], 0x7856_3412);
        assert_eq!(
            output.integer[Register::R8],
            u64::from(input.floating[Register::R0].to_bits().swap_bytes())
        );
        assert_eq!(
            output.integer[Register::R9],
            u64::from((-13.5f32).to_bits().swap_bytes())
        );
        assert_eq!(output.integer[Register::R10], 0x80ff);
        assert_eq!(
            output.integer[Register::R11],
            (-128i32).cast_unsigned() as u64
        );
        assert_eq!(output.integer[Register::R12], u64::from(u32::MAX));
        assert_eq!(output.integer[Register::R13], 0);
        assert_eq!(output.floating[Register::R2], input.floating[Register::R0]);
        assert_eq!(output.floating[Register::R3], -13.5);
    }
}

#[test]
fn memory_fault_unwinds_calls_without_committing_register_results() {
    let engine = pollster::block_on(Engine::request(Request {
        fallback_adapter: true,
    }))
    .unwrap();
    for displacement in [-1, 0, 1] {
        let mut machine = NativeMachine::default();
        machine
            .memory(LinearMemory {
                bytes: 17,
                initial: &[],
            })
            .unwrap();
        machine.open(1).unwrap();
        machine
            .emit(&OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
                value: floating(Register::R0),
                base: integer(Register::R0),
                displacement,
            }))
            .unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::Call(operands::Call { record: 1 }))
            .unwrap();
        machine
            .emit(&OpCode::Xconst32(operands::Xconst32 {
                into: integer(Register::R1),
                immediate: 99,
            }))
            .unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        let inputs: Vec<_> = [0, 1, 12, 13, 14, 16, 17, u32::MAX]
            .into_iter()
            .map(|address| {
                let mut invocation = Invocation::default();
                invocation.integer[Register::R0] = u64::from(address);
                invocation.floating[Register::R0] = 0.25;
                invocation
            })
            .collect();
        let outputs = execute(Execution {
            engine: &engine,
            invocations: &inputs,
            machine: &machine,
        });
        for (input, output) in inputs.iter().zip(outputs) {
            let address = i64::try_from(input.integer[Register::R0]).unwrap()
                + i64::from(displacement);
            if (0..=13).contains(&address) {
                assert_eq!(output.status, ExecutionStatus::Returned);
                assert_eq!(output.integer[Register::R1], 99);
            } else {
                let mut expected = input.clone();
                expected.status = ExecutionStatus::MemoryOutOfBounds;
                assert_eq!(output, expected);
            }
        }
    }
}

#[test]
fn integer_stores_preserve_only_their_declared_little_or_big_endian_bytes() {
    let engine = pollster::block_on(Engine::request(Request {
        fallback_adapter: true,
    }))
    .unwrap();
    let mut machine = NativeMachine::default();
    machine
        .memory(LinearMemory {
            bytes: 11,
            initial: &[],
        })
        .unwrap();
    machine.open(0).unwrap();
    for opcode in [
        OpCode::XStore32LeO32(operands::XStore32LeO32 {
            value: integer(Register::R1),
            base: integer(Register::R0),
            displacement: 1,
        }),
        OpCode::XLoad32BeO32(operands::XLoad32BeO32 {
            value: integer(Register::R2),
            base: integer(Register::R0),
            displacement: 1,
        }),
        OpCode::XStore32BeO32(operands::XStore32BeO32 {
            value: integer(Register::R1),
            base: integer(Register::R0),
            displacement: 5,
        }),
        OpCode::XLoad32LeO32(operands::XLoad32LeO32 {
            value: integer(Register::R3),
            base: integer(Register::R0),
            displacement: 5,
        }),
        OpCode::XStore16LeO32(operands::XStore16LeO32 {
            value: integer(Register::R1),
            base: integer(Register::R0),
            displacement: 9,
        }),
        OpCode::XLoad16BeU32O32(operands::XLoad16BeU32O32 {
            value: integer(Register::R4),
            base: integer(Register::R0),
            displacement: 9,
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    let mut input = Invocation::default();
    input.integer[Register::R1] = 0x1234_80ff;
    let outputs = execute(Execution {
        engine: &engine,
        invocations: &[input],
        machine: &machine,
    });
    assert_eq!(outputs[0].status, ExecutionStatus::Returned);
    assert_eq!(outputs[0].integer[Register::R2], 0xff80_3412);
    assert_eq!(outputs[0].integer[Register::R3], 0xff80_3412);
    assert_eq!(outputs[0].integer[Register::R4], 0xff80);
}

#[test]
fn rgba_structure_return_renders_256_pixels_with_each_compiler_register_abi() {
    let engine = pollster::block_on(Engine::request(Request {
        fallback_adapter: true,
    }))
    .unwrap();
    for horizontal in [Register::R0, Register::R1] {
        let mut machine = NativeMachine::default();
        machine
            .memory(LinearMemory {
                bytes: 21,
                initial: &[0xa5; 21],
            })
            .unwrap();
        machine.open(0).unwrap();
        for opcode in [
            OpCode::FConst32(operands::FConst32 {
                into: floating(Register::R15),
                value: 1.0f32.to_bits(),
            }),
            OpCode::Fsub32(operands::Fsub32 {
                into: floating(Register::R14),
                lhs: floating(Register::R15),
                rhs: floating(horizontal),
            }),
            OpCode::Fmul32(operands::Fmul32 {
                into: floating(Register::R13),
                lhs: floating(horizontal),
                rhs: floating(horizontal),
            }),
            OpCode::Zext32(operands::Zext32 {
                into: integer(Register::R8),
                from: integer(Register::R7),
            }),
            OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
                value: floating(horizontal),
                base: integer(Register::R8),
                displacement: 0,
            }),
            OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
                value: floating(Register::R14),
                base: integer(Register::R8),
                displacement: 4,
            }),
            OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
                value: floating(Register::R13),
                base: integer(Register::R8),
                displacement: 8,
            }),
            OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
                value: floating(Register::R15),
                base: integer(Register::R8),
                displacement: 12,
            }),
            OpCode::Ret(operands::Ret {}),
        ] {
            machine.emit(&opcode).unwrap();
        }
        machine.close().unwrap();
        let shader = machine
            .fragment(Fragment {
                color: FragmentColor::Rgba(RgbaReturn {
                    address: Register::R7,
                    horizontal,
                    offset: 5,
                    vertical: Register::R2,
                }),
                record: 0,
            })
            .unwrap();
        let pipeline = pollster::block_on(engine.render(Render {
            shader: &shader,
            format: wgpu::TextureFormat::Rgba8Unorm,
        }))
        .unwrap();
        let size = wgpu::Extent3d {
            width: 64,
            height: 4,
            depth_or_array_layers: 1,
        };
        let texture = engine.device.create_texture(&wgpu::TextureDescriptor {
            label: None,
            size,
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT
                | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        let output = engine.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: 1024,
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let mut encoder = engine
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
        {
            let mut pass =
                encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    color_attachments: &[Some(
                        wgpu::RenderPassColorAttachment {
                            view: &view,
                            depth_slice: None,
                            resolve_target: None,
                            ops: wgpu::Operations {
                                load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                                store: wgpu::StoreOp::Store,
                            },
                        },
                    )],
                    ..Default::default()
                });
            pass.set_pipeline(&pipeline);
            pass.draw(0..3, 0..1);
        }
        encoder.copy_texture_to_buffer(
            texture.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: &output,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(256),
                    rows_per_image: Some(4),
                },
            },
            size,
        );
        engine.queue.submit([encoder.finish()]);
        let (sender, receiver) = std::sync::mpsc::channel();
        output
            .slice(..)
            .map_async(wgpu::MapMode::Read, move |result| {
                sender.send(result).unwrap();
            });
        engine
            .device
            .poll(wgpu::PollType::Wait {
                submission_index: None,
                timeout: Some(std::time::Duration::from_secs(30)),
            })
            .unwrap();
        receiver.recv().unwrap().unwrap();
        let bytes = output.slice(..).get_mapped_range();
        for row in 0..4usize {
            for column in 0..64usize {
                let horizontal = (column as f32 + 0.5) / 64.0;
                let expected = [
                    horizontal,
                    1.0 - horizontal,
                    horizontal * horizontal,
                    1.0,
                ]
                .map(|value| (value * 255.0).round() as u8);
                let pixel = &bytes[(row * 64 + column) * 4..][..4];
                for (actual, wanted) in pixel.iter().zip(expected) {
                    assert!(
                        actual.abs_diff(wanted) <= 1,
                        "pixel ({column}, {row}): {pixel:?} versus {expected:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn initial_memory_keeps_distant_unaligned_bytes_without_init_statements() {
    let engine = pollster::block_on(Engine::request(Request {
        fallback_adapter: true,
    }))
    .unwrap();
    let initial: Vec<u8> = (0..4_097usize)
        .map(|address| ((address * 73) ^ (address >> 8) ^ 0xa5) as u8)
        .collect();
    let mut machine = NativeMachine::default();
    machine
        .memory(LinearMemory {
            bytes: 4_113,
            initial: &initial,
        })
        .unwrap();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::XLoad32LeO32(operands::XLoad32LeO32 {
            value: integer(Register::R1),
            base: integer(Register::R0),
            displacement: 0,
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
    assert!(!shader.wgsl.contains("memory[0u] ="));
    assert!(shader.wgsl.len() < 1_000_000);
    let inputs: Vec<_> = [0u32, 1, 2, 3, 1023, 2047, 3071, 4093, 4097]
        .into_iter()
        .map(|address| {
            let mut invocation = Invocation::default();
            invocation.integer[Register::R0] = u64::from(address);
            invocation
        })
        .collect();
    let outputs = execute(Execution {
        engine: &engine,
        invocations: &inputs,
        machine: &machine,
    });
    for (input, output) in inputs.iter().zip(outputs) {
        let address = input.integer[Register::R0] as usize;
        let expected = initial
            .get(address..address + 4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
            .unwrap_or(0);
        assert_eq!(output.status, ExecutionStatus::Returned);
        assert_eq!(output.integer[Register::R1], u64::from(expected));
    }
}
