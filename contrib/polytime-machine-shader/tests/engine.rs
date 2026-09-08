//! Executes the emitted shader on Mesa's CPU Vulkan adapter.
//! These are driver execution checks, not hardware GPU performance claims.

#![cfg(all(feature = "engine", not(target_arch = "wasm32")))]

use polyasm_format::{
    bank::{FloatFile, IntegerFile},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::Emitter;
use polytime_machine_shader::{
    Compute, Fragment, Invocation, NativeMachine,
    engine::{Dispatch, Download, Engine, Render, Upload},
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
        assert_eq!(
            adapter.get_info().device_type,
            wgpu::DeviceType::Cpu,
            "this test specifically validates the software Vulkan adapter"
        );
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor::default())
            .await
            .unwrap();
        Engine { device, queue }
    })
}

fn complete(device: &wgpu::Device) {
    device
        .poll(wgpu::PollType::Wait {
            submission_index: None,
            timeout: Some(std::time::Duration::from_secs(30)),
        })
        .unwrap();
}

#[test]
fn actual_compute_reuses_gpu_state_and_independent_partitions() {
    let engine = engine();
    let mut machine = NativeMachine::default();
    machine.open(0).unwrap();
    for opcode in [
        OpCode::Xadd32(operands::Xadd32 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        }),
        OpCode::Fmul32(operands::Fmul32 {
            into: floating(Register::R0),
            lhs: floating(Register::R0),
            rhs: floating(Register::R1),
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    let artifact = machine
        .compute(Compute {
            record: 0,
            workgroup_size: 64.try_into().unwrap(),
        })
        .unwrap();
    let kernel = pollster::block_on(engine.kernel(&artifact)).unwrap();
    let inputs: Vec<_> = (0u32..257)
        .map(|index| {
            let mut state = Invocation::default();
            state.integer[Register::R0] = u64::from(u32::MAX - index);
            state.integer[Register::R1] = 13;
            state.integer[Register::R31] = 0x1234_5678;
            state.floating[Register::R0] = index as f32 * 0.125;
            state.floating[Register::R1] = 2.0;
            state.floating[Register::R31] = -123.5;
            state
        })
        .collect();
    let left = engine
        .upload(Upload {
            invocations: &inputs[..113],
        })
        .unwrap();
    let right = engine
        .upload(Upload {
            invocations: &inputs[113..],
        })
        .unwrap();
    let mut encoder = engine
        .device
        .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
    for _ in 0..5 {
        engine
            .dispatch(Dispatch {
                encoder: &mut encoder,
                kernel: &kernel,
                partition: &left,
            })
            .unwrap();
        engine
            .dispatch(Dispatch {
                encoder: &mut encoder,
                kernel: &kernel,
                partition: &right,
            })
            .unwrap();
    }
    engine.queue.submit([encoder.finish()]);
    let (left_sender, left_receiver) = std::sync::mpsc::channel();
    let (right_sender, right_receiver) = std::sync::mpsc::channel();
    engine.download(Download {
        partition: &left,
        completed: move |result| {
            left_sender.send(result).unwrap();
        },
    });
    engine.download(Download {
        partition: &right,
        completed: move |result| {
            right_sender.send(result).unwrap();
        },
    });
    complete(&engine.device);
    let mut result = left_receiver.recv().unwrap().unwrap();
    result.extend(right_receiver.recv().unwrap().unwrap());
    for (before, after) in inputs.iter().zip(&result) {
        let mut expected = before.clone();
        expected.integer[Register::R0] =
            u64::from((before.integer[Register::R0] as u32).wrapping_add(65));
        expected.floating[Register::R0] = before.floating[Register::R0] * 32.0;
        assert_eq!(*after, expected);
    }
    assert_eq!(result.len(), inputs.len());
}

#[test]
fn actual_fragment_render_matches_each_pixel() {
    let engine = engine();
    let mut machine = NativeMachine::default();
    machine.open(0).unwrap();
    machine
        .emit(&OpCode::Fmul32(operands::Fmul32 {
            into: floating(Register::R0),
            lhs: floating(Register::R0),
            rhs: floating(Register::R0),
        }))
        .unwrap();
    machine
        .emit(&OpCode::FConst32(operands::FConst32 {
            into: floating(Register::R2),
            value: 0.25f32.to_bits(),
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    let artifact = machine
        .fragment(Fragment {
            color: polytime_machine_shader::FragmentColor::Luminance,
            record: 0,
        })
        .unwrap();
    let pipeline = pollster::block_on(engine.render(Render {
        shader: &artifact,
        format: wgpu::TextureFormat::Rgba8Unorm,
    }))
    .unwrap();
    let size = wgpu::Extent3d {
        width: 64,
        height: 4,
        depth_or_array_layers: 1,
    };
    let texture = engine.device.create_texture(&wgpu::TextureDescriptor {
        label: Some("PolyASM fragment result"),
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
        let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: &view,
                depth_slice: None,
                resolve_target: None,
                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                    store: wgpu::StoreOp::Store,
                },
            })],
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
    complete(&engine.device);
    receiver.recv().unwrap().unwrap();
    let bytes = output.slice(..).get_mapped_range();
    for row in 0..4usize {
        for column in 0..64usize {
            let pixel = &bytes[(row * 64 + column) * 4..][..4];
            let coordinate = (column as f32 + 0.5) / 64.0;
            let expected = [
                (coordinate * coordinate * 255.0).round() as u8,
                (coordinate * coordinate * 255.0).round() as u8,
                (coordinate * coordinate * 255.0).round() as u8,
                255,
            ];
            for (actual, wanted) in pixel.iter().zip(expected) {
                assert!(
                    actual.abs_diff(wanted) <= 1,
                    "pixel ({column}, {row}): {pixel:?} versus {expected:?}"
                );
            }
        }
    }
}

#[test]
fn invalid_aot_wgsl_is_an_error_instead_of_an_uncaptured_driver_panic() {
    let engine = engine();
    let invalid = polytime_machine_shader::ComputeShader {
        wgsl: "not valid WGSL".into(),
        workgroup_size: 64.try_into().unwrap(),
    };
    assert!(matches!(
        pollster::block_on(engine.kernel(&invalid)),
        Err(polytime_machine_shader::engine::Error::Validation(_))
    ));
}

#[test]
fn aot_workgroup_metadata_cannot_silently_omit_invocations() {
    let engine = engine();
    for source in [
        "@compute @workgroup_size(1) fn polyasm_compute() {}",
        "@compute @workgroup_size(64, 2) fn polyasm_compute() {}",
        "override width: u32 = 64; @compute @workgroup_size(width) fn polyasm_compute() {}",
    ] {
        let artifact = polytime_machine_shader::ComputeShader {
            wgsl: source.into(),
            workgroup_size: 64.try_into().unwrap(),
        };
        assert!(matches!(
            pollster::block_on(engine.kernel(&artifact)),
            Err(polytime_machine_shader::engine::Error::Validation(_))
        ));
    }
}

#[test]
fn aot_invocation_transport_requires_the_exact_typed_register_layout() {
    let engine = engine();
    for fields in [
        "integer: array<u32, 32>, floating: array<f32, 32>,",
        "integer: array<u32, 32>, floating: array<f32, 32>, status: u32,",
        "integer: array<f32, 32>, floating: array<u32, 32>, status: u32,",
        "integer: array<u32, 32>, floating: array<f32, 32>, status: f32,",
    ] {
        let artifact = polytime_machine_shader::ComputeShader {
            wgsl: format!(
                "struct Invocation {{ {fields} }}\n@group(0) @binding(0) var<storage, read_write> invocations: array<Invocation>;\n@compute @workgroup_size(64) fn polyasm_compute() {{}}"
            ),
            workgroup_size: 64.try_into().unwrap(),
        };
        assert!(matches!(
            pollster::block_on(engine.kernel(&artifact)),
            Err(polytime_machine_shader::engine::Error::Validation(_))
        ));
    }
    for words in [
        "lower: u32, upper: f32,",
        "lower: f32, upper: u32,",
        "lower: u32, upper: i32,",
        "lower: vec2<u32>, upper: u32,",
    ] {
        let artifact = polytime_machine_shader::ComputeShader {
            wgsl: format!(
                "struct Integer {{ {words} }}\nstruct Invocation {{ integer: array<Integer, 32>, floating: array<f32, 32>, status: u32, }}\n@group(0) @binding(0) var<storage, read_write> invocations: array<Invocation>;\n@compute @workgroup_size(64) fn polyasm_compute() {{}}"
            ),
            workgroup_size: 64.try_into().unwrap(),
        };
        assert!(matches!(
            pollster::block_on(engine.kernel(&artifact)),
            Err(polytime_machine_shader::engine::Error::Validation(_))
        ));
    }
}

#[test]
fn actual_integer_edges_match_polyasm_wrapping_and_masked_shifts() {
    let engine = engine();
    let mut machine = NativeMachine::default();
    machine.open(0).unwrap();
    for opcode in [
        OpCode::Xrotl32(operands::Xrotl32 {
            into: integer(Register::R3),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        }),
        OpCode::Xrotr32(operands::Xrotr32 {
            into: integer(Register::R4),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        }),
        OpCode::Xshr32S(operands::Xshr32S {
            into: integer(Register::R5),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        }),
        OpCode::Xconst8(operands::Xconst8 {
            into: integer(Register::R6),
            immediate: -1,
        }),
        OpCode::XBxor32(operands::XBxor32 {
            into: integer(Register::R7),
            lhs: integer(Register::R0),
            rhs: integer(Register::R1),
        }),
        OpCode::Xmul32S8(operands::Xmul32S8 {
            into: integer(Register::R8),
            from: integer(Register::R0),
            immediate: -128,
        }),
        OpCode::Xband32S32(operands::Xband32S32 {
            into: integer(Register::R9),
            from: integer(Register::R0),
            immediate: 0x8000_0000,
        }),
        OpCode::Xclz32(operands::Xclz32 {
            into: integer(Register::R10),
            from: integer(Register::R0),
        }),
        OpCode::Xctz32(operands::Xctz32 {
            into: integer(Register::R11),
            from: integer(Register::R0),
        }),
        OpCode::Xpopcnt32(operands::Xpopcnt32 {
            into: integer(Register::R12),
            from: integer(Register::R0),
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    let artifact = machine
        .compute(Compute {
            record: 0,
            workgroup_size: 64.try_into().unwrap(),
        })
        .unwrap();
    let kernel = pollster::block_on(engine.kernel(&artifact)).unwrap();
    let inputs: Vec<_> = [0u32, 1, u32::MAX, 0x8000_0000, 0x1234_5678]
        .into_iter()
        .flat_map(|value| {
            [0u32, 1, 31, 32, 33, 63, 64, u32::MAX].into_iter().map(
                move |shift| {
                    let mut state = Invocation::default();
                    state.integer[Register::R0] = u64::from(value);
                    state.integer[Register::R1] = u64::from(shift);
                    state
                },
            )
        })
        .collect();
    let partition = engine
        .upload(Upload {
            invocations: &inputs,
        })
        .unwrap();
    let mut encoder = engine
        .device
        .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
    engine
        .dispatch(Dispatch {
            encoder: &mut encoder,
            kernel: &kernel,
            partition: &partition,
        })
        .unwrap();
    engine.queue.submit([encoder.finish()]);
    let (sender, receiver) = std::sync::mpsc::channel();
    engine.download(Download {
        partition: &partition,
        completed: move |result| {
            sender.send(result).unwrap();
        },
    });
    complete(&engine.device);
    let outputs = receiver.recv().unwrap().unwrap();
    for (input, output) in inputs.iter().zip(outputs) {
        let value = input.integer[Register::R0] as u32;
        let shift = input.integer[Register::R1] as u32;
        let mut expected = input.clone();
        expected.integer[Register::R3] = u64::from(value.rotate_left(shift));
        expected.integer[Register::R4] = u64::from(value.rotate_right(shift));
        expected.integer[Register::R5] =
            u64::from(value.cast_signed().wrapping_shr(shift).cast_unsigned());
        expected.integer[Register::R6] = u64::MAX;
        expected.integer[Register::R7] = u64::from(value ^ shift);
        expected.integer[Register::R8] =
            u64::from(value.wrapping_mul((-128i32).cast_unsigned()));
        expected.integer[Register::R9] = u64::from(value & 0x8000_0000);
        expected.integer[Register::R10] = u64::from(value.leading_zeros());
        expected.integer[Register::R11] = u64::from(value.trailing_zeros());
        expected.integer[Register::R12] = u64::from(value.count_ones());
        assert_eq!(output, expected);
    }
}
