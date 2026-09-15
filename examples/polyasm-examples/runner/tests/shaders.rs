//! Real Rust -> PolyASM -> WGSL -> wgpu execution, including compiler evidence.

#![cfg(all(feature = "compiler-tests", not(target_arch = "wasm32")))]

use polytime_backend_jit::{analysis, walk};
use polytime_core::portable::{container, decode, link};
use polytime_machine_shader::{
    Compute, Fragment, Invocation, NativeMachine, Register,
    engine::{Dispatch, Download, Engine, Render, Request, Upload},
};
use std::{path::PathBuf, process::Command, time::Duration};

#[test]
fn rust_shaders_keep_their_results_after_gpu_compilation() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let backend = example_runner::setting("POLYASM_EXAMPLE_BACKEND")
        .unwrap_or_else(|_| "llvm".into());
    let toolchain = match backend.as_str() {
        "cranelift" => "+polyasm-stage1",
        "llvm" => "+polyasm-stage1-llvm",
        _ => panic!("POLYASM_EXAMPLE_BACKEND must name cranelift or llvm"),
    };
    let target = example_runner::setting_os("POLYASM_EXAMPLE_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let mut build = Command::new("cargo");
    build
        .current_dir(&root)
        .env("CARGO_TARGET_DIR", &target)
        .env(
            "CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS",
            format!("-Zcodegen-backend={backend}"),
        )
        .arg(toolchain)
        .args([
            "build",
            "--release",
            "--lib",
            "--target",
            "polyasm32-unknown-unknown",
            "-p",
            "polyverse-curve-example",
            "-p",
            "polyverse-gradient-example",
            "-p",
            "polyverse-palette-example",
            "-p",
            "polyverse-pulse-example",
        ]);
    let emitter = root.join("target/debug/polyasm-llvm-emit");
    if emitter.is_file() {
        build.env("POLYASM_LLVM_EMITTER", emitter);
    }
    let output = build.output().expect("start the PolyASM Rust compiler");
    assert!(
        output.status.success(),
        "guest compilation and Always evidence must pass: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let engine = pollster::block_on(Engine::request(Request {
        fallback_adapter: true,
    }))
    .expect("request a software wgpu adapter");
    for (package, expected) in [
        (
            "polyverse_curve_example",
            polyverse_curve_example::polyasm_entry as fn(f32) -> f32,
        ),
        (
            "polyverse_gradient_example",
            polyverse_gradient_example::polyasm_entry,
        ),
        (
            "polyverse_pulse_example",
            polyverse_pulse_example::polyasm_entry,
        ),
    ] {
        let bytes =
            std::fs::read(target.join(format!(
                "polyasm32-unknown-unknown/release/{package}.poly"
            )))
            .expect("the compiler must publish a real PolyASM artifact");
        let envelope = container::decode(&bytes).unwrap();
        let linked = link::link(link::Linkable {
            header: envelope.header,
            sections: &envelope.sections,
            heap_end: Some(envelope.header.memory_bytes),
        })
        .unwrap();
        let entry_pc = linked.entry.expect("the shader declares its entry");
        let entry_function = linked
            .functions
            .iter()
            .find(|function| function.start == entry_pc)
            .expect("the entry program counter names a function");
        assert!(entry_function.name.contains("polyasm_entry"));
        let entry = entry_function.record;
        let program = decode::decode(&linked.functions).unwrap();
        let shape = analysis::ShapeOptions::default();
        let bodies = analysis::shape_ir(
            &program,
            &shape,
            &mut analysis::Metrics::default(),
        )
        .unwrap();
        let body = bodies
            .bodies()
            .iter()
            .find(|body| body.record == entry)
            .expect("the entry record exists");
        let mut machine = NativeMachine::default();
        walk::direct(walk::Directing {
            bodies: &bodies,
            body,
            plugin: &(),
            machine: &mut machine,
            scratch: &mut Vec::new(),
            placed: &[],
            here: 0,
            forwarding: shape.forward_register_cells,
            widening: shape.widen_forwarded_cells,
            turning: shape.turn_forwarded_comparisons,
            ending: shape.spread_at_an_ending,
        })
        .unwrap_or_else(|error| {
            panic!(
                "{package} entry={entry} must lower: {error:?}; steps={:?}",
                &bodies.steps()[analysis::Bodies::range(body)],
            )
        });
        let compute = machine
            .compute(Compute {
                record: entry,
                workgroup_size: 64.try_into().unwrap(),
            })
            .unwrap();
        let kernel = pollster::block_on(engine.kernel(&compute)).unwrap();
        let fragment = machine
            .fragment(Fragment {
                color: polytime_machine_shader::FragmentColor::Luminance,
                record: entry,
            })
            .unwrap();
        check_pixels(RenderCase {
            engine: &engine,
            expected: ExpectedColor::Scalar(expected),
            name: package,
            shader: &fragment,
        });

        let inputs: Vec<_> = (0_u16..257)
            .map(|index| {
                let mut invocation = Invocation::default();
                invocation.floating[Register::R0] = f32::from(index) / 256.0;
                invocation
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
            completed: move |result| sender.send(result).unwrap(),
        });
        engine
            .device
            .poll(wgpu::PollType::Wait {
                submission_index: None,
                timeout: Some(Duration::from_secs(30)),
            })
            .unwrap();
        let results = receiver
            .recv_timeout(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(results.len(), inputs.len());
        for (input, result) in inputs.iter().zip(&results) {
            assert_eq!(
                result.status,
                polytime_machine_shader::ExecutionStatus::Returned
            );
            let expected = expected(input.floating[Register::R0]);
            assert!(
                (result.floating[Register::R0] - expected).abs() < 0.000_001,
                "{package}: input={} expected={expected} observed={}",
                input.floating[Register::R0],
                result.floating[Register::R0],
            );
        }
    }

    let compiled = Command::new("cargo")
        .current_dir(&root)
        .args(["build", "-p", "wasm-direct", "--features", "tracing"])
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let palette = target.join(
        "polyasm32-unknown-unknown/release/polyverse_palette_example.poly",
    );
    let artifact = target.join(format!(
        "polyverse-palette-{backend}-{}.wgsl",
        std::process::id()
    ));
    let mut command = Command::new(root.join("target/debug/wasm-direct"));
    command
        .current_dir(&root)
        .args([
            "build",
            "--machine",
            "shader",
            "--gui",
            "--gui-color",
            "rgba",
        ])
        .arg("--machine-output")
        .arg(&artifact)
        .arg(&palette);
    if backend == "llvm" {
        command.args([
            "--gui-horizontal-register",
            "r1",
            "--gui-vertical-register",
            "r2",
        ]);
    }
    let emitted = command.output().unwrap();
    assert!(
        emitted.status.success(),
        "actual Color return must compile through the public CLI: status={} stdout={} stderr={}",
        emitted.status,
        String::from_utf8_lossy(&emitted.stdout),
        String::from_utf8_lossy(&emitted.stderr)
    );
    let fragment = polytime_machine_shader::FragmentShader {
        wgsl: std::fs::read_to_string(&artifact).unwrap(),
    };
    check_pixels(RenderCase {
        engine: &engine,
        expected: ExpectedColor::Rgba(polyverse_palette_example::polyasm_entry),
        name: "polyverse_palette_example",
        shader: &fragment,
    });
}

enum ExpectedColor {
    Scalar(fn(f32) -> f32),
    Rgba(fn(f32) -> polyverse_palette_example::Color),
}

struct RenderCase<'a> {
    engine: &'a Engine,
    expected: ExpectedColor,
    name: &'a str,
    shader: &'a polytime_machine_shader::FragmentShader,
}

fn check_pixels(case: RenderCase<'_>) {
    let engine = case.engine;
    let pipeline = pollster::block_on(engine.render(Render {
        shader: case.shader,
        format: wgpu::TextureFormat::Rgba8Unorm,
    }))
    .unwrap();
    let size = wgpu::Extent3d {
        width: 64,
        height: 4,
        depth_or_array_layers: 1,
    };
    let texture = engine.device.create_texture(&wgpu::TextureDescriptor {
        label: Some("compiled Rust shader pixels"),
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
            sender.send(result).unwrap()
        });
    engine
        .device
        .poll(wgpu::PollType::Wait {
            submission_index: None,
            timeout: Some(Duration::from_secs(30)),
        })
        .unwrap();
    receiver
        .recv_timeout(Duration::from_secs(30))
        .unwrap()
        .unwrap();
    let pixels = output.slice(..).get_mapped_range();
    for row in 0_u16..4 {
        for column in 0_u16..64 {
            let offset = usize::from(row * 64 + column) * 4;
            let pixel = &pixels[offset..offset + 4];
            let coordinate = (f32::from(column) + 0.5) / 64.0;
            let channels = match case.expected {
                ExpectedColor::Scalar(evaluate) => {
                    let value = evaluate(coordinate);
                    [value, value, value, 1.0]
                }
                ExpectedColor::Rgba(evaluate) => {
                    let color = evaluate(coordinate);
                    [color.red, color.green, color.blue, color.alpha]
                }
            };
            for (channel, expected) in pixel.iter().zip(channels) {
                let expected = expected * 255.0;
                assert!(
                    (f32::from(*channel) - expected).abs() <= 1.0,
                    "{} pixel ({column}, {row}): {pixel:?}, expected channel {expected}",
                    case.name
                );
            }
        }
    }
}
