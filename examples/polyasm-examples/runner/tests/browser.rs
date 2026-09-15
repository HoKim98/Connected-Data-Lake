//! Compile the GUI guests first, then execute their artifacts inside WebGPU.

#![cfg(all(feature = "compiler-tests", target_arch = "wasm32"))]

use polytime_backend_jit::{analysis, walk};
use polytime_core::portable::{container, decode, link};
use polytime_machine_shader::{
    Compute, Fragment, FragmentColor, Invocation, LinearMemory, NativeMachine,
    Register, RgbaReturn,
    engine::{Dispatch, Download, Engine, Render, Request, Upload},
};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

const CURVE: &[u8] = include_bytes!(concat!(
    env!("POLYASM_EXAMPLE_TARGET_DIR"),
    "/polyasm32-unknown-unknown/release/polyverse_curve_example.poly"
));
const GRADIENT: &[u8] = include_bytes!(concat!(
    env!("POLYASM_EXAMPLE_TARGET_DIR"),
    "/polyasm32-unknown-unknown/release/polyverse_gradient_example.poly"
));
const PULSE: &[u8] = include_bytes!(concat!(
    env!("POLYASM_EXAMPLE_TARGET_DIR"),
    "/polyasm32-unknown-unknown/release/polyverse_pulse_example.poly"
));
const PALETTE: &[u8] = include_bytes!(concat!(
    env!("POLYASM_EXAMPLE_TARGET_DIR"),
    "/polyasm32-unknown-unknown/release/polyverse_palette_example.poly"
));

struct ShaderEntry {
    machine: NativeMachine,
    memory: Vec<u8>,
    record: u32,
}

fn compile(bytes: &[u8]) -> ShaderEntry {
    let envelope = container::decode(bytes).unwrap();
    let linked = link::link(link::Linkable {
        header: envelope.header,
        sections: &envelope.sections,
        heap_end: Some(envelope.header.memory_bytes),
    })
    .unwrap();
    let entry_pc = linked.entry.unwrap();
    let function = linked
        .functions
        .iter()
        .find(|function| function.start == entry_pc)
        .unwrap();
    assert!(function.name.contains("polyasm_entry"));
    let record = function.record;
    let program = decode::decode(&linked.functions).unwrap();
    let shape = analysis::ShapeOptions::default();
    let bodies =
        analysis::shape_ir(&program, &shape, &mut analysis::Metrics::default())
            .unwrap();
    let body = bodies
        .bodies()
        .iter()
        .find(|body| body.record == record)
        .unwrap();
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
    .unwrap();
    let mut memory =
        vec![0; usize::try_from(envelope.header.memory_bytes).unwrap()];
    memory[..linked.data.len()].copy_from_slice(&linked.data);
    ShaderEntry {
        machine,
        memory,
        record,
    }
}

#[wasm_bindgen_test(async)]
async fn rust_guests_compute_and_present_in_browser_webgpu() {
    let engine = Engine::request(Request {
        fallback_adapter: false,
    })
    .await
    .unwrap();
    for (bytes, expected) in [
        (
            CURVE,
            polyverse_curve_example::polyasm_entry as fn(f32) -> f32,
        ),
        (GRADIENT, polyverse_gradient_example::polyasm_entry),
        (PULSE, polyverse_pulse_example::polyasm_entry),
    ] {
        let entry = compile(bytes);
        let shader = entry
            .machine
            .compute(Compute {
                record: entry.record,
                workgroup_size: 64.try_into().unwrap(),
            })
            .unwrap();
        let kernel = engine.kernel(&shader).await.unwrap();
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
        let (sender, receiver) = futures::channel::oneshot::channel();
        engine.download(Download {
            partition: &partition,
            completed: move |result| {
                let _ = sender.send(result);
            },
        });
        let results = receiver.await.unwrap().unwrap();
        assert_eq!(results.len(), inputs.len());
        for (input, result) in inputs.iter().zip(&results) {
            assert_eq!(
                result.status,
                polytime_machine_shader::ExecutionStatus::Returned
            );
            let expected = expected(input.floating[Register::R0]);
            assert!(
                (result.floating[Register::R0] - expected).abs() < 0.000_001
            );
        }
    }

    let mut entry = compile(PALETTE);
    let return_address = entry.memory.len().checked_add(15).unwrap() & !15;
    entry
        .memory
        .resize(return_address.checked_add(16).unwrap(), 0);
    entry
        .machine
        .memory(LinearMemory {
            bytes: u32::try_from(entry.memory.len()).unwrap(),
            initial: &entry.memory,
        })
        .unwrap();
    let (horizontal, vertical) = match option_env!("POLYASM_EXAMPLE_BACKEND") {
        Some("cranelift") => (Register::R0, Register::R1),
        _ => (Register::R1, Register::R2),
    };
    let shader = entry
        .machine
        .fragment(Fragment {
            color: FragmentColor::Rgba(RgbaReturn {
                address: Register::R0,
                horizontal,
                offset: u32::try_from(return_address).unwrap(),
                vertical,
            }),
            record: entry.record,
        })
        .unwrap();
    check_palette_pixels(PalettePixels {
        engine: &engine,
        shader: &shader,
    })
    .await;
    let session = polyverse::window::run(polyverse::window::View {
        shader,
        title: "Polyverse browser validation".into(),
        width: 64.try_into().unwrap(),
        height: 32.try_into().unwrap(),
        fallback_adapter: false,
        frame_limit: Some(3.try_into().unwrap()),
    })
    .unwrap();
    for _ in 0..1000 {
        match session.status() {
            polyverse::window::Status::Closed { frames } => {
                assert_eq!(frames, 3);
                return;
            }
            polyverse::window::Status::Failed(error) => {
                panic!("browser presentation failed: {error}")
            }
            _ => gloo_timers::future::TimeoutFuture::new(10).await,
        }
    }
    panic!(
        "the browser did not present three PolyASM frames before the deadline"
    );
}

struct PalettePixels<'a> {
    engine: &'a Engine,
    shader: &'a polytime_machine_shader::FragmentShader,
}

async fn check_palette_pixels(request: PalettePixels<'_>) {
    let PalettePixels { engine, shader } = request;
    let pipeline = engine
        .render(Render {
            shader,
            format: wgpu::TextureFormat::Rgba8Unorm,
        })
        .await
        .unwrap();
    let size = wgpu::Extent3d {
        width: 64,
        height: 4,
        depth_or_array_layers: 1,
    };
    let texture = engine.device.create_texture(&wgpu::TextureDescriptor {
        label: Some("Rust palette browser pixels"),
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
    let (sender, receiver) = futures::channel::oneshot::channel();
    output
        .slice(..)
        .map_async(wgpu::MapMode::Read, move |result| {
            let _ = sender.send(result);
        });
    receiver.await.unwrap().unwrap();
    let pixels = output.slice(..).get_mapped_range();
    for row in 0_u16..4 {
        for column in 0_u16..64 {
            let offset = usize::from(row * 64 + column) * 4;
            let pixel = &pixels[offset..offset + 4];
            let coordinate = (f32::from(column) + 0.5) / 64.0;
            let color = polyverse_palette_example::polyasm_entry(coordinate);
            let channels = [color.red, color.green, color.blue, color.alpha];
            for (channel, expected) in pixel.iter().zip(channels) {
                assert!(
                    (f32::from(*channel) - expected * 255.0).abs() <= 1.0,
                    "palette pixel ({column}, {row}): {pixel:?}, expected channel {expected}"
                );
            }
        }
    }
}
