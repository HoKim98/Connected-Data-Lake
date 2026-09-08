//! Compile the GUI guests first, then execute their artifacts inside WebGPU.

#![cfg(all(feature = "compiler-tests", target_arch = "wasm32"))]

use polytime_backend_jit::{analysis, walk};
use polytime_core::portable::{container, decode, link};
use polytime_machine_shader::{
    Compute, Fragment, FragmentColor, Invocation, LinearMemory, NativeMachine,
    Register, RgbaReturn,
    engine::{Dispatch, Download, Engine, Request, Upload},
};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

const CURVE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/polyasm32-unknown-unknown/release/polyverse_curve_example.poly"
));
const GRADIENT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/polyasm32-unknown-unknown/release/polyverse_gradient_example.poly"
));
const PULSE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/polyasm32-unknown-unknown/release/polyverse_pulse_example.poly"
));
const PALETTE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/polyasm32-unknown-unknown/release/polyverse_palette_example.poly"
));

struct ShaderEntry {
    machine: NativeMachine,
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
    ShaderEntry { machine, record }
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
    entry
        .machine
        .memory(LinearMemory {
            bytes: 16,
            initial: &[],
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
                offset: 0,
                vertical,
            }),
            record: entry.record,
        })
        .unwrap();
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
