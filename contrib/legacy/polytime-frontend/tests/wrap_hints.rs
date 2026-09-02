use core::convert::Infallible;

use polyasm::{HintKind, decode, encode, verify};
use polytime_compiler::{
    AnalysisHints, Capability, CapabilityReport, CostModel, FunctionAnalyzer,
    Module, Placement, PlacementPlanner, RuntimeFeedbackError,
    RuntimeFeedbackUpdate, RuntimeHintFeedback, Target, Workload,
    capability::{InstructionClass, MachineClockHint},
    cost::{ExecutionCost, TargetCost, TransferCost},
    emit::verilog::FpgaBoard,
    environment::{
        DeviceClass, DraClaim, MetricKind, MetricOrigin, PlacementEnvironment,
        TelemetrySample,
    },
    graph::BranchLikelihood,
    lower_module,
    telemetry::{
        ExternalMetrics, KernelProbeMetrics, MetricStream, OpenTelemetryRelay,
        dra::{
            Device as DraDevice, DeviceClass as DraDeviceClass, KubernetesDra,
            ResourceClaim, ResourceSlice,
        },
        kernel::KprobeRingBuffer,
        prometheus::PrometheusMetrics,
    },
};
use polytime_frontend::{CompileOptions, compile_rust};
use polytime_runtime::{Interpreter, Value};

const SOURCE: &str = "wrap pub fn main() -> i32 {\n\
    let mut index: i32 = 0;\n\
    while index < 3 { index = index + 1; }\n\
    index\n\
}\n";

fn test_clock() -> MachineClockHint {
    let mut clock = MachineClockHint::new(100_000_000);
    for class in [
        InstructionClass::Constant,
        InstructionClass::Integer,
        InstructionClass::Float,
        InstructionClass::Compare,
        InstructionClass::Memory,
        InstructionClass::Atomic,
        InstructionClass::Control,
        InstructionClass::Call,
    ] {
        clock = clock.with_cycles(class, 1);
    }
    clock
}

#[test]
fn wrap_function_hints_roundtrip_and_reach_each_consumer() {
    let module = compile_rust(SOURCE, CompileOptions::debug()).unwrap();
    verify(&module).unwrap();
    assert_eq!(module.sources()[0].contents(), SOURCE.as_bytes());
    assert_eq!(
        module.functions()[0].locations().len(),
        module.functions()[0].code().len()
    );

    for kind in [HintKind::Machine, HintKind::Compiler, HintKind::Runtime] {
        assert!(
            module.functions()[0]
                .hints()
                .iter()
                .any(|hint| hint.kind == kind)
        );
    }

    let decoded = decode(&encode(&module).unwrap()).unwrap();
    assert_eq!(decoded, module);
    let lowered = lower_module(&decoded).unwrap();
    let function = &lowered.functions[0];
    assert_eq!(function.runtime_hints.len(), 1);
    assert!(function.runtime_hints[0] != 0);
    assert!(
        function
            .blocks
            .iter()
            .any(|block| block.loop_bound == Some(3))
    );
    assert!(function.blocks.iter().any(|block| {
        block.branch_likelihood == Some(BranchLikelihood::True)
    }));

    let unclocked = FunctionAnalyzer
        .analyze(function, AnalysisHints::default())
        .unwrap();
    assert!(!unclocked.proves(Capability::StaticClock));
    assert_eq!(unclocked.static_cycles(), None);
    assert_eq!(unclocked.runtime_hints(), function.runtime_hints);

    let report = FunctionAnalyzer
        .analyze(
            function,
            AnalysisHints {
                machine_clock: Some(test_clock()),
            },
        )
        .unwrap();
    assert!(report.proves(Capability::StaticClock));
    assert!(report.static_cycles().is_some());
    assert_eq!(report.runtime_hints(), function.runtime_hints);

    let mut runtime = Interpreter::new(&decoded).unwrap();
    let result = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(result, Value::i32(3));
}

#[test]
fn wrap_hints_survive_release_without_debug_source() {
    let module = compile_rust(SOURCE, CompileOptions::release()).unwrap();
    assert!(module.sources().is_empty());
    assert_eq!(module.functions()[0].hints().len(), 3);
    verify(&module).unwrap();
}

#[test]
fn wrap_does_not_fabricate_unjustified_static_or_branch_facts() {
    let module = compile_rust(
        "wrap fn choose(value: i32) -> i32 {\n\
            if value { return 1; } else { return 2; }\n\
        }",
        CompileOptions::release(),
    )
    .unwrap();
    assert_eq!(module.functions()[0].hints().len(), 1);
    assert_eq!(module.functions()[0].hints()[0].kind, HintKind::Runtime);
}

/// The registered board whose clock times this `wrap fn` to the cycle.
const BOARD: &str = "xilinx-zynq-7000-100mhz";

/// One opaque device of every heterogeneous class K8S DRA can advertise.
const HETEROGENEOUS: [(&str, DeviceClass); 4] = [
    ("cxl0", DeviceClass::Cxl),
    ("dpu0", DeviceClass::Dpu),
    ("fpga0", DeviceClass::Fpga),
    ("gpu0", DeviceClass::Gpu),
];

fn heterogeneous_target(class: DeviceClass) -> Target {
    match class {
        DeviceClass::Cpu => Target::Wasm,
        DeviceClass::Cxl => Target::Cxl,
        DeviceClass::Dpu => Target::Dpa,
        DeviceClass::Fpga => Target::Verilog(String::from(BOARD)),
        DeviceClass::Gpu => Target::Cuda,
    }
}

/// Advertises, slices and claims one device of each class through DRA.
///
/// Every device lane is priced alike and above the host, so nothing but a
/// measurement arriving through the one inlet can move the plan onto one.
fn claim_heterogeneous_devices(
    environment: &mut PlacementEnvironment,
    costs: &mut CostModel,
) {
    let mut dra = KubernetesDra::default();
    for (id, class) in HETEROGENEOUS {
        let target = heterogeneous_target(class);
        costs.insert(TargetCost {
            target: target.clone(),
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 40,
            },
        });
        let class_name = format!("polyasm.example/{id}");
        dra.apply_device_class(DraDeviceClass {
            driver: String::from("polyasm.example"),
            kind: class,
            name: class_name.clone(),
            targets: vec![target],
        })
        .unwrap();
        dra.apply_resource_slice(
            &mut environment.devices,
            ResourceSlice {
                class_name: class_name.clone(),
                devices: vec![DraDevice {
                    opaque_id: String::from(id),
                }],
                driver: String::from("polyasm.example"),
                node_name: Some(String::from("worker-a")),
                pool: format!("pool-{id}"),
                uid: format!("slice-{id}"),
            },
        )
        .unwrap();
        dra.prepare_claim(
            &mut environment.devices,
            &ResourceClaim {
                class_name,
                devices: vec![String::from(id)],
                identity: DraClaim {
                    namespace: String::from("default"),
                    name: String::from(id),
                    uid: format!("claim-{id}"),
                },
            },
        )
        .unwrap();
    }
    assert_eq!(environment.devices.resources().len(), HETEROGENEOUS.len());
}

fn plan(
    report: &CapabilityReport,
    costs: &CostModel,
    environment: &PlacementEnvironment,
) -> Placement {
    PlacementPlanner
        .plan_with_environment(report, costs, Workload::queries(1), environment)
        .unwrap()
}

/// Ingests one bounded epoch through the single planner-facing access.
fn ingest<S>(
    feedback: &mut RuntimeHintFeedback,
    environment: &mut PlacementEnvironment,
    source: &mut S,
    graph: &Module,
    costs: &CostModel,
) -> Option<RuntimeFeedbackUpdate>
where
    S: MetricStream<Error = Infallible>,
{
    match feedback.ingest(environment, source, graph, costs) {
        Ok(update) => update,
        Err(RuntimeFeedbackError::Source(error)) => match error {},
        Err(RuntimeFeedbackError::LimitExceeded) => unreachable!(),
    }
}

/// Encodes one kprobe ring-buffer observation of an opaque `wrap fn` key.
fn probed(sequence: u64, key: u64, value: u64) -> Vec<u8> {
    KprobeRingBuffer::encode(&TelemetrySample {
        sequence,
        origin: MetricOrigin::External,
        kind: MetricKind::RuntimeHint(key),
        target: Target::Cxl,
        device: Some(String::from("cxl0")),
        value,
    })
    .unwrap()
}

#[test]
fn one_wrap_key_answers_prometheus_above_and_kprobe_below() {
    let module = compile_rust(SOURCE, CompileOptions::release()).unwrap();
    let lowered = lower_module(&module).unwrap();
    let function = &lowered.functions[0];

    // The static, predictable hint kind is clock-level: bound to a registered
    // board it makes `Always<StaticClock>` exact, and the dynamic, predictable
    // one is the branch direction standing beside it in the same graph.
    let board = FpgaBoard::from_target(BOARD).unwrap();
    let report = FunctionAnalyzer
        .analyze(
            function,
            AnalysisHints {
                machine_clock: Some(board.clock()),
            },
        )
        .unwrap();
    assert!(report.proves(Capability::StaticClock));
    assert!(report.static_cycles().is_some());
    assert!(function.blocks.iter().any(|block| {
        block.branch_likelihood == Some(BranchLikelihood::True)
    }));

    // DRA offers four heterogeneous classes, but a counted loop is not a
    // straight line: this shape reaches the CXL lane alone, and the FPGA and
    // accelerator classes stay claimed and unproven, as a marker reports.
    let mut costs = CostModel::new(TargetCost {
        target: Target::Wasm,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: 5,
        },
    })
    .unwrap();
    let mut environment = PlacementEnvironment::local();
    claim_heterogeneous_devices(&mut environment, &mut costs);
    for (id, class) in HETEROGENEOUS {
        assert_eq!(
            report.supports_target(&heterogeneous_target(class)),
            id == "cxl0",
        );
    }
    assert_eq!(plan(&report, &costs, &environment).target, Target::Wasm);

    // The dynamic, unpredictable hint kind is one opaque key the user never
    // spells. From above it arrives as a scraped Prometheus exposition.
    let key = report.runtime_hints()[0];
    let mut feedback = RuntimeHintFeedback::new();
    let scraped = format!(
        concat!(
            "polytime_runtime_hint{{target=\"cxl\",device=\"cxl0\",",
            "sequence=\"2\",runtime_hint=\"{key}\"}} 3\n",
            "# EOF\n",
        ),
        key = key,
    );
    let update = ingest(
        &mut feedback,
        &mut environment,
        &mut ExternalMetrics(PrometheusMetrics::decode(&scraped).unwrap()),
        &lowered,
        &costs,
    )
    .unwrap();
    assert_eq!(update.affected_functions(), [0]);
    assert_eq!(update.newest_sequence(), 2);
    assert_eq!(feedback.profiles()[0].key, key);
    assert_eq!(
        environment.telemetry.samples().last().unwrap().origin,
        MetricOrigin::External,
    );
    let offloaded = plan(&report, &costs, &environment);
    assert_eq!(offloaded.target, Target::Cxl);
    assert_eq!(offloaded.device.as_deref(), Some("cxl0"));
    assert_eq!(offloaded.cost.total_ns, 3);

    // From below the same key arrives as a kprobe ring-buffer record that
    // OpenTelemetry relays rather than speaks. One access, one commit
    // boundary, so the newer reading simply supersedes the scraped one.
    let observed = probed(3, key, 2);
    let update = ingest(
        &mut feedback,
        &mut environment,
        &mut OpenTelemetryRelay(KernelProbeMetrics(
            KprobeRingBuffer::decode(&observed).unwrap(),
        )),
        &lowered,
        &costs,
    )
    .unwrap();
    assert_eq!(update.affected_functions(), [0]);
    assert_eq!(update.newest_sequence(), 3);
    assert_eq!(feedback.profiles().len(), 1);
    assert_eq!(
        environment.telemetry.samples().last().unwrap().origin,
        MetricOrigin::KernelProbe,
    );
    let measured = plan(&report, &costs, &environment);
    assert_eq!(measured.target, Target::Cxl);
    assert_eq!(measured.cost.total_ns, 2);

    // A key this `wrap fn` does not carry is not its profile, so the same
    // access commits nothing and the measured plan stands unchanged.
    let foreign = probed(4, key ^ 1, 1);
    assert!(
        ingest(
            &mut feedback,
            &mut environment,
            &mut KernelProbeMetrics(
                KprobeRingBuffer::decode(&foreign).unwrap(),
            ),
            &lowered,
            &costs,
        )
        .is_none()
    );
    assert_eq!(feedback.profiles().len(), 1);
    assert_eq!(plan(&report, &costs, &environment), measured);
}
