use alloc::{string::String, vec};

use polyasm::{Instruction, Module as BytecodeModule, ValueType};

use super::*;
use crate::{
    cost::{LaneTargetCost, PaperIndis2026},
    environment::{
        DeviceClass, DeviceInventory, DeviceResource,
        INTERNAL_VERILOG_EMULATOR_DEVICE, MetricKind, MetricOrigin,
        TelemetrySample, TelemetrySnapshot,
    },
    error::{Error, ErrorKind},
    graph::{
        BasicBlock, Function as GraphFunction, Module as GraphModule,
        Signature, Terminator,
    },
    lower::{explicit_function, lower_module},
    placement::test_support::{
        FPGA, environment, hints, mixed_guest, model, target_cost,
        two_region_guest,
    },
    target::Target,
};

fn panic_loop(loop_bound: Option<u64>) -> GraphFunction {
    let mut function = GraphFunction::new("panic_loop", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Jump(1)));
    let mut latch = BasicBlock::new(vec![], Terminator::Jump(1));
    latch.loop_bound = loop_bound;
    function.blocks.push(latch);
    function
}

fn returning_function() -> GraphFunction {
    let mut function = GraphFunction::new("entry", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
    function
}

#[test]
fn explicit_lifecycle_roots_use_only_the_planning_sentinel() {
    let mut module = GraphModule::default();
    module.functions.push(returning_function());
    assert_eq!(explicit_roots_entry(&module).unwrap(), u32::MAX);
    let model = CostModel::new(target_cost(Target::Wasm, 1)).unwrap();
    let workload = Workload::queries(1);
    let environment = PlacementEnvironment::local();
    let roots = [DemandRoot::enforced_upper_bound(
        0,
        1,
        "lifecycle-test",
        1,
        0,
        0,
        0,
        1,
    )];
    let placement = GuestPlacementPlanner
        .plan_with_cost_and_roots(
            &module,
            AnalysisHints::default(),
            &model,
            workload,
            &environment,
            &PaperIndis2026,
            &roots,
        )
        .unwrap();
    assert_eq!(placement.entry(), u32::MAX);
    assert_eq!(
        GuestPlacementPlanner
            .plan_with_cost_and_roots(
                &module,
                AnalysisHints::default(),
                &model,
                workload,
                &environment,
                &PaperIndis2026,
                &[DemandRoot::entry(0)],
            )
            .unwrap_err()
            .kind(),
        ErrorKind::UnmodeledGlobalConstraint
    );
    assert_eq!(
        GuestPlacementPlanner
            .plan_with_cost(
                &module,
                AnalysisHints::default(),
                &model,
                workload,
                &environment,
                &PaperIndis2026,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidEntry
    );
    module.entry = Some(0);
    assert_eq!(explicit_roots_entry(&module).unwrap(), 0);
    module.entry = Some(1);
    assert_eq!(
        explicit_roots_entry(&module).unwrap_err().kind(),
        ErrorKind::InvalidEntry
    );
}

fn plan_rooted_graph(
    graph: &GraphModule,
    root: u32,
) -> crate::error::Result<GuestPlacement> {
    GuestPlacementPlanner.plan_with_cost_and_roots(
        graph,
        AnalysisHints::default(),
        &CostModel::new(target_cost(Target::Wasm, 1)).unwrap(),
        Workload::queries(1),
        &PlacementEnvironment::local(),
        &PaperIndis2026,
        &[DemandRoot::entry(root)],
    )
}

#[test]
fn unreachable_deferred_guard_matches_only_exact_fail_closed_reasons() {
    let unbounded = panic_loop(None);
    assert!(can_defer_unreachable_function(
        &unbounded,
        AnalysisHints::default(),
        1,
        Error::new(ErrorKind::TargetIneligible),
    ));
    assert!(can_defer_unreachable_function(
        &unbounded,
        AnalysisHints::default(),
        1,
        Error::new(ErrorKind::InvalidControlFlow).at_block(1),
    ));
    assert!(can_defer_unreachable_function(
        &panic_loop(Some(0)),
        AnalysisHints::default(),
        1,
        Error::new(ErrorKind::InvalidControlFlow).at_block(1),
    ));
    assert!(!can_defer_unreachable_function(
        &unbounded,
        AnalysisHints::default(),
        1,
        Error::new(ErrorKind::InvalidControlFlow).at_block(7),
    ));
    assert!(!can_defer_unreachable_function(
        &panic_loop(Some(1)),
        AnalysisHints::default(),
        1,
        Error::new(ErrorKind::InvalidControlFlow).at_block(1),
    ));
    assert!(!can_defer_unreachable_function(
        &returning_function(),
        AnalysisHints::default(),
        1,
        Error::new(ErrorKind::InvalidControlFlow).at_block(0),
    ));
}

#[test]
fn unreachable_unbounded_loop_is_deferred_but_reached_loop_fails_closed() {
    let mut graph = GraphModule {
        debug: None,
        entry: Some(1),
        functions: vec![panic_loop(None), returning_function()],
        memory_pages: 1,
    };
    let plan = plan_rooted_graph(&graph, 1).unwrap();
    assert_eq!(plan.functions().len(), 2);
    assert!(plan.functions()[0].graph().regions().is_empty());
    assert!(!plan.functions()[1].graph().regions().is_empty());

    graph.entry = Some(0);
    let error = plan_rooted_graph(&graph, 0).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidControlFlow);
    assert_eq!(error.function(), Some(0));
    assert_eq!(error.block(), Some(1));
}

#[test]
fn unreachable_structurally_invalid_cfg_is_never_deferred() {
    let mut invalid =
        GraphFunction::new("invalid_unreachable", Signature::default());
    invalid
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Jump(7)));
    let graph = GraphModule {
        debug: None,
        entry: Some(1),
        functions: vec![invalid, returning_function()],
        memory_pages: 1,
    };
    let error = plan_rooted_graph(&graph, 1).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidControlFlow);
    assert_eq!(error.function(), Some(0));
}

#[test]
fn places_one_bytecode_guest_across_every_required_runtime_lane() {
    let graph = lower_module(&mixed_guest()).unwrap();
    let plan = GuestPlacementPlanner
        .plan(
            &graph,
            hints(),
            &model(),
            Workload::queries(1),
            &environment(DeviceClass::Cpu),
        )
        .unwrap();

    assert_eq!(plan.entry(), 0);
    assert_eq!(plan.functions().len(), 1);
    assert_eq!(plan.assignments().len(), 4);
    for lane in [
        ExecutionLane::EbpfUser,
        ExecutionLane::EbpfKernel,
        ExecutionLane::VerilogEmulator,
        ExecutionLane::Wasm,
    ] {
        assert!(
            plan.uses(lane),
            "missing {lane:?}: {:?}",
            plan.assignments()
        );
    }
}

#[test]
fn static_availability_reason_has_one_environment_first_truth_table() {
    let graph = lower_module(&mixed_guest()).unwrap();
    let plan = GuestPlacementPlanner
        .plan(
            &graph,
            hints(),
            &model(),
            Workload::queries(1),
            &environment(DeviceClass::Cpu),
        )
        .unwrap();
    let mut candidate =
        plan.functions()[0].graph().regions()[0].candidates()[0].clone();
    candidate.reference_only = false;
    candidate.environment_available = false;
    candidate.region_telemetry_available = false;
    assert_eq!(
        CandidateAvailabilityReason::static_unavailable(&candidate),
        Some(CandidateAvailabilityReason::EnvironmentUnavailable),
    );
    candidate.environment_available = true;
    assert_eq!(
        CandidateAvailabilityReason::static_unavailable(&candidate),
        Some(CandidateAvailabilityReason::MissingTelemetry),
    );
    candidate.region_telemetry_available = true;
    assert_eq!(
        CandidateAvailabilityReason::static_unavailable(&candidate),
        None,
    );
}

#[test]
fn classifies_a_dra_fpga_as_a_verilog_device() {
    let graph = lower_module(&mixed_guest()).unwrap();
    let plan = GuestPlacementPlanner
        .plan(
            &graph,
            hints(),
            &model(),
            Workload::queries(1),
            &environment(DeviceClass::Fpga),
        )
        .unwrap();
    assert!(plan.uses(ExecutionLane::VerilogDevice));
    assert!(!plan.uses(ExecutionLane::VerilogEmulator));
}

#[test]
fn protocol_neutral_telemetry_selects_the_fastest_resource() {
    let verilog = Target::Verilog(String::from(FPGA));
    let mut devices = DeviceInventory::default();
    devices.insert(DeviceResource::new(
        "device0",
        DeviceClass::Fpga,
        vec![verilog.clone()],
    ));
    devices.insert(
        DeviceResource::internal_verilog_emulator(verilog.clone()).unwrap(),
    );
    let mut telemetry = TelemetrySnapshot::default();
    for (sequence, device, value) in
        [(1, "device0", 9), (2, INTERNAL_VERILOG_EMULATOR_DEVICE, 3)]
    {
        telemetry.push(TelemetrySample {
            sequence,
            origin: MetricOrigin::KernelProbe,
            kind: MetricKind::ExecutionNsPerQuery,
            target: verilog.clone(),
            device: Some(String::from(device)),
            value,
        });
    }
    let graph = lower_module(&mixed_guest()).unwrap();
    let plan = GuestPlacementPlanner
        .plan(
            &graph,
            hints(),
            &model(),
            Workload::queries(1),
            &PlacementEnvironment {
                devices,
                telemetry,
                host_identity: None,
                host_available: true,
                kernel_runtime_fingerprint: None,
            },
        )
        .unwrap();
    let assignment = plan
        .assignments()
        .iter()
        .find(|assignment| assignment.lane == ExecutionLane::VerilogEmulator)
        .unwrap();
    assert_eq!(
        assignment.placement.device.as_deref(),
        Some(INTERNAL_VERILOG_EMULATOR_DEVICE),
    );
}
#[test]
fn closed_call_specialization_reaches_the_actual_ebpf_planner() {
    let mut module = BytecodeModule::new(1);
    module.push_function(explicit_function(
        "callee",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 7),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    let entry = module.push_function(explicit_function(
        "caller",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::call(ValueType::U32, 0, 0, 0, 0),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    module.set_entry(entry);
    let source = lower_module(&module).unwrap();
    let specialized = crate::specialize_closed_calls(&source).unwrap();
    assert!(matches!(
        source.functions[1].blocks[0].instructions.as_slice(),
        [crate::graph::Instruction::Call { .. }]
    ));
    assert!(
        specialized.functions[1]
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .all(|instruction| !matches!(
                instruction,
                crate::graph::Instruction::Call { .. }
            ))
    );

    let mut model = CostModel::new(target_cost(Target::Wasm, 10)).unwrap();
    model.insert(target_cost(Target::Ebpf, 1));
    let plan = GuestPlacementPlanner
        .plan(
            &specialized,
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap();
    let caller = plan
        .functions()
        .iter()
        .find(|function| function.function() == 1)
        .unwrap();
    assert!(caller.graph().regions().iter().any(|region| {
        region.placement().target == Target::Ebpf
            && region.report().proves(crate::Capability::Ebpf)
    }));
}

#[test]
fn kernel_and_user_ebpf_are_independent_candidates() {
    let report = crate::FunctionAnalyzer
        .analyze(&two_region_guest().functions[0], AnalysisHints::default())
        .unwrap();
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 20));
    model.insert_lane(LaneTargetCost::new(
        ExecutionLane::EbpfKernel,
        target_cost(Target::Ebpf, 30),
        3,
        "kernel-verifier",
    ));
    model.insert_lane(LaneTargetCost::new(
        ExecutionLane::EbpfUser,
        target_cost(Target::Ebpf, 10),
        7,
        "internal-user-machine",
    ));
    let candidates = crate::PlacementPlanner
        .candidates_with_environment_and_cost(
            &report,
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
        )
        .unwrap();
    assert!(candidates.iter().any(|candidate| {
        candidate.lane == ExecutionLane::EbpfKernel
            && candidate.activation.runtime_generation == 3
    }));
    assert!(candidates.iter().any(|candidate| {
        candidate.lane == ExecutionLane::EbpfUser
            && candidate.activation.runtime_generation == 7
    }));
}
