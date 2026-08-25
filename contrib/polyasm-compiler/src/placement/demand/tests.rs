use alloc::vec::Vec;

use crate::{
    cost::PaperIndis2026,
    environment::{
        DeviceInventory, MetricKind, MetricOrigin, TelemetrySample,
        TelemetrySnapshot,
    },
    target::Target,
};

use super::super::*;
use super::*;
use crate::placement::test_support::{rooted_call_guest, target_cost};

#[test]
fn roots_charge_two_calls_and_leave_unused_variable_demand_zero() {
    let graph = rooted_call_guest();
    let model = CostModel::new(target_cost(Target::Wasm, 10)).unwrap();
    let plan = GuestPlacementPlanner
        .plan_with_cost_and_roots(
            &graph,
            AnalysisHints::default(),
            &model,
            Workload::queries(3),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
            &[DemandRoot::entry(2)],
        )
        .unwrap();

    assert_eq!(plan.demand_roots(), &[DemandRoot::entry(2)]);
    assert!(
        plan.functions()[0]
            .graph()
            .regions()
            .iter()
            .all(|region| region.visits() == 6)
    );
    assert!(
        plan.functions()[1]
            .graph()
            .regions()
            .iter()
            .all(|region| region.visits() == 0)
    );
    assert!(
        plan.functions()[2]
            .graph()
            .regions()
            .iter()
            .all(|region| region.visits() == 3)
    );

    let mut telemetry = TelemetrySnapshot::default();
    telemetry.push(TelemetrySample {
        sequence: 1,
        origin: MetricOrigin::Runtime,
        kind: MetricKind::RuntimeHint(77),
        target: Target::Wasm,
        device: None,
        value: u64::MAX,
    });
    let profiled = GuestPlacementPlanner
        .plan_with_cost_and_roots(
            &graph,
            AnalysisHints::default(),
            &model,
            Workload::queries(3),
            &PlacementEnvironment {
                devices: DeviceInventory::default(),
                telemetry,
                host_identity: None,
                host_available: true,
                kernel_runtime_fingerprint: None,
            },
            &PaperIndis2026,
            &[DemandRoot::entry(2)],
        )
        .unwrap();
    assert_eq!(
        plan.evidence().objective_ns,
        profiled.evidence().objective_ns,
    );
    assert_eq!(plan.demand_roots(), profiled.demand_roots());
    assert_eq!(plan.evidence().demand, profiled.evidence().demand);
    assert_ne!(
        (
            plan.assignments(),
            plan.evidence().activation_setup_ns,
            plan.evidence().activation_variable_ns,
            plan.evidence().region_cost_ns,
        ),
        (
            profiled.assignments(),
            profiled.evidence().activation_setup_ns,
            profiled.evidence().activation_variable_ns,
            profiled.evidence().region_cost_ns,
        ),
    );
}

#[test]
fn entry_once_provenance_cannot_be_attached_to_an_arbitrary_function() {
    let graph = rooted_call_guest();
    let error = GuestPlacementPlanner
        .plan_with_cost_and_roots(
            &graph,
            AnalysisHints::default(),
            &CostModel::new(target_cost(Target::Wasm, 1)).unwrap(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
            &[DemandRoot::entry(0)],
        )
        .unwrap_err();

    assert_eq!(error.kind(), ErrorKind::UnmodeledGlobalConstraint);
}

#[test]
fn measured_roots_must_match_entry_and_transitive_call_counters() {
    let graph = rooted_call_guest();
    let model = CostModel::new(target_cost(Target::Wasm, 1)).unwrap();
    let plan = GuestPlacementPlanner
        .plan_with_cost_and_roots(
            &graph,
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
            &[DemandRoot::entry(2)],
        )
        .unwrap();
    let graphs = plan
        .functions()
        .iter()
        .map(|function| function.graph().clone())
        .collect::<Vec<_>>();
    let mut counters = plan
        .assignments()
        .iter()
        .map(|assignment| MeasuredRegionCounter {
            block: assignment.block,
            function: assignment.function,
            visits: u64::try_from(assignment.visits).unwrap(),
        })
        .collect::<Vec<_>>();
    let roots = [DemandRoot::measured(2, 1)];

    validate_measured_root_counters(&graph, &graphs, &counters, &roots)
        .unwrap();
    counters
        .iter_mut()
        .find(|counter| counter.function == 0)
        .unwrap()
        .visits -= 1;
    assert_eq!(
        validate_measured_root_counters(&graph, &graphs, &counters, &roots,)
            .unwrap_err()
            .kind(),
        ErrorKind::UnmodeledGlobalConstraint,
    );
}
