use super::super::*;
use crate::{
    ExecutionLane,
    cost::test_support::{empty_report, target_cost},
    environment::PlacementEnvironment,
    target::Target,
};

#[test]
fn zero_visit_region_defers_nonshared_setup() {
    let additive = AdditiveCost {
        activation_setup_ns: 11,
        activation_variable_ns_per_query: 13,
        region_setup_ns: 17,
        variable_ns_per_visit: 19,
    };

    assert_eq!(additive.region_total(0).unwrap(), 0);
    assert_eq!(additive.region_total(2).unwrap(), 55);
}

#[test]
fn retained_candidate_cost_recomputes_from_its_additive_decomposition() {
    let workload = Workload {
        queries: 3,
        input_bytes_per_query: 100,
        output_bytes_per_query: 20,
    };
    let remote = TargetCost {
        target: Target::Ebpf,
        transfer: TransferCost::remote(11, Some(1_000_000_000), 13),
        execute: ExecutionCost {
            setup_ns: 17,
            ns_per_query: 19,
        },
    };
    let mut model = CostModel::new(target_cost(Target::Wasm, 1_000)).unwrap();
    model.insert(remote.clone());
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::EbpfKernel,
            remote,
            7,
            "audited-remote-kernel",
        )
        .with_activation_execution()
        .with_guest_path_boundary()
        .with_region_setup(23),
    );
    let candidate = PlacementPlanner
        .candidates_with_environment_and_cost(
            &empty_report(),
            &model,
            workload,
            &PlacementEnvironment::local(),
            &PaperIndis2026,
        )
        .unwrap()
        .into_iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::EbpfKernel
                && candidate.activation.runtime_generation == 7
        })
        .unwrap();
    let additive = candidate.additive.unwrap();
    let recomputed = additive
        .activation_variable_ns_per_query
        .checked_mul(u128::from(workload.queries))
        .and_then(|variable| additive.activation_setup_ns.checked_add(variable))
        .and_then(|total| total.checked_add(additive.region_setup_ns))
        .and_then(|total| {
            additive
                .variable_ns_per_visit
                .checked_mul(u128::from(workload.queries))
                .and_then(|variable| total.checked_add(variable))
        })
        .unwrap();

    assert_eq!(
        recomputed,
        candidate.cost.total_ns + additive.region_setup_ns,
    );
}

#[test]
fn selects_and_replaces_cost_equations() {
    assert_eq!(BuiltinCost::default().name(), PaperIndis2026::NAME);
    assert_eq!(
        BuiltinCost::from_name(PaperIndis2026::NAME),
        Some(BuiltinCost::PaperIndis2026)
    );
    assert_eq!(
        BuiltinCost::from_name(SteadyState::NAME),
        Some(BuiltinCost::SteadyState)
    );
    assert_eq!(BuiltinCost::from_name("unknown"), None);

    let report = empty_report();
    let mut costs = CostModel::new(target_cost(Target::Wasm, 20)).unwrap();
    let mut ebpf = target_cost(Target::Ebpf, 5);
    ebpf.execute.setup_ns = 100;
    costs.insert(ebpf);
    let workload = Workload::queries(1);

    let default = PlacementPlanner.plan(&report, &costs, workload).unwrap();
    let warmed = PlacementPlanner
        .plan_with_cost(&report, &costs, workload, &SteadyState)
        .unwrap();
    assert_eq!(default.target, Target::Wasm);
    assert_eq!(warmed.target, Target::Ebpf);
}
