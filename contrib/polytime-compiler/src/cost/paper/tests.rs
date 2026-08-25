use crate::target::Target;

use super::super::*;
use crate::cost::test_support::target_cost;

#[test]
fn reproduces_paper_crossover_without_rounding() {
    let model = PaperCrossover {
        sync_setup_ns: 81_570_000_000,
        sync_latency_ns: 6_148_000_000,
        offload_elapsed_ns: 18_935_000_000,
    };
    let threshold = model.threshold().unwrap();
    assert_eq!(threshold.numerator(), 81_570_000_000);
    assert_eq!(threshold.denominator(), 12_787_000_000);
    assert_eq!(model.compare(6), PaperDecision::Offload);
    assert_eq!(model.compare(7), PaperDecision::Synchronous);
    let six = PaperIndis2026::evidence(model, Workload::queries(6)).unwrap();
    let seven = PaperIndis2026::evidence(model, Workload::queries(7)).unwrap();
    assert_eq!(six.sync_total_ns, 118_458_000_000);
    assert_eq!(six.offload_total_ns, 113_610_000_000);
    assert_eq!(seven.sync_total_ns, 124_606_000_000);
    assert_eq!(seven.offload_total_ns, 132_545_000_000);
    assert_eq!(six.equation_name, "paper-indis-2026");
    assert_eq!(six.equation_version, PaperIndis2026::VERSION);
}

#[test]
fn paper_default_is_exact_sync_vs_offload_not_generic_additive() {
    let workload = Workload::queries(7);
    let sync = TargetCost {
        target: Target::Wasm,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 81_570_000_000,
            ns_per_query: 6_148_000_000,
        },
    };
    let offload = TargetCost {
        target: Target::Ebpf,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: 18_935_000_000,
        },
    };
    assert_eq!(sync.evaluate(workload).unwrap().total_ns, 124_606_000_000,);
    assert_eq!(
        offload.evaluate(workload).unwrap().total_ns,
        132_545_000_000,
    );
}

#[test]
fn configured_paper_reference_rejects_fixed_offload_setup() {
    let mut sync = target_cost(Target::Wasm, 20);
    sync.execute.setup_ns = 10;
    let mut model = CostModel::new(sync.clone()).unwrap();
    model.insert_lane(
        LaneTargetCost::new(crate::ExecutionLane::Wasm, sync, 1, "paper-sync")
            .with_activation_execution()
            .as_reference_only(),
    );
    let mut offload = target_cost(Target::Ebpf, 7);
    offload.execute.setup_ns = 1;
    model.insert(offload.clone());
    model.insert_lane(
        LaneTargetCost::new(
            crate::ExecutionLane::EbpfUser,
            offload,
            1,
            "paper-offload",
        )
        .with_activation_execution()
        .as_reference_only(),
    );

    assert!(
        model
            .configured_base_paper_reference(Workload::queries(3))
            .unwrap()
            .is_none()
    );
}
