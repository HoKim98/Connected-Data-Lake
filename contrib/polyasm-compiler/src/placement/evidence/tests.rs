use alloc::string::String;

use crate::{
    cost::{CostBreakdown, LaneTargetCost, SharedActivationCost},
    environment::{
        ActivationTelemetrySample, DeviceInventory, MetricKind, MetricOrigin,
        RegionTelemetryIdentity, RegionTelemetrySample, TelemetrySample,
        TelemetrySnapshot,
    },
    lower_module,
    target::Target,
};

use super::super::test_support::*;
use super::super::*;
use super::*;

#[test]
fn paper_whole_path_is_invariant_to_adjacent_region_splitting() {
    let model = whole_path_paper_model();
    for queries in [6, 7] {
        let workload = Workload::queries(queries);
        let one = GuestPlacementPlanner
            .plan(
                &one_region_guest(),
                AnalysisHints::default(),
                &model,
                workload,
                &PlacementEnvironment::local(),
            )
            .unwrap();
        let two = GuestPlacementPlanner
            .plan(
                &two_region_guest(),
                AnalysisHints::default(),
                &model,
                workload,
                &PlacementEnvironment::local(),
            )
            .unwrap();
        assert_eq!(one.evidence().objective_ns, two.evidence().objective_ns);
        assert_eq!(
            one.assignments()[0].placement.target,
            two.assignments()[0].placement.target,
        );
        let paper = two.evidence().paper.unwrap();
        assert_eq!(paper.sync_setup_ns, 81_570_000_000);
        assert_eq!(paper.sync_latency_ns, 6_148_000_000);
        assert_eq!(paper.offload_elapsed_ns, 18_935_000_000);
        assert_eq!(one.evidence().paper, two.evidence().paper);
        assert_eq!(
            paper.sync_total_ns,
            81_570_000_000 + u128::from(queries) * 6_148_000_000,
        );
        assert_eq!(
            paper.offload_total_ns,
            u128::from(queries) * 18_935_000_000,
        );
    }
}

#[test]
fn published_evidence_binds_exact_assignment_visits() {
    let plan = GuestPlacementPlanner
        .plan(
            &two_region_guest(),
            AnalysisHints::default(),
            &whole_path_paper_model(),
            Workload::queries(7),
            &PlacementEnvironment::local(),
        )
        .unwrap();
    assert!(plan.evidence().matches_assignments(plan.assignments()));

    let mut forged = plan.assignments().to_vec();
    forged[0].visits = forged[0].visits.checked_add(1).unwrap();
    assert!(!plan.evidence().matches_assignments(&forged));

    let mut wrong_entry = plan.evidence().clone();
    wrong_entry.entry = wrong_entry.entry.checked_add(1).unwrap();
    assert!(!wrong_entry.matches_assignments(plan.assignments()));
}

#[test]
fn exact_plan_fingerprint_binds_artifact_and_host_measurements() {
    let workload = Workload::queries(1);
    let artifact = ModuleDigest::from_words([1, 2, 3, 4]);
    let host = ModuleDigest::from_words([5, 6, 7, 8]);
    let activation = ActivationIdentity {
        device: None,
        lane: ExecutionLane::Wasm,
        runtime_fingerprint: None,
        runtime_generation: 2,
        target: Target::Wasm,
        transport: String::from("exact-wasm-region"),
    };
    let region = RegionTelemetryIdentity {
        activation: activation.clone(),
        artifact,
        block: 0,
        function: 0,
        host,
        workload,
    };
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 100),
            1,
            "portable-reference",
        )
        .as_reference_only(),
    );
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 0),
            2,
            "exact-wasm-region",
        )
        .requiring_region_telemetry(),
    );
    let mut environment = PlacementEnvironment::local();
    environment.host_identity = Some(host);
    environment
        .telemetry
        .push_activation(ActivationTelemetrySample {
            activation,
            host: Some(host),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::External,
            sequence: 1,
            value: 1,
        });
    for (sequence, kind) in [
        (2, MetricKind::RegionPreparationNs),
        (3, MetricKind::RegionExecutionNsPerVisit),
    ] {
        environment.telemetry.push_region(RegionTelemetrySample {
            region: region.clone(),
            kind,
            origin: MetricOrigin::External,
            sequence,
            value: 1,
        });
    }
    let plan = GuestPlacementPlanner
        .plan_with_cost_for_artifact(
            &one_region_guest(),
            AnalysisHints::default(),
            &model,
            workload,
            &environment,
            &PaperIndis2026,
            artifact,
        )
        .unwrap();
    assert!(plan.evidence().matches_assignments(plan.assignments()));
    assert_eq!(
        plan.assignments()[0].placement.region_telemetry.as_ref(),
        Some(&region),
    );

    let mut wrong_artifact = plan.assignments().to_vec();
    wrong_artifact[0]
        .placement
        .region_telemetry
        .as_mut()
        .unwrap()
        .artifact = ModuleDigest::from_words([0, 2, 3, 4]);
    assert!(!plan.evidence().matches_assignments(&wrong_artifact));

    let mut wrong_host = plan.assignments().to_vec();
    wrong_host[0]
        .placement
        .region_telemetry
        .as_mut()
        .unwrap()
        .host = ModuleDigest::from_words([4, 6, 7, 8]);
    assert!(!plan.evidence().matches_assignments(&wrong_host));
}

#[test]
fn paper_evidence_rejects_a_partially_comparable_guest_path() {
    let graph = lower_module(&mixed_guest()).unwrap();
    let plan = GuestPlacementPlanner
        .plan(
            &graph,
            AnalysisHints::default(),
            &whole_path_paper_model(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap();

    assert!(plan.evidence().paper.is_none());
}

#[test]
fn zero_demand_candidate_variable_terms_remain_in_plan_identity() {
    let assignment = |variable_ns_per_visit| RegionAssignment {
        block: 0,
        function: 0,
        lane: ExecutionLane::Wasm,
        placement: Placement {
            activation_execution: false,
            additive: Some(crate::cost::AdditiveCost {
                activation_setup_ns: 7,
                activation_variable_ns_per_query: 11,
                region_setup_ns: 13,
                variable_ns_per_visit,
            }),
            abi_bytes_per_visit: 0,
            activation: ActivationIdentity {
                device: None,
                lane: ExecutionLane::Wasm,
                runtime_fingerprint: None,
                runtime_generation: 1,
                target: Target::Wasm,
                transport: String::from("local-fixed-memory"),
            },
            cost: CostBreakdown {
                transfer_ns: 0,
                execute_ns: variable_ns_per_visit,
                total_ns: variable_ns_per_visit,
            },
            device: None,
            guest_path_boundary: false,
            lane: ExecutionLane::Wasm,
            region_telemetry: None,
            regional_execution_accounting:
                crate::RegionalExecutionAccounting::Configured,
            target: Target::Wasm,
            used_wasm_fallback: true,
        },
        visits: 0,
    };
    let fingerprint = |assignment| {
        plan_fingerprint(
            0,
            &[assignment],
            CostEquation {
                name: SharedActivationCost::NAME,
                version: SharedActivationCost::VERSION,
            },
            Workload::queries(1),
            20,
            7,
            0,
            13,
            DemandEvidence::CONSERVATIVE,
        )
    };

    assert_ne!(fingerprint(assignment(1)), fingerprint(assignment(2)));
}

#[test]
fn paper_evidence_uses_resolved_lane_candidate_terms() {
    let mut wasm = target_cost(Target::Wasm, 20);
    wasm.execute.setup_ns = 10;
    let mut model = CostModel::new(wasm.clone()).unwrap();
    model.insert_lane(
        LaneTargetCost::new(ExecutionLane::Wasm, wasm, 1, "resolved-sync-path")
            .with_activation_execution(),
    );
    let ebpf = target_cost(Target::Ebpf, 100);
    model.insert(ebpf.clone());
    for lane in [ExecutionLane::EbpfKernel, ExecutionLane::EbpfUser] {
        model.insert_lane(
            LaneTargetCost::new(lane, ebpf.clone(), 1, "resolved-offload")
                .with_activation_execution(),
        );
    }
    let mut telemetry = TelemetrySnapshot::default();
    telemetry.push(TelemetrySample {
        sequence: 1,
        origin: MetricOrigin::Runtime,
        kind: MetricKind::ExecutionNsPerQuery,
        target: Target::Ebpf,
        device: None,
        value: 7,
    });
    let plan = GuestPlacementPlanner
        .plan(
            &two_region_guest(),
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
        )
        .unwrap();
    let paper = plan.evidence().paper.unwrap();
    assert_eq!(paper.sync_setup_ns, 10);
    assert_eq!(paper.sync_latency_ns, 20);
    assert_eq!(paper.offload_elapsed_ns, 7);
    assert_eq!(paper.sync_total_ns, 70);
    assert_eq!(paper.offload_total_ns, 21);
}

#[test]
fn fingerprint_includes_full_target_identity() {
    let assignment = |target: Target| {
        let activation = ActivationIdentity {
            device: Some(String::from("same-device")),
            lane: ExecutionLane::OtherDevice,
            runtime_fingerprint: Some(ModuleDigest::from_bytes(
                b"same-device-runtime",
            )),
            runtime_generation: 7,
            target: target.clone(),
            transport: String::from("same-transport"),
        };
        RegionAssignment {
            block: 0,
            function: 0,
            lane: ExecutionLane::OtherDevice,
            placement: Placement {
                activation_execution: false,
                additive: Some(crate::cost::AdditiveCost {
                    activation_setup_ns: 0,
                    activation_variable_ns_per_query: 0,
                    region_setup_ns: 0,
                    variable_ns_per_visit: 1,
                }),
                abi_bytes_per_visit: 0,
                activation,
                target,
                cost: CostBreakdown {
                    transfer_ns: 0,
                    execute_ns: 1,
                    total_ns: 1,
                },
                device: Some(String::from("same-device")),
                guest_path_boundary: false,
                lane: ExecutionLane::OtherDevice,
                region_telemetry: None,
                regional_execution_accounting:
                    crate::RegionalExecutionAccounting::Configured,
                used_wasm_fallback: false,
            },
            visits: 1,
        }
    };
    let equation = CostEquation {
        name: SharedActivationCost::NAME,
        version: SharedActivationCost::VERSION,
    };
    let fingerprint = |assignment| {
        plan_fingerprint(
            0,
            &[assignment],
            equation,
            Workload::queries(1),
            1,
            0,
            0,
            1,
            DemandEvidence::CONSERVATIVE,
        )
    };
    let cuda = fingerprint(assignment(Target::Cuda));
    let cxl = fingerprint(assignment(Target::Cxl));
    let board_a =
        fingerprint(assignment(Target::Verilog(String::from("board-a"))));
    let board_b =
        fingerprint(assignment(Target::Verilog(String::from("board-b"))));
    let aarch64 =
        fingerprint(assignment(Target::Native(NativeArchitecture::Aarch64)));
    let x86_64 =
        fingerprint(assignment(Target::Native(NativeArchitecture::X86_64)));
    let mut abi_assignment = assignment(Target::Cuda);
    abi_assignment.placement.abi_bytes_per_visit = 64;
    let abi = fingerprint(abi_assignment);
    let mut runtime_generation = assignment(Target::Cuda);
    runtime_generation.placement.activation.runtime_fingerprint =
        Some(ModuleDigest::from_bytes(b"different-device-runtime"));
    let runtime_generation = fingerprint(runtime_generation);
    let mut candidate_decomposition = assignment(Target::Cuda);
    candidate_decomposition
        .placement
        .additive
        .as_mut()
        .unwrap()
        .region_setup_ns = 1;
    let candidate_decomposition = fingerprint(candidate_decomposition);
    let different_decomposition = plan_fingerprint(
        0,
        &[assignment(Target::Cuda)],
        equation,
        Workload::queries(1),
        1,
        1,
        0,
        0,
        DemandEvidence::CONSERVATIVE,
    );
    assert_ne!(cuda, cxl);
    assert_ne!(board_a, board_b);
    assert_ne!(aarch64, x86_64);
    assert_ne!(cuda, abi);
    assert_ne!(cuda, runtime_generation);
    assert_ne!(cuda, candidate_decomposition);
    assert_ne!(cuda, different_decomposition);
}
#[test]
fn fingerprint_commits_the_complete_measured_counter_multiset() {
    let assignment = RegionAssignment {
        block: 0,
        function: 0,
        lane: ExecutionLane::Wasm,
        placement: Placement {
            activation_execution: false,
            additive: Some(crate::cost::AdditiveCost {
                activation_setup_ns: 0,
                activation_variable_ns_per_query: 0,
                region_setup_ns: 0,
                variable_ns_per_visit: 1,
            }),
            abi_bytes_per_visit: 0,
            activation: ActivationIdentity {
                device: None,
                lane: ExecutionLane::Wasm,
                runtime_fingerprint: None,
                runtime_generation: 1,
                target: Target::Wasm,
                transport: String::from("local-fixed-memory"),
            },
            cost: CostBreakdown {
                transfer_ns: 0,
                execute_ns: 1,
                total_ns: 1,
            },
            device: None,
            guest_path_boundary: false,
            lane: ExecutionLane::Wasm,
            region_telemetry: None,
            regional_execution_accounting:
                crate::RegionalExecutionAccounting::Configured,
            target: Target::Wasm,
            used_wasm_fallback: false,
        },
        visits: 1,
    };
    let measured = |counter_multiset_digest| DemandEvidence::Measured {
        counter_multiset_digest,
        geometry_digest: ModuleDigest::from_bytes(b"same-geometry"),
        module_digest: ModuleDigest::from_bytes(b"same-module"),
        root_multiset_digest: ModuleDigest::from_bytes(b"same-roots"),
        source_plan_epoch: 7,
    };
    let fingerprint = |demand| {
        plan_fingerprint(
            0,
            core::slice::from_ref(&assignment),
            CostEquation {
                name: SharedActivationCost::NAME,
                version: SharedActivationCost::VERSION,
            },
            Workload::queries(1),
            1,
            0,
            0,
            1,
            demand,
        )
    };

    assert_ne!(
        fingerprint(measured(ModuleDigest::from_bytes(b"counter-set-a"))),
        fingerprint(measured(ModuleDigest::from_bytes(b"counter-set-b"))),
    );
}
