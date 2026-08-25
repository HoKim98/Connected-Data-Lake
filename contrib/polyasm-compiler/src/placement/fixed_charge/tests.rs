use alloc::{string::String, vec, vec::Vec};

use polyasm::{Instruction, Module as BytecodeModule, ValueType};

use crate::{
    cost::{LaneTargetCost, PaperIndis2026, TransferCost},
    environment::{
        DeviceClass, DeviceInventory, DeviceResource,
        INTERNAL_VERILOG_EMULATOR_DEVICE, TelemetrySnapshot,
    },
    lower::{explicit_function, lower_module},
    partition::Region,
    target::Target,
};

use super::super::*;
use super::*;
use crate::placement::test_support::{
    FPGA, Opaque, hints, one_region_guest, rooted_call_guest, target_cost,
    two_region_guest,
};

fn single_wasm_region_plan() -> GraphPlan {
    GraphPartitioner
        .plan_with_cost(
            &one_region_guest().functions[0],
            AnalysisHints::default(),
            &CostModel::new(target_cost(Target::Wasm, 1)).unwrap(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
        )
        .unwrap()
}

#[test]
fn indexed_availability_scales_to_production_hello_region_count() {
    const PRODUCTION_HELLO_REGIONS: usize = 13_121;

    let graphs = vec![single_wasm_region_plan(); PRODUCTION_HELLO_REGIONS];
    let availability = graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().map(move |candidate| {
                    CandidateAvailability {
                        activation: candidate.activation.clone(),
                        available: true,
                        block: region.block(),
                        function: function as u32,
                        reason: CandidateAvailabilityReason::InternalWasm,
                    }
                })
            })
        })
        .collect::<Vec<_>>();
    let availability = validate_availability(&graphs, &availability).unwrap();
    let functions = graphs.iter().collect::<Vec<_>>();
    let solution = exact_fixed_charge_indexed(
        &functions,
        &availability,
        Workload::queries(1),
    )
    .unwrap();

    assert_eq!(solution.choices.len(), PRODUCTION_HELLO_REGIONS);
}

#[test]
fn exact_solver_rejects_region_count_above_bounded_envelope() {
    let graph = single_wasm_region_plan();
    let functions = vec![&graph; MAX_REGIONS + 1];
    let error = exact_fixed_charge(&functions, &[], Workload::queries(1))
        .err()
        .unwrap();

    assert_eq!(error.kind(), ErrorKind::GlobalPlacementLimit);
}

#[test]
fn unavailable_candidates_do_not_consume_the_exact_search_limit() {
    let target = Target::Verilog(String::from(FPGA));
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(target.clone(), 1));
    let mut devices = DeviceInventory::default();
    devices.insert(DeviceResource::new(
        "emulator",
        DeviceClass::Cpu,
        vec![target.clone()],
    ));
    for index in 0..17 {
        let mut device = DeviceResource::new(
            ::alloc::format!("unavailable-{index:02}"),
            DeviceClass::Fpga,
            vec![target.clone()],
        );
        device.available = false;
        devices.insert(device);
    }

    let plan = GuestPlacementPlanner
        .plan(
            &one_region_guest(),
            hints(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment {
                devices,
                telemetry: TelemetrySnapshot::default(),
                host_identity: None,
                host_available: true,
                kernel_runtime_fingerprint: None,
            },
        )
        .unwrap();

    assert!(
        plan.functions()[0].graph().regions()[0].candidates().len()
            > MAX_CANDIDATES_PER_REGION
    );
    assert_eq!(plan.evidence().states_examined, 4);
    assert!(plan.evidence().optimal);
}

#[test]
fn nonpaper_offload_setup_remains_a_fixed_activation_charge() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 1_000)).unwrap();
    let mut ebpf = target_cost(Target::Ebpf, 1);
    ebpf.execute.setup_ns = 10;
    model.insert(ebpf);
    let plan = GuestPlacementPlanner
        .plan(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(3),
            &PlacementEnvironment::local(),
        )
        .unwrap();

    assert_eq!(plan.evidence().activation_setup_ns, 10);
    assert_eq!(plan.evidence().activation_variable_ns, 0);
    assert_eq!(plan.evidence().region_cost_ns, 6);
    assert_eq!(plan.evidence().objective_ns, 16);
    assert!(plan.evidence().paper.is_none());
}

#[test]
fn zero_demand_regions_defer_readiness_setup_but_keep_plan_identity() {
    let graph = rooted_call_guest();
    let plan = |region_setup_ns| {
        let mut wasm = target_cost(Target::Wasm, 1);
        wasm.execute.setup_ns = 90;
        let mut model = CostModel::new(wasm.clone()).unwrap();
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::Wasm,
                wasm,
                4,
                "internal-wasm-generation-4",
            )
            .with_region_setup(region_setup_ns),
        );
        GuestPlacementPlanner
            .plan_with_cost_and_roots(
                &graph,
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                &PaperIndis2026,
                &[DemandRoot::entry(2)],
            )
            .unwrap()
    };
    let seven = plan(7);
    let eight = plan(8);
    let regions = seven.assignments().len() as u128;
    let reached = seven
        .assignments()
        .iter()
        .filter(|assignment| assignment.visits != 0)
        .count() as u128;
    let visits = seven
        .assignments()
        .iter()
        .map(|assignment| assignment.visits)
        .sum::<u128>();

    assert_eq!(seven.evidence().activation_cost_ns, 90);
    assert!(reached < regions);
    assert_eq!(seven.evidence().region_cost_ns, visits + 7 * reached);
    assert_eq!(
        eight.evidence().objective_ns - seven.evidence().objective_ns,
        reached,
    );
}

#[test]
fn zero_demand_activation_defers_setup_and_query_variable() {
    let mut module = BytecodeModule::new(1);
    module.push_function(explicit_function(
        "unused_float",
        vec![],
        Some(ValueType::F32),
        vec![ValueType::F32],
        vec![
            Instruction::constant(ValueType::F32, 0, 0x3f80_0000),
            Instruction::return_(ValueType::F32, 0),
        ],
    ));
    let entry = module.push_function(explicit_function(
        "entry",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 42),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    module.set_entry(entry);
    let graph = lower_module(&module).unwrap();
    let mut wasm = target_cost(Target::Wasm, 50);
    wasm.execute.setup_ns = 90;
    let mut model = CostModel::new(wasm.clone()).unwrap();
    model.insert_lane(
        LaneTargetCost::new(ExecutionLane::Wasm, wasm, 1, "zero-demand-wasm")
            .with_activation_execution(),
    );
    let ebpf = target_cost(Target::Ebpf, 1);
    model.insert(ebpf.clone());
    for lane in [ExecutionLane::EbpfKernel, ExecutionLane::EbpfUser] {
        model.insert_lane(
            LaneTargetCost::new(lane, ebpf.clone(), 1, "reached-ebpf")
                .with_activation_execution(),
        );
    }
    let plan = GuestPlacementPlanner
        .plan_with_cost_and_roots(
            &graph,
            AnalysisHints::default(),
            &model,
            Workload::queries(3),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
            &[DemandRoot::entry(entry)],
        )
        .unwrap();

    assert!(plan.functions()[0].graph().regions()[0].visits() == 0);
    assert_eq!(plan.evidence().activation_setup_ns, 0);
    assert_eq!(plan.evidence().activation_variable_ns, 3);
    assert_eq!(plan.evidence().region_cost_ns, 0);
}

#[test]
fn guest_path_payload_is_charged_once_per_activation_not_per_region() {
    let graph = two_region_guest();
    let workload = Workload {
        queries: 3,
        input_bytes_per_query: 1_000,
        output_bytes_per_query: 0,
    };
    let mut model =
        CostModel::new(target_cost(Target::Wasm, 2_000_000_000)).unwrap();
    model.insert(target_cost(Target::Ebpf, 1));
    model.insert_lane(LaneTargetCost::new(
        ExecutionLane::EbpfUser,
        target_cost(Target::Ebpf, 1),
        1,
        "local-user",
    ));
    let mut remote = target_cost(Target::Ebpf, 1);
    remote.transfer = TransferCost::remote(0, Some(1_000), 0);
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::EbpfKernel,
            remote,
            2,
            "remote-kernel",
        )
        .with_guest_path_boundary(),
    );
    let plan = GuestPlacementPlanner
        .plan(
            &graph,
            AnalysisHints::default(),
            &model,
            workload,
            &PlacementEnvironment::local(),
        )
        .unwrap();
    assert!(plan.evidence().paper.is_none());
    let kernel = plan.functions()[0].graph().regions()[0]
        .candidates()
        .iter()
        .find(|candidate| candidate.lane == ExecutionLane::EbpfKernel)
        .unwrap();
    assert_eq!(kernel.cost.transfer_ns, 3_000_000_000);
    assert_eq!(kernel.cost.execute_ns, 3);
    assert_eq!(kernel.cost.total_ns, 3_000_000_003);
    assert_eq!(kernel.additive.unwrap().variable_ns_per_visit, 1,);
    assert_eq!(
        kernel.additive.unwrap().activation_variable_ns_per_query,
        1_000_000_000,
    );

    let selected = plan
        .functions()
        .iter()
        .map(|function| function.graph().clone())
        .collect::<Vec<_>>();
    let availability = selected
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().map(move |candidate| {
                    let available = matches!(
                        candidate.lane,
                        ExecutionLane::EbpfKernel | ExecutionLane::Wasm
                    );
                    CandidateAvailability {
                        activation: candidate.activation.clone(),
                        available,
                        block: region.block(),
                        function: function as u32,
                        reason: if candidate.target == Target::Wasm {
                            CandidateAvailabilityReason::InternalWasm
                        } else if available {
                            CandidateAvailabilityReason::Ready
                        } else {
                            CandidateAvailabilityReason::PrepareRejected
                        },
                    }
                })
            })
        })
        .collect::<Vec<_>>();
    let solution = exact_fixed_charge(
        &selected.iter().collect::<Vec<_>>(),
        &availability,
        workload,
    )
    .unwrap();
    let visits = selected[0]
        .regions()
        .iter()
        .map(Region::visits)
        .sum::<u128>();
    assert_eq!(solution.activation_cost_ns, 3_000_000_000);
    assert_eq!(solution.activation_setup_ns, 0);
    assert_eq!(solution.activation_variable_ns, 3_000_000_000);
    assert_eq!(solution.region_cost_ns, visits);
}

#[test]
fn guest_path_and_region_abi_payload_cannot_be_conflated() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 1));
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::EbpfKernel,
            target_cost(Target::Ebpf, 1),
            1,
            "ambiguous-boundary",
        )
        .with_abi_bytes_per_visit(64)
        .with_guest_path_boundary(),
    );
    let error = GuestPlacementPlanner
        .plan(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnmodeledGlobalConstraint);
}

#[test]
fn exact_solver_shares_one_activation_across_two_regions() {
    let mut wasm = target_cost(Target::Wasm, 50);
    wasm.execute.setup_ns = 0;
    let mut ebpf = target_cost(Target::Ebpf, 1);
    ebpf.execute.setup_ns = 90;
    let mut model = CostModel::new(wasm).unwrap();
    model.insert(ebpf);
    let plan = GuestPlacementPlanner
        .plan_with_cost(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
        )
        .unwrap();

    assert_eq!(plan.evidence().activation_cost_ns, 90);
    assert_eq!(plan.evidence().region_cost_ns, 2);
    assert_eq!(plan.evidence().objective_ns, 92);
    assert_eq!(
        plan.evidence().proof,
        GlobalPlacementProof::ExhaustiveFixedCharge,
    );
    assert_eq!(plan.evidence().states_examined, 8);
    // The empty activation mask proves infeasible after the first region, so
    // the counter records 45 actual eligible-candidate considerations rather
    // than the 48-element search-domain upper bound.
    assert_eq!(plan.evidence().candidate_evaluations, 45);
    assert!(plan.assignments().iter().all(|assignment| {
        assignment.placement.target == Target::Ebpf
            && assignment.lane == ExecutionLane::EbpfKernel
    }));
}

#[test]
fn activation_setup_shares_across_functions_but_not_generations() {
    let graph = |generation| {
        let mut model =
            CostModel::new(target_cost(Target::Wasm, 1_000)).unwrap();
        model.insert(target_cost(Target::Ebpf, 1_000));
        let mut ebpf = target_cost(Target::Ebpf, 1);
        ebpf.execute.setup_ns = 90;
        model.insert_lane(LaneTargetCost::new(
            ExecutionLane::EbpfUser,
            ebpf,
            generation,
            "same-kernel-transport",
        ));
        GraphPartitioner
            .plan_with_cost(
                &one_region_guest().functions[0],
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                &PaperIndis2026,
            )
            .unwrap()
    };
    let first = graph(1);
    let second = graph(2);
    let shared =
        exact_fixed_charge(&[&first, &first], &[], Workload::queries(1))
            .unwrap();
    let distinct =
        exact_fixed_charge(&[&first, &second], &[], Workload::queries(1))
            .unwrap();

    assert_eq!(shared.activation_setup_ns, 90);
    assert_eq!(shared.region_cost_ns, 2);
    assert_eq!(shared.objective_ns, 92);
    assert_eq!(distinct.activation_setup_ns, 180);
    assert_eq!(distinct.region_cost_ns, 2);
    assert_eq!(distinct.objective_ns, 182);
}

#[test]
fn exact_solver_matches_independent_assignment_oracle() {
    let mut wasm = target_cost(Target::Wasm, 40);
    wasm.execute.setup_ns = 0;
    let mut ebpf = target_cost(Target::Ebpf, 5);
    ebpf.execute.setup_ns = 50;
    let mut model = CostModel::new(wasm).unwrap();
    model.insert(ebpf);
    let plan = GuestPlacementPlanner
        .plan_with_cost(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
        )
        .unwrap();
    let regions = plan.functions()[0].graph().regions();
    let mut oracle = u128::MAX;
    for lhs in regions[0].candidates() {
        for rhs in regions[1].candidates() {
            let mut total = lhs
                .additive
                .unwrap()
                .region_total(regions[0].visits())
                .unwrap()
                + rhs
                    .additive
                    .unwrap()
                    .region_total(regions[1].visits())
                    .unwrap();
            total += lhs.additive.unwrap().activation_setup_ns;
            if lhs.activation != rhs.activation {
                total += rhs.additive.unwrap().activation_setup_ns;
            }
            oracle = oracle.min(total);
        }
    }
    assert_eq!(plan.evidence().objective_ns, oracle);
    assert_eq!(oracle, 60);
}

#[test]
fn public_reselection_rejects_inexact_or_inconsistent_availability() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 1));
    let placement = GuestPlacementPlanner
        .plan(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap();
    let graphs = placement
        .functions()
        .iter()
        .map(|function| function.graph().clone())
        .collect::<Vec<_>>();
    let availability = graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().map(move |candidate| {
                    CandidateAvailability {
                        activation: candidate.activation.clone(),
                        available: true,
                        block: region.block(),
                        function: function as u32,
                        reason: if candidate.target == Target::Wasm {
                            CandidateAvailabilityReason::InternalWasm
                        } else {
                            CandidateAvailabilityReason::Ready
                        },
                    }
                })
            })
        })
        .collect::<Vec<_>>();
    let select = |records: &[CandidateAvailability]| {
        let mut graphs = graphs.clone();
        GuestPlacementPlanner.reselect_graphs(
            &mut graphs,
            records,
            0,
            placement.evidence().equation,
            Workload::queries(1),
        )
    };
    select(&availability).unwrap();

    let mut duplicate = availability.clone();
    duplicate.push(duplicate[0].clone());
    let missing = &availability[..availability.len() - 1];
    let mut inconsistent = availability.clone();
    inconsistent[0].available = false;
    let mut false_wasm = availability.clone();
    let wasm = false_wasm
        .iter_mut()
        .find(|record| record.activation.target == Target::Wasm)
        .unwrap();
    wasm.reason = CandidateAvailabilityReason::PrepareRejected;
    wasm.available = false;
    let mut extra = availability.clone();
    let mut unknown = extra[0].clone();
    unknown.block = 99;
    extra.push(unknown);
    for invalid in [
        duplicate.as_slice(),
        missing,
        inconsistent.as_slice(),
        false_wasm.as_slice(),
        extra.as_slice(),
    ] {
        assert_eq!(
            select(invalid).unwrap_err().kind(),
            ErrorKind::UnmodeledGlobalConstraint,
        );
    }
    let mut unavailable_environment = PlacementEnvironment::local();
    unavailable_environment.host_available = false;
    assert_eq!(
        GuestPlacementPlanner
            .plan(
                &two_region_guest(),
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &unavailable_environment,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::TargetIneligible,
    );
    let candidate = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &unavailable_environment,
            &PaperIndis2026,
            &[DemandRoot::entry(0)],
            crate::ModuleId::new("unavailable-reselection").unwrap(),
        )
        .unwrap();
    let (_, mut unavailable_graphs, _, _) = candidate.into_parts();
    let forged = unavailable_graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().map(move |candidate| {
                    CandidateAvailability {
                        activation: candidate.activation.clone(),
                        available: true,
                        block: region.block(),
                        function: function as u32,
                        reason: if candidate.target == Target::Wasm {
                            CandidateAvailabilityReason::InternalWasm
                        } else {
                            CandidateAvailabilityReason::Ready
                        },
                    }
                })
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        GuestPlacementPlanner
            .reselect_graphs(
                &mut unavailable_graphs,
                &forged,
                0,
                PaperIndis2026.equation().unwrap(),
                Workload::queries(1),
            )
            .unwrap_err()
            .kind(),
        ErrorKind::UnmodeledGlobalConstraint,
    );
}

#[test]
fn portable_reference_selection_never_claims_an_exhaustive_optimum() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 100),
            1,
            "paper-reference",
        )
        .with_activation_execution()
        .as_reference_only(),
    );
    let candidate = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
            &[DemandRoot::entry(0)],
            crate::ModuleId::new("portable-reference").unwrap(),
        )
        .unwrap();
    let (entry, mut graphs, _, _) = candidate.into_parts();
    let availability = graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().map(move |region| {
                let candidate = region
                    .candidates()
                    .iter()
                    .find(|candidate| candidate.reference_only)
                    .unwrap();
                CandidateAvailability {
                    activation: candidate.activation.clone(),
                    available: true,
                    block: region.block(),
                    function: function as u32,
                    reason: CandidateAvailabilityReason::PortableBootstrap,
                }
            })
        })
        .collect::<Vec<_>>();
    let selected = GuestPlacementPlanner
        .reselect_graphs(
            &mut graphs,
            &availability,
            entry,
            PaperIndis2026.equation().unwrap(),
            Workload::queries(1),
        )
        .unwrap();
    assert!(!selected.optimal);
    assert_eq!(selected.proof, GlobalPlacementProof::PortableBootstrap);
    assert!(selected.paper.is_none());
}

#[test]
fn partial_regional_telemetry_requires_a_fully_deferred_bootstrap() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 50));
    model.insert_lane(LaneTargetCost::new(
        ExecutionLane::Wasm,
        target_cost(Target::Wasm, 100),
        1,
        "configured-candidate",
    ));
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 0),
            2,
            "exact-region",
        )
        .requiring_region_telemetry(),
    );
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::EbpfUser,
            target_cost(Target::Ebpf, 0),
            2,
            "exact-ebpf-region",
        )
        .requiring_region_telemetry(),
    );
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 100),
            1,
            "paper-reference",
        )
        .with_activation_execution()
        .as_reference_only(),
    );
    let mut environment = PlacementEnvironment::local();
    environment.host_identity =
        Some(crate::ModuleId::new("partial-host").unwrap());
    assert_eq!(
        GuestPlacementPlanner
            .plan(
                &two_region_guest(),
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &environment,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::TargetIneligible,
    );

    let candidate = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            &[DemandRoot::entry(0)],
            crate::ModuleId::new("partial-artifact").unwrap(),
        )
        .unwrap();
    let (entry, graphs, _, _) = candidate.into_parts();
    let availability = |portable| {
        graphs
            .iter()
            .enumerate()
            .flat_map(|(function, graph)| {
                graph.regions().iter().flat_map(move |region| {
                    region.candidates().iter().map(move |candidate| {
                        let (available, reason) = if candidate.reference_only {
                            if portable {
                                (
                                    true,
                                    CandidateAvailabilityReason::PortableBootstrap,
                                )
                            } else {
                                (
                                    false,
                                    CandidateAvailabilityReason::BootstrapDeferred,
                                )
                            }
                        } else if portable {
                            (
                                false,
                                CandidateAvailabilityReason::BootstrapDeferred,
                            )
                        } else if !candidate.region_telemetry_available {
                            (
                                false,
                                CandidateAvailabilityReason::MissingTelemetry,
                            )
                        } else if candidate.target == Target::Wasm {
                            (true, CandidateAvailabilityReason::InternalWasm)
                        } else {
                            (true, CandidateAvailabilityReason::Ready)
                        };
                        CandidateAvailability {
                            activation: candidate.activation.clone(),
                            available,
                            block: region.block(),
                            function: function as u32,
                            reason,
                        }
                    })
                })
            })
            .collect::<Vec<_>>()
    };
    let without_availability = availability(false);
    let bootstrap_availability = availability(true);
    for (target, reason) in [
        (Target::Wasm, CandidateAvailabilityReason::InternalWasm),
        (Target::Ebpf, CandidateAvailabilityReason::Ready),
    ] {
        let mut restored = None;
        'graphs: for (function, graph) in graphs.iter().enumerate() {
            for region in graph.regions() {
                if let Some(candidate) =
                    region.candidates().iter().find(|candidate| {
                        !candidate.reference_only
                            && candidate.region_telemetry_available
                            && candidate.target == target
                    })
                {
                    restored = Some((
                        function as u32,
                        region.block(),
                        candidate.activation.clone(),
                    ));
                    break 'graphs;
                }
            }
        }
        let (function, block, activation) = restored.unwrap();
        let mut mixed_availability = bootstrap_availability.clone();
        let mixed = mixed_availability
            .iter_mut()
            .find(|record| {
                record.function == function
                    && record.block == block
                    && record.activation == activation
            })
            .unwrap();
        mixed.available = true;
        mixed.reason = reason;
        let mut mixed = graphs.clone();
        assert_eq!(
            GuestPlacementPlanner
                .reselect_graphs(
                    &mut mixed,
                    &mixed_availability,
                    entry,
                    PaperIndis2026.equation().unwrap(),
                    Workload::queries(1),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::UnmodeledGlobalConstraint,
        );
    }
    let mut without_bootstrap = graphs.clone();
    assert_eq!(
        GuestPlacementPlanner
            .reselect_graphs(
                &mut without_bootstrap,
                &without_availability,
                entry,
                PaperIndis2026.equation().unwrap(),
                Workload::queries(1),
            )
            .unwrap_err()
            .kind(),
        ErrorKind::UnmodeledGlobalConstraint,
    );
    let (missing_function, missing_block, missing_activation) = graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().filter_map(move |candidate| {
                    (!candidate.reference_only
                        && !candidate.region_telemetry_available
                        && candidate.activation.lane == ExecutionLane::Wasm
                        && candidate.target == Target::Wasm)
                        .then_some((
                            function as u32,
                            region.block(),
                            candidate.activation.clone(),
                        ))
                })
            })
        })
        .next()
        .unwrap();
    for reason in [
        CandidateAvailabilityReason::MissingRuntime,
        CandidateAvailabilityReason::NonTransactionalRuntime,
        CandidateAvailabilityReason::PrepareRejected,
    ] {
        let mut forged_rejection = bootstrap_availability.clone();
        forged_rejection
            .iter_mut()
            .find(|record| {
                record.function == missing_function
                    && record.block == missing_block
                    && record.activation == missing_activation
            })
            .unwrap()
            .reason = reason;
        let mut rejected = graphs.clone();
        assert_eq!(
            GuestPlacementPlanner
                .reselect_graphs(
                    &mut rejected,
                    &forged_rejection,
                    entry,
                    PaperIndis2026.equation().unwrap(),
                    Workload::queries(1),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::UnmodeledGlobalConstraint,
        );
    }
    let mut bootstrapped = graphs;
    let selected = GuestPlacementPlanner
        .reselect_graphs(
            &mut bootstrapped,
            &bootstrap_availability,
            entry,
            PaperIndis2026.equation().unwrap(),
            Workload::queries(1),
        )
        .unwrap();
    assert!(!selected.optimal);
    assert_eq!(selected.proof, GlobalPlacementProof::PortableBootstrap);
    assert!(selected.paper.is_none());
    assert!(
        bootstrapped
            .iter()
            .flat_map(|graph| graph.regions())
            .all(|region| region.placement().activation.transport
                == "paper-reference")
    );

    let candidate = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &rooted_call_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            &[DemandRoot::entry(2)],
            crate::ModuleId::new("zero-visit-telemetry").unwrap(),
        )
        .unwrap();
    let (zero_entry, zero_graphs, _, _) = candidate.into_parts();
    let zero_availability = zero_graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().map(move |candidate| {
                    let (available, reason) = if candidate.reference_only {
                        (true, CandidateAvailabilityReason::PortableBootstrap)
                    } else if region.visits() == 0
                        && !candidate.region_telemetry_available
                    {
                        (false, CandidateAvailabilityReason::MissingTelemetry)
                    } else {
                        (false, CandidateAvailabilityReason::BootstrapDeferred)
                    };
                    CandidateAvailability {
                        activation: candidate.activation.clone(),
                        available,
                        block: region.block(),
                        function: function as u32,
                        reason,
                    }
                })
            })
        })
        .collect::<Vec<_>>();
    let (zero_function, zero_block, zero_activation) = zero_graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().filter_map(move |candidate| {
                    (region.visits() == 0
                        && !candidate.reference_only
                        && !candidate.region_telemetry_available
                        && candidate.activation.lane != ExecutionLane::Wasm
                        && candidate.target != Target::Wasm)
                        .then_some((
                            function as u32,
                            region.block(),
                            candidate.activation.clone(),
                        ))
                })
            })
        })
        .next()
        .unwrap();
    for reason in [
        CandidateAvailabilityReason::MissingRuntime,
        CandidateAvailabilityReason::NonTransactionalRuntime,
        CandidateAvailabilityReason::PrepareRejected,
    ] {
        let mut forged = zero_availability.clone();
        forged
            .iter_mut()
            .find(|record| {
                record.function == zero_function
                    && record.block == zero_block
                    && record.activation == zero_activation
            })
            .unwrap()
            .reason = reason;
        let mut graphs = zero_graphs.clone();
        assert_eq!(
            GuestPlacementPlanner
                .reselect_graphs(
                    &mut graphs,
                    &forged,
                    zero_entry,
                    PaperIndis2026.equation().unwrap(),
                    Workload::queries(1),
                )
                .unwrap_err()
                .kind(),
            ErrorKind::UnmodeledGlobalConstraint,
        );
    }
    GuestPlacementPlanner
        .reselect_graphs(
            &mut zero_graphs.clone(),
            &zero_availability,
            zero_entry,
            PaperIndis2026.equation().unwrap(),
            Workload::queries(1),
        )
        .unwrap();
}

#[test]
fn global_mode_rejects_opaque_cost_and_unmodeled_constraints() {
    let model = CostModel::new(target_cost(Target::Wasm, 1)).unwrap();
    let opaque = GuestPlacementPlanner
        .plan_with_cost(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &Opaque,
        )
        .unwrap_err();
    assert_eq!(opaque.kind(), ErrorKind::UnmodeledGlobalConstraint);

    let constrained = GuestPlacementPlanner
        .plan_with_constraints(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
            GlobalPlacementConstraints {
                capacity_constraints: 1,
                pairwise_transfers: 0,
            },
        )
        .unwrap_err();
    assert_eq!(constrained.kind(), ErrorKind::UnmodeledGlobalConstraint);
}

#[test]
fn exact_solver_is_permutation_invariant() {
    let lanes = [
        LaneTargetCost::new(
            ExecutionLane::EbpfKernel,
            target_cost(Target::Ebpf, 4),
            1,
            "kernel",
        ),
        LaneTargetCost::new(
            ExecutionLane::EbpfUser,
            target_cost(Target::Ebpf, 4),
            2,
            "user",
        ),
    ];
    let mut plans = Vec::new();
    for order in [[0, 1], [1, 0]] {
        let mut model = CostModel::new(target_cost(Target::Wasm, 9)).unwrap();
        model.insert(target_cost(Target::Ebpf, 4));
        for index in order {
            model.insert_lane(lanes[index].clone());
        }
        plans.push(
            GuestPlacementPlanner
                .plan_with_cost(
                    &two_region_guest(),
                    AnalysisHints::default(),
                    &model,
                    Workload::queries(1),
                    &PlacementEnvironment::local(),
                    &PaperIndis2026,
                )
                .unwrap(),
        );
    }
    assert_eq!(plans[0].evidence(), plans[1].evidence());
    assert_eq!(plans[0].assignments(), plans[1].assignments());

    let graphs = plans[0]
        .functions()
        .iter()
        .map(|function| function.graph().clone())
        .collect::<Vec<_>>();
    let availability = graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().flat_map(move |region| {
                region.candidates().iter().map(move |candidate| {
                    CandidateAvailability {
                        activation: candidate.activation.clone(),
                        available: true,
                        block: region.block(),
                        function: function as u32,
                        reason: if candidate.target == Target::Wasm {
                            CandidateAvailabilityReason::InternalWasm
                        } else {
                            CandidateAvailabilityReason::Ready
                        },
                    }
                })
            })
        })
        .collect::<Vec<_>>();
    let mut reversed = availability.clone();
    reversed.reverse();
    let select = |records: &[CandidateAvailability]| {
        let mut selected = graphs.clone();
        let evidence = GuestPlacementPlanner
            .reselect_graphs(
                &mut selected,
                records,
                plans[0].entry(),
                plans[0].evidence().equation,
                Workload::queries(1),
            )
            .unwrap();
        (evidence, selected)
    };
    assert_eq!(select(&availability), select(&reversed));
}

#[test]
fn equal_cost_internal_lane_beats_opaque_device_name() {
    let target = Target::Verilog(String::from(FPGA));
    let mut devices = DeviceInventory::default();
    devices.insert(DeviceResource::new(
        "aaa-external",
        DeviceClass::Fpga,
        vec![target.clone()],
    ));
    devices.insert(
        DeviceResource::internal_verilog_emulator(target.clone()).unwrap(),
    );
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(target, 1));
    let plan = GuestPlacementPlanner
        .plan_with_cost(
            &two_region_guest(),
            hints(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment {
                devices,
                telemetry: TelemetrySnapshot::default(),
                host_identity: None,
                host_available: true,
                kernel_runtime_fingerprint: None,
            },
            &PaperIndis2026,
        )
        .unwrap();
    assert!(plan.assignments().iter().all(|assignment| {
        assignment.lane == ExecutionLane::VerilogEmulator
            && assignment.placement.device.as_deref()
                == Some(INTERNAL_VERILOG_EMULATOR_DEVICE)
    }));
}
#[test]
fn exact_solver_never_falls_back_when_search_limit_is_exceeded() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 1));
    for generation in 0..15 {
        model.insert_lane(LaneTargetCost::new(
            ExecutionLane::EbpfUser,
            target_cost(Target::Ebpf, 1),
            generation,
            ::alloc::format!("kernel-{generation}"),
        ));
    }
    let error = GuestPlacementPlanner
        .plan_with_cost(
            &two_region_guest(),
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::GlobalPlacementLimit);
}
