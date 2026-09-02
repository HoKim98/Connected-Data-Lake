extern crate alloc;

use alloc::{string::String, vec, vec::Vec};

use super::super::*;
use crate::{
    ExecutionLane,
    capability::{Capability, CapabilityReport},
    cost::test_support::{
        empty_report, fpga_environment, runtime_report, static_clock_report,
        target_cost, user_ebpf_report,
    },
    environment::{
        ActivationTelemetrySample, DeviceClass, DeviceInventory,
        DeviceResource, DraClaim, INTERNAL_VERILOG_EMULATOR_DEVICE, MetricKind,
        MetricOrigin, PlacementEnvironment, RegionTelemetryIdentity,
        RegionTelemetrySample, TelemetrySample, TelemetrySnapshot,
    },
    error::ErrorKind,
    target::Target,
};

#[test]
fn external_ebpf_inventory_never_impersonates_kernel_or_user_lane() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(TargetCost {
        target: Target::Ebpf,
        transfer: TransferCost::remote(0, Some(1_000_000), 0),
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: 1,
        },
    });
    let mut environment = PlacementEnvironment::local();
    environment.devices.insert(DeviceResource::new(
        "dra-ebpf",
        DeviceClass::Dpu,
        vec![Target::Ebpf],
    ));
    let candidates = PlacementPlanner
        .candidates_with_environment_and_cost(
            &empty_report(),
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
        )
        .unwrap();
    assert!(candidates.iter().any(|candidate| {
        candidate.device.is_none()
            && candidate.lane == ExecutionLane::EbpfKernel
    }));
    assert!(candidates.iter().any(|candidate| {
        candidate.device.is_none() && candidate.lane == ExecutionLane::EbpfUser
    }));
    assert!(candidates.iter().any(|candidate| {
        candidate.device.as_deref() == Some("dra-ebpf")
            && candidate.lane == ExecutionLane::OtherDevice
    }));
    assert!(candidates.iter().all(|candidate| {
        candidate.device.as_deref() != Some("dra-ebpf")
            || !matches!(
                candidate.lane,
                ExecutionLane::EbpfKernel | ExecutionLane::EbpfUser
            )
    }));
}

#[test]
fn only_a_linux_safe_report_admits_the_kernel_ebpf_lane() {
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 1));
    let environment = PlacementEnvironment::local();
    let lanes = |report: &CapabilityReport| {
        let mut lanes = PlacementPlanner
            .candidates_with_environment_and_cost(
                report,
                &model,
                Workload::queries(1),
                &environment,
                &PaperIndis2026,
            )
            .unwrap()
            .into_iter()
            .filter(|candidate| candidate.target == Target::Ebpf)
            .map(|candidate| candidate.lane)
            .collect::<Vec<_>>();
        lanes.sort_unstable();
        lanes
    };

    // Both reports prove `Ebpf`, so the eBPF target is admitted either way and
    // `LinuxSafe` is the only fact that separates the two lanes.
    let kernel = empty_report();
    let user = user_ebpf_report();
    assert!(kernel.proves(Capability::Ebpf));
    assert!(kernel.proves(Capability::LinuxSafe));
    assert!(user.proves(Capability::Ebpf));
    assert!(!user.proves(Capability::LinuxSafe));
    assert_eq!(
        lanes(&kernel),
        vec![ExecutionLane::EbpfKernel, ExecutionLane::EbpfUser],
    );
    assert_eq!(lanes(&user), vec![ExecutionLane::EbpfUser]);
}

#[test]
fn device_inventory_never_relabels_internal_wasm() {
    let model = CostModel::new(target_cost(Target::Wasm, 1)).unwrap();
    let mut environment = PlacementEnvironment::local();
    environment.devices.insert(
        DeviceResource::new("dra-wasm", DeviceClass::Cpu, vec![Target::Wasm])
            .with_claim(DraClaim {
                namespace: String::from("default"),
                name: String::from("wasm"),
                uid: String::from("1"),
            }),
    );
    let candidates = PlacementPlanner
        .candidates_with_environment_and_cost(
            &empty_report(),
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
        )
        .unwrap();
    assert!(candidates.iter().any(|candidate| {
        candidate.device.is_none() && candidate.lane == ExecutionLane::Wasm
    }));
    assert!(
        candidates.iter().all(|candidate| {
            candidate.device.as_deref() != Some("dra-wasm")
        })
    );
}

#[test]
fn only_the_exact_builtin_resource_is_a_verilog_emulator() {
    let board = "xilinx-zynq-7000-100mhz";
    let target = Target::Verilog(String::from(board));
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(target.clone(), 1));
    let mut environment = PlacementEnvironment::local();
    environment.devices.insert(
        DeviceResource::internal_verilog_emulator(target.clone()).unwrap(),
    );
    let candidates = PlacementPlanner
        .candidates_with_environment_and_cost(
            &static_clock_report(board),
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
        )
        .unwrap();
    assert!(candidates.iter().any(|candidate| {
        candidate.device.as_deref() == Some(INTERNAL_VERILOG_EMULATOR_DEVICE)
            && candidate.lane == ExecutionLane::VerilogEmulator
    }));

    environment.devices.insert(DeviceResource::new(
        INTERNAL_VERILOG_EMULATOR_DEVICE,
        DeviceClass::Cpu,
        vec![target.clone()],
    ));
    let spoofed = PlacementPlanner
        .candidates_with_environment_and_cost(
            &static_clock_report(board),
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
        )
        .unwrap();
    assert!(spoofed.iter().any(|candidate| {
        candidate.device.as_deref() == Some(INTERNAL_VERILOG_EMULATOR_DEVICE)
            && candidate.lane == ExecutionLane::VerilogDevice
    }));
    assert!(spoofed.iter().all(|candidate| {
        candidate.device.as_deref() != Some(INTERNAL_VERILOG_EMULATOR_DEVICE)
            || candidate.lane != ExecutionLane::VerilogEmulator
    }));

    environment.devices.insert(
        DeviceResource::new(
            INTERNAL_VERILOG_EMULATOR_DEVICE,
            DeviceClass::Cpu,
            vec![target],
        )
        .with_claim(DraClaim {
            namespace: String::from("default"),
            name: String::from("spoof"),
            uid: String::from("2"),
        }),
    );
    let claimed = PlacementPlanner
        .candidates_with_environment_and_cost(
            &static_clock_report(board),
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
        )
        .unwrap();
    assert!(claimed.iter().all(|candidate| {
        candidate.device.as_deref() != Some(INTERNAL_VERILOG_EMULATOR_DEVICE)
            || candidate.lane != ExecutionLane::VerilogEmulator
    }));
}

#[test]
fn local_fixed_memory_does_not_charge_payload_transfer() {
    let workload = Workload {
        queries: 3,
        input_bytes_per_query: 4096,
        output_bytes_per_query: 512,
    };
    assert_eq!(TransferCost::LOCAL.evaluate(workload).unwrap(), 0);

    let disguised_remote = TransferCost::remote(0, None, 0);
    assert_eq!(
        disguised_remote.evaluate(workload).unwrap_err().kind(),
        ErrorKind::InvalidMemory,
    );

    let unavailable_remote = TransferCost {
        mode: TransferMode::Remote,
        setup_ns: 1,
        bandwidth_bytes_per_second: None,
        latency_ns_per_query: 0,
    };
    assert_eq!(
        unavailable_remote.evaluate(workload).unwrap_err().kind(),
        ErrorKind::InvalidMemory,
    );

    let exact_wide_bytes = Workload {
        queries: 1,
        input_bytes_per_query: u64::MAX,
        output_bytes_per_query: 1,
    };
    assert_eq!(exact_wide_bytes.bytes_per_query(), u128::from(u64::MAX) + 1,);
    let remote = TransferCost {
        mode: TransferMode::Remote,
        setup_ns: 0,
        bandwidth_bytes_per_second: Some(1_000_000_000),
        latency_ns_per_query: 0,
    };
    assert_eq!(
        remote.evaluate(exact_wide_bytes).unwrap(),
        u128::from(u64::MAX) + 1,
    );

    let per_query_ceiling = TransferCost::remote(0, Some(3_000_000_000), 0);
    assert_eq!(
        per_query_ceiling
            .evaluate(Workload {
                queries: 3,
                input_bytes_per_query: 1,
                output_bytes_per_query: 0,
            })
            .unwrap(),
        3,
    );
}

#[test]
fn regional_execution_requires_exact_execution_and_setup_telemetry() {
    let report = empty_report();
    let mut environment = PlacementEnvironment::local();
    environment.host_identity =
        Some(crate::ModuleId::new("test-host").unwrap());
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(LaneTargetCost::new(
        ExecutionLane::Wasm,
        target_cost(Target::Wasm, 100),
        1,
        "fallback",
    ));
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 0),
            2,
            "measured-region",
        )
        .requiring_region_telemetry(),
    );
    let (_, candidates) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            crate::ModuleId::new("artifact-a").unwrap(),
            2,
            3,
        )
        .unwrap();
    let candidate = candidates
        .iter()
        .find(|candidate| candidate.activation.transport == "measured-region")
        .unwrap();
    assert!(!candidate.activation_execution);
    assert!(!candidate.region_telemetry_available);

    environment.telemetry.push(TelemetrySample {
        sequence: 1,
        origin: MetricOrigin::Runtime,
        kind: MetricKind::ExecutionNsPerQuery,
        target: Target::Wasm,
        device: None,
        value: 3,
    });
    let (_, generic) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            crate::ModuleId::new("artifact-a").unwrap(),
            2,
            3,
        )
        .unwrap();
    assert!(generic.iter().any(|candidate| {
        candidate.activation.transport == "measured-region"
            && !candidate.region_telemetry_available
    }));
    environment.telemetry.push_region(RegionTelemetrySample {
        region: candidate.region_telemetry.clone().unwrap(),
        kind: MetricKind::RegionExecutionNsPerVisit,
        origin: MetricOrigin::Runtime,
        sequence: 2,
        value: 3,
    });
    let (_, missing_setup) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            crate::ModuleId::new("artifact-a").unwrap(),
            2,
            3,
        )
        .unwrap();
    assert!(missing_setup.iter().any(|candidate| {
        candidate.activation.transport == "measured-region"
            && !candidate.region_telemetry_available
    }));
    let identity = candidate.region_telemetry.as_ref().unwrap();
    environment
        .telemetry
        .push_activation(ActivationTelemetrySample {
            activation: identity.activation.clone(),
            host: Some(identity.host),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::Runtime,
            sequence: 3,
            value: 5,
        });
    environment.telemetry.push_region(RegionTelemetrySample {
        region: identity.clone(),
        kind: MetricKind::RegionPreparationNs,
        origin: MetricOrigin::Runtime,
        sequence: 4,
        value: 7,
    });
    let (_, observed) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &model,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            crate::ModuleId::new("artifact-a").unwrap(),
            2,
            3,
        )
        .unwrap();
    assert!(observed.iter().any(|candidate| {
        candidate.activation.transport == "measured-region"
            && candidate.region_telemetry_available
            && candidate.cost.execute_ns == 8
            && candidate.additive.is_some_and(|cost| {
                cost.activation_setup_ns == 5
                    && cost.activation_variable_ns_per_query == 0
                    && cost.region_setup_ns == 7
                    && cost.variable_ns_per_visit == 3
            })
    }));

    let mut zero_host_environment = environment.clone();
    zero_host_environment.host_identity = Some(crate::ModuleId::NONE);
    let (_, zero_host) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &model,
            Workload::queries(1),
            &zero_host_environment,
            &PaperIndis2026,
            crate::ModuleId::new("artifact-a").unwrap(),
            2,
            3,
        )
        .unwrap();
    assert!(zero_host.iter().any(|candidate| {
        candidate.activation.transport == "measured-region"
            && candidate.region_telemetry.is_none()
            && !candidate.region_telemetry_available
    }));
}

#[test]
fn exact_per_visit_rejects_configured_remote_transfer() {
    let report = empty_report();
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            TargetCost {
                target: Target::Wasm,
                transfer: TransferCost::remote(7, Some(10_000), 9),
                execute: ExecutionCost {
                    setup_ns: 0,
                    ns_per_query: 0,
                },
            },
            2,
            "invalid-double-counted-transfer",
        )
        .requiring_region_telemetry(),
    );
    assert_eq!(
        PlacementPlanner
            .plan_region_candidates_for_reselection(
                &report,
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                &PaperIndis2026,
                crate::ModuleId::new("artifact").unwrap(),
                0,
                0,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::UnmodeledGlobalConstraint,
    );
}

#[test]
fn exact_per_visit_requires_the_versioned_runtime_generation() {
    let report = empty_report();
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 0),
            1,
            "unversioned-exact-runtime",
        )
        .requiring_region_telemetry(),
    );
    assert_eq!(
        PlacementPlanner
            .plan_region_candidates_for_reselection(
                &report,
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                &PaperIndis2026,
                crate::ModuleId::new("artifact").unwrap(),
                0,
                0,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::UnmodeledGlobalConstraint,
    );
}

#[test]
fn exact_per_visit_ignores_broad_transfer_and_execution_metrics() {
    let report = empty_report();
    let artifact = crate::ModuleId::new("exact-inclusive").unwrap();
    let host = crate::ModuleId::new("exact-inclusive-host").unwrap();
    let workload = Workload {
        queries: 2,
        input_bytes_per_query: 11,
        output_bytes_per_query: 13,
    };
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 0),
            2,
            "exact-inclusive",
        )
        .requiring_region_telemetry(),
    );
    let mut environment = PlacementEnvironment::local();
    environment.host_identity = Some(host);
    let (_, candidates) = PlacementPlanner
        .plan_region_candidates_for_reselection(
            &report,
            &model,
            workload,
            &environment,
            &PaperIndis2026,
            artifact,
            2,
            3,
        )
        .unwrap();
    let region = candidates
        .iter()
        .find(|candidate| candidate.activation.transport == "exact-inclusive")
        .unwrap()
        .region_telemetry
        .clone()
        .unwrap();
    for (sequence, kind, value) in [
        (1, MetricKind::TransferSetupNs, 101),
        (2, MetricKind::TransferLatencyNsPerQuery, 102),
        (3, MetricKind::BandwidthBytesPerSecond, 103),
        (4, MetricKind::ExecutionSetupNs, 104),
        (5, MetricKind::ExecutionNsPerQuery, 105),
    ] {
        environment.telemetry.push(TelemetrySample {
            sequence,
            origin: MetricOrigin::External,
            kind,
            target: Target::Wasm,
            device: None,
            value,
        });
    }
    for (sequence, kind, value) in [
        (6, MetricKind::TransferSetupNs, 201),
        (7, MetricKind::TransferLatencyNsPerQuery, 202),
        (8, MetricKind::BandwidthBytesPerSecond, 203),
        (9, MetricKind::ExecutionSetupNs, 204),
        (10, MetricKind::ExecutionNsPerQuery, 205),
    ] {
        environment
            .telemetry
            .push_activation(ActivationTelemetrySample {
                activation: region.activation.clone(),
                host: None,
                kind,
                origin: MetricOrigin::External,
                sequence,
                value,
            });
    }
    environment
        .telemetry
        .push_activation(ActivationTelemetrySample {
            activation: region.activation.clone(),
            host: Some(region.host),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::External,
            sequence: 11,
            value: 5,
        });
    environment.telemetry.push_region(RegionTelemetrySample {
        region: region.clone(),
        kind: MetricKind::RegionPreparationNs,
        origin: MetricOrigin::External,
        sequence: 12,
        value: 7,
    });
    environment.telemetry.push_region(RegionTelemetrySample {
        region,
        kind: MetricKind::RegionExecutionNsPerVisit,
        origin: MetricOrigin::External,
        sequence: 13,
        value: 3,
    });

    let (selected, _) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &model,
            workload,
            &environment,
            &PaperIndis2026,
            artifact,
            2,
            3,
        )
        .unwrap();
    assert_eq!(selected.activation.transport, "exact-inclusive");
    assert_eq!(selected.cost.transfer_ns, 0);
    assert_eq!(selected.cost.execute_ns, 11);
    assert_eq!(selected.cost.total_ns, 11);
    assert_eq!(
        selected.additive,
        Some(AdditiveCost {
            activation_setup_ns: 5,
            activation_variable_ns_per_query: 0,
            region_setup_ns: 7,
            variable_ns_per_visit: 3,
        }),
    );
}

#[test]
fn exact_setup_and_per_visit_terms_can_reverse_the_selected_lane() {
    let report = empty_report();
    let artifact = crate::ModuleId::new("setup-reversal").unwrap();
    let host = crate::ModuleId::new("setup-reversal-host").unwrap();
    let mut model = CostModel::new(target_cost(Target::Wasm, 0)).unwrap();
    for transport in ["slow-start-fast-visit", "fast-start-slow-visit"] {
        model.insert_lane(
            LaneTargetCost::new(
                ExecutionLane::Wasm,
                target_cost(Target::Wasm, 0),
                2,
                transport,
            )
            .requiring_region_telemetry(),
        );
    }
    let mut environment = PlacementEnvironment::local();
    environment.host_identity = Some(host);
    let mut sequence = 1_u64;
    for workload in [Workload::queries(1), Workload::queries(100)] {
        let (_, candidates) = PlacementPlanner
            .plan_region_candidates_for_reselection(
                &report,
                &model,
                workload,
                &environment,
                &PaperIndis2026,
                artifact,
                2,
                3,
            )
            .unwrap();
        for candidate in candidates
            .iter()
            .filter(|candidate| candidate.activation.runtime_generation == 2)
        {
            let region = candidate.region_telemetry.clone().unwrap();
            let (setup, execution) =
                if candidate.activation.transport == "slow-start-fast-visit" {
                    (100, 1)
                } else {
                    (1, 10)
                };
            if workload.queries == 1 {
                environment.telemetry.push_activation(
                    ActivationTelemetrySample {
                        activation: region.activation.clone(),
                        host: Some(region.host),
                        kind: MetricKind::ExecutionSetupNs,
                        origin: MetricOrigin::Runtime,
                        sequence,
                        value: setup,
                    },
                );
                sequence += 1;
            }
            environment.telemetry.push_region(RegionTelemetrySample {
                region: region.clone(),
                kind: MetricKind::RegionPreparationNs,
                origin: MetricOrigin::Runtime,
                sequence,
                value: 1,
            });
            sequence += 1;
            environment.telemetry.push_region(RegionTelemetrySample {
                region,
                kind: MetricKind::RegionExecutionNsPerVisit,
                origin: MetricOrigin::Runtime,
                sequence,
                value: execution,
            });
            sequence += 1;
        }
        let (selected, candidates) = PlacementPlanner
            .plan_region_with_candidates_and_cost(
                &report,
                &model,
                workload,
                &environment,
                &PaperIndis2026,
                artifact,
                2,
                3,
            )
            .unwrap();
        assert_eq!(
            selected.activation.transport,
            if workload.queries == 1 {
                "fast-start-slow-visit"
            } else {
                "slow-start-fast-visit"
            },
        );
        assert!(candidates.iter().all(|candidate| {
            candidate.regional_execution_accounting
                == RegionalExecutionAccounting::ExactPerVisitInclusive
                && candidate.region_telemetry_available
                && candidate.additive.is_some_and(|additive| {
                    additive.activation_variable_ns_per_query == 0
                        && additive.region_setup_ns == 1
                })
        }));
    }
}

#[test]
fn regional_execution_rejects_every_mismatched_identity_dimension() {
    let report = empty_report();
    let workload = Workload {
        queries: 5,
        input_bytes_per_query: 6,
        output_bytes_per_query: 7,
    };
    let artifact = crate::ModuleId::new("artifact-a").unwrap();
    let host = crate::ModuleId::new("test-host").unwrap();
    let mut base_environment = PlacementEnvironment::local();
    base_environment.host_identity = Some(host);
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 0),
            2,
            "measured-region",
        )
        .requiring_region_telemetry(),
    );
    let (_, candidates) = PlacementPlanner
        .plan_region_candidates_for_reselection(
            &report,
            &model,
            workload,
            &base_environment,
            &PaperIndis2026,
            artifact,
            2,
            3,
        )
        .unwrap();
    let exact = candidates
        .iter()
        .find(|candidate| candidate.activation.transport == "measured-region")
        .unwrap()
        .region_telemetry
        .clone()
        .unwrap();
    for sequence in 0_u64..5 {
        let mut wrong = exact.clone();
        match sequence {
            0 => wrong.artifact = crate::ModuleId::new("artifact-b").unwrap(),
            1 => wrong.function += 1,
            2 => wrong.block += 1,
            3 => wrong.workload.queries += 1,
            _ => wrong.host = crate::ModuleId::new("other-host").unwrap(),
        }
        let mut environment = PlacementEnvironment::local();
        environment.host_identity = Some(host);
        environment
            .telemetry
            .push_activation(ActivationTelemetrySample {
                activation: exact.activation.clone(),
                host: Some(exact.host),
                kind: MetricKind::ExecutionSetupNs,
                origin: MetricOrigin::External,
                sequence: sequence + 1,
                value: 2,
            });
        environment.telemetry.push_region(RegionTelemetrySample {
            region: wrong.clone(),
            kind: MetricKind::RegionPreparationNs,
            origin: MetricOrigin::External,
            sequence: sequence + 1,
            value: 2,
        });
        environment.telemetry.push_region(RegionTelemetrySample {
            region: wrong,
            kind: MetricKind::RegionExecutionNsPerVisit,
            origin: MetricOrigin::External,
            sequence: sequence + 1,
            value: 3,
        });
        let (_, candidates) = PlacementPlanner
            .plan_region_candidates_for_reselection(
                &report,
                &model,
                workload,
                &environment,
                &PaperIndis2026,
                artifact,
                2,
                3,
            )
            .unwrap();
        assert!(candidates.iter().any(|candidate| {
            candidate.activation.transport == "measured-region"
                && !candidate.region_telemetry_available
        }));
    }
}

#[test]
fn regional_static_clock_ignores_broad_execution_and_accepts_exact_region() {
    let target = "xilinx-alveo-u250-250mhz";
    let verilog = Target::Verilog(String::from(target));
    let report = static_clock_report(target);
    let mut costs = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    costs.insert(target_cost(verilog.clone(), 50));
    let artifact = crate::ModuleId::new("verilog-region").unwrap();
    let mut environment = fpga_environment(target);
    environment.telemetry.push(TelemetrySample {
        sequence: 1,
        origin: MetricOrigin::External,
        kind: MetricKind::ExecutionNsPerQuery,
        target: verilog,
        device: Some(String::from("fpga0")),
        value: 20,
    });
    let (_, candidates) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &costs,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            artifact,
            2,
            3,
        )
        .unwrap();
    let verilog = candidates
        .iter()
        .find(|candidate| {
            candidate.target == Target::Verilog(String::from(target))
        })
        .unwrap();
    assert_eq!(verilog.cost.execute_ns, 4);
    environment.telemetry.push_region(RegionTelemetrySample {
        region: verilog.region_telemetry.clone().unwrap(),
        kind: MetricKind::RegionExecutionNsPerVisit,
        origin: MetricOrigin::External,
        sequence: 2,
        value: 3,
    });
    let (_, candidates) = PlacementPlanner
        .plan_region_with_candidates_and_cost(
            &report,
            &costs,
            Workload::queries(1),
            &environment,
            &PaperIndis2026,
            artifact,
            2,
            3,
        )
        .unwrap();
    assert!(candidates.iter().any(|candidate| {
        candidate.target == Target::Verilog(String::from(target))
            && candidate.cost.execute_ns == 3
    }));
}

#[test]
fn reference_only_candidate_remains_immutable_configured_evidence() {
    let report = empty_report();
    let artifact = crate::ModuleId::new("reference-artifact").unwrap();
    let host = crate::ModuleId::new("reference-host").unwrap();
    let workload = Workload::queries(2);
    let configured = TargetCost {
        target: Target::Wasm,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 11,
            ns_per_query: 13,
        },
    };
    let mut model = CostModel::new(configured.clone()).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            configured,
            1,
            "paper-reference",
        )
        .with_activation_execution()
        .as_reference_only(),
    );
    let mut environment = PlacementEnvironment::local();
    environment.host_identity = Some(host);
    let (_, candidates) = PlacementPlanner
        .plan_region_candidates_for_reselection(
            &report,
            &model,
            workload,
            &environment,
            &PaperIndis2026,
            artifact,
            2,
            3,
        )
        .unwrap();
    let reference = candidates
        .iter()
        .find(|candidate| candidate.reference_only)
        .unwrap();
    assert!(reference.region_telemetry.is_none());
    let region = RegionTelemetryIdentity {
        activation: reference.activation.clone(),
        artifact,
        block: 3,
        function: 2,
        host,
        workload,
    };
    for (sequence, kind, value) in [
        (1, MetricKind::ExecutionSetupNs, 101),
        (2, MetricKind::ExecutionNsPerQuery, 103),
    ] {
        environment.telemetry.push(TelemetrySample {
            sequence,
            origin: MetricOrigin::Runtime,
            kind,
            target: Target::Wasm,
            device: None,
            value,
        });
    }
    environment
        .telemetry
        .push_activation(ActivationTelemetrySample {
            activation: region.activation.clone(),
            host: Some(host),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::Runtime,
            sequence: 3,
            value: 107,
        });
    environment.telemetry.push_region(RegionTelemetrySample {
        region: region.clone(),
        kind: MetricKind::RegionPreparationNs,
        origin: MetricOrigin::Runtime,
        sequence: 4,
        value: 109,
    });
    environment.telemetry.push_region(RegionTelemetrySample {
        region,
        kind: MetricKind::RegionExecutionNsPerVisit,
        origin: MetricOrigin::Runtime,
        sequence: 5,
        value: 113,
    });
    let (_, candidates) = PlacementPlanner
        .plan_region_candidates_for_reselection(
            &report,
            &model,
            workload,
            &environment,
            &PaperIndis2026,
            artifact,
            2,
            3,
        )
        .unwrap();
    let reference = candidates
        .iter()
        .find(|candidate| candidate.reference_only)
        .unwrap();
    assert!(reference.region_telemetry.is_none());
    assert_eq!(reference.cost.execute_ns, 37);
    assert_eq!(reference.cost.total_ns, 37);
    assert_eq!(
        reference.additive,
        Some(AdditiveCost {
            activation_setup_ns: 11,
            activation_variable_ns_per_query: 13,
            region_setup_ns: 0,
            variable_ns_per_visit: 0,
        }),
    );
}

#[test]
fn reference_only_candidate_rejects_regional_measurement_contract() {
    let report = empty_report();
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 0),
            2,
            "contradictory-reference",
        )
        .requiring_region_telemetry()
        .as_reference_only(),
    );
    assert_eq!(
        PlacementPlanner
            .candidates_with_environment_and_cost(
                &report,
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                &PaperIndis2026,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::UnmodeledGlobalConstraint,
    );
}

#[test]
fn reference_only_candidate_is_retained_but_never_locally_selected() {
    let report = empty_report();
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target_cost(Target::Wasm, 1),
            1,
            "paper-reference",
        )
        .as_reference_only(),
    );
    let error = PlacementPlanner
        .plan_with_candidates_and_environment_and_cost(
            &report,
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            &PaperIndis2026,
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TargetIneligible);
}

#[test]
fn selects_eligible_minimum() {
    let report = empty_report();
    let mut costs = CostModel::new(target_cost(Target::Wasm, 20)).unwrap();
    costs.insert(target_cost(Target::Ebpf, 5));
    let plan = PlacementPlanner
        .plan(&report, &costs, Workload::queries(8))
        .unwrap();
    assert_eq!(plan.target, Target::Ebpf);
    assert_eq!(plan.cost.total_ns, 40);
}

#[test]
fn refines_placement_with_verified_exact_clock_timing() {
    let target = "xilinx-alveo-u250-250mhz";
    let report = static_clock_report(target);
    let mut costs = CostModel::new(target_cost(Target::Wasm, 8)).unwrap();
    costs.insert(target_cost(Target::Verilog(String::from(target)), 50));

    let plan = PlacementPlanner
        .plan_with_environment(
            &report,
            &costs,
            Workload::queries(1),
            &fpga_environment(target),
        )
        .unwrap();

    assert_eq!(plan.target, Target::Verilog(String::from(target)));
    assert_eq!(plan.cost.execute_ns, 4);
}

#[test]
fn complete_activation_measurement_is_not_replaced_by_region_clock() {
    let target = "xilinx-alveo-u250-250mhz";
    let verilog = Target::Verilog(String::from(target));
    let report = static_clock_report(target);
    let measured = target_cost(verilog.clone(), 50);
    let mut costs = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    costs.insert(measured.clone());
    costs.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::VerilogDevice,
            measured,
            1,
            "complete-device-path",
        )
        .with_activation_execution(),
    );
    let mut environment = fpga_environment(target);

    let configured = PlacementPlanner
        .plan_with_environment(
            &report,
            &costs,
            Workload::queries(1),
            &environment,
        )
        .unwrap();
    assert!(configured.activation_execution);
    assert_eq!(configured.cost.execute_ns, 50);
    assert_eq!(
        configured.additive,
        Some(AdditiveCost {
            activation_setup_ns: 0,
            activation_variable_ns_per_query: 50,
            region_setup_ns: 0,
            variable_ns_per_visit: 0,
        })
    );

    environment.telemetry.push(TelemetrySample {
        sequence: 1,
        origin: MetricOrigin::External,
        kind: MetricKind::ExecutionNsPerQuery,
        target: verilog,
        device: Some(String::from("fpga0")),
        value: 20,
    });
    let observed = PlacementPlanner
        .plan_with_environment(
            &report,
            &costs,
            Workload::queries(1),
            &environment,
        )
        .unwrap();
    assert!(observed.activation_execution);
    assert_eq!(observed.cost.execute_ns, 20);
    assert_eq!(
        observed.additive,
        Some(AdditiveCost {
            activation_setup_ns: 0,
            activation_variable_ns_per_query: 20,
            region_setup_ns: 0,
            variable_ns_per_visit: 0,
        })
    );
}

#[test]
fn telemetry_overrides_verified_static_clock_prediction() {
    let target = "xilinx-alveo-u250-250mhz";
    let verilog = Target::Verilog(String::from(target));
    let report = static_clock_report(target);
    let mut costs = CostModel::new(target_cost(Target::Wasm, 8)).unwrap();
    costs.insert(target_cost(verilog.clone(), 50));
    let mut environment = fpga_environment(target);
    environment.telemetry.push(TelemetrySample {
        sequence: 1,
        origin: MetricOrigin::External,
        kind: MetricKind::ExecutionNsPerQuery,
        target: verilog,
        device: None,
        value: 20,
    });

    let plan = PlacementPlanner
        .plan_with_environment(
            &report,
            &costs,
            Workload::queries(1),
            &environment,
        )
        .unwrap();

    assert_eq!(plan.target, Target::Wasm);
    assert_eq!(plan.cost.execute_ns, 8);
}

#[test]
fn selects_the_lowest_cost_dra_device() {
    let report = empty_report();
    let mut costs = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    costs.insert(target_cost(Target::Cuda, 50));
    costs.insert(target_cost(Target::Cxl, 40));
    assert!(report.supports_target(&Target::Cxl));

    let mut devices = DeviceInventory::default();
    for id in ["gpu0", "gpu1"] {
        devices.insert(DeviceResource::new(
            id,
            DeviceClass::Gpu,
            vec![Target::Cuda],
        ));
    }
    devices.insert(DeviceResource::new(
        "cxl0",
        DeviceClass::Cxl,
        vec![Target::Cxl],
    ));
    let mut telemetry = TelemetrySnapshot::default();
    for (device, value) in [("gpu0", 30), ("gpu1", 5)] {
        telemetry.push(TelemetrySample {
            sequence: 1,
            origin: MetricOrigin::External,
            kind: MetricKind::ExecutionNsPerQuery,
            target: Target::Cuda,
            device: Some(String::from(device)),
            value,
        });
    }
    let environment = PlacementEnvironment {
        devices,
        telemetry,
        host_identity: None,
        host_available: true,
        kernel_runtime_fingerprint: None,
    };
    let plan = PlacementPlanner
        .plan_with_environment(
            &report,
            &costs,
            Workload::queries(1),
            &environment,
        )
        .unwrap();
    assert_eq!(plan.target, Target::Cuda);
    assert_eq!(plan.device.as_deref(), Some("gpu1"));
    assert_eq!(plan.cost.total_ns, 5);
}

#[test]
fn runtime_hint_overlays_execution_cost_for_matching_device() {
    let report = runtime_report(7);
    let mut costs = CostModel::new(target_cost(Target::Wasm, 20)).unwrap();
    costs.insert(target_cost(Target::Cuda, 50));
    let mut devices = DeviceInventory::default();
    for id in ["gpu0", "gpu1"] {
        devices.insert(DeviceResource::new(
            id,
            DeviceClass::Gpu,
            vec![Target::Cuda],
        ));
    }
    let mut telemetry = TelemetrySnapshot::default();
    for (sequence, key, device, value) in [
        (1, 7, "gpu0", 8),
        (2, 7, "gpu0", 4),
        (3, 8, "gpu0", 1),
        (4, 7, "gpu1", 6),
    ] {
        telemetry.push(TelemetrySample {
            sequence,
            origin: MetricOrigin::Runtime,
            kind: MetricKind::RuntimeHint(key),
            target: Target::Cuda,
            device: Some(String::from(device)),
            value,
        });
    }
    let plan = PlacementPlanner
        .plan_with_environment(
            &report,
            &costs,
            Workload::queries(3),
            &PlacementEnvironment {
                devices,
                telemetry,
                host_identity: None,
                host_available: true,
                kernel_runtime_fingerprint: None,
            },
        )
        .unwrap();
    assert_eq!(plan.target, Target::Cuda);
    assert_eq!(plan.device.as_deref(), Some("gpu0"));
    assert_eq!(plan.cost.execute_ns, 12);
}
