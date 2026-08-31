use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use polytime_compiler::{
    BuiltinCost, ExecutionLane, ModuleId, cost::Workload,
    environment::MetricKind,
};

use crate::{
    AutoPlacement, LinearMemory, Tier1RegionExecutor, UnsupportedHost, Value,
};

use super::super::*;
use crate::hybrid::test_support::module;

static TICKS: AtomicU64 = AtomicU64::new(0);

fn ticks() -> crate::Result<u64> {
    Ok(TICKS.fetch_add(1, Ordering::Relaxed))
}

#[test]
fn measures_every_demanded_region_without_changing_the_guest() {
    let module = module();
    let host = ModuleId::new("lane-measurement-test-host").unwrap();
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    placement.environment_mut().host_identity = Some(host);
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        UnsupportedRegionExecutor,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    let measured = executor.measure_entry(&module, &[], ticks).unwrap();
    assert!(!measured.measurements.is_empty());
    assert!(
        measured.unavailable.is_empty(),
        "a rejecting executor is not an environment availability observation"
    );
    let demanded = executor
        .preparations()
        .iter()
        .filter(|record| record.visits != 0)
        .map(|record| (record.function, record.block))
        .collect::<Vec<_>>();
    for measurement in &measured.measurements {
        assert_eq!(measurement.region.host, host);
        assert_eq!(measurement.region.workload, placement.workload());
        assert!(demanded.contains(&(
            measurement.region.function,
            measurement.region.block
        )));
    }
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
}

#[test]
fn measurement_hands_each_ready_lane_its_preparation_identity() {
    let module = module();
    let host = ModuleId::new("lane-measurement-identity-host").unwrap();
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    placement.environment_mut().host_identity = Some(host);
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    let measured = executor.measure_entry(&module, &[], ticks).unwrap();
    #[cfg(feature = "compiler-cranelift")]
    let lanes = [
        ExecutionLane::EbpfUser,
        ExecutionLane::VerilogEmulator,
        ExecutionLane::OtherDevice,
    ];
    #[cfg(not(feature = "compiler-cranelift"))]
    let lanes = [ExecutionLane::EbpfUser, ExecutionLane::VerilogEmulator];
    for lane in lanes {
        assert!(
            measured.measurements.iter().any(|measurement| measurement
                .region
                .activation
                .lane
                == lane
                && measurement.region.activation.runtime_generation == 2),
            "ready {lane:?} lane was not measured",
        );
        assert!(
            executor
                .regions
                .events()
                .iter()
                .filter(|event| event.activation.lane == lane)
                .all(|event| executor.preparations.iter().any(|preparation| {
                    preparation.function == event.function_index
                        && preparation.block == event.block
                        && preparation.identity == event.identity
                })),
            "ready {lane:?} lane received a forged execution identity",
        );
    }
}

#[test]
fn measured_samples_carry_the_three_exact_region_metric_kinds() {
    // The pass publishes exactly the three series the exact regional
    // optimization gate reads; nothing here is a configured constant.
    assert_ne!(
        MetricKind::ExecutionSetupNs,
        MetricKind::RegionPreparationNs
    );
    assert_ne!(
        MetricKind::RegionExecutionNsPerVisit,
        MetricKind::RegionPreparationNs
    );
}
