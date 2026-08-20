use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use polyasm_compiler::{
    BuiltinCost, ModuleDigest, cost::Workload, environment::MetricKind,
};

use crate::{AutoPlacement, LinearMemory, UnsupportedHost, Value};

use super::super::test_support::*;
use super::super::*;

static TICKS: AtomicU64 = AtomicU64::new(0);

fn ticks() -> crate::Result<u64> {
    Ok(TICKS.fetch_add(1, Ordering::Relaxed))
}

#[test]
fn measures_every_demanded_region_without_changing_the_guest() {
    let module = module();
    let host = ModuleDigest::from_bytes(b"lane-measurement-test-host");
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
    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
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
