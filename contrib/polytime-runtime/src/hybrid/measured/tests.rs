use alloc::{vec, vec::Vec};

use polytime_compiler::{
    AnalysisHints, CandidateAvailabilityReason, GlobalPlacementProof,
    WorkloadGeometry, cost::Workload, environment::PlacementEnvironment,
    target::Target,
};

use crate::{LinearMemory, UnsupportedHost, Value};

use super::super::*;
use crate::hybrid::test_support::{costs, module};

#[test]
fn measured_bootstrap_is_portable_nonoptimal_and_geometry_bound() {
    let module = module();
    let workload = Workload::queries(1);
    let geometry = WorkloadGeometry::new(
        workload,
        "unit-input-none;queue-depth-1;path-entry",
    )
    .unwrap();
    let mut executor = HybridExecutor::with_parts_for_measured_bootstrap(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        UnsupportedRegionExecutor,
        &costs(),
        geometry,
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();

    assert!(!executor.placement_evidence().optimal);
    assert_eq!(
        executor.placement_evidence().proof,
        GlobalPlacementProof::PortableBootstrap,
    );
    assert!(executor.placement_evidence().paper.is_none());
    let preparations = executor.preparations();
    assert_eq!(preparations.len(), 6);
    assert!(
        preparations
            .iter()
            .all(|record| record.target == Target::Wasm)
    );
    let deferred = preparations
        .iter()
        .filter(|record| record.visits == 0)
        .collect::<Vec<_>>();
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].function, 0);
    assert!(!deferred[0].ready);
    assert_eq!(deferred[0].scope, None);
    let reached = preparations
        .iter()
        .filter(|record| record.visits != 0)
        .collect::<Vec<_>>();
    assert_eq!(reached.len(), 5);
    assert!(reached.iter().all(|record| {
        record.function == 1
            && record.visits == 1
            && record.ready
            && record.scope == Some(ExecutionScope::UserSpace)
    }));
    assert!(executor.candidate_availability().iter().all(|record| {
        if record.activation.target == Target::Wasm {
            record.available
        } else {
            !record.available
                && record.reason
                    == CandidateAvailabilityReason::BootstrapDeferred
        }
    }));

    assert_eq!(executor.invoke_entry_owned(&[]), Ok(vec![Value::i64(42)]));
    let snapshot = executor.measured_demand_snapshot().unwrap();
    assert_eq!(snapshot.geometry(), geometry);
    assert_eq!(snapshot.module_id(), executor.module_id());
    assert_eq!(snapshot.plan_epoch(), executor.plan_epoch());
}
