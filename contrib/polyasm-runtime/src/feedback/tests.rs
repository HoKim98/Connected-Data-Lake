use alloc::{vec, vec::Vec};
use core::convert::Infallible;

use polyasm::{Function, Hint, HintKind, Instruction, Module, ValueType};
use polyasm_compiler::{
    AnalysisHints, DemandEvidence, MeasuredDemandSnapshot,
    MeasuredRegionCounter, ModuleDigest, PaperIndis2026, Region,
    WorkloadGeometry,
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    environment::{
        MetricKind, MetricOrigin, PlacementEnvironment, TelemetrySample,
    },
    target::Target,
    telemetry::MetricStream,
};

use super::RuntimeOptimizer;
use crate::{
    ExecutionScope, HybridExecutor, LinearMemory, RegionContext,
    RegionExecutor, RegionFailurePolicy, Result, UnsupportedHost, Value,
};

struct Samples(Vec<TelemetrySample>);

impl MetricStream for Samples {
    type Error = Infallible;

    fn next_sample(
        &mut self,
    ) -> core::result::Result<Option<TelemetrySample>, Self::Error> {
        Ok(self.0.pop())
    }
}

#[derive(Default)]
struct RecordingRegion {
    invocations: usize,
}

#[derive(Default)]
struct TransactionalRegion {
    committed: Vec<(u32, u32, Target)>,
    fail_prepare: bool,
    fail_retain: bool,
    staged: Option<Vec<(u32, u32, Target)>>,
}

impl RegionExecutor for TransactionalRegion {
    fn begin_plan_update(&mut self) -> Result<()> {
        if self.staged.is_some() {
            return Err(crate::Error::new(
                crate::ErrorKind::InvalidModule,
                u32::MAX,
                u32::MAX,
            ));
        }
        self.staged = Some(self.committed.clone());
        Ok(())
    }

    fn commit_plan_update(&mut self) {
        self.committed = self.staged.take().unwrap();
    }

    fn rollback_plan_update(&mut self) {
        self.staged = None;
    }

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        if self.fail_retain {
            return Err(crate::Error::new(
                crate::ErrorKind::UnsupportedInstruction,
                u32::MAX,
                u32::MAX,
            ));
        }
        Ok(())
    }

    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> polyasm_compiler::CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            polyasm_compiler::CandidateAvailabilityReason::InternalWasm
        } else {
            polyasm_compiler::CandidateAvailabilityReason::Ready
        }
    }

    fn prepare(
        &mut self,
        function: u32,
        _scope: ExecutionScope,
        region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        if self.fail_prepare {
            return Err(crate::Error::new(
                crate::ErrorKind::UnsupportedInstruction,
                function,
                region.block(),
            ));
        }
        self.staged.as_mut().unwrap().push((
            function,
            region.block(),
            region.placement().target.clone(),
        ));
        Ok(true)
    }

    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        _region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        Ok(vec![Value::i64(42)])
    }
}

impl RegionExecutor for RecordingRegion {
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    fn commit_plan_update(&mut self) {}

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> polyasm_compiler::CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            polyasm_compiler::CandidateAvailabilityReason::InternalWasm
        } else {
            polyasm_compiler::CandidateAvailabilityReason::Ready
        }
    }

    fn prepare(
        &mut self,
        _function: u32,
        _scope: ExecutionScope,
        _region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        Ok(true)
    }

    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        _region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        self.invocations = self.invocations.saturating_add(1);
        Ok(vec![Value::i64(42)])
    }
}

fn module() -> Module {
    let mut function = Function::new(
        "adaptive",
        vec![],
        Some(ValueType::I64),
        vec![ValueType::I64],
        vec![
            Instruction::constant(ValueType::I64, 0, 42),
            Instruction::return_(ValueType::I64, 0),
        ],
    );
    function.push_hint(Hint::new(HintKind::Runtime, 0, 2, 91));
    let mut module = Module::new(1);
    module.push_function(function);
    module
}

fn sample(
    sequence: u64,
    key: u64,
    target: Target,
    value: u64,
) -> TelemetrySample {
    TelemetrySample {
        sequence,
        origin: MetricOrigin::KernelProbe,
        kind: MetricKind::RuntimeHint(key),
        target,
        device: None,
        value,
    }
}

fn target(target: Target, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query,
        },
    }
}

#[test]
fn target_wide_execution_samples_never_reprice_closed_regions() {
    let module = module();
    let mut model = CostModel::new(target(Target::Wasm, 100)).unwrap();
    model.insert(target(Target::Ebpf, 1));
    let mut environment = PlacementEnvironment::local();
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        RecordingRegion::default(),
        &model,
        Workload::queries(1),
        &environment,
        AnalysisHints::default(),
    )
    .unwrap();
    let mut optimizer = RuntimeOptimizer::new();

    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.region_executor().invocations, 1);
    assert_eq!(executor.plan_epoch(), 1);
    assert!(executor.region_executions().iter().all(|execution| {
        execution.invocation_id == 1 && execution.plan_epoch == 1
    }));

    let irrelevant = optimizer
        .refresh(
            &mut executor,
            &mut Samples(vec![sample(100, 92, Target::Ebpf, 1)]),
            &model,
            Workload::queries(1),
            &mut environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert!(irrelevant.is_none());

    let unchanged = optimizer
        .refresh(
            &mut executor,
            &mut Samples(vec![sample(1, 91, Target::Ebpf, 200)]),
            &model,
            Workload::queries(1),
            &mut environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.affected_functions(), [0]);
    assert_eq!(unchanged.invalidated_regions(), 0);
    assert_eq!(executor.plan_epoch(), 2);
    assert_eq!(executor.measured_counters(), None);
    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.last_stats().offloaded_regions, 1);
    assert_eq!(executor.region_executor().invocations, 2);
    assert!(executor.region_executions().iter().all(|execution| {
        execution.invocation_id == 2 && execution.plan_epoch == 2
    }));

    let stale = optimizer
        .refresh(
            &mut executor,
            &mut Samples(vec![sample(1, 91, Target::Ebpf, 1)]),
            &model,
            Workload::queries(1),
            &mut environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert!(stale.is_none());

    let offloaded = optimizer
        .refresh(
            &mut executor,
            &mut Samples(vec![sample(2, 91, Target::Ebpf, 1)]),
            &model,
            Workload::queries(1),
            &mut environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap()
        .unwrap();
    assert_eq!(offloaded.newest_sequence(), 2);
    assert_eq!(offloaded.invalidated_regions(), 0);
    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.last_stats().offloaded_regions, 1);
    assert_eq!(executor.region_executor().invocations, 3);

    let unchanged = optimizer
        .refresh(
            &mut executor,
            &mut Samples(vec![sample(3, 91, Target::Ebpf, 1)]),
            &model,
            Workload::queries(1),
            &mut environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.invalidated_regions(), 0);
}

#[test]
fn measured_replan_binds_digest_epoch_complete_counters_and_fingerprint() {
    let module = module();
    let mut model = CostModel::new(target(Target::Wasm, 100)).unwrap();
    model.insert(target(Target::Ebpf, 10));
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        RecordingRegion::default(),
        &model,
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();
    assert!(executor.measured_demand_snapshot().is_err());
    executor.invoke_wasm_entry(&[]).unwrap();
    assert!(executor.measured_demand_snapshot().is_err());
    executor.invoke_entry(&[]).unwrap();
    let measured = executor.measured_demand_snapshot().unwrap();
    assert_eq!(measured.module_digest(), executor.module_digest());
    assert_eq!(measured.plan_epoch(), 1);
    assert_eq!(measured.counters().len(), 1);
    assert_eq!(measured.counters()[0].visits, 1);
    let selected_activation = executor.preparations()[0].activation.clone();
    let conservative_fingerprint =
        executor.placement_evidence().plan_fingerprint;
    RuntimeOptimizer::new()
        .replan_measured(
            &mut executor,
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            &PaperIndis2026,
            &measured,
        )
        .unwrap();
    assert_eq!(executor.plan_epoch(), 2);
    // This test uses generic region-local costs, not explicit complete-path
    // observations, so it must never relabel them as INDIS paper evidence.
    assert!(executor.placement_evidence().paper.is_none());
    assert!(matches!(
        executor.placement_evidence().demand,
        DemandEvidence::Measured {
            module_digest,
            source_plan_epoch: 1,
            ..
        } if module_digest == executor.module_digest()
    ));
    let before_measured_refresh = executor.placement_evidence().clone();
    let before_measured_environment = PlacementEnvironment::local();
    let mut measured_environment = PlacementEnvironment::local();
    assert!(
        RuntimeOptimizer::new()
            .refresh(
                &mut executor,
                &mut Samples(vec![sample(1, 91, Target::Ebpf, 1)]),
                &model,
                Workload::queries(1),
                &mut measured_environment,
                AnalysisHints::default(),
                &PaperIndis2026,
            )
            .is_err()
    );
    assert_eq!(executor.plan_epoch(), 2);
    assert_eq!(executor.measured_counters(), Some(measured.counters()),);
    assert!(matches!(
        executor.placement_evidence().demand,
        DemandEvidence::Measured {
            source_plan_epoch: 1,
            ..
        }
    ));
    assert_eq!(executor.placement_evidence(), &before_measured_refresh,);
    assert_eq!(measured_environment, before_measured_environment);
    assert_ne!(
        executor.placement_evidence().plan_fingerprint,
        conservative_fingerprint,
    );
    assert_eq!(executor.preparations()[0].activation, selected_activation);
    assert!(executor.measured_demand_snapshot().is_err());

    let zero = MeasuredDemandSnapshot::new(
        executor.module_digest(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![polyasm_compiler::DemandRoot::measured(0, 1)],
        vec![MeasuredRegionCounter {
            block: 0,
            function: 0,
            visits: 0,
        }],
    );
    let measured_fingerprint = executor.placement_evidence().plan_fingerprint;
    assert!(
        RuntimeOptimizer::new()
            .replan_measured(
                &mut executor,
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                AnalysisHints::default(),
                &PaperIndis2026,
                &zero,
            )
            .is_err()
    );
    assert_eq!(
        executor.placement_evidence().plan_fingerprint,
        measured_fingerprint,
    );
    assert_eq!(executor.preparations()[0].activation, selected_activation);

    let valid_counter = MeasuredRegionCounter {
        block: 0,
        function: 0,
        visits: 1,
    };
    let stale = MeasuredDemandSnapshot::new(
        executor.module_digest(),
        executor.plan_epoch() - 1,
        executor.workload_geometry(),
        vec![polyasm_compiler::DemandRoot::measured(0, 1)],
        vec![valid_counter],
    );
    let wrong_module = MeasuredDemandSnapshot::new(
        ModuleDigest::from_bytes(b"different-module"),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![polyasm_compiler::DemandRoot::measured(0, 1)],
        vec![valid_counter],
    );
    let wrong_geometry = MeasuredDemandSnapshot::new(
        executor.module_digest(),
        executor.plan_epoch(),
        WorkloadGeometry::new(Workload::queries(1), b"different-path-geometry")
            .unwrap(),
        vec![polyasm_compiler::DemandRoot::measured(0, 1)],
        vec![valid_counter],
    );
    for invalid in [&stale, &wrong_module, &wrong_geometry] {
        assert!(matches!(
            RuntimeOptimizer::new().replan_measured(
                &mut executor,
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                AnalysisHints::default(),
                &PaperIndis2026,
                invalid,
            ),
            Err(super::AdaptiveError::Runtime(_)),
        ));
    }
    let missing = MeasuredDemandSnapshot::new(
        executor.module_digest(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![polyasm_compiler::DemandRoot::measured(0, 1)],
        vec![],
    );
    let duplicate = MeasuredDemandSnapshot::new(
        executor.module_digest(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![polyasm_compiler::DemandRoot::measured(0, 1)],
        vec![valid_counter, valid_counter],
    );
    let extra = MeasuredDemandSnapshot::new(
        executor.module_digest(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![polyasm_compiler::DemandRoot::measured(0, 1)],
        vec![MeasuredRegionCounter {
            block: 99,
            function: 0,
            visits: 1,
        }],
    );
    for invalid in [&missing, &duplicate, &extra] {
        assert!(matches!(
            RuntimeOptimizer::new().replan_measured(
                &mut executor,
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
                AnalysisHints::default(),
                &PaperIndis2026,
                invalid,
            ),
            Err(super::AdaptiveError::Planner(_)),
        ));
    }
}

#[test]
fn failed_global_prepare_rolls_back_plan_evidence_epoch_and_executor() {
    let module = module();
    let mut model = CostModel::new(target(Target::Wasm, 100)).unwrap();
    model.insert(target(Target::Ebpf, 1));
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        TransactionalRegion::default(),
        &model,
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();
    let committed = executor.region_executor().committed.clone();
    let evidence = executor.placement_evidence().clone();
    let epoch = executor.plan_epoch();
    let preparations = executor.preparations().to_vec();
    let availability = executor.candidate_availability().to_vec();
    executor.region_executor_mut().fail_prepare = true;

    let error = RuntimeOptimizer::new()
        .replan(
            &mut executor,
            &model,
            Workload::queries(2),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap_err();
    assert!(matches!(error, super::AdaptiveError::Runtime(_)));
    assert_eq!(executor.region_executor().committed, committed);
    assert!(executor.region_executor().staged.is_none());
    assert_eq!(executor.placement_evidence(), &evidence);
    assert_eq!(executor.plan_epoch(), epoch);
    assert_eq!(executor.preparations(), preparations);
    assert_eq!(executor.candidate_availability(), availability);
}

#[test]
fn failed_precise_eviction_rolls_back_byte_identical_global_state() {
    let module = module();
    let mut model = CostModel::new(target(Target::Wasm, 100)).unwrap();
    model.insert(target(Target::Ebpf, 1));
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        TransactionalRegion::default(),
        &model,
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();
    let committed = executor.region_executor().committed.clone();
    let evidence = executor.placement_evidence().clone();
    let epoch = executor.plan_epoch();
    let preparations = executor.preparations().to_vec();
    let availability = executor.candidate_availability().to_vec();
    executor.region_executor_mut().fail_retain = true;

    let error = RuntimeOptimizer::new()
        .replan(
            &mut executor,
            &model,
            Workload::queries(2),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap_err();
    assert!(matches!(error, super::AdaptiveError::Runtime(_)));
    assert_eq!(executor.region_executor().committed, committed);
    assert!(executor.region_executor().staged.is_none());
    assert_eq!(executor.placement_evidence(), &evidence);
    assert_eq!(executor.plan_epoch(), epoch);
    assert_eq!(executor.preparations(), preparations);
    assert_eq!(executor.candidate_availability(), availability);
}

#[cfg(feature = "jit")]
#[test]
fn explicit_cost_epochs_invalidate_and_recompile_precise_cranelift_regions() {
    use polyasm_compiler::{
        ExecutionLane, LaneTargetCost, target::NativeArchitecture,
    };

    let Some(architecture) = NativeArchitecture::current() else {
        return;
    };
    let module = module();
    let native = Target::Native(architecture);
    let mut model = CostModel::new(target(Target::Wasm, 100)).unwrap();
    model.insert(target(native.clone(), 1));
    let mut environment = PlacementEnvironment::local();
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        crate::NativeRegionExecutor::new(),
        &model,
        Workload::queries(1),
        &environment,
        AnalysisHints::default(),
    )
    .unwrap();
    let mut optimizer = RuntimeOptimizer::new();

    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.region_executor().compile_count(), 1);
    assert_eq!(executor.region_executor().cached_regions(), 1);

    let irrelevant = optimizer
        .refresh(
            &mut executor,
            &mut Samples(vec![sample(100, 92, native.clone(), 1)]),
            &model,
            Workload::queries(1),
            &mut environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert!(irrelevant.is_none());
    assert_eq!(executor.region_executor().cached_regions(), 1);

    let mut fallback_model = CostModel::new(target(Target::Wasm, 1)).unwrap();
    fallback_model.insert(target(native.clone(), 200));
    let fallback = optimizer
        .replan(
            &mut executor,
            &fallback_model,
            Workload::queries(1),
            &environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert_eq!(fallback.invalidated_regions(), 1);
    assert_eq!(executor.region_executor().cached_regions(), 0);
    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.last_stats().fallback_regions, 1);
    assert_eq!(executor.region_executor().compile_count(), 1);

    let same_fallback = optimizer
        .replan(
            &mut executor,
            &fallback_model,
            Workload::queries(1),
            &environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert_eq!(same_fallback.invalidated_regions(), 0);

    let native_update = optimizer
        .replan(
            &mut executor,
            &model,
            Workload::queries(1),
            &environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert_eq!(native_update.newest_sequence(), 0);
    assert_eq!(native_update.invalidated_regions(), 1);
    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.last_stats().offloaded_regions, 1);
    assert_eq!(executor.region_executor().compile_count(), 2);

    let same_plan = optimizer
        .replan(
            &mut executor,
            &model,
            Workload::queries(1),
            &environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert_eq!(same_plan.invalidated_regions(), 0);
    assert_eq!(executor.region_executor().cached_regions(), 1);
    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.region_executor().compile_count(), 2);

    let mut generation_model = model.clone();
    generation_model.insert_lane(LaneTargetCost::new(
        ExecutionLane::OtherDevice,
        target(native.clone(), 1),
        9,
        "native-generation-9",
    ));
    let generation = optimizer
        .replan(
            &mut executor,
            &generation_model,
            Workload::queries(1),
            &environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert_eq!(generation.invalidated_regions(), 1);
    assert_eq!(executor.region_executor().cached_regions(), 1);
    assert_eq!(executor.region_executor().compile_count(), 3);
    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert!(executor.preparations().iter().any(|preparation| {
        preparation.target == native
            && preparation.candidates.iter().any(|candidate| {
                candidate.activation.runtime_generation == 9
                    && candidate.activation.transport == "native-generation-9"
            })
    }));

    let same_generation = optimizer
        .replan(
            &mut executor,
            &generation_model,
            Workload::queries(1),
            &environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap();
    assert_eq!(same_generation.invalidated_regions(), 0);
    assert_eq!(executor.region_executor().compile_count(), 3);
}
