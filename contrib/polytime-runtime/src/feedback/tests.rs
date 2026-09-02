use alloc::{vec, vec::Vec};
use core::convert::Infallible;

use polyasm::{
    ALWAYS_CAPABILITY_MASK, Function, Hint, HintKind, Instruction, Module,
    ValueType,
};
use polytime_compiler::{
    AnalysisHints, DemandEvidence, ExecutionLane, LaneTargetCost,
    MeasuredDemandSnapshot, MeasuredRegionCounter, ModuleId, PaperIndis2026,
    Region, WorkloadGeometry,
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    environment::{
        ActivationTelemetrySample, MetricKind, MetricOrigin,
        PlacementEnvironment, RegionTelemetrySample, TelemetrySample,
    },
    target::Target,
    telemetry::MetricStream,
};

use crate::{
    ExecutionScope, HybridExecutor, LinearMemory, RegionContext,
    RegionExecutor, RegionFailurePolicy, Result, UnsupportedHost, Value,
    feedback::RuntimeOptimizer,
};

/// Builds a function with every capability asserted, so the planner places it
/// on merit rather than declining it for want of a proof.
fn explicit_function(
    name: &str,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
) -> Function {
    let mut function = Function::new(name, params, result, registers, code);
    assert!(function.push_always_partition(ALWAYS_CAPABILITY_MASK));
    function
}

/// A collector that hands back plain samples and nothing else.
///
/// The counterpart to [`ExactSamples`]: between them the two cover a source
/// that publishes only the loose boundary and one that publishes only the exact
/// ones, which are priced by entirely different paths.
struct Samples(Vec<TelemetrySample>);

impl MetricStream for Samples {
    /// This collector cannot fail, so the error variant is uninhabited and the
    /// generic error path costs nothing to instantiate.
    type Error = Infallible;

    /// Pops from the back, so a test lists samples in the order it wants them
    /// drained rather than in reverse.
    fn next_sample(
        &mut self,
    ) -> ::core::result::Result<Option<TelemetrySample>, Self::Error> {
        Ok(self.0.pop())
    }
}

/// A collector that publishes only the two exact-identity boundaries.
#[derive(Default)]
struct ExactSamples {
    activation: Vec<ActivationTelemetrySample>,
    region: Vec<RegionTelemetrySample>,
}

impl MetricStream for ExactSamples {
    /// Also infallible, for the same reason.
    type Error = Infallible;

    /// Publishes nothing on the loose boundary. That is the point of this
    /// collector: a plan that moved must have moved on exact evidence, because
    /// there is no other kind here.
    fn next_sample(
        &mut self,
    ) -> ::core::result::Result<Option<TelemetrySample>, Self::Error> {
        Ok(None)
    }

    /// Drains the activation-scoped samples, which cover a whole invocation
    /// rather than one region.
    fn next_activation_sample(
        &mut self,
    ) -> ::core::result::Result<Option<ActivationTelemetrySample>, Self::Error>
    {
        Ok(self.activation.pop())
    }

    /// Drains the region-scoped samples. Kept apart from the activation ones
    /// because a region must never be priced from evidence that covers its
    /// neighbours' work as well.
    fn next_region_sample(
        &mut self,
    ) -> ::core::result::Result<Option<RegionTelemetrySample>, Self::Error>
    {
        Ok(self.region.pop())
    }
}

/// An executor that counts invocations and nothing else.
///
/// The count is what shows a replanned lane was actually entered, which the
/// plan's contents cannot say.
#[derive(Default)]
struct RecordingRegion {
    invocations: usize,
}

/// An executor with a real staged-versus-committed split and switchable
/// failures at prepare and at retain.
///
/// Staged is an `Option` so "begun and staged nothing" is distinguishable from
/// "never begun" -- the difference every rollback assertion here turns on. The
/// committed list records what was prepared, so a rolled-back replan can be
/// shown to have left it byte-identical.
#[derive(Default)]
struct TransactionalRegion {
    committed: Vec<(u32, u32, Target)>,
    fail_prepare: bool,
    fail_retain: bool,
    staged: Option<Vec<(u32, u32, Target)>>,
}

impl RegionExecutor for TransactionalRegion {
    /// Refuses a nested begin, then stages a copy of what is committed.
    ///
    /// Copying rather than starting empty is what makes a rollback observable
    /// as equality with the previous committed set rather than merely as a
    /// non-empty list.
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

    /// Promotes the staged set, which is the only point at which a replan
    /// becomes visible. Unwrapping is deliberate: committing without a
    /// begin is a runtime bug and should fail the test loudly rather than
    /// silently do nothing.
    fn commit_plan_update(&mut self) {
        self.committed = self.staged.take().unwrap();
    }

    /// Drops the staged set and leaves the committed one untouched, which is
    /// exactly what a failed replan has to preserve.
    fn rollback_plan_update(&mut self) {
        self.staged = None;
    }

    /// Fails when told to. Retain is the last step before commit, so a failure
    /// here is the case that must unwind a transaction already begun and
    /// prepared.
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

    /// Answers `Ready` for everything but wasm, so regions really are selected
    /// onto this executor and the transaction is actually exercised.
    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> ::polytime_compiler::CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            ::polytime_compiler::CandidateAvailabilityReason::InternalWasm
        } else {
            ::polytime_compiler::CandidateAvailabilityReason::Ready
        }
    }

    /// Records the prepared region into the staged set, or fails when told to.
    ///
    /// Recording into staged rather than committed is the whole contract: a
    /// preparation that was rolled back must leave no trace in what the
    /// executor reports as committed.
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

    /// `Fallback`, so an execution failure does not trap the guest and the test
    /// observes the plan rather than a stopped run.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    /// Answers a recognisable value, so a test can tell this lane ran from the
    /// result alone.
    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        _region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        out[0] = Value::i64(42);
        Ok(1)
    }
}

impl RegionExecutor for RecordingRegion {
    /// Succeeds; this recorder holds no transactional state.
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    /// Nothing to commit -- the invocation count is an observation, not state a
    /// transaction owns.
    fn commit_plan_update(&mut self) {}

    /// Accepts any region set; this recorder has no compiled state to narrow.
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// Answers `Ready` for everything but wasm, so replanned regions reach this
    /// recorder.
    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> ::polytime_compiler::CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            ::polytime_compiler::CandidateAvailabilityReason::InternalWasm
        } else {
            ::polytime_compiler::CandidateAvailabilityReason::Ready
        }
    }

    /// Always ready, so a region failing to run is never a preparation problem
    /// in these tests.
    fn prepare(
        &mut self,
        _function: u32,
        _scope: ExecutionScope,
        _region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        Ok(true)
    }

    /// `Fallback`, keeping a failure survivable.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    /// Counts the invocation and answers a recognisable value, which together
    /// show both that the lane was entered and that its result reached the
    /// caller.
    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        _region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        self.invocations = self.invocations.saturating_add(1);
        out[0] = Value::i64(42);
        Ok(1)
    }
}

/// A one-function guest carrying a runtime hint.
///
/// The hint is what telemetry keys against, so without it a sample would have
/// nothing in the module to attach to and every replan would decline for a
/// reason unrelated to the test.
fn module() -> Module {
    let mut function = explicit_function(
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

/// Builds one loose telemetry sample keyed to a runtime hint.
///
/// The sequence is explicit because ordering is what the optimizer uses to
/// reject stale epochs -- a helper that generated sequences would take that
/// choice away from the test.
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

/// A cost with a free boundary and no setup, so the only term that differs
/// between two targets is the one the test set.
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

/// Exact region telemetry must reach the solve and change what is committed.
///
/// Both halves are needed: evidence that arrives but changes nothing is
/// indistinguishable from evidence that never arrived.
#[test]
fn exact_region_telemetry_reaches_the_solve_and_moves_the_committed_lane() {
    let module = module();
    let host = ModuleId::new("runtime-region-inlet-host").unwrap();
    let mut model = CostModel::new(target(Target::Wasm, 100)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            target(Target::Wasm, 100),
            1,
            "region-inlet-test-fixed-memory",
        )
        .with_activation_execution()
        .as_reference_only(),
    );
    model.insert(target(Target::Ebpf, 1_000));
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::EbpfUser,
            target(Target::Ebpf, 0),
            2,
            "region-inclusive-test-v1",
        )
        .requiring_region_telemetry(),
    );
    let mut environment = PlacementEnvironment::local();
    environment.host_identity = Some(host);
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }

    // Nothing has been observed yet, so the exact regional lane is uncosted
    // and every committed region stays on the internal Wasm target. The
    // identities a collector must report are published here.
    assert!(
        executor
            .preparations()
            .iter()
            .all(|prepared| prepared.target == Target::Wasm)
    );
    let regions = executor
        .preparations()
        .iter()
        .flat_map(|prepared| prepared.candidates.iter())
        .filter(|candidate| candidate.lane == ExecutionLane::EbpfUser)
        .filter_map(|candidate| candidate.region_telemetry.clone())
        .collect::<Vec<_>>();
    assert!(!regions.is_empty());
    assert!(regions.iter().all(|region| {
        region.host == host && region.artifact == executor.module_id()
    }));

    let mut exact = ExactSamples::default();
    let mut sequence = 0_u64;
    for region in &regions {
        for (kind, activation) in [
            (MetricKind::ExecutionSetupNs, true),
            (MetricKind::RegionPreparationNs, false),
            (MetricKind::RegionExecutionNsPerVisit, false),
        ] {
            sequence += 1;
            if activation {
                exact.activation.push(ActivationTelemetrySample {
                    activation: region.activation.clone(),
                    host: Some(host),
                    kind,
                    origin: MetricOrigin::Runtime,
                    sequence,
                    value: 1,
                });
            } else {
                exact.region.push(RegionTelemetrySample {
                    region: region.clone(),
                    kind,
                    origin: MetricOrigin::Runtime,
                    sequence,
                    value: 1,
                });
            }
        }
    }

    let update = optimizer
        .refresh(
            &mut executor,
            &mut exact,
            &model,
            Workload::queries(1),
            &mut environment,
            AnalysisHints::default(),
            &PaperIndis2026,
        )
        .unwrap()
        .unwrap();
    assert_eq!(update.newest_sequence(), sequence);
    assert!(update.invalidated_regions() != 0);
    assert!(
        executor
            .preparations()
            .iter()
            .any(|prepared| prepared.target == Target::Ebpf)
    );
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }

    // The same epoch replayed is not newer, so no series gains a second,
    // ambiguous equal-sequence record and no plan is rebuilt.
    let mut replay = ExactSamples::default();
    for region in &regions {
        replay.region.push(RegionTelemetrySample {
            region: region.clone(),
            kind: MetricKind::RegionExecutionNsPerVisit,
            origin: MetricOrigin::Runtime,
            sequence: 1,
            value: 999,
        });
    }
    assert!(
        optimizer
            .refresh(
                &mut executor,
                &mut replay,
                &model,
                Workload::queries(1),
                &mut environment,
                AnalysisHints::default(),
                &PaperIndis2026,
            )
            .unwrap()
            .is_none()
    );
    assert!(
        executor
            .preparations()
            .iter()
            .any(|prepared| prepared.target == Target::Ebpf)
    );
}

/// A sample covering a whole target must not be folded into a closed region's
/// price.
///
/// It covers work that region did not do, so pricing with it charges a region
/// for its neighbours' time and every later placement inherits the error.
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

    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
    assert_eq!(executor.region_executor().invocations, 1);
    assert_eq!(executor.plan_epoch(), 1);
    assert!(executor.region_executions().iter().all(|execution| {
        execution.identity.invocation_id == 1
            && execution.identity.plan_epoch == 1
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
    assert_eq!(executor.last_stats().offloaded_regions, 1);
    assert_eq!(executor.region_executor().invocations, 2);
    assert!(executor.region_executions().iter().all(|execution| {
        execution.identity.invocation_id == 2
            && execution.identity.plan_epoch == 2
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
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

/// A measured replan must agree with the artifact on all four: module digest,
/// plan epoch, counter completeness, and the plan itself.
///
/// Any one of them mismatching means the measurements describe a different
/// program than the one being replanned, so the replan is refused rather than
/// applied to whatever is current.
#[test]
fn measured_replan_binds_digest_epoch_complete_counters_and_plan() {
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
    executor.invoke_wasm_entry_owned(&[]).unwrap();
    assert!(executor.measured_demand_snapshot().is_err());
    executor.invoke_entry_owned(&[]).unwrap();
    let measured = executor.measured_demand_snapshot().unwrap();
    assert_eq!(measured.module_id(), executor.module_id());
    assert_eq!(measured.plan_epoch(), 1);
    assert_eq!(measured.counters().len(), 1);
    assert_eq!(measured.counters()[0].visits, 1);
    let selected_activation = executor.preparations()[0].activation.clone();
    let conservative_plan = executor.placement_evidence().clone();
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
            module_id,
            source_plan_epoch: 1,
            ..
        } if module_id == executor.module_id()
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
    assert_ne!(executor.placement_evidence(), &conservative_plan);
    assert_eq!(executor.preparations()[0].activation, selected_activation);
    assert!(executor.measured_demand_snapshot().is_err());

    let zero = MeasuredDemandSnapshot::new(
        executor.module_id(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![::polytime_compiler::DemandRoot::measured(0, 1)],
        vec![MeasuredRegionCounter {
            block: 0,
            function: 0,
            visits: 0,
        }],
    );
    let measured_plan = executor.placement_evidence().clone();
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
    assert_eq!(executor.placement_evidence(), &measured_plan);
    assert_eq!(executor.preparations()[0].activation, selected_activation);

    let valid_counter = MeasuredRegionCounter {
        block: 0,
        function: 0,
        visits: 1,
    };
    let stale = MeasuredDemandSnapshot::new(
        executor.module_id(),
        executor.plan_epoch() - 1,
        executor.workload_geometry(),
        vec![::polytime_compiler::DemandRoot::measured(0, 1)],
        vec![valid_counter],
    );
    let wrong_module = MeasuredDemandSnapshot::new(
        ModuleId::new("different-module").unwrap(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![::polytime_compiler::DemandRoot::measured(0, 1)],
        vec![valid_counter],
    );
    let wrong_geometry = MeasuredDemandSnapshot::new(
        executor.module_id(),
        executor.plan_epoch(),
        WorkloadGeometry::new(Workload::queries(1), "different-path-geometry")
            .unwrap(),
        vec![::polytime_compiler::DemandRoot::measured(0, 1)],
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
        executor.module_id(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![::polytime_compiler::DemandRoot::measured(0, 1)],
        vec![],
    );
    let duplicate = MeasuredDemandSnapshot::new(
        executor.module_id(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![::polytime_compiler::DemandRoot::measured(0, 1)],
        vec![valid_counter, valid_counter],
    );
    let extra = MeasuredDemandSnapshot::new(
        executor.module_id(),
        executor.plan_epoch(),
        executor.workload_geometry(),
        vec![::polytime_compiler::DemandRoot::measured(0, 1)],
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

/// A failure at prepare must unwind all four: the plan, its evidence, the epoch
/// and the executor.
///
/// Restoring three of the four is the realistic bug -- the epoch in particular
/// is easy to leave advanced, and a later snapshot would then be judged stale
/// against an epoch nothing ever committed.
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

/// After a failed eviction the state must be byte-identical, not merely
/// equivalent.
///
/// Equality of the committed set is the strongest available check that nothing
/// was silently reordered or rebuilt, which a coarser assertion would let
/// through.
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

/// A new cost epoch must invalidate the affected compiled regions and cause
/// them to be recompiled.
///
/// Invalidating without recompiling would leave the plan naming code that no
/// longer exists; recompiling without invalidating would keep executing the
/// old code under a new plan.
#[cfg(feature = "compiler-cranelift")]
#[test]
fn explicit_cost_epochs_invalidate_and_recompile_precise_cranelift_regions() {
    use polytime_compiler::{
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

    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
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
