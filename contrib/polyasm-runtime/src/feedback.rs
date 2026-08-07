//! Live graph replanning from bounded, protocol-neutral telemetry epochs.

extern crate alloc;

use alloc::vec::Vec;

use polyasm_compiler::{
    AnalysisHints, GraphPartitioner,
    RuntimeFeedbackError as CompilerFeedbackError,
    RuntimeHintFeedback as CompilerFeedback,
    cost::{Cost, CostModel, Workload},
    environment::PlacementEnvironment,
    telemetry::MetricStream,
};

use crate::{
    GuestMemory, Host, HybridExecutor, RegionExecutor,
    error::{Error, ErrorKind},
};

/// A bounded telemetry, graph-planning, or plan-commit failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdaptiveError<E> {
    Planner(polyasm_compiler::Error),
    Runtime(Error),
    Telemetry(CompilerFeedbackError<E>),
}

/// One atomically committed JIT-like graph replanning decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdaptiveUpdate {
    affected_functions: Vec<u32>,
    invalidated_regions: usize,
    newest_sequence: u64,
}

impl AdaptiveUpdate {
    /// Returns function indices replanned in this epoch.
    #[inline]
    pub fn affected_functions(&self) -> &[u32] {
        &self.affected_functions
    }

    /// Returns compiled regions invalidated before plan replacement.
    #[inline]
    pub const fn invalidated_regions(&self) -> usize {
        self.invalidated_regions
    }

    /// Returns the greatest relevant observation sequence in this epoch.
    #[inline]
    pub const fn newest_sequence(&self) -> u64 {
        self.newest_sequence
    }
}

/// Connects normalized runtime profiles to a live hybrid executor.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuntimeOptimizer {
    feedback: CompilerFeedback,
}

impl RuntimeOptimizer {
    /// Creates an optimizer without runtime profiles.
    #[inline]
    pub const fn new() -> Self {
        Self {
            feedback: CompilerFeedback::new(),
        }
    }

    /// Returns the protocol-neutral runtime profiles currently in effect.
    #[inline]
    pub const fn feedback(&self) -> &CompilerFeedback {
        &self.feedback
    }

    /// Polls one bounded metric epoch and atomically replans affected graphs.
    #[allow(clippy::too_many_arguments)]
    pub fn refresh<S, C, H, M, R>(
        &mut self,
        executor: &mut HybridExecutor<H, M, R>,
        source: &mut S,
        model: &CostModel,
        workload: Workload,
        environment: &mut PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
    ) -> core::result::Result<Option<AdaptiveUpdate>, AdaptiveError<S::Error>>
    where
        S: MetricStream,
        C: Cost + ?Sized,
        H: Host,
        M: GuestMemory,
        R: RegionExecutor,
    {
        let mut candidate_environment = environment.clone();
        let mut candidate_feedback = self.feedback.clone();
        let update = candidate_feedback
            .ingest(
                &mut candidate_environment,
                source,
                executor.graph_module(),
                model,
            )
            .map_err(AdaptiveError::Telemetry)?;
        let Some(update) = update else {
            *environment = candidate_environment;
            self.feedback = candidate_feedback;
            return Ok(None);
        };

        let mut replacements = Vec::new();
        for &function in update.affected_functions() {
            let graph = executor
                .graph_module()
                .functions
                .get(function as usize)
                .ok_or_else(|| AdaptiveError::Runtime(invalid_feedback()))?;
            let plan = GraphPartitioner
                .plan_with_memory_and_cost(
                    graph,
                    hints,
                    model,
                    workload,
                    &candidate_environment,
                    executor.graph_module().memory_pages,
                    cost,
                )
                .map_err(AdaptiveError::Planner)?;
            replacements.push((function, plan));
        }
        let invalidated_regions = executor
            .replace_runtime_plans(replacements)
            .map_err(AdaptiveError::Runtime)?;
        *environment = candidate_environment;
        self.feedback = candidate_feedback;
        Ok(Some(AdaptiveUpdate {
            affected_functions: update.affected_functions().to_vec(),
            invalidated_regions,
            newest_sequence: update.newest_sequence(),
        }))
    }
}

const fn invalid_feedback() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::convert::Infallible;

    use polyasm::{Function, Hint, HintKind, Instruction, Module, ValueType};
    use polyasm_compiler::{
        AnalysisHints, PaperIndis2026, Region,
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
        RegionExecutor, Result, UnsupportedHost, Value,
    };

    struct Samples(Vec<TelemetrySample>);

    impl MetricStream for Samples {
        type Error = Infallible;

        fn next_sample(
            &mut self,
        ) -> core::result::Result<Option<TelemetrySample>, Self::Error>
        {
            Ok(self.0.pop())
        }
    }

    #[derive(Default)]
    struct RecordingRegion {
        invalidated: usize,
        invocations: usize,
    }

    impl RegionExecutor for RecordingRegion {
        fn invalidate(&mut self, regions: &[Region]) {
            self.invalidated = self.invalidated.saturating_add(regions.len());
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
    fn live_no_std_executor_replans_only_newer_relevant_epochs() {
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
        assert_eq!(executor.region_executor().invalidated, 0);

        let fallback = optimizer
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
        assert_eq!(fallback.affected_functions(), [0]);
        assert_eq!(fallback.invalidated_regions(), 1);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.last_stats().fallback_regions, 1);
        assert_eq!(executor.region_executor().invocations, 1);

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
        assert_eq!(offloaded.invalidated_regions(), 1);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.region_executor().invocations, 2);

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
        assert_eq!(executor.region_executor().invalidated, 2);
    }

    #[cfg(feature = "jit")]
    #[test]
    fn live_epochs_invalidate_and_recompile_precise_cranelift_regions() {
        use polyasm_compiler::target::NativeArchitecture;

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

        let fallback = optimizer
            .refresh(
                &mut executor,
                &mut Samples(vec![sample(1, 91, native.clone(), 200)]),
                &model,
                Workload::queries(1),
                &mut environment,
                AnalysisHints::default(),
                &PaperIndis2026,
            )
            .unwrap()
            .unwrap();
        assert_eq!(fallback.invalidated_regions(), 1);
        assert_eq!(executor.region_executor().cached_regions(), 0);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.last_stats().fallback_regions, 1);
        assert_eq!(executor.region_executor().compile_count(), 1);

        let stale = optimizer
            .refresh(
                &mut executor,
                &mut Samples(vec![sample(1, 91, native.clone(), 1)]),
                &model,
                Workload::queries(1),
                &mut environment,
                AnalysisHints::default(),
                &PaperIndis2026,
            )
            .unwrap();
        assert!(stale.is_none());

        let native_update = optimizer
            .refresh(
                &mut executor,
                &mut Samples(vec![sample(2, 91, native.clone(), 1)]),
                &model,
                Workload::queries(1),
                &mut environment,
                AnalysisHints::default(),
                &PaperIndis2026,
            )
            .unwrap()
            .unwrap();
        assert_eq!(native_update.newest_sequence(), 2);
        assert_eq!(native_update.invalidated_regions(), 1);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.region_executor().compile_count(), 2);

        let same_plan = optimizer
            .refresh(
                &mut executor,
                &mut Samples(vec![sample(3, 91, native.clone(), 1)]),
                &model,
                Workload::queries(1),
                &mut environment,
                AnalysisHints::default(),
                &PaperIndis2026,
            )
            .unwrap()
            .unwrap();
        assert_eq!(same_plan.invalidated_regions(), 0);
        assert_eq!(executor.region_executor().cached_regions(), 1);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.region_executor().compile_count(), 2);

        let duplicate = optimizer
            .refresh(
                &mut executor,
                &mut Samples(vec![sample(3, 91, native, 200)]),
                &model,
                Workload::queries(1),
                &mut environment,
                AnalysisHints::default(),
                &PaperIndis2026,
            )
            .unwrap();
        assert!(duplicate.is_none());
        assert_eq!(executor.region_executor().compile_count(), 2);
    }
}
