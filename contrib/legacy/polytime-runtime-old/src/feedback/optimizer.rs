use core::convert::Infallible;

use polytime_compiler::{
    AnalysisHints, RuntimeHintFeedback as CompilerFeedback, WorkloadGeometry,
    cost::{Cost, CostModel, Workload},
    environment::PlacementEnvironment,
};

use crate::{
    GuestMemory, Host, HybridExecutor, RegionExecutor,
    feedback::{
        replacement::global_replacements_with_roots,
        types::{AdaptiveError, AdaptiveUpdate, invalid_feedback},
    },
    hybrid::RuntimePlanReplacement,
};

/// Connects normalized runtime profiles to a live hybrid executor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeOptimizer {
    pub(crate) feedback: CompilerFeedback,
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

    /// Atomically replans every function after an exact workload change.
    #[allow(clippy::too_many_arguments)]
    pub fn replan<C, H, M, R>(
        &self,
        executor: &mut HybridExecutor<H, M, R>,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
    ) -> ::core::result::Result<AdaptiveUpdate, AdaptiveError<Infallible>>
    where
        C: Cost + ?Sized,
        H: Host,
        M: GuestMemory,
        R: RegionExecutor,
    {
        let roots = executor.placement_evidence().demand_roots.clone();
        self.replan_with_roots(
            executor,
            model,
            workload,
            environment,
            hints,
            cost,
            &roots,
        )
    }

    /// Atomically replans after both workload and its enforced root equation
    /// have been rebuilt by the caller.
    #[allow(clippy::too_many_arguments)]
    pub fn replan_with_roots<C, H, M, R>(
        &self,
        executor: &mut HybridExecutor<H, M, R>,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
        roots: &[::polytime_compiler::DemandRoot],
    ) -> ::core::result::Result<AdaptiveUpdate, AdaptiveError<Infallible>>
    where
        C: Cost + ?Sized,
        H: Host,
        M: GuestMemory,
        R: RegionExecutor,
    {
        let geometry = WorkloadGeometry::entry(workload)
            .map_err(AdaptiveError::Planner)?;
        self.replan_with_roots_and_geometry(
            executor,
            model,
            geometry,
            environment,
            hints,
            cost,
            roots,
        )
    }

    /// Atomically replans caller-declared roots while preserving an exact
    /// opaque workload/path geometry boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn replan_with_roots_and_geometry<C, H, M, R>(
        &self,
        executor: &mut HybridExecutor<H, M, R>,
        model: &CostModel,
        geometry: WorkloadGeometry,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
        roots: &[::polytime_compiler::DemandRoot],
    ) -> ::core::result::Result<AdaptiveUpdate, AdaptiveError<Infallible>>
    where
        C: Cost + ?Sized,
        H: Host,
        M: GuestMemory,
        R: RegionExecutor,
    {
        let workload = geometry.workload();
        let (affected_functions, replacements, demand, roots) =
            global_replacements_with_roots(
                executor,
                model,
                workload,
                environment,
                hints,
                cost,
                roots,
            )
            .map_err(AdaptiveError::Planner)?;
        let equation = cost
            .equation()
            .ok_or_else(|| AdaptiveError::Runtime(invalid_feedback()))?;
        let invalidated_regions = executor
            .replace_runtime_plans(RuntimePlanReplacement {
                demand,
                demand_roots: roots,
                equation,
                measured_counters: None,
                plans: replacements,
                workload,
                workload_geometry: geometry,
            })
            .map_err(AdaptiveError::Runtime)?;
        Ok(AdaptiveUpdate {
            affected_functions,
            invalidated_regions,
            newest_sequence: 0,
        })
    }
}
