use core::convert::Infallible;

use polytime_compiler::{
    AnalysisHints, DemandEvidence,
    cost::{Cost, CostModel, Workload},
    environment::PlacementEnvironment,
    feedback::MeasuredDemandSnapshot,
};

use crate::{
    GuestMemory, Host, HybridExecutor, RegionExecutor,
    feedback::{
        optimizer::RuntimeOptimizer,
        replacement::measured_replacements,
        types::{AdaptiveError, AdaptiveUpdate, invalid_feedback},
    },
    hybrid::RuntimePlanReplacement,
};

impl RuntimeOptimizer {
    /// Atomically replans from one complete, execution-bound visit snapshot.
    ///
    /// Stale epochs, a different serialized module, or an incomplete region
    /// multiset fail before executor state is changed. Zero-visit reachable
    /// regions remain explicit inputs to the global exact solve.
    #[allow(clippy::too_many_arguments)]
    pub fn replan_measured<C, H, M, R>(
        &self,
        executor: &mut HybridExecutor<H, M, R>,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
        snapshot: &MeasuredDemandSnapshot,
    ) -> ::core::result::Result<AdaptiveUpdate, AdaptiveError<Infallible>>
    where
        C: Cost + ?Sized,
        H: Host,
        M: GuestMemory,
        R: RegionExecutor,
    {
        if snapshot.module_id() != executor.module_id()
            || snapshot.plan_epoch() != executor.plan_epoch()
            || snapshot.geometry() != executor.workload_geometry()
            || snapshot.geometry().workload() != workload
            || workload.queries != 1
        {
            return Err(AdaptiveError::Runtime(invalid_feedback()));
        }
        let (affected_functions, replacements) = measured_replacements(
            executor,
            model,
            workload,
            environment,
            hints,
            cost,
            snapshot,
        )
        .map_err(AdaptiveError::Planner)?;
        let equation = cost
            .equation()
            .ok_or_else(|| AdaptiveError::Runtime(invalid_feedback()))?;
        let invalidated_regions = executor
            .replace_runtime_plans(RuntimePlanReplacement {
                demand: DemandEvidence::Measured {
                    geometry: snapshot.geometry().dimensions(),
                    measured_regions: u32::try_from(snapshot.counters().len())
                        .map_err(|_| {
                            AdaptiveError::Runtime(invalid_feedback())
                        })?,
                    measured_visits: snapshot
                        .measured_visits()
                        .map_err(AdaptiveError::Planner)?,
                    module_id: snapshot.module_id(),
                    source_plan_epoch: snapshot.plan_epoch(),
                },
                demand_roots: snapshot.roots().to_vec(),
                equation,
                measured_counters: Some(snapshot.counters().to_vec()),
                plans: replacements,
                workload,
                workload_geometry: snapshot.geometry(),
            })
            .map_err(AdaptiveError::Runtime)?;
        Ok(AdaptiveUpdate {
            affected_functions,
            invalidated_regions,
            newest_sequence: 0,
        })
    }
}
