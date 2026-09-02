use polytime_compiler::{
    AnalysisHints, DemandEvidence,
    cost::{Cost, CostModel, Workload},
    environment::PlacementEnvironment,
    telemetry::MetricStream,
};

use crate::{
    GuestMemory, Host, HybridExecutor, RegionExecutor,
    feedback::{
        optimizer::RuntimeOptimizer,
        replacement::global_replacements,
        types::{AdaptiveError, AdaptiveUpdate, invalid_feedback},
    },
    hybrid::RuntimePlanReplacement,
};

impl RuntimeOptimizer {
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
    ) -> ::core::result::Result<Option<AdaptiveUpdate>, AdaptiveError<S::Error>>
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
                executor.source_graph_module(),
                model,
            )
            .map_err(AdaptiveError::Telemetry)?;
        let Some(update) = update else {
            *environment = candidate_environment;
            self.feedback = candidate_feedback;
            return Ok(None);
        };

        let equation = cost
            .equation()
            .ok_or_else(|| AdaptiveError::Runtime(invalid_feedback()))?;
        let geometry = executor.workload_geometry();
        if geometry.workload() != workload {
            return Err(AdaptiveError::Runtime(invalid_feedback()));
        }
        let (
            affected_functions,
            replacements,
            demand,
            roots,
            measured_counters,
        ) = match executor.placement_evidence().demand {
            // A cost-only telemetry epoch cannot relabel counters collected
            // under an older plan as if the current epoch had measured them.
            // The caller must execute the current plan completely and use
            // `replan_measured` with that fresh executor-bound snapshot.
            DemandEvidence::Measured { .. } => {
                return Err(AdaptiveError::Runtime(invalid_feedback()));
            }
            DemandEvidence::Conservative { .. } => {
                let (affected_functions, replacements, demand, roots) =
                    global_replacements(
                        executor,
                        model,
                        workload,
                        &candidate_environment,
                        hints,
                        cost,
                    )
                    .map_err(AdaptiveError::Planner)?;
                (affected_functions, replacements, demand, roots, None)
            }
            DemandEvidence::Bootstrap { .. } => {
                return Err(AdaptiveError::Runtime(invalid_feedback()));
            }
        };
        let invalidated_regions = executor
            .replace_runtime_plans(RuntimePlanReplacement {
                demand,
                demand_roots: roots,
                equation,
                measured_counters,
                plans: replacements,
                workload,
                workload_geometry: geometry,
            })
            .map_err(AdaptiveError::Runtime)?;
        *environment = candidate_environment;
        self.feedback = candidate_feedback;
        Ok(Some(AdaptiveUpdate {
            affected_functions,
            invalidated_regions,
            newest_sequence: update.newest_sequence(),
        }))
    }
}
