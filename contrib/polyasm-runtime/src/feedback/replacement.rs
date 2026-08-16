use alloc::vec::Vec;

use polyasm_compiler::{
    AnalysisHints, DemandEvidence, GuestPlacementPlanner,
    cost::{Cost, CostModel, Workload},
    environment::PlacementEnvironment,
    feedback::MeasuredDemandSnapshot,
    partition::apply_measured_region_counters,
    specialize_closed_calls, validate_measured_root_counters,
};

use crate::{GuestMemory, Host, HybridExecutor, RegionExecutor};

type GlobalReplacements = (
    Vec<u32>,
    Vec<polyasm_compiler::GraphPlan>,
    DemandEvidence,
    Vec<polyasm_compiler::DemandRoot>,
);

#[allow(clippy::too_many_arguments)]
pub(super) fn measured_replacements<C, H, M, R>(
    executor: &HybridExecutor<H, M, R>,
    model: &CostModel,
    workload: Workload,
    environment: &PlacementEnvironment,
    hints: AnalysisHints,
    cost: &C,
    snapshot: &MeasuredDemandSnapshot,
) -> polyasm_compiler::Result<(Vec<u32>, Vec<polyasm_compiler::GraphPlan>)>
where
    C: Cost + ?Sized,
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    let specialized = specialize_closed_calls(executor.source_graph_module())?;
    let candidate = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_measured_roots_for_artifact(
            &specialized,
            hints,
            model,
            workload,
            environment,
            cost,
            snapshot.roots(),
            executor.module_digest(),
        )?;
    let (entry, mut replacements, _demand, _roots) = candidate.into_parts();
    if entry
        != specialized.entry.ok_or(polyasm_compiler::Error::new(
            polyasm_compiler::ErrorKind::InvalidEntry,
        ))?
    {
        return Err(polyasm_compiler::Error::new(
            polyasm_compiler::ErrorKind::UnmodeledGlobalConstraint,
        ));
    }
    validate_measured_root_counters(
        &specialized,
        &replacements,
        snapshot.counters(),
        snapshot.roots(),
    )?;
    let affected_functions = (0..replacements.len())
        .map(|function| function as u32)
        .collect::<Vec<_>>();
    apply_measured_region_counters(
        &mut replacements,
        snapshot.counters(),
        workload.queries,
    )?;
    Ok((affected_functions, replacements))
}

pub(super) fn global_replacements<C, H, M, R>(
    executor: &HybridExecutor<H, M, R>,
    model: &CostModel,
    workload: Workload,
    environment: &PlacementEnvironment,
    hints: AnalysisHints,
    cost: &C,
) -> polyasm_compiler::Result<GlobalReplacements>
where
    C: Cost + ?Sized,
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    let roots = executor.placement_evidence().demand_roots.clone();
    global_replacements_with_roots(
        executor,
        model,
        workload,
        environment,
        hints,
        cost,
        &roots,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn global_replacements_with_roots<C, H, M, R>(
    executor: &HybridExecutor<H, M, R>,
    model: &CostModel,
    workload: Workload,
    environment: &PlacementEnvironment,
    hints: AnalysisHints,
    cost: &C,
    roots: &[polyasm_compiler::DemandRoot],
) -> polyasm_compiler::Result<GlobalReplacements>
where
    C: Cost + ?Sized,
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    let specialized = specialize_closed_calls(executor.source_graph_module())?;
    let candidate = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &specialized,
            hints,
            model,
            workload,
            environment,
            cost,
            roots,
            executor.module_digest(),
        )?;
    let (entry, replacements, demand, roots) = candidate.into_parts();
    if entry
        != specialized.entry.ok_or(polyasm_compiler::Error::new(
            polyasm_compiler::ErrorKind::InvalidEntry,
        ))?
    {
        return Err(polyasm_compiler::Error::new(
            polyasm_compiler::ErrorKind::UnmodeledGlobalConstraint,
        ));
    }
    let affected_functions = (0..replacements.len())
        .map(|function| function as u32)
        .collect();
    Ok((affected_functions, replacements, demand, roots))
}
