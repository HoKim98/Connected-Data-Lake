use alloc::vec::Vec;

use polytime_compiler::{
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
    Vec<::polytime_compiler::GraphPlan>,
    DemandEvidence,
    Vec<::polytime_compiler::DemandRoot>,
);

fn replan_entry(
    module: &::polytime_compiler::graph::Module,
) -> ::polytime_compiler::Result<u32> {
    match module.entry {
        Some(entry) if (entry as usize) < module.functions.len() => Ok(entry),
        None => Ok(u32::MAX),
        Some(_) => Err(::polytime_compiler::Error::new(
            ::polytime_compiler::ErrorKind::InvalidEntry,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn measured_replacements<C, H, M, R>(
    executor: &HybridExecutor<H, M, R>,
    model: &CostModel,
    workload: Workload,
    environment: &PlacementEnvironment,
    hints: AnalysisHints,
    cost: &C,
    snapshot: &MeasuredDemandSnapshot,
) -> ::polytime_compiler::Result<(Vec<u32>, Vec<::polytime_compiler::GraphPlan>)>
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
            executor.module_id(),
        )?;
    let (entry, mut replacements, _demand, _roots) = candidate.into_parts();
    if entry != replan_entry(&specialized)? {
        return Err(::polytime_compiler::Error::new(
            ::polytime_compiler::ErrorKind::UnmodeledGlobalConstraint,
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
) -> ::polytime_compiler::Result<GlobalReplacements>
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
    roots: &[::polytime_compiler::DemandRoot],
) -> ::polytime_compiler::Result<GlobalReplacements>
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
            executor.module_id(),
        )?;
    let (entry, replacements, demand, roots) = candidate.into_parts();
    if entry != replan_entry(&specialized)? {
        return Err(::polytime_compiler::Error::new(
            ::polytime_compiler::ErrorKind::UnmodeledGlobalConstraint,
        ));
    }
    let affected_functions = (0..replacements.len())
        .map(|function| function as u32)
        .collect();
    Ok((affected_functions, replacements, demand, roots))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polytime_compiler::graph::{
        BasicBlock, Function, Module, Signature, Terminator,
    };

    use crate::feedback::replacement::replan_entry;

    #[test]
    fn replan_entry_preserves_the_sentinel_and_rejects_an_invalid_ordinary_entry()
     {
        let mut function = Function::new("root", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let mut module = Module {
            functions: vec![function],
            entry: None,
            memory_pages: 1,
            debug: None,
        };

        assert_eq!(replan_entry(&module).unwrap(), u32::MAX);
        module.entry = Some(0);
        assert_eq!(replan_entry(&module).unwrap(), 0);
        module.entry = Some(1);
        assert_eq!(
            replan_entry(&module).unwrap_err().kind(),
            ::polytime_compiler::ErrorKind::InvalidEntry,
        );
    }
}
