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

/// The four things a global replan produces, named once because two functions
/// return exactly this shape and a mismatch between them would otherwise only
/// show up at the call site.
///
/// Demand evidence and roots travel with the plans rather than being recomputed
/// by the caller: they are what the plans were chosen against, and a caller
/// that rebuilt them could validate a plan against evidence it was not planned
/// from.
type GlobalReplacements = (
    Vec<u32>,
    Vec<::polytime_compiler::GraphPlan>,
    DemandEvidence,
    Vec<::polytime_compiler::DemandRoot>,
);

/// Normalizes a module's entry into the ordinal a replan compares against.
///
/// A module with no entry answers `u32::MAX` rather than failing, because a
/// library module is a legitimate replan subject; that sentinel is what the
/// caller's equality check compares to, so an entry that appeared or moved
/// during replanning is caught as `UnmodeledGlobalConstraint`. An entry that
/// names a function the module does not have is a broken module and fails
/// outright.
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

/// Replans every function against measurements taken from the running artifact.
///
/// Calls are specialized first so that the planner sees the same closed shapes
/// the measurements were taken from -- planning the unspecialized module would
/// attribute counters to functions that no longer exist under that name. The
/// entry is checked against [`replan_entry`] before anything is applied,
/// because a replan is only a substitution if the module's shape did not move
/// underneath it.
///
/// Counters are validated before they are applied, not after: a counter set
/// that does not match the plans it is being folded into would otherwise
/// produce region costs that look measured and are not.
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

/// Replans against the demand roots the artifact already carries.
///
/// Cloning the roots out of the executor rather than borrowing them keeps the
/// executor immutably borrowed only for that moment, which is what lets the
/// caller hold the executor across the replan.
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

/// The same replan with roots supplied by the caller.
///
/// Split out because a caller that is testing a hypothetical root set must be
/// able to plan against it without first installing it on the executor; the
/// variant above is that call with the executor's own roots.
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

    /// All three cases in one test because the sentinel and the failure are
    /// easy to confuse: `None` must not become an error and an out-of-range
    /// `Some` must not become the sentinel. Either confusion makes a replan
    /// silently accept a module whose entry moved.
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
