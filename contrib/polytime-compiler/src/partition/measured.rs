use crate::{
    error::{Error, ErrorKind, Result},
    feedback::MeasuredRegionCounter,
};

use crate::partition::model::GraphPlan;

pub fn apply_measured_region_counters(
    graphs: &mut [GraphPlan],
    counters: &[MeasuredRegionCounter],
    queries: u64,
) -> Result<()> {
    if queries == 0 {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let expected = graphs
        .iter()
        .map(|graph| graph.regions.len())
        .try_fold(0_usize, usize::checked_add)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    if counters.len() != expected {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let mut measured = counters.to_vec();
    measured.sort_by_key(|counter| (counter.function, counter.block));
    if measured.windows(2).any(|pair| {
        pair[0].function == pair[1].function && pair[0].block == pair[1].block
    }) {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let mut measured = measured.into_iter();
    for (function, graph) in graphs.iter_mut().enumerate() {
        let function = u32::try_from(function)
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        for region in &mut graph.regions {
            let counter = measured.next().ok_or(
                Error::new(ErrorKind::UnmodeledGlobalConstraint)
                    .at_function(function)
                    .at_block(region.block),
            )?;
            if counter.function != function || counter.block != region.block {
                return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint)
                    .at_function(function)
                    .at_block(region.block));
            }
            region.visits = u128::from(counter.visits)
                .checked_mul(u128::from(queries))
                .ok_or(
                    Error::new(ErrorKind::ArithmeticOverflow)
                        .at_function(function)
                        .at_block(region.block),
                )?;
        }
    }
    if measured.next().is_some() {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    Ok(())
}

/// Replaces per-invocation CFG bounds with exact whole-workload demand.
///
/// `invocations[function]` is the checked number of times that function is
/// reached from the declared demand roots. Graphs must have been partitioned
/// with one query, so each existing region visit count is a per-invocation
/// bound. Unreachable functions remain in the exact candidate identity with
/// zero demand, but their selected regions are deferred rather than prepared.
pub(crate) fn apply_function_invocation_demand(
    graphs: &mut [&mut GraphPlan],
    invocations: &[u128],
) -> Result<()> {
    if graphs.len() != invocations.len() {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    for (function, (graph, &invocations)) in
        graphs.iter_mut().zip(invocations).enumerate()
    {
        for region in &mut graph.regions {
            region.visits = region.visits.checked_mul(invocations).ok_or(
                Error::new(ErrorKind::ArithmeticOverflow)
                    .at_function(function as u32)
                    .at_block(region.block),
            )?;
        }
    }
    Ok(())
}
