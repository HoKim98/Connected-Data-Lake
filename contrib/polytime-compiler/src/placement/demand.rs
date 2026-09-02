extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};

use crate::{
    cost::Workload,
    error::{Error, ErrorKind, Result},
    feedback::MeasuredRegionCounter,
    graph::{Instruction, Module},
    partition::GraphPlan,
    placement::{DemandRoot, DemandRootProvenance, FunctionPlacement},
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum RootMode {
    Measured,
    Static,
}

pub(super) fn normalize_roots(
    module: &Module,
    roots: &[DemandRoot],
    workload: Workload,
    mode: RootMode,
) -> Result<Vec<DemandRoot>> {
    if roots.is_empty() {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let mut normalized = roots.to_vec();
    normalized.sort_unstable_by_key(|root| root.function);
    let mut roots = Vec::<DemandRoot>::new();
    for root in normalized {
        if root.invocations_per_query == 0
            || root.function.to_usize() >= module.functions.len()
            || (root.provenance == DemandRootProvenance::EntryOnce
                && module.entry != Some(root.function))
            || !valid_root_provenance(root, workload, mode)?
        {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        if roots
            .last()
            .is_some_and(|previous| previous.function == root.function)
        {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        roots.push(root);
    }
    Ok(roots)
}

fn valid_root_provenance(
    root: DemandRoot,
    workload: Workload,
    mode: RootMode,
) -> Result<bool> {
    match (mode, root.provenance) {
        (RootMode::Static, DemandRootProvenance::EntryOnce) => {
            Ok(root.invocations_per_query == 1)
        }
        (
            RootMode::Static,
            DemandRootProvenance::EnforcedUpperBound {
                calls_per_unit,
                equation_name,
                equation_version,
                fixed_calls,
                input_units,
                workload_input_bytes_per_query,
            },
        ) => {
            if equation_name.is_empty()
                || equation_version == 0
                || workload_input_bytes_per_query
                    != workload.input_bytes_per_query
            {
                return Ok(false);
            }
            let expected = input_units
                .checked_mul(calls_per_unit)
                .and_then(|value| value.checked_add(fixed_calls))
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            Ok(expected == root.invocations_per_query)
        }
        (RootMode::Measured, DemandRootProvenance::MeasuredComplete) => {
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Validates that measured top-level roots and exact region counters describe
/// the same completed execution multiset.
///
/// Each reached call instruction contributes its containing region's visit
/// count to the callee invocation count. The claimed top-level roots supply
/// the remaining invocations. Comparing that sum with every function entry
/// counter rejects omitted lifecycle roots, invented roots, and entry-header
/// loops that cannot be disambiguated without edge counters.
pub fn validate_measured_root_counters(
    module: &Module,
    graphs: &[GraphPlan],
    counters: &[MeasuredRegionCounter],
    roots: &[DemandRoot],
) -> Result<()> {
    if graphs.len() != module.functions.len() {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let roots = normalize_roots(
        module,
        roots,
        Workload::queries(1),
        RootMode::Measured,
    )?;
    let expected = graphs
        .iter()
        .map(|graph| graph.regions().len())
        .try_fold(0_usize, usize::checked_add)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    if counters.len() != expected {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let mut counters = counters.to_vec();
    counters.sort_unstable_by_key(|counter| (counter.function, counter.block));
    let mut cursor = 0_usize;
    for (function, graph) in graphs.iter().enumerate() {
        for region in graph.regions() {
            let counter = counters
                .get(cursor)
                .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
            if counter.function != function as u32
                || counter.block != region.block()
            {
                return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
            }
            cursor += 1;
        }
    }
    let mut invocations = vec![0_u128; module.functions.len()];
    for root in roots {
        let slot = invocations
            .get_mut(root.function.to_usize())
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        *slot = slot
            .checked_add(u128::from(root.invocations_per_query))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    for (caller, (function, graph)) in
        module.functions.iter().zip(graphs).enumerate()
    {
        for region in graph.regions() {
            let visits = counters
                .binary_search_by_key(
                    &(caller as u32, region.block()),
                    |counter| (counter.function, counter.block),
                )
                .ok()
                .and_then(|index| counters.get(index))
                .map(|counter| u128::from(counter.visits))
                .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
            let block = function
                .blocks
                .get(region.block().to_usize())
                .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
            for instruction in &block.instructions {
                let Instruction::Call { function, .. } = instruction else {
                    continue;
                };
                let callee = usize::try_from(*function).map_err(|_| {
                    Error::new(ErrorKind::UnmodeledGlobalConstraint)
                })?;
                let total = invocations
                    .get_mut(callee)
                    .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
                *total = total
                    .checked_add(visits)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            }
        }
    }
    for (function, graph) in graphs.iter().enumerate() {
        let entry = counters
            .binary_search_by_key(
                &(function as u32, graph.entry()),
                |counter| (counter.function, counter.block),
            )
            .ok()
            .and_then(|index| counters.get(index))
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        let counted = invocations
            .get(function)
            .copied()
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        if u128::from(entry.visits) != counted {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
    }
    Ok(())
}

pub(super) fn transitive_invocation_demand(
    module: &Module,
    functions: &[FunctionPlacement],
    roots: &[DemandRoot],
    queries: u64,
) -> Result<Vec<u128>> {
    if queries == 0 || functions.len() != module.functions.len() {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let count = module.functions.len();
    let mut edges = vec![Vec::<(usize, u128)>::new(); count];
    let mut reachable = vec![false; count];
    let mut pending = roots
        .iter()
        .map(|root| root.function.to_usize())
        .collect::<Vec<_>>();
    while let Some(caller) = pending.pop() {
        let seen = reachable
            .get_mut(caller)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        if ::core::mem::replace(seen, true) {
            continue;
        }
        let source = module
            .functions
            .get(caller)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        let placement = functions
            .get(caller)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        for region in placement.graph.regions() {
            let block = source.blocks.get(region.block().to_usize()).ok_or(
                Error::new(ErrorKind::InvalidControlFlow)
                    .at_function_index(caller)
                    .at_block(region.block()),
            )?;
            for instruction in &block.instructions {
                let Instruction::Call { function, .. } = instruction else {
                    continue;
                };
                let callee = usize::try_from(*function).map_err(|_| {
                    Error::new(ErrorKind::UnmodeledGlobalConstraint)
                })?;
                if callee >= count {
                    return Err(Error::new(
                        ErrorKind::UnmodeledGlobalConstraint,
                    ));
                }
                let outgoing = edges
                    .get_mut(caller)
                    .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
                if let Some((_, multiplier)) = outgoing
                    .iter_mut()
                    .find(|(existing, _)| *existing == callee)
                {
                    *multiplier = multiplier
                        .checked_add(region.visits())
                        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                } else {
                    outgoing.push((callee, region.visits()));
                }
                pending.push(callee);
            }
        }
        edges
            .get_mut(caller)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?
            .sort_unstable_by_key(|(callee, _)| *callee);
    }
    let mut indegree = vec![0_usize; count];
    for (caller, callees) in edges.iter().enumerate() {
        if !reachable.get(caller).copied().unwrap_or_default() {
            continue;
        }
        for &(callee, _) in callees {
            if reachable.get(callee).copied().unwrap_or_default() {
                let slot = indegree.get_mut(callee).ok_or(Error::new(
                    ErrorKind::UnmodeledGlobalConstraint,
                ))?;
                *slot = slot
                    .checked_add(1)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            }
        }
    }
    let mut demand = vec![0_u128; count];
    for root in roots {
        let visits = u128::from(root.invocations_per_query)
            .checked_mul(u128::from(queries))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let slot = demand
            .get_mut(root.function.to_usize())
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        *slot = slot
            .checked_add(visits)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    let mut processed = vec![false; count];
    let reachable_count = reachable.iter().filter(|&&value| value).count();
    for _ in 0..reachable_count {
        let Some(function) = (0..count).find(|&function| {
            reachable.get(function).copied().unwrap_or_default()
                && !processed.get(function).copied().unwrap_or(true)
                && indegree.get(function) == Some(&0)
        }) else {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        };
        let slot = processed
            .get_mut(function)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        *slot = true;
        let outgoing = edges
            .get(function)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?
            .clone();
        let source = demand
            .get(function)
            .copied()
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        for (callee, multiplier) in outgoing {
            if !reachable.get(callee).copied().unwrap_or_default() {
                continue;
            }
            let calls = source
                .checked_mul(multiplier)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            let slot = demand
                .get_mut(callee)
                .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
            *slot = slot
                .checked_add(calls)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            let slot = indegree
                .get_mut(callee)
                .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
            *slot = slot
                .checked_sub(1)
                .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        }
    }
    Ok(demand)
}

pub(super) fn transitive_function_reachability(
    module: &Module,
    roots: &[DemandRoot],
) -> Result<Vec<bool>> {
    let mut reachable = vec![false; module.functions.len()];
    let mut pending = roots
        .iter()
        .map(|root| root.function.to_usize())
        .collect::<Vec<_>>();
    while let Some(function) = pending.pop() {
        let source = module
            .functions
            .get(function)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        let seen = reachable
            .get_mut(function)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        if ::core::mem::replace(seen, true) {
            continue;
        }
        for block in &source.blocks {
            for instruction in &block.instructions {
                let Instruction::Call { function, .. } = instruction else {
                    continue;
                };
                let callee = usize::try_from(*function).map_err(|_| {
                    Error::new(ErrorKind::UnmodeledGlobalConstraint)
                })?;
                if callee >= module.functions.len() {
                    return Err(Error::new(
                        ErrorKind::UnmodeledGlobalConstraint,
                    ));
                }
                pending.push(callee);
            }
        }
    }
    Ok(reachable)
}
