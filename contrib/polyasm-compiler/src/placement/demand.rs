extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};

use crate::{
    cost::Workload,
    error::{Error, ErrorKind, Result},
    feedback::{MeasuredRegionCounter, ModuleDigest},
    graph::{Instruction, Module},
    partition::GraphPlan,
};

use super::{DemandRoot, DemandRootProvenance, FunctionPlacement};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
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
            || root.function as usize >= module.functions.len()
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

/// Returns the order-independent identity of one demand-root multiset.
///
/// This is the only definition; `polyasm-runtime` binds published
/// `DemandEvidence` to real roots by calling it, never by copying it.
pub fn root_multiset_digest(roots: &[DemandRoot]) -> ModuleDigest {
    let mut roots = roots.to_vec();
    roots.sort_unstable();
    let mut bytes = Vec::with_capacity(roots.len().saturating_mul(64));
    for root in roots {
        bytes.extend_from_slice(&root.function.to_le_bytes());
        bytes.extend_from_slice(&root.invocations_per_query.to_le_bytes());
        match root.provenance {
            DemandRootProvenance::EntryOnce => bytes.push(0),
            DemandRootProvenance::EnforcedUpperBound {
                calls_per_unit,
                equation_name,
                equation_version,
                fixed_calls,
                input_units,
                workload_input_bytes_per_query,
            } => {
                bytes.push(1);
                bytes.extend_from_slice(
                    &(equation_name.len() as u64).to_le_bytes(),
                );
                bytes.extend_from_slice(equation_name.as_bytes());
                bytes.extend_from_slice(&equation_version.to_le_bytes());
                bytes.extend_from_slice(
                    &workload_input_bytes_per_query.to_le_bytes(),
                );
                bytes.extend_from_slice(&input_units.to_le_bytes());
                bytes.extend_from_slice(&calls_per_unit.to_le_bytes());
                bytes.extend_from_slice(&fixed_calls.to_le_bytes());
            }
            DemandRootProvenance::MeasuredComplete => bytes.push(2),
        }
    }
    ModuleDigest::from_bytes(&bytes)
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
        invocations[root.function as usize] = invocations
            [root.function as usize]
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
                .get(region.block() as usize)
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
        if u128::from(entry.visits) != invocations[function] {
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
        .map(|root| root.function as usize)
        .collect::<Vec<_>>();
    while let Some(caller) = pending.pop() {
        if reachable[caller] {
            continue;
        }
        reachable[caller] = true;
        let source = &module.functions[caller];
        let placement = &functions[caller];
        for region in placement.graph.regions() {
            let block = source.blocks.get(region.block() as usize).ok_or(
                Error::new(ErrorKind::InvalidControlFlow)
                    .at_function(caller as u32)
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
                if let Some((_, multiplier)) = edges[caller]
                    .iter_mut()
                    .find(|(existing, _)| *existing == callee)
                {
                    *multiplier = multiplier
                        .checked_add(region.visits())
                        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                } else {
                    edges[caller].push((callee, region.visits()));
                }
                pending.push(callee);
            }
        }
        edges[caller].sort_unstable_by_key(|(callee, _)| *callee);
    }
    let mut indegree = vec![0_usize; count];
    for (caller, callees) in edges.iter().enumerate() {
        if !reachable[caller] {
            continue;
        }
        for &(callee, _) in callees {
            if reachable[callee] {
                indegree[callee] = indegree[callee]
                    .checked_add(1)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            }
        }
    }
    let mut demand = vec![0_u128; count];
    for root in roots {
        demand[root.function as usize] = demand[root.function as usize]
            .checked_add(
                u128::from(root.invocations_per_query)
                    .checked_mul(u128::from(queries))
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
            )
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    let mut processed = vec![false; count];
    let reachable_count = reachable.iter().filter(|&&value| value).count();
    for _ in 0..reachable_count {
        let Some(function) = (0..count).find(|&function| {
            reachable[function]
                && !processed[function]
                && indegree[function] == 0
        }) else {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        };
        processed[function] = true;
        for &(callee, multiplier) in &edges[function] {
            if !reachable[callee] {
                continue;
            }
            let calls = demand[function]
                .checked_mul(multiplier)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            demand[callee] = demand[callee]
                .checked_add(calls)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            indegree[callee] -= 1;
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
        .map(|root| root.function as usize)
        .collect::<Vec<_>>();
    while let Some(function) = pending.pop() {
        let source = module
            .functions
            .get(function)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        if reachable[function] {
            continue;
        }
        reachable[function] = true;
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
