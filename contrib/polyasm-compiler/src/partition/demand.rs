use alloc::{vec, vec::Vec};

use crate::{
    capability::CapabilityReport,
    cost::Workload,
    error::{Error, ErrorKind, Result},
    graph::{BlockId, Function},
};

pub(super) fn conservative_visits(
    function: &Function,
    report: &CapabilityReport,
    workload: Workload,
) -> Result<Vec<u128>> {
    let cfg = report.cfg();
    let mut loops = Vec::<(BlockId, BlockId, Vec<bool>, u64)>::new();
    let mut bounded_latches = vec![false; function.blocks.len()];
    for &(from, header) in cfg.back_edges() {
        let Some(bound) = function.blocks[from as usize]
            .loop_bound
            .filter(|&bound| bound != 0)
        else {
            return Err(
                Error::new(ErrorKind::InvalidControlFlow).at_block(from)
            );
        };
        if bounded_latches[from as usize]
            || !dominates(
                cfg,
                function.entry,
                header,
                from,
                function.blocks.len(),
            )
        {
            return Err(
                Error::new(ErrorKind::UnmodeledGlobalConstraint).at_block(from)
            );
        }
        bounded_latches[from as usize] = true;
        let members = natural_loop(from, header, cfg, function.blocks.len());
        for (block, &member) in members.iter().enumerate() {
            if member
                && !dominates(
                    cfg,
                    function.entry,
                    header,
                    block as BlockId,
                    function.blocks.len(),
                )
            {
                return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint)
                    .at_block(block as BlockId));
            }
        }
        loops.push((from, header, members, bound));
    }
    for lhs in 0..loops.len() {
        for rhs in lhs + 1..loops.len() {
            let overlaps = loops[lhs]
                .2
                .iter()
                .zip(&loops[rhs].2)
                .any(|(&lhs, &rhs)| lhs && rhs);
            let lhs_subset = loops[lhs]
                .2
                .iter()
                .zip(&loops[rhs].2)
                .all(|(&lhs, &rhs)| !lhs || rhs);
            let rhs_subset = loops[rhs]
                .2
                .iter()
                .zip(&loops[lhs].2)
                .all(|(&rhs, &lhs)| !rhs || lhs);
            if overlaps
                && ((!lhs_subset && !rhs_subset) || (lhs_subset && rhs_subset))
            {
                return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
            }
        }
    }
    let mut visits = vec![0; function.blocks.len()];
    for (block, visit) in visits.iter_mut().enumerate() {
        if !cfg.is_reachable(block as BlockId) {
            continue;
        }
        *visit = loops.iter().try_fold(
            u128::from(workload.queries),
            |visits, (from, _header, members, bound)| {
                if members[block] {
                    let multiplier = u128::from(*bound)
                        + u128::from(
                            block as BlockId != *from
                                && escapes_without_latch(
                                    block as BlockId,
                                    *from,
                                    members,
                                    cfg,
                                ),
                        );
                    visits.checked_mul(multiplier).ok_or(
                        Error::new(ErrorKind::ArithmeticOverflow)
                            .at_block(block as BlockId),
                    )
                } else {
                    Ok(visits)
                }
            },
        )?;
    }
    Ok(visits)
}

fn escapes_without_latch(
    block: BlockId,
    latch: BlockId,
    members: &[bool],
    cfg: &crate::capability::FunctionCfg,
) -> bool {
    if block == latch {
        return false;
    }
    let mut seen = vec![false; members.len()];
    let mut stack = vec![block];
    while let Some(current) = stack.pop() {
        if current == latch || seen[current as usize] {
            continue;
        }
        seen[current as usize] = true;
        for &successor in cfg.successors(current) {
            if !members[successor as usize] {
                return true;
            }
            if successor != latch && !seen[successor as usize] {
                stack.push(successor);
            }
        }
    }
    false
}

fn natural_loop(
    from: BlockId,
    header: BlockId,
    cfg: &crate::capability::FunctionCfg,
    block_count: usize,
) -> Vec<bool> {
    let mut members = vec![false; block_count];
    members[header as usize] = true;
    members[from as usize] = true;
    let mut stack = if from == header {
        Vec::new()
    } else {
        vec![from]
    };
    while let Some(block) = stack.pop() {
        for &predecessor in cfg.predecessors(block) {
            if !members[predecessor as usize] {
                members[predecessor as usize] = true;
                stack.push(predecessor);
            }
        }
    }
    members
}

fn dominates(
    cfg: &crate::capability::FunctionCfg,
    entry: BlockId,
    dominator: BlockId,
    block: BlockId,
    block_count: usize,
) -> bool {
    if dominator == block || dominator == entry {
        return true;
    }
    let mut seen = vec![false; block_count];
    let mut stack = vec![entry];
    while let Some(current) = stack.pop() {
        if current == dominator || seen[current as usize] {
            continue;
        }
        seen[current as usize] = true;
        if current == block {
            return false;
        }
        stack.extend(cfg.successors(current).iter().copied());
    }
    true
}
