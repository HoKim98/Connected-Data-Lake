use alloc::{vec, vec::Vec};

use crate::{
    capability::{CapabilityReport, natural_loop_members},
    cost::Workload,
    error::{Error, ErrorKind, Result},
    graph::{BlockId, Function},
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(super) fn conservative_visits(
    function: &Function,
    report: &CapabilityReport,
    workload: Workload,
) -> Result<Vec<u128>> {
    let cfg = report.cfg();
    let mut loops = Vec::<(BlockId, BlockId, Vec<bool>, u64)>::new();
    let mut bounded_latches = vec![false; function.blocks.len()];
    for &(from, header) in cfg.back_edges() {
        let Some(bound) = function.blocks[from.to_usize()]
            .loop_bound
            .filter(|&bound| bound != 0)
        else {
            return Err(
                Error::new(ErrorKind::InvalidControlFlow).at_block(from)
            );
        };
        if bounded_latches[from.to_usize()]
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
        bounded_latches[from.to_usize()] = true;
        let members =
            natural_loop_members!(from, header, cfg, function.blocks.len());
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
                    .at_block_index(block));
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
                            .at_block_index(block),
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
        if current == latch || seen[current.to_usize()] {
            continue;
        }
        seen[current.to_usize()] = true;
        for &successor in cfg.successors(current) {
            if !members[successor.to_usize()] {
                return true;
            }
            if successor != latch && !seen[successor.to_usize()] {
                stack.push(successor);
            }
        }
    }
    false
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
        if current == dominator || seen[current.to_usize()] {
            continue;
        }
        seen[current.to_usize()] = true;
        if current == block {
            return false;
        }
        stack.extend(cfg.successors(current).iter().copied());
    }
    true
}
