extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{
    error::Result,
    graph::{BlockId, Function},
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

macro_rules! natural_loop_members {
    ($from:expr, $header:expr, $cfg:expr, $block_count:expr) => {{
        let from = $from;
        let header = $header;
        let cfg = $cfg;
        let mut members = ::alloc::vec![false; $block_count];
        members[header.to_usize()] = true;
        members[from.to_usize()] = true;
        let mut stack = if from == header {
            ::alloc::vec::Vec::new()
        } else {
            ::alloc::vec![from]
        };
        while let Some(block) = stack.pop() {
            for &predecessor in cfg.predecessors(block) {
                if !members[predecessor.to_usize()] {
                    members[predecessor.to_usize()] = true;
                    stack.push(predecessor);
                }
            }
        }
        members
    }};
}

pub(crate) use natural_loop_members;

/// Validated control-flow information for one function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionCfg {
    predecessors: Vec<Vec<BlockId>>,
    successors: Vec<Vec<BlockId>>,
    reachable: Vec<bool>,
    back_edges: Vec<(BlockId, BlockId)>,
}

impl FunctionCfg {
    /// Returns DFS back edges.
    #[inline]
    pub fn back_edges(&self) -> &[(BlockId, BlockId)] {
        &self.back_edges
    }

    /// Returns whether a block is reachable from the entry.
    #[inline]
    pub fn is_reachable(&self, block: BlockId) -> bool {
        self.reachable.get(block.to_usize()).copied().unwrap_or(false)
    }

    /// Returns predecessor blocks.
    #[inline]
    pub fn predecessors(&self, block: BlockId) -> &[BlockId] {
        &self.predecessors[block.to_usize()]
    }

    /// Returns the number of reachable blocks.
    #[inline]
    pub(super) fn reachable_blocks(&self) -> usize {
        self.reachable
            .iter()
            .filter(|&&reachable| reachable)
            .count()
    }

    /// Returns successor blocks.
    #[inline]
    pub fn successors(&self, block: BlockId) -> &[BlockId] {
        &self.successors[block.to_usize()]
    }
}

pub(super) fn build(function: &Function) -> Result<FunctionCfg> {
    let num_blocks = function.blocks.len();
    let mut predecessors = vec![Vec::new(); num_blocks];
    let mut successors = vec![Vec::new(); num_blocks];
    for (block_index, block) in function.blocks.iter().enumerate() {
        block.terminator.visit_successors(|successor| {
            successors[block_index].push(successor);
            predecessors[successor.to_usize()].push(block_index as BlockId);
        });
    }
    let mut reachable = vec![false; num_blocks];
    let mut stack = vec![function.entry];
    while let Some(block) = stack.pop() {
        if reachable[block.to_usize()] {
            continue;
        }
        reachable[block.to_usize()] = true;
        stack.extend(successors[block.to_usize()].iter().copied());
    }
    let mut colors = vec![0_u8; num_blocks];
    let mut back_edges = Vec::new();
    find_back_edges(function.entry, &successors, &mut colors, &mut back_edges);
    for values in &mut predecessors {
        values.sort_unstable();
    }
    for values in &mut successors {
        values.sort_unstable();
        values.dedup();
    }
    back_edges.sort_unstable();
    back_edges.dedup();
    Ok(FunctionCfg {
        predecessors,
        successors,
        reachable,
        back_edges,
    })
}

fn find_back_edges(
    block: BlockId,
    successors: &[Vec<BlockId>],
    colors: &mut [u8],
    back_edges: &mut Vec<(BlockId, BlockId)>,
) {
    colors[block.to_usize()] = 1;
    for &successor in &successors[block.to_usize()] {
        match colors[successor.to_usize()] {
            0 => find_back_edges(successor, successors, colors, back_edges),
            1 => back_edges.push((block, successor)),
            _ => {}
        }
    }
    colors[block.to_usize()] = 2;
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::{
        capability::cfg::build,
        graph::{BasicBlock, Function, Signature, Terminator},
    };

    #[test]
    fn finds_reachable_edges_and_back_edges() {
        let mut function = Function::new("cfg", Signature::default());
        function.blocks = vec![
            BasicBlock::new(vec![], Terminator::Jump(1)),
            BasicBlock::new(vec![], Terminator::Jump(0)),
            BasicBlock::new(vec![], Terminator::Return(vec![])),
        ];
        let cfg = build(&function).unwrap();
        assert_eq!(cfg.successors(0), &[1]);
        assert_eq!(cfg.predecessors(0), &[1]);
        assert_eq!(cfg.back_edges(), &[(1, 0)]);
        assert_eq!(
            natural_loop_members!(1, 0, &cfg, function.blocks.len()),
            vec![true, true, false]
        );
        assert_eq!(cfg.reachable_blocks(), 2);
        assert!(!cfg.is_reachable(2));
    }
}
