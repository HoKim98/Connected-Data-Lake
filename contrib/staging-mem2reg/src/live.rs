//! Which cells carry a value into which blocks.
//!
//! A cell needs a block parameter exactly where its value crosses into the
//! block from outside, so the pass computes ordinary backward liveness over the
//! plan's columns. `gen` is a cell read before it is written in the block,
//! `kill` is a cell written there, and the fixpoint is the usual
//! `live_in = gen | (live_out & !kill)`.
//!
//! Placing a parameter at every block a cell is live into is more parameters
//! than the minimal form a dominance frontier would give, and it is the form
//! whose correctness needs no dominator tree: a use is answered by the
//! parameter of its own block, and every predecessor is asked for the value it
//! held on the way out. What that costs is parameters on straight-line chains,
//! which cost no instruction after register allocation because the value sits
//! where the successor wants it.

use cranelift_codegen::entity::EntityRef;
use cranelift_codegen::ir::{Block, Function};

use crate::{
    grid::Grid,
    plan::{Plan, Touch},
};

/// Where each cell of the plan is live, and how crowded the worst block is.
pub(crate) struct Liveness {
    /// One row per block index, one column per cell of the plan.
    pub(crate) live_in: Grid,
    /// The most cells live into any one block.
    pub(crate) peak: usize,
}

/// The blocks each block can branch to, indexed by block index.
fn successors(func: &Function) -> Vec<Vec<Block>> {
    let mut rows = vec![Vec::new(); func.dfg.num_blocks()];
    for block in func.layout.blocks() {
        let Some(inst) = func.layout.last_inst(block) else {
            continue;
        };
        let calls = func.dfg.insts[inst].branch_destination(
            &func.dfg.jump_tables,
            &func.dfg.exception_tables,
        );
        let Some(row) = rows.get_mut(block.index()) else {
            continue;
        };
        for call in calls {
            row.push(call.block(&func.dfg.value_lists));
        }
    }
    rows
}

/// Runs the backward fixpoint and answers where every cell is live in.
pub(crate) fn analyse(func: &Function, plan: &Plan) -> Liveness {
    let blocks = func.dfg.num_blocks();
    let columns = plan.cells.len();
    let mut generated = Grid::new(blocks, columns);
    let mut killed = Grid::new(blocks, columns);

    for block in func.layout.blocks() {
        let row = block.index();
        for inst in func.layout.block_insts(block) {
            match plan.touches[inst] {
                Touch::Load(column) => {
                    if !killed.get(row, column) {
                        generated.set(row, column, true);
                    }
                }
                Touch::Store(column) => {
                    killed.set(row, column, true);
                }
                Touch::Nothing => {}
            }
        }
    }

    let successors = successors(func);
    let order: Vec<Block> = func.layout.blocks().collect();
    let mut live_in = Grid::new(blocks, columns);
    let mut changed = true;
    while changed {
        changed = false;
        for block in order.iter().rev() {
            let row = block.index();
            let reachable =
                successors.get(row).map(Vec::as_slice).unwrap_or_default();
            for column in 0..columns {
                let out = reachable
                    .iter()
                    .any(|next| live_in.get(next.index(), column));
                let value = generated.get(row, column)
                    || (out && !killed.get(row, column));
                if value && live_in.set(row, column, value) {
                    changed = true;
                }
            }
        }
    }

    let peak = order
        .iter()
        .map(|block| live_in.count(block.index()))
        .max()
        .unwrap_or_default();
    Liveness { live_in, peak }
}
