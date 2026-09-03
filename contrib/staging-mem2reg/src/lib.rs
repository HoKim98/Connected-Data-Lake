//! Promotion of non-escaping stack slots to SSA values, for Cranelift IR.
//!
//! A front end that lowers a language with addressable locals hands Cranelift a
//! stack slot per local and a `stack_addr` + `load` / `store` per access, and
//! trusts the mid end to take the ones nothing points at back out of memory.
//! Cranelift's mid end does not: alias analysis will forward a load past a
//! store it can prove disjoint, but nothing removes the round trip a loop
//! carries, because a value crossing a back edge needs a block parameter and
//! forwarding never introduces one. This is the pass that does.
//!
//! It is the classical `mem2reg`, written against `cranelift-codegen`'s own
//! [`Function`] and against nothing else:
//!
//! * a slot survives when its every address feeds only the address operand of a
//!   plain `load` or `store`, so no call, no pointer store and no unmodelled
//!   opcode can name it;
//! * a cell of a surviving slot, one exact offset at one exact type, survives
//!   when its byte range meets no other access to the same slot;
//! * every surviving cell becomes a value, with a block parameter wherever it
//!   is live into a block, so a loop carries it in a register instead of
//!   through the frame.
//!
//! What the pass leaves behind is what it could not prove: a slot that escapes
//! keeps all of its memory, a cell overlapped by an access at another width
//! keeps its own, and a function it declines is returned exactly as it came.
//!
//! ```
//! # use cranelift_codegen::ir::Function;
//! # fn demo(func: &mut Function) {
//! let report = staging_mem2reg::run(func, &staging_mem2reg::Options::default());
//! # let _unused = report.removed_loads;
//! # }
//! ```
//!
//! Nothing here prints, nothing panics and nothing allocates a name: every
//! tuning choice is a field of [`Options`], and what the pass did is a
//! [`Report`] the caller reads.

mod grid;
mod live;
mod plan;
mod rewrite;

use cranelift_codegen::ir::Function;

use crate::{live::Liveness, plan::Plan};

/// The tuning choices of one run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The most cells one function may carry in values at any one point.
    ///
    /// Promotion trades a frame cell for a value that has to stay in a
    /// register from where it is written to where it is last read. That is
    /// free while the register file has room and ruinous once it does not,
    /// and what exhausts an allocator is how many values want a register
    /// at one and the same place. That count is what this bounds. A
    /// function past the bound keeps all of its memory rather than have
    /// some of its cells picked, because the cells a heuristic would drop
    /// first are the long-lived ones, which are the same cells that remove
    /// the most work.
    ///
    /// Absent means the pass promotes whatever it can prove.
    pub live_cells_limit: Option<usize>,
}

/// What one run of the pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// How many cells the pass held in values.
    pub promoted_cells: usize,
    /// How many loads give way to the value that reaches them.
    pub removed_loads: usize,
    /// How many stores go because no load can observe them.
    pub removed_stores: usize,
    /// How many block parameters carry a promoted cell across an edge.
    pub added_block_params: usize,
    /// How many sized slots give their bytes back to the frame.
    pub emptied_slots: usize,
    /// The most cells live into any one block, whether or not the pass ran.
    ///
    /// A caller sweeping [`Options::live_cells_limit`] reads this to learn
    /// where the function sits against the bound it set.
    pub peak_live_cells: usize,
}

impl Report {
    /// Whether the run changed the function.
    pub fn changed(&self) -> bool {
        self.removed_loads != usize::default()
            || self.removed_stores != usize::default()
    }
}

/// Promotes every stack slot cell of `func` this pass can prove is invisible
/// outside the function.
///
/// The function is left untouched when it has no sized stack slots, when every
/// slot escapes, when the plan is empty, and when the cells live into one block
/// outnumber [`Options::live_cells_limit`].
pub fn run(func: &mut Function, options: &Options) -> Report {
    let mut report = Report::default();
    let plan = Plan::build(func);
    if plan.cells.is_empty() {
        return report;
    }
    let Liveness { live_in, peak } = live::analyse(func, &plan);
    report.peak_live_cells = peak;
    if let Some(limit) = options.live_cells_limit {
        if peak > limit {
            return report;
        }
    }
    rewrite::run(func, &plan, &live_in, &mut report);
    report
}
