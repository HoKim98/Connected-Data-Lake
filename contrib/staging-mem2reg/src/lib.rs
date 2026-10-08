//! Promotion of non-escaping stack slots to SSA values, for Cranelift IR.
//!
//! A front end that lowers a language with addressable locals hands Cranelift a
//! stack slot per local and a `stack_addr` + `load` / `store` per access, and
//! trusts the mid end to take the ones nothing points at back out of memory.
//! Cranelift's mid end stops short of that: alias analysis forwards a load
//! past a store it shows disjoint, and the round trip a loop carries stays,
//! because a value crossing a back edge needs a block parameter and forwarding
//! introduces none. This is the pass that does.
//!
//! It is the classical `mem2reg`, written against `cranelift-codegen`'s own
//! [`Function`] and against nothing else:
//!
//! - a slot survives when its every address feeds only the address operand of a
//!   plain `load` or `store`, so no call, no pointer store and no unmodelled
//!   opcode names it;
//! - a cell of a surviving slot, one exact offset at one exact type, survives
//!   when its byte range meets no other access to the same slot;
//! - every surviving cell becomes a value, with a block parameter wherever it
//!   is live into a block, so a loop carries it in a register instead of
//!   through the frame.
//!
//! What the pass leaves behind is what stays outside its reasoning: a slot
//! that escapes keeps all of its memory, a cell overlapped by an access at
//! another width keeps its own, and a function it declines is returned
//! exactly as it came.
//!
//! ```rust,ignore
//! let report = staging_mem2reg::run(func, &staging_mem2reg::Options::default());
//! ```
//!
//! [`promote_slots`] is the pass's second promotion, over whole slots: after
//! the cells of a function stand as values, it forwards each remaining plain
//! load of a slot whose address stays inside the function to the store that
//! dominates it and drops the stores every load leaves unread. A compiler
//! runs the two in that order, cells first.
//!
//! The pass prints nothing, panics nowhere and allocates zero names: every
//! tuning choice is a field of [`Options`], and what the pass did is a
//! [`Report`] the caller reads.

extern crate cranelift_codegen_rustc as cranelift_codegen;

mod grid;
mod live;
mod plan;
mod rewrite;
mod slots;

use cranelift_codegen::ir::Function;

pub use crate::slots::{SlotOptions, SlotReport, promote_slots};
use crate::{live::Liveness, plan::Plan};

/// What becomes of a cell whose value is live across a call.
///
/// A frame cell costs a load and a store where it is read and written, and
/// nothing at a call: the callee stays out of it and no instruction carries it
/// over. A value costs the opposite way round — nothing where it is read and
/// written, and whatever it takes to be somewhere the callee leaves alone at
/// every call it spans. Which of the two is cheaper is a property of the
/// function rather than of the pass, so it is a choice the caller makes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum AcrossCalls {
    /// Held in a value like every other cell.
    #[default]
    Promote,
    /// Left in the frame, with all of its loads and stores.
    Decline,
}

/// The tuning choices of one run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The most cells one function carries in values at any one point.
    ///
    /// Promotion trades a frame cell for a value that stays in a register
    /// from where it is written to where it is last read. That is free while
    /// the register file has room and ruinous once it runs out, and what
    /// exhausts an allocator is how many values want a register at one and
    /// the same place. That count is what this bounds. A function past the
    /// bound keeps all of its memory rather than have some of its cells
    /// picked, because the cells a heuristic would drop first are the
    /// long-lived ones, which are the same cells that remove the most work.
    ///
    /// Absent means the pass promotes every cell it reasons out.
    pub live_cells_limit: Option<usize>,

    /// What the pass does with a cell some call has live across it.
    ///
    /// The cells this decides on are the loop-carried ones of a loop whose
    /// body calls: a counter, a cursor, a length. Promoting them is what
    /// takes a loop out of memory, and it is also what makes every call in
    /// the body carry them, so the same cell is the largest win and the
    /// largest loss depending on how much the body does between calls.
    ///
    /// [`AcrossCalls::Decline`] narrows the plan rather than the function:
    /// the cells no call spans are promoted exactly as before, and only the
    /// spanning ones keep their memory.
    pub across_calls: AcrossCalls,
}

/// What one run of the pass did.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// How many cells the pass held in values.
    pub promoted_cells: usize,
    /// How many loads give way to the value that reaches them.
    pub removed_loads: usize,
    /// How many stores go because every load leaves them unobserved.
    pub removed_stores: usize,
    /// How many block parameters carry a promoted cell across an edge.
    pub added_block_params: usize,
    /// How many sized slots give their bytes back to the frame.
    pub emptied_slots: usize,
    /// The most cells live into any one block, whether the pass ran or
    /// stopped.
    ///
    /// A caller sweeping [`Options::live_cells_limit`] reads this to learn
    /// where the function sits against the bound it set. It counts the plan
    /// the bound is compared against, so a cell [`Options::across_calls`]
    /// already declined stays out of it.
    pub peak_live_cells: usize,
    /// How many cells [`Options::across_calls`] left in the frame.
    ///
    /// Counted whatever else about the run succeeded, so a caller learns how
    /// much of the function the choice reached even when what remained was
    /// declined for another reason.
    pub declined_across_calls: usize,
}

impl Report {
    /// Whether the run changed the function.
    pub fn changed(&self) -> bool {
        self.removed_loads != usize::default()
            || self.removed_stores != usize::default()
    }
}

/// Promotes every stack slot cell of `func` this pass shows invisible
/// outside the function.
///
/// The function is left untouched when it has zero sized stack slots, when
/// every slot escapes, when the plan is empty, when [`Options::across_calls`]
/// leaves nothing in it, and when the cells live into one block outnumber
/// [`Options::live_cells_limit`].
pub fn run(func: &mut Function, options: &Options) -> Report {
    let mut report = Report::default();
    let plan = Plan::build(func);
    if plan.cells.is_empty() {
        return report;
    }
    let liveness = live::analyse(func, &plan);
    let narrowed = match options.across_calls {
        AcrossCalls::Promote => Some((plan, liveness)),
        AcrossCalls::Decline => {
            let spanned = live::across_calls(func, &plan, &liveness.live_in);
            report.declined_across_calls =
                spanned.iter().filter(|held| **held).count();
            narrow(func, plan, liveness, &spanned)
        }
    };
    let Some((plan, Liveness { live_in, peak })) = narrowed else {
        return report;
    };
    report.peak_live_cells = peak;
    if let Some(limit) = options.live_cells_limit
        && peak > limit
    {
        return report;
    }
    rewrite::run(func, &plan, &live_in, &mut report);
    report
}

/// The plan without the columns `spanned` marks, and the liveness of what is
/// left.
///
/// Liveness is one independent fixpoint per column, so dropping columns leaves
/// the answer for a column that stays as it is; re-running the analysis over
/// the narrower plan is how the surviving columns get their new numbers rather
/// than a second approximation. Absent means nothing survived, which the
/// caller treats the way it treats an empty plan.
fn narrow(
    func: &Function,
    plan: Plan,
    liveness: Liveness,
    spanned: &[bool],
) -> Option<(Plan, Liveness)> {
    if spanned.iter().all(|held| !*held) {
        return Some((plan, liveness));
    }
    let kept: Vec<bool> = spanned.iter().map(|held| !*held).collect();
    let plan = plan.restrict(&kept);
    if plan.cells.is_empty() {
        return None;
    }
    let liveness = live::analyse(func, &plan);
    Some((plan, liveness))
}
