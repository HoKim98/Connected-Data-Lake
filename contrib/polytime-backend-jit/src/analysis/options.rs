//! Every choice the shape passes let a caller make.
//!
//! The crate that owns a pass owns its flag, so these are spelled once here
//! rather than once per backend. Two backends linked into one binary then name
//! the same option instead of colliding over two spellings of it, and a backend
//! flattens this struct into its own and adds only the choices that are its
//! alone, when it reaches a body, not what it does to one.

use crate::consts::{FORWARD_CELLS, SWEEPS, THREAD_LIMIT};

extern crate alloc;

/// The policy one shaping is asked for.
///
/// `Copy` because every field is a decision and none is a resource: a caller
/// that carries this policy from a command line down to two backends hands
/// the same decisions to both, and a clone there would read as though the two
/// could differ.
#[derive(Copy, Clone, Debug, ::clap::Args)]
pub struct ShapeOptions {
    /// Whether a leaf body's frame is dropped when nothing can reach it.
    ///
    /// A frame is reachable through the frame pointer and through the register
    /// the ABI names as the stack pointer, so a body that reads neither and
    /// never calls cannot observe the slack it reserved: the push, the
    /// reservation, the release and the pop are four steps whose only effect
    /// is on a stack nothing addresses. A body that names the stack pointer is
    /// addressing that slack by hand, and dropping its reservation leaves
    /// those addresses standing over whatever the pointer already held.
    #[arg(
        long = "polytime-shape-elide-frames",
        env = "POLYTIME_SHAPE_ELIDE_FRAMES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub elide_frames: bool,

    /// Whether a transfer is retargeted past the transfers it lands on.
    ///
    /// A jump whose destination is another jump costs a fetch and a taken
    /// branch to learn something the first jump names.
    #[arg(
        long = "polytime-shape-thread-jumps",
        env = "POLYTIME_SHAPE_THREAD_JUMPS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub thread_jumps: bool,

    /// How many transfers one retargeting may walk through.
    ///
    /// A chain can close on itself, and a bound is what makes walking one
    /// terminate without first proving it does not.
    #[arg(
        long = "polytime-shape-thread-limit",
        env = "POLYTIME_SHAPE_THREAD_LIMIT",
        default_value_t = THREAD_LIMIT
    )]
    pub thread_limit: usize,

    /// Whether a body's unreachable steps are dropped.
    #[arg(
        long = "polytime-shape-drop-unreachable",
        env = "POLYTIME_SHAPE_DROP_UNREACHABLE",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub drop_unreachable: bool,

    /// Whether a top-tested loop is rewritten to test at its bottom.
    ///
    /// A top-tested loop pays a taken branch and an unconditional jump on
    /// every turn; the same loop tested at its bottom pays one branch, and
    /// the test that guards the first turn moves out of the turn entirely.
    #[arg(
        long = "polytime-shape-rotate-loops",
        env = "POLYTIME_SHAPE_ROTATE_LOOPS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub rotate_loops: bool,

    /// Whether a reload is answered by the value the cell holds.
    #[arg(
        long = "polytime-shape-forward-loads",
        env = "POLYTIME_SHAPE_FORWARD_LOADS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub forward_loads: bool,

    /// Whether a store no load can observe is dropped.
    #[arg(
        long = "polytime-shape-drop-dead-stores",
        env = "POLYTIME_SHAPE_DROP_DEAD_STORES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub drop_dead_stores: bool,

    /// How many cells one straight run remembers the contents of.
    ///
    /// The table is walked on every access, so remembering more cells trades
    /// a longer walk for a longer reach.
    #[arg(
        long = "polytime-shape-forward-cells",
        env = "POLYTIME_SHAPE_FORWARD_CELLS",
        default_value_t = FORWARD_CELLS
    )]
    pub forward_cells: usize,

    /// Whether a move whose source is its destination is dropped.
    #[arg(
        long = "polytime-shape-drop-identity-moves",
        env = "POLYTIME_SHAPE_DROP_IDENTITY_MOVES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub drop_identity_moves: bool,

    /// Whether a turn that carries its value through a second register is
    /// rewritten to keep it in one.
    ///
    /// The register file is memory, so a copy at the bottom of a turn is a
    /// store and the read at the top of the next turn is a load that waits on
    /// it. A turn written that way waits twice — once for the value it
    /// computed and once for the copy of it — where a turn holding the value
    /// in one register waits once.
    #[arg(
        long = "polytime-shape-coalesce-carried-copies",
        env = "POLYTIME_SHAPE_COALESCE_CARRIED_COPIES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub coalesce_carried_copies: bool,

    /// Whether a branch that leaps over an unconditional jump takes it over.
    ///
    /// Two transfers stand where one says the same thing: the branch is
    /// inverted, aimed where the jump aimed, and the jump goes. What was a
    /// taken transfer and a fetch on every turn becomes one branch that falls
    /// through when it ends.
    #[arg(
        long = "polytime-shape-fold-branch-over-jump",
        env = "POLYTIME_SHAPE_FOLD_BRANCH_OVER_JUMP",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub fold_branch_over_jump: bool,

    /// How many times every pass is run over one body.
    ///
    /// One pass opens work for another (a dropped frame leaves a body a leaf,
    /// a threaded jump leaves a step unreachable), so a single sweep
    /// leaves some of what it made findable unfound.
    #[arg(
        long = "polytime-shape-sweeps",
        env = "POLYTIME_SHAPE_SWEEPS",
        default_value_t = SWEEPS
    )]
    pub sweeps: usize,
}

impl ShapeOptions {
    /// The policy that decides nothing, for a caller measuring against one.
    pub const fn inert() -> Self {
        Self {
            coalesce_carried_copies: false,
            drop_dead_stores: false,
            drop_identity_moves: false,
            drop_unreachable: false,
            elide_frames: false,
            fold_branch_over_jump: false,
            forward_cells: 0,
            forward_loads: false,
            rotate_loops: false,
            sweeps: 1,
            thread_jumps: false,
            thread_limit: 0,
        }
    }
}

impl Default for ShapeOptions {
    #[inline]
    fn default() -> Self {
        Self {
            coalesce_carried_copies: true,
            drop_dead_stores: true,
            drop_identity_moves: true,
            drop_unreachable: true,
            elide_frames: true,
            fold_branch_over_jump: true,
            forward_cells: 16,
            forward_loads: true,
            rotate_loops: true,
            sweeps: 3,
            thread_jumps: true,
            thread_limit: 32,
        }
    }
}
