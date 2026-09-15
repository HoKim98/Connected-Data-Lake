//! Every choice the shape passes let a caller make.
//!
//! The crate that owns a pass owns its flag, so these are spelled once here
//! rather than once per backend. Two backends linked into one binary then name
//! the same option instead of colliding over two spellings of it, and a backend
//! flattens this struct into its own and adds only the choices that are its
//! alone, when it reaches a body, not what it does to one.

#[cfg(feature = "clap")]
use crate::consts::{FORWARD_CELLS, SWEEPS, THREAD_LIMIT};

extern crate alloc;
#[cfg(feature = "clap")]
use alloc::string::String;

/// The policy one shaping is asked for.
///
/// `Copy` because every field is a decision and none is a resource: a caller
/// that carries this policy from a command line down to two backends hands
/// the same decisions to both, and a clone there would read as though the two
/// could differ.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Args))]
pub struct ShapeOptions {
    /// Whether a leaf body's frame is dropped when nothing can reach it
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-elide-frames",
        env = "POLYTIME_SHAPE_ELIDE_FRAMES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub elide_frames: bool,

    /// Whether a transfer is retargeted past the transfers it lands on
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-thread-jumps",
        env = "POLYTIME_SHAPE_THREAD_JUMPS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub thread_jumps: bool,

    /// How many transfers one retargeting may walk through
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-thread-limit",
        env = "POLYTIME_SHAPE_THREAD_LIMIT",
        default_value_t = THREAD_LIMIT
    ))]
    pub thread_limit: usize,

    /// Whether a body's unreachable steps are dropped
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-drop-unreachable",
        env = "POLYTIME_SHAPE_DROP_UNREACHABLE",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub drop_unreachable: bool,

    /// Whether a top-tested loop is rewritten to test at its bottom
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-rotate-loops",
        env = "POLYTIME_SHAPE_ROTATE_LOOPS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub rotate_loops: bool,

    /// Whether a reload is answered by the value the cell holds
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-forward-loads",
        env = "POLYTIME_SHAPE_FORWARD_LOADS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub forward_loads: bool,

    /// Whether a store no load can observe is dropped
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-drop-dead-stores",
        env = "POLYTIME_SHAPE_DROP_DEAD_STORES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub drop_dead_stores: bool,

    /// How many cells one straight run remembers the contents of
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-forward-cells",
        env = "POLYTIME_SHAPE_FORWARD_CELLS",
        default_value_t = FORWARD_CELLS
    ))]
    pub forward_cells: usize,

    /// Whether a move whose source is its destination is dropped
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-drop-identity-moves",
        env = "POLYTIME_SHAPE_DROP_IDENTITY_MOVES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub drop_identity_moves: bool,

    /// Whether a turn carrying its value through a second register keeps it in
    /// one
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-coalesce-carried-copies",
        env = "POLYTIME_SHAPE_COALESCE_CARRIED_COPIES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub coalesce_carried_copies: bool,

    /// Whether a value copied into a second register is computed into that one
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-coalesce-defined-copies",
        env = "POLYTIME_SHAPE_COALESCE_DEFINED_COPIES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub coalesce_defined_copies: bool,

    /// Whether a step whose value nothing reads is dropped
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-drop-dead-definitions",
        env = "POLYTIME_SHAPE_DROP_DEAD_DEFINITIONS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub drop_dead_definitions: bool,

    /// Whether a branch that leaps over an unconditional jump takes it over
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-fold-branch-over-jump",
        env = "POLYTIME_SHAPE_FOLD_BRANCH_OVER_JUMP",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub fold_branch_over_jump: bool,

    /// Whether a comparison read only by the branch behind it becomes that
    /// branch
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-fuse-branched-comparisons",
        env = "POLYTIME_SHAPE_FUSE_BRANCHED_COMPARISONS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub fuse_branched_comparisons: bool,

    /// Whether the walk names the register-file cell each step wrote before it
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-forward-register-cells",
        env = "POLYTIME_SHAPE_FORWARD_REGISTER_CELLS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub forward_register_cells: bool,

    /// Whether a named cell's permission spans more than one pair of steps
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-widen-forwarded-cells",
        env = "POLYTIME_SHAPE_WIDEN_FORWARDED_CELLS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub widen_forwarded_cells: bool,

    /// Whether a comparison whose forwarded source is its second one is turned
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-turn-forwarded-comparisons",
        env = "POLYTIME_SHAPE_TURN_FORWARDED_COMPARISONS",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    ))]
    pub turn_forwarded_comparisons: bool,

    /// Whether the row that ends a body is read as a reader of a folded cell
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-spread-at-an-ending",
        env = "POLYTIME_SHAPE_SPREAD_AT_AN_ENDING",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    ))]
    pub spread_at_an_ending: bool,

    /// How many times every pass is run over one body
    #[cfg_attr(feature = "clap", arg(
        long = "polytime-shape-sweeps",
        env = "POLYTIME_SHAPE_SWEEPS",
        default_value_t = SWEEPS
    ))]
    pub sweeps: usize,
}

impl ShapeOptions {
    /// The policy that decides nothing, for a caller measuring against one.
    pub const fn inert() -> Self {
        Self {
            coalesce_carried_copies: false,
            coalesce_defined_copies: false,
            drop_dead_definitions: false,
            drop_dead_stores: false,
            drop_identity_moves: false,
            drop_unreachable: false,
            elide_frames: false,
            fold_branch_over_jump: false,
            fuse_branched_comparisons: false,
            forward_register_cells: false,
            forward_cells: 0,
            forward_loads: false,
            rotate_loops: false,
            spread_at_an_ending: true,
            sweeps: 1,
            thread_jumps: false,
            thread_limit: 0,
            turn_forwarded_comparisons: false,
            widen_forwarded_cells: false,
        }
    }
}

impl Default for ShapeOptions {
    #[inline]
    fn default() -> Self {
        Self {
            coalesce_carried_copies: true,
            coalesce_defined_copies: true,
            drop_dead_definitions: true,
            drop_dead_stores: true,
            drop_identity_moves: true,
            drop_unreachable: true,
            elide_frames: true,
            fold_branch_over_jump: true,
            fuse_branched_comparisons: true,
            forward_register_cells: true,
            forward_cells: 16,
            forward_loads: true,
            rotate_loops: true,
            spread_at_an_ending: true,
            sweeps: 3,
            thread_jumps: true,
            thread_limit: 32,
            turn_forwarded_comparisons: false,
            widen_forwarded_cells: true,
        }
    }
}
