//! Every constant this crate defines.

/// The byte boundary every grid block starts on, and the elements a grid
/// block holds past the count it is built for.
pub const ALIGN: usize = 64;

/// The key and value heads of every grid attention work.
pub const ATTENTION_HEADS: usize = 2;

/// The query heads of every grid attention work, in groups over the key
/// and value heads.
pub const ATTENTION_QUERIES: usize = 4;

/// The argument of the five transcendentals the elementary work sums.
pub const ELEMENTARY_ARGUMENT: f32 = 1.0;

/// The period of the left operand of every typed grid work.
pub const GRID_LEFT: u8 = 17;

/// The period of the levels the transcendental grid works read.
pub const GRID_LEVELS: u8 = 64;

/// The period of the right operand of every typed grid work, and the scale
/// of the fused grid works.
pub const GRID_RIGHT: u8 = 13;

/// The step between two levels the transcendental grid works read.
pub const GRID_SCALE: f32 = 0.0625;

/// The seed every grid block counts its values from.
pub const GRID_SEED: usize = 0;

/// The hidden width of a grid SwiGLU block per unit of its width.
pub const HIDDEN_PER_WIDTH: usize = 4;

/// The period of the activation levels of the grid network works.
pub const LEVEL_PERIOD: u8 = 16;

/// The namespace every work is published under.
pub const NAMESPACE: &str = "tensor";

/// How many times a `-1000-x` work repeats its single step.
pub const REPEAT: usize = 1_000;

/// The seed every seeded work reads.
pub const SEED: u32 = 2;

/// The period of the offset a seed shifts the network inputs by.
pub const SEED_PERIOD: u32 = 16;

/// The projections of one SwiGLU layer: gate, up and down.
pub const SWIGLU_PROJECTIONS: usize = 3;

/// The period of the weight levels of the grid SwiGLU blocks.
pub const WEIGHT_PERIOD: u8 = 4;

/// Every work, in measurement order: the five kernels, the two network
/// workloads and the transcendentals.
pub const WORKS: [&str; 8] = [
    "matmul",
    "fused",
    "dot",
    "cube",
    "hypercube",
    "swiglu",
    "attention",
    "elementary",
];
