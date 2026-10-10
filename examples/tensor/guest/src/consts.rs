//! Every constant this crate defines.

/// The argument of the five transcendentals the elementary work sums.
pub const ELEMENTARY_ARGUMENT: f32 = 1.0;

/// The namespace every work is published under.
pub const NAMESPACE: &str = "tensor";

/// The seed every seeded work reads.
pub const SEED: u32 = 2;

/// The period of the offset a seed shifts the network inputs by.
pub const SEED_PERIOD: u32 = 16;

/// The projections of one SwiGLU layer: gate, up and down.
pub const SWIGLU_PROJECTIONS: usize = 3;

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
