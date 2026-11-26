//! Every constant this crate defines.

/// The byte boundary every grid block starts on, and the elements a grid
/// block holds past the count it is built for.
pub const ALIGN: usize = 64;

/// The key and value heads of every grid attention work.
pub const ATTENTION_HEADS: usize = 2;

/// The query heads of every grid attention work, in groups over the key
/// and value heads.
pub const ATTENTION_QUERIES: usize = 4;

/// The scale of the layer attention works: one over the square root of
/// their head width of 64.
pub const ATTENTION_SCALE: f64 = 0.125;

/// The elements of a seeded rank-three cube.
pub const BENCH_CUBE_LEN: usize = BENCH_LEN * BENCH_EDGE;

/// The edge of every seeded matrix, cube and hypercube.
pub const BENCH_EDGE: usize = 8;

/// The elements of a seeded rank-four hypercube.
pub const BENCH_HYPERCUBE_LEN: usize = BENCH_CUBE_LEN * BENCH_EDGE;

/// The elements of a seeded square matrix.
pub const BENCH_LEN: usize = BENCH_EDGE * BENCH_EDGE;

/// The value of every element of the right operand of a seeded workload.
pub const BENCH_RIGHT: u32 = 3;

/// The rank of a cube.
pub const CUBE_RANK: usize = 3;

/// The E8M0 exponent of one, the MXFP4 block scale of the expert works.
pub const E8M0_ONE: u8 = 127;

/// The argument of the five transcendentals the elementary work sums.
pub const ELEMENTARY_ARGUMENT: f32 = 1.0;

/// The prime step between the ids of an embedding work: id `i` is `i ·
/// EMBEDDING_STEP` modulo the vocabulary, so the rows spread over the table.
pub const EMBEDDING_STEP: usize = 7_919;

/// The binary32 one.
pub const F32_ONE: f32 = 1.0;

/// The binary32 zero.
pub const F32_ZERO: f32 = 0.0;

/// The `alpha` of the clamped gated activation of GPT-OSS.
pub const GATE_ALPHA: f64 = 1.702;

/// The `limit` of the clamped gated activation of GPT-OSS.
pub const GATE_LIMIT: f64 = 7.0;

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

/// The rank of a hypercube.
pub const HYPERCUBE_RANK: usize = 4;

/// The period of the activation levels of the grid network works.
pub const LEVEL_PERIOD: u8 = 16;

/// The `rope_theta` of Llama-3.1-8B.
pub const LLAMA3_BASE: f64 = 500_000.0;

/// The head dimension of Llama-3.1-8B.
pub const LLAMA3_DIM: usize = 128;

/// The `factor` of the Llama 3 rotary scaling of Llama-3.1-8B.
pub const LLAMA3_FACTOR: f64 = 8.0;

/// The `high_freq_factor` of the Llama 3 rotary scaling of Llama-3.1-8B.
pub const LLAMA3_HIGH: f64 = 4.0;

/// The `low_freq_factor` of the Llama 3 rotary scaling of Llama-3.1-8B.
pub const LLAMA3_LOW: f64 = 1.0;

/// The `original_max_position_embeddings` of Llama-3.1-8B.
pub const LLAMA3_ORIGINAL: f64 = 8_192.0;

/// The rank of a matrix.
pub const MATRIX_RANK: usize = 2;

/// The elements of one MXFP4 block, each block one E8M0 exponent.
pub const MXFP4_BLOCK: usize = 32;

/// The namespace every work is published under.
pub const NAMESPACE: &str = "tensor";

/// The classes of the seeded SwiGLU classifier and of every grid head.
pub const NN_CLASSES: usize = 4;

/// The hidden width of the seeded SwiGLU classifier.
pub const NN_HIDDEN: usize = 32;

/// The step between two levels of every network weight and activation.
pub const NN_SCALE: f32 = 0.031_25;

/// The width of the seeded SwiGLU classifier.
pub const NN_WIDTH: usize = 16;

/// How many times a `-1000-x` work repeats its single step.
pub const REPEAT: usize = 1_000;

/// The `rms_norm_eps` of Qwen2.5-0.5B, the epsilon of the layer works.
pub const RMS_EPSILON: f64 = 1e-6;

/// The `rope_theta` of Qwen2.5-0.5B, the base of the default rotary works.
pub const ROTARY_BASE: f64 = 1_000_000.0;

/// The seed every seeded work reads.
pub const SEED: u32 = 2;

/// The period of the offset a seed shifts the network inputs by.
pub const SEED_PERIOD: u32 = 16;

/// The projections of one SwiGLU layer: gate, up and down.
pub const SWIGLU_PROJECTIONS: usize = 3;

/// The unsigned zero.
pub const U32_ZERO: u32 = 0;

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

/// The `rope_theta` of GPT-OSS-20B.
pub const YARN_BASE: f64 = 150_000.0;

/// The head dimension of GPT-OSS-20B.
pub const YARN_DIM: usize = 64;

/// The `factor` of the YaRN rotary scaling of GPT-OSS-20B.
pub const YARN_FACTOR: f64 = 32.0;

/// The upper end of the YaRN ramp of GPT-OSS-20B: the correction range of
/// `beta_slow` 1 over 4096 places.
pub const YARN_HIGH: f64 = 17.4;

/// The lower end of the YaRN ramp of GPT-OSS-20B: the correction range of
/// `beta_fast` 32 over 4096 places.
pub const YARN_LOW: f64 = 8.09;
