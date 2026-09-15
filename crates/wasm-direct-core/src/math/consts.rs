//! Shared identities, axes and portable tile configuration.

/// The first axis, offset, or empty element count.
pub const ZERO: usize = 0;
/// Scalar cardinality and unit stride.
pub const ONE: usize = 1;
/// Matrix rank and contraction axis count.
pub const MATRIX_RANK: usize = 2;
/// Cube rank.
pub const CUBE_RANK: usize = 3;
pub const HYPERCUBE_RANK: usize = 4;
pub const HYPERCUBE_REVERSE: [usize; HYPERCUBE_RANK] = [3, 2, 1, 0];
/// A dimension or rank supplied at runtime.
pub const DYNAMIC: Option<usize> = None;
/// A conservative default tile edge; callers may specialize it.
pub const TILE_EDGE: usize = 4;

/// Benchmark matrix/cube edge and linear buffer size.
pub const BENCH_EDGE: usize = 8;
pub const BENCH_LEN: usize = BENCH_EDGE * BENCH_EDGE;
pub const BENCH_CUBE_LEN: usize = BENCH_LEN * BENCH_EDGE;
pub const BENCH_HYPERCUBE_LEN: usize = BENCH_CUBE_LEN * BENCH_EDGE;
pub const BENCH_ITERATIONS: usize = 1_000;
pub const BENCH_OPERATIONS: usize = 5;
/// Maximum simulated clocks before an RTL benchmark reports nontermination.
pub const BENCH_RTL_CYCLES: u64 = 10_000_000;
pub const BENCH_LEFT: u32 = 2;
pub const BENCH_RIGHT: u32 = 3;
pub const U32_ZERO: u32 = 0;
pub const BENCH_MEMORY_BYTES: usize = 1024 * 1024;
pub const BENCH_STACK_BYTES: usize = BENCH_MEMORY_BYTES / 2;
pub const BENCH_STACK_BASE: usize = BENCH_MEMORY_BYTES - BENCH_STACK_BYTES;

/// Floating-point identities used by the neural-network examples.
pub const F32_ZERO: f32 = 0.0;
pub const F32_ONE: f32 = 1.0;
/// Small residual SwiGLU classifier dimensions and fixture scale.
pub const NN_WIDTH: usize = 16;
pub const NN_HIDDEN: usize = 32;
pub const NN_CLASSES: usize = 4;
pub const NN_SCALE: f32 = 0.03125;
pub const NN_TOLERANCE: f32 = 0.00001;
/// Numerical-gradient step and comparison tolerance for learning fixtures.
pub const NN_GRADIENT_STEP: f32 = 0.001;
pub const NN_GRADIENT_TOLERANCE: f32 = 0.001;
pub const NN_LEARNING_RATE: f32 = 0.1;
/// Qwen3 normalization epsilon and unscaled rotary base.
pub const QWEN_RMS_EPSILON: f32 = 0.000001;
pub const QWEN_ROPE_BASE: f32 = 1_000_000.0;

/// Checkpoint scalar encodings (all byte streams are explicitly little-endian).
pub const WEIGHT_F32_BYTES: usize = 4;
pub const WEIGHT_F16_BYTES: usize = 2;
pub const BF16_SHIFT: u32 = 16;
pub const F16_SIGN_MASK: u16 = 0x8000;
pub const F16_EXPONENT_MASK: u16 = 0x7c00;
pub const F16_FRACTION_MASK: u16 = 0x03ff;
pub const F16_FRACTION_SHIFT: u32 = 13;
pub const F16_EXPONENT_BIAS_DELTA: u32 = 112;
pub const F16_EXPONENT_SHIFT: u32 = 10;
pub const F32_EXPONENT_SHIFT: u32 = 23;
pub const F32_INFINITY_BITS: u32 = 0x7f800000;
pub const F16_SUBNORMAL_SCALE: f32 = 0.000000059604644775390625;
/// Axis permutation converting output-major checkpoint matrices to input-major.
pub const MATRIX_TRANSPOSE: [usize; MATRIX_RANK] = [ONE, ZERO];

/// GGML scalar quantization block layout.
pub const QUANT_BLOCK_ELEMENTS: usize = 32;
pub const QUANT_HALF_BLOCK: usize = 16;
pub const Q4_BLOCK_BYTES: usize = WEIGHT_F16_BYTES + QUANT_HALF_BLOCK;
pub const Q8_BLOCK_BYTES: usize = WEIGHT_F16_BYTES + QUANT_BLOCK_ELEMENTS;
pub const QUANT_NIBBLE_MASK: u8 = 15;
pub const QUANT_NIBBLE_SHIFT: usize = 4;
pub const QUANT_Q4_ZERO: i16 = 8;

/// Distinct inputs used to validate compiled benchmark kernels.
pub const BENCH_SEEDS: [u32; 2] = [BENCH_LEFT, BENCH_RIGHT];
/// Distinct success status for guest-side full-width benchmark validation.
pub const BENCH_VERIFIED: u32 = 42;

/// Qwen3-0.6B's published decoder geometry.
pub const QWEN_SMALL_WIDTH: usize = 1024;
pub const QWEN_SMALL_HIDDEN: usize = 3072;
pub const QWEN_SMALL_QUERIES: usize = 16;
pub const QWEN_SMALL_KEYS: usize = 8;
pub const QWEN_SMALL_HEAD: usize = 128;
pub const QWEN_SMALL_LAYERS: usize = 28;
pub const QWEN_SMALL_VOCABULARY: usize = 151936;

/// Maximum generated token IDs in the native Qwen3 example.
pub const QWEN_GENERATION_CAPACITY: usize = 32;
pub const QWEN_STOP_TOKEN: usize = 151645;
