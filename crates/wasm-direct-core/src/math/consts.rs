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
pub const F64_ZERO: f64 = 0.0;
pub const F64_ONE: f64 = 1.0;
pub const F64_HALF: f64 = 0.5;
pub const F64_TWO: f64 = 2.0;
pub const ELEMENTARY_EXP_TERMS: usize = 18;
pub const ELEMENTARY_LOG_TERMS: usize = 18;
pub const ELEMENTARY_TRIG_TERMS: usize = 10;
pub const ELEMENTARY_SQRT_STEPS: usize = 8;
pub const ELEMENTARY_EXP_UPPER: f64 = 90.0;
pub const ELEMENTARY_EXP_LOWER: f64 = -105.0;
pub const ELEMENTARY_LN_2: f64 = core::f64::consts::LN_2;
pub const ELEMENTARY_LOG2_E: f64 = core::f64::consts::LOG2_E;
pub const ELEMENTARY_HALF_PI: f64 = core::f64::consts::FRAC_PI_2;
pub const ELEMENTARY_QUARTER_PI: f64 = core::f64::consts::FRAC_PI_4;
pub const ELEMENTARY_SQRT_2: f64 = core::f64::consts::SQRT_2;
pub const ELEMENTARY_F32_BIAS: i32 = 127;
pub const ELEMENTARY_F64_BIAS: i32 = 1023;
pub const ELEMENTARY_F64_SHIFT: u32 = 52;
pub const ELEMENTARY_F32_FRACTION: u32 = 0x007f_ffff;
pub const ELEMENTARY_F32_HIDDEN: u32 = 0x0080_0000;
pub const ELEMENTARY_SUBNORMAL_SCALE: f32 = 16_777_216.0;
pub const ELEMENTARY_SUBNORMAL_SHIFT: i32 = 24;
pub const ELEMENTARY_SQRT_SEED: u64 = 0x1ff8_0000_0000_0000;
pub const ELEMENTARY_WORD_BITS: usize = 32;
pub const ELEMENTARY_REDUCTION_BITS: usize = 256;
pub const ELEMENTARY_FRACTION_BITS: usize = 80;
pub const ELEMENTARY_QUADRANT_MASK: usize = 3;
/// floor((2 / pi) * 2^256), least-significant word first.
pub const ELEMENTARY_TWO_OVER_PI: [u32; 8] = [
    0xdebb_c561,
    0xfe51_63ab,
    0x3c43_9041,
    0xdb62_9599,
    0xf534_ddc0,
    0xfc27_57d1,
    0x4e44_1529,
    0xa2f9_836e,
];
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
/// Binary32 fields the scaling and rounding helpers read directly.
pub const F32_SIGN_MASK: u32 = 0x8000_0000;
pub const F32_EXPONENT_FIELD: u32 = 0xff;
/// The exponent every binary32 normal value stands at or above.
pub const F32_MIN_NORMAL_EXPONENT: i32 = -126;
/// The exponent every finite binary32 value stands at or below.
pub const F32_MAX_EXPONENT: i32 = 127;
/// The exponent one subnormal staging step of binary32 scaling takes.
pub const F32_SUBNORMAL_STAGE: i32 = 24;

/// The coefficient the YaRN attention factor takes on the logarithm of the
/// interpolation factor, and the offset it adds to that product.
pub const YARN_MSCALE: f32 = 0.1;
pub const YARN_MSCALE_OFFSET: f32 = 1.0;
/// The separation the YaRN ramp takes when its two correction bounds meet,
/// which is what keeps the ramp's denominator away from zero.
pub const YARN_RAMP_SINGULARITY: f32 = 0.001;

/// Values one packed micro-scaled byte carries: its low nibble is the value
/// at the even index and its high nibble the value at the odd index.
pub const MXFP4_PAIR: usize = 2;

/// One micro-scaled four-bit float block: an eight-bit power-of-two exponent
/// followed by thirty-two packed four-bit floats.
pub const MXFP4_BLOCK_BYTES: usize = 1 + QUANT_HALF_BLOCK;
/// The exponent bias the micro-scale byte carries.
pub const MXFP4_EXPONENT_BIAS: i32 = 127;
/// The sign bit of a four-bit float code.
pub const MXFP4_SIGN_MASK: u8 = 8;
/// The magnitude bits of a four-bit float code.
pub const MXFP4_MAGNITUDE_MASK: u8 = 7;
/// The eight magnitudes a four-bit float with two exponent bits and one
/// mantissa bit reaches, indexed by its magnitude bits.
pub const MXFP4_LEVELS: [f32; 8] = [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];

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
