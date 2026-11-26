pub(crate) mod math {
    /// Shared identities, axes and portable tile configuration.
    pub mod consts {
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
        /// The tokens one block of the attention on PolyASM scores at once.
        pub const ATTENTION_TOKENS: usize = 32;
        /// The tokens of a part block whose scores the attention on PolyASM
        /// takes over a fixed count.
        pub const ATTENTION_PART: usize = 8;
        /// The pairs of one fixed-count step of a short zip on PolyASM.
        pub const ZIP_LANES: usize = 8;

        /// Benchmark matrix/cube edge and linear buffer size.
        pub const BENCH_EDGE: usize = 8;
        pub const BENCH_LEN: usize = BENCH_EDGE * BENCH_EDGE;
        pub const BENCH_CUBE_LEN: usize = BENCH_LEN * BENCH_EDGE;
        pub const BENCH_HYPERCUBE_LEN: usize = BENCH_CUBE_LEN * BENCH_EDGE;
        pub const BENCH_ITERATIONS: usize = 1_000;
        pub const BENCH_OPERATIONS: usize = 5;
        /// Maximum simulated clocks before an RTL benchmark reports
        /// nontermination.
        pub const BENCH_RTL_CYCLES: u64 = 10_000_000;
        pub const BENCH_LEFT: u32 = 2;
        pub const BENCH_RIGHT: u32 = 3;
        pub const U32_ZERO: u32 = 0;
        pub const BENCH_MEMORY_BYTES: usize = 1024 * 1024;
        pub const BENCH_STACK_BYTES: usize = BENCH_MEMORY_BYTES / 2;
        pub const BENCH_STACK_BASE: usize =
            BENCH_MEMORY_BYTES - BENCH_STACK_BYTES;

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
        /// Numerical-gradient step and comparison tolerance for learning
        /// fixtures.
        pub const NN_GRADIENT_STEP: f32 = 0.001;
        pub const NN_GRADIENT_TOLERANCE: f32 = 0.001;
        pub const NN_LEARNING_RATE: f32 = 0.1;

        /// Checkpoint scalar encodings (all byte streams are explicitly
        /// little-endian).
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
        /// Axis permutation converting output-major checkpoint matrices to
        /// input-major.
        pub const MATRIX_TRANSPOSE: [usize; MATRIX_RANK] = [ONE, ZERO];

        /// GGML scalar quantization block layout.
        pub const QUANT_BLOCK_ELEMENTS: usize = 32;
        pub const QUANT_HALF_BLOCK: usize = 16;
        pub const Q4_BLOCK_BYTES: usize = WEIGHT_F16_BYTES + QUANT_HALF_BLOCK;
        pub const Q8_BLOCK_BYTES: usize =
            WEIGHT_F16_BYTES + QUANT_BLOCK_ELEMENTS;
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

        /// The coefficient the YaRN attention factor takes on the logarithm of
        /// the interpolation factor, and the offset it adds to that product.
        pub const YARN_MSCALE: f32 = 0.1;
        pub const YARN_MSCALE_OFFSET: f32 = 1.0;
        /// The separation the YaRN ramp takes when its two correction bounds
        /// meet, which is what keeps the ramp's denominator away from zero.
        pub const YARN_RAMP_SINGULARITY: f32 = 0.001;

        /// Values one packed micro-scaled byte carries: its low nibble is the
        /// value at the even index and its high nibble the value at the odd
        /// index.
        pub const MXFP4_PAIR: usize = 2;

        /// One micro-scaled four-bit float block: an eight-bit power-of-two
        /// exponent followed by thirty-two packed four-bit floats.
        pub const MXFP4_BLOCK_BYTES: usize = 1 + QUANT_HALF_BLOCK;
        /// The exponent bias the micro-scale byte carries.
        pub const MXFP4_EXPONENT_BIAS: i32 = 127;
        /// The sign bit of a four-bit float code.
        pub const MXFP4_SIGN_MASK: u8 = 8;
        /// The magnitude bits of a four-bit float code.
        pub const MXFP4_MAGNITUDE_MASK: u8 = 7;
        /// The eight magnitudes a four-bit float with two exponent bits and one
        /// mantissa bit reaches, indexed by its magnitude bits.
        pub const MXFP4_LEVELS: [f32; 8] =
            [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];

        /// Distinct inputs used to validate compiled benchmark kernels.
        pub const BENCH_SEEDS: [u32; 2] = [BENCH_LEFT, BENCH_RIGHT];
        /// Distinct success status for guest-side full-width benchmark
        /// validation.
        pub const BENCH_VERIFIED: u32 = 42;
    }

    pub(crate) mod op {
        /// Axes one view names at most.
        pub const RANK: usize = 6;
        /// The sixteen values an E2M1 code names, sign bit last.
        pub(crate) const E2M1: [f32; 16] = [
            0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5,
            -2.0, -3.0, -4.0, -6.0,
        ];
        /// How many output columns and how many depth steps one tile of the
        /// plain matrix road holds.
        pub(crate) const TILE: usize = 64;
        /// How many value columns one pass of the attention accumulates.
        pub(crate) const COLUMNS: usize = 256;

        /// The op codes of `zip`.
        pub mod binary {
            pub const ADD: u64 = 0;
            pub const SUB: u64 = 1;
            pub const MUL: u64 = 2;
            pub const DIV: u64 = 3;
            pub const MAX: u64 = 4;
            pub const MIN: u64 = 5;
            pub const POW: u64 = 6;
            pub const REMAINDER: u64 = 7;
            pub const FLOOR_DIVIDE: u64 = 8;
            pub const ATAN2: u64 = 9;
            pub const EQ: u64 = 10;
            pub const NE: u64 = 11;
            pub const LT: u64 = 12;
            pub const LE: u64 = 13;
            pub const GT: u64 = 14;
            pub const GE: u64 = 15;
            pub const AND: u64 = 16;
            pub const OR: u64 = 17;
            pub const XOR: u64 = 18;
            pub const SHIFT_LEFT: u64 = 19;
            pub const SHIFT_RIGHT: u64 = 20;
        }

        /// The code of every element encoding.
        pub mod code {
            pub const F32: u64 = 1;
            pub const F64: u64 = 2;
            pub const BF16: u64 = 3;
            pub const F16: u64 = 4;
            pub const F8E4M3: u64 = 5;
            pub const F8E5M2: u64 = 6;
            pub const I8: u64 = 7;
            pub const U8: u64 = 8;
            pub const I16: u64 = 9;
            pub const I32: u64 = 10;
            pub const I64: u64 = 11;
            pub const BOOL8: u64 = 12;
            pub const E2M1: u64 = 13;
            pub const E8M0: u64 = 14;
            pub const I4: u64 = 15;
            pub const U4: u64 = 16;
            pub const Q4_0: u64 = 17;
            pub const Q8_0: u64 = 18;
        }

        /// The combine modes of the scatters.
        pub mod combine {
            pub const ASSIGN: u64 = 0;
            pub const ADD: u64 = 1;
        }

        /// The folds of `fold`.
        pub mod fold {
            pub const SUM: u64 = 0;
            pub const MEAN: u64 = 1;
            pub const MAX: u64 = 2;
            pub const MIN: u64 = 3;
            pub const PROD: u64 = 4;
            pub const SUM_SQUARES: u64 = 5;
            pub const ANY: u64 = 6;
            pub const ALL: u64 = 7;
            pub const ARG_MAX: u64 = 8;
            pub const ARG_MIN: u64 = 9;
            pub const LOG_SUM_EXP: u64 = 10;
        }

        /// The forms of the gathers and the scatters: a take along one axis,
        /// or one index per element.
        pub mod indexing {
            pub const TAKE: u64 = 0;
            pub const ELEMENTWISE: u64 = 1;
        }

        /// How a quantiser forms the scale of each block it computes.
        pub mod scaling {
            /// `max|x| / qmax`.
            pub const ABSMAX: u64 = 0;
            /// `(max(0, x) − min(0, x)) / (qmax − qmin)`, with a zero point.
            pub const RANGE: u64 = 1;
            /// The OCP MX shared exponent `2^(⌊log2 max|x|⌋ − ⌊log2 qmax⌋)`.
            pub const EXPONENT: u64 = 2;
        }

        /// What `masked_select` and `nonzero` write for each selected element.
        pub mod selecting {
            /// The element's value (`masked_select`).
            pub const VALUES: u64 = 0;
            /// The element's coordinates, one row each (`nonzero`).
            pub const COORDINATES: u64 = 1;
            /// The element's row-major position.
            pub const POSITIONS: u64 = 2;
        }

        /// The faults an operator answers.
        pub mod status {
            /// The operator completed.
            pub const DONE: u64 = 0;
            /// The views name a layout the operator reads nothing from.
            pub const MALFORMED: u64 = 1;
            /// The views name an encoding or an operation the operator
            /// answers nothing for.
            pub const UNANSWERED: u64 = 2;
            /// The operand extents disagree.
            pub const SHAPE: u64 = 3;
            /// An index operand names an element outside its table.
            pub const INDEX: u64 = 4;
        }

        /// The op codes of `map_ternary` over `(a, b, c)` and the scalar `v`.
        pub mod ternary {
            /// `a·b + c`, rounded once.
            pub const FMA: u64 = 0;
            /// `addcmul`: `c + (v·a)·b`.
            pub const MUL_ADD: u64 = 1;
            /// `addcdiv`: `c + (v·a)/b`.
            pub const MUL_DIV: u64 = 2;
            /// `lerp(a, b, c)`: from `a` toward `b` by the weight `c`.
            pub const LERP: u64 = 3;
            /// `clamp(a, min = b, max = c)`.
            pub const CLAMP: u64 = 4;
        }

        /// The op codes of `map`.
        pub mod unary {
            pub const IDENTITY: u64 = 0;
            pub const NEG: u64 = 1;
            pub const ABS: u64 = 2;
            pub const EXP: u64 = 3;
            pub const EXP2: u64 = 4;
            pub const EXPM1: u64 = 5;
            pub const LOG: u64 = 6;
            pub const LOG2: u64 = 7;
            pub const LOG1P: u64 = 8;
            pub const SQRT: u64 = 9;
            pub const RSQRT: u64 = 10;
            pub const RECIPROCAL: u64 = 11;
            pub const SIGMOID: u64 = 12;
            pub const SILU: u64 = 13;
            pub const TANH: u64 = 14;
            pub const ERF: u64 = 15;
            pub const GELU_ERF: u64 = 16;
            pub const GELU_TANH: u64 = 17;
            pub const RELU: u64 = 18;
            pub const LEAKY_RELU: u64 = 19;
            pub const ELU: u64 = 20;
            pub const SOFTPLUS: u64 = 21;
            pub const HARD_SIGMOID: u64 = 22;
            pub const HARD_SWISH: u64 = 23;
            pub const MISH: u64 = 24;
            pub const SIN: u64 = 25;
            pub const COS: u64 = 26;
            pub const FLOOR: u64 = 27;
            pub const CEIL: u64 = 28;
            pub const ROUND: u64 = 29;
            pub const ROUND_EVEN: u64 = 30;
            pub const TRUNC: u64 = 31;
            pub const POW_SCALAR: u64 = 32;
            pub const CLAMP: u64 = 33;
            pub const AFFINE: u64 = 34;
            pub const NOT: u64 = 35;
            pub const SIGN: u64 = 36;
            pub const SQUARE: u64 = 37;
        }
    }
}
