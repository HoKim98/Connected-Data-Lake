//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

#[cfg(feature = "alloc")]
use ::core::mem;
use ::core::{
    array, cell::Cell, mem::transmute, ops::Add, ptr, slice, str::FromStr,
};
#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};

use ::polyasm_plugin_lane as lane;
use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_memory as memory;
#[cfg(feature = "alloc")]
use ::polyasm_plugin_transfer as transfer;
use ::polyasm_plugin_vector::{self as vector, F32x16, I32x16, U16x32, U32x16};

use crate::{
    Copies, Layout,
    consts::{
        ABSORBED, AHEAD, BAND, BANDED, BIASED, BLOCK, Binary, CHUNK, CROSS,
        Code, DEEP, E2M1, FETCH, Fold, GATHERED, GROUP, GROUPED, HELD, HUGE,
        Layer, MAGNITUDE, Pairing, Pooling, RANK, ROW, Rounding, SOFT, SPAN,
        STEP, Softmax, Status, TILE, TINY, UNDER, UNSIGNED, Unary, VECTOR,
        VECTORS, WIDE, Width,
    },
};
#[cfg(feature = "alloc")]
use crate::{
    Fills, Folds, Held, Layers, Maps, Normalizes, Products, Puts, Selects,
    Takes, Tensor, Zips,
    consts::{E4M3_LIMIT, EMBEDDED, MASKED, SCALE_FLOOR, Summation},
};

/// Defines [`Name`], one function of each op of [`Binary`], [`Unary`],
/// [`Fold`] and [`Softmax`] at each [`Width`]; the crate root names each
/// function of one op and one width at compile time through its traits.
macro_rules! dense {
    (
        zip: $($zip:ident $Zip:ident),+;
        map: $($map:ident $Map:ident),+;
        fold: $($fold:ident $Fold:ident),+;
        softmax: $($softmax:ident $Softmax:ident),+;
    ) => {
        /// One function of this set.
        #[derive(Copy, Debug)]
        #[derive_const(Clone, PartialEq, Eq)]
        pub enum Name {
            /// The strided tensors joined along one axis,
            /// [`Cats`](crate::Cats).
            Cat,
            /// The copy of a strided tensor into another encoding, one
            /// function of [`Copies`](crate::Copies) per rounding.
            Copy(Rounding),
            /// The ramp `start + i · step` over the elements of a strided
            /// tensor in row-major order, [`Fills`](crate::Fills).
            Fill,
            /// Whether one strided tensor broadcasts onto another,
            /// [`Broadcasts`](crate::Broadcasts).
            Fits,
            /// The fold of a strided tensor over some of its axes, one
            /// function of [`Folds`](crate::Folds) per op and width.
            Fold(Fold, Width),
            /// The product of two strided tensors, one function of
            /// [`Products`](crate::Products) per width.
            Gemm(Width),
            /// The product of two strided tensors whose BFloat16 depths sum
            /// in pairs, [`Products`](crate::Products) of [`Summation::Paired`](crate::consts::Summation::Paired).
            GemmPaired,
            /// Whether an encoding holds integers or truth values,
            /// [`Integral`](crate::Integral).
            Integral,
            /// One layer function of a decoder, one function of
            /// [`Layers`](crate::Layers) per layer.
            Layer(Layer),
            /// The unary element-wise function of a strided tensor, one
            /// function of [`Maps`](crate::Maps) per op and width.
            Map(Unary, Width),
            /// The write of each element of a strided tensor into the
            /// element of a table its index names along one axis,
            /// [`Puts`](crate::Puts).
            Put,
            /// The choice of each element of one of two strided tensors by
            /// a third, [`Selects`](crate::Selects).
            Select,
            /// The softmax of a strided tensor over one axis, one function
            /// of [`Normalizes`](crate::Normalizes) per normalization and width.
            Softmax(Softmax, Width),
            /// The element of a table each index of a strided tensor names
            /// along one axis, [`Takes`](crate::Takes).
            Take,
            /// The binary element-wise function of two strided tensors, one
            /// function of [`Zips`](crate::Zips) per op and width.
            Zip(Binary, Width),
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    "cat" => Ok(Self::Cat),
                    "copy_kept" => Ok(Self::Copy(Rounding::Kept)),
                    "copy_toward_zero" => {
                        Ok(Self::Copy(Rounding::TowardZero))
                    }
                    "embedding" => Ok(Self::Layer(Layer::Embedding)),
                    "expert" => Ok(Self::Layer(Layer::Expert)),
                    "expert_linear" => Ok(Self::Layer(Layer::ExpertLinear)),
                    "experts_activation_stationary" => {
                        Ok(Self::Layer(Layer::ExpertsActivation))
                    }
                    "experts_weight_stationary" => {
                        Ok(Self::Layer(Layer::ExpertsWeight))
                    }
                    "fill" => Ok(Self::Fill),
                    "fits" => Ok(Self::Fits),
                    $(
                        concat!(stringify!($fold), "_single") => {
                            Ok(Self::Fold(Fold::$Fold, Width::Single))
                        }
                        concat!(stringify!($fold), "_double") => {
                            Ok(Self::Fold(Fold::$Fold, Width::Double))
                        }
                    )+
                    "gemm_single" => Ok(Self::Gemm(Width::Single)),
                    "gemm_double" => Ok(Self::Gemm(Width::Double)),
                    "gemm_paired" => Ok(Self::GemmPaired),
                    "attend_values" => Ok(Self::Layer(Layer::AttendValues)),
                    "attention" => Ok(Self::Layer(Layer::Attention)),
                    "attention_biased" => {
                        Ok(Self::Layer(Layer::AttentionBiased))
                    }
                    "attention_mask" => Ok(Self::Layer(Layer::AttentionMask)),
                    "attention_scores" => {
                        Ok(Self::Layer(Layer::AttentionScores))
                    }
                    "attention_sinks" => Ok(Self::Layer(Layer::AttentionSinks)),
                    "attention_sinks_rows" => {
                        Ok(Self::Layer(Layer::AttentionSinksRows))
                    }
                    "batch_norm" => Ok(Self::Layer(Layer::BatchNorm)),
                    "cache_update" => Ok(Self::Layer(Layer::CacheUpdate)),
                    "conv" => Ok(Self::Layer(Layer::Conv)),
                    "elementwise_affine" => {
                        Ok(Self::Layer(Layer::ElementwiseAffine))
                    }
                    "gated_clamped" => Ok(Self::Layer(Layer::GatedClamped)),
                    "gated_silu" => Ok(Self::Layer(Layer::GatedSilu)),
                    "group_norm" => Ok(Self::Layer(Layer::GroupNorm)),
                    "integral" => Ok(Self::Integral),
                    "layer_norm" => Ok(Self::Layer(Layer::LayerNorm)),
                    "layer_normalized" => {
                        Ok(Self::Layer(Layer::LayerNormalized))
                    }
                    "linear_fp8" => Ok(Self::Layer(Layer::LinearFp8)),
                    $(
                        concat!(stringify!($map), "_single") => {
                            Ok(Self::Map(Unary::$Map, Width::Single))
                        }
                        concat!(stringify!($map), "_double") => {
                            Ok(Self::Map(Unary::$Map, Width::Double))
                        }
                    )+
                    "pad" => Ok(Self::Layer(Layer::Pad)),
                    "pool_average" => {
                        Ok(Self::Layer(Layer::Pool(Pooling::Average)))
                    }
                    "pool_max" => Ok(Self::Layer(Layer::Pool(Pooling::Max))),
                    "put" => Ok(Self::Put),
                    "rms_norm" => Ok(Self::Layer(Layer::RmsNorm)),
                    "rms_norm_wide" => Ok(Self::Layer(Layer::RmsNormWide)),
                    "rms_normalized" => Ok(Self::Layer(Layer::RmsNormalized)),
                    "rotary_halves" => {
                        Ok(Self::Layer(Layer::Rotary(Pairing::Halves)))
                    }
                    "rotary_interleaved" => {
                        Ok(Self::Layer(Layer::Rotary(Pairing::Interleaved)))
                    }
                    "route_experts" => Ok(Self::Layer(Layer::RouteExperts)),
                    "rotary_cos_sin" => Ok(Self::Layer(Layer::RotaryCosSin)),
                    "rotary_embedding_halves" => Ok(Self::Layer(
                        Layer::RotaryEmbedding(Pairing::Halves),
                    )),
                    "rotary_embedding_interleaved" => Ok(Self::Layer(
                        Layer::RotaryEmbedding(Pairing::Interleaved),
                    )),
                    "rotary_heads_halves" => {
                        Ok(Self::Layer(Layer::RotaryHeads(Pairing::Halves)))
                    }
                    "rotary_heads_interleaved" => Ok(Self::Layer(
                        Layer::RotaryHeads(Pairing::Interleaved),
                    )),
                    "rotary_tables" => Ok(Self::Layer(Layer::RotaryTables)),
                    "rotary_frequencies" => {
                        Ok(Self::Layer(Layer::RotaryFrequencies))
                    }
                    "rotary_frequencies_llama3" => {
                        Ok(Self::Layer(Layer::RotaryFrequenciesLlama3))
                    }
                    "rotary_frequencies_yarn" => {
                        Ok(Self::Layer(Layer::RotaryFrequenciesYarn))
                    }
                    "rotary_matrices" => Ok(Self::Layer(Layer::RotaryMatrices)),
                    "rotary_powers" => Ok(Self::Layer(Layer::RotaryPowers)),
                    "select" => Ok(Self::Select),
                    $(
                        concat!(stringify!($softmax), "_single") => {
                            Ok(Self::Softmax(Softmax::$Softmax, Width::Single))
                        }
                        concat!(stringify!($softmax), "_double") => {
                            Ok(Self::Softmax(Softmax::$Softmax, Width::Double))
                        }
                    )+
                    "take" => Ok(Self::Take),
                    $(
                        concat!(stringify!($zip), "_single") => {
                            Ok(Self::Zip(Binary::$Zip, Width::Single))
                        }
                        concat!(stringify!($zip), "_double") => {
                            Ok(Self::Zip(Binary::$Zip, Width::Double))
                        }
                    )+
                    _ => Err(()),
                }
            }
        }

        /// [`copy_entry`] of [`Rounding::Kept`].
        #[cfg(not(bootstrap))]
        // RNGD: where the encodings of the two sides agree, the transfer
        // engines: DMA_W descriptors (opcode 22) over the axes of the copy, the
        // contiguous run of the innermost axes a fragment, every other axis a
        // loop axis with the byte stride of each side, a broadcast axis a
        // source stride of 0; across encodings one lane Main of the vector
        // unit, the fetch conversion of the source and the commit cast of the
        // destination to nearest even.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, copy_kept)]
        pub extern "polyasm" fn __copy_kept(y: Operand, x: Operand) -> Status {
            copy_entry::<{ Rounding::Kept }>(y, x)
        }

        /// [`copy_entry`] of [`Rounding::TowardZero`].
        #[cfg(not(bootstrap))]
        // RNGD: the copy_kept composition with the commit cast toward zero (the
        // FP to FXP cast of the vector unit).
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, copy_toward_zero)]
        pub extern "polyasm" fn __copy_toward_zero(
            y: Operand,
            x: Operand,
        ) -> Status {
            copy_entry::<{ Rounding::TowardZero }>(y, x)
        }

        /// [`fill_entry`]: `start + i · step` at element `i` of `y`.
        #[cfg(not(bootstrap))]
        // RNGD: a constant fill (step 0) of binary32 elements: the Fill row,
        // the pattern `start` carried by the transfer engines from one pattern
        // block at source stride 0; every other step and encoding on this body.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, fill)]
        pub extern "polyasm" fn __fill(
            y: Operand,
            start: f64,
            step: f64,
        ) -> Status {
            fill_entry(y, start, step)
        }

        /// [`put_entry`]: each element of `source` into the element of
        /// `table` its index names along `axis`.
        #[cfg(not(bootstrap))]
        // RNGD: the transfer engines: the DMA_W descriptors (opcode 22) of the
        // Scatter row, one fragment a row of `table` an index names along
        // `axis`, the indices of 32 or 64 bits each apart from every other;
        // every other form on this body.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, put)]
        pub extern "polyasm" fn __put(
            table: Operand,
            axis: usize,
            index: Operand,
            source: Operand,
        ) -> Status {
            put_entry(table, axis, index, source)
        }

        /// The write of one step into the static key and value cache of a
        /// decoder layer: `keys.index_copy_(axis, positions, key)`, then
        /// `values.index_copy_(axis, positions, value)`, each through
        /// [`cache_rows`].
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the transfer engines: the DMA_W descriptors (opcode 22) of the
        // two Scatter rows of its puts, the keys first, one fragment a row of
        // `key` and of `value` at the place its position names along `axis`
        // (mode 2 at the index), as the official cache writes of the
        // tokenwise tasks; every other form on the bodies of its puts.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, cache_update)]
        pub extern "polyasm" fn __cache_update(
            keys: Operand,
            values: Operand,
            axis: usize,
            positions: Operand,
            key: Operand,
            value: Operand,
        ) -> Status {
            let pair = [(&keys, &key), (&values, &value)];
            if let Some(status) = cache_pair(pair, axis, &positions) {
                return status;
            }
            match cache_rows(keys, axis, positions, key) {
                Status::Done => cache_rows(values, axis, positions, value),
                status => status,
            }
        }

        /// [`attention_mask_entry`]: the additive mask `mask` of the
        /// queries at `positions` over the keys up to its last extent,
        /// causal, and sliding over `window` keys where one stands.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit: the ramp of the key places (Fill), the Branch
        // compares of the places with each query position (Le, and Gt over
        // the position less the window), their And, and the Select row of 0
        // and the smallest bfloat16, as the official mask rows compose; every
        // other form on the bodies of the functions it calls.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, attention_mask)]
        pub extern "polyasm" fn __attention_mask(
            mask: Operand,
            positions: Operand,
            window: Option<usize>,
        ) -> Status {
            attention_mask_entry(mask, positions, window)
        }

        /// [`rms_normalized_entry`]: `x` in binary32 times the reciprocal
        /// root of the mean of its squares along its last axis plus
        /// `epsilon`, into the binary32 `y` of the extents of `x`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit, one Normalize row: its FP32 fetch, the
        // statistic Main's Mul0 square (EXEC 0x2b), the VRU 0x1543 total and
        // the Div by the width, the Clip Add of ε, the inverse Main 0x20b (FP
        // route 0x200060, the root and the reciprocal) and the product Main's
        // Mul0 by the inverse, as the official RMS norm Mains compose; every
        // other form on the bodies of the functions it calls.
        // Expected: within the rounding of the reduce unit's fold order.
        #[::core::polyasm::extension(dense, rms_normalized)]
        pub extern "polyasm" fn __rms_normalized(
            y: Operand,
            x: Operand,
            epsilon: f64,
        ) -> Status {
            rms_normalized_entry(y, x, epsilon)
        }

        /// [`rms_norm_entry`]: [`__rms_normalized`] of `x` narrowed into
        /// the encoding of `y`, then times `weight`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the Normalize row of [`__rms_normalized`] over binary32 or
        // BF16 input, gain and output alike, the product Main's Mul1 by the
        // gain held in the register file (EXEC 0x2b) before its one commit,
        // the gain by FMA past the commit of the product on rows too wide for
        // the register file, as the official
        // RMS norm Mains compose; every other form on the bodies of the
        // functions it calls.
        // Expected: within the rounding of the reduce unit's fold order.
        #[::core::polyasm::extension(dense, rms_norm)]
        pub extern "polyasm" fn __rms_norm(
            y: Operand,
            x: Operand,
            weight: Operand,
            epsilon: f64,
        ) -> Status {
            rms_norm_entry(y, x, weight, epsilon)
        }

        /// [`rms_norm_wide_entry`]: [`__rms_normalized`] of `x` times
        /// `weight` in binary32, then narrowed into the encoding of `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the Normalize row of [`__rms_normalized`] over binary32 or
        // BF16 input, gain and output alike, the product Main's Mul1 by the
        // gain in FP32 (EXEC 0x2b, the MID fields) before its one commit, as
        // the official RMS norm Mains compose; BF16 rows too wide for the
        // register file on the bodies of the functions it calls, since the
        // card commits their product before the gain, and every other form
        // there too.
        // Expected: within the rounding of the reduce unit's fold order.
        #[::core::polyasm::extension(dense, rms_norm_wide)]
        pub extern "polyasm" fn __rms_norm_wide(
            y: Operand,
            x: Operand,
            weight: Operand,
            epsilon: f64,
        ) -> Status {
            rms_norm_wide_entry(y, x, weight, epsilon)
        }

        /// [`elementwise_affine_entry`]: `x · weight + bias` into `y`, an
        /// absent `weight` or `bias` passed.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit: the pair Main of the product with the gain and
        // the pair Main of the sum with the shift (EXEC 0x2b), each broadcast
        // along the axes it lacks, and the commit into the encoding of `y`;
        // every other form on the bodies of the functions it calls.
        // Expected: within the rounding of the binary32 product before the
        // sum.
        #[::core::polyasm::extension(dense, elementwise_affine)]
        pub extern "polyasm" fn __elementwise_affine(
            y: Operand,
            x: Operand,
            weight: Option<Operand>,
            bias: Option<Operand>,
        ) -> Status {
            elementwise_affine_entry(y, x, weight, bias)
        }

        /// [`layer_normalized_entry`]: `x` in binary32 less its mean over
        /// its last `axes` axes, times the reciprocal root of the mean of
        /// the squares of the difference plus `epsilon`, into the binary32
        /// `y` of the extents of `x`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit: the mean of the statistic Main (the VRU 0x1543
        // total and the Div by the width), the pair Main of the difference
        // (EXEC 0x2b), then the Normalize row of [`__rms_normalized`] over
        // the difference; every other form on the bodies of the functions it
        // calls.
        // Expected: within the rounding of the reduce unit's fold order.
        #[::core::polyasm::extension(dense, layer_normalized)]
        pub extern "polyasm" fn __layer_normalized(
            y: Operand,
            x: Operand,
            axes: usize,
            epsilon: f64,
        ) -> Status {
            layer_normalized_entry(y, x, axes, epsilon)
        }

        /// [`layer_norm_entry`]: [`__layer_normalized`] of `x` over its last
        /// `axes` axes, then [`__elementwise_affine`] by `weight` and `bias`
        /// into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__layer_normalized`], then the Mains of
        // [`__elementwise_affine`] and the commit into the encoding of `y`;
        // every other form on the bodies of the functions it calls.
        // Expected: within the rounding of the reduce unit's fold order.
        #[::core::polyasm::extension(dense, layer_norm)]
        pub extern "polyasm" fn __layer_norm(
            y: Operand,
            x: Operand,
            weight: Option<Operand>,
            bias: Option<Operand>,
            axes: usize,
            epsilon: f64,
        ) -> Status {
            layer_norm_entry(y, x, [weight, bias], axes, epsilon)
        }

        /// [`group_norm_entry`]: [`__layer_normalized`] of each of `groups`
        /// groups of the channels of `x` `[batch, channels, ...]`, then
        /// [`__elementwise_affine`] by the `weight` and `bias` of each
        /// channel into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__layer_normalized`] over the view of `x` as
        // `[batch, groups, rest]`, then the Mains of [`__elementwise_affine`]
        // with the gain and the shift of each channel broadcast over its
        // places; every other form on the bodies of the functions it calls.
        // Expected: within the rounding of the reduce unit's fold order.
        #[::core::polyasm::extension(dense, group_norm)]
        pub extern "polyasm" fn __group_norm(
            y: Operand,
            x: Operand,
            groups: usize,
            weight: Option<Operand>,
            bias: Option<Operand>,
            epsilon: f64,
        ) -> Status {
            group_norm_entry(y, x, groups, [weight, bias], epsilon)
        }

        /// [`batch_norm_entry`]: `x` `[batch, channels, ...]` normalized by
        /// the running `mean` and `variance` of each channel, then times
        /// its `weight` and plus its `bias`, into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit over the channel rows: the Clip Add of ε, the
        // FPU root and reciprocal, the products and the difference of the
        // channel gain and shift (EXEC 0x2b), then the Mains of
        // [`__elementwise_affine`] over `x`; every other form on the bodies
        // of the functions it calls.
        // Expected: bits equal to `x · α + β` of `α = weight / sqrt(var + ε)`
        // and `β = bias - mean · α` in binary32, as `torch` evaluates it.
        #[::core::polyasm::extension(dense, batch_norm)]
        pub extern "polyasm" fn __batch_norm(
            y: Operand,
            x: Operand,
            mean: Operand,
            variance: Operand,
            weight: Option<Operand>,
            bias: Option<Operand>,
            epsilon: f64,
        ) -> Status {
            batch_norm_entry(y, x, [mean, variance], [weight, bias], epsilon)
        }

        /// [`pad_entry`]: `value` over `y`, then `x` into the window of `y`
        /// `top` places down and `left` places across its last two axes.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the constant Fill row of `value` (the pattern carried by the
        // transfer engines at source stride 0), then the DMA_W descriptors
        // (opcode 22) of the copy of `x` into its window of `y`; every other
        // form on the bodies of the functions it calls.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, pad)]
        pub extern "polyasm" fn __pad(
            y: Operand,
            x: Operand,
            top: usize,
            left: usize,
            value: f64,
        ) -> Status {
            pad_entry(y, x, top, left, value)
        }

        /// [`pool_entry`] of [`Pooling::Average`]: the mean of each window
        /// of `x` `[batch, channels, (height,) width]`, its padding counted,
        /// into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: [`__pad`] of zero where a padding stands, then the fold row of
        // the vector unit (the VRU total and the Div by the window) over the
        // strided windows the DMA_W descriptors read, the kernel axes loop
        // axes of stride `dilation` places; every other form on the bodies
        // of the functions it calls.
        // Expected: within the rounding of the reduce unit's fold order.
        #[::core::polyasm::extension(dense, pool_average)]
        pub extern "polyasm" fn __pool_average(
            y: Operand,
            x: Operand,
            kernel_h: usize,
            kernel_w: usize,
            stride_h: usize,
            stride_w: usize,
            padding_h: usize,
            padding_w: usize,
            dilation_h: usize,
            dilation_w: usize,
        ) -> Status {
            pool_entry::<{ Pooling::Average }>(
                y,
                x,
                [
                    [kernel_h, kernel_w],
                    [stride_h, stride_w],
                    [padding_h, padding_w],
                    [dilation_h, dilation_w],
                ],
            )
        }

        /// [`pool_entry`] of [`Pooling::Max`]: the largest element of each
        /// window of `x` `[batch, channels, (height,) width]` into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: [`__pad`] of negative infinity where a padding stands, then the
        // fold row of the vector unit (the VRU max) over the strided windows
        // the DMA_W descriptors read, the kernel axes loop axes of stride
        // `dilation` places; every other form on the bodies of the functions
        // it calls.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, pool_max)]
        pub extern "polyasm" fn __pool_max(
            y: Operand,
            x: Operand,
            kernel_h: usize,
            kernel_w: usize,
            stride_h: usize,
            stride_w: usize,
            padding_h: usize,
            padding_w: usize,
            dilation_h: usize,
            dilation_w: usize,
        ) -> Status {
            pool_entry::<{ Pooling::Max }>(
                y,
                x,
                [
                    [kernel_h, kernel_w],
                    [stride_h, stride_w],
                    [padding_h, padding_w],
                    [dilation_h, dilation_w],
                ],
            )
        }

        /// [`conv_entry`]: the convolution of `x` `[batch, channels,
        /// (height,) width]` by `weight` `[out_channels, channels / groups,
        /// (kernel_h,) kernel_w]` plus `bias` into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: [`__pad`] of zero where a padding stands, the DMA_W descriptors
        // (opcode 22) of the windows of each group into the columns
        // `[batch, places, channels · kernel]`, the Gemm row of the tensor
        // unit (TUC EXEC) over the columns and the kernels of the group with
        // the bias, and the DMA_W of the products into the channel slice of
        // `y`; every other form on the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, conv)]
        pub extern "polyasm" fn __conv(
            y: Operand,
            x: Operand,
            weight: Operand,
            bias: Option<Operand>,
            stride_h: usize,
            stride_w: usize,
            padding_h: usize,
            padding_w: usize,
            dilation_h: usize,
            dilation_w: usize,
            groups: usize,
        ) -> Status {
            conv_entry(
                [y, x, weight],
                bias,
                [
                    [stride_h, stride_w],
                    [padding_h, padding_w],
                    [dilation_h, dilation_w],
                ],
                groups,
            )
        }

        /// [`gated_silu_entry`]: `silu(gate) · up` into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit: the SiLU Main of the gate (EXEC 0x2b) and the
        // pair Main of its product with the up projection (EXEC 0x2b), as the
        // official MLP Mains compose; every other form on the bodies of the
        // functions it calls.
        // Expected: within the tolerance of the official SiLU Main.
        #[::core::polyasm::extension(dense, gated_silu)]
        pub extern "polyasm" fn __gated_silu(
            y: Operand,
            gate: Operand,
            up: Operand,
        ) -> Status {
            gated_silu_entry(y, gate, up)
        }

        /// [`gated_clamped_entry`]: the clamped SwiGLU of a GPT-OSS expert
        /// into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit, one Gated row: the Clip min of the gate, the
        // FMA Main's Clip ±limit of the up projection, the sigmoid Main (Mul0
        // α, FPU sigmoid 0xf0000106, Mul1 by the gate), the Clip Add of 1 and
        // the FMA Main's product, each EXEC 0x2b, as the official expert
        // Mains compose; every other form on the bodies of the functions it
        // calls.
        // Expected: within the tolerance of the official FPU sigmoid.
        #[::core::polyasm::extension(dense, gated_clamped)]
        pub extern "polyasm" fn __gated_clamped(
            y: Operand,
            gate: Operand,
            up: Operand,
            alpha: f64,
            limit: f64,
        ) -> Status {
            gated_clamped_entry(y, gate, up, alpha, limit)
        }

        /// [`rotary_entry`]: each channel pair of the two halves of the
        /// heads of `z` turned by its 2×2 matrix of `matrices` into the
        /// contiguous `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the transfer engines and the DPE: the DMA_W descriptors of the
        // matrices and of the transposed pairs, the batched 2×2 product text
        // of the tensor unit (TUC EXEC, 0x2f) and the DMA_W of the turned
        // pairs back, as the official rotary Mains compose; every other form
        // on the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, rotary_halves)]
        pub extern "polyasm" fn __rotary_halves(
            y: Operand,
            z: Operand,
            matrices: Operand,
        ) -> Status {
            rotary_entry::<{ Pairing::Halves }>(y, z, matrices)
        }

        /// [`rotary_entry`]: each interleaved channel pair of the heads of
        /// `z` turned by its 2×2 matrix of `matrices` into the contiguous
        /// `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the transfer engines and the DPE: the DMA_W descriptors of the
        // matrices and of the transposed pairs, the batched 2×2 product text
        // of the tensor unit (TUC EXEC, 0x2f) and the DMA_W of the turned
        // pairs back, as the official rotary Mains compose; every other form
        // on the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, rotary_interleaved)]
        pub extern "polyasm" fn __rotary_interleaved(
            y: Operand,
            z: Operand,
            matrices: Operand,
        ) -> Status {
            rotary_entry::<{ Pairing::Interleaved }>(y, z, matrices)
        }

        /// [`rotary_heads_entry`]: the first `rotary_dim` channels of each
        /// head of `x` turned by [`__rotary_halves`], the rest passed, into
        /// `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__rotary_halves`], then the DMA_W copies of the
        // turned and the passed channels into their slices of `y` (WAIT), as
        // the official rotary Mains compose; every other form on the bodies
        // of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, rotary_heads_halves)]
        pub extern "polyasm" fn __rotary_heads_halves(
            y: Operand,
            x: Operand,
            matrices: Operand,
            head_size: usize,
            rotary_dim: usize,
        ) -> Status {
            rotary_heads_entry::<{ Pairing::Halves }>(
                y, x, matrices, head_size, rotary_dim,
            )
        }

        /// [`rotary_heads_entry`]: the first `rotary_dim` channels of each
        /// head of `x` turned by [`__rotary_interleaved`], the rest passed,
        /// into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__rotary_interleaved`], then the DMA_W copies of
        // the turned and the passed channels into their slices of `y` (WAIT),
        // as the official rotary Mains compose; every other form on the
        // bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, rotary_heads_interleaved)]
        pub extern "polyasm" fn __rotary_heads_interleaved(
            y: Operand,
            x: Operand,
            matrices: Operand,
            head_size: usize,
            rotary_dim: usize,
        ) -> Status {
            rotary_heads_entry::<{ Pairing::Interleaved }>(
                y, x, matrices, head_size, rotary_dim,
            )
        }

        /// [`rotary_embedding_entry`]: the rotary matrices of `positions`
        /// gathered from `table`, then [`__rotary_heads_halves`] of `query`
        /// into `query_y` and of `key` into `key_y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the Gather row of the matrices (DMA_W mode 1 at the
        // positions), then the rows of [`__rotary_heads_halves`] of the query
        // and of the key, as the official rotary Mains compose; every other
        // form on the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, rotary_embedding_halves)]
        pub extern "polyasm" fn __rotary_embedding_halves(
            query_y: Operand,
            key_y: Operand,
            positions: Operand,
            query: Operand,
            key: Operand,
            table: Operand,
            head_size: usize,
            rotary_dim: usize,
        ) -> Status {
            rotary_embedding_entry::<{ Pairing::Halves }>(
                query_y, key_y, positions, query, key, table, head_size,
                rotary_dim,
            )
        }

        /// [`rotary_embedding_entry`]: the rotary matrices of `positions`
        /// gathered from `table`, then [`__rotary_heads_interleaved`] of
        /// `query` into `query_y` and of `key` into `key_y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the Gather row of the matrices (DMA_W mode 1 at the
        // positions), then the rows of [`__rotary_heads_interleaved`] of the
        // query and of the key, as the official rotary Mains compose; every
        // other form on the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, rotary_embedding_interleaved)]
        pub extern "polyasm" fn __rotary_embedding_interleaved(
            query_y: Operand,
            key_y: Operand,
            positions: Operand,
            query: Operand,
            key: Operand,
            table: Operand,
            head_size: usize,
            rotary_dim: usize,
        ) -> Status {
            rotary_embedding_entry::<{ Pairing::Interleaved }>(
                query_y, key_y, positions, query, key, table, head_size,
                rotary_dim,
            )
        }

        /// [`rotary_cos_sin_entry`]: the rotary embedding of `x` from `cos`
        /// and `sin` into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit's Mul0 of −sin (EXEC 0x2b), the DMA_W copies
        // of the 2×2 matrices from cos and sin, then the rows of
        // [`__rotary_halves`] and the DMA_W of the answer back to its head
        // order, as the official rotary Mains compose; every other form on
        // the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, rotary_cos_sin)]
        pub extern "polyasm" fn __rotary_cos_sin(
            y: Operand,
            x: Operand,
            cos: Operand,
            sin: Operand,
        ) -> Status {
            rotary_cos_sin_entry(y, x, cos, sin)
        }

        /// [`attention_scores_entry`]: `query @ key.T * scale + mask` into
        /// `scores`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the DPE's Q·Kᵀ product text (TUC EXEC 0x2f; prefill 0x27),
        // the vector unit's Mul by the scale (VRD Mul in the decode pass,
        // 0x2b) and the addition of the mask, as the official attention
        // Mains compose; every other form on the bodies of the functions it
        // calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, attention_scores)]
        pub extern "polyasm" fn __attention_scores(
            scores: Operand,
            query: Operand,
            key: Operand,
            mask: Operand,
            scale: f64,
        ) -> Status {
            attention_scores_entry(scores, query, key, mask, scale)
        }

        /// [`attend_values_entry`]: `weights @ value` written into `y` in
        /// the position-major order of the heads.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the DPE's P·V product text (TUC EXEC 0x2f, the Vᵀ transpose
        // 0x33 in decode) and the DMA_W strided copy back into the position
        // order (the Attend row's Y in decode), as the official attention
        // Mains compose; every other form on the bodies of the functions it
        // calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, attend_values)]
        pub extern "polyasm" fn __attend_values(
            y: Operand,
            weights: Operand,
            value: Operand,
        ) -> Status {
            attend_values_entry(y, weights, value)
        }

        /// [`attention_entry`]: [`__attention_scores`], the softmax of the
        /// scores and [`__attend_values`] into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__attention_scores`], the Attend row's softmax
        // Main (0x20b, 0x2b) and the rows of [`__attend_values`], as the
        // official attention Mains compose; every other form on the bodies
        // of the functions it calls.
        // Expected: within the tolerance of the official softmax Mains.
        #[::core::polyasm::extension(dense, attention)]
        pub extern "polyasm" fn __attention(
            y: Operand,
            query: Operand,
            key: Operand,
            value: Operand,
            mask: Operand,
            scale: f64,
        ) -> Status {
            attention_entry(y, query, key, value, mask, scale)
        }

        /// [`attention_biased_entry`]: `scale · (query @ key.T) + mask` in
        /// one product, the softmax and [`__attend_values`] into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the DPE's Q·Kᵀ product text with the scale and the mask in
        // its commit (TUC EXEC 0x2f), the softmax Main (0x20b, 0x2b) and the
        // rows of [`__attend_values`], as the official attention Mains
        // compose; every other form on the bodies of the functions it calls.
        // Expected: within the tolerance of the official softmax Mains.
        #[::core::polyasm::extension(dense, attention_biased)]
        pub extern "polyasm" fn __attention_biased(
            y: Operand,
            query: Operand,
            key: Operand,
            value: Operand,
            mask: Operand,
            scale: f64,
        ) -> Status {
            attention_biased_entry(y, query, key, value, mask, scale)
        }

        /// [`attention_sinks_entry`]: [`__attention_scores`], the softmax
        /// over the scores and the sink logit of each head, and
        /// [`__attend_values`] of the weights of the keys into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__attention_scores`], the DMA_W copy of the
        // sink column beside the scores, the softmax Main (0x20b, 0x2b) and
        // the rows of [`__attend_values`] over the key columns, as the
        // official attention Mains compose; every other form on the bodies
        // of the functions it calls.
        // Expected: within the tolerance of the official softmax Mains.
        #[::core::polyasm::extension(dense, attention_sinks)]
        pub extern "polyasm" fn __attention_sinks(
            y: Operand,
            query: Operand,
            key: Operand,
            value: Operand,
            mask: Operand,
            scale: f64,
            sinks: Operand,
        ) -> Status {
            attention_sinks_entry::<false>(
                y, query, key, value, mask, scale, sinks,
            )
        }

        /// [`attention_sinks_entry`] with one sink logit a row of each head
        /// in `sinks`, `[heads, positions]` read in place.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__attention_sinks`], the DMA_W copy of the
        // sink column read a row; every other form on the bodies of the
        // functions it calls.
        // Expected: within the tolerance of the official softmax Mains.
        #[::core::polyasm::extension(dense, attention_sinks_rows)]
        pub extern "polyasm" fn __attention_sinks_rows(
            y: Operand,
            query: Operand,
            key: Operand,
            value: Operand,
            mask: Operand,
            scale: f64,
            sinks: Operand,
        ) -> Status {
            attention_sinks_entry::<true>(
                y, query, key, value, mask, scale, sinks,
            )
        }

        /// [`embedding_entry`]: the row of `weight` each id of `ids` names
        /// into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the transfer engines: the Gather row of the table, one DMA_W
        // fragment the row an id names (mode 1 at the ids), as the official
        // embedding Mains compose; past the reach of the scale table, the
        // ids moved whole into the slices, the vector unit's Lshift of every
        // id by the log of the row bytes where they span a power of two, its
        // FXP Mul by the row bytes elsewhere, the low words back into the text
        // and the Gather row of those offsets; every other form on the
        // bodies of the functions it calls.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, embedding)]
        pub extern "polyasm" fn __embedding(
            y: Operand,
            weight: Operand,
            ids: Operand,
        ) -> Status {
            embedding_entry(y, weight, ids)
        }

        /// [`rotary_tables_entry`]: the `cos` and `sin` of the step's
        /// `positions` times `inv_freq`, times `scaling`, into `cos_y` and
        /// `sin_y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the DPE's outer product of the frequencies and the positions
        // (TUC EXEC 0x2f), the FPU's cos and sin and the vector unit's Mul by
        // the scaling (0x2b) and BF16 commits, as the official rotary Mains
        // compose; every other form on the bodies of the functions it calls.
        // Expected: within the tolerance of the official FPU cos and sin.
        #[::core::polyasm::extension(dense, rotary_tables)]
        pub extern "polyasm" fn __rotary_tables(
            cos_y: Operand,
            sin_y: Operand,
            positions: Operand,
            inv_freq: Operand,
            scaling: f64,
        ) -> Status {
            rotary_tables_entry(cos_y, sin_y, positions, inv_freq, scaling)
        }

        /// [`rotary_powers_entry`]: `base^(2i / dim)` of each place `i` of
        /// `y` in binary32.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit: the ramp of the even places (Fill), its FP32
        // fetch, the Div by the width and the FPU power of the base (0x2b),
        // as the official rotary initialization composes; every other form
        // on the bodies of the functions it calls.
        // Expected: within the tolerance of the official FPU power.
        #[::core::polyasm::extension(dense, rotary_powers)]
        pub extern "polyasm" fn __rotary_powers(
            y: Operand,
            dim: usize,
            base: f64,
        ) -> Status {
            rotary_powers_entry(y, dim, base)
        }

        /// [`rotary_frequencies_entry`]: `1 / base^(2i / dim)` into `y`, the
        /// inverse frequencies of the default rotary embedding.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__rotary_powers`], then the inverse Main (FPU
        // reciprocal) and the Mul by one (0x2b), as the official rotary
        // initialization composes; every other form on the bodies of the
        // functions it calls.
        // Expected: within the tolerance of the official FPU reciprocal.
        #[::core::polyasm::extension(dense, rotary_frequencies)]
        pub extern "polyasm" fn __rotary_frequencies(
            y: Operand,
            dim: usize,
            base: f64,
        ) -> Status {
            rotary_frequencies_entry(y, dim, base)
        }

        /// [`rotary_frequencies_llama3_entry`]: the inverse frequencies of
        /// the Llama 3 rotary scaling into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__rotary_frequencies`], then on the vector unit
        // the wavelengths (Div), the smooth ramp (Div, Sub, Div), its blend
        // (Affine, Mul, Div, Add) and the two band Selects over the Branch
        // compares (Gt, Lt), as the official rotary initialization composes;
        // every other form on the bodies of the functions it calls.
        // Expected: within the tolerance of the official FPU reciprocal.
        #[::core::polyasm::extension(dense, rotary_frequencies_llama3)]
        pub extern "polyasm" fn __rotary_frequencies_llama3(
            y: Operand,
            dim: usize,
            base: f64,
            factor: f64,
            low: f64,
            high: f64,
            original: f64,
        ) -> Status {
            rotary_frequencies_llama3_entry(
                y, dim, base, factor, low, high, original,
            )
        }

        /// [`rotary_frequencies_yarn_entry`]: the inverse frequencies of the
        /// YaRN rotary scaling over the ramp from `low` to `high` into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__rotary_powers`] and [`__rotary_frequencies`],
        // then on the vector unit the interpolation (Mul, reciprocal, Mul),
        // the ramp (Fill, Sub, Div, Clip, Affine) and the blend (Mul, Mul,
        // Add), as the official rotary initialization composes; every other
        // form on the bodies of the functions it calls.
        // Expected: within the tolerance of the official FPU reciprocal.
        #[::core::polyasm::extension(dense, rotary_frequencies_yarn)]
        pub extern "polyasm" fn __rotary_frequencies_yarn(
            y: Operand,
            dim: usize,
            base: f64,
            factor: f64,
            low: f64,
            high: f64,
        ) -> Status {
            rotary_frequencies_yarn_entry(y, dim, base, factor, low, high)
        }

        /// [`rotary_matrices_entry`]: the 2×2 rotation matrices
        /// `[[cos, −sin], [sin, cos]]` of every position up to the first
        /// extent of `y` from `inv_freq` times `scaling`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the ramp of the positions (Fill), the rows of
        // [`__rotary_tables`], the Mul of −sin (0x2b) and the DMA_W copies of
        // the four entries, as the official rotary cache composes; every
        // other form on the bodies of the functions it calls.
        // Expected: within the tolerance of the official FPU cos and sin.
        #[::core::polyasm::extension(dense, rotary_matrices)]
        pub extern "polyasm" fn __rotary_matrices(
            y: Operand,
            inv_freq: Operand,
            scaling: f64,
        ) -> Status {
            rotary_matrices_entry(y, inv_freq, scaling)
        }

        /// [`linear_fp8_entry`]: `input` quantized to float8 E4M3 a block at
        /// a time, times the E4M3 `weight` and both block scales `scale`,
        /// into `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit's dynamic quantization (Abs, the block Max
        // on the reduce unit, Div by 448, Add of the floor, Div, the E4M3
        // commit), the DPE's FP8 product text (TUC EXEC 0x3f) and the scale
        // Muls and the block sum, as the official FP8 Linear Mains compose;
        // every other form on the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, linear_fp8)]
        pub extern "polyasm" fn __linear_fp8(
            y: Operand,
            input: Operand,
            weight: Operand,
            scale: Operand,
        ) -> Status {
            linear_fp8_entry(y, input, weight, scale)
        }

        /// [`route_experts_entry`]: the `top_k` largest router logits of
        /// each token, their indices into `indices` and their renormalized
        /// softmax into `weights`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the vector unit: the Top row of the logits (the reduce unit's
        // largest k), the FP32 fetch, the softmax Mains (0x20b, 0x2b), the
        // VRU total and the Div by it, and the BF16 commit, as the official
        // router Mains compose; every other form on the bodies of the
        // functions it calls.
        // Expected: the indices equal; the weights within the tolerance of
        // the official softmax Mains.
        #[::core::polyasm::extension(dense, route_experts)]
        pub extern "polyasm" fn __route_experts(
            weights: Operand,
            indices: Operand,
            logits: Operand,
        ) -> Status {
            route_experts_entry(weights, indices, logits)
        }

        /// [`expert_linear_entry`]: `x @ dequantize(blocks, scales) + bias`
        /// into `y`, the MXFP4 projection of one expert.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the DPE: the MXFP4 weights widened on the vector unit (the
        // E2M1 codes by their E8M0 block exponents) and the product text of
        // the tensor unit (TUC EXEC 0x2f) with the bias in its commit, as the
        // official expert Mains compose; every other form on the bodies of
        // the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, expert_linear)]
        pub extern "polyasm" fn __expert_linear(
            y: Operand,
            x: Operand,
            blocks: Operand,
            scales: Operand,
            bias: Operand,
        ) -> Status {
            expert_linear_entry(y, x, blocks, scales, bias)
        }

        /// [`expert_entry`]: one GPT-OSS expert over the tokens of `x` into
        /// `y`.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the rows of [`__expert_linear`] of the gate and up projection,
        // the Gated row of [`__gated_clamped`] and the rows of
        // [`__expert_linear`] of the down projection, as the official expert
        // Mains compose; every other form on the bodies of the functions it
        // calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, expert)]
        pub extern "polyasm" fn __expert(
            y: Operand,
            x: Operand,
            gate_up_blocks: Operand,
            gate_up_scales: Operand,
            gate_up_bias: Operand,
            down_blocks: Operand,
            down_scales: Operand,
            down_bias: Operand,
            alpha: f64,
            limit: f64,
        ) -> Status {
            expert_entry(
                y,
                x,
                [gate_up_blocks, gate_up_scales, gate_up_bias],
                [down_blocks, down_scales, down_bias],
                alpha,
                limit,
            )
        }

        /// [`experts_weight_stationary_entry`]: the experts of the routed
        /// tokens of `x` into the slots of `y` `[tokens, top_k, hidden]`,
        /// one hit expert at a time.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: the one-hot and the hit count of the experts on the vector
        // unit, the Compact row of the hit experts and of each expert's
        // slots, then per hit expert the Gather row of its tokens, the rows of
        // [`__expert`] and the Scatter row of its answers into their slots, as
        // the official expert Mains compose; every other form on the bodies of
        // the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, experts_weight_stationary)]
        pub extern "polyasm" fn __experts_weight_stationary(
            y: Operand,
            x: Operand,
            indices: Operand,
            gate_up_blocks: Operand,
            gate_up_scales: Operand,
            gate_up_bias: Operand,
            down_blocks: Operand,
            down_scales: Operand,
            down_bias: Operand,
            alpha: f64,
            limit: f64,
        ) -> Status {
            experts_weight_stationary_entry(
                y,
                x,
                indices,
                [gate_up_blocks, gate_up_scales, gate_up_bias],
                [down_blocks, down_scales, down_bias],
                alpha,
                limit,
            )
        }

        /// [`experts_activation_stationary_entry`]: the expert of each
        /// routed slot of `x` into its slot of `y` `[tokens, top_k,
        /// hidden]`, one slot at a time.
        #[cfg(not(bootstrap))]
        #[cfg(feature = "alloc")]
        // RNGD: per slot the rows of [`__expert`] over its token and the DMA_W
        // copy of its answer into the slot, as the official expert Mains
        // compose; every other form on the bodies of the functions it calls.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, experts_activation_stationary)]
        pub extern "polyasm" fn __experts_activation_stationary(
            y: Operand,
            x: Operand,
            indices: Operand,
            gate_up_blocks: Operand,
            gate_up_scales: Operand,
            gate_up_bias: Operand,
            down_blocks: Operand,
            down_scales: Operand,
            down_bias: Operand,
            alpha: f64,
            limit: f64,
        ) -> Status {
            experts_activation_stationary_entry(
                y,
                x,
                indices,
                [gate_up_blocks, gate_up_scales, gate_up_bias],
                [down_blocks, down_scales, down_bias],
                alpha,
                limit,
            )
        }

        /// [`select_entry`]: each element of `a` where `condition` holds,
        /// of `b` elsewhere.
        #[cfg(not(bootstrap))]
        // RNGD: the vector unit: the Select row, the mask of each lane from the
        // Branch compare of the condition with 0, then `b ^ (mask & (a ^ b))`
        // by three alternating-run Logic Mains, as the official selections
        // compose.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, select)]
        pub extern "polyasm" fn __select(
            y: Operand,
            condition: Operand,
            a: Operand,
            b: Operand,
        ) -> Status {
            select_entry(y, condition, a, b)
        }

        /// [`cat_entry`]: each of `parts` into its slice of `y` along
        /// `axis`, in order.
        #[cfg(not(bootstrap))]
        // RNGD: the transfer engines: one DMA_W descriptor (opcode 22) a part,
        // its source the part's view and its destination the part's slice of
        // `y` along `axis`, then WAIT; every other form on this body.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, cat)]
        pub extern "polyasm" fn __cat(
            y: Operand,
            parts: &[Operand],
            axis: usize,
        ) -> Status {
            cat_entry(y, parts, axis)
        }

        /// [`take_entry`]: each element of `y` the element of `table` its
        /// index names along `axis`.
        #[cfg(not(bootstrap))]
        // RNGD: the transfer engines: the DMA_W descriptors (opcode 22) of the
        // Gather row, one fragment the row of `table` an index names along
        // `axis`, the indices of 32 or 64 bits; every other form on this body.
        // Expected: bits equal.
        #[::core::polyasm::extension(dense, take)]
        pub extern "polyasm" fn __take(
            y: Operand,
            table: Operand,
            axis: usize,
            index: Operand,
        ) -> Status {
            take_entry(y, table, axis, index)
        }

        /// [`gemm_entry`] of [`Width::Single`].
        #[cfg(not(bootstrap))]
        // RNGD: the DPE: the product text of the tensor unit (TUC EXEC) over
        // the extents and the row strides the operands name, one run a product
        // of the batch, the operands brought into the slices by DMA_W
        // descriptors.
        // Expected: within the rounding of the DPE accumulation order.
        #[::core::polyasm::extension(dense, gemm_single)]
        pub extern "polyasm" fn __gemm_single(
            y: Operand,
            a: Operand,
            b: Operand,
            bias: Option<Operand>,
            alpha: f64,
        ) -> Status {
            gemm_entry::<{ Width::Single }>(y, a, b, bias, alpha)
        }

        /// [`gemm_entry`] of [`Width::Double`].
        #[cfg(not(bootstrap))]
        // RNGD: this body on the host: the DPE holds no binary64 product.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(dense, gemm_double)]
        pub extern "polyasm" fn __gemm_double(
            y: Operand,
            a: Operand,
            b: Operand,
            bias: Option<Operand>,
            alpha: f64,
        ) -> Status {
            gemm_entry::<{ Width::Double }>(y, a, b, bias, alpha)
        }

        /// [`paired_entry`]: the product of [`gemm_entry`] of
        /// [`Width::Single`] with the BFloat16 depths of its matrices summed
        /// in pairs.
        #[cfg(not(bootstrap))]
        // RNGD: this body on the host.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(dense, gemm_paired)]
        pub extern "polyasm" fn __gemm_paired(
            y: Operand,
            a: Operand,
            b: Operand,
            bias: Option<Operand>,
            alpha: f64,
        ) -> Status {
            paired_entry(y, a, b, bias, alpha)
        }

        $(
            #[doc = concat!("[`zip_entry`] of [`Binary::", stringify!($Zip), "`] in binary32.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit: the Map Binary row with the
            // operation of its name, one alternating-run Main of the official
            // binary compositions (the sum and the bounds on the Clip units,
            // the difference and the product on the FMA unit, the quotient on
            // the FPU) over the strided operands the transfer engines bring;
            // binary64 on this body.
            // Expected: binary32 bits equal (each element rounds once as here).
            #[::core::polyasm::extension(dense, ${concat($zip, _single)})]
            pub extern "polyasm" fn ${concat(__, $zip, _single)}(
                y: Operand,
                a: Operand,
                b: Option<Operand>,
                constant: f64,
                alpha: f64,
            ) -> Status {
                zip_entry::<{ Binary::$Zip }, { Width::Single }>(
                    y, a, b, constant, alpha,
                )
            }

            #[doc = concat!("[`zip_entry`] of [`Binary::", stringify!($Zip), "`] in binary64.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit: the Map Binary row with the
            // operation of its name, one alternating-run Main of the official
            // binary compositions (the sum and the bounds on the Clip units,
            // the difference and the product on the FMA unit, the quotient on
            // the FPU) over the strided operands the transfer engines bring;
            // binary64 on this body.
            // Expected: binary32 bits equal (each element rounds once as here).
            #[::core::polyasm::extension(dense, ${concat($zip, _double)})]
            pub extern "polyasm" fn ${concat(__, $zip, _double)}(
                y: Operand,
                a: Operand,
                b: Option<Operand>,
                constant: f64,
                alpha: f64,
            ) -> Status {
                zip_entry::<{ Binary::$Zip }, { Width::Double }>(
                    y, a, b, constant, alpha,
                )
            }
        )+

        $(
            #[doc = concat!("[`map_entry`] of [`Unary::", stringify!($Map), "`] in binary32.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit: the Map Single row with the
            // operation of its name, one lane Main (the exponential on the Exp
            // unit 12, the other functions on their FPU codes); binary64 on
            // this body.
            // Expected: binary32 within the tolerance of the official EDF task
            // of the same map, the exact maps bits equal.
            #[::core::polyasm::extension(dense, ${concat($map, _single)})]
            pub extern "polyasm" fn ${concat(__, $map, _single)}(
                y: Operand,
                x: Operand,
                first: f64,
                second: f64,
            ) -> Status {
                map_entry::<{ Unary::$Map }, { Width::Single }>(
                    y, x, first, second,
                )
            }

            #[doc = concat!("[`map_entry`] of [`Unary::", stringify!($Map), "`] in binary64.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit: the Map Single row with the
            // operation of its name, one lane Main (the exponential on the Exp
            // unit 12, the other functions on their FPU codes); binary64 on
            // this body.
            // Expected: binary32 within the tolerance of the official EDF task
            // of the same map, the exact maps bits equal.
            #[::core::polyasm::extension(dense, ${concat($map, _double)})]
            pub extern "polyasm" fn ${concat(__, $map, _double)}(
                y: Operand,
                x: Operand,
                first: f64,
                second: f64,
            ) -> Status {
                map_entry::<{ Unary::$Map }, { Width::Double }>(
                    y, x, first, second,
                )
            }
        )+

        $(
            #[doc = concat!("[`fold_entry`] of [`Fold::", stringify!($Fold), "`] in binary32.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit: the reduce unit folds each
            // row, the sum from zero and the largest from −∞ as the official
            // reduce Mains fold; binary64 on this body.
            // Expected: the sum within the rounding of its fold order, the
            // largest and the smallest bits equal.
            #[::core::polyasm::extension(dense, ${concat($fold, _single)})]
            pub extern "polyasm" fn ${concat(__, $fold, _single)}(
                y: Operand,
                x: Operand,
                axes: u64,
            ) -> Status {
                fold_entry::<{ Fold::$Fold }, { Width::Single }>(y, x, axes)
            }

            #[doc = concat!("[`fold_entry`] of [`Fold::", stringify!($Fold), "`] in binary64.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit: the reduce unit folds each
            // row, the sum from zero and the largest from −∞ as the official
            // reduce Mains fold; binary64 on this body.
            // Expected: the sum within the rounding of its fold order, the
            // largest and the smallest bits equal.
            #[::core::polyasm::extension(dense, ${concat($fold, _double)})]
            pub extern "polyasm" fn ${concat(__, $fold, _double)}(
                y: Operand,
                x: Operand,
                axes: u64,
            ) -> Status {
                fold_entry::<{ Fold::$Fold }, { Width::Double }>(y, x, axes)
            }
        )+

        $(
            #[doc = concat!("[`softmax_entry`] of [`Softmax::", stringify!($Softmax), "`] in binary32.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit in the composition of the
            // official softmax Mains: the largest element of each row into
            // register row 0, the total of `exp(x − max)` into register row 1,
            // each `exp(x − max)` over the total; binary64 on this body.
            // Expected: within the tolerance of the official EDF task of the
            // softmax.
            #[::core::polyasm::extension(dense, ${concat($softmax, _single)})]
            pub extern "polyasm" fn ${concat(__, $softmax, _single)}(
                y: Operand,
                x: Operand,
                axis: usize,
            ) -> Status {
                softmax_entry::<{ Softmax::$Softmax }, { Width::Single }>(
                    y, x, axis,
                )
            }

            #[doc = concat!("[`softmax_entry`] of [`Softmax::", stringify!($Softmax), "`] in binary64.")]
            #[cfg(not(bootstrap))]
            // RNGD: binary32 on the vector unit in the composition of the
            // official softmax Mains: the largest element of each row into
            // register row 0, the total of `exp(x − max)` into register row 1,
            // each `exp(x − max)` over the total; binary64 on this body.
            // Expected: within the tolerance of the official EDF task of the
            // softmax.
            #[::core::polyasm::extension(dense, ${concat($softmax, _double)})]
            pub extern "polyasm" fn ${concat(__, $softmax, _double)}(
                y: Operand,
                x: Operand,
                axis: usize,
            ) -> Status {
                softmax_entry::<{ Softmax::$Softmax }, { Width::Double }>(
                    y, x, axis,
                )
            }
        )+

    };
}

dense! {
    zip: zip_add Add, zip_sub Sub, zip_mul Mul, zip_div Div, zip_max Max,
        zip_min Min, zip_pow Pow, zip_remainder Remainder,
        zip_floor_divide FloorDivide, zip_atan2 Atan2, zip_eq Eq, zip_ne Ne,
        zip_lt Lt, zip_le Le, zip_gt Gt, zip_ge Ge, zip_and And, zip_or Or,
        zip_xor Xor, zip_shift_left ShiftLeft, zip_shift_right ShiftRight;
    map: map_identity Identity, map_neg Neg, map_abs Abs, map_exp Exp,
        map_exp2 Exp2, map_expm1 Expm1, map_log Log, map_log2 Log2,
        map_log1p Log1p, map_sqrt Sqrt, map_rsqrt Rsqrt,
        map_reciprocal Reciprocal, map_sigmoid Sigmoid, map_silu Silu,
        map_tanh Tanh, map_erf Erf, map_gelu_erf GeluErf,
        map_gelu_tanh GeluTanh, map_relu Relu, map_leaky_relu LeakyRelu,
        map_elu Elu, map_softplus Softplus, map_hard_sigmoid HardSigmoid,
        map_hard_swish HardSwish, map_mish Mish, map_sin Sin, map_cos Cos,
        map_floor Floor, map_ceil Ceil, map_round Round,
        map_round_even RoundEven, map_trunc Trunc, map_pow_scalar PowScalar,
        map_clamp Clamp, map_affine Affine, map_not Not, map_sign Sign,
        map_square Square;
    fold: fold_sum Sum, fold_mean Mean, fold_max Max, fold_min Min,
        fold_prod Prod, fold_sum_squares SumSquares, fold_any Any,
        fold_all All, fold_arg_max ArgMax, fold_arg_min ArgMin,
        fold_log_sum_exp LogSumExp;
    softmax: softmax Plain, log_softmax Log;
}

/// One tensor: an address, an encoding and a strided layout over at most
/// [`RANK`] axes, outermost first. Strides count elements and may be zero
/// (a broadcast axis) or negative.
#[repr(C)]
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
pub struct Operand {
    /// The guest byte address of element `(0, .., 0)`.
    pub address: u64,
    /// The encoding code ([`code`]).
    pub encoding: Code,
    /// How many axes the view names.
    pub rank: usize,
    /// The extent of every axis; axes past the rank hold 1.
    pub extents: [usize; RANK],
    /// The stride of every axis, in elements; axes past the rank hold 0.
    pub strides: [isize; RANK],
}

impl Operand {
    /// A new axis of extent one before axis `axis`.
    #[cfg(feature = "alloc")]
    #[must_use]
    fn unsqueeze(self, axis: usize) -> Self {
        let mut view = self;
        for at in (axis..self.rank).rev() {
            view.extents[at + 1] = view.extents[at];
            view.strides[at + 1] = view.strides[at];
        }
        view.extents[axis] = 1;
        view.strides[axis] = 0;
        view.rank += 1;
        view
    }

    /// The axes in the order `order` names.
    #[must_use]
    fn permute(self, order: &[usize]) -> Self {
        let mut view = self;
        for (axis, &from) in order.iter().enumerate().take(self.rank) {
            view.extents[axis] = self.extents[from];
            view.strides[axis] = self.strides[from];
        }
        view
    }

    /// The batch axis `axis` taken as the rows of the matrices of a view of
    /// `rank` axes whose matrices hold one row each.
    #[must_use]
    fn rows(self, axis: usize, rank: usize) -> Self {
        let mut view = self;
        view.extents[rank - 2] = self.extents[axis];
        view.strides[rank - 2] = self.strides[axis];
        view.extents[axis] = 1;
        view.strides[axis] = 0;
        view
    }

    /// Axis `axis` moved to the innermost place.
    fn innermost(self, axis: usize) -> Self {
        let mut order = [0_usize; RANK];
        let mut at = 0;
        for from in 0..self.rank {
            if from != axis {
                order[at] = from;
                at += 1;
            }
        }
        order[at] = axis;
        self.permute(&order[..self.rank])
    }

    /// The view with outer axes of extent one up to `rank` axes: the axes of
    /// the view moved out once, the axes before them of extent one, as a new
    /// first axis one axis at a time answers.
    #[must_use]
    #[inline(always)]
    fn lifted(self, rank: usize) -> Self {
        let mut view = self;
        let by = rank.saturating_sub(self.rank);
        if by == 0 {
            return view;
        }
        view.extents[by..rank].copy_from_slice(&self.extents[..self.rank]);
        view.strides[by..rank].copy_from_slice(&self.strides[..self.rank]);
        view.extents[..by].fill(1);
        view.strides[..by].fill(0);
        view.rank = rank;
        view
    }

    /// How many elements the view names.
    #[must_use]
    fn count(&self) -> usize {
        self.extents[..self.rank].iter().product()
    }

    /// The element `(0, .., 0)` as a pointer.
    fn base(&self) -> *mut u8 {
        self.address as usize as *mut u8
    }

    /// The element offset of one index, outermost axis first.
    #[inline(always)]
    fn offset(&self, index: &[usize]) -> isize {
        let mut offset = 0_isize;
        for (&at, &stride) in index.iter().zip(&self.strides).take(self.rank) {
            offset += at as isize * stride;
        }
        offset
    }

    /// Whether the encoding holds an integer and no float.
    fn integral(&self) -> bool {
        __integral(self.encoding)
    }
}

/// Answers whether an encoding holds integers or truth values.
#[cfg(not(bootstrap))]
// RNGD: the host answers it from the encoding of the operand while it writes
// the fetch and commit data types of the commands; the card takes no command
// for it.
// Expected: equal to this body.
#[::core::polyasm::extension(dense, integral)]
pub extern "polyasm" fn __integral(encoding: Code) -> bool {
    matches!(
        encoding,
        Code::I8
            | Code::U8
            | Code::I16
            | Code::I32
            | Code::I64
            | Code::Bool8
            | Code::I4
            | Code::U4
    )
}

/// Writes the softmax of `x` over its axis `axis` into `y`, `log_softmax`
/// where `KIND` is [`Softmax::Log`], and answers its [`Status`]: each row less
/// its largest element (a NaN the largest), the exponential of each difference
/// through the exponential of the math set (binary64 where `y` is binary64),
/// their sum in [`VECTOR`] chains, the element `i` of a row added in ascending
/// order into the chain `i % VECTOR`, the chains summed in the fixed tree of
/// [`total`] (one sum in ascending order where `y` is binary64), each
/// exponential over the sum (the logarithm of the sum subtracted from each
/// difference where `log`), every step rounded to the precision of the row.
#[cfg(not(bootstrap))]
#[inline(always)]
fn softmax_entry<const KIND: Softmax, const WIDTH: Width>(
    y: Operand,
    x: Operand,
    axis: usize,
) -> Status {
    let (x, y) = (x.innermost(axis), y.innermost(axis));
    let along = |view: &Operand| view.strides[view.rank.max(1) - 1] == 1;
    let served = matches!((KIND, WIDTH), (Softmax::Plain, Width::Single))
        && x.rank > 0
        && along(&x)
        && along(&y);
    let road = match (!served, x.encoding, y.encoding) {
        (true, ..) => None,
        (_, Code::F32, Code::F32) => Some(softened::<Single, Single> as Soft),
        (_, Code::F32, Code::Bf16) => Some(softened::<Single, Brain> as Soft),
        (_, Code::Bf16, Code::F32) => Some(softened::<Brain, Single> as Soft),
        (_, Code::Bf16, Code::Bf16) => Some(softened::<Brain, Brain> as Soft),
        _ => None,
    };
    if y.rank != x.rank || !self::same(&y.extents, &x.extents) {
        return Status::Shape;
    }
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe {
        match road {
            Some(road) => road(&x, &y),
            None => softmax_body::<KIND, WIDTH>(&x, &y),
        }
    }
}

/// One row road of [`__softmax`].
type Soft = unsafe fn(&Operand, &Operand) -> Status;

/// The binary32 exponential of the softmax: the exponential of the math set.
#[inline(always)]
fn exp32(value: f32) -> f32 {
    <f32 as ::polyasm_plugin_math::Elementary<
        { ::polyasm_plugin_math::Tolerance::Exact },
    >>::exp(value)
}

/// The row road of [`__softmax`] over rows whose elements lie one after the
/// other: each row read as binary32 three times, as [`softmax_body`] reads
/// each element of these encodings, the exponentials of a row of at most
/// [`HELD`] elements raised sixteen lanes at a time ([`__exp`], the bits of
/// the exponential of the math set) and held for the quotients, every
/// answer narrowed once into the encoding of `y`.
unsafe fn softened<X: Element, Y: Element>(x: &Operand, y: &Operand) -> Status {
    // SAFETY: forwarded from the caller.
    unsafe {
        match x.extents[x.rank - 1] <= SOFT {
            true => softened_in::<X, Y, SOFT>(x, y),
            false => softened_in::<X, Y, HELD>(x, y),
        }
    }
}

/// [`softened`] over a buffer of `N` exponentials.
#[inline(always)]
unsafe fn softened_in<X: Element, Y: Element, const N: usize>(
    x: &Operand,
    y: &Operand,
) -> Status {
    let width = x.extents[x.rank - 1] as isize;
    let mut held = [0.0_f32; N];
    rows(x, |index| {
        let (from, to) =
            (x.offset(&index[..x.rank]), y.offset(&index[..y.rank]));
        // SAFETY: the caller holds the rows of X and Y.
        let value = |i: isize| unsafe { X::read(x.base(), from + i) };
        // SAFETY: the caller holds the rows of X.
        let whole = |i: isize| unsafe { X::lanes(x.base(), from + i) };
        // SAFETY: the caller holds the row of Y for writing.
        let put = |start: isize, answers: F32x16, count, lone: bool| unsafe {
            match lone {
                true => Y::write(y.base(), to + start, answers[0]),
                false => Y::store(y.base(), to + start, answers, count),
            }
        };
        soften(value, whole, width, &mut held, put);
        Status::Done
    })
}

/// One row of [`softened`]: the softmax of the `width` elements `value` and
/// `whole` read, its exponentials held in `held`, its answers into `put` a
/// run at a time from the place of the first (one element alone, marked, in
/// a row past [`HELD`] or past `held`), the bits [`softened`] writes.
#[inline(always)]
fn soften(
    value: impl Fn(isize) -> f32,
    whole: impl Fn(isize) -> F32x16,
    width: isize,
    held: &mut [f32],
    mut put: impl FnMut(isize, F32x16, usize, bool),
) {
    let kept = width as usize <= HELD.min(held.len());
    let maximum = self::peak(&value, &whole, width);
    let mut chains = [0.0_f32; VECTOR];
    if kept {
        let row = &mut held[..width as usize];
        for (start, run) in row.chunks_mut(VECTOR).enumerate() {
            let start = (start * VECTOR) as isize;
            let lanes: F32x16 = match run.len() {
                VECTOR => vector::Zip::<{ vector::Name::F32x16Sub }>::zip(
                    whole(start),
                    [maximum; VECTOR],
                ),
                count => {
                    let mut lanes = [0.0_f32; VECTOR];
                    for (i, lane) in (start..).zip(&mut lanes[..count]) {
                        *lane = value(i) - maximum;
                    }
                    lanes
                }
            };
            // Every lane below the floor of the exponential raises zero.
            let raised = match lanes.iter().all(|&lane| lane < UNDER) {
                true => [0.0; VECTOR],
                false => vector::Map::<{ vector::Name::F32x16Exp }>::map(lanes),
            };
            // Each run held in one store and added into the chains as it
            // rises.
            vector::Store::<{ vector::Name::F32x16StorePartial }>::store(
                run, raised,
            );
            match run.len() {
                VECTOR => {
                    chains = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                        chains, raised,
                    );
                }
                count => {
                    for (chain, &raised) in
                        chains.iter_mut().zip(&raised[..count])
                    {
                        *chain += raised;
                    }
                }
            }
        }
    } else {
        for i in 0..width {
            chains[i as usize % VECTOR] += exp32(value(i) - maximum);
        }
    }
    let total = self::total(chains);
    if !kept {
        for i in 0..width {
            put(i, [exp32(value(i) - maximum) / total; VECTOR], 1, true);
        }
        return;
    }
    for (start, run) in held[..width as usize].chunks(VECTOR).enumerate() {
        let answers = vector::Zip::<{ vector::Name::F32x16Div }>::zip(
            padded(run),
            [total; VECTOR],
        );
        put((start * VECTOR) as isize, answers, run.len(), false);
    }
}

/// Answers the largest of the `width` elements `value` reads, the first of
/// the row that no later element passes and the last NaN where one stands
/// among them: sixteen lanes at a time, then its lanes in turn, and every
/// element in turn where a NaN stands in the row. Each answer equals the one
/// element by element in turn but for the sign of a largest zero, which
/// every difference from it keeps.
#[inline(always)]
fn peak(
    value: impl Fn(isize) -> f32,
    whole: impl Fn(isize) -> F32x16,
    width: isize,
) -> f32 {
    let mut lanes = [f32::NEG_INFINITY; VECTOR];
    let mut odd = [0.0_f32; VECTOR];
    let marked = [f32::from_bits(u32::MAX); VECTOR];
    for start in (0..width).step_by(VECTOR) {
        let run: F32x16 = match width - start >= VECTOR as isize {
            true => whole(start),
            false => {
                let mut run = [f32::NEG_INFINITY; VECTOR];
                for (i, lane) in (start..width).zip(&mut run) {
                    *lane = value(i);
                }
                run
            }
        };
        let above =
            vector::Compare::<{ vector::Name::F32x16Lt }>::compare(lanes, run);
        lanes =
            vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
                run, lanes, above,
            );
        let nan =
            vector::Compare::<{ vector::Name::F32x16Ne }>::compare(run, run);
        odd = vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
            marked, odd, nan,
        );
    }
    let mut maximum = f32::NEG_INFINITY;
    let walked = |maximum: &mut f32, held: f32| {
        if held > *maximum || held.is_nan() {
            *maximum = held;
        }
    };
    match odd.iter().any(|lane| lane.to_bits() != 0) {
        true => (0..width).for_each(|i| walked(&mut maximum, value(i))),
        false => lanes.iter().for_each(|&lane| walked(&mut maximum, lane)),
    }
    maximum
}

/// The body of [`__softmax`] over the innermost axis, `log_softmax` where
/// `log`.
#[inline(always)]
unsafe fn softmax_body<const KIND: Softmax, const WIDTH: Width>(
    x: &Operand,
    y: &Operand,
) -> Status {
    let width = x.extents[x.rank.max(1) - 1];
    let exp = |value: f64| {
        if matches!(WIDTH, Width::Double) {
            <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(value)
        } else {
            f64::from(exp32(value as f32))
        }
    };
    // SAFETY: the caller holds X.
    let value = |index: &[usize]| rounded::<WIDTH>(unsafe { load(x, index) });
    rows(x, |index: &mut [usize; RANK]| {
        let last = x.rank - 1;
        let mut maximum = f64::NEG_INFINITY;
        for column in 0..width {
            index[last] = column;
            let held = value(&index[..x.rank]);
            if held > maximum || held.is_nan() {
                maximum = held;
            }
        }
        let mut total = 0.0;
        let mut chains = [0.0_f32; VECTOR];
        for column in 0..width {
            index[last] = column;
            let held = rounded::<WIDTH>(value(&index[..x.rank]) - maximum);
            match WIDTH {
                Width::Double => total = rounded::<WIDTH>(total + exp(held)),
                Width::Single => chains[column % VECTOR] += exp(held) as f32,
            }
        }
        if matches!(WIDTH, Width::Single) {
            total = f64::from(self::total(chains));
        }
        let log_total = match KIND {
            Softmax::Log => rounded::<WIDTH>(<f64 as math::Elementary<
                { math::Tolerance::Micro },
            >>::ln(total)),
            Softmax::Plain => 0.0,
        };
        for column in 0..width {
            index[last] = column;
            let held = rounded::<WIDTH>(value(&index[..x.rank]) - maximum);
            let answer = if matches!(KIND, Softmax::Log) {
                rounded::<WIDTH>(held - log_total)
            } else {
                rounded::<WIDTH>(exp(held) / total)
            };
            // SAFETY: the caller holds Y for writing.
            if !unsafe { encode(y, y.offset(&index[..y.rank]), answer) } {
                return Status::Unanswered;
            }
        }
        Status::Done
    })
}

/// Walks every row of the innermost axis of `view`, handing the outer index.
fn rows(
    view: &Operand,
    mut each: impl FnMut(&mut [usize; RANK]) -> Status,
) -> Status {
    if view.rank == 0 {
        return Status::Shape;
    }
    if view.count() == 0 {
        return Status::Done;
    }
    let outer = view.rank - 1;
    let mut index = [0_usize; RANK];
    loop {
        let answer = each(&mut index);
        if answer != Status::Done {
            return answer;
        }
        index[outer] = 0;
        if !advance(&mut index[..outer], &view.extents[..outer]) {
            return Status::Done;
        }
    }
}

/// Writes `y = a op alpha · b` for the [`Binary`] op `OP` over every element
/// of `y`, `a` and `b` broadcast to it and `b` absent taking `constant`, and
/// answers its [`Status`]: a float op computes at the [`Width`] `WIDTH` and
/// narrows once into the encoding of `y`, an integer op computes exactly.
#[cfg(not(bootstrap))]
#[inline(always)]
fn zip_entry<const OP: Binary, const WIDTH: Width>(
    y: Operand,
    a: Operand,
    b: Option<Operand>,
    constant: f64,
    alpha: f64,
) -> Status {
    let (a, b) = (a.lifted(y.rank), b.map(|b| b.lifted(y.rank)));
    let road = match WIDTH {
        Width::Single => self::lined::<OP>(&a, b.as_ref(), &y),
        Width::Double => None,
    };
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe {
        match road {
            Some(road) => road([&a, &y], b.as_ref(), [constant, alpha]),
            None => map_binary_body::<OP, WIDTH>(a, b, y, constant, alpha),
        }
    }
}

/// One road of the rows of an element-wise function.
type Lined = unsafe fn([&Operand; 2], Option<&Operand>, [f64; 2]) -> Status;

/// The row road of [`__zip`] where it serves: the sum, the difference, the
/// product and the quotient over binary32 and BF16 operands that fit `y`,
/// the elements of each row of `y` one after the other and those of each
/// row of `a` and `b` one after the other or one element over the row.
#[inline(always)]
fn lined<const OP: Binary>(
    a: &Operand,
    b: Option<&Operand>,
    y: &Operand,
) -> Option<Lined> {
    let last = y.rank.checked_sub(1)?;
    let along = |view: &Operand| {
        self::fits(view, y)
            && (view.strides[last] == 1 || view.extents[last] == 1)
    };
    let served =
        matches!(OP, Binary::Add | Binary::Sub | Binary::Mul | Binary::Div)
            && y.strides[last] == 1
            && y.count() > 0
            && along(a)
            && b.is_none_or(along);
    let b = b.map_or(a.encoding, |b| b.encoding);
    let road: Lined = match (served, a.encoding, b, y.encoding) {
        (false, ..) => return None,
        (_, Code::F32, Code::F32, Code::F32) => {
            zipped::<OP, Single, Single, Single>
        }
        (_, Code::F32, Code::F32, Code::Bf16) => {
            zipped::<OP, Single, Single, Brain>
        }
        (_, Code::F32, Code::Bf16, Code::F32) => {
            zipped::<OP, Single, Brain, Single>
        }
        (_, Code::F32, Code::Bf16, Code::Bf16) => {
            zipped::<OP, Single, Brain, Brain>
        }
        (_, Code::Bf16, Code::F32, Code::F32) => {
            zipped::<OP, Brain, Single, Single>
        }
        (_, Code::Bf16, Code::F32, Code::Bf16) => {
            zipped::<OP, Brain, Single, Brain>
        }
        (_, Code::Bf16, Code::Bf16, Code::F32) => {
            zipped::<OP, Brain, Brain, Single>
        }
        (_, Code::Bf16, Code::Bf16, Code::Bf16) => {
            zipped::<OP, Brain, Brain, Brain>
        }
        _ => return None,
    };
    Some(road)
}

/// The row road of [`__zip`]: the op chosen once, then each row of `y` one
/// loop over its elements ([`paired`]),
/// each element of `a` and `b` read as binary32, the op in binary32 (the
/// product `alpha · b` rounded once first where `alpha` is not one), the
/// answer narrowed once into the encoding of `y`, as [`map_binary_body`]
/// answers each element of these encodings.
#[inline(always)]
unsafe fn zipped<const OP: Binary, A: Element, B: Element, Y: Element>(
    [a, y]: [&Operand; 2],
    b: Option<&Operand>,
    [constant, alpha]: [f64; 2],
) -> Status {
    let alpha = rounded::<{ Width::Single }>(alpha) as f32;
    let operands = ([a, y], b, rounded::<{ Width::Single }>(constant) as f32);
    let add = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(a, b)
    };
    let sub = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Sub }>::zip(a, b)
    };
    let mul = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Mul }>::zip(a, b)
    };
    let div = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Div }>::zip(a, b)
    };
    // SAFETY: forwarded from the caller.
    unsafe {
        match (OP, alpha == 1.0) {
            (Binary::Add, true) => paired::<A, B, Y>(operands, add),
            (Binary::Add, false) => {
                paired::<A, B, Y>(operands, |left, right| {
                    add(left, mul([alpha; VECTOR], right))
                })
            }
            (Binary::Sub, true) => paired::<A, B, Y>(operands, sub),
            (Binary::Sub, false) => {
                paired::<A, B, Y>(operands, |left, right| {
                    sub(left, mul([alpha; VECTOR], right))
                })
            }
            (Binary::Mul, _) => paired::<A, B, Y>(operands, mul),
            _ => paired::<A, B, Y>(operands, div),
        }
    }
}

/// Each row of `y` one loop over its elements: each element of `a` and of
/// `b` (`constant` where `b` is absent) read as binary32, answered through
/// `op` and narrowed once into the encoding of `y`.
#[inline(always)]
unsafe fn paired<A: Element, B: Element, Y: Element>(
    ([a, y], b, constant): ([&Operand; 2], Option<&Operand>, f32),
    op: impl Fn(F32x16, F32x16) -> F32x16,
) -> Status {
    let last = y.rank - 1;
    let width = y.extents[last] as isize;
    let step = |view: &Operand| isize::from(view.extents[last] != 1);
    // The bases as values of the loop, so no store of a run reads them
    // again from the operands.
    let [a_base, y_base] = [a, y].map(|view| view.base());
    let b_base = b.map(|b| b.base());
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    loop {
        broadcast(&index[..y.rank], a, &mut at);
        let (a_first, a_step) = (a.offset(&at[..a.rank]), step(a));
        let y_first = y.offset(&index);
        let (b_first, b_step) = match b {
            Some(b) => {
                broadcast(&index[..y.rank], b, &mut at);
                (b.offset(&at[..b.rank]), step(b))
            }
            None => (0, 0),
        };
        for start in (0..width).step_by(VECTOR) {
            let count = VECTOR.min((width - start) as usize);
            // SAFETY: the caller holds every element of A and B.
            let (left, right) = unsafe {
                let left = a_first + start * a_step;
                let left = taken::<A>(a_base, left, a_step, count);
                let right = match b_base {
                    Some(b_base) => {
                        let right = b_first + start * b_step;
                        taken::<B>(b_base, right, b_step, count)
                    }
                    None => [constant; VECTOR],
                };
                (left, right)
            };
            let lanes = op(left, right);
            // SAFETY: the caller holds every element of Y for writing.
            unsafe { Y::store(y_base, y_first + start, lanes, count) };
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Status::Done;
        }
    }
}

/// Writes every element of `x`, broadcast to `y`, into `y` in the encoding
/// of `y`, and answers its [`Status`]: a float written at the [`Rounding`]
/// `ROUNDING`, an element of one encoding moves as its bytes.
#[cfg(not(bootstrap))]
#[inline(always)]
fn copy_entry<const ROUNDING: Rounding>(y: Operand, x: Operand) -> Status {
    let x = x.lifted(y.rank);
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe { copy_body::<ROUNDING>(&x, &y) }
}

/// The body of [`__copy`]: each row of `y` whose elements and those of `x`
/// lie one after the other in one encoding of whole bytes moves as one run
/// of bytes, every other row of one encoding of 2, 4 or 8 bytes an element
/// element by element at its strides ([`stepped`]), binary32 and BF16 rows
/// into each other on their row road ([`converted`]), every other element
/// through its encoding.
#[inline(always)]
unsafe fn copy_body<const ROUNDING: Rounding>(
    x: &Operand,
    y: &Operand,
) -> Status {
    if !self::fits(x, y) {
        return Status::Shape;
    }
    let integral = x.integral() && y.integral();
    let plain = x.encoding == y.encoding
        && !matches!(
            x.encoding,
            Code::E2m1 | Code::I4 | Code::U4 | Code::Q4_0 | Code::Q8_0
        );
    let last = y.rank.max(1) - 1;
    let along = y.strides[last] == 1 && x.strides[last] == 1;
    if plain && along && y.count() > 0 {
        let (size, _) = element(x.encoding);
        // The axes from `outer` on, held one after the other in X and in Y
        // alike, make one run: an axis joins where its stride in both is
        // the run so far (the last axis at stride one), an axis of one
        // element always.
        let joined = |axis: usize, width: usize| {
            y.extents[axis] == 1
                || x.extents[axis] == y.extents[axis]
                    && [x, y]
                        .iter()
                        .all(|view| view.strides[axis] == width as isize)
        };
        let mut outer = last;
        let mut width = y.extents[last];
        while outer > 0 && joined(outer - 1, width) {
            outer -= 1;
            width *= y.extents[outer];
        }
        let mut index = [0_usize; RANK];
        let mut at = [0_usize; RANK];
        loop {
            broadcast(&index[..y.rank], x, &mut at);
            let (from, out) = (x.offset(&at[..x.rank]), y.offset(&index));
            // SAFETY: the caller holds the run of X and of Y.
            unsafe {
                ::core::ptr::copy(
                    x.base().offset(from * size as isize),
                    y.base().offset(out * size as isize),
                    width * size,
                );
            }
            if !advance(&mut index[..outer], &y.extents[..outer]) {
                return Status::Done;
            }
        }
    }
    let stepped: Option<Converted> = match (plain, element(x.encoding)) {
        (true, (2, 1)) => Some(stepped::<2>),
        (true, (4, 1)) => Some(stepped::<4>),
        (true, (8, 1)) => Some(stepped::<8>),
        _ => None,
    };
    let road = stepped.filter(|_| y.rank > 0 && y.count() > 0);
    if let Some(road) = road.or_else(|| self::converted(x, y)) {
        // SAFETY: forwarded from the caller.
        return unsafe { road(x, y) };
    }
    every(y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, x, &mut at);
        let (from, out) = (x.offset(&at[..x.rank]), y.offset(index));
        // SAFETY: the caller holds X and Y.
        unsafe {
            if plain {
                let (size, _) = element(x.encoding);
                ::core::ptr::copy(
                    x.base().offset(from * size as isize),
                    y.base().offset(out * size as isize),
                    size,
                );
            } else if integral {
                let value = decode_integer(x.encoding, x.base(), from);
                encode_integer(y, out, value);
            } else {
                let value = load(x, &at[..x.rank]);
                let value = match ROUNDING {
                    Rounding::TowardZero => core::f64::math::trunc(value),
                    Rounding::Kept => value,
                };
                if !encode(y, out, value) {
                    return Status::Unanswered;
                }
            }
        }
        Status::Done
    })
}

/// One road of the rows of a copy between two encodings.
type Converted = unsafe fn(&Operand, &Operand) -> Status;

/// The row road of [`__copy`] where it serves: binary32 rows into BF16 rows
/// and back, the elements of each row of `y` one after the other and those
/// of each row of `x` one after the other or one element over the row.
fn converted(x: &Operand, y: &Operand) -> Option<Converted> {
    let last = y.rank.checked_sub(1)?;
    let served = y.strides[last] == 1
        && y.count() > 0
        && (x.strides[last] == 1 || x.extents[last] == 1);
    Some(match (served, x.encoding, y.encoding) {
        (false, ..) => return None,
        (_, Code::F32, Code::Bf16) => moved::<Single, Brain>,
        (_, Code::Bf16, Code::F32) => moved::<Brain, Single>,
        _ => return None,
    })
}

/// The row road of [`__copy`]: each row of `y` one loop over its elements,
/// each element of `x` read as binary32 and narrowed once into the encoding
/// of `y`, the bits the element road of [`copy_body`] writes.
unsafe fn moved<X: Element, Y: Element>(x: &Operand, y: &Operand) -> Status {
    let last = y.rank - 1;
    let width = y.extents[last];
    let step = isize::from(x.extents[last] != 1);
    // The bases as values of the loop, so no store of a run reads them
    // again from the operands.
    let [x_base, y_base] = [x, y].map(|view| view.base());
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    loop {
        broadcast(&index[..y.rank], x, &mut at);
        let x_first = x.offset(&at[..x.rank]);
        let y_first = y.offset(&index);
        for start in (0..width as isize).step_by(VECTOR) {
            let count = VECTOR.min(width - start as usize);
            let first = x_first + start * step;
            // SAFETY: the caller holds every element of X.
            let lanes = unsafe { taken::<X>(x_base, first, step, count) };
            // SAFETY: the caller holds every element of Y for writing.
            unsafe { Y::run(y_base, y_first + start, &lanes[..count]) };
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Status::Done;
        }
    }
}

/// The strided road of [`__copy`] within one encoding of `N` bytes an
/// element: each row of `y` one loop over its elements at the stride of its
/// innermost axis, each element moved as its bytes from its place in `x`,
/// the bytes the element road of [`copy_body`] moves.
#[inline(always)]
unsafe fn stepped<const N: usize>(x: &Operand, y: &Operand) -> Status {
    let last = y.rank - 1;
    let width = y.extents[last];
    let x_step = if x.extents[last] == 1 {
        0
    } else {
        x.strides[last]
    };
    let (y_step, size) = (y.strides[last], N as isize);
    let steps = [pinned(x, last), pinned(y, last), [0; RANK]];
    batched(&y.extents[..last], &steps, |[from, out, _]| {
        let (mut from, mut out) = (from * size, out * size);
        for _ in 0..width {
            // SAFETY: the caller holds every element of X and Y.
            unsafe { put(y.base(), out, bytes::<N>(x.base(), from)) };
            from += x_step * size;
            out += y_step * size;
        }
    });
    Status::Done
}

/// The step of each of the first `axes` axes of `view`, an extent of one
/// pinning its axis as [`broadcast`] pins it.
#[inline(always)]
fn pinned(view: &Operand, axes: usize) -> [isize; RANK] {
    let mut steps = [0_isize; RANK];
    for (axis, step) in steps[..axes].iter_mut().enumerate() {
        if view.extents[axis] != 1 {
            *step = view.strides[axis];
        }
    }
    steps
}

/// Answers whether `view` broadcasts onto `y`: each extent equal or one.
#[cfg(not(bootstrap))]
// RNGD: the host answers it from the extents of the two operands while it
// writes the loop axes of the DMA_W descriptors (a broadcast axis a source
// stride of 0); the card takes no command for it.
// Expected: equal to this body.
#[::core::polyasm::extension(dense, fits)]
pub extern "polyasm" fn __fits(view: Operand, y: Operand) -> bool {
    self::fits(&view, &y)
}

/// The body of [`__fits`], which the roads of this set read inside their own
/// checks, no operand passed by value.
#[inline(always)]
fn fits(view: &Operand, y: &Operand) -> bool {
    view.rank <= y.rank
        && (0..view.rank).all(|axis| {
            let extent = view.extents[axis];
            extent == 1 || extent == y.extents[axis + y.rank - view.rank]
        })
}

/// Whether `a` and `b` hold the same elements, compared one at a time: the
/// equality of extents and strides with no call of `memcmp`, which a guest
/// runs one byte at a time.
#[inline(always)]
fn same<T: Copy + PartialEq>(a: &[T], b: &[T]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // A loop of the caller, no iterator call out of line.
    let mut at = 0;
    while at < a.len() {
        if a[at] != b[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether `a` and `b` hold the same elements but at `axis`, compared one
/// at a time in a loop of the caller (no iterator call out of line).
#[cfg(feature = "alloc")]
#[inline(always)]
fn same_but(a: &[usize], b: &[usize], axis: usize) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut at = 0;
    while at < a.len() {
        if at != axis && a[at] != b[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether every extent of `extents` holds an element, tested in a loop of
/// the caller.
#[cfg(feature = "alloc")]
#[inline(always)]
fn filled(extents: &[usize]) -> bool {
    let mut at = 0;
    while at < extents.len() {
        if extents[at] == 0 {
            return false;
        }
        at += 1;
    }
    true
}

/// The bytes one element of an encoding spans, as a fraction
/// `bytes / elements` (block encodings span whole blocks).
#[must_use]
const fn element(encoding: Code) -> (usize, usize) {
    match encoding {
        Code::F64 | Code::I64 => (8, 1),
        Code::F32 | Code::I32 => (4, 1),
        Code::Bf16 | Code::F16 | Code::I16 => (2, 1),
        Code::E2m1 | Code::I4 | Code::U4 => (1, 2),
        Code::Q4_0 => (18, 32),
        Code::Q8_0 => (34, 32),
        _ => (1, 1),
    }
}

/// Writes `y = alpha · (a @ b) + bias` over the innermost two axes, every
/// outer axis a batch (extent one broadcasts), and answers its [`status`]
/// word: binary32 sums, each product rounded once and added once, in
/// ascending depth on the panel road and in sixteen chains summed in one
/// fixed tree on the dot road ([`dot`]), binary64 in ascending depth where
/// `WIDTH` is [`Width::Double`], the bias added once and the sum narrowed
/// once into the encoding of `y`; every sum exact over integer factors into
/// an integer `y`.
#[cfg(not(bootstrap))]
#[inline(always)]
fn gemm_entry<const WIDTH: Width>(
    y: Operand,
    a: Operand,
    b: Operand,
    bias: Option<Operand>,
    alpha: f64,
) -> Status {
    let rank = y.rank.max(a.rank).max(b.rank).max(2);
    let [a, b, y] = [a, b, y].map(|view| view.lifted(rank));
    let bias = bias.map(|bias| bias.lifted(rank));
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe { gemm_body::<WIDTH>([&a, &b, &y], bias.as_ref(), alpha) }
}

/// Writes `y = alpha · (a @ b) + bias` as [`gemm_entry`] of [`Width::Single`]
/// writes it, save that BF16 matrices of `a` and `b` held along the depth
/// take the paired road ([`paired_body`]), and answers its [`status`] word.
#[cfg(not(bootstrap))]
#[inline(always)]
fn paired_entry(
    y: Operand,
    a: Operand,
    b: Operand,
    bias: Option<Operand>,
    alpha: f64,
) -> Status {
    let rank = y.rank.max(a.rank).max(b.rank).max(2);
    let [a_held, b_held, y_held] = [a, b, y].map(|view| view.lifted(rank));
    let held = bias.map(|bias| bias.lifted(rank));
    let views = [&a_held, &b_held, &y_held];
    // SAFETY: every operand names memory its caller holds for its role.
    match unsafe { paired_body(views, held.as_ref(), alpha) } {
        Some(done) => done,
        None => __gemm_single(y, a, b, bias, alpha),
    }
}

/// The paired road of [`paired_entry`] over BF16 matrices of `a` and `b` of
/// one shape, the rows of `a` and the columns of `b` held along an even depth
/// on even element places, every batch stride even, both on four-byte bounds:
/// each matrix of the batch through [`paired_dot`]. Answers nothing where it
/// does not serve.
#[cfg(not(bootstrap))]
unsafe fn paired_body(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
) -> Option<Status> {
    let rank = y.rank;
    if rank < 2
        || a.rank != rank
        || b.rank != rank
        || bias.is_some_and(|bias| bias.rank != rank)
    {
        return None;
    }
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    if a.extents[rank - 2] != m
        || b.extents[rank - 2] != k
        || b.extents[rank - 1] != n
    {
        return None;
    }
    for axis in 0..rank - 2 {
        for view in [a, b] {
            if view.extents[axis] != y.extents[axis] && view.extents[axis] != 1
            {
                return None;
            }
        }
    }
    let even = |at: isize| at >= 0 && at.rem_euclid(2) == 0;
    let first = [0_usize; RANK];
    let placed = |view: &&Operand| {
        even(view.offset(&first[..rank]))
            && (0..rank - 2)
                .all(|axis| view.extents[axis] == 1 || even(view.strides[axis]))
            && (view.base() as usize).is_multiple_of(4)
    };
    let served = a.encoding == Code::Bf16
        && b.encoding == Code::Bf16
        && k.is_multiple_of(2)
        && a.strides[rank - 1] == 1
        && b.strides[rank - 2] == 1
        && even(a.strides[rank - 2])
        && even(b.strides[rank - 1])
        && [a, b].iter().all(placed);
    if !served {
        return None;
    }
    let mut batch = [0_usize; RANK];
    loop {
        // SAFETY: forwarded from the caller.
        let done = unsafe { paired_dot([a, b, y], bias, alpha, &batch) };
        if done != Status::Done {
            return Some(done);
        }
        if !advance(&mut batch[..rank - 2], &y.extents[..rank - 2]) {
            break;
        }
    }
    Some(Status::Done)
}

/// The body of [`gemm_entry`]: `y = alpha · (a @ b) + bias`, each matrix of
/// the batch on the panel road where it reads two float encodings into a
/// binary32 sum, else on the general road.
#[inline(always)]
unsafe fn gemm_body<const WIDTH: Width>(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
) -> Status {
    let rank = y.rank;
    if rank < 2
        || a.rank != rank
        || b.rank != rank
        || bias.is_some_and(|bias| bias.rank != rank)
    {
        return Status::Shape;
    }
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    if a.extents[rank - 2] != m
        || b.extents[rank - 2] != k
        || b.extents[rank - 1] != n
    {
        return Status::Shape;
    }
    for axis in 0..rank - 2 {
        for view in [a, b] {
            if view.extents[axis] != y.extents[axis] && view.extents[axis] != 1
            {
                return Status::Shape;
            }
        }
    }
    if a.integral()
        && b.integral()
        && y.integral()
        && alpha == 1.0
        && bias.is_none_or(|bias| bias.integral())
    {
        // SAFETY: forwarded from the caller.
        return unsafe { gemm_exact(a, b, y, bias, k) };
    }
    // One row of `a` a matrix against a matrix of `b` that a batch axis
    // shares: the matrices of that axis taken as the rows of one product, so
    // each tile reads its columns of `b` once for all of them, a bias that
    // axis shares added to each of them.
    let shared = (0..rank - 2).rev().find(|&axis| {
        m == 1
            && bias.is_none_or(|bias| bias.extents[axis] == 1)
            && b.extents[axis] == 1
            && y.extents[axis] > 1
            && a.extents[axis] == y.extents[axis]
    });
    let held = shared.map(|axis| [*a, *y].map(|view| view.rows(axis, rank)));
    let [a, y] = match &held {
        Some([a, y]) => [a, y],
        None => [a, y],
    };
    let road = match WIDTH {
        Width::Single => road(a.encoding, b.encoding),
        Width::Double => None,
    };
    let brains = matches!(WIDTH, Width::Single)
        && [a, b].iter().all(|view| view.encoding == Code::Bf16);
    // SAFETY: forwarded from the caller.
    if brains && let Some(done) = unsafe { tiny([a, b, y], bias, alpha) } {
        return done;
    }
    let mut batch = [0_usize; RANK];
    loop {
        let done = match road {
            // SAFETY: forwarded from the caller.
            Some(road) => unsafe { road([a, b, y], bias, alpha, &batch) },
            // SAFETY: forwarded from the caller.
            None => unsafe { general::<WIDTH>([a, b, y], bias, alpha, &batch) },
        };
        if done != Status::Done {
            return done;
        }
        if !advance(&mut batch[..rank - 2], &y.extents[..rank - 2]) {
            break;
        }
    }
    Status::Done
}

/// The tiny road of [`gemm_body`] over BF16 matrices of fewer than
/// [`BANDED`] rows, at most [`TINY`] depths and at most [`SPAN`] columns, the
/// rows of `b` held along its columns, the rows of `a` along its depths, both
/// on even element places and four-byte bounds, `alpha` one, no bias, and
/// `y` BF16 or binary32 along its columns: every matrix of the batch in one
/// loop, each cell one sum from zero in ascending depth, each product
/// `weight · input` rounded once and added once, narrowed once into the
/// encoding of `y`: the bits the strip road of [`dot`] writes for them.
/// Answers nothing where it does not serve.
unsafe fn tiny(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
) -> Option<Status> {
    let rank = y.rank;
    let last = rank - 1;
    let (m, n, k) = (y.extents[rank - 2], y.extents[last], a.extents[last]);
    let even = |stride: isize| stride >= 0 && stride.rem_euclid(2) == 0;
    let batches = |view: &Operand| {
        (0..rank - 2)
            .all(|axis| view.extents[axis] == 1 || even(view.strides[axis]))
    };
    let (down, lower) = (a.strides[rank - 2], b.strides[rank - 2]);
    let served = m < BANDED
        && n.is_multiple_of(2)
        && n <= SPAN
        && k <= TINY
        && alpha == 1.0
        && bias.is_none()
        && y.count() > 0
        && a.strides[last] == 1
        && b.strides[last] == 1
        && y.strides[last] == 1
        && even(down)
        && even(lower)
        && batches(a)
        && batches(b)
        && [a.base(), b.base()]
            .iter()
            .all(|&base| (base as usize).is_multiple_of(4));
    let write: Cells = match (served, y.encoding) {
        (true, Code::Bf16) => cells::<Brain, Brain>,
        (true, Code::F32) => cells::<Single, Single>,
        _ => return None,
    };
    let steps = [a, b, y].map(|view| pinned(view, rank - 2));
    let vectors = n.div_ceil(VECTOR);
    let mut columns = [[0.0_f32; SPAN]; TINY];
    batched(
        &y.extents[..rank - 2],
        &steps,
        |[a_first, b_first, y_first]| {
            // Each row of B read once over its columns for every row of A.
            for (d, column) in columns[..k].iter_mut().enumerate() {
                let first = b_first + d as isize * lower;
                for (c, lane) in column[..n].iter_mut().enumerate() {
                    // SAFETY: the caller holds every element of B.
                    *lane =
                        unsafe { Brain::read(b.base(), first + c as isize) };
                }
            }
            for r in 0..m {
                let row = a_first + r as isize * down;
                let mut held = [[0.0_f32; VECTOR]; SPAN / VECTOR];
                for (d, column) in (0..k as isize).zip(&columns) {
                    // SAFETY: the caller holds every element of A.
                    let input = unsafe { Brain::read(a.base(), row + d) };
                    let column = column.as_chunks::<VECTOR>().0;
                    for (sum, &weights) in
                        held[..vectors].iter_mut().zip(column)
                    {
                        let product =
                            vector::Zip::<{ vector::Name::F32x16Mul }>::zip(
                                weights,
                                [input; VECTOR],
                            );
                        *sum = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                            *sum, product,
                        );
                    }
                }
                let out = y_first + r as isize * y.strides[rank - 2];
                let sums = &held.as_flattened()[..n];
                // SAFETY: the caller holds the row of Y for writing.
                unsafe { write(y.base(), out, sums, 1.0, None) };
            }
        },
    );
    Some(Status::Done)
}

/// Calls `each` with the place of the first element of each matrix of a
/// batch of `extents` in each of three operands, the step of each axis of
/// the batch in each operand from `steps`: the matrices in the order of
/// [`advance`], each place moved by one step of its axis in turn.
#[inline(always)]
fn batched(
    extents: &[usize],
    steps: &[[isize; RANK]; 3],
    mut each: impl FnMut([isize; 3]),
) {
    let mut index = [0_usize; RANK];
    let mut at = [0_isize; 3];
    loop {
        each(at);
        let mut axis = extents.len();
        loop {
            let Some(next) = axis.checked_sub(1) else {
                return;
            };
            axis = next;
            index[axis] += 1;
            for (place, steps) in at.iter_mut().zip(steps) {
                *place += steps[axis];
            }
            if index[axis] < extents[axis] {
                break;
            }
            for (place, steps) in at.iter_mut().zip(steps) {
                *place -= steps[axis] * extents[axis] as isize;
            }
            index[axis] = 0;
        }
    }
}

/// Writes the sum `value` of the cell `index` of `y`: times `alpha`, the
/// bias at its place added, each step rounded to the precision of the row,
/// narrowed into the encoding of `y`. Answers `false` for an encoding
/// written by blocks alone.
#[inline(always)]
unsafe fn cell<const WIDTH: Width>(
    y: &Operand,
    bias: Option<&Operand>,
    alpha: f64,
    index: &[usize],
    value: f64,
) -> bool {
    let mut value = value;
    if alpha != 1.0 {
        value = rounded::<WIDTH>(rounded::<WIDTH>(alpha) * value);
    }
    if let Some(bias) = bias {
        let mut at = [0_usize; RANK];
        broadcast(index, bias, &mut at);
        // SAFETY: the caller holds every element of the bias.
        let added = unsafe { load(bias, &at[..index.len()]) };
        value = rounded::<WIDTH>(value + added);
    }
    // SAFETY: the caller holds every element of Y for writing.
    unsafe { encode(y, y.offset(index), value) }
}

/// The general road over the matrix of the batch index `batch`: each element
/// of `a` and `b` read through its encoding, one sum per cell in ascending
/// depth, binary64 where `y` is binary64, else binary32.
#[inline(always)]
unsafe fn general<const WIDTH: Width>(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
    batch: &[usize; RANK],
) -> Status {
    let rank = y.rank;
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    let mut index = *batch;
    let mut at = [0_usize; RANK];
    let mut sums = [0.0_f64; TILE];
    for row in 0..m {
        let mut first = 0;
        while first < n {
            let lanes = TILE.min(n - first);
            for (lane, sum) in sums[..lanes].iter_mut().enumerate() {
                let mut sum32 = 0.0_f32;
                let mut sum64 = 0.0_f64;
                for depth in 0..k {
                    index[rank - 2] = row;
                    index[rank - 1] = depth;
                    broadcast(&index[..rank], a, &mut at);
                    // SAFETY: the caller holds every element of A.
                    let held = unsafe { load(a, &at[..rank]) };
                    index[rank - 2] = depth;
                    index[rank - 1] = first + lane;
                    broadcast(&index[..rank], b, &mut at);
                    // SAFETY: the caller holds every element of B.
                    let weight = unsafe { load(b, &at[..rank]) };
                    if matches!(WIDTH, Width::Double) {
                        sum64 += weight * held;
                    } else {
                        sum32 += (weight as f32) * (held as f32);
                    }
                }
                *sum = match WIDTH {
                    Width::Double => sum64,
                    Width::Single => f64::from(sum32),
                };
            }
            for (lane, &sum) in sums[..lanes].iter().enumerate() {
                index[rank - 2] = row;
                index[rank - 1] = first + lane;
                // SAFETY: forwarded from the caller.
                if !unsafe {
                    cell::<WIDTH>(y, bias, alpha, &index[..rank], sum)
                } {
                    return Status::Unanswered;
                }
            }
            first += lanes;
        }
    }
    Status::Done
}

/// One road of a matrix of the batch.
type Road =
    unsafe fn([&Operand; 3], Option<&Operand>, f64, &[usize; RANK]) -> Status;

/// The panel road over one pair of float encodings, and nothing for a pair
/// it reads no binary32 from.
fn road(a: Code, b: Code) -> Option<Road> {
    Some(match (a, b) {
        (Code::F32, Code::F32) => panel::<Single, Single>,
        (Code::F32, Code::Bf16) => panel::<Single, Brain>,
        (Code::F32, Code::F16) => panel::<Single, Half>,
        (Code::Bf16, Code::F32) => panel::<Brain, Single>,
        (Code::Bf16, Code::Bf16) => dot,
        (Code::Bf16, Code::F16) => panel::<Brain, Half>,
        (Code::F16, Code::F32) => panel::<Half, Single>,
        (Code::F16, Code::Bf16) => panel::<Half, Brain>,
        (Code::F16, Code::F16) => panel::<Half, Half>,
        _ => return None,
    })
}

/// The dot road over the matrix of the batch index `batch`, for BF16 rows of
/// `a` and BF16 columns of `b` both held along the depth on four-byte
/// bounds, else the panel road: the depth of each cell in blocks of
/// [`VECTOR`] pairs of depths, one vector of sixteen chains a cell, lane `j`
/// summing the products of the depths `2j` and `2j + 1` of each block in
/// ascending depth, each product `weight · input` rounded once and added
/// once, a lane past the depth adding a zero, then the sixteen chains summed
/// in one fixed tree ([`total`]).
///
/// The rows of `y` go in groups of four, each group over three columns at a
/// time, and a row past the last group alone over four columns at a time,
/// every word of `a` and `b` read once a tile.
unsafe fn dot(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
    batch: &[usize; RANK],
) -> Status {
    let rank = y.rank;
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    let mut index = *batch;
    let mut at = [0_usize; RANK];
    index[rank - 2] = 0;
    index[rank - 1] = 0;
    broadcast(&index[..rank], a, &mut at);
    let a_first = a.offset(&at[..rank]);
    broadcast(&index[..rank], b, &mut at);
    let b_first = b.offset(&at[..rank]);
    let [down, across] = [a.strides[rank - 2], b.strides[rank - 1]];
    let lower = b.strides[rank - 2];
    let [even, level] = [across, lower].map(|stride| {
        [a_first, b_first, down, stride]
            .iter()
            .all(|&at| at >= 0 && at.rem_euclid(2) == 0)
    });
    let bound = [a.base(), b.base()]
        .iter()
        .all(|&base| (base as usize).is_multiple_of(4));
    let rows = a.strides[rank - 1] == 1;
    let along = even && rows && lower == 1;
    let lined = level && rows && across == 1;
    let words = |base: *mut u8, first: isize| {
        // SAFETY: the caller holds the `k` BF16 elements from `first`, the
        // words of the row on four-byte bounds.
        unsafe {
            let at = base.offset(first * 2).cast::<i32>();
            slice::from_raw_parts(at, k / 2)
        }
    };
    let x = |r: usize| words(a.base(), a_first + r as isize * down);
    let w = |c: usize| words(b.base(), b_first + c as isize * across);
    let y_first = y.offset(&index[..rank]);
    let [y_down, y_across] = [y.strides[rank - 2], y.strides[rank - 1]];
    let biased = bias.map(|bias| {
        broadcast(&index[..rank], bias, &mut at);
        let stride = |axis: usize| match bias.extents[axis] {
            1 => 0,
            _ => bias.strides[axis],
        };
        let first = bias.offset(&at[..rank]);
        (bias, first, [stride(rank - 2), stride(rank - 1)])
    });
    // The cell `(r, c)` as [`cell`] writes it, its places counted from the
    // first cell of the matrix.
    let write = |r: usize, c: usize, value: f32| {
        let (r, c) = (r as isize, c as isize);
        let mut value = f64::from(value);
        if alpha != 1.0 {
            value = rounded::<{ Width::Single }>(
                rounded::<{ Width::Single }>(alpha) * value,
            );
        }
        if let Some((bias, first, [down, across])) = biased {
            let at = first + r * down + c * across;
            // SAFETY: the caller holds every element of the bias.
            let added = unsafe { decode(bias.encoding, bias.base(), at) };
            value = rounded::<{ Width::Single }>(value + added);
        }
        let out = y_first + r * y_down + c * y_across;
        // SAFETY: the caller holds every element of Y for writing.
        unsafe { encode(y, out, value) }
    };
    // The cells `(r, c..)` of `values` as `write` writes each of them, a row
    // of BF16 or binary32 cells one after the other in one loop.
    let scale = rounded::<{ Width::Single }>(alpha) as f32;
    let line = |r: usize, c: usize, values: &[f32]| {
        let brain = y.encoding == Code::Bf16;
        let row = (brain || y.encoding == Code::F32) && y_across == 1;
        if !row {
            let each = |(j, &value): (usize, &f32)| write(r, c + j, value);
            return values.iter().enumerate().all(each);
        }
        let out = y_first + r as isize * y_down + c as isize;
        let added = biased.map(|(bias, first, [down, across])| {
            let at = first + r as isize * down + c as isize * across;
            (bias.encoding, bias.base(), at, across)
        });
        let cells: Option<Cells> = match (brain, added) {
            (true, None) => Some(cells::<Brain, Brain>),
            (true, Some((Code::Bf16, ..))) => Some(cells::<Brain, Brain>),
            (true, Some((Code::F32, ..))) => Some(cells::<Brain, Single>),
            (false, None) => Some(cells::<Single, Single>),
            (false, Some((Code::Bf16, ..))) => Some(cells::<Single, Brain>),
            (false, Some((Code::F32, ..))) => Some(cells::<Single, Single>),
            _ => None,
        };
        if let Some(cells) = cells {
            let added = added.map(|(_, base, at, across)| (base, at, across));
            // SAFETY: the caller holds the bias and the row of Y.
            unsafe { cells(y.base(), out, values, scale, added) };
            return true;
        }
        for (j, &value) in values.iter().enumerate() {
            let mut value = value;
            if alpha != 1.0 {
                value *= scale;
            }
            if let Some((bias, first, [down, across])) = biased {
                let at = first + r as isize * down + (c + j) as isize * across;
                // SAFETY: the caller holds every element of the bias.
                let added = unsafe { decode(bias.encoding, bias.base(), at) };
                value = (f64::from(value) + added) as f32;
            }
            let at = out + j as isize;
            // SAFETY: the caller holds every element of Y for writing.
            unsafe {
                match brain {
                    true => put(
                        y.base(),
                        at * 2,
                        <lane::Bf16 as lane::Encoding>::narrow(value)
                            .to_le_bytes(),
                    ),
                    false => put(y.base(), at * 4, value.to_le_bytes()),
                }
            }
        }
        true
    };
    // A product of two to seven rows (the query heads of one key head in a
    // step of a decoder) over a depth of at most one [`STEP`] takes the
    // crossed road on a panel of one vector of lanes: its rows widened once,
    // so no tile of the dot road sums its rows in groups of four and one.
    #[cfg(not(bootstrap))]
    if along
        && bound
        && (2..BANDED).contains(&m)
        && k <= STEP
        && k.is_multiple_of(2 * VECTOR)
    {
        let rows = down.unsigned_abs() / 2;
        let road = crossed::<VECTOR, 1, CROSS>;
        return match road(&x, &w, rows, [m, n, k], &line) {
            true => Status::Done,
            false => Status::Unanswered,
        };
    }
    #[cfg(not(bootstrap))]
    if (along || lined) && bound && m >= BANDED && k.is_multiple_of(2 * VECTOR)
    {
        let stride = [across, lower].map(|stride| stride.unsigned_abs() / 2);
        // The crossed road widens the rows of `a` once a chunk and reads the
        // sums of a row across its block; the band road widens the columns
        // of `b` once every [`BAND`] rows, each word through one gather.
        let gathered = GATHERED * m.div_ceil(BAND) * n * k / 2;
        if along && k <= DEEP && m * (k / 2 + n) < gathered {
            let rows = down.unsigned_abs() / 2;
            let road = crossed::<WIDE, { DEEP / STEP }, BLOCK>;
            return match road(&x, &w, rows, [m, n, k], &line) {
                true => Status::Done,
                false => Status::Unanswered,
            };
        }
        // Past that depth one chunk of rows takes the streamed road: its
        // gathers read the rows of `a` from the cache, the columns of `b`
        // stream once.
        if along && k > DEEP && m <= WIDE {
            let rows = down.unsigned_abs() / 2;
            let road = streamed::<WIDE, BLOCK, GROUPED>;
            return match road(&x, &w, rows, [m, n, k], &line) {
                true => Status::Done,
                false => Status::Unanswered,
            };
        }
        // The block of `lanes` columns from `left` over the depths
        // `deep..deep + depth` of `extents` widened into the panel.
        let pack = |extents: [usize; 3], left: usize, panel: &mut Panel| {
            // SAFETY: the caller holds every element of B, its words on
            // four-byte bounds.
            unsafe {
                match lined {
                    true => {
                        let first = b.base().offset(b_first * 2).cast();
                        rowed(first, stride[1], extents, left, panel);
                    }
                    false => {
                        spread(w(left).as_ptr(), stride[0], extents, panel)
                    }
                }
            }
        };
        // Fetches the words the panel of `extents` from `left` widens, its
        // columns (or the rows of its depths) from `part` on, `parts` apart,
        // a line of the cache each [`VECTOR`] words, so the panel reads them
        // from the cache.
        let ahead = |extents: [usize; 3],
                     left: usize,
                     [part, parts]: [usize; 2]| {
            let [deep, depth, lanes] = extents;
            let fetch = |first: *const i32, words: usize| {
                for line in (0..words).step_by(VECTOR) {
                    <u8 as memory::Memory>::fetch(
                        first.wrapping_add(line).cast(),
                    );
                }
            };
            match lined {
                true => {
                    let first =
                        b.base().wrapping_offset(b_first * 2).cast::<i32>();
                    for d in (deep..deep + depth).skip(part).step_by(parts) {
                        let row = first.wrapping_add(d * stride[1] + left / 2);
                        fetch(row, lanes.div_ceil(2));
                    }
                }
                false => {
                    for j in (0..lanes).skip(part).step_by(parts) {
                        fetch(w(left + j)[deep / 2..].as_ptr(), depth / 2);
                    }
                }
            }
        };
        // Whether every sum of `a` against `b` times the scale stays below
        // 2^ABSORBED in magnitude: the exponents of every row of `a` and
        // every column of `b` bound their elements, and a not-a-number or an
        // infinity among them answers `false`.
        let small = || {
            let exponent = |words: &[i32]| {
                let largest = |held: u32, &word: &i32| {
                    let word = word as u32;
                    held.max(word & MAGNITUDE).max(word >> 16 & MAGNITUDE)
                };
                (words.iter().fold(0, largest) >> 7) as i32
            };
            let rows = (0..m).map(|r| exponent(x(r))).max().unwrap_or(0);
            let columns = (0..n).map(|c| exponent(w(c))).max().unwrap_or(0);
            let scaled = ((scale.to_bits() >> 23) & 0xff) as i32;
            let depth = (usize::BITS - k.leading_zeros()) as i32;
            let bound = depth + rows + columns + scaled - 3 * BIASED + 1;
            rows < 0xff && columns < 0xff && scaled < 0xff && bound < ABSORBED
        };
        let fits = Cell::new(None);
        // Whether the bias alone decides each cell of the rows `top..` and
        // the columns `left..` (`count` and `lanes` of them): every bias
        // element there [`HUGE`] and every sum small, so each cell written
        // from a zero sum holds the bits its sum writes.
        let masked = |[top, count]: [usize; 2], [left, lanes]: [usize; 2]| {
            let Some((bias, first, [down, 1])) = biased else {
                return false;
            };
            if !(along && bias.encoding == Code::Bf16) {
                return false;
            }
            let huge = (top..top + count).all(|r| {
                let at = first + r as isize * down + left as isize;
                // SAFETY: the caller holds every element of the bias.
                let halves = unsafe {
                    slice::from_raw_parts(
                        bias.base().cast::<u16>().offset(at),
                        lanes,
                    )
                };
                let missed = |held, &half| held | ((half & HUGE) ^ HUGE);
                halves.iter().fold(0, missed) == 0
            });
            if !huge {
                return false;
            }
            let held = fits.get().unwrap_or_else(small);
            fits.set(Some(held));
            held
        };
        let roads = (&pack, &ahead, &masked);
        return match banded(&x, roads, [m, n, k], &line) {
            true => Status::Done,
            false => Status::Unanswered,
        };
    }
    if lined && bound && n.is_multiple_of(2) {
        let lower = lower.unsigned_abs() / 2;
        // SAFETY: the caller holds every element of A and B, the words of B
        // on four-byte bounds.
        let (first, held) = unsafe {
            let first = b.base().offset(b_first * 2).cast::<i32>();
            (first, a.base().offset(a_first * 2).cast::<u16>())
        };
        let mut sums = [[0.0; VECTOR]; 4];
        for r in 0..m {
            // SAFETY: the caller holds the `k` elements of each row of A.
            let x = unsafe {
                slice::from_raw_parts(held.offset(r as isize * down), k)
            };
            for left in (0..n).step_by(SPAN) {
                let words = SPAN.min(n - left) / 2;
                // SAFETY: the caller holds the columns of every row of B.
                unsafe {
                    let first = first.add(left / 2);
                    strip(x, first, [lower, words], &mut sums);
                }
                let mut values = [0.0_f32; SPAN];
                for (c, value) in values[..2 * words].iter_mut().enumerate() {
                    let (run, within) = (c / (2 * VECTOR), c % (2 * VECTOR));
                    *value = sums[2 * run + within % 2][within / 2];
                }
                if !line(r, left, &values[..2 * words]) {
                    return Status::Unanswered;
                }
            }
        }
        return Status::Done;
    }
    if !(along && bound && k.is_multiple_of(2)) {
        // SAFETY: forwarded from the caller.
        return unsafe { panel::<Brain, Brain>([a, b, y], bias, alpha, batch) };
    }
    let ahead = match ROW * across.unsigned_abs() * 2 <= AHEAD {
        true => ROW * across.unsigned_abs() / 2,
        false => FETCH / 4,
    };
    // The tiles of a run of at most [`SPAN`] columns of a row hold every cell
    // of the run before one `line` writes it.
    let mut r = 0;
    while r < m {
        let tall = m - r >= 4;
        let mut c = 0;
        while c < n {
            let (done, span) = match (tall, n - c) {
                (true, rest @ 3..) => {
                    let span = rest.min(SPAN) / 3 * 3;
                    let mut values = [[0.0_f32; SPAN]; 4];
                    for at in (0..span).step_by(3) {
                        let sums = tile::<4, 3>(
                            array::from_fn(|g| x(r + g)),
                            array::from_fn(|j| w(c + at + j)),
                            0,
                        );
                        for (to, sums) in values.iter_mut().zip(&sums) {
                            to[at..at + 3].copy_from_slice(&sums.map(total));
                        }
                    }
                    let mut rows = values.iter().enumerate();
                    (rows.all(|(g, row)| line(r + g, c, &row[..span])), span)
                }
                (true, _) => {
                    let xs = array::from_fn(|g| x(r + g));
                    let sums = tile::<4, 1>(xs, [w(c)], 0);
                    ((0..4).all(|g| write(r + g, c, total(sums[g][0]))), 1)
                }
                (false, rest) if rest >= ROW => {
                    let span = rest.min(SPAN) / ROW * ROW;
                    let mut values = [0.0_f32; SPAN];
                    for at in (0..span).step_by(ROW) {
                        let ws = array::from_fn(|j| w(c + at + j));
                        let sums = tile::<1, ROW>([x(r)], ws, ahead);
                        let to = &mut values[at..at + ROW];
                        to.copy_from_slice(&sums[0].map(total));
                    }
                    (line(r, c, &values[..span]), span)
                }
                (false, _) => {
                    let sums = tile::<1, 1>([x(r)], [w(c)], 0);
                    (write(r, c, total(sums[0][0])), 1)
                }
            };
            if !done {
                return Status::Unanswered;
            }
            c += span;
        }
        r += if tall { 4 } else { 1 };
    }
    Status::Done
}

/// Answers the sixteen chains of each cell of `R` rows of `a` against `C`
/// columns of `b`, each a slice of the words of its BF16 elements along the
/// depth: each block of [`VECTOR`] words one load of the vector set a row and
/// a column, its low halves the even depths and its high halves the odd
/// depths, each product of the column with the row added into the sixteen
/// chains of the cell, the even depth first. The sums stay in a frame of
/// their own, every vector of it read and written whole, so each loop
/// unrolls whole and every vector of the tile stays a value of the machine.
/// A tile of one row past a fetch distance `ahead` of zero fetches, with
/// each block of words of a column, the line `ahead` words past it.
#[inline(always)]
fn tile<const R: usize, const C: usize>(
    xs: [&[i32]; R],
    ws: [&[i32]; C],
    ahead: usize,
) -> [[F32x16; C]; R] {
    let mut out = [[[0.0; VECTOR]; C]; R];
    self::chains::<R, C>(xs, ws, ahead, &mut out);
    out
}

/// Writes into `out` the chains [`tile`] answers, its own sums held in a
/// frame of their own and written out whole through the vector set, so no
/// store of a sum reaches memory inside the loops.
#[inline(never)]
fn chains<const R: usize, const C: usize>(
    xs: [&[i32]; R],
    ws: [&[i32]; C],
    ahead: usize,
    out: &mut [[F32x16; C]; R],
) {
    let words = xs.first().map_or(0, |x| x.len());
    let [shift, mask] = [1 << 16, -1 << 16].map(|lane| [lane; VECTOR]);
    let split = |held: I32x16| {
        // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
        // lanes of any other 32-bit type.
        let [low, held] = [
            vector::Zip::<{ vector::Name::I32x16Mul }>::zip(held, shift),
            held,
        ]
        .map(|lanes| unsafe { transmute::<I32x16, F32x16>(lanes) });
        [
            low,
            vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
                held,
                [0.0; VECTOR],
                mask,
            ),
        ]
    };
    let (xs, ws) = (xs.map(<[i32]>::as_ptr), ws.map(<[i32]>::as_ptr));
    let load = |row: *const i32, start: usize, end: usize| {
        // SAFETY: `start..end` lies inside the `words` words of every row
        // and column the tile reads.
        let run = unsafe { slice::from_raw_parts(row.add(start), end - start) };
        split(vector::Load::<{ vector::Name::I32x16LoadPartial }>::load(
            run,
        ))
    };
    let row = |sum: &mut [F32x16; C],
               weights: &[[F32x16; 2]; C],
               [even, odd]: [F32x16; 2]| {
        for (acc, [low, high]) in sum.iter_mut().zip(weights) {
            *acc = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                *acc,
                vector::Zip::<{ vector::Name::F32x16Mul }>::zip(*low, even),
            );
            *acc = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                *acc,
                vector::Zip::<{ vector::Name::F32x16Mul }>::zip(*high, odd),
            );
        }
    };
    let mut sums = [[[-0.0_f32; VECTOR]; C]; R];
    let half = R.div_ceil(2);
    for start in (0..words).step_by(VECTOR) {
        let end = words.min(start + VECTOR);
        let weights: [[F32x16; 2]; C] =
            array::from_fn(|j| load(ws[j], start, end));
        if R == 1 && ahead > 0 {
            for &column in &ws {
                let line = column.wrapping_add(start + ahead).cast::<u8>();
                <u8 as memory::Memory>::fetch(line);
            }
        }
        if R == 1 {
            let (top, bottom) = sums.split_at_mut(half);
            let (high, low) = xs.split_at(half);
            for (sum, &x) in top.iter_mut().zip(high) {
                row(sum, &weights, load(x, start, end));
            }
            for (sum, &x) in bottom.iter_mut().zip(low) {
                row(sum, &weights, load(x, start, end));
            }
            continue;
        }
        for (sum, &x) in sums.iter_mut().zip(&xs) {
            let [even, odd] = load(x, start, end);
            for (acc, [low, high]) in sum.iter_mut().zip(&weights) {
                *acc = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                    *acc,
                    vector::Zip::<{ vector::Name::F32x16Mul }>::zip(*low, even),
                );
                *acc = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                    *acc,
                    vector::Zip::<{ vector::Name::F32x16Mul }>::zip(*high, odd),
                );
            }
        }
    }
    for (to, sum) in out.iter_mut().zip(&sums) {
        for (to, &sum) in to.iter_mut().zip(sum) {
            vector::Store::<{ vector::Name::F32x16StorePartial }>::store(
                to.as_mut_slice(),
                sum,
            );
        }
    }
}

/// The run `values`, at most [`VECTOR`] of them, as the first lanes of a
/// vector of the vector set, every lane past it zero: one
/// [`vector::Name::F32x16LoadPartial`] of the run, no copy of its lanes one
/// at a time.
#[inline(always)]
fn padded(values: &[f32]) -> F32x16 {
    // A whole run of a count known to the load, so it reads with no mask.
    match <&F32x16>::try_from(values) {
        Ok(whole) => vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(
            whole.as_slice(),
        ),
        Err(_) => {
            vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(values)
        }
    }
}

/// Reads the run of `count` elements from the element `first` on, `step`
/// elements apart (zero or one), as the first lanes of a vector of the vector
/// set, every lane past the run zero, each as [`Element::read`] reads it: a
/// run one after the other in one [`Element::lanes`] or [`Element::part`], a
/// run of one element in one read, both with no call inside the loops of
/// the callers; a run of another step through [`taken_apart`].
#[inline(always)]
unsafe fn taken<X: Element>(
    base: *const u8,
    first: isize,
    step: isize,
    count: usize,
) -> F32x16 {
    // SAFETY: the caller holds the elements of the run.
    unsafe {
        match (step, count) {
            (1, VECTOR) => X::lanes(base, first),
            (0, VECTOR) => [X::read(base, first); VECTOR],
            (_, 0) => [0.0; VECTOR],
            (1, _) => X::part(base, first, count),
            (0, _) => {
                let value = X::read(base, first);
                array::from_fn(|k| if k < count { value } else { 0.0 })
            }
            _ => taken_apart::<X>(base, first, step, count),
        }
    }
}

/// The `count` pairs of elements from the element `first` on, one after the
/// other, the first of each pair into the first vector and the second into
/// the second: two runs of [`taken`], their lanes apart through
/// [`vector::Name::I32x16Evens`] and [`vector::Name::I32x16Odds`].
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn taken_pairs<X: Element>(
    base: *const u8,
    first: isize,
    count: usize,
) -> [F32x16; 2] {
    let elements = 2 * count;
    // SAFETY: the caller holds the `2 · count` elements; both are sixteen
    // lanes of four bytes.
    let [low, high] = [0, 1].map(|half| unsafe {
        let start = VECTOR * half;
        let run = elements.saturating_sub(start).min(VECTOR);
        let lanes = taken::<X>(base, first + start as isize, 1, run);
        transmute::<F32x16, I32x16>(lanes)
    });
    let evens = vector::Zip::<{ vector::Name::I32x16Evens }>::zip(low, high);
    let odds = vector::Zip::<{ vector::Name::I32x16Odds }>::zip(low, high);
    // SAFETY: both are sixteen lanes of four bytes.
    [evens, odds].map(|it| unsafe { transmute::<I32x16, F32x16>(it) })
}

/// [`taken`] of a run of another step, one element a read, kept out of the
/// loops of its callers.
#[inline(never)]
unsafe fn taken_apart<X: Element>(
    base: *const u8,
    first: isize,
    step: isize,
    count: usize,
) -> F32x16 {
    let mut lanes = [0.0_f32; VECTOR];
    for (i, lane) in (0..).zip(&mut lanes[..count]) {
        // SAFETY: the caller holds the elements of the run.
        *lane = unsafe { X::read(base, first + i * step) };
    }
    lanes
}

/// One writer of a run of sums into a row of `y`.
type Cells =
    unsafe fn(*mut u8, isize, &[f32], f32, Option<(*mut u8, isize, isize)>);

/// Writes the binary32 sums `values` into the cells of `y` from the element
/// `out` on, one after the other, each times `scale` rounded once in
/// binary32 where `scale` is not one, with the bias element of its column
/// (from the element `at` of `bias`, `across` elements apart) added once in
/// binary32 and narrowed once into the encoding of `y`: the bits the cell
/// loop of [`dot`] writes for these encodings. The whole runs of [`VECTOR`]
/// sums go first in loops of their own, one for each form of the scale and
/// the bias, so a run reads its sums and its bias whole and asks nothing
/// more; the run past them takes the loop of every form.
unsafe fn cells<Y: Element, B: Element>(
    y: *mut u8,
    out: isize,
    values: &[f32],
    scale: f32,
    bias: Option<(*mut u8, isize, isize)>,
) {
    let (whole, rest) = values.as_chunks::<VECTOR>();
    let starts = (0..).step_by(VECTOR).zip(whole);
    // SAFETY: the caller holds the bias and the row of Y for writing.
    unsafe {
        match (scale != 1.0, bias) {
            (false, None) => {
                for (start, lanes) in starts {
                    Y::run(y, out + start, lanes);
                }
            }
            (true, None) => {
                for (start, &lanes) in starts {
                    let lanes = vector::Zip::<{ vector::Name::F32x16Mul }>::zip(
                        lanes,
                        [scale; VECTOR],
                    );
                    Y::run(y, out + start, &lanes);
                }
            }
            (false, Some((base, from, 1))) => {
                for (start, &lanes) in starts {
                    let held = B::lanes(base, from + start);
                    let lanes = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                        lanes, held,
                    );
                    Y::run(y, out + start, &lanes);
                }
            }
            (true, Some((base, from, 1))) => {
                for (start, &lanes) in starts {
                    let lanes = vector::Zip::<{ vector::Name::F32x16Mul }>::zip(
                        lanes,
                        [scale; VECTOR],
                    );
                    let held = B::lanes(base, from + start);
                    let lanes = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                        lanes, held,
                    );
                    Y::run(y, out + start, &lanes);
                }
            }
            (_, Some(_)) => {
                return runs::<Y, B>(y, out, values, scale, bias);
            }
        }
    }
    let done = (whole.len() * VECTOR) as isize;
    let bias = bias.map(|(base, from, across)| (base, from + done, across));
    // SAFETY: forwarded from the caller.
    unsafe { runs::<Y, B>(y, out + done, rest, scale, bias) };
}

/// The loop of every form of [`cells`]: the sums `values` from the element
/// `out` of `y` on, in runs of at most [`VECTOR`] sums, the bias element of
/// each from the element `from` of `bias` on, `across` elements apart.
unsafe fn runs<Y: Element, B: Element>(
    y: *mut u8,
    out: isize,
    values: &[f32],
    scale: f32,
    bias: Option<(*mut u8, isize, isize)>,
) {
    for (start, run) in values.chunks(VECTOR).enumerate() {
        let start = (start * VECTOR) as isize;
        let mut lanes = padded(run);
        if scale != 1.0 {
            lanes = vector::Zip::<{ vector::Name::F32x16Mul }>::zip(
                lanes,
                [scale; VECTOR],
            );
        }
        if let Some((base, from, across)) = bias {
            if across == 1 && run.len() == VECTOR {
                // SAFETY: the caller holds the bias.
                let held = unsafe { B::lanes(base, from + start) };
                lanes = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                    lanes, held,
                );
            } else {
                for (j, lane) in (start..).zip(&mut lanes[..run.len()]) {
                    // SAFETY: the caller holds the bias.
                    *lane += unsafe { B::read(base, from + j * across) };
                }
            }
        }
        // SAFETY: the caller holds the row of Y for writing.
        unsafe { Y::run(y, out + start, &lanes[..run.len()]) };
    }
}

/// Answers the sum of the sixteen chains of a cell in one fixed tree: each
/// lane with the lane eight past it, then four, two and one past it.
fn total(lanes: F32x16) -> f32 {
    let eights: [f32; 8] = array::from_fn(|lane| lanes[lane] + lanes[lane + 8]);
    let fours: [f32; 4] =
        array::from_fn(|lane| eights[lane] + eights[lane + 4]);
    let twos: [f32; 2] = array::from_fn(|lane| fours[lane] + fours[lane + 2]);
    twos[0] + twos[1]
}

/// The paired road of [`paired_body`] over the matrix of the batch index
/// `batch`, for BF16 rows of `a` and BF16 columns of `b` both held along the
/// depth on four-byte bounds: the depth of each cell in blocks of [`VECTOR`]
/// pairs of depths, one vector of sixteen chains a cell, lane `j` adding into
/// its chain, over each block in ascending depth, the pair dot of the vector
/// set ([`vector::Fused`] of [`vector::Name::F32x16DotBf16x32Add`]) of the
/// depths `2j` and `2j + 1`, a pair past the depth reading zeros, then the
/// sixteen chains summed in the fixed tree of [`total`]; the scale, the bias
/// and the narrowing into `y` as [`dot`] writes them.
///
/// The columns of `y` go in spans of [`SPAN`] columns, each span over every
/// row, so the words of `b` a span reads serve every row from the cache: the
/// rows in groups of four over four columns at a time ([`sixteen`] sums the
/// chains of the sixteen cells), a column past the last four alone, and a row
/// past the last group alone over [`ROW`] columns at a time ([`totals`]).
#[cfg(not(bootstrap))]
unsafe fn paired_dot(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
    batch: &[usize; RANK],
) -> Status {
    let rank = y.rank;
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    let mut index = *batch;
    let mut at = [0_usize; RANK];
    index[rank - 2] = 0;
    index[rank - 1] = 0;
    broadcast(&index[..rank], a, &mut at);
    let a_first = a.offset(&at[..rank]);
    broadcast(&index[..rank], b, &mut at);
    let b_first = b.offset(&at[..rank]);
    let [down, across] = [a.strides[rank - 2], b.strides[rank - 1]];
    let words = |base: *mut u8, first: isize| {
        // SAFETY: the caller holds the `k` BF16 elements from `first`, the
        // words of the row on four-byte bounds.
        unsafe {
            let at = base.offset(first * 2).cast::<i32>();
            slice::from_raw_parts(at, k / 2)
        }
    };
    let x = |r: usize| words(a.base(), a_first + r as isize * down);
    let w = |c: usize| words(b.base(), b_first + c as isize * across);
    let y_first = y.offset(&index[..rank]);
    let [y_down, y_across] = [y.strides[rank - 2], y.strides[rank - 1]];
    let biased = bias.map(|bias| {
        broadcast(&index[..rank], bias, &mut at);
        let stride = |axis: usize| match bias.extents[axis] {
            1 => 0,
            _ => bias.strides[axis],
        };
        let first = bias.offset(&at[..rank]);
        (bias, first, [stride(rank - 2), stride(rank - 1)])
    });
    // The cell `(r, c)` as [`cell`] writes it, its places counted from the
    // first cell of the matrix.
    let write = |r: usize, c: usize, value: f32| {
        let (r, c) = (r as isize, c as isize);
        let mut value = f64::from(value);
        if alpha != 1.0 {
            value = rounded::<{ Width::Single }>(
                rounded::<{ Width::Single }>(alpha) * value,
            );
        }
        if let Some((bias, first, [down, across])) = biased {
            let at = first + r * down + c * across;
            // SAFETY: the caller holds every element of the bias.
            let added = unsafe { decode(bias.encoding, bias.base(), at) };
            value = rounded::<{ Width::Single }>(value + added);
        }
        let out = y_first + r * y_down + c * y_across;
        // SAFETY: the caller holds every element of Y for writing.
        unsafe { encode(y, out, value) }
    };
    // The cells `(r, c..)` of `values` as `write` writes each of them, a row
    // of BF16 or binary32 cells one after the other in one loop.
    let scale = rounded::<{ Width::Single }>(alpha) as f32;
    let line = |r: usize, c: usize, values: &[f32]| {
        let brain = y.encoding == Code::Bf16;
        let row = (brain || y.encoding == Code::F32) && y_across == 1;
        if !row {
            let each = |(j, &value): (usize, &f32)| write(r, c + j, value);
            return values.iter().enumerate().all(each);
        }
        let out = y_first + r as isize * y_down + c as isize;
        let added = biased.map(|(bias, first, [down, across])| {
            let at = first + r as isize * down + c as isize * across;
            (bias.encoding, bias.base(), at, across)
        });
        let cells: Option<Cells> = match (brain, added) {
            (true, None) => Some(cells::<Brain, Brain>),
            (true, Some((Code::Bf16, ..))) => Some(cells::<Brain, Brain>),
            (true, Some((Code::F32, ..))) => Some(cells::<Brain, Single>),
            (false, None) => Some(cells::<Single, Single>),
            (false, Some((Code::Bf16, ..))) => Some(cells::<Single, Brain>),
            (false, Some((Code::F32, ..))) => Some(cells::<Single, Single>),
            _ => None,
        };
        if let Some(cells) = cells {
            let added = added.map(|(_, base, at, across)| (base, at, across));
            // SAFETY: the caller holds the bias and the row of Y.
            unsafe { cells(y.base(), out, values, scale, added) };
            return true;
        }
        for (j, &value) in values.iter().enumerate() {
            let mut value = value;
            if alpha != 1.0 {
                value *= scale;
            }
            if let Some((bias, first, [down, across])) = biased {
                let at = first + r as isize * down + (c + j) as isize * across;
                // SAFETY: the caller holds every element of the bias.
                let added = unsafe { decode(bias.encoding, bias.base(), at) };
                value = (f64::from(value) + added) as f32;
            }
            let at = out + j as isize;
            // SAFETY: the caller holds every element of Y for writing.
            unsafe {
                match brain {
                    true => put(
                        y.base(),
                        at * 2,
                        <lane::Bf16 as lane::Encoding>::narrow(value)
                            .to_le_bytes(),
                    ),
                    false => put(y.base(), at * 4, value.to_le_bytes()),
                }
            }
        }
        true
    };
    let ahead = match ROW * across.unsigned_abs() * 2 <= AHEAD {
        true => ROW * across.unsigned_abs() / 2,
        false => FETCH / 4,
    };
    for left in (0..n).step_by(SPAN) {
        let span = SPAN.min(n - left);
        let mut r = 0;
        while r < m {
            let (done, rows) = match m - r {
                4.. => {
                    let xs: [&[i32]; 4] = array::from_fn(|g| x(r + g));
                    let mut values = [[0.0_f32; SPAN]; 4];
                    let mut c = 0;
                    while c < span {
                        if span - c >= 4 {
                            let ws = array::from_fn(|j| w(left + c + j));
                            let cells = sixteen(paired_tile::<4, 4>(xs, ws, 0));
                            for (g, to) in values.iter_mut().enumerate() {
                                to[c..c + 4]
                                    .copy_from_slice(&cells[4 * g..][..4]);
                            }
                            c += 4;
                        } else {
                            let sums =
                                paired_tile::<4, 1>(xs, [w(left + c)], 0);
                            for (to, sums) in values.iter_mut().zip(&sums) {
                                to[c] = total(sums[0]);
                            }
                            c += 1;
                        }
                    }
                    let mut rows = values.iter().enumerate();
                    (rows.all(|(g, row)| line(r + g, left, &row[..span])), 4)
                }
                _ => {
                    let mut values = [0.0_f32; SPAN];
                    let mut c = 0;
                    while c < span {
                        if span - c >= ROW {
                            let ws = array::from_fn(|j| w(left + c + j));
                            let sums = paired_tile::<1, ROW>([x(r)], ws, ahead);
                            values[c..c + ROW]
                                .copy_from_slice(&totals(sums[0]));
                            c += ROW;
                        } else {
                            let sums =
                                paired_tile::<1, 1>([x(r)], [w(left + c)], 0);
                            values[c] = total(sums[0][0]);
                            c += 1;
                        }
                    }
                    (line(r, left, &values[..span]), 1)
                }
            };
            if !done {
                return Status::Unanswered;
            }
            r += rows;
        }
    }
    Status::Done
}

/// Answers the sixteen chains of each cell of `R` rows of `a` against `C`
/// columns of `b` in the order [`tile`] reads them, each block of [`VECTOR`]
/// words of a row and of a column one pair dot of the vector set into the
/// sixteen chains of the cell: its lane `j` adds the product of the depths
/// `2j + 1`, then of the depths `2j`, of the block ([`vector::Fused`]).
#[cfg(not(bootstrap))]
#[inline(always)]
fn paired_tile<const R: usize, const C: usize>(
    xs: [&[i32]; R],
    ws: [&[i32]; C],
    ahead: usize,
) -> [[F32x16; C]; R] {
    let mut out = [[[0.0; VECTOR]; C]; R];
    self::paired_chains::<R, C>(xs, ws, ahead, &mut out);
    out
}

/// Writes into `out` the chains [`paired_tile`] answers, its own sums held
/// in a frame of their own and written out whole through the vector set, so
/// no store of a sum reaches memory inside the loops.
#[cfg(not(bootstrap))]
#[inline(always)]
fn paired_chains<const R: usize, const C: usize>(
    xs: [&[i32]; R],
    ws: [&[i32]; C],
    ahead: usize,
    out: &mut [[F32x16; C]; R],
) {
    let words = xs.first().map_or(0, |x| x.len());
    let (xs, ws) = (xs.map(<[i32]>::as_ptr), ws.map(<[i32]>::as_ptr));
    let load = |row: *const i32, start: usize, end: usize| {
        // SAFETY: `start..end` lies inside the `words` words of every row
        // and column the tile reads.
        let run = unsafe { slice::from_raw_parts(row.add(start), end - start) };
        let held =
            vector::Load::<{ vector::Name::I32x16LoadPartial }>::load(run);
        // SAFETY: sixteen lanes of 32 bits each hold the bits of thirty-two
        // lanes of 16 bits, the even depth of each word in its low half.
        unsafe { transmute::<I32x16, U16x32>(held) }
    };
    let mut sums = [[[-0.0_f32; VECTOR]; C]; R];
    for start in (0..words).step_by(VECTOR) {
        let end = words.min(start + VECTOR);
        let weights: [U16x32; C] = array::from_fn(|j| load(ws[j], start, end));
        if R == 1 && ahead > 0 {
            for &column in &ws {
                let line = column.wrapping_add(start + ahead).cast::<u8>();
                <u8 as memory::Memory>::fetch(line);
            }
        }
        for (sum, &x) in sums.iter_mut().zip(&xs) {
            let pairs = load(x, start, end);
            for (acc, &weight) in sum.iter_mut().zip(&weights) {
                *acc = vector::Fused::<
                    { vector::Name::F32x16DotBf16x32Add },
                >::fused(*acc, pairs, weight);
            }
        }
    }
    for (to, sum) in out.iter_mut().zip(&sums) {
        for (to, &sum) in to.iter_mut().zip(sum) {
            vector::Store::<{ vector::Name::F32x16StorePartial }>::store(
                to.as_mut_slice(),
                sum,
            );
        }
    }
}

/// Answers the sums of the sixteen chains of each cell of a tile of four
/// rows by four columns, the cell of the row `g` and the column `j` at
/// `4 · g + j`, each in the fixed tree of [`total`]: at each level the lanes
/// the tree pairs of every cell lie side by side in one vector, so each level
/// is one sum of the vector set and each cell keeps the bits of [`total`].
#[cfg(not(bootstrap))]
#[inline(always)]
fn sixteen(cells: [[F32x16; 4]; 4]) -> [f32; 16] {
    let cells = cells.as_flattened();
    let eights: [F32x16; 8] = array::from_fn(|p| {
        let pair = [&cells[2 * p], &cells[2 * p + 1]];
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(
            halves(pair, 0),
            halves(pair, 8),
        )
    });
    let fours: [F32x16; 4] = array::from_fn(|q| {
        let pair = [&eights[2 * q], &eights[2 * q + 1]];
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(
            quarters(pair, 0),
            quarters(pair, 4),
        )
    });
    let twos: [F32x16; 2] = array::from_fn(|s| {
        let pair = [&fours[2 * s], &fours[2 * s + 1]];
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(
            eighths(pair, 0),
            eighths(pair, 2),
        )
    });
    let pair = [&twos[0], &twos[1]];
    vector::Zip::<{ vector::Name::F32x16Add }>::zip(
        sixteenths(pair, 0),
        sixteenths(pair, 1),
    )
}

/// Answers the sums of the sixteen chains of each of [`ROW`] cells, each in
/// the fixed tree of [`total`]: at each level the lanes the tree pairs of
/// every cell lie side by side in one vector, so the level is one sum of the
/// vector set and each cell keeps the bits of [`total`].
#[cfg(not(bootstrap))]
#[inline(always)]
fn totals(cells: [F32x16; ROW]) -> [f32; ROW] {
    let [c0, c1, c2, c3] = cells;
    let low = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
        halves([&c0, &c1], 0),
        halves([&c0, &c1], 8),
    );
    let high = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
        halves([&c2, &c3], 0),
        halves([&c2, &c3], 8),
    );
    let fours = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
        quarters([&low, &high], 0),
        quarters([&low, &high], 4),
    );
    let twos: [f32; 8] = array::from_fn(|lane| {
        let first = (lane / 2) * 4 + lane % 2;
        fours[first] + fours[first + 2]
    });
    array::from_fn(|cell| twos[2 * cell] + twos[2 * cell + 1])
}

/// Answers the lanes `half..half + 8` of the first of `pair` and then of the
/// second, side by side.
#[inline(always)]
fn halves(pair: [&F32x16; 2], half: usize) -> F32x16 {
    array::from_fn(|lane| pair[lane / 8][half + lane % 8])
}

/// Answers the lanes `at..at + 4` of the eights of each of four cells, the
/// first two cells in the halves of the first of `pair` and the next two in
/// the halves of the second.
#[inline(always)]
fn quarters(pair: [&F32x16; 2], at: usize) -> F32x16 {
    array::from_fn(|lane| {
        let cell = lane / 4;
        pair[cell / 2][(cell % 2) * 8 + at + lane % 4]
    })
}

/// Answers the lanes `at..at + 2` of the fours of each of eight cells, the
/// first four cells in the quarters of the first of `pair` and the next four
/// in the quarters of the second.
#[inline(always)]
fn eighths(pair: [&F32x16; 2], at: usize) -> F32x16 {
    array::from_fn(|lane| {
        let cell = lane / 2;
        pair[cell / 4][(cell % 4) * 4 + at + lane % 2]
    })
}

/// Answers the lane `at` of the twos of each of sixteen cells, the first
/// eight cells in the eighths of the first of `pair` and the next eight in
/// the eighths of the second.
#[inline(always)]
fn sixteenths(pair: [&F32x16; 2], at: usize) -> F32x16 {
    array::from_fn(|cell| pair[cell / 8][(cell % 8) * 2 + at])
}
/// The band road of [`dot`] over [`BANDED`] rows of `y` or more and a depth
/// of whole blocks of [`VECTOR`] pairs: the rows of `y` in chunks of [`BAND`]
/// rows, its columns in blocks of [`WIDE`] columns and the depth in steps of
/// [`STEP`] depths. Each step widens its depths of the columns of the block
/// into one panel of binary32 lanes through `pack` ([`spread`] or [`rowed`])
/// and those of each [`BLOCK`] rows of the chunk into one block of binary32
/// lanes through [`widened`], both in one order of the depths, and the
/// product of the
/// matrix set sums the block against the panel; the first step writes the
/// sums of the chunk and every later step adds its sums into them, so each
/// cell sums its steps in ascending depth; a later step over rows whose
/// depths of the step all hold zeros adds only zeros, so it adds nothing and
/// the step passes those rows by (and its panel, when every row of the chunk
/// passes); a block of rows whose cells over the block of columns `masked`
/// answers the bias alone decides keeps zero sums, and every step passes it
/// by; before the rows of each block widen, `ahead` fetches one part of
/// the words of the next panel (the next step of the block, else the first
/// step of the next block), the last block of the chunk every part left, so
/// the next panel widens from the cache; `line` then writes each row of the
/// chunk over the block.
#[cfg(not(bootstrap))]
#[inline(never)]
fn banded<'a>(
    x: &impl Fn(usize) -> &'a [i32],
    (pack, ahead, masked): (
        &impl Fn([usize; 3], usize, &mut Panel),
        &impl Fn([usize; 3], usize, [usize; 2]),
        &impl Fn([usize; 2], [usize; 2]) -> bool,
    ),
    [m, n, k]: [usize; 3],
    line: &impl Fn(usize, usize, &[f32]) -> bool,
) -> bool {
    // The buffers of the road in the kept scratch of the set, so a call
    // touches no fresh pages of the stack and clears none of them: each
    // lane read past its writes is a lane of no cell.
    #[cfg(feature = "alloc")]
    let mut kept = crate::layout::Scratch::new(size_of::<Bands>() / 8);
    #[cfg(feature = "alloc")]
    // SAFETY: the scratch spans the buffers on eight-byte bounds, apart
    // from every other memory while `kept` lives.
    let Bands {
        panel,
        block,
        cells,
        sums,
    } = unsafe { &mut *kept.as_mut_ptr().cast::<Bands>() };
    #[cfg(not(feature = "alloc"))]
    let mut held = Bands {
        panel: [[0.0_f32; WIDE]; STEP],
        block: [[0.0_f32; STEP]; BLOCK],
        cells: [[0.0_f32; WIDE]; BLOCK],
        sums: [[0.0_f32; WIDE]; BAND],
    };
    #[cfg(not(feature = "alloc"))]
    let Bands {
        panel,
        block,
        cells,
        sums,
    } = &mut held;
    // The rows of a block of the chunk from `row` whose depths of the step
    // from `deep` hold only zeros.
    let zero = |row: usize, count: usize, [deep, depth]: [usize; 2]| {
        (row..row + count).all(|r| {
            let words = &x(r)[deep / 2..][..depth / 2];
            words.iter().all(|&word| word & UNSIGNED == 0)
        })
    };
    for top in (0..m).step_by(BAND) {
        let chunk = BAND.min(m - top);
        for left in (0..n).step_by(WIDE) {
            let lanes = WIDE.min(n - left);
            let blocks = chunk.div_ceil(BLOCK);
            // The blocks of the chunk whose cells of the block of columns the
            // bias alone decides: their sums stay zero and no step sums them.
            let mut held = [false; BAND / BLOCK];
            for (place, row) in (0..chunk).step_by(BLOCK).enumerate() {
                let count = BLOCK.min(chunk - row);
                if masked([top + row, count], [left, lanes]) {
                    held[place] = true;
                    for sum in &mut sums[row..row + count] {
                        sum[..lanes].fill(0.0);
                    }
                }
            }
            for deep in (0..k).step_by(STEP) {
                let depth = STEP.min(k - deep);
                let next = match deep + STEP < k {
                    true => {
                        let step = STEP.min(k - deep - STEP);
                        Some(([deep + STEP, step, lanes], left))
                    }
                    false => (left + WIDE < n).then(|| {
                        let lanes = WIDE.min(n - left - WIDE);
                        ([0, STEP.min(k), lanes], left + WIDE)
                    }),
                };
                let mut passed = held;
                if deep > 0 {
                    for (place, row) in (0..chunk).step_by(BLOCK).enumerate() {
                        let count = BLOCK.min(chunk - row);
                        passed[place] = held[place]
                            || zero(top + row, count, [deep, depth]);
                    }
                }
                if passed[..blocks].iter().all(|&p| p) {
                    continue;
                }
                pack([deep, depth, lanes], left, panel);
                for (place, row) in (0..chunk).step_by(BLOCK).enumerate() {
                    if let Some((extents, at)) = next {
                        let parts = BAND / BLOCK;
                        let end = match place + 1 == blocks {
                            true => parts,
                            false => place + 1,
                        };
                        for part in place..end {
                            ahead(extents, at, [part, parts]);
                        }
                    }
                    if passed[place] {
                        continue;
                    }
                    let count = BLOCK.min(chunk - row);
                    for (r, to) in block[..count].iter_mut().enumerate() {
                        let words = &x(top + row + r)[deep / 2..];
                        widened(&words[..depth / 2], to);
                    }
                    let shape = matrix::Shape {
                        rows: count,
                        columns: lanes,
                        depth,
                        strides: [STEP, WIDE, WIDE],
                    };
                    let (a, b) = (block.as_flattened(), panel.as_flattened());
                    let to = match deep {
                        0 => &mut sums[row..row + count],
                        _ => &mut cells[..count],
                    };
                    <f32 as ::polyasm_plugin_tensor::Gemm<
                        { ::polyasm_plugin_math::Tolerance::Exact },
                    >>::gemm(
                        shape, a, b, to.as_flattened_mut()
                    );
                    if deep == 0 {
                        continue;
                    }
                    for (sum, cell) in
                        sums[row..].iter_mut().zip(&cells[..count])
                    {
                        let (sum, cell) =
                            (sum.as_chunks_mut().0, cell.as_chunks().0);
                        for (sum, &cell) in sum.iter_mut().zip(cell) {
                            *sum =
                                vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                                    *sum, cell,
                                );
                        }
                    }
                }
            }
            for (r, sum) in sums[..chunk].iter().enumerate() {
                if !line(top + r, left, &sum[..lanes]) {
                    return false;
                }
            }
        }
    }
    true
}

/// The streamed road of [`dot`]: the crossed road over a depth past [`DEEP`]
/// for at most `L` rows of `y`, its rows widened anew each step of each group
/// of `G` blocks of `C` columns through [`spread`] into one panel of `L`
/// binary32 lanes, so the gathers read the rows of `a` the cache holds while
/// the columns of `b` stream once through [`widened`], each column fetching
/// ahead the words of the column it widens next; each step of each block
/// sums the products of the crossed road in the same order into the sums of
/// its place in the group, and `line` then writes each row over each block
/// of the group, its sums read across the block.
#[cfg(not(bootstrap))]
#[inline(never)]
fn streamed<'a, const L: usize, const C: usize, const G: usize>(
    x: &impl Fn(usize) -> &'a [i32],
    w: &impl Fn(usize) -> &'a [i32],
    rows: usize,
    [m, n, k]: [usize; 3],
    line: &impl Fn(usize, usize, &[f32]) -> bool,
) -> bool {
    // The buffers of the road in the kept scratch of the set, as the band
    // road keeps them ([`Bands`]).
    #[cfg(feature = "alloc")]
    let mut kept =
        crate::layout::Scratch::new(size_of::<Streams<L, C, G>>() / 8);
    #[cfg(feature = "alloc")]
    // SAFETY: the scratch spans the buffers on eight-byte bounds, apart
    // from every other memory while `kept` lives.
    let Streams {
        panel,
        block,
        cells,
        sums,
        staged,
    } = unsafe { &mut *kept.as_mut_ptr().cast::<Streams<L, C, G>>() };
    #[cfg(not(feature = "alloc"))]
    let mut held = Streams {
        panel: [[0.0_f32; L]; STEP],
        block: [[0.0_f32; STEP]; C],
        cells: [[0.0_f32; L]; C],
        sums: [[[0.0_f32; L]; C]; G],
        staged: [[0.0_f32; C]; VECTOR],
    };
    #[cfg(not(feature = "alloc"))]
    let Streams {
        panel,
        block,
        cells,
        sums,
        staged,
    } = &mut held;
    // Fetches the words of one step of a column from `first` on, a line of
    // the cache each [`VECTOR`] words.
    let fetch = |first: *const i32| {
        for line in (0..STEP / 2).step_by(VECTOR) {
            <u8 as memory::Memory>::fetch(first.wrapping_add(line).cast());
        }
    };
    let chunk = m.min(L);
    let lanes = chunk.next_multiple_of(VECTOR);
    let first = x(0).as_ptr();
    for group in (0..n).step_by(G * C) {
        let end = n.min(group + G * C);
        for deep in (0..k).step_by(STEP) {
            let depth = STEP.min(k - deep);
            // SAFETY: the caller holds the `k` elements of each row of A,
            // its words on four-byte bounds and `rows` words apart.
            unsafe { spread(first, rows, [deep, depth, chunk], panel) };
            for (left, sums) in (group..end).step_by(C).zip(&mut *sums) {
                let count = C.min(end - left);
                for (c, to) in block[..count].iter_mut().enumerate() {
                    let words = w(left + c);
                    widened(&words[deep / 2..][..depth / 2], to);
                    match (left + C + c < end, deep + STEP < k) {
                        (true, _) => {
                            fetch(w(left + C + c)[deep / 2..].as_ptr());
                        }
                        (false, true) if group + c < end => {
                            fetch(w(group + c)[(deep + STEP) / 2..].as_ptr());
                        }
                        (false, false) if end + c < n => {
                            fetch(w(end + c).as_ptr());
                        }
                        _ => {}
                    }
                }
                let shape = matrix::Shape {
                    rows: count,
                    columns: lanes,
                    depth,
                    strides: [STEP, L, L],
                };
                let (a, b) = (block.as_flattened(), panel.as_flattened());
                let to = match deep {
                    0 => &mut sums[..count],
                    _ => &mut cells[..count],
                };
                <f32 as ::polyasm_plugin_tensor::Gemm<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::gemm(shape, a, b, to.as_flattened_mut());
                if deep == 0 {
                    continue;
                }
                for (sum, cell) in sums.iter_mut().zip(&cells[..count]) {
                    let sum = sum[..lanes].as_chunks_mut().0;
                    let cell = cell[..lanes].as_chunks().0;
                    for (sum, &cell) in sum.iter_mut().zip(cell) {
                        *sum = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                            *sum, cell,
                        );
                    }
                }
            }
        }
        // The sums of sixteen rows read whole from each column of each block
        // of the group, then written across the block row by row.
        for (left, sums) in (group..end).step_by(C).zip(&*sums) {
            let count = C.min(end - left);
            for first in (0..chunk).step_by(VECTOR) {
                for (c, sum) in sums[..count].iter().enumerate() {
                    let lanes = sum.as_chunks::<VECTOR>().0[first / VECTOR];
                    for (row, &lane) in staged.iter_mut().zip(&lanes) {
                        row[c] = lane;
                    }
                }
                let held = VECTOR.min(chunk - first);
                for (r, row) in staged[..held].iter().enumerate() {
                    if !line(first + r, left, &row[..count]) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// The crossed road of [`dot`]: the band road with the two factors of each
/// product in turn, for BF16 columns of `b` held along the depth over a
/// depth of at most `S` steps of [`STEP`] depths in whole blocks of
/// [`VECTOR`] pairs. The rows of `y` go in chunks of `L` rows, each chunk
/// widened once over the whole depth through [`spread`] into one panel of
/// `L` binary32 lanes a step, one lane a row of `a` (the rows of `a` from
/// `x`, `rows` words apart), so the frame of the road holds what its rows
/// and depth need; its columns go in blocks of `C` columns, each step of the
/// block widened through [`widened`] in the order of the depths [`spread`]
/// writes, each column fetching ahead the words of its next step (or of the
/// first step of its column in the next block), so the step after it reads
/// them from the cache, and the product of the matrix set sums the block
/// against the panel of the step, so each cell sums the products of the band
/// road in the same order. The first step writes the sums of the block and
/// every later step adds its sums into them; `line` then writes each row of
/// the chunk over the block, its sums read across the block.
#[cfg(not(bootstrap))]
#[inline(never)]
fn crossed<'a, const L: usize, const S: usize, const C: usize>(
    x: &impl Fn(usize) -> &'a [i32],
    w: &impl Fn(usize) -> &'a [i32],
    rows: usize,
    [m, n, k]: [usize; 3],
    line: &impl Fn(usize, usize, &[f32]) -> bool,
) -> bool {
    let mut panels = [[[0.0_f32; L]; STEP]; S];
    let mut block = [[0.0_f32; STEP]; C];
    let mut cells = [[0.0_f32; L]; C];
    let mut sums = [[0.0_f32; L]; C];
    let mut staged = [[0.0_f32; C]; VECTOR];
    // Fetches the words of one step of a column from `first` on, a line of
    // the cache each [`VECTOR`] words.
    let fetch = |first: *const i32| {
        for line in (0..STEP / 2).step_by(VECTOR) {
            <u8 as memory::Memory>::fetch(first.wrapping_add(line).cast());
        }
    };
    for top in (0..m).step_by(L) {
        let chunk = L.min(m - top);
        let lanes = chunk.next_multiple_of(VECTOR);
        let first = x(top).as_ptr();
        for (deep, panel) in (0..k).step_by(STEP).zip(&mut panels) {
            let depth = STEP.min(k - deep);
            // SAFETY: the caller holds the `k` elements of each row of A,
            // its words on four-byte bounds and `rows` words apart.
            unsafe { spread(first, rows, [deep, depth, chunk], panel) };
        }
        for left in (0..n).step_by(C) {
            let count = C.min(n - left);
            for (deep, panel) in (0..k).step_by(STEP).zip(&panels) {
                let depth = STEP.min(k - deep);
                for (c, to) in block[..count].iter_mut().enumerate() {
                    let words = w(left + c);
                    widened(&words[deep / 2..][..depth / 2], to);
                    match deep + STEP < k {
                        true => fetch(words[(deep + STEP) / 2..].as_ptr()),
                        false if left + count + c < n => {
                            fetch(w(left + count + c).as_ptr());
                        }
                        false => {}
                    }
                }
                let shape = matrix::Shape {
                    rows: count,
                    columns: lanes,
                    depth,
                    strides: [STEP, L, L],
                };
                let (a, b) = (block.as_flattened(), panel.as_flattened());
                let to = match deep {
                    0 => &mut sums[..count],
                    _ => &mut cells[..count],
                };
                <f32 as ::polyasm_plugin_tensor::Gemm<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::gemm(shape, a, b, to.as_flattened_mut());
                if deep == 0 {
                    continue;
                }
                for (sum, cell) in sums.iter_mut().zip(&cells[..count]) {
                    let sum = sum[..lanes].as_chunks_mut().0;
                    let cell = cell[..lanes].as_chunks().0;
                    for (sum, &cell) in sum.iter_mut().zip(cell) {
                        *sum = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                            *sum, cell,
                        );
                    }
                }
            }
            // The sums of sixteen rows of the chunk read whole from each
            // column of the block, then written across the block row by row.
            for first in (0..chunk).step_by(VECTOR) {
                for (c, sum) in sums[..count].iter().enumerate() {
                    let lanes = sum.as_chunks::<VECTOR>().0[first / VECTOR];
                    for (row, &lane) in staged.iter_mut().zip(&lanes) {
                        row[c] = lane;
                    }
                }
                let held = VECTOR.min(chunk - first);
                for (r, row) in staged[..held].iter().enumerate() {
                    if !line(top + first + r, left, &row[..count]) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Widens the depths `deep..deep + depth` of `lanes` columns of BF16 words
/// along the depth into the panel, the column `j` from `first` plus `j` times
/// `stride` words, a column past `lanes` reading the last one: one gather of
/// the vector set reads the pair of depths `2i` and `2i + 1` of sixteen
/// columns, the even depth into the row `i` of its block of [`VECTOR`] pairs
/// and the odd depth into the row [`VECTOR`] past it, the order of the depths
/// [`widened`] writes, the panel `L` lanes wide, at most [`WIDE`].
#[inline(never)]
unsafe fn spread<const L: usize>(
    first: *const i32,
    stride: usize,
    [deep, depth, lanes]: [usize; 3],
    panel: &mut [[f32; L]; STEP],
) {
    let word = |j: usize| {
        let at = j.min(lanes - 1) * stride + deep / 2;
        u32::try_from(at).unwrap_or(u32::MAX)
    };
    let mut indices: [U32x16; WIDE / VECTOR] =
        array::from_fn(|v| array::from_fn(|j| word(v * VECTOR + j)));
    let reach = (lanes - 1) * stride + (deep + depth) / 2;
    // SAFETY: the caller holds every word of the reach.
    let words = unsafe { slice::from_raw_parts(first.cast::<u32>(), reach) };
    let [shift, mask, next] = [1 << 16, -1 << 16, 1].map(|lane| [lane; VECTOR]);
    let blocks = panel[..depth].as_chunks_mut::<{ 2 * VECTOR }>().0;
    for rows in blocks {
        let (evens, odds) = rows.split_at_mut(VECTOR);
        for (even, odd) in evens.iter_mut().zip(odds) {
            let (even, odd) = (even.as_chunks_mut().0, odd.as_chunks_mut().0);
            for ((low, high), at) in even.iter_mut().zip(odd).zip(&mut indices)
            {
                // SAFETY: sixteen lanes of 32 bits each hold the bits of
                // sixteen lanes of any other 32-bit type.
                unsafe {
                    let held = transmute::<U32x16, I32x16>(vector::Lookup::<
                        { vector::Name::U32x16Gather },
                    >::lookup(
                        words, &*at
                    ));
                    let shifted =
                        vector::Zip::<{ vector::Name::I32x16Mul }>::zip(
                            held, shift,
                        );
                    *low = transmute::<I32x16, F32x16>(shifted);
                    let held = transmute::<I32x16, F32x16>(held);
                    *high = vector::Bitselect::<
                        { vector::Name::F32x16Bitselect },
                    >::bitselect(
                        held, [0.0; VECTOR], mask
                    );
                    let at32 = transmute::<U32x16, I32x16>(*at);
                    *at = transmute::<I32x16, U32x16>(vector::Zip::<
                        { vector::Name::I32x16Add },
                    >::zip(
                        at32, next
                    ));
                }
            }
        }
    }
}

/// The panel of the band road: [`STEP`] depths of [`WIDE`] columns.
type Panel = [[f32; WIDE]; STEP];

/// The buffers of the streamed road one after the other: the panel of `L`
/// lanes, the block of `C` columns of one step, the cells of a later step,
/// the sums of the `G` blocks of a group and the staged rows of sixteen.
#[repr(C)]
struct Streams<const L: usize, const C: usize, const G: usize> {
    panel: [[f32; L]; STEP],
    block: [[f32; STEP]; C],
    cells: [[f32; L]; C],
    sums: [[[f32; L]; C]; G],
    staged: [[f32; C]; VECTOR],
}

/// The buffers of the band road one after the other: the panel, the block
/// of rows of one step, the cells of a later step and the sums of a chunk.
#[repr(C)]
struct Bands {
    panel: Panel,
    block: [[f32; STEP]; BLOCK],
    cells: [[f32; WIDE]; BLOCK],
    sums: [[f32; WIDE]; BAND],
}

/// Widens the depths `deep..deep + depth` of `lanes` columns from `left` of
/// BF16 rows of `b` held along its columns into the panel, the row of the
/// depth `d` from `first` plus `d` times `down` words, a column past `lanes`
/// reading the last one: one gather of the vector set reads the words of
/// sixteen columns of one row, each even column the low half of its word and
/// each odd column the high half, the rows of the panel in the order of the
/// depths [`widened`] writes.
#[inline(never)]
unsafe fn rowed(
    first: *const i32,
    down: usize,
    [deep, depth, lanes]: [usize; 3],
    left: usize,
    panel: &mut Panel,
) {
    let column = |c: usize| left + c.min(lanes - 1);
    let word = |c: usize| u32::try_from(column(c) / 2).unwrap_or(u32::MAX);
    let columns: [U32x16; WIDE / VECTOR] =
        array::from_fn(|v| array::from_fn(|j| word(v * VECTOR + j)));
    let reach = (deep + depth - 1) * down + column(WIDE) / 2 + 1;
    // SAFETY: the caller holds every word of the reach.
    let words = unsafe { slice::from_raw_parts(first.cast::<u32>(), reach) };
    let [shift, mask] = [1 << 16, -1 << 16].map(|lane| [lane; VECTOR]);
    let parity: I32x16 = array::from_fn(|j| [-1, 0][j % 2]);
    let pairs = 2 * VECTOR;
    for (p, row) in panel[..depth].iter_mut().enumerate() {
        let within = p % pairs;
        let place = match within < VECTOR {
            true => 2 * within,
            false => 2 * (within - VECTOR) + 1,
        };
        let line = (deep + p - within + place) * down;
        // Each run of sixteen columns inside `lanes` read in one read of its
        // elements, each widened as the gather below widens it.
        let whole = lanes.min(WIDE) / VECTOR;
        let runs = row.as_chunks_mut::<VECTOR>().0;
        for (v, to) in runs[..whole].iter_mut().enumerate() {
            let at = 2 * line + left + v * VECTOR;
            // SAFETY: the caller holds every element of the row.
            *to = unsafe { Brain::lanes(first.cast(), at as isize) };
        }
        let line = [i32::try_from(line).unwrap_or(i32::MAX); VECTOR];
        for (to, columns) in runs.iter_mut().zip(&columns).skip(whole) {
            // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
            // lanes of any other 32-bit type.
            unsafe {
                let columns = transmute::<U32x16, I32x16>(*columns);
                let at = vector::Zip::<{ vector::Name::I32x16Add }>::zip(
                    columns, line,
                );
                let at = transmute::<I32x16, U32x16>(at);
                let held = transmute::<U32x16, I32x16>(vector::Lookup::<
                    { vector::Name::U32x16Gather },
                >::lookup(
                    words, &at
                ));
                let low = vector::Zip::<{ vector::Name::I32x16Mul }>::zip(
                    held, shift,
                );
                let low = transmute::<I32x16, F32x16>(low);
                let held = transmute::<I32x16, F32x16>(held);
                let high =
                    vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(held, [0.0; VECTOR], mask);
                *to = vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(low, high, parity);
            }
        }
    }
}

/// Sums one row `x` of BF16 elements along the depth against the BF16 rows
/// of `b` held along its columns, the row of the depth `d` from `first` plus
/// `d` times `down` words, `words` words of it: each run of [`VECTOR`] words
/// of a row one load of the vector set, the even columns of the run `v`
/// summed into `sums[2 · v]` and its odd columns into `sums[2 · v + 1]`, one
/// chain per cell in ascending depth from zero, each product `weight ·
/// input` rounded once and added once, as the panel road sums.
#[inline(never)]
unsafe fn strip(
    x: &[u16],
    first: *const i32,
    [down, words]: [usize; 2],
    sums: &mut [F32x16; 4],
) {
    let [shift, mask] = [1 << 16, -1 << 16].map(|lane| [lane; VECTOR]);
    let split = |held: I32x16| {
        // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
        // lanes of any other 32-bit type.
        let [low, held] = [
            vector::Zip::<{ vector::Name::I32x16Mul }>::zip(held, shift),
            held,
        ]
        .map(|lanes| unsafe { transmute::<I32x16, F32x16>(lanes) });
        [
            low,
            vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
                held,
                [0.0; VECTOR],
                mask,
            ),
        ]
    };
    let step = |sum: F32x16, weight: F32x16, input: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(
            sum,
            vector::Zip::<{ vector::Name::F32x16Mul }>::zip(weight, input),
        )
    };
    let mut held = [[0.0; VECTOR]; 4];
    let (low, high) = (words.min(VECTOR), words > VECTOR);
    for (d, &input) in x.iter().enumerate() {
        let input = [f32::from_bits(u32::from(input) << 16); VECTOR];
        // SAFETY: the caller holds the `words` words of the row of each
        // depth.
        let row = unsafe { slice::from_raw_parts(first.add(d * down), words) };
        let [even, odd] = split(vector::Load::<
            { vector::Name::I32x16LoadPartial },
        >::load(&row[..low]));
        held[0] = step(held[0], even, input);
        held[1] = step(held[1], odd, input);
        if high {
            let [even, odd] = split(vector::Load::<
                { vector::Name::I32x16LoadPartial },
            >::load(&row[low..]));
            held[2] = step(held[2], even, input);
            held[3] = step(held[3], odd, input);
        }
    }
    *sums = held;
}

/// Widens one row of BF16 words along the depth into binary32 lanes: each
/// block of [`VECTOR`] words one load of the vector set, its even depths
/// into the first [`VECTOR`] lanes of its block of the row and its odd
/// depths into the next [`VECTOR`] lanes.
#[inline(always)]
fn widened(words: &[i32], to: &mut [f32; STEP]) {
    let [shift, mask] = [1 << 16, -1 << 16].map(|lane| [lane; VECTOR]);
    let blocks = to.as_chunks_mut::<{ 2 * VECTOR }>().0;
    for (run, block) in words.chunks(VECTOR).zip(blocks) {
        let held = match <&I32x16>::try_from(run) {
            Ok(&whole) => whole,
            Err(_) => {
                vector::Load::<{ vector::Name::I32x16LoadPartial }>::load(run)
            }
        };
        let [even, odd] = block.as_chunks_mut::<VECTOR>().0 else {
            continue;
        };
        // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
        // lanes of any other 32-bit type.
        let [low, held] = [
            vector::Zip::<{ vector::Name::I32x16Mul }>::zip(held, shift),
            held,
        ]
        .map(|lanes| unsafe { transmute::<I32x16, F32x16>(lanes) });
        *even = low;
        *odd =
            vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
                held,
                [0.0; VECTOR],
                mask,
            );
    }
}

/// The columns of one block of the panel road, a vector of the vector set
/// each [`VECTOR`] of them.
type Block = [F32x16; VECTORS];

/// The panel road over the matrix of the batch index `batch`: one binary32
/// sum per cell in ascending depth, each product `weight · input` rounded
/// once and added once.
///
/// The rows of `y` go in chunks of [`CHUNK`] rows, its columns in blocks of
/// [`VECTORS`] vectors and the depth in steps of [`STEP`] rows of `b`: each
/// step copies its rows of the block of `b` into one panel of binary32
/// lanes, and each group of [`GROUP`] rows of the chunk sums the panel into
/// the sums of its rows, one chain per cell, so the order of each sum stays
/// the order of the definition whatever the steps.
unsafe fn panel<A: Element, B: Element>(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
    batch: &[usize; RANK],
) -> Status {
    let rank = y.rank;
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    let mut index = *batch;
    let mut at = [0_usize; RANK];
    index[rank - 2] = 0;
    index[rank - 1] = 0;
    broadcast(&index[..rank], a, &mut at);
    let a_first = a.offset(&at[..rank]);
    broadcast(&index[..rank], b, &mut at);
    let b_first = b.offset(&at[..rank]);
    let [down, step] = [a.strides[rank - 2], a.strides[rank - 1]];
    let strides = [b.strides[rank - 2], b.strides[rank - 1]];
    let width = VECTORS * VECTOR;
    let mut panel = [[[0.0_f32; VECTOR]; VECTORS]; STEP];
    let mut sums = [[[0.0_f32; VECTOR]; VECTORS]; CHUNK];
    for top in (0..m).step_by(CHUNK) {
        let chunk = CHUNK.min(m - top);
        for left in (0..n).step_by(width) {
            let lanes = width.min(n - left);
            sums[..chunk].fill([[0.0; VECTOR]; VECTORS]);
            for deep in (0..k).step_by(STEP) {
                let depth = STEP.min(k - deep);
                let first = b_first + left as isize * strides[1];
                // SAFETY: the caller holds every element of B.
                unsafe {
                    B::pack(
                        b.base(),
                        first,
                        strides,
                        [deep, depth, n - left],
                        &mut panel,
                    );
                }
                let first =
                    a_first + top as isize * down + deep as isize * step;
                for row in (0..chunk).step_by(GROUP) {
                    let group = match chunk - row {
                        1 => self::group::<A, 1>,
                        2 => self::group::<A, 2>,
                        3 => self::group::<A, 3>,
                        4 => self::group::<A, 4>,
                        5 => self::group::<A, 5>,
                        _ => self::group::<A, GROUP>,
                    };
                    // SAFETY: the caller holds every element of A.
                    unsafe {
                        group(
                            a.base(),
                            [first, down, step],
                            [row, depth],
                            &panel,
                            &mut sums,
                        );
                    }
                }
            }
            for (row, sum) in sums[..chunk].iter().enumerate() {
                for (lane, &held) in
                    sum.as_flattened()[..lanes].iter().enumerate()
                {
                    index[rank - 2] = top + row;
                    index[rank - 1] = left + lane;
                    let value = f64::from(held);
                    // SAFETY: forwarded from the caller.
                    if !unsafe {
                        cell::<{ Width::Single }>(
                            y,
                            bias,
                            alpha,
                            &index[..rank],
                            value,
                        )
                    } {
                        return Status::Unanswered;
                    }
                }
            }
        }
    }
    Status::Done
}

/// Sums the `depth` rows of the panel into the sums of the `G` rows of the
/// chunk from row `row`, the element of row `r` at depth `d` at offset
/// `first + r · down + d · step` of `a`: each row of the panel one product
/// of each of its vectors with the splat of the element of each row of the
/// group at its depth, added once into the vector of the row. The sums of
/// the group stay in a frame of their own, so each loop unrolls whole and
/// every vector of the group stays a value of the machine.
#[inline(never)]
unsafe fn group<A: Element, const G: usize>(
    a: *const u8,
    [first, down, step]: [isize; 3],
    [row, depth]: [usize; 2],
    panel: &[Block; STEP],
    sums: &mut [Block; CHUNK],
) {
    let xs: [isize; G] = array::from_fn(|g| first + (row + g) as isize * down);
    let mut held: [Block; G] = array::from_fn(|g| sums[row + g]);
    for (d, ys) in panel[..depth].iter().enumerate() {
        let d = d as isize * step;
        for (sum, &x) in held.iter_mut().zip(&xs) {
            // SAFETY: the caller holds the element of A.
            let x = [unsafe { A::read(a, x + d) }; VECTOR];
            for (acc, &y) in sum.iter_mut().zip(ys) {
                *acc = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                    *acc,
                    vector::Zip::<{ vector::Name::F32x16Mul }>::zip(y, x),
                );
            }
        }
    }
    sums[row..row + G].copy_from_slice(&held);
}

/// Copies the rows `deep..deep + depth` of the first columns of `b` from
/// offset `first`, `width` of them, into the panel, a column past them
/// reading the last one, each element read through `B`.
unsafe fn packed<B: Element>(
    base: *const u8,
    first: isize,
    [down, across]: [isize; 2],
    [deep, depth, width]: [usize; 3],
    panel: &mut [Block; STEP],
) {
    let columns: [isize; VECTORS * VECTOR] =
        array::from_fn(|j| first + j.min(width - 1) as isize * across);
    for (d, line) in panel[..depth].iter_mut().enumerate() {
        let row = (deep + d) as isize * down;
        for (lane, &column) in line.as_flattened_mut().iter_mut().zip(&columns)
        {
            // SAFETY: the caller holds every element of B.
            *lane = unsafe { B::read(base, column + row) };
        }
    }
}

/// Copies as [`packed`] does, for BF16 columns of `b` held along the depth on
/// four-byte bounds: one gather of the vector set reads the pair of rows
/// `2i` and `2i + 1` of sixteen columns, the low half of each word the even
/// row and the high half the odd row.
unsafe fn pairs(
    base: *const u8,
    first: isize,
    across: isize,
    [deep, depth, width]: [usize; 3],
    panel: &mut [Block; STEP],
) {
    let word = |j: usize| {
        let at = first + j.min(width - 1) as isize * across + deep as isize;
        u32::try_from(at / 2).unwrap_or(u32::MAX)
    };
    let mut indices: [U32x16; VECTORS] =
        array::from_fn(|v| array::from_fn(|j| word(v * VECTOR + j)));
    let last = indices.as_flattened().iter().max().copied().unwrap_or(0);
    let reach = last as usize + depth / 2 + 1;
    // SAFETY: the caller holds every element of B, which every word of the
    // reach holds.
    let words = unsafe { slice::from_raw_parts(base.cast::<u32>(), reach) };
    let [shift, mask, next] = [1 << 16, -1 << 16, 1].map(|lane| [lane; VECTOR]);
    for [even, odd] in panel[..depth].as_chunks_mut::<2>().0 {
        for ((low, high), at) in even.iter_mut().zip(odd).zip(&mut indices) {
            // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
            // lanes of any other 32-bit type.
            unsafe {
                let held = transmute::<U32x16, I32x16>(vector::Lookup::<
                    { vector::Name::U32x16Gather },
                >::lookup(
                    words, &*at
                ));
                let shifted = vector::Zip::<{ vector::Name::I32x16Mul }>::zip(
                    held, shift,
                );
                *low = transmute::<I32x16, F32x16>(shifted);
                let held = transmute::<I32x16, F32x16>(held);
                *high = vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(held, [0.0; VECTOR], mask);
                let at32 = transmute::<U32x16, I32x16>(*at);
                *at = transmute::<I32x16, U32x16>(vector::Zip::<
                    { vector::Name::I32x16Add },
                >::zip(
                    at32, next
                ));
            }
        }
    }
}

/// One byte-aligned float encoding the panel road reads.
trait Element: Sized {
    /// Whether the elements are BFloat16, which the roads narrow into:
    /// known to the loops, so they test no encoding a run.
    #[cfg(feature = "alloc")]
    const BRAIN: bool = false;

    /// Reads the element at `offset` as binary32.
    unsafe fn read(base: *const u8, offset: isize) -> f32;

    /// Writes `value` into the element at `offset`, narrowed as [`encode`]
    /// narrows a binary32 value.
    unsafe fn write(base: *mut u8, offset: isize, value: f32);

    /// Reads the [`VECTOR`] elements from `offset` on, one after the other,
    /// each as [`Element::read`] reads it.
    #[inline(always)]
    unsafe fn lanes(base: *const u8, offset: isize) -> F32x16 {
        // SAFETY: the caller holds the elements.
        array::from_fn(|j| unsafe { Self::read(base, offset + j as isize) })
    }

    /// Reads the `count` elements from `offset` on, at most [`VECTOR`], one
    /// after the other into the first lanes, each as [`Element::read`] reads
    /// it, every lane past them zero.
    #[inline(always)]
    unsafe fn part(base: *const u8, offset: isize, count: usize) -> F32x16 {
        // SAFETY: forwarded from the caller.
        unsafe { taken_apart::<Self>(base, offset, 1, count) }
    }

    /// Writes the `values`, at most [`VECTOR`] of them, into the elements
    /// from `offset` on, one after the other, each as [`Element::write`]
    /// writes it.
    #[inline(always)]
    unsafe fn run(base: *mut u8, offset: isize, values: &[f32]) {
        for (at, &value) in (offset..).zip(values) {
            // SAFETY: the caller holds the elements for writing.
            unsafe { Self::write(base, at, value) };
        }
    }

    /// Writes the first `count` lanes of `lanes`, at most [`VECTOR`], as
    /// [`Element::run`] writes them, the lanes passed as one vector.
    #[inline(always)]
    unsafe fn store(base: *mut u8, offset: isize, lanes: F32x16, count: usize) {
        // SAFETY: forwarded from the caller.
        unsafe { Self::run(base, offset, &lanes[..count]) }
    }

    /// Copies the rows `deep..deep + depth` of the first `width` columns of
    /// `b` from offset `first` into the panel.
    #[inline(always)]
    unsafe fn pack(
        base: *const u8,
        first: isize,
        strides: [isize; 2],
        extents: [usize; 3],
        panel: &mut [Block; STEP],
    ) {
        // SAFETY: forwarded from the caller.
        unsafe { packed::<Self>(base, first, strides, extents, panel) }
    }
}

/// Binary32 elements.
struct Single;
/// Bfloat16 elements.
struct Brain;
/// Binary16 elements.
struct Half;

impl Element for Single {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        f32::from_le_bytes(unsafe { bytes::<4>(base, offset * 4) })
    }

    #[inline(always)]
    unsafe fn write(base: *mut u8, offset: isize, value: f32) {
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 4, value.to_le_bytes()) }
    }

    /// Reads the run in one [`vector::Name::F32x16LoadPartial`] of its slice.
    #[inline(always)]
    unsafe fn lanes(base: *const u8, offset: isize) -> F32x16 {
        // SAFETY: forwarded from the caller.
        unsafe { Self::part(base, offset, VECTOR) }
    }

    /// Reads the run in one [`vector::Name::F32x16LoadPartial`] of its slice.
    #[inline(always)]
    unsafe fn part(base: *const u8, offset: isize, count: usize) -> F32x16 {
        // SAFETY: the caller holds the `count` elements, four bytes each.
        let from = unsafe {
            slice::from_raw_parts(base.offset(offset * 4).cast::<f32>(), count)
        };
        vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(from)
    }

    /// Writes the run in one [`vector::Name::F32x16StorePartial`] into its
    /// slice.
    #[inline(always)]
    unsafe fn run(base: *mut u8, offset: isize, values: &[f32]) {
        // SAFETY: forwarded from the caller.
        unsafe { Self::store(base, offset, padded(values), values.len()) }
    }

    /// Writes the run in one [`vector::Name::F32x16StorePartial`] into its
    /// slice.
    #[inline(always)]
    unsafe fn store(base: *mut u8, offset: isize, lanes: F32x16, count: usize) {
        // SAFETY: the caller holds the elements for writing, four bytes each.
        let to = unsafe {
            slice::from_raw_parts_mut(
                base.offset(offset * 4).cast::<f32>(),
                count,
            )
        };
        vector::Store::<{ vector::Name::F32x16StorePartial }>::store(to, lanes);
    }
}

impl Element for Brain {
    #[cfg(feature = "alloc")]
    const BRAIN: bool = true;

    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        f32::from_bits(
            u32::from(u16::from_le_bytes(unsafe {
                bytes::<2>(base, offset * 2)
            })) << 16,
        )
    }

    #[inline(always)]
    unsafe fn write(base: *mut u8, offset: isize, value: f32) {
        let bits = <lane::Bf16 as lane::Encoding>::narrow(value).to_le_bytes();
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 2, bits) }
    }

    /// Reads the run in one [`vector::Name::F32x16LoadBf16`] of its slice.
    #[inline(always)]
    unsafe fn lanes(base: *const u8, offset: isize) -> F32x16 {
        // SAFETY: forwarded from the caller.
        unsafe { Self::part(base, offset, VECTOR) }
    }

    /// Reads the run in one [`vector::Name::F32x16LoadBf16`] of its slice.
    #[inline(always)]
    unsafe fn part(base: *const u8, offset: isize, count: usize) -> F32x16 {
        // SAFETY: the caller holds the `count` elements, two bytes each.
        let from = unsafe {
            slice::from_raw_parts(base.offset(offset * 2).cast::<u16>(), count)
        };
        vector::Load::<{ vector::Name::F32x16LoadBf16 }>::load(from)
    }

    /// Narrows the run in one [`vector::Name::F32x16StoreBf16`] into its
    /// slice.
    #[inline(always)]
    unsafe fn run(base: *mut u8, offset: isize, values: &[f32]) {
        // SAFETY: forwarded from the caller.
        unsafe { Self::store(base, offset, padded(values), values.len()) }
    }

    /// Narrows the run in one [`vector::Name::F32x16StoreBf16`] into its
    /// slice.
    #[inline(always)]
    unsafe fn store(base: *mut u8, offset: isize, lanes: F32x16, count: usize) {
        // SAFETY: the caller holds the elements for writing, two bytes each.
        let to = unsafe {
            slice::from_raw_parts_mut(
                base.offset(offset * 2).cast::<u16>(),
                count,
            )
        };
        vector::Store::<{ vector::Name::F32x16StoreBf16 }>::store(to, lanes);
    }

    /// Copies through [`pairs`] where the columns run along the depth on
    /// four-byte bounds, else through [`packed`].
    #[inline(always)]
    unsafe fn pack(
        base: *const u8,
        first: isize,
        [down, across]: [isize; 2],
        [deep, depth, width]: [usize; 3],
        panel: &mut [Block; STEP],
    ) {
        let extents = [deep, depth, width];
        let bound = (base as usize).is_multiple_of(4)
            && first.rem_euclid(2) == 0
            && across.rem_euclid(2) == 0
            && depth.is_multiple_of(2)
            && first >= 0
            && across >= 0;
        // SAFETY: forwarded from the caller.
        unsafe {
            match down == 1 && bound {
                true => self::pairs(base, first, across, extents, panel),
                false => {
                    packed::<Self>(base, first, [down, across], extents, panel)
                }
            }
        }
    }
}

impl Element for Half {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        <lane::F16 as lane::Encoding>::widen(u16::from_le_bytes(unsafe {
            bytes::<2>(base, offset * 2)
        }))
    }

    #[inline(always)]
    unsafe fn write(base: *mut u8, offset: isize, value: f32) {
        let bits = <lane::F16 as lane::Encoding>::narrow(value).to_le_bytes();
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 2, bits) }
    }
}

// ---------------------------------------------------------------------------

/// Reads `N` bytes at a byte offset from a base.
#[inline(always)]
unsafe fn bytes<const N: usize>(base: *const u8, offset: isize) -> [u8; N] {
    // SAFETY: the caller holds the operand's run in readable memory.
    unsafe {
        ::core::ptr::read_unaligned(base.offset(offset).cast::<[u8; N]>())
    }
}

/// Writes `N` bytes at a byte offset from a base.
#[inline(always)]
unsafe fn put<const N: usize>(base: *mut u8, offset: isize, value: [u8; N]) {
    // SAFETY: the caller holds the operand's run in writable memory.
    unsafe {
        ::core::ptr::write_unaligned(
            base.offset(offset).cast::<[u8; N]>(),
            value,
        )
    }
}

/// Decodes the element at `offset` of one encoding, before any block scale.
#[inline(always)]
unsafe fn decode(code: Code, base: *const u8, offset: isize) -> f64 {
    // SAFETY: the caller holds the element in readable memory.
    unsafe {
        match code {
            Code::F32 => {
                f64::from(f32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            Code::F64 => f64::from_le_bytes(bytes::<8>(base, offset * 8)),
            Code::Bf16 => f64::from(f32::from_bits(
                u32::from(u16::from_le_bytes(bytes::<2>(base, offset * 2)))
                    << 16,
            )),
            Code::F16 => f64::from(<lane::F16 as lane::Encoding>::widen(
                u16::from_le_bytes(bytes::<2>(base, offset * 2)),
            )),
            Code::F8e4m3 => f64::from(<lane::F8e4m3 as lane::Encoding>::widen(
                bytes::<1>(base, offset)[0],
            )),
            Code::F8e5m2 => f64::from(<lane::F16 as lane::Encoding>::widen(
                u16::from(bytes::<1>(base, offset)[0]) << 8,
            )),
            Code::I8 => f64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            Code::U8 => f64::from(bytes::<1>(base, offset)[0]),
            Code::I16 => {
                f64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            Code::I32 => {
                f64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            Code::I64 => {
                i64::from_le_bytes(bytes::<8>(base, offset * 8)) as f64
            }
            Code::Bool8 => {
                f64::from(u8::from(bytes::<1>(base, offset)[0] != 0))
            }
            Code::E2m1 => f64::from(E2M1[usize::from(nibble(base, offset))]),
            Code::E8m0 => <lane::E8m0 as lane::Encoding>::widen(
                bytes::<1>(base, offset)[0],
            ),
            Code::I4 => f64::from(((nibble(base, offset) << 4) as i8) >> 4),
            Code::U4 => f64::from(nibble(base, offset)),
            Code::Q4_0 => {
                let block = offset.div_euclid(32) * 18;
                let within = offset.rem_euclid(32);
                let scale = <lane::F16 as lane::Encoding>::widen(
                    u16::from_le_bytes(bytes::<2>(base, block)),
                );
                let packed = bytes::<1>(base, block + 2 + within % 16)[0];
                let code = if within < 16 {
                    packed & 0x0f
                } else {
                    packed >> 4
                };
                f64::from(f32::from(i16::from(code) - 8) * scale)
            }
            Code::Q8_0 => {
                let block = offset.div_euclid(32) * 34;
                let within = offset.rem_euclid(32);
                let scale = <lane::F16 as lane::Encoding>::widen(
                    u16::from_le_bytes(bytes::<2>(base, block)),
                );
                let value =
                    i8::from_le_bytes(bytes::<1>(base, block + 2 + within));
                f64::from(f32::from(value) * scale)
            }
        }
    }
}

/// The four-bit code at `offset`, the low nibble carrying the even element.
#[inline(always)]
unsafe fn nibble(base: *const u8, offset: isize) -> u8 {
    // SAFETY: the caller holds the element's byte in readable memory.
    let packed = unsafe { bytes::<1>(base, offset.div_euclid(2))[0] };
    if offset.rem_euclid(2) == 0 {
        packed & 0x0f
    } else {
        packed >> 4
    }
}

/// Decodes one integer element exactly.
#[inline(always)]
unsafe fn decode_integer(code: Code, base: *const u8, offset: isize) -> i64 {
    // SAFETY: the caller holds the element in readable memory.
    unsafe {
        match code {
            Code::I8 => i64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            Code::U8 | Code::Bool8 => i64::from(bytes::<1>(base, offset)[0]),
            Code::I16 => {
                i64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            Code::I32 => {
                i64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            Code::I64 => i64::from_le_bytes(bytes::<8>(base, offset * 8)),
            Code::I4 => i64::from(((nibble(base, offset) << 4) as i8) >> 4),
            Code::U4 => i64::from(nibble(base, offset)),
            code => decode(code, base, offset) as i64,
        }
    }
}

/// Encodes one value into the element at `offset`, rounding as the operand
/// states. Answers `false` for an encoding written by blocks alone.
#[inline(always)]
unsafe fn encode(view: &Operand, offset: isize, value: f64) -> bool {
    let base = view.base();
    // SAFETY: the caller holds the element in writable memory.
    unsafe {
        match view.encoding {
            Code::F32 => put(base, offset * 4, (value as f32).to_le_bytes()),
            Code::F64 => put(base, offset * 8, value.to_le_bytes()),
            Code::Bf16 => put(
                base,
                offset * 2,
                <lane::Bf16 as lane::Encoding>::narrow(value as f32)
                    .to_le_bytes(),
            ),
            Code::F16 => put(
                base,
                offset * 2,
                <lane::F16 as lane::Encoding>::narrow(value as f32)
                    .to_le_bytes(),
            ),
            Code::F8e4m3 => put(
                base,
                offset,
                [<lane::F8e4m3 as lane::Encoding>::narrow(value as f32)],
            ),
            Code::F8e5m2 => put(
                base,
                offset,
                [<lane::F8e5m2 as lane::Encoding>::narrow(value as f32)],
            ),
            Code::Bool8 => put(base, offset, [u8::from(value != 0.0)]),
            Code::I8
            | Code::U8
            | Code::I16
            | Code::I32
            | Code::I64
            | Code::I4
            | Code::U4 => {
                let whole = core::f64::math::round_ties_even(value);
                encode_integer(view, offset, whole as i64);
            }
            Code::E2m1 => put_nibble(
                base,
                offset,
                <lane::E2m1 as lane::Encoding>::narrow(value as f32),
            ),
            Code::E8m0 => put(
                base,
                offset,
                [<lane::E8m0 as lane::Encoding>::narrow(value)],
            ),
            _ => return false,
        }
    }
    true
}

/// Encodes one integer into the element at `offset`, wrapping to the width.
#[inline(always)]
unsafe fn encode_integer(view: &Operand, offset: isize, value: i64) {
    let base = view.base();
    // SAFETY: the caller holds the element in writable memory.
    unsafe {
        match view.encoding {
            Code::I8 | Code::U8 => put(base, offset, [value as u8]),
            Code::Bool8 => put(base, offset, [u8::from(value != 0)]),
            Code::I16 => put(base, offset * 2, (value as i16).to_le_bytes()),
            Code::I32 => put(base, offset * 4, (value as i32).to_le_bytes()),
            Code::I64 => put(base, offset * 8, value.to_le_bytes()),
            Code::I4 | Code::U4 => {
                put_nibble(base, offset, (value as u8) & 0x0f)
            }
            _ => {
                encode(view, offset, value as f64);
            }
        }
    }
}

/// Writes one four-bit code, keeping the other nibble of its byte.
#[inline(always)]
unsafe fn put_nibble(base: *mut u8, offset: isize, value: u8) {
    let at = offset.div_euclid(2);
    // SAFETY: the caller holds the element's byte in writable memory.
    unsafe {
        let held = bytes::<1>(base, at)[0];
        let next = if offset.rem_euclid(2) == 0 {
            (held & 0xf0) | (value & 0x0f)
        } else {
            (held & 0x0f) | (value << 4)
        };
        put(base, at, [next]);
    }
}

/// Reads one element at a full index.
#[inline(always)]
unsafe fn load(view: &Operand, index: &[usize]) -> f64 {
    // SAFETY: forwarded from the caller.
    unsafe { decode(view.encoding, view.base(), view.offset(index)) }
}

/// Rounds one value to the precision a row computes in.
#[inline(always)]
fn rounded<const WIDTH: Width>(value: f64) -> f64 {
    match WIDTH {
        Width::Double => value,
        Width::Single => f64::from(value as f32),
    }
}

/// Steps a row-major index over `extents`, answering `false` past the end.
#[inline(always)]
fn advance(index: &mut [usize], extents: &[usize]) -> bool {
    for axis in (0..index.len()).rev() {
        index[axis] += 1;
        if index[axis] < extents[axis] {
            return true;
        }
        index[axis] = 0;
    }
    false
}

/// The index of a broadcasting operand: its own extent of one pins the axis.
#[inline(always)]
fn broadcast(index: &[usize], view: &Operand, out: &mut [usize; RANK]) {
    for axis in 0..view.rank {
        let source = index
            .get(axis + index.len().saturating_sub(view.rank))
            .copied()
            .unwrap_or(0);
        out[axis] = if view.extents[axis] == 1 { 0 } else { source };
    }
}

/// `Gemm` over integer factors into an integer output (`torch._int_mm`, the
/// INT8 matrix product of a tensor unit): every sum exact in 64 bits in
/// ascending depth, the bias added exactly, wrapped to the output's width.
unsafe fn gemm_exact(
    a: &Operand,
    b: &Operand,
    y: &Operand,
    bias: Option<&Operand>,
    k: usize,
) -> Status {
    let rank = y.rank;
    every(y, |position| {
        let mut index = [0_usize; RANK];
        let mut at = [0_usize; RANK];
        index[..rank].copy_from_slice(position);
        let column = position[rank - 1];
        let mut sum = 0_i64;
        for depth in 0..k {
            index[rank - 1] = depth;
            broadcast(&index[..rank], a, &mut at);
            // SAFETY: the caller holds every element of A.
            let left = unsafe {
                decode_integer(a.encoding, a.base(), a.offset(&at[..rank]))
            };
            index[rank - 2] = depth;
            index[rank - 1] = column;
            broadcast(&index[..rank], b, &mut at);
            // SAFETY: the caller holds every element of B.
            let right = unsafe {
                decode_integer(b.encoding, b.base(), b.offset(&at[..rank]))
            };
            index[rank - 2] = position[rank - 2];
            sum = sum.wrapping_add(left.wrapping_mul(right));
        }
        if let Some(bias) = bias {
            broadcast(position, bias, &mut at);
            // SAFETY: the caller holds every element of the bias.
            sum = sum.wrapping_add(unsafe {
                decode_integer(
                    bias.encoding,
                    bias.base(),
                    bias.offset(&at[..rank]),
                )
            });
        }
        // SAFETY: the caller holds every element of Y for writing.
        unsafe { encode_integer(y, y.offset(position), sum) };
        Status::Done
    })
}

/// Walks every element of `y`, handing the index to `each`.
fn every(y: &Operand, mut each: impl FnMut(&[usize]) -> Status) -> Status {
    if y.count() == 0 {
        return Status::Done;
    }
    let mut index = [0_usize; RANK];
    loop {
        let answer = each(&index[..y.rank]);
        if answer != Status::Done {
            return answer;
        }
        if !advance(&mut index[..y.rank], &y.extents[..y.rank]) {
            return Status::Done;
        }
    }
}

/// The body of [`__fill`]: `start + i · step` at element `i` of `y` in
/// row-major order.
fn fill_entry(y: Operand, start: f64, step: f64) -> Status {
    if y.count() == 0 {
        return Status::Done;
    }
    let mut index = [0_usize; RANK];
    let mut position = 0_u64;
    loop {
        let value = start + position as f64 * step;
        position += 1;
        let out = y.offset(&index[..y.rank]);
        // SAFETY: the caller holds Y for writing.
        let written = unsafe {
            if y.integral() {
                encode_integer(&y, out, value as i64);
                true
            } else {
                encode(&y, out, value)
            }
        };
        if !written {
            return Status::Unanswered;
        }
        if !advance(&mut index[..y.rank], &y.extents[..y.rank]) {
            return Status::Done;
        }
    }
}

/// The body of [`__select`]: each element of `y` the element of `a` where
/// `condition` reads nonzero, of `b` elsewhere, each broadcast to `y`.
fn select_entry(
    y: Operand,
    condition: Operand,
    a: Operand,
    b: Operand,
) -> Status {
    let c = condition.lifted(y.rank);
    let a = a.lifted(y.rank);
    let b = b.lifted(y.rank);
    if !__fits(c, y) || !__fits(a, y) || !__fits(b, y) {
        return Status::Shape;
    }
    if y.count() == 0 {
        return Status::Done;
    }
    let integral = a.integral() && b.integral() && y.integral();
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    loop {
        broadcast(&index[..y.rank], &c, &mut at);
        // SAFETY: the caller holds every operand.
        let held =
            unsafe { decode(c.encoding, c.base(), c.offset(&at[..c.rank])) };
        let chosen = if held != 0.0 { a } else { b };
        broadcast(&index[..y.rank], &chosen, &mut at);
        let out = y.offset(&index[..y.rank]);
        // SAFETY: the caller holds every operand.
        let written = unsafe {
            if integral {
                encode_integer(
                    &y,
                    out,
                    decode_integer(
                        chosen.encoding,
                        chosen.base(),
                        chosen.offset(&at[..chosen.rank]),
                    ),
                );
                true
            } else {
                encode(&y, out, load(&chosen, &at[..chosen.rank]))
            }
        };
        if !written {
            return Status::Unanswered;
        }
        if !advance(&mut index[..y.rank], &y.extents[..y.rank]) {
            return Status::Done;
        }
    }
}

/// The element of `table` that `position` of a take over `axis` reaches:
/// the table's axes before `axis`, then the index operand's axes, then the
/// table's axes after `axis`; a negative index counts from the end.
///
/// # Safety
///
/// The caller holds every element of `index`.
unsafe fn reach(
    table: &Operand,
    index: &Operand,
    position: &[usize],
    axis: usize,
) -> Option<[usize; RANK]> {
    let mut target = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    at[..index.rank].copy_from_slice(&position[axis..axis + index.rank]);
    target[..axis].copy_from_slice(&position[..axis]);
    target[axis + 1..table.rank].copy_from_slice(
        &position[axis + index.rank..axis + index.rank + table.rank - axis - 1],
    );
    // SAFETY: the caller holds the index operand.
    let held = unsafe {
        decode_integer(
            index.encoding,
            index.base(),
            index.offset(&at[..index.rank]),
        )
    };
    let extent = table.extents[axis] as i64;
    let held = if held < 0 { held + extent } else { held };
    if held < 0 || held >= extent {
        return None;
    }
    target[axis] = held as usize;
    Some(target)
}

/// The body of [`__cat`], `cat(parts, axis)`: each part copied into its
/// slice of `y` through [`Copies`].
#[cfg(not(bootstrap))]
fn cat_entry(y: Operand, parts: &[Operand], axis: usize) -> Status {
    if let Some(status) = cat_rows(&y, parts, axis) {
        return status;
    }
    let mut start = 0;
    for part in parts {
        let extent = part.extents[axis];
        if extent == 0 || part.count() == 0 {
            continue;
        }
        let slice = y.slice(axis, start, start + extent, 1);
        match Copies::<{ Rounding::Kept }>::copy(slice, *part) {
            Status::Done => start += extent,
            status => return status,
        }
    }
    Status::Done
}

/// The rows of one part of a join and of its slice of `y`: the bytes of a
/// row, the count of rows and the byte stride of a row in each.
#[cfg(not(bootstrap))]
type Rows = (usize, usize, [isize; 2]);

/// The row road of [`__cat`] where `y` and every part hold one encoding of
/// whole bytes, the extents of `y` off `axis`, a last axis of stride one,
/// and every other axis of each part and of its slice of `y` one regular
/// run of rows ([`regular_rows`]), else through [`Copies`]: each row of each
/// part one move of its bytes into its slice of `y` ([`run_moved`]), the bytes
/// [`Copies`] moves; `None` for every other form.
#[cfg(not(bootstrap))]
fn cat_rows(y: &Operand, parts: &[Operand], axis: usize) -> Option<Status> {
    let plain = !matches!(
        y.encoding,
        Code::E2m1 | Code::I4 | Code::U4 | Code::Q4_0 | Code::Q8_0
    );
    if !plain || axis >= y.rank {
        return None;
    }
    let (size, _) = element(y.encoding);
    let mut start = 0;
    for part in parts {
        let extent = part.extents[axis];
        let fits = part.encoding == y.encoding
            && part.rank == y.rank
            && (0..y.rank)
                .all(|at| at == axis || part.extents[at] == y.extents[at]);
        if !fits || start + extent > y.extents[axis] {
            return None;
        }
        start += extent;
    }
    let mut start = 0;
    for part in parts {
        let extent = part.extents[axis];
        if extent > 0 && part.count() > 0 {
            let slice = y.slice(axis, start, start + extent, 1);
            let Some((bytes, rows, [into, from])) =
                regular_rows(&slice, part, size)
            else {
                match Copies::<{ Rounding::Kept }>::copy(slice, *part) {
                    Status::Done => {
                        start += extent;
                        continue;
                    }
                    status => return Some(status),
                }
            };
            for row in 0..rows as isize {
                // SAFETY: the caller holds every row of the part and of its
                // slice of Y, apart from each other.
                unsafe {
                    run_moved(
                        part.base().offset(row * from),
                        slice.base().offset(row * into),
                        bytes,
                    );
                }
            }
        }
        start += extent;
    }
    Some(Status::Done)
}

/// The rows of `x` and of the slice `y` of its extents where the last axis
/// of both runs at stride one and every axis before it holds its rows one
/// regular step apart in both: the axes from the last back that run on in
/// both make the bytes of a row, the axes before them one run of rows.
#[cfg(not(bootstrap))]
fn regular_rows(y: &Operand, x: &Operand, size: usize) -> Option<Rows> {
    let rank = y.rank;
    let last = rank.checked_sub(1)?;
    if y.strides[last] != 1 || x.strides[last] != 1 {
        return None;
    }
    let follows = |view: &Operand, at: usize| {
        view.strides[at] == view.extents[at + 1] as isize * view.strides[at + 1]
    };
    let mut inner = last;
    while inner > 0 && follows(y, inner - 1) && follows(x, inner - 1) {
        inner -= 1;
    }
    let width: usize = x.extents[inner..rank].iter().product();
    let mut rows = 1;
    let mut steps = [0_isize; 2];
    for at in (0..inner).rev() {
        let extent = x.extents[at];
        if extent == 1 {
            continue;
        }
        let stride = [y.strides[at], x.strides[at]];
        if rows > 1 && stride != steps.map(|step| step * rows as isize) {
            return None;
        }
        if rows == 1 {
            steps = stride;
        }
        rows *= extent;
    }
    let size = size as isize;
    Some((width * size as usize, rows, steps.map(|step| step * size)))
}

/// Moves `bytes` bytes from `from` to `to` in runs of 64 bytes, then of 8,
/// then one by one.
#[cfg(not(bootstrap))]
#[inline(always)]
unsafe fn run_moved(from: *const u8, to: *mut u8, bytes: usize) {
    let mut done = 0;
    // SAFETY: the caller holds both runs, apart from each other.
    unsafe {
        while done + 64 <= bytes {
            let run = from.add(done).cast::<[u8; 64]>().read_unaligned();
            to.add(done).cast::<[u8; 64]>().write_unaligned(run);
            done += 64;
        }
        while done + 8 <= bytes {
            let run = from.add(done).cast::<[u8; 8]>().read_unaligned();
            to.add(done).cast::<[u8; 8]>().write_unaligned(run);
            done += 8;
        }
        while done < bytes {
            to.add(done).write(from.add(done).read());
            done += 1;
        }
    }
}

/// The body of [`__take`]: each element of `y` the element of `table` its
/// index reaches along `axis`.
fn take_entry(
    y: Operand,
    table: Operand,
    axis: usize,
    index: Operand,
) -> Status {
    if axis >= table.rank || y.rank != table.rank + index.rank - 1 {
        return Status::Shape;
    }
    if y.count() == 0 {
        return Status::Done;
    }
    let integral = table.integral() && y.integral();
    let plain = table.encoding == y.encoding
        && !matches!(
            table.encoding,
            Code::E2m1 | Code::I4 | Code::U4 | Code::Q4_0 | Code::Q8_0
        );
    let mut position = [0_usize; RANK];
    loop {
        let out = y.offset(&position[..y.rank]);
        // SAFETY: the caller holds the table, the index operand and Y.
        let Some(target) =
            (unsafe { reach(&table, &index, &position[..y.rank], axis) })
        else {
            return Status::Index;
        };
        let from = table.offset(&target[..table.rank]);
        // SAFETY: the caller holds the table and Y.
        let written = unsafe {
            if plain {
                let (size, _) = element(table.encoding);
                ptr::copy_nonoverlapping(
                    table.base().offset(from * size as isize),
                    y.base().offset(out * size as isize),
                    size,
                );
                true
            } else if integral {
                let value = decode_integer(table.encoding, table.base(), from);
                encode_integer(&y, out, value);
                true
            } else {
                encode(&y, out, load(&table, &target[..table.rank]))
            }
        };
        if !written {
            return Status::Unanswered;
        }
        if !advance(&mut position[..y.rank], &y.extents[..y.rank]) {
            return Status::Done;
        }
    }
}

/// Answers the status of a step from the enclosing function unless the step
/// completed.
#[cfg(feature = "alloc")]
macro_rules! step {
    ($step:expr) => {
        match $step {
            Status::Done => {}
            status => return status,
        }
    };
}

/// The body of [`__attention_mask`], `transformers`' `sdpa_mask` composed
/// of the functions of this set: the ramp of the key places, `kv <= q`,
/// with a window also `kv > q - window`, then `where(allowed, 0, MASKED)`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attention_mask_entry(
    mask: Operand,
    positions: Operand,
    window: Option<usize>,
) -> Status {
    if let Some(status) = mask_rows(&mask, &positions, window) {
        return status;
    }
    let (rows, end) = (positions.extents[0], mask.extents[3]);
    let mut places = Tensor::empty(Code::I64, &[end]);
    step!(Fills::fill(places.out(), 0.0, 1.0));
    let query = positions.unsqueeze(1);
    let key = places.view().unsqueeze(0);
    let mut allowed = Tensor::empty(Code::Bool8, &[rows, end]);
    step!(Zips::<{ Binary::Le }, { Width::Single }>::zip(
        allowed.out(),
        key,
        Some(query),
        0.0,
        1.0,
    ));
    if let Some(window) = window {
        let Ok(window) = u32::try_from(window) else {
            return Status::Malformed;
        };
        let mut floor = Tensor::empty(Code::I64, &[rows, 1]);
        step!(Zips::<{ Binary::Sub }, { Width::Single }>::zip(
            floor.out(),
            query,
            None,
            f64::from(window),
            1.0,
        ));
        let mut recent = Tensor::empty(Code::Bool8, &[rows, end]);
        step!(Zips::<{ Binary::Gt }, { Width::Single }>::zip(
            recent.out(),
            key,
            Some(floor.view()),
            0.0,
            1.0,
        ));
        let mut both = Tensor::empty(Code::Bool8, &[rows, end]);
        step!(Zips::<{ Binary::And }, { Width::Single }>::zip(
            both.out(),
            allowed.view(),
            Some(recent.view()),
            0.0,
            1.0,
        ));
        allowed = both;
    }
    let kept = Held { value: [0.0] };
    let masked = Held { value: [MASKED] };
    Selects::select(
        mask,
        allowed.view().view(&[1, 1, rows, end]),
        kept.view(&mask),
        masked.view(&mask),
    )
}

/// The row road of [`__attention_mask`] where `mask` holds BF16 or binary32
/// rows `[1, 1, queries, keys]` of stride one along the keys and
/// `positions` one integer a query: each row the run of the keys its query
/// reaches (past its window floor where a window stands, up to the query)
/// zero and every other key [`MASKED`], each element the bits the
/// composition selects, written run by run; `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn mask_rows(
    mask: &Operand,
    positions: &Operand,
    window: Option<usize>,
) -> Option<Status> {
    let served = mask.rank == 4
        && mask.extents[0] == 1
        && mask.extents[1] == 1
        && mask.strides[3] == 1
        && positions.rank == 1
        && positions.extents[0] == mask.extents[2]
        && positions.integral();
    let floor = match window {
        Some(window) => Some(i64::from(u32::try_from(window).ok()?)),
        None => None,
    };
    let (masked, kept): ([u8; 4], [u8; 4]) = match (served, mask.encoding) {
        (true, Code::Bf16) => {
            let bits = <lane::Bf16 as lane::Encoding>::narrow(MASKED as f32);
            let [low, high] = bits.to_le_bytes();
            ([low, high, 0, 0], [0; 4])
        }
        (true, Code::F32) => ((MASKED as f32).to_le_bytes(), [0; 4]),
        _ => return None,
    };
    let (size, _) = element(mask.encoding);
    let keys = mask.extents[3];
    let end = i64::try_from(keys).ok()?;
    for row in 0..mask.extents[2] {
        // SAFETY: the caller holds every element of the positions.
        let query = unsafe {
            decode_integer(
                positions.encoding,
                positions.base(),
                positions.offset(&[row]),
            )
        };
        let high = query.saturating_add(1).clamp(0, end);
        let low = floor
            .map_or(0, |floor| query.saturating_sub(floor) + 1)
            .clamp(0, high);
        let at = mask.offset(&[0, 0, row, 0]) * size as isize;
        let runs = [(0, low, masked), (low, high, kept), (high, end, masked)];
        for (start, stop, pattern) in runs {
            let to = |key: i64| {
                mask.base()
                    .wrapping_offset(at + key as isize * size as isize)
            };
            for key in start..stop {
                // SAFETY: the caller holds the row of the mask for writing.
                unsafe {
                    match size {
                        2 => to(key)
                            .cast::<[u8; 2]>()
                            .write_unaligned([pattern[0], pattern[1]]),
                        _ => to(key).cast::<[u8; 4]>().write_unaligned(pattern),
                    }
                }
            }
        }
    }
    Some(Status::Done)
}

/// The body of [`__rms_normalized`], `transformers`' RMS norm before its
/// gain composed of the functions of this set: `x.to(float32)`, its
/// `pow(2)`, the `mean` of the last axis, `+ ε`, `rsqrt`, the product.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rms_normalized_entry(y: Operand, x: Operand, epsilon: f64) -> Status {
    if let Some(road) = rms_road::<{ Gain::Bare }>(&y, &x, None) {
        // SAFETY: every operand names memory its caller holds for its role.
        return unsafe { road(&y, &x, None, epsilon) };
    }
    let shape = x.sizes();
    let last = shape.len() - 1;
    let mut held = [1_usize; RANK];
    held[..shape.len()].copy_from_slice(shape);
    held[last] = 1;
    let kept = &held[..shape.len()];
    let mut hidden = Tensor::empty(Code::F32, shape);
    step!(Copies::<{ Rounding::Kept }>::copy(hidden.out(), x));
    let mut squared = Tensor::empty(Code::F32, shape);
    step!(Maps::<{ Unary::PowScalar }, { Width::Single }>::map(
        squared.out(),
        hidden.view(),
        2.0,
        0.0,
    ));
    let mut variance = Tensor::empty(Code::F32, kept);
    let mask = squared.view().axes_mask(&[last]);
    step!(Folds::<{ Fold::Mean }, { Width::Single }>::fold(
        variance.out().reduced(squared.view(), mask),
        squared.view(),
        mask,
    ));
    let mut shifted = Tensor::empty(Code::F32, kept);
    step!(Zips::<{ Binary::Add }, { Width::Single }>::zip(
        shifted.out(),
        variance.view(),
        None,
        epsilon,
        1.0,
    ));
    let mut inverse = Tensor::empty(Code::F32, kept);
    step!(Maps::<{ Unary::Rsqrt }, { Width::Single }>::map(
        inverse.out(),
        shifted.view(),
        0.0,
        0.0,
    ));
    Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        y,
        hidden.view(),
        Some(inverse.view()),
        0.0,
        1.0,
    )
}

/// The body of [`__rms_norm`]: `weight * y.to(dtype)` over the
/// [`__rms_normalized`] `y` of `x`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rms_norm_entry(
    y: Operand,
    x: Operand,
    weight: Operand,
    epsilon: f64,
) -> Status {
    if let Some(road) = rms_road::<{ Gain::Narrowed }>(&y, &x, Some(&weight)) {
        // SAFETY: every operand names memory its caller holds for its role.
        return unsafe { road(&y, &x, Some(&weight), epsilon) };
    }
    let mut scaled = Tensor::empty(Code::F32, x.sizes());
    step!(__rms_normalized(scaled.out(), x, epsilon));
    let mut narrowed = Tensor::empty(y.encoding, x.sizes());
    step!(Copies::<{ Rounding::Kept }>::copy(
        narrowed.out(),
        scaled.view()
    ));
    Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        y,
        weight,
        Some(narrowed.view()),
        0.0,
        1.0,
    )
}

/// The body of [`__rms_norm_wide`]: `(y * weight.float()).to(dtype)` over
/// the [`__rms_normalized`] `y` of `x`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rms_norm_wide_entry(
    y: Operand,
    x: Operand,
    weight: Operand,
    epsilon: f64,
) -> Status {
    if let Some(road) = rms_road::<{ Gain::Wide }>(&y, &x, Some(&weight)) {
        // SAFETY: every operand names memory its caller holds for its role.
        return unsafe { road(&y, &x, Some(&weight), epsilon) };
    }
    let mut scaled = Tensor::empty(Code::F32, x.sizes());
    step!(__rms_normalized(scaled.out(), x, epsilon));
    let mut weighted = Tensor::empty(Code::F32, x.sizes());
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        weighted.out(),
        weight,
        Some(scaled.view()),
        0.0,
        1.0,
    ));
    Copies::<{ Rounding::Kept }>::copy(y, weighted.view())
}

/// Where the gain of a root-mean-square road joins its row.
#[cfg(feature = "alloc")]
#[derive(Copy, Debug, ::core::marker::ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
enum Gain {
    /// No gain: [`__rms_normalized`].
    Bare,
    /// The gain times the row narrowed into the encoding of `y`:
    /// [`__rms_norm`].
    Narrowed,
    /// The gain times the binary32 row, then narrowed: [`__rms_norm_wide`].
    Wide,
    /// No gain, the row less its mean first: [`__layer_normalized`].
    Centered,
}

/// One road of the rows of a root-mean-square layer.
#[cfg(feature = "alloc")]
type Rms = unsafe fn(&Operand, &Operand, Option<&Operand>, f64) -> Status;

/// The row road of the root-mean-square layers of `GAIN` where `x` and `y`
/// hold rows of one extent along a last axis of stride one, a gain of one
/// row of stride one beside them, in binary32 or BF16, else none.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn rms_road<const GAIN: Gain>(
    y: &Operand,
    x: &Operand,
    weight: Option<&Operand>,
) -> Option<Rms> {
    let last = x.rank.max(1) - 1;
    let width = x.extents[last];
    let gained = match weight {
        None => matches!(GAIN, Gain::Bare | Gain::Centered),
        Some(weight) => {
            matches!(GAIN, Gain::Narrowed | Gain::Wide)
                && weight.rank == 1
                && weight.strides[0] == 1
                && weight.extents[0] == width
        }
    };
    let served = gained
        && x.rank > 0
        && x.rank == y.rank
        && x.strides[last] == 1
        && y.strides[last] == 1
        && width > 0
        && (0..x.rank).all(|axis| y.extents[axis] == x.extents[axis]);
    if !served {
        return None;
    }
    match (x.encoding, weight.map(|weight| weight.encoding), y.encoding) {
        (Code::Bf16, None, Code::F32) => {
            Some(rms_rows::<GAIN, Brain, Single, Single>)
        }
        (Code::F32, None, Code::F32) => {
            Some(rms_rows::<GAIN, Single, Single, Single>)
        }
        (Code::Bf16, Some(Code::Bf16), Code::Bf16) => {
            Some(rms_rows::<GAIN, Brain, Brain, Brain>)
        }
        (Code::F32, Some(Code::F32), Code::F32) => {
            Some(rms_rows::<GAIN, Single, Single, Single>)
        }
        _ => None,
    }
}

/// The row road of [`__rms_normalized`], [`__rms_norm`] and
/// [`__rms_norm_wide`]: each row of `x` its squares summed in sixteen lanes
/// of binary32 ([`vector::Fused`] of [`vector::Name::F32x16Fma`]) and their
/// [`total`], the inverse `1 / sqrt(mean + ε)` in binary32, then each run of
/// sixteen elements times it ([`vector::Name::F32x16Mul`]), with the gain
/// of `GAIN`, written into `y`; every step rounds as the functions of the
/// composition round it, the order of the sum apart.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn rms_rows<const GAIN: Gain, X: Element, W: Element, Y: Element>(
    y: &Operand,
    x: &Operand,
    weight: Option<&Operand>,
    epsilon: f64,
) -> Status {
    let last = x.rank - 1;
    let width = x.extents[last];
    let whole = width / VECTOR * VECTOR;
    let epsilon = rounded::<{ Width::Single }>(epsilon) as f32;
    let narrow = Y::BRAIN;
    let mut index = [0_usize; RANK];
    loop {
        let from = x.offset(&index[..x.rank]);
        let to = y.offset(&index[..y.rank]);
        // SAFETY: the caller holds every element of the row of X.
        let read = |i: usize| unsafe { X::read(x.base(), from + i as isize) };
        let mean = match GAIN {
            Gain::Centered => {
                let mut sums = [0.0_f32; VECTOR];
                for start in (0..whole).step_by(VECTOR) {
                    // SAFETY: the caller holds every element of the row of X.
                    let lanes =
                        unsafe { X::lanes(x.base(), from + start as isize) };
                    sums = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                        sums, lanes,
                    );
                }
                for (lane, i) in (whole..width).enumerate() {
                    sums[lane] += read(i);
                }
                total(sums) / width as f32
            }
            _ => 0.0,
        };
        let centered = |lanes: F32x16| match GAIN {
            Gain::Centered => vector::Zip::<{ vector::Name::F32x16Sub }>::zip(
                lanes,
                [mean; VECTOR],
            ),
            _ => lanes,
        };
        let mut sums = [0.0_f32; VECTOR];
        for start in (0..whole).step_by(VECTOR) {
            // SAFETY: the caller holds every element of the row of X.
            let lanes =
                centered(unsafe { X::lanes(x.base(), from + start as isize) });
            sums = vector::Fused::<{ vector::Name::F32x16Fma }>::fused(
                lanes, lanes, sums,
            );
        }
        for (lane, i) in (whole..width).enumerate() {
            let held = match GAIN {
                Gain::Centered => read(i) - mean,
                _ => read(i),
            };
            sums[lane] += held * held;
        }
        let shifted = total(sums) / width as f32 + epsilon;
        let inverse = 1.0 / ::core::f32::math::sqrt(shifted);
        for start in (0..width).step_by(VECTOR) {
            let count = (width - start).min(VECTOR);
            let lanes = match count == VECTOR {
                // SAFETY: the caller holds every element of the row of X.
                true => unsafe { X::lanes(x.base(), from + start as isize) },
                false => array::from_fn(|j| match j < count {
                    true => read(start + j),
                    false => 0.0,
                }),
            };
            let scaled = vector::Zip::<{ vector::Name::F32x16Mul }>::zip(
                centered(lanes),
                [inverse; VECTOR],
            );
            let gain = |weight: &Operand| match count == VECTOR {
                // SAFETY: the caller holds the gain.
                true => unsafe { W::lanes(weight.base(), start as isize) },
                false => array::from_fn(|j| match j < count {
                    // SAFETY: the caller holds the gain.
                    true => unsafe {
                        W::read(weight.base(), (start + j) as isize)
                    },
                    false => 0.0,
                }),
            };
            let out = match (GAIN, weight) {
                (Gain::Narrowed, Some(weight)) => {
                    let held =
                        match narrow {
                            true => vector::Map::<
                                { vector::Name::F32x16RoundBf16 },
                            >::map(scaled),
                            false => scaled,
                        };
                    vector::Zip::<{ vector::Name::F32x16Mul }>::zip(
                        gain(weight),
                        held,
                    )
                }
                (Gain::Wide, Some(weight)) => vector::Zip::<
                    { vector::Name::F32x16Mul },
                >::zip(
                    gain(weight), scaled
                ),
                _ => scaled,
            };
            // SAFETY: the caller holds the row of Y for writing.
            unsafe { Y::run(y.base(), to + start as isize, &out[..count]) };
        }
        if !advance(&mut index[..last], &x.extents[..last]) {
            return Status::Done;
        }
    }
}

/// The body of [`__elementwise_affine`]: `x · weight` in binary32, then
/// `+ bias` narrowed once into the encoding of `y`, an absent operand
/// passed.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn elementwise_affine_entry(
    y: Operand,
    x: Operand,
    weight: Option<Operand>,
    bias: Option<Operand>,
) -> Status {
    if let (Some(weight), Some(bias)) = (weight, bias)
        && let Some(status) = affine_rows(&y, [&x, &weight, &bias])
    {
        return status;
    }
    affine_composed(y, x, weight, bias)
}

/// The composition of [`elementwise_affine_entry`] for every form its row
/// road leaves, in a function of its own, so the frame of the road holds
/// none of its tensors.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(never)]
fn affine_composed(
    y: Operand,
    x: Operand,
    weight: Option<Operand>,
    bias: Option<Operand>,
) -> Status {
    match (weight, bias) {
        (Some(weight), Some(bias)) => {
            let mut scaled = Tensor::empty(Code::F32, y.sizes());
            step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
                scaled.out(),
                x,
                Some(weight),
                0.0,
                1.0,
            ));
            Zips::<{ Binary::Add }, { Width::Single }>::zip(
                y,
                scaled.view(),
                Some(bias),
                0.0,
                1.0,
            )
        }
        (Some(weight), None) => {
            Zips::<{ Binary::Mul }, { Width::Single }>::zip(
                y,
                x,
                Some(weight),
                0.0,
                1.0,
            )
        }
        (None, Some(bias)) => Zips::<{ Binary::Add }, { Width::Single }>::zip(
            y,
            x,
            Some(bias),
            0.0,
            1.0,
        ),
        (None, None) => Copies::<{ Rounding::Kept }>::copy(y, x),
    }
}

/// The run of sixteen binary32 lanes of `view` from its element `first` on,
/// `step` elements apart (zero or one), `count` of them, a lane past them
/// zero, read in the encoding of `view` (binary32 or BF16).
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn runs_of(
    view: &Operand,
    first: isize,
    step: isize,
    count: usize,
) -> F32x16 {
    // SAFETY: forwarded from the caller.
    unsafe {
        match view.encoding {
            Code::Bf16 => taken::<Brain>(view.base(), first, step, count),
            _ => taken::<Single>(view.base(), first, step, count),
        }
    }
}

/// The row road of [`__elementwise_affine`] where `y` and the input, the
/// gain and the shift broadcast to it hold binary32 or BF16 elements, the
/// last axis of `y` at stride one and that of each operand at stride one or
/// one element over the row: each run of sixteen elements `x · weight` in
/// binary32, then `+ bias` narrowed once, the bits the composition writes,
/// in one pass; `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn affine_rows(y: &Operand, operands: [&Operand; 3]) -> Option<Status> {
    let rank = y.rank;
    let last = rank.checked_sub(1)?;
    let floats =
        |view: &Operand| matches!(view.encoding, Code::Bf16 | Code::F32);
    // Each operand's last axis at the rank of `y` read where it stands (one
    // element where the operand holds no axis), no lifted copy of it.
    let steps = operands.map(|view| {
        let (extent, stride) = match view.rank.checked_sub(1) {
            Some(at) => (view.extents[at], view.strides[at]),
            None => (1, 0),
        };
        let along = extent == 1 || stride == 1;
        (along && floats(view) && self::fits(view, y))
            .then(|| isize::from(extent != 1))
    });
    let served = floats(y) && y.strides[last] == 1 && y.count() > 0;
    let [Some(sx), Some(sw), Some(sb)] = steps else {
        return None;
    };
    if !served {
        return None;
    }
    let [x, w, b] = operands;
    let codes = [x, w, b, y].map(|view| view.encoding);
    let typed: Option<Affine> = match codes {
        [Code::Bf16, Code::Bf16, Code::Bf16, Code::Bf16] => {
            Some(affine_one::<Brain, Brain, Brain, Brain>)
        }
        [Code::F32, Code::F32, Code::F32, Code::F32] => {
            Some(affine_one::<Single, Single, Single, Single>)
        }
        // The binary32 rows of a normalization under its BF16 gain and
        // shift.
        [Code::F32, Code::Bf16, Code::Bf16, Code::Bf16] => {
            Some(affine_one::<Single, Brain, Brain, Brain>)
        }
        [Code::F32, Code::F32, Code::F32, Code::Bf16] => {
            Some(affine_one::<Single, Single, Single, Brain>)
        }
        _ => None,
    };
    if let Some(typed) = typed {
        // SAFETY: forwarded from the caller.
        return Some(unsafe { typed(y, [x, w, b], [sx, sw, sb]) });
    }
    let [x, w, b] = [x, w, b].map(|view| view.lifted(rank));
    let width = y.extents[last];
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    loop {
        let to = y.offset(&index[..rank]);
        let firsts = [&x, &w, &b].map(|view| {
            broadcast(&index[..rank], view, &mut at);
            view.offset(&at[..view.rank])
        });
        for start in (0..width).step_by(VECTOR) {
            let count = VECTOR.min(width - start);
            let offset = start as isize;
            // SAFETY: the caller holds every operand for its role.
            let [xs, ws, bs] = unsafe {
                [
                    runs_of(&x, firsts[0] + offset * sx, sx, count),
                    runs_of(&w, firsts[1] + offset * sw, sw, count),
                    runs_of(&b, firsts[2] + offset * sb, sb, count),
                ]
            };
            let scaled =
                vector::Zip::<{ vector::Name::F32x16Mul }>::zip(xs, ws);
            let out =
                vector::Zip::<{ vector::Name::F32x16Add }>::zip(scaled, bs);
            // SAFETY: the caller holds the row of Y for writing.
            unsafe {
                match y.encoding {
                    Code::Bf16 => {
                        Brain::store(y.base(), to + offset, out, count)
                    }
                    _ => Single::store(y.base(), to + offset, out, count),
                }
            }
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Some(Status::Done);
        }
    }
}

/// One typed road of [`affine_rows`].
#[cfg(feature = "alloc")]
type Affine = unsafe fn(&Operand, [&Operand; 3], [isize; 3]) -> Status;

/// [`affine_rows`] where the input, the gain, the shift and `y` hold the
/// encodings of `X`, `W`, `B` and `Y`: each row through its four first
/// elements and the steps of its operands (one, or zero along a broadcast
/// row), the steps chosen once.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn affine_one<X: Element, W: Element, B: Element, Y: Element>(
    y: &Operand,
    operands: [&Operand; 3],
    steps: [isize; 3],
) -> Status {
    // SAFETY: forwarded from the caller.
    unsafe {
        match steps {
            [1, 1, 1] => affine_steps::<X, W, B, Y, 1, 1, 1>(y, operands),
            [1, 0, 0] => affine_steps::<X, W, B, Y, 1, 0, 0>(y, operands),
            [1, 1, 0] => affine_steps::<X, W, B, Y, 1, 1, 0>(y, operands),
            [1, 0, 1] => affine_steps::<X, W, B, Y, 1, 0, 1>(y, operands),
            [sx, sw, sb] => affine_any::<X, W, B, Y>(y, operands, [sx, sw, sb]),
        }
    }
}

/// [`affine_one`] of the steps `SX`, `SW` and `SB`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn affine_steps<
    X: Element,
    W: Element,
    B: Element,
    Y: Element,
    const SX: isize,
    const SW: isize,
    const SB: isize,
>(
    y: &Operand,
    operands: [&Operand; 3],
) -> Status {
    // SAFETY: forwarded from the caller.
    unsafe { affine_any::<X, W, B, Y>(y, operands, [SX, SW, SB]) }
}

/// [`affine_one`] of the steps of `steps`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn affine_any<X: Element, W: Element, B: Element, Y: Element>(
    y: &Operand,
    [x, w, b]: [&Operand; 3],
    [sx, sw, sb]: [isize; 3],
) -> Status {
    let rank = y.rank;
    let last = rank - 1;
    let width = y.extents[last];
    // The strides of each operand at the rank of `y`, its axes the last ones,
    // none along an axis of one element or an axis it lacks: the offsets
    // `broadcast` reaches, with no call a row.
    let strides = [x, w, b].map(|view| -> [isize; RANK] {
        let by = rank - view.rank;
        array::from_fn(|axis| match axis.checked_sub(by) {
            Some(at) if at < view.rank && view.extents[at] != 1 => {
                view.strides[at]
            }
            _ => 0,
        })
    });
    // The bases read once, so no store of a run reads them again from the
    // operands.
    let bases = [x, w, b, y].map(|view| view.base());
    let mut index = [0_usize; RANK];
    loop {
        let to = y.offset(&index[..rank]);
        let [fx, fw, fb] = strides.map(|strides| {
            (0..rank)
                .map(|axis| index[axis] as isize * strides[axis])
                .sum::<isize>()
        });
        let (mut px, mut pw, mut pb, mut py) = (fx, fw, fb, to);
        // The whole runs of sixteen with the count a constant, so each read
        // and store spans its run with no mask, then the part run.
        let whole = width / VECTOR;
        let run = VECTOR as isize;
        for _ in 0..whole {
            // SAFETY: the caller holds every operand for its role.
            unsafe {
                affine_run::<X, W, B, Y>(
                    bases,
                    [px, pw, pb, py],
                    [sx, sw, sb],
                    VECTOR,
                );
            }
            (px, pw, pb, py) =
                (px + run * sx, pw + run * sw, pb + run * sb, py + run);
        }
        if whole * VECTOR < width {
            // SAFETY: the caller holds every operand for its role.
            unsafe {
                affine_run::<X, W, B, Y>(
                    bases,
                    [px, pw, pb, py],
                    [sx, sw, sb],
                    width - whole * VECTOR,
                );
            }
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Status::Done;
        }
    }
}

/// One run of `count` elements of [`affine_any`] from the elements `at` of
/// the input, the gain, the shift and `y`, the operands `steps` elements
/// apart: `x · weight` in binary32, then `+ bias`, stored into `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn affine_run<X: Element, W: Element, B: Element, Y: Element>(
    [x, w, b, y]: [*mut u8; 4],
    [px, pw, pb, py]: [isize; 4],
    [sx, sw, sb]: [isize; 3],
    count: usize,
) {
    // SAFETY: the caller holds every operand for its role.
    let [xs, ws, bs] = unsafe {
        [
            taken::<X>(x, px, sx, count),
            taken::<W>(w, pw, sw, count),
            taken::<B>(b, pb, sb, count),
        ]
    };
    let scaled = vector::Zip::<{ vector::Name::F32x16Mul }>::zip(xs, ws);
    let out = vector::Zip::<{ vector::Name::F32x16Add }>::zip(scaled, bs);
    // SAFETY: the caller holds the row of Y for writing.
    unsafe { Y::store(y, py, out, count) };
}

/// The body of [`__layer_normalized`], `torch.nn.functional.layer_norm`
/// before its gain composed of the functions of this set: `x.float()` less
/// its mean over the last `axes` axes, then [`__rms_normalized`] of the
/// difference over the same places.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn layer_normalized_entry(
    y: Operand,
    x: Operand,
    axes: usize,
    epsilon: f64,
) -> Status {
    let shape = x.sizes();
    let rank = shape.len();
    if axes == 0 || axes > rank {
        return Status::Shape;
    }
    let outer = rank - axes;
    let rows: usize = shape[..outer].iter().product();
    let merged = [rows, shape[outer..].iter().product()];
    let lined =
        x.is_contiguous() && y.is_contiguous() && y.count() == x.count();
    if lined {
        let [x, y] = [x, y].map(|view| view.shape(&merged));
        if let Some(road) = rms_road::<{ Gain::Centered }>(&y, &x, None) {
            // SAFETY: every operand names memory its caller holds for its role.
            return unsafe { road(&y, &x, None, epsilon) };
        }
    }
    let mut held = [1_usize; RANK];
    held[..outer].copy_from_slice(&shape[..outer]);
    let kept = &held[..rank];
    let mut hidden = Tensor::empty(Code::F32, shape);
    step!(Copies::<{ Rounding::Kept }>::copy(hidden.out(), x));
    let folded: Vec<usize> = (outer..rank).collect();
    let mask = hidden.view().axes_mask(&folded);
    let mut mean = Tensor::empty(Code::F32, kept);
    step!(Folds::<{ Fold::Mean }, { Width::Single }>::fold(
        mean.out().reduced(hidden.view(), mask),
        hidden.view(),
        mask,
    ));
    let mut centered = Tensor::empty(Code::F32, shape);
    step!(Zips::<{ Binary::Sub }, { Width::Single }>::zip(
        centered.out(),
        hidden.view(),
        Some(mean.view()),
        0.0,
        1.0,
    ));
    let mut rows = held;
    rows[outer] = shape[outer..].iter().product();
    let merged = &rows[..=outer];
    if y.is_contiguous() {
        return __rms_normalized(
            y.shape(merged),
            centered.view().shape(merged),
            epsilon,
        );
    }
    let mut normalized = Tensor::empty(Code::F32, merged);
    step!(__rms_normalized(
        normalized.out(),
        centered.view().shape(merged),
        epsilon,
    ));
    Copies::<{ Rounding::Kept }>::copy(y, normalized.view().shape(shape))
}

/// The body of [`__layer_norm`], `torch.nn.functional.layer_norm`
/// composed of the functions of this set: [`__layer_normalized`], then
/// [`__elementwise_affine`] by `weight` and `bias`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn layer_norm_entry(
    y: Operand,
    x: Operand,
    [weight, bias]: [Option<Operand>; 2],
    axes: usize,
    epsilon: f64,
) -> Status {
    let mut normalized = Tensor::empty(Code::F32, x.sizes());
    step!(__layer_normalized(normalized.out(), x, axes, epsilon));
    __elementwise_affine(y, normalized.view(), weight, bias)
}

/// The view of the one-axis `gain` of each channel at axis 1 of a tensor of
/// `rank` axes: `[channels, 1, ...]` of `rank - 1` axes.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn channel_view(gain: Operand, rank: usize) -> Operand {
    let mut extents = [1_usize; RANK];
    let mut strides = [0_isize; RANK];
    extents[0] = gain.extents[0];
    strides[0] = gain.strides[0];
    gain.strided(0, &extents[..rank - 1], &strides[..rank - 1])
}

/// The body of [`__group_norm`], `torch.nn.functional.group_norm` composed
/// of the functions of this set: `x` viewed as `[batch, groups, rest]`,
/// [`__layer_normalized`] over its last axis, then [`__elementwise_affine`]
/// by the gain and the shift of each channel.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn group_norm_entry(
    y: Operand,
    x: Operand,
    groups: usize,
    [weight, bias]: [Option<Operand>; 2],
    epsilon: f64,
) -> Status {
    let shape = x.sizes();
    if x.rank < 2 || groups == 0 || !shape[1].is_multiple_of(groups) {
        return Status::Shape;
    }
    let grouped = [shape[0], groups, x.count() / (shape[0] * groups)];
    let mut packed = None;
    let source = if x.is_contiguous() {
        x
    } else {
        let mut tensor = Tensor::empty(x.encoding, shape);
        step!(Copies::<{ Rounding::Kept }>::copy(tensor.out(), x));
        packed.insert(tensor).view()
    };
    let mut normalized = Tensor::empty(Code::F32, &grouped);
    step!(__layer_normalized(
        normalized.out(),
        source.shape(&grouped),
        1,
        epsilon,
    ));
    let channel = |gain: Operand| channel_view(gain, x.rank);
    __elementwise_affine(
        y,
        normalized.view().shape(shape),
        weight.map(channel),
        bias.map(channel),
    )
}

/// The body of [`__batch_norm`], `torch.nn.functional.batch_norm` in
/// evaluation composed of the functions of this set as `torch` evaluates
/// it: `α = weight / sqrt(var + ε)` and `β = bias - mean · α` of each
/// channel in binary32, then [`__elementwise_affine`] of `x` by `α` and `β`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn batch_norm_entry(
    y: Operand,
    x: Operand,
    [mean, variance]: [Operand; 2],
    [weight, bias]: [Option<Operand>; 2],
    epsilon: f64,
) -> Status {
    if x.rank < 2 {
        return Status::Shape;
    }
    let channels = [variance.extents[0]];
    let mut shifted = Tensor::empty(Code::F32, &channels);
    step!(Zips::<{ Binary::Add }, { Width::Single }>::zip(
        shifted.out(),
        variance,
        None,
        epsilon,
        1.0,
    ));
    let mut root = Tensor::empty(Code::F32, &channels);
    step!(Maps::<{ Unary::Sqrt }, { Width::Single }>::map(
        root.out(),
        shifted.view(),
        0.0,
        0.0,
    ));
    let mut inverse = Tensor::empty(Code::F32, &channels);
    step!(Maps::<{ Unary::Reciprocal }, { Width::Single }>::map(
        inverse.out(),
        root.view(),
        0.0,
        0.0,
    ));
    let alpha = match weight {
        Some(weight) => {
            let mut scaled = Tensor::empty(Code::F32, &channels);
            step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
                scaled.out(),
                inverse.view(),
                Some(weight),
                0.0,
                1.0,
            ));
            scaled
        }
        None => inverse,
    };
    let mut product = Tensor::empty(Code::F32, &channels);
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        product.out(),
        mean,
        Some(alpha.view()),
        0.0,
        1.0,
    ));
    let mut beta = Tensor::empty(Code::F32, &channels);
    step!(match bias {
        Some(bias) => Zips::<{ Binary::Sub }, { Width::Single }>::zip(
            beta.out(),
            bias,
            Some(product.view()),
            0.0,
            1.0,
        ),
        None => Maps::<{ Unary::Neg }, { Width::Single }>::map(
            beta.out(),
            product.view(),
            0.0,
            0.0,
        ),
    });
    __elementwise_affine(
        y,
        x,
        Some(channel_view(alpha.view(), x.rank)),
        Some(channel_view(beta.view(), x.rank)),
    )
}

/// The body of [`__pad`], `torch.nn.functional.pad` in its constant mode
/// over the last two axes composed of the functions of this set: the fill
/// of `value` over `y`, then the copy of `x` into its window of `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn pad_entry(
    y: Operand,
    x: Operand,
    top: usize,
    left: usize,
    value: f64,
) -> Status {
    let rank = y.rank;
    if rank < 2 || x.rank != rank {
        return Status::Shape;
    }
    let [height, width] = [x.extents[rank - 2], x.extents[rank - 1]];
    if top + height > y.extents[rank - 2] || left + width > y.extents[rank - 1]
    {
        return Status::Shape;
    }
    if let Some(status) = pad_rows(&y, &x, [top, left], value) {
        return status;
    }
    step!(__fill(y, value, 0.0));
    __copy_kept(
        y.slice(rank - 2, top, top + height, 1).slice(
            rank - 1,
            left,
            left + width,
            1,
        ),
        x,
    )
}

/// The row road of [`__pad`] where `x` and `y` hold one encoding of 2 or 4
/// bytes an element, the extents of `y` off the last two axes, and rows of
/// stride one along the last axis: `value` encoded once as [`__fill`]
/// encodes it, then each row of `y` that many copies of it before and after
/// the row of `x` it holds ([`run_moved`]), or a row of copies alone above
/// and below `x`: the bytes of the fill and the copy; `None` for every other
/// form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn pad_rows(
    y: &Operand,
    x: &Operand,
    [top, left]: [usize; 2],
    value: f64,
) -> Option<Status> {
    let rank = y.rank;
    let last = rank - 1;
    let (size, _) = element(y.encoding);
    let served = x.encoding == y.encoding
        && matches!(size, 2 | 4)
        && y.encoding.elements() == 1
        && y.strides[last] == 1
        && x.strides[last] == 1
        && (0..rank - 2).all(|axis| x.extents[axis] == y.extents[axis]);
    if !served {
        return None;
    }
    let mut pattern = [0_u8; 4];
    let one = Operand::of_mut(&mut pattern[..size], y.encoding);
    let filled = __fill(one, value, 0.0);
    if filled != Status::Done {
        return Some(filled);
    }
    let [height, width] = [x.extents[rank - 2], x.extents[last]];
    let [rows, columns] = [y.extents[rank - 2], y.extents[last]];
    let block: [u8; 64] = array::from_fn(|k| pattern[k % size]);
    let fill = |to: *mut u8, count: usize| {
        let bytes = count * size;
        let mut done = 0;
        // SAFETY: the caller holds the row of Y for writing; 64 is a
        // multiple of the size of an element, two bytes of the pattern.
        unsafe {
            while done + 64 <= bytes {
                to.add(done).cast::<[u8; 64]>().write_unaligned(block);
                done += 64;
            }
            // The tail two bytes of the pattern at a time, no call.
            while done < bytes {
                let at = done % 64;
                to.add(done)
                    .cast::<[u8; 2]>()
                    .write_unaligned([block[at], block[at + 1]]);
                done += 2;
            }
        }
    };
    let [down, across] =
        [y, x].map(|view| view.strides[rank - 2] * size as isize);
    let mut outer = [0_usize; RANK];
    loop {
        let first = y
            .base()
            .wrapping_offset(y.offset(&outer[..rank]) * size as isize);
        let source = x
            .base()
            .wrapping_offset(x.offset(&outer[..rank]) * size as isize);
        for row in 0..rows {
            let to = first.wrapping_offset(row as isize * down);
            match row.checked_sub(top).filter(|&inner| inner < height) {
                Some(inner) => {
                    let from = source.wrapping_offset(inner as isize * across);
                    fill(to, left);
                    // SAFETY: the caller holds the row of X and the row of Y
                    // for writing, apart from each other.
                    unsafe {
                        run_moved(
                            from,
                            to.wrapping_add(left * size),
                            width * size,
                        );
                    }
                    let right = columns - left - width;
                    fill(to.wrapping_add((left + width) * size), right);
                }
                None => fill(to, columns),
            }
        }
        if !advance(&mut outer[..rank - 2], &y.extents[..rank - 2]) {
            return Some(Status::Done);
        }
    }
}

/// `x` `[batch, channels, width]` as `[batch, channels, 1, width]`, a planar
/// `x` as it stands.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn planar(x: Operand) -> Operand {
    if x.rank == 3 { x.unsqueeze(2) } else { x }
}

/// The windows of the planar `x` `[batch, channels, height, width]` over
/// the `places` of an output: `[batch, channels, places.., kernel..]`, each
/// place `stride` apart and each kernel element `dilation` apart along its
/// axis.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn windows(
    x: Operand,
    places: [usize; 2],
    [kernel, stride, dilation]: [[usize; 2]; 3],
) -> Operand {
    let strides = x.strides;
    x.strided(
        0,
        &[
            x.extents[0],
            x.extents[1],
            places[0],
            places[1],
            kernel[0],
            kernel[1],
        ],
        &[
            strides[0],
            strides[1],
            strides[2] * stride[0] as isize,
            strides[3] * stride[1] as isize,
            strides[2] * dilation[0] as isize,
            strides[3] * dilation[1] as isize,
        ],
    )
}

/// The body of [`__pool_average`] and [`__pool_max`], `avg_pool2d` and
/// `max_pool2d` composed of the functions of this set: [`__pad`] of the
/// padding value of `POOLING` where a padding stands, then the fold of
/// `POOLING` over the kernel axes of the strided windows.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn pool_entry<const POOLING: Pooling>(
    y: Operand,
    x: Operand,
    [kernel, stride, padding, dilation]: [[usize; 2]; 4],
) -> Status {
    let (y, x) = (planar(y), planar(x));
    if x.rank != 4 || y.rank != 4 {
        return Status::Shape;
    }
    if let Some(status) =
        pool_rows::<POOLING>(&y, &x, [kernel, stride, padding, dilation])
    {
        return status;
    }
    let mut held = None;
    let source = if padding == [0, 0] {
        x
    } else {
        let value = match POOLING {
            Pooling::Average => 0.0,
            Pooling::Max => f64::NEG_INFINITY,
        };
        let mut tensor = Tensor::empty(
            x.encoding,
            &[
                x.extents[0],
                x.extents[1],
                x.extents[2] + 2 * padding[0],
                x.extents[3] + 2 * padding[1],
            ],
        );
        step!(__pad(tensor.out(), x, padding[0], padding[1], value));
        held.insert(tensor).view()
    };
    let window = windows(
        source,
        [y.extents[2], y.extents[3]],
        [kernel, stride, dilation],
    );
    let mask = window.axes_mask(&[4, 5]);
    match POOLING {
        Pooling::Average => Folds::<{ Fold::Mean }, { Width::Single }>::fold(
            y.reduced(window, mask),
            window,
            mask,
        ),
        Pooling::Max => Folds::<{ Fold::Max }, { Width::Single }>::fold(
            y.reduced(window, mask),
            window,
            mask,
        ),
    }
}

/// The row road of [`__pool_average`] and [`__pool_max`] where the planes
/// of `x` and `y` hold binary32 or BF16 elements, each row of `y` at stride
/// one: sixteen places of a row of `y` at a time, each element of their
/// windows in row-major order of the kernel read into one vector of the
/// vector set (a place past the padded plane the padding value of
/// `POOLING`), the largest kept where a later lane passes it
/// ([`vector::Name::F32x16Lt`], [`vector::Name::F32x16Bitselect`]) or the
/// sum in that order from zero over the count of the window, narrowed once:
/// the fold of the composition over the padded windows; `None` for every
/// other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn pool_rows<const POOLING: Pooling>(
    y: &Operand,
    x: &Operand,
    [kernel, stride, padding, dilation]: [[usize; 2]; 4],
) -> Option<Status> {
    let floats =
        |view: &Operand| matches!(view.encoding, Code::Bf16 | Code::F32);
    let served = floats(x)
        && floats(y)
        && y.strides[3] == 1
        && x.extents[0] == y.extents[0]
        && x.extents[1] == y.extents[1]
        && kernel[0] * kernel[1] > 0;
    if !served {
        return None;
    }
    let [height, width] = [x.extents[2], x.extents[3]];
    let [rows, columns] = [y.extents[2], y.extents[3]];
    let pad = match POOLING {
        Pooling::Average => 0.0,
        Pooling::Max => f32::NEG_INFINITY,
    };
    let count = (kernel[0] * kernel[1]) as f32;
    let read = |at: isize| {
        // SAFETY: the caller holds every element of X.
        unsafe {
            match x.encoding {
                Code::Bf16 => Brain::read(x.base(), at),
                _ => Single::read(x.base(), at),
            }
        }
    };
    for n in 0..y.extents[0] {
        for c in 0..y.extents[1] {
            let plane = x.offset(&[n, c, 0, 0]);
            for row in 0..rows {
                let to = y.offset(&[n, c, row, 0]);
                for start in (0..columns).step_by(VECTOR) {
                    let lanes = VECTOR.min(columns - start);
                    let mut held = [match POOLING {
                        Pooling::Average => 0.0,
                        Pooling::Max => f32::NEG_INFINITY,
                    }; VECTOR];
                    let mut first = true;
                    for a in 0..kernel[0] {
                        let place = (row * stride[0] + a * dilation[0])
                            as isize
                            - padding[0] as isize;
                        for b in 0..kernel[1] {
                            let left = (start * stride[1] + b * dilation[1])
                                as isize
                                - padding[1] as isize;
                            // A stride of two reads the run from the even
                            // place below and keeps its lanes of the parity
                            // of the column.
                            let odd = stride[1] == 2 && left % 2 != 0;
                            let left = left - isize::from(odd);
                            let reach = left + (lanes * stride[1]) as isize;
                            let along = x.strides[3] == 1
                                && stride[1] <= 2
                                && dilation[1] == 1
                                && (0..height as isize).contains(&place)
                                && left >= 0
                                && reach <= width as isize;
                            if along {
                                let row = plane + place * x.strides[2] + left;
                                // SAFETY: the caller holds the row of X, the
                                // runs inside it.
                                let [low, high] = [0, 1].map(|half| unsafe {
                                    let first = VECTOR * half;
                                    let count = (lanes * stride[1])
                                        .saturating_sub(first)
                                        .min(VECTOR);
                                    runs_of(x, row + first as isize, 1, count)
                                });
                                // SAFETY: both are sixteen lanes of four bytes.
                                let [low, high] =
                                    [low, high].map(|it| unsafe {
                                        transmute::<F32x16, I32x16>(it)
                                    });
                                let kept = match (stride[1], odd) {
                                    (1, _) => low,
                                    (_, false) => vector::Zip::<
                                        { vector::Name::I32x16Evens },
                                    >::zip(
                                        low, high
                                    ),
                                    (_, true) => vector::Zip::<
                                        { vector::Name::I32x16Odds },
                                    >::zip(
                                        low, high
                                    ),
                                };
                                // SAFETY: both are sixteen lanes of four bytes.
                                let elements = unsafe {
                                    transmute::<I32x16, F32x16>(kept)
                                };
                                held = match POOLING {
                                    Pooling::Average => vector::Zip::<
                                        { vector::Name::F32x16Add },
                                    >::zip(
                                        held, elements
                                    ),
                                    Pooling::Max if first => elements,
                                    Pooling::Max => {
                                        let passes = vector::Compare::<
                                            { vector::Name::F32x16Lt },
                                        >::compare(
                                            held, elements
                                        );
                                        vector::Bitselect::<
                                            { vector::Name::F32x16Bitselect },
                                        >::bitselect(
                                            elements, held, passes
                                        )
                                    }
                                };
                                first = false;
                                continue;
                            }
                            let elements: F32x16 = array::from_fn(|j| {
                                let across = ((start + j) * stride[1]
                                    + b * dilation[1])
                                    as isize
                                    - padding[1] as isize;
                                let inside = j < lanes
                                    && (0..height as isize).contains(&place)
                                    && (0..width as isize).contains(&across);
                                match inside {
                                    true => read(
                                        plane
                                            + place * x.strides[2]
                                            + across * x.strides[3],
                                    ),
                                    false => pad,
                                }
                            });
                            held = match POOLING {
                                Pooling::Average => vector::Zip::<
                                    { vector::Name::F32x16Add },
                                >::zip(
                                    held, elements
                                ),
                                Pooling::Max if first => elements,
                                Pooling::Max => {
                                    let passes = vector::Compare::<
                                        { vector::Name::F32x16Lt },
                                    >::compare(
                                        held, elements
                                    );
                                    vector::Bitselect::<
                                        { vector::Name::F32x16Bitselect },
                                    >::bitselect(
                                        elements, held, passes
                                    )
                                }
                            };
                            first = false;
                        }
                    }
                    let out = match POOLING {
                        Pooling::Average => vector::Zip::<
                            { vector::Name::F32x16Div },
                        >::zip(
                            held, [count; VECTOR]
                        ),
                        Pooling::Max => held,
                    };
                    let at = to + start as isize;
                    // SAFETY: the caller holds the row of Y for writing.
                    unsafe {
                        match y.encoding {
                            Code::Bf16 => {
                                Brain::run(y.base(), at, &out[..lanes])
                            }
                            _ => Single::run(y.base(), at, &out[..lanes]),
                        }
                    }
                }
            }
        }
    }
    Some(Status::Done)
}

/// The body of [`__conv`], `conv2d` composed of the functions of this set:
/// [`__pad`] of zero where a padding stands, then for each group the copy
/// of its windows into the columns `[batch, places, channels · kernel]`,
/// their product with the kernels of the group plus its bias in binary32,
/// and the copy of the product into the channels of the group of `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn conv_entry(
    [y, x, weight]: [Operand; 3],
    bias: Option<Operand>,
    [stride, padding, dilation]: [[usize; 2]; 3],
    groups: usize,
) -> Status {
    let (y, x, weight) = (planar(y), planar(x), planar(weight));
    if x.rank != 4 || y.rank != 4 || weight.rank != 4 || groups == 0 {
        return Status::Shape;
    }
    let [batch, channels] = [x.extents[0], x.extents[1]];
    let [outs, part] = [weight.extents[0], weight.extents[1]];
    let kernel = [weight.extents[2], weight.extents[3]];
    let places = [y.extents[2], y.extents[3]];
    if channels != part * groups || !outs.is_multiple_of(groups) {
        return Status::Shape;
    }
    let share = outs / groups;
    let depth = part * kernel[0] * kernel[1];
    let count = places[0] * places[1];
    let mut held = None;
    let source = if padding == [0, 0] {
        x
    } else {
        let mut tensor = Tensor::empty(
            x.encoding,
            &[
                batch,
                channels,
                x.extents[2] + 2 * padding[0],
                x.extents[3] + 2 * padding[1],
            ],
        );
        step!(__pad(tensor.out(), x, padding[0], padding[1], 0.0));
        held.insert(tensor).view()
    };
    let mut packed = None;
    let kernels = if weight.is_contiguous() {
        weight
    } else {
        let mut tensor = Tensor::empty(weight.encoding, weight.sizes());
        step!(Copies::<{ Rounding::Kept }>::copy(tensor.out(), weight));
        packed.insert(tensor).view()
    };
    // The planes of `y` one after the other: each group of outputs one
    // product `kernels · columns` straight into its planes, the columns each
    // depth one row of places, copied a run of places at a time.
    let planes = y.strides[3] == 1 && y.strides[2] == places[1] as isize;
    if planes {
        let mut columns = Tensor::empty(
            x.encoding,
            &[batch, part, kernel[0], kernel[1], places[0], places[1]],
        );
        for group in 0..groups {
            let window = windows(
                source.slice(1, group * part, (group + 1) * part, 1),
                places,
                [kernel, stride, dilation],
            )
            .permute(&[0, 1, 4, 5, 2, 3]);
            step!(Copies::<{ Rounding::Kept }>::copy(columns.out(), window));
            let outputs = y.slice(1, group * share, (group + 1) * share, 1);
            let outputs = outputs.strided(
                0,
                &[batch, share, count],
                &[outputs.strides[0], outputs.strides[1], 1],
            );
            let shift = bias.map(|bias| {
                bias.slice(0, group * share, (group + 1) * share, 1)
                    .view(&[1, share, 1])
                    .expand(&[batch, share, count])
            });
            step!(Products::<{ Summation::Single }>::gemm(
                outputs,
                kernels
                    .slice(0, group * share, (group + 1) * share, 1)
                    .shape(&[1, share, depth]),
                columns.view().shape(&[batch, depth, count]),
                shift,
                1.0,
            ));
        }
        return Status::Done;
    }
    let mut columns = Tensor::empty(
        x.encoding,
        &[batch, places[0], places[1], part, kernel[0], kernel[1]],
    );
    let mut product = Tensor::empty(Code::F32, &[batch, count, share]);
    for group in 0..groups {
        let window = windows(
            source.slice(1, group * part, (group + 1) * part, 1),
            places,
            [kernel, stride, dilation],
        )
        .permute(&[0, 2, 3, 1, 4, 5]);
        step!(Copies::<{ Rounding::Kept }>::copy(columns.out(), window));
        let shift = bias
            .map(|bias| bias.slice(0, group * share, (group + 1) * share, 1));
        step!(Products::<{ Summation::Single }>::gemm(
            product.out(),
            columns.view().shape(&[batch, count, depth]),
            kernels
                .slice(0, group * share, (group + 1) * share, 1)
                .shape(&[share, depth])
                .transpose(0, 1),
            shift,
            1.0,
        ));
        step!(Copies::<{ Rounding::Kept }>::copy(
            y.slice(1, group * share, (group + 1) * share, 1),
            product
                .view()
                .shape(&[batch, places[0], places[1], share])
                .permute(&[0, 3, 1, 2]),
        ));
    }
    Status::Done
}

/// The body of [`__gated_silu`], `act_fn(gate_proj(x)) * up_proj(x)` of
/// `LlamaMLP` composed of the functions of this set.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn gated_silu_entry(y: Operand, gate: Operand, up: Operand) -> Status {
    if let Some(road) = gated_road::<{ Activation::Silu }>(&y, &gate, &up) {
        // SAFETY: every operand names memory its caller holds for its role.
        return unsafe { road(&y, &gate, &up, [0.0; 2]) };
    }
    let mut act = Tensor::empty(y.encoding, gate.sizes());
    step!(Maps::<{ Unary::Silu }, { Width::Single }>::map(
        act.out(),
        gate,
        0.0,
        0.0,
    ));
    Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        y,
        act.view(),
        Some(up),
        0.0,
        1.0,
    )
}

/// The activation of a gated row road.
#[cfg(feature = "alloc")]
#[derive(Copy, Debug, ::core::marker::ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
enum Activation {
    /// `silu(gate) · up`: [`__gated_silu`].
    Silu,
    /// The clamped SwiGLU of a GPT-OSS expert: [`__gated_clamped`].
    Clamped,
}

/// One road of the rows of a gated activation, with the `alpha` and the
/// `limit` of a clamped one.
#[cfg(feature = "alloc")]
type Gated = unsafe fn(&Operand, &Operand, &Operand, [f32; 2]) -> Status;

/// The row road of the gated activation `ACT` where `gate`, `up` and `y`
/// hold rows of one extent along a last axis of stride one in binary32 or
/// BF16, else none.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn gated_road<const ACT: Activation>(
    y: &Operand,
    gate: &Operand,
    up: &Operand,
) -> Option<Gated> {
    let last = y.rank.max(1) - 1;
    let shaped = y.rank > 0
        && gate.rank == y.rank
        && up.rank == y.rank
        && y.strides[last] == 1
        && (0..y.rank).all(|axis| {
            gate.extents[axis] == y.extents[axis]
                && up.extents[axis] == y.extents[axis]
        })
        && y.extents[last] > 0;
    let lined = [gate, up].iter().all(|view| view.strides[last] == 1);
    // The gate and the up projection of one tensor in turn along the last
    // axis, the up projection one element past the gate.
    let (size, _) = element(gate.encoding);
    let paired = gate.encoding == up.encoding
        && [gate, up].iter().all(|view| view.strides[last] == 2)
        && self::same(&gate.strides[..last], &up.strides[..last])
        && up.address == gate.address + size as u64;
    if !shaped || !(lined || paired) {
        return None;
    }
    match (gate.encoding, up.encoding, y.encoding, paired) {
        (Code::Bf16, Code::Bf16, Code::Bf16, false)
            if matches!(ACT, Activation::Silu)
                && self::apart(y, [gate, up]) =>
        {
            Some(gated_lines)
        }
        (Code::Bf16, Code::Bf16, Code::Bf16, false) => {
            Some(gated_rows::<ACT, Brain, Brain, Brain, false>)
        }
        (Code::Bf16, Code::Bf16, Code::Bf16, true) => {
            Some(gated_rows::<ACT, Brain, Brain, Brain, true>)
        }
        (Code::F32, Code::Bf16, Code::Bf16, false) => {
            Some(gated_rows::<ACT, Single, Brain, Brain, false>)
        }
        (Code::F32, Code::F32, Code::F32, false) => {
            Some(gated_rows::<ACT, Single, Single, Single, false>)
        }
        (Code::F32, Code::F32, Code::F32, true) => {
            Some(gated_rows::<ACT, Single, Single, Single, true>)
        }
        _ => None,
    }
}

/// The row road of [`__gated_silu`] and [`__gated_clamped`], one pass over
/// runs of sixteen elements of the gate and of `up`, each step narrowed
/// into the encoding of `y` where the composition narrows it: the SiLU in
/// binary32 operations as the row road of [`__map`] takes it, times `up`,
/// the bits [`gated_silu_entry`] writes; the clamps through
/// [`vector::Name::F32x16Lt`] and
/// [`vector::Name::F32x16Bitselect`], the product by `alpha`, the sigmoid
/// `1 / (1 + exp(-s))` of the exponential of sixteen lanes, the products and
/// the shift of `up` as [`gated_clamped_entry`] takes them.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn gated_rows<
    const ACT: Activation,
    G: Element,
    U: Element,
    Y: Element,
    const PAIRED: bool,
>(
    y: &Operand,
    gate: &Operand,
    up: &Operand,
    [alpha, limit]: [f32; 2],
) -> Status {
    let last = y.rank - 1;
    let width = y.extents[last];
    let narrow = Y::BRAIN;
    let narrowed = |lanes: F32x16| match narrow {
        true => vector::Map::<{ vector::Name::F32x16RoundBf16 }>::map(lanes),
        false => lanes,
    };
    let below = |bound: F32x16, lanes: F32x16| {
        let under = vector::Compare::<{ vector::Name::F32x16Lt }>::compare(
            lanes, bound,
        );
        vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
            lanes, bound, under,
        )
    };
    let above = |bound: F32x16, lanes: F32x16| {
        let over = vector::Compare::<{ vector::Name::F32x16Lt }>::compare(
            bound, lanes,
        );
        vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
            lanes, bound, over,
        )
    };
    let mul = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Mul }>::zip(a, b)
    };
    let raise = |lanes: F32x16| {
        let negated = vector::Zip::<{ vector::Name::F32x16Sub }>::zip(
            [-0.0; VECTOR],
            lanes,
        );
        vector::Map::<{ vector::Name::F32x16Exp }>::map(negated)
    };
    let denominator = |lanes: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(
            [1.0; VECTOR],
            raise(lanes),
        )
    };
    let quotient = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Div }>::zip(a, b)
    };
    // The bases as values of the loops, so no store of a run reads them
    // again from the operands.
    let [gate_base, up_base, y_base] = [gate, up, y].map(|view| view.base());
    let mut index = [0_usize; RANK];
    loop {
        let at = &index[..y.rank];
        let (from, by, to) = (gate.offset(at), up.offset(at), y.offset(at));
        let read = |start: usize, count: usize| {
            let offset = start as isize;
            // SAFETY: the caller holds every element of the gate and of the
            // up projection, in turn along the row where PAIRED holds.
            unsafe {
                match PAIRED {
                    true => {
                        taken_pairs::<G>(gate_base, from + 2 * offset, count)
                    }
                    // Each run one read of its slice, as `taken` reads a run
                    // one after the other, with no test of its count.
                    false => [
                        G::part(gate_base, from + offset, count),
                        U::part(up_base, by + offset, count),
                    ],
                }
            }
        };
        // The exponentials of the SiLU of a block of runs raised first, the
        // quotients and the products after them: each chain shorter, the
        // same operations in the same order. One body for the blocks of
        // whole runs, the count a constant so each read and store spans its
        // run with no mask, and one for the last block.
        macro_rules! blocks {
            ($blocks:expr, $span:expr, $first:expr, $count:expr) => {
                for block in $blocks {
                    let end = width.min(block + $span);
                    let mut raised = [[0.0_f32; VECTOR]; RAISED];
                    if matches!(ACT, Activation::Silu) {
                        // One counter over the runs of the block, so the
                        // loop tests one bound.
                        let runs = (end - block).div_ceil(VECTOR).min(RAISED);
                        for run in 0..runs {
                            let start = block + run * VECTOR;
                            let [value, _] = read(start, $first(start));
                            raised[run] = raise(value);
                        }
                    }
                    for (run, start) in (block..end).step_by(VECTOR).enumerate()
                    {
                        let count = $count(start);
                        let offset = start as isize;
                        let [value, ups] = read(start, count);
                        let out = match ACT {
                            Activation::Silu => {
                                let below = vector::Zip::<
                                    { vector::Name::F32x16Add },
                                >::zip(
                                    [1.0; VECTOR], raised[run]
                                );
                                let act = narrowed(quotient(value, below));
                                mul(act, ups)
                            }
                            Activation::Clamped => {
                                let gated =
                                    narrowed(below([limit; VECTOR], value));
                                let upper = narrowed(below(
                                    [limit; VECTOR],
                                    above([-limit; VECTOR], ups),
                                ));
                                let scaled =
                                    narrowed(mul(gated, [alpha; VECTOR]));
                                let sigmoid = narrowed(quotient(
                                    [1.0; VECTOR],
                                    denominator(scaled),
                                ));
                                let glu = narrowed(mul(gated, sigmoid));
                                let shifted = narrowed(vector::Zip::<
                                    { vector::Name::F32x16Add },
                                >::zip(
                                    upper, [1.0; VECTOR]
                                ));
                                mul(shifted, glu)
                            }
                        };
                        // SAFETY: the caller holds the row of Y for writing.
                        unsafe { Y::store(y_base, to + offset, out, count) };
                    }
                }
            };
        }
        let part = |start: usize| VECTOR.min(width - start);
        let span = RAISED * VECTOR;
        let whole = width / span * span;
        match ACT {
            // The SiLU keeps the count of each run in both passes: its whole
            // blocks of a constant count in both passes, of sixteen runs or
            // of eight, ran 1.2-1.3 x slower (fewer instructions, IPC 5.1 ->
            // 3.6), and in the second pass alone 1.4 x slower.
            Activation::Silu => {
                blocks!((0..width).step_by(span), span, part, part);
            }
            Activation::Clamped => {
                blocks!((0..whole).step_by(span), span, part, |_| VECTOR);
                blocks!((whole..width).step_by(span), span, part, part);
            }
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Status::Done;
        }
    }
}

/// The SiLU row road of [`__gated_silu`] over BFloat16 rows of the gate and
/// the up projection one element after the other into BFloat16 rows of `y`
/// apart from them: each block of [`PASSED`] elements of a row through
/// [`vector::Name::Bf16x64SiluRaise`] first, then through
/// [`vector::Name::Bf16x64SiluGated`], the bits [`gated_rows`] writes.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
unsafe fn gated_lines(
    y: &Operand,
    gate: &Operand,
    up: &Operand,
    _: [f32; 2],
) -> Status {
    let last = y.rank - 1;
    let width = y.extents[last];
    let [y_base, gate_base, up_base] = [y, gate, up].map(|view| view.base());
    let mut raised = [0.0_f32; PASSED];
    let mut index = [0_usize; RANK];
    loop {
        let at = &index[..y.rank];
        let (to, from, by) = (y.offset(at), gate.offset(at), up.offset(at));
        // SAFETY: the caller holds the rows of the gate and of the up
        // projection, one element after the other, and the row of `y` for
        // writing, apart from both.
        let (row, gates, ups) = unsafe {
            (
                slice::from_raw_parts_mut(
                    y_base.offset(2 * to).cast::<u16>(),
                    width,
                ),
                slice::from_raw_parts(
                    gate_base.offset(2 * from).cast::<u16>(),
                    width,
                ),
                slice::from_raw_parts(
                    up_base.offset(2 * by).cast::<u16>(),
                    width,
                ),
            )
        };
        // A block in two passes, the exponentials of every element of the
        // block first, then the quotients and the products: each chain
        // shorter, the same operations in the same order.
        for block in (0..width).step_by(PASSED) {
            let end = width.min(block + PASSED);
            let raised = &mut raised[..end - block];
            vector::Raised::<{ vector::Name::Bf16x64SiluRaise }>::raised(
                raised,
                &gates[block..end],
            );
            vector::GatedRaised::<{ vector::Name::Bf16x64SiluGated }>::gated_raised(
                &mut row[block..end],
                &gates[block..end],
                raised,
                &ups[block..end],
            );
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Status::Done;
        }
    }
}

/// The elements of a block of [`gated_lines`] whose exponentials it raises
/// before their quotients.
#[cfg(feature = "alloc")]
const PASSED: usize = 256;

/// Whether the bytes `y` spans lie apart from those of each of `views`,
/// every stride of the three not negative.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn apart(y: &Operand, views: [&Operand; 2]) -> bool {
    let span = |view: &Operand| {
        let (size, _) = element(view.encoding);
        let reach = (0..view.rank)
            .map(|axis| (view.extents[axis] as isize - 1) * view.strides[axis])
            .sum::<isize>();
        let first = view.address as usize;
        (first, first + (reach as usize + 1) * size)
    };
    let forward =
        |view: &Operand| view.strides[..view.rank].iter().all(|&s| s >= 0);
    let (begin, end) = span(y);
    forward(y)
        && views.iter().all(|view| {
            let (first, past) = span(view);
            forward(view) && (end <= first || past <= begin)
        })
}

/// The runs of sixteen elements of a block of [`gated_rows`] whose SiLU
/// exponentials it raises before their quotients.
#[cfg(feature = "alloc")]
const RAISED: usize = 16;

/// The body of [`__gated_clamped`], `GptOssExperts._apply_gate` composed of
/// the functions of this set: `gate.clamp(max=limit)`,
/// `up.clamp(-limit, limit)`, `glu = gate · sigmoid(gate · α)`, then
/// `(up + 1) · glu`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn gated_clamped_entry(
    y: Operand,
    gate: Operand,
    up: Operand,
    alpha: f64,
    limit: f64,
) -> Status {
    if let Some(road) = gated_road::<{ Activation::Clamped }>(&y, &gate, &up) {
        let [alpha, limit] = [alpha, limit]
            .map(|value| rounded::<{ Width::Single }>(value) as f32);
        // SAFETY: every operand names memory its caller holds for its role.
        return unsafe { road(&y, &gate, &up, [alpha, limit]) };
    }
    let tensor = || Tensor::empty(y.encoding, y.sizes());
    // 교시 (machine-npu 검증 w50b = w49j 의 GPT-OSS 판): 공식 expert Gated 행은 EXEC 0x2b 로 이어지는 Main 들 안에서 넓게 두고
    // 마지막에 한 번 BF16 으로 반올림한다; scaled·sigmoid·glu·shifted 를 F32 로 둔다 (clamp 는 BF16 그대로 정확).
    let wide = || Tensor::empty(Code::F32, y.sizes());
    let mut clamped_gate = tensor();
    step!(Maps::<{ Unary::Clamp }, { Width::Single }>::map(
        clamped_gate.out(),
        gate,
        f64::NAN,
        limit,
    ));
    let mut clamped_up = tensor();
    step!(Maps::<{ Unary::Clamp }, { Width::Single }>::map(
        clamped_up.out(),
        up,
        -limit,
        limit,
    ));
    let mut scaled = wide();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        scaled.out(),
        clamped_gate.view(),
        None,
        alpha,
        1.0,
    ));
    let mut sigmoid = wide();
    step!(Maps::<{ Unary::Sigmoid }, { Width::Single }>::map(
        sigmoid.out(),
        scaled.view(),
        0.0,
        0.0,
    ));
    let mut glu = wide();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        glu.out(),
        clamped_gate.view(),
        Some(sigmoid.view()),
        0.0,
        1.0,
    ));
    let mut shifted = wide();
    step!(Zips::<{ Binary::Add }, { Width::Single }>::zip(
        shifted.out(),
        clamped_up.view(),
        None,
        1.0,
        1.0,
    ));
    Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        y,
        shifted.view(),
        Some(glu.view()),
        0.0,
        1.0,
    )
}

/// The body of [`__rotary_halves`] and [`__rotary_interleaved`], the export
/// branch of `_apply_rotary_emb`
/// composed of the functions of this set: `z` `[..., heads, rotary_dim]`
/// split into its channel pairs (interleaved, or the two halves), the
/// matrices `[..., rotary_dim / 2, 2, 2]` and the pairs brought into
/// batches, their batched product, and the turned pairs written back into
/// the channel order of `z`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_entry<const PAIRING: Pairing>(
    y: Operand,
    z: Operand,
    matrices: Operand,
) -> Status {
    if let Some(status) = turn_rows::<PAIRING>(&y, &z, &matrices) {
        return status;
    }
    let rank = z.rank;
    let width = z.extents[rank - 1];
    let pair_dim = width / 2;
    let split = match PAIRING {
        Pairing::Interleaved => z.split_last(pair_dim, 2),
        Pairing::Halves => z
            .split_last(2, pair_dim)
            .map(|z| z.transpose(rank - 1, rank)),
    };
    let Some(z) = split else {
        return Status::Shape;
    };
    let heads = z.extents[z.rank - 3];
    let Some(batches) = z.sizes()[..z.rank - 3]
        .iter()
        .try_fold(1_usize, |count, &extent| count.checked_mul(extent))
        .and_then(|positions| positions.checked_mul(pair_dim))
    else {
        return Status::Shape;
    };
    let mut held = Tensor::empty(z.encoding, matrices.sizes());
    step!(Copies::<{ Rounding::Kept }>::copy(held.out(), matrices));
    let held = held.reshaped(&[batches, 2, 2]);
    let transposed = z
        .transpose(z.rank - 2, z.rank - 3)
        .transpose(z.rank - 1, z.rank - 2);
    let mut columns = Tensor::empty(z.encoding, transposed.sizes());
    step!(Copies::<{ Rounding::Kept }>::copy(
        columns.out(),
        transposed
    ));
    let columns = columns.reshaped(&[batches, 2, heads]);
    let mut rotated = Tensor::empty(z.encoding, &[batches, 2, heads]);
    step!(Products::<{ Summation::Single }>::gemm(
        rotated.out(),
        held.view(),
        columns.view(),
        None,
        1.0,
    ));
    let mut folded = z.sizes()[..z.rank - 3].to_vec();
    folded.extend_from_slice(&[pair_dim, 2, heads]);
    let rotated = rotated
        .view()
        .view(&folded)
        .transpose(z.rank - 1, z.rank - 2)
        .transpose(z.rank - 2, z.rank - 3);
    match PAIRING {
        Pairing::Interleaved => {
            Copies::<{ Rounding::Kept }>::copy(y.view(z.sizes()), rotated)
        }
        Pairing::Halves => {
            let mut stacked = z.sizes().to_vec();
            stacked.swap(rank - 1, rank);
            Copies::<{ Rounding::Kept }>::copy(
                y.view(&stacked),
                rotated.transpose(rank - 1, rank),
            )
        }
    }
}

/// The row road of [`__rotary_halves`] and [`__rotary_interleaved`] where
/// `z` holds BF16 heads of `rotary_dim` channels at stride one, `y` the
/// contiguous BF16 answer of the extents of `z`, and `matrices` the 2×2
/// matrices of every place and pair one after the other in BF16 or
/// binary32: each pair of each head turned by the matrix of its place and
/// pair as the batched product of the composition sums it, `(0 + m[r][0] ·
/// x₀) + m[r][1] · x₁` rounded to binary32 at each step over the matrix
/// narrowed into BF16 as the composition copies it, then narrowed once;
/// `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn turn_rows<const PAIRING: Pairing>(
    y: &Operand,
    z: &Operand,
    matrices: &Operand,
) -> Option<Status> {
    let rank = z.rank;
    let lead = rank.checked_sub(2)?;
    let (heads, width) = (z.extents[lead], z.extents[rank - 1]);
    let pair_dim = width / 2;
    let places: usize = z.extents[..lead].iter().product();
    let served = width > 0
        && width.is_multiple_of(2)
        && z.encoding == Code::Bf16
        && y.encoding == Code::Bf16
        && z.strides[rank - 1] == 1
        && y.is_contiguous()
        && y.count() == z.count()
        && matrices.is_contiguous()
        && matrices.count() == places * pair_dim * 4
        && matches!(matrices.encoding, Code::Bf16 | Code::F32);
    if !served {
        return None;
    }
    let brain = matrices.encoding == Code::Bf16;
    let matrix = |at: isize| match brain {
        // SAFETY: the caller holds every matrix.
        true => unsafe { Brain::read(matrices.base(), at) },
        false => {
            // SAFETY: the caller holds every matrix.
            let value = unsafe { Single::read(matrices.base(), at) };
            let bits = <lane::Bf16 as lane::Encoding>::narrow(value);
            f32::from_bits(u32::from(bits) << 16)
        }
    };
    let mut index = [0_usize; RANK];
    for place in 0..places {
        let from = z.offset(&index[..rank]);
        let first = (place * pair_dim * 4) as isize;
        for run in 0..pair_dim.div_ceil(VECTOR) {
            let lanes = match brain {
                // SAFETY: the caller holds every matrix.
                true => unsafe {
                    pair_brains(matrices.base(), first, pair_dim, run)
                },
                false => pair_lanes(matrix, first, pair_dim, run),
            };
            for head in 0..heads {
                let row = from + head as isize * z.strides[lead];
                let to = ((place * heads + head) * width) as isize;
                // SAFETY: the caller holds the head of Z and Y for writing.
                unsafe {
                    turn_run::<PAIRING>(
                        [z.base(), y.base()],
                        [row, to],
                        lanes,
                        run,
                        pair_dim,
                    );
                }
            }
        }
        advance(&mut index[..lead], &z.extents[..lead]);
    }
    Some(Status::Done)
}

/// The four elements of the 2×2 matrices of the run `run` of sixteen pairs
/// of one place, the matrices one after the other from `first` on as `read`
/// reads them, each element one vector of the vector set, a pair past
/// `pairs` zero.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn pair_lanes(
    read: impl Fn(isize) -> f32,
    first: isize,
    pairs: usize,
    run: usize,
) -> [F32x16; 4] {
    array::from_fn(|element| {
        array::from_fn(|lane| {
            let pair = run * VECTOR + lane;
            match pair < pairs {
                true => read(first + (4 * pair + element) as isize),
                false => 0.0,
            }
        })
    })
}

/// The sixteen words of 32 bits from the byte `offset` of `base` on: one
/// [`Element::lanes`] of [`Single`] where they lie on four-byte bounds,
/// else one read of their bytes.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn words(base: *const u8, offset: isize) -> I32x16 {
    // SAFETY: the caller holds the 64 bytes; both are sixteen lanes of four
    // bytes.
    unsafe {
        let at = base.offset(offset);
        match (at as usize).is_multiple_of(4) {
            true => transmute::<F32x16, I32x16>(Single::lanes(at, 0)),
            false => transmute::<[u8; 4 * VECTOR], I32x16>(bytes::<
                { 4 * VECTOR },
            >(at, 0)),
        }
    }
}

/// The BF16 element in the low half and the one in the high half of each
/// word of `words` as binary32: the word times 2^16 and its high half.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn word_halves(words: I32x16) -> [F32x16; 2] {
    let low = vector::Zip::<{ vector::Name::I32x16Mul }>::zip(
        words,
        [1 << 16; VECTOR],
    );
    // SAFETY: both are sixteen lanes of four bytes.
    let [low, words] =
        [low, words].map(|it| unsafe { transmute::<I32x16, F32x16>(it) });
    let high =
        vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(
            words,
            [0.0; VECTOR],
            [-1 << 16; VECTOR],
        );
    [low, high]
}

/// [`pair_lanes`] of the BF16 matrices from the element `first` of `base`
/// on: a whole run of sixteen pairs in two reads of its 128 bytes, the
/// words of the first rows and of the second rows of its matrices apart
/// ([`vector::Name::I32x16Evens`], [`vector::Name::I32x16Odds`]) and each
/// word in its [`word_halves`]; a run past `pairs` as [`pair_lanes`] reads it.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn pair_brains(
    base: *const u8,
    first: isize,
    pairs: usize,
    run: usize,
) -> [F32x16; 4] {
    let start = run * VECTOR;
    if start + VECTOR > pairs {
        // SAFETY: the caller holds every matrix.
        let read = |at: isize| unsafe { Brain::read(base, at) };
        return pair_lanes(read, first, pairs, run);
    }
    let at = (first + 4 * start as isize) * 2;
    // SAFETY: the caller holds the 64 elements of the run, 128 bytes.
    let [low, high] = [0, 1].map(|half| unsafe { words(base, at + 64 * half) });
    let [m00, m01] = word_halves(
        vector::Zip::<{ vector::Name::I32x16Evens }>::zip(low, high),
    );
    let [m10, m11] = word_halves(
        vector::Zip::<{ vector::Name::I32x16Odds }>::zip(low, high),
    );
    [m00, m01, m10, m11]
}

/// Turns the run `run` of sixteen pairs of one BF16 head of `pairs` pairs
/// from the element `from` of `x` into the element `to` of `y` by its four
/// lanes `m` ([`pair_lanes`]): `(0 + m[r][0] · x₀) + m[r][1] · x₁` in
/// binary32 operations of the vector set, rounded at each step as the
/// batched product of the composition sums it, then narrowed once; the
/// pairs of `PAIRING`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn turn_run<const PAIRING: Pairing>(
    [x, y]: [*mut u8; 2],
    [from, to]: [isize; 2],
    m: [F32x16; 4],
    run: usize,
    pairs: usize,
) {
    let add = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(a, b)
    };
    let mul = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Mul }>::zip(a, b)
    };
    let first = run * VECTOR;
    let count = VECTOR.min(pairs - first);
    let at = first as isize;
    let whole = count == VECTOR;
    // SAFETY: the caller holds the head of X.
    let [x0, x1] = unsafe {
        match PAIRING {
            Pairing::Halves => [
                taken::<Brain>(x, from + at, 1, count),
                taken::<Brain>(x, from + at + pairs as isize, 1, count),
            ],
            Pairing::Interleaved if whole => {
                word_halves(words(x, (from + 2 * at) * 2))
            }
            Pairing::Interleaved => [0, 1].map(|odd| {
                array::from_fn(|lane| match lane < count {
                    true => {
                        Brain::read(x, from + 2 * (at + lane as isize) + odd)
                    }
                    false => 0.0,
                })
            }),
        }
    };
    let low = add(add([0.0; VECTOR], mul(m[0], x0)), mul(m[1], x1));
    let high = add(add([0.0; VECTOR], mul(m[2], x0)), mul(m[3], x1));
    // SAFETY: the caller holds the head of Y for writing.
    unsafe {
        match PAIRING {
            Pairing::Halves => {
                Brain::store(y, to + at, low, count);
                Brain::store(y, to + at + pairs as isize, high, count);
            }
            Pairing::Interleaved if whole => {
                let bits = vector::Narrow::<
                    { vector::Name::F32x16NarrowBf16Pairs },
                >::narrow(low, high);
                y.offset((to + 2 * at) * 2)
                    .cast::<U16x32>()
                    .write_unaligned(bits);
            }
            Pairing::Interleaved => {
                let mixed: [f32; 2 * VECTOR] =
                    array::from_fn(|k| match k % 2 {
                        0 => low[k / 2],
                        _ => high[k / 2],
                    });
                let written = 2 * count;
                Brain::run(y, to + 2 * at, &mixed[..written.min(VECTOR)]);
                if written > VECTOR {
                    Brain::run(
                        y,
                        to + 2 * at + VECTOR as isize,
                        &mixed[VECTOR..written],
                    );
                }
            }
        }
    }
}

/// The body of [`__rotary_heads_halves`] and
/// [`__rotary_heads_interleaved`], `RotaryEmbeddingOp` on one of the query
/// and the key: `x.view(*x.shape[:-1], -1, head_size)`, its first
/// `rotary_dim` channels turned by [`Layers::rotary`], the rest passed, and
/// `torch.cat((x_rot, x_pass), dim=-1)` into `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_heads_entry<const PAIRING: Pairing>(
    y: Operand,
    x: Operand,
    matrices: Operand,
    head_size: usize,
    rotary_dim: usize,
) -> Status {
    let last = x.rank - 1;
    let Some(heads) = x.extents[last].checked_div(head_size) else {
        return Status::Shape;
    };
    let Some(x) = x.split_last(heads, head_size) else {
        return Status::Shape;
    };
    // Every channel turned: the join of the turned heads alone is the turn
    // into `y`.
    if rotary_dim == head_size && y.encoding == x.encoding {
        return Layers::rotary::<PAIRING>(y.view(x.sizes()), x, matrices);
    }
    let x_rot = x.slice(last + 1, 0, rotary_dim, 1);
    let mut turned = Tensor::empty(x_rot.encoding, x_rot.sizes());
    step!(Layers::rotary::<PAIRING>(turned.out(), x_rot, matrices));
    let x_pass = x.slice(last + 1, rotary_dim, head_size, 1);
    __cat(y.view(x.sizes()), &[turned.view(), x_pass], last + 1)
}

/// The body of [`__rotary_embedding_halves`] and
/// [`__rotary_embedding_interleaved`], `RotaryEmbeddingOp.compute`:
/// `rotary_matrix = cos_sin_cache[positions]`, then [`Layers::rotary_heads`] of
/// the query and of the key.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[expect(
    clippy::too_many_arguments,
    reason = "the operands and the shape of the layer, as the reference \
              passes them"
)]
fn rotary_embedding_entry<const PAIRING: Pairing>(
    query_y: Operand,
    key_y: Operand,
    positions: Operand,
    query: Operand,
    key: Operand,
    table: Operand,
    head_size: usize,
    rotary_dim: usize,
) -> Status {
    // SAFETY: every operand names memory its caller holds for its role.
    let rows = unsafe {
        rotary_rows::<PAIRING>(
            &query_y, &key_y, &positions, &query, &key, &table, head_size,
            rotary_dim,
        )
    };
    if let Some(status) = rows {
        return status;
    }
    let mut gathered = positions.sizes().to_vec();
    gathered.extend_from_slice(&table.sizes()[1..]);
    let mut matrices = Tensor::empty(table.encoding, &gathered);
    step!(Takes::take(matrices.out(), table, 0, positions));
    if rotary_dim != table.extents[1] * 2 {
        return Status::Shape;
    }
    step!(Layers::rotary_heads::<PAIRING>(
        query_y,
        query,
        matrices.view(),
        head_size,
        rotary_dim,
    ));
    Layers::rotary_heads::<PAIRING>(
        key_y,
        key,
        matrices.view(),
        head_size,
        rotary_dim,
    )
}

/// The row road of [`__rotary_embedding_halves`] and
/// [`__rotary_embedding_interleaved`] for BF16 rows of the query, the key and
/// their answers along their last axis, each row the heads of `head_size`
/// channels one after the other, one place of `positions` a row in its
/// order, and a BF16 table of 2×2 matrices one after the other: each pair of
/// `PAIRING` below `rotary_dim` of each head turned by the matrix of its
/// place and pair as [`turn_rows`] turns it, `(0 + m[r][0] · x₀) + m[r][1] ·
/// x₁` rounded to binary32 at each step and narrowed once, the channels past
/// `rotary_dim` copied; a place past the table answers [`Status::Index`]
/// before any write; `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[expect(
    clippy::too_many_arguments,
    reason = "the operands and the shape of the layer, as the reference \
              passes them"
)]
unsafe fn rotary_rows<const PAIRING: Pairing>(
    query_y: &Operand,
    key_y: &Operand,
    positions: &Operand,
    query: &Operand,
    key: &Operand,
    table: &Operand,
    head_size: usize,
    rotary_dim: usize,
) -> Option<Status> {
    let pair_dim = rotary_dim / 2;
    let rows = positions.count();
    let held = |y: &Operand, x: &Operand| {
        let last = x.rank.max(1) - 1;
        x.rank > 0
            && y.rank == x.rank
            && (0..x.rank).all(|axis| y.extents[axis] == x.extents[axis])
            && matches!((x.encoding, y.encoding), (Code::Bf16, Code::Bf16))
            && x.strides[last] == 1
            && y.strides[last] == 1
            && x.extents[last].is_multiple_of(head_size)
            && x.count() == rows * x.extents[last]
    };
    let served = rows > 0
        && head_size > 0
        && rotary_dim > 0
        && rotary_dim.is_multiple_of(2)
        && rotary_dim <= head_size
        && positions.integral()
        && table.rank == 4
        && matches!(table.encoding, Code::Bf16)
        && self::same(&table.extents[1..4], &[pair_dim, 2, 2])
        && self::same(&table.strides[1..4], &[4, 2, 1])
        && table.strides[0] == 4 * pair_dim as isize
        && held(query_y, query)
        && held(key_y, key);
    if !served {
        return None;
    }
    let extent = table.extents[0] as i64;
    let mut places = Vec::with_capacity(rows);
    let mut at = [0_usize; RANK];
    loop {
        // SAFETY: the caller holds every element of the positions.
        let place = unsafe {
            decode_integer(
                positions.encoding,
                positions.base(),
                positions.offset(&at[..positions.rank]),
            )
        };
        let place = if place < 0 { place + extent } else { place };
        if place < 0 || place >= extent {
            return Some(Status::Index);
        }
        places.push(place as usize);
        if !advance(
            &mut at[..positions.rank],
            &positions.extents[..positions.rank],
        ) {
            break;
        }
    }
    let turn = |y: &Operand, x: &Operand| {
        let last = x.rank - 1;
        let width = x.extents[last];
        let mut index = [0_usize; RANK];
        for &place in &places {
            let from = x.offset(&index[..x.rank]);
            let to = y.offset(&index[..y.rank]);
            let matrix = (place * pair_dim * 4) as isize;
            for run in 0..pair_dim.div_ceil(VECTOR) {
                // SAFETY: the caller holds the table.
                let lanes =
                    unsafe { pair_brains(table.base(), matrix, pair_dim, run) };
                for head in (0..width).step_by(head_size) {
                    let (from, to) = (from + head as isize, to + head as isize);
                    // SAFETY: the caller holds the rows of X and of Y.
                    unsafe {
                        turn_run::<PAIRING>(
                            [x.base(), y.base()],
                            [from, to],
                            lanes,
                            run,
                            pair_dim,
                        );
                    }
                }
            }
            for head in (0..width).step_by(head_size) {
                let (from, to) = (from + head as isize, to + head as isize);
                let passed = (head_size - rotary_dim) * 2;
                let rotary = rotary_dim as isize;
                // SAFETY: the caller holds both rows, the channels past
                // `rotary_dim` of each head inside them.
                unsafe {
                    ptr::copy(
                        x.base().offset((from + rotary) * 2),
                        y.base().offset((to + rotary) * 2),
                        passed,
                    );
                }
            }
            advance(&mut index[..last], &x.extents[..last]);
        }
    };
    turn(query_y, query);
    turn(key_y, key);
    Some(Status::Done)
}

/// The body of [`__rotary_cos_sin`], `apply_rotary_pos_emb` of the
/// `transformers` decoders: the 2×2 matrices `[[cos, −sin], [sin, cos]]`
/// of `cos` and `sin` `[batch, positions, rotary_dim / 2]`, then
/// [`__rotary_halves`] of `x` `[batch, heads, positions, rotary_dim]` in its
/// position-major order and the answer back into the head order of `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_cos_sin_entry(
    y: Operand,
    x: Operand,
    cos: Operand,
    sin: Operand,
) -> Status {
    if let Some(status) = cos_sin_rows(&y, &x, &cos, &sin) {
        return status;
    }
    let [batch, positions, pairs] =
        [cos.extents[0], cos.extents[1], cos.extents[2]];
    let mut negative = Tensor::empty(Code::Bf16, sin.sizes());
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        negative.out(),
        sin,
        None,
        -1.0,
        1.0,
    ));
    let mut first = Tensor::empty(Code::Bf16, &[batch, positions, pairs, 2]);
    step!(__cat(
        first.out(),
        &[cos.unsqueeze(3), negative.view().unsqueeze(3)],
        3,
    ));
    let mut second = Tensor::empty(Code::Bf16, &[batch, positions, pairs, 2]);
    step!(__cat(
        second.out(),
        &[sin.unsqueeze(3), cos.unsqueeze(3)],
        3
    ));
    let mut matrices =
        Tensor::empty(Code::Bf16, &[batch, positions, pairs, 2, 2]);
    step!(__cat(
        matrices.out(),
        &[first.view().unsqueeze(3), second.view().unsqueeze(3)],
        3,
    ));
    let z = x.transpose(1, 2);
    let mut rotated = Tensor::empty(z.encoding, z.sizes());
    step!(__rotary_halves(rotated.out(), z, matrices.view()));
    Copies::<{ Rounding::Kept }>::copy(y, rotated.view().transpose(1, 2))
}

/// The row road of [`__rotary_cos_sin`] where `x` and `y` hold BF16 heads
/// `[batch, heads, positions, rotary_dim]` of stride one along the
/// channels and `cos` and `sin` BF16 rows `[batch, positions, rotary_dim /
/// 2]` of stride one: each run of sixteen pairs of each head turned by the
/// matrices `[[cos, −sin], [sin, cos]]` of its place as the batched product
/// of the composition sums them, `(0 + cos · x₀) + (−sin) · x₁` and `(0 +
/// sin · x₀) + cos · x₁` rounded to binary32 at each step and narrowed once;
/// `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn cos_sin_rows(
    y: &Operand,
    x: &Operand,
    cos: &Operand,
    sin: &Operand,
) -> Option<Status> {
    let pairs = cos.extents[2];
    let served = x.rank == 4
        && y.rank == 4
        && cos.rank == 3
        && sin.rank == 3
        && [x, y, cos, sin]
            .iter()
            .all(|view| view.encoding == Code::Bf16)
        && (0..4).all(|axis| y.extents[axis] == x.extents[axis])
        && (0..3).all(|axis| sin.extents[axis] == cos.extents[axis])
        && x.extents[0] == cos.extents[0]
        && x.extents[2] == cos.extents[1]
        && x.extents[3] == 2 * pairs
        && pairs > 0
        && x.strides[3] == 1
        && y.strides[3] == 1
        && cos.strides[2] == 1
        && sin.strides[2] == 1;
    if !served {
        return None;
    }
    let add = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Add }>::zip(a, b)
    };
    let mul = |a: F32x16, b: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Mul }>::zip(a, b)
    };
    let mut index = [0_usize; RANK];
    loop {
        let [batch, _, place] = [index[0], index[1], index[2]];
        let (from, to) = (x.offset(&index[..4]), y.offset(&index[..4]));
        let table = [cos, sin].map(|view| view.offset(&[batch, place, 0]));
        for start in (0..pairs).step_by(VECTOR) {
            let count = VECTOR.min(pairs - start);
            let at = start as isize;
            let half = pairs as isize;
            // SAFETY: the caller holds the tables and the head of X.
            let [c, s, x0, x1] = unsafe {
                [
                    (cos, table[0] + at),
                    (sin, table[1] + at),
                    (x, from + at),
                    (x, from + at + half),
                ]
                .map(|(view, first)| {
                    taken::<Brain>(view.base(), first, 1, count)
                })
            };
            let negative = vector::Zip::<{ vector::Name::F32x16Sub }>::zip(
                [-0.0; VECTOR],
                s,
            );
            let low = add(add([0.0; VECTOR], mul(c, x0)), mul(negative, x1));
            let high = add(add([0.0; VECTOR], mul(s, x0)), mul(c, x1));
            // SAFETY: the caller holds the head of Y for writing.
            unsafe {
                Brain::run(y.base(), to + at, &low[..count]);
                Brain::run(y.base(), to + at + half, &high[..count]);
            }
        }
        if !advance(&mut index[..3], &x.extents[..3]) {
            return Some(Status::Done);
        }
    }
}

/// The body of [`__attention_scores`]: `matmul(query, key.transpose(-2,
/// -1))`, `* scale`, `+ mask`, each a function of this set.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attention_scores_entry(
    scores: Operand,
    query: Operand,
    key: Operand,
    mask: Operand,
    scale: f64,
) -> Status {
    let rank = key.rank;
    let product = product_shape(query, key);
    // A mask of more axes than the scores (the grouped mask of a grouped
    // query over scores of its flat heads) broadcasts past its leading axes
    // of one element.
    let mut mask = mask;
    while mask.rank > scores.rank && mask.extents[0] == 1 {
        mask = Layout::select(mask, 0, 0);
    }
    // Scores of the elements of the product one after the other hold the
    // product, its scale and its mask in place, each element read before
    // its next value lands in it.
    if scores.is_contiguous() && scores.count() == product.iter().product() {
        let products = scores.view(&product);
        step!(Products::<{ Summation::Single }>::gemm(
            products,
            query,
            key.transpose(rank - 2, rank - 1),
            None,
            1.0,
        ));
        if let Some(status) = scaled_masked(&scores, scale, &mask) {
            return status;
        }
        step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
            products, products, None, scale, 1.0,
        ));
        return Zips::<{ Binary::Add }, { Width::Single }>::zip(
            scores,
            scores,
            Some(mask),
            0.0,
            1.0,
        );
    }
    let mut products = Tensor::empty(scores.encoding, &product);
    step!(Products::<{ Summation::Single }>::gemm(
        products.out(),
        query,
        key.transpose(rank - 2, rank - 1),
        None,
        1.0,
    ));
    let mut scaled = Tensor::empty(scores.encoding, &product);
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        scaled.out(),
        products.view(),
        None,
        scale,
        1.0,
    ));
    Zips::<{ Binary::Add }, { Width::Single }>::zip(
        scores,
        scaled.view().view(scores.sizes()),
        Some(mask),
        0.0,
        1.0,
    )
}

/// The scale and the mask of the BF16 scores of [`__attention_scores`] in
/// place in one pass, where the scores lie along their last axis at stride
/// one and the BF16 mask broadcasts to them along its last axis at stride
/// one or over it: each run of sixteen scores times the scale narrowed into
/// BF16 ([`vector::Name::F32x16RoundBf16`]), plus the mask, narrowed once,
/// the bits of the product zip and the sum zip of the composition; `None`
/// for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn scaled_masked(
    scores: &Operand,
    scale: f64,
    mask: &Operand,
) -> Option<Status> {
    let last = scores.rank.checked_sub(1)?;
    let mask = mask.lifted(scores.rank);
    let served = scores.encoding == Code::Bf16
        && mask.encoding == Code::Bf16
        && scores.strides[last] == 1
        && (mask.strides[last] == 1 || mask.extents[last] == 1)
        && self::fits(&mask, scores);
    if !served {
        return None;
    }
    let scale = [rounded::<{ Width::Single }>(scale) as f32; VECTOR];
    let width = scores.extents[last];
    let step = isize::from(mask.extents[last] != 1);
    let mut at = [0_usize; RANK];
    Some(rows(scores, |index| {
        let to = scores.offset(&index[..scores.rank]);
        broadcast(&index[..scores.rank], &mask, &mut at);
        let from = mask.offset(&at[..mask.rank]);
        for start in (0..width).step_by(VECTOR) {
            let count = VECTOR.min(width - start);
            let offset = start as isize;
            // SAFETY: the caller holds the scores and the mask.
            let [x, bias] = unsafe {
                [
                    taken::<Brain>(scores.base(), to + offset, 1, count),
                    taken::<Brain>(
                        mask.base(),
                        from + offset * step,
                        step,
                        count,
                    ),
                ]
            };
            let scaled = vector::Map::<{ vector::Name::F32x16RoundBf16 }>::map(
                vector::Zip::<{ vector::Name::F32x16Mul }>::zip(x, scale),
            );
            let out =
                vector::Zip::<{ vector::Name::F32x16Add }>::zip(scaled, bias);
            // SAFETY: the caller holds the scores for writing.
            unsafe { Brain::store(scores.base(), to + offset, out, count) };
        }
        Status::Done
    }))
}

/// The extents of `query @ key.T`: the extents of `query` with the key
/// count last.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn product_shape(query: Operand, key: Operand) -> Vec<usize> {
    let mut product = query.sizes().to_vec();
    product[query.rank - 1] = key.extents[key.rank - 2];
    product
}

/// The extents of the scores of `y` `[1, positions, heads.., width]` over
/// `keys` keys: `[1, heads.., positions, keys]`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn scores_shape(y: Operand, keys: usize) -> Vec<usize> {
    let rank = y.rank;
    let mut scores = vec![1];
    scores.extend_from_slice(&y.sizes()[2..rank - 1]);
    scores.extend_from_slice(&[y.extents[1], keys]);
    scores
}

/// The body of [`__attend_values`]: `matmul(weights, value)`, then its
/// copy into `y` `[1, positions, heads.., width]` from the head-major order
/// `[1, heads.., positions, width]`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attend_values_entry(y: Operand, weights: Operand, value: Operand) -> Status {
    if let Some(status) = attend_rows(&y, &weights, &value) {
        return status;
    }
    let rank = y.rank;
    let mut product = weights.sizes().to_vec();
    product[weights.rank - 1] = value.extents[value.rank - 1];
    // A `y` of rows one after the other holds the product in its head-major
    // view, each cell written once where the copy would move it.
    let heads = &product[1..product.len() - 2];
    if y.is_contiguous()
        && rank == 4
        && product[0] == 1
        && y.extents[0] == 1
        && y.extents[2] == heads.iter().product::<usize>()
        && y.extents[1] == product[product.len() - 2]
        && y.extents[3] == product[product.len() - 1]
    {
        let mut split = vec![1, y.extents[1]];
        split.extend_from_slice(heads);
        split.push(y.extents[3]);
        let mut order = vec![0];
        order.extend(2..split.len() - 1);
        order.extend([1, split.len() - 1]);
        let major = y.view(&split).permute(&order);
        return Products::<{ Summation::Single }>::gemm(
            major, weights, value, None, 1.0,
        );
    }
    let mut attended = Tensor::empty(y.encoding, &product);
    step!(Products::<{ Summation::Single }>::gemm(
        attended.out(),
        weights,
        value,
        None,
        1.0,
    ));
    let major = scores_shape(y, y.extents[rank - 1]);
    let mut order = vec![0, rank - 2];
    order.extend(1..rank - 2);
    order.push(rank - 1);
    Copies::<{ Rounding::Kept }>::copy(
        y,
        attended.view().view(&major).permute(&order),
    )
}

/// The most channels of a head the row road of [`__attend_values`] holds.
#[cfg(feature = "alloc")]
const ATTENDED: usize = 16 * VECTOR;

/// The most positions of the weights the row road of [`__attend_values`]
/// takes; past them the product of the composition runs faster.
#[cfg(feature = "alloc")]
const ATTEND_POSITIONS: usize = 128;

/// The row road of [`__attend_values`] where `weights` `[1, heads..,
/// positions, keys]` holds binary32 or BF16 rows of stride one of at most
/// [`ATTEND_POSITIONS`] positions, `value`
/// `[1, heads.., keys, width]` BF16 rows of stride one of at most
/// [`ATTENDED`] channels, each head axis of the weights or one broadcast,
/// and `y` `[1, positions, heads.., width]` BF16 rows of stride one: each
/// row of weights over the keys in ascending order, every channel one lane
/// of the vector set summing `weight · value` through
/// [`vector::Name::F32x16Fma`], narrowed once into its place of `y`; the
/// products of the composition, its order of the depths kept, its rounding
/// of each product fused into its sum; `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attend_rows(
    y: &Operand,
    weights: &Operand,
    value: &Operand,
) -> Option<Status> {
    let rank = weights.rank;
    let last = rank.checked_sub(1)?;
    let (keys, width) = (weights.extents[last], value.extents[last]);
    let heads = 1..rank.checked_sub(2)?;
    // A banded product the composition sums on its panel road keeps the
    // ascending order of the keys.
    let banded =
        attend_banded(weights, value, keys) && !attend_panel(weights, value);
    // The heads of a rank-4 `y` hold the head axes of the weights one after
    // the other, as the composition views them.
    let flat = y.rank == 4 && rank > 4;
    let headed = match flat {
        true => {
            y.extents[2]
                == heads.clone().map(|axis| weights.extents[axis]).product()
        }
        false => {
            y.rank == rank
                && heads
                    .clone()
                    .all(|axis| y.extents[axis + 1] == weights.extents[axis])
        }
    };
    let served = rank >= 3
        && headed
        && value.rank == rank
        && y.encoding == Code::Bf16
        && value.encoding == Code::Bf16
        && matches!(weights.encoding, Code::Bf16 | Code::F32)
        && [weights, value].iter().all(|view| view.strides[last] == 1)
        && y.strides[y.rank - 1] == 1
        && value.extents[last - 1] == keys
        && y.extents[y.rank - 1] == width
        && y.extents[1] == weights.extents[last - 1]
        && width > 0
        && width <= ATTENDED
        && weights.extents[last - 1] <= ATTEND_POSITIONS
        && (!banded || attend_band(weights, value, keys))
        && keys > 0
        && heads.clone().all(|axis| {
            value.extents[axis] == weights.extents[axis]
                || value.extents[axis] == 1
        });
    if !served {
        return None;
    }
    let runs = width.div_ceil(VECTOR);
    let brain = weights.encoding == Code::Bf16;
    let quad = width.is_multiple_of(4 * VECTOR);
    let tile = match (quad, brain, runs) {
        (true, true, _) => Some((attend_quad::<Brain> as Tile, 4)),
        (true, false, _) => Some((attend_quad::<Single> as Tile, 4)),
        (_, _, 1) => Some((attend_tile::<4, 1> as Tile, 4)),
        (_, _, 2) => Some((attend_tile::<4, 2> as Tile, 4)),
        (_, _, 3 | 4) => Some((attend_tile::<4, 4> as Tile, 4)),
        (_, _, 5..=8) => Some((attend_tile::<2, 8> as Tile, 2)),
        _ => None,
    };
    let attending = Attending {
        bases: [weights.base(), value.base(), y.base()],
        brain,
        banded,
        keys,
        width,
        step: value.strides[last - 1],
    };
    let mut held = (0_isize, [0_isize; 4], [0_isize; 4], 0_usize);
    let mut index = [0_usize; RANK];
    let mut sums = [[0.0_f32; VECTOR]; ATTENDED / VECTOR];
    loop {
        let row = weights.offset(&index[..rank]);
        let mut place = [0_usize; RANK];
        let mut out = [0_usize; RANK];
        out[0] = index[0];
        place[0] = index[0].min(value.extents[0] - 1);
        out[1] = index[last - 1];
        for axis in heads.clone() {
            place[axis] = match value.extents[axis] {
                1 => 0,
                _ => index[axis],
            };
            match flat {
                true => out[2] = out[2] * weights.extents[axis] + index[axis],
                false => out[axis + 1] = index[axis],
            }
        }
        let first = value.offset(&place[..rank]);
        let to = y.offset(&out[..y.rank]);
        if let Some((tile, most)) = tile {
            let (shared, rows, outs, count) = &mut held;
            if *count > 0 && (*shared != first || *count == most) {
                // SAFETY: the caller holds the rows of the weights, of the
                // value and of Y.
                unsafe {
                    tile(&attending, *shared, &rows[..*count], &outs[..*count])
                };
                *count = 0;
            }
            (*shared, rows[*count], outs[*count]) = (first, row, to);
            *count += 1;
            if !advance(&mut index[..last], &weights.extents[..last]) {
                // SAFETY: as above.
                unsafe {
                    tile(&attending, *shared, &rows[..*count], &outs[..*count])
                };
                return Some(Status::Done);
            }
            continue;
        }
        sums[..runs].fill([0.0; VECTOR]);
        let step = value.strides[last - 1];
        for key in 0..keys {
            let key = attending.key(key);
            let at = row + key as isize;
            // SAFETY: the caller holds the row of the weights.
            let weight = unsafe {
                match brain {
                    true => Brain::read(weights.base(), at),
                    false => Single::read(weights.base(), at),
                }
            };
            let from = first + key as isize * step;
            for (run, sum) in sums[..runs].iter_mut().enumerate() {
                let start = run * VECTOR;
                let count = VECTOR.min(width - start);
                // SAFETY: the caller holds the row of the value.
                let lanes = unsafe {
                    taken::<Brain>(
                        value.base(),
                        from + start as isize,
                        1,
                        count,
                    )
                };
                *sum = vector::Fused::<{ vector::Name::F32x16Fma }>::fused(
                    lanes,
                    [weight; VECTOR],
                    *sum,
                );
            }
        }
        for (run, sum) in sums[..runs].iter().enumerate() {
            let start = run * VECTOR;
            let count = VECTOR.min(width - start);
            // SAFETY: the caller holds the row of Y for writing.
            unsafe { Brain::run(y.base(), to + start as isize, &sum[..count]) };
        }
        if !advance(&mut index[..last], &weights.extents[..last]) {
            return Some(Status::Done);
        }
    }
}

/// Whether the product of the composition of [`__attend_values`] over
/// `weights` and `value` sums its cells on a road of whole blocks of pairs
/// of depths, whose order of rounding the chains of [`attend_rows`] miss:
/// [`BANDED`] rows or more over a depth of whole blocks of [`VECTOR`]
/// pairs, the rows the positions, or for one position the innermost head
/// axis the value broadcasts, as the product folds it.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attend_banded(weights: &Operand, value: &Operand, keys: usize) -> bool {
    let rank = weights.rank;
    let positions = weights.extents[rank - 2];
    let rows = match positions {
        1 => (0..rank - 2)
            .rev()
            .find(|&axis| value.extents[axis] == 1 && weights.extents[axis] > 1)
            .map_or(1, |axis| weights.extents[axis]),
        _ => positions,
    };
    rows >= BANDED && keys.is_multiple_of(2 * VECTOR)
}

/// Whether the product of the composition of [`__attend_values`] over the
/// banded `weights` and `value` ([`attend_banded`]) takes the band road of
/// [`dot`] over one step of depths: BF16 weights and value whose rows lie
/// along the keys and the channels on four-byte bounds, every element of
/// each at an even place, over at most [`STEP`] keys. Each cell then sums
/// its products in the order of [`widened`] ([`Attending::key`]), from zero,
/// each product of two BF16 elements exact in binary32 and added once.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attend_band(weights: &Operand, value: &Operand, keys: usize) -> bool {
    let last = weights.rank - 1;
    let even = |view: &Operand| {
        (view.base() as usize).is_multiple_of(4)
            && (0..view.rank).all(|axis| {
                view.extents[axis] == 1
                    || view.strides[axis] >= 0
                        && view.strides[axis].rem_euclid(2) == 0
                    || axis == last
            })
    };
    keys <= STEP
        && [weights, value].iter().all(|view| {
            view.encoding == Code::Bf16 && view.strides[last] == 1 && even(view)
        })
}

/// Whether the product of the composition of [`__attend_values`] over BF16
/// `weights` and `value` takes the panel road of [`dot`] for every matrix:
/// an odd step of the rows of the weights, an odd step of the keys of the
/// value past one, or a base of either off four-byte bounds. Each cell then
/// sums its products in ascending depth from zero, each product of two
/// BF16 elements exact in binary32 and added once.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attend_panel(weights: &Operand, value: &Operand) -> bool {
    let last = weights.rank - 1;
    let [down, lower] = [weights, value].map(|view| view.strides[last - 1]);
    let bound = [weights, value]
        .iter()
        .all(|view| (view.base() as usize).is_multiple_of(4));
    [weights, value]
        .iter()
        .all(|view| view.encoding == Code::Bf16)
        && (down.rem_euclid(2) == 1
            || lower.rem_euclid(2) == 1 && lower != 1
            || !bound)
}

/// The operands of a tile of [`attend_rows`]: the bases of the weights, of
/// the value and of `y`, whether the weights hold BF16, whether the sums take
/// the band order ([`attend_band`]), the keys, the channels and the element
/// step of a key of the value.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
struct Attending {
    bases: [*mut u8; 3],
    brain: bool,
    banded: bool,
    keys: usize,
    width: usize,
    step: isize,
}

#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
impl Attending {
    /// The key the product `step` of each sum reads: the keys in ascending
    /// order, or in the band order, each block of [`VECTOR`] pairs of keys
    /// its even keys first and then its odd keys, as [`widened`] lays them.
    #[inline(always)]
    fn key(&self, step: usize) -> usize {
        match self.banded {
            true => {
                (step & !(2 * VECTOR - 1))
                    | ((step % VECTOR) * 2)
                    | ((step / VECTOR) % 2)
            }
            false => step,
        }
    }
}

/// One tile of [`attend_rows`]: the element of the value its rows share,
/// the rows of the weights and their places in `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
type Tile = unsafe fn(&Attending, isize, &[isize], &[isize]);

/// Writes the rows of `y` of the `rows` of weights in the encoding of `W`, at
/// most four of them, that share the rows of the value from the element
/// `first` on, the channels in whole runs of 64, as [`attend_tile`] writes
/// them: the sums of 64 channels a pass over the keys, the sixteen sums of
/// four rows held as sixteen values apart from any array, so they stay out
/// of memory; a row past `rows` repeats the first, unwritten.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn attend_quad<W: Element>(
    at: &Attending,
    first: isize,
    rows: &[isize],
    outs: &[isize],
) {
    let [weights, value, y] = at.bases;
    let fma = |lanes: F32x16, weight: f32, sum: F32x16| {
        vector::Fused::<{ vector::Name::F32x16Fma }>::fused(
            lanes,
            [weight; VECTOR],
            sum,
        )
    };
    let [r0, r1, r2, r3] = [0, 1, 2, 3].map(|t| rows[t.min(rows.len() - 1)]);
    let zero = [0.0_f32; VECTOR];
    for block in (0..at.width).step_by(4 * VECTOR) {
        let (mut s00, mut s01, mut s02, mut s03) = (zero, zero, zero, zero);
        let (mut s10, mut s11, mut s12, mut s13) = (zero, zero, zero, zero);
        let (mut s20, mut s21, mut s22, mut s23) = (zero, zero, zero, zero);
        let (mut s30, mut s31, mut s32, mut s33) = (zero, zero, zero, zero);
        for key in 0..at.keys {
            let key = at.key(key);
            let from = first + key as isize * at.step + block as isize;
            let [v0, v1, v2, v3] = [0, 1, 2, 3].map(|run| {
                // SAFETY: the caller holds the rows of the value.
                unsafe { Brain::lanes(value, from + (run * VECTOR) as isize) }
            });
            let place = key as isize;
            let [w0, w1, w2, w3] = [r0, r1, r2, r3].map(|row| {
                // SAFETY: the caller holds the rows of the weights.
                unsafe { W::read(weights, row + place) }
            });
            (s00, s01, s02, s03) = (
                fma(v0, w0, s00),
                fma(v1, w0, s01),
                fma(v2, w0, s02),
                fma(v3, w0, s03),
            );
            (s10, s11, s12, s13) = (
                fma(v0, w1, s10),
                fma(v1, w1, s11),
                fma(v2, w1, s12),
                fma(v3, w1, s13),
            );
            (s20, s21, s22, s23) = (
                fma(v0, w2, s20),
                fma(v1, w2, s21),
                fma(v2, w2, s22),
                fma(v3, w2, s23),
            );
            (s30, s31, s32, s33) = (
                fma(v0, w3, s30),
                fma(v1, w3, s31),
                fma(v2, w3, s32),
                fma(v3, w3, s33),
            );
        }
        let sums = [
            [s00, s01, s02, s03],
            [s10, s11, s12, s13],
            [s20, s21, s22, s23],
            [s30, s31, s32, s33],
        ];
        for (sums, &to) in sums.iter().zip(outs) {
            for (run, sum) in sums.iter().enumerate() {
                let start = to + (block + run * VECTOR) as isize;
                // SAFETY: the caller holds the rows of Y for writing.
                unsafe { Brain::store(y, start, *sum, VECTOR) };
            }
        }
    }
}

/// Writes the rows of `y` of the `rows` of weights, at most `T` of them, that
/// share the rows of the value from the element `first` on, `R` runs of
/// sixteen channels: each key read once from the value for every row, each
/// channel of each row one lane summing `weight · value` through
/// [`vector::Name::F32x16Fma`] over the keys in ascending order, the sums
/// [`attend_rows`] writes; a row past `rows` repeats the first, unwritten.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn attend_tile<const T: usize, const R: usize>(
    at: &Attending,
    first: isize,
    rows: &[isize],
    outs: &[isize],
) {
    let [weights, value, y] = at.bases;
    let row: [isize; T] = array::from_fn(|t| rows[t.min(rows.len() - 1)]);
    let count = |run: usize| at.width.saturating_sub(run * VECTOR).min(VECTOR);
    let mut sums = [[[0.0_f32; VECTOR]; R]; T];
    for key in 0..at.keys {
        let key = at.key(key);
        let from = first + key as isize * at.step;
        let lanes: [F32x16; R] = array::from_fn(|run| {
            let start = from + (run * VECTOR) as isize;
            // SAFETY: the caller holds the rows of the value.
            unsafe { taken::<Brain>(value, start, 1, count(run)) }
        });
        for (sums, &row) in sums.iter_mut().zip(&row) {
            let place = row + key as isize;
            // SAFETY: the caller holds the rows of the weights.
            let weight = unsafe {
                match at.brain {
                    true => Brain::read(weights, place),
                    false => Single::read(weights, place),
                }
            };
            for (sum, &lanes) in sums.iter_mut().zip(&lanes) {
                *sum = vector::Fused::<{ vector::Name::F32x16Fma }>::fused(
                    lanes,
                    [weight; VECTOR],
                    *sum,
                );
            }
        }
    }
    for (sums, &to) in sums.iter().zip(outs) {
        for (run, sum) in sums.iter().enumerate() {
            let count = count(run);
            if count > 0 {
                let start = to + (run * VECTOR) as isize;
                // SAFETY: the caller holds the rows of Y for writing.
                unsafe { Brain::store(y, start, *sum, count) };
            }
        }
    }
}

/// The body of [`__attention`], `scaled_dot_product_attention` of the
/// `transformers` decoders: [`__attention_scores`], `softmax(-1)` and
/// [`__attend_values`].
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attention_entry(
    y: Operand,
    query: Operand,
    key: Operand,
    value: Operand,
    mask: Operand,
    scale: f64,
) -> Status {
    // The scores in the extents of the product, the grouped query heads of
    // a grouped query apart, so the mask broadcasts to them as it stands.
    let shape = product_shape(query, key);
    let mut masked = Tensor::empty(y.encoding, &shape);
    step!(__attention_scores(masked.out(), query, key, mask, scale));
    // The weights over the scores in place: each row read before its
    // weights land in it.
    step!(
        Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(
            masked.out(),
            masked.view(),
            shape.len() - 1,
        )
    );
    __attend_values(y, masked.view(), value)
}

/// The body of [`__attention_biased`]: `baddbmm(mask, query, key.T,
/// alpha=scale)` over the grouped query heads, `softmax(-1)` and
/// [`__attend_values`].
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attention_biased_entry(
    y: Operand,
    query: Operand,
    key: Operand,
    value: Operand,
    mask: Operand,
    scale: f64,
) -> Status {
    let rank = key.rank;
    let shape = scores_shape(y, key.extents[rank - 2]);
    let grouped = product_shape(query, key);
    let mut masked = Tensor::empty(y.encoding, &shape);
    step!(Products::<{ Summation::Single }>::gemm(
        masked.out().view(&grouped),
        query,
        key.transpose(rank - 2, rank - 1),
        Some(mask),
        scale,
    ));
    // The weights over the scores in place: each row read before its
    // weights land in it.
    step!(
        Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(
            masked.out(),
            masked.view(),
            shape.len() - 1,
        )
    );
    __attend_values(y, masked.view().view(&grouped), value)
}

/// The body of [`__attention_sinks`], the GPT-OSS attention:
/// [`__attention_scores`], `cat([scores, sinks], -1)`, `softmax(-1)`, the
/// key columns of the weights and [`__attend_values`].
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn attention_sinks_entry<const ROWS: bool>(
    y: Operand,
    query: Operand,
    key: Operand,
    value: Operand,
    mask: Operand,
    scale: f64,
    sinks: Operand,
) -> Status {
    let (positions, heads) = (y.extents[1], y.extents[2]);
    let end = key.extents[key.rank - 2];
    let mut masked = Tensor::empty(y.encoding, &scores_shape(y, end));
    step!(__attention_scores(masked.out(), query, key, mask, scale));
    // one sink a head over its rows, or one a row of each head
    let sinks = match ROWS {
        true => sinks.view(&[1, heads, positions, 1]),
        false => sinks
            .view(&[1, heads, 1, 1])
            .expand(&[1, heads, positions, 1]),
    };
    // The weights of the scores in place over them: each row read before
    // its weights land in it, the place of the sink never written.
    let weights = masked.out();
    // SAFETY: the scores are a tensor of this body, the sinks the operand
    // of the caller.
    let sunk = unsafe {
        match (y.encoding, sinks.encoding == y.encoding) {
            (Code::Bf16, true) => {
                Some(sunk::<Brain>(&weights, &masked.view(), &sinks, end))
            }
            (Code::F32, true) => {
                Some(sunk::<Single>(&weights, &masked.view(), &sinks, end))
            }
            _ => None,
        }
    };
    if let Some(status) = sunk {
        step!(status);
        return __attend_values(y, masked.view(), value);
    }
    let mut probs = Tensor::empty(y.encoding, &[1, heads, positions, end + 1]);
    let mut combined =
        Tensor::empty(y.encoding, &[1, heads, positions, end + 1]);
    step!(__cat(combined.out(), &[masked.view(), sinks], 3));
    step!(
        Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(
            probs.out(),
            combined.view(),
            3,
        )
    );
    __attend_values(y, probs.view().slice(3, 0, end, 1), value)
}

/// The softmax of [`__attention_sinks`] over each row of the `end` scores
/// of `masked` and its sink of `sinks` after them, as [`softened`] answers
/// it over their join: each row read through [`soften`] as one row of
/// `end + 1` elements, the answers of the scores into the first `end`
/// places of the row of `probs`, the place of the sink left.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
unsafe fn sunk<E: Element>(
    probs: &Operand,
    masked: &Operand,
    sinks: &Operand,
    end: usize,
) -> Status {
    // SAFETY: forwarded from the caller.
    unsafe {
        match end < SOFT {
            true => sunk_in::<E, SOFT>(probs, masked, sinks, end),
            false => sunk_in::<E, HELD>(probs, masked, sinks, end),
        }
    }
}

/// [`sunk`] over a buffer of `N` exponentials.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
unsafe fn sunk_in<E: Element, const N: usize>(
    probs: &Operand,
    masked: &Operand,
    sinks: &Operand,
    end: usize,
) -> Status {
    let width = end as isize + 1;
    let last = end as isize;
    let mut held = [0.0_f32; N];
    rows(masked, |index| {
        let from = masked.offset(&index[..masked.rank]);
        let to = probs.offset(&index[..probs.rank]);
        // SAFETY: the caller holds the sinks.
        let sink = unsafe {
            E::read(sinks.base(), sinks.offset(&index[..sinks.rank]))
        };
        let value = |i: isize| match i < last {
            // SAFETY: the caller holds the rows of the scores.
            true => unsafe { E::read(masked.base(), from + i) },
            false => sink,
        };
        // A whole run of the joined row: the scores of the run in one read
        // of their slice, the sink in the lane past them where it falls
        // inside the run (the soften reads a whole run only inside the row).
        let whole = |start: isize| {
            let count = (last - start).clamp(0, VECTOR as isize) as usize;
            // SAFETY: the caller holds the rows of the scores.
            let mut lanes =
                unsafe { E::part(masked.base(), from + start, count) };
            if count < VECTOR {
                lanes[count] = sink;
            }
            lanes
        };
        // SAFETY: the caller holds the rows of the weights for writing.
        let put = |start: isize, answers: F32x16, count: usize, lone: bool| unsafe {
            let count = count.min((last - start).max(0) as usize);
            match (lone, count) {
                (_, 0) => {}
                (true, _) => E::write(probs.base(), to + start, answers[0]),
                (false, _) => {
                    E::store(probs.base(), to + start, answers, count)
                }
            }
        };
        soften(value, whole, width, &mut held, put);
        Status::Done
    })
}

/// The body of [`__embedding`], `nn.Embedding`: a table of whole-byte rows
/// one after the other, `I64` ids one after the other and `y` of the
/// encoding of the table, its rows one after the other, through the row
/// gather of the transfer set, [`EMBEDDED`] rows a call; every other form
/// through [`Takes`].
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn embedding_entry(y: Operand, weight: Operand, ids: Operand) -> Status {
    let count = ids.count();
    let rows = weight.rank == 2
        && weight.is_contiguous()
        && ids.is_contiguous()
        && y.is_contiguous()
        && ids.encoding == Code::I64
        && y.encoding == weight.encoding
        && weight.encoding.elements() == 1
        && y.count() == count * weight.extents[1];
    if !rows {
        return Takes::take(y, weight, 0, ids);
    }
    let width = weight.extents[1] * weight.encoding.bytes();
    let extent = weight.extents[0] as i64;
    // SAFETY: the caller holds `count` ids one after the other.
    let ids = unsafe {
        slice::from_raw_parts(ids.address as usize as *const i64, count)
    };
    // SAFETY: the caller holds every row of the table.
    let table = unsafe {
        slice::from_raw_parts(
            weight.address as usize as *const u8,
            weight.extents[0] * width,
        )
    };
    // SAFETY: the caller holds `count` rows of `y`, apart from the ids and
    // the table.
    let to = unsafe {
        slice::from_raw_parts_mut(y.address as usize as *mut u8, count * width)
    };
    let mut places = [0_usize; EMBEDDED];
    for (chunk, to) in ids.chunks(EMBEDDED).zip(to.chunks_mut(EMBEDDED * width))
    {
        for (place, &id) in places.iter_mut().zip(chunk) {
            let id = if id < 0 { id + extent } else { id };
            if id < 0 || id >= extent {
                return Status::Index;
            }
            *place = id as usize;
        }
        <u8 as transfer::Transfer>::gather_rows(
            width,
            &places[..chunk.len()],
            table,
            to,
        );
    }
    Status::Done
}

/// The body of [`__rotary_tables`], the forward of the rotary embedding of
/// the `transformers` decoders: `inv_freq[None, :, None] @
/// position_ids[:, None, :]`, its transpose, `cos` and `sin` times the
/// attention scaling in binary32, then the BFloat16 tables.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_tables_entry(
    cos_y: Operand,
    sin_y: Operand,
    positions: Operand,
    inv_freq: Operand,
    scaling: f64,
) -> Status {
    if let Some(status) =
        tables_rows([&cos_y, &sin_y], &positions, &inv_freq, scaling)
    {
        return status;
    }
    let half = inv_freq.extents[0];
    let count = positions.extents[1];
    let mut expanded = Tensor::empty(Code::F32, &[1, 1, count]);
    step!(Copies::<{ Rounding::Kept }>::copy(
        expanded.out(),
        positions.unsqueeze(1),
    ));
    let mut product = Tensor::empty(Code::F32, &[1, half, count]);
    step!(Products::<{ Summation::Single }>::gemm(
        product.out(),
        inv_freq.view(&[1, half, 1]),
        expanded.view(),
        None,
        1.0,
    ));
    let emb = product.view().transpose(1, 2);
    let mut cos = Tensor::empty(Code::F32, emb.sizes());
    step!(scaled_wave::<{ Unary::Cos }>(cos.out(), emb, scaling));
    let mut sin = Tensor::empty(Code::F32, emb.sizes());
    step!(scaled_wave::<{ Unary::Sin }>(sin.out(), emb, scaling));
    step!(Copies::<{ Rounding::Kept }>::copy(cos_y, cos.view()));
    Copies::<{ Rounding::Kept }>::copy(sin_y, sin.view())
}

/// The row road of [`__rotary_tables`] where `inv_freq` holds binary32
/// frequencies of one axis, `positions` the integers `[1, positions]` and
/// both tables `[1, positions, rotary_dim / 2]` BF16 or binary32 elements of
/// stride one: each angle `0 + inv_freq · position` in binary32, its cosine
/// and its sine as [`__map`] answers them at binary32 precision, each times
/// the scaling and narrowed once, the bits [`rotary_tables_entry`] writes,
/// with zero allocation; `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn tables_rows(
    tables: [&Operand; 2],
    positions: &Operand,
    inv_freq: &Operand,
    scaling: f64,
) -> Option<Status> {
    let half = inv_freq.extents[0];
    let count = positions.extents[1];
    let served = inv_freq.rank == 1
        && inv_freq.encoding == Code::F32
        && positions.rank == 2
        && positions.extents[0] == 1
        && positions.integral()
        && tables.iter().all(|table| {
            table.rank == 3
                && self::same(&table.extents[..3], &[1, count, half])
                && table.strides[2] == 1
                && matches!(table.encoding, Code::Bf16 | Code::F32)
        });
    if !served {
        return None;
    }
    let scale = rounded::<{ Width::Single }>(scaling) as f32;
    for place in 0..count {
        // SAFETY: the caller holds every element of the positions.
        let position = unsafe {
            decode_integer(
                positions.encoding,
                positions.base(),
                positions.offset(&[0, place]),
            )
        } as f64 as f32;
        for pair in 0..half {
            // SAFETY: the caller holds the frequencies.
            let inverse = unsafe {
                Single::read(inv_freq.base(), inv_freq.offset(&[pair]))
            };
            let angle = f64::from(0.0 + inverse * position);
            let waves = [
                unary_value::<{ Unary::Cos }, { Width::Single }>(
                    angle, 0.0, 0.0,
                ),
                unary_value::<{ Unary::Sin }, { Width::Single }>(
                    angle, 0.0, 0.0,
                ),
            ];
            for (table, wave) in tables.into_iter().zip(waves) {
                let value = wave? as f32 * scale;
                let at = table.offset(&[0, place, pair]);
                // SAFETY: the caller holds both tables for writing.
                unsafe {
                    match table.encoding {
                        Code::Bf16 => Brain::write(table.base(), at, value),
                        _ => Single::write(table.base(), at, value),
                    }
                }
            }
        }
    }
    Some(Status::Done)
}

/// `WAVE(emb) * scaling` in binary32 into `y`, one of the two tables of
/// [`rotary_tables_entry`].
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn scaled_wave<const WAVE: Unary>(
    y: Operand,
    emb: Operand,
    scaling: f64,
) -> Status {
    let mut waved = Tensor::empty(Code::F32, emb.sizes());
    step!(Maps::<WAVE, { Width::Single }>::map(
        waved.out(),
        emb,
        0.0,
        0.0
    ));
    Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        y,
        waved.view(),
        None,
        scaling,
        1.0,
    )
}

/// The body of [`__rotary_powers`], `base ** (torch.arange(0, dim, 2) /
/// dim)` of `_compute_default_rope_parameters` composed of the functions of
/// this set.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_powers_entry(y: Operand, dim: usize, base: f64) -> Status {
    let half = y.extents[0];
    let Ok(width) = u32::try_from(dim) else {
        return Status::Shape;
    };
    let mut steps = Tensor::empty(Code::I64, &[half]);
    step!(Fills::fill(steps.out(), 0.0, 2.0));
    let mut exponents = Tensor::empty(Code::F32, &[half]);
    step!(Copies::<{ Rounding::Kept }>::copy(
        exponents.out(),
        steps.view()
    ));
    let mut scaled = Tensor::empty(Code::F32, &[half]);
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        scaled.out(),
        exponents.view(),
        None,
        f64::from(width),
        1.0,
    ));
    let mut bases = Tensor::empty(Code::F32, &[half]);
    step!(Fills::fill(bases.out(), base, 0.0));
    Zips::<{ Binary::Pow }, { Width::Single }>::zip(
        y,
        bases.view(),
        Some(scaled.view()),
        0.0,
        1.0,
    )
}

/// The body of [`__rotary_frequencies`]: `1.0 / powers` of
/// [`__rotary_powers`], times one.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_frequencies_entry(y: Operand, dim: usize, base: f64) -> Status {
    let half = y.extents[0];
    let mut powers = Tensor::empty(Code::F32, &[half]);
    step!(__rotary_powers(powers.out(), dim, base));
    let mut reciprocal = Tensor::empty(Code::F32, &[half]);
    step!(Maps::<{ Unary::Reciprocal }, { Width::Single }>::map(
        reciprocal.out(),
        powers.view(),
        0.0,
        0.0,
    ));
    Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        y,
        reciprocal.view(),
        None,
        1.0,
        1.0,
    )
}

/// The body of [`__rotary_frequencies_llama3`],
/// `_compute_llama3_parameters` over the inverse frequencies of
/// [`__rotary_frequencies`]: the wavelengths, the smooth factor of the
/// middle band, its blend of the stretched and the kept frequencies, and
/// the two bands chosen by the wavelength.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_frequencies_llama3_entry(
    y: Operand,
    dim: usize,
    base: f64,
    factor: f64,
    low: f64,
    high: f64,
    original: f64,
) -> Status {
    let half = y.extents[0];
    let mut held = Tensor::empty(Code::F32, &[half]);
    step!(__rotary_frequencies(held.out(), dim, base));
    let inv = held.view();
    let tensor = || Tensor::empty(Code::F32, &[half]);
    let mut numerator = tensor();
    step!(Fills::fill(
        numerator.out(),
        2.0 * ::core::f64::consts::PI,
        0.0
    ));
    let mut wavelength = tensor();
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        wavelength.out(),
        numerator.view(),
        Some(inv),
        0.0,
        1.0,
    ));
    let mut smooth = tensor();
    if low == high {
        step!(Fills::fill(smooth.out(), 0.0, 0.0));
    } else {
        step!(Fills::fill(numerator.out(), original, 0.0));
        let mut cycles = tensor();
        step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
            cycles.out(),
            numerator.view(),
            Some(wavelength.view()),
            0.0,
            1.0,
        ));
        let mut shifted = tensor();
        step!(Zips::<{ Binary::Sub }, { Width::Single }>::zip(
            shifted.out(),
            cycles.view(),
            None,
            low,
            1.0,
        ));
        step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
            smooth.out(),
            shifted.view(),
            None,
            high - low,
            1.0,
        ));
    }
    let mut stretched = tensor();
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        stretched.out(),
        inv,
        None,
        factor,
        1.0,
    ));
    let mut complement = tensor();
    step!(Maps::<{ Unary::Affine }, { Width::Single }>::map(
        complement.out(),
        smooth.view(),
        -1.0,
        1.0,
    ));
    let mut first = tensor();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        first.out(),
        complement.view(),
        Some(inv),
        0.0,
        1.0,
    ));
    let mut first_scaled = tensor();
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        first_scaled.out(),
        first.view(),
        None,
        factor,
        1.0,
    ));
    let mut second = tensor();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        second.out(),
        smooth.view(),
        Some(inv),
        0.0,
        1.0,
    ));
    let mut blend = tensor();
    step!(Zips::<{ Binary::Add }, { Width::Single }>::zip(
        blend.out(),
        first_scaled.view(),
        Some(second.view()),
        0.0,
        1.0,
    ));
    let mut longer = Tensor::empty(Code::Bool8, &[half]);
    step!(Zips::<{ Binary::Gt }, { Width::Single }>::zip(
        longer.out(),
        wavelength.view(),
        None,
        original / low,
        1.0,
    ));
    let mut low_band = tensor();
    step!(Selects::select(
        low_band.out(),
        longer.view(),
        stretched.view(),
        blend.view(),
    ));
    let mut shorter = Tensor::empty(Code::Bool8, &[half]);
    step!(Zips::<{ Binary::Lt }, { Width::Single }>::zip(
        shorter.out(),
        wavelength.view(),
        None,
        original / high,
        1.0,
    ));
    Selects::select(y, shorter.view(), inv, low_band.view())
}

/// The body of [`__rotary_frequencies_yarn`], `_compute_yarn_parameters`
/// over the powers of [`__rotary_powers`]: the extrapolated frequencies of
/// [`__rotary_frequencies`], the interpolated `1 / (factor · powers)`, the
/// linear ramp from `low` to `high` clamped to `[0, 1]` and the blend of the
/// two by it.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_frequencies_yarn_entry(
    y: Operand,
    dim: usize,
    base: f64,
    factor: f64,
    low: f64,
    high: f64,
) -> Status {
    let half = y.extents[0];
    let tensor = || Tensor::empty(Code::F32, &[half]);
    let mut pos_freqs = tensor();
    step!(__rotary_powers(pos_freqs.out(), dim, base));
    let mut extrapolation = tensor();
    step!(__rotary_frequencies(extrapolation.out(), dim, base));
    let mut stretched = tensor();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        stretched.out(),
        pos_freqs.view(),
        None,
        factor,
        1.0,
    ));
    let mut reciprocal = tensor();
    step!(Maps::<{ Unary::Reciprocal }, { Width::Single }>::map(
        reciprocal.out(),
        stretched.view(),
        0.0,
        0.0,
    ));
    let mut interpolation = tensor();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        interpolation.out(),
        reciprocal.view(),
        None,
        1.0,
        1.0,
    ));
    let mut positions = tensor();
    step!(Fills::fill(positions.out(), 0.0, 1.0));
    let mut shifted = tensor();
    step!(Zips::<{ Binary::Sub }, { Width::Single }>::zip(
        shifted.out(),
        positions.view(),
        None,
        low,
        1.0,
    ));
    let mut linear = tensor();
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        linear.out(),
        shifted.view(),
        None,
        high - low,
        1.0,
    ));
    let mut ramp = tensor();
    step!(Maps::<{ Unary::Clamp }, { Width::Single }>::map(
        ramp.out(),
        linear.view(),
        0.0,
        1.0,
    ));
    let mut extrapolation_factor = tensor();
    step!(Maps::<{ Unary::Affine }, { Width::Single }>::map(
        extrapolation_factor.out(),
        ramp.view(),
        -1.0,
        1.0,
    ));
    let mut complement = tensor();
    step!(Maps::<{ Unary::Affine }, { Width::Single }>::map(
        complement.out(),
        extrapolation_factor.view(),
        -1.0,
        1.0,
    ));
    let mut first = tensor();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        first.out(),
        interpolation.view(),
        Some(complement.view()),
        0.0,
        1.0,
    ));
    let mut second = tensor();
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        second.out(),
        extrapolation.view(),
        Some(extrapolation_factor.view()),
        0.0,
        1.0,
    ));
    Zips::<{ Binary::Add }, { Width::Single }>::zip(
        y,
        first.view(),
        Some(second.view()),
        0.0,
        1.0,
    )
}

/// The body of [`__rotary_matrices`], `_make_rotary_matrix_cache` over the
/// tables of [`__rotary_tables`] of the positions `0..count`: each entry
/// `[[cos, −sin], [sin, cos]]` of `y` `[count, half, 2, 2]`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn rotary_matrices_entry(
    y: Operand,
    inv_freq: Operand,
    scaling: f64,
) -> Status {
    let (count, half) = (y.extents[0], inv_freq.extents[0]);
    let mut indices = Tensor::empty(Code::I64, &[count]);
    step!(Fills::fill(indices.out(), 0.0, 1.0));
    let mut cos = Tensor::empty(Code::Bf16, &[1, count, half]);
    let mut sin = Tensor::empty(Code::Bf16, &[1, count, half]);
    step!(__rotary_tables(
        cos.out(),
        sin.out(),
        indices.view().unsqueeze(0),
        inv_freq,
        scaling,
    ));
    let mut negative = Tensor::empty(Code::Bf16, sin.sizes());
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        negative.out(),
        sin.view(),
        None,
        -1.0,
        1.0,
    ));
    let entry = |table: Operand| Layout::select(table, 0, 0).unsqueeze(2);
    let (c, s, n) =
        (entry(cos.view()), entry(sin.view()), entry(negative.view()));
    __cat(y.view(&[count, half, 4]), &[c, n, s, c], 2)
}

/// The body of [`__linear_fp8`], the dynamic FP8 linear layer: the
/// activation in binary32 a block of the weight's input blocks at a time,
/// its scale `max|a| / 448 + 1e-6`, the activation over its scale through
/// float8 E4M3, the batched product with the E4M3 weight, both scales and
/// the sum of the input blocks, then the BFloat16 answer.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn linear_fp8_entry(
    y: Operand,
    input: Operand,
    weight: Operand,
    scale: Operand,
) -> Status {
    let (d_out, d_in) = (weight.extents[0], weight.extents[1]);
    let (n_out, n_in) = (scale.extents[0], scale.extents[1]);
    let (b_out, b_in) = (d_out / n_out, d_in / n_in);
    if input.extents[input.rank - 1] != d_in {
        return Status::Shape;
    }
    let tokens = input.sizes()[..input.rank - 1].iter().product();
    let shape = [tokens, n_in, b_in];
    let mut act = Tensor::empty(Code::F32, &shape);
    step!(Copies::<{ Rounding::Kept }>::copy(
        act.out(),
        input.view(&shape)
    ));
    let mut absolute = Tensor::empty(Code::F32, &shape);
    step!(Maps::<{ Unary::Abs }, { Width::Single }>::map(
        absolute.out(),
        act.view(),
        0.0,
        0.0,
    ));
    let mut maximum = Tensor::empty(Code::F32, &[tokens, n_in, 1]);
    let mask = absolute.view().axes_mask(&[2]);
    step!(Folds::<{ Fold::Max }, { Width::Single }>::fold(
        maximum.out().reduced(absolute.view(), mask),
        absolute.view(),
        mask,
    ));
    let mut divided = Tensor::empty(Code::F32, maximum.sizes());
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        divided.out(),
        maximum.view(),
        None,
        E4M3_LIMIT,
        1.0,
    ));
    let mut act_scale = Tensor::empty(Code::F32, maximum.sizes());
    step!(Zips::<{ Binary::Add }, { Width::Single }>::zip(
        act_scale.out(),
        divided.view(),
        None,
        SCALE_FLOOR,
        1.0,
    ));
    let mut quotient = Tensor::empty(Code::F32, &shape);
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        quotient.out(),
        act.view(),
        Some(act_scale.view()),
        0.0,
        1.0,
    ));
    let mut quantized = Tensor::empty(Code::F8e4m3, &shape);
    step!(Copies::<{ Rounding::Kept }>::copy(
        quantized.out(),
        quotient.view(),
    ));
    let mut q_act = Tensor::empty(Code::F32, &shape);
    step!(Copies::<{ Rounding::Kept }>::copy(
        q_act.out(),
        quantized.view()
    ));
    if let Some(status) =
        fp8_rows(&y, [&weight, &scale], [&q_act, &act_scale], [b_out, b_in])
    {
        return status;
    }
    let mut q_weight = Tensor::empty(Code::F32, weight.sizes());
    step!(Copies::<{ Rounding::Kept }>::copy(q_weight.out(), weight));
    let mut product = Tensor::empty(Code::F32, &[n_in, tokens, d_out]);
    step!(Products::<{ Summation::Single }>::gemm(
        product.out(),
        q_act.view().transpose(0, 1),
        q_weight
            .view()
            .view(&[d_out, n_in, b_in])
            .permute(&[1, 2, 0]),
        None,
        1.0,
    ));
    let mut activation_scaled =
        Tensor::empty(Code::F32, &[tokens, n_in, d_out]);
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        activation_scaled.out(),
        product.view().transpose(0, 1),
        Some(act_scale.view()),
        0.0,
        1.0,
    ));
    let mut weight_scale = Tensor::empty(Code::F32, scale.sizes());
    step!(Copies::<{ Rounding::Kept }>::copy(
        weight_scale.out(),
        scale
    ));
    let mut partial = Tensor::empty(Code::F32, &[tokens, n_in, n_out, b_out]);
    step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
        partial.out(),
        activation_scaled.view().view(&[tokens, n_in, n_out, b_out]),
        Some(
            weight_scale
                .view()
                .transpose(0, 1)
                .unsqueeze(0)
                .unsqueeze(3),
        ),
        0.0,
        1.0,
    ));
    let mut summed = Tensor::empty(Code::F32, &[tokens, d_out]);
    let folded = partial.view().view(&[tokens, n_in, d_out]);
    let mask = folded.axes_mask(&[1]);
    step!(Folds::<{ Fold::Sum }, { Width::Single }>::fold(
        summed.out().reduced(folded, mask),
        folded,
        mask,
    ));
    Copies::<{ Rounding::Kept }>::copy(y, summed.view().view(y.sizes()))
}

/// The small-row road of [`__linear_fp8`] where at most [`FEW`] tokens
/// stand, the E4M3 `weight` `[d_out, d_in]` runs row-major and `y` holds the
/// row-major `[tokens, d_out]` in BF16 or binary32: over the quantized
/// activation `act` `[tokens, n_in, b_in]` and its scale `act_scale` of the
/// composition, each input block of each weight row widened sixteen codes at
/// a time ([`vector::Name::F32x16WidenE4m3`], the values [`Copies`] widens
/// them to), its product with the activation block in sixteen
/// chains ([`vector::Name::F32x16Fma`]) and their [`total`], times both
/// scales and summed over the blocks in ascending order from zero as the
/// composition sums them, narrowed once; the weights never widened as a
/// whole, the order of the block products apart; `None` for every other
/// form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn fp8_rows(
    y: &Operand,
    [weight, scale]: [&Operand; 2],
    [act, act_scale]: [&Tensor; 2],
    [b_out, b_in]: [usize; 2],
) -> Option<Status> {
    let [tokens, n_in] = [act.sizes()[0], act.sizes()[1]];
    let (d_out, d_in) = (weight.extents[0], weight.extents[1]);
    let served = tokens <= FEW
        && weight.rank == 2
        && weight.encoding == Code::F8e4m3
        && weight.is_contiguous()
        && y.is_contiguous()
        && y.count() == tokens * d_out
        && matches!(y.encoding, Code::Bf16 | Code::F32)
        && b_in > 0
        && b_in.is_multiple_of(VECTOR)
        && b_out > 0
        && n_in * b_in == d_in;
    if !served {
        return None;
    }
    let mut scales = Tensor::empty(Code::F32, scale.sizes());
    let copied = Copies::<{ Rounding::Kept }>::copy(scales.out(), *scale);
    if copied != Status::Done {
        return Some(copied);
    }
    let n_out = scale.extents[0];
    let [values, steps, gains] =
        [act.view(), act_scale.view(), scales.view()].map(|view| view.base());
    let rows = weight.address as usize as *const u8;
    for column in 0..d_out {
        let row = column * d_in;
        for token in 0..tokens {
            let mut summed = 0.0_f32;
            for block in 0..n_in {
                let mut sums = [0.0_f32; VECTOR];
                let first = (token * n_in + block) * b_in;
                for start in (0..b_in).step_by(VECTOR) {
                    // SAFETY: the caller holds every code of the weight.
                    let bytes = unsafe {
                        rows.add(row + block * b_in + start)
                            .cast::<[u8; VECTOR]>()
                            .read_unaligned()
                    };
                    let weights = vector::Map::<
                        { vector::Name::F32x16WidenE4m3 },
                    >::map(bytes);
                    // SAFETY: the activation holds every block of the token.
                    let lanes = unsafe {
                        Single::lanes(values, (first + start) as isize)
                    };
                    sums = vector::Fused::<{ vector::Name::F32x16Fma }>::fused(
                        lanes, weights, sums,
                    );
                }
                // SAFETY: both scales hold every block.
                let [step, gain] = unsafe {
                    [
                        Single::read(steps, (token * n_in + block) as isize),
                        Single::read(
                            gains,
                            ((column / b_out).min(n_out - 1) * n_in + block)
                                as isize,
                        ),
                    ]
                };
                summed += total(sums) * step * gain;
            }
            let at = (token * d_out + column) as isize;
            // SAFETY: the caller holds `y` for writing.
            unsafe {
                match y.encoding {
                    Code::Bf16 => Brain::write(y.base(), at, summed),
                    _ => Single::write(y.base(), at, summed),
                }
            }
        }
    }
    Some(Status::Done)
}

/// `topk(x, k, largest=True)` over the last axis of `x`: the values into
/// `values` and their places into `indices`, ranked in binary32 by the lane
/// set's [`Top`](lane::Top).
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn top_largest(
    values: Operand,
    indices: Operand,
    x: Operand,
    k: usize,
) -> Status {
    let columns = x.extents[x.rank - 1];
    let rows = x.count() / columns;
    let mut held = vec![0.0_f32; x.count()];
    step!(Copies::<{ Rounding::Kept }>::copy(
        Operand::f32_mut(&mut held).shape(x.sizes()),
        x,
    ));
    let mut ranked = vec![0.0_f32; rows * k];
    let mut positions = vec![0_u32; rows * k];
    <f32 as lane::Top<{ lane::consts::Order::Largest }>>::top(
        k,
        columns,
        &held,
        &mut ranked,
        &mut positions,
    );
    step!(Copies::<{ Rounding::Kept }>::copy(
        values,
        Operand::f32(&ranked).shape(values.sizes()),
    ));
    Copies::<{ Rounding::Kept }>::copy(
        indices,
        Operand::of(&positions, Code::I32).shape(indices.sizes()),
    )
}

/// The most rows of `a` the small-row road of [`scaled_product`] takes.
#[cfg(feature = "alloc")]
const FEW: usize = 32;

/// The rows of `a` whose chains the small-row road of [`scaled_product`]
/// sums together over each column.
#[cfg(feature = "alloc")]
const TOKENS: usize = 8;

/// The small-row road of [`scaled_product`] where `a` holds at most [`FEW`]
/// BF16 rows of stride one along the depth, `rows` the row-major E2M1 codes
/// `[columns, depth]` of the weights, two a byte, `exponents` the row-major
/// E8M0 exponents `[columns, depth / 32]` and `out` `[rows of a, columns]`:
/// the pair dot of each row of `a` over each block of 32 codes of a weight
/// row read as the BF16 E2M1 values, both runs read from their slices
/// ([`vector::Name::F32x16DotBf16E2m1Add`], the bits of
/// [`vector::Name::F32x16DotBf16x32Add`] over
/// [`vector::Name::U16x32WidenE2m1`]), times two to the block exponent
/// added into sixteen chains ([`vector::Name::F32x16Fma`]), their [`total`]
/// narrowed once into `out`; the weights the lane set's
/// [`Dequantize`](lane::Dequantize) answers, the order of the sums apart;
/// `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn mxfp4_rows(
    out: &Operand,
    a: &Operand,
    rows: &Operand,
    exponents: &Operand,
) -> Option<Status> {
    let block = lane::consts::MXFP4_BLOCK;
    let [columns, depth] = [rows.extents[0], rows.extents[1]];
    let tokens = a.extents[0];
    let blocks = depth / block;
    let served = rows.rank == 2
        && rows.is_contiguous()
        && exponents.rank == 2
        && exponents.is_contiguous()
        && self::same(&exponents.extents[..2], &[columns, blocks])
        && depth.is_multiple_of(block)
        && a.rank == 2
        && a.extents[1] == depth
        && a.encoding == Code::Bf16
        && a.strides[1] == 1
        && tokens > 0
        && tokens <= FEW
        && out.rank == 2
        && self::same(&out.extents[..2], &[tokens, columns])
        && matches!(out.encoding, Code::Bf16 | Code::F32);
    if !served {
        return None;
    }
    let codes = rows.address as usize as *const u8;
    let scales = exponents.address as usize as *const u8;
    let starts: [isize; FEW] = array::from_fn(|token| match token < tokens {
        true => a.offset(&[token, 0]),
        false => 0,
    });
    let mut sums = [[0.0_f32; VECTOR]; FEW];
    let fma = |dot: F32x16, power: f32, sum: F32x16| {
        vector::Fused::<{ vector::Name::F32x16Fma }>::fused(
            dot,
            [power; VECTOR],
            sum,
        )
    };
    // The power of two of the block `at` of the weights of `column` and the
    // place of the block.
    let scale = |column: usize, at: usize| {
        let place = column * blocks + at;
        // SAFETY: the caller holds every exponent of the weights.
        let exponent = unsafe { scales.add(place).read() };
        let power = match exponent {
            0 => f32::from_bits(0x0040_0000),
            255 => f32::NAN,
            _ => f32::from_bits(u32::from(exponent) << 23),
        };
        (power, place)
    };
    // The pair dot of the run of A from `start` over the block `at` and the
    // codes of the block at `place` of the weights, both read from their
    // slices ([`vector::Name::F32x16DotBf16E2m1Add`]).
    let coded = |start: isize, at: usize, place: usize| {
        let first = start + (at * block) as isize;
        // SAFETY: the caller holds the row of A, 32 BF16 elements a block,
        // and every code of the weights, 16 bytes a block.
        let (run, bytes) = unsafe {
            (
                slice::from_raw_parts(
                    a.base().offset(first * 2).cast::<u16>(),
                    block,
                ),
                slice::from_raw_parts(codes.add(place * block / 2), block / 2),
            )
        };
        vector::Coded::<{ vector::Name::F32x16DotBf16E2m1Add }>::coded(
            [0.0; VECTOR],
            run,
            bytes,
        )
    };
    for column in 0..columns {
        if tokens == 1 {
            // The chain of a lone row of A, held apart from `sums`.
            let mut lone = [0.0_f32; VECTOR];
            for at in 0..blocks {
                let (power, place) = scale(column, at);
                lone = fma(coded(starts[0], at, place), power, lone);
            }
            sums[0] = lone;
        }
        // The rows of A in groups of [`TOKENS`], the chains of a group
        // values of the machine (a row past the rows repeats the first of
        // its group, unwritten).
        for first in (0..tokens).step_by(TOKENS).filter(|_| tokens > 1) {
            let count = TOKENS.min(tokens - first);
            let rows: [isize; TOKENS] =
                array::from_fn(|t| starts[first + t.min(count - 1)]);
            let mut held = [[0.0_f32; VECTOR]; TOKENS];
            for at in 0..blocks {
                let (power, place) = scale(column, at);
                for (sum, &row) in held.iter_mut().zip(&rows) {
                    *sum = fma(coded(row, at, place), power, *sum);
                }
            }
            sums[first..first + count].copy_from_slice(&held[..count]);
        }
        for (token, &sum) in sums[..tokens].iter().enumerate() {
            let at = out.offset(&[token, column]);
            // SAFETY: the caller holds `out` for writing.
            unsafe {
                match out.encoding {
                    Code::Bf16 => Brain::write(out.base(), at, total(sum)),
                    _ => Single::write(out.base(), at, total(sum)),
                }
            }
        }
    }
    Some(Status::Done)
}

/// `a @ b` of the MXFP4 matrix `b` (its E2M1 codes) by the E8M0 block
/// exponents `scale`: the weights widened to BFloat16 by the lane set's
/// [`Dequantize`](lane::Dequantize), then the product.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn scaled_product(
    out: Operand,
    a: Operand,
    b: Operand,
    scale: Operand,
) -> Status {
    let rows = b.transpose(0, 1);
    let exponents = scale.transpose(0, 1);
    if let Some(status) = mxfp4_rows(&out, &a, &rows, &exponents) {
        return status;
    }
    let count = rows.count();
    // SAFETY: `rows` and `exponents` are row-major views over the packed
    // codes and the block exponents of one expert, `count` codes two to a
    // byte and one exponent byte a block.
    let [codes, blocks] = unsafe {
        [
            slice::from_raw_parts(
                rows.address as usize as *const u8,
                count / Code::E2m1.elements(),
            ),
            slice::from_raw_parts(
                exponents.address as usize as *const u8,
                exponents.count(),
            ),
        ]
    };
    let mut weight = vec![0_u16; count];
    <lane::Bf16 as lane::Dequantize>::dequantize(codes, blocks, &mut weight);
    let widened = Operand::of(&weight, Code::Bf16).shape(rows.sizes());
    Products::<{ Summation::Single }>::gemm(
        out,
        a,
        widened.transpose(0, 1),
        None,
        1.0,
    )
}

/// `one_hot(x)`: element `j` of the last axis of `out` is one where `x`
/// names `j` and zero elsewhere.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn one_hot(out: Operand, x: Operand) -> Status {
    let classes = out.extents[out.rank - 1];
    let mut ramp = vec![0_i64; classes];
    let row = Operand::of_mut(&mut ramp, Code::I64);
    step!(Fills::fill(row, 0.0, 1.0));
    Zips::<{ Binary::Eq }, { Width::Single }>::zip(
        out,
        x.unsqueeze(x.rank),
        Some(row),
        0.0,
        1.0,
    )
}

/// `nonzero(x)`: the indices of every nonzero element of `x` in row-major
/// order into the rows of `out`, their count into `count`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn nonzero(out: Operand, count: Operand, x: Operand) -> Status {
    let mut mask = vec![0.0_f32; x.count()];
    step!(Copies::<{ Rounding::Kept }>::copy(
        Operand::f32_mut(&mut mask).shape(x.sizes()),
        x,
    ));
    let mut places = vec![0_u32; x.count()];
    let found = <f32 as lane::Compact>::positions(&mask, &mut places);
    step!(Fills::fill(count, found as f64, 0.0));
    let flat = Operand::of(&places[..found], Code::I32);
    let mut stride = 1_usize;
    for axis in (0..x.rank).rev() {
        let column = Layout::select(out.slice(0, 0, found, 1), 1, axis);
        step!(Zips::<{ Binary::FloorDivide }, { Width::Single }>::zip(
            column,
            flat,
            None,
            stride as f64,
            1.0,
        ));
        step!(Zips::<{ Binary::Remainder }, { Width::Single }>::zip(
            column,
            column,
            None,
            x.extents[axis] as f64,
            1.0,
        ));
        stride *= x.extents[axis];
    }
    Status::Done
}

/// The body of [`__route_experts`], the router of `GptOssMLP`:
/// `torch.topk(router_logits, top_k)`, the binary32 softmax of the values,
/// its division by its sum and the BFloat16 weights.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn route_experts_entry(
    weights: Operand,
    indices: Operand,
    logits: Operand,
) -> Status {
    if let Some(status) = route_rows(&weights, &indices, &logits) {
        return status;
    }
    let [tokens, top_k] = [weights.extents[0], weights.extents[1]];
    let mut top_value = Tensor::empty(Code::Bf16, &[tokens, top_k]);
    step!(top_largest(top_value.out(), indices, logits, top_k));
    let mut logits_float = Tensor::empty(Code::F32, &[tokens, top_k]);
    step!(Copies::<{ Rounding::Kept }>::copy(
        logits_float.out(),
        top_value.view(),
    ));
    let mut scores_float = Tensor::empty(Code::F32, &[tokens, top_k]);
    step!(
        Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(
            scores_float.out(),
            logits_float.view(),
            1,
        )
    );
    let mut totals = Tensor::empty(Code::F32, &[tokens, 1]);
    let mask = scores_float.view().axes_mask(&[1]);
    step!(Folds::<{ Fold::Sum }, { Width::Single }>::fold(
        totals.out().reduced(scores_float.view(), mask),
        scores_float.view(),
        mask,
    ));
    let mut normalized = Tensor::empty(Code::F32, &[tokens, top_k]);
    step!(Zips::<{ Binary::Div }, { Width::Single }>::zip(
        normalized.out(),
        scores_float.view(),
        Some(totals.view()),
        0.0,
        1.0,
    ));
    Copies::<{ Rounding::Kept }>::copy(weights, normalized.view())
}

/// The largest count of experts the row road of [`__route_experts`] ranks.
#[cfg(feature = "alloc")]
const ROUTED: usize = 256;

/// The row road of [`__route_experts`] where `logits` holds BF16 rows
/// `[tokens, experts]` of stride one, at most [`ROUTED`] experts, and
/// `weights` and `indices` `[tokens, top_k]` of at most [`VECTOR`] slots:
/// every row ranked in one call of the lane set's [`Top`](lane::Top) as
/// [`top_largest`] ranks it, the binary32 softmax of every row of values in
/// one call of [`Normalizes`], each sum in ascending order from zero, each
/// score over its sum narrowed into `weights` and each place into
/// `indices`, the bits the composition writes, past none of its BF16
/// copies; `None` for every other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn route_rows(
    weights: &Operand,
    indices: &Operand,
    logits: &Operand,
) -> Option<Status> {
    let [tokens, top_k] = [weights.extents[0], weights.extents[1]];
    let columns = logits.extents[1];
    let served = logits.rank == 2
        && weights.rank == 2
        && indices.rank == 2
        && logits.extents[0] == tokens
        && self::same(&indices.extents[..2], &weights.extents[..2])
        && logits.encoding == Code::Bf16
        && logits.strides[1] == 1
        && indices.integral()
        && matches!(weights.encoding, Code::Bf16 | Code::F32)
        && top_k > 0
        && top_k <= VECTOR
        && top_k <= columns
        && columns <= ROUTED;
    if !served {
        return None;
    }
    // BF16 weights and I32 indices, each row one element after the other,
    // the indices on four-byte bounds, written a row at a time.
    let lined = weights.encoding == Code::Bf16
        && indices.encoding == Code::I32
        && weights.strides[1] == 1
        && indices.strides[1] == 1
        && (indices.base() as usize).is_multiple_of(4);
    // Each row of logits read into one row of binary32 on the stack, ranked,
    // its values softened and written before the next row, no buffer of
    // every row.
    let mut held = [0.0_f32; ROUTED];
    let (mut ranked, mut placed) = ([0.0_f32; VECTOR], [0_u32; VECTOR]);
    let (mut softened, mut soft) = ([0.0_f32; VECTOR], [0.0_f32; VECTOR]);
    for row in 0..tokens {
        let first = logits.offset(&[row, 0]);
        // The row read sixteen logits at a time, each widened as one read
        // of it widens it.
        let runs = (0..)
            .step_by(VECTOR)
            .zip(held[..columns].chunks_mut(VECTOR));
        for (start, run) in runs {
            // SAFETY: the caller holds the row of the logits.
            let lanes = unsafe {
                Brain::part(logits.base(), first + start as isize, run.len())
            };
            vector::Store::<{ vector::Name::F32x16StorePartial }>::store(
                run, lanes,
            );
        }
        let (values, places) = (&mut ranked[..top_k], &mut placed[..top_k]);
        largest(&held[..columns], values, places);
        // The binary32 softmax of the row of values, the row of `softened`
        // that `Normalizes` answers over them.
        let scores = &mut softened[..top_k];
        let value = |i: isize| ranked[i as usize];
        let whole =
            |start: isize| array::from_fn(|j| ranked[start as usize + j]);
        let put = |start: isize, answers: F32x16, count: usize, _: bool| {
            scores[start as usize..][..count]
                .copy_from_slice(&answers[..count]);
        };
        soften(value, whole, top_k as isize, &mut soft, put);
        let (scores, places) = (&softened[..top_k], &placed[..top_k]);
        let total = scores.iter().fold(0.0_f32, |sum, &score| sum + score);
        if lined {
            // The quotients of the row in one division and one narrowing
            // store, its places in one store.
            let quotients = vector::Zip::<{ vector::Name::F32x16Div }>::zip(
                padded(scores),
                [total; VECTOR],
            );
            // SAFETY: the places fit in 31 bits (fewer than ROUTED columns),
            // so each is its own I32 bits; the caller holds the weights and
            // the indices for writing, each row one element after the other,
            // the indices on four-byte bounds.
            unsafe {
                let ids = transmute::<[u32; VECTOR], I32x16>(placed);
                let to = weights.offset(&[row, 0]);
                Brain::store(weights.base(), to, quotients, top_k);
                let at = indices.base().offset(4 * indices.offset(&[row, 0]));
                let to = slice::from_raw_parts_mut(at.cast::<i32>(), top_k);
                vector::Store::<{ vector::Name::I32x16StorePartial }>::store(
                    to, ids,
                );
            }
            continue;
        }
        for slot in 0..top_k {
            let at = [row, slot];
            // SAFETY: the caller holds the weights and the indices for
            // writing.
            unsafe {
                let written = encode(
                    weights,
                    weights.offset(&at),
                    f64::from(scores[slot] / total),
                );
                if !written {
                    return Some(Status::Unanswered);
                }
                encode_integer(
                    indices,
                    indices.offset(&at),
                    i64::from(places[slot]),
                );
            }
        }
    }
    Some(Status::Done)
}

/// The first `count` elements of `few` where they fit, else `many` grown to
/// `count` elements: the buffers of one call kept off the heap where small.
#[cfg(feature = "alloc")]
#[inline(always)]
fn held_run<'a, T: Copy + Default, const N: usize>(
    few: &'a mut [T; N],
    many: &'a mut Vec<T>,
    count: usize,
) -> &'a mut [T] {
    match count <= N {
        true => &mut few[..count],
        false => {
            many.resize(count, T::default());
            many
        }
    }
}

/// The `values.len()` largest elements of `row`, NaN apart, into `values` in
/// rank order and their columns into `places`, the first column first among
/// equal elements, a rank past the elements apart from NaN NaN at column 0:
/// the ranks of the lane set's [`Top`](lane::Top), in one pass over the row
/// that sets each element after the equal ones it meets.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn largest(row: &[f32], values: &mut [f32], places: &mut [u32]) {
    let k = values.len();
    if k == RANKED {
        return self::largest_four(row, values, places);
    }
    let mut held = 0;
    for (column, &value) in (0_u32..).zip(row) {
        if value.is_nan() {
            continue;
        }
        let mut at = held;
        while at > 0 && value > values[at - 1] {
            at -= 1;
        }
        if at < k {
            // The element into its rank, each held rank after it one down
            // and the last off the end where every rank is held: one swap a
            // rank, no move of a run.
            let (mut carried, mut carried_place) = (value, column);
            for rank in at..=held.min(k - 1) {
                mem::swap(&mut values[rank], &mut carried);
                mem::swap(&mut places[rank], &mut carried_place);
            }
            held = (held + 1).min(k);
        }
    }
    values[held..].fill(f32::NAN);
    places[held..].fill(0);
}

/// The ranks [`largest`] answers for four of them, held in four values and
/// four columns of the loop, not in the slices: an element at or under the
/// last of four held ranks stays out in one compare, every other one finds
/// its rank from the first down (the first rank it passes, as the walk up
/// from the last finds it over ranks that never rise) and pushes the ranks
/// after it one down.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn largest_four(row: &[f32], values: &mut [f32], places: &mut [u32]) {
    let ([mut v0, mut v1, mut v2, mut v3], [mut p0, mut p1, mut p2, mut p3]) =
        ([f32::NAN; RANKED], [0_u32; RANKED]);
    let mut held = 0;
    for (column, &value) in (0_u32..).zip(row) {
        if value.is_nan() || (held == RANKED && value <= v3) {
            continue;
        }
        if held == 0 || value > v0 {
            (v3, p3, v2, p2, v1, p1) = (v2, p2, v1, p1, v0, p0);
            (v0, p0) = (value, column);
        } else if held == 1 || value > v1 {
            (v3, p3, v2, p2) = (v2, p2, v1, p1);
            (v1, p1) = (value, column);
        } else if held == 2 || value > v2 {
            (v3, p3) = (v2, p2);
            (v2, p2) = (value, column);
        } else {
            (v3, p3) = (value, column);
        }
        held = (held + 1).min(RANKED);
    }
    values[..held].copy_from_slice(&[v0, v1, v2, v3][..held]);
    places[..held].copy_from_slice(&[p0, p1, p2, p3][..held]);
    values[held..].fill(f32::NAN);
    places[held..].fill(0);
}

/// The ranks of a router [`largest_four`] holds in values of its loop: the
/// experts a token of GPT-OSS takes.
#[cfg(feature = "alloc")]
const RANKED: usize = 4;

/// The body of [`__expert_linear`], `GptOssExperts`' projection of one
/// expert: [`scaled_product`] of `x` and the expert's MXFP4 weights, then
/// `+ bias`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn expert_linear_entry(
    y: Operand,
    x: Operand,
    blocks: Operand,
    scales: Operand,
    bias: Operand,
) -> Status {
    let mut product = Tensor::empty(y.encoding, y.sizes());
    step!(scaled_product(product.out(), x, blocks, scales));
    Zips::<{ Binary::Add }, { Width::Single }>::zip(
        y,
        product.view(),
        Some(bias),
        0.0,
        1.0,
    )
}

/// The body of [`__expert`]: [`__expert_linear`] of the gate and up
/// projection, [`__gated_clamped`] of its even and odd channels and
/// [`__expert_linear`] of the down projection.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn expert_entry(
    y: Operand,
    x: Operand,
    gate_up: [Operand; 3],
    down: [Operand; 3],
    alpha: f64,
    limit: f64,
) -> Status {
    let [blocks, scales, bias] = gate_up;
    let (count, width) = (x.extents[0], blocks.extents[1]);
    let mut projected = Tensor::empty(Code::Bf16, &[count, width]);
    step!(__expert_linear(projected.out(), x, blocks, scales, bias));
    let both = projected.view();
    let mut gated = Tensor::empty(Code::Bf16, &[count, width / 2]);
    step!(__gated_clamped(
        gated.out(),
        both.slice(1, 0, width, 2),
        both.slice(1, 1, width, 2),
        alpha,
        limit,
    ));
    let [blocks, scales, bias] = down;
    __expert_linear(y, gated.view(), blocks, scales, bias)
}

/// The weights of expert `expert` of the packed `[blocks, scales, bias]` of
/// every expert: its blocks and scales turned to `[in, out]`, its bias.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
#[inline(always)]
fn selected(parts: [Operand; 3], expert: usize) -> [Operand; 3] {
    let [blocks, scales, bias] = parts;
    [
        Layout::select(blocks, 0, expert).transpose(0, 1),
        Layout::select(scales, 0, expert).transpose(0, 1),
        Layout::select(bias, 0, expert),
    ]
}

/// The first integer of an `I64` tensor as a count.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn counted(tensor: &Tensor) -> Option<usize> {
    usize::try_from(*tensor.integers().first()?).ok()
}

/// The body of [`__experts_weight_stationary`], the weight-stationary loop
/// of `GptOssExperts.forward`: the one-hot of the routed experts, the hit
/// experts, and per hit expert its tokens gathered, [`__expert`] over them
/// and the answers put into their slots of `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn experts_weight_stationary_entry(
    y: Operand,
    x: Operand,
    indices: Operand,
    gate_up: [Operand; 3],
    down: [Operand; 3],
    alpha: f64,
    limit: f64,
) -> Status {
    let [tokens, hidden] = [x.extents[0], x.extents[1]];
    let (top_k, experts) = (indices.extents[1], gate_up[0].extents[0]);
    let Ok(stride) = u32::try_from(top_k) else {
        return Status::Shape;
    };
    step!(Fills::fill(y, 0.0, 0.0));
    let mut hot = Tensor::empty(Code::I32, &[tokens, top_k, experts]);
    step!(one_hot(hot.out(), indices));
    let expert_mask = hot.view().permute(&[2, 1, 0]);
    let mut hits = Tensor::empty(Code::I64, &[experts]);
    let mask = expert_mask.axes_mask(&[1, 2]);
    step!(Folds::<{ Fold::Sum }, { Width::Single }>::fold(
        hits.out().reduced(expert_mask, mask),
        expert_mask,
        mask,
    ));
    let mut greater = Tensor::empty(Code::Bool8, &[experts]);
    step!(Zips::<{ Binary::Gt }, { Width::Single }>::zip(
        greater.out(),
        hits.view(),
        None,
        0.0,
        1.0,
    ));
    let mut expert_hit = Tensor::empty(Code::I64, &[experts, 1]);
    let mut hit_count = Tensor::empty(Code::I64, &[]);
    step!(nonzero(expert_hit.out(), hit_count.out(), greater.view()));
    let Some(hit) = counted(&hit_count) else {
        return Status::Shape;
    };
    let Some(hit_experts) = expert_hit.integers().get(..hit) else {
        return Status::Shape;
    };
    for &expert_idx in hit_experts {
        let Ok(expert) = usize::try_from(expert_idx) else {
            return Status::Shape;
        };
        if expert == experts {
            continue;
        }
        let mut found = Tensor::empty(Code::I64, &[top_k * tokens, 2]);
        let mut found_count = Tensor::empty(Code::I64, &[]);
        step!(nonzero(
            found.out(),
            found_count.out(),
            Layout::select(expert_mask, 0, expert),
        ));
        let Some(count) = counted(&found_count) else {
            return Status::Shape;
        };
        let pairs = found.view().slice(0, 0, count, 1);
        let top_k_pos = Layout::select(pairs, 1, 0);
        let token_idx = Layout::select(pairs, 1, 1);
        let mut current_state = Tensor::empty(Code::Bf16, &[count, hidden]);
        step!(Takes::take(current_state.out(), x, 0, token_idx));
        let [gu_blocks, gu_scales, gu_bias] = selected(gate_up, expert);
        let [d_blocks, d_scales, d_bias] = selected(down, expert);
        let mut out = Tensor::empty(Code::Bf16, &[count, d_blocks.extents[1]]);
        step!(__expert(
            out.out(),
            current_state.view(),
            gu_blocks,
            gu_scales,
            gu_bias,
            d_blocks,
            d_scales,
            d_bias,
            alpha,
            limit,
        ));
        let mut token_offsets = Tensor::empty(Code::I64, &[count]);
        step!(Zips::<{ Binary::Mul }, { Width::Single }>::zip(
            token_offsets.out(),
            token_idx,
            None,
            f64::from(stride),
            1.0,
        ));
        let mut slots = Tensor::empty(Code::I64, &[count]);
        step!(Zips::<{ Binary::Add }, { Width::Single }>::zip(
            slots.out(),
            token_offsets.view(),
            Some(top_k_pos),
            0.0,
            1.0,
        ));
        step!(Puts::put(
            y.view(&[tokens * top_k, hidden]),
            0,
            slots.view(),
            out.view(),
        ));
    }
    Status::Done
}

/// The body of [`__experts_activation_stationary`], the per-slot loop of
/// `GptOssExperts.forward`: per routed slot [`__expert`] over its token
/// and the answer copied into the slot of `y`.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn experts_activation_stationary_entry(
    y: Operand,
    x: Operand,
    indices: Operand,
    gate_up: [Operand; 3],
    down: [Operand; 3],
    alpha: f64,
    limit: f64,
) -> Status {
    let [tokens, hidden] = [x.extents[0], x.extents[1]];
    let top_k = indices.extents[1];
    let slots = tokens * top_k;
    let mut ids = Tensor::empty(Code::I64, &[slots]);
    step!(Copies::<{ Rounding::Kept }>::copy(
        ids.out(),
        indices.view(&[slots]),
    ));
    let rows = y.view(&[slots, hidden]);
    for (slot, &id) in ids.integers().iter().enumerate() {
        let Ok(expert) = usize::try_from(id.cast_unsigned()) else {
            return Status::Shape;
        };
        let [gu_blocks, gu_scales, gu_bias] = selected(gate_up, expert);
        let [d_blocks, d_scales, d_bias] = selected(down, expert);
        let mut out = Tensor::empty(Code::Bf16, &[1, d_blocks.extents[1]]);
        step!(__expert(
            out.out(),
            x.slice(0, slot / top_k, slot / top_k + 1, 1),
            gu_blocks,
            gu_scales,
            gu_bias,
            d_blocks,
            d_scales,
            d_bias,
            alpha,
            limit,
        ));
        step!(Copies::<{ Rounding::Kept }>::copy(
            rows.slice(0, slot, slot + 1, 1),
            out.view(),
        ));
    }
    Status::Done
}

/// [`cache_rows`] of the keys and of the values of one step at once, where
/// both tables share their extents and strides, both sources theirs, and
/// the rows of one place of the last two axes take the place road of
/// [`cache_rows`]: each index decoded once for both, each run of rows one
/// offset for both, each row of the key before the row of the value of its
/// place, the bytes both calls of [`cache_rows`] write; `None` for every
/// other form.
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn cache_pair(
    [(keys, key), (values, value)]: [(&Operand, &Operand); 2],
    axis: usize,
    index: &Operand,
) -> Option<Status> {
    let rank = keys.rank;
    let alike = |a: &Operand, b: &Operand| {
        a.rank == b.rank
            && a.encoding == b.encoding
            && self::same(&a.extents[..a.rank], &b.extents[..a.rank])
            && self::same(&a.strides[..a.rank], &b.strides[..a.rank])
    };
    let served = rank >= 2
        && axis + 2 == rank
        && index.rank == 1
        && alike(keys, values)
        && alike(key, value)
        && key.rank == rank
        && keys.encoding == key.encoding
        && keys.strides[rank - 1] == 1
        && key.strides[rank - 1] == 1
        && self::same_but(&key.extents[..rank], &keys.extents[..rank], axis)
        && key.extents[axis] == index.extents[0]
        && self::filled(&key.extents[..rank])
        && !matches!(
            keys.encoding,
            Code::E2m1 | Code::I4 | Code::U4 | Code::Q4_0 | Code::Q8_0
        );
    if !served {
        return None;
    }
    let (size, _) = element(keys.encoding);
    let bytes = size * key.extents[rank - 1];
    let extent = keys.extents[axis] as i64;
    let count = index.extents[0];
    let wrapped = |held: i64| if held < 0 { held + extent } else { held };
    // `I64` positions one after the other read as a slice where they stand,
    // checked once and read again a row; other positions decoded once into
    // places held on the stack, more in a vector.
    let lined = (index.encoding == Code::I64
        && index.strides[0] == 1
        && (index.base() as usize).is_multiple_of(8))
    // SAFETY: the caller holds the positions, one after the other, on
    // eight-byte bounds.
    .then(|| unsafe {
        slice::from_raw_parts(index.base().cast::<i64>(), count)
    });
    let (mut few, mut many) = ([0_isize; 8], Vec::new());
    let places = match lined {
        Some(_) => &mut few[..0],
        None => held_run(&mut few, &mut many, count),
    };
    for at in 0..count {
        let held = wrapped(match lined {
            Some(positions) => positions[at],
            // SAFETY: the caller holds the index operand.
            None => unsafe {
                decode_integer(
                    index.encoding,
                    index.base(),
                    index.offset(&[at]),
                )
            },
        });
        if held < 0 || held >= extent {
            return Some(Status::Index);
        }
        if let Some(place) = places.get_mut(at) {
            *place = held as isize;
        }
    }
    let place = |row: usize| match lined {
        Some(positions) => wrapped(positions[row]) as isize,
        None => places[row],
    };
    let step = size as isize;
    let [into, from] =
        [keys.strides[axis], key.strides[axis]].map(|stride| stride * step);
    let mut outer = [0_usize; RANK];
    loop {
        // Two offsets in the loop of the caller, no closure out of line, the
        // whole index (its axes past the rank zero, as `offset` takes them).
        let to = keys.offset(&outer) * step;
        let at = key.offset(&outer) * step;
        for row in 0..count {
            let place = place(row);
            let [from, to] = [at + row as isize * from, to + place * into];
            // SAFETY: the caller holds the tables and the sources, each row
            // of `bytes` bytes one after the other, apart from each other.
            unsafe {
                run_moved(
                    key.base().offset(from),
                    keys.base().offset(to),
                    bytes,
                );
                run_moved(
                    value.base().offset(from),
                    values.base().offset(to),
                    bytes,
                );
            }
        }
        if !advance(&mut outer[..axis], &key.extents[..axis]) {
            return Some(Status::Done);
        }
    }
}

/// [`__put`] of `source` into `table` along `axis` for rows along a last axis
/// past `axis`, one element after the other in both of one whole-byte
/// encoding and of the extents of `table` off `axis`, through one index of
/// one axis: each row of `source` one copy of its bytes into the row its
/// index reaches, the rows in the order [`put_entry`] writes their elements;
/// every other form through [`__put`].
#[cfg(not(bootstrap))]
#[cfg(feature = "alloc")]
fn cache_rows(
    table: Operand,
    axis: usize,
    index: Operand,
    source: Operand,
) -> Status {
    let rank = table.rank;
    let served = rank >= 2
        && axis + 1 < rank
        && index.rank == 1
        && source.rank == rank
        && table.encoding == source.encoding
        && table.strides[rank - 1] == 1
        && source.strides[rank - 1] == 1
        && (0..rank)
            .all(|d| d == axis || source.extents[d] == table.extents[d])
        && source.count() > 0
        && !matches!(
            table.encoding,
            Code::E2m1 | Code::I4 | Code::U4 | Code::Q4_0 | Code::Q8_0
        );
    if !served {
        return __put(table, axis, index, source);
    }
    let (size, _) = element(table.encoding);
    let bytes = size * source.extents[rank - 1];
    if axis + 2 == rank && source.extents[axis] == index.extents[0] {
        // The rows of one place of the last two axes: each index decoded
        // once, every run of rows before them one regular step apart.
        let extent = table.extents[axis] as i64;
        // The places of a step of a decoder held on the stack, more in a
        // vector.
        let (mut few, mut many) = ([0_isize; 8], Vec::new());
        let places = held_run(&mut few, &mut many, index.extents[0]);
        for (at, place) in places.iter_mut().enumerate() {
            // SAFETY: the caller holds the index operand.
            let held = unsafe {
                decode_integer(
                    index.encoding,
                    index.base(),
                    index.offset(&[at]),
                )
            };
            let held = if held < 0 { held + extent } else { held };
            if held < 0 || held >= extent {
                return Status::Index;
            }
            *place = held as isize;
        }
        let step = size as isize;
        let [into, from] = [table.strides[axis], source.strides[axis]]
            .map(|stride| stride * step);
        let mut outer = [0_usize; RANK];
        loop {
            let [to, at] =
                [table, source].map(|view| view.offset(&outer[..rank]) * step);
            for (row, &place) in places.iter().enumerate() {
                // SAFETY: the caller holds the table and the source, each
                // row of `bytes` bytes one after the other, apart from each
                // other.
                unsafe {
                    run_moved(
                        source.base().offset(at + row as isize * from),
                        table.base().offset(to + place * into),
                        bytes,
                    );
                }
            }
            if !advance(&mut outer[..axis], &source.extents[..axis]) {
                return Status::Done;
            }
        }
    }
    let mut position = [0_usize; RANK];
    loop {
        let at = &position[..rank];
        // SAFETY: the caller holds the index operand.
        let Some(target) = (unsafe { reach(&table, &index, at, axis) }) else {
            return Status::Index;
        };
        let into = table.offset(&target[..rank]);
        // SAFETY: the caller holds the table and the source, each row of
        // `bytes` bytes one after the other, apart from each other.
        unsafe {
            run_moved(
                source.base().offset(source.offset(at) * size as isize),
                table.base().offset(into * size as isize),
                bytes,
            );
        }
        if !advance(&mut position[..rank - 1], &source.extents[..rank - 1]) {
            return Status::Done;
        }
    }
}

/// The body of [`__put`]: each element of `source` into the element of
/// `table` its index reaches along `axis`.
fn put_entry(
    table: Operand,
    axis: usize,
    index: Operand,
    source: Operand,
) -> Status {
    if axis >= table.rank || source.rank != table.rank + index.rank - 1 {
        return Status::Shape;
    }
    if source.count() == 0 {
        return Status::Done;
    }
    let plain = table.encoding == source.encoding
        && !matches!(
            table.encoding,
            Code::E2m1 | Code::I4 | Code::U4 | Code::Q4_0 | Code::Q8_0
        );
    let mut position = [0_usize; RANK];
    loop {
        let at = &position[..source.rank];
        // SAFETY: the caller holds the index operand.
        let Some(target) = (unsafe { reach(&table, &index, at, axis) }) else {
            return Status::Index;
        };
        let into = table.offset(&target[..table.rank]);
        // SAFETY: the caller holds the table and the source.
        let written = unsafe {
            if plain {
                let (size, _) = element(table.encoding);
                ptr::copy(
                    source.base().offset(source.offset(at) * size as isize),
                    table.base().offset(into * size as isize),
                    size,
                );
                true
            } else {
                encode(&table, into, load(&source, at))
            }
        };
        if !written {
            return Status::Unanswered;
        }
        if !advance(
            &mut position[..source.rank],
            &source.extents[..source.rank],
        ) {
            return Status::Done;
        }
    }
}

/// The body of [`zip`]: `y = a op alpha · b`, `b` absent taking `constant`.
#[inline(always)]
unsafe fn map_binary_body<const OP: Binary, const WIDTH: Width>(
    a: Operand,
    b: Option<Operand>,
    y: Operand,
    constant: f64,
    alpha: f64,
) -> Status {
    if !__fits(a, y) || b.is_some_and(|b| !__fits(b, y)) {
        return Status::Shape;
    }
    let integral = a.integral()
        && b.is_none_or(|b| b.integral())
        && alpha == 1.0
        && (y.integral()
            || matches!(
                OP,
                Binary::Eq
                    | Binary::Ne
                    | Binary::Lt
                    | Binary::Le
                    | Binary::Gt
                    | Binary::Ge
            ));
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        let out = y.offset(index);
        broadcast(index, &a, &mut at);
        if integral {
            // SAFETY: the caller holds A, B and Y.
            unsafe {
                let left = decode_integer(
                    a.encoding,
                    a.base(),
                    a.offset(&at[..a.rank]),
                );
                let right = match b {
                    Some(b) => {
                        broadcast(index, &b, &mut at);
                        decode_integer(
                            b.encoding,
                            b.base(),
                            b.offset(&at[..b.rank]),
                        )
                    }
                    None => constant as i64,
                };
                let Some(answer) = binary_integer::<OP>(left, right) else {
                    return Status::Unanswered;
                };
                encode_integer(&y, out, answer);
            }
            return Status::Done;
        }
        // SAFETY: the caller holds A and B.
        let left = rounded::<WIDTH>(unsafe { load(&a, &at[..a.rank]) });
        let right = match b {
            Some(b) => {
                broadcast(index, &b, &mut at);
                // SAFETY: as above.
                rounded::<WIDTH>(unsafe { load(&b, &at[..b.rank]) })
            }
            None => rounded::<WIDTH>(constant),
        };
        let Some(answer) =
            binary_value::<OP, WIDTH>(left, right, rounded::<WIDTH>(alpha))
        else {
            return Status::Unanswered;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, out, answer) } {
            Status::Done
        } else {
            Status::Unanswered
        }
    })
}

/// Applies one binary operation at a row's precision.
#[inline(always)]
fn binary_value<const OP: Binary, const WIDTH: Width>(
    left: f64,
    right: f64,
    alpha: f64,
) -> Option<f64> {
    let r = |x: f64| rounded::<WIDTH>(x);
    let scaled = if alpha == 1.0 {
        right
    } else {
        r(alpha * right)
    };
    Some(match OP {
        Binary::Add => r(left + scaled),
        Binary::Sub => r(left - scaled),
        Binary::Mul => r(left * right),
        Binary::Div => r(left / right),
        Binary::Max => {
            if left.is_nan() || right.is_nan() {
                f64::NAN
            } else {
                left.max(right)
            }
        }
        Binary::Min => {
            if left.is_nan() || right.is_nan() {
                f64::NAN
            } else {
                left.min(right)
            }
        }
        Binary::Pow => {
            if right == 2.0 {
                r(left * left)
            } else if matches!(WIDTH, Width::Double) {
                <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(
                    right
                        * <f64 as math::Elementary<
                            { math::Tolerance::Micro },
                        >>::ln(left),
                )
            } else {
                f64::from(<f32 as ::polyasm_plugin_math::Elementary<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::pow(left as f32, right as f32))
            }
        }
        Binary::Remainder => {
            let rest = r(left % right);
            if rest != 0.0 && (rest < 0.0) != (right < 0.0) {
                r(rest + right)
            } else {
                rest
            }
        }
        Binary::FloorDivide => core::f64::math::floor(r(left / right)),
        Binary::Atan2 => r(left.atan2_approx(right)),
        Binary::Eq => f64::from(u8::from(left == right)),
        Binary::Ne => f64::from(u8::from(left != right)),
        Binary::Lt => f64::from(u8::from(left < right)),
        Binary::Le => f64::from(u8::from(left <= right)),
        Binary::Gt => f64::from(u8::from(left > right)),
        Binary::Ge => f64::from(u8::from(left >= right)),
        Binary::And => f64::from(u8::from(left != 0.0 && right != 0.0)),
        Binary::Or => f64::from(u8::from(left != 0.0 || right != 0.0)),
        Binary::Xor => f64::from(u8::from((left != 0.0) != (right != 0.0))),
        _ => return None,
    })
}

/// Applies one binary operation to two integers exactly.
#[inline(always)]
fn binary_integer<const OP: Binary>(left: i64, right: i64) -> Option<i64> {
    Some(match OP {
        Binary::Add => left.wrapping_add(right),
        Binary::Sub => left.wrapping_sub(right),
        Binary::Mul => left.wrapping_mul(right),
        Binary::Div | Binary::FloorDivide => {
            if right == 0 {
                return None;
            }
            left.div_euclid(right)
                - i64::from(right < 0 && left.rem_euclid(right) != 0)
        }
        Binary::Remainder => {
            if right == 0 {
                return None;
            }
            let rest = left % right;
            if rest != 0 && (rest < 0) != (right < 0) {
                rest + right
            } else {
                rest
            }
        }
        Binary::Max => left.max(right),
        Binary::Min => left.min(right),
        Binary::Eq => i64::from(left == right),
        Binary::Ne => i64::from(left != right),
        Binary::Lt => i64::from(left < right),
        Binary::Le => i64::from(left <= right),
        Binary::Gt => i64::from(left > right),
        Binary::Ge => i64::from(left >= right),
        Binary::And => left & right,
        Binary::Or => left | right,
        Binary::Xor => left ^ right,
        Binary::ShiftLeft => left.wrapping_shl(right as u32),
        Binary::ShiftRight => left.wrapping_shr(right as u32),
        _ => return None,
    })
}

/// The four-quadrant arctangent in binary64.
trait Arctangent {
    fn atan2_approx(self, x: f64) -> f64;
}

impl Arctangent for f64 {
    fn atan2_approx(self, x: f64) -> f64 {
        let y = self;
        if y.is_nan() || x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 && y == 0.0 {
            return if x.is_sign_negative() {
                core::f64::consts::PI.copysign(y)
            } else {
                y
            };
        }
        let (ratio, offset) = if x.abs() >= y.abs() {
            (
                y / x,
                if x < 0.0 {
                    core::f64::consts::PI.copysign(y)
                } else {
                    0.0
                },
            )
        } else {
            (-x / y, core::f64::consts::FRAC_PI_2.copysign(y))
        };
        // atan by argument halving and its series.
        let mut value = ratio;
        let mut doubled = 0;
        while value.abs() > 0.125 {
            value /= 1.0 + core::f64::math::sqrt(1.0 + value * value);
            doubled += 1;
        }
        let square = value * value;
        let mut term = value;
        let mut sum = value;
        for index in 1..20 {
            term *= -square;
            sum += term / f64::from(2 * index + 1);
        }
        sum * f64::from(1_u32 << doubled) + offset
    }
}

/// Writes `y = op(x)` for the [`Unary`] op `OP` and its two scalar
/// attributes `first` and `second`, `x` broadcast to `y`, and answers its
/// [`Status`]: rows of binary32 or BF16 elements one after the other on the
/// row road ([`mapped`]) at [`Width::Single`], every other operand on the
/// element road ([`map_unary_body`]), each element computed at the
/// [`Width`] `WIDTH` as both roads compute it.
#[cfg(not(bootstrap))]
#[inline(always)]
fn map_entry<const OP: Unary, const WIDTH: Width>(
    y: Operand,
    x: Operand,
    first: f64,
    second: f64,
) -> Status {
    let x = x.lifted(y.rank);
    let road = match WIDTH {
        Width::Single => self::unary_lined::<OP>(&x, &y),
        Width::Double => None,
    };
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe {
        match road {
            Some(road) => road([&x, &y], [first, second]),
            None => map_unary_body::<OP, WIDTH>(x, y, first, second),
        }
    }
}

/// One road of the rows of a unary element-wise function.
type Mapped = unsafe fn([&Operand; 2], [f64; 2]) -> Status;

/// The row road of [`__map`] where it serves: binary32 and BF16 operands
/// that fit `y`, the elements of each row of `y` one after the other and
/// those of each row of `x` one after the other or one element over the
/// row.
#[inline(always)]
fn unary_lined<const OP: Unary>(x: &Operand, y: &Operand) -> Option<Mapped> {
    let last = y.rank.checked_sub(1)?;
    let served = y.strides[last] == 1
        && y.count() > 0
        && self::fits(x, y)
        && (x.strides[last] == 1 || x.extents[last] == 1);
    Some(match (served, x.encoding, y.encoding) {
        (false, ..) => return None,
        (_, Code::F32, Code::F32) => mapped::<OP, Single, Single>,
        (_, Code::F32, Code::Bf16) => mapped::<OP, Single, Brain>,
        (_, Code::Bf16, Code::F32) => mapped::<OP, Brain, Single>,
        (_, Code::Bf16, Code::Bf16) => mapped::<OP, Brain, Brain>,
        _ => return None,
    })
}

/// The row road of [`__map`]: the op chosen once, then [`each`] (or
/// [`lanes`] with the exponential of sixteen lanes, [`__exp`]) over the
/// rows; the SiLU of unit beta, the square, the reciprocal square root and
/// the exponential in binary32 operations, each rounded once as
/// [`unary_value`] rounds its binary64 step, every other op through
/// [`unary_value`] at binary32 precision: the bits [`map_unary_body`]
/// writes.
#[inline(always)]
unsafe fn mapped<const OP: Unary, X: Element, Y: Element>(
    operands: [&Operand; 2],
    [first, second]: [f64; 2],
) -> Status {
    let square = |value: F32x16| {
        vector::Zip::<{ vector::Name::F32x16Mul }>::zip(value, value)
    };
    // SAFETY: forwarded from the caller.
    unsafe {
        match OP {
            Unary::Silu if first == 0.0 || first == 1.0 => {
                lanes::<X, Y>(operands, |value| {
                    let negated =
                        vector::Zip::<{ vector::Name::F32x16Sub }>::zip(
                            [-0.0; VECTOR],
                            value,
                        );
                    let raised =
                        vector::Map::<{ vector::Name::F32x16Exp }>::map(
                            negated,
                        );
                    let below = vector::Zip::<{ vector::Name::F32x16Add }>::zip(
                        [1.0; VECTOR],
                        raised,
                    );
                    vector::Zip::<{ vector::Name::F32x16Div }>::zip(
                        value, below,
                    )
                })
            }
            Unary::Square => lanes::<X, Y>(operands, square),
            Unary::PowScalar if first == 2.0 => lanes::<X, Y>(operands, square),
            Unary::Rsqrt => each::<X, Y>(operands, |value| {
                Some(1.0 / core::f32::math::sqrt(value))
            }),
            Unary::Exp => lanes::<X, Y>(operands, |value| {
                vector::Map::<{ vector::Name::F32x16Exp }>::map(value)
            }),
            _ => each::<X, Y>(operands, |value| {
                unary_value::<OP, { Width::Single }>(
                    f64::from(value),
                    first,
                    second,
                )
                .map(|answer| answer as f32)
            }),
        }
    }
}

/// Each row of `y` in runs of sixteen elements, the elements of each run of
/// `x` read as binary32 into the lanes of one vector, answered through
/// `function` lane by lane and narrowed once into the encoding of `y`.
#[inline(always)]
unsafe fn lanes<X: Element, Y: Element>(
    [x, y]: [&Operand; 2],
    function: impl Fn(F32x16) -> F32x16,
) -> Status {
    let last = y.rank - 1;
    let width = y.extents[last];
    let step = isize::from(x.extents[last] != 1);
    // The bases as values of the loop, so no store of a run reads them
    // again from the operands.
    let [x_base, y_base] = [x, y].map(|view| view.base());
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    loop {
        broadcast(&index[..y.rank], x, &mut at);
        let x_first = x.offset(&at[..x.rank]);
        let y_first = y.offset(&index);
        for start in (0..width).step_by(VECTOR) {
            let count = VECTOR.min(width - start);
            let first = x_first + start as isize * step;
            // SAFETY: the caller holds every element of X.
            let held = unsafe { taken::<X>(x_base, first, step, count) };
            let answers = function(held);
            let to = y_first + start as isize;
            // SAFETY: the caller holds every element of Y for writing.
            unsafe { Y::store(y_base, to, answers, count) };
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Status::Done;
        }
    }
}

/// Each row of `y` one loop over its elements, each element of `x` read as
/// binary32, answered through `function` and narrowed once into the
/// encoding of `y`.
#[inline(always)]
unsafe fn each<X: Element, Y: Element>(
    [x, y]: [&Operand; 2],
    function: impl Fn(f32) -> Option<f32>,
) -> Status {
    let last = y.rank - 1;
    let width = y.extents[last];
    let step = isize::from(x.extents[last] != 1);
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    loop {
        broadcast(&index[..y.rank], x, &mut at);
        let x_first = x.offset(&at[..x.rank]);
        let y_first = y.offset(&index);
        for i in 0..width as isize {
            // SAFETY: the caller holds every element of X and Y.
            let value = unsafe { X::read(x.base(), x_first + i * step) };
            let Some(answer) = function(value) else {
                return Status::Unanswered;
            };
            // SAFETY: the caller holds every element of Y for writing.
            unsafe { Y::write(y.base(), y_first + i, answer) };
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return Status::Done;
        }
    }
}

/// The hyperbolic tangent, rounded once from binary64.
fn tanh64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    if magnitude > 22.0 {
        return value.signum();
    }
    if magnitude < 1.0e-9 {
        return value;
    }
    let twice = <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(
        -2.0 * magnitude,
    );
    let answer = (1.0 - twice) / (1.0 + twice);
    if value < 0.0 { -answer } else { answer }
}

/// The error function, rounded once from binary64: its Maclaurin series
/// below two and the continued fraction of its complement above.
fn erf64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    let answer = if magnitude < 2.0 {
        let square = magnitude * magnitude;
        let mut term = magnitude;
        let mut sum = magnitude;
        let mut index = 0.0;
        while term.abs() > 1.0e-17 * sum.abs() {
            index += 1.0;
            term *= -square / index;
            sum += term / (2.0 * index + 1.0);
        }
        sum * core::f64::consts::FRAC_2_SQRT_PI
    } else if magnitude > 6.0 {
        1.0
    } else {
        let mut fraction = 0.0;
        for index in (1..=60).rev() {
            fraction = f64::from(index) / 2.0 / (magnitude + fraction);
        }
        1.0 - <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(
            -magnitude * magnitude,
        ) / (magnitude + fraction)
            / core::f64::math::sqrt(core::f64::consts::PI)
    };
    if value < 0.0 { -answer } else { answer }
}

/// Applies one unary operation at a row's precision.
#[inline(always)]
fn unary_value<const OP: Unary, const WIDTH: Width>(
    value: f64,
    first: f64,
    second: f64,
) -> Option<f64> {
    let r = |x: f64| rounded::<WIDTH>(x);
    let narrow = value as f32;
    let exp = |x: f64| {
        if matches!(WIDTH, Width::Double) {
            <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(x)
        } else {
            f64::from(exp32(x as f32))
        }
    };
    let sigmoid = |x: f64| r(1.0 / r(1.0 + exp(-x)));
    Some(match OP {
        Unary::Identity => value,
        Unary::Neg => -value,
        Unary::Abs => value.abs(),
        Unary::Exp => exp(value),
        Unary::Exp2 => r(<f64 as math::Elementary<
            { math::Tolerance::Micro },
        >>::exp(value * core::f64::consts::LN_2)),
        Unary::Expm1 => r(if value.abs() < 1.0e-5 {
            value + value * value / 2.0
        } else {
            <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(value)
                - 1.0
        }),
        Unary::Log => {
            if matches!(WIDTH, Width::Double) {
                <f64 as math::Elementary<{ math::Tolerance::Micro }>>::ln(value)
            } else {
                f64::from(<f32 as math::Elementary<
                    { math::Tolerance::Micro },
                >>::ln(narrow))
            }
        }
        Unary::Log2 => r(<f64 as math::Elementary<
            { math::Tolerance::Micro },
        >>::ln(value)
            / core::f64::consts::LN_2),
        Unary::Log1p => r(if value.abs() < 1.0e-5 {
            value - value * value / 2.0
        } else {
            <f64 as math::Elementary<{ math::Tolerance::Micro }>>::ln(
                1.0 + value,
            )
        }),
        Unary::Sqrt => r(core::f64::math::sqrt(value)),
        Unary::Rsqrt => r(1.0 / r(core::f64::math::sqrt(value))),
        Unary::Reciprocal => r(1.0 / value),
        Unary::Sigmoid => sigmoid(value),
        Unary::Silu => {
            let beta = if first == 0.0 { 1.0 } else { first };
            let scaled = if beta == 1.0 { value } else { r(beta * value) };
            r(value / r(1.0 + exp(-scaled)))
        }
        Unary::Tanh => r(tanh64(value)),
        Unary::Erf => r(erf64(value)),
        Unary::GeluErf => {
            let inner = r(erf64(r(value * core::f64::consts::FRAC_1_SQRT_2)));
            r(r(0.5 * value) * r(1.0 + inner))
        }
        Unary::GeluTanh => {
            let cube = r(r(value * value) * value);
            let inner =
                r(0.797_884_560_802_865_4 * r(value + r(0.044_715 * cube)));
            r(r(0.5 * value) * r(1.0 + r(tanh64(inner))))
        }
        Unary::Relu => {
            if value > 0.0 || value.is_nan() {
                value
            } else {
                0.0
            }
        }
        Unary::LeakyRelu => {
            if value >= 0.0 {
                value
            } else {
                r(first * value)
            }
        }
        Unary::Elu => {
            if value > 0.0 {
                value
            } else {
                r(first * r(exp(value) - 1.0))
            }
        }
        Unary::Softplus => {
            let beta = if first == 0.0 { 1.0 } else { first };
            let threshold = if second == 0.0 { 20.0 } else { second };
            let scaled = r(beta * value);
            if scaled > threshold {
                value
            } else {
                r(r(<f64 as math::Elementary<{ math::Tolerance::Micro }>>::ln(
                    1.0 + <f64 as math::Elementary<
                        { math::Tolerance::Micro },
                    >>::exp(scaled),
                )) / beta)
            }
        }
        Unary::HardSigmoid => (r(value / 6.0) + 0.5).clamp(0.0, 1.0),
        Unary::HardSwish => {
            r(value * r((r(value + 3.0)).clamp(0.0, 6.0) / 6.0))
        }
        Unary::Mish => r(value
            * r(tanh64(
                <f64 as math::Elementary<{ math::Tolerance::Micro }>>::ln(
                    1.0 + <f64 as math::Elementary<
                        { math::Tolerance::Micro },
                    >>::exp(value),
                ),
            ))),
        Unary::Sin => {
            if matches!(WIDTH, Width::Double) {
                value.sin_approx()
            } else {
                f64::from(<f32 as ::polyasm_plugin_math::Elementary<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::sin(narrow))
            }
        }
        Unary::Cos => {
            if matches!(WIDTH, Width::Double) {
                value.cos_approx()
            } else {
                f64::from(<f32 as ::polyasm_plugin_math::Elementary<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::cos(narrow))
            }
        }
        Unary::Floor => core::f64::math::floor(value),
        Unary::Ceil => core::f64::math::ceil(value),
        Unary::Round => core::f64::math::round(value),
        Unary::RoundEven => core::f64::math::round_ties_even(value),
        Unary::Trunc => core::f64::math::trunc(value),
        Unary::PowScalar => {
            // The exponents PyTorch answers by products and roots, in its
            // order of operations; every other exponent through `pow`.
            if first == 2.0 {
                r(value * value)
            } else if first == 1.0 {
                value
            } else if first == 0.0 {
                1.0
            } else if first == 3.0 {
                r(r(value * value) * value)
            } else if first == 0.5 {
                r(core::f64::math::sqrt(value))
            } else if first == -0.5 {
                r(1.0 / r(core::f64::math::sqrt(value)))
            } else if first == -1.0 {
                r(1.0 / value)
            } else if first == -2.0 {
                r(1.0 / r(value * value))
            } else if matches!(WIDTH, Width::Double) {
                <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(
                    first
                        * <f64 as math::Elementary<
                            { math::Tolerance::Micro },
                        >>::ln(value),
                )
            } else {
                f64::from(<f32 as ::polyasm_plugin_math::Elementary<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::pow(narrow, first as f32))
            }
        }
        Unary::Clamp => {
            let low = if first.is_nan() {
                value
            } else {
                value.max(first)
            };
            if second.is_nan() {
                low
            } else {
                low.min(second)
            }
        }
        Unary::Affine => r(r(first * value) + second),
        Unary::Not => f64::from(u8::from(value == 0.0)),
        Unary::Sign => {
            if value > 0.0 {
                1.0
            } else if value < 0.0 {
                -1.0
            } else {
                value
            }
        }
        Unary::Square => r(value * value),
    })
}

/// Sine and cosine in binary64 by the binary32 reduction's series, for the
/// rows that compute in binary64.
trait Trigonometric {
    fn sin_approx(self) -> f64;
    fn cos_approx(self) -> f64;
}

impl Trigonometric for f64 {
    fn sin_approx(self) -> f64 {
        let (quadrant, reduced) = quarter(self);
        let (sine, cosine) = series(reduced);
        match quadrant {
            0 => sine,
            1 => cosine,
            2 => -sine,
            _ => -cosine,
        }
    }

    fn cos_approx(self) -> f64 {
        let (quadrant, reduced) = quarter(self);
        let (sine, cosine) = series(reduced);
        match quadrant {
            0 => cosine,
            1 => -sine,
            2 => -cosine,
            _ => sine,
        }
    }
}

/// Reduces an angle by quarter turns.
fn quarter(angle: f64) -> (i64, f64) {
    let turns = core::f64::math::round(angle * core::f64::consts::FRAC_2_PI);
    let reduced = angle - turns * core::f64::consts::FRAC_PI_2;
    ((turns as i64).rem_euclid(4), reduced)
}

/// The Taylor series of sine and cosine near zero.
fn series(value: f64) -> (f64, f64) {
    let square = -value * value;
    let mut sine = value;
    let mut cosine = 1.0;
    let mut sin_term = value;
    let mut cos_term = 1.0;
    for index in 1..14 {
        let twice = f64::from(2 * index);
        sin_term *= square / (twice * (twice + 1.0));
        cos_term *= square / (twice * (twice - 1.0));
        sine += sin_term;
        cosine += cos_term;
    }
    (sine, cosine)
}

/// The body of [`__map`]: `y = op(x)` with its two scalar attributes, each
/// element of `y` reached through its index.
#[inline(always)]
unsafe fn map_unary_body<const OP: Unary, const WIDTH: Width>(
    x: Operand,
    y: Operand,
    first: f64,
    second: f64,
) -> Status {
    if !__fits(x, y) {
        return Status::Shape;
    }
    let integral = x.integral()
        && y.integral()
        && matches!(
            OP,
            Unary::Identity
                | Unary::Neg
                | Unary::Abs
                | Unary::Not
                | Unary::Sign
        );
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &x, &mut at);
        let out = y.offset(index);
        if integral {
            // SAFETY: the caller holds X and Y.
            unsafe {
                let value = decode_integer(
                    x.encoding,
                    x.base(),
                    x.offset(&at[..x.rank]),
                );
                let answer = match OP {
                    Unary::Neg => value.wrapping_neg(),
                    Unary::Abs => value.wrapping_abs(),
                    Unary::Not => {
                        if x.encoding == Code::Bool8 {
                            i64::from(value == 0)
                        } else {
                            !value
                        }
                    }
                    Unary::Sign => value.signum(),
                    _ => value,
                };
                encode_integer(&y, out, answer);
            }
            return Status::Done;
        }
        // SAFETY: the caller holds X.
        let value = rounded::<WIDTH>(unsafe { load(&x, &at[..x.rank]) });
        let Some(answer) = unary_value::<OP, WIDTH>(value, first, second)
        else {
            return Status::Unanswered;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, out, answer) } {
            Status::Done
        } else {
            Status::Unanswered
        }
    })
}

/// Writes into `y` one fold `op` of [`fold`] over the axes of `x` the
/// bitmask `axes` names, `y` at the rank of `x` with each folded axis of
/// extent one, and answers its status word: the sum, the mean, the sum of
/// squares, the maximum, the minimum and their first places of binary32 or
/// BF16 rows along their elements over the innermost axis alone on the row
/// road ([`folded`]), the sum of every element of binary32 at the single
/// width and of binary64 at the double width whose view covers one block on
/// the block road ([`blocked`]), the sum of every element of binary32 or 32-bit
/// words at the single width and of binary64 or 64-bit words at the double
/// width on the whole road ([`summed`]), every other fold on the element road
/// ([`reduce_body`]), each sum in the order and precision the roads keep.
#[cfg(not(bootstrap))]
#[inline(always)]
fn fold_entry<const OP: Fold, const WIDTH: Width>(
    y: Operand,
    x: Operand,
    axes: u64,
) -> Status {
    let last = x.rank.max(1) - 1;
    let served = x.rank > 0
        && x.rank == y.rank
        && axes == 1 << last
        && x.strides[last] == 1
        && x.extents[last] > 0
        && y.extents[last] == 1
        && (0..last).all(|axis| y.extents[axis] == x.extents[axis])
        && matches!(WIDTH, Width::Single)
        && matches!(
            OP,
            Fold::Sum
                | Fold::Mean
                | Fold::SumSquares
                | Fold::Max
                | Fold::Min
                | Fold::ArgMax
                | Fold::ArgMin
        );
    let whole = matches!(OP, Fold::Sum)
        && x.rank > 0
        && x.rank == y.rank
        && axes == (1 << x.rank) - 1
        && (0..x.rank).all(|axis| x.extents[axis] > 0 && y.extents[axis] == 1);
    // One element keeps the whole road with no call of the block check.
    let many = whole && x.extents[..x.rank].iter().any(|&extent| extent > 1);
    let road: Option<Folded> = match (served, whole, many, WIDTH, x.encoding) {
        (_, _, true, Width::Single, Code::F32) if self::dense(&x, 4) => {
            Some(blocked::<f32>)
        }
        (_, _, true, Width::Double, Code::F64) if self::dense(&x, 8) => {
            Some(blocked::<f64>)
        }
        (_, _, true, Width::Single, Code::I32) if self::dense(&x, 4) => {
            Some(chunked::<i32>)
        }
        (_, _, true, Width::Double, Code::I64) if self::dense(&x, 8) => {
            Some(chunked::<i64>)
        }
        (true, _, _, _, Code::F32) => Some(folded::<OP, Single>),
        (true, _, _, _, Code::Bf16) => Some(folded::<OP, Brain>),
        (_, true, _, Width::Single, Code::F32) => Some(summed::<f32>),
        (_, true, _, Width::Single, Code::I32) => Some(summed::<i32>),
        (_, true, _, Width::Double, Code::F64) => Some(summed::<f64>),
        (_, true, _, Width::Double, Code::I64) => Some(summed::<i64>),
        _ => None,
    };
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe {
        match road {
            Some(road) => road(&x, &y),
            None => reduce_body::<OP, WIDTH>(x, y, axes),
        }
    }
}

/// One road of the rows of a fold.
type Folded = unsafe fn(&Operand, &Operand) -> Status;

/// One element type of the whole road of [`__fold`]: each element read as
/// [`decode`] reads it and rounded as [`rounded`] rounds it at the width of
/// its sum, which keeps each step of the sum in that width.
trait Summand {
    /// The width each element and each step of the sum rounds to.
    type Sum: Copy + Add<Output = Self::Sum>;

    /// The sum of no element.
    const ZERO: Self::Sum;

    /// Reads the element at `offset` in the width of the sum.
    unsafe fn term(base: *const u8, offset: isize) -> Self::Sum;

    /// The bytes of one element.
    const SIZE: usize;

    /// Reads the element at `offset` as [`Summand::term`] reads it, its
    /// bytes in one volatile load, so a loop of such reads keeps each word
    /// alone.
    #[inline(always)]
    unsafe fn word(base: *const u8, offset: isize) -> Self::Sum {
        let mut held = [0_u8; 8];
        // SAFETY: the caller holds the element.
        unsafe {
            let at = base.offset(offset * Self::SIZE as isize);
            match Self::SIZE {
                4 => held[..4]
                    .copy_from_slice(&ptr::read_volatile(at.cast::<[u8; 4]>())),
                _ => held = ptr::read_volatile(at.cast::<[u8; 8]>()),
            }
            Self::term(held.as_ptr(), 0)
        }
    }

    /// The sum as the value [`encode`] writes.
    fn wide(sum: Self::Sum) -> f64;
}

impl Summand for f32 {
    type Sum = f32;

    const SIZE: usize = 4;
    const ZERO: f32 = 0.0;

    #[inline(always)]
    unsafe fn term(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        f32::from_le_bytes(unsafe { bytes::<4>(base, offset * 4) })
    }

    #[inline(always)]
    fn wide(sum: f32) -> f64 {
        f64::from(sum)
    }
}

impl Summand for i32 {
    type Sum = f32;

    const SIZE: usize = 4;
    const ZERO: f32 = 0.0;

    #[inline(always)]
    unsafe fn term(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        i32::from_le_bytes(unsafe { bytes::<4>(base, offset * 4) }) as f32
    }

    #[inline(always)]
    fn wide(sum: f32) -> f64 {
        f64::from(sum)
    }
}

impl Summand for f64 {
    type Sum = f64;

    const SIZE: usize = 8;
    const ZERO: f64 = 0.0;

    #[inline(always)]
    unsafe fn term(base: *const u8, offset: isize) -> f64 {
        // SAFETY: the caller holds the element.
        f64::from_le_bytes(unsafe { bytes::<8>(base, offset * 8) })
    }

    #[inline(always)]
    fn wide(sum: f64) -> f64 {
        sum
    }
}

impl Summand for i64 {
    type Sum = f64;

    const SIZE: usize = 8;
    const ZERO: f64 = 0.0;

    #[inline(always)]
    unsafe fn term(base: *const u8, offset: isize) -> f64 {
        // SAFETY: the caller holds the element.
        i64::from_le_bytes(unsafe { bytes::<8>(base, offset * 8) }) as f64
    }

    #[inline(always)]
    fn wide(sum: f64) -> f64 {
        sum
    }
}

/// The whole road of [`__fold`]: the sum of every element of `x` in
/// row-major order from zero, each element and each step rounded to the
/// width of the sum of `X`, one loop a row of the innermost axis, the bits
/// [`reduce_body`] writes.
#[inline(always)]
unsafe fn summed<X: Summand>(x: &Operand, y: &Operand) -> Status {
    let last = x.rank - 1;
    let width = x.extents[last];
    let step = x.strides[last];
    let base = x.base();
    let mut index = [0_usize; RANK];
    let mut sum = X::ZERO;
    loop {
        let first = x.offset(&index[..x.rank]);
        match (step, X::SIZE) {
            (1, _) => {
                for i in 0..width {
                    // SAFETY: the caller holds every element of X.
                    sum = sum + unsafe { X::term(base, first + i as isize) };
                }
            }
            // A strided row of eight-byte elements: their gather keeps pace
            // with the ordered sum.
            (_, 8) => {
                for i in 0..width {
                    // SAFETY: the caller holds every element of X.
                    sum = sum
                        + unsafe { X::term(base, first + i as isize * step) };
                }
            }
            // A strided row read word by word into the ordered sum, so no
            // gather of the row stands in its chain.
            _ => {
                for i in 0..width {
                    // SAFETY: the caller holds every element of X.
                    sum = sum
                        + unsafe { X::word(base, first + i as isize * step) };
                }
            }
        }
        if !advance(&mut index[..last], &x.extents[..last]) {
            break;
        }
    }
    // SAFETY: the caller holds Y for writing.
    match unsafe { encode(y, 0, X::wide(sum)) } {
        true => Status::Done,
        false => Status::Unanswered,
    }
}

/// Whether the view of `x` covers one block of memory from its base on the
/// bound of its elements of `size` bytes, each element once: its axes of
/// extent above one in ascending stride, each stride the count of the
/// elements of the axes before it, over more than one element, since one
/// element sums faster on the whole road than through the call of the sum.
fn dense(x: &Operand, size: usize) -> bool {
    // One element leaves at once, ahead of the sort of the axes.
    if x.extents[..x.rank].iter().all(|&extent| extent <= 1) {
        return false;
    }
    let mut axes = [(0_isize, 1_usize); RANK];
    for (axis, to) in axes.iter_mut().enumerate().take(x.rank) {
        *to = (x.strides[axis], x.extents[axis]);
    }
    let axes = &mut axes[..x.rank];
    // The span of the axes of extent above one in the order given, each
    // stride the count of the elements of the axes before it, or nothing.
    fn covered<'a>(
        axes: impl Iterator<Item = &'a (isize, usize)>,
    ) -> Option<usize> {
        let mut span = 1_usize;
        for &(stride, extent) in axes.filter(|&&(_, extent)| extent > 1) {
            if stride != span as isize {
                return None;
            }
            span *= extent;
        }
        Some(span)
    }
    // The axes in the order of their strides as they stand, innermost first
    // or last, and the sort only past both.
    let span = covered(axes.iter())
        .or_else(|| covered(axes.iter().rev()))
        .or_else(|| {
            axes.sort_unstable();
            covered(axes.iter())
        });
    span.is_some_and(|span| span > 1)
        && (x.base() as usize).is_multiple_of(size)
}

/// The block road of [`__fold`]: the sum of every element of `x` whose view
/// covers one block of memory, each element once, through the sum of the
/// matrix set over that block in the order of its addresses, so a permuted
/// view sums as fast as its block.
#[cfg(not(bootstrap))]
#[inline(always)]
unsafe fn blocked<
    T: matrix::Sum<{ ::polyasm_plugin_math::Tolerance::Exact }> + Into<f64>,
>(
    x: &Operand,
    y: &Operand,
) -> Status {
    let count = x.extents[..x.rank].iter().product();
    // SAFETY: the caller holds every element of X, one block from its base
    // on the bound of its elements.
    let block = unsafe { slice::from_raw_parts(x.base().cast::<T>(), count) };
    // SAFETY: the caller holds Y for writing.
    match unsafe { encode(y, 0, T::sum(block).into()) } {
        true => Status::Done,
        false => Status::Unanswered,
    }
}

/// The elements of one chunk of [`chunked`], each read in the width of its
/// sum, on the bound of a line, so the sum of the matrix set over it takes
/// one order wherever the frame stands.
#[repr(C, align(64))]
struct Chunk<T>([::core::mem::MaybeUninit<T>; crate::consts::FOLDED]);

/// The chunk road of [`__fold`]: the sum of every element of the words of
/// `x` whose view covers one block of memory, each element read in the width
/// of its sum as [`Summand::term`] reads it, in chunks of
/// [`crate::consts::FOLDED`] elements in address order, each chunk summed
/// through the sum of the matrix set and the chunk sums added in order.
#[cfg(not(bootstrap))]
#[inline(always)]
unsafe fn chunked<X: Summand>(x: &Operand, y: &Operand) -> Status
where
    X::Sum: matrix::Sum<{ ::polyasm_plugin_math::Tolerance::Exact }>,
{
    let count: usize = x.extents[..x.rank].iter().product();
    let base = x.base();
    // The chunk left unwritten, so a small block writes only its elements.
    let mut held = Chunk(
        [const { ::core::mem::MaybeUninit::uninit() }; crate::consts::FOLDED],
    );
    let mut sum = X::ZERO;
    for start in (0..count).step_by(crate::consts::FOLDED) {
        let part = &mut held.0[..crate::consts::FOLDED.min(count - start)];
        for (i, to) in part.iter_mut().enumerate() {
            // SAFETY: the caller holds every element of X, one block from
            // its base.
            to.write(unsafe { X::term(base, (start + i) as isize) });
        }
        // SAFETY: the loop above wrote every element of the part.
        let part = unsafe { &*(ptr::from_ref(part) as *const [X::Sum]) };
        sum = sum
            + <X::Sum as matrix::Sum<
                { ::polyasm_plugin_math::Tolerance::Exact },
            >>::sum(part);
    }
    // SAFETY: the caller holds Y for writing.
    match unsafe { encode(y, 0, X::wide(sum)) } {
        true => Status::Done,
        false => Status::Unanswered,
    }
}

/// The row road of [`__fold`]: each row of `x` one loop over its elements
/// read as binary32, each sum rounded to binary32 at each step in ascending
/// order from zero, the mean that sum over the count, the maximum and the
/// minimum the first of the row that no later element passes, NaN first,
/// and their place in the row for the place folds, the bits [`reduce_body`]
/// writes.
#[inline(always)]
unsafe fn folded<const OP: Fold, X: Element>(
    x: &Operand,
    y: &Operand,
) -> Status {
    let last = x.rank - 1;
    let width = x.extents[last];
    let mut index = [0_usize; RANK];
    loop {
        let first = x.offset(&index[..x.rank]);
        // SAFETY: the caller holds every element of the row of X.
        let value = |i: usize| unsafe { X::read(x.base(), first + i as isize) };
        let answer = match OP {
            Fold::Sum | Fold::Mean | Fold::SumSquares => {
                let mut sum = 0.0_f32;
                for i in 0..width {
                    let held = value(i);
                    sum += match OP {
                        Fold::SumSquares => held * held,
                        _ => held,
                    };
                }
                match OP {
                    Fold::Mean => f64::from(sum / width as f32),
                    _ => f64::from(sum),
                }
            }
            _ => {
                let largest = matches!(OP, Fold::Max | Fold::ArgMax);
                // SAFETY: the caller holds every element of the row of X.
                let (best, place) =
                    unsafe { extremum::<X>(x.base(), first, width, largest) };
                if matches!(OP, Fold::ArgMax | Fold::ArgMin) {
                    let out = y.offset(&index[..y.rank]);
                    // SAFETY: the caller holds Y for writing.
                    unsafe { encode_integer(y, out, place as i64) };
                    if !advance(&mut index[..last], &x.extents[..last]) {
                        return Status::Done;
                    }
                    continue;
                }
                f64::from(best)
            }
        };
        // SAFETY: the caller holds Y for writing.
        if !unsafe { encode(y, y.offset(&index[..y.rank]), answer) } {
            return Status::Unanswered;
        }
        if !advance(&mut index[..last], &x.extents[..last]) {
            return Status::Done;
        }
    }
}

/// The largest (else the smallest) of the `width` elements of `X` from the
/// element `first` on and its first place, a not-a-number at its first place
/// before every other element: the answer of one loop that keeps each element
/// beyond the one it holds. Lane `j` of one vector holds what that loop keeps
/// over the places `j`, `j + 16`, … in turn, and the lanes then meet, the
/// earlier place first among equal elements.
#[inline(always)]
unsafe fn extremum<X: Element>(
    base: *const u8,
    first: isize,
    width: usize,
    largest: bool,
) -> (f32, usize) {
    // Whether `held` replaces `best` of an earlier place.
    let passes = |held: f32, best: f32| {
        let beyond = match largest {
            true => held > best,
            false => held < best,
        };
        beyond || (held.is_nan() && !best.is_nan())
    };
    // SAFETY: the caller holds the `width` elements.
    let value = |i: usize| unsafe { X::read(base, first + i as isize) };
    if width < VECTOR {
        let mut kept = (value(0), 0);
        for i in 1..width {
            if passes(value(i), kept.0) {
                kept = (value(i), i);
            }
        }
        return kept;
    }
    let whole = width / VECTOR * VECTOR;
    // SAFETY: the caller holds the `width` elements.
    let mut best = unsafe { X::lanes(base, first) };
    let mut place: I32x16 = array::from_fn(|j| j as i32);
    let mut at = place;
    for start in (VECTOR..whole).step_by(VECTOR) {
        at = vector::Zip::<{ vector::Name::I32x16Add }>::zip(
            at,
            [VECTOR as i32; VECTOR],
        );
        // SAFETY: the caller holds the `width` elements.
        let held = unsafe { X::lanes(base, first + start as isize) };
        let beyond = match largest {
            true => vector::Compare::<{ vector::Name::F32x16Lt }>::compare(
                best, held,
            ),
            false => vector::Compare::<{ vector::Name::F32x16Lt }>::compare(
                held, best,
            ),
        };
        let [missing, kept] = [held, best].map(|v| {
            vector::Compare::<{ vector::Name::F32x16Ne }>::compare(v, v)
        });
        // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
        // lanes of any other 32-bit type.
        unsafe {
            let missing = transmute::<I32x16, F32x16>(missing);
            let fresh =
                vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect([0.0; VECTOR], missing, kept);
            let beyond_bits = transmute::<I32x16, F32x16>(beyond);
            let taken = vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(beyond_bits, fresh, beyond);
            let taken = transmute::<F32x16, I32x16>(taken);
            best = vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(held, best, taken);
            let [at, held] =
                [at, place].map(|lanes| transmute::<I32x16, F32x16>(lanes));
            let chosen = vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(at, held, taken);
            place = transmute::<F32x16, I32x16>(chosen);
        }
    }
    let mut lanes: [(f32, usize); VECTOR] =
        array::from_fn(|j| (best[j], place[j] as usize));
    for i in whole..width {
        let lane = &mut lanes[i - whole];
        if passes(value(i), lane.0) {
            *lane = (value(i), i);
        }
    }
    let meets = |(held, at): (f32, usize), (best, place): (f32, usize)| match (
        held.is_nan(),
        best.is_nan(),
    ) {
        (true, true) => at < place,
        (false, true) => false,
        (true, false) => true,
        (false, false) => passes(held, best) || (held == best && at < place),
    };
    lanes
        .into_iter()
        .reduce(|kept, lane| match meets(lane, kept) {
            true => lane,
            false => kept,
        })
        .unwrap_or((value(0), 0))
}

/// The body of [`__fold`]: one fold `op` over the axes the bitmask `axes`
/// names.
#[inline(always)]
unsafe fn reduce_body<const OP: Fold, const WIDTH: Width>(
    x: Operand,
    y: Operand,
    axes: u64,
) -> Status {
    if y.rank != x.rank {
        return Status::Shape;
    }
    let mut reduced = [1_usize; RANK];
    let mut count = 1_usize;
    for axis in 0..x.rank {
        if axes >> axis & 1 == 1 {
            if y.extents[axis] != 1 {
                return Status::Shape;
            }
            reduced[axis] = x.extents[axis];
            count *= x.extents[axis];
        } else if y.extents[axis] != x.extents[axis] {
            return Status::Shape;
        }
    }
    if count == 0 {
        // An empty fold answers its identity.
        let identity = match OP {
            Fold::Sum | Fold::SumSquares | Fold::Any => 0.0,
            Fold::Prod | Fold::All => 1.0,
            Fold::LogSumExp => f64::NEG_INFINITY,
            _ => f64::NAN,
        };
        // SAFETY: the caller holds Y for writing.
        return every(&y, |index| {
            if unsafe { encode(&y, y.offset(index), identity) } {
                Status::Done
            } else {
                Status::Unanswered
            }
        });
    }
    every(&y, |index| {
        let mut inner = [0_usize; RANK];
        let mut source = [0_usize; RANK];
        let mut sum = 0.0_f64;
        let mut product = 1.0_f64;
        let mut best: Option<(f64, usize)> = None;
        let mut any = false;
        let mut all = true;
        let mut position = 0_usize;
        let mut maximum = f64::NEG_INFINITY;
        if OP == Fold::LogSumExp {
            loop {
                for axis in 0..x.rank {
                    source[axis] = if axes >> axis & 1 == 1 {
                        inner[axis]
                    } else {
                        index[axis]
                    };
                }
                // SAFETY: the caller holds X.
                let value =
                    rounded::<WIDTH>(unsafe { load(&x, &source[..x.rank]) });
                if value > maximum || value.is_nan() {
                    maximum = value;
                }
                if !advance(&mut inner[..x.rank], &reduced[..x.rank]) {
                    break;
                }
            }
            inner = [0; RANK];
        }
        loop {
            for axis in 0..x.rank {
                source[axis] = if axes >> axis & 1 == 1 {
                    inner[axis]
                } else {
                    index[axis]
                };
            }
            // SAFETY: the caller holds X.
            let value =
                rounded::<WIDTH>(unsafe { load(&x, &source[..x.rank]) });
            match OP {
                Fold::Sum | Fold::Mean => sum = rounded::<WIDTH>(sum + value),
                Fold::SumSquares => {
                    sum =
                        rounded::<WIDTH>(sum + rounded::<WIDTH>(value * value))
                }
                Fold::Prod => product = rounded::<WIDTH>(product * value),
                Fold::Any => any |= value != 0.0,
                Fold::All => all &= value != 0.0,
                Fold::Max | Fold::ArgMax => {
                    if best.is_none_or(|(held, _)| {
                        value > held || (value.is_nan() && !held.is_nan())
                    }) {
                        best = Some((value, position));
                    }
                }
                Fold::Min | Fold::ArgMin => {
                    if best.is_none_or(|(held, _)| {
                        value < held || (value.is_nan() && !held.is_nan())
                    }) {
                        best = Some((value, position));
                    }
                }
                Fold::LogSumExp => {
                    let exp = if matches!(WIDTH, Width::Double) {
                        <f64 as math::Elementary<{ math::Tolerance::Micro }>>::exp(rounded::<WIDTH>(value - maximum))
                    } else {
                        f64::from(exp32((value - maximum) as f32))
                    };
                    sum = rounded::<WIDTH>(sum + exp);
                }
            }
            position += 1;
            if !advance(&mut inner[..x.rank], &reduced[..x.rank]) {
                break;
            }
        }
        let answer = match OP {
            Fold::Sum | Fold::SumSquares => sum,
            Fold::Mean => {
                rounded::<WIDTH>(sum / rounded::<WIDTH>(count as f64))
            }
            Fold::Prod => product,
            Fold::Any => f64::from(u8::from(any)),
            Fold::All => f64::from(u8::from(all)),
            Fold::Max | Fold::Min => best.map_or(f64::NAN, |(value, _)| value),
            Fold::ArgMax | Fold::ArgMin => {
                let at = best.map_or(0, |(_, at)| at);
                // SAFETY: the caller holds Y for writing.
                unsafe { encode_integer(&y, y.offset(index), at as i64) };
                return Status::Done;
            }
            Fold::LogSumExp => {
                let log = if matches!(WIDTH, Width::Double) {
                    <f64 as math::Elementary<{ math::Tolerance::Micro }>>::ln(
                        sum,
                    )
                } else {
                    f64::from(<f32 as math::Elementary<
                        { math::Tolerance::Micro },
                    >>::ln(sum as f32))
                };
                rounded::<WIDTH>(maximum + log)
            }
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, y.offset(index), answer) } {
            Status::Done
        } else {
            Status::Unanswered
        }
    })
}
