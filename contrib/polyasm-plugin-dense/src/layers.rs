//! The layer functions of the decoders of the `transformers` family and of
//! the layers of `torch.nn`.

use crate::{
    Operand,
    consts::{Pairing, Pooling, Status},
    intrinsics,
};

/// The layer functions of the decoders of the `transformers` family and of
/// the layers of `torch.nn`.
pub trait Layers: Sized {
    /// Writes each step of `key` into `self` and of `value` into `values`
    /// at the place its position in `positions` names along the axis
    /// `axis`: the static key and value cache of a decoder layer.
    fn cache_update(
        self,
        values: Self,
        axis: usize,
        positions: Self,
        key: Self,
        value: Self,
    ) -> Status;

    /// Writes into `self`, of extents `[1, 1, queries, keys]`, the additive
    /// mask of the queries at `positions` over the keys `0..keys`: `0`
    /// where a key stands at or before its query (and, with `window`, after
    /// the query less the window), the smallest bfloat16 elsewhere.
    fn attention_mask(self, positions: Self, window: Option<usize>) -> Status;

    /// Writes into the binary32 `self` each row of the last axis of `x` in
    /// binary32 times the reciprocal root of the mean of its squares plus
    /// `epsilon`: the root-mean-square normalization before its gain.
    fn rms_normalized(self, x: Self, epsilon: f64) -> Status;

    /// Writes into `self` [`Layers::rms_normalized`] of `x` narrowed into
    /// the encoding of `self`, then times `weight`.
    fn rms_norm(self, x: Self, weight: Self, epsilon: f64) -> Status;

    /// Writes into `self` [`Layers::rms_normalized`] of `x` times `weight`
    /// in binary32, then narrowed into the encoding of `self`.
    fn rms_norm_wide(self, x: Self, weight: Self, epsilon: f64) -> Status;

    /// Writes into `self` `x · weight + bias`, an absent `weight` or `bias`
    /// passed: the per-element gain and shift of a normalization.
    fn elementwise_affine(
        self,
        x: Self,
        weight: Option<Self>,
        bias: Option<Self>,
    ) -> Status;

    /// Writes into the binary32 `self` `x` in binary32 less its mean over its
    /// last `axes` axes, times the reciprocal root of the mean of the squares
    /// of the difference plus `epsilon`: the layer normalization before its
    /// gain.
    fn layer_normalized(self, x: Self, axes: usize, epsilon: f64) -> Status;

    /// Writes into `self` [`Layers::layer_normalized`] of `x` over its last
    /// `axes` axes, then [`Layers::elementwise_affine`] by `weight` and
    /// `bias`: `torch.nn.functional.layer_norm`.
    fn layer_norm(
        self,
        x: Self,
        weight: Option<Self>,
        bias: Option<Self>,
        axes: usize,
        epsilon: f64,
    ) -> Status;

    /// Writes into `self` [`Layers::layer_normalized`] of each of `groups`
    /// groups of the channels of `x` `[batch, channels, ...]`, then
    /// [`Layers::elementwise_affine`] by the `weight` and `bias` of each
    /// channel: `torch.nn.functional.group_norm`.
    fn group_norm(
        self,
        x: Self,
        groups: usize,
        weight: Option<Self>,
        bias: Option<Self>,
        epsilon: f64,
    ) -> Status;

    /// Writes into `self` `x` `[batch, channels, ...]` normalized by the
    /// running `mean` and `variance` of each channel, then times its
    /// `weight` and plus its `bias`: `torch.nn.functional.batch_norm` in
    /// evaluation.
    fn batch_norm(
        self,
        x: Self,
        mean: Self,
        variance: Self,
        weight: Option<Self>,
        bias: Option<Self>,
        epsilon: f64,
    ) -> Status;

    /// Writes `value` over `self`, then `x` into the window of `self` `top`
    /// places down and `left` places across its last two axes:
    /// `torch.nn.functional.pad` in its constant mode.
    fn pad(self, x: Self, top: usize, left: usize, value: f64) -> Status;

    /// Writes into `self` the fold of `POOLING` over each window of `x`
    /// `[batch, channels, (height,) width]`, `padding` places of the padding
    /// value of `POOLING` around it: `avg_pool2d` and `max_pool2d`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the window of the layer, as the reference passes it"
    )]
    fn pool<const POOLING: Pooling>(
        self,
        x: Self,
        kernel_h: usize,
        kernel_w: usize,
        stride_h: usize,
        stride_w: usize,
        padding_h: usize,
        padding_w: usize,
        dilation_h: usize,
        dilation_w: usize,
    ) -> Status;

    /// Writes into `self` the convolution of `x` `[batch, channels,
    /// (height,) width]` by `weight` `[out_channels, channels / groups,
    /// (kernel_h,) kernel_w]` plus `bias`: `conv1d` and `conv2d`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the operands and the window of the layer, as the reference \
                  passes them"
    )]
    fn conv(
        self,
        x: Self,
        weight: Self,
        bias: Option<Self>,
        stride_h: usize,
        stride_w: usize,
        padding_h: usize,
        padding_w: usize,
        dilation_h: usize,
        dilation_w: usize,
        groups: usize,
    ) -> Status;

    /// Writes into `self` `silu(gate) · up`: the SiLU-gated product of a
    /// decoder's MLP.
    fn gated_silu(self, gate: Self, up: Self) -> Status;

    /// Writes into `self` `(up.clamp(±limit) + 1) · g · σ(alpha · g)` of
    /// `g = gate.clamp(max=limit)`: the clamped SwiGLU of a GPT-OSS expert.
    fn gated_clamped(
        self,
        gate: Self,
        up: Self,
        alpha: f64,
        limit: f64,
    ) -> Status;

    /// Writes into the contiguous `self` each channel pair of the heads of
    /// `z` `[..., heads, rotary_dim]` turned by its 2×2 matrix of
    /// `matrices` `[..., rotary_dim / 2, 2, 2]`, the pairs of `PAIRING`.
    fn rotary<const PAIRING: Pairing>(self, z: Self, matrices: Self) -> Status;

    /// Writes into `self` each head of `head_size` channels of `x`, its
    /// first `rotary_dim` channels turned by [`Layers::rotary`] and the
    /// rest passed.
    fn rotary_heads<const PAIRING: Pairing>(
        self,
        x: Self,
        matrices: Self,
        head_size: usize,
        rotary_dim: usize,
    ) -> Status;

    /// Writes into `self` and `key_y` [`Layers::rotary_heads`] of `query`
    /// and of `key` by the rotary matrices of `table` at `positions`: the
    /// rotary embedding layer of a decoder.
    #[expect(
        clippy::too_many_arguments,
        reason = "the operands and the shape of the layer, as the reference \
                  passes them"
    )]
    fn rotary_embedding<const PAIRING: Pairing>(
        self,
        key_y: Self,
        positions: Self,
        query: Self,
        key: Self,
        table: Self,
        head_size: usize,
        rotary_dim: usize,
    ) -> Status;

    /// Writes into `self` `x · cos + rotate_half(x) · sin` of `x` `[batch,
    /// heads, positions, rotary_dim]` and `cos`, `sin` `[batch, positions,
    /// rotary_dim / 2]`: `apply_rotary_pos_emb` of the `transformers`
    /// decoders.
    fn rotary_cos_sin(self, x: Self, cos: Self, sin: Self) -> Status;

    /// Writes into `self` `query @ key.T * scale + mask`: the masked scores
    /// of the scaled dot-product attention.
    fn attention_scores(
        self,
        query: Self,
        key: Self,
        mask: Self,
        scale: f64,
    ) -> Status;

    /// Writes into `self` `[1, positions, heads, width]` the product of
    /// `weights` with `value` in the position-major order of the heads.
    fn attend_values(self, weights: Self, value: Self) -> Status;

    /// Writes into `self` `[1, positions, heads, width]` the scaled
    /// dot-product attention of `query`, `key` and `value` under `mask`:
    /// [`Layers::attention_scores`], their softmax and
    /// [`Layers::attend_values`].
    fn attention(
        self,
        query: Self,
        key: Self,
        value: Self,
        mask: Self,
        scale: f64,
    ) -> Status;

    /// Writes into `self` the scaled dot-product attention whose scores
    /// `scale · (query @ key.T) + mask` come out of one product.
    fn attention_biased(
        self,
        query: Self,
        key: Self,
        value: Self,
        mask: Self,
        scale: f64,
    ) -> Status;

    /// Writes into `self` the scaled dot-product attention whose softmax
    /// spans the sink logit of each head of `sinks` beside the keys.
    fn attention_sinks(
        self,
        query: Self,
        key: Self,
        value: Self,
        mask: Self,
        scale: f64,
        sinks: Self,
    ) -> Status;

    /// Writes into `self` the attention of [`Self::attention_sinks`] with
    /// one sink logit a row of each head in `sinks`.
    fn attention_sinks_rows(
        self,
        query: Self,
        key: Self,
        value: Self,
        mask: Self,
        scale: f64,
        sinks: Self,
    ) -> Status;

    /// Writes into `self` the row of `weight` each id of `ids` names:
    /// `nn.Embedding`.
    fn embedding(self, weight: Self, ids: Self) -> Status;

    /// Writes into `self` and `sin_y` the `cos` and the `sin` of the
    /// `positions` `[1, count]` times the inverse frequencies `inv_freq`,
    /// times `scaling`: the tables of the rotary embedding of a decoder.
    fn rotary_tables(
        self,
        sin_y: Self,
        positions: Self,
        inv_freq: Self,
        scaling: f64,
    ) -> Status;

    /// Writes into `self` `[dim / 2]` the powers `base^(2i / dim)` of a
    /// rotary embedding in binary32.
    fn rotary_powers(self, dim: usize, base: f64) -> Status;

    /// Writes into `self` `[dim / 2]` the inverse frequencies
    /// `1 / base^(2i / dim)` of the default rotary embedding.
    fn rotary_frequencies(self, dim: usize, base: f64) -> Status;

    /// Writes into `self` `[dim / 2]` the inverse frequencies of the Llama 3
    /// rotary scaling by `factor` between the `low` and `high` frequency
    /// factors over `original` positions.
    fn rotary_frequencies_llama3(
        self,
        dim: usize,
        base: f64,
        factor: f64,
        low: f64,
        high: f64,
        original: f64,
    ) -> Status;

    /// Writes into `self` `[dim / 2]` the inverse frequencies of the YaRN
    /// rotary scaling by `factor` over the ramp from `low` to `high`.
    fn rotary_frequencies_yarn(
        self,
        dim: usize,
        base: f64,
        factor: f64,
        low: f64,
        high: f64,
    ) -> Status;

    /// Writes into `self` `[count, dim / 2, 2, 2]` the rotation matrices
    /// `[[cos, −sin], [sin, cos]]` of the positions `0..count` from
    /// `inv_freq` times `scaling`.
    fn rotary_matrices(self, inv_freq: Self, scaling: f64) -> Status;

    /// Writes into `self` `input` quantized to float8 E4M3 a block at a
    /// time, times the E4M3 `weight` and the block scales `scale`: the
    /// dynamic FP8 linear layer.
    fn linear_fp8(self, input: Self, weight: Self, scale: Self) -> Status;

    /// Writes into `self` `[tokens, top_k]` the renormalized softmax of the
    /// `top_k` largest router `logits` of each token and into `indices`
    /// their experts: the router of a GPT-OSS block.
    fn route_experts(self, indices: Self, logits: Self) -> Status;

    /// Writes into `self` `x @ dequantize(blocks, scales) + bias`: the
    /// MXFP4 projection of one GPT-OSS expert.
    fn expert_linear(
        self,
        x: Self,
        blocks: Self,
        scales: Self,
        bias: Self,
    ) -> Status;

    /// Writes into `self` one GPT-OSS expert over the tokens of `x`: its
    /// gate and up projection, the clamped SwiGLU and its down projection.
    #[expect(
        clippy::too_many_arguments,
        reason = "the packed weights of the expert, as the reference passes \
                  them"
    )]
    fn expert(
        self,
        x: Self,
        gate_up_blocks: Self,
        gate_up_scales: Self,
        gate_up_bias: Self,
        down_blocks: Self,
        down_scales: Self,
        down_bias: Self,
        alpha: f64,
        limit: f64,
    ) -> Status;

    /// Writes into `self` `[tokens, top_k, hidden]` the experts `indices`
    /// routes the tokens of `x` to, one hit expert at a time over the
    /// packed weights of every expert.
    #[expect(
        clippy::too_many_arguments,
        reason = "the packed weights of the experts, as the reference passes \
                  them"
    )]
    fn experts_weight_stationary(
        self,
        x: Self,
        indices: Self,
        gate_up_blocks: Self,
        gate_up_scales: Self,
        gate_up_bias: Self,
        down_blocks: Self,
        down_scales: Self,
        down_bias: Self,
        alpha: f64,
        limit: f64,
    ) -> Status;

    /// Writes into `self` `[tokens, top_k, hidden]` the experts `indices`
    /// routes the tokens of `x` to, one routed slot at a time over the
    /// packed weights of every expert.
    #[expect(
        clippy::too_many_arguments,
        reason = "the packed weights of the experts, as the reference passes \
                  them"
    )]
    fn experts_activation_stationary(
        self,
        x: Self,
        indices: Self,
        gate_up_blocks: Self,
        gate_up_scales: Self,
        gate_up_bias: Self,
        down_blocks: Self,
        down_scales: Self,
        down_bias: Self,
        alpha: f64,
        limit: f64,
    ) -> Status;
}

#[cfg(not(bootstrap))]
impl Layers for Operand {
    #[inline(always)]
    fn cache_update(
        self,
        values: Operand,
        axis: usize,
        positions: Operand,
        key: Operand,
        value: Operand,
    ) -> Status {
        intrinsics::__cache_update(self, values, axis, positions, key, value)
    }

    #[inline(always)]
    fn attention_mask(
        self,
        positions: Operand,
        window: Option<usize>,
    ) -> Status {
        intrinsics::__attention_mask(self, positions, window)
    }

    #[inline(always)]
    fn rms_normalized(self, x: Operand, epsilon: f64) -> Status {
        intrinsics::__rms_normalized(self, x, epsilon)
    }

    #[inline(always)]
    fn rms_norm(self, x: Operand, weight: Operand, epsilon: f64) -> Status {
        intrinsics::__rms_norm(self, x, weight, epsilon)
    }

    #[inline(always)]
    fn rms_norm_wide(
        self,
        x: Operand,
        weight: Operand,
        epsilon: f64,
    ) -> Status {
        intrinsics::__rms_norm_wide(self, x, weight, epsilon)
    }

    #[inline(always)]
    fn elementwise_affine(
        self,
        x: Operand,
        weight: Option<Operand>,
        bias: Option<Operand>,
    ) -> Status {
        intrinsics::__elementwise_affine(self, x, weight, bias)
    }

    #[inline(always)]
    fn layer_normalized(self, x: Operand, axes: usize, epsilon: f64) -> Status {
        intrinsics::__layer_normalized(self, x, axes, epsilon)
    }

    #[inline(always)]
    fn layer_norm(
        self,
        x: Operand,
        weight: Option<Operand>,
        bias: Option<Operand>,
        axes: usize,
        epsilon: f64,
    ) -> Status {
        intrinsics::__layer_norm(self, x, weight, bias, axes, epsilon)
    }

    #[inline(always)]
    fn group_norm(
        self,
        x: Operand,
        groups: usize,
        weight: Option<Operand>,
        bias: Option<Operand>,
        epsilon: f64,
    ) -> Status {
        intrinsics::__group_norm(self, x, groups, weight, bias, epsilon)
    }

    #[inline(always)]
    fn batch_norm(
        self,
        x: Operand,
        mean: Operand,
        variance: Operand,
        weight: Option<Operand>,
        bias: Option<Operand>,
        epsilon: f64,
    ) -> Status {
        intrinsics::__batch_norm(self, x, mean, variance, weight, bias, epsilon)
    }

    #[inline(always)]
    fn pad(self, x: Operand, top: usize, left: usize, value: f64) -> Status {
        intrinsics::__pad(self, x, top, left, value)
    }

    #[inline(always)]
    fn pool<const POOLING: Pooling>(
        self,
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
        match POOLING {
            Pooling::Average => intrinsics::__pool_average(
                self, x, kernel_h, kernel_w, stride_h, stride_w, padding_h,
                padding_w, dilation_h, dilation_w,
            ),
            Pooling::Max => intrinsics::__pool_max(
                self, x, kernel_h, kernel_w, stride_h, stride_w, padding_h,
                padding_w, dilation_h, dilation_w,
            ),
        }
    }

    #[inline(always)]
    fn conv(
        self,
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
        intrinsics::__conv(
            self, x, weight, bias, stride_h, stride_w, padding_h, padding_w,
            dilation_h, dilation_w, groups,
        )
    }

    #[inline(always)]
    fn gated_silu(self, gate: Operand, up: Operand) -> Status {
        intrinsics::__gated_silu(self, gate, up)
    }

    #[inline(always)]
    fn gated_clamped(
        self,
        gate: Operand,
        up: Operand,
        alpha: f64,
        limit: f64,
    ) -> Status {
        intrinsics::__gated_clamped(self, gate, up, alpha, limit)
    }

    #[inline(always)]
    fn rotary<const PAIRING: Pairing>(
        self,
        z: Operand,
        matrices: Operand,
    ) -> Status {
        match PAIRING {
            Pairing::Halves => intrinsics::__rotary_halves(self, z, matrices),
            Pairing::Interleaved => {
                intrinsics::__rotary_interleaved(self, z, matrices)
            }
        }
    }

    #[inline(always)]
    fn rotary_heads<const PAIRING: Pairing>(
        self,
        x: Operand,
        matrices: Operand,
        head_size: usize,
        rotary_dim: usize,
    ) -> Status {
        match PAIRING {
            Pairing::Halves => intrinsics::__rotary_heads_halves(
                self, x, matrices, head_size, rotary_dim,
            ),
            Pairing::Interleaved => intrinsics::__rotary_heads_interleaved(
                self, x, matrices, head_size, rotary_dim,
            ),
        }
    }

    #[inline(always)]
    fn rotary_embedding<const PAIRING: Pairing>(
        self,
        key_y: Operand,
        positions: Operand,
        query: Operand,
        key: Operand,
        table: Operand,
        head_size: usize,
        rotary_dim: usize,
    ) -> Status {
        match PAIRING {
            Pairing::Halves => intrinsics::__rotary_embedding_halves(
                self, key_y, positions, query, key, table, head_size,
                rotary_dim,
            ),
            Pairing::Interleaved => intrinsics::__rotary_embedding_interleaved(
                self, key_y, positions, query, key, table, head_size,
                rotary_dim,
            ),
        }
    }

    #[inline(always)]
    fn rotary_cos_sin(self, x: Operand, cos: Operand, sin: Operand) -> Status {
        intrinsics::__rotary_cos_sin(self, x, cos, sin)
    }

    #[inline(always)]
    fn attention_scores(
        self,
        query: Operand,
        key: Operand,
        mask: Operand,
        scale: f64,
    ) -> Status {
        intrinsics::__attention_scores(self, query, key, mask, scale)
    }

    #[inline(always)]
    fn attend_values(self, weights: Operand, value: Operand) -> Status {
        intrinsics::__attend_values(self, weights, value)
    }

    #[inline(always)]
    fn attention(
        self,
        query: Operand,
        key: Operand,
        value: Operand,
        mask: Operand,
        scale: f64,
    ) -> Status {
        intrinsics::__attention(self, query, key, value, mask, scale)
    }

    #[inline(always)]
    fn attention_biased(
        self,
        query: Operand,
        key: Operand,
        value: Operand,
        mask: Operand,
        scale: f64,
    ) -> Status {
        intrinsics::__attention_biased(self, query, key, value, mask, scale)
    }

    #[inline(always)]
    fn attention_sinks(
        self,
        query: Operand,
        key: Operand,
        value: Operand,
        mask: Operand,
        scale: f64,
        sinks: Operand,
    ) -> Status {
        intrinsics::__attention_sinks(
            self, query, key, value, mask, scale, sinks,
        )
    }

    #[inline(always)]
    fn attention_sinks_rows(
        self,
        query: Operand,
        key: Operand,
        value: Operand,
        mask: Operand,
        scale: f64,
        sinks: Operand,
    ) -> Status {
        intrinsics::__attention_sinks_rows(
            self, query, key, value, mask, scale, sinks,
        )
    }

    #[inline(always)]
    fn embedding(self, weight: Operand, ids: Operand) -> Status {
        intrinsics::__embedding(self, weight, ids)
    }

    #[inline(always)]
    fn rotary_tables(
        self,
        sin_y: Operand,
        positions: Operand,
        inv_freq: Operand,
        scaling: f64,
    ) -> Status {
        intrinsics::__rotary_tables(self, sin_y, positions, inv_freq, scaling)
    }

    #[inline(always)]
    fn rotary_powers(self, dim: usize, base: f64) -> Status {
        intrinsics::__rotary_powers(self, dim, base)
    }

    #[inline(always)]
    fn rotary_frequencies(self, dim: usize, base: f64) -> Status {
        intrinsics::__rotary_frequencies(self, dim, base)
    }

    #[inline(always)]
    fn rotary_frequencies_llama3(
        self,
        dim: usize,
        base: f64,
        factor: f64,
        low: f64,
        high: f64,
        original: f64,
    ) -> Status {
        intrinsics::__rotary_frequencies_llama3(
            self, dim, base, factor, low, high, original,
        )
    }

    #[inline(always)]
    fn rotary_frequencies_yarn(
        self,
        dim: usize,
        base: f64,
        factor: f64,
        low: f64,
        high: f64,
    ) -> Status {
        intrinsics::__rotary_frequencies_yarn(
            self, dim, base, factor, low, high,
        )
    }

    #[inline(always)]
    fn rotary_matrices(self, inv_freq: Operand, scaling: f64) -> Status {
        intrinsics::__rotary_matrices(self, inv_freq, scaling)
    }

    #[inline(always)]
    fn linear_fp8(
        self,
        input: Operand,
        weight: Operand,
        scale: Operand,
    ) -> Status {
        intrinsics::__linear_fp8(self, input, weight, scale)
    }

    #[inline(always)]
    fn route_experts(self, indices: Operand, logits: Operand) -> Status {
        intrinsics::__route_experts(self, indices, logits)
    }

    #[inline(always)]
    fn expert_linear(
        self,
        x: Operand,
        blocks: Operand,
        scales: Operand,
        bias: Operand,
    ) -> Status {
        intrinsics::__expert_linear(self, x, blocks, scales, bias)
    }

    #[inline(always)]
    fn expert(
        self,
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
        intrinsics::__expert(
            self,
            x,
            gate_up_blocks,
            gate_up_scales,
            gate_up_bias,
            down_blocks,
            down_scales,
            down_bias,
            alpha,
            limit,
        )
    }

    #[inline(always)]
    fn experts_weight_stationary(
        self,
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
        intrinsics::__experts_weight_stationary(
            self,
            x,
            indices,
            gate_up_blocks,
            gate_up_scales,
            gate_up_bias,
            down_blocks,
            down_scales,
            down_bias,
            alpha,
            limit,
        )
    }

    #[inline(always)]
    fn experts_activation_stationary(
        self,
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
        intrinsics::__experts_activation_stationary(
            self,
            x,
            indices,
            gate_up_blocks,
            gate_up_scales,
            gate_up_bias,
            down_blocks,
            down_scales,
            down_bias,
            alpha,
            limit,
        )
    }
}
