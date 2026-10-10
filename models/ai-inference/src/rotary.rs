//! The rotary embedding of the Furiosa decoders,
//! `furiosa.models.core.layers.rotary_embedding.RotaryEmbeddingLayer` over
//! `RotaryEmbeddingOp`: the checkpoint publishes `cos_sin_cache`, one 2×2
//! rotation matrix per position and frequency (`[max_position, rotary_dim /
//! 2, 2, 2]`); the layer gathers the matrices of the step's positions and
//! turns every (xₖ, yₖ) pair of the query and key heads through the
//! element-wise branch of `_apply_rotary_emb`, one
//! `wasm_direct_core::math::op` call per reference operator, in the
//! reference order and dtypes.

use wasm_direct_core::math::op::{self, Tensor, View};

use crate::{layer::parameter, model::Tensors};

/// `RotaryEmbeddingLayer` with its published rotary-matrix cache.
pub struct RotaryEmbeddingLayer {
    /// `[max_position, rotary_dim / 2, 2, 2]`.
    pub cos_sin_cache: View,
    /// Width of one attention head.
    pub head_size: usize,
    /// The leading channels of every head the rotation turns.
    pub rotary_dim: usize,
    /// Whether a head pairs its two halves (Neox style) rather than
    /// neighbouring channels (GPT-J style).
    pub is_neox_style: bool,
}

/// `x.view(*x.shape[:-1], first, second)`: the last axis of `x` split in
/// two, its stride kept.
fn split_last(x: View, first: usize, second: usize) -> Option<View> {
    let rank = x.rank;
    let stride = x.strides[rank - 1];
    let mut extents = x.extents;
    let mut strides = x.strides;
    extents[rank - 1] = first;
    extents[rank] = second;
    strides[rank - 1] = stride.checked_mul(isize::try_from(second).ok()?)?;
    strides[rank] = stride;
    Some(View::new(
        x.address,
        x.encoding,
        &extents[..=rank],
        &strides[..=rank],
    ))
}

/// The element-wise product `a * b` in the dtype of `a`.
fn product(a: View, b: View, extents: &[usize]) -> Option<Tensor> {
    let mut out = Tensor::empty(a.encoding, extents);
    op::mul(out.out(), a, b).ok()?;
    Some(out)
}

/// `_apply_rotary_emb(z, rotary_matrix, is_interleaved)` on its eager
/// branch: `z` `[..., heads, rotary_dim]`, `rotary_matrix` `[..., rotary_dim
/// / 2, 2, 2]` without the head axis; the answer is `[..., heads,
/// rotary_dim]`.
pub fn apply_rotary_emb(
    z: View,
    rotary_matrix: View,
    is_interleaved: bool,
) -> Option<Tensor> {
    let rank = z.rank;
    let width = z.extents[rank - 1];
    let pair_dim = width / 2;
    // z = z.view(*z.shape[:-1], pair_dim, 2), or z.view(*z.shape[:-1], 2,
    // pair_dim).transpose(-2, -1)
    let z = if is_interleaved {
        split_last(z, pair_dim, 2)?
    } else {
        split_last(z, 2, pair_dim)?.transpose(rank - 1, rank)
    };
    // rotary_matrix = rotary_matrix.to(z.dtype)
    let mut cast = None;
    if rotary_matrix.encoding != z.encoding {
        let mut narrowed = Tensor::empty(z.encoding, rotary_matrix.sizes());
        op::copy(narrowed.out(), rotary_matrix).ok()?;
        cast = Some(narrowed);
    }
    let rotary_matrix = cast.as_ref().map_or(rotary_matrix, Tensor::view);
    // rotary_matrix = rotary_matrix.unsqueeze(-4)
    let rotary_matrix =
        rotary_matrix.unsqueeze(rotary_matrix.rank.checked_sub(3)?);
    let last = rotary_matrix.rank - 1;
    // cos = rotary_matrix[..., 0, 0]; sin = rotary_matrix[..., 1, 0]
    let cos = rotary_matrix.select(last, 0).select(last - 1, 0);
    let sin = rotary_matrix.select(last, 0).select(last - 1, 1);
    // x = z[..., 0]; y = z[..., 1]
    let x = z.select(rank, 0);
    let y = z.select(rank, 1);
    let half = x.sizes();
    // x_rot = x * cos - y * sin
    let (a, b) = (product(x, cos, half)?, product(y, sin, half)?);
    let mut x_rot = Tensor::empty(z.encoding, half);
    op::sub(x_rot.out(), a.view(), b.view(), 1.0).ok()?;
    // y_rot = y * cos + x * sin
    let (a, b) = (product(y, cos, half)?, product(x, sin, half)?);
    let mut y_rot = Tensor::empty(z.encoding, half);
    op::add(y_rot.out(), a.view(), b.view(), 1.0).ok()?;
    // z_rot = torch.stack([x_rot, y_rot], dim=-1)
    let mut stacked = half.to_vec();
    stacked.push(2);
    let mut z_rot = Tensor::empty(z.encoding, &stacked);
    op::cat(
        z_rot.out(),
        &[x_rot.view().unsqueeze(rank), y_rot.view().unsqueeze(rank)],
        rank,
    )
    .ok()?;
    // z_rot = z_rot.transpose(-2, -1).contiguous()
    if !is_interleaved {
        stacked.swap(rank - 1, rank);
        let mut chunked = Tensor::empty(z.encoding, &stacked);
        op::copy(chunked.out(), z_rot.view().transpose(rank - 1, rank)).ok()?;
        z_rot = chunked;
    }
    // z_rot = z_rot.reshape(*z_rot.shape[:-2], -1)
    let mut flat = half.to_vec();
    flat[rank - 1] = width;
    Some(z_rot.reshaped(&flat))
}

impl RotaryEmbeddingLayer {
    /// Binds `{name}.cos_sin_cache` for heads of `head_size` channels whose
    /// first `rotary_dim` channels turn. The class-level `_cos_sin_cache`
    /// shares one buffer across every layer of identical parameters, and the
    /// checkpoint publishes that buffer once, under the first layer's name;
    /// a layer without its own entry binds the published cache of the same
    /// rotary width.
    pub fn new(
        tensors: &Tensors,
        name: &str,
        head_size: usize,
        rotary_dim: usize,
        is_neox_style: bool,
    ) -> Option<Self> {
        let cos_sin_cache =
            parameter(tensors, &alloc::format!("{name}.cos_sin_cache"))
                .or_else(|| {
                    tensors.iter().find_map(|(key, cache)| {
                        (key.ends_with(".rotary_emb.cos_sin_cache")
                            && cache.extents[1].checked_mul(2)
                                == Some(rotary_dim))
                        .then_some(*cache)
                    })
                })?;
        Some(Self {
            cos_sin_cache,
            head_size,
            rotary_dim,
            is_neox_style,
        })
    }

    /// `RotaryEmbeddingOp.compute(positions, query, key)`: `positions`
    /// `[batch, sequence]`, `query` and `key` `[batch, sequence, heads *
    /// head_size]`; the answers keep the input shapes.
    pub fn forward(
        &self,
        positions: View,
        query: View,
        key: View,
    ) -> Option<(Tensor, Tensor)> {
        // rotary_matrix = cos_sin_cache[positions]
        let table = self.cos_sin_cache;
        let mut gathered = positions.sizes().to_vec();
        gathered.extend_from_slice(&table.sizes()[1..]);
        let mut rotary_matrix = Tensor::empty(table.encoding, &gathered);
        op::index_select(rotary_matrix.out(), table, 0, positions).ok()?;
        if self.rotary_dim != table.extents[1] * 2 {
            return None;
        }
        Some((
            self.rotate(query, rotary_matrix.view())?,
            self.rotate(key, rotary_matrix.view())?,
        ))
    }

    /// One of the query and the key: `x.view(*x.shape[:-1], -1, head_size)`,
    /// its first `rotary_dim` channels turned, the rest passed,
    /// `torch.cat((x_rot, x_pass), dim=-1)` and `x.view(x_shape)`.
    fn rotate(&self, x: View, rotary_matrix: View) -> Option<Tensor> {
        let x_shape = x.sizes();
        let last = x.rank - 1;
        let heads = x_shape[last].checked_div(self.head_size)?;
        let x = split_last(x, heads, self.head_size)?;
        let x_rot = x.slice(last + 1, 0, self.rotary_dim, 1);
        let x_rot =
            apply_rotary_emb(x_rot, rotary_matrix, !self.is_neox_style)?;
        let x_pass = x.slice(last + 1, self.rotary_dim, self.head_size, 1);
        let mut out = Tensor::empty(x.encoding, x.sizes());
        op::cat(out.out(), &[x_rot.view(), x_pass], last + 1).ok()?;
        Some(out.reshaped(x_shape))
    }
}
