//! Source coordinates of the line notes: the Furiosa SDK 2026.3.0
//! `site-packages/furiosa/models/` (21 quoted Python files, byte-equal to
//! SDK 2026.4.0b7), the Python operator each Rust line translates.
//! ROPE = core/operators/rotary_embedding.py.
//!
//! The second line of each note names where the call runs: `RNGD` is the
//! card of the runner's `plan.json.cards`, and a line there names the TUC
//! commands the stage that holds the call compiles it to
//! (`contrib/polytime-machine-npu/src/compiler/lower/rngd`): DMA_W (opcode
//! 22) tensor descriptors, LOADSFR (4) of Main and Sub images, EXEC (16) on
//! the subunits mask (DPE 0x27/0x2f, TRF 0x141, vector 0x2b/0x20b) and WAIT
//! (17). `CPU` is the host: shapes, views, allocations and checkpoint
//! loading. An allocation inside a device stage is an arena place in device
//! linear memory and takes zero commands.

//! The rotary embedding of the Furiosa decoders,
//! `furiosa.models.core.layers.rotary_embedding.RotaryEmbeddingLayer` over
//! `RotaryEmbeddingOp`: the checkpoint publishes `cos_sin_cache`, one 2×2
//! rotation matrix per position and frequency (`[max_position, rotary_dim /
//! 2, 2, 2]`); the layer gathers the matrices of the step's positions and
//! turns every (xₖ, yₖ) pair of the query and key heads through the
//! exported batched-matrix branch of `_apply_rotary_emb`, one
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
    // ROPE:168 z = z.view(*z.shape[:-1], pair_dim, 2)  (strides)
    // CPU: view metadata.
    strides[rank - 1] = stride.checked_mul(isize::try_from(second).ok()?)?;
    strides[rank] = stride;
    // ROPE:174 z = z.view(*z.shape[:-1], 2, pair_dim)
    // CPU: view metadata.
    Some(View::new(
        x.address,
        x.encoding,
        &extents[..=rank],
        &strides[..=rank],
    ))
}

/// `_apply_rotary_emb(z, rotary_matrix, is_interleaved)` on its export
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
    // ROPE:162 pair_dim = int(z.shape[-1] // 2)
    // CPU: an integer of the shape.
    let pair_dim = width / 2;
    // ROPE:164 if is_interleaved:
    // CPU: a branch of the configuration.
    let z = if is_interleaved {
        // ROPE:168 z = z.view(*z.shape[:-1], pair_dim, 2)
        // CPU: view metadata.
        split_last(z, pair_dim, 2)?
    } else {
        // ROPE:174 z = z.view(..., 2, pair_dim); ROPE:175 z.transpose(-2, -1)
        // CPU: view metadata.
        split_last(z, 2, pair_dim)?.transpose(rank - 1, rank)
    };
    // ROPE:198 head_dim = z_shape[-3]
    // CPU: an integer of the shape.
    let heads = z.extents[z.rank - 3];
    // ROPE:200 rotary_matrix.reshape([-1, 2, 2])  (rows of the -1 axis)
    // CPU: an integer of the shape.
    let positions = z.sizes()[..z.rank - 3]
        // ROPE:200 reshape([-1, 2, 2])
        // CPU: the product of the leading extents.
        .iter()
        // ROPE:200 reshape([-1, 2, 2])
        // CPU: the product of the leading extents.
        .try_fold(1_usize, |count, &extent| count.checked_mul(extent))?;
    // ROPE:200 rot_new = rotary_matrix.reshape([-1, 2, 2])
    // CPU: an integer of the shape.
    let batches = positions.checked_mul(pair_dim)?;
    // ROPE:178 rotary_matrix = rotary_matrix.to(z.dtype)
    // CPU: allocation; arena place inside a stage.
    let mut matrices = Tensor::empty(z.encoding, rotary_matrix.sizes());
    // ROPE:178 rotary_matrix = rotary_matrix.to(z.dtype)
    // RNGD: a BF16 copy that folds into the products' factor view.
    op::copy(matrices.out(), rotary_matrix).ok()?;
    // ROPE:200 rot_new = rotary_matrix.reshape([-1, 2, 2])
    // CPU: view metadata.
    let matrices = matrices.reshaped(&[batches, 2, 2]);

    // ROPE:202 z_new = z.transpose(-2, -3).transpose(-1, -2) ...
    // CPU: view metadata.
    let transposed = z
        // ROPE:202 z.transpose(-2, -3)
        // CPU: view metadata.
        .transpose(z.rank - 2, z.rank - 3)
        // ROPE:202 .transpose(-1, -2)
        // CPU: view metadata.
        .transpose(z.rank - 1, z.rank - 2);
    // ROPE:202 z_new = ... .reshape([-1, 2, head_dim])
    // CPU: allocation; arena place inside a stage.
    let mut columns = Tensor::empty(z.encoding, transposed.sizes());
    // ROPE:202 z_new = ... .reshape([-1, 2, head_dim])
    // RNGD: a copy that folds into the products' factor view.
    op::copy(columns.out(), transposed).ok()?;
    // ROPE:202 .reshape([-1, 2, head_dim])
    // CPU: view metadata.
    let columns = columns.reshaped(&[batches, 2, heads]);
    // ROPE:205 torch.bmm(rot_new, z_new)
    // CPU: allocation; arena place inside a stage.
    let mut rotated = Tensor::empty(z.encoding, &[batches, 2, heads]);
    // ROPE:205 torch.bmm(rot_new, z_new)
    // RNGD dpe transpose (matrices, once), Convert, chain mul, add (0x2b).
    op::matmul(rotated.out(), matrices.view(), columns.view()).ok()?;

    // ROPE:206 .reshape([-1, pair_dim, 2, head_dim])
    // CPU: the leading extents.
    let mut folded = z.sizes()[..z.rank - 3].to_vec();
    // ROPE:206 .reshape([-1, pair_dim, 2, head_dim])
    // CPU: the trailing extents.
    folded.extend_from_slice(&[pair_dim, 2, heads]);
    let rotated = rotated
        // ROPE:205 torch.bmm(...)  (its answer)
        // CPU: view metadata.
        .view()
        // ROPE:206 .reshape([-1, pair_dim, 2, head_dim])
        // CPU: view metadata.
        .view(&folded)
        // ROPE:207 .transpose(-1, -2)
        // CPU: view metadata.
        .transpose(z.rank - 1, z.rank - 2)
        // ROPE:208 .transpose(-2, -3)
        // CPU: view metadata.
        .transpose(z.rank - 2, z.rank - 3);
    // ROPE:235 z_rot.transpose(-2, -1)  (its extents)
    // CPU: the extents of the answer.
    let mut stacked = z.sizes().to_vec();
    // ROPE:232 is_interleaved  (the chunked Neox layout)
    // CPU: a branch of the configuration.
    let z_rot = if is_interleaved {
        // ROPE:209 z_rot = ... .reshape(z_shape)
        // CPU: allocation; arena place inside a stage.
        let mut z_rot = Tensor::empty(z.encoding, z.sizes());
        // ROPE:209 z_rot = ... .reshape(z_shape)
        // RNGD DPE: the Convert turn (BF16 selection products); DMA_W else.
        op::copy(z_rot.out(), rotated).ok()?;
        z_rot
    } else {
        // ROPE:235 z_rot.transpose(-2, -1)
        // CPU: the swapped extents.
        stacked.swap(rank - 1, rank);
        // ROPE:209 .reshape(z_shape); ROPE:235 .transpose(-2, -1).contiguous()
        // CPU: allocation; arena place inside a stage.
        let mut chunked = Tensor::empty(z.encoding, &stacked);
        // ROPE:209 .reshape(z_shape); ROPE:235 .transpose(-2, -1).contiguous()
        // RNGD DPE: one Convert turn (BF16 selection products) of both views.
        op::copy(chunked.out(), rotated.transpose(rank - 1, rank)).ok()?;
        chunked
    };
    // ROPE:238 z_rot = z_rot.reshape(*z_rot.shape[:-2], -1)
    // CPU: the extents of the answer.
    let mut flat = z.sizes()[..rank].to_vec();
    flat[rank - 1] = width;
    // ROPE:240 return z_rot
    // CPU: view metadata.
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
        // ROPE:540 cos_sin_cache: torch.Tensor
        // CPU: binds the published rotary matrices.
        let cos_sin_cache =
            // ROPE:540 cos_sin_cache  ({name}.cos_sin_cache)
            // CPU: binds the checkpoint view.
            parameter(tensors, &alloc::format!("{name}.cos_sin_cache"))
                // ROPE:540 cos_sin_cache  (the table another layer names)
                // CPU: a search of the checkpoint names.
                .or_else(|| {
                    // ROPE:540 cos_sin_cache  (the table another layer names)
                    // CPU: a search of the checkpoint names.
                    tensors.iter().find_map(|(key, cache)| {
                        // ROPE:540 cos_sin_cache  (its name suffix)
                        // CPU: one name comparison.
                        (key.ends_with(".rotary_emb.cos_sin_cache")
                            // ROPE:581 rotary_dim, rotary_matrix.shape[-3] * 2
                            // CPU: one extent comparison.
                            && cache.extents[1].checked_mul(2)
                                // ROPE:581 rotary_matrix.shape[-3] * 2
                                // CPU: one extent comparison.
                                == Some(rotary_dim))
                        // ROPE:540 cos_sin_cache
                        // CPU: the matching view.
                        .then_some(*cache)
                    })
                })?;
        // ROPE:533 def compute(self, positions, query, key, cos_sin_cache, ...)
        // CPU: the layer binds its table.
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
        // ROPE:578 rotary_matrix = cos_sin_cache[positions]
        let table = self.cos_sin_cache;
        // ROPE:578 cos_sin_cache[positions]  (the shape of positions)
        // CPU: the extents of positions.
        let mut gathered = positions.sizes().to_vec();
        // ROPE:578 cos_sin_cache[positions]  ([.., D, 2, 2])
        // CPU: the extents of one table row.
        gathered.extend_from_slice(&table.sizes()[1..]);
        // ROPE:578 rotary_matrix = cos_sin_cache[positions]
        // CPU: allocation; arena place inside a stage.
        let mut rotary_matrix = Tensor::empty(table.encoding, &gathered);
        // ROPE:578 rotary_matrix = cos_sin_cache[positions]
        // RNGD dma Gather, DMA_W mode 1 at the positions; the layers share it.
        op::index_select(rotary_matrix.out(), table, 0, positions).ok()?;
        if self.rotary_dim != table.extents[1] * 2 {
            return None;
        }
        // ROPE:613 return query.view(query_shape), key.view(key_shape)
        // CPU: the pair of answers.
        Some((
            // ROPE:597 query_rot = _apply_rotary_emb(query_rot, ...)
            // RNGD: the rows of apply_rotary_emb and rotate.
            self.rotate(query, rotary_matrix.view())?,
            // ROPE:607 key_rot = _apply_rotary_emb(key_rot, ...)
            // RNGD: the rows of apply_rotary_emb and rotate.
            self.rotate(key, rotary_matrix.view())?,
        ))
    }

    /// One of the query and the key: `x.view(*x.shape[:-1], -1, head_size)`,
    /// its first `rotary_dim` channels turned, the rest passed,
    /// `torch.cat((x_rot, x_pass), dim=-1)` and `x.view(x_shape)`.
    fn rotate(&self, x: View, rotary_matrix: View) -> Option<Tensor> {
        // ROPE:594 query_shape = query.shape
        // CPU: the extents of x.
        let x_shape = x.sizes();
        let last = x.rank - 1;
        // ROPE:595 query.view(*query.shape[:-1], -1, head_size)  (the -1)
        // CPU: an integer of the shape.
        let heads = x_shape[last].checked_div(self.head_size)?;
        // ROPE:595 query = query.view(*query.shape[:-1], -1, head_size)
        // CPU: view metadata.
        let x = split_last(x, heads, self.head_size)?;
        // ROPE:596 query_rot = query[..., :rotary_dim]
        // CPU: view metadata.
        let x_rot = x.slice(last + 1, 0, self.rotary_dim, 1);
        let x_rot =
            // ROPE:597 _apply_rotary_emb(query_rot, rotary_matrix, ...)
            // RNGD: the rows of apply_rotary_emb.
            apply_rotary_emb(x_rot, rotary_matrix, !self.is_neox_style)?;
        // ROPE:600 query_pass = query[..., rotary_dim:]
        // CPU: view metadata.
        let x_pass = x.slice(last + 1, self.rotary_dim, self.head_size, 1);
        // ROPE:601 query = torch.cat((query_rot, query_pass), dim=-1)
        // CPU: allocation; arena place inside a stage.
        let mut out = Tensor::empty(x.encoding, x.sizes());
        // ROPE:601 query = torch.cat((query_rot, query_pass), dim=-1)
        // RNGD DMA_W: one copy per part into its slice; WAIT.
        op::cat(out.out(), &[x_rot.view(), x_pass], last + 1).ok()?;
        // ROPE:613 query.view(query_shape)
        // CPU: view metadata.
        Some(out.reshaped(x_shape))
    }
}
