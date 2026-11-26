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
//! `tensor` call (a trait of the dense set) per reference operator, in the
//! reference order and dtypes.

use wasm_direct_core::math::dense::{Operand, consts::Pairing};

use crate::{
    layer::parameter,
    model::Tensors,
    tensor::{self, Layout, Tensor},
};

/// `RotaryEmbeddingLayer` with its published rotary-matrix cache.
pub struct RotaryEmbeddingLayer {
    /// `[max_position, rotary_dim / 2, 2, 2]`.
    pub cos_sin_cache: Operand,
    /// Width of one attention head.
    pub head_size: usize,
    /// The leading channels of every head the rotation turns.
    pub rotary_dim: usize,
    /// Whether a head pairs its two halves (Neox style) rather than
    /// neighbouring channels (GPT-J style).
    pub is_neox_style: bool,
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
        positions: Operand,
        query: Operand,
        key: Operand,
    ) -> Option<(Tensor, Tensor)> {
        // ROPE:598 _apply_rotary_emb(..., is_interleaved=not is_neox_style)
        // CPU: one test of the layer's layout.
        if self.is_neox_style {
            // ROPE:598-608 the chunked halves of each head (Neox style)
            // RNGD Gather mode 1, DMA_W pairs, DPE 2×2 bmm (0x2f), DMA_W cat.
            self.turned::<{ Pairing::Halves }>(positions, query, key)
        } else {
            // ROPE:598-608 the interleaved pairs of each head (GPT-J style)
            // RNGD Gather mode 1, DMA_W pairs, DPE 2×2 bmm (0x2f), DMA_W cat.
            self.turned::<{ Pairing::Interleaved }>(positions, query, key)
        }
    }

    /// [`Self::forward`] with the channel pairs of `PAIRING`.
    fn turned<const PAIRING: Pairing>(
        &self,
        positions: Operand,
        query: Operand,
        key: Operand,
    ) -> Option<(Tensor, Tensor)> {
        // ROPE:613 return query.view(query_shape)
        // CPU: allocation; arena place inside a stage.
        let mut query_out = Tensor::empty(query.encoding, query.sizes());
        // ROPE:613 key.view(key_shape)
        // CPU: allocation; arena place inside a stage.
        let mut key_out = Tensor::empty(key.encoding, key.sizes());
        // ROPE:578-607 cos_sin_cache[positions], _apply_rotary_emb(q, k), cat
        // RNGD dma Gather mode 1, DMA_W pairs, DPE 2×2 bmm (0x2f), DMA_W cat.
        tensor::rotary_embedding::<PAIRING>(
            // ROPE:601 query = torch.cat((query_rot, query_pass), dim=-1)
            // CPU: the output view of the query.
            query_out.out(),
            // ROPE:611 key = torch.cat((key_rot, key_pass), dim=-1)
            // CPU: the output view of the key.
            key_out.out(),
            positions,
            query,
            key,
            self.cos_sin_cache,
            self.head_size,
            self.rotary_dim,
        )
        // ROPE:578-611 the rows of the layer
        // CPU: the call's answer.
        .ok()?;
        // ROPE:613 return query.view(query_shape), key.view(key_shape)
        // CPU: the pair of answers.
        Some((query_out, key_out))
    }
}
