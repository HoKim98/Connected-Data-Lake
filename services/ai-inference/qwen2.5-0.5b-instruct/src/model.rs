//! Source coordinates of the line notes: the Furiosa SDK 2026.3.0
//! `site-packages/furiosa/models/` (21 quoted Python files, byte-equal to
//! SDK 2026.4.0b7), the Python operator each Rust line translates, beside
//! the Hugging Face transformers 5.1.0 line the Furiosa file follows.
//! Q2 = language/architecture/qwen2.py.
//! HF = transformers/models/qwen2/modeling_qwen2.py.
//! LOGITS = core/layers/logits_processor.py.
//! ATT = core/attention/ops/scaled_dot_product.py.
//! BACKEND = core/attention/backends/llm.py.
//! UTILS = core/attention/ops/utils.py.
//! FIRST = binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf.
//! MID = binary_bundle.zip b0377e65585f5c0f9658b0978b5ddf50.edf.
//! LAST = binary_bundle.zip 3aa4aab44071be8cb22388260eee3ea3.edf.
//! ATT_EDF = binary_bundle.zip d881ed2c7a76f4ec72ec0074ddfc2c9c.edf
//! (prefill) and 3476f596a0b1cfa91c102191cb3356d4.edf (decode); a Main
//! offset names the PE payload of that EDF.
//!
//! The second line of each note names where the call runs. `RNGD` is the card
//! of the runner's `plan.json.cards`, and a line there names the step program
//! the gateway log prints for the call's row (`stage-*: schedule cluster N step
//! M <program> <row>`, `contrib/polytime-machine-npu/src/compiler/lower/rngd`)
//! and its TUC commands. Each stage spans the eight PEs of both fused clusters:
//! at decode the clusters part each projection's N and the attention heads (7 a
//! cluster), both clusters run the layer Normalize rows (clusters.rs copies)
//! and part the other vector rows, at prefill each cluster takes 64 of the 128
//! rows; a Barrier step joins the clusters between dependent rows. `dpe gemm` =
//! DMA_W of the X and W panels, LOADSFR of the Main and TRF images, EXEC TRF
//! 0x21000141, EXEC DPE 0x20000027 (stationary walk, route 9, K up to 1024) or
//! 0x2000002f (route 11: K groups of 8 slices, VRU 0x0143 past the group
//! accumulator), WAIT; a bias or a decode residual of N rides the route-11 pass
//! past the group accumulator (VRU 0x3145 route mask 7 group 3, Clip Add
//! 0xf0000000010003 from register-file module 0x10 operation 0x26, FP32 to BF16
//! commit: the fields of the MID Q, O and DOWN dot Mains, their slice group 4
//! and DPE feed apart); at decode the gate and up passes take the quads walk
//! (EXEC 0x2000002f route 11 group 2: the GATE · SiLU fields of MID 0x10078,
//! the UP fields of MID 0xf4e8); at prefill the gate commits FP32 (route 9) and
//! the SiLU runs as its own vector Main (0x2b) into slice SRAM; `dpe attend` =
//! Vᵀ on the transpose engine (EXEC 0x20000033), the DPE Q·Kᵀ pass with the
//! scale on the reduce unit's multiplier and a BF16 commit into slice SRAM
//! (route 11, VRU 0x0104, VRD Mul 0x45000, EXEC 0x2000002f, Main 0x9f00), the
//! softmax pass there (mask run, EXEC 0x2000020b max and exp-sum, 0x2000002b
//! divide) and DPE P·V (0x20000027); `vector-maps` and `vector chain` = one
//! Main image a row, EXEC 0x2000002b; `vector-normalize` = the statistic Main
//! (EXEC 0x2000002b, VRU 0x1543 group 4, Mul0 square, Div ÷ W, Clip Add ε/G,
//! 8-byte SRAM cells), the inverse Main (EXEC 0x2000020b, FP route 0x200060,
//! FPU √ 0xf0000102, Div 1/x into the register file), the product Main (EXEC
//! 0x2000002b, Mul0 by the inverse, Mul1 by the gain, BF16 cast 0x16); `dma` =
//! 256 B tensor DMA_W descriptors (Gather, Scatter, Convert, Fill; an index
//! side takes mode 1 or 2) and WAIT. Each EXEC word here names Main0
//! (0x2000xxxx); a stage turns its Main images between Main0 and Main1
//! (0x2001xxxx) one EXEC after another. `CPU` is the host: shapes, views,
//! allocations and the calls of a work that keeps its CPU body. An allocation
//! inside a device stage is an arena place in device linear memory and takes
//! zero commands.
//!
//! The official tasks run every operator in the tokenwise T = 128 and the
//! attention B = 128 buckets on PE 0-3 with Main0 and Main1 images and the EXEC
//! masks 0x23 (fetch and commit), 0x33 (tensor unit) and 0x3f beside 0x27,
//! 0x2b, 0x2f, 0x20b, 0x141 and 0x241 (MID: EXEC 0x23×12·0x10023×19, 0x27×2,
//! 0x2b×4·0x1002b×4, 0x2f×5·0x1002f×4, 0x33×9·0x10033×4, 0x20b·0x1020b, TRF
//! 0x141×4·0x241×4; ATT_EDF decode: 0x23×4·0x10023×4, 0x2b×4·0x1002b×6,
//! 0x2f×2·0x1002f×2, 0x33×4·0x10033, 0x20b×2·0x1020b×2, 0x0b·0x1000b, TRF
//! 0x141×2); the stage steps here turn their Main images in the same strict
//! Main0/Main1 alternation (decode stage-00023, cluster 0: EXEC
//! 0x27×10·0x10027×33, 0x2b×200·0x1002b×157, 0x2f×97·0x1002f×96,
//! 0x33·0x10033×23, 0x20b×49·0x1020b×48, TRF 0x141×236·0x241×169; cluster 1:
//! 0x2b×189·0x1002b×143, 0x2f×96, 0x20b×48·0x1020b×49 and TRF 0x141×235, the
//! other words as cluster 0) and take the masks 0x141, 0x241, 0x27, 0x2f, 0x2b,
//! 0x33 and 0x20b at the request's own extents on PE 0-7. The RMS statistic,
//! inverse and product Mains hold the unit fields of the MID RMS Mains (MID 413
//! and 433), the softmax max, exp-sum and divide Mains those of the prefill
//! ATT_EDF (the decode ATT_EDF reduces max and exp-sum through VRU 0x1543), the
//! SiLU × up pair Main that of MID and LAST, the prefill down pass that of MID
//! 0xbc70, the decode quads passes those of MID 0x10078 and 0xf4e8. The stages:
//! Qwen2ForCausalLM::forward whole (prefill stage-00020: 853 and 773 steps,
//! 12423 and 11835 commands at 128 rows; decode stage-00021..35: 738 and 717
//! steps, 9425-9563 and 9246-9390 commands; the position Fill, mask compare and
//! Select rows lead, both clusters run the gathers, the layer Normalize rows
//! and the k and v products, clusters.rs copies, and the head rows end the
//! stage), the bound calls of their own buckets (stage-00000..00019; inside the
//! whole stage repeat_kv rides the Attend row, and 339 Mains of each decode
//! text carry official unit fields), benchmarks/serving-notes-plans-*.
//! "Function identical" marks a call whose official command composition (units,
//! TUC opcodes, EXEC words, SFR field values and routes, tensor program, DMA_W
//! descriptors, order) equals the stage's and whose node run answers the
//! official tokens; the notes name the official counterpart beside the stage's
//! composition, and a call whose Main fields equal the official Main names that
//! match while its request extents and its PE split stand apart from the
//! official T = 128 and B = 128 buckets on PE 0-3.

//! Qwen2 decoder in the structure of its reference,
//! `furiosa.models.language.architecture.qwen2` (`Qwen2ForCausalLM`: the
//! SiLU-gated MLP, biased query, key and value projections, the rotary
//! matrices of the published `cos_sin_cache`, full causal attention, the RMS
//! norm and the tied output head), its attention through Furiosa's
//! `compute_attention_output` over a contiguous KV adapter: one
//! `wasm_direct_core::math::op` call per reference operator, in the
//! reference order and dtypes, over the shared blocks of
//! `cdl_model_ai_inference::layer` and `cdl_model_ai_inference::rotary`.

use alloc::vec::Vec;

use cdl_model_ai_inference::{
    layer::{self, Cache, Embedding, Linear, RmsNorm, parameter},
    model::{Model, Tensors},
    rotary::RotaryEmbeddingLayer,
};
use wasm_direct_core::math::{
    op::code,
    op::{self, Tensor, View},
};

use crate::{
    config::Qwen2Config,
    consts::{IS_NEOX_STYLE, LOGIT_SCALE},
};

/// `Qwen2MLP`.
struct Qwen2Mlp {
    gate_proj: Linear,
    up_proj: Linear,
    down_proj: Linear,
}

impl Qwen2Mlp {
    fn new(tensors: &Tensors, prefix: &str) -> Option<Self> {
        // Q2:69 prefix=f"{prefix}.gate_proj" (up_proj, down_proj) · HF:40-42
        // CPU: the parameter names of the checkpoint.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        // Q2:53 def __init__(self, hidden_size, intermediate_size, …) · HF:35
        // CPU: the module binds its checkpoint views.
        Some(Self {
            // Q2:64 self.gate_proj = Linear(input_size=hidden_size, …) · HF:40
            // CPU: binds model.layers.N.mlp.gate_proj.weight (MID input 4).
            gate_proj: Linear::new(tensors, &name("gate_proj"), false)?,
            // Q2:71 self.up_proj = Linear(input_size=hidden_size, …) · HF:41
            // CPU: binds model.layers.N.mlp.up_proj.weight (MID input 5).
            up_proj: Linear::new(tensors, &name("up_proj"), false)?,
            // Q2:78 self.down_proj = Linear(input_size=…, …) · HF:42
            // CPU: binds model.layers.N.mlp.down_proj.weight (MID input 6).
            down_proj: Linear::new(tensors, &name("down_proj"), false)?,
        })
    }

    fn forward(&self, x: View) -> Option<Tensor> {
        // Q2:101 self.gate_proj(x)  (FP32 sums) · HF:46
        // RNGD decode: quads 0x2f, MID 0x10078 fields; prefill: route 9 FP32.
        let gate = self.gate_proj.forward_f32(x)?;
        // Q2:101 self.act_fn(...)  (its BF16 output) · HF:46
        // CPU: allocation; arena place inside a stage.
        let mut act = Tensor::empty(code::BF16, gate.sizes());
        // Q2:101 self.act_fn(self.gate_proj(x)) · HF:46 act_fn
        // RNGD decode: in the gate quads pass, VRU 0x3145; prefill: 0x2b chain.
        op::silu(act.out(), gate.view()).ok()?;
        // Q2:101 ... * self.up_proj(x) · HF:46
        // RNGD decode: quads 0x2f, MID 0xf4e8 fields; prefill: route 9 (0x27).
        let up = self.up_proj.forward(x)?;
        // Q2:101 x = act * up  (its BF16 output) · HF:46
        // CPU: allocation; arena place inside a stage.
        let mut gated = Tensor::empty(code::BF16, up.sizes());
        // Q2:101 x = self.act_fn(self.gate_proj(x)) * self.up_proj(x) · HF:46
        // RNGD vector mul pair Main (0x2b) = MID FMA 0x88000000020023 Main.
        op::mul(gated.out(), act.view(), up.view()).ok()?;
        // Q2:102 x = self.down_proj(x) · HF:46; MID Main 0x114a8
        // RNGD dpe gemm K groups BF16 = MID 0xbc70; decode: residual in commit.
        self.down_proj.forward(gated.view())
    }
}

/// `Qwen2Attention` with its `AttentionLayer`.
struct Qwen2Attention {
    q_proj: Linear,
    k_proj: Linear,
    v_proj: Linear,
    o_proj: Linear,
    rotary_emb: RotaryEmbeddingLayer,
    num_heads: usize,
    num_kv_heads: usize,
    head_dim: usize,
    num_key_value_groups: usize,
    scaling: f64,
}

impl Qwen2Attention {
    fn new(
        config: &Qwen2Config,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        // Q2:156 prefix=f"{prefix}.q_proj" (k, v, o, rotary) · HF:200-203
        // CPU: the parameter names of the checkpoint.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let num_heads = config.num_attention_heads;
        // Q2:138 self.num_kv_heads = max(1, num_kv_heads) · HF:201
        // CPU: an integer of the configuration.
        let num_kv_heads = config.num_key_value_heads.max(1);
        // Q2:140 self.head_dim = self.hidden_size // self.num_heads · HF:195
        // CPU: an integer of the configuration.
        let head_dim = config.hidden_size.checked_div(num_heads)?;
        // Q2:122 def __init__(self, hidden_size, num_heads, …) · HF:190
        // CPU: the module binds its checkpoint views.
        Some(Self {
            // Q2:151 self.q_proj = Linear(..., use_bias=True, ...) · HF:200
            // CPU: binds q_proj.weight and q_proj.bias.
            q_proj: Linear::new(tensors, &name("q_proj"), true)?,
            // Q2:158 self.k_proj = Linear(..., use_bias=True, ...) · HF:201
            // CPU: binds k_proj.weight and k_proj.bias.
            k_proj: Linear::new(tensors, &name("k_proj"), true)?,
            // Q2:165 self.v_proj = Linear(..., use_bias=True, ...) · HF:202
            // CPU: binds v_proj.weight and v_proj.bias.
            v_proj: Linear::new(tensors, &name("v_proj"), true)?,
            // Q2:172 self.o_proj = Linear(..., use_bias=False, ...) · HF:203
            // CPU: binds o_proj.weight.
            o_proj: Linear::new(tensors, &name("o_proj"), false)?,
            // Q2:180 self.rotary_emb = RotaryEmbedding(…) · HF:349
            // CPU: binds the published cos_sin_cache (official rope_table).
            rotary_emb: RotaryEmbeddingLayer::new(
                tensors,
                // Q2:180 RotaryEmbedding(...) of this layer's prefix · HF:349
                // CPU: the parameter name of the checkpoint.
                &name("rotary_emb"),
                head_dim,
                head_dim,
                IS_NEOX_STYLE,
            )?,
            num_heads,
            num_kv_heads,
            head_dim,
            // UTILS:47 query.size(-3) // key.size(-3) · HF:196
            // CPU: an integer of the configuration.
            num_key_value_groups: num_heads.checked_div(num_kv_heads)?,
            // Q2:147 self.scaling = self.head_dim**-0.5 · HF:197
            scaling: 1.0
                // Q2:147 self.head_dim**-0.5 · HF:197
                // CPU: one f64 square root at load.
                / core::f64::math::sqrt(f64::from(
                    // Q2:147 self.head_dim · HF:197
                    // CPU: an integer of the configuration.
                    u32::try_from(head_dim).ok()?,
                )),
        })
    }

    fn forward(
        &self,
        position_ids: View,
        hidden_states: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        // Q2:219 q = self.q_proj(hidden_states) · HF:218
        // RNGD dpe gemm route 11 + bias past the K groups (0x2f); MID Q dot.
        let q = self.q_proj.forward(hidden_states)?;
        // Q2:220 k = self.k_proj(hidden_states) · HF:219
        // RNGD dpe gemm route 11 + bias past the K groups (0x2f); MID K dot.
        let k = self.k_proj.forward(hidden_states)?;
        // Q2:221 v = self.v_proj(hidden_states) · HF:220
        // RNGD dpe gemm route 11 + bias past the K groups (0x2f); MID V dot.
        let v = self.v_proj.forward(hidden_states)?;
        // Q2:222 q, k = self.rotary_emb(position_ids, q, k) · HF:223
        // CPU: the pair the rotary call answers.
        let (q, k) =
            // Q2:222 self.rotary_emb(position_ids, q, k) · HF:223
            // RNGD vector-maps Convert, chain mul, add; a stage's one Gather.
            self.rotary_emb.forward(position_ids, q.view(), k.view())?;
        // Q2:223 attn_output = self.attn(q, k, v, kv_cache, ...) · HF:234
        // RNGD dpe attend: one Attend row a cluster (7 heads); ATT_EDF task.
        let attn_output = self.attn(
            // Q2:223 self.attn(q, ...) · HF:236 query_states
            // CPU: a view of q.
            q.view(),
            // Q2:223 self.attn(q, k, ...) · HF:237 key_states
            // CPU: a view of k.
            k.view(),
            // Q2:223 self.attn(q, k, v, ...) · HF:238 value_states
            // CPU: a view of v.
            v.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // Q2:224 output = self.o_proj(attn_output) · HF:247; MID Main 0xbc70
        // RNGD dpe gemm route 9 BF16 (prefill); decode: route 11 + residual.
        self.o_proj.forward(attn_output.view())
    }

    /// `AttentionLayer.forward` over `[1, positions, heads * head_dim]`
    /// projections, through Furiosa's `compute_attention_output`: the
    /// cache update, grouped key/value heads, scaled and masked scores,
    /// softmax in the scores' dtype and weighted values, `[1, positions,
    /// heads * head_dim]`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the reference signature with the static cache's position \
                  and extent"
    )]
    fn attn(
        &self,
        query: View,
        key: View,
        value: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        let positions = query.extents[1];
        // BACKEND:308 query.view(batch_size, q_len, …) · HF:216 hidden_shape
        // CPU: integers of the configuration.
        let (heads, width) = (self.num_heads, self.head_dim);
        let key_states = key
            // BACKEND:366 key = key.view(batch_size, kv_len, ...) · HF:219
            // CPU: view metadata; the reading row's descriptor strides.
            .view(&[1, positions, self.num_kv_heads, width])
            // BACKEND:366 key [B, S, H, D] read as [B, H, S, D] · HF:219
            // CPU: view metadata; the reading row's descriptor strides.
            .transpose(1, 2);
        let value_states = value
            // BACKEND:367 value = value.view(batch_size, kv_len, …) · HF:220
            // CPU: view metadata; the reading row's descriptor strides.
            .view(&[1, positions, self.num_kv_heads, width])
            // BACKEND:367 value [B, S, H, D] read as [B, H, S, D] · HF:220
            // CPU: view metadata; the reading row's descriptor strides.
            .transpose(1, 2);
        // BACKEND:209 write_to_paged_cache(key_to_write, ...) · HF:228
        // CPU: the pair of cache views the update answers.
        let (keys, values) =
            // BACKEND:209-218 write_to_paged_cache(...) · HF:228 update(…)
            // RNGD dma Scatter (prefill), Convert (decode): DMA_W mode 2.
            cache.update(key_states, value_states, cache_position, end)?;
        let (kv_heads, groups) = (self.num_kv_heads, self.num_key_value_groups);
        // UTILS:47 key.repeat_interleave(q_heads // k_heads, -3) · HF:170
        // RNGD dpe attend: broadcast axis of the Attend row, 0 commands.
        let key_states = keys.unsqueeze(2);
        // UTILS:48 value.repeat_interleave(q_heads // v_heads, -3) · HF:171
        // RNGD dpe attend: broadcast axis of the Attend row, 0 commands.
        let value_states = values.unsqueeze(2);
        // UTILS:47 the query heads of each key head: [B, Hk, G, L, D] · HF:170
        // RNGD dpe attend: one Attend row a cluster (7 heads), 0 commands.
        let grouped = query
            // BACKEND:308 query.view(batch_size, q_len, …) · HF:216
            // CPU: view metadata; the reading row's descriptor strides.
            .view(&[1, positions, kv_heads, groups, width])
            // UTILS:47 [B, L, Hk, G, D] read as [B, Hk, G, L, D] · HF:170
            // CPU: view metadata; the reading row's descriptor strides.
            .permute(&[0, 2, 3, 1, 4]);
        let scores_shape = [1, heads, positions, end];
        let grouped_scores = [1, kv_heads, groups, positions, end];
        // ATT:95 masked_attn_score = _apply_attention_mask(...) · HF:176
        // CPU: allocation; arena place inside a stage.
        let mut masked = Tensor::empty(code::BF16, &scores_shape);
        // ATT:93 query @ key.transpose(-2, -1) * scale · HF:173 * scaling
        // RNGD dpe attend: Q·Kᵀ pass with VRD Mul (0x2f) = ATT_EDF 0x9f00.
        op::gemm(
            // ATT:95 masked_attn_score (BF16 scores) · HF:176 attn_weights
            // CPU: the output view.
            masked.out().view(&grouped_scores),
            grouped,
            // ATT:93 key.transpose(-2, -1) · HF:173 key_states.transpose(2, 3)
            // CPU: view metadata; the reading row's descriptor strides.
            key_states.transpose(3, 4),
            // ATT:95 _apply_attention_mask(…) · HF:176 + causal_mask
            // RNGD dpe attend: mask Add (0x2b) of ATT_EDF 0x8340 on the sums.
            Some(attention_mask.unsqueeze(1)),
            // ATT:93 ... * scale · HF:173 * scaling
            // RNGD dpe attend: VRD Mul 0.125 in Q·Kᵀ = ATT_EDF 0x9f00.
            self.scaling,
        )
        // ATT:93-95 attn_score, masked_attn_score · HF:173-176
        // CPU: the call's answer.
        .ok()?;
        // ATT:116 attn_weight = torch.softmax(masked_attn_score, …) · HF:178
        // CPU: allocation; arena place inside a stage.
        let mut attn_weights = Tensor::empty(code::BF16, &scores_shape);
        // ATT:116 torch.softmax(masked_attn_score, dim=-1) · HF:178
        // RNGD dpe attend: max, exp-sum, ÷ Mains = ATT_EDF prefill fields.
        op::softmax(attn_weights.out(), masked.view(), 3, false).ok()?;
        let mut attended =
            // ATT:118 return attn_weight @ value · HF:180
            // CPU: allocation; arena place inside a stage.
            Tensor::empty(code::BF16, &[1, heads, positions, width]);
        // ATT:118 return attn_weight @ value · HF:180 torch.matmul(…)
        // RNGD dpe attend: Vᵀ on transpose (0x33), P·V (0x27); ATT_EDF 0xbfe0.
        op::matmul(
            // ATT:118 attn_weight @ value  ([B, Hk, G, L, D]) · HF:180
            // CPU: view metadata of the output rows.
            attended
                .out()
                .view(&[1, kv_heads, groups, positions, width]),
            // ATT:118 attn_weight  ([B, Hk, G, L, S]) · HF:180
            // CPU: view metadata of the weights.
            attn_weights.view().view(&grouped_scores),
            value_states,
        )
        // ATT:118 attn_weight @ value · HF:180
        // CPU: the call's answer.
        .ok()?;
        let mut transposed =
            // BACKEND:393 attn_output.reshape(batch_size, q_len, …) · HF:181
            // CPU: allocation; arena place inside a stage.
            Tensor::empty(code::BF16, &[1, positions, heads, width]);
        // BACKEND:393 [B, H, L, D] laid out as [B, L, H * D] · HF:181
        // RNGD dma Convert strided copy (prefill); decode: the Attend row's Y.
        op::copy(transposed.out(), attended.view().transpose(1, 2)).ok()?;
        // BACKEND:393 output = attn_output.reshape(…) · HF:246
        // CPU: view metadata of the copied rows.
        Some(transposed.reshaped(&[1, positions, heads * width]))
    }
}

/// `Qwen2Decoder`.
struct Qwen2Decoder {
    self_attn: Qwen2Attention,
    mlp: Qwen2Mlp,
    input_layernorm: RmsNorm,
    post_attention_layernorm: RmsNorm,
}

impl Qwen2Decoder {
    fn new(
        config: &Qwen2Config,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        // Q2:273 prefix=f"{prefix}.self_attn" (mlp, norms) · HF:277-281
        // CPU: the parameter names of the checkpoint.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let eps = config.rms_norm_eps;
        // Q2:239 def __init__(self, config, cache_config, …) · HF:273
        // CPU: the module binds its checkpoint views.
        Some(Self {
            // Q2:264 self.self_attn = Qwen2Attention(…) · HF:277
            // CPU: binds the attention block.
            self_attn: Qwen2Attention::new(
                config,
                tensors,
                // Q2:273 prefix=f"{prefix}.self_attn" · HF:277
                // CPU: the parameter name of the checkpoint.
                &name("self_attn"),
            )?,
            // Q2:276 self.mlp = Qwen2MLP(hidden_size=…, …) · HF:279
            // CPU: binds the MLP block.
            mlp: Qwen2Mlp::new(tensors, &name("mlp"))?,
            // Q2:283 self.input_layernorm = RMSNorm(…) · HF:280
            // CPU: binds input_layernorm.weight (official norm_weight).
            input_layernorm: RmsNorm::new(
                tensors,
                // Q2:283 RMSNorm(...) of input_layernorm · HF:280
                // CPU: the parameter name of the checkpoint.
                &name("input_layernorm.weight"),
                eps,
            )?,
            // Q2:284 self.post_attention_layernorm = RMSNorm(...) · HF:281
            // CPU: binds post_attention_layernorm.weight (MID norm_weight).
            post_attention_layernorm: RmsNorm::new(
                tensors,
                // Q2:284 RMSNorm(...) of post_attention_layernorm · HF:281
                // CPU: the parameter name of the checkpoint.
                &name("post_attention_layernorm.weight"),
                eps,
            )?,
        })
    }

    fn forward(
        &self,
        position_ids: View,
        hidden_states: Tensor,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        // Q2:308 residual = hidden_states · HF:295
        let residual = hidden_states;
        // Q2:310 hidden_states = self.input_layernorm(hidden_states) · HF:296
        // RNGD vector-normalize: Σx² 0x2b, 1/√ 0x20b, ×γ 0x2b = MID fields.
        let normalized = self.input_layernorm.forward_wide(residual.view())?;
        // Q2:312 hidden_states = self.self_attn(position_ids=…) · HF:298
        // RNGD: the attention block's rows, notes in Qwen2Attention.
        let attended = self.self_attn.forward(
            position_ids,
            // Q2:314 hidden_states=hidden_states · HF:299
            // CPU: a view of the normalized rows.
            normalized.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // Q2:319 hidden_states = residual + hidden_states · HF:308
        // CPU: allocation; arena place inside a stage.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // Q2:319 hidden_states = residual + hidden_states · HF:308; MID 0xbc70
        // RNGD vector-maps add (prefill); decode: in the o_proj dpe gemm.
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        // Q2:321 residual = hidden_states · HF:311
        let residual = hidden;
        let normalized =
            // Q2:322 self.post_attention_layernorm(...) · HF:312
            // RNGD vector-normalize: Σx² 0x2b, 1/√ 0x20b, ×γ 0x2b = MID fields.
            self.post_attention_layernorm.forward_wide(residual.view())?;
        // Q2:323 hidden_states = self.mlp(hidden_states) · HF:313
        // RNGD: the MLP block's rows, notes in Qwen2Mlp.
        let mixed = self.mlp.forward(normalized.view())?;
        // Q2:324 hidden_states = hidden_states + residual · HF:314
        // CPU: allocation; arena place inside a stage.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // Q2:324 hidden_states + residual · HF:314; MID Main 0x114a8
        // RNGD vector-maps add (prefill); decode: in the down dpe gemm.
        op::add(hidden.out(), mixed.view(), residual.view(), 1.0).ok()?;
        // Q2:326 return hidden_states · HF:315
        Some(hidden)
    }
}

/// `Qwen2Model`.
struct Qwen2Model {
    embed_tokens: Embedding,
    layers: Vec<Qwen2Decoder>,
    norm: RmsNorm,
}

impl Qwen2Model {
    fn new(config: &Qwen2Config, tensors: &Tensors) -> Option<Self> {
        // The tied checkpoint publishes the shared embedding once, under the
        // output head's name.
        let weight =
            // Q2:370 self.embed_tokens = VocabEmbedding(…) · HF:344
            // CPU: binds model.embed_tokens.weight (embedding_table).
            parameter(tensors, "model.embed_tokens.weight").or_else(|| {
                config
                    .tie_word_embeddings
                    // Q2:527 if self.config.tie_word_embeddings: · HF:430
                    // CPU: a flag of the configuration.
                    .then(|| parameter(tensors, "lm_head.weight"))
                    // Q2:528 self.lm_head.tie_weights(…) · HF:430
                    // CPU: the one published table serves both.
                    .flatten()
            })?;
        let layers = (0..config.num_hidden_layers)
            // Q2:394 self.layers = make_layers(num_layers=…) · HF:345
            // CPU: one decoder per layer index.
            .map(|idx| {
                // Q2:396 layer_fn=lambda idx: layer_type(…) · HF:346
                // CPU: binds one decoder.
                Qwen2Decoder::new(
                    config,
                    tensors,
                    // Q2:400 prefix=f"{prefix}.layers.{idx}" · HF:346
                    // CPU: the parameter prefix of the checkpoint.
                    &alloc::format!("model.layers.{idx}"),
                )
            })
            .collect::<Option<Vec<_>>>()?;
        // Q2:346 def __init__(self, *, llm_config, prefix, …) · HF:339
        // CPU: the module binds its checkpoint views.
        Some(Self {
            embed_tokens: Embedding { weight },
            layers,
            // Q2:403 self.norm = RMSNorm(config.hidden_size, …) · HF:348
            // CPU: binds model.norm.weight (LAST norm_weight).
            norm: RmsNorm::new(
                tensors,
                "model.norm.weight",
                config.rms_norm_eps,
            )?,
        })
    }

    fn forward(
        &self,
        input_ids: View,
        position_ids: View,
        kv_caches: &mut [Cache],
        cache_position: View,
        end: usize,
        attention_mask: View,
    ) -> Option<Tensor> {
        // Q2:457-462 if len(kv_caches) != len(self.layers): raise
        // CPU: the layer count compare, a constant inside the stage.
        if kv_caches.len() != self.layers.len() {
            return None;
        }
        // Q2:455 hidden_states = self.get_input_embeddings(…) · HF:373
        // RNGD dma Gather, indirect DMA_W mode 1: a table row per id; FIRST.
        let mut hidden_states = self.embed_tokens.forward(input_ids)?;
        // Q2:472 for i, layer in enumerate(self.layers): · HF:409
        // RNGD: every layer's rows join one stage of the whole forward.
        for (layer, kv_cache) in self.layers.iter().zip(kv_caches.iter_mut()) {
            // Q2:474 hidden_states = layer(position_ids, …) · HF:410
            // RNGD: the decoder's rows, notes in Qwen2Decoder.
            hidden_states = layer.forward(
                position_ids,
                hidden_states,
                kv_cache,
                cache_position,
                end,
                attention_mask,
            )?;
        }
        // Q2:482 hidden_states = self.norm(hidden_states) · HF:421
        // RNGD vector-normalize: Σx² 0x2b, 1/√ 0x20b, ×γ 0x2b = MID fields.
        self.norm.forward_wide(hidden_states.view())
    }
}

/// `Qwen2ForCausalLM` over the resident checkpoint.
pub struct Qwen2ForCausalLM {
    config: Qwen2Config,
    model: Qwen2Model,
    lm_head: Linear,
}

impl Qwen2ForCausalLM {
    /// `compute_logits`: `LogitsProcessor.forward` over the tied head,
    /// `lm_head(hidden_states)[..., :org_vocab_size]` (the published head
    /// holds `vocab_size` rows) times `logit_scale`.
    fn compute_logits(&self, hidden_states: View) -> Option<Tensor> {
        // LOGITS:105 logits = self.lm_head(hidden_states) · HF:489
        // RNGD dpe gemm 896→151936, N/2 a cluster (0x141, 0x27); LAST 0x117c0.
        let logits = self.lm_head.forward(hidden_states)?;
        // LOGITS:89 if self.scale != 1.0:
        if self.config.logit_scale == LOGIT_SCALE {
            // LOGITS:92 return logits
            return Some(logits);
        }
        // LOGITS:90 logits *= self.scale
        // CPU: allocation; arena place inside a stage.
        let mut scaled = Tensor::empty(code::BF16, logits.sizes());
        // LOGITS:90 logits *= self.scale
        // RNGD vector-maps MapBinary mul (EXEC 0x2b) at logit_scale ≠ 1.
        op::mul_scalar(scaled.out(), logits.view(), self.config.logit_scale)
            // LOGITS:90 logits *= self.scale
            // CPU: the call's answer.
            .ok()?;
        // LOGITS:92 return logits
        Some(scaled)
    }
}

impl Model for Qwen2ForCausalLM {
    type Cache = Vec<Cache>;
    type Config = Qwen2Config;

    fn new(config: Qwen2Config, tensors: &Tensors) -> Option<Self> {
        // Q2:505 self.model = self._init_model(llm_config=…) · HF:436
        // CPU: binds the decoder stack.
        let model = Qwen2Model::new(&config, tensors)?;
        // Q2:527 if self.config.tie_word_embeddings: self.lm_head =
        // self.lm_head.tie_weights(self.model.embed_tokens) · HF:430
        let lm_head = if config.tie_word_embeddings {
            Linear {
                weight: model.embed_tokens.weight,
                bias: None,
            }
        } else {
            // Q2:515 self.lm_head = LMHead(self.unpadded_vocab_size, …)
            // HF:438 · CPU: binds lm_head.weight.
            Linear::new(tensors, "lm_head", false)?
        };
        // Q2:496 def __init__(self, *, llm_config, prefix, …) · HF:434
        // CPU: the module binds its checkpoint views.
        Some(Self {
            config,
            model,
            lm_head,
        })
    }

    fn cache(&self, capacity: usize) -> Option<Vec<Cache>> {
        let config = &self.config;
        if capacity == 0 || capacity > config.max_position_embeddings {
            return None;
        }
        let head_dim =
            // BACKEND:317 num_blocks, block_size = key_cache.shape[0] · HF:376
            // CPU: an integer of the configuration.
            config.hidden_size.checked_div(config.num_attention_heads)?;
        (0..config.num_hidden_layers)
            // BACKEND:311 key_cache, value_cache = kv_cache · HF:376
            // CPU: one cache pair per layer.
            .map(|_| {
                // BACKEND:312 key_cache, value_cache = kv_cache · HF:376
                // CPU: zeroed key and value storage (official k/v_cache).
                Cache::new(
                    // Q2:138 self.num_kv_heads = max(1, num_kv_heads) · HF:201
                    // CPU: an integer of the configuration.
                    config.num_key_value_heads.max(1),
                    capacity,
                    head_dim,
                )
            })
            // BACKEND:311 kv_cache of every layer · HF:376 DynamicCache
            // CPU: the list of cache pairs.
            .collect()
    }

    /// `Qwen2ForCausalLM.forward` over the I64 `input_ids` `[1, tokens]` at
    /// the cache positions `past..past + tokens` under the full causal mask:
    /// the logits of the last position.
    fn forward(
        &self,
        input_ids: View,
        cache: &mut Vec<Cache>,
        past: usize,
    ) -> Option<Tensor> {
        // Q2:568 input_ids: torch.Tensor  (its length) · HF:447
        // CPU: an extent of the ids view.
        let positions = *input_ids.sizes().get(1)?;
        // BACKEND:321 num_blocks * block_size < q_len · HF:381
        // CPU: an integer of the request.
        let end = past.checked_add(positions)?;
        // BACKEND:317 key_cache.shape[0]  (the cache capacity) · HF:379
        // CPU: an extent of the cache view.
        let capacity = *cache.first()?.keys.sizes().get(2)?;
        if positions == 0 || end > capacity {
            // BACKEND:322 raise ValueError("KV cache too small: ...")
            // CPU: one log record of the request's extents.
            wasm_direct_core::tracing::warn!(
                past,
                positions,
                capacity,
                "Qwen decode input or cache extent is outside the model bounds"
            );
            return None;
        }
        // Q2:569 position_ids (past..past + positions) · HF:380 arange
        // RNGD dma Fill row of the stage (official position_ids i32).
        let cache_position = layer::cache_position(past, positions)?;
        // Q2:569 position_ids  ([1, positions]) · HF:385 unsqueeze(0)
        // CPU: view metadata.
        let position_ids = cache_position.view().unsqueeze(0);
        // Q2:572 attention_masks: Optional[LLMAttentionMasks] · HF:400
        let attention_mask =
            // Q2:572 FullAttentionMask over the step's positions · HF:400
            // RNGD dma Fill, vector-maps le and Select rows of the stage.
            layer::attention_mask(cache_position.view(), end, None)?;
        // Q2:591 model_output = self.model(input_ids, …) · HF:475
        // RNGD: the Qwen2Model rows inside the Qwen2ForCausalLM stage.
        let model_output = self.model.forward(
            // Q2:592 input_ids · HF:476
            // CPU: a view of the ids.
            input_ids,
            position_ids,
            cache,
            // Q2:595 attention_metadata  (the cache positions) · HF:482
            // CPU: a view of the positions.
            cache_position.view(),
            end,
            // Q2:596 attention_masks · HF:477
            // CPU: a view of the mask.
            attention_mask.view(),
        )?;
        // Q2:600 return self.compute_logits(model_output) · HF:488-489
        // RNGD: the head rows ending the same stage, notes in compute_logits.
        self.compute_logits(model_output.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}
