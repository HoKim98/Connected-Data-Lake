//! 원문: Furiosa NPU 패치본 SDK 2026.3.0의 site-packages/furiosa/models/.
//! 인용한 Python 21개 파일은 설치된 SDK 2026.4.0b7과 바이트 단위로 일치한다.
//! 아래 좌표는 Python 연산 또는 그 연산의 Rust 저장공간·형상 어댑터를 가리킨다.
//! LLAMA = language/architecture/llama.py.
//! ROPE = core/operators/rotary_embedding.py.
//! LOGITS = core/layers/logits_processor.py.
//! ATT = core/attention/ops/scaled_dot_product.py.
//! BACKEND = core/attention/backends/llm.py.
//! MID = binary_bundle.zip/8cd6f75314feee424de74296b2d5682b.edf의 PE payload.
//! MID Main: 기본 모델 0xeca0, v2026.3 모델 0xe5a8. 두 모델의 제어값은
//! BF16 fetch=0x80080, FPU_SIGMOID=6, Mul0, VRU cast=0x16, Commit cast=0이다.
//! RNGD는 runner plan.json.cards의 할당 장치다. RNGD 주석은 stage 채택·bucket
//! 일치 조건의 경로다. CPU는 그 밖의 본체 실행과 메타데이터를 담당한다.
//! Tensor/View/Option은 메타데이터·저장공간 어댑터다. CPU가 호출하고, stage 내부
//! 주소·분기 계산은 NPU PE(AArch64) 또는 컴파일 상수로 표현한다. 텐서 ISA는 아래 op가 결정한다.
//! EXEC(...) 값은 subunits mask: TRF=0x141, DPE=0x27/0x2f, vector=0x2b/0x20b.
//! TUC opcode: EXEC=16, WAIT=17, DMA_W=22, LOADSFR=4 (isa.rs).
//! 명령 소스 루트: contrib/polytime-machine-npu/src/compiler/; TucCommand는
//! isa.rs에 정의한다. 기능 동일 판정은 공식 EDF와 실행 stage의 명령·Main/Sub
//! SFR·자료형·누산 순서 및 출력 비교를 함께 요구한다. 명령 계열 대응은 아래에
//! 표시하며, 모델별 실행 판정은 examples/furiosa-inference의 benchmark 결과에
//! 둔다.

//! Furiosa `llama.LlamaForCausalLM`: BF16 projections, NeoX rotary matrices,
//! full causal attention, SiLU-gated MLP and the reference residual order.
//! Shared operators preserve the published operator order and dtypes.

use alloc::vec::Vec;

use cdl_model_ai_inference::{
    fp8::Linear,
    layer::{
        self, Cache, Embedding, Linear as Dense, RmsNorm, RotaryEmbedding,
        parameter, repeat_kv,
    },
    model::{Model, Tensors},
    rotary::RotaryEmbeddingLayer,
};
use wasm_direct_core::math::{
    kernel::code,
    op::{self, Tensor, View},
};

use crate::{
    config::LlamaConfig,
    consts::{IS_NEOX_STYLE, LOGIT_SCALE},
};

/// `LlamaMLP`.
struct LlamaMlp {
    gate_proj: Linear,
    up_proj: Linear,
    down_proj: Linear,
}

impl LlamaMlp {
    fn new(tensors: &Tensors, prefix: &str, bias: bool) -> Option<Self> {
        // 원문 LLAMA:73.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        // 원문 LLAMA:80.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 LLAMA:66.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            gate_proj: Linear::new(tensors, &name("gate_proj"), bias)?,
            // 원문 LLAMA:73.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            up_proj: Linear::new(tensors, &name("up_proj"), bias)?,
            // 원문 LLAMA:80.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            down_proj: Linear::new(tensors, &name("down_proj"), bias)?,
        })
    }

    #[inline(never)]
    fn forward(&self, x: View) -> Option<Tensor> {
        // x = self.act_fn(self.gate_proj(x)) * self.up_proj(x)
        // 원문 LLAMA:103.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let gate = self.gate_proj.forward(x)?;
        // 원문 LLAMA:103.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut act = Tensor::empty(code::BF16, gate.sizes());
        // 원문 LLAMA:103; MID 기본 0xeca0/v2026.3 0xe5a8의 BF16 입력·VRU BF16 저장 경계.
        // RNGD: LOADSFR→EXEC(0x2b), FPU_SIGMOID(mode 6)→Mul0→VRU cast(0x16)→WAIT.
        op::silu(act.out(), gate.view()).ok()?;
        // 원문 LLAMA:103.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let up = self.up_proj.forward(x)?;
        // 원문 LLAMA:103.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut gated = Tensor::empty(code::BF16, up.sizes());
        // 원문 LLAMA:103.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(gated.out(), act.view(), up.view()).ok()?;
        // x = self.down_proj(x)
        // 원문 LLAMA:104.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        self.down_proj.forward(gated.view())
    }
}

/// `LlamaAttention` with its `AttentionLayer`.
struct LlamaAttention {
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

impl LlamaAttention {
    fn new(
        config: &LlamaConfig,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        // 원문 LLAMA:129-219.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let num_heads = config.num_attention_heads;
        // self.num_kv_heads = max(1, num_kv_heads)
        // 원문 LLAMA:129-219.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let num_kv_heads = config.num_key_value_heads.max(1);
        // self.head_dim = head_dim or self.hidden_size // self.num_heads
        let head_dim = config.head_dim;
        let rotary_dim =
            (head_dim as f64 * config.partial_rotary_factor) as usize;
        // 원문 LLAMA:129-219.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 LLAMA:161.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            q_proj: Linear::new(
                tensors,
                // 원문 LLAMA:161.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("q_proj"),
                config.attention_bias,
            )?,
            // 원문 LLAMA:168.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            k_proj: Linear::new(
                tensors,
                // 원문 LLAMA:168.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("k_proj"),
                config.attention_bias,
            )?,
            // 원문 LLAMA:175.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            v_proj: Linear::new(
                tensors,
                // 원문 LLAMA:175.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("v_proj"),
                config.attention_bias,
            )?,
            // 원문 LLAMA:182.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            o_proj: Linear::new(
                tensors,
                // 원문 LLAMA:182.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("o_proj"),
                config.attention_bias,
            )?,
            // self.rotary_emb = RotaryEmbedding(self.head_dim,
            // rotary_dim=self.head_dim, ..., is_neox_style=True)
            // 원문 LLAMA:191.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            rotary_emb: RotaryEmbeddingLayer::new(
                tensors,
                // 원문 LLAMA:191.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("rotary_emb"),
                head_dim,
                rotary_dim,
                IS_NEOX_STYLE,
            )?,
            num_heads,
            num_kv_heads,
            head_dim,
            // 원문 core/attention/ops/utils.py:47-48; GQA 반복 횟수.
            // CPU: head 수의 정수 나눗셈.
            num_key_value_groups: num_heads.checked_div(num_kv_heads)?,
            // self.scaling = self.head_dim**-0.5
            scaling: 1.0
                // 원문 LLAMA:157.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                / core::f64::math::sqrt(f64::from(
                    // 원문 LLAMA:157.
                    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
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
        // q = self.q_proj(hidden_states); k = self.k_proj(hidden_states);
        // v = self.v_proj(hidden_states)
        // 원문 LLAMA:241.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let q = self.q_proj.forward(hidden_states)?;
        // 원문 LLAMA:242.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let k = self.k_proj.forward(hidden_states)?;
        // 원문 LLAMA:243.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let v = self.v_proj.forward(hidden_states)?;
        // q, k = self.rotary_emb(position_ids, q, k)
        // 원문 LLAMA:244.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (q, k) =
            // 원문 LLAMA:244.
            // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
            self.rotary_emb.forward(position_ids, q.view(), k.view())?;
        // attn_output = self.attn(q, k, v, kv_cache, attention_metadata,
        // attention_mask)
        // 원문 LLAMA:245.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let attn_output = self.attn(
            // 원문 LLAMA:245.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            q.view(),
            // 원문 LLAMA:245.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            k.view(),
            // 원문 LLAMA:245.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            v.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // output = self.o_proj(attn_output)
        // 원문 LLAMA:246.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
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
    #[inline(never)]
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
        // 원문 BACKEND:308,366-367; [B,H,T,D]는 Rust KV 축 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (heads, width) = (self.num_heads, self.head_dim);
        // query_states = query.view(hidden_shape).transpose(1, 2)
        let query_states =
            // 원문 BACKEND:308,366-367; [B,H,T,D]는 Rust KV 축 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            query.view(&[1, positions, heads, width]).transpose(1, 2);
        let key_states = key
            // 원문 BACKEND:308,366-367; [B,H,T,D]는 Rust KV 축 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, self.num_kv_heads, width])
            // 원문 BACKEND:308,366-367; [B,H,T,D]는 Rust KV 축 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        let value_states = value
            // 원문 BACKEND:308,366-367; [B,H,T,D]는 Rust KV 축 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, self.num_kv_heads, width])
            // 원문 BACKEND:308,366-367; [B,H,T,D]는 Rust KV 축 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        // key_states, value_states = past_key_value.update(key_states,
        // value_states, self.layer_idx)
        // 원문 BACKEND:209-218,335-354; 페이지 KV를 연속 KV로 배치하는 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (keys, values) =
            // 원문 BACKEND:209-218,335-354; 페이지 KV를 연속 KV로 배치하는 어댑터.
            // CPU: KV 주소·형상 구성. RNGD stage: DMA_W→WAIT.
            cache.update(key_states, value_states, cache_position, end)?;
        // key_states = repeat_kv(key, module.num_key_value_groups)
        // 원문 core/attention/ops/utils.py:47-48; GQA head 반복.
        // CPU: KV 주소·형상 구성. RNGD stage: DMA_W→WAIT.
        let key_states = repeat_kv(keys, self.num_key_value_groups)?;
        // 원문 core/attention/ops/utils.py:47-48; GQA head 반복.
        // CPU: KV 주소·형상 구성. RNGD stage: DMA_W→WAIT.
        let value_states = repeat_kv(values, self.num_key_value_groups)?;
        let scores_shape = [1, heads, positions, end];
        // attn_weights = torch.matmul(query, key_states.transpose(2, 3)) *
        // scaling
        // 원문 ATT:93.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut scores = Tensor::empty(code::BF16, &scores_shape);
        // 원문 ATT:93.
        // RNGD: DMA_W/LOADSFR→EXEC(0x141 TRF, 0x27/0x2f DPE)→WAIT.
        op::matmul(
            // 원문 ATT:93.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            scores.out(),
            query_states,
            // 원문 ATT:93.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            key_states.view().transpose(2, 3),
        )
        // 원문 ATT:93.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 ATT:93.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut scaled = Tensor::empty(code::BF16, &scores_shape);
        // 원문 ATT:93.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul_scalar(scaled.out(), scores.view(), self.scaling).ok()?;
        // attn_weights = attn_weights + causal_mask
        // 원문 ATT:95-101.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut masked = Tensor::empty(code::BF16, &scores_shape);
        // 원문 ATT:95-101.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add(masked.out(), scaled.view(), attention_mask, 1.0).ok()?;
        // attn_weight = torch.softmax(masked_attn_score, dim=-1)
        // 원문 ATT:116.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut attn_weights = Tensor::empty(code::BF16, &scores_shape);
        // 원문 ATT:116.
        // RNGD: EXEC(0x20b/0x2b), VRU Max→FMA/Exp→VRU Add→Div (lower/rngd/reduce.rs).
        op::softmax(attn_weights.out(), masked.view(), 3, false).ok()?;
        // attn_output = torch.matmul(attn_weights, value_states)
        let mut attended =
            // 원문 ATT:118.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::BF16, &[1, heads, positions, width]);
        // 원문 ATT:118.
        // RNGD: DMA_W/LOADSFR→EXEC(0x141 TRF, 0x27/0x2f DPE)→WAIT.
        op::matmul(attended.out(), attn_weights.view(), value_states.view())
            // 원문 ATT:118.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
        // attn_output = attn_output.transpose(1, 2).contiguous()
        let mut transposed =
            // 원문 BACKEND:390-397.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::BF16, &[1, positions, heads, width]);
        // 원문 BACKEND:390-397.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(transposed.out(), attended.view().transpose(1, 2)).ok()?;
        // attn_output = attn_output.reshape(*input_shape, -1).contiguous()
        // 원문 BACKEND:390-397.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        Some(transposed.reshaped(&[1, positions, heads * width]))
    }
}

/// `LlamaDecoder`.
struct LlamaDecoder {
    self_attn: LlamaAttention,
    mlp: LlamaMlp,
    input_layernorm: RmsNorm,
    post_attention_layernorm: RmsNorm,
}

impl LlamaDecoder {
    fn new(
        config: &LlamaConfig,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        // 원문 LLAMA:261-320.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let eps = config.rms_norm_eps;
        // 원문 LLAMA:261-320.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 LLAMA:293.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            self_attn: LlamaAttention::new(
                config,
                tensors,
                // 원문 LLAMA:293.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("self_attn"),
            )?,
            // 원문 LLAMA:309.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            mlp: LlamaMlp::new(tensors, &name("mlp"), config.mlp_bias)?,
            // 원문 LLAMA:317.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            input_layernorm: RmsNorm::new(
                tensors,
                // 원문 LLAMA:317.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("input_layernorm.weight"),
                eps,
            )?,
            // 원문 LLAMA:318.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            post_attention_layernorm: RmsNorm::new(
                tensors,
                // 원문 LLAMA:318.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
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
        // residual = hidden_states
        let residual = hidden_states;
        // hidden_states = self.input_layernorm(hidden_states)
        // 원문 LLAMA:344.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        let normalized = self.input_layernorm.forward(residual.view())?;
        // hidden_states = self.self_attn(...)
        // 원문 LLAMA:346.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let attended = self.self_attn.forward(
            position_ids,
            // 원문 LLAMA:346.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            normalized.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // hidden_states = residual + hidden_states
        // 원문 LLAMA:353.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // 원문 LLAMA:353.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        // residual = hidden_states
        let residual = hidden;
        // hidden_states = self.post_attention_layernorm(hidden_states)
        let normalized =
            // 원문 LLAMA:357.
            // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
            self.post_attention_layernorm.forward(residual.view())?;
        // hidden_states = self.mlp(hidden_states)
        // 원문 LLAMA:358.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        let mixed = self.mlp.forward(normalized.view())?;
        // hidden_states = hidden_states + residual
        // 원문 LLAMA:369.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // 원문 LLAMA:369.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add(hidden.out(), mixed.view(), residual.view(), 1.0).ok()?;
        // 원문 LLAMA:369.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(hidden)
    }
}

/// `LlamaModel`.
struct LlamaModel {
    embed_tokens: Embedding,
    layers: Vec<LlamaDecoder>,
    norm: RmsNorm,
    /// Owns the generated cache shared by the layers' Views.
    _rotary_cache: Option<Tensor>,
}

impl LlamaModel {
    fn new(config: &LlamaConfig, tensors: &Tensors) -> Option<Self> {
        // 원문 core/layers/rotary_embedding.py:75-93; CPU: 동일 RoPE cache를 모든 층에 공유.
        let mut parameters = tensors.clone();
        // 원문 ROPE:578; CPU: 공개 checkpoint의 cache를 우선 사용.
        let published = parameters
            .keys()
            .any(|name| name.ends_with(".rotary_emb.cos_sin_cache"));
        let rotary_cache = if published {
            None
        } else {
            let dim = (config.head_dim as f64 * config.partial_rotary_factor)
                as usize;
            // 원문 ROPE:664-687; CPU 초기화: config의 llama3 주파수 계산.
            let rotary = RotaryEmbedding::new(dim, &config.rope)?;
            // 원문 ROPE:299-308; CPU 초기화: 원문 register_buffer의 BF16 행렬 cache.
            let cache = rotary.matrix_cache(config.max_position_embeddings)?;
            // 원문 core/layers/rotary_embedding.py:75-93; CPU: 공유 View 이름 바인딩.
            parameters.insert(
                "model.layers.0.self_attn.rotary_emb.cos_sin_cache".into(),
                cache.view(),
            );
            // 원문 core/layers/rotary_embedding.py:91-93; CPU: 모델 수명 동안 cache 메모리 보유.
            Some(cache)
        };
        let tensors = &parameters;
        // The tied checkpoint publishes the shared embedding once, under the
        // output head's name.
        let weight =
            // 원문 LLAMA:412.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            parameter(tensors, "model.embed_tokens.weight").or_else(|| {
                config
                    .tie_word_embeddings
                    // 원문 LLAMA:412.
                    // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                    .then(|| parameter(tensors, "lm_head.weight"))
                    // 원문 LLAMA:412.
                    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                    .flatten()
            })?;
        let layers = (0..config.num_hidden_layers)
            // 원문 LLAMA:416.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .map(|idx| {
                // 원문 LLAMA:416.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                LlamaDecoder::new(
                    config,
                    tensors,
                    // 원문 LLAMA:416.
                    // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                    &alloc::format!("model.layers.{idx}"),
                )
            })
            .collect::<Option<Vec<_>>>()?;
        // 원문 LLAMA:416.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            embed_tokens: Embedding { weight },
            _rotary_cache: rotary_cache,
            layers,
            // 원문 LLAMA:425.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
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
        // hidden_states = self.get_input_embeddings(input_ids)
        // 원문 LLAMA:473.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let mut hidden_states = self.embed_tokens.forward(input_ids)?;
        // for i, layer in enumerate(self.layers): hidden_states =
        // layer(position_ids, hidden_states, kv_caches[i], ...)
        // 원문 LLAMA:491.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        for (layer, kv_cache) in self.layers.iter().zip(kv_caches.iter_mut()) {
            // 원문 LLAMA:491.
            // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
            hidden_states = layer.forward(
                position_ids,
                hidden_states,
                kv_cache,
                cache_position,
                end,
                attention_mask,
            )?;
        }
        // hidden_states = self.norm(hidden_states)
        // 원문 LLAMA:509.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        self.norm.forward(hidden_states.view())
    }
}

/// `LlamaForCausalLM` over the resident checkpoint.
pub struct LlamaForCausalLM {
    config: LlamaConfig,
    model: LlamaModel,
    lm_head: Linear,
}

impl LlamaForCausalLM {
    /// `compute_logits`: `LogitsProcessor.forward` over the output head,
    /// `lm_head(hidden_states)[..., :org_vocab_size]` (the published head
    /// holds `vocab_size` rows) times `logit_scale`.
    fn compute_logits(&self, hidden_states: View) -> Option<Tensor> {
        // 원문 LOGITS:105-106.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let logits = self.lm_head.forward(hidden_states)?;
        // if self.scale != 1.0: logits *= self.scale
        if self.config.logit_scale == LOGIT_SCALE {
            // 원문 LOGITS:105-106.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            return Some(logits);
        }
        // 원문 LOGITS:89-90.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut scaled = Tensor::empty(code::BF16, logits.sizes());
        // 원문 LOGITS:89-90.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul_scalar(scaled.out(), logits.view(), self.config.logit_scale)
            // 원문 LOGITS:105-106.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
        // 원문 LOGITS:105-106.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(scaled)
    }
}

impl Model for LlamaForCausalLM {
    type Cache = Vec<Cache>;
    type Config = LlamaConfig;

    fn new(config: LlamaConfig, tensors: &Tensors) -> Option<Self> {
        // 원문 LLAMA:524.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let model = LlamaModel::new(&config, tensors)?;
        // if self.config.tie_word_embeddings: self.lm_head =
        // self.lm_head.tie_weights(self.model.embed_tokens)
        let lm_head = if config.tie_word_embeddings {
            // 원문 LLAMA:544.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            Linear::Dense(Dense {
                weight: model.embed_tokens.weight,
                bias: None,
            })
        } else {
            // 원문 LLAMA:531.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            Linear::new(tensors, "lm_head", false)?
        };
        // 원문 LLAMA:531.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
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
        let head_dim = config.head_dim;
        (0..config.num_hidden_layers)
            // 원문 BACKEND:324-348.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .map(|_| {
                // 원문 BACKEND:324-348.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                Cache::new(
                    // 원문 BACKEND:324-348.
                    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                    config.num_key_value_heads.max(1),
                    capacity,
                    head_dim,
                )
            })
            // 원문 BACKEND:324-348.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .collect()
    }

    /// `LlamaForCausalLM.forward` over `input_ids` at the cache positions
    /// `past..past + input_ids.len()` under the full causal mask: the logits
    /// of the last position.
    fn forward(
        &self,
        input_ids: &[usize],
        cache: &mut Vec<Cache>,
        past: usize,
    ) -> Option<Tensor> {
        // 원문 LLAMA:576-611.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let positions = input_ids.len();
        // 원문 LLAMA:576-611.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let end = past.checked_add(positions)?;
        // 원문 LLAMA:576-611.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let capacity = *cache.first()?.keys.sizes().get(2)?;
        if positions == 0
            || end > capacity
            // 원문 LLAMA:576-611.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            || input_ids.iter().any(|&id| id >= self.config.vocab_size)
        {
            return None;
        }
        // 원문 LLAMA:576-611.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let input_ids = layer::input_ids(input_ids)?;
        // position_ids = cache_position.unsqueeze(0)
        // 원문 LLAMA:576-611.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let cache_position = layer::cache_position(past, positions)?;
        // 원문 LLAMA:576-611.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let position_ids = cache_position.view().unsqueeze(0);
        // FullAttentionMask
        let attention_mask =
            // 원문 LLAMA:576-611.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            layer::attention_mask(cache_position.view(), end, None)?;
        // model_output = self.model(input_ids, position_ids, kv_caches,
        // attention_metadata, attention_masks)
        // 원문 LLAMA:601.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let model_output = self.model.forward(
            // 원문 LLAMA:601.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            input_ids.view(),
            position_ids,
            cache,
            // 원문 LLAMA:601.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            cache_position.view(),
            end,
            // 원문 LLAMA:601.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            attention_mask.view(),
        )?;
        // self.compute_logits(model_output[:, -logits_to_keep:, :])
        // 원문 LLAMA:610.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        self.compute_logits(model_output.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}
