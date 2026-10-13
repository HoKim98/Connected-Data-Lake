//! 원문: Furiosa NPU 패치본 SDK 2026.3.0의 site-packages/furiosa/models/.
//! 인용한 Python 21개 파일은 설치된 SDK 2026.4.0b7과 바이트 단위로 일치한다.
//! 아래 좌표는 Python 연산 또는 그 연산의 Rust 저장공간·형상 어댑터를 가리킨다.
//! GPT = language/architecture/gpt_oss.py.
//! ATT = core/attention/ops/scaled_dot_product.py.
//! BACKEND = core/attention/backends/llm.py.
//! ROUTER = core/layers/moe/routing.py.
//! ROPE = core/operators/rotary_embedding.py.
//! MXFP4 = core/quantization/ops/mxfp4.py.
//! LOGITS = core/layers/logits_processor.py.
//! MOE = core/operators/moe.py.
//! ACT = core/operators/activation.py.
//! MOELAYER = core/layers/moe/moe.py.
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

//! GPT 명령 대조: benchmarks/furiosa-gpt-pe8-driver-20261013T180600/gpt-instructions.json.
//! run 3787633: Linear 5개·Packed::project 2개 stage, RNGD 0000:9d:00.0의 PE 0–7.
//! 공식 FXB와 guest 모두 같은 칩의 8 PE를 사용한다. 각 stage는 두 개의 4-PE task를 실행한다.
//! 요청 16개·출력 64토큰을 완료했고 공식 토큰열 16/16이 같다. 로그확률 비트·성능은 별도 미달 판정이다.
//! 다른 연산의 RNGD 설명은 채택 시 lowering 경로다. 이 실행의 본체 경로는 CPU다.
//! MXFP4 원문 EDF의 Main 0x173c0/0x178e8/0x18130은 signed 지수→Lshift23→
//! 정수 비트 조합을 실행한다. 현재 lowering은 이 FXP·Clip 경계를 사용하며,
//! 위 run의 FP FMA 경로와 구분한 실행 결과를 integer-dequant benchmark에 기록한다.

//! Furiosa gpt_oss.py의 decoder/attention/router와 OpenAISwiGLU를 Rust Model로
//! 연결한다. MXFP4 checkpoint와 연속 KV·expert 순회 어댑터를 사용한다. export
//! MoE 후처리는 [T,k,D]를 구성한 뒤 expert 축을 한 번 축약한다. 원문 연산
//! 대응과 하드웨어 명령·SFR·출력의 실행 동등성은 각각 대조한다.

use alloc::vec::Vec;

use cdl_model_ai_inference::{
    layer::{
        self, Cache, Embedding, Linear, RmsNorm, RotaryEmbedding,
        apply_rotary_emb, parameter, repeat_kv,
    },
    model::{Model, Tensors},
};
use wasm_direct_core::math::{
    kernel::{code, fold},
    op::{self, Tensor, View},
};

use crate::{config::GptOssConfig, consts::ALPHA};

/// `GptOssAttention` with `eager_attention_forward`.
struct Attention {
    q_proj: Linear,
    k_proj: Linear,
    v_proj: Linear,
    o_proj: Linear,
    sinks: View,
    heads: usize,
    key_value_heads: usize,
    head_dim: usize,
    num_key_value_groups: usize,
    scaling: f64,
}

impl Attention {
    fn new(
        config: &GptOssConfig,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        // 원문 GPT:145-235.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let bias = config.attention_bias;
        // 원문 GPT:145-235.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 GPT:186.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            q_proj: Linear::new(tensors, &name("q_proj"), bias)?,
            // 원문 GPT:193.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            k_proj: Linear::new(tensors, &name("k_proj"), bias)?,
            // 원문 GPT:200.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            v_proj: Linear::new(tensors, &name("v_proj"), bias)?,
            // 원문 GPT:207.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            o_proj: Linear::new(tensors, &name("o_proj"), bias)?,
            // 원문 GPT:184.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            sinks: parameter(tensors, &name("sinks"))?,
            heads: config.num_attention_heads,
            key_value_heads: config.num_key_value_heads,
            head_dim: config.head_dim,
            num_key_value_groups: config
                .num_attention_heads
                // 원문 core/attention/ops/utils.py:47-48; GQA 반복 횟수.
                // CPU: head 수의 정수 나눗셈.
                .checked_div(config.num_key_value_heads)?,
            // self.scaling = self.head_dim**-0.5
            scaling: 1.0
                // 원문 GPT:180.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                / core::f64::math::sqrt(f64::from(
                    // 원문 GPT:180.
                    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                    u32::try_from(config.head_dim).ok()?,
                )),
        })
    }

    fn forward(
        &self,
        hidden_states: View,
        position_embeddings: (View, View),
        attention_mask: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
    ) -> Option<Tensor> {
        let positions = hidden_states.extents[1];
        // 원문 BACKEND:308; query의 head·width 구성.
        // CPU: 모델 설정에서 형상 필드 읽기.
        let (heads, width) = (self.heads, self.head_dim);
        // query_states =
        // self.q_proj(hidden_states).view(hidden_shape).transpose(1, 2)
        // 원문 GPT:256.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let query = self.q_proj.forward(hidden_states)?;
        // 원문 GPT:257.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let key = self.k_proj.forward(hidden_states)?;
        // 원문 GPT:258.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        let value = self.v_proj.forward(hidden_states)?;
        let query_states = query
            // 원문 BACKEND:308.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view()
            // 원문 BACKEND:308.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, heads, width])
            // 원문 BACKEND:308.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        let key_states = key
            // 원문 BACKEND:366.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view()
            // 원문 BACKEND:366.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, self.key_value_heads, width])
            // 원문 BACKEND:366.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        let value_states = value
            // 원문 BACKEND:367.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view()
            // 원문 BACKEND:367.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, self.key_value_heads, width])
            // 원문 BACKEND:367.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        // cos, sin = position_embeddings
        // 원문 GPT:260.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (cos, sin) = position_embeddings;
        // query_states, key_states = apply_rotary_pos_emb(query_states,
        // key_states, cos, sin)
        // 원문 GPT:260.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let query_embedded = apply_rotary_emb(query_states, cos, sin)?;
        // 원문 GPT:260.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let key_embedded = apply_rotary_emb(key_states, cos, sin)?;
        // key_states, value_states = past_key_values.update(key_states,
        // value_states, self.layer_idx)
        // 원문 BACKEND:209-218,335-354; 연속 KV 어댑터.
        // CPU: KV 주소·형상 구성. RNGD stage: DMA_W→WAIT.
        let (keys, values) = cache.update(
            // 원문 BACKEND:209-218,335-354; 연속 KV 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            key_embedded.view(),
            value_states,
            cache_position,
            end,
        )?;
        // key_states = repeat_kv(key, module.num_key_value_groups)
        // 원문 core/attention/ops/utils.py:47-48; GQA head 반복.
        // CPU: KV 주소·형상 구성. RNGD stage: DMA_W→WAIT.
        let key_states = repeat_kv(keys, self.num_key_value_groups)?;
        // 원문 core/attention/ops/utils.py:47-48; GQA head 반복.
        // CPU: KV 주소·형상 구성. RNGD stage: DMA_W→WAIT.
        let value_states = repeat_kv(values, self.num_key_value_groups)?;
        // attn_weights = torch.matmul(query, key_states.transpose(2, 3)) *
        // scaling
        // 원문 ATT:93; QKᵀ의 [B,H,T,S] 저장공간.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut scores = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        // 원문 ATT:93.
        // RNGD: DMA_W/LOADSFR→EXEC(0x141 TRF, 0x27/0x2f DPE)→WAIT.
        op::matmul(
            // 원문 ATT:93.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            scores.out(),
            // 원문 ATT:93.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            query_embedded.view(),
            // 원문 ATT:93.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            key_states.view().transpose(2, 3),
        )
        // 원문 ATT:93.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 ATT:93.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut scaled = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        // 원문 ATT:93.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul_scalar(scaled.out(), scores.view(), self.scaling).ok()?;
        // attn_weights = attn_weights + attention_mask
        // 원문 ATT:95-101.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut masked = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        // 원문 ATT:95-101.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add(masked.out(), scaled.view(), attention_mask, 1.0).ok()?;
        // sinks = module.sinks.reshape(1, -1, 1, 1).expand(query.shape[0], -1,
        // query.shape[-2], -1)
        let sinks = self
            .sinks
            // 원문 ATT:110.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, heads, 1, 1])
            // 원문 ATT:110.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .expand(&[1, heads, positions, 1]);
        // combined_logits = torch.cat([attn_weights, sinks], dim=-1)
        let mut combined =
            // 원문 ATT:112.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::BF16, &[1, heads, positions, end + 1]);
        // 원문 ATT:112.
        // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
        op::cat(combined.out(), &[masked.view(), sinks], 3).ok()?;
        // Furiosa scaled_dot_product.py:113: softmax owns the max subtraction
        // and its working precision; the input keeps the combined BF16 logits.
        let mut probs =
            // 원문 ATT:113.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::BF16, &[1, heads, positions, end + 1]);
        // 원문 ATT:113.
        // RNGD: EXEC(0x20b/0x2b), VRU Max→FMA/Exp→VRU Add→Div (lower/rngd/reduce.rs).
        op::softmax(probs.out(), combined.view(), 3, false).ok()?;
        // 원문 ATT:114.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let weights = probs.view().slice(3, 0, end, 1);
        // attn_output = torch.matmul(attn_weights, value_states)
        let mut attended =
            // 원문 ATT:118.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::BF16, &[1, heads, positions, width]);
        // 원문 ATT:118.
        // RNGD: DMA_W/LOADSFR→EXEC(0x141 TRF, 0x27/0x2f DPE)→WAIT.
        op::matmul(attended.out(), weights, value_states.view()).ok()?;
        // attn_output = attn_output.transpose(1, 2).contiguous();
        // .reshape(*input_shape, -1)
        let mut transposed =
            // 원문 BACKEND:392-396.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::BF16, &[1, positions, heads, width]);
        // 원문 BACKEND:392-396.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(transposed.out(), attended.view().transpose(1, 2)).ok()?;
        // 원문 GPT:262.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        self.o_proj.forward(transposed.view().view(&[
            1,
            positions,
            heads * width,
        ]))
    }
}

/// One expert weight of the published checkpoint: E2M1 codes with their E8M0
/// block exponents, `[experts, out, in]` and `[experts, out, in / 32]`.
struct Packed {
    blocks: View,
    scales: View,
}

impl Packed {
    fn new(tensors: &Tensors, name: &str) -> Option<Self> {
        // 원문 core/layers/moe/load_utils.py:163-238.
        // CPU: 공식 interleaved E2M1 checkpoint 바인딩; 텐서 명령은 project에서 발행.
        let blocks = parameter(tensors, &alloc::format!("{name}_blocks"))?;
        // 원문 core/layers/moe/load_utils.py:163-238.
        // CPU: 32개 weight당 E8M0 exponent View 바인딩.
        let scales = parameter(tensors, &alloc::format!("{name}_scales"))?;
        let [experts, rows, groups] =
            [blocks.extents[0], blocks.extents[1], blocks.extents[2]];
        let width = groups * blocks.extents[3] * 2;
        // 원문 core/layers/moe/load_utils.py:163-238.
        // CPU: 입력 byte 배열을 E2M1·E8M0 View로 소유권 없이 해석하는 Rust 어댑터.
        Some(Self {
            // 원문 core/layers/moe/load_utils.py:163-238.
            // CPU: [expert,out,in] E2M1 주소·stride; project의 LUT/dequant 입력.
            blocks: View::dense(
                blocks.address,
                code::E2M1,
                &[experts, rows, width],
            ),
            // 원문 core/layers/moe/load_utils.py:163-238.
            // CPU: [expert,out,in/32] E8M0 주소·stride; project의 FXP 지수/Lshift 입력.
            scales: View::dense(
                scales.address,
                code::E8M0,
                &[experts, rows, groups],
            ),
        })
    }

    /// The reference parameter of one expert, `[in, out]`: the dequantised
    /// matrix `GptOssExperts` holds, transposed from the published layout.
    fn expert(&self, index: usize) -> (View, View) {
        (
            // 원문 MXFP4:316-318,324-326; 한 expert의 packed weight·scale 선택 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            self.blocks.select(0, index).transpose(0, 1),
            // 원문 MXFP4:316-318,324-326; 한 expert의 packed weight·scale 선택 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            self.scales.select(0, index).transpose(0, 1),
        )
    }

    /// One selected expert's projection, retaining the product and bias BF16 boundaries.
    #[inline(never)]
    fn project(
        input: View,
        weight: View,
        scale: View,
        bias: View,
    ) -> Option<Tensor> {
        // 원문 MXFP4:399-402; MOE:242,245,250. 선택된 expert의 [T,D] 출력 형상.
        // CPU: 주소·extent. 호출 경계에서 RNGD stage를 독립적으로 관측한다.
        let shape = [input.extents[0], weight.extents[1]];
        // 원문 MXFP4:399-402; MOE:242,245,250. bias 앞 BF16 행렬곱 저장공간.
        // CPU 할당; 채택 stage의 RNGD scratch·출력 배치.
        let mut product = Tensor::empty(code::BF16, &shape);
        // 원문 MXFP4:395-402,717,753-760; EDF Main 0x173c0/0x178e8/0x18130의 지수·복호화.
        // RNGD: LUT(11)·FXP/Clip→Lshift23·VRF(13)→And/FXP/Clip→BF16→DPE EXEC(0x27).
        op::mm_scaled(product.out(), input, weight, scale).ok()?;
        // 원문 MOE:243-247,251-252; projection 뒤 bias 합산의 BF16 저장공간.
        // CPU 할당; 채택 stage의 RNGD scratch·출력 배치.
        let mut output = Tensor::empty(code::BF16, &shape);
        // 원문 MOE:244,247,252; BF16 product에 expert bias를 더한다.
        // RNGD: LOADSFR→EXEC(vector=0x2b) FMA(Add)/stream Clip(AddF)→WAIT.
        op::add(output.out(), product.view(), bias, 1.0).ok()?;
        // 원문 MXFP4:402; MOE:244,247,252의 결과를 소유한 Rust 반환값.
        // CPU: 소유권 반환; 해당 출력은 다음 활성화 또는 expert 합산의 입력.
        Some(output)
    }
}

/// `GptOssTopKRouter` and `GptOssExperts` (`GptOssMLP`).
struct Mlp {
    router: Linear,
    top_k: usize,
    experts: usize,
    gate_up_proj: Packed,
    gate_up_proj_bias: View,
    down_proj: Packed,
    down_proj_bias: View,
    limit: f64,
}

impl Mlp {
    fn new(
        config: &GptOssConfig,
        tensors: &Tensors,
        prefix: &str,
    ) -> Option<Self> {
        // 원문 GPT:84-110.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        // 원문 GPT:84-110.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 GPT:84.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            router: Linear::new(tensors, &name("router"), true)?,
            top_k: config.num_experts_per_tok,
            experts: config.num_local_experts,
            // 원문 GPT:97-110.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            gate_up_proj: Packed::new(tensors, &name("experts.gate_up_proj"))?,
            // 원문 GPT:97-110.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            gate_up_proj_bias: parameter(
                tensors,
                // 원문 GPT:97-110.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("experts.gate_up_proj_bias"),
            )?,
            // 원문 GPT:97-110.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            down_proj: Packed::new(tensors, &name("experts.down_proj"))?,
            // 원문 GPT:97-110.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            down_proj_bias: parameter(
                tensors,
                // 원문 GPT:97-110.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("experts.down_proj_bias"),
            )?,
            limit: config.swiglu_limit,
        })
    }

    fn forward(&self, hidden_states: View) -> Option<Tensor> {
        let [batch, sequence, hidden] = [
            hidden_states.extents[0],
            hidden_states.extents[1],
            hidden_states.extents[2],
        ];
        let tokens = batch * sequence;
        // hidden_states = hidden_states.reshape(-1, hidden_dim)
        // 원문 MOELAYER:322-329.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let hidden_states = hidden_states.view(&[tokens, hidden]);
        // router_logits = F.linear(hidden_states, self.weight, self.bias)
        // 원문 GPT:121.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let router_logits = self.router.forward(hidden_states)?;
        // router_top_value, router_indices = torch.topk(router_logits,
        // self.top_k, dim=-1)
        // 원문 ROUTER:143.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut top_value = Tensor::empty(code::BF16, &[tokens, self.top_k]);
        let mut router_indices =
            // 원문 ROUTER:143.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::I64, &[tokens, self.top_k]);
        // 원문 ROUTER:143은 sorted=False; 이 topk는 내림차순·동률 낮은 index 순서다.
        // RNGD: VRU(Max)→Branch→IntMin 반복→WAIT; expert 집합·합산 순서의 동등성은 실행 비교 대상.
        op::topk(
            // 원문 ROUTER:143.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            top_value.out(),
            // 원문 ROUTER:143.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            router_indices.out(),
            // 원문 ROUTER:143.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            router_logits.view(),
            self.top_k,
            1,
            true,
        )
        // 원문 ROUTER:143.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // Furiosa routing.py:143-162: FP32 local softmax, renormalization,
        // then the router-logit dtype. GptOssDecoderLayer sets
        // renormalize=True. 원문 ROUTER:144.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut logits_float = Tensor::empty(code::F32, &[tokens, self.top_k]);
        // 원문 ROUTER:144.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(logits_float.out(), top_value.view()).ok()?;
        // 원문 ROUTER:144.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut scores_float = Tensor::empty(code::F32, &[tokens, self.top_k]);
        // 원문 ROUTER:144.
        // RNGD: EXEC(0x20b/0x2b), VRU Max→FMA/Exp→VRU Add→Div (lower/rngd/reduce.rs).
        op::softmax(scores_float.out(), logits_float.view(), 1, false).ok()?;
        // 원문 ROUTER:159-160; ROUTER:25.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut totals = Tensor::empty(code::F32, &[tokens, 1]);
        // 원문 ROUTER:159-160; ROUTER:25; FP32 누산 descriptor 유지.
        // RNGD: LOADSFR→EXEC(0x20b/0x2b), VRU(Add)→WAIT
        op::fold(totals.out(), scores_float.view(), &[1], true, fold::SUM)
            .ok()?;
        // 원문 ROUTER:159-160; ROUTER:25.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut normalized = Tensor::empty(code::F32, &[tokens, self.top_k]);
        // 원문 ROUTER:159-160; ROUTER:25.
        // RNGD: LOADSFR→EXEC(0x2b), Div→WAIT
        op::div(normalized.out(), scores_float.view(), totals.view()).ok()?;
        let mut routing_weights =
            // 원문 ROUTER:162.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::BF16, &[tokens, self.top_k]);
        // 원문 ROUTER:162.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(routing_weights.out(), normalized.view()).ok()?;
        // 원문 MOELAYER:346-356; expert 출력의 [T,k,D] 저장공간.
        // CPU 할당; 채택 stage의 RNGD scratch. 합산은 모든 expert 계산 뒤 수행.
        let mut expert_states =
            Tensor::empty(code::BF16, &[tokens, self.top_k, hidden]);
        // 원문 MOELAYER:346; 마스킹 expert의 출력 0을 유지하는 Rust 어댑터.
        // RNGD: DMA_W(22) 상수 0 전송→WAIT(17).
        op::full(expert_states.out(), 0.0).ok()?;
        // expert_mask = torch.nn.functional.one_hot(router_indices,
        // num_classes=self.num_experts)
        let mut one_hot =
            // 원문 MOE:646-648; expert별 활성 토큰 선택 어댑터.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::I64, &[tokens, self.top_k, self.experts]);
        // 원문 MOE:646-648; expert별 활성 토큰 선택 어댑터.
        // RNGD 후보: replay.rs와 lower/rngd의 형상·자료형 규칙으로 DMA_W/EXEC 구성; 채택 결과는 observed.json.
        op::one_hot(one_hot.out(), router_indices.view()).ok()?;
        // expert_mask = expert_mask.permute(2, 1, 0)
        // 원문 MOE:646-648; expert별 활성 토큰 선택 어댑터.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let expert_mask = one_hot.view().permute(&[2, 1, 0]);
        // expert_hit = torch.greater(expert_mask.sum(dim=(-1, -2)),
        // 0).nonzero()
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut hits = Tensor::empty(code::I64, &[self.experts]);
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // RNGD: LOADSFR→EXEC(0x20b/0x2b), VRU(Add)→WAIT
        op::sum(hits.out(), expert_mask, &[1, 2], false).ok()?;
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut greater = Tensor::empty(code::BOOL8, &[self.experts]);
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // RNGD: LOADSFR→EXEC(0x2b), Branch(compare)→WAIT
        op::gt_scalar(greater.out(), hits.view(), 0.0).ok()?;
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut expert_hit = Tensor::empty(code::I64, &[self.experts, 1]);
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut hit_count = Tensor::empty(code::I64, &[]);
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // RNGD 후보: replay.rs와 lower/rngd의 형상·자료형 규칙으로 DMA_W/EXEC 구성; 채택 결과는 observed.json.
        op::nonzero(expert_hit.out(), hit_count.out(), greater.view()).ok()?;
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let hit = usize::try_from(*hit_count.integers().first()?).ok()?;
        // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        for &expert_idx in expert_hit.integers().get(..hit)? {
            // expert_idx = expert_idx[0]; skip masking index
            // 원문 MOE:591-629; sparse expert 선택을 위한 Rust 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            let expert = usize::try_from(expert_idx).ok()?;
            if expert == self.experts {
                continue;
            }
            // top_k_pos, token_idx = torch.where(expert_mask[expert_idx])
            // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            let mut found = Tensor::empty(code::I64, &[self.top_k * tokens, 2]);
            // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            let mut found_count = Tensor::empty(code::I64, &[]);
            // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
            // RNGD 후보: replay.rs와 lower/rngd의 형상·자료형 규칙으로 DMA_W/EXEC 구성; 채택 결과는 observed.json.
            op::nonzero(
                // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                found.out(),
                // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                found_count.out(),
                // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                expert_mask.select(0, expert),
            )
            // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
            let count =
                // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                usize::try_from(*found_count.integers().first()?).ok()?;
            // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            let pairs = found.view().slice(0, 0, count, 1);
            // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            let top_k_pos = pairs.select(1, 0);
            // 원문 MOE:591-629; expert별 토큰 인덱스 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            let token_idx = pairs.select(1, 1);
            // current_state = hidden_states[token_idx]
            // 원문 MOE:591-629; 선택된 토큰 gather 어댑터.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            let mut current_state = Tensor::empty(code::BF16, &[count, hidden]);
            // 원문 MOE:591-629; 선택된 토큰 gather 어댑터.
            // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
            op::index_select(current_state.out(), hidden_states, 0, token_idx)
                // 원문 MOE:591-629; 선택된 토큰 gather 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                .ok()?;
            // gate_up = current_state @ self.gate_up_proj[expert_idx] +
            // self.gate_up_proj_bias[expert_idx]
            // 원문 MOE:242-247; packed gate/up을 결합한 Rust 계산.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            let (weight, scale) = self.gate_up_proj.expert(expert);
            // 원문 MXFP4:395-402; MOE:242-247. 선택된 gate/up projection.
            // CPU 호출→Packed::project의 RNGD dequant/TRF/DPE/vector 명령.
            let gate_up = Packed::project(
                // 원문 MOE:242,245; CPU View 전달. project에서 RNGD 입력으로 배치.
                current_state.view(),
                weight,
                scale,
                // 원문 MOE:243,246; CPU expert bias View 선택.
                self.gate_up_proj_bias.select(0, expert),
            )?;
            // gated_output = self._apply_gate(gate_up)
            // 원문 MOE:248; ACT:248-251.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            let gated_output = self.apply_gate(gate_up.view())?;
            // out = gated_output @ self.down_proj[expert_idx] +
            // self.down_proj_bias[expert_idx]
            // 원문 MOE:250-252.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            let (weight, scale) = self.down_proj.expert(expert);
            // 원문 MXFP4:395-402; MOE:250-252. 선택된 down projection.
            // CPU 호출→Packed::project의 RNGD dequant/TRF/DPE/vector 명령.
            let out = Packed::project(
                // 원문 MOE:250; CPU 활성화 View 전달. project에서 RNGD 입력으로 배치.
                gated_output.view(),
                weight,
                scale,
                // 원문 MOE:251; CPU expert bias View 선택.
                self.down_proj_bias.select(0, expert),
            )?;
            // 원문 MXFP4:399-402; expert 출력을 원래 [T,k,D] 위치에 배치.
            // CPU 할당·View; 다음 두 정수 연산은 token*k+slot 주소 인덱스 계산.
            let mut token_offsets = Tensor::empty(code::I64, &[count]);
            // 원문 MOELAYER:346; 선택 위치를 선형 행으로 표현하는 Rust 어댑터.
            // CPU: I64 scalar 곱은 관측된 RNGD MapBinary admission 밖이다. project는 별도 채택.
            op::mul_scalar(token_offsets.out(), token_idx, self.top_k as f64)
                .ok()?;
            // 원문 MOELAYER:346; [T,k,D] 출력 주소 계산용 저장공간.
            // CPU 할당; Tensor/View 호출 자체는 NPU 명령을 발행하지 않는다.
            let mut slots = Tensor::empty(code::I64, &[count]);
            // 원문 MOELAYER:346; token*k+slot은 export 출력의 같은 위치를 가리킨다.
            // CPU 정수 연산 또는 채택 stage의 정수 vector 경로.
            op::add(slots.out(), token_offsets.view(), top_k_pos, 1.0).ok()?;
            // 원문 MXFP4:402; expert 결과를 [T,k,D]에 저장하는 Rust 순회 어댑터.
            // RNGD: DMA_W(22) 간접 행 복사→WAIT(17); expert별 BF16 누산을 제거.
            op::index_copy(
                expert_states.out().view(&[tokens * self.top_k, hidden]),
                0,
                slots.view(),
                out.view(),
            )
            .ok()?;
        }
        // 원문 MOELAYER:355-356 einsum("TkD,TkD->TD"); 출력 [T,1,D].
        // CPU 할당; BF16 인자 곱은 FP32 누산 후 BF16로 한 번 저장.
        let mut next_states = Tensor::empty(code::BF16, &[tokens, 1, hidden]);
        // 원문 MOELAYER:355-356; [T,1,k]@[T,k,D]는 같은 expert 축을 축약한다.
        // RNGD Gemm 채택 시 DMA_W/LOADSFR→EXEC(TRF/DPE)→WAIT; K 분할은 plan에 기록.
        op::matmul(
            next_states.out(),
            routing_weights.view().unsqueeze(1),
            expert_states.view(),
        )
        .ok()?;
        // hidden_states.reshape(batch_size, sequence_length, hidden_dim)
        // 원문 MOELAYER:368.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        Some(next_states.reshaped(&[batch, sequence, hidden]))
    }

    /// `GptOssExperts._apply_gate`.
    fn apply_gate(&self, gate_up: View) -> Option<Tensor> {
        let [count, width] = [gate_up.extents[0], gate_up.extents[1]];
        let half = [count, width / 2];
        // gate, up = gate_up[..., ::2], gate_up[..., 1::2]
        // 원문 MOE:242-248; packed gate/up의 interleaved 분리.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let gate = gate_up.slice(1, 0, width, 2);
        // 원문 MOE:242-248; packed gate/up의 interleaved 분리.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let up = gate_up.slice(1, 1, width, 2);
        // 원문 MOE:242-248; packed gate/up의 interleaved 분리.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let tensor = || Tensor::empty(code::BF16, &half);
        // gate = gate.clamp(min=None, max=self.limit); up =
        // up.clamp(min=-self.limit, max=self.limit)
        // 원문 ACT:248.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut clamped_gate = tensor();
        // 원문 ACT:248.
        // RNGD: LOADSFR→EXEC(0x2b), ClipMin/ClipMax→WAIT
        op::clamp(clamped_gate.out(), gate, None, Some(self.limit)).ok()?;
        // 원문 ACT:249.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut clamped_up = tensor();
        // 원문 ACT:249.
        // RNGD: LOADSFR→EXEC(0x2b), ClipMin/ClipMax→WAIT
        op::clamp(clamped_up.out(), up, Some(-self.limit), Some(self.limit))
            // 원문 ACT:249.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
        // glu = gate * torch.sigmoid(gate * self.alpha)
        // 원문 ACT:250.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut scaled = tensor();
        // 원문 ACT:250.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul_scalar(scaled.out(), clamped_gate.view(), ALPHA).ok()?;
        // 원문 ACT:250.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut sigmoid = tensor();
        // 원문 ACT:250.
        // RNGD: LOADSFR→EXEC(0x2b), FPU_SIGMOID→WAIT
        op::sigmoid(sigmoid.out(), scaled.view()).ok()?;
        // 원문 ACT:250.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut glu = tensor();
        // 원문 ACT:250.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(glu.out(), clamped_gate.view(), sigmoid.view()).ok()?;
        // gated_output = (up + 1) * glu
        // 원문 ACT:251.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut shifted = tensor();
        // 원문 ACT:251.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add_scalar(shifted.out(), clamped_up.view(), 1.0, 1.0).ok()?;
        // 원문 ACT:251.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut gated = tensor();
        // 원문 ACT:251.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(gated.out(), shifted.view(), glu.view()).ok()?;
        // 원문 ACT:251.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(gated)
    }
}

/// `GptOssDecoderLayer`.
struct DecoderLayer {
    self_attn: Attention,
    mlp: Mlp,
    input_layernorm: RmsNorm,
    post_attention_layernorm: RmsNorm,
    sliding: bool,
}

impl DecoderLayer {
    fn new(
        config: &GptOssConfig,
        tensors: &Tensors,
        layer_idx: usize,
    ) -> Option<Self> {
        // 원문 GPT:287-347.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let prefix = alloc::format!("model.layers.{layer_idx}");
        // 원문 GPT:287-347.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let eps = config.rms_norm_eps;
        // 원문 GPT:287-347.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 GPT:303.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            self_attn: Attention::new(config, tensors, &name("self_attn"))?,
            // 원문 GPT:319.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            mlp: Mlp::new(config, tensors, &name("mlp"))?,
            // 원문 GPT:338.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            input_layernorm: RmsNorm::new(
                tensors,
                // 원문 GPT:338.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("input_layernorm.weight"),
                eps,
            )?,
            // 원문 GPT:343.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            post_attention_layernorm: RmsNorm::new(
                tensors,
                // 원문 GPT:343.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("post_attention_layernorm.weight"),
                eps,
            )?,
            // 원문 GPT:291-300.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            sliding: config.sliding.get(layer_idx).copied().unwrap_or(false),
        })
    }

    fn forward(
        &self,
        hidden_states: Tensor,
        position_embeddings: (View, View),
        attention_mask: View,
        cache: &mut Cache,
        cache_position: View,
        end: usize,
    ) -> Option<Tensor> {
        let residual = hidden_states;
        // 원문 GPT:371.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        let normalized = self.input_layernorm.forward_wide(residual.view())?;
        // 원문 GPT:373.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let attended = self.self_attn.forward(
            // 원문 GPT:373.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            normalized.view(),
            position_embeddings,
            attention_mask,
            cache,
            cache_position,
            end,
        )?;
        // 원문 GPT:380.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // 원문 GPT:380.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        let residual = hidden;
        let normalized = self
            .post_attention_layernorm
            // 원문 GPT:383.
            // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
            .forward_wide(residual.view())?;
        // 원문 GPT:384.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        let mixed = self.mlp.forward(normalized.view())?;
        // 원문 GPT:385.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // 원문 GPT:385.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add(hidden.out(), residual.view(), mixed.view(), 1.0).ok()?;
        // 원문 GPT:385.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(hidden)
    }
}

/// `GptOssForCausalLM` over the resident checkpoint.
pub struct GptOssForCausalLM {
    config: GptOssConfig,
    embed_tokens: Embedding,
    layers: Vec<DecoderLayer>,
    norm: RmsNorm,
    lm_head: Linear,
    rotary_emb: RotaryEmbedding,
}

impl Model for GptOssForCausalLM {
    type Cache = Vec<Cache>;
    type Config = GptOssConfig;

    fn new(config: GptOssConfig, tensors: &Tensors) -> Option<Self> {
        let layers = (0..config.num_hidden_layers)
            // 원문 GPT:447.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            .map(|layer_idx| DecoderLayer::new(&config, tensors, layer_idx))
            .collect::<Option<Vec<_>>>()?;
        // 원문 GPT:447.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 GPT:434.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            embed_tokens: Embedding::new(tensors, "model.embed_tokens")?,
            layers,
            // 원문 GPT:456.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            norm: RmsNorm::new(
                tensors,
                "model.norm.weight",
                config.rms_norm_eps,
            )?,
            // 원문 GPT:570.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            lm_head: Linear::new(tensors, "lm_head", false)?,
            // 원문 GPT:215; ROPE:858-861.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            rotary_emb: RotaryEmbedding::new(config.head_dim, &config.rope)?,
            config,
        })
    }

    fn cache(&self, capacity: usize) -> Option<Vec<Cache>> {
        let config = &self.config;
        if capacity == 0 || capacity > config.max_position_embeddings {
            return None;
        }
        (0..config.num_hidden_layers)
            // 원문 BACKEND:327-358; Rust 연속 KV 저장소.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .map(|_| {
                // 원문 BACKEND:327-358; Rust 연속 KV 저장소.
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                Cache::new(
                    config.num_key_value_heads,
                    capacity,
                    config.head_dim,
                )
            })
            // 원문 BACKEND:327-358; Rust 연속 KV 저장소.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .collect()
    }

    /// `GptOssForCausalLM.forward` over `input_ids` at the cache positions
    /// `past..past + input_ids.len()`: the logits of the last position.
    fn forward(
        &self,
        input_ids: &[usize],
        cache: &mut Vec<Cache>,
        past: usize,
    ) -> Option<Tensor> {
        // 원문 GPT:626-654.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let positions = input_ids.len();
        // 원문 GPT:626-654.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let end = past.checked_add(positions)?;
        // 원문 GPT:626-654.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let capacity = *cache.first()?.keys.sizes().get(2)?;
        if positions == 0
            || end > capacity
            // 원문 GPT:626-654.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            || input_ids.iter().any(|&id| id >= self.config.vocab_size)
        {
            return None;
        }
        // inputs_embeds = self.embed_tokens(input_ids)
        // 원문 GPT:508.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let input_ids = layer::input_ids(input_ids)?;
        // 원문 GPT:508.
        // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
        let mut hidden_states = self.embed_tokens.forward(input_ids.view())?;
        // cache_position = torch.arange(past_seen_tokens, past_seen_tokens +
        // inputs_embeds.shape[1]); position_ids = cache_position.unsqueeze(0)
        // 원문 GPT:626-654; Rust 위치 배열 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let cache_position = layer::cache_position(past, positions)?;
        // causal_mask_mapping: full and sliding-window masks
        let full_attention =
            // 원문 GPT:533.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            layer::attention_mask(cache_position.view(), end, None)?;
        // 원문 GPT:533.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let sliding_attention = layer::attention_mask(
            // 원문 GPT:533.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            cache_position.view(),
            end,
            // 원문 GPT:533.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            Some(self.config.sliding_window),
        )?;
        // position_embeddings = self.rotary_emb(hidden_states, position_ids)
        // 원문 GPT:260; ROPE:299-308; 요청별 YaRN 행렬 생성 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (cos, sin) = self
            .rotary_emb
            // 원문 GPT:260; ROPE:299-308; 요청별 YaRN 행렬 생성 어댑터.
            // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
            .forward(cache_position.view().unsqueeze(0))?;
        // 원문 GPT:539.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        for (decoder_layer, cache) in self.layers.iter().zip(cache.iter_mut()) {
            let attention_mask = if decoder_layer.sliding {
                // 원문 GPT:539.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                sliding_attention.view()
            } else {
                // 원문 GPT:539.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                full_attention.view()
            };
            // 원문 GPT:539.
            // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
            hidden_states = decoder_layer.forward(
                hidden_states,
                // 원문 GPT:539.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                (cos.view(), sin.view()),
                attention_mask,
                cache,
                // 원문 GPT:539.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                cache_position.view(),
                end,
            )?;
        }
        // 원문 GPT:547.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        let hidden_states = self.norm.forward_wide(hidden_states.view())?;
        // logits = self.lm_head(hidden_states[:, -logits_to_keep:, :])
        // 원문 LOGITS:105-106.
        // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
        self.lm_head.forward(hidden_states.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}
