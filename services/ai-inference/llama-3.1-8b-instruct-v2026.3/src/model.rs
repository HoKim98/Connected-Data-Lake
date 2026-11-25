//! 원문: Furiosa NPU 패치본 SDK 2026.3.0의 site-packages/furiosa/models/.
//! 인용한 Python 21개 파일은 설치된 SDK 2026.4.0b7과 바이트 단위로 일치한다.
//! 아래 좌표는 Python 연산 또는 그 연산의 Rust 저장공간·형상 어댑터를 가리킨다.
//! LLAMA = language/architecture/llama.py.
//! ROPE = core/operators/rotary_embedding.py.
//! LROPE = core/layers/rotary_embedding.py.
//! LOGITS = core/layers/logits_processor.py.
//! ATT = core/attention/ops/scaled_dot_product.py.
//! BACKEND = core/attention/backends/llm.py.
//! UTILS = core/attention/ops/utils.py.
//! HF = transformers 5.1.0 models/llama/modeling_llama.py.
//! 호출 위 첫 주석 줄은 원문 좌표 · HF 좌표와 그 Rust 호출이 옮긴 원문
//! 문장이다. 둘째 줄은 실행 장치와 가속기 명령, 공식 EDF의 같은 연산이다.

//! 장치: RNGD는 runner plan.json.cards가 할당한 카드의 PE와 연산 unit이다.
//! RNGD 줄은 그 호출의 row를 담은 stage step의 프로그램(gateway log의
//! `stage-*: schedule cluster N step M <프로그램> <row>`, contrib/polytime-
//! machine-npu/src/compiler/lower/rngd)과 그 TUC 명령이다. CPU 줄은
//! wasm-direct 호스트가 실행하는 본체·분기·메타데이터다. Tensor/View/Option은
//! 메타데이터·저장공간 어댑터이고, 장치 명령은 그 View를 받는 op가 정한다.
//! TUC opcode(isa.rs): LOADSFR 4, EXEC 16, WAIT 17, DMA_W 22. EXEC 단어는
//! 16<<25 | context<<24 | Main<<16 | unit mask다(EXEC_FIELDS.md). 프로그램의
//! 명령열: stage는 두 fused cluster의 8 PE에 걸치고, decode에서 cluster마다
//! projection의 N과 KV head를, cluster 0이 Normalize·q rope 행을, cluster 1이 V
//! 기록과 셋째 층부터의 k rope·K 기록을 맡고(첫 두 층의 k rope·K 기록은 cluster
//! 0, gather·층 Normalize·q와 k의 FP32 변환·첫 곱은 두 cluster가 같이) 나머지
//! vector 행은 N을 나누며, 의존하는 행 사이를 Barrier step이 잇는다. dpe gemm =
//! X·W panel DMA_W → Main·TRF image LOADSFR → EXEC TRF 0x21000141 → EXEC DPE
//! 0x20000027(route 9 stationary, K ≤ 1024) 또는 0x2000002f(route 11 K group
//! 누산, VRU 0x0143) → WAIT이고, decode 잔차는 route 11 pass가 group 누산 뒤에
//! 더하고(VRU 0x3145, register file module 0x10 연산 0x26의 Clip Add
//! 0xf0000000010003, FP32→BF16 commit), prefill 잔차는 FP32 pass 뒤 교대 run
//! Main(EXEC 0x2000002b, register file module 0x10의 Clip Add
//! 0x88000000020023)이 더한다. dpe attend = Vᵀ transpose(EXEC 0x20000033) →
//! 모든 head의 DPE Q·Kᵀ 1회(VRD Mul scale, EXEC 0x2000002f) → softmax pass(mask
//! 가산, 0x2000020b max·exp 합, 0x2000002b ÷) → DPE P·V. vector-maps·vector
//! chain = 행마다 Main image 하나와 EXEC 0x2000002b. vector-softmax = EXEC
//! 0x2000020b 행 max·합과 0x2000002b exp·÷. vector-normalize = 통계 Main(EXEC
//! 0x2000002b, VRU 0x1543, 8 byte SRAM cell) → 역수 Main(EXEC 0x2000020b, FP
//! route 0x200060, FPU √·Div 1/x) → 곱 Main(0x2000002b, Mul0 역수, Mul1 gain).
//! dma = 256 B tensor DMA_W descriptor(Gather·Scatter·Convert·Fill)와 WAIT다.
//! EXEC 단어는 Main0(0x2000xxxx)로 적고, stage는 EXEC마다 Main0과
//! Main1(0x2001xxxx)을 번갈아 쓴다.

//! 공식 명령: furiosa-ai/Llama-3.1-8B-Instruct-v2026.3 binary_bundle.zip
//! (artifact 3.0, compiler b4e5762f15, PAGED_ATTENTION, npu:0:0-7)의 EDF PE
//! 기계어다. runner inspect가 EDF를 읽는다. stage는 tokenwise(T = 1·2·4·…·
//! 1024 bucket: embedding·norm·QKV·rope 또는 o_proj·잔차·norm·MLP·다음 층
//! QKV)와 attention(batch·q_len·kv_len bucket)이 층마다 교대한다. decode
//! MID 8cd6f75314feee424de74296b2d5682b.edf(T = 1, 286384 B)는 cluster마다
//! 579·580 명령과 EXEC 67을 Main0·Main1 엄격 교대로 낸다(괄호는 cluster 0의
//! 명령 번호): o_proj DPE 0x3f(32) → 잔차 run(83) → RMS 통계 VRU 0x1543
//! group 5(91)·역수(101)·곱 FP route 0x406000(107)·γ FMA(115) → gate DPE
//! 0x3f×4(129·136·153·168, 사이마다 누산 run) → SiLU(184) → up DPE 0x3f×4
//! (198·205·222·237) → SiLU × up(263) → down DPE 0x3f×4(287·299·318·335) →
//! run(359·388) → RMS(394·403·410·417) → K·V DPE 0x3f(434·448) → rope DPE
//! 0x27 route 9(494·545) → Q DPE 0x3f(506) → run(556). DPE EXEC은 fetch·
//! DPE·vector·tensor·commit을 함께 여는 0x3f(route 15, feed
//! [2,0,8,1,0,0,0,3], VRU 0x143)이고, 0x23 relayout·0x33 tensor unit·opcode
//! 12 TRF 적재가 그 앞뒤를 잇는다.
//! 우리 stage는 Main image를 공식과 같은 엄격한 Main0·Main1 교대로 cluster마다
//! 싣고 mask 0x141·0x241·0x27·0x2f·0x2b·0x33·0x20b를 요청 형상대로 쓴다(decode
//! stage-00020: cluster 0·1의 948·987 step, 929·922 batch, 21920·22167 명령,
//! cluster마다 Barrier step 192개; benchmarks/serving-notes-plans-*의 local
//! plan results-llama-*.txt, cluster 0 EXEC 0x27×31·0x10027,
//! 0x2b×235·0x1002b×266, 0x2f×481·0x1002f×511, 0x33×31·0x10033,
//! 0x20b×65·0x1020b×64, TRF 0x141×1024). 공식 decode MID와 unit
//! 필드가 같은 Main: SiLU Main(184), RMS 역수 Main(101·403), RMS γ
//! FMA Main(115·417)과 같은 SiLU × up pair Main(공식 SiLU × up 263과는
//! branch 필드만 다름). prefill 잔차 교대 run Main은 공식 run(83)의 필드에
//! fetch 형 변환(+0x0c: 우리 0x80, 공식 0x80080)과 split·concat layer
//! (+0x3f2·+0x3f3: 우리 1·1)를 달리 둔다. decode
//! attention task 69c29618f094d9e56cbaab286d1e8bcd.edf(bucket 1,1,1024,
//! 137954 B)는 cluster마다 220 명령과 EXEC 24다: K·V paged cache 기록
//! (relayout·tensor unit, 12…88) → Q·Kᵀ DPE 0x2f route 11(107, scale은 VRD
//! Mul) → mask select×4(139…152, Main1 image 하나를 SETSFR 주소 편집으로 네
//! 번 실행) → max·exp 합 VRU 0x1543 group 6(162·174) → ÷(180) → P·V DPE
//! 0x2f(192). 우리 Attend의 ÷ Main은 180과 unit 필드가 같다.
//! "기능 동일"은 그 줄 연산의 공식 명령 구성(unit, TUC opcode, EXEC 단어, SFR
//! 필드 값과 route, tensor 프로그램(tile·누산), DMA_W descriptor 구조, 순서)이
//! stage의 구성과 같고 노드 실행 token이 공식과 같다는 표기다. 둘째 주석 줄은
//! stage 구성 뒤에 공식 대응 연산을 적는다. stage 구성은 같은 model.rs와 같은
//! 형상의 llama-3.1-8b-instruct crate local plan(prompt 8, token 4,
//! benchmarks/serving-notes-plans-*)의 LlamaForCausalLM::forward 전체
//! stage(prefill stage-00019 8행, cluster 0·1의 1873·1661 step, 33600·32508
//! 명령; decode stage-00020..22 948·987 step, 21920-21984·22167-22231 명령;
//! position Fill·mask 비교·Select 행이 앞에, lm_head dpe gemm(V/2씩)이 끝에
//! 선다)와 Linear::forward 호출 bucket의 stage(stage-00000..00018)다. serving은
//! token마다 이 stage 하나를 부른다. K 4096·14336의 dpe gemm은 K group walk(DPE
//! 0x2000002f)이고 decode 잔차는 그 pass의 commit이 더한다. prefill attention은
//! dpe gemm Q·Kᵀ → vector chain scale·mask → vector-softmax → vector 곱·합의
//! P·V 행 사슬이고 K 배치는 dma Fill·Convert다. 노드 실행
//! (benchmarks/serving-notes-tokens-*/llama-v2026-3-alone.json, prompt 8, token
//! 16)에서 gateway는 35 device stage로 공식 token id를 4/4 요청에서 그대로
//! 답한다(e2e 중앙값 489.1 ms, 공식 239.3 ms).

//! Furiosa `llama.LlamaForCausalLM`: BF16 projections, NeoX rotary matrices,
//! full causal attention, SiLU-gated MLP and the reference residual order.
//! Shared operators preserve the published operator order and dtypes.

use alloc::vec::Vec;

use cdl_model_ai_inference::{
    fp8::Linear,
    layer::{
        self, Cache, Embedding, Linear as Dense, RmsNorm, RotaryEmbedding,
        parameter,
    },
    model::{Model, Tensors},
    rotary::RotaryEmbeddingLayer,
};
use wasm_direct_core::math::{
    op::code,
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
        // LLAMA:71 prefix=f"{prefix}.gate_proj" (up, down) · HF:176-178
        // CPU: checkpoint 이름 문자열 구성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        // LLAMA:56 def __init__(self, hidden_size, …) · HF:171
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            // LLAMA:66 self.gate_proj = Linear(…) · HF:176
            // CPU: View 바인딩. 공식 MID mlp gate weight.
            gate_proj: Linear::new(tensors, &name("gate_proj"), bias)?,
            // LLAMA:73 self.up_proj = Linear(…) · HF:177
            // CPU: View 바인딩. 공식 MID mlp up weight.
            up_proj: Linear::new(tensors, &name("up_proj"), bias)?,
            // LLAMA:80 self.down_proj = Linear(…) · HF:178
            // CPU: View 바인딩. 공식 MID mlp down weight.
            down_proj: Linear::new(tensors, &name("down_proj"), bias)?,
        })
    }

    fn forward(&self, x: View) -> Option<Tensor> {
        // LLAMA:103 self.gate_proj(x) · HF:182
        // RNGD dpe gemm 4096→14336, cluster당 7168(0x2f). 공식 0x3f×4(129…168)
        let gate = self.gate_proj.forward(x)?;
        // LLAMA:103 self.act_fn(…) BF16 출력 · HF:182
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut act = Tensor::empty(code::BF16, gate.sizes());
        // LLAMA:103 self.act_fn(self.gate_proj(x)) · HF:182 act_fn
        // RNGD vector SiLU Main(0x2b), N/2씩 = 공식 MID SiLU Main(184) 필드
        op::silu(act.out(), gate.view()).ok()?;
        // LLAMA:103 … * self.up_proj(x) · HF:182
        // RNGD dpe gemm 4096→14336, cluster당 7168(0x2f). 공식 0x3f×4(198…237)
        let up = self.up_proj.forward(x)?;
        // LLAMA:103 x = act * up BF16 출력 · HF:182
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut gated = Tensor::empty(code::BF16, up.sizes());
        // LLAMA:103 x = self.act_fn(self.gate_proj(x)) * self.up_proj(x)
        // RNGD vector pair Main(0x2b) = 공식 115·417 필드, 263과 branch만 다름
        op::mul(gated.out(), act.view(), up.view()).ok()?;
        // LLAMA:104 x = self.down_proj(x) · HF:182
        // RNGD dpe gemm(0x2f), decode 잔차는 그 commit. 공식 0x3f×4(287…335)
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
        // LLAMA:166 prefix=f"{prefix}.q_proj" (k, v, o) · HF:238-247
        // CPU: checkpoint 이름 문자열 구성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let num_heads = config.num_attention_heads;
        // LLAMA:147 self.num_kv_heads = max(1, num_kv_heads) · HF:233
        // CPU: 설정 정수.
        let num_kv_heads = config.num_key_value_heads.max(1);
        // LLAMA:149 self.head_dim = head_dim or … · HF:232
        // CPU: 설정 정수.
        let head_dim = config.head_dim;
        // LLAMA:153 self.rotary_dim = int(partial_rotary_factor * …)
        // CPU: f64 곱 하나와 int()의 절삭.
        #[expect(
            clippy::as_conversions,
            reason = "int() truncates the product to the rotary width"
        )]
        let rotary_dim =
            (head_dim as f64 * config.partial_rotary_factor) as usize;
        // LLAMA:129 def __init__(self, hidden_size, num_heads, …) · HF:228
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            // LLAMA:161 self.q_proj = Linear(…) · HF:238
            // CPU: View 바인딩. 공식 FIRST/MID attn_Q_proj_weight.
            q_proj: Linear::new(
                tensors,
                // LLAMA:166 prefix=f"{prefix}.q_proj" · HF:238
                // CPU: checkpoint 이름.
                &name("q_proj"),
                config.attention_bias,
            )?,
            // LLAMA:168 self.k_proj = Linear(…) · HF:241
            // CPU: View 바인딩. 공식 FIRST/MID attn_K_proj_weight.
            k_proj: Linear::new(
                tensors,
                // LLAMA:173 prefix=f"{prefix}.k_proj" · HF:241
                // CPU: checkpoint 이름.
                &name("k_proj"),
                config.attention_bias,
            )?,
            // LLAMA:175 self.v_proj = Linear(…) · HF:244
            // CPU: View 바인딩. 공식 FIRST/MID attn_V_proj_weight.
            v_proj: Linear::new(
                tensors,
                // LLAMA:180 prefix=f"{prefix}.v_proj" · HF:244
                // CPU: checkpoint 이름.
                &name("v_proj"),
                config.attention_bias,
            )?,
            // LLAMA:182 self.o_proj = Linear(…) · HF:247
            // CPU: View 바인딩. 공식 MID attn_O_proj_weight.
            o_proj: Linear::new(
                tensors,
                // LLAMA:187 prefix=f"{prefix}.o_proj" · HF:247
                // CPU: checkpoint 이름.
                &name("o_proj"),
                config.attention_bias,
            )?,
            // LLAMA:191 self.rotary_emb = RotaryEmbedding(self.head_dim, …)
            // CPU: cos_sin_cache View 바인딩. 공식 rope 입력 표.
            rotary_emb: RotaryEmbeddingLayer::new(
                tensors,
                // LLAMA:191 RotaryEmbedding(…) 층 prefix · HF:371
                // CPU: checkpoint 이름.
                &name("rotary_emb"),
                head_dim,
                rotary_dim,
                IS_NEOX_STYLE,
            )?,
            num_heads,
            num_kv_heads,
            head_dim,
            // UTILS:47 query.size(-3) // key.size(-3) · HF:233
            // CPU: head 수의 정수 나눗셈.
            num_key_value_groups: num_heads.checked_div(num_kv_heads)?,
            // LLAMA:157 self.scaling = self.head_dim**-0.5 · HF:234
            scaling: 1.0
                // LLAMA:157 self.head_dim**-0.5 · HF:234
                // CPU: 적재 시 f64 제곱근 한 번.
                / core::f64::math::sqrt(f64::from(
                    // LLAMA:157 self.head_dim · HF:234
                    // CPU: head_dim의 u32 변환.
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
        // LLAMA:241 q = self.q_proj(hidden_states) · HF:263
        // RNGD dpe gemm 4096→4096, cluster당 N/2(0x2f). 공식 MID Q 0x3f(506)
        let q = self.q_proj.forward(hidden_states)?;
        // LLAMA:242 k = self.k_proj(hidden_states) · HF:264
        // RNGD dpe gemm 4096→1024, cluster당 N/2(0x2f). 공식 MID K 0x3f(434)
        let k = self.k_proj.forward(hidden_states)?;
        // LLAMA:243 v = self.v_proj(hidden_states) · HF:265
        // RNGD dpe gemm 4096→1024, cluster당 N/2(0x2f). 공식 MID V 0x3f(448)
        let v = self.v_proj.forward(hidden_states)?;
        // LLAMA:244 q, k = self.rotary_emb(position_ids, q, k) · HF:268
        // CPU: 회전 호출이 답하는 쌍.
        let (q, k) =
            // LLAMA:244 self.rotary_emb(position_ids, q, k) · HF:268
            // RNGD Convert·chain 곱·합, Gather stage당 1회. 공식 0x27(494·545)
            self.rotary_emb.forward(position_ids, q.view(), k.view())?;
        // LLAMA:245 attn_output = self.attn(q, k, v, kv_cache, …) · HF:280
        // RNGD decode는 cluster마다 Attend 행, prefill은 행 사슬. 공식 att task
        let attn_output = self.attn(
            // LLAMA:245 self.attn(q, …) · HF:282 query_states
            // CPU: q의 View.
            q.view(),
            // LLAMA:245 self.attn(q, k, …) · HF:283 key_states
            // CPU: k의 View.
            k.view(),
            // LLAMA:245 self.attn(q, k, v, …) · HF:284 value_states
            // CPU: v의 View.
            v.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // LLAMA:246 output = self.o_proj(attn_output) · HF:291
        // RNGD dpe gemm(0x2f), decode 잔차는 그 commit. 공식 O 0x3f(32)·run(83)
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
        // BACKEND:308 query.view(batch_size, q_len, …) · HF:262 hidden_shape
        // CPU: 설정 정수.
        let (heads, width) = (self.num_heads, self.head_dim);
        // UTILS:47 q_heads // k_heads  (한 key head가 받는 query head) · HF:233
        // CPU: 설정 정수.
        let (kv, groups) = (self.num_kv_heads, self.num_key_value_groups);
        // UTILS:47 repeat_interleave(…, -3)의 행: key head마다 query head·위치
        // CPU: 설정 정수.
        let rows = groups * positions;
        // BACKEND:308 query = query.view(batch_size, q_len, …) · HF:263
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut query_states =
            // BACKEND:308 query = query.view(batch_size, q_len, …) · HF:263
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[1, kv, groups, positions, width]);
        // BACKEND:308 query.view(…)  (key head마다 query head를 모은 행) ·
        // HF:263 RNGD DPE Convert turn(BF16 selection 곱); 위치 1은 연속
        // 복사(DMA_W).
        op::copy(
            // BACKEND:308 query  (key head, query head, 위치, 채널) · HF:263
            // CPU: 출력 View.
            query_states.out(),
            query
                // BACKEND:308 query.view(batch_size, q_len, …) · HF:263
                // CPU: View 메타데이터. 읽는 row descriptor의 stride.
                .view(&[1, positions, kv, groups, width])
                // BACKEND:308 [B, S, H, D]를 key head 앞으로 · HF:263
                // CPU: View 메타데이터. 읽는 row descriptor의 stride.
                .transpose(1, 2)
                // BACKEND:308 query head를 위치 앞으로 · HF:263
                // CPU: View 메타데이터. 읽는 row descriptor의 stride.
                .transpose(2, 3),
        )
        // BACKEND:308 query = query.view(…) · HF:263
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        let key_states = key
            // BACKEND:366 key = key.view(batch_size, kv_len, …) · HF:264
            // CPU: View 메타데이터. 읽는 row descriptor의 stride.
            .view(&[1, positions, self.num_kv_heads, width])
            // BACKEND:366 key [B, S, H, D]를 [B, H, S, D]로 · HF:264
            // CPU: View 메타데이터. 읽는 row descriptor의 stride.
            .transpose(1, 2);
        let value_states = value
            // BACKEND:367 value = value.view(batch_size, kv_len, …) · HF:265
            // CPU: View 메타데이터. 읽는 row descriptor의 stride.
            .view(&[1, positions, self.num_kv_heads, width])
            // BACKEND:367 value [B, S, H, D]를 [B, H, S, D]로 · HF:265
            // CPU: View 메타데이터. 읽는 row descriptor의 stride.
            .transpose(1, 2);
        // BACKEND:209 write_to_paged_cache(key_to_write, …) · HF:273
        // CPU: update가 답하는 cache View 쌍.
        let (keys, values) =
            // BACKEND:209-218 write_to_paged_cache(…) · HF:273 update(…)
            // RNGD dma Scatter(prefill)·Convert(decode), DMA_W mode 2.
            cache.update(key_states, value_states, cache_position, end)?;
        let scores_shape = [1, kv, rows, end];
        // ATT:95-101 masked_attn_score  (key head, query head, 위치, key 위치)
        // CPU: 설정 정수.
        let masks_shape = [1, kv, groups, positions, end];
        // ATT:93 attn_score = query @ key.transpose(-2, -1) * scale · HF:211
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut scores = Tensor::empty(code::BF16, &scores_shape);
        // ATT:93 query @ key.transpose(-2, -1) · HF:211 torch.matmul(…)
        // RNGD DPE key head마다 Q·Kᵀ 묶음 곱(0x2b). 공식 0x2f iter [4,16](107)
        op::matmul(
            // ATT:93 attn_score · HF:211 attn_weights
            // CPU: 출력 View.
            scores.out(),
            // UTILS:47 key.repeat_interleave(…, -3)  (같은 key head의 행) ·
            // HF:208 CPU: View 메타데이터. 읽는 row descriptor의 stride.
            query_states.view().view(&[1, kv, rows, width]),
            // ATT:93 key.transpose(-2, -1) · HF:211 key_states.transpose(2, 3)
            // CPU: View 메타데이터. 읽는 row descriptor의 stride.
            keys.transpose(2, 3),
        )
        // ATT:93 attn_score = … · HF:211
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // ATT:93 … * scale · HF:211 * scaling
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut scaled = Tensor::empty(code::BF16, &scores_shape);
        // ATT:93 (query @ key.transpose(-2, -1)) * scale · HF:211 * scaling
        // RNGD decode Q·Kᵀ pass의 VRD Mul; prefill chain mul(0x2b). 공식 107
        op::mul_scalar(scaled.out(), scores.view(), self.scaling).ok()?;
        // ATT:95-101 _apply_attention_mask(…) · HF:214 + causal_mask
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut masked = Tensor::empty(code::BF16, &masks_shape);
        // ATT:95-101 _apply_attention_mask(attn_mask, …) · HF:214
        // RNGD vector chain의 mask 가산(0x2b). 공식 select(139…152)
        op::add(
            // ATT:95-101 masked_attn_score · HF:214
            // CPU: 출력 View.
            masked.out(),
            // ATT:93 attn_score  (key head, query head, 위치, key 위치) ·
            // HF:211 CPU: View 메타데이터. 읽는 row descriptor의 stride.
            scaled.view().view(&masks_shape),
            // ATT:95-101 attn_mask  (query head마다 같은 mask) · HF:214
            // CPU: View 메타데이터. 읽는 row descriptor의 stride.
            attention_mask.unsqueeze(1),
            1.0,
        )
        // ATT:95-101 _apply_attention_mask(…) · HF:214
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // ATT:116 attn_weight = torch.softmax(masked_attn_score, …) · HF:216
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut attn_weights = Tensor::empty(code::BF16, &masks_shape);
        // ATT:116 torch.softmax(masked_attn_score, dim=-1) · HF:216
        // RNGD vector-softmax Main(0x20b, 0x2b). 공식 162·174·180
        op::softmax(attn_weights.out(), masked.view(), 4, false).ok()?;
        let mut attended =
            // ATT:118 return attn_weight @ value · HF:218
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[1, kv, rows, width]);
        // ATT:118 return attn_weight @ value · HF:218 torch.matmul(…)
        // RNGD DPE key head마다 P·V 묶음 곱(0x2b). 공식 0x2f(192)
        op::matmul(
            // ATT:118 attn_weight @ value · HF:218
            // CPU: 출력 View.
            attended.out(),
            // ATT:116 attn_weight  (key head마다의 행) · HF:216
            // CPU: View 메타데이터. 읽는 row descriptor의 stride.
            attn_weights.view().view(&scores_shape),
            // UTILS:48 value.repeat_interleave(…, -3)  (같은 value head) ·
            // HF:209 CPU: View 메타데이터. 읽는 row descriptor의 stride.
            values,
        )
        // ATT:118 attn_weight @ value · HF:218
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        let mut transposed =
            // BACKEND:393 attn_output.reshape(batch_size, q_len, …) · HF:219
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[1, positions, kv, groups, width]);
        // BACKEND:393 [B, H, L, D]를 [B, L, H * D]로 · HF:219
        // RNGD DPE Convert turn(prefill); 위치 1은 연속 복사(DMA_W).
        op::copy(
            // BACKEND:393 attn_output  ([B, L, H, D]) · HF:219
            // CPU: 출력 View.
            transposed.out(),
            attended
                // ATT:118 attn_weight @ value  (key head, query head, 위치) ·
                // HF:218 CPU: View 메타데이터. 읽는 row descriptor의 stride.
                .view()
                // ATT:118 (key head, query head, 위치, 채널) · HF:218
                // CPU: View 메타데이터. 읽는 row descriptor의 stride.
                .view(&[1, kv, groups, positions, width])
                // BACKEND:393 위치를 key head 앞으로 · HF:219
                // CPU: View 메타데이터. 읽는 row descriptor의 stride.
                .transpose(1, 3)
                // BACKEND:393 key head를 query head 앞으로 · HF:219
                // CPU: View 메타데이터. 읽는 row descriptor의 stride.
                .transpose(2, 3),
        )
        // BACKEND:393 [B, H, L, D]를 [B, L, H * D]로 · HF:219
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // BACKEND:393 output = attn_output.reshape(…) · HF:290
        // CPU: 복사된 행의 View 메타데이터.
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
        // LLAMA:307 prefix=f"{prefix}.self_attn" (mlp, norm) · HF:300-304
        // CPU: checkpoint 이름 문자열 구성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let eps = config.rms_norm_eps;
        // LLAMA:261 def __init__(self, llm_config, …) · HF:296
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            // LLAMA:293 self.self_attn = LlamaAttention(…) · HF:300
            // CPU: attention 블록 바인딩.
            self_attn: LlamaAttention::new(
                config,
                tensors,
                // LLAMA:307 prefix=f"{prefix}.self_attn" · HF:300
                // CPU: checkpoint 이름.
                &name("self_attn"),
            )?,
            // LLAMA:309 self.mlp = LlamaMLP(…) · HF:302
            // CPU: MLP 블록 바인딩.
            mlp: LlamaMlp::new(tensors, &name("mlp"), config.mlp_bias)?,
            // LLAMA:317 self.input_layernorm = RMSNorm(…) · HF:303
            // CPU: View 바인딩. 공식 norm_weight.
            input_layernorm: RmsNorm::new(
                tensors,
                // LLAMA:317 input_layernorm · HF:303
                // CPU: checkpoint 이름.
                &name("input_layernorm.weight"),
                eps,
            )?,
            // LLAMA:318 self.post_attention_layernorm = RMSNorm(…) · HF:304
            // CPU: View 바인딩. 공식 MID norm_weight.
            post_attention_layernorm: RmsNorm::new(
                tensors,
                // LLAMA:318 post_attention_layernorm · HF:304
                // CPU: checkpoint 이름.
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
        // LLAMA:342 residual = hidden_states · HF:317
        let residual = hidden_states;
        // LLAMA:344 hidden_states = self.input_layernorm(…) · HF:318
        // RNGD normalize 통계 group 6·역수(= 공식 403)·곱. 공식 Main 394…417
        let normalized = self.input_layernorm.forward(residual.view())?;
        // LLAMA:346 hidden_states = self.self_attn(…) · HF:320
        // RNGD: attention 블록의 row, LlamaAttention의 주석.
        let attended = self.self_attn.forward(
            position_ids,
            // LLAMA:348 hidden_states=hidden_states · HF:321
            // CPU: 정규화 행의 View.
            normalized.view(),
            cache,
            cache_position,
            end,
            attention_mask,
        )?;
        // LLAMA:353 hidden_states = residual + hidden_states · HF:330
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // LLAMA:353 hidden_states = residual + hidden_states · HF:330
        // RNGD add run(0x2b); decode는 o_proj gemm의 commit. 공식 MID run(83)
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        // LLAMA:356 residual = hidden_states · HF:333
        let residual = hidden;
        let normalized =
            // LLAMA:357 self.post_attention_layernorm(…) · HF:334
            // RNGD normalize 통계 group 6·역수(= 공식 101)·곱. 공식 Main 91…115
            self.post_attention_layernorm.forward(residual.view())?;
        // LLAMA:358 hidden_states = self.mlp(hidden_states) · HF:335
        // RNGD: MLP 블록의 row, LlamaMlp의 주석.
        let mixed = self.mlp.forward(normalized.view())?;
        // LLAMA:369 hidden_states = hidden_states + residual · HF:336
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // LLAMA:369 hidden_states = hidden_states + residual · HF:336
        // RNGD add run(0x2b); decode는 down gemm의 commit. 공식 run(359·388)
        op::add(hidden.out(), mixed.view(), residual.view(), 1.0).ok()?;
        // LLAMA:371 return hidden_states · HF:337
        // CPU: 결과 소유권 반환.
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
        // LROPE:75-93 모든 층이 공유하는 RoPE cache · HF:371
        // CPU: checkpoint 표의 복제.
        let mut parameters = tensors.clone();
        // ROPE:578 rotary_matrix = cos_sin_cache[positions]
        // CPU: 공개 checkpoint의 cache 이름 검색.
        let published = parameters
            // ROPE:578 rotary_matrix = cos_sin_cache[positions]
            // CPU: checkpoint 이름 목록.
            .keys()
            // LROPE:91-93 register_buffer(cos_sin_cache)
            // CPU: 공개 cache 이름의 존재.
            .any(|name| name.ends_with(".rotary_emb.cos_sin_cache"));
        let rotary_cache = if published {
            None
        } else {
            // LROPE:73 rotary_dim = int(rotary_dim * partial_rotary_factor)
            // CPU 적재: f64 곱 하나와 int()의 절삭.
            #[expect(
                clippy::as_conversions,
                reason = "int() truncates the product to the rotary width"
            )]
            let dim = (config.head_dim as f64 * config.partial_rotary_factor)
                as usize;
            // ROPE:664-687 Llama3RotaryEmbeddingOp._compute_inv_freq
            // CPU 적재: config의 llama3 주파수 계산.
            let rotary = RotaryEmbedding::new(dim, &config.rope)?;
            // ROPE:299-308 _compute_cos_sin_cache(…) · HF:123-134
            // CPU 적재: register_buffer의 BF16 행렬 cache.
            let cache = rotary.matrix_cache(config.max_position_embeddings)?;
            // LROPE:75-93 cos_sin_cache 이름
            // CPU: 공유 View 이름 바인딩.
            parameters.insert(
                // LROPE:75-93 cos_sin_cache 이름
                // CPU: 이름 String.
                "model.layers.0.self_attn.rotary_emb.cos_sin_cache".into(),
                // LROPE:91-93 register_buffer(…)
                // CPU: cache의 View.
                cache.view(),
            );
            // LROPE:91-93 register_buffer(…)
            // CPU: 모델 수명 동안 cache 메모리 보유.
            Some(cache)
        };
        let tensors = &parameters;
        // The tied checkpoint publishes the shared embedding once, under the
        // output head's name.
        let weight =
            // LLAMA:412 self.embed_tokens = VocabEmbedding(…) · HF:366
            // CPU: View 바인딩. 공식 embedding_table.
            parameter(tensors, "model.embed_tokens.weight").or_else(|| {
                config
                    .tie_word_embeddings
                    // LLAMA:543 if self.config.tie_word_embeddings: · HF:441
                    // CPU: 설정 flag.
                    .then(|| parameter(tensors, "lm_head.weight"))
                    // LLAMA:544 self.lm_head.tie_weights(…) · HF:441
                    // CPU: 공개 표 하나를 함께 사용.
                    .flatten()
            })?;
        let layers = (0..config.num_hidden_layers)
            // LLAMA:416 self.layers = make_layers(…) · HF:367
            // CPU: 층 번호마다 decoder 하나.
            .map(|idx| {
                // LLAMA:416 layer_fn=lambda idx: … · HF:368
                // CPU: decoder 하나 바인딩.
                LlamaDecoder::new(
                    config,
                    tensors,
                    // LLAMA:422 prefix=f"{prefix}.layers.{idx}" · HF:368
                    // CPU: checkpoint prefix.
                    &alloc::format!("model.layers.{idx}"),
                )
            })
            .collect::<Option<Vec<_>>>()?;
        // LLAMA:390 def __init__(self, *, llm_config, prefix, …) · HF:361
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            embed_tokens: Embedding { weight },
            _rotary_cache: rotary_cache,
            layers,
            // LLAMA:425 self.norm = RMSNorm(config.hidden_size, …) · HF:370
            // CPU: View 바인딩. 공식 LAST norm_weight.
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
        // LLAMA:475-479 if len(kv_caches) != len(self.layers): raise
        // CPU: 층 수 대조 분기(stage 안에서는 상수).
        if kv_caches.len() != self.layers.len() {
            return None;
        }
        // LLAMA:473 hidden_states = self.get_input_embeddings(…) · HF:394
        // RNGD dma Gather(mode 1): id마다 표의 행 하나. 공식 FIRST embedding
        let mut hidden_states = self.embed_tokens.forward(input_ids)?;
        // LLAMA:489 for i, layer in enumerate(self.layers): · HF:420
        // RNGD: 모든 층의 row가 forward 전체의 stage 하나에 모인다.
        for (layer, kv_cache) in self.layers.iter().zip(kv_caches.iter_mut()) {
            // LLAMA:491 hidden_states = layer(position_ids, …) · HF:421
            // RNGD: decoder의 row, LlamaDecoder의 주석.
            hidden_states = layer.forward(
                position_ids,
                hidden_states,
                kv_cache,
                cache_position,
                end,
                attention_mask,
            )?;
        }
        // LLAMA:509 hidden_states = self.norm(hidden_states) · HF:432
        // RNGD vector-normalize(0x2b Σx², 0x20b 1/√, 0x2b 곱). 공식 LAST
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
        // LOGITS:105 logits = self.lm_head(hidden_states) · HF:500
        // RNGD compute_logits stage: dpe gemm 4096→128256, V/2씩. 공식 lm_head
        let logits = self.lm_head.forward(hidden_states)?;
        // LOGITS:89 if self.scale != 1.0:
        if self.config.logit_scale == LOGIT_SCALE {
            // LOGITS:92 return logits
            // CPU: 결과 소유권 반환.
            return Some(logits);
        }
        // LOGITS:90 logits *= self.scale
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut scaled = Tensor::empty(code::BF16, logits.sizes());
        // LOGITS:90 logits *= self.scale
        // RNGD vector-maps MapBinary mul(EXEC 0x2b), logit_scale ≠ 1
        op::mul_scalar(scaled.out(), logits.view(), self.config.logit_scale)
            // LOGITS:90 logits *= self.scale
            // CPU: Answer를 Option으로 전달.
            .ok()?;
        // LOGITS:92 return logits
        // CPU: 결과 소유권 반환.
        Some(scaled)
    }
}

impl Model for LlamaForCausalLM {
    type Cache = Vec<Cache>;
    type Config = LlamaConfig;

    fn new(config: LlamaConfig, tensors: &Tensors) -> Option<Self> {
        // LLAMA:524 self.model = self._init_model(…) · HF:447
        // CPU: decoder stack 바인딩.
        let model = LlamaModel::new(&config, tensors)?;
        // LLAMA:543 if self.config.tie_word_embeddings: self.lm_head =
        // self.lm_head.tie_weights(self.model.embed_tokens) · HF:441
        let lm_head = if config.tie_word_embeddings {
            // LLAMA:544 self.lm_head.tie_weights(…) · HF:441
            // CPU: embedding View를 head로 바인딩.
            Linear::Dense(Dense {
                weight: model.embed_tokens.weight,
                bias: None,
            })
        } else {
            // LLAMA:531 self.lm_head = LMHead(…) · HF:449
            // CPU: View 바인딩. 공식 LAST lm_head weight.
            Linear::new(tensors, "lm_head", false)?
        };
        // LLAMA:521 def __init__(self, *, llm_config, prefix) · HF:445
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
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
            // BACKEND:311 key_cache, value_cache = kv_cache · HF:397
            // CPU: 층마다 cache 쌍 하나.
            .map(|_| {
                // BACKEND:312 key_cache, value_cache = kv_cache · HF:397
                // CPU: 0 KV 저장소 할당. 공식 k_cache·v_cache
                Cache::new(
                    // LLAMA:147 self.num_kv_heads = max(1, …) · HF:233
                    // CPU: 설정 정수.
                    config.num_key_value_heads.max(1),
                    capacity,
                    head_dim,
                )
            })
            // BACKEND:311 모든 층의 kv_cache · HF:397 DynamicCache
            // CPU: cache 쌍 목록.
            .collect()
    }

    /// `LlamaForCausalLM.forward` over the I64 `input_ids` `[1, tokens]` at
    /// the cache positions `past..past + tokens` under the full causal mask:
    /// the logits of the last position.
    fn forward(
        &self,
        input_ids: View,
        cache: &mut Vec<Cache>,
        past: usize,
    ) -> Option<Tensor> {
        // LLAMA:578 input_ids: Optional[torch.Tensor] 길이 · HF:458
        // CPU: id View의 extent.
        let positions = *input_ids.sizes().get(1)?;
        // BACKEND:321 num_blocks * block_size < q_len · HF:403
        // CPU: 위치 합.
        let end = past.checked_add(positions)?;
        // BACKEND:317 key_cache.shape[0] cache 용량 · HF:401
        // CPU: cache View의 extent.
        let capacity = *cache.first()?.keys.sizes().get(2)?;
        if positions == 0 || end > capacity {
            return None;
        }
        // LLAMA:579 position_ids(past..past + positions) · HF:402 arange
        // RNGD stage의 dma Fill 행. 공식 position_ids i32
        let cache_position = layer::cache_position(past, positions)?;
        // LLAMA:579 position_ids([1, positions]) · HF:406 unsqueeze(0)
        // CPU: View 메타데이터.
        let position_ids = cache_position.view().unsqueeze(0);
        // LLAMA:582 attention_masks: FullAttentionMask · HF:408
        let attention_mask =
            // LLAMA:582 step 위치의 FullAttentionMask · HF:408
            // RNGD stage의 dma Fill·vector-maps le·Select 행.
            layer::attention_mask(cache_position.view(), end, None)?;
        // LLAMA:601 model_output = self.model(input_ids, …) · HF:486
        // RNGD: LlamaForCausalLM stage 안의 LlamaModel 행.
        let model_output = self.model.forward(
            // LLAMA:602 input_ids · HF:487
            // CPU: id의 View.
            input_ids,
            position_ids,
            cache,
            // LLAMA:605 attention_metadata 위치 · HF:493
            // CPU: 위치의 View.
            cache_position.view(),
            end,
            // LLAMA:606 attention_masks · HF:488
            // CPU: mask의 View.
            attention_mask.view(),
        )?;
        // LLAMA:610 return self.compute_logits(model_output) · HF:500
        // RNGD: 같은 stage 끝의 head 행, compute_logits의 주석.
        self.compute_logits(model_output.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}
