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
//! UTILS = core/attention/ops/utils.py.
//! LOAD = core/layers/moe/load_utils.py.
//! HF = transformers v4.55.0 src/transformers/models/gpt_oss/
//! modeling_gpt_oss.py: GPT:325-331이 가리키는 Hugging Face 원형.
//! 호출 위 첫 주석 줄은 원문 좌표 · HF 좌표와 그 Rust 호출이 옮긴 원문
//! 문장이다. 둘째 줄은 실행 장치, 가속기 명령과 공식 EDF의 같은 연산이다.

//! 장치: RNGD는 runner plan.json.cards가 할당한 카드의 PE와 연산 unit이다.
//! RNGD 줄은 그 호출의 row를 담은 stage step의 프로그램(gateway log의
//! `stage-*: schedule cluster N step M <프로그램> <row>`, contrib/polytime-
//! machine-npu/src/compiler/lower/rngd)과 그 TUC 명령이다. CPU 줄은
//! wasm-direct 호스트가 실행하는 본체·분기·메타데이터다. Tensor/View/Option은
//! 메타데이터·저장공간 어댑터이고, 장치 명령은 그 View를 받는 op가 정한다.
//! TUC opcode(isa.rs): SETSFR 2, LOADSFR 4, TAB 11(표 적재), VRF 13(vector
//! register file 적재), EXEC 16, WAIT 17, DMA_W 22. EXEC 단어는 16<<25 |
//! context<<24 | Main<<16 | unit mask이고, mask bit는 fetch 0x03, DPE 0x04,
//! vector 0x08, tensor 0x10, commit 0x20, Sub fetch 0x41, TRF 0x100, VRF
//! 0x200이다(docs/furiosa/rngd/EXEC_FIELDS.md). 프로그램의 명령열:
//! stage는 두 fused cluster의 8 PE에 걸치고, cluster마다 projection의 N과 KV
//! head를 나누어 맡으며 vector 행은 cluster 0이 돌고(norm·router·top-k 행은 두
//! cluster, V 기록은 cluster 1, 잔차는 N을 나누고 slot은 cluster마다 둘씩),
//! 의존하는 행 사이를 Barrier step이 잇는다. dpe gemm = X·W panel DMA_W →
//! Main·TRF image LOADSFR → EXEC TRF 0x21000141 → EXEC DPE 0x20000027(route 9
//! stationary, K ≤ 1024) 또는 0x2000002f(route 11 K group 누산, VRU 0x0143) →
//! WAIT이고, q·k·v·o_proj·router의 bias는 route 11 pass가 group 누산 뒤에
//! 더하며(VRU 0x3145 route mask 7 group 3, register file module 0x10 연산
//! 0x26의 Clip Add 0xf0000000010003, FP32→BF16 commit), expert 합산의 잔차는
//! FP32 pass 뒤 FP32 이동 Main과 교대 run Main(EXEC 0x2000002b,
//! register file module 0x10의 Clip Add 0x88000000020023, compaction
//! 0x8821, BF16 cast 0x16)이 더한다. dpe attend = mask·sinks의 BF16 table
//! 게시와 Vᵀ transpose(EXEC 0x20000033) → 모든 head의 DPE Q·Kᵀ 1회(route 11,
//! VRU 0x0104, VRD Mul scale, BF16 commit) → softmax pass(table 가산, EXEC
//! 0x2000020b 행 max·exp 합, 0x2000002b ÷) → DPE P·V. vector-maps·vector chain
//! = 행마다 Main image 하나와 EXEC 0x2000002b. vector-normalize = 통계
//! Main(EXEC 0x2000002b, VRU 0x1543, 8 byte SRAM
//! cell) → 역수 Main(EXEC 0x2000020b, FP route 0x200060, FPU √·Div 1/x) →
//! 곱 Main(0x2000002b, Mul0 역수, Mul1 gain).
//! vector-softmax·reduce = VRU 행 축약 EXEC 0x2000020b·0x2000002b, topk =
//! 순위 Main 8개. dma = 256 B tensor DMA_W descriptor(Gather·Scatter·Convert·
//! Fill)와 WAIT이고, 간접 선택은 index를 staging하고 mode 1·2 descriptor의
//! tail[0] delta로 행을 옮긴다. EXEC 단어는 Main0(0x2000xxxx)로 적고, stage는
//! EXEC마다 Main0과 Main1(0x2001xxxx)을 번갈아 쓴다.

//! 공식 명령: furiosa-ai/gpt-oss-20b FXB(compiler 0.11.0-dev 620fb77e87,
//! gpt-oss-20b-620fb77e87-1c60518bfe-2606102237.fxb)의 EDF PE 기계어다.
//! runner inspect가 EDF를 읽는다. 한 step은 first_tokenwise(embedding, 0층
//! norm·QKV·rope·KV 기록) → sliding_window/full_attention(QKᵀ·mask·sinks·
//! softmax·PV) → mid_tokenwise_moe(o_proj, 잔차, norm, router·top-k, MXFP4
//! expert, 잔차, 다음 층 norm·QKV·rope·KV 기록) → … →
//! last_tokenwise_moe_with_lm_head(마지막 MoE, final norm, lm_head)로 흐른다.
//! 공식 task는 1칩 8 PE tensor parallel(tw1, cluster0..1)이고 Main0·
//! Main1 image를 엄격히 교대하며 EXEC mask 0x23(fetch·commit)·0x33(tensor
//! unit)·0x37·0x3b·0x3f·0x241을 0x27·0x2b·0x2f·0x20b·0x141 곁에 쓴다.
//! mid_tokenwise_moe_tw1은 cluster마다 1891·1892 명령과 EXEC 178이다(괄호는
//! cluster 0의 명령 번호): o_proj DPE 0x3f route 15(144, VRU 0x3145 bias)
//! → 잔차 run(249) → RMS 통계 group 4·역수·곱 FP route 0x546000(258·270·279)
//! → router DPE 0x27 route 9(343·351)·bias Clip Add(392) → top-k(409…469)
//! → routing softmax(480·499·507) → MXFP4 exponent·shift(591…641)·route 8
//! regroup(663)·dequant cast 0x26(689…781) → gate DPE 0x37 route 13(711·
//! 741·789) → up DPE 0x27 route 9(972·983·1085) → apply_gate(1103·1111·
//! 1121) → down DPE 0x3f route 15(1269…1418) → 합산(1447·1464) → 잔차 run
//! (1570) → 다음 층 RMS(1606·1619·1628) → QKV DPE 0x2f route 11(1694…1824)
//! ·rope DPE 0x27(1701·1813). attention task(b1_a128_kv127)는 cluster마다
//! 280 명령과 EXEC 28이다: Q·Kᵀ DPE 0x2f route 11(127) → mask select Logic
//! AND 0xff7f0000(150) → max VRU 0x1543 group 2(167·192)·sinks exp(179·221)
//! → exp 합(199) → ÷(229) → P·V DPE 0x2f route 11(241).
//! 우리 stage는 Main image를 cluster마다 Main0·Main1 교대로 싣고 mask
//! 0x141·0x241·0x27·0x2f·0x2b·0xb·0x3b·0x33·0x20b를 요청 형상대로 쓴다(lm_head
//! Linear stage-00004: cluster마다 EXEC 0x2f×99·0x1002f×98, TRF 0x141×197;
//! DecoderLayer stage-00006: cluster 0·1 명령 1113·984 batch 44·40, cluster 0
//! EXEC 0x27×21·0x10027×20, 0x2b×45·0x1002b×40, 0x1000b·0x3b, 0x2f×4·0x1002f×5,
//! 0x33, 0x20b×3·0x1020b×3; serving-notes-plans-*의 results-gpt-oss-*.txt).
//! trace한 slot 행까지 cluster마다 Main image가 Main0·Main1로 교대하고,
//! slot마다 gate_up GEMV 뒤 bias 행 Main 셋만 GEMV 끝 context를 잇는다(공식은
//! 엄격 교대다). Main WAIT는 공식처럼 모두 EXEC ID 0을 기다린다. 공식
//! attention·mid task와 unit 필드가 같은 Main: softmax ÷ Main(attention 229),
//! RMS 역수·곱 Main(mid 270·279·1619·1628), MXFP4 exponent·shift·dequant
//! Main(mid 591·599·689), top-k pack·pairwise·rank·tag·keep·value Main(mid
//! 409·429·440·448·455·462). Attend max·exp 합 Main은 mid 480·499와 split
//! layer(+0x3f2)·valid generator(+0x163)만 다르다.
//! stage 구성: gpt-oss-20b-v2026.3 crate(같은 model.rs, 같은 형상, expert
//! 32개)의 local plan(prompt 1, token 4, serving-notes-plans-*의
//! results-gpt-oss-*.txt)에서 RNGD stage는 GptOssForCausalLM::forward(exact
//! bucket마다 cluster 0·1의 1375·1079 step, 28442~28484·25547~25595 명령의
//! segmented text 하나: cache position dma Fill과 두 mask의 비교·Select 행,
//! embedding dma Gather와 rotary vector 행, 층마다 norm, QKV, rope, K·V 기록,
//! cluster마다 Attend 행 하나(query head 32, KV head 4, mask·sinks operand),
//! o_proj, 잔차, norm, router, top-k, slot의 I64 id, cluster마다 slot 둘의
//! fused MXFP4 gate_up·Gated 행·down(층의 첫 product의 pair 표·exponent·code는
//! routing index Convert 뒤 행이 앞서 게시하고(공식 DMA_W 123·566·575)
//! product가 TAB를 내며, down bias run이 y3d slot 행을 쓴다), vector 곱·합의
//! expert 합산, 잔차, final norm, 끝의 lm_head dpe gemm(2880→V, V/2씩); 층마다
//! cluster 0·1의 50·39 step은 DecoderLayer::forward stage(69·48 step)의 행이고
//! rope 표 행(−sin·FP32 변환)과 층 끝 Store는 stage에 한 번씩 서며, attention
//! 뒤 잔차 행은 N 1472·1408씩, 층 끝 잔차는 cluster 0의 expert 합 사슬 끝
//! 행이며 다음 층 norm도 cluster 0이 돌고, expert 행은 통째다)이고 두 cluster를
//! 쓰며, position·mask 행은 cluster 0이 돈다. GptOssModel::forward
//! stage-00010..13과 lm_head Linear::forward stage-00004는 그 밖의 bucket을
//! 맡는다.
//! 줄의 공식 이름은 EDF backtrace op_name의 끝 부분 또는 placeholder 이름이다.
//! "기능 동일"은 그 줄 연산의 공식 명령 구성(unit, TUC opcode, EXEC 단어,
//! SFR 필드 값과 route, tensor 프로그램(tile·누산), DMA_W descriptor 구조,
//! 순서)이 stage의 구성과 같고 노드 실행 token이 공식과 같다는 표기다. 둘째
//! 주석 줄은 stage 구성 뒤에 공식 대응 연산을 적는다. 공식 연산 필드의 부분
//! 일치: DPE EXEC 0x20000027·0x2000002f와 TRF EXEC 0x21000141(mxfp4.py:
//! 395-402, linear.py:134), FPU √ mode 2 0xf0000102와 fp_route 0x200060
//! (layernorm.py:88), FPU sigmoid mode 6 0xf0000106(activation.py). MXFP4
//! dequant는 공식 Main 0x173c0·0x178e8·0x18130의 연산 필드, 512 B pair 표,
//! LOADSFR 뒤 SETSFR 0x201·0x2111을 따른다. 공식 명령열은 scale·dequant Main을
//! Main1에 두고 route 8 Main의 EXEC 0x20010023 pass와 opcode 12 명령을 더
//! 담는다(docs/furiosa/rngd/GPT_MXFP4_DEQUANT.md).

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
        // GPT:191 prefix=f"{prefix}.q_proj" · HF:271-284 모듈 이름
        // CPU: checkpoint 이름 문자열 구성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let bias = config.attention_bias;
        // GPT:149-234 GptOssAttention.__init__ · HF:262-284
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            // GPT:186 self.q_proj = Linear(input_size=hidden_size, …) · HF:271
            // CPU: View 바인딩. 공식 EDF attn_Q_proj_weight·bias.
            q_proj: Linear::new(tensors, &name("q_proj"), bias)?,
            // GPT:193 self.k_proj = Linear(input_size=hidden_size, …) · HF:274
            // CPU: View 바인딩. 공식 EDF attn_K_proj_weight·bias.
            k_proj: Linear::new(tensors, &name("k_proj"), bias)?,
            // GPT:200 self.v_proj = Linear(input_size=hidden_size, …) · HF:277
            // CPU: View 바인딩. 공식 EDF attn_V_proj_weight·bias.
            v_proj: Linear::new(tensors, &name("v_proj"), bias)?,
            // GPT:207 self.o_proj = Linear(input_size=self.q_size, …) · HF:280
            // CPU: View 바인딩. 공식 EDF attn_O_proj_weight·bias.
            o_proj: Linear::new(tensors, &name("o_proj"), bias)?,
            // GPT:184 self.sinks = nn.Parameter(torch.empty(…)) · HF:284
            // CPU: View 바인딩. 공식 attention EDF 입력 sinks.
            sinks: parameter(tensors, &name("sinks"))?,
            heads: config.num_attention_heads,
            key_value_heads: config.num_key_value_heads,
            head_dim: config.head_dim,
            num_key_value_groups: config
                .num_attention_heads
                // UTILS:47 · HF:267 num_attention_heads // num_key_value_heads
                // CPU: head 수의 정수 나눗셈.
                .checked_div(config.num_key_value_heads)?,
            scaling: 1.0
                // GPT:180 self.scaling = self.head_dim**-0.5 · HF:268
                // CPU: f64 상수 1/√head_dim 계산.
                / core::f64::math::sqrt(f64::from(
                    // GPT:180 self.head_dim**-0.5 · HF:268
                    // CPU: head_dim의 u32 변환.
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
        // BACKEND:308 (num_heads, head_size) · HF:296 (…, -1, self.head_dim)
        // CPU: 모델 설정에서 형상 필드 읽기.
        let (heads, width) = (self.heads, self.head_dim);
        // GPT:256 q = self.q_proj(hidden_states) · HF:298
        // RNGD dpe gemm 2880→4096 route 11 + bias(0x2f), N/2씩. 공식 0x2f(1694)
        let query = self.q_proj.forward(hidden_states)?;
        // GPT:257 k = self.k_proj(hidden_states) · HF:299
        // RNGD dpe gemm 2880→512 route 11 0x2f+bias, V와 한 pass. 공식 1824
        let key = self.k_proj.forward(hidden_states)?;
        // GPT:258 v = self.v_proj(hidden_states) · HF:300
        // RNGD dpe gemm 2880→512 route 11 0x2f+bias, K와 한 pass. 공식 1824
        let value = self.v_proj.forward(hidden_states)?;
        let query_states = query
            // BACKEND:308 · HF:298 self.q_proj(hidden_states) 출력
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view()
            // BACKEND:308 query.view(batch_size, q_len, …) · HF:298
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, heads, width])
            // BACKEND:308 · HF:298 .view(hidden_shape).transpose(1, 2)
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        let key_states = key
            // BACKEND:366 · HF:299 self.k_proj(hidden_states) 출력
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view()
            // BACKEND:366 key.view(batch_size, kv_len, …) · HF:299
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, self.key_value_heads, width])
            // BACKEND:366 · HF:299 .view(hidden_shape).transpose(1, 2)
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        let value_states = value
            // BACKEND:367 · HF:300 self.v_proj(hidden_states) 출력
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view()
            // BACKEND:367 value.view(batch_size, kv_len, …) · HF:300
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, positions, self.key_value_heads, width])
            // BACKEND:367 · HF:300 .view(hidden_shape).transpose(1, 2)
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .transpose(1, 2);
        // GPT:260 · HF:302 cos, sin = position_embeddings
        // CPU: cos·sin View 분해.
        let (cos, sin) = position_embeddings;
        // GPT:260 q, k = self.rotary_emb(position_ids, q, k) · HF:303
        // RNGD cos·sin FP32 변환, 곱·합 0x2b, cluster 0. 공식 0x27(1701·1813)
        let query_embedded = apply_rotary_emb(query_states, cos, sin)?;
        // GPT:260 q, k = self.rotary_emb(position_ids, q, k) · HF:303
        // RNGD k FP32 변환, 곱·합 0x2b, q 뒤 cluster 0. 공식 0x27(1701·1813)
        let key_embedded = apply_rotary_emb(key_states, cos, sin)?;
        // BACKEND:209-218,335-354 · HF:307 past_key_value.update(…)
        // RNGD 상수 위치 vector chain Convert 46·dma 2. 공식 kv_scatter_index
        let (keys, values) = cache.update(
            // BACKEND:209-213 write_to_paged_cache(key…) · HF:307 key_states
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            key_embedded.view(),
            value_states,
            cache_position,
            end,
        )?;
        // UTILS:47 key.repeat_interleave(…, -3) · HF:237 repeat_kv(key, …)
        // RNGD dpe attend: Attend 행의 KV head 축, 명령 0개. 공식 GQA 읽기
        let key_states = repeat_kv(keys, self.num_key_value_groups)?;
        // UTILS:48 value.repeat_interleave(…, -3) · HF:238 repeat_kv(value, …)
        // RNGD dpe attend: Attend 행의 KV head 축, 명령 0개. 공식 GQA 읽기
        let value_states = repeat_kv(values, self.num_key_value_groups)?;
        // ATT:93 attn_score = query @ key.transpose(-2, -1) * scale · HF:239
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut scores = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        // ATT:93 query @ key.transpose(-2, -1) · HF:239 torch.matmul(…)
        // RNGD dpe attend 모든 head Q·Kᵀ 1회(route 11, 0x2f, BF16). 공식 127
        op::matmul(
            // ATT:93 attn_score · HF:239 attn_weights
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            scores.out(),
            // ATT:93 query · HF:239 query
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            query_embedded.view(),
            // ATT:93 key.transpose(-2, -1) · HF:239 key_states.transpose(2, 3)
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            key_states.view().transpose(2, 3),
        )
        // ATT:93 · HF:239 torch.matmul 결과 전달
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // ATT:93 … * scale · HF:239 … * scaling
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut scaled = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        // ATT:93 (query @ key.transpose(-2, -1)) * scale · HF:239 * scaling
        // RNGD dpe attend: Q·Kᵀ pass의 VRD Mul 0.125, 명령 0개. 공식 scale
        op::mul_scalar(scaled.out(), scores.view(), self.scaling).ok()?;
        // ATT:95-101 _apply_attention_mask(…) · HF:242 … + causal_mask
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut masked = Tensor::empty(code::BF16, &[1, heads, positions, end]);
        // ATT:95-101 · HF:242 attn_weights = attn_weights + causal_mask
        // RNGD dpe attend: mask BF16 table, softmax pass 가산(0x2b). 공식 150
        op::add(masked.out(), scaled.view(), attention_mask, 1.0).ok()?;
        let sinks = self
            .sinks
            // ATT:110,48 sinks.reshape(1, -1, 1, 1) · HF:244
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .view(&[1, heads, 1, 1])
            // ATT:48 .expand(query.shape[0], -1, query.shape[-2], -1) · HF:244
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            .expand(&[1, heads, positions, 1]);
        let mut combined =
            // ATT:112 torch.cat([masked_attn_score, sinks], dim=-1) · HF:245
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[1, heads, positions, end + 1]);
        // ATT:112 torch.cat([masked_attn_score, sinks], dim=-1) · HF:245
        // RNGD dpe attend: head마다 sink를 table의 sink 열에 둔다. 공식 179·221
        op::cat(combined.out(), &[masked.view(), sinks], 3).ok()?;
        let mut probs =
            // ATT:113 torch.softmax(combined_attn_weight, dim=-1) · HF:251
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[1, heads, positions, end + 1]);
        // ATT:113 probs_full = torch.softmax(…) · HF:250-251 max 뺄셈 포함
        // RNGD dpe attend softmax pass(0x20b·0x20b·0x2b·0x33). 공식 167·199·229
        op::softmax(probs.out(), combined.view(), 3, false).ok()?;
        // ATT:114 attn_weight = probs_full[..., :-1] · HF:252
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let weights = probs.view().slice(3, 0, end, 1);
        let mut attended =
            // ATT:118 return attn_weight @ value · HF:254 torch.matmul(…)
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[1, heads, positions, width]);
        // ATT:118 return attn_weight @ value · HF:254 torch.matmul(…)
        // RNGD dpe attend Vᵀ transpose(0x33)·P·V 1회(0x27). 공식 P·V 0x2f(241)
        op::matmul(attended.out(), weights, value_states.view()).ok()?;
        let mut transposed =
            // BACKEND:393 · HF:255 attn_output.transpose(1, 2).contiguous()
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[1, positions, heads, width]);
        // BACKEND:393 · HF:255 attn_output.transpose(1, 2).contiguous()
        // RNGD dpe attend: Attend 행이 제자리에 쓴다, 명령 0개. 공식 결과 배치
        op::copy(transposed.out(), attended.view().transpose(1, 2)).ok()?;
        // GPT:262 output = self.o_proj(attn_output) · HF:326-327
        // RNGD dpe gemm 4096→2880 route 11 + bias, 1472·1408씩. 공식 0x3f(144)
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
        // LOAD:173,176 *_proj_blocks (E, out, G, 16) uint8 · HF:69,71
        // CPU: View 바인딩. 공식 EDF mlp_{gate,up,down}_weight u8.
        let blocks = parameter(tensors, &alloc::format!("{name}_blocks"))?;
        // LOAD:174,177 *_proj_scales (E, out, G) uint8 · HF:69,71
        // CPU: View 바인딩. 공식 EDF mlp_{gate,up,down}_scale u8.
        let scales = parameter(tensors, &alloc::format!("{name}_scales"))?;
        let [experts, rows, groups] =
            [blocks.extents[0], blocks.extents[1], blocks.extents[2]];
        let width = groups * blocks.extents[3] * 2;
        // LOAD:163 convert_from_gpt_oss_format(…) · HF:69-72
        // CPU: byte 배열을 E2M1·E8M0 View로 빌려 해석하는 Rust 어댑터.
        Some(Self {
            // MXFP4:776 final_shape = (*prefix_shape, num_groups * 32) · HF:69
            // CPU: [expert,out,in] E2M1 주소·stride; project의 LUT 입력.
            blocks: View::dense(
                blocks.address,
                code::E2M1,
                &[experts, rows, width],
            ),
            // MXFP4:717 exponents = scales.to(torch.int32) - 127 · HF:69
            // CPU: [expert,out,in/32] E8M0 주소·stride; project의 지수 입력.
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
            // MXFP4:316 w1_e = w1[expert_ids] · HF:105 gate_up_proj[…]
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            self.blocks.select(0, index).transpose(0, 1),
            // MXFP4:324 w1_scale_e = w1_scale[expert_ids] · HF:105
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            self.scales.select(0, index).transpose(0, 1),
        )
    }

    /// One selected expert's projection, keeping the product and bias BF16
    /// boundaries.
    fn project(
        input: View,
        weight: View,
        scale: View,
        bias: View,
    ) -> Option<Tensor> {
        // MXFP4:399-402 y3d (Tk, D, 1) 형상 · HF:105,111 [T, out]
        // CPU: 주소·extent. DecoderLayer stage의 행; 단독 호출은 Packed stage.
        let shape = [input.extents[0], weight.extents[1]];
        // MOE:242 gate_proj = torch.bmm(w1, x3d) · HF:105 current_state @ …
        // CPU 할당; 채택 stage의 RNGD scratch·출력 배치.
        let mut product = Tensor::empty(code::BF16, &shape);
        // MXFP4:395 dequantize_weight · MOE:242 torch.bmm · HF:105 @
        // RNGD fused MXFP4 N/2씩: 지수·code DMA_W 먼저, Main 교대. 공식 566…781
        op::mm_scaled(product.out(), input, weight, scale).ok()?;
        // MOE:244 gate_proj + b1[:, :, None] · HF:105 … + gate_up_proj_bias
        // CPU 할당; 채택 stage의 RNGD scratch·출력 배치.
        let mut output = Tensor::empty(code::BF16, &shape);
        // MOE:244 gate_proj = gate_proj + b1[:, :, None] · HF:105
        // RNGD gate_up: Gemm bias operand, down: summed 교대 run. 공식 bias
        op::add(output.out(), product.view(), bias, 1.0).ok()?;
        // MXFP4:402 return y3d.view(T, k, D) · HF:105,111
        // CPU: 소유권 반환; 출력은 활성화 또는 expert 합산의 입력.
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
        // GPT:89 prefix=f"{prefix}.router" · HF:153-154 모듈 이름
        // CPU: checkpoint 이름 문자열 구성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        // GPT:66-110 GptOssMLP.__init__ · HF:151-154
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            // GPT:84 self.router = Linear(…, use_bias=bias) · HF:153,137-138
            // CPU: View 바인딩. 공식 EDF router_weight·router_bias.
            router: Linear::new(tensors, &name("router"), true)?,
            top_k: config.num_experts_per_tok,
            experts: config.num_local_experts,
            // GPT:97 self.experts = MoE(…) · HF:69 self.gate_up_proj
            // CPU: View 바인딩. 공식 EDF mlp_gate_*·mlp_up_* 분리.
            gate_up_proj: Packed::new(tensors, &name("experts.gate_up_proj"))?,
            // GPT:97 MoE(use_bias=bias) · HF:70 self.gate_up_proj_bias
            // CPU: View 바인딩. 공식 EDF mlp_gate_bias·mlp_up_bias.
            gate_up_proj_bias: parameter(
                tensors,
                // LOAD:227-234 gate_up_proj_bias → b1, b2 · HF:70
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("experts.gate_up_proj_bias"),
            )?,
            // GPT:97 self.experts = MoE(…) · HF:71 self.down_proj
            // CPU: View 바인딩. 공식 EDF mlp_down_weight·scale.
            down_proj: Packed::new(tensors, &name("experts.down_proj"))?,
            // GPT:97 MoE(use_bias=bias) · HF:72 self.down_proj_bias
            // CPU: View 바인딩. 공식 EDF mlp_down_bias.
            down_proj_bias: parameter(
                tensors,
                // LOAD:236-245 down_proj → w3, w3_scale, b3 · HF:72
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
        // MOELAYER:324 hidden_states.reshape(-1, D) · HF:91,141
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let hidden_states = hidden_states.view(&[tokens, hidden]);
        // GPT:121 router_logits = self.router(x) · HF:142 F.linear(…)
        // RNGD dpe gemm 2880→E route 11 + bias(0x2f), 두 cluster. 공식 343·392
        let router_logits = self.router.forward(hidden_states)?;
        // ROUTER:143 topk_logits, topk_ids = torch.topk(…) · HF:143
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut top_value = Tensor::empty(code::BF16, &[tokens, self.top_k]);
        let mut router_indices =
            // ROUTER:162 topk_ids.to(torch.int32) · HF:143 router_indices
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::I32, &[tokens, self.top_k]);
        // ROUTER:143 torch.topk(…, k, dim=dim, sorted=False) · HF:143
        // RNGD vector-topk Main 8개(tag·keep), I32 id. 공식 409…469와 6개 같음
        op::topk(
            // ROUTER:143 topk_logits · HF:143 router_top_value
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            top_value.out(),
            // ROUTER:143,162 topk_ids(int32) · HF:143 router_indices
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            router_indices.out(),
            // ROUTER:143 router_logits · HF:143 router_logits
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            router_logits.view(),
            self.top_k,
            1,
            true,
            false,
        )
        // ROUTER:143 · HF:143 torch.topk 결과 전달
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // ROUTER:144 topk_logits.float() · HF:144 softmax(…, dtype=…)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut logits_float = Tensor::empty(code::F32, &[tokens, self.top_k]);
        // ROUTER:144 topk_logits.float() · HF:144
        // RNGD vector-maps Convert BF16→F32, pad 행 기록. 공식 mid Typecast
        op::copy(logits_float.out(), top_value.view()).ok()?;
        // ROUTER:144 topk_scores = score_fn.compute(…) · HF:144
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut scores_float = Tensor::empty(code::F32, &[tokens, self.top_k]);
        // ROUTER:144 score_fn.compute(topk_logits.float()) · HF:144 softmax
        // RNGD dma Fill(Convert 앞), softmax 0x20b·0x2b. 공식 480·499·507
        op::softmax(scores_float.out(), logits_float.view(), 1, false).ok()?;
        // ROUTER:160,25 scores.sum(dim=dim, keepdim=True) · HF:144
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut totals = Tensor::empty(code::F32, &[tokens, 1]);
        // ROUTER:25 scores.sum(dim=dim, keepdim=True) · GPT:333 · HF:144
        // RNGD 명령 0개(softmax_sums: 답 행 합 1). 공식 507 끝과 기능 동일
        op::fold(totals.out(), scores_float.view(), &[1], true, fold::SUM)
            // ROUTER:25 · HF:144 합 결과 전달
            .ok()?;
        // ROUTER:25 scores / scores.sum(…) · HF:144
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut normalized = Tensor::empty(code::F32, &[tokens, self.top_k]);
        // ROUTER:25 return scores / scores.sum(…) · HF:144
        // RNGD dma Convert 사본 1개(softmax_sums). 공식 softmax ÷ 507 뒤 0개
        op::div(normalized.out(), scores_float.view(), totals.view()).ok()?;
        let mut routing_weights =
            // ROUTER:162 topk_scores.to(router_logits.dtype) · HF:144
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[tokens, self.top_k]);
        // ROUTER:162 topk_scores.to(router_logits.dtype) · HF:144
        // RNGD vector-maps Convert F32→BF16(0x2b). 공식 mid Typecast
        op::copy(routing_weights.out(), normalized.view()).ok()?;
        // MOELAYER:328 _op = self.pick_op(num_tokens=T) · HF:94-114
        // CPU: 형상 분기, MOELAYER:161,248 T > E/k면 weight stationary
        let expert_states = if tokens * self.top_k > self.experts {
            // MOELAYER:252 self._weight_stationary_op · HF:96-113
            // RNGD: trace한 expert마다 펼친 step 묶음(weight_stationary).
            self.weight_stationary(hidden_states, router_indices.view())?
        } else {
            // MOELAYER:255 self._activation_stationary_op · HF:96-113
            // RNGD: trace한 slot마다 펼친 step 묶음(activation_stationary).
            self.activation_stationary(hidden_states, router_indices.view())?
        };
        // MOELAYER:355 torch.einsum("TkD, TkD -> TD", …) · HF:112-113
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut next_states = Tensor::empty(code::BF16, &[tokens, 1, hidden]);
        // MOELAYER:355-356 torch.einsum("TkD, TkD -> TD", …) · HF:112-113
        // RNGD vector Convert·곱·깊이 순 합(0x2b). 공식 1447·1464·1524
        op::matmul(
            // MOELAYER:355 TD 출력 · HF:113 next_states
            next_states.out(),
            // MOELAYER:356 gating_scores · HF:112 routing_weights[…, None]
            routing_weights.view().unsqueeze(1),
            // MOELAYER:356 hidden_states (T, k, D) · HF:112 out
            expert_states.view(),
        )
        // MOELAYER:355-356 · HF:112-113 einsum 결과 전달
        .ok()?;
        // MOELAYER:367 hidden_states.reshape(original_shape) · HF:114
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        Some(next_states.reshaped(&[batch, sequence, hidden]))
    }

    /// The expert-parallel form of `MoE.compute`: each expert that a token
    /// selects gathers its tokens, and its outputs return to their slots.
    fn weight_stationary(
        &self,
        hidden_states: View,
        router_indices: View,
    ) -> Option<Tensor> {
        let [tokens, hidden] =
            [hidden_states.extents[0], hidden_states.extents[1]];
        // MOELAYER:345-351 _op.compute(…) (T, k, D) · HF:94 next_states
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut expert_states =
            // MOELAYER:345-351 (T, k, D) · HF:94 next_states
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::BF16, &[tokens, self.top_k, hidden]);
        // MOELAYER:346 · HF:94 torch.zeros_like(hidden_states)
        // RNGD dma Fill. 공식 activation_padded ParallelMemSet
        op::full(expert_states.out(), 0.0).ok()?;
        let mut one_hot =
            // MOE:601,647 (ids[..., None] == classes).to(torch.int32) · HF:96
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::I32, &[tokens, self.top_k, self.experts]);
        // MOE:600-602 _one_hot(expert_ids, E) · HF:96 one_hot(router_indices)
        // RNGD dma Fill, eq Bool8, I32 Convert 통째. 공식 expert gather
        op::one_hot(one_hot.out(), router_indices).ok()?;
        // MOE:603 · HF:97 expert_mask = expert_mask.permute(2, 1, 0)
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let expert_mask = one_hot.view().permute(&[2, 1, 0]);
        // MOE:591-629 · HF:100 expert_mask.sum(dim=(-1, -2))
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut hits = Tensor::empty(code::I64, &[self.experts]);
        // MOE:591-629 · HF:100 expert_mask.sum(dim=(-1, -2))
        // RNGD Bool8 Convert, chain 덧셈(FP32 정수 합). 공식 expert gather
        op::sum(hits.out(), expert_mask, &[1, 2], false).ok()?;
        // MOE:591-629 · HF:100 torch.greater(…, 0)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut greater = Tensor::empty(code::BOOL8, &[self.experts]);
        // MOE:591-629 · HF:100 torch.greater(expert_mask.sum(…), 0)
        // RNGD vector chain 비교(FP32 합, 0x2b). 공식 expert gather
        op::gt_scalar(greater.out(), hits.view(), 0.0).ok()?;
        // MOE:591-629 · HF:100 expert_hitted = ….nonzero()
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut expert_hit = Tensor::empty(code::I64, &[self.experts, 1]);
        // MOE:591-629 · HF:100 .nonzero() 행 수
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut hit_count = Tensor::empty(code::I64, &[]);
        // MOE:591-629 · HF:100 torch.greater(…, 0).nonzero()
        // RNGD 좌표 곱, Scan, 순위 eq·곱, reduce 합, I64. 공식 expert gather
        op::nonzero(expert_hit.out(), hit_count.out(), greater.view()).ok()?;
        // MOE:591-629 · HF:101 expert_hitted 행 수
        // RNGD guard: stage가 trace한 hit 수를 확인한다.
        let hit = usize::try_from(*hit_count.integers().first()?).ok()?;
        // MOE:591-629 · HF:101 for expert_idx in expert_hitted[:]
        // RNGD: trace한 expert마다 펼친 step 묶음.
        for &expert_idx in expert_hit.integers().get(..hit)? {
            // MOE:591-629 · HF:103 expert_mask[expert_idx[0]]
            // RNGD guard 0..=i64::MAX: 가중치는 이 번호의 +index 주소.
            let expert = usize::try_from(expert_idx).ok()?;
            if expert == self.experts {
                continue;
            }
            // MOE:620-622 flat_index · HF:103 torch.where(expert_mask[…])
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            let mut found = Tensor::empty(code::I64, &[self.top_k * tokens, 2]);
            // MOE:620-622 · HF:103 torch.where 결과 수
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            let mut found_count = Tensor::empty(code::I64, &[]);
            // MOE:620-622 · HF:103 _, token_idx = torch.where(…)
            // RNGD Bool8·좌표 곱, reduce 합, I64 Convert. 공식 token 배치
            op::nonzero(
                // MOE:620-622 · HF:103 torch.where 좌표
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                found.out(),
                // MOE:620-622 · HF:103 torch.where 결과 수
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                found_count.out(),
                // MOE:591-629 · HF:103 expert_mask[expert_idx[0]]
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                expert_mask.select(0, expert),
            )
            // MOE:620-622 · HF:103 torch.where 결과 전달
            // CPU: Answer를 Option으로 전달.
            .ok()?;
            let count =
                // MOE:620-622 · HF:103 token_idx 원소 수
                // RNGD guard: trace한 token 수를 확인한다.
                usize::try_from(*found_count.integers().first()?).ok()?;
            // MOE:620-622 · HF:103 torch.where 결과 행
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            let pairs = found.view().slice(0, 0, count, 1);
            // MOE:604-607 pos_in_experts · HF:103 top_k_pos
            // CPU: stride 2 View(주소·stride).
            let top_k_pos = pairs.select(1, 0);
            // MOE:626 index_put_((flat_index,), src) · HF:103 token_idx
            // CPU: stride 2 View(주소·stride).
            let token_idx = pairs.select(1, 1);
            // MOE:626 index_put_(…) · HF:104 hidden_states[token_idx]
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            let mut current_state = Tensor::empty(code::BF16, &[count, hidden]);
            // MOE:626 index_put_(…) · HF:104 hidden_states[token_idx]
            // RNGD dma Convert(mode 1). 공식 activation_stationary_moe gather
            op::index_select(current_state.out(), hidden_states, 0, token_idx)
                // MOE:626 · HF:104 gather 결과 전달
                // CPU: Answer를 Option으로 전달.
                .ok()?;
            // MXFP4:316,324 w1[expert_ids] · HF:105 gate_up_proj[expert_idx]
            // CPU: expert View 선택.
            let (weight, scale) = self.gate_up_proj.expert(expert);
            // MOE:242-247 · HF:105 gate_up = current_state @ gate_up_proj[…]
            // RNGD MXFP4 gemm 2880→5760 FP32 통째. 공식 0x37(711)·0x27(972)
            let gate_up = Packed::project(
                // MOE:242 x3d · HF:105 current_state
                // CPU View 전달. project에서 RNGD 입력으로 배치.
                current_state.view(),
                weight,
                scale,
                // MOE:244 b1[:, :, None] · HF:105 gate_up_proj_bias[…]
                // CPU expert bias View 선택.
                self.gate_up_proj_bias.select(0, expert),
            )?;
            // MOE:248 apply_gated_activation(…) · HF:106-110
            // RNGD up Convert, Gated 행(0x2b) 통째. 공식 1103·1111·1121
            let gated_output = self.apply_gate(gate_up.view())?;
            // MXFP4:318,326 w3[expert_ids] · HF:111 down_proj[expert_idx]
            // CPU: expert View 선택.
            let (weight, scale) = self.down_proj.expert(expert);
            // MOE:250-252 · HF:111 out = gated_output @ down_proj[…] + …
            // RNGD MXFP4 dpe gemm·BF16 반올림·bias run 통째. 공식 0x3f(1269)
            let out = Packed::project(
                // MOE:250 gated · HF:111 gated_output
                // CPU 활성화 View 전달. project에서 RNGD 입력으로 배치.
                gated_output.view(),
                weight,
                scale,
                // MOE:252 b3[:, :, None] · HF:111 down_proj_bias[…]
                // CPU expert bias View 선택.
                self.down_proj_bias.select(0, expert),
            )?;
            // MXFP4:402 y3d.view(T, k, D) · HF:113 index_add_ 위치
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            let mut token_offsets = Tensor::empty(code::I64, &[count]);
            // MXFP4:402 (T, k) 선형 행 token * k · HF:113 token_idx
            // RNGD where 표 lane k·a+b, Reduce 합, I64 Convert. 공식 slot 주소
            op::mul_scalar(
                // MXFP4:402 token * k 출력 · HF:113
                // CPU: 출력 View.
                token_offsets.out(),
                token_idx,
                // MXFP4:402 k (self.top_k) · HF:113 top_k
                // CPU: 설정 정수 하나의 f64 변환.
                f64::from(u32::try_from(self.top_k).ok()?),
            )
            // MXFP4:402 · HF:113 곱 결과 전달
            .ok()?;
            // MXFP4:402 token * k + slot · HF:113 index 위치
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            let mut slots = Tensor::empty(code::I64, &[count]);
            // MXFP4:402 token * k + top_k_pos · HF:113 index 위치
            // RNGD 위 ×k와 한 where 표 lane(I64 Convert 하나). 공식 slot 주소
            op::add(slots.out(), token_offsets.view(), top_k_pos, 1.0).ok()?;
            // MXFP4:402 y3d.view(T, k, D) · HF:112-113 index_add_ 앞 배치
            // RNGD 모든 expert product 뒤 dma Convert, mode 2 DMA_W. 공식 1464
            op::index_copy(
                // MXFP4:402 (T * k, D) 행 · HF:113 next_states
                expert_states.out().view(&[tokens * self.top_k, hidden]),
                0,
                // MXFP4:402 token * k + slot · HF:113 token_idx
                slots.view(),
                // MXFP4:402 y3d · HF:111 out
                out.view(),
            )
            // MXFP4:402 · HF:113 배치 결과 전달
            .ok()?;
        }
        // MOE:542,640 return self._gather(mlp_out, …) · HF:113
        // CPU: 결과 소유권 반환.
        Some(expert_states)
    }

    /// `MXFP4TokenWiseMoEOp.compute`: each token stays in place, and each of
    /// its top-k slots reads the weights of its expert.
    fn activation_stationary(
        &self,
        hidden_states: View,
        router_indices: View,
    ) -> Option<Tensor> {
        let [tokens, hidden] =
            [hidden_states.extents[0], hidden_states.extents[1]];
        // MXFP4:380 Tk = T * k · HF:94 (T, k) 행 수
        // CPU: 형상 정수 곱.
        let slots = tokens * self.top_k;
        // MXFP4:316 w1[expert_ids] 정수 index · HF:101 expert_hitted
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut ids = Tensor::empty(code::I64, &[slots]);
        // MXFP4:316 w1[expert_ids] 정수 index · HF:101 expert_hitted
        // RNGD vector-maps Convert I32→I64. 공식 expert id의 PE 읽기
        op::copy(ids.out(), router_indices.view(&[slots])).ok()?;
        // MXFP4:399 y3d (Tk, D, 1) · HF:94 next_states
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut y3d = Tensor::empty(code::BF16, &[slots, hidden]);
        // MXFP4:383-399 Tk slot의 bmm · HF:101 for expert_idx in …
        // RNGD: trace한 slot마다 펼친 step 묶음.
        for (slot, &id) in ids.integers().iter().enumerate() {
            // MXFP4:316 w1[expert_ids] · HF:103 expert_mask[expert_idx[0]]
            // RNGD: 가중치는 이 번호의 +index 주소(값 분기 0개).
            let expert = usize::try_from(id.cast_unsigned()).ok()?;
            // MXFP4:316,324 w1[expert_ids] · HF:105 gate_up_proj[expert_idx]
            // CPU: expert View 선택.
            let (weight, scale) = self.gate_up_proj.expert(expert);
            // MOE:242-247 · HF:105 gate_up = current_state @ gate_up_proj[…]
            // RNGD MXFP4 gemm 2880→5760 FP32 통째. 공식 0x37(711)·0x27(972)
            let gate_up = Packed::project(
                // MOE:417 expanded_x[slot] · HF:105 current_state
                // CPU View 전달. project에서 RNGD 입력으로 배치.
                hidden_states.slice(
                    0,
                    slot / self.top_k,
                    slot / self.top_k + 1,
                    1,
                ),
                weight,
                scale,
                // MXFP4:320 b1[expert_ids] · HF:105 gate_up_proj_bias[…]
                // CPU expert bias View 선택.
                self.gate_up_proj_bias.select(0, expert),
            )?;
            // MOE:248 apply_gated_activation(…) · HF:106-110
            // RNGD up Convert, Gated 행(0x2b) 통째. 공식 1103·1111·1121
            let gated_output = self.apply_gate(gate_up.view())?;
            // MXFP4:318,326 w3[expert_ids] · HF:111 down_proj[expert_idx]
            // CPU: expert View 선택.
            let (weight, scale) = self.down_proj.expert(expert);
            // MOE:250-252 · HF:111 out = gated_output @ down_proj[…] + …
            // RNGD MXFP4 dpe gemm·BF16 반올림·bias run 통째. 공식 0x3f(1269)
            let out = Packed::project(
                // MOE:250 gated · HF:111 gated_output
                // CPU 활성화 View 전달. project에서 RNGD 입력으로 배치.
                gated_output.view(),
                weight,
                scale,
                // MXFP4:322 b3[expert_ids] · HF:111 down_proj_bias[…]
                // CPU expert bias View 선택.
                self.down_proj_bias.select(0, expert),
            )?;
            // MXFP4:399 y3d[slot] = down_proj · HF:112-113 next_states 행
            // RNGD: down bias run이 y3d slot 행을 쓴다(명령 0개). 공식 1464
            op::copy(y3d.out().slice(0, slot, slot + 1, 1), out.view()).ok()?;
        }
        // MXFP4:402 return y3d.view(T, k, D) · HF:112-113
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        Some(y3d.reshaped(&[tokens, self.top_k, hidden]))
    }

    /// `GptOssExperts._apply_gate`.
    fn apply_gate(&self, gate_up: View) -> Option<Tensor> {
        let [count, width] = [gate_up.extents[0], gate_up.extents[1]];
        let half = [count, width / 2];
        // MOE:242-248 gate_proj · HF:106 gate = gate_up[..., ::2]
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let gate = gate_up.slice(1, 0, width, 2);
        // MOE:245-248 up_proj · HF:106 up = gate_up[..., 1::2]
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let up = gate_up.slice(1, 1, width, 2);
        // ACT:248-251 · HF:106-110 활성화 중간 텐서
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let tensor = || Tensor::empty(code::BF16, &half);
        // ACT:248 gate = gate.clamp(max=limit) · HF:107
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut clamped_gate = tensor();
        // ACT:248 gate = gate.clamp(max=limit) · HF:107
        // RNGD Gated 행: Clip min 7.0 Main(0x2b). 공식 Clip min(1103)
        op::clamp(clamped_gate.out(), gate, None, Some(self.limit)).ok()?;
        // ACT:249 up = up.clamp(min=-limit, max=limit) · HF:108
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut clamped_up = tensor();
        // ACT:249 up = up.clamp(min=-limit, max=limit) · HF:108
        // RNGD Gated 행: FMA Main의 Clip ±7(mode 0x80000203). 공식 1121과 같음
        op::clamp(clamped_up.out(), up, Some(-self.limit), Some(self.limit))
            // ACT:249 · HF:108 clamp 결과 전달
            // CPU: Answer를 Option으로 전달.
            .ok()?;
        // ACT:250 gate * alpha · HF:109 gate * self.alpha
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut scaled = tensor();
        // ACT:250 gate * alpha · HF:109 gate * self.alpha
        // RNGD Gated 행: sigmoid Main의 Mul0 α. 공식 Mul0 α 1.702(1111)
        op::mul_scalar(scaled.out(), clamped_gate.view(), ALPHA).ok()?;
        // ACT:250 F.sigmoid(gate * alpha) · HF:109
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut sigmoid = tensor();
        // ACT:250 F.sigmoid(gate * alpha) · HF:109 torch.sigmoid(…)
        // RNGD Gated 행: FPU sigmoid 0xf0000106. 공식 같은 Main(1111)
        op::sigmoid(sigmoid.out(), scaled.view()).ok()?;
        // ACT:250 glu = gate * F.sigmoid(gate * alpha) · HF:109
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut glu = tensor();
        // ACT:250 glu = gate * F.sigmoid(gate * alpha) · HF:109
        // RNGD Gated 행: Mul1 ×gate, BF16 commit. 공식 Mul1(1111)
        op::mul(glu.out(), clamped_gate.view(), sigmoid.view()).ok()?;
        // ACT:251 up + 1.0 · HF:110 (up + 1)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut shifted = tensor();
        // ACT:251 up + 1.0 · HF:110 (up + 1)
        // RNGD Gated 행: FMA Main의 Clip Add 1.0. 공식 Clip Add(1121)과 같음
        op::add_scalar(shifted.out(), clamped_up.view(), 1.0, 1.0).ok()?;
        // ACT:251 return (up + 1.0) * glu · HF:110 gated_output
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut gated = tensor();
        // ACT:251 return (up + 1.0) * glu · HF:110
        // RNGD Gated 행: FMA Main 하나(0x2b), BF16. 공식 1121, branch·tile 다름
        op::mul(gated.out(), shifted.view(), glu.view()).ok()?;
        // ACT:251 return (up + 1.0) * glu · HF:110 gated_output
        // CPU: 결과 소유권 반환.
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
        // GPT:453 prefix=f"{prefix}.layers.{idx}" · HF:434 모듈 이름
        // CPU: checkpoint 이름 문자열 구성.
        let prefix = alloc::format!("model.layers.{layer_idx}");
        // GPT:316 prefix=f"{prefix}.self_attn" · HF:335-338 모듈 이름
        // CPU: checkpoint 이름 문자열 구성.
        let name = |suffix: &str| alloc::format!("{prefix}.{suffix}");
        let eps = config.rms_norm_eps;
        // GPT:277-347 GptOssDecoder.__init__ · HF:332-339
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            // GPT:303 self.self_attn = GptOssAttention(…) · HF:335
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            self_attn: Attention::new(config, tensors, &name("self_attn"))?,
            // GPT:319 self.mlp = GptOssMLP(…) · HF:336
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            mlp: Mlp::new(config, tensors, &name("mlp"))?,
            // GPT:338 self.input_layernorm = RMSNorm(…) · HF:337
            // CPU: View 바인딩. 공식 EDF norm_weight(first·mid).
            input_layernorm: RmsNorm::new(
                tensors,
                // GPT:338 input_layernorm · HF:337 input_layernorm.weight
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("input_layernorm.weight"),
                eps,
            )?,
            // GPT:343 self.post_attention_layernorm = RMSNorm(…) · HF:338
            // CPU: View 바인딩. 공식 EDF norm_weight(mid·last).
            post_attention_layernorm: RmsNorm::new(
                tensors,
                // GPT:343 post_attention_layernorm · HF:338
                // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                &name("post_attention_layernorm.weight"),
                eps,
            )?,
            // GPT:302 layer_types[layer_idx] == "sliding_attention" · HF:339
            // CPU: layer_types 값. 공식 sliding/full_attention 선택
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
        // GPT:371 hidden_states = self.input_layernorm(hidden_states) · HF:353
        // RNGD vector-normalize: Σx² 0x2b, 1/√ 0x20b(= 공식 1619), ×γ 0x2b
        let normalized = self.input_layernorm.forward_wide(residual.view())?;
        // GPT:373 hidden_states = self.self_attn(…) · HF:355
        // RNGD: attention 행(Attention::forward). 공식 sliding/full_attention
        let attended = self.self_attn.forward(
            // GPT:375 hidden_states=hidden_states · HF:356
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            normalized.view(),
            position_embeddings,
            attention_mask,
            cache,
            cache_position,
            end,
        )?;
        // GPT:380 hidden_states = residual + hidden_states · HF:365
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // GPT:380 hidden_states = residual + hidden_states · HF:365
        // RNGD vector-maps add(0x2b), cluster마다 1472·1408. 공식 run(249)
        op::add(hidden.out(), residual.view(), attended.view(), 1.0).ok()?;
        let residual = hidden;
        let normalized = self
            .post_attention_layernorm
            // GPT:383 self.post_attention_layernorm(hidden_states) · HF:369
            // RNGD vector-normalize: Σx² 0x2b, 1/√ 0x20b(= 공식 270), ×γ 0x2b
            .forward_wide(residual.view())?;
        // GPT:384 hidden_states = self.mlp(hidden_states) · HF:370
        // RNGD: MoE 행, 주석은 Mlp::forward. 공식 mid_tokenwise_moe
        let mixed = self.mlp.forward(normalized.view())?;
        // GPT:385 hidden_states = hidden_states + residual · HF:371
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut hidden = Tensor::empty(code::BF16, residual.sizes());
        // GPT:385 hidden_states = hidden_states + residual · HF:371
        // RNGD vector chain add(0x2b), expert 합 사슬 끝, cluster 0. 공식 1570
        op::add(hidden.out(), residual.view(), mixed.view(), 1.0).ok()?;
        // GPT:387 return hidden_states · HF:372
        // CPU: 결과 소유권 반환.
        Some(hidden)
    }
}

/// `GptOssModel`.
struct GptOssModel {
    embed_tokens: Embedding,
    layers: Vec<DecoderLayer>,
    norm: RmsNorm,
    rotary_emb: RotaryEmbedding,
}

impl GptOssModel {
    fn new(config: &GptOssConfig, tensors: &Tensors) -> Option<Self> {
        let layers = (0..config.num_hidden_layers)
            // GPT:447-455 make_layers(…, GptOssDecoder(…)) · HF:433-435
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            .map(|layer_idx| DecoderLayer::new(config, tensors, layer_idx))
            // GPT:447 self.layers = make_layers(…) · HF:433 nn.ModuleList(…)
            .collect::<Option<Vec<_>>>()?;
        // GPT:420-460 GptOssModel.__init__ · HF:427-441
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            // GPT:434 self.embed_tokens = VocabEmbedding(…) · HF:432
            // CPU: View 바인딩. 공식 EDF embedding_table.
            embed_tokens: Embedding::new(tensors, "model.embed_tokens")?,
            layers,
            // GPT:456 self.norm = RMSNorm(…, scale_in_fp32=True) · HF:436
            // CPU: View 바인딩. 공식 EDF norm_weight(last).
            norm: RmsNorm::new(
                tensors,
                "model.norm.weight",
                config.rms_norm_eps,
            )?,
            // GPT:215 self.rotary_emb = RotaryEmbedding(…) · HF:437
            // CPU 호출→inv_freq op(layer.rs). 공식 EDF rope_table 상수
            rotary_emb: RotaryEmbedding::new(config.head_dim, &config.rope)?,
        })
    }

    fn forward(
        &self,
        input_ids: View,
        position_ids: View,
        kv_caches: &mut [Cache],
        cache_position: View,
        end: usize,
        attention_masks: (View, View),
    ) -> Option<Tensor> {
        // GPT:510-514 if len(kv_caches) != len(self.layers): raise
        // CPU: 층 수 대조 분기(stage 안에서는 상수).
        if kv_caches.len() != self.layers.len() {
            return None;
        }
        // GPT:508 self.get_input_embeddings(input_ids) · HF:463
        // RNGD dma Gather(간접 DMA_W, id마다 표 행). 공식 first embedding
        let mut hidden_states = self.embed_tokens.forward(input_ids)?;
        // GPT:260 · HF:488 position_embeddings = self.rotary_emb(…)
        // RNGD cluster 0 vector: ×inv_freq, cos·sin, ×scale. 공식 rope_table
        let (cos, sin) = self.rotary_emb.forward(position_ids)?;
        // GPT:528 for i, layer in enumerate(self.layers) · HF:490
        // RNGD: 모든 층의 행이 forward 전체의 stage 하나에 든다.
        for (layer, kv_cache) in self.layers.iter().zip(kv_caches.iter_mut()) {
            let attention_mask = if layer.sliding {
                // GPT:534 attention_masks[1] if layer.use_sliding · HF:493
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                attention_masks.1
            } else {
                // GPT:534 … else attention_masks[0] · HF:493
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                attention_masks.0
            };
            // GPT:539 hidden_states = layer(…) · HF:491 decoder_layer(…)
            // RNGD: 층의 행, 주석은 DecoderLayer::forward. 공식 층별 task
            hidden_states = layer.forward(
                hidden_states,
                // GPT:540 position_ids · HF:498 position_embeddings
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                (cos.view(), sin.view()),
                attention_mask,
                kv_cache,
                cache_position,
                end,
            )?;
        }
        // GPT:547 hidden_states = self.norm(hidden_states) · HF:501
        // RNGD vector-normalize: Σx² 0x2b, 1/√ 0x20b, ×γ 0x2b. 공식 last norm
        self.norm.forward_wide(hidden_states.view())
    }
}

/// `GptOssForCausalLM` over the resident checkpoint.
pub struct GptOssForCausalLM {
    config: GptOssConfig,
    model: GptOssModel,
    lm_head: Linear,
}

impl Model for GptOssForCausalLM {
    type Cache = Vec<Cache>;
    type Config = GptOssConfig;

    fn new(config: GptOssConfig, tensors: &Tensors) -> Option<Self> {
        // GPT:562 self.model = self._init_model(llm_config=…) · HF:598
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let model = GptOssModel::new(&config, tensors)?;
        // GPT:559-590 GptOssForCausalLM.__init__ · HF:596-606
        // CPU: 모듈 값 구성. 장치 명령은 forward에서 생성.
        Some(Self {
            model,
            // GPT:570 self.lm_head = LMHead(…) · HF:600
            // CPU: View 바인딩. 공식 EDF lm_head_weight.
            lm_head: Linear::new(tensors, "lm_head", false)?,
            config,
        })
    }

    fn cache(&self, capacity: usize) -> Option<Vec<Cache>> {
        let config = &self.config;
        if capacity == 0 || capacity > config.max_position_embeddings {
            return None;
        }
        (0..config.num_hidden_layers)
            // BACKEND:327-358 layer별 kv_cache · HF:460 DynamicCache()
            // CPU: layer별 cache 생성.
            .map(|_| {
                // BACKEND:175 key_cache, value_cache = kv_cache · HF:460
                // CPU: 0 KV 저장소 할당. 공식 EDF k_cache·v_cache
                Cache::new(
                    config.num_key_value_heads,
                    capacity,
                    config.head_dim,
                )
            })
            // BACKEND:327-358 kv_caches 목록 · HF:460 DynamicCache()
            // CPU: Vec 수집.
            .collect()
    }

    /// `GptOssForCausalLM.forward` over the I64 `input_ids` `[1, tokens]` at
    /// the cache positions `past..past + tokens`: the logits of the last
    /// position.
    fn forward(
        &self,
        input_ids: View,
        cache: &mut Vec<Cache>,
        past: usize,
    ) -> Option<Tensor> {
        // GPT:618-654 forward(input_ids, …) · HF:616-629 입력 토큰 수
        // CPU: 입력 토큰 수.
        let positions = *input_ids.sizes().get(1)?;
        // GPT:618-654 · HF:466-469 past_seen_tokens + shape[1]
        // CPU: 위치 합.
        let end = past.checked_add(positions)?;
        // BACKEND:321 num_blocks * block_size · HF:466 get_seq_length()
        // CPU: cache 형상 읽기.
        let capacity = *cache.first()?.keys.sizes().get(2)?;
        // GPT:506-507 input_ids is None: raise · HF:456-457 입력 대조
        // CPU: 입력·cache 범위 분기.
        if positions == 0 || end > capacity {
            return None;
        }
        // GPT:618-654 position_ids · HF:467-471 cache_position = torch.arange
        // RNGD dma Fill 행(layer.rs), forward stage 안. 공식 EDF position_ids
        let cache_position = layer::cache_position(past, positions)?;
        let full_attention =
            // GPT:533 attention_masks[0] · HF:483 create_causal_mask(…)
            // RNGD Fill·le·Select 행(layer.rs), forward stage 안. 공식 mask
            layer::attention_mask(cache_position.view(), end, None)?;
        // GPT:533 attention_masks[1] · HF:484 create_sliding_window_…(…)
        // RNGD sub·gt·and·Select 행(layer.rs), forward stage 안. 공식 mask
        let sliding_attention = layer::attention_mask(
            // GPT:533 · HF:479 "cache_position": cache_position
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            cache_position.view(),
            end,
            // GPT:308 sliding_window=config.sliding_window · HF:283
            // CPU: 설정 값.
            Some(self.config.sliding_window),
        )?;
        // GPT:644 model_output = self.model(input_ids, …) · HF:658
        // RNGD forward stage-00016..19의 GptOssModel 행(층마다 DecoderLayer).
        let model_output = self.model.forward(
            // GPT:645 input_ids · HF:659
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            input_ids,
            // GPT:646 position_ids · HF:471 cache_position.unsqueeze(0)
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            cache_position.view().unsqueeze(0),
            cache,
            // GPT:648 attention_metadata · HF:497 cache_position
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            cache_position.view(),
            end,
            // GPT:649 attention_masks · HF:483-484 causal_mask_mapping
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            (full_attention.view(), sliding_attention.view()),
        )?;
        // LOGITS:105 logits = self.lm_head(hidden_states) · HF:672-673
        // RNGD forward stage 끝 dpe gemm 2880→V, V/2씩(route 11). 공식 lm_head
        self.lm_head.forward(model_output.view().slice(
            1,
            positions - 1,
            positions,
            1,
        ))
    }
}
